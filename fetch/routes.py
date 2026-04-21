import asyncio
import json
import uuid
from typing import Dict, List

from fastapi import (APIRouter, BackgroundTasks, Body, Depends, HTTPException,
                     Request, status, WebSocket, WebSocketDisconnect)
from fastapi.responses import RedirectResponse, Response, JSONResponse
from google_auth_oauthlib.flow import Flow

from config import CLIENT_SECRETS_FILE, REDIRECT_URI, SCOPES, ENABLE_GOOGLE_FEATURES, APP_ENV
from auth.deps import get_current_user, get_current_user_loose, user_from_token
from auth.types import CurrentUser
from security.rate_limit import rate_limit_key_for_request, rate_limit_or_429
from security.state import new_state_id, pop_oauth_state, store_oauth_state
from security.pubsub import check_and_mark_pubsub_message_seen, verify_pubsub_push_jwt
from security.redis_client import get_redis
# REVISED: Import the new and renamed functions
from .services import (db_get_user_connections_public, db_remove_connection_for_user,
                       load_initial_orders, trigger_manual_sync, 
                       handle_google_callback, process_webhook_notification, 
                       watch_gmail_account, db_get_refresh_token_by_link_id_for_user, 
                       revoke_google_access, db_get_order_details,
                       format_order_details, get_all_orders_for_user,
                       handle_mobile_google_connect) # <-- IMPORT NEW FUNCTION
import logging

logger = logging.getLogger("fetch.routes")

# --- ROUTER DEFINITIONS ---
auth_router = APIRouter(
    prefix="/api/auth/google",
    tags=["Google Account Management"],
)

webhook_router = APIRouter(
    tags=["Webhook Receiver"],
)

# REVISED: New router for handling order-specific APIs
orders_router = APIRouter(
    prefix="/api/orders",
    tags=["Orders"],
)


# --- WEBSOCKET CONNECTION MANAGER ---
class ConnectionManager:
    """Manages active WebSocket connections for real-time updates."""
    def __init__(self):
        self.active_connections: Dict[str, List[WebSocket]] = {}

    async def connect(self, websocket: WebSocket, user_id: str):
        """Accepts and stores a new WebSocket connection."""
        await websocket.accept()
        if user_id not in self.active_connections:
            self.active_connections[user_id] = []
        self.active_connections[user_id].append(websocket)

    def disconnect(self, websocket: WebSocket, user_id: str):
        """Removes a WebSocket connection."""
        if user_id in self.active_connections:
            self.active_connections[user_id].remove(websocket)
            if not self.active_connections[user_id]:
                del self.active_connections[user_id]

    async def send_personal_message(self, message: dict, user_id: str):
        """Sends a JSON message to all connections for a specific user."""
        if user_id in self.active_connections:
            # Iterate over a copy of the list to allow for safe removal during iteration.
            for connection in self.active_connections[user_id][:]:
                try:
                    await connection.send_json(message)
                except Exception as e:
                    print(f"FAILED to send to a connection for user {user_id}, removing it. Error: {e}")
                    self.disconnect(connection, user_id)

manager = ConnectionManager()


# --- OAUTH FLOW ---

@auth_router.get("/connect", summary="Initiate Google OAuth to link an account (Web Flow)")
async def google_connect(
    request: Request,
    current_user: CurrentUser = Depends(get_current_user_loose),
):
    """Redirects the user to Google's consent screen to authorize the application."""
    if not ENABLE_GOOGLE_FEATURES:
        return JSONResponse(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, content={"status": 503, "detail": "Google features are disabled."})
    rate_limit_or_429(
        request,
        key=rate_limit_key_for_request(request, prefix="oauth_connect", user_id=current_user.user_id),
        limit=10,
        window_seconds=60,
    )
    flow = Flow.from_client_secrets_file(
        CLIENT_SECRETS_FILE, scopes=SCOPES, redirect_uri=REDIRECT_URI
    )
    state_id = new_state_id()
    session_nonce = uuid.uuid4().hex
    request.session["oauth_session_nonce"] = session_nonce
    store_oauth_state(state_id=state_id, user_id=current_user.user_id, session_nonce=session_nonce, ttl_seconds=600)
    
    authorization_url, _ = flow.authorization_url(
        access_type='offline', prompt='consent', state=state_id
    )
    return RedirectResponse(authorization_url)

@auth_router.get("/callback", summary="Google OAuth callback endpoint (Web Flow)")
async def google_callback(request: Request, background_tasks: BackgroundTasks):
    """Handles the callback from Google after user authorization."""
    if not ENABLE_GOOGLE_FEATURES:
        return JSONResponse(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, content={"status": 503, "detail": "Google features are disabled."})
    state_id = (request.query_params.get("state") or "").strip()
    if not state_id:
        return JSONResponse(status_code=status.HTTP_400_BAD_REQUEST, content={"status": 400, "detail": "Missing state"})
    state = pop_oauth_state(state_id)
    if not state:
        return JSONResponse(status_code=status.HTTP_400_BAD_REQUEST, content={"status": 400, "detail": "Invalid or expired state"})
    sess_nonce = request.session.pop("oauth_session_nonce", None)
    if not sess_nonce or str(sess_nonce) != state.session_nonce:
        return JSONResponse(status_code=status.HTTP_400_BAD_REQUEST, content={"status": 400, "detail": "State/session mismatch"})
    app_user_id = str(state.user_id)

    flow = Flow.from_client_secrets_file(
        CLIENT_SECRETS_FILE, scopes=SCOPES, redirect_uri=REDIRECT_URI
    )
    try:
        # Exchange the authorization code for a refresh token.
        auth_url = str(request.url)
        if auth_url.startswith("http://"):
            auth_url = auth_url.replace("http://", "https://", 1)
        
        flow.fetch_token(authorization_response=auth_url)
    except Exception as e:
        # Surface the underlying cause in logs to troubleshoot invalid_grant/redirect mismatches.
        print(f"[google_callback] fetch_token failed: {e}")
        return JSONResponse(
            status_code=status.HTTP_400_BAD_REQUEST,
            content={"status": 400, "detail": f"Failed to fetch OAuth token. {e}"}
        )

    # Handle the database logic and trigger initial sync in the background.
    result = await handle_google_callback(app_user_id, flow.credentials, background_tasks, manager)
    
    if result['status'] >= 400:
        return JSONResponse(
            status_code=result['status'],
            content={"status": result['status'], "detail": result['message']}
        )

    return RedirectResponse(url=f"/fetch.html?message={result['message']}")


# --- NEW: MOBILE OAUTH FLOW ---
@auth_router.post("/connect-mobile", summary="Connect a Google account from a mobile app")
async def google_connect_mobile(
    background_tasks: BackgroundTasks,
    payload: dict = Body(...),
    current_user: CurrentUser = Depends(get_current_user),
):
    """
    Handles the server-side OAuth flow for mobile applications.
    Receives a one-time authorization code and exchanges it for tokens.
    """
    if not ENABLE_GOOGLE_FEATURES:
        return JSONResponse(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, content={"status": 503, "detail": "Google features are disabled."})
    # Extract data provided by the mobile app
    # Do not trust client-supplied user_id.
    app_user_id = str(current_user.user_id)
    social_id = payload.get("social_id")
    social_email = payload.get("social_email")
    server_auth_token = payload.get("server_auth_token") # This is the authorization code

    if not all([app_user_id, social_id, social_email, server_auth_token]):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Missing required fields: user_id, social_id, social_email, server_auth_token."
        )

    # Delegate the token exchange and database logic to the services layer
    result = await handle_mobile_google_connect(
        app_user_id=str(app_user_id),
        social_id=social_id,
        social_email=social_email,
        auth_code=server_auth_token,
        background_tasks=background_tasks,
        manager=manager
    )

    if result['status'] >= 400:
        return JSONResponse(
            status_code=result['status'],
            content={"status": result['status'], "detail": result['message']}
        )
    
    return JSONResponse(
        status_code=result['status'],
        content={"status": result['status'], "message": result['message']}
    )


# --- API ENDPOINTS ---

@auth_router.post("/get-connections", summary="Get all of a user's connected accounts")
async def get_connections(
    request: Request,
    payload: dict = Body(...),
    current_user: CurrentUser = Depends(get_current_user),
):
    rate_limit_or_429(
        request,
        key=rate_limit_key_for_request(request, prefix="get_connections", user_id=current_user.user_id),
        limit=30,
        window_seconds=60,
    )
    connections = await db_get_user_connections_public(current_user.user_id)
    return JSONResponse(
        status_code=status.HTTP_200_OK,
        content={"status": 200, "data": connections}
    )

@auth_router.post("/remove-connection", summary="Unlink a connected social account")
async def remove_connection(
    request: Request,
    payload: dict = Body(...),
    current_user: CurrentUser = Depends(get_current_user),
):
    link_id = payload.get("link_connect_id")
    if not link_id:
        return JSONResponse(
            status_code=status.HTTP_400_BAD_REQUEST,
            content={"status": 400, "detail": "link_connect_id is required."}
        )
    rate_limit_or_429(
        request,
        key=rate_limit_key_for_request(request, prefix="remove_connection", user_id=current_user.user_id),
        limit=10,
        window_seconds=60,
    )
    
    # Revoke Google's access token before removing the connection from the DB.
    refresh_token = await db_get_refresh_token_by_link_id_for_user(current_user.user_id, int(link_id))
    if refresh_token:
        await revoke_google_access(refresh_token)
    
    removed = await db_remove_connection_for_user(current_user.user_id, int(link_id))
    if not removed:
        return JSONResponse(
            status_code=status.HTTP_404_NOT_FOUND,
            content={"status": 404, "detail": f"No connection found with link_connect_id: {link_id}"}
        )
    
    return JSONResponse(
        status_code=status.HTTP_200_OK,
        content={"status": 200, "message": "Connection removed successfully."}
    )

@auth_router.post("/sync-emails", summary="Manually trigger a sync for new emails")
async def sync_emails(
    request: Request,
    payload: dict = Body(...),
    background_tasks: BackgroundTasks = None,
    current_user: CurrentUser = Depends(get_current_user),
):
    """Triggers a full 30-day scan for all of a user's connected accounts."""
    rate_limit_or_429(
        request,
        key=rate_limit_key_for_request(request, prefix="sync_emails", user_id=current_user.user_id),
        limit=5,
        window_seconds=60,
    )
    background_tasks.add_task(trigger_manual_sync, str(current_user.user_id), manager)
    
    # Return 202 Accepted to indicate the process has started.
    return JSONResponse(
        status_code=status.HTTP_202_ACCEPTED,
        content={"status": 202, "message": "Manual sync process started. Recent orders will appear first."}
    )

# --- NEW ENDPOINT TO FETCH ALL ORDERS ---
@orders_router.get("/", summary="Get all orders for a user")
async def get_orders(
    request: Request,
    current_user: CurrentUser = Depends(get_current_user),
):
    """
    Fetches all orders associated with a given user_id.
    """
    try:
        rate_limit_or_429(
            request,
            key=rate_limit_key_for_request(request, prefix="get_orders", user_id=current_user.user_id),
            limit=60,
            window_seconds=60,
        )
        orders = await get_all_orders_for_user(current_user.user_id)
        return JSONResponse(
            status_code=status.HTTP_200_OK,
            content={
                "status": 200,
                "message": "Orders fetched successfully",
                "data": orders
            }
        )
    except Exception as e:
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"status": 500, "detail": "An unexpected error occurred."}
        )


# --- FIXED ORDER DETAIL ENDPOINT ---
@orders_router.post("/{table_id}", summary="Get full details for a single order")
async def get_order_details(
    request: Request,
    table_id: int,
    payload: dict = Body(...),
    current_user: CurrentUser = Depends(get_current_user),
):
    """
    Fetches all details for a specific order ID.
    The user_id is required in the body to ensure authorization.
    """
    rate_limit_or_429(
        request,
        key=rate_limit_key_for_request(request, prefix="order_details", user_id=current_user.user_id),
        limit=120,
        window_seconds=60,
    )
    order_row = await db_get_order_details(table_id, current_user.user_id)
    
    if not order_row:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Order not found or you do not have permission to view it."
        )
    
    formatted_details = format_order_details(order_row, current_user.user_id)
    return JSONResponse(
        status_code=status.HTTP_200_OK, 
        content={
            "status": 200,
            "data": formatted_details
        }
    )


# --- WEBSOCKET ENDPOINT (FIXED) ---
@auth_router.websocket("/ws/{user_id}")
async def websocket_endpoint(websocket: WebSocket, user_id: str):
    """
    Handles the persistent WebSocket connection for a user.
    On connection, it loads existing orders and triggers a background sync.
    """
    # Basic connection rate limiting (per-IP).
    r = get_redis()
    if r:
        ip = None
        try:
            xf = websocket.headers.get("x-forwarded-for")
            ip = xf.split(",")[0].strip() if xf else (websocket.client.host if websocket.client else "unknown")
        except Exception:
            ip = "unknown"
        try:
            k = f"rl:ws_connect:ip:{ip}"
            n = r.incr(k)
            if n == 1:
                r.expire(k, 60)
            if int(n) > 30:
                await websocket.close(code=4429)
                return
        except Exception:
            pass


    # Authenticate WS via Authorization header (preferred) or `?token=` query param.
    token = None
    auth = websocket.headers.get("authorization")
    if auth and auth.lower().startswith("bearer "):
        token = auth.split(" ", 1)[1].strip()
    # Fallback to query param token to avoid breaking existing clients; prefer Authorization header.
    if not token:
        token = (websocket.query_params.get("token") or "").strip() or None
    if not token:
        print("[ws] close 4401: missing token")
        await websocket.close(code=4401)
        return
    try:
        current_user = user_from_token(token)
    except Exception:
        print("[ws] close 4401: invalid token")
        await websocket.close(code=4401)
        return

    try:
        token_uid = str(int(current_user.user_id))
    except Exception:
        token_uid = str(current_user.user_id)
    try:
        path_uid = str(int(user_id))
    except Exception:
        path_uid = str(user_id).strip()

    if token_uid != path_uid:
        # Log mismatch for debugging client issues; do not leak token.
        print(f"[ws] close 4403: user_id mismatch token_uid={token_uid} path_uid={path_uid}")
        await websocket.close(code=4403)
        return

    await manager.connect(websocket, str(current_user.user_id))
    
    try:
        # Step 1: Immediately load what's in the DB for a fast UI response.
        await load_initial_orders(str(current_user.user_id), manager)
        
        # Step 2: Kick off a full 30-day scan in the background.
        asyncio.create_task(trigger_manual_sync(str(current_user.user_id), manager))

    except Exception as e:
        pass

    # Keep the connection alive by sending pings.
    async def keep_alive_sender(ws: WebSocket):
        while True:
            try:
                await asyncio.sleep(15)
                await ws.send_text("ping")
            except (WebSocketDisconnect, ConnectionError, RuntimeError):
                break

    keep_alive_task = asyncio.create_task(keep_alive_sender(websocket))

    try:
        # Wait for messages (though none are expected from the client).
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        pass
    finally:
        keep_alive_task.cancel()
        manager.disconnect(websocket, str(current_user.user_id))


# --- WEBHOOK ENDPOINT ---

@webhook_router.post("/webhook", summary="Receive Google Pub/Sub notifications")
async def gmail_webhook(request: Request, background_tasks: BackgroundTasks):
    """
    Receives real-time push notifications from Google when a new email arrives.
    """
    if not ENABLE_GOOGLE_FEATURES:
        return JSONResponse(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, content={"status": 503, "detail": "Google features are disabled."})
    
    # Log raw request for debugging headers/payload issues
    body_bytes = await request.body()
    # Log headers and body (truncated if too large)
    logger.info(f"[WEBHOOK_RAW] Headers: {dict(request.headers)}")
    logger.info(f"[WEBHOOK_RAW] Body: {body_bytes.decode('utf-8', errors='replace')[:2000]}")

    try:
        # Verify Google Pub/Sub authenticity (OIDC JWT push token).
        verify_pubsub_push_jwt(request.headers.get("authorization"))
    except HTTPException as e:
        logger.error(f"[WEBHOOK_AUTH_FAIL] Verification failed: {e.detail}")
        # Return 204 to stop Google from retrying endlessly on auth failures (e.g. wrong audience config)
        return Response(status_code=status.HTTP_204_NO_CONTENT)
    except Exception as e:
        logger.error(f"[WEBHOOK_AUTH_FAIL] Unexpected verification error: {e}")
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    rate_limit_or_429(
        request,
        key=rate_limit_key_for_request(request, prefix="webhook", user_id=None),
        limit=120,
        window_seconds=60,
    )
    try:
        # Re-parse body from bytes since we already read it
        notification = json.loads(body_bytes)
        msg = (notification or {}).get("message") or {}
        if not isinstance(msg, dict) or not msg.get("data"):
            logger.info("[WEBHOOK] Received empty or invalid message structure.")
            return Response(status_code=status.HTTP_204_NO_CONTENT)
            
        message_id = (msg.get("messageId") or "").strip()
        if message_id and check_and_mark_pubsub_message_seen(message_id, ttl_seconds=600):
            logger.info(f"[WEBHOOK] Skipped duplicate message_id: {message_id}")
            return Response(status_code=status.HTTP_204_NO_CONTENT)
            
        # Process the notification in the background to respond to Google quickly.
        background_tasks.add_task(process_webhook_notification, notification, manager)
        
    except Exception as e:
        logger.error(f"[WEBHOOK_PROCESS_ERROR] Error processing webhook: {e}")
        # Do not leak details to caller; return 204 to avoid retry loops with sensitive error info.
        return Response(status_code=status.HTTP_204_NO_CONTENT)
    
    # Return a 204 No Content response to acknowledge receipt of the notification.
    return Response(status_code=status.HTTP_204_NO_CONTENT)
