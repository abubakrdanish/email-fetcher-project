import base64
import json
import os
import pyodbc
import asyncio
import traceback
import re 
import contextlib
from urllib.parse import urlparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from dateutil.parser import parse as dateutil_parse  # Robust date parser
import logging
import ipaddress

import httpx
from google.oauth2.credentials import Credentials
from google.auth.transport.requests import Request as GoogleAuthRequest
from google_auth_oauthlib.flow import Flow # <-- IMPORT FLOW
from googleapiclient.discovery import build
from googleapiclient.errors import HttpError

from config import CLIENT_SECRETS_FILE, GMAIL_PUB_SUB_TOPIC, ENABLE_GOOGLE_FEATURES, get_mssql_conn_str
from security.crypto import decrypt_refresh_token, encrypt_refresh_token
from security.redis_client import get_redis
from . import ai_parser

logger = logging.getLogger("fetch")

# --- GMAIL MESSAGE DEDUPLICATION ---
GMAIL_MESSAGE_TTL_HOURS = 24  # Track processed messages for 24 hours

def check_and_mark_gmail_message_seen(message_id: str) -> bool:
    """
    Returns True if this Gmail message_id was already processed, else marks as seen and returns False.
    Uses Redis with a TTL to automatically clean up old entries.
    """
    if not message_id:
        return False
    r = get_redis()
    if not r:
        # Best-effort: without Redis, allow processing
        return False
    key = f"gmail_seen:{message_id}"
    try:
        # SETNX with TTL
        ok = r.set(key, "1", nx=True, ex=int(GMAIL_MESSAGE_TTL_HOURS * 3600))
        return not bool(ok)  # Return True if already existed (already processed)
    except Exception:
        return False


def _redact_email(email: str | None) -> str:
    if not email:
        return "<redacted>"
    s = str(email)
    if "@" not in s:
        return "<redacted>"
    name, domain = s.split("@", 1)
    return (name[:2] + "***@" + domain) if name else ("***@" + domain)

# --- Database Connection Configuration ---
CONN_STR = get_mssql_conn_str()

# --- Helper to load Google client config ---
def _load_google_client_config():
    """Loads the Google client secrets from the JSON file."""
    if not ENABLE_GOOGLE_FEATURES:
        # Silently skip loading when features are disabled
        return {}
    try:
        with open(CLIENT_SECRETS_FILE, 'r') as f:
            return json.load(f).get('web', {})
    except (FileNotFoundError, json.JSONDecodeError, KeyError) as e:
        # Reduce noise if the application isn't using Google flows actively
        print(f"CRITICAL: Could not load Google client config from {CLIENT_SECRETS_FILE}. Error: {e}")
        return {}

GOOGLE_CLIENT_CONFIG = _load_google_client_config()

# Dedicated thread pool for Gmail I/O (speeds up blocking googleapiclient calls)
GMAIL_POOL = ThreadPoolExecutor(max_workers=int(os.getenv('GMAIL_THREADS', '16')))

ALLOWED_OUTBOUND_HOSTS = {
    "www.googleapis.com",
    "gmail.googleapis.com",
    "oauth2.googleapis.com",
    "accounts.google.com",
}

def _is_host_private(host: str) -> bool:
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_private or ip.is_loopback or ip.is_reserved
    except ValueError:
        return False

def _validate_outbound_url(url: str) -> None:
    """Basic SSRF guard: https only, no private/loopback, host allowlisted."""
    parsed = urlparse(url)
    if parsed.scheme.lower() != "https":
        raise ValueError("Outbound URL must use https")
    host = parsed.hostname or ""
    if _is_host_private(host):
        raise ValueError("Outbound URL host not allowed")
    if host not in ALLOWED_OUTBOUND_HOSTS and not any(host.endswith("." + h) for h in ALLOWED_OUTBOUND_HOSTS):
        raise ValueError("Outbound host not in allowlist")


# ==============================================================================
# ASYNCHRONOUS DATABASE HELPER
# ==============================================================================
async def run_db_query(sql: str, params: tuple = None, fetch: str = None, is_commit: bool = False):
    """Executes a database query asynchronously to avoid blocking the event loop."""
    def db_operation():
        conn = None
        try:
            conn = pyodbc.connect(CONN_STR, timeout=10)
            cursor = conn.cursor()
            
            cursor.execute(sql, params or ())
            result = None
            if fetch == 'one': result = cursor.fetchone()
            elif fetch == 'all': result = cursor.fetchall()
            elif fetch == 'id': result = cursor.fetchone()[0]
            
            if is_commit: conn.commit()
            return result
        except pyodbc.IntegrityError:
            if conn: conn.rollback()
            return "INTEGRITY_ERROR"
        except Exception as e:
            if conn: conn.rollback()
            return None
        finally:
            if conn: conn.close()
            
    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(None, db_operation)


# ==============================================================================
# APP LOCK CONTEXT MANAGER (FIX FOR SESSION-BOUND LOCKS)
# ==============================================================================
@contextlib.asynccontextmanager
async def db_app_lock(child_id: int):
    """Acquire an application lock tied to a single SQL session and release it on exit."""
    lock_name = f"process_email_lock_{child_id}"

    def open_conn_and_lock():
        conn = pyodbc.connect(CONN_STR, timeout=10, autocommit=True)
        cur = conn.cursor()
        cur.execute(
            "DECLARE @result INT; "
            "EXEC @result = sp_getapplock @Resource=?, @LockMode='Exclusive', @LockOwner='Session', @LockTimeout=0; "
            "SELECT @result;",
            (lock_name,)
        )
        row = cur.fetchone()
        if row is None or row[0] < 0:
            try:
                cur.close()
            finally:
                conn.close()
            return None, None
        return conn, cur

    loop = asyncio.get_running_loop()
    conn, cur = await loop.run_in_executor(None, open_conn_and_lock)

    if not conn:
        print(f"[LOCK] Failed to acquire application lock for child_id {child_id}. Already processing.")
        yield False
        return

    print(f"[LOCK] Successfully acquired application lock for child_id {child_id}.")
    try:
        yield True
    finally:
        def release_and_close():
            try:
                cur.execute("EXEC sp_releaseapplock @Resource=?, @LockOwner='Session';", (lock_name,))
            except Exception as e:
                print(f"CRITICAL while releasing applock for child_id {child_id}: {e}")
            try:
                cur.close()
            finally:
                conn.close()
        await loop.run_in_executor(None, release_and_close)
        print(f"[LOCK] Released application lock for child_id {child_id}.")


# ==============================================================================
# DATA CLEANING & NORMALIZATION HELPERS
# ==============================================================================
def _normalize_status(status_text: str | None) -> str:
    """Normalizes various status strings into standard statuses."""
    if not status_text:
        return "IN_PROGRESS"
    s_lower = status_text.lower().replace("_", " ")

    if 'delivered' in s_lower:
        return "DELIVERED"
    if 'out for delivery' in s_lower:
        return "OUT_FOR_DELIVERY"
    if 'in transit' in s_lower or 'on its way' in s_lower or 'on the way' in s_lower:
        return "IN_TRANSIT"
    if 'shipped' in s_lower:
        return "SHIPPED"
    if 'confirmed' in s_lower:
        return "CONFIRMED"
    if 'delayed' in s_lower:
        return "DELAYED"
    if 'label printed' in s_lower:
        return "LABEL_PRINTED"
    if 'label purchased' in s_lower:
        return "LABEL_PURCHASED"
    if 'ready for pickup' in s_lower:
        return "READY_FOR_PICKUP"
    if 'failure' in s_lower:
        return "FAILURE"
    if 'cancelled' in s_lower or 'canceled' in s_lower:
        return "CANCELLED"
    return "IN_PROGRESS"


def _parse_and_format_email_date(date_string: str) -> str:
    """Parses various email date formats into a standard SQL-compatible string."""
    if not date_string:
        return datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')
    try:
        dt_object = dateutil_parse(date_string)
        return dt_object.strftime('%Y-%m-%d %H:%M:%S')
    except Exception as e:
        print(f"[DATE_PARSE_ERROR] Could not parse date string '{date_string}'. Error: {e}. Falling back to now.")
        return datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')



def _clean_and_get_numeric_price(price_string: str) -> str | None:
    """Strips currency symbols and commas to get a clean numeric price string."""
    if not price_string:
        return None
    cleaned_string = re.sub(r'[^\d.,]', '', str(price_string))
    cleaned_string = cleaned_string.replace(',', '')
    if cleaned_string and re.match(r'^\d*\.?\d*$', cleaned_string):
        return cleaned_string
    return None


def _sanity_check_and_correct_prices(parsed_data: dict) -> dict:
    """Sanity-checks and corrects product price against total if needed."""
    if not parsed_data:
        return parsed_data
    try:
        product_details = parsed_data.get("product_details", [])
        total_price_str = _clean_and_get_numeric_price(parsed_data.get("total_price"))
        shipping_str = _clean_and_get_numeric_price(parsed_data.get("shipping_fee", "0"))
        tax_str = _clean_and_get_numeric_price(parsed_data.get("order_tax", "0"))

        if not all([product_details, total_price_str]):
            return parsed_data

        total_price = float(total_price_str)
        shipping = float(shipping_str or 0)
        tax = float(tax_str or 0)

        items_total = 0
        for item in product_details:
            price_str = _clean_and_get_numeric_price(item.get("product_price"))
            quantity = int(item.get("product_quantity", 1))
            if price_str:
                items_total += float(price_str) * quantity

        if len(product_details) == 1:
            item_price = items_total
            expected_item_total = total_price - shipping - tax
            if item_price > 0 and expected_item_total > 1 and (item_price / expected_item_total) < 0.05:
                logger.info(f"[PRICE_CORRECTION] Correcting likely wrong item price. Was: {item_price}, Corrected to: {expected_item_total}")
                parsed_data["product_details"][0]["product_price"] = str(expected_item_total)
    except (ValueError, TypeError, ZeroDivisionError) as e:
        logger.error(f"[PRICE_CORRECTION_ERROR] Could not perform price sanity check: {e}")
    return parsed_data


def _format_address_value(addr):
    """Return a clean, human-readable address string from dict/list/str or None."""
    if not addr:
        return None
    try:
        if isinstance(addr, str):
            s = addr.strip()
            return s or None
        if isinstance(addr, dict):
            parts = [str(v).strip() for v in addr.values() if v]
            return ', '.join([p for p in parts if p]) or None
        if isinstance(addr, (list, tuple)):
            parts = [str(v).strip() for v in addr if v]
            return ', '.join([p for p in parts if p]) or None
    except Exception:
        return None
    return None

def _extract_clean_domain(url_string):
    """
    Extracts 'outfitters.com.pk' from 'https://outfitters.com.pk/account/orders/...'
    Returns None if URL is invalid.
    """
    if not url_string:
        return None
    
    # Ensure it starts with http/https for urlparse to work correctly
    if not url_string.startswith(('http://', 'https://')):
        url_string = 'https://' + url_string
        
    try:
        parsed = urlparse(url_string)
        domain = parsed.netloc
        
        # Remove 'www.' to ensure consistent matching
        if domain.startswith('www.'):
            domain = domain[4:]
            
        return domain.lower().strip('/')
    except Exception:
        return None

async def check_if_order_exists_internally(user_id: int, order_id_str: str, email_url: str):
    """
    Checks if an order already exists in the Cercle internal Orders table.
    Matches:
      1. Same User ID (app_user_id)
      2. Same Order Number (order_title)
      3. Same Shop Domain (via Shops table)
    """
    email_domain = _extract_clean_domain(email_url)
    if not email_domain:
        logger.debug(f"[DUPLICATE_CHECK] Could not extract domain from URL: {email_url}")
        return False # If we can't identify the domain, we can't confirm it's internal.

    # Create multiple variations of the order ID to match against
    # The order_id_str might already be cleaned (e.g., "1002")
    # But the DB might store it as "1002", "#1002", "ORDER #1002", etc.
    clean_order_id = re.sub(r'[#]', '', order_id_str).strip()
    
    # Generate all possible variations
    order_variations = [
        order_id_str,           # Original (might be "1002" if already cleaned)
        clean_order_id,         # Just the number "1002"
        f"#{clean_order_id}",   # "#1002"
        f"ORDER #{clean_order_id}",  # "ORDER #1002"
        f"Order #{clean_order_id}",  # "Order #1002"
    ]
    
    # Remove duplicates while preserving order
    order_variations = list(dict.fromkeys(order_variations))
    
    logger.debug(f"[DUPLICATE_CHECK] Checking user_id={user_id}, order_variations={order_variations}, domain={email_domain}")

    # Build dynamic SQL with multiple OR conditions for order_title
    order_conditions = " OR ".join([f"o.order_title = ?" for _ in order_variations])
    
    sql = f"""
    SELECT TOP 1 o.order_title, s.shop_domain, s.shop_other_domains
    FROM Orders o
    INNER JOIN Shops s ON o.order_shop_id = s.shop_id
    WHERE o.order_user_id = ? 
      AND ({order_conditions})
      AND (
          s.shop_domain LIKE '%' + ? + '%' 
          OR s.shop_other_domains LIKE '%' + ? + '%'
      )
    """
    
    # Build params: user_id, all order variations, domain twice
    params = tuple([user_id] + order_variations + [email_domain, email_domain])
    
    row = await run_db_query(sql, params, fetch='one')
    
    if row:
        logger.info(f"[DUPLICATE_CHECK] MATCH FOUND! DB order_title='{row[0]}', shop_domain='{row[1]}', shop_other_domains='{row[2]}'")
        return True
    else:
        logger.debug(f"[DUPLICATE_CHECK] No match found in Orders table")
        return False

# ==============================================================================
# ORDER DATABASE INTERACTIONS
# ==============================================================================
async def db_upsert_order(app_user_id: str, child_link_id: int, gmail_message_id: str, order_data: dict) -> dict | None:
    """Upserts an order into the User_Connected_Emails table."""
    order_id = order_data.get('order_id')
    original_order_id = order_id  # Keep the original for logging
    if order_id and isinstance(order_id, str):
        order_id = re.sub(r'^(Order\s*#|Order\s*ID:?|#)\s*', '', order_id, flags=re.IGNORECASE).strip()

    # --- NEW CODE START ---
    # Check for internal duplicate before proceeding
    check_url = order_data.get('view_order_url') or order_data.get('store_logo_url')
    
    logger.debug(f"[DUPLICATE_CHECK] Starting check for order_id='{original_order_id}' (cleaned: '{order_id}'), user={app_user_id}")
    
    if check_url:
        try:
            uid_int = int(app_user_id)
            is_duplicate = await check_if_order_exists_internally(uid_int, order_id, check_url)
            
            if is_duplicate:
                logger.info(f"[DUPLICATE] ✓ Skipping Order #{order_id} (Internal Cercle Order).")
                return None 
            else:
                logger.debug(f"[DUPLICATE] ✗ Order #{order_id} is NOT a duplicate, proceeding with upsert.")
        except Exception as e:
            logger.error(f"[DUPLICATE_CHECK_ERROR] Failed to check internal duplication: {e}")
            logger.error(traceback.format_exc())
    else:
        logger.debug(f"[DUPLICATE_CHECK] No URL available to check domain, skipping duplicate check")
    # --- NEW CODE END ---

    store_name = order_data.get('store_name')
    if not all([child_link_id, order_id, store_name]):
        return None

    order_date = order_data.get('order_date', datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S'))
    cleaned_total_amount = _clean_and_get_numeric_price(order_data.get('total_price')) 
    delivery_status = _normalize_status(order_data.get('status'))
    tracking_number = order_data.get('tracking_id') 
    tracking_url = order_data.get('tracking_url')
    view_order_url = order_data.get('view_order_url')

    shipping_address_raw = order_data.get('shipping_address')
    shipping_address_str = None
    if isinstance(shipping_address_raw, dict):
        shipping_address_str = ', '.join(filter(None, (str(v) for v in shipping_address_raw.values())))
    elif isinstance(shipping_address_raw, str):
        shipping_address_str = shipping_address_raw

    emails_json_str = json.dumps(order_data)
    
    find_sql = "SELECT id FROM User_Connected_Emails WHERE child_social_link_id = ? AND order_id = ? AND store_name = ?;"
    existing_order_row = await run_db_query(find_sql, (child_link_id, order_id, store_name), fetch='one')

    order_table_id = None

    if existing_order_row:
        order_table_id = existing_order_row.id
        update_sql = (
            "UPDATE User_Connected_Emails SET order_date = ?, order_total_amount = ?, order_delivery_status = ?, "
            "tracking_number = ?, tracking_url = ?, view_order_url = ?, shipping_address = ?, emails_json = ?, "
            "gmail_message_id = ?, updated_at = GETUTCDATE() WHERE id = ?;"
        )
        await run_db_query(update_sql, (
            order_date, cleaned_total_amount, delivery_status, 
            tracking_number, tracking_url, view_order_url, 
            shipping_address_str, emails_json_str, gmail_message_id, order_table_id
        ), is_commit=True)
    else:
        insert_sql = (
            "INSERT INTO User_Connected_Emails (child_social_link_id, order_id, store_name, order_date, order_total_amount, "
            "order_delivery_status, tracking_number, tracking_url, view_order_url, shipping_address, emails_json, gmail_message_id) "
            "OUTPUT INSERTED.id VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);"
        )
        result = await run_db_query(insert_sql, (
            child_link_id, order_id, store_name, order_date, cleaned_total_amount, 
            delivery_status, tracking_number, tracking_url, 
            view_order_url, shipping_address_str, emails_json_str, gmail_message_id
        ), fetch='id', is_commit=True)
        
        if result == "INTEGRITY_ERROR":
            existing_order_row = await run_db_query(find_sql, (child_link_id, order_id, store_name), fetch='one')
            if existing_order_row:
                order_table_id = existing_order_row.id
        else:
            order_table_id = result

    if order_table_id:
        select_sql = "SELECT * FROM User_Connected_Emails WHERE id = ?"
        final_row = await run_db_query(select_sql, (order_table_id,), fetch='one')
        return final_row if final_row else None
        
    return None

async def get_all_orders_for_user(app_user_id: int) -> list:
    """Fetches all orders for a user and formats them for the API response."""
    db_rows = await db_get_orders_by_user(app_user_id)
    return [format_order_list_item(row, app_user_id) for row in db_rows]


async def db_get_orders_by_user(app_user_id: int) -> list:
    """Fetches a lightweight list of the last 30 days of orders for a user."""
    sql = (
        """
        SELECT 
            o.id, o.order_id, o.store_name, o.order_date, o.order_total_amount, 
            o.order_delivery_status, o.emails_json 
        FROM User_Connected_Emails o 
        JOIN Social_Links_Connect slc ON o.child_social_link_id = slc.link_connect_child_social_link_id 
        WHERE slc.link_connect_user_id = ? 
          AND o.order_id IS NOT NULL 
          AND o.order_date >= DATEADD(day, -30, GETUTCDATE()) 
        ORDER BY o.order_date DESC;
        """
    )
    rows = await run_db_query(sql, (app_user_id,), fetch='all')
    return rows or []

async def db_get_order_details(table_id: int, app_user_id: int):
    """Fetches the full details for a single order, ensuring the user has access to it."""
    sql = (
        """
        SELECT o.*
        FROM User_Connected_Emails o
        JOIN Social_Links_Connect slc ON o.child_social_link_id = slc.link_connect_child_social_link_id
        WHERE o.id = ? AND slc.link_connect_user_id = ?;
        """
    )
    return await run_db_query(sql, (table_id, app_user_id), fetch='one')


async def db_delete_old_orders():
    """Cleans up order data older than 30 days."""
    thirty_days_ago = datetime.utcnow() - timedelta(days=30)
    nullify_sql = (
        "UPDATE User_Connected_Emails SET order_id = NULL, store_name = NULL, order_total_amount = NULL, "
        "order_delivery_status = NULL, tracking_number = NULL, tracking_url = NULL, view_order_url = NULL, "
        "shipping_address = NULL, emails_json = NULL, gmail_message_id = NULL WHERE order_date < ?;"
    )
    await run_db_query(nullify_sql, (thirty_days_ago,), is_commit=True)
    logger.info("[DB_CLEANUP] Cleaned up order data older than 30 days.")

# ==============================================================================
# FRONTEND DATA FORMATTING
# ==============================================================================
def format_order_list_item(db_order_row, app_user_id: int) -> dict:
    """Formats a database row into a lightweight dictionary for the main order list."""
    def format_date_iso(raw_date):
        """Parses various date formats and returns an ISO 8601 string."""
        if not raw_date: return None
        try:
            if isinstance(raw_date, datetime):
                dt_object = raw_date
            else:
                dt_object = dateutil_parse(str(raw_date))
            # Make the datetime object aware of UTC timezone
            if dt_object.tzinfo is None:
                dt_object = dt_object.replace(tzinfo=timezone.utc)
            else:
                dt_object = dt_object.astimezone(timezone.utc)
            # Format to 'YYYY-MM-DDTHH:MM:SS.sssZ'
            return dt_object.isoformat(timespec='milliseconds').replace('+00:00', 'Z')
        except Exception as e:
            logger.error(f"[DATE_FORMAT_ERROR] Could not format date '{raw_date}'. Type: {type(raw_date)}. Error: {e}")
            return None

    order_date_str = format_date_iso(db_order_row.order_date)
    total_amount = float(_clean_and_get_numeric_price(str(db_order_row.order_total_amount)) or 0.0)
    tracking_status = _normalize_status(db_order_row.order_delivery_status)

    item_count = 0
    shop_logo_url = ''
    order_cancelled_by = None
    if db_order_row.emails_json:
        try:
            email_data = json.loads(db_order_row.emails_json)
            shop_logo_url = email_data.get('store_logo_url', '')
            product_details = email_data.get('product_details', [])
            item_count = len(product_details)
            order_cancelled_by = email_data.get('order_cancelled_by')
        except (json.JSONDecodeError, TypeError):
            logger.warning(f"Could not parse emails_json for list item id {db_order_row.id}")

    return {
        "table_id": db_order_row.id,
        "order_id_display": f"#{db_order_row.order_id}",
        "shop_name": db_order_row.store_name,
        "order_date": order_date_str,
        "total_amount": total_amount,
        "currency": "PKR",
        "status": tracking_status,
        "item_count": item_count,
        "image_url": shop_logo_url,
        "order_cancelled_by": order_cancelled_by,
    }

def format_order_details(db_order_row, app_user_id: int) -> dict:
    """Formats a full database row into a detailed dictionary for the modal view."""
    email_data = {}
    if db_order_row.emails_json:
        try:
            email_data = json.loads(db_order_row.emails_json)
        except (json.JSONDecodeError, TypeError):
            logger.warning(f"Could not parse emails_json for detail view of order id {db_order_row.id}")

    def format_date_iso(raw_date):
        """Parses various date formats and returns an ISO 8601 string."""
        if not raw_date: return None
        try:
            if isinstance(raw_date, datetime):
                dt_object = raw_date
            else:
                dt_object = dateutil_parse(str(raw_date))
            # Make the datetime object aware of UTC timezone
            if dt_object.tzinfo is None:
                dt_object = dt_object.replace(tzinfo=timezone.utc)
            else:
                dt_object = dt_object.astimezone(timezone.utc)
            # Format to 'YYYY-MM-DDTHH:MM:SS.sssZ'
            return dt_object.isoformat(timespec='milliseconds').replace('+00:00', 'Z')
        except Exception as e:
            logger.error(f"[DATE_FORMAT_ERROR] Could not format date '{raw_date}'. Type: {type(raw_date)}. Error: {e}")
            return None

    order_date_str = format_date_iso(db_order_row.order_date)
    total_amount = float(_clean_and_get_numeric_price(str(db_order_row.order_total_amount)) or 0.0)
    tracking_status = _normalize_status(db_order_row.order_delivery_status)

    products_from_email = email_data.get('product_details', [])
    order_items_formatted = []
    for item in products_from_email:
        item_price = float(_clean_and_get_numeric_price(item.get('product_price')) or 0)
        quantity = item.get('product_quantity', 1)
        order_items_formatted.append({
            "product_name": item.get('product_name', 'N/A'),
            "product_image_url": item.get('product_image_url', ''),
            "quantity": quantity,
            "price": item_price
        })

    return {
        "table_id": db_order_row.id,
        "order_id_display": f"#{db_order_row.order_id}",
        "shop_name": email_data.get('store_name'),
        "shop_logo_url": email_data.get('store_logo_url'),
        "shop_email": email_data.get('shop_email'),
        "customer_email": email_data.get('customer_email'),
        "order_date": order_date_str,
        "status": tracking_status,
        "tracking_number": db_order_row.tracking_number,
        "tracking_url": db_order_row.tracking_url,
        "view_order_url": db_order_row.view_order_url,
        "total_amount": total_amount,
        "shipping_fee": float(_clean_and_get_numeric_price(email_data.get('shipping_fee')) or 0.0),
        "order_tax": float(_clean_and_get_numeric_price(email_data.get('order_tax')) or 0.0),
        "order_discount": float(_clean_and_get_numeric_price(email_data.get('order_discount')) or 0.0),
        "billing_address": _format_address_value(email_data.get('billing_address')),
        "shipping_address": _format_address_value(email_data.get('shipping_address')) or db_order_row.shipping_address,
        "currency": "PKR",
        "products": order_items_formatted,
        "order_cancelled_by": email_data.get('order_cancelled_by'),
    }


# ==============================================================================
# GMAIL & ACCOUNT MANAGEMENT LOGIC
# ==============================================================================
async def db_get_connection_by_email(email: str):
    sql = "SELECT child_id, child_social_email, child_social_refresh_token, child_social_last_history_id FROM Child_Social_Links WHERE child_social_email = ?;"
    row = await run_db_query(sql, (email,), fetch='one')
    if row:
        raw_token = row.child_social_refresh_token
        try:
            token = decrypt_refresh_token(raw_token)
        except Exception:
            token = None
        try:
            if token and not str(raw_token).startswith("v1:") and os.getenv("AUTO_ENCRYPT_LEGACY_TOKENS", "false").lower() in ("1", "true", "yes"):
                await db_update_connection_token(int(row.child_id), token)
        except Exception:
            pass
        return {"child_id": row.child_id, "email": row.child_social_email, "token": token, "history_id": row.child_social_last_history_id}
    return None

async def db_get_users_by_email(email: str) -> list:
    sql = "SELECT DISTINCT slc.link_connect_user_id FROM Social_Links_Connect slc JOIN Child_Social_Links c ON slc.link_connect_child_social_link_id = c.child_id WHERE c.child_social_email = ?;"
    rows = await run_db_query(sql, (email,), fetch='all')
    return [row.link_connect_user_id for row in rows] if rows else []

async def db_update_history_id(child_id: int, history_id: str):
    sql = "UPDATE Child_Social_Links SET child_social_last_history_id = ? WHERE child_id = ?;"
    await run_db_query(sql, (history_id, child_id), is_commit=True)
    return True

async def db_get_connection_by_user_and_email(user_id: int, email: str):
    sql = "SELECT c.child_id, c.child_social_email, c.child_social_refresh_token FROM Child_Social_Links c JOIN Social_Links_Connect slc ON c.child_id = slc.link_connect_child_social_link_id WHERE slc.link_connect_user_id = ? AND c.child_social_email = ?;"
    row = await run_db_query(sql, (user_id, email), fetch='one')
    if row:
        raw_token = row[2]
        try:
            token = decrypt_refresh_token(raw_token)
        except Exception:
            token = None
        try:
            if token and not str(raw_token).startswith("v1:") and os.getenv("AUTO_ENCRYPT_LEGACY_TOKENS", "false").lower() in ("1", "true", "yes"):
                await db_update_connection_token(int(row[0]), token)
        except Exception:
            pass
        return {"child_id": row[0], "email": row[1], "token": token}
    return None

async def db_update_connection_token(child_id: int, refresh_token: str):
    enc = refresh_token if str(refresh_token).startswith("v1:") else encrypt_refresh_token(refresh_token)
    sql = "UPDATE Child_Social_Links SET child_social_refresh_token = ? WHERE child_id = ?;"
    await run_db_query(sql, (enc, child_id), is_commit=True)
    return True

async def db_add_new_connection(social_id: str, email: str, refresh_token: str) -> tuple[int | None, str | None]:
    enc = refresh_token if str(refresh_token).startswith("v1:") else encrypt_refresh_token(refresh_token)
    sql = """
    INSERT INTO Child_Social_Links 
    (child_social_id, child_social_email, child_social_refresh_token, child_social_type)
    OUTPUT INSERTED.child_id 
    VALUES (?, ?, ?, 'google');
    """
    new_child_id = await run_db_query(sql, (social_id, email, enc), fetch='id', is_commit=True)
    if new_child_id:
        return new_child_id, None
    return None, "Database operation failed."


async def db_link_connection_to_user(app_user_id: int, child_id: int):
    sql = "IF NOT EXISTS (SELECT 1 FROM Social_Links_Connect WHERE link_connect_user_id = ? AND link_connect_child_social_link_id = ?) BEGIN INSERT INTO Social_Links_Connect (link_connect_user_id, link_connect_child_social_link_id) VALUES (?, ?); END"
    await run_db_query(sql, (app_user_id, child_id, app_user_id, child_id), is_commit=True)
    return True

async def db_get_user_connections_public(app_user_id: int) -> list:
    sql = "SELECT slc.link_connect_id, c.child_id, c.child_social_email FROM Child_Social_Links c JOIN Social_Links_Connect slc ON c.child_id = slc.link_connect_child_social_link_id WHERE slc.link_connect_user_id = ?;"
    rows = await run_db_query(sql, (app_user_id,), fetch='all')
    connections = []
    if rows:
        for row in rows:
            connections.append({"link_connect_id": row.link_connect_id, "child_id": row.child_id, "child_social_email": row.child_social_email})
    return connections


async def db_get_user_connections_internal(app_user_id: int) -> list:
    """
    Internal-only connection loader (includes decrypted refresh token).
    Never return this result to clients.
    """
    sql = (
        "SELECT slc.link_connect_id, c.child_id, c.child_social_email, c.child_social_refresh_token, c.child_social_last_history_id "
        "FROM Child_Social_Links c "
        "JOIN Social_Links_Connect slc ON c.child_id = slc.link_connect_child_social_link_id "
        "WHERE slc.link_connect_user_id = ?;"
    )
    rows = await run_db_query(sql, (app_user_id,), fetch='all')
    out = []
    if rows:
        for row in rows:
            raw_token = row.child_social_refresh_token
            try:
                token = decrypt_refresh_token(raw_token)
            except Exception:
                token = None
            try:
                if token and not str(raw_token).startswith("v1:") and os.getenv("AUTO_ENCRYPT_LEGACY_TOKENS", "false").lower() in ("1", "true", "yes"):
                    await db_update_connection_token(int(row.child_id), token)
            except Exception:
                pass
            out.append(
                {
                    "link_connect_id": row.link_connect_id,
                    "child_id": row.child_id,
                    "child_social_email": row.child_social_email,
                    "token": token,
                    "history_id": row.child_social_last_history_id,
                }
            )
    return out

async def db_get_all_google_connections() -> list:
    """
    Fetches all Google connections for watch renewal.
    """
    sql = (
        "SELECT c.child_id, c.child_social_email, c.child_social_refresh_token, c.child_social_last_history_id, slc.link_connect_user_id "
        "FROM Child_Social_Links c "
        "JOIN Social_Links_Connect slc ON c.child_id = slc.link_connect_child_social_link_id "
        "WHERE c.child_social_type = 'google';"
    )
    rows = await run_db_query(sql, fetch='all')
    out = []
    if rows:
        for row in rows:
            raw_token = row.child_social_refresh_token
            try:
                token = decrypt_refresh_token(raw_token)
            except Exception:
                token = None
            out.append({
                "child_id": row.child_id,
                "child_social_email": row.child_social_email,
                "token": token,
                "history_id": row.child_social_last_history_id,
                "app_user_id": row.link_connect_user_id
            })
    return out

async def db_get_refresh_token_by_link_id_for_user(app_user_id: int, link_connect_id: int) -> str | None:
    sql = (
        "SELECT c.child_social_refresh_token "
        "FROM Child_Social_Links c "
        "JOIN Social_Links_Connect slc ON c.child_id = slc.link_connect_child_social_link_id "
        "WHERE slc.link_connect_id = ? AND slc.link_connect_user_id = ?;"
    )
    row = await run_db_query(sql, (link_connect_id, app_user_id), fetch='one')
    if not row:
        return None
    try:
        return decrypt_refresh_token(row[0])
    except Exception:
        return None

async def db_remove_connection_for_user(app_user_id: int, link_connect_id: int) -> bool:
    """Removes a user's connection to an email account."""
    find_child_id_sql = "SELECT link_connect_child_social_link_id FROM Social_Links_Connect WHERE link_connect_id = ? AND link_connect_user_id = ?;"
    row = await run_db_query(find_child_id_sql, (link_connect_id, app_user_id), fetch='one')
    if not row:
        return False
    
    child_id = row.link_connect_child_social_link_id

    delete_link_sql = "DELETE FROM Social_Links_Connect WHERE link_connect_id = ?;"
    await run_db_query(delete_link_sql, (link_connect_id,), is_commit=True)

    check_other_users_sql = "SELECT COUNT(*) FROM Social_Links_Connect WHERE link_connect_child_social_link_id = ?;"
    count_row = await run_db_query(check_other_users_sql, (child_id,), fetch='one')
    
    if count_row and count_row[0] == 0:
        await db_remove_child_account_and_links(child_id)

    return True

async def db_remove_child_account_and_links(child_id: int):
    """Removes a child account and all its associated data."""
    if not child_id:
        return

    logger.info(f"[DB_CLEANUP] Token for child_id {child_id} is invalid. Removing all associated data.")

    delete_orders_sql = "DELETE FROM User_Connected_Emails WHERE child_social_link_id = ?;"
    await run_db_query(delete_orders_sql, (child_id,), is_commit=True)

    delete_links_sql = "DELETE FROM Social_Links_Connect WHERE link_connect_child_social_link_id = ?;"
    await run_db_query(delete_links_sql, (child_id,), is_commit=True)

    delete_child_sql = "DELETE FROM Child_Social_Links WHERE child_id = ?;"
    await run_db_query(delete_child_sql, (child_id,), is_commit=True)


async def revoke_google_access(refresh_token: str):
    """Revokes Google API access for a given refresh token."""
    if not refresh_token: return {"success": False, "message": "No refresh token provided."}
    revoke_url = "https://oauth2.googleapis.com/revoke"
    params = {'token': refresh_token}
    try:
        _validate_outbound_url(revoke_url)
        async with httpx.AsyncClient() as client:
            response = await client.post(revoke_url, params=params, headers={'Content-Type': 'application/x-www-form-urlencoded'})
            if response.status_code == 200: return {"success": True, "message": "Token revoked successfully."}
            else:
                error_details = response.json()
                return {"success": False, "message": "Failed to revoke token.", "details": error_details}
    except httpx.RequestError as e:
        return {"success": False, "message": f"Network error during token revocation: {e}"}

def _extract_html_from_payload(payload: dict) -> str:
    """Recursively traverse the Gmail message payload to find the first HTML part."""
    if not payload:
        return ""
    mime = payload.get("mimeType", "")
    body = payload.get("body", {})
    data = body.get("data")
    if mime == "text/html" and data:
        try:
            return base64.urlsafe_b64decode(data).decode("utf-8", "ignore")
        except Exception:
            return ""
    for part in payload.get("parts", []) or []:
        html = _extract_html_from_payload(part)
        if html:
            return html
    return ""

async def _process_one_email(message_id: str, creds: Credentials, app_user_id: int, child_link_id: int, customer_email: str, force_reprocess: bool = False) -> dict | None:
    """Fetches, filters, and processes a single email by its ID, with retries for 404 errors."""
    # DEDUPLICATION: Skip if this message was already processed (unless forced)
    if not force_reprocess and check_and_mark_gmail_message_seen(message_id):
        logger.debug(f"[DEDUP] Skipping already processed message {message_id}")
        return None
    
    get_url = f"https://www.googleapis.com/gmail/v1/users/me/messages/{message_id}?format=full"
    headers = {"Authorization": f"Bearer {creds.token}"}
    full_message = None
    
    max_retries = 3
    retry_delay = 2  # seconds

    for attempt in range(max_retries):
        try:
            _validate_outbound_url(get_url)
            async with httpx.AsyncClient(timeout=30.0) as client:
                response = await client.get(get_url, headers=headers)
                response.raise_for_status()
                full_message = response.json()
                break  # Success, exit the retry loop
        except httpx.HTTPStatusError as e:
            if e.response.status_code == 404 and attempt < max_retries - 1:
                logger.warning(f"Message {message_id} not found (404), attempt {attempt + 1}/{max_retries}. Retrying in {retry_delay}s...")
                await asyncio.sleep(retry_delay)
                continue
            else:
                logger.error(f"Error fetching message {message_id} after {attempt + 1} attempts: {e}")
                return None
        except Exception as e:
            logger.error(f"An unexpected error occurred while fetching message {message_id}: {e}")
            return None
            
    if not full_message:
        return None

    try:
        payload = full_message.get('payload', {})
        msg_headers = {h['name'].lower(): h['value'] for h in payload.get('headers', [])}
        subject = msg_headers.get('subject', '').lower()
        from_header = msg_headers.get('from', '').lower()
        
        # Broadened subject and sender gating to include carrier emails
        subject_keywords = [
            "order", "receipt", "invoice", "shipped", "delivered", "tracking",
            "cancelled", "canceled", "refund", "confirmation",
            "waybill", "parcel", "package", "on demand delivery", "on its way",
            "on the way", "purchase", "item"
        ]
        subject_ok = any(kw in subject for kw in subject_keywords)
        
        carrier_keywords = [
            "dhl", "ups.com", "fedex", "usps", "royalmail", "auspost", "australia post",
            "canadapost", "hermes", "evri", "yodel", "dpd", "tnt", "leopard", "tcs", "blueex", "callcourier"
        ]
        carrier_ok = any(k in from_header for k in carrier_keywords)
        
        irrelevant_keywords = ["subscription", "renew", "statement", "job alert", "flight", "hotel", "apply", "application", "hiring", "job"]
        irrelevant = any(kw in subject for kw in irrelevant_keywords)
        
        if irrelevant:
             logger.info(f"[FILTER] ID {message_id}: Subject '{subject}' contained irrelevant keyword. Skipped.")
             return None
             
        if not (subject_ok or carrier_ok):
             logger.info(f"[FILTER] ID {message_id}: Subject '{subject}' from '{from_header}' did not match any order/carrier keywords. Skipped.")
             return None
        
        html_body = _extract_html_from_payload(payload)
        if not html_body: 
            return None
        
        ai_parsed_data = await ai_parser.parse_email_with_ai(html_body)
        if not ai_parsed_data:
            logger.info(f"[FILTER] ID {message_id}: AI parser returned nothing.")
            return None

        # Fallbacks for carrier emails: ensure order_id and store_name
        if not ai_parsed_data.get('order_id'):
            oi = ai_parsed_data.get('tracking_id')
            if not oi:
                m = re.search(r'(waybill|tracking(?:\s*number)?|consignment)\s*[:#]?\s*([A-Z0-9-]{6,})', html_body, flags=re.I)
                if m:
                    oi = m.group(2)
            if oi:
                ai_parsed_data['order_id'] = oi
        if not ai_parsed_data.get('store_name'):
            if "dhl" in from_header:
                ai_parsed_data['store_name'] = "DHL Express"
            elif "ups" in from_header:
                ai_parsed_data['store_name'] = "UPS"
            elif "fedex" in from_header:
                ai_parsed_data['store_name'] = "FedEx"
            elif "usps" in from_header:
                ai_parsed_data['store_name'] = "USPS"
        
        if not ai_parsed_data.get('order_id') or not ai_parsed_data.get('store_name'):
            return None

        ai_parsed_data['customer_email'] = customer_email
        
        ai_parsed_data = _sanity_check_and_correct_prices(ai_parsed_data)

        # UPDATED: Prioritize the email's received date from the header.
        header_date = msg_headers.get('date')
        ai_date = ai_parsed_data.get('order_date') # Keep AI date as a fallback.
        final_date_str = header_date if header_date else ai_date
        ai_parsed_data['order_date'] = _parse_and_format_email_date(final_date_str)
        
        db_order_row = await db_upsert_order(app_user_id, child_link_id, message_id, ai_parsed_data)
        if db_order_row:
            return format_order_list_item(db_order_row, app_user_id)
            
    except Exception as e:
        logger.error(f"Error during post-processing of message {message_id}: {e}")
        logger.error(traceback.format_exc())
        
    return None

# ==============================================================================
# CENTRAL SYNC LOGIC
# ==============================================================================

async def _sync_account_realtime(connection: dict, manager):
    child_id, email_address, last_history_id = connection['child_id'], connection['email'], connection['history_id']
    app_user_ids = await db_get_users_by_email(email_address)
    if not app_user_ids:
        return

    try:
        if not connection.get("token"):
            return
        
        logger.info(f"[_sync_account_realtime] Starting sync for {_redact_email(email_address)}")

        creds = Credentials(token=None, refresh_token=connection['token'], token_uri=GOOGLE_CLIENT_CONFIG['token_uri'], client_id=GOOGLE_CLIENT_CONFIG['client_id'], client_secret=GOOGLE_CLIENT_CONFIG['client_secret'])
        await asyncio.to_thread(creds.refresh, GoogleAuthRequest())
        service = await asyncio.to_thread(build, 'gmail', 'v1', credentials=creds)

        all_changes, newest_history_id = [], last_history_id
        request = service.users().history().list(userId='me', startHistoryId=str(last_history_id))
        while request:
            response = await asyncio.get_running_loop().run_in_executor(GMAIL_POOL, lambda: request.execute())
            all_changes.extend(response.get('history', []))
            if 'historyId' in response:
                newest_history_id = max(int(newest_history_id or 0), int(response['historyId']))
            request = service.users().history().list_next(previous_request=request, previous_response=response)
        
        message_ids_to_process = list(set(
            msg['message']['id']
            for change in all_changes if 'messagesAdded' in change
            for msg in change['messagesAdded'] if 'message' in msg and 'id' in msg['message']
        ))
        
        # Always fetch the authoritative current historyId from the profile to ensure we don't fall behind
        # even if no messages were processed.
        profile = await asyncio.get_running_loop().run_in_executor(GMAIL_POOL, lambda: service.users().getProfile(userId='me').execute())
        current_server_history_id = profile.get('historyId')
        
        if current_server_history_id:
             newest_history_id = max(int(newest_history_id or 0), int(current_server_history_id))
        
        if message_ids_to_process:
            for user_id in app_user_ids:
                await _bounded_process_messages(message_ids_to_process, creds, user_id, child_id, manager, email_address, force_reprocess=False)
        
        if newest_history_id and last_history_id and int(newest_history_id) > int(last_history_id or 0):
            await db_update_history_id(child_id, str(newest_history_id))
            logger.info(f"[_sync_account_realtime] Updated history_id for {_redact_email(email_address)} to {newest_history_id}")

    except HttpError as e:
        # Fallback if the watch history cursor is too old/invalid -> do a full backfill, then rewatch
        status = getattr(e, "resp", None).status if getattr(e, "resp", None) else None
        content = getattr(e, "content", b"") or b""
        try:
            payload = json.loads(content.decode() if isinstance(content, (bytes, bytearray)) else content)
        except Exception:
            payload = {}
        err = (payload.get("error") or {}) if isinstance(payload, dict) else {}
        message = err.get("message", "").lower() if isinstance(err, dict) else ""
        hist_too_old = status == 404 or "historyid" in message and "too old" in message
        if hist_too_old:
            logger.info(f"[REALTIME] History too old for {_redact_email(email_address)}. Running recovery full scan...")
            # Build minimal conn_details for full-scan path
            conn_details = {
                "child_id": child_id,
                "email": email_address,
                "child_social_refresh_token": connection.get('token')
            }
            await _perform_full_scan(conn_details, manager)
            # Re-arm the watch to ensure future realtime
            users = await db_get_users_by_email(email_address)
            for uid in users:
                await watch_gmail_account(uid, email_address)
            return

        if status in [400, 401]:
            try:
                error_details = json.loads(content)
                if error_details.get('error') == 'unauthorized_client':
                    await db_remove_child_account_and_links(child_id)
                    for user_id in app_user_ids:
                        await manager.send_personal_message({
                            "type": "connection_error",
                            "message": f"Connection to {email_address} was lost. Please reconnect."
                        }, user_id)
                    return
            except Exception:
                pass
        logger.error(f"[_sync_account_realtime] FAILED for {_redact_email(email_address)}")
    except Exception as e:
        logger.error(f"[_sync_account_realtime] FAILED for {_redact_email(email_address)}")


async def _perform_full_scan(conn_details: dict, manager):
    child_id = conn_details.get('child_id')
    if child_id is None:
        return

    async with db_app_lock(child_id) as ok:
        if not ok:
            return
        try:
            email_address = conn_details.get('child_social_email') or conn_details.get('email')
            app_user_ids = await db_get_users_by_email(email_address)
            if not app_user_ids:
                return

            creds = Credentials(
                token=None,
                refresh_token=conn_details.get('token') or conn_details.get('child_social_refresh_token'),
                token_uri=GOOGLE_CLIENT_CONFIG.get('token_uri', 'https://oauth2.googleapis.com/token'),
                client_id=GOOGLE_CLIENT_CONFIG.get('client_id'),
                client_secret=GOOGLE_CLIENT_CONFIG.get('client_secret'),
                scopes=['https://www.googleapis.com/auth/gmail.readonly'],
            )
            await asyncio.get_running_loop().run_in_executor(GMAIL_POOL, lambda: creds.refresh(GoogleAuthRequest()))
            # cache_discovery=False suppresses the noisy "file_cache is only supported..." warning
            service = await asyncio.get_running_loop().run_in_executor(
                GMAIL_POOL,
                lambda: build('gmail', 'v1', credentials=creds, cache_discovery=False),
            )

            connection_info = await db_get_connection_by_email(email_address)
            if not connection_info:
                return

            last_history_id = connection_info.get('history_id')
            is_initial_scan = not last_history_id
            messages_to_process = []
            newest_history_id = last_history_id

            # Use history if available, otherwise do a full 30-day query
            if not is_initial_scan:
                all_changes = []
                request = service.users().history().list(userId='me', startHistoryId=str(last_history_id))
                while request:
                    response = await asyncio.get_running_loop().run_in_executor(GMAIL_POOL, lambda: request.execute())
                    all_changes.extend(response.get('history', []))
                    if 'historyId' in response:
                        newest_history_id = max(int(newest_history_id or 0), int(response['historyId']))
                    request = service.users().history().list_next(previous_request=request, previous_response=response)

                message_ids = list({m['message']['id'] for c in all_changes if 'messagesAdded' in c for m in c['messagesAdded'] if 'message' in m})
                messages_to_process = [{'id': mid} for mid in message_ids]
            else:
                logger.info(f"Performing initial 30-day scan for {_redact_email(email_address)}.")
                query = '(order OR receipt OR invoice OR shipped OR delivered OR tracking OR cancelled OR refund OR confirmation) newer_than:30d'
                request = service.users().messages().list(userId='me', q=query, maxResults=500)
                response = await asyncio.get_running_loop().run_in_executor(GMAIL_POOL, lambda: request.execute())
                messages_to_process = response.get('messages', []) or []
                profile = await asyncio.get_running_loop().run_in_executor(GMAIL_POOL, lambda: service.users().getProfile(userId='me').execute())
                newest_history_id = profile.get('historyId')

            # Fallback: if history lookup produced no changes (e.g., stale or missing historyId),
            # run the 30-day query to avoid missing initial orders on re-links.
            # FIX: Do NOT fallback just because messages_to_process is empty. 
            # Only fallback if we explicitly flagged it (e.g. error) or it is a true initial scan.
            if is_initial_scan:
                logger.info(f"Performing initial 30-day scan for {_redact_email(email_address)}.")
                query = '(order OR receipt OR invoice OR shipped OR delivered OR tracking OR cancelled OR refund OR confirmation) newer_than:30d'
                request = service.users().messages().list(userId='me', q=query, maxResults=500)
                response = await asyncio.get_running_loop().run_in_executor(GMAIL_POOL, lambda: request.execute())
                messages_to_process = response.get('messages', []) or []
                profile = await asyncio.get_running_loop().run_in_executor(GMAIL_POOL, lambda: service.users().getProfile(userId='me').execute())
                newest_history_id = profile.get('historyId')

            if messages_to_process:
                ids = [m['id'] for m in messages_to_process]
                for user_id in app_user_ids:
                    # Manual/Full scan should force re-process to catch missed orders or apply new parsing logic
                    await _bounded_process_messages(ids, creds, user_id, child_id, manager, email_address, limit=15, force_reprocess=True)

            if newest_history_id and (not last_history_id or int(newest_history_id) > int(last_history_id or 0)):
                await db_update_history_id(child_id, str(newest_history_id))

            # If it was the first scan, we now set up the watch for push notifications.
            if is_initial_scan:
                app_user_id = conn_details.get('app_user_id')
                if app_user_id:
                    logger.info(f"Initial scan for {_redact_email(email_address)} complete. Setting up Gmail watch.")
                    await watch_gmail_account(app_user_id, email_address)
                else:
                    # This case might happen on a manual sync where we don't have a single user context.
                    # The watch will be re-armed by the `trigger_manual_sync` function for all users.
                    logger.warning(f"[WARNING] Initial scan complete, but no app_user_id was passed to set up the watch immediately.")

        except HttpError as e:
            if getattr(e, "resp", None) and getattr(e.resp, "status", None) in [400, 401]:
                try:
                    error_details = json.loads(getattr(e, "content", b"") or "{}")
                    if error_details.get('error') == 'unauthorized_client':
                        await db_remove_child_account_and_links(child_id)
                        for user_id in app_user_ids:
                            await manager.send_personal_message({"type": "connection_error", "message": f"Connection to {email_address} was lost."}, user_id)
                        return
                except (json.JSONDecodeError, KeyError, TypeError):
                    pass
            logger.error(f"[_perform_full_scan] FAILED for {_redact_email(email_address)}")
        except Exception as e:
            logger.error(f"[_perform_full_scan] FAILED for {_redact_email(email_address)}")

# ==============================================================================
# ROUTE HANDLERS
# ==============================================================================
async def load_initial_orders(app_user_id_str: str, manager):
    try:
        user_id_int = int(app_user_id_str)
    except (ValueError, TypeError):
        await manager.send_personal_message({"type": "error", "message": "Invalid User ID format."}, app_user_id_str)
        return

    existing_orders_rows = await db_get_orders_by_user(user_id_int)
    for order_row in existing_orders_rows:
        formatted_order = format_order_list_item(order_row, user_id_int)
        await manager.send_personal_message({"type": "new_order", "data": formatted_order}, app_user_id_str)
    await manager.send_personal_message({"type": "sync_complete", "message": "Initial orders loaded."}, app_user_id_str)

async def trigger_manual_sync(app_user_id_str: str, manager):
    try:
        user_id_int = int(app_user_id_str)
    except (ValueError, TypeError):
        await manager.send_personal_message({"type": "error", "message": "Invalid User ID format."}, app_user_id_str)
        return

    connections = await db_get_user_connections_internal(user_id_int)
    if not connections: 
        await manager.send_personal_message({"type": "sync_complete", "message": "No accounts connected."}, app_user_id_str)
        return
    
    # Re-arm/renew Gmail push watches for all connected accounts
    for conn in connections:
        try:
            await watch_gmail_account(user_id_int, conn.get('child_social_email'))
        except Exception as e:
            logger.error("[WATCH_RENEW] Failed to set watch")

    await asyncio.gather(*[_perform_full_scan(conn, manager) for conn in connections])
    await db_delete_old_orders()
    await manager.send_personal_message({"type": "sync_complete", "message": "Manual sync finished."}, app_user_id_str)

async def process_webhook_notification(notification: dict, manager):
    try:
        message_data = base64.b64decode(notification['message']['data']).decode('utf-8')
        email_address = json.loads(message_data)['emailAddress']
    except (json.JSONDecodeError, KeyError) as e:
        logger.error(f"[WEBHOOK] Could not decode notification: {e}")
        return
        
    connection = await db_get_connection_by_email(email_address)
    if not connection: return
    
    child_id = connection.get('child_id')
    if not child_id:
        return
    
    async with db_app_lock(child_id) as ok:
        if not ok:
            return
        await _sync_account_realtime(connection, manager)

async def handle_google_callback(app_user_id_str: str, google_creds: Credentials, background_tasks, manager):
    """Handles the final step of the web-based OAuth flow."""
    try:
        user_id_int = int(app_user_id_str)
    except (ValueError, TypeError):
        return {"status": 400, "message": "Invalid User ID format."}

    try:
        user_info_service = await asyncio.to_thread(build, 'oauth2', 'v2', credentials=google_creds)
        user_info = await asyncio.to_thread(user_info_service.userinfo().get().execute)
        email, google_id, r_token = user_info.get('email'), user_info.get('id'), google_creds.refresh_token
    except Exception as e:
        return {"status": 500, "message": f"Error fetching user info: {e}"}
    if not r_token: return {"status": 400, "message": "No refresh token received."}
    
    existing_account = await db_get_connection_by_email(email)
    if existing_account:
        child_id = existing_account['child_id']
        await db_update_connection_token(child_id, r_token)
        await db_link_connection_to_user(user_id_int, child_id)
        await watch_gmail_account(user_id_int, email)
        
        # Trigger a background sync for any missed emails since last check.
        if conn_details := await db_get_connection_by_user_and_email(user_id_int, email):
             background_tasks.add_task(_perform_full_scan, conn_details, manager)
             
        return {"status": 200, "message": "Account re-linked successfully. Syncing recent emails."}
    else:
        new_child_id, db_error = await db_add_new_connection(google_id, email, r_token)
        if new_child_id:
            await db_link_connection_to_user(user_id_int, new_child_id)
            
            # Trigger the initial 30-day scan. It will set up the watch upon completion.
            if conn_details := await db_get_connection_by_user_and_email(user_id_int, email):
                conn_details['app_user_id'] = user_id_int # Pass user_id for the watch call
                background_tasks.add_task(_perform_full_scan, conn_details, manager)
                
            return {"status": 201, "message": "New account linked. Initial sync for the last 30 days has started."}
        else:
            return {"status": 500, "message": f"Failed to create new account in database. Details: {db_error}"}


# --- NEW: Handler for Mobile App Connections ---
async def handle_mobile_google_connect(app_user_id: str, social_id: str, social_email: str, auth_code: str, background_tasks, manager):
    """
    Exchanges a one-time authorization code from a mobile app for a refresh token.
    """
    try:
        user_id_int = int(app_user_id)
    except (ValueError, TypeError):
        return {"status": 400, "message": "Invalid User ID format."}
    
    if not GOOGLE_CLIENT_CONFIG:
        return {"status": 500, "message": "Server-side Google configuration is missing."}
        
    try:
        flow = Flow.from_client_config(
            {'web': GOOGLE_CLIENT_CONFIG},
            scopes=None,
        )
        
        # Use the authorized Playground URI for testing
        flow.redirect_uri = "https://developers.google.com/oauthplayground"
        
        # Exchange the authorization code for credentials
        await asyncio.to_thread(flow.fetch_token, code=auth_code)
        
        credentials = flow.credentials
        r_token = credentials.refresh_token

        if not r_token:
            return {"status": 400, "message": "No refresh token received. The user may have already granted consent."}

    except Exception as e:
        logger.error(f"[MOBILE_CONNECT_ERROR] Failed to fetch token for {_redact_email(social_email)}")
        return {"status": 500, "message": f"Error exchanging authorization code: {e}"}

    # --- Reuse existing database logic ---
    existing_account = await db_get_connection_by_email(social_email)
    
    if existing_account:
        child_id = existing_account['child_id']
        await db_update_connection_token(child_id, r_token)
        await db_link_connection_to_user(user_id_int, child_id)
        await watch_gmail_account(user_id_int, social_email)
        if conn_details := await db_get_connection_by_user_and_email(user_id_int, social_email):
             background_tasks.add_task(_perform_full_scan, conn_details, manager)
        return {"status": 200, "message": "Account re-linked successfully. Syncing recent emails."}
    else:
        new_child_id, db_error = await db_add_new_connection(social_id, social_email, r_token)
        if new_child_id:
            await db_link_connection_to_user(user_id_int, new_child_id)

            # Trigger the initial 30-day scan. It will set up the watch upon completion.
            if conn_details := await db_get_connection_by_user_and_email(user_id_int, social_email):
                conn_details['app_user_id'] = user_id_int # Pass user_id for the watch call
                background_tasks.add_task(_perform_full_scan, conn_details, manager)
            return {"status": 201, "message": "New account linked successfully. Initial sync for the last 30 days has started."}
        else:
            return {"status": 500, "message": f"Failed to create new account. Details: {db_error}"}


async def watch_gmail_account(user_id: int, email: str):
    connection = await db_get_connection_by_user_and_email(user_id, email)
    if not connection: return {"success": False, "message": "No connected account found."}
    if not GOOGLE_CLIENT_CONFIG: return {"success": False, "message": "Server-side Google configuration is missing."}
    try:
        if not connection.get("token"):
            return {"success": False, "message": "Missing refresh token. Please reconnect."}
        creds = Credentials(token=None, refresh_token=connection['token'], token_uri=GOOGLE_CLIENT_CONFIG['token_uri'], client_id=GOOGLE_CLIENT_CONFIG['client_id'], client_secret=GOOGLE_CLIENT_CONFIG['client_secret'])
        await asyncio.to_thread(creds.refresh, GoogleAuthRequest())
        service = await asyncio.to_thread(build, 'gmail', 'v1', credentials=creds)
        request_body = {'labelIds': ['INBOX'], 'topicName': GMAIL_PUB_SUB_TOPIC}
        response = await asyncio.to_thread(service.users().watch(userId='me', body=request_body).execute)
        initial_history_id = response['historyId']
        await db_update_history_id(connection['child_id'], initial_history_id)
        return {"success": True, "message": f"Successfully started watching {email}.", "data": response}
    except Exception as e:
        logger.error(f"[WATCH_ERROR] Failed to watch {email}: {e}")
        return {"success": False, "message": "Failed to start watch."}


async def renew_all_gmail_watches():
    """
    Iterates through all Google connections and renews their Gmail watch() to prevent 7-day expiration.
    Should be run daily.
    """
    logger.info("[RENEW_WATCHES] Starting daily renewal of Gmail watches...")
    connections = await db_get_all_google_connections()
    count = 0
    errors = 0
    
    # Group by email to avoid excessive calls if one email is linked to multiple users (though schema implies 1:1 child_link)
    # Child_Social_Links is unique by email/provider usually.
    processed_child_ids = set()

    for conn in connections:
        child_id = conn.get('child_id')
        if child_id in processed_child_ids:
            continue
            
        processed_child_ids.add(child_id)
        email = conn.get('child_social_email')
        user_id = conn.get('app_user_id')
        
        if not email or not user_id:
            continue

        try:
            logger.debug(f"[RENEW_WATCHES] Renewing watch for {email}...")
            # We can reuse watch_gmail_account which handles creds loading
            result = await watch_gmail_account(user_id, email)
            if result and result.get('success'):
                count += 1
            else:
                logger.warning(f"[RENEW_WATCHES] Failed to renew {email}: {result.get('message')}")
                errors += 1
        except Exception as e:
            logger.error(f"[RENEW_WATCHES] Exception renewing {email}: {e}")
            errors += 1
            
    logger.info(f"[RENEW_WATCHES] Completed. Renewed: {count}, Failed: {errors}")


# ==============================================================================
# BOUNDED CONCURRENCY FOR MESSAGE PROCESSING
# ==============================================================================
async def _bounded_process_messages(message_ids, creds, app_user_id: int, child_id, manager, customer_email: str, limit: int = 15, force_reprocess: bool = False):
    """Process messages with bounded concurrency."""
    sem = asyncio.Semaphore(limit)
    tasks = []

    async def run_one(mid):
        async with sem:
            return await _process_one_email(mid, creds, app_user_id, child_id, customer_email, force_reprocess=force_reprocess)

    for mid in message_ids:
        tasks.append(asyncio.create_task(run_one(mid)))

    results = []
    for task in asyncio.as_completed(tasks):
        results.append(await task)

    if manager:
        for order in results:
            if order:
                try:
                    await manager.send_personal_message({"type": "new_order", "data": order}, str(app_user_id))
                except Exception:
                    pass

    return results

