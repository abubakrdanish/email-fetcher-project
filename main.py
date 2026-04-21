"""
Gmail Email Fetcher — FastAPI entry point
Standalone service that connects users' Gmail accounts, fetches order-related
emails via the Gmail API, and presents them in a single feed for the mobile app.

Run:
    python -m venv venv
    source venv/bin/activate        # Windows: .\venv\Scripts\Activate.ps1
    pip install -r requirements.txt
    cp .env.example .env            # then fill in values
    uvicorn main:app --reload --port 8003
"""

import os
import sys

try:
    from fastapi import FastAPI
    from fastapi.middleware.cors import CORSMiddleware
    from starlette.middleware.sessions import SessionMiddleware
    from dotenv import load_dotenv
except ModuleNotFoundError as e:
    missing = e.name or "a required package"
    print(
        f"Missing Python dependency: '{missing}'.\n"
        "Fix: activate the project virtualenv and install requirements:\n"
        "  source venv/bin/activate && pip install -r requirements.txt\n"
    )
    sys.exit(1)

load_dotenv()

from fetch.routes import auth_router, webhook_router, orders_router
from auth.routes import router as app_auth_router
from config import SESSION_SECRET_KEY, APP_ENV


app = FastAPI(
    title="Gmail Email Fetcher",
    description="Connects users' Gmail via OAuth, subscribes to push "
                "notifications, and aggregates order-related emails into "
                "a single feed.",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=os.getenv("CORS_ORIGINS", "*").split(","),
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.add_middleware(
    SessionMiddleware,
    secret_key=SESSION_SECRET_KEY or "dev-secret-change-me",
    same_site="lax",
    https_only=(APP_ENV == "production"),
)

app.include_router(app_auth_router)
app.include_router(auth_router)
app.include_router(webhook_router)
app.include_router(orders_router)


@app.get("/")
def root():
    return {
        "service": "email-fetcher",
        "status": "ok",
        "docs": "/docs",
    }


@app.get("/health")
def health():
    return {"status": "healthy"}


if __name__ == "__main__":
    import uvicorn
    port = int(os.getenv("PORT", "8003"))
    uvicorn.run("main:app", host="0.0.0.0", port=port, reload=True)
