# Gmail Email Fetcher

Backend service that connects users' Gmail accounts, fetches order-related emails, parses them, and aggregates everything into a single feed shown on the mobile app's "Orders" screen.

## Features

- Google OAuth 2.0 flow to connect user Gmail accounts
- Gmail API watch / push-notification subscription
- Webhook endpoint that receives Pub/Sub notifications
- AI-based email parser that extracts order details (merchant, items, price, tracking)
- Unified orders feed aggregated across multiple connected Gmail accounts
- Per-user token storage, refresh, and revocation
- Background sync via APScheduler

## Project Structure

```
email-fetcher-project/
├── main.py                 # FastAPI entry point
├── config.py               # Shared configuration
├── requirements.txt        # Python dependencies
├── fetch/                  # Core email-fetching logic
│   ├── routes.py           # OAuth + webhook + orders endpoints
│   ├── services.py         # Gmail API + business logic
│   └── ai_parser.py        # LLM-based order extraction
├── auth/                   # App-level auth middleware
└── security/               # Rate limiting, OAuth state, Pub/Sub JWT verification
```

## Google Cloud setup

Before running the service you need a Google Cloud project with:

1. **Gmail API** enabled.
2. An **OAuth 2.0 Client** (Web application) with your redirect URI added.
3. A **Pub/Sub topic** and a push subscription pointing at `/pubsub/push`.
4. The service account running the watch must have `Pub/Sub Publisher` on the topic.

You download the OAuth client JSON and provide its path via `CLIENT_SECRETS_FILE`. **Do NOT commit that file.**

## Getting Started

### 1. Set up the environment

```bash
git clone <your-repo-url>
cd email-fetcher-project

python -m venv venv
source venv/bin/activate

pip install -r requirements.txt
```

### 2. Configure environment variables

```bash
cp .env.example .env
```

Required:

- `CLIENT_SECRETS_FILE` — path to your OAuth client JSON (kept outside the repo)
- `REDIRECT_URI` — must match the one in Google Cloud
- `PUBSUB_TOPIC` — full topic name `projects/<project>/topics/<topic>`
- `SESSION_SECRET_KEY` — random string
- `MSSQL_*` — user / token storage

### 3. Run the server

```bash
uvicorn main:app --reload --port 8003
```

Open [http://localhost:8003/docs](http://localhost:8003/docs).

## Main endpoints

- `GET  /api/auth/google/login` — start the OAuth flow
- `GET  /api/auth/google/callback` — OAuth redirect target
- `POST /api/auth/google/connect-mobile` — exchange a mobile-obtained auth code
- `GET  /api/auth/google/connections` — list connected accounts
- `DELETE /api/auth/google/connections/{id}` — disconnect an account
- `POST /pubsub/push` — Pub/Sub push-notification receiver
- `GET  /orders` — unified orders feed
- `GET  /orders/{id}` — order detail

## Security notes

Refresh tokens are encrypted at rest and rotated on use. OAuth state is stored in Redis with a short TTL. Pub/Sub pushes are verified via JWT signed by Google.

## License

MIT
