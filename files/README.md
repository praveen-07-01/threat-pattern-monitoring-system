# PayGuard — Payment Threat Pattern Monitoring System

## Project Structure
```
payment-threat-monitor/
├── backend.py       ← FastAPI server (Python)
├── frontend.html    ← Dashboard (Plain HTML/CSS/JS)
└── README.md
```

---

## Backend Setup

### 1. Install dependencies
```bash
pip install fastapi uvicorn
```

### 2. Run the server
```bash
uvicorn backend:app --reload --port 8000
```

The API will be live at: `http://localhost:8000`

---

## Frontend Setup

Open `frontend.html` directly in your browser — no build step needed.

1. Open `frontend.html` in Chrome/Firefox
2. Set the API URL to `http://localhost:8000`
3. Click **Connect**

---

## Features

### Backend (FastAPI)
| Endpoint | Description |
|----------|-------------|
| `GET /api/stats` | Dashboard KPIs |
| `GET /api/alerts` | All alerts (filter by severity/status) |
| `GET /api/transactions` | Recent transactions |
| `GET /api/threat-types` | Alert counts by type |
| `GET /api/patterns` | All 8 threat patterns |
| `PATCH /api/alerts/{id}` | Update alert status |
| `DELETE /api/alerts/{id}` | Delete alert |
| `WS /ws` | Real-time WebSocket feed |

### Threat Patterns Detected
- **VELOCITY_ATTACK** — multiple rapid transactions (critical)
- **CARD_TESTING** — micro-charges followed by large transactions (high)
- **GEO_ANOMALY** — high-risk geographic location (high)
- **AMOUNT_ANOMALY** — transaction far outside user baseline (medium)
- **CREDENTIAL_STUFFING** — multiple failed card attempts (critical)
- **CNP_FRAUD** — card-not-present fraud signals (high)
- **ACCOUNT_TAKEOVER** — new device/location access (critical)
- **CHARGEBACK_PATTERN** — elevated chargeback history (medium)

### Frontend Dashboard
- 📊 Live KPI stats (total txns, flagged, critical, blocked $, detection %)
- ⚡ Real-time alert feed with severity filtering
- 🔴 Live transaction stream with OK/ALERT status
- 🧠 Threat pattern library with indicators
- 📊 Threat distribution bar chart
- 🗓 7-day alert activity heatmap
- 🔔 Toast notifications for new critical alerts
- ✓ Inline alert actions: Resolve / Investigate / False Positive

---

## Tech Stack
- **Backend**: Python · FastAPI · WebSockets · Uvicorn
- **Frontend**: Vanilla HTML · CSS · JavaScript (no frameworks)
