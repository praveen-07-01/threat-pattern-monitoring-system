"""
Payment Threat Pattern Aware Monitoring System - Backend
FastAPI + Python

Install deps:
    pip install fastapi uvicorn

Run:
    uvicorn backend:app --reload --port 8000
"""

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import List, Optional
from datetime import datetime, timedelta
import random
import asyncio
import json
import uuid
import time

app = FastAPI(title="Payment Threat Monitor API", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ──────────────────────────────────────────────
# DATA MODELS
# ──────────────────────────────────────────────

class Transaction(BaseModel):
    id: str
    amount: float
    currency: str
    card_last4: str
    merchant: str
    country: str
    ip_address: str
    timestamp: str
    user_id: str

class ThreatAlert(BaseModel):
    id: str
    threat_type: str
    severity: str          # critical / high / medium / low
    transaction_id: str
    description: str
    pattern_matched: str
    timestamp: str
    status: str            # new / investigating / resolved / false_positive
    confidence: float      # 0.0 - 1.0
    user_id: str
    amount: float

class ThreatStats(BaseModel):
    total_transactions: int
    flagged_today: int
    critical_alerts: int
    blocked_amount: float
    detection_rate: float
    false_positive_rate: float

# ──────────────────────────────────────────────
# IN-MEMORY STORE
# ──────────────────────────────────────────────

alerts_db: List[dict] = []
transactions_db: List[dict] = []
stats_db = {
    "total_transactions": 0,
    "flagged_today": 0,
    "critical_alerts": 0,
    "blocked_amount": 0.0,
    "detection_rate": 0.0,
    "false_positive_rate": 0.0,
}

connected_clients: List[WebSocket] = []

# ──────────────────────────────────────────────
# THREAT PATTERN ENGINE
# ──────────────────────────────────────────────

THREAT_PATTERNS = {
    "VELOCITY_ATTACK": {
        "description": "Multiple transactions from same card in short time window",
        "severity": "critical",
        "indicators": ["rapid_succession", "same_card_multiple_merchants"],
    },
    "CARD_TESTING": {
        "description": "Small test charges followed by large transaction",
        "severity": "high",
        "indicators": ["micro_charge", "sequential_amounts", "bin_probing"],
    },
    "GEO_ANOMALY": {
        "description": "Transaction from unusual or high-risk geographic location",
        "severity": "high",
        "indicators": ["high_risk_country", "vpn_detected", "impossible_travel"],
    },
    "AMOUNT_ANOMALY": {
        "description": "Transaction amount deviates significantly from user baseline",
        "severity": "medium",
        "indicators": ["above_threshold", "round_number_fraud", "split_transaction"],
    },
    "CREDENTIAL_STUFFING": {
        "description": "Multiple failed payment attempts with different card numbers",
        "severity": "critical",
        "indicators": ["multiple_declines", "bin_variation", "rapid_retry"],
    },
    "CNP_FRAUD": {
        "description": "Card-not-present fraud pattern detected",
        "severity": "high",
        "indicators": ["avs_mismatch", "cvv_failure", "email_domain_suspicious"],
    },
    "ACCOUNT_TAKEOVER": {
        "description": "Payment profile accessed from new device or location",
        "severity": "critical",
        "indicators": ["new_device_fingerprint", "ip_change", "payment_method_change"],
    },
    "CHARGEBACK_PATTERN": {
        "description": "User has elevated chargeback history",
        "severity": "medium",
        "indicators": ["prior_chargebacks", "dispute_history", "friendly_fraud"],
    },
}

MERCHANTS = ["Amazon", "Netflix", "Uber", "Steam", "Apple Store", "eBay", "AliExpress", "Booking.com"]
COUNTRIES = ["US", "UK", "IN", "DE", "NG", "RU", "CN", "BR", "ID", "VN"]
HIGH_RISK_COUNTRIES = ["NG", "RU", "CN", "VN"]
CURRENCIES = ["USD", "EUR", "GBP", "INR", "BRL"]

def generate_ip():
    return f"{random.randint(1,254)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}"

def generate_transaction() -> dict:
    txn_id = str(uuid.uuid4())[:12].upper()
    amount = round(random.choices(
        [random.uniform(1, 20), random.uniform(20, 500), random.uniform(500, 5000)],
        weights=[0.3, 0.55, 0.15]
    )[0], 2)
    country = random.choices(COUNTRIES, weights=[25,15,15,10,5,5,5,8,6,6])[0]
    return {
        "id": txn_id,
        "amount": amount,
        "currency": random.choice(CURRENCIES),
        "card_last4": str(random.randint(1000, 9999)),
        "merchant": random.choice(MERCHANTS),
        "country": country,
        "ip_address": generate_ip(),
        "timestamp": datetime.utcnow().isoformat(),
        "user_id": f"USR-{random.randint(1000, 9999)}",
    }

def analyze_transaction(txn: dict) -> Optional[dict]:
    """Pattern matching engine — returns an alert if threat detected."""
    triggered_patterns = []

    # Velocity: very small or micro amounts (card testing)
    if txn["amount"] < 5.0:
        triggered_patterns.append("CARD_TESTING")

    # Geo anomaly
    if txn["country"] in HIGH_RISK_COUNTRIES:
        triggered_patterns.append("GEO_ANOMALY")

    # Amount anomaly: very large transactions
    if txn["amount"] > 2000:
        triggered_patterns.append("AMOUNT_ANOMALY")

    # Velocity attack simulation (random)
    if random.random() < 0.08:
        triggered_patterns.append("VELOCITY_ATTACK")

    # CNP fraud: random
    if random.random() < 0.06:
        triggered_patterns.append("CNP_FRAUD")

    # Account takeover: random
    if random.random() < 0.04:
        triggered_patterns.append("ACCOUNT_TAKEOVER")

    # Chargeback pattern
    if random.random() < 0.05:
        triggered_patterns.append("CHARGEBACK_PATTERN")

    # Credential stuffing
    if random.random() < 0.03:
        triggered_patterns.append("CREDENTIAL_STUFFING")

    if not triggered_patterns:
        return None

    pattern_key = triggered_patterns[0]
    pattern = THREAT_PATTERNS[pattern_key]
    confidence = round(random.uniform(0.65, 0.99), 2)

    return {
        "id": str(uuid.uuid4())[:12].upper(),
        "threat_type": pattern_key,
        "severity": pattern["severity"],
        "transaction_id": txn["id"],
        "description": pattern["description"],
        "pattern_matched": ", ".join(pattern["indicators"]),
        "timestamp": datetime.utcnow().isoformat(),
        "status": "new",
        "confidence": confidence,
        "user_id": txn["user_id"],
        "amount": txn["amount"],
        "country": txn["country"],
        "merchant": txn.get("merchant", "Unknown"),
        "all_patterns": triggered_patterns,
    }

def update_stats():
    critical = sum(1 for a in alerts_db if a["severity"] == "critical" and a["status"] == "new")
    flagged = len([a for a in alerts_db if a["timestamp"].startswith(datetime.utcnow().strftime("%Y-%m-%d"))])
    blocked = sum(a["amount"] for a in alerts_db if a["severity"] in ["critical", "high"])
    stats_db.update({
        "total_transactions": len(transactions_db),
        "flagged_today": flagged,
        "critical_alerts": critical,
        "blocked_amount": round(blocked, 2),
        "detection_rate": round(len(alerts_db) / max(len(transactions_db), 1) * 100, 1),
        "false_positive_rate": round(
            sum(1 for a in alerts_db if a["status"] == "false_positive") / max(len(alerts_db), 1) * 100, 1
        ),
    })

# ──────────────────────────────────────────────
# BACKGROUND SIMULATOR
# ──────────────────────────────────────────────

async def broadcast(message: dict):
    disconnected = []
    for ws in connected_clients:
        try:
            await ws.send_text(json.dumps(message))
        except Exception:
            disconnected.append(ws)
    for ws in disconnected:
        connected_clients.remove(ws)

async def transaction_simulator():
    """Continuously generates fake payment transactions and runs threat analysis."""
    await asyncio.sleep(2)
    while True:
        txn = generate_transaction()
        transactions_db.append(txn)
        if len(transactions_db) > 500:
            transactions_db.pop(0)

        alert = analyze_transaction(txn)
        if alert:
            alerts_db.append(alert)
            if len(alerts_db) > 200:
                alerts_db.pop(0)
            update_stats()
            await broadcast({"type": "alert", "data": alert})

        update_stats()
        await broadcast({"type": "transaction", "data": txn})
        await asyncio.sleep(random.uniform(0.8, 2.5))

@app.on_event("startup")
async def startup_event():
    # Seed some historical data
    for _ in range(50):
        txn = generate_transaction()
        txn["timestamp"] = (datetime.utcnow() - timedelta(minutes=random.randint(1, 120))).isoformat()
        transactions_db.append(txn)
        alert = analyze_transaction(txn)
        if alert:
            alert["timestamp"] = txn["timestamp"]
            alerts_db.append(alert)
    update_stats()
    asyncio.create_task(transaction_simulator())

# ──────────────────────────────────────────────
# REST ENDPOINTS
# ──────────────────────────────────────────────

@app.get("/")
def root():
    return {"status": "Payment Threat Monitor running", "version": "1.0.0"}

@app.get("/api/stats")
def get_stats():
    update_stats()
    return stats_db

@app.get("/api/alerts")
def get_alerts(severity: Optional[str] = None, status: Optional[str] = None, limit: int = 50):
    result = alerts_db.copy()
    if severity:
        result = [a for a in result if a["severity"] == severity]
    if status:
        result = [a for a in result if a["status"] == status]
    result.sort(key=lambda x: x["timestamp"], reverse=True)
    return result[:limit]

@app.get("/api/transactions")
def get_transactions(limit: int = 30):
    result = sorted(transactions_db, key=lambda x: x["timestamp"], reverse=True)
    return result[:limit]

@app.get("/api/threat-types")
def get_threat_types():
    counts = {}
    for alert in alerts_db:
        t = alert["threat_type"]
        counts[t] = counts.get(t, 0) + 1
    return [{"type": k, "count": v, "severity": THREAT_PATTERNS[k]["severity"]} for k, v in counts.items()]

@app.get("/api/patterns")
def get_patterns():
    return [
        {"key": k, **v} for k, v in THREAT_PATTERNS.items()
    ]

@app.patch("/api/alerts/{alert_id}")
def update_alert(alert_id: str, status: str):
    for alert in alerts_db:
        if alert["id"] == alert_id:
            alert["status"] = status
            update_stats()
            return {"success": True, "alert": alert}
    return {"success": False, "error": "Alert not found"}

@app.delete("/api/alerts/{alert_id}")
def delete_alert(alert_id: str):
    global alerts_db
    alerts_db = [a for a in alerts_db if a["id"] != alert_id]
    update_stats()
    return {"success": True}

# ──────────────────────────────────────────────
# WEBSOCKET
# ──────────────────────────────────────────────

@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    await websocket.accept()
    connected_clients.append(websocket)
    # Send initial snapshot
    await websocket.send_text(json.dumps({
        "type": "snapshot",
        "alerts": sorted(alerts_db, key=lambda x: x["timestamp"], reverse=True)[:20],
        "stats": stats_db,
        "transactions": sorted(transactions_db, key=lambda x: x["timestamp"], reverse=True)[:10],
    }))
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        connected_clients.remove(websocket)
