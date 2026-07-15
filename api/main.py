import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from data.simulator import generate_dataset, IDENTITIES, ANOMALY_TYPES, _normal_session, _anomalous_session
from engine.detector import RiskEngine
from engine.risk_policy import decide, explain
from pqc.vault import PQCVault
from pqc.ledger import AuditLedger
from datetime import datetime
import random

app = FastAPI(title="SentinelPAM")

STATE = {
    "engine": RiskEngine(),
    "vault": PQCVault(),
    "ledger": AuditLedger(),
    "sessions_seen": [],
    "sockets": [],
}


class VaultStoreRequest(BaseModel):
    name: str
    value: str


@app.on_event("startup")
def startup():
    dataset = generate_dataset()
    metrics = STATE["engine"].fit(dataset)
    STATE["ledger"].append({"type": "SYSTEM_START", "detail": "Risk engine trained", "metrics": metrics})
    print("SentinelPAM trained:", metrics)


async def broadcast(payload: dict):
    dead = []
    for ws in STATE["sockets"]:
        try:
            await ws.send_json(payload)
        except Exception:
            dead.append(ws)
    for ws in dead:
        STATE["sockets"].remove(ws)


@app.websocket("/ws/live")
async def ws_live(websocket: WebSocket):
    await websocket.accept()
    STATE["sockets"].append(websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        if websocket in STATE["sockets"]:
            STATE["sockets"].remove(websocket)


@app.get("/api/metrics")
def get_metrics():
    return STATE["engine"].metrics


@app.get("/api/sessions")
def get_sessions():
    return STATE["sessions_seen"][-100:]


def _score_and_record(session):
    result = STATE["engine"].score(session)
    decision = decide(result["risk_score"])
    reason = explain(result, decision)
    record = {**result, "decision": decision["action"], "decision_detail": decision["description"],
              "reason": reason, "host": session["host"], "geo": session["geo"],
              "ground_truth": session["label"], "anomaly_type": session["anomaly_type"]}
    STATE["sessions_seen"].append(record)
    STATE["ledger"].append({"type": "SESSION_SCORED", "session_id": session["session_id"],
                             "identity": session["identity"], "risk_score": result["risk_score"],
                             "decision": decision["action"]})
    return record


@app.post("/api/demo/run")
async def run_demo(scenario: str = "normal"):
    identity = random.choice(IDENTITIES)
    base = datetime.now()
    sid = f"live-{len(STATE['sessions_seen'])}"
    if scenario == "normal":
        session = _normal_session(identity, sid, base)
    elif scenario in ANOMALY_TYPES:
        session = _anomalous_session(identity, sid, base, scenario)
    else:
        return {"error": f"unknown scenario, choose from: normal, {ANOMALY_TYPES}"}

    record = _score_and_record(session)
    await broadcast({"type": "session_scored", "data": record})
    return record


@app.get("/api/scenarios")
def scenarios():
    return {"scenarios": ["normal"] + ANOMALY_TYPES}


@app.get("/api/audit")
def get_audit():
    return STATE["ledger"].chain


@app.get("/api/audit/verify")
def verify_audit():
    return STATE["ledger"].verify_chain()


@app.post("/api/audit/tamper/{index}")
def tamper_audit(index: int):
    STATE["ledger"].tamper_demo(index)
    return {"tampered_index": index}


@app.post("/api/vault/secrets")
def store_secret(req: VaultStoreRequest):
    meta = STATE["vault"].store_secret(req.name, req.value.encode())
    STATE["ledger"].append({"type": "VAULT_STORE", "name": req.name})
    return meta


@app.get("/api/vault/secrets")
def list_secrets():
    return STATE["vault"].list_secrets()


@app.post("/api/vault/secrets/{name}/reveal")
def reveal_secret(name: str):
    recent_risk = max((s["risk_score"] for s in STATE["sessions_seen"][-5:]), default=0.0)
    if recent_risk >= 0.80:
        STATE["ledger"].append({"type": "VAULT_REVEAL_DENIED", "name": name, "recent_risk": recent_risk})
        return {"denied": True, "reason": f"Global risk elevated ({recent_risk}) -- vault reveal blocked pending review."}
    plaintext = STATE["vault"].reveal_secret(name)
    STATE["ledger"].append({"type": "VAULT_REVEAL", "name": name})
    return {"denied": False, "value": plaintext.decode()}


app.mount("/", StaticFiles(directory=str(Path(__file__).resolve().parent / "static"), html=True), name="static")
