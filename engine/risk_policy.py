"""
Risk-based access control policy. Continuous, not point-in-time: every scored
session gets re-evaluated against these thresholds, and the decision can
escalate mid-session as new commands come in.
"""

THRESHOLDS = [
    (0.80, "FREEZE",   "Session frozen automatically. SOC notified. Credentials rotated."),
    (0.55, "STEP_UP",  "Step-up authentication required to continue (push MFA / hardware key)."),
    (0.30, "THROTTLE", "Session moved to read-only / rate-limited mode pending analyst review."),
    (0.00, "ALLOW",    "No action -- behavior consistent with identity baseline."),
]


def decide(risk_score: float):
    for threshold, action, description in THRESHOLDS:
        if risk_score >= threshold:
            return {"action": action, "description": description, "risk_score": risk_score}
    return {"action": "ALLOW", "description": "No action.", "risk_score": risk_score}


def explain(risk_result, decision):
    reasons = risk_result["top_reasons"]
    parts = []
    for r in reasons:
        if r["impact"] > 0.01:
            parts.append(f"{r['feature']}={r['value']} (+{r['impact']})")
    reason_text = "; ".join(parts) if parts else "no single dominant factor"
    return (f"Identity '{risk_result['identity']}' session {risk_result['session_id']}: "
            f"risk={risk_result['risk_score']} -> {decision['action']}. "
            f"Driven by: {reason_text}.")
