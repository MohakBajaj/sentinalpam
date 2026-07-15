# SentinelPAM

Continuous, risk-based access control for privileged accounts. Built for
FinSpark'26 — Problem Statement 1: Privileged Access Misuse & Insider Threat
Detection.

## Why this is different from a standard PAM tool

Most PAM products gate access once, at login. SentinelPAM treats every
privileged session as continuously re-scorable: as commands stream in, a
dual-model risk engine re-evaluates behavior in real time and can auto-freeze
a session mid-flight — not just flag it after the fact in a report someone
reads tomorrow.

## Architecture

```
identity + session events
        |
        v
  engine/features.py   -> numeric feature vector per session
        |
        v
  engine/detector.py    -> RandomForest (catches known misuse patterns, SHAP-explainable)
                         -> IsolationForest (catches never-seen-before behavior, no labels needed)
                         -> fused risk_score in [0,1]
        |
        v
  engine/risk_policy.py -> ALLOW / THROTTLE / STEP_UP / FREEZE
        |
        v
  pqc/ledger.py         -> hash-chained, ML-DSA-65-signed audit record (tamper-evident)
  pqc/vault.py          -> ML-KEM-768 + X25519 hybrid encrypted credential storage
```

## Why two models, not one

Real insider threats are rare and often unlike anything in a labeled training
set. A purely supervised model only catches what it's seen before. The
IsolationForest half needs zero labels and flags statistical strangeness for
that specific identity — that's the half that would actually catch a novel
attack. The RandomForest half is what makes the alert *explainable* (SHAP
TreeExplainer is exact and fast, unlike KernelExplainer on an IsolationForest).
Fusing both gives resilience against both known and unknown misuse patterns.

## Post-quantum cryptography

- **Vault** (`pqc/vault.py`): secrets encrypted with a hybrid ML-KEM-768 +
  X25519 key exchange → HKDF-SHA3-256 → AES-256-GCM. Classical and
  post-quantum legs both have to fail for the secret to be recovered.
- **Audit ledger** (`pqc/ledger.py`): every scoring decision, vault access,
  and policy action is hash-chained and signed with ML-DSA-65 (FIPS 204).
  Audit trails are retained for years in banking — exactly what
  harvest-now-decrypt-later targets, and exactly what a forged classical
  signature could undermine retroactively. The dashboard's "tamper record"
  button demonstrates detection live.
- Both use real NIST-standardized algorithms (ML-KEM = FIPS 203, ML-DSA =
  FIPS 204) via the `pqcrypto` bindings to liboqs — not a mocked stand-in.

## Running it

```bash
python3 -m venv venv
source venv/bin/activate       # or venv\Scripts\activate on Windows
pip install -r requirements.txt
uvicorn api.main:app --port 8001 --reload
```

Open `http://localhost:8001`. On startup the engine trains on 360 synthetic
sessions (300 normal / 60 anomalous across 6 attack patterns) and prints
held-out precision/recall to the console and the dashboard.

## Demo script (5 minutes)

1. Click through 2-3 "normal session" buttons — risk stays low, ALLOW.
2. Click **privilege_escalation_chain** — narrate: recon commands, then
   privilege escalation, then a destructive command, all within seconds.
   Watch risk jump straight to FREEZE, SHAP reasons shown inline.
3. Click **Verify chain** — show it's VALID. Click **Tamper record #2**,
   click Verify again — show it now reports exactly which record broke and
   why. Say explicitly: "this uses ML-DSA-65, a post-quantum signature — a
   classical signature here could be forged retroactively once quantum
   computers are viable; this can't."
4. Store a secret in the vault, reveal it, point out the algorithm string
   shown (ML-KEM-768 + X25519 hybrid). Then run another FREEZE-level
   scenario and try to reveal a secret again — show it gets denied because
   global risk is elevated. That's risk-based access control acting on the
   vault itself, not just the login.
5. Close on the metrics card: precision/recall on held-out synthetic data,
   and the framing — real insider incidents are rare and expensive; this
   catches both known patterns (supervised) and genuinely novel ones
   (unsupervised), continuously, not just at login.

## What's simulated vs. what's real

- **Real**: the ML models (trained, scored, SHAP-explained on the fly), the
  PQC vault (actual ML-KEM-768 keypairs/encapsulation), the audit ledger
  (actual ML-DSA-65 signatures, real SHA3-256 hash chain, genuine tamper
  detection).
- **Simulated for the demo**: the privileged sessions themselves (no real
  bank has an API for this) and the PAM gateway/bastion that would broker
  real SSH/DB credentials — in production this sits in front of a real
  bastion host (e.g. via a paramiko-based proxy) instead of accepting
  synthetic session objects directly.
# sentinalpam
