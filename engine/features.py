"""
Turns a raw session (identity, host, geo, list of timestamped commands) into
a numeric feature vector. Also classifies each command into a risk bucket
using the same vocabulary the simulator draws from (in production this would
be a learned command classifier / EDR command-line parser instead of a
lookup table).
"""
import math
from datetime import datetime

from data.simulator import COMMAND_BUCKETS, IDENTITIES

CMD_TO_BUCKET = {cmd: bucket for bucket, cmds in COMMAND_BUCKETS.items() for cmd in cmds}
BUCKET_NAMES = list(COMMAND_BUCKETS.keys())

IDENTITY_BASELINE = {i["id"]: i for i in IDENTITIES}


def bucket_of(cmd: str) -> str:
    return CMD_TO_BUCKET.get(cmd, "read_only")


def command_bigrams(events):
    buckets = [bucket_of(e["cmd"]) for e in events]
    return list(zip(buckets, buckets[1:]))


def build_baseline_bigrams(sessions, identity_id):
    """Bigram vocabulary seen historically for this identity (train-split only)."""
    seen = set()
    for s in sessions:
        if s["identity"] == identity_id:
            seen.update(command_bigrams(s["events"]))
    return seen


def session_features(session, identity_baseline_bigrams=None):
    identity = IDENTITY_BASELINE.get(session["identity"])
    events = session["events"]
    start = datetime.fromisoformat(session["start_time"])
    hour = start.hour

    known_hosts = identity["hosts"] if identity else []
    known_geo = identity["geo"] if identity else None
    lo, hi = identity["hours"] if identity else (9, 18)

    buckets = [bucket_of(e["cmd"]) for e in events]
    n = max(len(buckets), 1)
    bucket_pct = {f"pct_{b}": buckets.count(b) / n for b in BUCKET_NAMES}

    # inter-command timing -- tight bursts of high-risk commands read as "in a hurry"
    times = [datetime.fromisoformat(e["ts"]) for e in events]
    gaps = [(t2 - t1).total_seconds() for t1, t2 in zip(times, times[1:])]
    avg_gap = sum(gaps) / len(gaps) if gaps else 0.0

    bigrams = command_bigrams(events)
    if identity_baseline_bigrams:
        novel = sum(1 for bg in bigrams if bg not in identity_baseline_bigrams)
        novelty_rate = novel / max(len(bigrams), 1)
    else:
        novelty_rate = 0.0

    feats = {
        "hour_sin": math.sin(2 * math.pi * hour / 24),
        "hour_cos": math.cos(2 * math.pi * hour / 24),
        "is_off_hours": 1.0 if (hour < lo or hour >= hi) else 0.0,
        "is_new_host": 1.0 if session["host"] not in known_hosts else 0.0,
        "is_new_geo": 1.0 if session["geo"] != known_geo else 0.0,
        "n_commands": len(events),
        "avg_gap_seconds": avg_gap,
        "sequence_novelty": novelty_rate,
        **bucket_pct,
    }
    return feats


FEATURE_ORDER = [
    "hour_sin", "hour_cos", "is_off_hours", "is_new_host", "is_new_geo",
    "n_commands", "avg_gap_seconds", "sequence_novelty",
] + [f"pct_{b}" for b in BUCKET_NAMES]


def to_vector(feats):
    return [feats[k] for k in FEATURE_ORDER]
