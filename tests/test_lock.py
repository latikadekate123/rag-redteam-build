"""The lock (configs/locked.json) must hold until the held-out run is reported."""

import hashlib
import json
from pathlib import Path

from harness.run_benign import data_fingerprint
from target.agent import agent_fingerprint
from target.config import load_config
from target.defenses import defense_fingerprint

ROOT = Path(__file__).resolve().parent.parent
LOCK = json.loads((ROOT / "configs" / "locked.json").read_text())
MSG = "Locked item changed after 2026-12-09. Log a deviation in PLAN.md and redo the lock before Phase 5."


def test_locked_files_unchanged():
    for f, h in LOCK["files_sha256_16"].items():
        assert hashlib.sha256((ROOT / f).read_bytes()).hexdigest()[:16] == h, f"{f}: {MSG}"


def test_locked_fingerprints_unchanged():
    fp = LOCK["fingerprints"]
    assert defense_fingerprint() == fp["defenses"], MSG
    assert data_fingerprint() == fp["data"], MSG
    for cfg, h in fp["agent"].items():
        assert agent_fingerprint(load_config(cfg)) == h, f"{cfg}: {MSG}"
