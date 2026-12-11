"""DUP ProofPack — local fail-closed content seal (hashes + honest claims)."""

__version__ = "0.1.0"

# Honest vocabulary — never invent PASS / authentic / human-made
STATUS_SEALED = "sealed"
STATUS_INCOMPLETE = "incomplete"
STATUS_REFUSED = "refused"

VERIFY_OK = "ok"
VERIFY_MISMATCH = "mismatch"
VERIFY_MISSING = "missing"
