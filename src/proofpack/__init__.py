"""DUP ProofPack — local fail-closed content seal (hashes + honest claims)."""

__version__ = "0.5.0"

# Honest vocabulary — never invent PASS / authentic / human-made
STATUS_SEALED = "sealed"
STATUS_INCOMPLETE = "incomplete"
STATUS_REFUSED = "refused"

VERIFY_OK = "ok"
VERIFY_MISMATCH = "mismatch"
VERIFY_MISSING = "missing"

# Local signature ladder (optional) — never equals authorship / authentic
SIG_NONE = "none"
SIG_VALID = "valid"
SIG_INVALID = "invalid"
SIG_UNSIGNED = "unsigned"

# Evidence classes — hardcoded honesty ladder (not marketing)
EVIDENCE_HASH_ONLY = "hash_only"
EVIDENCE_SIGNED_LOCAL = "signed_local"
EVIDENCE_SIGNED_WITNESS = "signed_witness"

# Temporal / anti-backdate ladder (OTS / registry / DUP tip) — not authorship
TEMPORAL_UNANCHORED = "unanchored"
TEMPORAL_PENDING = "pending"
TEMPORAL_ANCHORED = "anchored"
TEMPORAL_BACKDATE_SUSPECT = "backdate_suspect"
TEMPORAL_REFUSED = "refused"

# Verify modes
VERIFY_MODE_OFFLINE = "offline"
VERIFY_MODE_ONLINE = "online"
