"""Hash-chained data lineage log.

Creator: Billy Fouts (iDIRECTOR L25 privacy data flywheel).
Every ingest/transform/split/snapshot step appends an entry whose
hash covers the previous entry hash plus its own payload, so any
tampering with history breaks verification.
"""

import hashlib
import json


def _hash(payload):
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class LineageLog:
    """Append-only lineage chain: source -> transform -> dataset."""

    def __init__(self):
        self.entries = []

    def append(self, step, detail):
        prev = self.entries[-1]["hash"] if self.entries else "genesis"
        body = json.dumps({"step": step, "detail": detail, "prev": prev},
                          sort_keys=True)
        entry = {"step": step, "detail": detail, "prev": prev,
                 "hash": _hash(body)}
        self.entries.append(entry)
        return entry

    def verify(self):
        """Recompute the whole chain; False on any tamper/reorder."""
        prev = "genesis"
        for entry in self.entries:
            if entry["prev"] != prev:
                return False
            body = json.dumps(
                {"step": entry["step"], "detail": entry["detail"],
                 "prev": entry["prev"]}, sort_keys=True)
            if _hash(body) != entry["hash"]:
                return False
            prev = entry["hash"]
        return True

    def head(self):
        return self.entries[-1]["hash"] if self.entries else "genesis"
