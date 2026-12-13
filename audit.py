"""Hash-chained audit log for iDIRECTORBuild by Billy Fouts."""
import hashlib
import json


class Audit:
    """Append-only in-memory audit; each entry hashes the prior."""

    def __init__(self):
        self.entries = []
        self.head = "0" * 64

    def note(self, event, detail=""):
        body = {"event": str(event), "detail": str(detail),
                "prev": self.head}
        digest = hashlib.sha256(
            json.dumps(body, sort_keys=True).encode()).hexdigest()
        entry = dict(body, hash=digest)
        self.entries.append(entry)
        self.head = digest
        return entry

    def verify(self):
        prev = "0" * 64
        for entry in self.entries:
            body = {"event": entry["event"],
                    "detail": entry["detail"], "prev": prev}
            digest = hashlib.sha256(
                json.dumps(body, sort_keys=True).encode()).hexdigest()
            if digest != entry["hash"] or entry["prev"] != prev:
                return False
            prev = digest
        return prev == self.head
