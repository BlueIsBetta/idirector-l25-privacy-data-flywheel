"""Purpose-scoped consent registry. No consent, no ingest.

Creator: Billy Fouts (iDIRECTOR L25 privacy data flywheel).
Consent is explicit, per subject and per purpose, revocable at any
time. The flywheel checks this registry before touching a record;
a missing or revoked consent blocks ingest outright.
"""


class ConsentRegistry:
    """Explicit grant/revoke consent, scoped by subject + purpose."""

    def __init__(self):
        self._grants = {}  # (subject_id, purpose) -> True/False
        self.history = []

    def grant(self, subject_id, purpose):
        self._grants[(subject_id, purpose)] = True
        self.history.append(("grant", subject_id, purpose))

    def revoke(self, subject_id, purpose):
        self._grants[(subject_id, purpose)] = False
        self.history.append(("revoke", subject_id, purpose))

    def has_consent(self, subject_id, purpose):
        """True only on an explicit, unrevoked grant. Default deny."""
        return self._grants.get((subject_id, purpose)) is True

    def check(self, record, purpose="training"):
        """Consent gate for one record: subject must have consented."""
        subject = record.get("subject_id")
        if not subject:
            return False
        return self.has_consent(subject, purpose)
