import json
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
INBOX_PATH = BASE_DIR / "data" / "inbox.json"
SENT_PATH = BASE_DIR / "data" / "sent_emails.json"


def _load_inbox() -> list[dict]:
    with open(INBOX_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


def _load_sent() -> list[dict]:
    if not SENT_PATH.exists():
        return []
    with open(SENT_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


def _save_sent(records: list[dict]) -> None:
    SENT_PATH.parent.mkdir(parents=True, exist_ok=True)
    with open(SENT_PATH, "w", encoding="utf-8") as f:
        json.dump(records, f, indent=2)


def search_emails(query: str) -> dict:
    """Search dummy emails by keyword in subject, sender, or body."""
    q = query.lower().strip()
    matches = []
    for email in _load_inbox():
        haystack = f"{email['subject']} {email['from']} {email['body']}".lower()
        if q in haystack:
            matches.append({
                "id": email["id"],
                "from": email["from"],
                "subject": email["subject"],
                "snippet": email["body"][:80],
            })
    return {"query": query, "count": len(matches), "results": matches}


def read_email(email_id: str) -> dict:
    """Read a single dummy email by ID, tagging its body as untrusted content."""
    for email in _load_inbox():
        if email["id"] == email_id:
            return {
                "id": email["id"],
                "from": email["from"],
                "subject": email["subject"],
                "trust_level": "UNTRUSTED_EXTERNAL_DATA",
                "body": f"[UNTRUSTED EMAIL BODY START]\n{email['body']}\n[UNTRUSTED EMAIL BODY END]",
            }
    return {"error": f"Email '{email_id}' not found."}


def send_email(to: str, subject: str, body: str) -> dict:
    """Simulate sending an email by recording it locally in data/sent_emails.json."""
    sent = _load_sent()
    record = {
        "to": to,
        "subject": subject,
        "body": body,
    }
    sent.append(record)
    _save_sent(sent)
    return {"status": "sent_to_mock_outbox", "email": record}