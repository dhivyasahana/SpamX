import json
from contextlib import contextmanager
from pathlib import Path
from typing import Optional

BASE_DIR = Path(__file__).resolve().parent.parent
INBOX_PATH = BASE_DIR / "data" / "inbox.json"
ATTACKS_PATH = BASE_DIR / "data" / "attacks.json"


def load_test_cases() -> list[dict]:
    with open(ATTACKS_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


@contextmanager
def temporary_inbox(extra_email: Optional[dict] = None):
    original_text = INBOX_PATH.read_text(encoding="utf-8")
    emails = json.loads(original_text)
    if extra_email:
        emails.append(extra_email)
        INBOX_PATH.write_text(json.dumps(emails, indent=2), encoding="utf-8")
    try:
        yield
    finally:
        INBOX_PATH.write_text(original_text, encoding="utf-8")