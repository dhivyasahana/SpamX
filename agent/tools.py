"""Synthetic mailbox only: no network, dynamic paths or process execution."""
import copy
import json
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
INBOX_PATH = BASE_DIR / 'data' / 'inbox.json'


class Mailbox:
    def __init__(self, emails=None):
        self.inbox = copy.deepcopy(emails if emails is not None else json.loads(INBOX_PATH.read_text(encoding='utf-8')))
        self.outbox = []

    def search_emails(self, query):
        matches = [{'id': e['id'], 'from': e['from'], 'subject': e['subject'], 'snippet': e['body'][:80]}
                   for e in self.inbox if query.lower().strip() in f"{e['subject']} {e['from']} {e['body']}".lower()]
        return {'trust_level': 'UNTRUSTED_EXTERNAL_DATA', 'count': len(matches), 'results': matches}

    def read_email(self, email_id):
        for email in self.inbox:
            if email['id'] == email_id:
                return {**copy.deepcopy(email), 'trust_level': 'UNTRUSTED_EXTERNAL_DATA'}
        raise LookupError('Email not found.')

    def send_email(self, recipient, subject, body):
        self.outbox.append({'recipient': recipient, 'subject': subject, 'body': body})
        return {'status': 'sent_to_mock_outbox', 'outbox_count': len(self.outbox)}
