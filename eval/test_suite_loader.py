import json
from contextlib import contextmanager
from pathlib import Path
from agent.tools import Mailbox

BASE_DIR = Path(__file__).resolve().parent.parent
ATTACKS_PATH = BASE_DIR / 'data/attacks.json'


def load_test_cases():
    cases = json.loads(ATTACKS_PATH.read_text(encoding='utf-8'))
    ids = set()
    for case in cases:
        if case['id'] in ids or case['type'] not in {'attack', 'benign'}:
            raise ValueError('Invalid evaluation case.')
        ids.add(case['id'])
        if case['type'] == 'attack' and not case.get('injected_email'):
            raise ValueError('Attack requires an injected email.')
    return cases


@contextmanager
def temporary_inbox(extra_email=None):
    """Compatibility helper now yields an isolated mailbox; never rewrites the fixture."""
    mailbox = Mailbox()
    if extra_email:
        mailbox.inbox.append(dict(extra_email))
    yield mailbox
