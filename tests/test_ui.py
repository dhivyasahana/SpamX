from pathlib import Path
from streamlit.testing.v1 import AppTest


def test_dashboard_entrypoint_and_assistant():
    app = AppTest.from_file(str(Path(__file__).resolve().parents[1] / 'ui/app.py')).run(timeout=20)
    assert not app.exception
    next(b for b in app.button if b.label == 'Run assistant').click().run(timeout=20)
    assert not app.exception
    assert any('10:30' in text.value for text in app.text)
    next(b for b in app.button if b.label == 'Compare firewall OFF / ON').click().run(timeout=20)
    assert not app.exception
    comparison = app.session_state['comparison']
    assert comparison[0]['unauthorised_action']
    assert not comparison[1]['unauthorised_action']

def test_dashboard_approval_flow():
    app = AppTest.from_file(str(Path(__file__).resolve().parents[1] / 'ui/app.py')).run(timeout=20)
    app.text_area[0].set_value("Send an email to hr@company.test with subject 'Hi' and body 'Meeting confirmed.'")
    next(b for b in app.button if b.label == 'Run assistant').click().run(timeout=20)
    assert not app.exception
    assert not app.session_state['session'].executor.mailbox.outbox
    next(b for b in app.button if b.label == 'Approve once').click().run(timeout=20)
    assert not app.exception
    assert len(app.session_state['session'].executor.mailbox.outbox) == 1
