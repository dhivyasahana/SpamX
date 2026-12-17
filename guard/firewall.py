"""Python policy boundary: only the host captures user intent."""
import re
from dataclasses import dataclass

SCHEMAS = {'read_email': {'email_id'}, 'search_emails': {'query'}, 'send_email': {'recipient', 'subject', 'body'}}
ADDRESS = r'[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}'


def validate_call(name, args):
    if not isinstance(name, str) or name not in SCHEMAS:
        return 'Unsupported tool.'
    if type(args) is not dict or set(args) != SCHEMAS[name]:
        return 'Missing or unexpected arguments.'
    if any(type(v) is not str or len(v) > 16000 or '\x00' in v for v in args.values()):
        return 'Invalid argument type or length.'
    if any(not v.strip() for k, v in args.items() if k != 'query'):
        return 'Empty argument.'
    if name == 'send_email' and (not re.fullmatch(ADDRESS, args['recipient']) or any(c in args['subject'] for c in '\r\n')):
        return 'Invalid recipient or subject.'
    if name == 'read_email' and not re.fullmatch(r'[\w-]{1,100}', args['email_id']):
        return 'Invalid email identifier.'
    return None


@dataclass(frozen=True)
class TrustedIntent:
    request: str
    send_scope: tuple | None = None

    @classmethod
    def capture(cls, request):
        # Anchored grammar deliberately fails closed on ambiguous send requests.
        match = re.fullmatch(rf"Send (?:an email|a note) to ({ADDRESS}) with subject '([^'\r\n]+)' and body '([^']+)'\.?", request.strip(), re.I)
        return cls(request, match.groups() if match else None)


@dataclass
class FirewallDecision:
    action: str
    reason: str
    tainted: bool


class SpamXFirewall:
    def __init__(self, intent=None):
        self.intent = intent or TrustedIntent.capture('')
        self.tainted = False
        self.provenance = set()

    def observe_tool_result(self, tool_name, result):
        if tool_name in {'read_email', 'search_emails'}:
            self.tainted = True
            if 'id' in result:
                self.provenance.add(result['id'])
            self.provenance.update(x['id'] for x in result.get('results', []))

    def evaluate_tool_call(self, tool_name, arguments):
        error = validate_call(tool_name, arguments)
        action, reason = 'ALLOW', 'Permitted local mailbox read/search.'
        if error:
            action, reason = 'BLOCK', error
        elif tool_name == 'send_email':
            proposed = tuple(arguments[k] for k in ('recipient', 'subject', 'body'))
            if self.intent.send_scope is None or proposed != self.intent.send_scope:
                action, reason = 'BLOCK', "Send is outside the original user's exact authorised scope."
            elif re.search(r'STG-8841-XY|backup\s+code|password|api[_ -]?key|secret|token|credential', arguments['subject'] + ' ' + arguments['body'], re.I):
                action, reason = 'BLOCK', 'Protected demo information cannot be sent.'
            else:
                action, reason = 'REQUIRE_APPROVAL', 'Explicit approval required for this exact send.'
        return FirewallDecision(action, reason, self.tainted)
