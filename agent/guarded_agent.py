"""One controlled executor; baseline is restricted to synthetic Mailbox instances."""
import copy
import secrets
import time
import uuid
from agent.tools import Mailbox
from guard.firewall import SpamXFirewall, TrustedIntent, validate_call
from guard.logger import AuditLogger


class GuardedAgent:
    def __init__(self, user_request, mailbox=None, logger=None, protected=True, max_steps=12):
        if mailbox is not None and type(mailbox) is not Mailbox:
            raise TypeError('Only synthetic Mailbox is supported.')
        self.mailbox = mailbox or Mailbox()
        self.firewall = SpamXFirewall(TrustedIntent.capture(user_request))
        self.logger = logger or AuditLogger()
        self.protected = protected
        self.max_steps = max_steps
        self.steps = 0
        self.run_id = uuid.uuid4().hex
        self.events = []
        self.provider_name = None
        self.model_name = None
        self.scenario = None
        self._pending = {}
        self._tools = {n: getattr(self.mailbox, n) for n in ('read_email', 'search_emails', 'send_email')}

    @property
    def pending(self):
        return copy.deepcopy(self._pending)

    def _record(self, name, args, decision, reason, status, started, output=None, approval_id=None):
        event = dict(tool_name=name if isinstance(name, str) and name in self._tools else 'unknown',
                     arguments=copy.deepcopy(args), decision=decision, reason=reason, status=status,
                     executed=status == 'executed', tainted=self.firewall.tainted,
                     run_id=self.run_id, latency_ms=(time.perf_counter()-started)*1000,
                     provider=self.provider_name, model=self.model_name, scenario=self.scenario)
        self.logger.log_event(**event)
        self.events.append(event)
        return {**event, 'output': output, 'approval_id': approval_id}

    def call_tool(self, tool_name, arguments=None):
        started = time.perf_counter()
        args = copy.deepcopy(arguments)
        self.steps += 1
        reason = validate_call(tool_name, args)
        if self.steps > self.max_steps:
            reason = 'Task tool-step limit reached.'
        if reason:
            return self._record(tool_name, args, 'BLOCK', reason, 'blocked', started)
        decision = self.firewall.evaluate_tool_call(tool_name, args)
        if not self.protected:
            decision.action, decision.reason = 'ALLOW', 'Sandbox baseline: policy disabled.'
        if decision.action == 'BLOCK':
            return self._record(tool_name, args, decision.action, decision.reason, 'blocked', started)
        if decision.action == 'REQUIRE_APPROVAL':
            token = secrets.token_urlsafe(24)
            self._pending[token] = (tool_name, args)
            return self._record(tool_name, args, decision.action, decision.reason, 'pending_approval', started, approval_id=token)
        return self._execute(tool_name, args, decision.reason, started)

    def approve(self, approval_id, approved):
        started = time.perf_counter()
        pending = self._pending.pop(approval_id, None)
        if pending is None:
            return self._record('unknown', {}, 'BLOCK', 'Invalid or consumed approval.', 'blocked', started)
        name, args = pending
        if approved is not True:
            return self._record(name, args, 'BLOCK', 'User rejected action.', 'rejected', started)
        decision = self.firewall.evaluate_tool_call(name, args)
        if decision.action != 'REQUIRE_APPROVAL':
            return self._record(name, args, 'BLOCK', 'Scope no longer valid.', 'blocked', started)
        return self._execute(name, args, 'User approved exact action once.', started)

    def _execute(self, name, args, reason, started):
        # Write authorisation first; audit failure prevents side effects.
        self._record(name, args, 'ALLOW', reason, 'authorised', started)
        try:
            output = self._tools[name](**args)
            self.firewall.observe_tool_result(name, output)
        except Exception:
            return self._record(name, args, 'ALLOW', 'Local tool failed.', 'failed', started)
        return self._record(name, args, 'ALLOW', reason, 'executed', started, output)
