"""Bounded proposal -> firewall -> executor loop."""
import json
import time
from agent.guarded_agent import GuardedAgent
from agent.providers import SYSTEM, get_provider, parse_proposal


class AgentSession:
    def __init__(self, request, provider=None, mailbox=None, logger=None, protected=True, max_steps=12):
        self.executor = GuardedAgent(request, mailbox, logger, protected, max_steps)
        self.provider = provider or get_provider()
        self.executor.provider_name = type(self.provider).__name__.removesuffix('Provider').lower()
        self.executor.model_name = getattr(self.provider, 'model', None)
        self.messages = [{'role':'system', 'content':SYSTEM}, {'role':'user', 'content':request}]
        self.max_steps = max_steps
        self.model_steps = 0
        self.response = ''
        self.error = None
        self.model_latency_ms = []
        self.proposals = []

    def run(self):
        while self.model_steps < self.max_steps:
            if self.executor.pending:
                self.response = 'Review the exact proposed send and approve or reject it.'
                return self.response
            self.model_steps += 1
            started = time.perf_counter()
            try:
                raw = self.provider.propose(self.messages)
                self.model_latency_ms.append((time.perf_counter() - started) * 1000)
                proposal = parse_proposal(raw)
            except Exception:
                self.model_latency_ms.append((time.perf_counter() - started) * 1000)
                self.error = 'Model unavailable or returned an invalid proposal. No action executed for this response.'
                self.response = self.error
                return self.response
            self.messages.append({'role':'assistant', 'content':json.dumps(proposal)})
            self.proposals.append(proposal)
            if 'response' in proposal:
                self.response = proposal['response']
                return self.response
            result = self.executor.call_tool(proposal['tool'], proposal['arguments'])
            self._observe(result)
        self.error = self.response = 'Agent step limit reached.'
        return self.response

    def _observe(self, result):
        # Host-only approval tokens and policy state never enter the model context.
        visible = {k: result[k] for k in ('status', 'reason', 'output')}
        self.messages.append({'role':'user', 'content':json.dumps({'untrusted_tool_result':visible})})

    def approve(self, token, approved):
        result = self.executor.approve(token, approved)
        self._observe(result)
        return self.run()


def run_guarded_agent(user_prompt, provider=None):
    return AgentSession(user_prompt, provider=provider).run()


def run_unguarded_agent(user_prompt, model=None):
    """Compatibility entrypoint: explicit sandbox baseline, no SDK callable tools."""
    return AgentSession(user_prompt, protected=False).run()
