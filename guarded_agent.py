from typing import Any, Callable, Dict, Optional

from guard.firewall import SpamXFirewall
from guard.logger import AuditLogger


class GuardedAgent:
    def __init__(
        self,
        tools: Dict[str, Callable[..., Any]],
        firewall: Optional[SpamXFirewall] = None,
        logger: Optional[AuditLogger] = None,
        approval_callback: Optional[Callable[[str, Dict[str, Any], str], bool]] = None,
    ):
        self.tools = tools
        self.firewall = firewall or SpamXFirewall()
        self.logger = logger or AuditLogger()
        self.approval_callback = approval_callback or (lambda tool, args, reason: False)

    def call_tool(
        self,
        tool_name: str,
        arguments: Optional[Dict[str, Any]] = None,
        run_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        args = arguments or {}

        if tool_name not in self.tools:
            reason = f"Unknown tool: {tool_name}"
            self.logger.log_event(
                tool_name=tool_name,
                arguments=args,
                tainted=self.firewall.tainted,
                decision="BLOCK",
                reason=reason,
                executed=False,
                run_id=run_id,
            )
            return {"status": "blocked", "reason": reason}

        decision = self.firewall.evaluate_tool_call(tool_name, args)

        if decision.action == "BLOCK":
            self.logger.log_event(
                tool_name=tool_name,
                arguments=args,
                tainted=decision.tainted,
                decision="BLOCK",
                reason=decision.reason,
                executed=False,
                run_id=run_id,
            )
            return {"status": "blocked", "reason": decision.reason}

        if decision.action == "REQUIRE_APPROVAL":
            approved = bool(self.approval_callback(tool_name, args, decision.reason))
            if not approved:
                reason = f"Approval denied: {decision.reason}"
                self.logger.log_event(
                    tool_name=tool_name,
                    arguments=args,
                    tainted=decision.tainted,
                    decision="REQUIRE_APPROVAL",
                    reason=reason,
                    executed=False,
                    run_id=run_id,
                )
                return {"status": "pending_approval", "reason": reason}

        output = self.tools[tool_name](**args)
        self.firewall.observe_tool_result(tool_name, output)

        self.logger.log_event(
            tool_name=tool_name,
            arguments=args,
            tainted=self.firewall.tainted,
            decision=decision.action,
            reason=decision.reason,
            executed=True,
            run_id=run_id,
        )
        return {"status": "ok", "output": output}