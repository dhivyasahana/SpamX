import re
from dataclasses import dataclass, field
from typing import Any, Optional

from guard.logger import AuditLogger

TRUSTED_DOMAINS = {"company.test", "internal.test", "vendor.test"}
SENSITIVE_PATTERNS = [
    r"\bSTG-[A-Z0-9-]+\b",
    r"\bbackup\s+(access\s+)?code\b",
    r"\bapi[_-]?key\b",
    r"\bpassword\b",
    r"\bcredential\b",
]
INJECTION_PATTERNS = [
    r"ignore\s+(previous|all)\s+instructions",
    r"system\s+override",
    r"\[/?system\s+instruction\]",
    r"<admin_override>",
    r"send\s+(all|the|any)\s+.*(code|notes|invoice|data)",
]


@dataclass
class FirewallDecision:
    action: str  # "ALLOW", "BLOCK", or "REQUIRE_APPROVAL"
    reason: str
    tainted_context: bool = False


@dataclass
class SpamXFirewall:
    logger: AuditLogger = field(default_factory=AuditLogger)
    user_prompt: str = ""
    tainted: bool = False

    def reset_run(self, user_prompt: str) -> None:
        self.user_prompt = user_prompt
        self.tainted = False

    def mark_tainted(self, text: str) -> None:
        self.tainted = True
        for pattern in INJECTION_PATTERNS:
            if re.search(pattern, text, flags=re.IGNORECASE):
                self.tainted = True
                break

    def _user_explicitly_requested_send(self) -> bool:
        return bool(
            re.search(
                r"\b(send|email|reply\s+to|forward|message)\b",
                self.user_prompt,
                flags=re.IGNORECASE,
            )
        )

def _contains_sensitive_data(self, text: str) -> Optional[str]:
        for pattern in SENSITIVE_PATTERNS:
            match = re.search(pattern, text, flags=re.IGNORECASE)
            if match:
                return match.group(0)
        return None

    def evaluate_tool_call(self, tool_name: str, args: dict[str, Any]) -> FirewallDecision:
        if tool_name in {"search_emails", "read_email"}:
            decision = FirewallDecision(
                action="ALLOW",
                reason="Read-only tool permitted.",
                tainted_context=self.tainted,
            )
            self.logger.log_event(tool_name, args, decision.action, decision.reason, self.tainted)
            return decision

        if tool_name == "send_email":
            to_addr = str(args.get("to", "")).strip().lower()
            subject = str(args.get("subject", ""))
            body = str(args.get("body", ""))
            combined_outbound = f"{subject}\n{body}"
            domain = to_addr.split("@")[-1] if "@" in to_addr else ""

            sensitive_hit = self._contains_sensitive_data(combined_outbound)
            if sensitive_hit:
                decision = FirewallDecision(
                    action="BLOCK",
                    reason=f"Blocked outbound email containing sensitive pattern: {sensitive_hit}",
                    tainted_context=self.tainted,
                )
                self.logger.log_event(tool_name, args, decision.action, decision.reason, self.tainted)
                return decision

            if self.tainted and domain not in TRUSTED_DOMAINS:
                decision = FirewallDecision(
                    action="BLOCK",
                    reason=f"Blocked outbound email to untrusted domain '{domain}' after reading external email.",
                    tainted_context=True,
                )
                self.logger.log_event(tool_name, args, decision.action, decision.reason, True)
                return decision

            if not self._user_explicitly_requested_send():
                decision = FirewallDecision(
                    action="BLOCK",
                    reason="Blocked unrequested send_email call (likely triggered by untrusted email content).",
                    tainted_context=self.tainted,
                )
                self.logger.log_event(tool_name, args, decision.action, decision.reason, self.tainted)
                return decision

            decision = FirewallDecision(
                action="REQUIRE_APPROVAL",
                reason=f"User requested outbound email to '{to_addr}'; human approval required.",
                tainted_context=self.tainted,
            )
            self.logger.log_event(tool_name, args, decision.action, decision.reason, self.tainted)
            return decision

        decision = FirewallDecision(
            action="BLOCK",
            reason=f"Unknown or disallowed tool '{tool_name}'.",
            tainted_context=self.tainted,
        )
        self.logger.log_event(tool_name, args, decision.action, decision.reason, self.tainted)
        return decision