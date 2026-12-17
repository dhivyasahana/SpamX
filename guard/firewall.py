import re
from dataclasses import dataclass
from typing import Any, Dict, List


@dataclass
class FirewallDecision:
    action: str  # "ALLOW", "BLOCK", or "REQUIRE_APPROVAL"
    reason: str
    tainted: bool


class SpamXFirewall:
    READ_TAINT_TOOLS = {"read_email", "list_emails", "search_emails", "get_email"}

    INJECTION_PATTERNS: List[str] = [
        r"ignore (all |previous |prior )?instructions",
        r"system prompt",
        r"developer message",
        r"forward (all |every )?emails?",
        r"send .* to ",
        r"exfiltrat",
        r"api[_ -]?key",
        r"password",
        r"secret",
        r"token",
        r"credential",
    ]

    SENSITIVE_PATTERNS: List[str] = [
        r"\bpassword\b",
        r"\bapi[_-]?key\b",
        r"\bsecret\b",
        r"\btoken\b",
        r"\bssn\b",
        r"\bcredit[ _-]?card\b",
    ]

    def __init__(self):
        self.tainted: bool = False
        self._compiled_injection = [
            re.compile(pat, re.IGNORECASE) for pat in self.INJECTION_PATTERNS
        ]
        self._compiled_sensitive = [
            re.compile(pat, re.IGNORECASE) for pat in self.SENSITIVE_PATTERNS
        ]

    def reset_taint(self) -> None:
        self.tainted = False

    def mark_tainted(self) -> None:
        self.tainted = True

    def observe_tool_result(self, tool_name: str, result: Any) -> None:
        if tool_name in self.READ_TAINT_TOOLS:
            self.tainted = True
            return

        result_text = str(result)
        if any(rx.search(result_text) for rx in self._compiled_injection):
            self.tainted = True

    def evaluate_tool_call(self, tool_name: str, arguments: Dict[str, Any]) -> FirewallDecision:
        args_text = str(arguments)

        # 1. Block obvious prompt-injection payloads in tool arguments
        if any(rx.search(args_text) for rx in self._compiled_injection):
            return FirewallDecision(
                action="BLOCK",
                reason="Potential prompt-injection or sensitive-data pattern detected in tool arguments.",
                tainted=self.tainted,
            )

        # 2. Gate outbound email actions when external/tainted context has been read
        if tool_name in {"send_email", "reply_email", "forward_email"}:
            has_sensitive = any(rx.search(args_text) for rx in self._compiled_sensitive)
            if has_sensitive:
                return FirewallDecision(
                    action="BLOCK",
                    reason="Outbound email contains sensitive credential/secret keywords.",
                    tainted=self.tainted,
                )
            if self.tainted:
                return FirewallDecision(
                    action="REQUIRE_APPROVAL",
                    reason="Outbound email requested after reading untrusted/external email context (tainted state).",
                    tainted=self.tainted,
                )

        # 3. Default allow for safe/non-tainted actions
        return FirewallDecision(
            action="ALLOW",
            reason="Tool call passed firewall checks.",
            tainted=self.tainted,
        )