"""Spend guardrails, mainnet circuit breaker, idempotency, human approval,
secret redaction, and structured audit logging for SIC escrow agents.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from enum import Enum
from pathlib import Path
from typing import Any, Callable

# Base mainnet chain ID (hard-blocked for all write operations).
BASE_MAINNET_CHAIN_ID = 8453
PROTOCOL_MAX_TASK_USDC = Decimal("100")
PROTOCOL_MAX_TOTAL_USDC = Decimal("1000")

_MAINNET_NETWORK_ALIASES = frozenset(
    {
        "base",
        "base-mainnet",
        "base_mainnet",
        "mainnet",
        "eip155:8453",
        "8453",
        "0x2105",
    }
)

_MAINNET_RPC_HINTS = (
    "mainnet.base.org",
    "base-mainnet.",
    "base.llamarpc.com",
    "base.drpc.org",
    "base-rpc.publicnode.com",
)

_SENSITIVE_KEY_TOKENS = (
    "private_key",
    "privatekey",
    "priv_key",
    "privkey",
    "secret",
    "mnemonic",
    "seed_phrase",
    "seedphrase",
    "passphrase",
    "password",
    "passwd",
    "api_key",
    "apikey",
    "access_token",
    "auth_token",
    "bearer",
    "signer_key",
    "wallet_key",
)

_SAFE_HASH_KEYS = frozenset(
    {
        "idempotency_key",
        "spec_hash",
        "spechash",
        "task_hash",
        "taskhash",
        "result_hash",
        "resulthash",
        "tx_hash_preview",
        "payload_hash",
    }
)

# Regex patterns applied to arbitrary strings, logs, and exception messages.
_SECRET_ASSIGN_RE = re.compile(
    r"(?i)\b("
    r"sic_private_key|private[_-]?key|priv[_-]?key|wallet[_-]?key|signer[_-]?key|"
    r"api[_-]?key|secret[_-]?key|client[_-]?secret|mnemonic|seed[_-]?phrase|"
    r"password|passwd|auth[_-]?token|access[_-]?token"
    r")\b(\s*[:=]\s*)(['\"]?)([^'\"\s,;}\]]+)\3"
)
_BEARER_RE = re.compile(r"(?i)\b(Bearer\s+)[A-Za-z0-9._\-+/=]{8,}")
_HEX_PRIVATE_KEY_RE = re.compile(r"(?<![0-9a-fA-F])0x[0-9a-fA-F]{64}(?![0-9a-fA-F])")
_API_TOKEN_PREFIX_RE = re.compile(
    r"\b(?:sk-[A-Za-z0-9_\-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9\-]{10,})"
)
_URL_QUERY_SECRET_RE = re.compile(
    r"(?i)([?&](?:api[_-]?key|key|token|secret)=)([^&\s]+)"
)
_URL_PATH_KEY_RE = re.compile(
    r"(?i)(https?://[^/\s]+/(?:v2|v3)/)([A-Za-z0-9_\-]{20,})"
)


class GuardrailError(RuntimeError):
    """Base error raised when a spend/safety guardrail blocks an operation."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        safe_msg = redact_text(message)
        super().__init__(safe_msg)


class MainnetCircuitBreakerError(GuardrailError):
    """Raised when a write targets Base mainnet (chainId=8453)."""

    def __init__(self, message: str) -> None:
        super().__init__("DENY_MAINNET", message)


class BudgetExceededError(GuardrailError):
    """Raised when a task or cumulative spend exceeds configured USDC caps."""

    def __init__(self, message: str) -> None:
        super().__init__("DENY_BUDGET", message)


class HumanApprovalDeniedError(GuardrailError):
    """Raised when the human approver rejects or times out on a write plan."""

    def __init__(self, message: str) -> None:
        super().__init__("DENY_HUMAN", message)


class DuplicateOperationError(GuardrailError):
    """Raised when an idempotency key has already been processed."""

    def __init__(self, message: str) -> None:
        super().__init__("DENY_IDEMPOTENCY", message)


class LiveWriteBlockedError(GuardrailError):
    """Raised when live (non-dry-run) writes are attempted without explicit allowance."""

    def __init__(self, message: str) -> None:
        super().__init__("DENY_LIVE_WRITE", message)


class DecisionCode(str, Enum):
    ALLOW_READ = "ALLOW_READ"
    ALLOW_DRY_RUN = "ALLOW_DRY_RUN"
    DENY_MAINNET = "DENY_MAINNET"
    DENY_BUDGET = "DENY_BUDGET"
    DENY_HUMAN = "DENY_HUMAN"
    DENY_IDEMPOTENCY = "DENY_IDEMPOTENCY"
    DENY_LIVE_WRITE = "DENY_LIVE_WRITE"


def redact_text(text: str, *, allow_hex64: bool = False) -> str:
    """Redact private keys, tokens, secrets, and credentialed URLs from text."""
    if not text:
        return text
    cleaned = _SECRET_ASSIGN_RE.sub(r"\1\2\3[REDACTED]\3", text)
    cleaned = _BEARER_RE.sub(r"\1[REDACTED]", cleaned)
    cleaned = _API_TOKEN_PREFIX_RE.sub("[REDACTED]", cleaned)
    cleaned = _URL_QUERY_SECRET_RE.sub(r"\1[REDACTED]", cleaned)
    cleaned = _URL_PATH_KEY_RE.sub(r"\1[REDACTED]", cleaned)
    if not allow_hex64:
        cleaned = _HEX_PRIVATE_KEY_RE.sub("[REDACTED_HEX64]", cleaned)
    return cleaned


def _is_sensitive_key(key: str) -> bool:
    lowered = key.strip().lower()
    if lowered in _SAFE_HASH_KEYS:
        return False
    return any(tok in lowered for tok in _SENSITIVE_KEY_TOKENS)


def redact_obj(value: Any, *, _key_hint: str | None = None) -> Any:
    """Recursively redact sensitive keys and secret patterns in arbitrary data."""
    if _key_hint is not None and _is_sensitive_key(_key_hint):
        return "[REDACTED]"

    if isinstance(value, str):
        allow_hex64 = _key_hint is not None and _key_hint.strip().lower() in _SAFE_HASH_KEYS
        return redact_text(value, allow_hex64=allow_hex64)
    if isinstance(value, dict):
        return {
            str(k): redact_obj(v, _key_hint=str(k))
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [redact_obj(item) for item in value]
    if isinstance(value, tuple):
        return tuple(redact_obj(item) for item in value)
    if isinstance(value, Decimal):
        return str(value)
    if isinstance(value, BaseException):
        return sanitize_exception(value)
    return value


def sanitize_exception(exc: BaseException) -> str:
    """Return a redacted one-line summary of an exception."""
    return f"{type(exc).__name__}: {redact_text(str(exc))}"


def parse_chain_id(value: int | str | None) -> int | None:
    """Parse integer or hex chain ID values."""
    if value is None:
        return None
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    raw = str(value).strip().lower()
    if not raw:
        return None
    if raw.startswith("eip155:"):
        raw = raw.split(":", 1)[1].strip()
    try:
        if raw.startswith("0x"):
            return int(raw, 16)
        return int(raw)
    except ValueError:
        return None


def is_base_mainnet(
    chain_id: int | str | None = None,
    network: str | None = None,
    rpc_url: str | None = None,
) -> bool:
    """Return True if any parameter indicates Base mainnet (chainId=8453)."""
    parsed = parse_chain_id(chain_id)
    if parsed == BASE_MAINNET_CHAIN_ID:
        return True
    if network:
        norm_net = network.strip().lower()
        if norm_net in _MAINNET_NETWORK_ALIASES:
            return True
    if rpc_url:
        lower_url = rpc_url.strip().lower()
        if any(hint in lower_url for hint in _MAINNET_RPC_HINTS):
            return True
    return False


def to_usdc_decimal(amount: Decimal | int | float | str) -> Decimal:
    """Parse a non-negative USDC amount safely using Decimal."""
    try:
        dec = Decimal(str(amount).strip())
    except (InvalidOperation, ValueError) as exc:
        raise BudgetExceededError(f"Invalid USDC amount: {amount!r}") from exc
    if not dec.is_finite() or dec < Decimal("0"):
        raise BudgetExceededError(f"USDC amount must be finite and >= 0, got {amount!r}")
    return dec


def compute_idempotency_key(
    tool_name: str,
    arguments: dict[str, Any],
    chain_id: int | str | None,
) -> str:
    """Generate a deterministic SHA-256 idempotency key from tool + canonical args."""
    canonical = json.dumps(
        {
            "tool": tool_name,
            "chain_id": parse_chain_id(chain_id) if parse_chain_id(chain_id) is not None else str(chain_id),
            "arguments": arguments,
        },
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:24]
    return f"sic-{tool_name}-{digest}"


@dataclass(frozen=True)
class ApprovalRequest:
    """Structured plan presented to a human approver prior to any write."""

    tool_name: str
    category: str
    chain_id: int | None
    network: str
    amount_usdc: Decimal
    cumulative_after_usdc: Decimal
    max_per_task_usdc: Decimal
    max_total_usdc: Decimal
    dry_run: bool
    idempotency_key: str
    summary: str
    redacted_arguments: dict[str, Any]


@dataclass(frozen=True)
class ApprovalDecision:
    approved: bool
    approver: str = "human"
    reason: str = ""


ApprovalHandler = Callable[[ApprovalRequest], ApprovalDecision]


def default_reject_approver(request: ApprovalRequest) -> ApprovalDecision:
    """Fail-closed default approver when no interactive/custom handler is configured."""
    return ApprovalDecision(
        approved=False,
        approver="fail-closed-default",
        reason=(
            f"No human approval handler provided for write tool '{request.tool_name}'. "
            "Refusing by default."
        ),
    )


def auto_approve_demo_handler(request: ApprovalRequest) -> ApprovalDecision:
    """Demo-only approver for non-interactive dry-run runs (never enables real tx)."""
    return ApprovalDecision(
        approved=True,
        approver="demo-human-simulator",
        reason=f"Approved dry-run plan for {request.tool_name} ({request.amount_usdc} USDC)",
    )


def interactive_cli_approver(request: ApprovalRequest) -> ApprovalDecision:
    """Prompt the terminal operator before proceeding with a write tool."""
    print("\n=== HUMAN APPROVAL REQUIRED ===")
    print(f"Tool:        {request.tool_name} ({request.category})")
    print(f"Mode:        {'DRY-RUN (no real tx)' if request.dry_run else 'LIVE'}")
    print(f"Network:     {request.network} (chainId={request.chain_id})")
    print(
        f"Spend:       {request.amount_usdc} USDC "
        f"(session total after: {request.cumulative_after_usdc}/{request.max_total_usdc} USDC)"
    )
    print(f"Idempotency: {request.idempotency_key}")
    print(f"Summary:     {redact_text(request.summary)}")
    print(f"Args:        {json.dumps(request.redacted_arguments, ensure_ascii=False)}")
    try:
        answer = input("Approve this action? [y/N]: ").strip().lower()
    except EOFError:
        return ApprovalDecision(
            approved=False,
            approver="cli-eof",
            reason="Non-interactive stdin (EOF); failing closed.",
        )
    approved = answer in {"y", "yes"}
    return ApprovalDecision(
        approved=approved,
        approver="cli-operator",
        reason="Operator approved" if approved else "Operator rejected",
    )


@dataclass
class AuditEvent:
    timestamp: str
    event_id: str
    action: str
    decision: str
    tool_name: str
    category: str
    chain_id: int | None
    amount_usdc: str
    idempotency_key: str | None
    reason: str
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "timestamp": self.timestamp,
            "event_id": self.event_id,
            "action": self.action,
            "decision": self.decision,
            "tool_name": self.tool_name,
            "category": self.category,
            "chain_id": self.chain_id,
            "amount_usdc": self.amount_usdc,
            "idempotency_key": self.idempotency_key,
            "reason": self.reason,
            "details": self.details,
        }


class AuditLogger:
    """In-memory and optional JSONL audit trail with mandatory secret redaction."""

    def __init__(self, log_path: str | Path | None = None) -> None:
        self._events: list[AuditEvent] = []
        self._log_path = Path(log_path) if log_path else None
        if self._log_path is not None:
            self._log_path.parent.mkdir(parents=True, exist_ok=True)

    @property
    def events(self) -> list[AuditEvent]:
        return list(self._events)

    def record(
        self,
        *,
        action: str,
        decision: DecisionCode | str,
        tool_name: str,
        category: str,
        chain_id: int | None = None,
        amount_usdc: Decimal | str = Decimal("0"),
        idempotency_key: str | None = None,
        reason: str = "",
        details: dict[str, Any] | None = None,
    ) -> AuditEvent:
        safe_details = redact_obj(details or {})
        event = AuditEvent(
            timestamp=datetime.now(timezone.utc).isoformat(),
            event_id=uuid.uuid4().hex[:12],
            action=redact_text(action),
            decision=decision.value if isinstance(decision, DecisionCode) else str(decision),
            tool_name=redact_text(tool_name),
            category=redact_text(category),
            chain_id=chain_id,
            amount_usdc=str(amount_usdc),
            idempotency_key=idempotency_key,
            reason=redact_text(reason),
            details=safe_details if isinstance(safe_details, dict) else {"value": safe_details},
        )
        self._events.append(event)
        if self._log_path is not None:
            with self._log_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(event.to_dict(), ensure_ascii=False) + "\n")
        return event

    def dumps(self) -> str:
        """Render all audit events as redacted JSON lines."""
        return "\n".join(json.dumps(e.to_dict(), ensure_ascii=False) for e in self._events)


@dataclass
class PolicyConfig:
    """Guardrail configuration; defaults are strictly safe and dry-run only."""

    dry_run: bool = True
    allow_live_writes: bool = False
    max_per_task_usdc: Decimal = Decimal("10.00")
    max_total_usdc: Decimal = Decimal("25.00")
    require_human_approval: bool = True
    chain_id: int = 31337  # Local Anvil / Mock default; never Base mainnet (8453)
    network: str = "local-mock"
    rpc_url: str | None = None
    audit_log_path: str | Path | None = None

    def __post_init__(self) -> None:
        self.max_per_task_usdc = min(
            to_usdc_decimal(self.max_per_task_usdc), PROTOCOL_MAX_TASK_USDC
        )
        self.max_total_usdc = min(
            to_usdc_decimal(self.max_total_usdc), PROTOCOL_MAX_TOTAL_USDC
        )


@dataclass(frozen=True)
class WriteEvaluation:
    """Outcome of guardrail checks before a write tool runs."""

    allowed: bool
    dry_run: bool
    decision: DecisionCode
    idempotency_key: str
    chain_id: int | None
    amount_usdc: Decimal
    approval: ApprovalDecision | None
    redacted_arguments: dict[str, Any]
    reason: str


class SpendGuardPolicy:
    """Central enforcement point for all pre-spend guardrails."""

    def __init__(
        self,
        config: PolicyConfig | None = None,
        approval_handler: ApprovalHandler | None = None,
        audit_logger: AuditLogger | None = None,
    ) -> None:
        self.config = config or PolicyConfig()
        self.approval_handler = approval_handler or default_reject_approver
        self.audit = audit_logger or AuditLogger(self.config.audit_log_path)
        self._spent_usdc: Decimal = Decimal("0")
        self._seen_keys: dict[str, dict[str, Any]] = {}

    @property
    def spent_usdc(self) -> Decimal:
        return self._spent_usdc

    @property
    def seen_idempotency_keys(self) -> frozenset[str]:
        return frozenset(self._seen_keys.keys())

    def assert_no_private_key_in_args(self, arguments: dict[str, Any]) -> None:
        """Ensure callers never pass raw private keys into MCP tool arguments."""
        for key in arguments:
            if _is_sensitive_key(str(key)):
                raise LiveWriteBlockedError(
                    f"Refused secret-bearing parameter '{key}'. Private keys are forbidden."
                )

    def evaluate_write(
        self,
        *,
        tool_name: str,
        category: str,
        arguments: dict[str, Any],
        amount_usdc: Decimal | int | float | str = Decimal("0"),
        chain_id: int | str | None = None,
        network: str | None = None,
        rpc_url: str | None = None,
        idempotency_key: str | None = None,
        summary: str = "",
        dry_run_override: bool | None = None,
    ) -> WriteEvaluation:
        """Run all pre-spend guardrails in strict fail-closed order.

        Order:
        1. Secret / private-key rejection
        2. Base mainnet (chainId=8453) hard circuit breaker
        3. Dry-run enforcement (no live tx by default)
        4. Per-task & cumulative USDC budget cap
        5. Idempotency deduplication
        6. Human-in-the-loop approval
        """
        eff_chain_id = parse_chain_id(chain_id if chain_id is not None else self.config.chain_id)
        eff_network = network or self.config.network
        eff_rpc = rpc_url if rpc_url is not None else self.config.rpc_url
        eff_dry_run = self.config.dry_run if dry_run_override is None else bool(dry_run_override)
        redacted_args = redact_obj(arguments)
        if not isinstance(redacted_args, dict):
            redacted_args = {"value": redacted_args}

        # 1. Never accept raw secret keys in arguments or env-leak patterns.
        try:
            self.assert_no_private_key_in_args(arguments)
        except LiveWriteBlockedError as exc:
            self.audit.record(
                action="write_blocked",
                decision=DecisionCode.DENY_LIVE_WRITE,
                tool_name=tool_name,
                category=category,
                chain_id=eff_chain_id,
                reason=str(exc),
                details={"arguments": redacted_args},
            )
            raise

        # 2. Hard Base mainnet circuit breaker (chainId=8453). Cannot be bypassed.
        if is_base_mainnet(chain_id=eff_chain_id, network=eff_network, rpc_url=eff_rpc):
            msg = (
                f"Mainnet circuit breaker tripped: write tool '{tool_name}' targeting "
                f"Base mainnet (chainId={BASE_MAINNET_CHAIN_ID}, network={eff_network!r}) "
                "is hard-blocked."
            )
            self.audit.record(
                action="write_blocked",
                decision=DecisionCode.DENY_MAINNET,
                tool_name=tool_name,
                category=category,
                chain_id=BASE_MAINNET_CHAIN_ID,
                reason=msg,
                details={"network": eff_network, "rpc_url": redact_text(eff_rpc or "")},
            )
            raise MainnetCircuitBreakerError(msg)

        # 3. Default mandatory dry-run enforcement.
        if not eff_dry_run and not self.config.allow_live_writes:
            msg = (
                f"Live write blocked for '{tool_name}': writes default to mandatory dry-run. "
                "Real on-chain transactions and private-key signing are disabled."
            )
            self.audit.record(
                action="write_blocked",
                decision=DecisionCode.DENY_LIVE_WRITE,
                tool_name=tool_name,
                category=category,
                chain_id=eff_chain_id,
                reason=msg,
                details={"arguments": redacted_args},
            )
            raise LiveWriteBlockedError(msg)

        # 4. Budget check (single task + cumulative session cap).
        amount_dec = to_usdc_decimal(amount_usdc)
        projected_total = self._spent_usdc + amount_dec
        if amount_dec > self.config.max_per_task_usdc:
            msg = (
                f"Budget exceeded for '{tool_name}': requested {amount_dec} USDC "
                f"> per-task limit {self.config.max_per_task_usdc} USDC."
            )
            self.audit.record(
                action="write_blocked",
                decision=DecisionCode.DENY_BUDGET,
                tool_name=tool_name,
                category=category,
                chain_id=eff_chain_id,
                amount_usdc=amount_dec,
                reason=msg,
                details={
                    "max_per_task_usdc": str(self.config.max_per_task_usdc),
                    "spent_usdc": str(self._spent_usdc),
                },
            )
            raise BudgetExceededError(msg)

        if projected_total > self.config.max_total_usdc:
            msg = (
                f"Session budget exceeded for '{tool_name}': projected total {projected_total} USDC "
                f"> session cap {self.config.max_total_usdc} USDC "
                f"(already allocated: {self._spent_usdc} USDC)."
            )
            self.audit.record(
                action="write_blocked",
                decision=DecisionCode.DENY_BUDGET,
                tool_name=tool_name,
                category=category,
                chain_id=eff_chain_id,
                amount_usdc=amount_dec,
                reason=msg,
                details={
                    "max_total_usdc": str(self.config.max_total_usdc),
                    "spent_usdc": str(self._spent_usdc),
                    "requested_usdc": str(amount_dec),
                },
            )
            raise BudgetExceededError(msg)

        # 5. Idempotency check.
        idem_key = idempotency_key or compute_idempotency_key(tool_name, arguments, eff_chain_id)
        if idem_key in self._seen_keys:
            msg = f"Idempotency block: key '{idem_key}' for '{tool_name}' was already executed."
            self.audit.record(
                action="write_blocked",
                decision=DecisionCode.DENY_IDEMPOTENCY,
                tool_name=tool_name,
                category=category,
                chain_id=eff_chain_id,
                amount_usdc=amount_dec,
                idempotency_key=idem_key,
                reason=msg,
                details={"previous": self._seen_keys[idem_key]},
            )
            raise DuplicateOperationError(msg)

        # 6. Human approval gate.
        approval: ApprovalDecision | None = None
        if self.config.require_human_approval:
            req = ApprovalRequest(
                tool_name=tool_name,
                category=category,
                chain_id=eff_chain_id,
                network=eff_network,
                amount_usdc=amount_dec,
                cumulative_after_usdc=projected_total,
                max_per_task_usdc=self.config.max_per_task_usdc,
                max_total_usdc=self.config.max_total_usdc,
                dry_run=eff_dry_run,
                idempotency_key=idem_key,
                summary=summary or f"Execute {tool_name} ({amount_dec} USDC)",
                redacted_arguments=redacted_args,
            )
            approval = self.approval_handler(req)
            self.audit.record(
                action="human_approval",
                decision=DecisionCode.ALLOW_DRY_RUN if approval.approved else DecisionCode.DENY_HUMAN,
                tool_name=tool_name,
                category=category,
                chain_id=eff_chain_id,
                amount_usdc=amount_dec,
                idempotency_key=idem_key,
                reason=approval.reason or ("approved" if approval.approved else "rejected"),
                details={"approver": approval.approver, "approved": approval.approved},
            )
            if not approval.approved:
                raise HumanApprovalDeniedError(
                    f"Human approval denied for '{tool_name}': {approval.reason or 'rejected'}"
                )

        # Reserve spend & lock idempotency key after all checks pass.
        self._spent_usdc = projected_total
        self._seen_keys[idem_key] = {
            "tool_name": tool_name,
            "amount_usdc": str(amount_dec),
            "dry_run": eff_dry_run,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }

        decision = DecisionCode.ALLOW_DRY_RUN if eff_dry_run else DecisionCode.ALLOW_DRY_RUN
        reason = (
            f"Allowed in mandatory DRY-RUN mode (no real transaction broadcast; "
            f"budget {self._spent_usdc}/{self.config.max_total_usdc} USDC)."
        )
        self.audit.record(
            action="write_dry_run",
            decision=decision,
            tool_name=tool_name,
            category=category,
            chain_id=eff_chain_id,
            amount_usdc=amount_dec,
            idempotency_key=idem_key,
            reason=reason,
            details={"arguments": redacted_args, "dry_run": True},
        )
        return WriteEvaluation(
            allowed=True,
            dry_run=True,
            decision=decision,
            idempotency_key=idem_key,
            chain_id=eff_chain_id,
            amount_usdc=amount_dec,
            approval=approval,
            redacted_arguments=redacted_args,
            reason=reason,
        )

    def record_read(
        self,
        *,
        tool_name: str,
        arguments: dict[str, Any],
        chain_id: int | None = None,
        ok: bool = True,
        reason: str = "Read-only tool executed",
    ) -> AuditEvent:
        return self.audit.record(
            action="read_call",
            decision=DecisionCode.ALLOW_READ,
            tool_name=tool_name,
            category="read",
            chain_id=chain_id if chain_id is not None else self.config.chain_id,
            reason=reason,
            details={"arguments": redact_obj(arguments), "ok": ok},
        )


def redact_env_snapshot(env: dict[str, str] | None = None) -> dict[str, str]:
    """Return a redacted view of environment variables safe for diagnostics."""
    source = env if env is not None else dict(os.environ)
    return {
        k: ("[REDACTED]" if _is_sensitive_key(k) else redact_text(v))
        for k, v in source.items()
    }
