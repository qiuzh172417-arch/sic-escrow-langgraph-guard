"""Generic MCP Stdio client & adapter for sic-escrow-mcp with fail-closed guardrails.

- Dynamically discovers the full MCP tool catalog via `list_tools()`.
- Classifies tools into read-only vs. write; unknown tools fail closed as write.
- Resolves `npx` on Windows via `shutil.which("npx")` to avoid FileNotFoundError.
- Strips private-key environment variables before spawning any subprocess.
- Executes read-only tools against the MCP server (live or pure-Python mock) and
  intercepts ALL write / unknown tools behind SpendGuardPolicy (mandatory dry-run).
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import shutil
from contextlib import AsyncExitStack
from dataclasses import dataclass, field
from decimal import Decimal
from pathlib import Path
from typing import Any, Protocol

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from sic_guard.policy import (
    PolicyConfig,
    SpendGuardPolicy,
    WriteEvaluation,
    redact_obj,
    redact_text,
    sanitize_exception,
)

# Keywords that unconditionally force write classification.
_WRITE_KEYWORDS = (
    "post",
    "create",
    "claim",
    "assign",
    "submit",
    "accept",
    "reject",
    "refund",
    "cancel",
    "finalize",
    "dispute",
    "resolve",
    "approve",
    "transfer",
    "withdraw",
    "deposit",
    "pay",
    "settle",
    "sign",
    "send",
    "broadcast",
    "execute",
    "deploy",
    "mint",
    "burn",
    "update",
    "delete",
    "write",
    "fund",
    "release",
)

# Explicit allowlist patterns for read-only tools (fail-closed: anything else is write).
_READONLY_NAME_PATTERNS = (
    re.compile(r"^(?:sic_)?(?:list|get|read|quote|status|info|config|balance|balances|estimate|check|verify|count|search|inspect|describe|preview|help|health|version|fee|fees|protocol|network|chain|contract|stats|summary|tasks?)(?:$|_)"),
    re.compile(r"^(?:sic_)?task_(?:info|detail|details|status|get|read|list)$"),
    re.compile(r"^(?:sic_)?(?:get|read|list|fetch|query|lookup|quote|estimate|check|view)_"),
)

# Explicit read-only preview prefixes that take precedence over inner action words
# (e.g. `sic_preview_resolve` is strictly read-only, while `sic_resolve` is a write).
_READONLY_PREFIX_EXACT = (
    "sic_preview_",
    "preview_",
    "sic_quote",
    "quote_",
    "sic_read_",
    "sic_list_",
    "sic_config",
)

# Environment variables stripped before spawning MCP subprocesses so no private key
# or accidental mainnet/write opt-in leaks to child processes.
_STRIPPED_ENV_PATTERNS = (
    "PRIVATE_KEY",
    "PRIV_KEY",
    "MNEMONIC",
    "SEED_PHRASE",
    "WALLET_KEY",
    "SIGNER_KEY",
    "SECRET_KEY",
    "SIC_MAINNET",
)


@dataclass(frozen=True)
class DiscoveredTool:
    """Normalized metadata for a dynamically discovered MCP tool."""

    name: str
    description: str
    input_schema: dict[str, Any]
    category: str  # "read" | "write" | "unknown_as_write"
    annotations: dict[str, Any] = field(default_factory=dict)

    @property
    def is_read_only(self) -> bool:
        return self.category == "read"


def classify_tool(
    name: str,
    description: str = "",
    annotations: dict[str, Any] | None = None,
    *,
    known_in_catalog: bool = True,
) -> str:
    """Classify a tool dynamically as 'read', 'write', or 'unknown_as_write'.

    Fail-closed rule:
    - Any tool not in the discovered catalog -> 'unknown_as_write'.
    - Any tool whose name contains a write/state-mutating keyword -> 'write'.
    - Any tool whose MCP annotation explicitly marks destructive or non-readonly -> 'write'.
    - Only tools matching explicit read-only annotations or allowlist patterns -> 'read'.
    - Everything else -> 'unknown_as_write'.
    """
    if not known_in_catalog:
        return "unknown_as_write"

    norm_name = name.strip().lower()
    tokens = [tok for tok in re.split(r"[^a-z0-9]+", norm_name) if tok]
    ann = annotations or {}

    if ann.get("destructiveHint") is True:
        return "write"
    if ann.get("readOnlyHint") is False:
        return "write"

    # Explicit read-only preview/quote/read/list/config prefixes (e.g. sic_preview_resolve).
    if any(norm_name == p or norm_name.startswith(p) for p in _READONLY_PREFIX_EXACT):
        return "read"

    # Explicit write verbs win over everything else.
    if any(tok in _WRITE_KEYWORDS for tok in tokens):
        return "write"

    # If the MCP server explicitly annotated readOnlyHint=True and no write keyword exists.
    if ann.get("readOnlyHint") is True:
        return "read"

    # Explicit read-only naming allowlist.
    if any(pattern.search(norm_name) for pattern in _READONLY_NAME_PATTERNS):
        return "read"

    # Unknown / unclassified tools default to write interception (fail-closed).
    return "unknown_as_write"


def resolve_npx_executable(explicit_path: str | None = None) -> str:
    """Resolve `npx` safely on Windows & POSIX via `shutil.which`.

    On Windows, PowerShell execution policy can block `.ps1` shims; prefer `.cmd`
    if `shutil.which("npx")` resolves to a `.ps1` file.
    """
    if explicit_path:
        resolved = shutil.which(explicit_path) or (
            explicit_path if Path(explicit_path).exists() else None
        )
        if not resolved:
            raise FileNotFoundError(f"Configured npx executable not found: {explicit_path}")
        return resolved

    candidate = shutil.which("npx")
    if candidate:
        if candidate.lower().endswith(".ps1"):
            cmd_sibling = Path(candidate).with_suffix(".cmd")
            if cmd_sibling.exists():
                return str(cmd_sibling)
        return candidate

    fallback_cmd = shutil.which("npx.cmd")
    if fallback_cmd:
        return fallback_cmd

    raise FileNotFoundError(
        "Could not locate 'npx' via shutil.which('npx'). "
        "Install Node.js or run in '--mode mock' (zero-Node pure-Python demo)."
    )


def build_safe_subprocess_env(extra_env: dict[str, str] | None = None) -> dict[str, str]:
    """Build a child-process environment with private-key variables stripped."""
    env: dict[str, str] = {}
    for k, v in os.environ.items():
        upper = k.upper()
        if any(pat in upper for pat in _STRIPPED_ENV_PATTERNS):
            continue
        env[k] = v
    if extra_env:
        for k, v in extra_env.items():
            upper = k.upper()
            if any(pat in upper for pat in _STRIPPED_ENV_PATTERNS):
                continue
            env[k] = v
    # Always force server-side dry-run/read-only mode as defense-in-depth.
    env["SIC_MCP_ALLOW_WRITES"] = "false"
    return env


class MockBackendProtocol(Protocol):
    """Interface for pure-Python local mock backend (zero Node/wallet/network)."""

    def list_tools(self) -> list[dict[str, Any]]: ...

    def call_read_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]: ...

    def simulate_dry_run_write(
        self,
        name: str,
        arguments: dict[str, Any],
        evaluation: WriteEvaluation,
    ) -> dict[str, Any]: ...


def _extract_mcp_result(raw_result: Any) -> dict[str, Any]:
    """Normalize an MCP CallToolResult into a JSON-serializable dict."""
    is_error = bool(getattr(raw_result, "isError", False))
    structured = getattr(raw_result, "structuredContent", None)
    if structured is not None:
        return {"is_error": is_error, "data": redact_obj(structured)}

    texts: list[str] = []
    for block in getattr(raw_result, "content", []) or []:
        text = getattr(block, "text", None)
        if text is not None:
            texts.append(text)
        else:
            texts.append(str(block))
    joined = "\n".join(texts).strip()
    if joined:
        try:
            parsed = json.loads(joined)
            return {"is_error": is_error, "data": redact_obj(parsed), "raw_text": redact_text(joined)}
        except json.JSONDecodeError:
            return {"is_error": is_error, "data": redact_text(joined), "raw_text": redact_text(joined)}
    return {"is_error": is_error, "data": {}}


def _extract_amount_usdc(arguments: dict[str, Any], explicit_amount: Decimal | int | float | str | None) -> Decimal:
    if explicit_amount is not None:
        return Decimal(str(explicit_amount))
    for key in ("amount_usdc", "amountUsdc", "amount", "budget_usdc", "reward_usdc", "reward", "usdc"):
        if key in arguments and arguments[key] is not None:
            raw = str(arguments[key]).strip().lower().replace("usdc", "").strip()
            try:
                return Decimal(raw)
            except Exception:
                continue
    return Decimal("0")


class GuardedSicMcpClient:
    """Universal MCP client adapter with dynamic tool discovery and spend guardrails.

    Supports two backends:
    - Live Stdio MCP server (`npx -y sic-escrow-mcp`) via `mcp.client.stdio`.
    - Pure-Python local mock backend (`sic_guard.mock_server.MockSicEscrowServer`) for
      deterministic zero-Node, zero-wallet, zero-network demos and tests.
    """

    def __init__(
        self,
        *,
        policy: SpendGuardPolicy | None = None,
        mock_backend: MockBackendProtocol | None = None,
        command: str | None = None,
        args: list[str] | None = None,
        env: dict[str, str] | None = None,
        timeout_seconds: float = 45.0,
    ) -> None:
        self.policy = policy or SpendGuardPolicy(PolicyConfig())
        self.mock_backend = mock_backend
        self.command = command
        self.args = args if args is not None else ["-y", "sic-escrow-mcp"]
        self.extra_env = env
        self.timeout_seconds = timeout_seconds

        self._exit_stack: AsyncExitStack | None = None
        self._session: ClientSession | None = None
        self._catalog: dict[str, DiscoveredTool] = {}

    @property
    def is_mock(self) -> bool:
        return self.mock_backend is not None

    @property
    def catalog(self) -> dict[str, DiscoveredTool]:
        return dict(self._catalog)

    async def __aenter__(self) -> GuardedSicMcpClient:
        await self.connect()
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.close()

    async def connect(self) -> list[DiscoveredTool]:
        """Connect to the backend (mock or live Stdio MCP) and discover all tools."""
        if self.mock_backend is not None:
            return self._load_mock_catalog()

        resolved_cmd = self.command or resolve_npx_executable()
        safe_env = build_safe_subprocess_env(self.extra_env)
        server_params = StdioServerParameters(
            command=resolved_cmd,
            args=self.args,
            env=safe_env,
        )
        self._exit_stack = AsyncExitStack()
        try:
            read_stream, write_stream = await self._exit_stack.enter_async_context(
                stdio_client(server_params)
            )
            self._session = await self._exit_stack.enter_async_context(
                ClientSession(read_stream, write_stream)
            )
            await asyncio.wait_for(self._session.initialize(), timeout=self.timeout_seconds)
            return await self.discover_tools()
        except Exception as exc:
            await self.close()
            raise RuntimeError(
                f"Failed to connect to MCP server ({resolved_cmd}): {sanitize_exception(exc)}"
            ) from exc

    async def close(self) -> None:
        if self._exit_stack is not None:
            await self._exit_stack.aclose()
            self._exit_stack = None
            self._session = None

    def _load_mock_catalog(self) -> list[DiscoveredTool]:
        assert self.mock_backend is not None
        self._catalog.clear()
        discovered: list[DiscoveredTool] = []
        for raw in self.mock_backend.list_tools():
            ann = raw.get("annotations") or {}
            category = classify_tool(
                raw["name"],
                raw.get("description", ""),
                ann,
                known_in_catalog=True,
            )
            tool = DiscoveredTool(
                name=raw["name"],
                description=raw.get("description", ""),
                input_schema=raw.get("inputSchema", {}),
                category=category,
                annotations=ann,
            )
            self._catalog[tool.name] = tool
            discovered.append(tool)
        self.policy.audit.record(
            action="tool_discover",
            decision="ALLOW_READ",
            tool_name="*",
            category="read",
            chain_id=self.policy.config.chain_id,
            reason=f"Discovered {len(discovered)} tools from pure-Python mock backend",
            details={
                "read_tools": [t.name for t in discovered if t.category == "read"],
                "write_tools": [t.name for t in discovered if t.category != "read"],
            },
        )
        return discovered

    async def discover_tools(self) -> list[DiscoveredTool]:
        """Dynamically fetch the full tool catalog from the MCP server."""
        if self.mock_backend is not None:
            return self._load_mock_catalog()
        if self._session is None:
            raise RuntimeError("Client is not connected. Call connect() first.")

        res = await asyncio.wait_for(self._session.list_tools(), timeout=self.timeout_seconds)
        self._catalog.clear()
        discovered: list[DiscoveredTool] = []
        for raw in getattr(res, "tools", []) or []:
            ann_obj = getattr(raw, "annotations", None)
            if ann_obj is not None and hasattr(ann_obj, "model_dump"):
                ann = ann_obj.model_dump()
            elif isinstance(ann_obj, dict):
                ann = ann_obj
            else:
                ann = {}
            category = classify_tool(
                raw.name,
                getattr(raw, "description", "") or "",
                ann,
                known_in_catalog=True,
            )
            schema = (
                getattr(raw, "input_schema", None)
                or getattr(raw, "inputSchema", None)
                or {}
            )
            tool = DiscoveredTool(
                name=raw.name,
                description=getattr(raw, "description", "") or "",
                input_schema=schema if isinstance(schema, dict) else {},
                category=category,
                annotations=ann,
            )
            self._catalog[tool.name] = tool
            discovered.append(tool)

        self.policy.audit.record(
            action="tool_discover",
            decision="ALLOW_READ",
            tool_name="*",
            category="read",
            chain_id=self.policy.config.chain_id,
            reason=f"Discovered {len(discovered)} tools from live MCP server",
            details={
                "read_tools": [t.name for t in discovered if t.category == "read"],
                "write_tools": [t.name for t in discovered if t.category != "read"],
            },
        )
        return discovered

    def find_tool(self, *candidates: str) -> DiscoveredTool | None:
        """Look up a tool by exact name or normalized keyword fallback."""
        for cand in candidates:
            if cand in self._catalog:
                return self._catalog[cand]
        lowered_map = {k.lower(): v for k, v in self._catalog.items()}
        for cand in candidates:
            if cand.lower() in lowered_map:
                return lowered_map[cand.lower()]
        for cand in candidates:
            token = cand.lower()
            for name, tool in self._catalog.items():
                if token in name.lower():
                    return tool
        return None

    async def call_tool(
        self,
        tool_name: str,
        arguments: dict[str, Any] | None = None,
        *,
        amount_usdc: Decimal | int | float | str | None = None,
        chain_id: int | str | None = None,
        network: str | None = None,
        rpc_url: str | None = None,
        idempotency_key: str | None = None,
        summary: str = "",
        dry_run: bool | None = None,
    ) -> dict[str, Any]:
        """Invoke a tool through the universal read/write guardrail router.

        - Discovered `read` tools execute directly against the backend.
        - Discovered `write` tools AND any unknown tool (`unknown_as_write`) are
          routed through `SpendGuardPolicy.evaluate_write(...)` and NEVER sent as
          real on-chain transactions.
        """
        args = dict(arguments or {})
        tool = self._catalog.get(tool_name)
        if tool is None:
            category = classify_tool(tool_name, known_in_catalog=False)
        else:
            category = tool.category

        # Read-only path: safe to call backend directly, still audited & redacted.
        if category == "read":
            self.policy.assert_no_private_key_in_args(args)
            if self.mock_backend is not None:
                result = self.mock_backend.call_read_tool(tool_name, args)
                self.policy.record_read(
                    tool_name=tool_name,
                    arguments=args,
                    chain_id=self.policy.config.chain_id,
                    ok=True,
                )
                return {
                    "ok": True,
                    "mode": "mock",
                    "category": "read",
                    "dry_run": False,
                    "tool_name": tool_name,
                    "result": redact_obj(result),
                }

            if self._session is None:
                raise RuntimeError("Live MCP session is not connected.")
            try:
                raw_res = await asyncio.wait_for(
                    self._session.call_tool(tool_name, args),
                    timeout=self.timeout_seconds,
                )
                normalized = _extract_mcp_result(raw_res)
                self.policy.record_read(
                    tool_name=tool_name,
                    arguments=args,
                    chain_id=self.policy.config.chain_id,
                    ok=not normalized["is_error"],
                )
                return {
                    "ok": not normalized["is_error"],
                    "mode": "live",
                    "category": "read",
                    "dry_run": False,
                    "tool_name": tool_name,
                    "result": normalized,
                }
            except Exception as exc:
                safe_err = sanitize_exception(exc)
                self.policy.record_read(
                    tool_name=tool_name,
                    arguments=args,
                    chain_id=self.policy.config.chain_id,
                    ok=False,
                    reason=safe_err,
                )
                raise RuntimeError(f"Read tool '{tool_name}' failed: {safe_err}") from exc

        # Write & unknown-tool path: strict pre-spend guardrail interception.
        eff_amount = _extract_amount_usdc(args, amount_usdc)
        evaluation = self.policy.evaluate_write(
            tool_name=tool_name,
            category=category,
            arguments=args,
            amount_usdc=eff_amount,
            chain_id=chain_id,
            network=network,
            rpc_url=rpc_url,
            idempotency_key=idempotency_key,
            summary=summary or f"Guarded write '{tool_name}'",
            dry_run_override=dry_run,
        )

        # Mandatory dry-run interception: NEVER broadcast real tx or call live write tools.
        if self.mock_backend is not None:
            simulated = self.mock_backend.simulate_dry_run_write(tool_name, args, evaluation)
        else:
            simulated = {
                "status": "DRY_RUN_SIMULATED",
                "tx_broadcast": False,
                "gas_spent": "0",
                "tool_name": tool_name,
                "category": category,
                "chain_id": evaluation.chain_id,
                "amount_usdc": str(evaluation.amount_usdc),
                "idempotency_key": evaluation.idempotency_key,
                "arguments": evaluation.redacted_arguments,
                "note": "Write intercepted by local SpendGuardPolicy; live MCP write was NOT invoked.",
            }

        return {
            "ok": True,
            "mode": "mock" if self.mock_backend is not None else "live-guarded",
            "category": category,
            "dry_run": True,
            "tx_broadcast": False,
            "tool_name": tool_name,
            "idempotency_key": evaluation.idempotency_key,
            "decision": evaluation.decision.value,
            "result": redact_obj(simulated),
        }
