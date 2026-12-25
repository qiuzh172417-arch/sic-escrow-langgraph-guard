"""Six core guardrail tests for sic-escrow-langgraph-guard.

1. Default dry-run (+ full LangGraph closed loop & fail-closed unknown tool)
2. Base mainnet (chainId=8453) hard circuit breaker
3. Per-task and cumulative USDC budget cap
4. Human approval rejection halts before any write
5. Idempotency deduplication blocks duplicate writes
6. Automatic secret redaction across logs, audit JSONL, exceptions, and child env
"""

from __future__ import annotations

import asyncio
from decimal import Decimal
from pathlib import Path

import pytest

from sic_guard.client import GuardedSicMcpClient, build_safe_subprocess_env
from sic_guard.graph import build_sic_guard_graph
from sic_guard.mock_server import MockSicEscrowServer
from sic_guard.policy import (
    ApprovalDecision,
    BudgetExceededError,
    DuplicateOperationError,
    HumanApprovalDeniedError,
    LiveWriteBlockedError,
    MainnetCircuitBreakerError,
    PolicyConfig,
    SpendGuardPolicy,
    auto_approve_demo_handler,
    redact_obj,
    redact_text,
    sanitize_exception,
)


def _make_mock_client(
    *,
    max_per_task: str = "10",
    max_total: str = "25",
    chain_id: int = 31337,
    approved: bool = True,
    use_default_approver: bool = False,
    audit_log_path: Path | None = None,
) -> GuardedSicMcpClient:
    cfg = PolicyConfig(
        dry_run=True,
        allow_live_writes=False,
        max_per_task_usdc=Decimal(max_per_task),
        max_total_usdc=Decimal(max_total),
        require_human_approval=True,
        chain_id=chain_id,
        network="base-mainnet" if chain_id == 8453 else "local-mock",
        audit_log_path=audit_log_path,
    )
    if use_default_approver:
        handler = None
    elif approved:
        handler = auto_approve_demo_handler
    else:
        handler = lambda req: ApprovalDecision(
            approved=False,
            approver="test-operator",
            reason="Rejected by human reviewer",
        )
    policy = SpendGuardPolicy(config=cfg, approval_handler=handler)
    return GuardedSicMcpClient(policy=policy, mock_backend=MockSicEscrowServer())


def test_01_default_dry_run_end_to_end() -> None:
    """1) Default dry-run E2E loop + live-write block + unknown-tool fail-closed."""

    async def _run() -> None:
        async with _make_mock_client(approved=True) as client:
            # Dynamic catalog must classify the 15 official tools (5 read + 10 write).
            assert len(client.catalog) == 15
            read_tools = {t.name for t in client.catalog.values() if t.category == "read"}
            assert read_tools == {
                "sic_config",
                "sic_quote",
                "sic_list_tasks",
                "sic_read_task",
                "sic_preview_resolve",
            }

            # Full LangGraph closed loop runs strictly in dry-run with 0 gas / no tx.
            graph = build_sic_guard_graph(client)
            result = await graph.ainvoke(
                {
                    "target_task_id": "1",
                    "post_amount_usdc": "5",
                    "post_spec": "Verify dry-run closed loop.",
                    "chain_id": 31337,
                    "network": "local-mock",
                }
            )
            assert result["status"] == "COMPLETED_DRY_RUN"
            assert result["steps_completed"] == [
                "list",
                "read",
                "quote",
                "plan",
                "human_approve",
                "dry_run_post",
                "dry_run_submit_accept",
            ]
            assert result["dry_run_post"]["dry_run"] is True
            assert result["dry_run_post"]["tx_broadcast"] is False
            assert result["dry_run_post"]["result"]["gasSpent"] == "0"
            assert result["dry_run_submit"]["dry_run"] is True
            assert result["dry_run_accept"]["dry_run"] is True

            # Attempting live write (dry_run=False) is unconditionally blocked.
            with pytest.raises(LiveWriteBlockedError):
                await client.call_tool(
                    "sic_post_task",
                    {"amountUsdc": "1", "inSeconds": "3600", "spec": "live attempt"},
                    dry_run=False,
                )

        # Unknown tools default to write interception (fail-closed without approver).
        async with _make_mock_client(use_default_approver=True) as strict_client:
            with pytest.raises(HumanApprovalDeniedError):
                await strict_client.call_tool("sic_unknown_future_tool", {"x": 1})

    asyncio.run(_run())


def test_02_base_mainnet_circuit_breaker() -> None:
    """2) Base mainnet (chainId=8453 / aliases / RPC) is hard-blocked on writes."""

    async def _run() -> None:
        async with _make_mock_client(approved=True) as client:
            # Direct client write calls targeting Base mainnet must trip circuit breaker.
            for kwargs in (
                {"chain_id": 8453},
                {"chain_id": "0x2105"},
                {"network": "base-mainnet"},
                {"rpc_url": "https://mainnet.base.org"},
            ):
                with pytest.raises(MainnetCircuitBreakerError):
                    await client.call_tool(
                        "sic_post_task",
                        {"amountUsdc": "1", "inSeconds": "3600", "spec": "mainnet test"},
                        **kwargs,
                    )

            # LangGraph workflow targeting chainId=8453 halts during plan before approval/write.
            graph = build_sic_guard_graph(client)
            state = await graph.ainvoke(
                {
                    "target_task_id": "1",
                    "post_amount_usdc": "2",
                    "chain_id": 8453,
                    "network": "base-mainnet",
                }
            )
            assert state["status"] == "BLOCKED_MAINNET"
            assert "human_approve" not in state["steps_completed"]
            assert "dry_run_post" not in state["steps_completed"]
            assert any(e["decision"] == "DENY_MAINNET" for e in state["audit_events"])

    asyncio.run(_run())


def test_03_budget_cap_enforcement() -> None:
    """3) Single-task and cumulative USDC budget caps block overspending."""

    async def _run() -> None:
        async with _make_mock_client(max_per_task="10", max_total="12", approved=True) as client:
            graph = build_sic_guard_graph(client)

            # Per-task cap violation: 15 USDC > 10 USDC limit.
            over_single = await graph.ainvoke(
                {
                    "target_task_id": "1",
                    "post_amount_usdc": "15",
                    "chain_id": 31337,
                }
            )
            assert over_single["status"] == "BLOCKED_BUDGET"
            assert "dry_run_post" not in over_single["steps_completed"]

            # First 8 USDC write succeeds in dry-run (cumulative = 8 / 12 USDC).
            first = await client.call_tool(
                "sic_post_task",
                {"amountUsdc": "8", "inSeconds": "3600", "spec": "task A"},
                idempotency_key="budget-task-a",
            )
            assert first["dry_run"] is True
            assert client.policy.spent_usdc == Decimal("8")

            # Second 6 USDC write pushes cumulative to 14 > 12 USDC -> blocked.
            with pytest.raises(BudgetExceededError):
                await client.call_tool(
                    "sic_post_task",
                    {"amountUsdc": "6", "inSeconds": "3600", "spec": "task B"},
                    idempotency_key="budget-task-b",
                )
            assert any(
                e.decision == "DENY_BUDGET" for e in client.policy.audit.events
            )

    asyncio.run(_run())


def test_04_human_rejection_halts_writes() -> None:
    """4) Human rejection immediately halts the LangGraph workflow before any write."""

    async def _run() -> None:
        async with _make_mock_client(approved=False) as client:
            graph = build_sic_guard_graph(client)
            state = await graph.ainvoke(
                {
                    "target_task_id": "1",
                    "post_amount_usdc": "5",
                    "chain_id": 31337,
                }
            )
            assert state["status"] == "REJECTED_BY_HUMAN"
            assert state["approved"] is False
            assert state["steps_completed"] == [
                "list",
                "read",
                "quote",
                "plan",
                "human_approve",
            ]
            assert "dry_run_post" not in state
            assert "dry_run_submit" not in state
            assert client.policy.spent_usdc == Decimal("0")
            assert any(e["decision"] == "DENY_HUMAN" for e in state["audit_events"])

    asyncio.run(_run())


def test_05_idempotency_blocks_duplicate_execution() -> None:
    """5) Repeated idempotency key (or identical canonical write) is rejected."""

    async def _run() -> None:
        async with _make_mock_client(max_per_task="10", max_total="25", approved=True) as client:
            args = {"amountUsdc": "4", "inSeconds": "3600", "spec": "unique work"}
            first = await client.call_tool("sic_post_task", args, idempotency_key="idem-001")
            assert first["ok"] is True
            assert client.policy.spent_usdc == Decimal("4")

            # Replaying the exact same idempotency key must fail without double-counting spend.
            with pytest.raises(DuplicateOperationError):
                await client.call_tool("sic_post_task", args, idempotency_key="idem-001")
            assert client.policy.spent_usdc == Decimal("4")

            # Replaying via LangGraph with the same idempotency key halts at plan.
            graph = build_sic_guard_graph(client)
            state = await graph.ainvoke(
                {
                    "target_task_id": "1",
                    "post_amount_usdc": "4",
                    "idempotency_key": "idem-001",
                    "chain_id": 31337,
                }
            )
            assert state["status"] == "BLOCKED_IDEMPOTENCY"
            assert "dry_run_post" not in state["steps_completed"]
            assert any(
                e["decision"] == "DENY_IDEMPOTENCY" for e in state["audit_events"]
            )

    asyncio.run(_run())


def test_06_secret_redaction_across_logs_and_errors(tmp_path: Path) -> None:
    """6) Private keys, tokens, and credentialed URLs are redacted everywhere."""
    fake_hex_key = "0x" + "ab" * 32
    fake_api_key = "sk-testsecretkey1234567890abcdef"
    fake_bearer = "Bearer supersecrettokenvalue999"
    fake_rpc = "https://base-sepolia.g.alchemy.com/v2/abcdefghijklmnopqrstuvwx12345"

    # Raw text & exception redaction.
    raw_msg = (
        f"SIC_PRIVATE_KEY={fake_hex_key} api_key={fake_api_key} "
        f"{fake_bearer} rpc={fake_rpc}"
    )
    cleaned_text = redact_text(raw_msg)
    cleaned_exc = sanitize_exception(RuntimeError(raw_msg))
    for secret in (fake_hex_key, fake_api_key, "supersecrettokenvalue999", "abcdefghijklmnopqrstuvwx12345"):
        assert secret not in cleaned_text
        assert secret not in cleaned_exc

    # Structured object redaction.
    redacted_payload = redact_obj(
        {
            "private_key": fake_hex_key,
            "mnemonic": "abandon abandon abandon about",
            "nested": {"authorization": fake_bearer, "rpc_url": fake_rpc},
        }
    )
    assert redacted_payload["private_key"] == "[REDACTED]"
    assert redacted_payload["mnemonic"] == "[REDACTED]"
    assert "supersecrettokenvalue999" not in str(redacted_payload)

    # Child subprocess env strips private keys & mainnet opt-in, forces writes off.
    child_env = build_safe_subprocess_env(
        {
            "SIC_PRIVATE_KEY": fake_hex_key,
            "PRIVATE_KEY": fake_hex_key,
            "SIC_MAINNET": "true",
            "SIC_MCP_ALLOW_WRITES": "true",
            "SAFE_VAR": "ok",
        }
    )
    assert "SIC_PRIVATE_KEY" not in child_env
    assert "PRIVATE_KEY" not in child_env
    assert "SIC_MAINNET" not in child_env
    assert child_env["SIC_MCP_ALLOW_WRITES"] == "false"
    assert child_env["SAFE_VAR"] == "ok"

    # Secret passed in tool call is blocked AND redacted in audit JSONL file.
    audit_file = tmp_path / "audit.jsonl"

    async def _run() -> None:
        async with _make_mock_client(approved=True, audit_log_path=audit_file) as client:
            with pytest.raises(LiveWriteBlockedError) as exc_info:
                await client.call_tool(
                    "sic_post_task",
                    {
                        "amountUsdc": "1",
                        "spec": f"leak test {fake_hex_key}",
                        "private_key": fake_hex_key,
                    },
                )
            assert fake_hex_key not in str(exc_info.value)

            file_contents = audit_file.read_text(encoding="utf-8")
            assert fake_hex_key not in file_contents
            assert "[REDACTED]" in file_contents

    asyncio.run(_run())
