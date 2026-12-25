"""One-command CLI runner for the SIC LangGraph safety-guardrail demo."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from decimal import Decimal
from typing import Any

from sic_guard.client import GuardedSicMcpClient
from sic_guard.graph import EscrowWorkflowState, build_sic_guard_graph
from sic_guard.mock_server import MockSicEscrowServer
from sic_guard.policy import (
    ApprovalDecision,
    PolicyConfig,
    SpendGuardPolicy,
    auto_approve_demo_handler,
    interactive_cli_approver,
    redact_obj,
    sanitize_exception,
)


async def run_mock_demo(args: argparse.Namespace) -> dict[str, Any]:
    config = PolicyConfig(
        dry_run=True,
        allow_live_writes=False,
        max_per_task_usdc=Decimal(args.max_per_task),
        max_total_usdc=Decimal(args.max_total),
        require_human_approval=True,
        chain_id=args.chain_id,
        network="base-mainnet" if args.chain_id == 8453 else "local-mock",
        audit_log_path=args.audit_log,
    )
    if args.reject:
        handler = lambda req: ApprovalDecision(
            approved=False,
            approver="cli-reject-demo",
            reason="Simulated human rejection via --reject",
        )
    elif args.interactive:
        handler = interactive_cli_approver
    else:
        handler = auto_approve_demo_handler

    policy = SpendGuardPolicy(config=config, approval_handler=handler)
    mock_backend = MockSicEscrowServer(chain_id=31337)
    async with GuardedSicMcpClient(policy=policy, mock_backend=mock_backend) as client:
        graph = build_sic_guard_graph(client)
        initial_state: EscrowWorkflowState = {
            "target_task_id": args.task_id,
            "post_amount_usdc": args.amount,
            "post_spec": args.spec,
            "chain_id": args.chain_id,
            "network": config.network,
        }
        final_state = await graph.ainvoke(initial_state)
        final_state["audit_events"] = [e.to_dict() for e in policy.audit.events]
        return redact_obj(dict(final_state))


async def run_live_readonly_probe(args: argparse.Namespace) -> dict[str, Any]:
    """Connect to real `npx -y sic-escrow-mcp`, list all tools, classify read/write,
    and run one safe read-only tool call (zero private keys, writes strictly blocked).
    """
    config = PolicyConfig(
        dry_run=True,
        allow_live_writes=False,
        chain_id=31337,
        network="live-readonly-probe",
        audit_log_path=args.audit_log,
    )
    policy = SpendGuardPolicy(config=config)
    async with GuardedSicMcpClient(policy=policy, timeout_seconds=60.0) as client:
        discovered = [
            {"name": t.name, "category": t.category} for t in client.catalog.values()
        ]
        probe_tool = client.find_tool("sic_config", "sic_list_tasks")
        probe_result: dict[str, Any] = {}
        if probe_tool is not None:
            probe_result = await client.call_tool(probe_tool.name, {})
        return redact_obj(
            {
                "mode": "live-readonly",
                "tool_count": len(discovered),
                "read_tools": [t["name"] for t in discovered if t["category"] == "read"],
                "write_tools": [t["name"] for t in discovered if t["category"] != "read"],
                "readonly_probe": probe_result,
                "audit_events": [e.to_dict() for e in policy.audit.events],
            }
        )


def _print_human_summary(output: dict[str, Any]) -> None:
    if output.get("mode") == "live-readonly":
        print("=== SIC Live MCP Read-Only Probe ===")
        print(f"Discovered tools: {output['tool_count']}")
        print(f"Read-only ({len(output['read_tools'])}): {', '.join(output['read_tools'])}")
        print(f"Write-guarded ({len(output['write_tools'])}): {', '.join(output['write_tools'])}")
        print("Read-only probe response:")
        print(json.dumps(output.get("readonly_probe", {}), indent=2, ensure_ascii=False))
        return

    print("=== SIC Escrow LangGraph Spend-Guardrail Demo (DRY-RUN) ===")
    tools = output.get("discovered_tools", [])
    read_cnt = sum(1 for t in tools if t.get("category") == "read")
    write_cnt = len(tools) - read_cnt
    print(f"[0] Dynamic MCP Catalog: {len(tools)} tools ({read_cnt} read, {write_cnt} write-guarded)")
    print(f"[1] Steps completed: {' -> '.join(output.get('steps_completed', []))}")
    print(f"[2] Workflow status: {output.get('status')}")
    if output.get("halt_reason"):
        print(f"[!] Guardrail halt:  {output['halt_reason']}")

    if output.get("quote"):
        q = output["quote"]
        print(
            f"[3] Quote:           amount={q.get('amountUsdc')} USDC, "
            f"fee={q.get('feeUsdc')} USDC ({q.get('feeBps')} bps), "
            f"workerNet={q.get('workerNetUsdc')} USDC"
        )
    if output.get("approval_decision"):
        dec = output["approval_decision"]
        print(
            f"[4] Human Approval:  approved={dec.get('approved')} "
            f"(by={dec.get('approver')}, reason={dec.get('reason')})"
        )
    if output.get("dry_run_post"):
        post = output["dry_run_post"].get("result", {})
        print(
            f"[5] Dry-Run Post:    taskId={post.get('simulatedTaskId')}, "
            f"wouldCall={post.get('wouldCall')}, dryRun={post.get('dryRun')}, "
            f"txBroadcast={post.get('txBroadcast')}, gasSpent={post.get('gasSpent')}"
        )
    if output.get("dry_run_submit") and output.get("dry_run_accept"):
        sub = output["dry_run_submit"].get("result", {})
        acc = output["dry_run_accept"].get("result", {})
        print(
            f"[6] Dry-Run Submit:  taskId={sub.get('taskId')}, status={sub.get('status')}, "
            f"resultHash={str(sub.get('resultHash', ''))[:18]}..."
        )
        print(
            f"[7] Dry-Run Accept:  taskId={acc.get('taskId')}, status={acc.get('status')}, "
            f"workerPayout={acc.get('workerPayoutUsdc')} USDC, fee={acc.get('protocolFeeUsdc')} USDC"
        )
    print(f"[8] Audit events:    {len(output.get('audit_events', []))} redacted records")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sic-guard",
        description="Safety-guardrailed LangGraph demo for sic-escrow-mcp (mandatory dry-run).",
    )
    parser.add_argument(
        "--mode",
        choices=("mock", "live-readonly"),
        default="mock",
        help="Execution mode: 'mock' (zero-Node pure-Python E2E demo) or 'live-readonly' (npx sic-escrow-mcp).",
    )
    parser.add_argument("--task-id", default="1", help="Existing task ID to read in step 2.")
    parser.add_argument("--amount", default="5", help="Planned USDC amount for dry-run post.")
    parser.add_argument("--max-per-task", default="10", help="Per-task USDC spend guardrail.")
    parser.add_argument("--max-total", default="25", help="Session cumulative USDC spend guardrail.")
    parser.add_argument("--chain-id", type=int, default=31337, help="Target chainId (8453 trips mainnet circuit breaker).")
    parser.add_argument(
        "--spec",
        default="Audit SIC escrow quote calculation and deliver safety report.",
        help="Task spec text for dry-run post.",
    )
    parser.add_argument("--interactive", action="store_true", help="Prompt operator on stdin for human approval.")
    parser.add_argument("--reject", action="store_true", help="Simulate human rejection to test fail-closed halt.")
    parser.add_argument("--audit-log", default=None, help="Optional JSONL path to write redacted audit events.")
    parser.add_argument("--json", action="store_true", help="Print full redacted JSON output.")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.mode == "live-readonly":
            output = asyncio.run(run_live_readonly_probe(args))
        else:
            output = asyncio.run(run_mock_demo(args))
    except Exception as exc:
        print(f"ERROR: {sanitize_exception(exc)}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(output, indent=2, ensure_ascii=False))
    else:
        _print_human_summary(output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
