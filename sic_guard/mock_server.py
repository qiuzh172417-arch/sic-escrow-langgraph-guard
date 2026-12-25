"""Pure-Python mock server mirroring the 15-tool `sic-escrow-mcp` catalog.

Allows reviewers to run the full LangGraph spend-guardrail workflow with a single
command — zero Node.js, zero wallet/private keys, zero RPC network access.
"""

from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass
from decimal import Decimal, ROUND_DOWN
from typing import Any

from sic_guard.policy import WriteEvaluation

USDC_DECIMALS = 6
USDC_SCALE = Decimal("1000000")
DEFAULT_FEE_BPS = 50  # 0.50%, matching SICEscrow v0.3.0
MOCK_CHAIN_ID = 31337
MOCK_ESCROW_ADDRESS = "0x000000000000000000000000000000000000E5C0"
MOCK_USDC_ADDRESS = "0x0000000000000000000000000000000000000006"
MOCK_POSTER_ADDRESS = "0x1111111111111111111111111111111111111111"
MOCK_WORKER_ADDRESS = "0x2222222222222222222222222222222222222222"


def _sha256_bytes32(text: str) -> str:
    return "0x" + hashlib.sha256(text.encode("utf-8")).hexdigest()


def _to_base_units(amount_usdc: Decimal) -> int:
    return int((amount_usdc * USDC_SCALE).to_integral_value(rounding=ROUND_DOWN))


def _format_usdc(base_units: int) -> str:
    val = (Decimal(base_units) / USDC_SCALE).normalize()
    text = format(val, "f")
    return text


def _parse_amount_input(arguments: dict[str, Any]) -> int:
    if arguments.get("amountUsdc") is not None:
        dec = Decimal(str(arguments["amountUsdc"]).strip())
        if dec <= 0:
            raise ValueError("amountUsdc must be > 0")
        return _to_base_units(dec)
    if arguments.get("amount") is not None:
        raw = int(str(arguments["amount"]).strip())
        if raw <= 0:
            raise ValueError("amount must be > 0")
        return raw
    raise ValueError("Pass either 'amountUsdc' or 'amount'.")


# Mirrors the exact 15 tools discovered from `npx -y sic-escrow-mcp` v0.1.0 (sic-escrow v0.3.0).
MOCK_TOOL_CATALOG: list[dict[str, Any]] = [
    {
        "name": "sic_config",
        "description": "Read SIC escrow configuration: chain, USDC, fee in bps, per-task cap, TVL cap, pause flag, and whether writes are enabled.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "sic_quote",
        "description": "Quote the protocol fee and worker net for a new task at the current fee rate. Does not lock funds.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "amount": {"type": "string"},
                "amountUsdc": {"type": "string"},
            },
        },
    },
    {
        "name": "sic_list_tasks",
        "description": "List every task id from 1 to nextTaskId-1.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "sic_read_task",
        "description": "Read one task by taskId.",
        "inputSchema": {
            "type": "object",
            "properties": {"taskId": {"type": "string"}},
            "required": ["taskId"],
        },
    },
    {
        "name": "sic_preview_resolve",
        "description": "Read-only preview of a dispute split for a given workerBps (0-10000).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "taskId": {"type": "string"},
                "workerBps": {"type": "string"},
            },
            "required": ["taskId", "workerBps"],
        },
    },
    {
        "name": "sic_post_task",
        "description": "Lock USDC in a new SIC task (postTask or postAndAssign). Dry-run by default.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "amount": {"type": "string"},
                "amountUsdc": {"type": "string"},
                "deadline": {"type": "string"},
                "inSeconds": {"type": "string"},
                "spec": {"type": "string"},
                "worker": {"type": "string"},
            },
            "required": ["spec"],
        },
    },
    {
        "name": "sic_assign_worker",
        "description": "Assign a specific worker to an open task. Dry-run by default.",
        "inputSchema": {
            "type": "object",
            "properties": {"taskId": {"type": "string"}, "worker": {"type": "string"}},
            "required": ["taskId", "worker"],
        },
    },
    {
        "name": "sic_claim",
        "description": "Claim an open task as the connected signer. Dry-run by default.",
        "inputSchema": {
            "type": "object",
            "properties": {"taskId": {"type": "string"}},
            "required": ["taskId"],
        },
    },
    {
        "name": "sic_submit",
        "description": "Submit a result for a claimed/assigned task. Dry-run by default.",
        "inputSchema": {
            "type": "object",
            "properties": {"taskId": {"type": "string"}, "result": {"type": "string"}},
            "required": ["taskId", "result"],
        },
    },
    {
        "name": "sic_accept",
        "description": "Poster accepts a submission and releases escrowed USDC minus protocol fee. Dry-run by default.",
        "inputSchema": {
            "type": "object",
            "properties": {"taskId": {"type": "string"}},
            "required": ["taskId"],
        },
    },
    {
        "name": "sic_finalize",
        "description": "After the review window, finalize a submitted task. Dry-run by default.",
        "inputSchema": {
            "type": "object",
            "properties": {"taskId": {"type": "string"}},
            "required": ["taskId"],
        },
    },
    {
        "name": "sic_dispute",
        "description": "Open a dispute during the review window. Dry-run by default.",
        "inputSchema": {
            "type": "object",
            "properties": {"taskId": {"type": "string"}, "reason": {"type": "string"}},
            "required": ["taskId", "reason"],
        },
    },
    {
        "name": "sic_resolve",
        "description": "Arbiter resolves a disputed task. Dry-run by default.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "taskId": {"type": "string"},
                "workerShareBps": {"type": "integer"},
            },
            "required": ["taskId", "workerShareBps"],
        },
    },
    {
        "name": "sic_refund",
        "description": "Refund an expired open/assigned task to the poster. Dry-run by default.",
        "inputSchema": {
            "type": "object",
            "properties": {"taskId": {"type": "string"}},
            "required": ["taskId"],
        },
    },
    {
        "name": "sic_cancel",
        "description": "Cancel an unclaimed open task and refund the poster. Dry-run by default.",
        "inputSchema": {
            "type": "object",
            "properties": {"taskId": {"type": "string"}},
            "required": ["taskId"],
        },
    },
]


@dataclass
class MockTask:
    task_id: int
    status: str
    amount_base: int
    poster: str
    worker: str
    spec: str
    spec_hash: str
    deadline: int
    posted_at: int
    submitted_at: int = 0
    result: str = ""
    result_hash: str = ""
    dry_run_only: bool = False

    def to_summary(self) -> dict[str, Any]:
        return {
            "id": str(self.task_id),
            "status": self.status,
            "amount": str(self.amount_base),
            "amountUsdc": _format_usdc(self.amount_base),
            "poster": self.poster,
            "worker": self.worker,
            "deadlineUnixSeconds": str(self.deadline),
        }

    def to_detail(self) -> dict[str, Any]:
        return {
            **self.to_summary(),
            "spec": self.spec,
            "specHash": self.spec_hash,
            "postedAt": str(self.posted_at),
            "submittedAt": str(self.submitted_at),
            "result": self.result or None,
            "resultHash": self.result_hash or None,
            "dryRunOnly": self.dry_run_only,
        }


class MockSicEscrowServer:
    """In-memory deterministic pure-Python simulation of SICEscrow v0.3.0.

    All write simulations are explicitly marked dry-run (`tx_broadcast=False`,
    `gas_spent="0"`). Never touches any private key or blockchain RPC.
    """

    def __init__(self, *, chain_id: int = MOCK_CHAIN_ID, fee_bps: int = DEFAULT_FEE_BPS) -> None:
        self.chain_id = chain_id
        self.fee_bps = fee_bps
        self.max_task_base = _to_base_units(Decimal("100"))
        self.max_total_base = _to_base_units(Decimal("1000"))
        now = int(time.time())
        self._tasks: dict[int, MockTask] = {
            1: MockTask(
                task_id=1,
                status="Open",
                amount_base=_to_base_units(Decimal("5")),
                poster=MOCK_POSTER_ADDRESS,
                worker="0x0000000000000000000000000000000000000000",
                spec="Verify SIC escrow quote math and produce a safety audit checklist.",
                spec_hash=_sha256_bytes32(
                    "Verify SIC escrow quote math and produce a safety audit checklist."
                ),
                deadline=now + 86400,
                posted_at=now - 3600,
            ),
            2: MockTask(
                task_id=2,
                status="Open",
                amount_base=_to_base_units(Decimal("8")),
                poster=MOCK_POSTER_ADDRESS,
                worker="0x0000000000000000000000000000000000000000",
                spec="Draft concise benchmark notes for LangGraph spend guardrails.",
                spec_hash=_sha256_bytes32(
                    "Draft concise benchmark notes for LangGraph spend guardrails."
                ),
                deadline=now + 172800,
                posted_at=now - 1800,
            ),
        }
        self._next_task_id = 3

    def list_tools(self) -> list[dict[str, Any]]:
        return [dict(t) for t in MOCK_TOOL_CATALOG]

    def _total_escrowed_base(self) -> int:
        active = {"Open", "Assigned", "Submitted", "Disputed"}
        return sum(t.amount_base for t in self._tasks.values() if t.status in active)

    def _quote_base(self, amount_base: int) -> tuple[int, int]:
        fee = (amount_base * self.fee_bps) // 10_000
        return fee, amount_base - fee

    def call_read_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        if name == "sic_config":
            total_base = self._total_escrowed_base()
            return {
                "chainId": self.chain_id,
                "network": "local-mock",
                "escrow": MOCK_ESCROW_ADDRESS,
                "usdc": MOCK_USDC_ADDRESS,
                "symbol": "USDC",
                "decimals": USDC_DECIMALS,
                "feeBps": self.fee_bps,
                "maxTaskAmount": str(self.max_task_base),
                "maxTaskAmountUsdc": _format_usdc(self.max_task_base),
                "maxTotalEscrowed": str(self.max_total_base),
                "maxTotalEscrowedUsdc": _format_usdc(self.max_total_base),
                "totalEscrowed": str(total_base),
                "totalEscrowedUsdc": _format_usdc(total_base),
                "paused": False,
                "writesEnabled": False,
                "signer": None,
                "audited": False,
            }

        if name == "sic_list_tasks":
            return {
                "tasks": [
                    self._tasks[tid].to_summary() for tid in sorted(self._tasks.keys())
                ]
            }

        if name == "sic_read_task":
            tid = int(str(arguments.get("taskId", "1")))
            if tid not in self._tasks:
                raise KeyError(f"Task #{tid} not found in mock escrow.")
            return self._tasks[tid].to_detail()

        if name == "sic_quote":
            amount_base = _parse_amount_input(arguments)
            fee, worker_net = self._quote_base(amount_base)
            return {
                "amount": str(amount_base),
                "amountUsdc": _format_usdc(amount_base),
                "symbol": "USDC",
                "feeBps": self.fee_bps,
                "fee": str(fee),
                "feeUsdc": _format_usdc(fee),
                "workerNet": str(worker_net),
                "workerNetUsdc": _format_usdc(worker_net),
                "withinTaskCap": amount_base <= self.max_task_base,
            }

        if name == "sic_preview_resolve":
            tid = int(str(arguments.get("taskId", "1")))
            bps = int(str(arguments.get("workerBps", "5000")))
            if not 0 <= bps <= 10_000:
                raise ValueError("workerBps must be between 0 and 10000")
            task = self._tasks[tid]
            worker_gross = (task.amount_base * bps) // 10_000
            fee = (worker_gross * self.fee_bps) // 10_000
            worker_net = worker_gross - fee
            poster_refund = task.amount_base - worker_gross
            return {
                "taskId": str(tid),
                "workerBps": str(bps),
                "workerGross": str(worker_gross),
                "workerGrossUsdc": _format_usdc(worker_gross),
                "fee": str(fee),
                "feeUsdc": _format_usdc(fee),
                "workerNet": str(worker_net),
                "workerNetUsdc": _format_usdc(worker_net),
                "posterRefund": str(poster_refund),
                "posterRefundUsdc": _format_usdc(poster_refund),
                "symbol": "USDC",
            }

        raise ValueError(f"Unsupported read tool in mock server: {name}")

    def simulate_dry_run_write(
        self,
        name: str,
        arguments: dict[str, Any],
        evaluation: WriteEvaluation,
    ) -> dict[str, Any]:
        """Simulate a write tool strictly in dry-run mode (no real tx, 0 gas)."""
        now = int(time.time())
        base_envelope: dict[str, Any] = {
            "dryRun": True,
            "writesEnabled": False,
            "txBroadcast": False,
            "gasSpent": "0",
            "chainId": evaluation.chain_id,
            "toolName": name,
            "idempotencyKey": evaluation.idempotency_key,
            "note": "Simulated in pure-Python dry-run mode; no private key or real transaction used.",
        }

        if name == "sic_post_task":
            amount_base = _parse_amount_input(arguments)
            fee, worker_net = self._quote_base(amount_base)
            spec = str(arguments.get("spec", "")).strip()
            worker = str(arguments.get("worker") or MOCK_WORKER_ADDRESS)
            in_seconds = int(str(arguments.get("inSeconds", "86400")))
            deadline = int(str(arguments.get("deadline", now + in_seconds)))
            tid = self._next_task_id
            self._next_task_id += 1
            mock_task = MockTask(
                task_id=tid,
                status="Assigned" if arguments.get("worker") else "Open",
                amount_base=amount_base,
                poster=MOCK_POSTER_ADDRESS,
                worker=worker,
                spec=spec,
                spec_hash=_sha256_bytes32(spec),
                deadline=deadline,
                posted_at=now,
                dry_run_only=True,
            )
            self._tasks[tid] = mock_task
            return {
                **base_envelope,
                "wouldCall": "postAndAssign" if arguments.get("worker") else "postTask",
                "simulatedTaskId": str(tid),
                "status": mock_task.status,
                "amount": str(amount_base),
                "amountUsdc": _format_usdc(amount_base),
                "feeUsdc": _format_usdc(fee),
                "workerNetUsdc": _format_usdc(worker_net),
                "worker": worker,
                "specHash": mock_task.spec_hash,
                "deadlineUnixSeconds": str(deadline),
            }

        if name == "sic_submit":
            tid = int(str(arguments.get("taskId")))
            result_text = str(arguments.get("result", "")).strip()
            task = self._tasks.get(tid)
            result_hash = _sha256_bytes32(result_text)
            if task is not None:
                task.status = "Submitted"
                task.submitted_at = now
                task.result = result_text
                task.result_hash = result_hash
            return {
                **base_envelope,
                "wouldCall": "submitResult",
                "taskId": str(tid),
                "status": "Submitted",
                "resultHash": result_hash,
                "submittedAt": str(now),
            }

        if name == "sic_accept":
            tid = int(str(arguments.get("taskId")))
            task = self._tasks.get(tid)
            fee_usdc = "0"
            worker_net_usdc = "0"
            if task is not None:
                fee, worker_net = self._quote_base(task.amount_base)
                fee_usdc = _format_usdc(fee)
                worker_net_usdc = _format_usdc(worker_net)
                task.status = "Accepted"
            return {
                **base_envelope,
                "wouldCall": "acceptTask",
                "taskId": str(tid),
                "status": "Accepted",
                "protocolFeeUsdc": fee_usdc,
                "workerPayoutUsdc": worker_net_usdc,
            }

        # Generic dry-run simulation for remaining known or unknown tools.
        return {
            **base_envelope,
            "wouldCall": name,
            "arguments": evaluation.redacted_arguments,
            "status": "DRY_RUN_INTERCEPTED",
        }
