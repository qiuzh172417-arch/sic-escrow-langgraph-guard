# `sic-escrow-langgraph-guard`

Safety-first **Python LangGraph** integration for **[SIC](https://github.com/siccfo/sic-escrow)** (`npx -y sic-escrow-mcp`) — putting deterministic **pre-spend guardrails** in front of autonomous agents before a single USDC moves.

- **Upstream protocol:** [siccfo/sic-escrow](https://github.com/siccfo/sic-escrow) (USDC task escrow for AI agents on Base, capped at 100 USDC/task and 1,000 USDC TVL, AI-reviewed / unaudited)
- **Live task board (read-only, no wallet):** [https://siccfo.github.io/sic-escrow/](https://siccfo.github.io/sic-escrow/)
- **Published MCP server:** `npx -y sic-escrow-mcp`
- **License:** MIT

---

## One-Command Zero-Dependency Demo (No Node, No Wallet, No Network)

```bash
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -e ".[dev]"   # Windows: .venv\Scripts\python.exe
.venv/bin/python -m sic_guard
```

On Windows PowerShell:

```powershell
uv venv --python 3.12 .venv
uv pip install --python .venv\Scripts\python.exe -e ".[dev]"
.venv\Scripts\python.exe -m sic_guard
```

### Example Output

```text
=== SIC Escrow LangGraph Spend-Guardrail Demo (DRY-RUN) ===
[0] Dynamic MCP Catalog: 15 tools (5 read, 10 write-guarded)
[1] Steps completed: list -> read -> quote -> plan -> human_approve -> dry_run_post -> dry_run_submit_accept
[2] Workflow status: COMPLETED_DRY_RUN
[3] Quote:           amount=5 USDC, fee=0.025 USDC (50 bps), workerNet=4.975 USDC
[4] Human Approval:  approved=True (by=demo-human-simulator, reason=Approved dry-run plan for sic_post_task (5 USDC))
[5] Dry-Run Post:    taskId=3, wouldCall=postAndAssign, dryRun=True, txBroadcast=False, gasSpent=0
[6] Dry-Run Submit:  taskId=3, status=Submitted, resultHash=0x8fd8865559e9e9bc...
[7] Dry-Run Accept:  taskId=3, status=Accepted, workerPayout=4.975 USDC, fee=0.025 USDC
[8] Audit events:    11 redacted records
```

Try triggering guardrails directly from the CLI:

```bash
# Base mainnet (chainId=8453) hard circuit breaker
.venv/bin/python -m sic_guard --chain-id 8453

# Overspend budget guardrail (50 USDC > default 10 USDC per-task cap)
.venv/bin/python -m sic_guard --amount 50

# Human-in-the-loop rejection (halts before any write)
.venv/bin/python -m sic_guard --reject

# Interactive terminal human approval prompt [y/N]
.venv/bin/python -m sic_guard --interactive

# Live read-only discovery & probe against real `npx -y sic-escrow-mcp` (zero private keys)
.venv/bin/python -m sic_guard --mode live-readonly
```

---

## Architecture

### Single Closed-Loop LangGraph State Machine (`sic_guard/graph.py`)

```text
START
  └─▶ list_tasks (read: sic_list_tasks)
        └─▶ read_task (read: sic_read_task)
              └─▶ quote_task (read: sic_quote)
                    └─▶ build_plan (preflight: mainnet 8453 breaker + budget cap + idempotency)
                          ├─[BLOCKED]──────────────────────────────▶ END
                          └─▶ human_approve (fail-closed operator gate)
                                ├─[REJECTED]───────────────────────▶ END
                                └─▶ dry_run_post (guarded dry-run: sic_post_task)
                                      └─▶ dry_run_submit_accept (guarded dry-run: sic_submit + sic_accept)
                                            └─▶ END
```

### Universal Dynamic MCP Adapter (`sic_guard/client.py`)

Instead of hardcoding 15 manual tool wrappers, `GuardedSicMcpClient` dynamically calls `list_tools()` over MCP Stdio (`mcp.client.stdio`) and classifies every discovered tool at runtime:

- **5 Read-Only Tools (allowed directly, still audited & redacted):**
  `sic_config`, `sic_quote`, `sic_list_tasks`, `sic_read_task`, `sic_preview_resolve`
- **10 Write Tools (intercepted behind `SpendGuardPolicy`):**
  `sic_post_task`, `sic_assign_worker`, `sic_claim`, `sic_submit`, `sic_accept`, `sic_finalize`, `sic_dispute`, `sic_resolve`, `sic_refund`, `sic_cancel`
- **Unknown / Injected Tools:** fail closed as `unknown_as_write` and are intercepted by the full write guardrail stack.
- **Windows `npx` Safety:** resolves `npx` via `shutil.which("npx")` (with automatic `.ps1` → `.cmd` fallback on Windows) to prevent `FileNotFoundError` and PowerShell execution-policy errors.

---

## Pre-Spend Safety Guardrails (`sic_guard/policy.py`)

| Guardrail | Enforcement Behavior |
| :--- | :--- |
| **Mandatory `dry-run` Default** | All write operations default to `dry_run=True` (`txBroadcast=False`, `gasSpent="0"`). Attempting `dry_run=False` without explicit opt-in raises `LiveWriteBlockedError`. Never loads private keys or pays gas. |
| **Base Mainnet Circuit Breaker** | Hard-blocks any write targeting Base mainnet (`chainId=8453`, `"0x2105"`, `"base-mainnet"`, or `mainnet.base.org`), raising `MainnetCircuitBreakerError`. |
| **USDC Budget Caps** | Enforces both per-task (`max_per_task_usdc`, default `10`) and cumulative session (`max_total_usdc`, default `25`) limits, clamped to SIC protocol ceilings (100 / 1,000 USDC). |
| **Human-in-the-Loop Approval** | Fail-closed default (`default_reject_approver`). Any rejection halts the LangGraph workflow at `human_approve` before reaching write nodes. |
| **Idempotency Protection** | Deterministic SHA-256 keys (or caller-supplied keys) block duplicate retries from double-posting or double-counting budget (`DuplicateOperationError`). |
| **Secret Redaction & Audit Trail** | Automatically redacts `0x` 64-hex private keys, API keys (`sk-...`), Bearer tokens, credentialed RPC URLs, and sensitive dict keys across logs, audit JSONL files, and exceptions. Child subprocess envs strip `SIC_PRIVATE_KEY`, `PRIVATE_KEY`, `MNEMONIC`, and `SIC_MAINNET`, and force `SIC_MCP_ALLOW_WRITES=false`. |

---

## Repository Structure

```text
sic-escrow-langgraph-guard/
├── sic_guard/
│   ├── __init__.py       # Package metadata
│   ├── __main__.py       # Enables `python -m sic_guard`
│   ├── policy.py         # Budget cap, mainnet 8453 breaker, idempotency, human approval, redaction & audit log
│   ├── client.py         # Universal MCP Stdio adapter (dynamic tool catalog, Windows shutil.which npx, write interception)
│   ├── graph.py          # LangGraph StateGraph closed loop
│   ├── mock_server.py    # Pure-Python 15-tool SIC mock server (zero Node / wallet / network)
│   └── cli.py            # One-command demo & live read-only probe CLI
├── tests/
│   └── test_guardrails.py # 6 focused guardrail tests
├── pyproject.toml        # Python >=3.12 packaging (langgraph, mcp, pytest)
├── PROPOSAL.md           # Ready-to-post English proposal for siccfo/sic-escrow#111
├── README.md             # Architecture, guardrails, and one-command demo guide
└── LICENSE               # MIT License
```

---

## Running the 6 Core Guardrail Tests

```bash
.venv/bin/python -m pytest -v
```

Covered tests in `tests/test_guardrails.py`:
1. `test_01_default_dry_run_end_to_end` — default dry-run E2E loop, live-write block, unknown-tool fail-closed.
2. `test_02_base_mainnet_circuit_breaker` — Base mainnet (`chainId=8453`) hard block across direct calls and LangGraph.
3. `test_03_budget_cap_enforcement` — single-task and cumulative USDC spend caps.
4. `test_04_human_rejection_halts_writes` — human rejection stops execution before any write node.
5. `test_05_idempotency_blocks_duplicate_execution` — duplicate idempotency keys blocked without double-counting.
6. `test_06_secret_redaction_across_logs_and_errors` — secret redaction across text, exceptions, audit JSONL, and subprocess env.

---

## Safety & Disclosures

- Placeholder addresses only (`0x1111...1111`, `0x2222...2222`) are used in mock simulations and docs. Never paste real private keys into code, prompts, or config files.
- This project uses `uv venv --python 3.12` to guarantee clean `langgraph` + `mcp` wheel installation without Python 3.14 dependency issues.
- Upstream [SIC](https://github.com/siccfo/sic-escrow) is experimental, AI-reviewed only (not independently audited), and capped at 100 USDC/task and 1,000 USDC total.
