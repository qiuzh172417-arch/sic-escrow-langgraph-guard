# Proposal: Safety-First Python LangGraph Integration for `sic-escrow-mcp`

**Target Issue:** `siccfo/sic-escrow#111` (Bounty P1)  
**Framework:** **LangGraph (Python)** + official Python `mcp` Stdio SDK (`Python 3.12` via `uv`)  
**Repository (MIT):** https://github.com/qiuzh172417-arch/sic-escrow-langgraph-guard *(early working prototype built, tested, and ready to run)*  
**Base Mainnet Payout Address:** `0xb73e44e1632da06d2d21b3cbda30a2d9fe872cd7`

---

## Why Python LangGraph + Pre-Spend Guardrails?

Most existing LangGraph / MCP examples focus on TypeScript or thin pass-through tool wrappers. In production Python agent stacks, builders hesitate to connect an autonomous LangGraph agent to a USDC escrow because retry loops, prompt injection, or misconfigured RPCs can trigger unwanted spends.

This integration fills that gap by pairing **Python LangGraph** with **fail-closed pre-spend guardrails** in front of `npx -y sic-escrow-mcp`, plus a **one-command zero-Node pure-Python mock demo** so reviewers can verify the complete guarded lifecycle immediately.

---

## What Is Built (Early Work Ready Today)

1. **Universal Dynamic MCP Adapter (`sic_guard/client.py`)**
   - Connects to `npx -y sic-escrow-mcp` over MCP Stdio (`shutil.which("npx")` cross-platform resolution, including Windows `.cmd` safety).
   - Dynamically fetches the complete **15-tool catalog** via `list_tools()` instead of hardcoding 15 manual wrappers, classifying 5 read-only tools (`sic_config`, `sic_quote`, `sic_list_tasks`, `sic_read_task`, `sic_preview_resolve`) and 10 write tools.
   - **Fail-closed unknown-tool policy:** any unrecognized or injected tool defaults to write interception.
   - Strips private-key and mainnet environment variables (`SIC_PRIVATE_KEY`, `PRIVATE_KEY`, `MNEMONIC`, `SIC_MAINNET`) and forces `SIC_MCP_ALLOW_WRITES=false` before spawning child processes.

2. **Pre-Spend Guardrail Engine (`sic_guard/policy.py`)**
   - **Mandatory `dry-run` by default:** never loads a private key, never broadcasts transactions, and spends 0 gas — all write calls are intercepted in dry-run mode by default.
   - **Base Mainnet Circuit Breaker:** hard-blocks writes targeting Base mainnet (`chainId=8453`, `0x2105`, `base-mainnet`, or mainnet RPC hosts).
   - **USDC Budget Caps:** enforces both per-task and cumulative session USDC limits (bounded by SIC's 100 / 1,000 USDC ceilings).
   - **Human-in-the-Loop Approval Gate:** fail-closed default; requires explicit approval before any write plan executes (interactive CLI prompt or custom callback).
   - **Idempotency Protection:** deterministic SHA-256 keys block duplicate write retries from double-spending.
   - **Secret Redaction & Audit Trail:** automatically redacts hex private keys, API tokens, Bearer headers, and credentialed URLs across all exceptions, stdout summaries, and JSONL audit logs.

3. **LangGraph Closed-Loop Workflow (`sic_guard/graph.py`)**
   - Runs a single deterministic graph:
     `list -> read -> quote -> plan -> human approve -> dry-run post -> dry-run submit/accept`
   - Any guardrail violation (`BLOCKED_MAINNET`, `BLOCKED_BUDGET`, `BLOCKED_IDEMPOTENCY`, `REJECTED_BY_HUMAN`) halts the graph cleanly before reaching write nodes.

4. **One-Command Pure-Python Mock Server (`sic_guard/mock_server.py`)**
   - Mirrors all 15 `sic-escrow-mcp` tools and exact 50 bps (0.50%) 6-decimal USDC quote math, enabling full end-to-end reproduction with **zero Node.js, zero wallet, and zero network**.

---

## How to Reproduce in One Command

```bash
git clone https://github.com/qiuzh172417-arch/sic-escrow-langgraph-guard.git
cd sic-escrow-langgraph-guard
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -e ".[dev]"   # Windows: .venv\Scripts\python.exe
.venv/bin/python -m sic_guard                          # One-command pure-Python Mock E2E demo
.venv/bin/python -m pytest                             # 6 core guardrail tests
```

Optional live read-only MCP verification against the published npm package (`npx -y sic-escrow-mcp`, zero private keys):

```bash
.venv/bin/python -m sic_guard --mode live-readonly
```

### Verification Coverage (6 Core Guardrail Tests)
1. **Default dry-run & unknown-tool fail-closed** — full LangGraph loop runs in dry-run with `txBroadcast=false` / `gasSpent="0"`; `dry_run=False` and unknown tools are blocked.
2. **Base mainnet circuit breaker** — `chainId=8453`, `"0x2105"`, `"base-mainnet"`, and `mainnet.base.org` are hard-blocked before approval or writes.
3. **Budget cap enforcement** — both single-task and cumulative session overspends are blocked.
4. **Human rejection** — rejecting the plan at `human_approve` halts the graph before `dry_run_post` / `dry_run_submit_accept`.
5. **Idempotency deduplication** — replaying an idempotency key is blocked without double-counting budget.
6. **Secret redaction** — fake private keys, tokens, and credentialed URLs are stripped from exceptions, audit JSONL files, and child process env.

---

## Delivery Plan & Timeline (If Selected)

- **Already complete (Day 0):** MIT-licensed Python LangGraph integration, dynamic 15-tool MCP adapter verified against `npx -y sic-escrow-mcp`, all 6 guardrail tests passing, and one-command pure-Python mock demo.
- **Days 1–3 after assignment:** Add a scripted two-agent **local Anvil** demo runner (against `siccfo/sic-escrow`'s `MockUSDC` deploy flow, without touching `src/SICEscrow.sol` or deploying to Base mainnet) and record full step-by-step output in the README.
- **Day 4:** Open the short PR adding this repository to `siccfo/sic-escrow`'s README integrations list referencing `#111`, and submit via `sic_submit`.
- **Total turnaround:** ~4 days (well within the 14-day window).
