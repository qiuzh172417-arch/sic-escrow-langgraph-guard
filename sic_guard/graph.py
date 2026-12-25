"""LangGraph spend-guardrail workflow for `sic-escrow-mcp`.

Implements a single clean end-to-end closed loop:
    list -> read -> quote -> plan -> human approve -> dry-run post -> dry-run submit/accept
"""

from __future__ import annotations

from decimal import Decimal
from typing import Any, TypedDict

from langgraph.graph import END, START, StateGraph

from sic_guard.client import GuardedSicMcpClient
from sic_guard.policy import (
    ApprovalDecision,
    ApprovalRequest,
    BudgetExceededError,
    DecisionCode,
    GuardrailError,
    MainnetCircuitBreakerError,
    compute_idempotency_key,
    is_base_mainnet,
    parse_chain_id,
    redact_obj,
    sanitize_exception,
    to_usdc_decimal,
)


class EscrowWorkflowState(TypedDict, total=False):
    # Input request fields
    target_task_id: str
    post_amount_usdc: str
    post_spec: str
    worker_address: str
    submit_result_text: str
    chain_id: int
    network: str
    rpc_url: str | None
    idempotency_key: str | None

    # Discovered catalog & step outputs
    discovered_tools: list[dict[str, str]]
    listed_tasks: list[dict[str, Any]]
    selected_task: dict[str, Any]
    quote: dict[str, Any]
    plan: dict[str, Any]
    approved: bool
    approval_decision: dict[str, Any]
    dry_run_post: dict[str, Any]
    dry_run_submit: dict[str, Any]
    dry_run_accept: dict[str, Any]

    # Workflow status & trace
    steps_completed: list[str]
    status: str
    halt_reason: str | None
    audit_events: list[dict[str, Any]]


def build_sic_guard_graph(client: GuardedSicMcpClient):
    """Build and compile the single-loop LangGraph StateGraph bound to `client`."""

    async def list_node(state: EscrowWorkflowState) -> EscrowWorkflowState:
        steps = list(state.get("steps_completed", []))
        if not client.catalog:
            await client.discover_tools()
        discovered = [
            {"name": t.name, "category": t.category}
            for t in client.catalog.values()
        ]
        list_tool = client.find_tool("sic_list_tasks", "list_tasks", "list")
        if list_tool is None:
            return {
                "discovered_tools": discovered,
                "steps_completed": steps,
                "status": "FAILED",
                "halt_reason": "No list-tasks tool discovered from MCP catalog.",
            }
        resp = await client.call_tool(list_tool.name, {})
        raw_data = resp.get("result", {})
        if isinstance(raw_data, dict) and isinstance(raw_data.get("tasks"), list):
            tasks = raw_data["tasks"]
        elif isinstance(raw_data, dict) and isinstance(raw_data.get("data"), list):
            tasks = raw_data["data"]
        elif isinstance(raw_data, list):
            tasks = raw_data
        else:
            tasks = []
        steps.append("list")
        return {
            "discovered_tools": discovered,
            "listed_tasks": tasks,
            "steps_completed": steps,
        }

    async def read_node(state: EscrowWorkflowState) -> EscrowWorkflowState:
        steps = list(state.get("steps_completed", []))
        read_tool = client.find_tool("sic_read_task", "read_task", "read")
        if read_tool is None:
            return {
                "steps_completed": steps,
                "status": "FAILED",
                "halt_reason": "No read-task tool discovered from MCP catalog.",
            }
        task_id = state.get("target_task_id")
        if not task_id:
            tasks = state.get("listed_tasks") or []
            task_id = str(tasks[0]["id"]) if tasks else "1"
        resp = await client.call_tool(read_tool.name, {"taskId": str(task_id)})
        steps.append("read")
        return {
            "target_task_id": str(task_id),
            "selected_task": resp.get("result", {}),
            "steps_completed": steps,
        }

    async def quote_node(state: EscrowWorkflowState) -> EscrowWorkflowState:
        steps = list(state.get("steps_completed", []))
        quote_tool = client.find_tool("sic_quote", "quote")
        if quote_tool is None:
            return {
                "steps_completed": steps,
                "status": "FAILED",
                "halt_reason": "No quote tool discovered from MCP catalog.",
            }
        amount_str = str(state.get("post_amount_usdc", "5"))
        resp = await client.call_tool(quote_tool.name, {"amountUsdc": amount_str})
        steps.append("quote")
        return {
            "quote": resp.get("result", {}),
            "steps_completed": steps,
        }

    async def plan_node(state: EscrowWorkflowState) -> EscrowWorkflowState:
        """Build the pre-spend plan and run fail-closed preflight checks."""
        steps = list(state.get("steps_completed", []))
        policy = client.policy
        eff_chain_id = parse_chain_id(state.get("chain_id", policy.config.chain_id))
        eff_network = state.get("network") or policy.config.network
        eff_rpc = state.get("rpc_url") if "rpc_url" in state else policy.config.rpc_url
        amount_str = str(state.get("post_amount_usdc", "5"))
        spec = state.get(
            "post_spec",
            "Run LangGraph guarded SIC escrow demo and deliver verified report.",
        )
        worker = state.get(
            "worker_address", "0x2222222222222222222222222222222222222222"
        )
        post_args = {
            "amountUsdc": amount_str,
            "inSeconds": "86400",
            "spec": spec,
            "worker": worker,
        }
        post_tool = client.find_tool("sic_post_task", "post_task", "post")
        post_tool_name = post_tool.name if post_tool else "sic_post_task"
        idem_key = state.get("idempotency_key") or compute_idempotency_key(
            post_tool_name, post_args, eff_chain_id
        )

        # Preflight 1: Base mainnet hard circuit breaker (chainId=8453).
        if is_base_mainnet(chain_id=eff_chain_id, network=eff_network, rpc_url=eff_rpc):
            reason = (
                f"Mainnet circuit breaker tripped during plan: Base mainnet "
                f"(chainId=8453, network={eff_network!r}) is hard-blocked."
            )
            policy.audit.record(
                action="plan_blocked",
                decision=DecisionCode.DENY_MAINNET,
                tool_name=post_tool_name,
                category="write",
                chain_id=8453,
                amount_usdc=amount_str,
                idempotency_key=idem_key,
                reason=reason,
                details={"network": eff_network},
            )
            steps.append("plan")
            return {
                "steps_completed": steps,
                "status": "BLOCKED_MAINNET",
                "approved": False,
                "halt_reason": reason,
                "audit_events": [e.to_dict() for e in policy.audit.events],
            }

        # Preflight 2: Budget validation.
        try:
            amount_dec = to_usdc_decimal(amount_str)
            projected = policy.spent_usdc + amount_dec
            if amount_dec > policy.config.max_per_task_usdc:
                raise BudgetExceededError(
                    f"Planned spend {amount_dec} USDC exceeds per-task cap "
                    f"{policy.config.max_per_task_usdc} USDC."
                )
            if projected > policy.config.max_total_usdc:
                raise BudgetExceededError(
                    f"Projected session spend {projected} USDC exceeds session cap "
                    f"{policy.config.max_total_usdc} USDC."
                )
        except BudgetExceededError as exc:
            policy.audit.record(
                action="plan_blocked",
                decision=DecisionCode.DENY_BUDGET,
                tool_name=post_tool_name,
                category="write",
                chain_id=eff_chain_id,
                amount_usdc=amount_str,
                idempotency_key=idem_key,
                reason=str(exc),
                details={
                    "max_per_task_usdc": str(policy.config.max_per_task_usdc),
                    "max_total_usdc": str(policy.config.max_total_usdc),
                },
            )
            steps.append("plan")
            return {
                "steps_completed": steps,
                "status": "BLOCKED_BUDGET",
                "approved": False,
                "halt_reason": str(exc),
                "audit_events": [e.to_dict() for e in policy.audit.events],
            }

        # Preflight 3: Idempotency check.
        if idem_key in policy.seen_idempotency_keys:
            reason = f"Idempotency block during plan: key '{idem_key}' already executed."
            policy.audit.record(
                action="plan_blocked",
                decision=DecisionCode.DENY_IDEMPOTENCY,
                tool_name=post_tool_name,
                category="write",
                chain_id=eff_chain_id,
                amount_usdc=amount_dec,
                idempotency_key=idem_key,
                reason=reason,
            )
            steps.append("plan")
            return {
                "steps_completed": steps,
                "status": "BLOCKED_IDEMPOTENCY",
                "approved": False,
                "halt_reason": reason,
                "audit_events": [e.to_dict() for e in policy.audit.events],
            }

        plan = {
            "tool_name": post_tool_name,
            "chain_id": eff_chain_id,
            "network": eff_network,
            "rpc_url": eff_rpc,
            "amount_usdc": str(amount_dec),
            "projected_total_usdc": str(projected),
            "max_per_task_usdc": str(policy.config.max_per_task_usdc),
            "max_total_usdc": str(policy.config.max_total_usdc),
            "dry_run": True,
            "idempotency_key": idem_key,
            "post_arguments": redact_obj(post_args),
            "sequence": [
                "dry-run sic_post_task",
                "dry-run sic_submit",
                "dry-run sic_accept",
            ],
            "quote_summary": state.get("quote", {}),
        }
        steps.append("plan")
        return {
            "plan": plan,
            "idempotency_key": idem_key,
            "steps_completed": steps,
        }

    def route_after_plan(state: EscrowWorkflowState) -> str:
        if state.get("status", "").startswith("BLOCKED"):
            return END
        return "human_approve"

    async def human_approve_node(state: EscrowWorkflowState) -> EscrowWorkflowState:
        steps = list(state.get("steps_completed", []))
        policy = client.policy
        plan = state["plan"]

        req = ApprovalRequest(
            tool_name=plan["tool_name"],
            category="write",
            chain_id=plan["chain_id"],
            network=plan["network"],
            amount_usdc=Decimal(plan["amount_usdc"]),
            cumulative_after_usdc=Decimal(plan["projected_total_usdc"]),
            max_per_task_usdc=policy.config.max_per_task_usdc,
            max_total_usdc=policy.config.max_total_usdc,
            dry_run=True,
            idempotency_key=plan["idempotency_key"],
            summary=(
                f"Execute DRY-RUN closed loop ({' -> '.join(plan['sequence'])}) "
                f"for {plan['amount_usdc']} USDC on {plan['network']} "
                f"(chainId={plan['chain_id']})"
            ),
            redacted_arguments=plan["post_arguments"],
        )
        decision: ApprovalDecision = policy.approval_handler(req)
        policy.audit.record(
            action="workflow_human_approval",
            decision=(
                DecisionCode.ALLOW_DRY_RUN
                if decision.approved
                else DecisionCode.DENY_HUMAN
            ),
            tool_name=plan["tool_name"],
            category="write",
            chain_id=plan["chain_id"],
            amount_usdc=Decimal(plan["amount_usdc"]),
            idempotency_key=plan["idempotency_key"],
            reason=decision.reason or ("approved" if decision.approved else "rejected"),
            details={"approver": decision.approver, "approved": decision.approved},
        )
        steps.append("human_approve")
        if not decision.approved:
            return {
                "approved": False,
                "approval_decision": {
                    "approved": False,
                    "approver": decision.approver,
                    "reason": decision.reason,
                },
                "steps_completed": steps,
                "status": "REJECTED_BY_HUMAN",
                "halt_reason": f"Human rejected write plan: {decision.reason or 'rejected'}",
                "audit_events": [e.to_dict() for e in policy.audit.events],
            }
        return {
            "approved": True,
            "approval_decision": {
                "approved": True,
                "approver": decision.approver,
                "reason": decision.reason,
            },
            "steps_completed": steps,
        }

    def route_after_approval(state: EscrowWorkflowState) -> str:
        return "dry_run_post" if state.get("approved") else END

    async def dry_run_post_node(state: EscrowWorkflowState) -> EscrowWorkflowState:
        steps = list(state.get("steps_completed", []))
        policy = client.policy
        plan = state["plan"]
        post_tool = client.find_tool("sic_post_task", "post_task", "post")
        tool_name = post_tool.name if post_tool else "sic_post_task"

        # Bind the already-granted workflow human approval so interactive users
        # are not prompted multiple times for the same approved plan, while
        # keeping GuardedSicMcpClient.call_tool independently fail-closed.
        original_handler = policy.approval_handler
        policy.approval_handler = lambda _req: ApprovalDecision(
            approved=True,
            approver=state["approval_decision"]["approver"],
            reason="Authorized by approved workflow plan",
        )
        try:
            post_res = await client.call_tool(
                tool_name,
                plan["post_arguments"],
                amount_usdc=plan["amount_usdc"],
                chain_id=plan["chain_id"],
                network=plan["network"],
                rpc_url=plan.get("rpc_url"),
                idempotency_key=plan["idempotency_key"],
                summary=f"Dry-run post task ({plan['amount_usdc']} USDC)",
                dry_run=True,
            )
        except (GuardrailError, MainnetCircuitBreakerError) as exc:
            return {
                "steps_completed": steps,
                "status": f"BLOCKED_{exc.code}",
                "halt_reason": sanitize_exception(exc),
                "audit_events": [e.to_dict() for e in policy.audit.events],
            }
        finally:
            policy.approval_handler = original_handler

        steps.append("dry_run_post")
        return {
            "dry_run_post": post_res,
            "steps_completed": steps,
        }

    async def dry_run_submit_accept_node(state: EscrowWorkflowState) -> EscrowWorkflowState:
        steps = list(state.get("steps_completed", []))
        policy = client.policy
        plan = state["plan"]
        post_payload = state.get("dry_run_post", {}).get("result", {})
        simulated_task_id = str(
            post_payload.get("simulatedTaskId")
            or state.get("target_task_id")
            or "1"
        )
        result_text = state.get(
            "submit_result_text",
            "Delivered LangGraph safety guardrail integration with 6 passing tests.",
        )
        submit_tool = client.find_tool("sic_submit", "submit")
        accept_tool = client.find_tool("sic_accept", "accept")
        submit_name = submit_tool.name if submit_tool else "sic_submit"
        accept_name = accept_tool.name if accept_tool else "sic_accept"

        original_handler = policy.approval_handler
        policy.approval_handler = lambda _req: ApprovalDecision(
            approved=True,
            approver=state["approval_decision"]["approver"],
            reason="Authorized by approved workflow plan",
        )
        try:
            submit_res = await client.call_tool(
                submit_name,
                {"taskId": simulated_task_id, "result": result_text},
                amount_usdc="0",
                chain_id=plan["chain_id"],
                network=plan["network"],
                rpc_url=plan.get("rpc_url"),
                idempotency_key=f"{plan['idempotency_key']}-submit",
                summary=f"Dry-run submit result for task #{simulated_task_id}",
                dry_run=True,
            )
            accept_res = await client.call_tool(
                accept_name,
                {"taskId": simulated_task_id},
                amount_usdc="0",
                chain_id=plan["chain_id"],
                network=plan["network"],
                rpc_url=plan.get("rpc_url"),
                idempotency_key=f"{plan['idempotency_key']}-accept",
                summary=f"Dry-run accept & release payout for task #{simulated_task_id}",
                dry_run=True,
            )
        except GuardrailError as exc:
            return {
                "steps_completed": steps,
                "status": f"BLOCKED_{exc.code}",
                "halt_reason": sanitize_exception(exc),
                "audit_events": [e.to_dict() for e in policy.audit.events],
            }
        finally:
            policy.approval_handler = original_handler

        steps.append("dry_run_submit_accept")
        return {
            "dry_run_submit": submit_res,
            "dry_run_accept": accept_res,
            "steps_completed": steps,
            "status": "COMPLETED_DRY_RUN",
            "halt_reason": None,
            "audit_events": [e.to_dict() for e in policy.audit.events],
        }

    builder = StateGraph(EscrowWorkflowState)
    builder.add_node("list_tasks", list_node)
    builder.add_node("read_task", read_node)
    builder.add_node("quote_task", quote_node)
    builder.add_node("build_plan", plan_node)
    builder.add_node("human_approve", human_approve_node)
    builder.add_node("dry_run_post", dry_run_post_node)
    builder.add_node("dry_run_submit_accept", dry_run_submit_accept_node)

    builder.add_edge(START, "list_tasks")
    builder.add_edge("list_tasks", "read_task")
    builder.add_edge("read_task", "quote_task")
    builder.add_edge("quote_task", "build_plan")
    builder.add_conditional_edges("build_plan", route_after_plan, ["human_approve", END])
    builder.add_conditional_edges("human_approve", route_after_approval, ["dry_run_post", END])
    builder.add_edge("dry_run_post", "dry_run_submit_accept")
    builder.add_edge("dry_run_submit_accept", END)

    return builder.compile()
