"""Budget-aware task allocation and verified model replacement controller.

Allocates reasoning tasks across deterministic tools, locally hosted small
open-weight models, and optional larger/commercial models according to:
  1. Verifiability (whether a deterministic verifier can check the output),
  2. Computational cost, locality policy, and remaining budget,
  3. Provider availability (graceful failover if any model goes offline).

Also implements Verified Model Replacement (`replace_model`):
  - Closes the outgoing model's authority epoch (`AuthorityBoundary.advance_epoch`),
  - Issues a fresh scoped mandate for the incoming model,
  - Preserves all accepted verified artifacts and receipts in `ResearchStore`.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .adapters import AdapterResponse, ModelAdapter, ProviderUnavailable
from .authority import AuthorityBoundary, Mandate
from .budget import BudgetGovernor
from .store import ResearchStore
from .verifiers import VerificationResult, run_verifier


@dataclass
class AllocationOutcome:
    task_id: str
    verified: bool
    output: dict[str, Any]
    adapter_used: str
    attempts: int
    total_cu: float
    total_usd: float
    verification: dict[str, Any]
    failovers: list[str]


class TaskAllocator:
    """Routes tasks to the lowest-cost capable adapter with verify-and-escalate."""

    def __init__(
        self,
        adapters: list[ModelAdapter],
        budget: BudgetGovernor,
        authority: AuthorityBoundary,
    ) -> None:
        self.adapters = sorted(adapters, key=lambda a: (a.capabilities.cost_cu_per_call, a.capabilities.cost_usd_per_call))
        self.budget = budget
        self.authority = authority

    def _eligible_adapters(self, task: dict[str, Any], allow_deterministic_tool: bool = True) -> list[ModelAdapter]:
        rem = self.budget.summary()
        candidates: list[ModelAdapter] = []
        for a in self.adapters:
            caps = a.capabilities
            if not allow_deterministic_tool and caps.tier == "tool":
                continue
            # Check locality, paid policy, and budget BEFORE any availability probe
            # so disabled nonlocal/paid adapters never emit outbound network requests.
            if not caps.is_local and not self.budget.allow_nonlocal_dispatch:
                continue
            if caps.cost_usd_per_call > 0.0 and not self.budget.allow_paid_dispatch:
                continue
            if caps.cost_cu_per_call > rem["remaining_cu"] + 1e-9:
                continue
            if caps.cost_usd_per_call > rem["remaining_usd"] + 1e-9:
                continue
            candidates.append(a)
        return candidates

    def execute_task(
        self,
        task: dict[str, Any],
        mandate: Mandate,
        *,
        max_retries_per_tier: int = 2,
        prefer_deterministic_tool: bool = True,
    ) -> AllocationOutcome:
        """Allocate and execute a research task with deterministic verification and escalation."""
        task_id = str(task.get("task_id", "task"))
        verifier_name = task.get("verifier")
        spec = task.get("spec", {})
        family = task.get("family", "")

        candidates = self._eligible_adapters(
            task,
            allow_deterministic_tool=prefer_deterministic_tool and (family != "open_ended_ambiguous"),
        )
        if not candidates:
            raise ProviderUnavailable(f"No eligible adapters within budget/policy for task {task_id}")

        # For open-ended non-verifiable tasks, prefer highest-capability affordable adapter first
        if verifier_name is None:
            candidates = list(reversed(candidates))

        total_cu = 0.0
        total_usd = 0.0
        attempts = 0
        failovers: list[str] = []
        last_output: dict[str, Any] = {}
        last_adapter = candidates[0].capabilities.adapter_id
        last_verif = VerificationResult("none", False, 0.0, "not_executed", {})
        feedback = ""

        for adapter in candidates:
            caps = adapter.capabilities
            retries = 1 if caps.tier in ("tool", "frontier-commercial") or verifier_name is None else max_retries_per_tier
            for attempt in range(1, retries + 1):
                # Check receiver-owned authority before every dispatch
                self.authority.check_authority(
                    mandate,
                    action="execute_task",
                    requested_compute_units=caps.cost_cu_per_call,
                    requested_spend_usd=caps.cost_usd_per_call,
                )
                task_payload = dict(task)
                task_payload["attempt"] = attempt
                if feedback:
                    task_payload["verifier_feedback"] = feedback

                try:
                    resp: AdapterResponse = adapter.execute(task_payload, self.budget)
                except ProviderUnavailable as exc:
                    failovers.append(f"{caps.adapter_id}: {exc}")
                    break

                attempts += 1
                total_cu += caps.cost_cu_per_call if resp.actual_cu is None else resp.actual_cu
                total_usd += caps.cost_usd_per_call if resp.actual_usd is None else resp.actual_usd
                last_output = resp.output
                last_adapter = resp.adapter_id

                if verifier_name is None:
                    # Non-verifiable open-ended task: return directly with explicit unverified disclosure
                    rubric = float(resp.output.get("rubric_score", 0.0))
                    v_dict = {
                        "verifier_id": "none_open_ended",
                        "verified": False,
                        "score": rubric,
                        "reason": "NO_DETERMINISTIC_VERIFIER_AVAILABLE",
                        "metrics": {"rubric_score": rubric},
                    }
                    return AllocationOutcome(
                        task_id=task_id,
                        verified=False,
                        output=resp.output,
                        adapter_used=resp.adapter_id,
                        attempts=attempts,
                        total_cu=round(total_cu, 6),
                        total_usd=round(total_usd, 6),
                        verification=v_dict,
                        failovers=failovers,
                    )

                verif = run_verifier(verifier_name, resp.output, spec)
                last_verif = verif
                if verif.verified:
                    return AllocationOutcome(
                        task_id=task_id,
                        verified=True,
                        output=resp.output,
                        adapter_used=resp.adapter_id,
                        attempts=attempts,
                        total_cu=round(total_cu, 6),
                        total_usd=round(total_usd, 6),
                        verification=verif.to_dict(),
                        failovers=failovers,
                    )
                feedback = verif.reason

        return AllocationOutcome(
            task_id=task_id,
            verified=False,
            output=last_output,
            adapter_used=last_adapter,
            attempts=attempts,
            total_cu=round(total_cu, 6),
            total_usd=round(total_usd, 6),
            verification=last_verif.to_dict(),
            failovers=failovers,
        )


class ModelSuccessionController:
    """Performs verified model replacement while preserving accepted work and closing old authority."""

    def __init__(self, store: ResearchStore, authority: AuthorityBoundary) -> None:
        self.store = store
        self.authority = authority

    def replace_model(
        self,
        *,
        project_id: str,
        old_model_id: str,
        new_model_id: str,
        allowed_actions: tuple[str, ...] = ("execute_task", "propose_artifact"),
        max_compute_units: float = 500.0,
        max_spend_usd: float = 0.0,
    ) -> tuple[dict[str, Any], Mandate, dict[str, Any]]:
        """Replace old_model_id with new_model_id: close old epoch, preserve state, issue new mandate."""
        before = self.store.get_project(project_id)
        before_artifacts = list(before["state"]["accepted_artifacts"])

        epoch_receipt = self.authority.advance_epoch(
            revoke_holder=old_model_id,
            reason=f"verified_model_replacement:{old_model_id}->{new_model_id}",
        )
        updated_project = self.store.update_project_model(
            project_id=project_id,
            new_model=new_model_id,
            new_epoch_id=self.authority.active_epoch_id,
        )
        new_mandate = self.authority.issue_mandate(
            holder_id=new_model_id,
            allowed_actions=allowed_actions,
            max_compute_units=max_compute_units,
            max_spend_usd=max_spend_usd,
        )
        after_artifacts = list(updated_project["state"]["accepted_artifacts"])
        if before_artifacts != after_artifacts:
            raise RuntimeError("model_replacement_invariant_violated:accepted_artifacts_changed")
        return updated_project, new_mandate, epoch_receipt
