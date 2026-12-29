"""Exercise attributed automatic rollback and retire the temporary policy."""

from __future__ import annotations

import asyncio
import time
from typing import List, Optional, Tuple

from ..results import GuardrailsTestResult
from ..config.profiles import TransitionType
from ..process.installation import is_symlink_free_regular_file
from ..control.telemetry import StatsResult
from ..control.mutations import ApplyConfigResult
from ..control.guardrails_observation import GuardrailsPolicyIdentity, GuardrailsRead
from .context import ScenarioContext
from ..control.telemetry_validation import (
    require_active_snapshot_observation, worker_counters_advanced,
)
from ..process.system_tools import RECOVERABLE_EXCEPTIONS


GUARDRAILS_POLL_INTERVAL_MS = 100

GUARDRAILS_EVALUATION_WINDOW_MS = 10_000

GUARDRAILS_TRAFFIC_S = 60.0

GUARDRAILS_ARMING_TIMEOUT_S = 30.0

GUARDRAILS_MAX_DROP_RATIO = 0.01

GUARDRAILS_MIN_TX_RATIO = 0.99


def _guardrails_is_armed(read: GuardrailsRead, policy: GuardrailsPolicyIdentity, baseline: StatsResult) -> bool:
    """Require CP's actual armed baseline under the exact configured policy and content."""
    if read.identity != policy:
        raise RuntimeError("guardrails policy changed while awaiting evidence")
    evaluation = read.evaluation
    if evaluation is None or evaluation.observed_identity is None:
        return False
    identity = evaluation.observed_identity
    identity_changed = (
        identity.runtime_generation != baseline.runtime_generation
        or identity.snapshot_id != baseline.active_snapshot_id or identity.epoch != baseline.active_epoch
        or identity.revision != baseline.active_revision
    )
    if (
        identity_changed
        or identity.validation_hash != baseline.transition_active_validation_hash
        or identity.expected_workers != baseline.expected_workers
    ):
        raise RuntimeError("guardrails armed observation crossed baseline identity")
    return evaluation.state == "GUARDRAILS_EVALUATION_STATE_ARMED"


def _guardrails_attribution_is_accepted(
    read: GuardrailsRead,
    policy: GuardrailsPolicyIdentity,
    baseline: StatsResult,
    candidate: ApplyConfigResult,
) -> bool:
    """Prove both detector legs and accepted attribution even when rollback wins the poll race."""
    if read.identity != policy:
        raise RuntimeError("guardrails policy changed during candidate evaluation")
    evaluation = read.evaluation
    if evaluation is None or evaluation.observed_identity is None:
        return False
    if evaluation.observed_identity.runtime_generation != baseline.runtime_generation:
        raise RuntimeError("runtime generation changed during guardrails evaluation")
    completed = evaluation.last_completed
    if completed is not None and completed.candidate.epoch == candidate.epoch and (
        completed.outcome != "GUARDRAILS_EVALUATION_OUTCOME_ROLLBACK_ACCEPTED"
    ):
        raise RuntimeError(f"guardrails candidate ended without rollback: {completed.outcome}")
    proof = evaluation.last_attribution
    if proof is None or proof.candidate.epoch != candidate.epoch or not proof.intent_accepted:
        return False
    identity = proof.candidate
    identity_changed = (
        identity.snapshot_id != candidate.snapshot_id or identity.revision != candidate.revision
        or identity.expected_workers != baseline.expected_workers
        or proof.rollback_snapshot_id != baseline.active_snapshot_id
    )
    if (
        identity_changed
        or proof.recommendation != "GUARDRAILS_RECOMMENDATION_AUTO_ROLLBACK"
        or not proof.evidence_complete or completed is None or completed.candidate != identity
    ):
        raise RuntimeError("guardrails attribution contradicts the exact candidate or rollback target")
    tx_rate, drop_rate = proof.rates()
    rx_delta = sum(new.rx_packets - old.rx_packets for old, new in zip(proof.previous_workers, proof.current_workers))
    if (
        rx_delta <= 0 or tx_rate + drop_rate <= 0
        or drop_rate / (tx_rate + drop_rate) <= GUARDRAILS_MAX_DROP_RATIO
        or tx_rate / proof.baseline_tx_pps >= GUARDRAILS_MIN_TX_RATIO
    ):
        raise RuntimeError("guardrails retained measurements do not prove both degradation thresholds")
    return True


async def run_guardrails_test(context: ScenarioContext) -> GuardrailsTestResult:
    """Drive one exact telemetry-attributed durable automatic rollback."""
    context.reporter.print_step("GUARDRAILS TEST")
    started = time.monotonic()
    degradation_snapshot = context.config.spec.guardrails_degradation_snapshot
    if context.control is None or degradation_snapshot is None:
        return GuardrailsTestResult(
            passed=False,
            duration_s=time.monotonic() - started,
            message=(
                "guardrails requires kinetumctl and an explicit "
                "degradation snapshot"
            ),
        )
    candidate_file = context.config.input_path(degradation_snapshot)
    if not is_symlink_free_regular_file(candidate_file):
        return GuardrailsTestResult(
            passed=False,
            duration_s=time.monotonic() - started,
            message="guardrails candidate snapshot is unavailable",
        )

    sender = None
    candidate_task: Optional[asyncio.Task] = None
    policy_enabled = False
    policy_cleanup_required = False
    result: Optional[GuardrailsTestResult] = None
    try:
        baseline = await context.get_stats_snapshot()
        baseline_id, baseline_epoch = require_active_snapshot_observation(
            baseline, "guardrails baseline"
        )
        policy_cleanup_required = True
        configured_policy = await context.control.configure_guardrails(
            enabled=True,
            poll_interval_ms=GUARDRAILS_POLL_INTERVAL_MS,
            evaluation_window_ms=GUARDRAILS_EVALUATION_WINDOW_MS,
            max_drop_ratio=GUARDRAILS_MAX_DROP_RATIO,
            min_tx_ratio=GUARDRAILS_MIN_TX_RATIO,
            min_packets_per_window=1,
        )
        policy_enabled = configured_policy is not None
        if configured_policy is None:
            raise RuntimeError("guardrails policy configuration failed")

        sender = context.require_traffic().make_sender(context.config.packet)
        traffic_started = time.monotonic()
        traffic_deadline = traffic_started + GUARDRAILS_TRAFFIC_S
        arming_deadline = traffic_started + GUARDRAILS_ARMING_TIMEOUT_S
        candidate_task = asyncio.create_task(sender.run_timed(GUARDRAILS_TRAFFIC_S))
        baseline_ready = await context.wait_for_traffic_progress(
            baseline, arming_deadline, "guardrails baseline traffic", candidate_task,
        )

        def armed(read: GuardrailsRead) -> bool:
            """Wait for the current policy's ten real baseline intervals."""
            return _guardrails_is_armed(read, configured_policy, baseline_ready)

        armed_observation = await context.wait_for_observation(
            context.control.get_guardrails, armed, arming_deadline,
            "guardrails baseline arming", candidate_task,
        )
        arming_elapsed_s = time.monotonic() - traffic_started
        if arming_elapsed_s >= GUARDRAILS_ARMING_TIMEOUT_S:
            raise RuntimeError("guardrails arming completed outside its authored window")
        context.require_live_traffic_task(candidate_task, "guardrails candidate apply")
        context.reporter.print_progress("Applying the ACL fixture that deliberately drops validation traffic...")
        candidate = await asyncio.wait_for(
            context.control.apply_config(
                candidate_file, expected_revision=baseline_ready.active_revision,
            ),
            timeout=max(0.0, traffic_deadline - time.monotonic()),
        )
        if not candidate.success or candidate.epoch <= baseline_epoch or candidate.snapshot_id == baseline_id:
            raise RuntimeError("guardrails candidate transition failed: " + candidate.diagnostic)

        def attributed(read: GuardrailsRead) -> bool:
            """Require retained candidate measurements and the accepted safety intent."""
            return _guardrails_attribution_is_accepted(read, configured_policy, baseline_ready, candidate)

        decision = await context.wait_for_observation(
            context.control.get_guardrails, attributed, traffic_deadline,
            "guardrails candidate attribution", candidate_task,
        )
        restored = await context.wait_for_active_snapshot(
            baseline_id, candidate.epoch, baseline.runtime_generation, traffic_deadline,
            required_live_task=candidate_task,
        )
        if (
            restored.latest_terminal is None
            or restored.latest_terminal.from_epoch != candidate.epoch
            or restored.transition_active_validation_hash != baseline.transition_active_validation_hash
        ):
            raise RuntimeError("guardrails rollback lacks the exact candidate-to-baseline terminal transition")
        worker_counters_advanced(decision.evaluation.last_attribution.current_workers, restored.worker_counters)
        context.artifacts.write_guardrails_evaluation(armed_observation, decision, arming_elapsed_s)
        candidate_traffic = await candidate_task
        candidate_task = None
        if candidate_traffic.tx_count == 0 or candidate_traffic.errors != 0:
            raise RuntimeError("guardrails traffic is not valid evidence")
        if set(restored.protocol_fault_counts) != set(
            baseline.protocol_fault_counts
        ):
            raise RuntimeError("guardrails protocol-fault membership changed")
        protocol_faults = 0
        for code, count in restored.protocol_fault_counts.items():
            before = baseline.protocol_fault_counts[code]
            if count < before:
                raise RuntimeError("guardrails protocol-fault counter regressed")
            protocol_faults += count - before
        if protocol_faults != 0:
            raise RuntimeError("guardrails rollback crossed a protocol fault")
        context.artifacts.write_transition_metrics(
            baseline_ready,
            restored,
            candidate.epoch,
            restored.active_epoch,
            transition_type=TransitionType.GUARDRAILS_ROLLBACK,
        )
        if not await context.control.configure_guardrails(enabled=False):
            raise RuntimeError("guardrails policy could not be disabled")
        policy_enabled = False
        policy_cleanup_required = False
        result = GuardrailsTestResult(
            passed=True,
            duration_s=time.monotonic() - started,
            policy_configured=True,
            baseline_snapshot_id=baseline_id,
            candidate_snapshot_id=candidate.snapshot_id,
            rollback_snapshot_id=restored.active_snapshot_id,
            candidate_epoch=candidate.epoch,
            rollback_epoch=restored.active_epoch,
            protocol_faults_observed=0,
            message="GUARDRAILS VALIDATED: exact attributed rollback completed",
        )
        return result
    except RECOVERABLE_EXCEPTIONS as exc:
        result = GuardrailsTestResult(
            passed=False,
            duration_s=time.monotonic() - started,
            policy_configured=policy_enabled,
            message=f"Error: {exc}",
        )
        return result
    finally:
        cleanup_failures: List[Tuple[str, BaseException]] = []
        if policy_cleanup_required:
            try:
                if not await context.control.configure_guardrails(
                    enabled=False
                ):
                    cleanup_failures.append((
                        "policy",
                        RuntimeError(
                            "guardrails policy cleanup did not converge"
                        ),
                    ))
            except BaseException as exc:  # pylint: disable=broad-exception-caught
                cleanup_failures.append(("policy", exc))
        try:
            await context.retire_scenario_traffic(
                "guardrails",
                sender,
                candidate_task,
                cancel_task=True,
            )
        except BaseException as exc:  # pylint: disable=broad-exception-caught
            cleanup_failures.append(("traffic", exc))
        if cleanup_failures:
            message = "; ".join(
                f"{owner}: {type(error).__name__}: {error}"
                for owner, error in cleanup_failures
            )
            context.reporter.print_warning(message)
            fatal = next(
                (
                    error
                    for _owner, error in cleanup_failures
                    if not isinstance(error, Exception)
                ),
                None,
            )
            if fatal is not None:
                raise fatal
            if result is not None:
                result.passed = False
                result.message = f"{result.message}; {message}"
