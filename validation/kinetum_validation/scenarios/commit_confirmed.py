"""Verify committed and timed-out policy changes."""

from __future__ import annotations

import asyncio
import time
from dataclasses import replace

from ..results import CommitConfirmedTestResult
from ..config.profiles import TransitionType
from ..process.installation import is_symlink_free_regular_file
from ..control.telemetry import StatsResult
from .context import ScenarioContext, CONTROL_OBSERVATION_TIMEOUT_S, TRANSITION_STATS
from ..statistics import format_number
from ..control.telemetry_validation import (
    require_active_snapshot_observation, worker_counters_advanced, worker_counters_are_exact,
)
from ..process.system_tools import RECOVERABLE_EXCEPTIONS


CONFIRM_TIMEOUT_ROLLBACK_MS = 1500

CONFIRM_TIMEOUT_MS = 5000

COMMIT_CONFIRMED_TRAFFIC_S = 30.0


async def run_commit_confirmed_test(context: ScenarioContext) -> CommitConfirmedTestResult:
    """
    Verify confirmation and automatic rollback under continuous traffic.

    Restore the baseline before starting traffic. Confirm the target and
    verify that it remains active past its deadline. Apply the baseline
    without confirming and require automatic rollback to the confirmed target.

    Returns
    -------
    CommitConfirmedTestResult
        Test result including confirm success and timing info.
    """
    context.reporter.print_step("COMMIT-CONFIRMED TEST")

    start_time = time.monotonic()
    spec = context.config.spec
    if spec.config_snapshot_v2 is None:
        return CommitConfirmedTestResult(
            passed=False,
            duration_s=time.monotonic() - start_time,
            message="Commit-confirmed test requires a second snapshot",
        )
    config_file = context.config.input_path(spec.config_snapshot_v2)

    if not is_symlink_free_regular_file(config_file):
        return CommitConfirmedTestResult(
            passed=False,
            duration_s=time.monotonic() - start_time,
            message=f"Config file not found: {config_file}",
        )

    if not context.control:
        return CommitConfirmedTestResult(
            passed=False,
            duration_s=time.monotonic() - start_time,
            message="kinetumctl not initialized",
        )

    cc_gen_task = None
    cc_capturing = False
    cc_sender = None
    result = CommitConfirmedTestResult(passed=False)
    try:
        # FULL runs follow the epoch scenario, which intentionally leaves
        # v2 active. Re-establish the authored baseline through the same
        # public transition surface before arming a v2 confirmation; a
        # same-content pending-confirm record would have no distinct
        # rollback target and must remain inadmissible.
        baseline_file = context.config.input_path(spec.config_snapshot)
        if not is_symlink_free_regular_file(baseline_file):
            raise RuntimeError("commit-confirmed baseline is unavailable")
        current = await context.get_stats_snapshot(selection=replace(TRANSITION_STATS, include_stage_stats=False))
        require_active_snapshot_observation(
            current, "commit-confirmed baseline admission"
        )
        normalized = await context.control.apply_config(
            baseline_file, expected_revision=current.active_revision
        )
        if not normalized.success:
            raise RuntimeError(
                "commit-confirmed baseline transition failed: "
                + normalized.diagnostic
            )
        normalized_stats = await context.get_stats_snapshot(
            selection=replace(TRANSITION_STATS, include_stage_stats=False),
        )
        require_active_snapshot_observation(
            normalized_stats,
            "commit-confirmed baseline",
            normalized.snapshot_id,
        )
        if (
            normalized_stats.active_epoch != normalized.epoch
            or normalized_stats.active_revision != normalized.revision
        ):
            raise RuntimeError(
                "commit-confirmed baseline result and telemetry disagree"
            )

        # -----------------------------------------------------------------
        # Start continuous traffic before any transitions
        # -----------------------------------------------------------------
        cc_pcap = context.config.output_dir / "commit_confirmed_capture.pcap"

        context.reporter.print_progress("Starting traffic capture for commit-confirmed window...")
        await context.require_traffic().start_capture(
            cc_pcap, f"udp dst port {context.config.packet.base_dport}"
        )
        cc_capturing = True

        cc_pkt_config = replace(
            context.config.packet,
            pps=context.config.epoch.pps,
        )

        cc_sender = context.require_traffic().make_sender(cc_pkt_config)

        context.reporter.print_progress("Starting continuous traffic...")
        cc_deadline = time.monotonic() + COMMIT_CONFIRMED_TRAFFIC_S
        cc_gen_task = asyncio.create_task(
            cc_sender.run_timed(COMMIT_CONFIRMED_TRAFFIC_S)
        )

        # -----------------------------------------------------------------
        # PRE-TRANSITION TELEMETRY SNAPSHOT (under load)
        # -----------------------------------------------------------------
        pre_stats = await context.wait_for_traffic_progress(
            normalized_stats, cc_deadline,
            "commit-confirmed pre-transition traffic",
            cc_gen_task,
        )
        context.require_live_traffic_task(
            cc_gen_task, "commit-confirmed first mutation"
        )

        # -----------------------------------------------------------------
        # Apply the candidate with commit-confirmed mode under load.
        # -----------------------------------------------------------------
        confirm_timeout_ms = CONFIRM_TIMEOUT_MS
        context.reporter.print_progress(
            f"Applying config with --confirm-timeout {confirm_timeout_ms}ms"
        )

        try:
            async with asyncio.timeout(max(0.0, cc_deadline - time.monotonic())):
                apply_result = await context.control.apply_config_with_confirm(
                    config_file,
                    confirm_timeout_ms,
                    expected_revision=pre_stats.active_revision,
                )
        except TimeoutError as exc:
            raise RuntimeError("confirmed apply exceeded the traffic window") from exc

        if not apply_result.success:
            raise RuntimeError(f"Failed to apply config: {apply_result.diagnostic}")

        snapshot_id = apply_result.snapshot_id
        result.confirm_snapshot_id = snapshot_id
        context.reporter.print_progress(f"Config applied: snapshot_id={snapshot_id}")

        # -----------------------------------------------------------------
        # POST-TRANSITION TELEMETRY SNAPSHOT (under load)
        # -----------------------------------------------------------------
        post_stats = await context.get_stats_before_deadline(
            cc_deadline, "post-confirmation transition",
        )
        if not post_stats.success:
            raise RuntimeError(
                "post-confirmation transition telemetry is unavailable"
            )
        applied_identity = (apply_result.snapshot_id, apply_result.revision, apply_result.epoch)
        observed_identity = (post_stats.active_snapshot_id, post_stats.active_revision, post_stats.active_epoch)
        runtime_exact = (
            post_stats.runtime_generation == pre_stats.runtime_generation
            and post_stats.transition_plan_content_hash == pre_stats.transition_plan_content_hash
        )
        transition_ready = (
            post_stats.transition_state == "EPOCH_TRANSITION_STATE_IDLE"
            and not post_stats.transition_success_blocked and not post_stats.retirement_frozen
        )
        if (
            observed_identity != applied_identity or apply_result.epoch <= pre_stats.active_epoch
            or not runtime_exact or not transition_ready
        ):
            raise RuntimeError(
                "commit-confirmed result and telemetry identity disagree"
            )

        # -----------------------------------------------------------------
        # Confirm within the timeout while traffic remains live.
        # -----------------------------------------------------------------
        context.reporter.print_progress(f"Confirming config: {snapshot_id}")

        try:
            async with asyncio.timeout(max(0.0, cc_deadline - time.monotonic())):
                confirm_result = await context.control.confirm(
                    snapshot_id,
                    apply_result.epoch,
                    apply_result.revision,
                )
        except TimeoutError as exc:
            raise RuntimeError("confirmation exceeded the traffic window") from exc

        if not confirm_result.success:
            raise RuntimeError(f"Failed to confirm: {confirm_result.diagnostic}")

        if not 0 < confirm_result.time_remaining_ms <= confirm_timeout_ms:
            raise RuntimeError("confirmation returned an invalid remaining interval")
        result.confirm_success = True
        result.confirm_time_remaining_ms = confirm_result.time_remaining_ms
        confirmed_at = time.monotonic()
        survival_not_before = confirmed_at + confirm_result.time_remaining_ms / 1000.0
        if not worker_counters_are_exact(post_stats):
            raise RuntimeError("confirmed configuration lacks exact worker observations")
        confirmed_cursor = post_stats.worker_counters

        # -----------------------------------------------------------------
        # The expiry boundary is only a time floor. Exact active identity and
        # subsequent source progress are the success evidence.
        # -----------------------------------------------------------------
        context.reporter.print_progress("Observing confirmed config beyond its original deadline...")

        def confirmed_identity_survived(observed: StatsResult) -> bool:
            """Reject any intervening identity change before accepting an after-deadline read."""
            nonlocal confirmed_cursor
            require_active_snapshot_observation(observed, "confirmed identity", apply_result.snapshot_id)
            identity_changed = (
                observed.runtime_generation != post_stats.runtime_generation
                or observed.active_revision != apply_result.revision
                or observed.active_epoch != apply_result.epoch
                or observed.transition_plan_content_hash != post_stats.transition_plan_content_hash
                or observed.transition_active_validation_hash != post_stats.transition_active_validation_hash
            )
            if (
                identity_changed or observed.transition_state != "EPOCH_TRANSITION_STATE_IDLE"
                or observed.transition_success_blocked or observed.retirement_frozen
                or not worker_counters_are_exact(observed)
            ):
                raise RuntimeError("confirmed active identity changed unexpectedly")
            worker_counters_advanced(confirmed_cursor, observed.worker_counters)
            confirmed_cursor = observed.worker_counters
            return time.monotonic() >= survival_not_before

        surviving = await context.wait_for_observation(
            context.get_stats_snapshot, confirmed_identity_survived, cc_deadline,
            "confirmed configuration survival", cc_gen_task,
        )
        stats_result = await context.wait_for_traffic_progress(
            surviving, cc_deadline, "confirmed traffic after deadline", cc_gen_task,
        )
        confirmed_survival_elapsed_ms = int((time.monotonic() - confirmed_at) * 1000.0)
        if confirmed_survival_elapsed_ms < confirm_result.time_remaining_ms:
            raise RuntimeError("confirmed configuration was not observed beyond its deadline")
        result.confirmed_survived_deadline = True
        result.confirmed_survival_elapsed_ms = confirmed_survival_elapsed_ms
        context.artifacts.write_transition_metrics(
            pre_stats, stats_result, pre_stats.active_epoch, stats_result.active_epoch,
            transition_type=TransitionType.COMMIT_CONFIRMED,
        )
        context.require_live_traffic_task(
            cc_gen_task, "commit-confirmed timeout rollback"
        )

        try:
            async with asyncio.timeout(max(0.0, cc_deadline - time.monotonic())):
                timeout_apply = await context.control.apply_config_with_confirm(
                    baseline_file,
                    CONFIRM_TIMEOUT_ROLLBACK_MS,
                    expected_revision=stats_result.active_revision,
                )
        except TimeoutError as exc:
            raise RuntimeError("unconfirmed apply exceeded the traffic window") from exc
        if (
            not timeout_apply.success or timeout_apply.epoch <= stats_result.active_epoch
            or timeout_apply.snapshot_id != normalized_stats.active_snapshot_id
            or timeout_apply.revision != normalized_stats.active_revision
        ):
            raise RuntimeError(
                "unconfirmed transition failed: " + timeout_apply.diagnostic
            )
        # CP starts the durable timeout at COMPLETE. The apply reply can arrive
        # after automatic rollback; retain its exact candidate identity without
        # inventing a candidate counter observation or a second expiry clock.
        rollback_before = stats_result
        rollback_cursor = stats_result.worker_counters

        def confirmation_rollback_completed(observed: StatsResult) -> bool:
            """Accept only the exact candidate-to-confirmed terminal transition."""
            nonlocal rollback_before, rollback_cursor
            require_active_snapshot_observation(observed, "confirmation rollback")
            if (
                observed.runtime_generation != stats_result.runtime_generation
                or observed.transition_plan_content_hash != stats_result.transition_plan_content_hash
                or observed.transition_success_blocked or observed.retirement_frozen
                or not worker_counters_are_exact(observed)
            ):
                raise RuntimeError("confirmation rollback crossed runtime/plan identity or invalid evidence")
            worker_counters_advanced(rollback_cursor, observed.worker_counters)
            rollback_cursor = observed.worker_counters
            if observed.transition_active_epoch == timeout_apply.epoch:
                if (
                    observed.active_snapshot_id != timeout_apply.snapshot_id
                    or observed.active_revision != timeout_apply.revision
                    or observed.transition_active_validation_hash != normalized_stats.transition_active_validation_hash
                ):
                    raise RuntimeError("unconfirmed result and active telemetry disagree")
                # During RETIRING, packet execution has advanced but CP still
                # owns the predecessor. Keep the earlier counter endpoint.
                if observed.active_epoch == timeout_apply.epoch:
                    rollback_before = observed
                return False
            terminal = observed.latest_terminal
            restored_identity_exact = (
                observed.transition_active_epoch > timeout_apply.epoch
                and observed.active_epoch == observed.transition_active_epoch
                and observed.active_snapshot_id == stats_result.active_snapshot_id
                and observed.active_revision == stats_result.active_revision
                and observed.transition_active_validation_hash == stats_result.transition_active_validation_hash
            )
            terminal_exact = terminal is not None and all((
                terminal.from_epoch == timeout_apply.epoch,
                terminal.to_epoch == observed.active_epoch,
                terminal.outcome == "EPOCH_TRANSITION_OUTCOME_COMPLETE",
                terminal.failure_code == "EPOCH_TRANSITION_FAILURE_CODE_NONE",
            ))
            if not restored_identity_exact or not terminal_exact:
                raise RuntimeError("confirmation rollback lacks the exact candidate-to-confirmed terminal transition")
            return observed.transition_state == "EPOCH_TRANSITION_STATE_IDLE"

        restored = await context.wait_for_observation(
            context.get_stats_snapshot, confirmation_rollback_completed,
            min(cc_deadline, time.monotonic() + CONTROL_OBSERVATION_TIMEOUT_S),
            "confirmation rollback", cc_gen_task,
        )
        restored = await context.wait_for_traffic_progress(
            restored, cc_deadline, "confirmation rollback traffic", cc_gen_task,
        )
        result.timeout_rollback_occurred = True
        result.timeout_rollback_snapshot_id = restored.active_snapshot_id
        context.artifacts.write_transition_metrics(
            rollback_before,
            restored,
            timeout_apply.epoch,
            restored.active_epoch,
            transition_type=TransitionType.COMMIT_CONFIRMED_TIMEOUT_ROLLBACK,
        )

        # The same source and capture remain live through both measured
        # transitions. Only after the automatic rollback is exact may the
        # scenario retire traffic and summarize its packet evidence.
        cc_stats = await cc_gen_task
        await asyncio.sleep(1.0)
        cc_analysis = await context.complete_capture(cc_pcap, cc_stats)
        cc_capturing = False

        cc_tx = cc_stats.tx_count
        cc_rx = cc_analysis.valid
        cc_loss = cc_analysis.loss_pct(cc_tx)
        cc_latency = context.measured_average_latency(cc_analysis)

        # Build result with traffic metrics
        cc_traffic_evidence_exact = context.traffic_observation_is_clean(cc_stats, cc_analysis)
        cc_traffic_ok = (
            cc_traffic_evidence_exact
            and cc_loss <= context.config.max_loss_pct
        )
        traffic_summary = f"traffic TX={cc_tx} RX={cc_rx} loss={format_number(cc_loss, 2)}%"
        if cc_traffic_ok:
            cc_message = (
                "COMMIT-CONFIRMED VALIDATED: "
                f"confirmed with {confirm_result.time_remaining_ms}ms remaining, "
                f"retained through {confirmed_survival_elapsed_ms}ms, "
                f"{traffic_summary}"
            )
        elif not cc_traffic_evidence_exact:
            cc_message = (
                "COMMIT-CONFIRMED FAILED: sender/capture accounting or "
                f"generation-tag evidence is not exact, {traffic_summary}"
            )
        else:
            cc_message = (
                "COMMIT-CONFIRMED FAILED: "
                f"traffic loss {format_number(cc_loss, 2)}% exceeds threshold "
                f"{context.config.max_loss_pct}%, {traffic_summary}"
            )
        result = replace(
            result,
            passed=cc_traffic_ok,
            duration_s=time.monotonic() - start_time,
            tx_count=cc_tx,
            rx_count=cc_rx,
            loss_pct=cc_loss,
            avg_latency_us=cc_latency,
            message=cc_message,
        )

        return result

    except RECOVERABLE_EXCEPTIONS as e:
        return replace(
            result,
            duration_s=time.monotonic() - start_time,
            message=f"Error: {e}",
        )
    finally:
        await context.retire_scenario_traffic(
            "commit-confirmed",
            cc_sender,
            cc_gen_task,
            cancel_task=True,
            capture_active=cc_capturing,
        )
