"""Verify selective and complete rollback under traffic."""

from __future__ import annotations

import asyncio
import time
from dataclasses import replace
from typing import Optional

from ..results import RollbackTestResult
from ..control.telemetry_validation import require_active_snapshot_observation
from ..config.profiles import TransitionType
from ..process.installation import is_symlink_free_regular_file
from ..control.telemetry import StatsResult
from .context import ScenarioContext
from ..process.system_tools import RECOVERABLE_EXCEPTIONS


ROLLBACK_TRAFFIC_S = 20.0


async def run_rollback_test(context: ScenarioContext) -> RollbackTestResult:
    """
    Run rollback validation test.

    Proves selective and full rollback with two distinct snapshots:
    1. Apply v1 config (baseline: ACL=1 rule/permit, NAT=300s, QoS=DSCP 10)
    2. Apply v2 config (different: ACL=2 rules/deny, NAT=600s, QoS=DSCP 20)
    3. Selective rollback ACL to v1 -> creates hybrid snapshot
    4. Verify hybrid has: ACL from v1, NAT/QoS from v2
    5. Full rollback to v1 -> restores everything

    Config Differences (for verification):
    ---------------------------------------------------------------------
    | Module  | v1                        | v2                          |
    +---------+---------------------------+-----------------------------+
    | ACL     | 1 rule, default=permit    | 2 rules, default=deny       |
    | NAT44   | timeout=300s              | timeout=600s                |
    | QoS     | 10 Gbps, DSCP 10          | 10 Gbps, DSCP 20            |
    ---------------------------------------------------------------------

    Returns
    -------
    RollbackTestResult
        Test result including rollback success and module info.
    """
    context.reporter.print_step("ROLLBACK TEST")

    start_time = time.monotonic()

    # Both rollback modes require independently authored source and target content.
    spec = context.config.spec
    if spec.config_snapshot_v2 is None:
        return RollbackTestResult(
            passed=False,
            duration_s=time.monotonic() - start_time,
            message="Rollback test requires a second snapshot",
        )
    config_v1 = context.config.input_path(spec.config_snapshot)
    config_v2 = context.config.input_path(spec.config_snapshot_v2)

    if not is_symlink_free_regular_file(config_v1):
        return RollbackTestResult(
            passed=False,
            duration_s=time.monotonic() - start_time,
            message=f"Config v1 not found: {config_v1}",
        )

    if not is_symlink_free_regular_file(config_v2):
        return RollbackTestResult(
            passed=False,
            duration_s=time.monotonic() - start_time,
            message=f"Config v2 not found: {config_v2}",
        )

    if not context.control:
        return RollbackTestResult(
            passed=False,
            duration_s=time.monotonic() - start_time,
            message="kinetumctl not initialized",
        )

    rb_gen_task = None
    rb_capturing = False
    rb_sender = None
    result = RollbackTestResult(passed=False)
    try:
        traffic_start_stats = await context.get_stats_snapshot()
        require_active_snapshot_observation(
            traffic_start_stats, "rollback traffic start"
        )

        # -----------------------------------------------------------------
        # Start continuous traffic before any transitions
        # -----------------------------------------------------------------
        rb_pcap = context.config.output_dir / "rollback_capture.pcap"

        context.reporter.print_progress("Starting traffic capture for rollback window...")
        await context.require_traffic().start_capture(
            rb_pcap, f"udp dst port {context.config.packet.base_dport}"
        )
        rb_capturing = True

        rb_pkt_config = replace(
            context.config.packet,
            pps=context.config.epoch.pps,
        )

        rb_sender = context.require_traffic().make_sender(rb_pkt_config)

        context.reporter.print_progress("Starting continuous traffic...")
        rb_deadline = time.monotonic() + ROLLBACK_TRAFFIC_S
        rb_gen_task = asyncio.create_task(rb_sender.run_timed(ROLLBACK_TRAFFIC_S))

        # -----------------------------------------------------------------
        # PRE-TRANSITION TELEMETRY SNAPSHOT (under load)
        # -----------------------------------------------------------------
        pre_rb_stats: Optional[StatsResult] = None
        pre_rb_stats = await context.wait_for_traffic_progress(
            traffic_start_stats, rb_deadline,
            "rollback pre-transition traffic",
            rb_gen_task,
        )
        context.require_live_traffic_task(
            rb_gen_task, "rollback v1 apply"
        )
        context.reporter.print_progress(
            f"Pre-rollback snapshot: epoch={pre_rb_stats.active_epoch}"
        )

        # -----------------------------------------------------------------
        # Transition 1: Apply v1 config (baseline, under load)
        # -----------------------------------------------------------------
        # ACL: 1 rule "allow_all", default=permit
        # NAT44: timeout=300s
        # QoS: DSCP 10; rate and burst allowance are shared by both snapshots.
        # -----------------------------------------------------------------
        context.reporter.print_progress("Applying v1 config (baseline)...")

        apply_v1 = await context.control.apply_config(
            config_v1, expected_revision=pre_rb_stats.active_revision
        )
        if not apply_v1.success:
            return RollbackTestResult(
                passed=False,
                duration_s=time.monotonic() - start_time,
                message=f"Failed to apply v1 config: {apply_v1.diagnostic}",
            )

        stats_v1 = await context.get_stats_before_deadline(rb_deadline, "rollback v1")
        v1_snapshot_id, v1_epoch = require_active_snapshot_observation(
            stats_v1,
            "post-v1",
            apply_v1.snapshot_id,
        )
        if v1_epoch != apply_v1.epoch or stats_v1.active_revision != apply_v1.revision:
            raise RuntimeError("v1 mutation result and telemetry identity disagree")
        active_v1 = await context.control.get_active_snapshot()
        if (
            active_v1.snapshot_id != v1_snapshot_id
            or active_v1.revision != apply_v1.revision
        ):
            raise RuntimeError("v1 active content disagrees with mutation result")
        context.reporter.print_progress(
            f"V1 applied: snapshot={v1_snapshot_id} epoch={v1_epoch}"
        )
        context.reporter.print_progress(
            "  V1: ACL=1 rule/permit, NAT=300s, QoS=10Gbps/DSCP10"
        )

        # Record transition 1: pre_rb -> v1 (under load)
        context.artifacts.write_transition_metrics(
            pre_rb_stats, stats_v1,
            pre_rb_stats.active_epoch, v1_epoch,
            transition_type=TransitionType.ROLLBACK_APPLY_V1,
        )
        context.require_live_traffic_task(
            rb_gen_task, "rollback v2 apply"
        )

        # -----------------------------------------------------------------
        # Transition 2: Apply v2 config (different settings)
        # -----------------------------------------------------------------
        # ACL: 2 rules "deny_ssh + allow_rest", default=deny
        # NAT44: timeout=600s
        # QoS: DSCP 20; rate and burst allowance are unchanged.
        # -----------------------------------------------------------------
        context.reporter.print_progress("Applying v2 config (different settings)...")

        apply_v2 = await context.control.apply_config(
            config_v2, expected_revision=stats_v1.active_revision
        )
        if not apply_v2.success:
            return RollbackTestResult(
                passed=False,
                duration_s=time.monotonic() - start_time,
                message=f"Failed to apply v2 config: {apply_v2.diagnostic}",
            )

        stats_v2 = await context.get_stats_before_deadline(rb_deadline, "rollback v2")
        v2_snapshot_id, v2_epoch = require_active_snapshot_observation(
            stats_v2,
            "post-v2",
            apply_v2.snapshot_id,
        )
        if v2_epoch != apply_v2.epoch or stats_v2.active_revision != apply_v2.revision:
            raise RuntimeError("v2 mutation result and telemetry identity disagree")
        active_v2 = await context.control.get_active_snapshot()
        if (
            active_v2.snapshot_id != v2_snapshot_id
            or active_v2.revision != apply_v2.revision
        ):
            raise RuntimeError("v2 active content disagrees with mutation result")
        context.reporter.print_progress(
            f"V2 applied: snapshot={v2_snapshot_id} epoch={v2_epoch}"
        )
        context.reporter.print_progress(
            "  V2: ACL=2 rules/deny, NAT=600s, QoS=10Gbps/DSCP20"
        )

        # Record transition 2: v1 -> v2 (chain: stats_v1 is pre)
        context.artifacts.write_transition_metrics(
            stats_v1, stats_v2, v1_epoch, v2_epoch,
            transition_type=TransitionType.ROLLBACK_APPLY_V2,
        )

        # Allow config to take effect
        await asyncio.sleep(0.5)

        # -----------------------------------------------------------------
        # Transition 3: Selective rollback (ACL module only to v1)
        # -----------------------------------------------------------------
        # Expected result: Hybrid snapshot with:
        #   - ACL from v1 (1 rule, permit)
        #   - NAT44 from v2 (600s) - NOT rolled back
        #   - QoS from v2 (DSCP 20) - NOT rolled back
        # -----------------------------------------------------------------
        context.reporter.print_progress(
            "Testing selective rollback (ACL only to v1)..."
        )
        context.require_live_traffic_task(
            rb_gen_task, "selective rollback"
        )

        modules_to_rollback = ["kinetum.acl"]
        rollback_result = await context.control.rollback(
            v1_snapshot_id,
            module_ids=modules_to_rollback,
            expected_revision=stats_v2.active_revision,
        )

        selective_success = rollback_result.success
        hybrid_snapshot_id = rollback_result.new_snapshot_id if selective_success else ""

        # Post-selective snapshot for metrics (and pre for transition 4)
        stats_selective: Optional[StatsResult] = None
        if selective_success:
            # Verify hybrid snapshot is different from both v1 and v2
            is_hybrid = hybrid_snapshot_id not in (
                v1_snapshot_id,
                v2_snapshot_id,
            )
            if is_hybrid:
                context.reporter.print_progress(
                    f"Selective rollback created hybrid: {hybrid_snapshot_id}"
                )
                context.reporter.print_progress(
                    "  Expected: ACL=v1 (1 rule/permit), NAT=v2 (600s), QoS=v2 (10Gbps/DSCP20)"
                )
            else:
                context.reporter.print_warning(
                    "Selective rollback did NOT create hybrid snapshot "
                    f"(got {hybrid_snapshot_id}, expected different from "
                    f"{v1_snapshot_id} and {v2_snapshot_id})"
                )
                selective_success = False

            # Capture post-selective snapshot for transition 3 metrics
            stats_selective = await context.get_stats_before_deadline(rb_deadline, "selective rollback")
            _, selective_epoch = (
                require_active_snapshot_observation(
                    stats_selective,
                    "post-selective-rollback",
                    hybrid_snapshot_id,
                )
            )
            if (
                selective_epoch != rollback_result.epoch
                or stats_selective.active_revision
                != rollback_result.new_revision
            ):
                raise RuntimeError(
                    "selective rollback result and telemetry identity disagree"
                )
            active_hybrid = await context.control.get_active_snapshot()
            context.require_selective_rollback_content(
                active_v1,
                active_v2,
                active_hybrid,
                rollback_result.new_snapshot_id,
                rollback_result.new_revision,
            )
            result.selective_rollback_success = selective_success
            result.selective_rollback_modules = modules_to_rollback if selective_success else []
            result.selective_rollback_snapshot_id = hybrid_snapshot_id
            context.artifacts.write_transition_metrics(
                stats_v2, stats_selective,
                v2_epoch, selective_epoch,
                transition_type=TransitionType.ROLLBACK_SELECTIVE,
            )
        else:
            context.reporter.print_warning(
                f"Selective rollback failed: {rollback_result.diagnostic}"
            )

        # -----------------------------------------------------------------
        # Transition 4: Full rollback to v1
        # -----------------------------------------------------------------
        # Expected result: All modules restored to v1 settings
        # -----------------------------------------------------------------
        context.reporter.print_progress("Testing full rollback to v1...")

        # Pre for transition 4: use stats_selective if available, else stats_v2
        pre_full = stats_selective if stats_selective else stats_v2
        context.require_live_traffic_task(rb_gen_task, "full rollback")

        full_rollback_result = await context.control.rollback(
            v1_snapshot_id,
            expected_revision=pre_full.active_revision,
        )

        full_success = full_rollback_result.success

        if full_success and full_rollback_result.new_snapshot_id != v1_snapshot_id:
            context.reporter.print_warning(
                "Full rollback response identity mismatch: "
                f"got {full_rollback_result.new_snapshot_id}, expected "
                f"{v1_snapshot_id}"
            )
            full_success = False

        if full_success:
            # Verify we're back to v1 snapshot
            stats_after_full = await context.get_stats_before_deadline(rb_deadline, "full rollback")
            restored_snapshot, restored_epoch = require_active_snapshot_observation(
                stats_after_full,
                "post-full-rollback",
                v1_snapshot_id,
            )
            if (
                restored_epoch != full_rollback_result.epoch
                or stats_after_full.active_revision
                != full_rollback_result.new_revision
            ):
                raise RuntimeError(
                    "full rollback result and telemetry identity disagree"
                )
            active_after_full = await context.control.get_active_snapshot()
            if active_after_full != active_v1:
                raise RuntimeError(
                    "full rollback did not restore exact v1 snapshot content"
                )
            result.full_rollback_success = True
            result.full_rollback_snapshot_id = restored_snapshot

            context.reporter.print_progress(
                f"Full rollback restored: {restored_snapshot}"
            )
            context.reporter.print_progress(
                "  Restored: ACL=v1, NAT=v1, QoS=v1 (all modules)"
            )

            # Record transition 4: selective/v2 -> full rollback
            context.artifacts.write_transition_metrics(
                pre_full, stats_after_full,
                pre_full.active_epoch, restored_epoch,
                transition_type=TransitionType.ROLLBACK_FULL,
            )
        elif not full_rollback_result.success:
            context.reporter.print_warning(
                f"Full rollback failed: {full_rollback_result.diagnostic}"
            )

        # -----------------------------------------------------------------
        # TRAFFIC-UNDER-TRANSITION: Collect and analyze
        # -----------------------------------------------------------------
        rb_pkt_stats = await rb_gen_task
        await asyncio.sleep(1.0)
        rb_analysis = await context.complete_capture(rb_pcap, rb_pkt_stats)
        rb_capturing = False

        rb_tx = rb_pkt_stats.tx_count
        rb_rx = rb_analysis.valid
        rb_loss = rb_analysis.loss_pct(rb_tx)
        rb_latency = context.measured_average_latency(rb_analysis)

        # -----------------------------------------------------------------
        # Build result
        # -----------------------------------------------------------------
        rb_traffic_evidence_exact = context.traffic_observation_is_clean(rb_pkt_stats, rb_analysis)
        traffic_ok = (
            rb_traffic_evidence_exact
            and rb_loss <= context.config.max_loss_pct
        )
        passed = full_success and selective_success and traffic_ok

        result = replace(
            result,
            passed=passed,
            duration_s=time.monotonic() - start_time,
            tx_count=rb_tx,
            rx_count=rb_rx,
            loss_pct=rb_loss,
            avg_latency_us=rb_latency,
            message=context.rollback_result_message(
                full_success,
                selective_success,
                traffic_ok,
                rb_traffic_evidence_exact,
                rb_loss,
            ),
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
            "rollback",
            rb_sender,
            rb_gen_task,
            cancel_task=True,
            capture_active=rb_capturing,
        )
