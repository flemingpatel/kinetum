"""Qualify one live configuration transition under continuous traffic."""

from __future__ import annotations

import asyncio
import time
from dataclasses import replace

from ..config.limits import CONSTANTS, INITIAL_GENERATION_TAG, NEXT_GENERATION_TAG
from ..results import AnalysisResult, EpochTestResult
from ..traffic.base import TrafficSender
from ..config.profiles import DeploymentMode, StreamTopologyProfile, TransitionType
from ..config.run import epoch_window_has_capacity, timed_packet_count_fits
from ..process.installation import is_symlink_free_regular_file
from ..control.telemetry import StatsResult
from ..control.mutations import ApplyConfigResult
from .context import (
    ScenarioContext,
    EPOCH_LOAD_STATS,
    POST_SEND_DRAIN_S,
)
from ..control.telemetry_validation import (
    require_active_snapshot_observation,
    boundary_transition_is_complete,
    execution_observation,
    execution_transition_is_complete,
    require_boundary_owners,
)
from ..process.system_tools import RECOVERABLE_EXCEPTIONS
from ..evidence.gateway_epoch import drained_sequences
from ..evidence.metadata import read_run_object
from .gateway_epoch import GatewayEpoch
from .parser_qos import EpochRssRun


def _native_generation_transition_is_exact(analysis: AnalysisResult, initial_count: int) -> bool:
    """Require one ordered tag change per ingress within its successful-send populations."""
    if not analysis.streams or initial_count <= 0:
        return False
    stream_count = len(analysis.streams)
    for row in analysis.streams:
        initial_sent = initial_count // stream_count + int(row.stream_index < initial_count % stream_count)
        if (
            row.first_tag != INITIAL_GENERATION_TAG or row.last_tag != NEXT_GENERATION_TAG
            or row.tag_transition_count != 1 or row.transition_seq < initial_count
        ):
            return False
        if (
            not 0 < row.tag_counts.get(INITIAL_GENERATION_TAG, 0) <= initial_sent
            or not 0 < row.tag_counts.get(NEXT_GENERATION_TAG, 0) <= row.expected_count - initial_sent
        ):
            return False
    return True


def _epoch_traffic_populations(counts: dict, analysis: AnalysisResult, overlap: bool) -> tuple:
    """Keep exact offered and returned traffic populations independently of the configuration epoch."""
    tags = (INITIAL_GENERATION_TAG, NEXT_GENERATION_TAG)
    if set(counts) != set(tags) or set(analysis.tag_counts) != set(tags):
        return (None, None), (None, None), False
    sent = tuple(counts[tag] for tag in tags)
    received = tuple(analysis.tag_counts[tag] for tag in tags)
    valid = all(0 < returned <= offered for offered, returned in zip(sent, received))
    return sent, received, valid and (overlap or _native_generation_transition_is_exact(analysis, sent[0]))


def _epoch_boundary_result(
    context: ScenarioContext, before: StatsResult, after: StatsResult, applied: ApplyConfigResult,
) -> EpochTestResult:
    """Derive final protocol facts independently of the traffic and load verdicts."""
    require_active_snapshot_observation(after, "epoch final observation")
    if (before.runtime_generation, before.transition_plan_content_hash) != (
        after.runtime_generation, after.transition_plan_content_hash,
    ):
        raise RuntimeError("runtime or plan changed across epoch evidence")
    if before.protocol_fault_counts.keys() != after.protocol_fault_counts.keys():
        raise RuntimeError("protocol fault membership changed")
    faults = 0
    for code, count in after.protocol_fault_counts.items():
        if count < before.protocol_fault_counts[code]:
            raise RuntimeError("protocol fault counters regressed")
        faults += count - before.protocol_fault_counts[code]
    previous = {row.boundary_id: row for row in before.boundary_epoch_stats}
    if context.plan_topology is None:
        raise RuntimeError("epoch transition lacks its packed plan")
    require_boundary_owners(context.plan_topology, before)
    require_boundary_owners(context.plan_topology, after)
    boundary_count = len(context.plan_topology.boundaries)
    terminal = after.latest_terminal
    generation = terminal.mutation_sequence if terminal is not None else 0
    completed = 0
    backpressure = 0
    for row in after.boundary_epoch_stats:
        prior = previous[row.boundary_id]
        if row.endpoint_identity() != prior.endpoint_identity():
            raise RuntimeError(f"boundary {row.boundary_id} changed endpoints or capacities")
        if row.data_backpressure_events < prior.data_backpressure_events:
            raise RuntimeError(f"boundary {row.boundary_id} backpressure regressed")
        backpressure += row.data_backpressure_events - prior.data_backpressure_events
        completed += int(boundary_transition_is_complete(row, generation, before.active_epoch, applied.epoch))
        context.reporter.print_progress(
            f"  {row.boundary_id}: cut={row.cut_sequence} enqueued={row.data_enqueued_sequence}"
            f" dequeued={row.data_dequeued_sequence} ack_gate_ns={row.ack_gate_duration_ns}"
        )
    transitions = int((after.active_epoch, after.active_snapshot_id, after.active_revision) == (
        applied.epoch, applied.snapshot_id, applied.revision,
    ))
    execution = (transitions == 1 and faults == 0 and
                 execution_transition_is_complete(context.plan_topology, after, before.active_epoch, applied.epoch))
    return EpochTestResult(
        passed=False, transitions_observed=transitions, boundary_count=boundary_count,
        completed_boundaries=completed, protocol_faults_observed=faults, backpressure_events=backpressure,
        execution_transition_validated=execution,
        boundary_ordering_validated=execution and boundary_count > 0 and completed == boundary_count,
    )


def _epoch_population(context: ScenarioContext) -> GatewayEpoch | EpochRssRun | None:
    """Select commissioning only for workloads that measure a specific flow-to-queue map."""
    config = context.config
    if config.epoch.traffic == "occupied":
        return GatewayEpoch(context)
    if config.deployment == DeploymentMode.PARSER_QOS and config.stream_topology == StreamTopologyProfile.RX_RSS_2:
        return EpochRssRun(context)
    return None


def _epoch_inputs(context: ScenarioContext, sustained_overlap: bool):
    """Resolve the target snapshot and bound the exact measurement window before traffic."""
    epoch_config = context.config.epoch
    if not epoch_window_has_capacity(
        epoch_config.duration_s, epoch_config.initial_duration_s, epoch_config.overlap_window_ms, sustained_overlap,
    ):
        raise RuntimeError("epoch window cannot contain both load phases and the final tail")
    if not timed_packet_count_fits(epoch_config.pps, epoch_config.duration_s):
        raise RuntimeError("epoch rate or packet count is outside the supported range")
    if context.config.spec.config_snapshot_v2 is None:
        raise RuntimeError("epoch requires a target configuration snapshot")
    config_v2 = context.config.input_path(context.config.spec.config_snapshot_v2)
    if not is_symlink_free_regular_file(config_v2):
        raise RuntimeError("config_snapshot_v2 is not an exact regular file")
    epoch_pkt_config = replace(
        context.config.packet,
        pps=epoch_config.pps,
        duration_s=epoch_config.duration_s,
    )
    return epoch_pkt_config, config_v2


async def _start_overlap(context: ScenarioContext, sender: TrafficSender, initial_deadline: float,
                         qualification_deadline: float, sustained_overlap: bool) -> float:
    """Complete the initial offer and return the local time of the acknowledged tag change."""
    # Traffic populations do not identify configuration epochs. Establish
    # their intended load before allowing the configuration mutation.
    remaining = initial_deadline - time.monotonic()
    if remaining <= 0.0:
        raise RuntimeError(
            "source progress missed the initial traffic interval"
        )
    await asyncio.sleep(remaining)
    await context.run_before_deadline(
        lambda: sender.start_generation_overlap(NEXT_GENERATION_TAG), qualification_deadline,
        "starting generation overlap",
    )
    overlap_started = time.monotonic()
    if sustained_overlap:
        context.reporter.print_progress(
            "Traffic driver started sustained generation-tag overlap"
        )
    else:
        context.reporter.print_progress(
            f"Requested generation tag {NEXT_GENERATION_TAG} before load qualification"
        )
    return overlap_started


async def run_epoch_test(context: ScenarioContext) -> EpochTestResult:
    """
    Run epoch transition test (boundary-ordering validation).

    Validates boundary ordering during configuration transitions:
    1. Query one exact current DP epoch.
    2. Establish the intended ingress load with separate traffic populations.
    3. Qualify that load under the old configuration before dispatching Apply.
    4. Retain traffic through exact completion and target-load qualification.
    5. Require exact traffic within both the authored loss limit and epoch ceiling, one
       COMPLETE terminal identity, every compiled boundary's matching
       CUT/ACK proof, and zero protocol-fault delta.

    Returns
    -------
    EpochTestResult
        Epoch test results.
    """
    context.reporter.print_step("EPOCH TEST")

    start_time = time.monotonic()
    epoch_config = context.config.epoch
    pcap_file = context.config.output_dir / "epoch_capture.pcap"

    # Capture configuration and participant identity before source admission.
    # Traffic-generation tags never encode this configuration epoch.
    if not context.control:
        return EpochTestResult(
            passed=False,
            duration_s=time.monotonic() - start_time,
            message="Error: exact current-epoch observation is unavailable",
        )
    try:
        traffic_start_stats = await context.get_stats_snapshot(EPOCH_LOAD_STATS)
        _, dp_epoch_start = require_active_snapshot_observation(
            traffic_start_stats, "epoch traffic start"
        )
    except RuntimeError as exc:
        return EpochTestResult(
            passed=False,
            duration_s=time.monotonic() - start_time,
            message=f"Error: {exc}",
        )
    context.reporter.print_progress(f"DP current epoch: {dp_epoch_start}")

    sender = None
    apply_task = None
    applied = None
    old_load = None
    new_load = None
    execution = None
    failure_reason = "epoch did not finish"
    capture_active = False
    protocol_result = EpochTestResult(passed=False)
    ordinary = None
    population = None

    async def retire_and_record() -> None:
        """Retire every owner before recording a late Apply result, preserving all failures."""
        failures = []
        message = failure_reason

        def remember_failure(owner: str, error: BaseException) -> None:
            """Include each finalization failure in both the saved outcome and raised diagnostic."""
            nonlocal message
            failures.append(error)
            detail = f"{owner}: {type(error).__name__}: {error}"
            message = f"{message}; {detail}" if message else detail

        try:
            await context.retire_scenario_traffic(
                "epoch", sender, apply_task, capture_active=capture_active,
            )
        except BaseException as error:  # pylint: disable=broad-exception-caught
            remember_failure("retirement", error)
        try:
            context.artifacts.write_epoch_load(
                old_load, new_load, applied, message, execution=execution, ordinary=ordinary,
                rss=population.proof if isinstance(population, EpochRssRun) else None,
                occupied=population.proof if isinstance(population, GatewayEpoch) else None,
            )
        except BaseException as error:  # pylint: disable=broad-exception-caught
            remember_failure("load evidence", error)
        if failures:
            primary = next((error for error in failures if isinstance(error, Exception)), failures[0])
            if isinstance(primary, Exception):
                raise RuntimeError(message) from primary
            primary.add_note(message)
            raise primary

    try:
        sustained_overlap = context.require_traffic().requires_sustained_generation_overlap
        epoch_pkt_config, config_v2 = _epoch_inputs(context, sustained_overlap)
        population = _epoch_population(context)
        if population is not None:
            try:
                traffic_start_stats = await population.prepare(epoch_pkt_config)
            except TimeoutError as exc:
                raise RuntimeError("epoch traffic preparation timed out before the scored offer") from exc
            _, dp_epoch_start = require_active_snapshot_observation(traffic_start_stats, "post-commissioning")
        lanes = population.lane_targets if population is not None else None
        old_load = context.epoch_load_phase(traffic_start_stats, lanes)
        context.reporter.print_progress("Starting packet capture...")
        capture_active = True
        await context.require_traffic().start_capture(
            pcap_file, f"udp dst port {context.config.packet.base_dport}"
        )

        sender = context.require_traffic().make_sender(epoch_pkt_config)

        context.reporter.print_progress(
            f"Starting traffic: {epoch_pkt_config.pps} PPS, "
            f"{epoch_pkt_config.packet_size}B for {epoch_pkt_config.duration_s}s"
        )

        await sender.begin_generation_tags(
            epoch_config.duration_s,
            INITIAL_GENERATION_TAG,
            NEXT_GENERATION_TAG,
        )
        traffic_started = time.monotonic()
        initial_deadline = traffic_started + epoch_config.initial_duration_s
        epoch_end_deadline = traffic_started + epoch_config.duration_s
        qualification_deadline = epoch_end_deadline - CONSTANTS.EPOCH_TAIL_S

        context.reporter.print_progress(
            f"Initial-generation traffic for {epoch_config.initial_duration_s}s..."
        )
        pre_snapshot_margin = min(0.25, epoch_config.initial_duration_s / 2.0)
        await asyncio.sleep(epoch_config.initial_duration_s - pre_snapshot_margin)

        pre_stats = await context.wait_for_traffic_progress(
            traffic_start_stats, initial_deadline, "epoch pre-transition traffic",
            required_live_task=None, selection=EPOCH_LOAD_STATS,
        )
        context.reporter.print_progress(
            f"Pre-transition snapshot: epoch={pre_stats.active_epoch}"
            f" rx={pre_stats.rx_packets} tx={pre_stats.tx_packets}"
        )

        overlap_started = await _start_overlap(context, sender, initial_deadline, qualification_deadline,
                                               sustained_overlap)
        pre_stats = await context.wait_for_epoch_load(old_load, epoch_end_deadline, sender)
        if population is not None:
            await population.sample(10)
        if qualification_deadline - time.monotonic() <= CONSTANTS.EPOCH_LOAD_MIN_PHASE_S:
            raise RuntimeError("traffic window cannot contain target qualification after Apply")

        async def apply_configuration() -> ApplyConfigResult:
            """Retain the accepted mutation result even when traffic qualification expires."""
            nonlocal applied
            applied = await context.control.apply_config(config_v2, expected_revision=pre_stats.active_revision)
            return applied

        context.reporter.print_progress(f"Applying configuration after qualified epoch {dp_epoch_start} load...")
        sender.require_generation_active()
        apply_task = asyncio.create_task(apply_configuration())
        done, _ = await asyncio.wait({apply_task}, timeout=max(0.0, qualification_deadline - time.monotonic()))
        if not done:
            raise RuntimeError("Apply exceeded the traffic qualification window")
        applied = await apply_task
        apply_task = None
        if not applied.success:
            raise RuntimeError(
                f"configuration transition failed: {applied.diagnostic}"
            )
        if applied.epoch <= dp_epoch_start:
            raise RuntimeError("configuration transition returned a stale epoch")
        context.reporter.print_progress(
            f"Config v2 applied at exact epoch {applied.epoch}"
        )
        completed = await context.wait_for_epoch_completion(pre_stats, applied, qualification_deadline, sender)
        protocol_result = _epoch_boundary_result(context, traffic_start_stats, completed, applied)
        execution = execution_observation(completed)
        # Preserve COMPLETE even if target-load qualification later fails.
        # The counter window includes initial traffic and old-load qualification.
        context.artifacts.write_transition_metrics(
            traffic_start_stats, completed, dp_epoch_start, applied.epoch, transition_type=TransitionType.EPOCH,
        )
        new_load = context.epoch_load_phase(completed, lanes)
        await context.wait_for_epoch_load(new_load, epoch_end_deadline, sender)
        if population is not None:
            await population.sample(20)
        if sustained_overlap:
            minimum_end = overlap_started + epoch_config.overlap_window_ms / 1000.0
            if minimum_end >= qualification_deadline:
                raise RuntimeError("minimum overlap cannot finish inside the traffic window")
            remaining_overlap = minimum_end - time.monotonic()
            if remaining_overlap > 0.0:
                await asyncio.sleep(remaining_overlap)
        sender.require_generation_active()
        await context.run_before_deadline(
            sender.end_generation_overlap, qualification_deadline, "ending generation overlap",
        )

        context.reporter.print_progress("Completing the remaining traffic tail...")
        remaining = epoch_end_deadline - time.monotonic()
        if remaining <= 0.0:
            raise RuntimeError(
                "configuration transition exceeded the authored traffic window"
            )
        await asyncio.sleep(remaining)
        stats = await sender.finish_generation_tags()

        # Keep capture open for the bounded post-send dataplane drain.
        await asyncio.sleep(POST_SEND_DRAIN_S)

        context.reporter.print_progress("Analyzing epoch transition...")

        analysis = await context.complete_capture(
            pcap_file=pcap_file,
            sender=stats,
        )
        capture_active = False

        loss_pct = analysis.loss_pct(stats.tx_count)
        # Exact sender/capture accounting remains mandatory; the selected
        # validation profile may separately admit its bounded loss SLO.
        traffic_within_tolerance = (
            context.traffic_observation_is_clean(stats, analysis)
            and loss_pct <= CONSTANTS.EPOCH_LOSS_TOLERANCE_PCT
            and loss_pct <= context.config.max_loss_pct
        )

        sent, received, generation_tags_valid = _epoch_traffic_populations(
            stats.generation_tag_counts, analysis, sustained_overlap,
        )

        # Recheck protocol state through the traffic tail without replacing
        # the completion record or treating cross-epoch counters as a rate.
        if population is not None:
            post_stats = await population.finish(read_run_object(pcap_file.with_suffix(".trex_stats.json")))
        else:
            post_stats = await context.get_stats_snapshot(EPOCH_LOAD_STATS)
        if context.config.stream_topology == StreamTopologyProfile.RX_RSS_6 and population is None:
            ordinary = {"num_flows": epoch_pkt_config.num_flows, "start": drained_sequences(traffic_start_stats),
                        "end": drained_sequences(post_stats)}
            if ordinary["start"] != ordinary["end"]:
                raise ValueError("ordinary gateway epoch transferred packets between workers")
        result = _epoch_boundary_result(context, traffic_start_stats, post_stats, applied)
        protocol_result = result
        if result.execution_transition_validated:
            new_load.validate_observation(post_stats)
            context.artifacts.build_transition_metrics(
                traffic_start_stats, post_stats, dp_epoch_start, applied.epoch, transition_type=TransitionType.EPOCH,
            )
        result = replace(
            result,
            passed=all((traffic_within_tolerance, generation_tags_valid, result.execution_transition_validated,
                        result.boundary_count == 0 or result.boundary_ordering_validated,
                        old_load.complete, new_load.complete)),
            duration_s=time.monotonic() - start_time,
            total_sent=stats.tx_count,
            total_received=analysis.valid,
            initial_generation_sent=sent[0],
            next_generation_sent=sent[1],
            initial_generation_received=received[0],
            next_generation_received=received[1],
            generation_tag_transition_seq=(
                analysis.transition_seq if analysis.transition_seq >= 0 else -1
            ),
            loss_pct=loss_pct,
            avg_latency_us=context.measured_average_latency(analysis),
            load_qualified=old_load.complete and new_load.complete,
        )
        result.message = context.epoch_result_message(result, traffic_within_tolerance, generation_tags_valid)
        failure_reason = "" if result.passed else result.message
        return result

    except RECOVERABLE_EXCEPTIONS as e:
        failure_reason = f"{type(e).__name__}: {e}"
        context.reporter.print_error("Epoch test failed", failure_reason)
        return replace(
            protocol_result,
            duration_s=time.monotonic() - start_time,
            load_qualified=old_load is not None and new_load is not None and old_load.complete and new_load.complete,
            message=f"Error: {e}",
        )
    except BaseException as error:
        failure_reason = f"{type(error).__name__}: {error}"
        raise
    finally:
        await retire_and_record()
