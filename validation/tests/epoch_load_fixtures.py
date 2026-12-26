"""Construct coherent stream/worker publications for epoch load and orchestration fixtures."""

import base64
import json

from kinetum_validation.config.profiles import TransitionType
from kinetum_validation.evidence.transitions import PROTOCOL_FAULT_CODE_ORDER

from kinetum_validation.plan_metadata import PlanIoStreamMetadata, PlanPortMetadata, PlanTopologyMetadata
from kinetum_validation.control.telemetry import (
    BoundaryEpochStatsResult,
    EpochCertificateStatsResult,
    EpochGraceStatsResult,
    EpochTransactionStatsResult,
    StatsResult,
    StreamStatsResult,
    WorkerCounterStatsResult,
    WorkerEpochStatsResult,
)
from kinetum_validation.control.telemetry_validation import execution_observation
from kinetum_validation.evidence.epoch_load import EpochLoadPhase


def load_topology(rx_ports=(0, 1)):
    """Declare each RX queue and one TX stream with exact plan direction and storage arms."""
    ports = tuple(
        PlanPortMetadata(port, f"wan{port}", "driver", str(port), "PORT_DIRECTION_RX_ONLY", 0, "")
        for port in sorted(set(rx_ports))
    ) + (PlanPortMetadata(2, "lan0", "driver", "2", "PORT_DIRECTION_TX_ONLY", 0, ""),)
    streams = tuple(
        PlanIoStreamMetadata(f"rx{i}", port, "IO_STREAM_DIRECTION_RX", f"lane{i}", "", i, "pool", ())
        for i, port in enumerate(rx_ports)
    ) + (PlanIoStreamMetadata("tx", 2, "IO_STREAM_DIRECTION_TX", "egress", "", 0, None, ("pool",)),)
    return PlanTopologyMetadata(ports, streams, (), (), (), (), ())


def load_snapshot(step, *, offsets=(0, 450_000_000, 900_000_000), rates=(500, 500), rx_ports=(0, 1), epoch=1,
                  counts=None, generation=None, observation_epoch=None, collected=None, packet_size=64):
    """Publish coherent per-owner vectors at independently phased source times.

    Packet counts follow the supplied synthetic constant rates. These are
    arithmetic fixtures, not observations from a traffic generator.
    """
    times = tuple(int(step * 1_000_000_000) + offset for offset in offsets)
    if counts is None:
        counts = tuple(int(times[i] * rate // 1_000_000_000) for i, rate in enumerate(rates))
    if generation is None:
        generation = int(step)
    if observation_epoch is None:
        observation_epoch = epoch
    total = sum(counts)
    workers = [
        WorkerCounterStatsResult(i, observation_epoch, generation, timestamp, counts[i], 0, 0,
                                 counts[i] * packet_size, 0, 0)
        for i, timestamp in enumerate(times[:-1])
    ]
    workers.append(WorkerCounterStatsResult(
        len(counts), observation_epoch, generation, times[-1], 0, total, 0, 0, total * packet_size, 0,
    ))
    streams = [
        StreamStatsResult(f"rx{i}", port, "rx", i, i, i, times[i], counts[i], counts[i] * packet_size, 0)
        for i, port in enumerate(rx_ports)
    ] + [StreamStatsResult("tx", 2, "tx", len(counts), len(counts), 0, times[-1], total, total * packet_size, 0)]
    return StatsResult(
        success=True, runtime_generation=1, transition_plan_content_hash=base64.b64encode(b"p" * 32).decode("ascii"),
        active_snapshot_id=f"snapshot{epoch}", active_revision=epoch, active_epoch=epoch,
        transition_active_validation_hash=base64.b64encode(f"epoch{epoch}".encode().ljust(32, b"\0")).decode("ascii"),
        allocated_epoch_high_watermark=epoch, transition_state="EPOCH_TRANSITION_STATE_IDLE",
        expected_workers=len(times), execution_participant_count=len(times), region_count=len(times),
        collection_monotonic_ns=max(times) + 10_000_000 if collected is None else collected,
        latest_bank_publication_monotonic_ns=max(times),
        rx_packets=total, tx_packets=total, rx_bytes=total * packet_size, tx_bytes=total * packet_size,
        worker_counters=workers, stream_stats=streams,
    )


def transition_metric(
    transition_type: TransitionType,
    from_epoch: int,
    to_epoch: int,
    ack_gate_ns: int,
    fanout_overflow: int = 0,
) -> dict:
    """Build a minimal transition_metrics.jsonl record."""
    return {
        "transition_type": transition_type.value,
        "runtime_generation": 1,
        "transition_generation": to_epoch,
        "from_epoch": from_epoch,
        "to_epoch": to_epoch,
        "transition_state": "EPOCH_TRANSITION_STATE_IDLE",
        "transition_success_blocked": False,
        "counter_observations": {
            "expected_workers": 1,
            "before": {
                "snapshot_id": f"snapshot.{from_epoch}", "active_epoch": from_epoch,
                "collection_monotonic_ns": 100,
                "workers": [{
                    "worker_index": 0, "observation_epoch": from_epoch,
                    "publication_generation": 1, "published_monotonic_ns": 100,
                    "rx_packets": 100, "tx_packets": 100, "dropped_packets": 0,
                    "rx_bytes": 6400, "tx_bytes": 6400, "fanout_overflow": 0,
                }],
            },
            "after": {
                "snapshot_id": f"snapshot.{to_epoch}", "active_epoch": to_epoch,
                "collection_monotonic_ns": 200,
                "workers": [{
                    "worker_index": 0, "observation_epoch": to_epoch,
                    "publication_generation": 2, "published_monotonic_ns": 200,
                    "rx_packets": 1100, "tx_packets": 1100, "dropped_packets": 0,
                    "rx_bytes": 70400, "tx_bytes": 70400, "fanout_overflow": fanout_overflow,
                }],
            },
        },
        "rx_packets_delta": 1000,
        "tx_packets_delta": 1000,
        "dropped_packets_delta": 0,
        "protocol_fault_deltas": {
            code: 0 for code in PROTOCOL_FAULT_CODE_ORDER
        },
        "boundary_epoch_stats": [
            {
                "boundary_id": "region_0->region_1",
                "boundary_index": 0,
                "transition_generation": to_epoch,
                "from_epoch": from_epoch,
                "to_epoch": to_epoch,
                "cut_sequence": 1000,
                "sender_phase": "BOUNDARY_SENDER_PHASE_OPEN",
                "receiver_phase": "BOUNDARY_RECEIVER_PHASE_OPEN",
                "data_enqueued_sequence_delta": 1000,
                "data_dequeued_sequence_delta": 1000,
                "cut_delivery_duration_ns": ack_gate_ns // 4,
                "cut_drain_duration_ns": ack_gate_ns // 2,
                "ack_gate_duration_ns": ack_gate_ns,
                "data_backpressure_events_delta": 1,
            }
        ],
        "region_epoch_stats": [
            {
                "region_id": 0,
                "minimum_active_epoch": to_epoch,
                "maximum_active_epoch": to_epoch,
                "minimum_source_epoch": to_epoch,
                "maximum_source_epoch": to_epoch,
                "active_unretired": 0,
                "future_unretired": 0,
                "activated_participants": 1,
                "worker_count": 1,
                "fanout_overflow_delta": fanout_overflow,
            },
        ],
        "stage_stats": [
            {
                "stage_id": "stage_0",
                "in_packets_delta": 1000,
                "out_packets_delta": 1000,
                "dropped_packets_delta": 0,
            },
        ],
    }


def _gateway_epoch_metrics(ack_gate_ns: int) -> dict:
    """Construct matching three-worker counters and the two CUT/ACK observations."""
    record = transition_metric(TransitionType.EPOCH, 1, 2, ack_gate_ns)
    observations = record["counter_observations"]
    observations["expected_workers"] = 3
    for endpoint in ("before", "after"):
        original = observations[endpoint]["workers"][0]
        observations[endpoint]["snapshot_id"] = "snapshot1" if endpoint == "before" else "snapshot2"
        total = original["rx_packets"]
        observations[endpoint]["workers"] = [
            {
                **original, "worker_index": index,
                "rx_packets": rx, "tx_packets": tx,
                "rx_bytes": rx * 64, "tx_bytes": tx * 64,
            }
            for index, (rx, tx) in enumerate(((total // 2, 0), (total // 2, 0), (0, total)))
        ]
    boundary = record["boundary_epoch_stats"][0]
    record["boundary_epoch_stats"] = [
        {
            **boundary, "boundary_id": f"boundary.acl{index}.nat", "boundary_index": index,
            "cut_sequence": 100, "data_enqueued_sequence_delta": 500,
            "data_dequeued_sequence_delta": 500, "data_backpressure_events_delta": 0,
        }
        for index in range(2)
    ]
    region = record["region_epoch_stats"][0]
    record["region_epoch_stats"] = [{**region, "region_id": index} for index in range(3)]
    record["stage_stats"] = [
        {"stage_id": name, "in_packets_delta": count, "out_packets_delta": count, "dropped_packets_delta": 0}
        for name, count in (
            ("rx0", 500), ("parse0", 500), ("acl0", 500),
            ("rx1", 500), ("parse1", 500), ("acl1", 500),
            ("nat", 1000), ("qos", 1000), ("tx", 1000),
        )
    ]
    return record


def qualified_load_evidence(run_root, target_pps=500, *, record_execution=False, ack_gate_ns=100):
    """Produce real qualifying phase witnesses for a synthetic advancing transition."""
    arguments = {"rates": (target_pps, target_pps)}
    targets = {0: target_pps, 1: target_pps}
    old = EpochLoadPhase(load_topology(), load_snapshot(10, **arguments), targets)
    for step in (15, 16, 18, 20, 22):
        old.observe(load_snapshot(step, **arguments))
    new = EpochLoadPhase(load_topology(), load_snapshot(23, epoch=2, **arguments), targets)
    for step in (23, 24, 26, 28, 30):
        new.observe(load_snapshot(step, epoch=2, **arguments))
    if not old.complete or not new.complete:
        raise AssertionError("fixture failed actual load qualification")
    evidence = {
        "run_root": str(run_root), "old": old.evidence(), "new": new.evidence(), "load_qualified": True,
        "apply": {"success": True, "snapshot_id": "snapshot2", "revision": 2, "epoch": 2, "diagnostic": ""},
        "failure": "",
    }
    if record_execution:
        final = load_snapshot(30, epoch=2, **arguments)
        final.quiescence_reader_count, final.boundary_count = 3, 2
        final.latest_terminal = EpochTransactionStatsResult(
            mutation_sequence=2, from_epoch=1, to_epoch=2,
            outcome="EPOCH_TRANSITION_OUTCOME_COMPLETE", failure_code="EPOCH_TRANSITION_FAILURE_CODE_NONE")
        final.certificate = EpochCertificateStatsResult(
            runtime_generation=1, transition_generation=2, from_epoch=1,
            to_epoch=2, execution_complete=3, execution_total=3, reader_complete=3, reader_total=3,
            boundary_complete=2, boundary_total=2, state="EPOCH_CERTIFICATE_STATE_RECLAMATION_READY",
            fault="EPOCH_CERTIFICATE_FAULT_NONE")
        final.grace = EpochGraceStatsResult(finished_monotonic_ns=27_000_000_000, readers_complete=3, readers_total=3)
        final.worker_epoch_stats = [WorkerEpochStatsResult(
            worker_id=f"w{i}", worker_index=i, transition_generation=2,
            from_epoch=1, to_epoch=2, active_epoch=2, activation_complete=True) for i in range(3)]
        final.boundary_epoch_stats = [BoundaryEpochStatsResult(
            boundary_id=f"boundary.acl{i}.nat", sender_worker_index=i,
            receiver_worker_index=2) for i in range(2)]
        evidence["execution"] = execution_observation(final)
        plan_file = run_root / "runtime_bundle" / "configs" / "plan.pbtxt"
        plan_file.parent.mkdir(exist_ok=True, parents=True)
        plan_file.write_text('content_hash: "' + (b"p" * 32).hex() + '"\n' + ''.join(
            f'worker_placements {{\n  worker_id: "w{i}"\n  worker_index: {i}\n'
            f'  region_id: {i}\n  cpu_core_ids: {i}\n}}\n'
            for i in range(3)) + ''.join(
            f'boundaries {{\n  boundary_id: "boundary.acl{i}.nat"\n'
            f'  sender_worker_id: "w{i}"\n  receiver_worker_id: "w2"\n}}\n'
            for i in range(2)), encoding="utf-8")
        (run_root / "transition_metrics.jsonl").write_text(
            json.dumps(_gateway_epoch_metrics(ack_gate_ns), allow_nan=False) + "\n", encoding="utf-8",
        )
    return evidence
