"""Qualify ingress load from complete owner publications within one configuration."""

from __future__ import annotations

import base64
import math
from dataclasses import asdict, dataclass
from enum import Enum
from pathlib import Path
from typing import Optional

from . import parser_qos
from .gateway_epoch import check_gateway_epoch, check_idle_sequences, increments
from .metadata import read_run_object
from ..traffic.trex.protocol import generation_counts
from ..config.limits import CONSTANTS, INITIAL_GENERATION_TAG, NEXT_GENERATION_TAG
from ..json_fields import (
    MAX_JSON_DOCUMENT_CHARACTERS,
    parse_exact_json_object,
    require_array,
    require_bool,
    require_exact_keys,
    require_key_contract,
    require_absolute_path,
    require_int,
    require_number,
    require_object,
    require_string,
)
from .transitions import read_transition_metrics
from ..plan_metadata import PlanTopologyMetadata, parse_plan_topology
from ..process.installation import is_symlink_free_regular_file
from ..control.response_reader import _wire_sha256, read_snapshot_id
from ..control.telemetry import StatsResult, StreamStatsResult, WorkerCounterStatsResult
from ..control.telemetry_validation import (
    recorded_execution_complete,
    require_stream_observation,
    stream_counters_advanced,
    worker_counter_values_are_exact,
)


@dataclass(frozen=True)
class EpochLoadIdentity:
    """Bind a rate phase to one complete runtime, configuration and participant set."""

    runtime_generation: int
    plan_hash: str
    snapshot_id: str
    revision: int
    epoch: int
    validation_hash: str
    workers: int

    @classmethod
    def from_stats(cls, stats: StatsResult) -> EpochLoadIdentity:
        """Reject absent configuration authority before retaining its identity."""
        runtime_exact = stats.success and stats.runtime_generation > 0 and stats.expected_workers > 0
        config_exact = all((
            stats.transition_plan_content_hash, stats.active_snapshot_id, stats.active_epoch > 0,
            stats.active_revision >= 0, stats.transition_active_validation_hash,
        ))
        if not runtime_exact or not config_exact:
            raise ValueError("epoch load lacks exact configuration identity")
        return cls(
            stats.runtime_generation, stats.transition_plan_content_hash, stats.active_snapshot_id,
            stats.active_revision, stats.active_epoch, stats.transition_active_validation_hash, stats.expected_workers,
        )


@dataclass(frozen=True)
class EpochLoadSample:
    """Retain the source fields used by both live qualification and artifact validation."""

    identity: EpochLoadIdentity
    collection_monotonic_ns: int
    worker_counters: tuple[WorkerCounterStatsResult, ...]
    stream_stats: tuple[StreamStatsResult, ...]
    dequeued: tuple[tuple[str, int], ...] = ()

    @classmethod
    def from_stats(cls, stats: StatsResult) -> EpochLoadSample:
        """Project an admitted read without copying unrelated telemetry families."""
        return cls(EpochLoadIdentity.from_stats(stats), stats.collection_monotonic_ns,
                   tuple(stats.worker_counters), tuple(stats.stream_stats),
                   tuple((b.boundary_id, b.data_dequeued_sequence) for b in stats.boundary_epoch_stats))

    def evidence(self) -> dict:
        """Return the complete persisted source vector without a derived global sample time."""
        return {
            "identity": asdict(self.identity), "collection_monotonic_ns": self.collection_monotonic_ns,
            "workers": [asdict(row) for row in self.worker_counters],
            "streams": [asdict(row) for row in self.stream_stats],
            **({"dequeued": dict(self.dequeued)} if self.dequeued else {}),
        }


class LoadIntervalState(Enum):
    """Separate source completeness from the only out-of-band verdict, measured rate."""

    INCOMPLETE = "incomplete"
    EXCESSIVE_GAP = "excessive_gap"
    RATE_OUT_OF_BAND = "rate_out_of_band"
    IDLE_CHANNEL = "idle_channel"
    QUALIFIED = "qualified"


@dataclass(frozen=True)
class EpochLoadProof:
    """Retain the admitted phase endpoints and verdict needed to validate a complete run."""

    identity: EpochLoadIdentity
    first: EpochLoadSample
    last: EpochLoadSample
    targets: dict[int, float]
    lane_targets: dict[str, float]
    qualified: bool


def _classify_interval(
    previous: EpochLoadSample, current: EpochLoadSample, targets: dict[int, float], lane_targets: dict[str, float],
) -> tuple[LoadIntervalState, Optional[dict]]:
    """Reduce admitted same-configuration vectors using the shared qualification policy."""
    if previous.identity != current.identity or current.collection_monotonic_ns < previous.collection_monotonic_ns:
        raise ValueError("load interval changed identity or regressed collection time")
    advanced = stream_counters_advanced(
        previous.worker_counters, current.worker_counters, previous.stream_stats, current.stream_stats,
    )
    elapsed = [
        new.published_monotonic_ns - old.published_monotonic_ns
        for old, new in zip(previous.worker_counters, current.worker_counters)
    ]
    if max(elapsed) > CONSTANTS.EPOCH_LOAD_INTERVAL_MAX_NS:
        return LoadIntervalState.EXCESSIVE_GAP, None
    if min(elapsed) < CONSTANTS.EPOCH_LOAD_INTERVAL_MIN_NS or not advanced:
        return LoadIntervalState.INCOMPLETE, None
    before = {row.io_stream_id: row for row in previous.stream_stats}
    rates = {key: 0.0 for key in (*targets, *lane_targets)}
    resolution = dict.fromkeys(rates, 0.0)
    owners = set()
    for row in current.stream_stats:
        if row.direction != "rx":
            continue
        port = row.logical_port_id
        scale = 1_000_000_000 / elapsed[row.worker_index]
        rate = (row.packets - before[row.io_stream_id].packets) * scale
        rates[port] += rate
        owner = (port, row.worker_index)
        if owner not in owners:
            resolution[port] += scale
            owners.add(owner)
        if row.io_stream_id in lane_targets:
            rates[row.io_stream_id] = rate
            resolution[row.io_stream_id] = scale
    all_targets = targets | lane_targets
    if any(resolution[key] > target * CONSTANTS.EPOCH_LOAD_RESOLUTION_LIMIT for key, target in all_targets.items()):
        return LoadIntervalState.INCOMPLETE, None
    if any(abs(rates[key] - target) > target * CONSTANTS.EPOCH_LOAD_RATE_TOLERANCE
           for key, target in all_targets.items()):
        return LoadIntervalState.RATE_OUT_OF_BAND, rates
    if lane_targets and previous.dequeued:
        movement = increments(dict(previous.dequeued), dict(current.dequeued))
        if not all(movement.values()):
            return LoadIntervalState.IDLE_CHANNEL, rates
    return LoadIntervalState.QUALIFIED, rates


def _is_after_barrier(sample: EpochLoadSample, barrier: EpochLoadSample) -> bool:
    """Return whether every worker published this epoch after the phase's collection barrier."""
    return all(
        worker.observation_epoch == sample.identity.epoch
        and worker.published_monotonic_ns > barrier.collection_monotonic_ns
        for worker in sample.worker_counters
    )


class EpochLoadPhase:
    """Own one bounded streak, a freshness barrier and one last rejected interval.

    Observations are immutable borrows from completed statistics reads. The
    caller owns polling and its deadline. At most four qualifying endpoints,
    one rejected pair, the barrier read and the latest cursor are retained.
    Invalid evidence raises ValueError; valid incomplete evidence returns False.
    """

    def __init__(self, topology: PlanTopologyMetadata, expected: StatsResult, targets: dict[int, float],
                 lane_targets: Optional[dict[str, float]] = None) -> None:
        """Freeze the phase identity and exact logical-ingress targets before polling."""
        self.identity = EpochLoadIdentity.from_stats(expected)
        if (
            expected.transition_state != "EPOCH_TRANSITION_STATE_IDLE"
            or expected.transition_success_blocked or expected.retirement_frozen
        ):
            raise ValueError("epoch load requires a settled configuration")
        self._topology = topology
        ingress = {row.logical_port_id for row in topology.io_streams if row.direction == "IO_STREAM_DIRECTION_RX"}
        if not ingress or set(targets) != ingress or any(
            not math.isfinite(value) or value <= 0.0 for value in targets.values()
        ):
            raise ValueError("epoch load targets differ from the plan's ingress ports")
        require_stream_observation(topology, None, expected)
        if any(row.observation_epoch > self.identity.epoch for row in expected.worker_counters):
            raise ValueError("epoch load worker observation exceeds the active configuration")
        self._targets = dict(targets)
        self._lane_targets = dict(lane_targets or {})
        _check_lane_targets(self._lane_targets, expected.stream_stats, targets)
        self._channels = {b.boundary_id for b in topology.boundaries} if lane_targets else set()
        self._faults = dict(expected.protocol_fault_counts)
        self._last = expected
        self._barrier: Optional[EpochLoadSample] = None
        self._samples: list[EpochLoadSample] = []
        self._rates: list[dict[int, float]] = []
        self._last_rejection: Optional[dict] = None

    @property
    def complete(self) -> bool:
        """Return whether three consecutive complete intervals met every port target."""
        return len(self._rates) == CONSTANTS.EPOCH_LOAD_REQUIRED_INTERVALS

    def validate_observation(self, current: StatsResult) -> EpochLoadSample:
        """Admit continuity from the last phase read without extending its rate streak.

        The caller may use this after qualification to check the traffic tail,
        whose offered rate can differ after overlap ends. Invalid identity or
        counter history raises ValueError; no phase state changes.
        """
        require_stream_observation(self._topology, self._last, current)
        sample = EpochLoadSample.from_stats(current)
        if self._channels:
            if len(sample.dequeued) != len(self._channels) or set(dict(sample.dequeued)) != self._channels:
                raise ValueError("measured epoch lost a DATA sequence")
            increments({b.boundary_id: b.data_dequeued_sequence for b in self._last.boundary_epoch_stats},
                       dict(sample.dequeued))
        if (
            sample.identity != self.identity
            or current.transition_state != "EPOCH_TRANSITION_STATE_IDLE"
            or current.transition_success_blocked or current.retirement_frozen
            or current.protocol_fault_counts != self._faults
        ):
            raise ValueError("epoch load crossed configuration identity or an unsettled transition")
        if any(row.observation_epoch > self.identity.epoch for row in current.worker_counters):
            raise ValueError("epoch load worker observation exceeds the active configuration")
        return sample

    def observe(self, current: StatsResult) -> bool:
        """Validate continuity, establish completeness, then classify only the rate.

        Counter resolution and common coverage cannot fail as out-of-band
        rates. They wait for a complete interval unless an owner's elapsed
        time exceeds the maximum, which discards the entire prior streak.
        """
        if self.complete:
            raise ValueError("epoch load phase is already complete")
        sample = self.validate_observation(current)
        self._last = current
        if self._barrier is None:
            self._barrier = sample
            return False
        if not _is_after_barrier(sample, self._barrier):
            return False
        if not self._samples:
            self._samples.append(sample)
            return False
        previous = self._samples[-1]
        state, rates = _classify_interval(previous, sample, self._targets, self._lane_targets)
        if state == LoadIntervalState.INCOMPLETE:
            return False
        if state != LoadIntervalState.QUALIFIED:
            self._reject(previous, sample, state.value, rates)
            return False
        if rates is None:
            raise RuntimeError("qualified interval omitted its rates")
        self._samples.append(sample)
        self._rates.append(rates)
        return self.complete

    def _reject(self, previous: EpochLoadSample, current: EpochLoadSample, reason: str,
                rates: Optional[dict[int, float]] = None) -> None:
        """Retain one failed interval and restart from its admitted current endpoint."""
        self._last_rejection = {
            "reason": reason, "before": previous.evidence(), "after": current.evidence(),
            "rates_pps": _wire_rates(rates, int) if rates is not None else None,
            "stream_rates_pps": _wire_rates(rates, str) if rates is not None else None,
        }
        self._samples = [current]
        self._rates.clear()

    def evidence(self) -> dict:
        """Return bounded raw endpoints and policy for independent qualification review."""
        return {
            "identity": asdict(self.identity),
            "target_pps_by_port": {str(port): value for port, value in self._targets.items()},
            "target_pps_by_stream": dict(self._lane_targets),
            "owner_interval_min_ns": CONSTANTS.EPOCH_LOAD_INTERVAL_MIN_NS,
            "owner_interval_max_ns": CONSTANTS.EPOCH_LOAD_INTERVAL_MAX_NS,
            "required_intervals": CONSTANTS.EPOCH_LOAD_REQUIRED_INTERVALS,
            "rate_tolerance": CONSTANTS.EPOCH_LOAD_RATE_TOLERANCE,
            "resolution_limit": CONSTANTS.EPOCH_LOAD_RESOLUTION_LIMIT,
            "barrier": self._barrier.evidence() if self._barrier is not None else None,
            "samples": [row.evidence() for row in self._samples],
            "rates_pps": [_wire_rates(rates, int) for rates in self._rates],
            "stream_rates_pps": [_wire_rates(rates, str) for rates in self._rates],
            "last_observation": EpochLoadSample.from_stats(self._last).evidence(),
            "last_rejected_interval": self._last_rejection,
            "qualified": self.complete,
        }


def _read_identity(value: object) -> EpochLoadIdentity:
    """Admit the complete persisted runtime/configuration namespace."""
    row = require_object(value, "epoch load identity")
    require_exact_keys(row, {"runtime_generation", "plan_hash", "snapshot_id", "revision", "epoch",
                             "validation_hash", "workers"}, "epoch load identity")
    return EpochLoadIdentity(
        require_int(row["runtime_generation"], "load runtime", minimum=1, maximum=(1 << 32) - 1),
        _wire_sha256(require_string(row["plan_hash"], "load plan hash")),
        read_snapshot_id(row["snapshot_id"], "load snapshot"),
        require_int(row["revision"], "load revision", minimum=0, maximum=1 << 48),
        require_int(row["epoch"], "load epoch", minimum=1, maximum=(1 << 64) - 2),
        _wire_sha256(require_string(row["validation_hash"], "load validation hash")),
        require_int(row["workers"], "load worker population", minimum=1, maximum=(1 << 32) - 1),
    )


def _read_sample(value: object, identity: EpochLoadIdentity) -> EpochLoadSample:
    """Admit exact recorded counters without inventing a native statistics response or plan."""
    row = require_object(value, "epoch load sample")
    require_key_contract(row, {"identity", "collection_monotonic_ns", "workers", "streams"}, {"dequeued"},
                         "epoch load sample")
    if _read_identity(row["identity"]) != identity:
        raise ValueError("epoch load sample crossed phase identity")
    collected = require_int(row["collection_monotonic_ns"], "load collection time", minimum=1, maximum=(1 << 64) - 1)
    raw_workers = require_array(row["workers"], "load workers")
    if len(raw_workers) != identity.workers:
        raise ValueError("epoch load worker membership is incomplete")
    workers = []
    worker_fields = {
        "worker_index", "observation_epoch", "publication_generation", "published_monotonic_ns",
        "rx_packets", "tx_packets", "dropped_packets", "rx_bytes", "tx_bytes", "fanout_overflow",
    }
    for index, item in enumerate(raw_workers):
        record = require_object(item, "load worker")
        require_exact_keys(record, worker_fields, "load worker")
        worker = WorkerCounterStatsResult(**{
            name: require_int(number, f"load worker {name}", minimum=0, maximum=(1 << 64) - 1)
            for name, number in record.items()
        })
        if not all((
            worker.worker_index == index, 0 < worker.observation_epoch <= identity.epoch,
            worker.publication_generation > 0, 0 < worker.published_monotonic_ns <= collected,
            worker_counter_values_are_exact(worker),
        )):
            raise ValueError("epoch load worker identity or counters are invalid")
        workers.append(worker)
    if any(sum(values) >= (1 << 64) - 1 for values in zip(*(worker.counter_values() for worker in workers))):
        raise ValueError("epoch load worker counters exhaust the aggregate domain")
    streams = []
    ids = set()
    totals = [[0, 0, 0, 0] for _ in workers]
    stream_fields = {
        "io_stream_id", "logical_port_id", "direction", "owning_region_id", "worker_index", "driver_queue_id",
        "published_monotonic_ns", "packets", "bytes", "rejected_packets",
    }
    for item in require_array(row["streams"], "load streams"):
        record = require_object(item, "load stream")
        require_exact_keys(record, stream_fields, "load stream")
        fields = {
            name: require_int(number, f"load stream {name}", minimum=0, maximum=(1 << 64) - 2)
            for name, number in record.items() if name not in {"io_stream_id", "direction"}
        }
        stream = StreamStatsResult(
            io_stream_id=require_string(record["io_stream_id"], "load stream identity"),
            direction=require_string(record["direction"], "load stream direction"), **fields,
        )
        if (
            stream.io_stream_id in ids or stream.direction not in {"rx", "tx"}
            or stream.worker_index >= len(workers)
            or any(value > (1 << 32) - 1 for value in (
                stream.logical_port_id, stream.owning_region_id, stream.driver_queue_id,
            ))
        ):
            raise ValueError("epoch load stream identity is invalid")
        ids.add(stream.io_stream_id)
        if (
            stream.published_monotonic_ns != workers[stream.worker_index].published_monotonic_ns
            or (stream.packets == 0) != (stream.bytes == 0) or stream.bytes < stream.packets
        ):
            raise ValueError("epoch load stream timestamp or counters are invalid")
        offset = 0 if stream.direction == "rx" else 2
        totals[stream.worker_index][offset] += stream.packets
        totals[stream.worker_index][offset + 1] += stream.bytes
        streams.append(stream)
    if any(values != [worker.rx_packets, worker.rx_bytes, worker.tx_packets, worker.tx_bytes]
           for values, worker in zip(totals, workers)):
        raise ValueError("epoch load stream totals differ from their worker")
    sequences = require_object(row.get("dequeued", {}), "boundary sequences")
    observed = tuple((k, require_int(v, k, minimum=0)) for k, v in sequences.items())
    return EpochLoadSample(identity, collected, tuple(workers), tuple(streams), observed)


def _check_lane_targets(lanes, streams, targets) -> None:
    """A measured RSS population must cover every ingress stream and sum to its port's target."""
    if not lanes:
        return
    rx = {s.io_stream_id: s.logical_port_id for s in streams if s.direction == "rx"}
    if set(lanes) != set(rx) or any(not math.isfinite(rate) or rate <= 0 for rate in lanes.values()):
        raise ValueError("load targets differ from the selected RX streams")
    if any(sum(lanes[key] for key, logical_port in rx.items() if logical_port == port) != rate
           for port, rate in targets.items()):
        raise ValueError("RX stream rates do not sum to the port target")


def _wire_rates(rates: dict, identity_type: type) -> dict:
    """Extract the port or stream namespace from rates calculated over the same interval."""
    return {str(key): rate for key, rate in rates.items() if isinstance(key, identity_type)}


def _read_stream_rates(value: object, targets: dict) -> dict:
    """Read the exact measured RX stream rates for one interval."""
    rates = require_object(value, "epoch stream rates")
    require_exact_keys(rates, set(targets), "epoch stream rates")
    return {key: require_number(number, "stream rate", minimum=0.0) for key, number in rates.items()}


def _read_port_rates(value: object, ports: Optional[set[int]] = None) -> dict[int, float]:
    """Read a canonical logical-port map without accepting aliased decimal identities."""
    result = {}
    for key, number in require_object(value, "load port rates").items():
        if (
            not isinstance(key, str) or not key.isascii() or not key.isdecimal()
            or str(int(key)) != key or int(key) > (1 << 32) - 1
        ):
            raise ValueError("epoch load port identity is not canonical")
        result[int(key)] = require_number(number, "load port rate", minimum=0.0)
    if not result or (ports is not None and set(result) != ports):
        raise ValueError("epoch load port membership is incomplete")
    return result


def _require_sample_progress(previous: EpochLoadSample, current: EpochLoadSample) -> None:
    """Check continuity across a phase or epoch boundary without interpreting it as a rate."""
    if current.collection_monotonic_ns < previous.collection_monotonic_ns:
        raise ValueError("epoch load collection time regressed")
    stream_counters_advanced(previous.worker_counters, current.worker_counters,
                             previous.stream_stats, current.stream_stats)


def _require_after_barrier(sample: EpochLoadSample, barrier: Optional[EpochLoadSample]) -> None:
    """Require every rate endpoint to belong to its phase after the complete freshness barrier."""
    if barrier is None or not _is_after_barrier(sample, barrier):
        raise ValueError("epoch load sample precedes its phase barrier")


def _read_phase(value: object) -> EpochLoadProof:
    """Recompute every retained accepted interval under the recorded fixed policy."""
    row = require_object(value, "epoch load phase")
    require_exact_keys(row, {
        "identity", "target_pps_by_port", "target_pps_by_stream", "owner_interval_min_ns", "owner_interval_max_ns",
        "required_intervals",
        "rate_tolerance", "resolution_limit", "barrier", "samples", "rates_pps", "stream_rates_pps", "last_observation",
        "last_rejected_interval", "qualified",
    }, "epoch load phase")
    identity = _read_identity(row["identity"])
    integer_policy = {
        "owner_interval_min_ns": CONSTANTS.EPOCH_LOAD_INTERVAL_MIN_NS,
        "owner_interval_max_ns": CONSTANTS.EPOCH_LOAD_INTERVAL_MAX_NS,
        "required_intervals": CONSTANTS.EPOCH_LOAD_REQUIRED_INTERVALS,
    }
    for name, expected in integer_policy.items():
        if require_int(row[name], f"load policy {name}", minimum=1) != expected:
            raise ValueError("epoch load policy differs from the qualification contract")
    for name, expected in (("rate_tolerance", CONSTANTS.EPOCH_LOAD_RATE_TOLERANCE),
                           ("resolution_limit", CONSTANTS.EPOCH_LOAD_RESOLUTION_LIMIT)):
        if require_number(row[name], f"load policy {name}", minimum=0.0) != expected:
            raise ValueError("epoch load policy differs from the qualification contract")
    last = _read_sample(row["last_observation"], identity)
    ports = {stream.logical_port_id for stream in last.stream_stats if stream.direction == "rx"}
    targets = _read_port_rates(row["target_pps_by_port"], ports)
    lane_targets = {k: require_number(v, "RX stream target", minimum=0.0) for k, v in
                    require_object(row["target_pps_by_stream"], "RX stream targets").items()}
    _check_lane_targets(lane_targets, last.stream_stats, targets)
    if any(not 0 < rate <= 2 * CONSTANTS.MAX_PACKET_RATE_PPS for rate in targets.values()):
        raise ValueError("epoch load target rate is outside its domain")
    barrier = _read_sample(row["barrier"], identity) if row["barrier"] is not None else None
    raw_samples = require_array(row["samples"], "load samples")
    raw_rates = require_array(row["rates_pps"], "load interval rates")
    stream_rates = require_array(row["stream_rates_pps"], "load stream rates")
    qualified = require_bool(row["qualified"], "load phase verdict")
    if (
        len(raw_samples) > CONSTANTS.EPOCH_LOAD_REQUIRED_INTERVALS + 1
        or len(raw_rates) != max(0, len(raw_samples) - 1) or len(stream_rates) != len(raw_rates)
        or qualified != (len(raw_rates) == CONSTANTS.EPOCH_LOAD_REQUIRED_INTERVALS)
    ):
        raise ValueError("epoch load streak is incomplete")
    if barrier is None and (raw_samples or row["last_rejected_interval"] is not None):
        raise ValueError("epoch load streak has no freshness barrier")
    samples = [_read_sample(sample, identity) for sample in raw_samples]
    if barrier is not None:
        _require_sample_progress(barrier, last)
        if samples:
            _require_sample_progress(barrier, samples[0])
        elif _is_after_barrier(last, barrier):
            raise ValueError("epoch load omitted its first fresh rate endpoint")
    for sample in samples:
        _require_after_barrier(sample, barrier)
    for previous, current, claimed, observed in zip(samples, samples[1:], raw_rates, stream_rates):
        state, rates = _classify_interval(previous, current, targets, lane_targets)
        saved = _read_port_rates(claimed, ports) | _read_stream_rates(observed, lane_targets)
        if state != LoadIntervalState.QUALIFIED or saved != rates:
            raise ValueError("epoch load interval does not establish its claimed rate")
    if samples and samples[-1] != last:
        if qualified:
            raise ValueError("qualified epoch load continued after its final rate endpoint")
        state, _ = _classify_interval(samples[-1], last, targets, lane_targets)
        if state != LoadIntervalState.INCOMPLETE:
            raise ValueError("epoch load omitted the outcome of its last interval")
    if row["last_rejected_interval"] is not None:
        rejected = require_object(row["last_rejected_interval"], "rejected load interval")
        require_exact_keys(rejected, {"reason", "before", "after", "rates_pps", "stream_rates_pps"},
                           "rejected load interval")
        previous, current = (_read_sample(rejected[name], identity) for name in ("before", "after"))
        _require_after_barrier(previous, barrier)
        _require_after_barrier(current, barrier)
        _require_sample_progress(barrier, previous)
        state, rates = _classify_interval(previous, current, targets, lane_targets)
        if state not in {LoadIntervalState.EXCESSIVE_GAP, LoadIntervalState.RATE_OUT_OF_BAND,
                         LoadIntervalState.IDLE_CHANNEL}:
            raise ValueError("epoch load rejection classifies an incomplete or qualifying interval")
        if require_string(rejected["reason"], "load rejection reason") != state.value:
            raise ValueError("epoch load rejection reason differs from its source evidence")
        if (rejected["rates_pps"] is None) != (rejected["stream_rates_pps"] is None):
            raise ValueError("rejected interval has incomplete rate observations")
        claimed = None
        if rejected["rates_pps"] is not None:
            claimed = _read_port_rates(rejected["rates_pps"], ports)
            claimed.update(_read_stream_rates(rejected["stream_rates_pps"], lane_targets))
        if claimed != rates:
            raise ValueError("epoch load rejected rate differs from its source evidence")
        if not samples or current != samples[0]:
            raise ValueError("epoch load streak did not restart at its last rejected endpoint")
    return EpochLoadProof(identity, barrier if barrier is not None else last, last, targets, lane_targets, qualified)


def validate_epoch_load_evidence(value: object) -> bool:
    """Validate closed evidence and recompute qualification without trusting verdict flags."""
    row = require_object(value, "epoch load evidence")
    require_key_contract(row, {"run_root", "old", "new", "apply", "load_qualified", "failure"},
                         {"rss", "occupied", "ordinary", "execution"}, "epoch load evidence")
    require_absolute_path(row["run_root"], "epoch load run root")
    if len(row.keys() & {"rss", "ordinary", "occupied"}) > 1:
        raise ValueError("epoch cannot have two measured traffic populations")
    old = _read_phase(row["old"]) if row["old"] is not None else None
    new = _read_phase(row["new"]) if row["new"] is not None else None
    applied = row["apply"]
    if applied is not None:
        applied = require_object(applied, "load Apply result")
        require_exact_keys(applied, {"success", "snapshot_id", "revision", "epoch", "diagnostic"}, "load Apply result")
        require_bool(applied["success"], "load Apply success")
        require_string(applied["snapshot_id"], "load Apply snapshot", allow_empty=not applied["success"])
        require_int(applied["revision"], "load Apply revision", minimum=0, maximum=1 << 48)
        require_int(applied["epoch"], "load Apply epoch", minimum=int(applied["success"]), maximum=(1 << 64) - 2)
        require_string(applied["diagnostic"], "load Apply diagnostic", allow_empty=True)
        if applied["success"]:
            read_snapshot_id(applied["snapshot_id"], "load Apply snapshot")
            if applied["diagnostic"]:
                raise ValueError("epoch load Apply success carries a failure diagnostic")
        elif applied["snapshot_id"] or applied["revision"] != 0 or applied["epoch"] != 0:
            raise ValueError("epoch load Apply failure carries success identity")
        if old is None or not old.qualified or (applied["success"] and applied["epoch"] <= old.identity.epoch):
            raise ValueError("epoch load Apply lacks qualified old input or an advancing target")
    if new is not None:
        if old is None or applied is None or not applied["success"]:
            raise ValueError("epoch load target phase lacks a completed Apply")
        if (
            (new.identity.snapshot_id, new.identity.revision, new.identity.epoch)
            != (applied["snapshot_id"], applied["revision"], applied["epoch"])
            or (new.identity.runtime_generation, new.identity.plan_hash, new.identity.workers)
            != (old.identity.runtime_generation, old.identity.plan_hash, old.identity.workers)
            or new.targets != old.targets or new.lane_targets != old.lane_targets
        ):
            raise ValueError("epoch load target phase changed its runtime, load or Apply identity")
        _require_sample_progress(old.last, new.first)
    qualified = old is not None and new is not None and old.qualified and new.qualified
    if require_bool(row["load_qualified"], "load verdict") != qualified:
        raise ValueError("epoch load verdict contradicts its source intervals")
    require_string(row["failure"], "epoch load failure", allow_empty=qualified)
    return qualified


def _check_epoch_metrics(run_dir: Path, plan: PlanTopologyMetadata, execution: dict,
                         old: EpochLoadIdentity, evidence: dict) -> None:
    """Join recorded CUT/ACK rows to the compiled boundary indexes and the completed Apply."""
    path = run_dir / "transition_metrics.jsonl"
    if not is_symlink_free_regular_file(path):
        raise ValueError("epoch execution lacks transition metrics")
    with path.open(encoding="utf-8") as source:
        epochs = [row for row in read_transition_metrics(source) if row["transition_type"] == "epoch"]
    if len(epochs) != 1:
        raise ValueError("epoch execution requires one matching transition record")
    metric = epochs[0]
    terminal = execution["terminal"]
    edges = {row["boundary_id"]: row["boundary_index"] for row in metric["boundary_epoch_stats"]}
    channels = metric["boundary_epoch_stats"]
    cuts = {row["boundary_id"]: row["cut_sequence"] for row in channels}
    if "occupied" in evidence and evidence["occupied"].get("cuts") != cuts:
        raise ValueError("recorded DATA cuts differ from the committed transition")
    if "ordinary" in evidence:
        if any(row["data_enqueued_sequence_delta"] or row["data_dequeued_sequence_delta"] for row in channels):
            raise ValueError("ordinary gateway handoff counters advanced during Apply")
        check_idle_sequences(evidence["ordinary"], cuts, evidence["old"], evidence["new"])
    counters = metric["counter_observations"]
    if edges != {edge.boundary_id: index for index, edge in enumerate(plan.boundaries)}:
        raise ValueError("epoch CUT/ACK observations differ from the compiled boundaries")
    mutation = (metric["runtime_generation"], metric["transition_generation"], metric["from_epoch"], metric["to_epoch"])
    if (mutation != (old.runtime_generation, terminal["mutation_sequence"], old.epoch, execution["active_epoch"])
            or counters["expected_workers"] != len(plan.workers)
            or (counters["before"]["snapshot_id"], counters["after"]["snapshot_id"]) !=
               (old.snapshot_id, execution["snapshot_id"])):
        raise ValueError("epoch transition metrics differ from the completed mutation")


def _check_execution(run_dir: Path, evidence: dict, boundary_count: Optional[int],
                     passed: bool) -> PlanTopologyMetadata:
    """Verify the successful execution witness against the actual packed plan and accepted Apply."""
    row = require_object(evidence.get("execution"), "epoch execution proof")
    require_exact_keys(row, {"runtime_generation", "snapshot_id", "revision", "active_epoch", "expected_workers",
                             "execution_count", "reader_count", "boundary_count", "state", "success_blocked",
                             "retirement_frozen", "terminal", "certificate", "grace", "activations", "boundaries"},
                       "epoch execution proof")
    plan_file = run_dir / "runtime_bundle" / "configs" / "plan.pbtxt"
    if not is_symlink_free_regular_file(plan_file):
        raise ValueError("epoch execution proof lacks its packed plan")
    plan = parse_plan_topology(plan_file)
    old = _read_identity(evidence["old"]["identity"])
    applied = require_object(evidence["apply"], "epoch execution Apply")
    require_int(row["revision"], "epoch execution revision", minimum=0, maximum=1 << 48)
    if (plan.content_hash != base64.b64decode(old.plan_hash, validate=True).hex()
            or row["runtime_generation"] != old.runtime_generation or applied["success"] is not True
            or (row["snapshot_id"], row["revision"]) != (applied["snapshot_id"], applied["revision"])
            or boundary_count != len(plan.boundaries)):
        raise ValueError("epoch execution proof belongs to another plan, boundary set or mutation")
    try:
        complete = recorded_execution_complete(plan, row, old.epoch, applied["epoch"])
    except (KeyError, IndexError, TypeError) as exc:
        raise ValueError("epoch execution witness is incomplete") from exc
    if not complete:
        raise ValueError("epoch completion lacks exact worker activation, certificate or reader grace")
    if passed:
        _check_epoch_metrics(run_dir, plan, row, old, evidence)
    return plan


def check_epoch_counts(result: dict, sidecar: dict) -> None:
    """Require the reported totals and each generation to match the same tester record."""
    for name, total, tags in (("sent", "tx_count", "generation_tag_counts"),
                              ("received", "rx_count", "tag_counts")):
        expected = {
            INITIAL_GENERATION_TAG: result[f"initial_generation_{name}"],
            NEXT_GENERATION_TAG: result[f"next_generation_{name}"],
        }
        if (generation_counts(sidecar[tags], tags) != expected
                or result[f"total_{name}"] != require_int(sidecar[total], total, minimum=1)):
            raise ValueError(f"epoch {name} counts differ from the tester observations")


def require_epoch_load_artifact(run_dir: Path, result: dict, window: tuple[float, int] | None = None) -> Optional[dict]:
    """Reconcile the admitted result with the load proof and any measured RSS population.

    A failed attempt may have stopped before a proof was created. Once it
    claims qualification or execution, that evidence must be present.
    """
    qualified, passed = result["load_qualified"], result["passed"]
    execution_validated = result["execution_transition_validated"]
    path = run_dir / "epoch_load.json"
    try:
        path.lstat()
    except FileNotFoundError:
        if qualified or passed or execution_validated:
            raise ValueError("epoch result omitted its load evidence") from None
        return None
    if not is_symlink_free_regular_file(path):
        raise ValueError("epoch load evidence is not an exact regular file")
    with path.open(encoding="utf-8") as source:
        evidence = parse_exact_json_object(source.read(MAX_JSON_DOCUMENT_CHARACTERS + 1), "epoch load evidence")
    observed = validate_epoch_load_evidence(evidence)
    if evidence["run_root"] != str(run_dir):
        raise ValueError("epoch load evidence belongs to a different run")
    if (observed != qualified or bool(evidence["failure"]) == passed
            or (passed and not (observed and execution_validated))):
        raise ValueError("epoch result contradicts its load evidence")
    plan = None
    if passed or execution_validated or "execution" in evidence:
        plan = _check_execution(run_dir, evidence, result["boundary_count"], passed)
    if passed:
        if bool(plan.receive_affinities) != bool(evidence.keys() & {"ordinary", "occupied"}):
            raise ValueError("gateway traffic evidence differs from its packed plan")
        lanes = evidence["old"]["target_pps_by_stream"]
        if not plan.receive_affinities and bool(lanes) != ("rss" in evidence):
            raise ValueError("epoch lane targets lack their measured flow map")
        if plan.receive_affinities or "rss" in evidence:
            sidecar = read_run_object(run_dir / "epoch_capture.trex_stats.json")
            check_epoch_counts(result, sidecar)
            if plan.receive_affinities:
                check_gateway_epoch(run_dir, evidence, plan, sidecar, window)
                return evidence
            targets = evidence["old"]["target_pps_by_port"]
            if len(targets) != 1:
                raise ValueError("RSS qualification requires one measured ingress port")
            aggregate = next(iter(targets.values()))
            per_generation = int(aggregate / 2)
            if aggregate != 2 * per_generation:
                raise ValueError("RSS offer has unequal generation targets")
            mapping = parser_qos.check_trial(
                run_dir, evidence["rss"], per_generation, plan, evidence["execution"]["runtime_generation"],
                sidecar, window,
            )
            if lanes != {stream: aggregate / 2 for stream in mapping.values()}:
                raise ValueError("epoch lane targets differ from the verified 32-flow populations")
    return evidence
