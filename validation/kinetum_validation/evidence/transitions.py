"""Validate bounded transition measurements and counter ownership."""

from __future__ import annotations

from typing import Any, Dict, Iterator, TextIO

from ..json_fields import (
    require_object,
    require_exact_keys,
    require_int,
    require_string,
    _UINT64_MAX,
    require_array,
    JsonContractError,
    MAX_JSON_DOCUMENT_CHARACTERS,
    parse_exact_json_object,
    require_bool,
    _UINT32_MAX,
)


PROTOCOL_FAULT_CODE_ORDER = (
    "EPOCH_PROTOCOL_FAULT_CODE_EPOCH_EXECUTION_MISMATCH",
    "EPOCH_PROTOCOL_FAULT_CODE_OLD_DATA_AFTER_SEAL",
    "EPOCH_PROTOCOL_FAULT_CODE_FUTURE_DATA_BEFORE_ACK",
    "EPOCH_PROTOCOL_FAULT_CODE_CUT_IDENTITY_MISMATCH",
    "EPOCH_PROTOCOL_FAULT_CODE_ACK_BEFORE_ACTIVATION",
    "EPOCH_PROTOCOL_FAULT_CODE_ACK_BEFORE_CUT_DRAIN",
    "EPOCH_PROTOCOL_FAULT_CODE_RETIREMENT_BEFORE_QUIESCENCE",
    "EPOCH_PROTOCOL_FAULT_CODE_OWNERSHIP_UNDERFLOW",
    "EPOCH_PROTOCOL_FAULT_CODE_OWNERSHIP_OVERFLOW",
    "EPOCH_PROTOCOL_FAULT_CODE_OWNERSHIP_DOUBLE_RETIRE",
    "EPOCH_PROTOCOL_FAULT_CODE_OWNERSHIP_WRONG_SLOT",
    "EPOCH_PROTOCOL_FAULT_CODE_SEQUENCE_EXHAUSTED",
    "EPOCH_PROTOCOL_FAULT_CODE_EPOCH_ALLOCATOR_EXHAUSTED",
)
PROTOCOL_FAULT_CODES = frozenset(PROTOCOL_FAULT_CODE_ORDER)


EXPECTED_TRANSITION_TYPES_BY_TEST = {
    "standard": (),
    "minimum_frame": (),
    "epoch": ("epoch",),
    "commit_confirmed": (
        "commit_confirmed", "commit_confirmed_timeout_rollback",
    ),
    "rollback": (
        "rollback_apply_v1", "rollback_apply_v2", "rollback_selective",
        "rollback_full",
    ),
    "guardrails": ("guardrails_rollback",),
    "full": (
        "epoch", "commit_confirmed", "commit_confirmed_timeout_rollback",
        "rollback_apply_v1", "rollback_apply_v2", "rollback_selective",
        "rollback_full", "guardrails_rollback",
    ),
}


TRANSITION_TYPES = frozenset(
    transition_type
    for transition_types in EXPECTED_TRANSITION_TYPES_BY_TEST.values()
    for transition_type in transition_types
)


def _transition_counter_observations(value: Dict[str, Any]) -> None:
    """Validate actual source endpoints independently of the named terminal transition."""
    pair = require_object(value["counter_observations"], "counter observations")
    require_exact_keys(pair, {"before", "after", "expected_workers"}, "counter observations")
    expected = require_int(pair["expected_workers"], "counter worker population", minimum=1, maximum=(1 << 32) - 1)
    counters = ("rx_packets", "tx_packets", "dropped_packets", "rx_bytes", "tx_bytes", "fanout_overflow")
    for name in ("before", "after"):
        endpoint = require_object(pair[name], f"{name} counter observation")
        require_exact_keys(endpoint, {"snapshot_id", "active_epoch", "collection_monotonic_ns", "workers"}, name)
        require_string(endpoint["snapshot_id"], "observed snapshot")
        epoch = require_int(endpoint["active_epoch"], "observed epoch", minimum=1, maximum=_UINT64_MAX - 1)
        collected = require_int(endpoint["collection_monotonic_ns"], "collection time", minimum=1, maximum=_UINT64_MAX)
        workers = require_array(endpoint["workers"], "worker counter observations")
        if len(workers) != expected:
            raise JsonContractError("transition counter observation lacks its exact worker population")
        for index, worker in enumerate(workers):
            require_exact_keys(require_object(worker, "worker counters"), set(counters) | {
                "worker_index", "observation_epoch", "publication_generation", "published_monotonic_ns",
            }, "worker counters")
            if require_int(worker["worker_index"], "worker index", minimum=0, maximum=(1 << 32) - 1) != index:
                raise JsonContractError("transition counter workers are not compact")
            require_int(worker["observation_epoch"], "worker epoch", minimum=1, maximum=epoch)
            require_int(worker["publication_generation"], "worker generation", minimum=1, maximum=_UINT64_MAX)
            require_int(worker["published_monotonic_ns"], "worker measurement time", minimum=1, maximum=collected)
            for counter in counters:
                require_int(worker[counter], counter, minimum=0, maximum=_UINT64_MAX - 1)
            for direction in ("rx", "tx"):
                packets = worker[f"{direction}_packets"]
                byte_count = worker[f"{direction}_bytes"]
                if (packets == 0) != (byte_count == 0) or byte_count < packets:
                    raise JsonContractError("transition counter packet and byte observations disagree")
        if any(sum(worker[counter] for worker in workers) >= _UINT64_MAX for counter in counters):
            raise JsonContractError("transition counter source totals are exhausted")
    before = pair["before"]["workers"]
    after = pair["after"]["workers"]
    if len(before) != len(after):
        raise JsonContractError("transition counter worker membership changed")
    for previous, current in zip(before, after):
        compared = (*counters, "observation_epoch", "publication_generation", "published_monotonic_ns")
        if any(current[field] < previous[field] for field in compared):
            raise JsonContractError("transition counter observation regressed")
        if current["publication_generation"] == previous["publication_generation"] and current != previous:
            raise JsonContractError("transition counter observation changed without publication")
    for counter in counters[:3]:
        observed_delta = sum(row[counter] for row in after) - sum(row[counter] for row in before)
        if observed_delta != value[f"{counter}_delta"]:
            raise JsonContractError("transition counter delta contradicts its source observations")
    if pair["before"]["active_epoch"] > value["from_epoch"] or pair["after"]["active_epoch"] != value["to_epoch"]:
        raise JsonContractError("transition counter provenance contradicts terminal epochs")


def read_transition_metrics(stream: TextIO) -> Iterator[dict]:
    """Yield one validated, bounded JSON object per terminated metrics line."""
    remaining = len(TRANSITION_TYPES)
    while line := stream.readline(MAX_JSON_DOCUMENT_CHARACTERS + 2):
        if not remaining:
            raise JsonContractError("transition records exceed one complete validation run")
        remaining -= 1
        if not line.endswith("\n") or len(line) < 2:
            raise JsonContractError("transition metrics contain a malformed record boundary")
        record = parse_exact_json_object(line[:-1], "transition metrics record")
        validate_transition_metric_record(record)
        yield record


def validate_transition_metric_record(value: Dict[str, Any]) -> None:
    """Validate one complete successful transition evidence record."""
    require_exact_keys(
        value,
        {
            "transition_type", "runtime_generation", "transition_generation",
            "from_epoch", "to_epoch", "transition_state",
            "transition_success_blocked", "rx_packets_delta", "tx_packets_delta",
            "dropped_packets_delta", "protocol_fault_deltas",
            "boundary_epoch_stats", "region_epoch_stats", "stage_stats",
            "counter_observations",
        },
        "transition metric",
    )
    transition_type = require_string(
        value["transition_type"], "transition metric type"
    )
    if transition_type not in TRANSITION_TYPES:
        raise JsonContractError("transition metric type is undeclared")
    runtime_generation = require_int(
        value["runtime_generation"], "transition runtime generation", minimum=1,
        maximum=(1 << 32) - 1,
    )
    del runtime_generation
    transition_generation = require_int(
        value["transition_generation"], "transition generation", minimum=1,
        maximum=(1 << 64) - 2,
    )
    from_epoch = require_int(
        value["from_epoch"], "transition from epoch", minimum=1,
        maximum=(1 << 64) - 2,
    )
    to_epoch = require_int(
        value["to_epoch"], "transition to epoch", minimum=1,
        maximum=(1 << 64) - 2,
    )
    if to_epoch <= from_epoch:
        raise JsonContractError("transition metric epochs are not monotonic")
    if (
        require_string(value["transition_state"], "transition state")
        != "EPOCH_TRANSITION_STATE_IDLE"
        or require_bool(
            value["transition_success_blocked"], "transition success block"
        )
    ):
        raise JsonContractError("transition metric is not successful IDLE truth")
    require_int(
        value["rx_packets_delta"], "transition rx_packets_delta", minimum=1,
        maximum=_UINT64_MAX,
    )
    for field in ("tx_packets_delta", "dropped_packets_delta"):
        require_int(
            value[field], f"transition {field}", minimum=0,
            maximum=_UINT64_MAX,
        )

    _transition_counter_observations(value)
    faults = require_object(
        value["protocol_fault_deltas"], "transition protocol-fault deltas"
    )
    if frozenset(faults) != PROTOCOL_FAULT_CODES:
        raise JsonContractError("transition protocol-fault membership is inexact")
    for code, count in faults.items():
        if (
            not code
            or require_int(
                count, f"protocol fault {code}", minimum=0,
                maximum=_UINT64_MAX,
            ) != 0
        ):
            raise JsonContractError("successful transition contains a protocol fault")

    boundaries = require_array(
        value["boundary_epoch_stats"], "transition boundary rows"
    )
    if not boundaries and transition_type != "epoch":
        raise JsonContractError("transition boundary membership is empty")
    seen_boundaries = set()
    seen_boundary_indices = set()
    for index, item in enumerate(boundaries):
        row = require_object(item, f"transition boundary {index}")
        require_exact_keys(
            row,
            {
                "boundary_id", "boundary_index", "transition_generation",
                "from_epoch", "to_epoch", "cut_sequence", "sender_phase",
                "receiver_phase", "data_enqueued_sequence_delta",
                "data_dequeued_sequence_delta", "data_backpressure_events_delta",
                "cut_delivery_duration_ns", "cut_drain_duration_ns",
                "ack_gate_duration_ns",
            },
            f"transition boundary {index}",
        )
        boundary_id = require_string(row["boundary_id"], "boundary identity")
        boundary_index = require_int(
            row["boundary_index"], "boundary index", minimum=0,
            maximum=_UINT32_MAX,
        )
        if (
            boundary_id in seen_boundaries
            or boundary_index in seen_boundary_indices
        ):
            raise JsonContractError("transition boundary identity is duplicated")
        seen_boundaries.add(boundary_id)
        seen_boundary_indices.add(boundary_index)
        if (
            require_int(row["transition_generation"], "boundary generation", minimum=1)
            != transition_generation
            or require_int(row["from_epoch"], "boundary from epoch", minimum=1)
            != from_epoch
            or require_int(row["to_epoch"], "boundary to epoch", minimum=1)
            != to_epoch
            or require_string(row["sender_phase"], "boundary sender phase")
            != "BOUNDARY_SENDER_PHASE_OPEN"
            or require_string(row["receiver_phase"], "boundary receiver phase")
            != "BOUNDARY_RECEIVER_PHASE_OPEN"
        ):
            raise JsonContractError("transition boundary identity disagrees")
        for field in (
            "cut_sequence", "data_enqueued_sequence_delta",
            "data_dequeued_sequence_delta", "data_backpressure_events_delta",
            "cut_delivery_duration_ns", "cut_drain_duration_ns",
            "ack_gate_duration_ns",
        ):
            require_int(
                row[field], f"boundary {field}", minimum=0,
                maximum=_UINT64_MAX,
            )

    regions = require_array(value["region_epoch_stats"], "transition region rows")
    if not regions:
        raise JsonContractError("transition region membership is empty")
    seen_regions = set()
    for index, item in enumerate(regions):
        row = require_object(item, f"transition region {index}")
        require_exact_keys(
            row,
            {
                "region_id", "minimum_active_epoch", "maximum_active_epoch",
                "minimum_source_epoch", "maximum_source_epoch", "active_unretired",
                "future_unretired", "activated_participants", "worker_count",
                "fanout_overflow_delta",
            },
            f"transition region {index}",
        )
        region_id = require_int(
            row["region_id"], "region identity", minimum=0,
            maximum=(1 << 31) - 1,
        )
        if region_id in seen_regions:
            raise JsonContractError("transition region identity is duplicated")
        seen_regions.add(region_id)
        if any(
            require_int(row[field], f"region {field}", minimum=1) != to_epoch
            for field in (
                "minimum_active_epoch", "maximum_active_epoch",
                "minimum_source_epoch", "maximum_source_epoch",
            )
        ):
            raise JsonContractError("transition region epoch is not exact")
        require_int(
            row["active_unretired"], "region active credit", minimum=0,
            maximum=_UINT64_MAX,
        )
        if (
            require_int(
                row["future_unretired"], "region future credit", minimum=0,
                maximum=_UINT64_MAX,
            ) != 0
            or require_int(
                row["activated_participants"], "region activated participants",
                minimum=1, maximum=_UINT32_MAX,
            )
            != require_int(
                row["worker_count"], "region worker count", minimum=1,
                maximum=_UINT32_MAX,
            )
        ):
            raise JsonContractError("transition region ownership is incomplete")
        require_int(
            row["fanout_overflow_delta"], "region fanout delta", minimum=0,
            maximum=_UINT64_MAX,
        )

    stages = require_array(value["stage_stats"], "transition stage rows")
    if not stages:
        raise JsonContractError("transition stage membership is empty")
    seen_stages = set()
    for index, item in enumerate(stages):
        row = require_object(item, f"transition stage {index}")
        require_exact_keys(
            row,
            {"stage_id", "in_packets_delta", "out_packets_delta", "dropped_packets_delta"},
            f"transition stage {index}",
        )
        stage_id = require_string(row["stage_id"], "stage identity")
        if stage_id in seen_stages:
            raise JsonContractError("transition stage identity is duplicated")
        seen_stages.add(stage_id)
        for field in ("in_packets_delta", "out_packets_delta", "dropped_packets_delta"):
            require_int(
                row[field], f"stage {field}", minimum=0,
                maximum=_UINT64_MAX,
            )
