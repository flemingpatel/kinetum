"""Recompute completed scenario membership and success from recorded evidence."""

from __future__ import annotations

import math
from typing import Any, Dict

from ..config.profiles import BackendType, DEPLOYMENT_SPECS, DeploymentMode, TestType
from ..results import required_families, suite_verdict
from ..json_fields import (
    JsonContractError,
    require_number,
    _UINT64_MAX,
    require_int,
    require_array,
    require_object,
    require_exact_keys,
    require_bool,
    require_string,
    _UINT32_MAX,
    require_timestamp,
    require_optional_string,
)
from .metadata import _BACKENDS, _TRAFFIC_DRIVERS, require_validation_profile


_DEPLOYMENTS = frozenset(mode.value for mode in DeploymentMode)
_TEST_TYPES = frozenset(test_type.value for test_type in TestType)


EXPECTED_SCENARIO_METRICS_BY_TEST = {
    "standard": ("packet_tests",),
    "minimum_frame": ("packet_tests",),
    "epoch": ("epoch_test",),
    "commit_confirmed": ("commit_confirmed_test",),
    "rollback": ("rollback_test",),
    "guardrails": ("guardrails_test",),
    "full": (
        "packet_tests", "epoch_test", "commit_confirmed_test",
        "rollback_test", "guardrails_test",
    ),
}


def _require_average_latency(
    value: object,
    context: str,
    latency_source: str | None,
    result_passed: bool,
) -> float | None:
    """Validate one measured average or exact source-qualified absence."""
    if value is None:
        if result_passed and latency_source is not None:
            raise JsonContractError(f"{context} is missing from a successful result")
        return None
    if latency_source is None:
        raise JsonContractError(f"{context} has no owned measurement source")
    measured = require_number(value, context, minimum=0.0)
    if measured <= 0.0:
        raise JsonContractError(f"{context} must be positive when available")
    return measured


def _observed_counter(
    value: object,
    context: str,
    required: bool,
    *,
    minimum: int = 0,
    maximum: int = _UINT64_MAX,
) -> int | None:
    """Validate an observed counter or explicit absence from an incomplete result."""
    if value is None and not required:
        return None
    return require_int(value, context, minimum=minimum, maximum=maximum)


def _observed_number(value: object, context: str, required: bool) -> float | None:
    """Validate a finite nonnegative measurement or explicit absence."""
    if value is None and not required:
        return None
    return require_number(value, context, minimum=0.0)


def _validate_traffic_measurements(
    row: Dict[str, Any],
    sent_key: str,
    received_key: str,
    row_passed: bool,
    latency_source: str | None,
    context: str,
) -> tuple[int | None, int | None]:
    """Validate one observed traffic population without inventing loss for missing or zero TX."""
    sent = _observed_counter(row[sent_key], f"{context} TX", row_passed)
    received = _observed_counter(row[received_key], f"{context} RX", row_passed)
    if (sent is None) != (received is None):
        raise JsonContractError(f"{context} traffic population is incomplete")
    if sent is None or sent == 0:
        if row["loss_pct"] is not None:
            raise JsonContractError(f"{context} loss has no positive TX population")
    else:
        loss = require_number(row["loss_pct"], f"{context} loss", minimum=0.0, maximum=100.0)
        expected_loss = max(0, sent - received) / sent * 100.0
        if not math.isclose(loss, expected_loss, rel_tol=1e-12, abs_tol=0.0):
            raise JsonContractError(f"{context} traffic counters are contradictory")
    _require_average_latency(row["avg_latency_us"], f"{context} average latency", latency_source, row_passed)
    if (received is None or received == 0) and row["avg_latency_us"] is not None:
        raise JsonContractError(f"{context} latency has no received population")
    if row_passed and not 0 < received <= sent:
        raise JsonContractError(f"{context} successful traffic population is incomplete")
    return sent, received


def _validate_packet_test_results(items: object, latency_source: str | None) -> None:
    """Validate each packet result and its measured traffic and latency facts."""
    packet_keys = {
        "packet_size", "passed", "tx_count", "rx_count", "loss_pct",
        "avg_latency_us", "throughput_pps", "duration_s", "message",
    }
    for index, item in enumerate(require_array(items, "packet tests")):
        row = require_object(item, f"packet test {index}")
        require_exact_keys(row, packet_keys, f"packet test {index}")
        require_int(row["packet_size"], "packet size", minimum=64, maximum=9000)
        row_passed = require_bool(row["passed"], "packet result")
        tx_count, _ = _validate_traffic_measurements(
            row, "tx_count", "rx_count", row_passed, latency_source, "packet",
        )
        throughput = _observed_number(row["throughput_pps"], "packet throughput_pps", row_passed)
        duration = _observed_number(row["duration_s"], "packet duration_s", row_passed)
        require_string(row["message"], "packet message", allow_empty=True)
        if (tx_count is None) != (throughput is None):
            raise JsonContractError("packet result counters are contradictory")
        if tx_count is not None and (tx_count == 0) != (throughput == 0.0):
            raise JsonContractError("packet TX and measured rate disagree")
        if row_passed and (throughput <= 0.0 or duration <= 0.0):
            raise JsonContractError("packet success has no measured rate or duration")


def _validate_epoch_test_result(
    row: Dict[str, Any], row_passed: bool, latency_source: str | None, traffic_driver: str,
) -> None:
    """Validate the complete epoch test evidence row."""
    sent, received = _validate_traffic_measurements(
        row, "total_sent", "total_received", row_passed, latency_source, "epoch",
    )
    for name in (
        "initial_generation_sent",
        "next_generation_sent", "initial_generation_received",
        "next_generation_received", "transitions_observed",
        "boundary_count", "completed_boundaries",
        "protocol_faults_observed", "backpressure_events",
    ):
        _observed_counter(row[name], f"epoch {name}", row_passed)
    require_int(
        row["generation_tag_transition_seq"],
        "epoch generation-tag transition sequence", minimum=-1,
        maximum=_UINT32_MAX,
    )
    if sent is not None and sent > 0:
        zero_loss = require_bool(row["zero_loss"], "epoch zero-loss fact")
        if zero_loss != (sent == received):
            raise JsonContractError("epoch zero-loss fact contradicts its counters")
    elif row["zero_loss"] is not None:
        raise JsonContractError("epoch zero-loss fact has no positive TX population")
    execution_validated = require_bool(row["execution_transition_validated"], "epoch execution transition")
    ordering_validated = require_bool(
        row["boundary_ordering_validated"],
        "epoch boundary-ordering result",
    )
    require_bool(row["load_qualified"], "epoch load qualification")
    require_string(row["message"], "epoch message", allow_empty=True)
    generation_fields = (
        "initial_generation_sent", "next_generation_sent",
        "initial_generation_received", "next_generation_received",
    )
    generation_presence = [row[name] is not None for name in generation_fields]
    if any(generation_presence) and not all(generation_presence):
        raise JsonContractError("epoch generation observations are incomplete")
    if all(generation_presence) and (
        row["initial_generation_sent"] + row["next_generation_sent"]
        != row["total_sent"]
        or row["initial_generation_received"]
        + row["next_generation_received"]
        != row["total_received"]
    ):
        raise JsonContractError("epoch result facts are contradictory")
    control_fields = ("boundary_count", "completed_boundaries", "protocol_faults_observed", "backpressure_events")
    control_presence = [row[name] is not None for name in control_fields]
    if any(control_presence) and not all(control_presence):
        raise JsonContractError("epoch boundary observations are incomplete")
    if all(control_presence) and row["completed_boundaries"] > row["boundary_count"]:
        raise JsonContractError("epoch result facts are contradictory")
    if row["transitions_observed"] is not None and row["transitions_observed"] > 1:
        raise JsonContractError("epoch result facts are contradictory")
    if execution_validated and (not all(control_presence) or row["transitions_observed"] != 1
                                or row["protocol_faults_observed"] != 0):
        raise JsonContractError("epoch result facts are contradictory: incomplete execution proof")
    if ordering_validated:
        if not execution_validated or not all(control_presence):
            raise JsonContractError("epoch proof has no boundary observations")
        if (
            row["transitions_observed"] != 1 or row["boundary_count"] == 0
            or row["completed_boundaries"] != row["boundary_count"] or row["protocol_faults_observed"] != 0
        ):
            raise JsonContractError("epoch result facts are contradictory")
    if row_passed and not _epoch_success_is_complete(row, ordering_validated, traffic_driver):
        raise JsonContractError("epoch result facts are contradictory")


def _epoch_success_is_complete(row: Dict[str, Any], ordering_validated: bool, traffic_driver: str) -> bool:
    """Require qualified load, one ordered transition and traffic from both generations."""
    if (not row["execution_transition_validated"] or (row["boundary_count"] != 0 and not ordering_validated)
            or not row["load_qualified"]):
        return False
    if traffic_driver == "native_tap" and row["generation_tag_transition_seq"] < 0:
        return False
    populations = (
        (row["total_sent"], row["total_received"]),
        (row["initial_generation_sent"], row["initial_generation_received"]),
        (row["next_generation_sent"], row["next_generation_received"]),
    )
    return all(0 < received <= sent for sent, received in populations)


def _validate_commit_confirmed_test_result(
    row: Dict[str, Any], row_passed: bool, latency_source: str | None,
) -> None:
    """Validate the complete commit confirmed test evidence row."""
    for name in ("confirm_success", "confirmed_survived_deadline", "timeout_rollback_occurred"):
        require_bool(row[name], f"commit-confirmed {name}")
    for name in ("confirm_snapshot_id", "timeout_rollback_snapshot_id"):
        require_string(
            row[name], f"commit-confirmed {name}", allow_empty=True
        )
    for name in ("confirm_time_remaining_ms", "confirmed_survival_elapsed_ms"):
        require_int(
            row[name], f"commit-confirmed {name}", minimum=0,
            maximum=_UINT64_MAX,
        )
    _validate_traffic_measurements(row, "tx_count", "rx_count", row_passed, latency_source, "commit-confirmed")
    require_string(
        row["message"], "commit-confirmed message", allow_empty=True
    )
    confirmation_complete = (
        row["confirm_success"] and bool(row["confirm_snapshot_id"])
        and row["confirm_time_remaining_ms"] > 0
        and row["confirmed_survived_deadline"]
        and row["confirmed_survival_elapsed_ms"] >= row["confirm_time_remaining_ms"]
    )
    if row["confirmed_survived_deadline"] and (
        not confirmation_complete or row["duration_s"] is None
        or row["confirmed_survival_elapsed_ms"] > row["duration_s"] * 1000.0
    ):
        raise JsonContractError("confirmed survival has no complete after-deadline observation")
    rollback_complete = (
        row["timeout_rollback_occurred"]
        and row["timeout_rollback_snapshot_id"] == row["confirm_snapshot_id"]
    )
    if row_passed and (not confirmation_complete or not rollback_complete):
        raise JsonContractError("commit-confirmed success is incomplete")


def _validate_rollback_test_result(
    row: Dict[str, Any], row_passed: bool, latency_source: str | None,
) -> None:
    """Validate the complete rollback test evidence row."""
    require_bool(row["full_rollback_success"], "full rollback result")
    require_bool(
        row["selective_rollback_success"], "selective rollback result"
    )
    for name in (
        "full_rollback_snapshot_id", "selective_rollback_snapshot_id"
    ):
        require_string(row[name], f"rollback {name}", allow_empty=True)
    modules = [
        require_string(item, "selective rollback module")
        for item in require_array(
            row["selective_rollback_modules"],
            "selective rollback modules",
        )
    ]
    if len(modules) != len(set(modules)):
        raise JsonContractError("selective rollback modules are duplicated")
    _validate_traffic_measurements(row, "tx_count", "rx_count", row_passed, latency_source, "rollback")
    require_string(row["message"], "rollback message", allow_empty=True)
    operations_complete = row["full_rollback_success"] and row["selective_rollback_success"]
    identities_complete = (
        bool(row["full_rollback_snapshot_id"] and row["selective_rollback_snapshot_id"])
        and row["full_rollback_snapshot_id"] != row["selective_rollback_snapshot_id"]
        and modules == ["kinetum.acl"]
    )
    if row_passed and (not operations_complete or not identities_complete):
        raise JsonContractError("rollback success is incomplete")


def _validate_guardrails_test_result(
    row: Dict[str, Any], row_passed: bool,
) -> None:
    """Validate the complete guardrails test evidence row."""
    require_bool(row["policy_configured"], "guardrails policy result")
    for name in (
        "baseline_snapshot_id", "candidate_snapshot_id",
        "rollback_snapshot_id",
    ):
        require_string(row[name], f"guardrails {name}", allow_empty=True)
    candidate_epoch = _observed_counter(
        row["candidate_epoch"], "guardrails candidate epoch", row_passed, minimum=1,
        maximum=_UINT64_MAX - 1,
    )
    rollback_epoch = _observed_counter(
        row["rollback_epoch"], "guardrails rollback epoch", row_passed, minimum=1,
        maximum=_UINT64_MAX - 1,
    )
    faults = _observed_counter(
        row["protocol_faults_observed"], "guardrails protocol faults",
        row_passed,
    )
    require_string(
        row["message"], "guardrails message", allow_empty=True
    )
    content_restored = (
        bool(row["baseline_snapshot_id"] and row["candidate_snapshot_id"])
        and row["candidate_snapshot_id"] != row["baseline_snapshot_id"]
        and row["rollback_snapshot_id"] == row["baseline_snapshot_id"]
    )
    if rollback_epoch is not None and (candidate_epoch is None or rollback_epoch <= candidate_epoch):
        raise JsonContractError("guardrails rollback epoch has no earlier candidate")
    if row_passed and (
        not row["policy_configured"]
        or not content_restored
        or not 0 < candidate_epoch < rollback_epoch
        or faults != 0
    ):
        raise JsonContractError("guardrails success is incomplete")


def validate_test_suite_result(
    value: Dict[str, Any]
) -> None:
    """Validate one immutable per-run test-results artifact."""
    require_exact_keys(
        value,
        {
            "timestamp", "deployment", "test_type", "backend", "traffic_driver",
            "timestamp_source", "rate_control_source", "latency_source",
            "dry_run", "total_duration_s",
            "setup_failed", "all_passed", "total_tests", "passed_tests",
            "failed_tests", "stats_validation", "packet_tests", "epoch_test",
            "commit_confirmed_test", "rollback_test", "guardrails_test", "nat_exchange",
        },
        "test-results artifact",
    )
    require_timestamp(value["timestamp"], "test-results timestamp")
    deployment = require_string(value["deployment"], "test-results deployment")
    test_type = require_string(value["test_type"], "test-results test type")
    backend = require_string(value["backend"], "test-results backend")
    traffic_driver = require_string(
        value["traffic_driver"], "test-results traffic driver"
    )
    if (
        deployment not in _DEPLOYMENTS
        or test_type not in _TEST_TYPES
        or backend not in _BACKENDS
        or traffic_driver not in _TRAFFIC_DRIVERS
    ):
        raise JsonContractError("test-results scenario identity is undeclared")
    if (
        (backend == "dpdk_tap") != (traffic_driver == "native_tap")
        or DEPLOYMENT_SPECS[DeploymentMode(deployment)].scenario_errors(TestType(test_type), BackendType(backend))
    ):
        raise JsonContractError("test-results scenario identity is undeclared")
    timestamp_source = require_string(
        value["timestamp_source"], "test-results timestamp source"
    )
    rate_control_source = require_string(
        value["rate_control_source"], "test-results rate-control source"
    )
    latency_source = require_optional_string(
        value["latency_source"], "test-results latency source"
    )
    profile = require_validation_profile(deployment, backend)
    if (
        traffic_driver != profile.traffic_driver.value
        or (timestamp_source, rate_control_source, latency_source)
        != (
            profile.timestamp_source,
            profile.rate_control_source,
            profile.latency_source,
        )
    ):
        raise JsonContractError("test-results evidence sources are foreign")
    for field in ("dry_run", "setup_failed", "all_passed"):
        require_bool(value[field], f"test-results {field}")
    require_number(
        value["total_duration_s"], "test-results duration", minimum=0.0
    )
    total = require_int(
        value["total_tests"], "test-results total", minimum=0,
        maximum=_UINT32_MAX,
    )
    passed = require_int(
        value["passed_tests"], "test-results passed", minimum=0,
        maximum=_UINT32_MAX,
    )
    failed = require_int(
        value["failed_tests"], "test-results failed", minimum=0,
        maximum=_UINT32_MAX,
    )
    if passed + failed != total or (value["all_passed"] and failed != 0):
        raise JsonContractError("test-results totals are contradictory")
    stats = require_object(value["stats_validation"], "stats-validation result")
    require_exact_keys(stats, {"required", "passed", "message"}, "stats-validation result")
    stats_required = require_bool(
        stats["required"], "stats-validation required"
    )
    stats_passed = require_bool(stats["passed"], "stats-validation passed")
    require_string(stats["message"], "stats-validation message", allow_empty=True)
    if not stats_required and not stats_passed:
        raise JsonContractError("optional stats validation cannot report failure")

    _validate_packet_test_results(value["packet_tests"], latency_source)

    optional_shapes = {
        "nat_exchange": {"passed", "session_count", "return_count", "context_count", "duration_s", "message"},
        "epoch_test": {
            "passed", "duration_s", "total_sent", "total_received",
            "initial_generation_sent", "next_generation_sent",
            "initial_generation_received", "next_generation_received",
            "generation_tag_transition_seq", "loss_pct", "avg_latency_us",
            "zero_loss", "transitions_observed", "boundary_count",
            "completed_boundaries", "protocol_faults_observed",
            "backpressure_events", "execution_transition_validated", "boundary_ordering_validated",
            "load_qualified", "message",
        },
        "commit_confirmed_test": {
            "passed", "duration_s", "confirm_success", "confirm_snapshot_id",
            "confirm_time_remaining_ms", "timeout_rollback_occurred",
            "confirmed_survived_deadline", "confirmed_survival_elapsed_ms",
            "timeout_rollback_snapshot_id", "tx_count", "rx_count", "loss_pct",
            "avg_latency_us", "message",
        },
        "rollback_test": {
            "passed", "duration_s", "full_rollback_success",
            "full_rollback_snapshot_id", "selective_rollback_success",
            "selective_rollback_modules", "selective_rollback_snapshot_id",
            "tx_count", "rx_count", "loss_pct", "avg_latency_us", "message",
        },
        "guardrails_test": {
            "passed", "duration_s", "policy_configured", "baseline_snapshot_id",
            "candidate_snapshot_id", "rollback_snapshot_id", "candidate_epoch",
            "rollback_epoch", "protocol_faults_observed", "message",
        },
    }
    present_results = {}
    for field, expected in optional_shapes.items():
        item = value[field]
        if item is None:
            continue
        row = require_object(item, f"{field} result")
        require_exact_keys(row, expected, f"{field} result")
        row_passed = require_bool(row["passed"], f"{field} passed")
        present_results[field.removesuffix("_test")] = row_passed
        row_duration = _observed_number(row["duration_s"], f"{field} duration", row_passed)
        if row_passed and row_duration <= 0.0:
            raise JsonContractError(f"{field} success has no positive duration")

        if field == "epoch_test":
            _validate_epoch_test_result(row, row_passed, latency_source, traffic_driver)

        elif field == "commit_confirmed_test":
            _validate_commit_confirmed_test_result(row, row_passed, latency_source)

        elif field == "rollback_test":
            _validate_rollback_test_result(row, row_passed, latency_source)

        elif field == "guardrails_test":
            _validate_guardrails_test_result(row, row_passed)

        elif field == "nat_exchange":
            sessions = require_int(row["session_count"], "NAT session count", minimum=0, maximum=128)
            returns = require_int(row["return_count"], "NAT return count", minimum=0, maximum=128)
            contexts = require_int(row["context_count"], "NAT context count", minimum=0, maximum=_UINT32_MAX)
            require_string(row["message"], "NAT exchange message", allow_empty=True)
            if row_passed and (sessions == 0 or sessions != returns or not 0 < contexts <= sessions):
                raise JsonContractError("NAT exchange success has incomplete mapping or return evidence")

    try:
        verdict = suite_verdict(
            required_families(DeploymentMode(deployment), TestType(test_type)),
            [require_bool(item["passed"], "packet result") for item in value["packet_tests"]],
            present_results, stats_passed if stats_required else None,
            dry_run=value["dry_run"], setup_failed=value["setup_failed"],
        )
    except ValueError as exc:
        raise JsonContractError(str(exc)) from exc
    if value["all_passed"] and not verdict.complete:
        raise JsonContractError("successful test-results scenario membership is inexact")
    if (total, passed, failed, value["all_passed"]) != (
            verdict.total, verdict.passed, verdict.total - verdict.passed, verdict.complete):
        raise JsonContractError("test-results aggregate facts are contradictory")
