"""
Benchmark aggregator - merge per-run artifacts and compute distributions.

Reads immutable per-run outputs (transition_metrics.jsonl, test_results.json)
and produces:
  - merged_transitions.jsonl: all transition records with their run identities
  - benchmark_summary.json: scenario-bound two-section summary
      scenario_metrics:   per-test-type counters and available latency
      transition_metrics:  per-transition-type boundary/stage distributions
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Dict, List

from kinetum_validation.evidence.metadata import read_run_object
from kinetum_validation.json_fields import MAX_JSON_DOCUMENT_CHARACTERS
from kinetum_validation.evidence.transitions import validate_transition_metric_record
from kinetum_validation.statistics import nearest_rank_percentile
from .contracts import validate_benchmark_summary_identity
from .evidence import BenchmarkEvidence, read_evidence


def _distribution(values: List[float]) -> dict:
    """Compute min/p50/p95/p99/max distribution."""
    if not values:
        raise ValueError("distribution requires observed samples")
    return {
        "min": min(values),
        "p50": nearest_rank_percentile(values, 50),
        "p95": nearest_rank_percentile(values, 95),
        "p99": nearest_rank_percentile(values, 99),
        "max": max(values),
        "count": len(values),
    }


def _summarize(evidence: BenchmarkEvidence) -> dict:
    """Compute the distributions for precisely the manifest's selected runs."""
    manifest = evidence.manifest
    results = manifest["results"]
    failed = {f"run_{r['run_id']:03d}": r["error"] for r in results["runs"] if not r["passed"]}
    selected = [row for name, row in evidence.results.items() if name in evidence.included]
    summary = {
        "variant": manifest["variant"],
        "inclusion_policy": manifest["inclusion_policy"],
        "scenario": manifest["scenario"],
        "epoch_pps": manifest["config"]["epoch_pps"],
        "epoch_traffic": manifest["config"]["epoch_traffic"],
        "total_runs": results["total_runs"],
        "passed_runs": results["passed_runs"],
        "failed_runs": results["failed_runs"],
        "failed_run_ids": list(failed),
        "failure_reasons": failed,
        "trex_identity": evidence.trex_identity,
        "scenario_metrics": _compute_scenario_metrics(selected, include_all=manifest["inclusion_policy"] == "all_runs"),
        "transition_metrics": _compute_transition_metrics([r for _, r in evidence.selected_transitions()]),
    }
    validate_benchmark_summary_identity(summary, manifest)
    return summary


def read_aggregate(root: Path, policy: str | None = None) -> tuple[BenchmarkEvidence, dict]:
    """Require published metrics and all raw transitions to agree with the same checked run population."""
    evidence = read_evidence(root, policy)
    evidence.verify_ledger(root)
    summary = read_run_object(root / "benchmark_summary.json")
    validate_benchmark_summary_identity(summary, evidence.manifest)
    if summary != _summarize(evidence):
        raise ValueError("benchmark summary differs from the recorded measurements")
    return evidence, summary


def aggregate(input_dir: Path, inclusion_policy: str = "passed_only") -> None:
    """Publish a complete ledger and the requested distributions in a fresh benchmark root."""
    evidence = read_evidence(input_dir, inclusion_policy)
    summary = _summarize(evidence)
    merged_path = input_dir / "merged_transitions.jsonl"
    summary_path = input_dir / "benchmark_summary.json"
    if any(path.exists() or path.is_symlink() for path in (merged_path, summary_path)):
        raise ValueError("benchmark aggregate outputs already exist")

    lines = [json.dumps(row, allow_nan=False, sort_keys=True) for row in evidence.ledger()]
    encoded = json.dumps(summary, allow_nan=False, indent=2, sort_keys=True) + "\n"
    if max(map(len, lines), default=0) > MAX_JSON_DOCUMENT_CHARACTERS or len(encoded) > MAX_JSON_DOCUMENT_CHARACTERS:
        raise ValueError("benchmark aggregate exceeds its JSON bound")
    with merged_path.open("x", encoding="utf-8") as output:
        for line in lines:
            output.write(line + "\n")
    with summary_path.open("x", encoding="utf-8") as output:
        output.write(encoded)
    print(f"  Merged {len(lines)} transition records into {merged_path.name}", file=sys.stderr)
    print(f"  Summary written to {summary_path.name}", file=sys.stderr)


def _observed_distributions(rows: List[dict], fields: tuple[str, ...]) -> dict:
    """Aggregate present measurements; absence contributes no sample."""
    metrics = {}
    for name in fields:
        values = [row[name] for row in rows if row[name] is not None]
        if values:
            metrics[name] = _distribution(values)
    return metrics


def _compute_scenario_metrics(results: List[dict], include_all: bool = False) -> dict:
    """Compute per-scenario distributions from admitted per-run measurements."""
    selected = [result for result in results if include_all or result["all_passed"]]
    metrics = {}

    by_size: Dict[int, List[dict]] = {}
    for result in selected:
        for packet in result["packet_tests"]:
            by_size.setdefault(packet["packet_size"], []).append(packet)
    packet_metrics = {}
    for size, rows in sorted(by_size.items()):
        observed = _observed_distributions(rows, (
            "tx_count", "rx_count", "loss_pct", "avg_latency_us", "throughput_pps",
        ))
        if observed:
            packet_metrics[str(size)] = observed
    if packet_metrics:
        metrics["packet_tests"] = packet_metrics

    fields_by_family = {
        "epoch_test": (
            "total_sent", "total_received", "loss_pct", "avg_latency_us",
            "boundary_count", "completed_boundaries", "protocol_faults_observed", "backpressure_events",
        ),
        "commit_confirmed_test": ("tx_count", "rx_count", "loss_pct", "avg_latency_us"),
        "rollback_test": ("tx_count", "rx_count", "loss_pct", "avg_latency_us"),
    }
    for family, fields in fields_by_family.items():
        rows = [
            result[family] for result in selected
            if result[family] is not None and (include_all or result[family]["passed"])
        ]
        observed = _observed_distributions(rows, fields)
        if observed:
            metrics[family] = observed

    guardrail_rows = []
    for result in selected:
        guardrail = result["guardrails_test"]
        if guardrail is None or (not include_all and not guardrail["passed"]):
            continue
        candidate = guardrail["candidate_epoch"]
        rollback = guardrail["rollback_epoch"]
        step = None
        if candidate is not None and rollback is not None:
            if rollback <= candidate:
                raise ValueError("guardrails result has no later rollback epoch")
            step = rollback - candidate
        guardrail_rows.append({
            "duration_s": guardrail["duration_s"],
            "rollback_epoch_step": step,
        })
    guardrail_metrics = _observed_distributions(guardrail_rows, ("duration_s", "rollback_epoch_step"))
    if guardrail_metrics:
        metrics["guardrails_test"] = guardrail_metrics
    return metrics


def _compute_transition_metrics(transitions: List[dict]) -> dict:
    """
    Compute per-transition-type distributions from raw per-run records.

    Same logic as RunArtifacts.write_transition_summary() but across
    multiple runs for statistical depth.
    """
    if not transitions:
        return {}

    expected_membership = None
    for record in transitions:
        validate_transition_metric_record(record)
        fault_deltas = record["protocol_fault_deltas"]
        boundary_identities = [
            (row["boundary_id"], row["boundary_index"])
            for row in record["boundary_epoch_stats"]
        ]
        region_ids = [
            row["region_id"] for row in record["region_epoch_stats"]
        ]
        stage_ids = [row["stage_id"] for row in record["stage_stats"]]
        membership = (
            tuple(sorted(fault_deltas)),
            tuple(sorted(boundary_identities)),
            tuple(sorted(region_ids)),
            tuple(sorted(stage_ids)),
        )
        if expected_membership is None:
            expected_membership = membership
        elif membership != expected_membership:
            raise ValueError(
                "transition aggregate membership changed across evidence records"
            )

    # Group by transition_type.
    by_type: Dict[str, List[dict]] = {}
    for rec in transitions:
        ttype = rec["transition_type"]
        by_type.setdefault(ttype, []).append(rec)

    # Compute per-type distributions.
    per_type: dict = {}
    for ttype, records in sorted(by_type.items()):
        # Exact sequence-CUT timing and backpressure.
        cut_delivery_by_boundary: Dict[str, List[float]] = {}
        cut_drain_by_boundary: Dict[str, List[float]] = {}
        ack_gate_by_boundary: Dict[str, List[float]] = {}
        backpressure_by_boundary: Dict[str, List[float]] = {}
        for rec in records:
            for bd in rec["boundary_epoch_stats"]:
                bid = bd["boundary_id"]
                cut_delivery_by_boundary.setdefault(bid, []).append(
                    bd["cut_delivery_duration_ns"]
                )
                cut_drain_by_boundary.setdefault(bid, []).append(
                    bd["cut_drain_duration_ns"]
                )
                ack_gate_by_boundary.setdefault(bid, []).append(
                    bd["ack_gate_duration_ns"]
                )
                backpressure_by_boundary.setdefault(bid, []).append(
                    bd["data_backpressure_events_delta"]
                )

        # Fan-out overflow is the sole final region drop subtype.
        fanout_by_region: Dict[int, List[float]] = {}
        for rec in records:
            for rd in rec["region_epoch_stats"]:
                rid = rd["region_id"]
                fanout_by_region.setdefault(rid, []).append(
                    rd["fanout_overflow_delta"]
                )

        # Stage drops
        drops_by_stage: Dict[str, List[float]] = {}
        for rec in records:
            for sd in rec["stage_stats"]:
                sid = sd["stage_id"]
                drops_by_stage.setdefault(sid, []).append(
                    sd["dropped_packets_delta"]
                )

        # RX/TX deltas
        rx_deltas = [rec["rx_packets_delta"] for rec in records]
        tx_deltas = [rec["tx_packets_delta"] for rec in records]
        drop_deltas = [rec["dropped_packets_delta"] for rec in records]
        fault_codes = expected_membership[0]

        per_type[ttype] = {
            "count": len(records),
            "rx_packets_delta": _distribution(rx_deltas),
            "tx_packets_delta": _distribution(tx_deltas),
            "dropped_packets_delta": _distribution(drop_deltas),
            "protocol_fault_deltas": {
                code: _distribution([
                    rec["protocol_fault_deltas"][code]
                    for rec in records
                ])
                for code in fault_codes
            },
            "boundary_cut_delivery_ns": {
                bid: _distribution(vals)
                for bid, vals in sorted(cut_delivery_by_boundary.items())
            },
            "boundary_cut_drain_ns": {
                bid: _distribution(vals)
                for bid, vals in sorted(cut_drain_by_boundary.items())
            },
            "boundary_ack_gate_ns": {
                bid: _distribution(vals)
                for bid, vals in sorted(ack_gate_by_boundary.items())
            },
            "boundary_backpressure_events": {
                bid: _distribution(vals)
                for bid, vals in sorted(backpressure_by_boundary.items())
            },
            "region_fanout_overflow": {
                str(rid): _distribution(vals)
                for rid, vals in sorted(fanout_by_region.items())
            },
            "stage_drops": {
                sid: _distribution(vals)
                for sid, vals in sorted(drops_by_stage.items())
            },
        }

    # Aggregate across all types.
    all_cut_drain: Dict[str, List[float]] = {}
    all_ack_gate: Dict[str, List[float]] = {}
    for rec in transitions:
        for bd in rec["boundary_epoch_stats"]:
            bid = bd["boundary_id"]
            all_cut_drain.setdefault(bid, []).append(
                bd["cut_drain_duration_ns"]
            )
            all_ack_gate.setdefault(bid, []).append(
                bd["ack_gate_duration_ns"]
            )

    return {
        "total_transitions": len(transitions),
        "aggregate": {
            "boundary_cut_drain_ns": {
                bid: _distribution(vals)
                for bid, vals in sorted(all_cut_drain.items())
            },
            "boundary_ack_gate_ns": {
                bid: _distribution(vals)
                for bid, vals in sorted(all_ack_gate.items())
            },
        },
        "per_type": per_type,
    }
