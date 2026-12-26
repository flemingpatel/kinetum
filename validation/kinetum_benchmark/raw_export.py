"""
Raw CSV exporter - per-sample data for true CDF plots.

Reads per-run test_results.json and merged_transitions.jsonl
to produce flat CSVs with one row per sample (not distributions).
"""

from __future__ import annotations

import csv
import sys
from pathlib import Path
from typing import List

from .evidence import BenchmarkEvidence


def export_raw(input_dir: Path, artifacts_dir: Path, evidence: BenchmarkEvidence) -> None:
    """Publish the selected samples only after their aggregate and full ledger have been verified."""
    if artifacts_dir != input_dir / "artifacts":
        raise ValueError("benchmark artifacts must use the exact direct child")
    scenario_rows = _build_scenario_raw_rows(evidence)
    transition_rows = _build_transition_raw_rows(evidence)
    try:
        artifacts_dir.mkdir(mode=0o750)
    except FileExistsError as exc:
        raise ValueError("benchmark artifacts directory already exists") from exc
    if scenario_rows:
        _write_raw_csv(
            artifacts_dir / "benchmark_scenario_raw.csv",
            [
                "run", "all_passed", "test_type", "variant", "tx_count",
                "rx_count", "loss_pct", "avg_latency_us", "throughput_pps",
            ],
            scenario_rows,
            "Raw scenario CSV",
        )
    if transition_rows:
        _write_raw_csv(
            artifacts_dir / "benchmark_transitions_raw.csv",
            list(transition_rows[0]),
            transition_rows,
            "Raw transitions CSV",
        )


def _write_raw_csv(
    path: Path,
    fieldnames: List[str],
    rows: List[dict],
    label: str,
) -> None:
    """Publish one fully composed raw CSV into the fresh artifact root."""
    with open(path, "x", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)
    print(f"  {label}: {path} ({len(rows)} rows)", file=sys.stderr)


def _csv_latency(value: object) -> object:
    """Project unavailable latency as an explicit empty CSV cell."""
    return "" if value is None else value


def _build_scenario_raw_rows(evidence: BenchmarkEvidence) -> List[dict]:
    """Project observed scenario samples for the admitted population."""
    include_all = evidence.manifest["inclusion_policy"] == "all_runs"
    rows: List[dict] = []
    for run_id, result in evidence.results.items():
        if run_id not in evidence.included:
            continue
        run_passed = result["all_passed"]

        # Packet tests
        for pt in result["packet_tests"]:
            rows.append({
                "run": run_id,
                "all_passed": run_passed,
                "test_type": "packet",
                "variant": f"size_{pt['packet_size']}",
                "tx_count": pt["tx_count"],
                "rx_count": pt["rx_count"],
                "loss_pct": pt["loss_pct"],
                "avg_latency_us": _csv_latency(pt["avg_latency_us"]),
                "throughput_pps": pt["throughput_pps"],
            })

        # Epoch test
        et = result["epoch_test"]
        if et and (include_all or et["passed"]):
            rows.append({
                "run": run_id,
                "all_passed": run_passed,
                "test_type": "epoch",
                "variant": "",
                "tx_count": et["total_sent"],
                "rx_count": et["total_received"],
                "loss_pct": et["loss_pct"],
                "avg_latency_us": _csv_latency(et["avg_latency_us"]),
                "throughput_pps": "",
            })

        # Commit-confirmed
        cc = result["commit_confirmed_test"]
        if cc and (include_all or cc["passed"]):
            rows.append({
                "run": run_id,
                "all_passed": run_passed,
                "test_type": "commit_confirmed",
                "variant": "",
                "tx_count": cc["tx_count"],
                "rx_count": cc["rx_count"],
                "loss_pct": cc["loss_pct"],
                "avg_latency_us": _csv_latency(cc["avg_latency_us"]),
                "throughput_pps": "",
            })

        # Rollback
        rb = result["rollback_test"]
        if rb and (include_all or rb["passed"]):
            rows.append({
                "run": run_id,
                "all_passed": run_passed,
                "test_type": "rollback",
                "variant": "",
                "tx_count": rb["tx_count"],
                "rx_count": rb["rx_count"],
                "loss_pct": rb["loss_pct"],
                "avg_latency_us": _csv_latency(rb["avg_latency_us"]),
                "throughput_pps": "",
            })

        guardrails = result["guardrails_test"]
        if guardrails and (include_all or guardrails["passed"]):
            rows.append({
                "run": run_id,
                "all_passed": run_passed,
                "test_type": "guardrails",
                "variant": (
                    f"{guardrails['candidate_snapshot_id']}->"
                    f"{guardrails['rollback_snapshot_id']}"
                ),
                "tx_count": "",
                "rx_count": "",
                "loss_pct": "",
                "avg_latency_us": "",
                "throughput_pps": "",
            })

    return rows


def _build_transition_raw_rows(evidence: BenchmarkEvidence) -> List[dict]:
    """Flatten exact sequence-CUT timings for the selected records in measurement order."""
    rows = []
    for name, record in evidence.selected_transitions():
        row = {
            "run": name,
            "transition_type": record["transition_type"],
            "from_epoch": record["from_epoch"],
            "to_epoch": record["to_epoch"],
            "rx_packets_delta": record["rx_packets_delta"],
            "tx_packets_delta": record["tx_packets_delta"],
            "dropped_packets_delta": record["dropped_packets_delta"],
        }
        for boundary in sorted(record["boundary_epoch_stats"], key=lambda item: item["boundary_id"]):
            identity = boundary["boundary_id"]
            row[f"cut_drain_ns_{identity}"] = boundary["cut_drain_duration_ns"]
            row[f"ack_gate_ns_{identity}"] = boundary["ack_gate_duration_ns"]
        rows.append(row)
    return rows
