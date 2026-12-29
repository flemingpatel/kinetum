#!/usr/bin/env python3
"""
Kinetum Benchmark Harness - CLI Entry Point.

Multi-run benchmark harness for the physical-I/O validation framework.

Subcommands:
    run         Execute N benchmark runs with isolated per-run output
    aggregate   Merge per-run artifacts and compute distributions
    export-csv  Convert benchmark summary to CSV for plotting
    report      Generate raw CSV, Markdown, and deterministic SVG projections

Usage:
    # Run 30 iterations of the fixed-epoch packet test
    sudo python3 -m kinetum_benchmark run --runtime-root /opt/kinetum \\
        --deployment fan-in-edge-gateway \\
        --test-type standard \\
        --runs 30

    # Aggregate results (auto-runs after 'run', or standalone)
    python3 -m kinetum_benchmark aggregate \\
        --input-dir /tmp/kinetum_benchmark

    # Export CSV for plotting
    python3 -m kinetum_benchmark export-csv \\
        --input-dir /tmp/kinetum_benchmark

    # Generate the complete derived report
    python3 -m kinetum_benchmark report \\
        --input-dir /tmp/kinetum_benchmark
"""

from __future__ import annotations

import argparse
import asyncio
import os
import sys
import traceback
from pathlib import Path

from kinetum_validation.config.arguments import add_workload_arguments, endpoint_from_args, option_errors
from kinetum_validation.logger import set_log_application
from kinetum_validation.config.profiles import DEPLOYMENT_SPECS, DeploymentMode, TestType
from kinetum_validation.process.installation import installed_root_errors
from kinetum_validation.process.run_owner import ValidationRunOwner
from .aggregator import aggregate, read_aggregate
from .contracts import require_benchmark_request
from .config import BenchmarkConfig, BenchmarkScenarioConfig
from .exporter import export_csv
from .plotter import generate_figures, require_figure_backend
from .raw_export import export_raw
from .runner import admit_benchmark_inputs, run_benchmark
from .tables import generate_tables


_CLI_INCLUSION_POLICIES = {
    "passed-only": "passed_only",
    "all-runs": "all_runs",
}


def _inclusion_policy_from_cli(value: object) -> str:
    """
    Translate one exact kebab-case CLI value to the artifact spelling.

    Parameters
    ----------
    value : object
        Candidate command-line inclusion policy.

    Returns
    -------
    str
        Canonical underscore-delimited value stored in benchmark artifacts.

    Raises
    ------
    ValueError
        If the command-line spelling is undeclared.
    """
    if not isinstance(value, str) or value not in _CLI_INCLUSION_POLICIES:
        raise ValueError("--inclusion-policy is undeclared")
    return _CLI_INCLUSION_POLICIES[value]


def _add_run_args(parser: argparse.ArgumentParser) -> None:
    """Add arguments for the 'run' subcommand."""
    # Benchmark-specific
    parser.add_argument(
        "--runs", "-n",
        type=int,
        default=30,
        help="Number of benchmark iterations (default: 30)",
    )
    parser.add_argument(
        "--variant",
        type=str,
        default="default",
        help="Build variant label for manifest (default: 'default')",
    )
    parser.add_argument(
        "--inclusion-policy",
        type=str,
        choices=tuple(_CLI_INCLUSION_POLICIES),
        default="passed-only",
        help="Run inclusion policy for aggregation (default: passed-only)",
    )

    add_workload_arguments(parser, benchmark=True)
    parser.add_argument("--no-all-sizes", dest="all_sizes", action="store_false",
                        help="Test one size (minimum-frame always uses the 64-byte wire size)")

    # Output
    parser.add_argument("--output-dir", type=Path,
                        default=Path("/tmp/kinetum_benchmark"),
                        help="Output directory (default: /tmp/kinetum_benchmark)")
    parser.add_argument("--verbose", "-v", action="store_true",
                        help="Enable runtime debug logs, endpoint details, and error tracebacks")


def _add_aggregate_args(parser: argparse.ArgumentParser) -> None:
    """Add arguments for the 'aggregate' subcommand."""
    parser.add_argument(
        "--input-dir", "-i",
        type=Path,
        default=Path("/tmp/kinetum_benchmark"),
        help="Benchmark output directory to aggregate (default: /tmp/kinetum_benchmark)",
    )
    parser.add_argument(
        "--inclusion-policy",
        type=str,
        choices=tuple(_CLI_INCLUSION_POLICIES),
        default="passed-only",
        help="Run inclusion policy for aggregation (default: passed-only)",
    )


def _add_export_csv_args(parser: argparse.ArgumentParser) -> None:
    """Add arguments for the 'export-csv' subcommand."""
    parser.add_argument(
        "--input-dir", "-i",
        type=Path,
        default=Path("/tmp/kinetum_benchmark"),
        help="Benchmark output directory (default: /tmp/kinetum_benchmark)",
    )


def _add_report_args(parser: argparse.ArgumentParser) -> None:
    """Add arguments for the 'report' subcommand."""
    parser.add_argument(
        "--input-dir", "-i",
        type=Path,
        default=Path("/tmp/kinetum_benchmark"),
        help="Benchmark output directory (default: /tmp/kinetum_benchmark)",
    )
    parser.add_argument(
        "--inclusion-policy",
        type=str,
        choices=tuple(_CLI_INCLUSION_POLICIES),
        default="passed-only",
        help="Run inclusion policy for raw CSV export (default: passed-only)",
    )


def parse_args() -> argparse.Namespace:
    """Parse command-line arguments with subcommands."""
    parser = argparse.ArgumentParser(
        prog="kinetum_benchmark",
        description="Kinetum Benchmark Harness",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
        allow_abbrev=False,
    )

    subparsers = parser.add_subparsers(dest="command", help="Subcommand")
    subparsers.required = True

    # run
    run_parser = subparsers.add_parser(
        "run", help="Execute N benchmark runs", allow_abbrev=False,
    )
    _add_run_args(run_parser)

    # aggregate
    agg_parser = subparsers.add_parser(
        "aggregate",
        help="Merge per-run artifacts and compute distributions",
        allow_abbrev=False,
    )
    _add_aggregate_args(agg_parser)

    # export-csv
    csv_parser = subparsers.add_parser(
        "export-csv", help="Convert benchmark summary to CSV", allow_abbrev=False,
    )
    _add_export_csv_args(csv_parser)

    # report
    report_parser = subparsers.add_parser(
        "report",
        help="Generate raw CSVs, tables, and figures",
        allow_abbrev=False,
    )
    _add_report_args(report_parser)

    args = parser.parse_args()
    if args.command == "run":
        test_type = TestType(args.test_type.replace("-", "_"))
        if args.num_flows is None:
            args.num_flows = test_type.default_num_flows
        if test_type == TestType.MINIMUM_FRAME or args.epoch_traffic == "occupied":
            args.all_sizes = False
    return args


def validate_run_args(
    args: argparse.Namespace,
) -> bool:
    """
    Validate arguments for the benchmark run subcommand.

    Returns
    -------
    bool
        True when all run arguments are valid.
    """
    errors = []
    try:
        require_benchmark_request(args.variant, args.runs, _inclusion_policy_from_cli(args.inclusion_policy))
    except ValueError as exc:
        errors.append(str(exc))
    errors.extend(option_errors(args))
    for error in errors:
        print(f"Error: {error}", file=sys.stderr)

    return not errors


async def cmd_run(args: argparse.Namespace) -> int:
    """Execute the 'run' subcommand."""
    if not validate_run_args(args):
        return 2
    spec = DEPLOYMENT_SPECS[DeploymentMode(args.deployment.replace("-", "_"))]
    installation_errors = installed_root_errors(
        args.runtime_root,
        args.validation_root,
        spec.needs_modules,
    )
    for error in installation_errors:
        print(f"Error: {error}", file=sys.stderr)
    if installation_errors:
        return 2

    config = BenchmarkConfig(
        variant=args.variant,
        inclusion_policy=_inclusion_policy_from_cli(args.inclusion_policy),
        scenario=BenchmarkScenarioConfig(
            deployment=args.deployment.replace("-", "_"),
            test_type=args.test_type.replace("-", "_"),
            backend=args.backend.replace("-", "_"),
            stream_topology=args.stream_topology.replace("-", "_"),
            storage_profile=args.storage_profile.replace("-", "_"),
        ),
        runs=args.runs,
        output_dir=args.output_dir,
        runtime_root=args.runtime_root.resolve(strict=True),
        validation_root=args.validation_root.resolve(strict=True),
        pps=args.pps,
        count=args.count,
        packet_size=args.packet_size,
        all_sizes=args.all_sizes,
        num_flows=args.num_flows,
        epoch_duration=args.epoch_duration,
        epoch_pps=args.epoch_pps,
        epoch_initial_duration=args.epoch_initial_duration,
        epoch_overlap_ms=args.epoch_overlap_ms,
        traffic=endpoint_from_args(args),
        epoch_traffic=args.epoch_traffic,
        verbose=args.verbose,
    )

    try:
        admit_benchmark_inputs(config)
    except RuntimeError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    with ValidationRunOwner.acquire(config.output_dir) as run_owner:
        result = await run_benchmark(config, run_owner)

        # Derived artifacts consume the same immutable run set before the
        # physical-run lock is released to another process.
        print("\nAggregating results...", file=sys.stderr)
        aggregate(config.output_dir, inclusion_policy=config.inclusion_policy)
        print("\nExporting CSV...", file=sys.stderr)
        export_csv(config.output_dir)

    return 0 if result.failed_runs == 0 else 1


def cmd_aggregate(args: argparse.Namespace) -> int:
    """Execute the 'aggregate' subcommand."""
    _require_exact_input_directory(args.input_dir)

    aggregate(
        args.input_dir,
        inclusion_policy=_inclusion_policy_from_cli(args.inclusion_policy),
    )
    return 0


def cmd_export_csv(args: argparse.Namespace) -> int:
    """Execute the 'export-csv' subcommand."""
    _require_exact_input_directory(args.input_dir)

    export_csv(args.input_dir)
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    """Execute the 'report' subcommand - raw CSVs, tables, and figures."""
    _require_exact_input_directory(args.input_dir)

    artifacts_dir = args.input_dir / "artifacts"
    print(f"Generating report into {artifacts_dir}/", file=sys.stderr)

    policy = _inclusion_policy_from_cli(args.inclusion_policy)
    evidence, summary = read_aggregate(args.input_dir, policy)
    require_figure_backend()

    print("\nRaw CSVs:", file=sys.stderr)
    export_raw(args.input_dir, artifacts_dir, evidence)

    print("\nTables:", file=sys.stderr)
    generate_tables(args.input_dir, artifacts_dir, summary)

    print("\nFigures:", file=sys.stderr)
    generate_figures(args.input_dir, artifacts_dir)

    print("\nReport complete.", file=sys.stderr)
    return 0


def _require_exact_input_directory(path: Path) -> None:
    """Require one absolute symlink-free benchmark input directory."""
    try:
        exact = path.resolve(strict=True)
    except OSError as exc:
        raise ValueError(f"benchmark directory is unavailable: {path}") from exc
    if not path.is_absolute() or exact != path or not path.is_dir() or path.is_symlink():
        raise ValueError(f"benchmark directory is indirect: {path}")


def main() -> int:
    """Main entry point."""
    set_log_application("kinetum_benchmark")
    args = parse_args()

    try:
        if args.command == "run":
            return asyncio.run(cmd_run(args))
        if args.command == "aggregate":
            return cmd_aggregate(args)
        if args.command == "export-csv":
            return cmd_export_csv(args)
        if args.command == "report":
            return cmd_report(args)
        print(f"Unknown command: {args.command}", file=sys.stderr)
        return 1

    except KeyboardInterrupt:
        print("\nInterrupted by user", file=sys.stderr)
        return 130

    except (RuntimeError, OSError, ValueError) as e:
        print(f"Fatal error: {e}", file=sys.stderr)
        if args.command == "run" and args.verbose:
            traceback.print_exc()
        return 1


if __name__ == "__main__":
    os.umask(0o027)
    sys.exit(main())
