#!/usr/bin/env python3
"""
Kinetum Physical-I/O Validation - CLI Entry Point.

Validates Kinetum data-plane packet forwarding through declared DPDK
integration and physical profiles.

Usage:
    python -m kinetum_validation --runtime-root /opt/kinetum --deployment fan-in-edge-gateway --test-type standard
    python -m kinetum_validation --runtime-root /opt/kinetum \\
        --deployment fan-in-edge-gateway --test-type epoch --dry-run

Examples:
    # Canonical TAP gateway test
    python -m kinetum_validation --runtime-root /opt/kinetum \\
        --deployment fan-in-edge-gateway \\
        --test-type standard

    # Preview epoch inputs without starting traffic
    python -m kinetum_validation --runtime-root /opt/kinetum \\
        --deployment fan-in-edge-gateway \\
        --test-type epoch \\
        --dry-run

    # Preview full-suite inputs with an explicit packet rate
    python -m kinetum_validation --runtime-root /opt/kinetum \\
        --deployment fan-in-edge-gateway \\
        --test-type full \\
        --dry-run \\
        --pps 50000 \\
        --all-sizes

    # Physical-port provider-plan dry run
    python -m kinetum_validation --runtime-root /opt/kinetum \\
        --deployment fan-in-edge-gateway \\
        --backend dpdk-pci \\
        --dry-run

    # Physical-port epoch-overlap validation with TRex
    python -m kinetum_validation --runtime-root /opt/kinetum \\
        --deployment fan-in-edge-gateway \\
        --backend dpdk-pci \\
        --traffic-host traffic-host \\
        --test-type epoch
"""

from __future__ import annotations

import argparse
import asyncio
import os
import sys
import traceback
from pathlib import Path

from .config.arguments import (
    add_workload_arguments,
    epoch_from_args,
    packet_from_args,
    endpoint_from_args,
    option_errors,
)
from .logger import set_log_application
from .config.limits import CONSTANTS
from .config.run import BackendConfig, ProcessConfig, TestConfig, control_socket_directories
from .config.profiles import (
    BackendType,
    DEPLOYMENT_SPECS,
    DeploymentMode,
    StreamTopologyProfile,
    StorageProfile,
    TestType,
)
from .orchestrator import run_test_suite
from .process.installation import installed_root_errors


def parse_args() -> argparse.Namespace:
    """Parse command-line arguments."""
    parser = argparse.ArgumentParser(
        prog="kinetum_validation",
        description="Kinetum Physical-I/O Validation Suite",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
        allow_abbrev=False,
    )

    add_workload_arguments(parser, benchmark=False)
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Compile the selected plan and write metadata without starting DP/CP",
    )
    parser.add_argument(
        "--duration",
        type=float,
        default=0.0,
        help="Test duration in seconds (0 = use --count)",
    )
    parser.add_argument(
        "--all-sizes",
        action="store_true",
        help="Test all standard sizes (64, 128, 256, 512, 1024, 1514)",
    )
    parser.add_argument(
        "--src-ip",
        type=str,
        default="10.0.0.100",
        help="Source IP address (default: 10.0.0.100)",
    )
    parser.add_argument(
        "--dst-ip",
        type=str,
        default="192.168.1.1",
        help="Destination IP address (default: 192.168.1.1)",
    )
    parser.add_argument(
        "--dp-endpoint",
        action="append", metavar="unix:/path",
        help=f"Private DP socket (default: {CONSTANTS.DP_ENDPOINT})",
    )
    parser.add_argument(
        "--cp-endpoint",
        action="append", metavar="unix:/path",
        help=f"Local CP socket (default: {CONSTANTS.CP_ENDPOINT})",
    )

    # Output configuration
    output_group = parser.add_argument_group("Output Configuration")
    output_group.add_argument(
        "--output-dir",
        type=Path,
        default=Path("/tmp/kinetum_validation"),
        help="Output directory for logs and captures (default: /tmp/kinetum_validation)",
    )
    output_group.add_argument(
        "--verbose", "-v",
        action="store_true",
        help="Enable runtime debug logs, endpoint details, and error tracebacks",
    )
    output_group.add_argument(
        "--no-color",
        action="store_true",
        help="Disable colored output",
    )
    # Test parameters
    test_group = parser.add_argument_group("Test Parameters")
    test_group.add_argument(
        "--max-loss",
        type=float,
        default=CONSTANTS.MAX_ACCEPTABLE_LOSS_PCT,
        help=(
            "Maximum acceptable forwarding loss percentage (default: %(default)s; "
            f"epoch also requires at most {CONSTANTS.EPOCH_LOSS_TOLERANCE_PCT})"
        ),
    )

    def single_endpoint(values: list[str] | None, option: str, default: str) -> str:
        """Resolve one role override and reject repeated occurrences."""
        if values and len(values) != 1:
            parser.error(f"{option} may be supplied only once")
        return values[0] if values else default

    args = parser.parse_args()
    args.cp_endpoint = single_endpoint(args.cp_endpoint, "--cp-endpoint", CONSTANTS.CP_ENDPOINT)
    args.dp_endpoint = single_endpoint(args.dp_endpoint, "--dp-endpoint", CONSTANTS.DP_ENDPOINT)
    if args.num_flows is None:
        args.num_flows = TestType(args.test_type.replace("-", "_")).default_num_flows
    return args


def validate_args(args: argparse.Namespace) -> bool:
    """
    Validate command-line arguments.

    Returns
    -------
    bool
        True if arguments are valid.
    """
    errors = option_errors(args)
    spec = DEPLOYMENT_SPECS[DeploymentMode(args.deployment.replace("-", "_"))]
    errors.extend(installed_root_errors(args.runtime_root, args.validation_root, spec.needs_modules))
    if not 0 <= args.max_loss <= 100:
        errors.append("--max-loss must be between 0 and 100")
    try:
        control_socket_directories(args.cp_endpoint, args.dp_endpoint)
    except ValueError as error:
        errors.append(str(error))

    # Print errors
    for error in errors:
        print(f"Error: {error}", file=sys.stderr)

    return len(errors) == 0


def build_config(args: argparse.Namespace) -> TestConfig:
    """Build test configuration from arguments."""
    output_dir = args.output_dir

    packet_config = packet_from_args(args)
    process_config = ProcessConfig(
        runtime_root=args.runtime_root.resolve(strict=True),
        validation_root=args.validation_root.resolve(strict=True),
        dp_endpoint=args.dp_endpoint,
        cp_endpoint=args.cp_endpoint,
    )

    epoch_config = epoch_from_args(args)
    spec = DEPLOYMENT_SPECS[DeploymentMode(args.deployment.replace("-", "_"))]
    backend_type = BackendType(args.backend.replace("-", "_"))
    backend_profile = spec.backend_profile(backend_type)
    backend_config = BackendConfig(
        backend_type=backend_type,
        ports=backend_profile.ports,
    )
    traffic_config = endpoint_from_args(args)
    return TestConfig(
        deployment=DeploymentMode(args.deployment.replace("-", "_")),
        test_type=TestType(args.test_type.replace("-", "_")),
        packet=packet_config,
        process=process_config,
        epoch=epoch_config,
        backend=backend_config,
        traffic=traffic_config,
        stream_topology=StreamTopologyProfile(args.stream_topology.replace("-", "_")),
        storage_profile=StorageProfile(args.storage_profile.replace("-", "_")),
        output_dir=output_dir,
        max_loss_pct=args.max_loss,
        verbose=args.verbose,
        color=not args.no_color,
        dry_run=args.dry_run,
    )


async def main() -> int:
    """
    Main entry point.

    Returns
    -------
    int
        Exit code (0 for success, 1 for failure).
    """
    set_log_application("kinetum_validation")
    args = parse_args()

    if not validate_args(args):
        return 1

    try:
        config = build_config(args)
        result = await run_test_suite(config)
        return 0 if result.all_passed else 1

    except KeyboardInterrupt:
        print("\nInterrupted by user", file=sys.stderr)
        return 130

    except (RuntimeError, OSError, ValueError) as e:
        print(f"Fatal error: {e}", file=sys.stderr)
        if args.verbose:
            traceback.print_exc()
        return 1


if __name__ == "__main__":
    os.umask(0o027)
    try:
        sys.exit(asyncio.run(main()))
    except KeyboardInterrupt:
        print("\nInterrupted by user", file=sys.stderr)
        sys.exit(130)
