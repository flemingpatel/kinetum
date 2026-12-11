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
import ipaddress
import math
import os
import sys
import traceback
from pathlib import Path

from . import VALIDATION_ROOT
from .config.logger import set_log_application
from .config.types import (
    CONSTANTS,
    BackendConfig,
    BackendType,
    DEPLOYMENT_SPECS,
    DeploymentMode,
    EpochConfig,
    PacketConfig,
    ProcessConfig,
    StreamTopologyProfile,
    StorageProfile,
    TestConfig,
    TestType,
    TrafficEndpointConfig,
    control_socket_directories,
    epoch_window_has_capacity,
    packet_shape_errors,
    timed_packet_count_fits,
    traffic_endpoint_errors,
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

    # Deployment mode
    parser.add_argument(
        "--deployment", "-d",
        type=str,
        choices=[mode.value.replace("_", "-") for mode in DeploymentMode],
        default=DeploymentMode.FAN_IN_EDGE_GATEWAY.value.replace("_", "-"),
        help="Deployment: fan-in-edge-gateway (three regions), passthrough (RX to TX), or parser-qos (one worker)",
    )

    # Test type
    parser.add_argument(
        "--test-type", "-t",
        type=str,
        choices=[test_type.value.replace("_", "-") for test_type in TestType],
        default=TestType.STANDARD.value,
        help="Test type: standard (tagged forwarding), minimum-frame (64 bytes including FCS), "
             "epoch, commit-confirmed, rollback, guardrails, or full",
    )

    # Physical validation-infrastructure profile
    parser.add_argument(
        "--backend", "-b",
        type=str,
        choices=[backend.value.replace("_", "-") for backend in BackendType],
        default=BackendType.DPDK_TAP.value.replace("_", "-"),
        help=(
            "Physical validation profile: dpdk-tap (default) or dpdk-pci; "
            "does not select a runtime provider"
        ),
    )
    parser.add_argument(
        "--stream-topology",
        type=str,
        choices=[profile.value.replace("_", "-") for profile in StreamTopologyProfile],
        default=StreamTopologyProfile.DEFAULT.value.replace("_", "-"),
        help="Binding topology profile selected before Gluon planning",
    )
    parser.add_argument(
        "--storage-profile",
        type=str,
        choices=[profile.value.replace("_", "-") for profile in StorageProfile],
        default=StorageProfile.SHARED.value,
        help="Authored packet-storage profile selected before Gluon planning",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Compile the selected plan and write metadata without starting DP/CP",
    )

    # External traffic endpoint configuration
    traffic_group = parser.add_argument_group("External Traffic Endpoint")
    traffic_group.add_argument(
        "--traffic-host",
        type=str,
        default="",
        help="SSH host or alias for an external traffic endpoint",
    )
    traffic_group.add_argument(
        "--traffic-ssh-port",
        type=int,
        default=0,
        help="SSH port for --traffic-host (0 = SSH config/default)",
    )
    traffic_group.add_argument(
        "--traffic-python",
        type=str,
        default="/usr/bin/python3",
        help="Exact Python executable on the traffic endpoint (default: /usr/bin/python3)",
    )
    traffic_group.add_argument(
        "--traffic-work-dir",
        type=str,
        default="/tmp/kinetum_traffic",
        help="Exact existing work directory on the traffic endpoint",
    )
    traffic_group.add_argument(
        "--trex-server",
        type=str,
        default="127.0.0.1",
        help="TRex stateless server address as seen by the traffic endpoint",
    )
    traffic_group.add_argument(
        "--trex-api-path",
        type=str,
        default="",
        help="Optional path prepended before importing trex_stl_lib.api",
    )
    traffic_group.add_argument(
        "--trex-port",
        type=int,
        action="append",
        default=[],
        help="Traffic-generator port ID override; repeat in deployment port order",
    )

    # Packet configuration
    packet_group = parser.add_argument_group("Packet Generation")
    packet_group.add_argument(
        "--pps",
        type=int,
        default=1000,
        help="Target packets per second (default: 1000)",
    )
    packet_group.add_argument(
        "--count",
        type=int,
        default=1000,
        help="Number of packets (default: 1000, ignored if --duration set)",
    )
    packet_group.add_argument(
        "--duration",
        type=float,
        default=0.0,
        help="Test duration in seconds (0 = use --count)",
    )
    packet_group.add_argument(
        "--packet-size",
        type=int,
        default=64,
        help="Packet size in bytes (default: 64)",
    )
    packet_group.add_argument(
        "--all-sizes",
        action="store_true",
        help="Test all standard sizes (64, 128, 256, 512, 1024, 1514)",
    )
    packet_group.add_argument(
        "--num-flows",
        type=int,
        default=None,
        help=(
            "Number of traffic-generator flows per ingress port; "
            "parser-qos RSS epoch requires exactly 64; other rx-rss-2 workloads require at least "
            f"{CONSTANTS.RX_RSS_2_MIN_NUM_FLOWS}. Transition evidence "
            "must fit the bounded JSON result (minimum-frame: 64; other tests: 1)"
        ),
    )
    packet_group.add_argument(
        "--src-ip",
        type=str,
        default="10.0.0.100",
        help="Source IP address (default: 10.0.0.100)",
    )
    packet_group.add_argument(
        "--dst-ip",
        type=str,
        default="192.168.1.1",
        help="Destination IP address (default: 192.168.1.1)",
    )

    # Process configuration
    process_group = parser.add_argument_group("Process Configuration")
    process_group.add_argument(
        "--runtime-root",
        type=Path,
        required=True,
        help="Explicit finalized installed runtime root",
    )
    process_group.add_argument(
        "--validation-root",
        type=Path,
        default=VALIDATION_ROOT,
        help=(
            "Validation data directory containing examples/ and bin/ "
            "(default: %(default)s)"
        ),
    )
    process_group.add_argument(
        "--dp-endpoint",
        action="append", metavar="unix:/path",
        help=f"Private DP socket (default: {CONSTANTS.DP_ENDPOINT})",
    )
    process_group.add_argument(
        "--cp-endpoint",
        action="append", metavar="unix:/path",
        help=f"Local CP socket (default: {CONSTANTS.CP_ENDPOINT})",
    )

    # Epoch configuration
    epoch_group = parser.add_argument_group("Epoch Test Configuration")
    epoch_group.add_argument(
        "--epoch-duration",
        type=float,
        default=EpochConfig.duration_s,
        help=f"Epoch traffic window in seconds (default: {EpochConfig.duration_s:g})",
    )
    epoch_group.add_argument(
        "--epoch-pps",
        type=int,
        default=1000,
        help="Aggregate epoch PPS across ingress ports; doubles during TRex overlap (default: 1000)",
    )
    epoch_group.add_argument(
        "--epoch-initial-duration",
        type=float,
        default=5.0,
        help="Initial-generation traffic duration before the next population starts (default: 5)",
    )
    epoch_group.add_argument(
        "--epoch-overlap-ms",
        type=int,
        default=500,
        help=(
            "Minimum TRex initial/next generation-tag overlap in uint32 "
            "milliseconds (default: 500)"
        ),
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


def _validate_installation_args(
    args: argparse.Namespace,
    spec,
    errors: list[str],
) -> None:
    """Validate exact installed roots and deployment-level requirements."""
    errors.extend(
        installed_root_errors(
            args.runtime_root,
            args.validation_root,
            spec.needs_modules,
        )
    )

    test_type = TestType(args.test_type.replace("-", "_"))
    errors.extend(spec.scenario_errors(test_type, BackendType(args.backend.replace("-", "_"))))


def _validate_backend_args(
    args: argparse.Namespace,
    backend_type: BackendType,
    backend_profile,
    errors: list[str],
) -> None:
    """Validate the selected physical profile and external endpoint."""
    endpoint = TrafficEndpointConfig(
        host=args.traffic_host,
        ssh_port=args.traffic_ssh_port,
        python=args.traffic_python,
        work_dir=args.traffic_work_dir,
        trex_server=args.trex_server,
        trex_api_path=args.trex_api_path,
        trex_ports=tuple(args.trex_port),
    )
    errors.extend(
        traffic_endpoint_errors(
            endpoint,
            live=backend_type == BackendType.DPDK_PCI and not args.dry_run,
            expected_port_count=(
                len(backend_profile.ports) if backend_profile else None
            ),
        )
    )


def _validate_numeric_args(
    args: argparse.Namespace,
    backend_type: BackendType,
    stream_topology: StreamTopologyProfile,
    errors: list[str],
) -> None:
    """Validate scalar numeric ranges."""
    if args.pps <= 0:
        errors.append("--pps must be positive")
    elif args.pps > CONSTANTS.MAX_PACKET_RATE_PPS:
        errors.append("--pps exceeds the traffic rate domain")
    elif args.duration > 0 and not timed_packet_count_fits(args.pps, args.duration):
        errors.append("--pps times --duration must schedule between 1 and 4294967295 packets")
    if args.count <= 0:
        errors.append("--count must be positive")
    elif args.count > (1 << 32) - 1:
        errors.append("--count exceeds the packet sequence domain")
    if args.packet_size < 64 or args.packet_size > 9000:
        errors.append("--packet-size must be between 64 and 9000")
    if not math.isfinite(args.max_loss) or args.max_loss < 0 or args.max_loss > 100:
        errors.append("--max-loss must be between 0 and 100")
    if args.num_flows < 1:
        errors.append("--num-flows must be at least 1")
    elif args.num_flows > 65535 - 10000 + 1:
        errors.append("--num-flows exceeds the generated UDP source-port domain")
    errors.extend(packet_shape_errors(
        DeploymentMode(args.deployment.replace("-", "_")), stream_topology, TestType(args.test_type.replace("-", "_")),
        args.packet_size, args.num_flows, args.all_sizes,
    ))
    if args.epoch_pps <= 0:
        errors.append("--epoch-pps must be positive")
    elif args.epoch_pps > CONSTANTS.MAX_PACKET_RATE_PPS:
        errors.append("--epoch-pps exceeds the traffic-generator domain")
    elif args.epoch_duration > 0 and not timed_packet_count_fits(args.epoch_pps, args.epoch_duration):
        errors.append("epoch traffic must schedule between 1 and 4294967295 packets")
    if not math.isfinite(args.epoch_duration) or args.epoch_duration <= 0:
        errors.append("--epoch-duration must be positive")
    if not math.isfinite(args.epoch_initial_duration) or args.epoch_initial_duration <= 0:
        errors.append("--epoch-initial-duration must be positive")
    if args.epoch_initial_duration >= args.epoch_duration:
        errors.append("--epoch-initial-duration must be less than --epoch-duration")
    if args.epoch_overlap_ms <= 0:
        errors.append("--epoch-overlap-ms must be positive")
    elif args.epoch_overlap_ms > (1 << 32) - 1:
        errors.append("--epoch-overlap-ms exceeds the uint32 evidence domain")
    if (
        args.test_type in ("epoch", "full")
        and not epoch_window_has_capacity(
            args.epoch_duration, args.epoch_initial_duration, args.epoch_overlap_ms,
            backend_type == BackendType.DPDK_PCI,
        )
    ):
        errors.append(
            "--epoch-duration must contain --epoch-initial-duration, both minimum load phases, "
            "the minimum overlap and a final tail"
        )
    if not math.isfinite(args.duration) or args.duration < 0:
        errors.append("--duration must be non-negative")
    for option, value in (("--src-ip", args.src_ip), ("--dst-ip", args.dst_ip)):
        try:
            if str(ipaddress.IPv4Address(value)) != value:
                raise ipaddress.AddressValueError(value)
        except ipaddress.AddressValueError:
            errors.append(f"{option} must be canonical dotted-decimal IPv4")


def validate_args(args: argparse.Namespace) -> bool:
    """
    Validate command-line arguments.

    Returns
    -------
    bool
        True if arguments are valid.
    """
    errors = []
    spec = DEPLOYMENT_SPECS[DeploymentMode(args.deployment.replace("-", "_"))]
    backend_type = BackendType(args.backend.replace("-", "_"))
    try:
        backend_profile = spec.backend_profile(backend_type)
    except ValueError as e:
        errors.append(str(e))
        backend_profile = None
    stream_topology = StreamTopologyProfile(args.stream_topology.replace("-", "_"))
    storage_profile = StorageProfile(args.storage_profile.replace("-", "_"))
    if backend_profile:
        try:
            backend_profile.bindings_file_for(stream_topology, storage_profile)
        except ValueError as e:
            errors.append(str(e))

    _validate_installation_args(args, spec, errors)
    _validate_backend_args(
        args, backend_type, backend_profile, errors,
    )
    _validate_numeric_args(args, backend_type, stream_topology, errors)
    try:
        control_socket_directories(args.cp_endpoint, args.dp_endpoint)
    except ValueError as error:
        errors.append(str(error))
    if not args.output_dir.is_absolute():
        errors.append("--output-dir must be absolute")

    # Print errors
    for error in errors:
        print(f"Error: {error}", file=sys.stderr)

    return len(errors) == 0


def build_config(args: argparse.Namespace) -> TestConfig:
    """Build test configuration from arguments."""
    output_dir = args.output_dir

    packet_config = PacketConfig(
        pps=args.pps,
        count=args.count,
        duration_s=args.duration,
        packet_size=args.packet_size,
        all_sizes=args.all_sizes,
        num_flows=args.num_flows,
        src_ip=args.src_ip,
        dst_ip=args.dst_ip,
    )

    process_config = ProcessConfig(
        runtime_root=args.runtime_root.resolve(strict=True),
        validation_root=args.validation_root.resolve(strict=True),
        dp_endpoint=args.dp_endpoint,
        cp_endpoint=args.cp_endpoint,
    )

    epoch_config = EpochConfig(
        duration_s=args.epoch_duration,
        pps=args.epoch_pps,
        initial_duration_s=args.epoch_initial_duration,
        overlap_window_ms=args.epoch_overlap_ms,
    )

    spec = DEPLOYMENT_SPECS[DeploymentMode(args.deployment.replace("-", "_"))]
    backend_type = BackendType(args.backend.replace("-", "_"))
    backend_profile = spec.backend_profile(backend_type)
    backend_config = BackendConfig(
        backend_type=backend_type,
        ports=backend_profile.ports,
    )
    traffic_config = TrafficEndpointConfig(
        host=args.traffic_host,
        ssh_port=args.traffic_ssh_port,
        python=args.traffic_python,
        work_dir=args.traffic_work_dir,
        trex_server=args.trex_server,
        trex_api_path=args.trex_api_path,
        trex_ports=tuple(args.trex_port),
    )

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
