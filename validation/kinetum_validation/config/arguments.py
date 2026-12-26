"""Share physical workload options across validation and benchmark runs."""

import argparse
from pathlib import Path

from .. import VALIDATION_ROOT
from .profiles import DEPLOYMENT_SPECS, BackendType, DeploymentMode, StreamTopologyProfile, StorageProfile, TestType
from .run import EpochConfig, PacketConfig, TrafficEndpointConfig, traffic_endpoint_errors, workload_errors


def add_workload_arguments(parser: argparse.ArgumentParser, *, benchmark: bool) -> None:
    """Declare common options while preserving command-specific short forms and defaults."""
    # Deployment mode
    parser.add_argument(
        "--deployment", "-d",
        type=str,
        choices=[mode.value.replace("_", "-") for mode in DeploymentMode],
        default=DeploymentMode.FAN_IN_EDGE_GATEWAY.value.replace("_", "-"),
        help="Deployment: fan-in-edge-gateway, passthrough or parser-qos",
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
        "--backend", *(() if benchmark else ("-b",)),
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
        help="Number of packets (default: 1000)",
    )
    packet_group.add_argument(
        "--packet-size",
        type=int,
        default=64,
        help="Packet size in bytes (default: 64)",
    )
    packet_group.add_argument(
        "--num-flows",
        type=int,
        default=None,
        help=(
            "Number of traffic-generator flows per ingress port; "
            "parser-qos RSS epoch and occupied epoch require 64 flows. Other RSS workloads require at least "
            "64. Transition evidence "
            "must fit the bounded JSON result (minimum-frame: 64; other tests: 1)"
        ),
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
    epoch_group.add_argument("--epoch-traffic", choices=("ordinary", "occupied"), default="ordinary",
                             help="Select ordinary traffic or established gateway connections with remote replies")


def endpoint_from_args(args: argparse.Namespace) -> TrafficEndpointConfig:
    """Construct the selected tester endpoint without contacting it."""
    return TrafficEndpointConfig(
        host=args.traffic_host, ssh_port=args.traffic_ssh_port, python=args.traffic_python,
        work_dir=args.traffic_work_dir, trex_server=args.trex_server, trex_api_path=args.trex_api_path,
        trex_ports=tuple(args.trex_port),
    )


def epoch_from_args(args: argparse.Namespace) -> EpochConfig:
    """Preserve one explicitly selected epoch population."""
    return EpochConfig(
        duration_s=args.epoch_duration, pps=args.epoch_pps, initial_duration_s=args.epoch_initial_duration,
        overlap_window_ms=args.epoch_overlap_ms, traffic=args.epoch_traffic,
    )


def packet_from_args(args: argparse.Namespace) -> PacketConfig:
    """Preserve benchmark count semantics and the validation command's duration override."""
    return PacketConfig(pps=args.pps, count=args.count, packet_size=args.packet_size, all_sizes=args.all_sizes,
                        num_flows=args.num_flows, duration_s=getattr(args, "duration", 0.0),
                        src_ip=getattr(args, "src_ip", PacketConfig.src_ip),
                        dst_ip=getattr(args, "dst_ip", PacketConfig.dst_ip))


def option_errors(args: argparse.Namespace) -> list[str]:
    """Resolve typed options and validate the traffic endpoint for the requested run."""
    deployment = DeploymentMode(args.deployment.replace("-", "_"))
    backend = BackendType(args.backend.replace("-", "_"))
    errors = workload_errors(deployment, backend, StreamTopologyProfile(args.stream_topology.replace("-", "_")),
                             StorageProfile(args.storage_profile.replace("-", "_")),
                             TestType(args.test_type.replace("-", "_")), packet_from_args(args), epoch_from_args(args))
    if not args.output_dir.is_absolute():
        errors.append("--output-dir must be absolute")
    if not errors:
        ports = DEPLOYMENT_SPECS[deployment].backend_profile(backend).ports
        errors.extend(traffic_endpoint_errors(endpoint_from_args(args), live=backend == BackendType.DPDK_PCI
                                              and not getattr(args, "dry_run", False), expected_port_count=len(ports)))
    return errors
