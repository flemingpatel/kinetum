"""Admit typed packet, control and traffic inputs before acquiring run resources."""

from __future__ import annotations

from dataclasses import dataclass, field
import math
import os
import posixpath
import ipaddress
from pathlib import Path
from typing import List, Optional, Tuple

from .limits import CONSTANTS
from .profiles import (
    BackendType,
    PortSpec,
    DeploymentMode,
    StreamTopologyProfile,
    StorageProfile,
    TestType,
    DEPLOYMENT_SPECS,
    packet_shape_errors,
    Binding,
    DeploymentSpec,
    BackendProfile,
    required_scenario_example_files,
)


@dataclass(frozen=True)
class PacketConfig:
    """
    Packet generation configuration.

    Attributes
    ----------
    pps : int
        Positive target packets per second; no zero-rate burst mode exists.
    count : int
        Positive packet target for count-based tests; ignored when duration is
        positive.
    duration_s : float
        Test duration in seconds (0 = use count).
    packet_size : int
        Packet size in bytes.
    all_sizes : bool
        Test all standard sizes (64, 128, 256, 512, 1024, 1514).
    num_flows : int
        Number of flows for RSS testing.
    src_ip : str
        Source IP address.
    dst_ip : str
        Destination IP address.
    base_sport : int
        Base source port (varied by flow_id).
    base_dport : int
        Base destination port.
    """
    pps: int = 1000
    count: int = 1000
    duration_s: float = 0.0  # 0 = use count
    packet_size: int = 64
    all_sizes: bool = False
    num_flows: int = 1
    src_ip: str = "10.0.0.100"
    dst_ip: str = "192.168.1.1"
    base_sport: int = 10000
    base_dport: int = 9999

    @property
    def sizes_to_test(self) -> Tuple[int, ...]:
        """Return packet sizes to test."""
        if self.all_sizes:
            return CONSTANTS.PACKET_SIZES
        return (self.packet_size,)


def local_control_path(endpoint: str) -> Path:
    """Return a canonical pathname fitting Linux sun_path, or raise ValueError for an invalid endpoint."""
    if not endpoint.startswith("unix:/"):
        raise ValueError("control endpoint requires unix:/absolute/path")
    path = endpoint.removeprefix("unix:")
    encoded = os.fsencode(path)
    components = encoded.split(b"/")[1:]
    if (len(encoded) >= 108 or len(components) < 2 or any(part in (b"", b".", b"..") for part in components)
            or any(byte < 0x20 or byte == 0x7f or byte in b"%?#" for byte in encoded)):
        raise ValueError("invalid local control socket pathname")
    return Path(path)


def control_socket_directories(cp: str, dp: str) -> tuple[Path, Path]:
    """Return the distinct role directories required by CP and DP."""
    cp_dir, dp_dir = local_control_path(cp).parent, local_control_path(dp).parent
    if cp_dir == dp_dir:
        raise ValueError("CP and DP sockets require distinct role directories")
    return cp_dir, dp_dir


@dataclass(frozen=True)
class ProcessConfig:
    """
    Explicit installed runtime and independent private validation-kit roots.

    Attributes
    ----------
    runtime_root : Path
        Exact installed runtime root containing bin/ and lib/modules/.
    validation_root : Path
        Private kit root containing native helpers, examples and fixtures outside the runtime.
    dp_endpoint : str
        Private DP Unix socket endpoint.
    cp_endpoint : str
        Local CP operator socket endpoint.
    """
    runtime_root: Path
    validation_root: Path
    dp_endpoint: str = CONSTANTS.DP_ENDPOINT
    cp_endpoint: str = CONSTANTS.CP_ENDPOINT

    @property
    def runtime_bin_dir(self) -> Path:
        """Return the fixed binary directory beneath the installed runtime."""
        return self.runtime_root / "bin"

    @property
    def module_dir(self) -> Path:
        """Return the fixed built-in module directory beneath the runtime."""
        return self.runtime_root / "lib" / "modules"

    @property
    def validation_bin_dir(self) -> Path:
        """Return the validation-only native-helper directory."""
        return self.validation_root / "bin"

    @property
    def examples_dir(self) -> Path:
        """Return the private kit's exact example-source directory."""
        return self.validation_root / "examples"

    @property
    def fixtures_dir(self) -> Path:
        """Return the private kit's validation-only deployment sources."""
        return self.validation_root / "fixtures"

    def input_path(self, location: Tuple[str, str], name: str) -> Path:
        """Resolve a registered input under one known root using exact ASCII path components."""
        root, directory = location
        for atom in (directory, name):
            if not isinstance(atom, str) or not all((
                atom not in {"", ".", ".."}, atom.isascii(), atom.isprintable(), len(atom) <= 255,
                "/" not in atom, "\\" not in atom,
            )):
                raise ValueError("validation input name is not one exact path atom")
        roots = {"examples": self.examples_dir, "fixtures": self.fixtures_dir}
        if root not in roots:
            raise ValueError("validation input names an unknown root")
        return roots[root] / directory / name


@dataclass(frozen=True)
class EpochConfig:
    """
    Epoch test configuration.

    Attributes
    ----------
    duration_s : float
        Requested traffic window, excluding setup, drain and analysis.
    pps : int
        Aggregate PPS across ingress ports; TRex overlap runs two populations at this rate.
    initial_duration_s : float
        Initial-generation interval before requesting the next traffic population.
    overlap_window_ms : int
        Minimum TRex overlap; completion and target qualification may extend it.
        Native TAP instead requests one pre-authored tag change at unchanged PPS.
    traffic : str
        Original flows or the measured bidirectional gateway population.
    """
    duration_s: float = 30.0
    pps: int = 1000
    initial_duration_s: float = 5.0
    overlap_window_ms: int = 500
    traffic: str = "ordinary"


def timed_packet_count_fits(pps: int, duration_s: float) -> bool:
    """Return whether the requested rate produces 1..UINT32_MAX packets in the interval."""
    if not isinstance(pps, int) or isinstance(pps, bool) or not 0 < pps <= CONSTANTS.MAX_PACKET_RATE_PPS:
        return False
    if not isinstance(duration_s, (int, float)) or isinstance(duration_s, bool):
        return False
    return 1 <= pps * duration_s <= (1 << 32) - 1


def epoch_window_has_capacity(
    duration_s: float, initial_duration_s: float, overlap_window_ms: int, sustained_overlap: bool,
) -> bool:
    """Reject windows that cannot contain both minimum rate phases and a final tail.

    This necessary bound reserves no time guarantee for observation or Apply;
    execution must still finish inside the original traffic deadline.
    """
    if (
        not isinstance(sustained_overlap, bool)
        or not isinstance(overlap_window_ms, int) or isinstance(overlap_window_ms, bool)
        or not 0 < overlap_window_ms <= (1 << 32) - 1
    ):
        return False
    try:
        valid_durations = all(
            isinstance(value, (int, float)) and not isinstance(value, bool)
            and math.isfinite(value) and value > 0
            for value in (duration_s, initial_duration_s)
        )
    except OverflowError:
        return False
    if not valid_durations:
        return False
    overlap_s = overlap_window_ms / 1000.0 if sustained_overlap else 0.0
    minimum = max(2 * CONSTANTS.EPOCH_LOAD_MIN_PHASE_S, overlap_s)
    return initial_duration_s + minimum + CONSTANTS.EPOCH_TAIL_S < duration_s


@dataclass(frozen=True)
class BackendConfig:
    """
    Physical validation-infrastructure configuration.

    Attributes
    ----------
    backend_type : BackendType
        Which physical validation profile to use.
    ports : Tuple[PortSpec, ...]
        Traffic-driver port table derived from the backend profile.
    """
    backend_type: BackendType = BackendType.DPDK_TAP
    ports: Tuple[PortSpec, ...] = (
        PortSpec("wan0", "neb_rx", "rx"),
        PortSpec("lan0", "neb_tx", "tx"),
    )

    @property
    def rx_ports(self) -> Tuple[PortSpec, ...]:
        """RX ports where the test injects packets into DP ingress."""
        return tuple(p for p in self.ports if p.traffic_role == "rx")

    @property
    def tx_ports(self) -> Tuple[PortSpec, ...]:
        """TX ports where the test captures packets from DP egress."""
        return tuple(p for p in self.ports if p.traffic_role == "tx")


@dataclass(frozen=True)
class TrafficEndpointConfig:
    """
    External traffic endpoint configuration.

    The local TAP driver ignores this block. The TRex driver uses it to connect
    to one external traffic-generator endpoint. Runtime provider ownership
    remains exact plan truth and is not represented here.

    Attributes
    ----------
    host : str
        SSH host or configured alias for the external traffic endpoint.
    ssh_port : int
        SSH TCP port, or 0 to use the SSH client default/configured port.
    python : str
        Python executable used on the traffic endpoint.
    work_dir : str
        Directory for temporary endpoint-side artifacts.
    trex_server : str
        TRex stateless server address from the traffic endpoint's perspective.
    trex_api_path : str
        Optional exact directory inserted into the remote interpreter's module
        search path before importing TRex APIs.
    trex_ports : Tuple[int, ...]
        Optional ordered override for traffic-generator port IDs.
    """
    host: str = ""
    ssh_port: int = 0
    python: str = "/usr/bin/python3"
    work_dir: str = "/tmp/kinetum_traffic"
    trex_server: str = "127.0.0.1"
    trex_api_path: str = ""
    trex_ports: Tuple[int, ...] = ()


def _exact_remote_path(value: str, allow_empty: bool) -> bool:
    """Return whether one endpoint path has the admitted POSIX representation."""
    if not isinstance(value, str):
        return False
    if not value:
        return allow_empty
    return all((
        value.startswith("/"),
        not value.startswith("//"),
        posixpath.normpath(value) == value,
        value.isprintable(),
        len(value.encode("utf-8")) <= 4096,
    ))


def traffic_endpoint_errors(
    endpoint: TrafficEndpointConfig,
    *,
    live: bool,
    expected_port_count: Optional[int] = None,
) -> List[str]:
    """
    Return every exact external-traffic endpoint admission error.

    Parameters
    ----------
    endpoint : TrafficEndpointConfig
        Candidate endpoint identity.
    live : bool
        Whether a remote TRex action will execute.
    expected_port_count : int, optional
        Exact deployment port population for a nonempty override.

    Returns
    -------
    List[str]
        Empty on exact admission; otherwise stable operator diagnostics.
    """
    if (not isinstance(endpoint.host, str) or not isinstance(endpoint.trex_server, str)
            or not isinstance(endpoint.trex_ports, tuple)):
        return ["traffic host, server or tester port set has the wrong type"]
    if not live:
        return [] if endpoint == TrafficEndpointConfig() else [
            "traffic-endpoint options require a live dpdk-pci run"
        ]

    errors = []
    if (
        not endpoint.host
        or endpoint.host.startswith("-")
        or not endpoint.host.isprintable()
        or any(character.isspace() for character in endpoint.host)
        or len(endpoint.host.encode("utf-8")) > 255
    ):
        errors.append("--traffic-host must be one bounded printable non-option atom")
    if (
        not isinstance(endpoint.ssh_port, int)
        or isinstance(endpoint.ssh_port, bool)
        or not 0 <= endpoint.ssh_port <= 65535
    ):
        errors.append("--traffic-ssh-port must be between 0 and 65535")
    for option, value, allow_empty in (
        ("--traffic-python", endpoint.python, False),
        ("--traffic-work-dir", endpoint.work_dir, False),
        ("--trex-api-path", endpoint.trex_api_path, True),
    ):
        if not _exact_remote_path(value, allow_empty):
            errors.append(f"{option} must be a bounded exact absolute path")
    if (
        not endpoint.trex_server
        or endpoint.trex_server.startswith("-")
        or not endpoint.trex_server.isprintable()
        or any(character.isspace() for character in endpoint.trex_server)
        or len(endpoint.trex_server.encode("utf-8")) > 255
    ):
        errors.append("--trex-server must be one bounded printable endpoint")
    if (
        any(
            not isinstance(port, int)
            or isinstance(port, bool)
            or not 0 <= port <= (1 << 32) - 1
            for port in endpoint.trex_ports
        ) or len(endpoint.trex_ports) != len(set(endpoint.trex_ports))
    ):
        errors.append("--trex-port identities must be unique uint32 values")
    if (
        endpoint.trex_ports
        and expected_port_count is not None
        and len(endpoint.trex_ports) != expected_port_count
    ):
        errors.append(
            "--trex-port overrides must match the selected deployment port count"
        )
    return errors


def workload_errors(deployment: DeploymentMode, backend: BackendType, topology: StreamTopologyProfile,
                    storage: StorageProfile, test: TestType, packet: PacketConfig, epoch: EpochConfig) -> list[str]:
    """Check shared scalar, placement, population and timing rules before resource acquisition."""
    if not (isinstance(deployment, DeploymentMode) and isinstance(backend, BackendType)
            and isinstance(topology, StreamTopologyProfile) and isinstance(storage, StorageProfile)
            and isinstance(test, TestType)):
        return ["undeclared deployment, backend, topology, storage or test type"]
    spec = DEPLOYMENT_SPECS[deployment]
    errors = spec.scenario_errors(test, backend)
    try:
        spec.backend_profile(backend).binding_for(topology, storage)
    except ValueError as error:
        errors.append(str(error))
    errors.extend(packet_shape_errors(deployment, topology, test, packet.packet_size, packet.num_flows,
                                      packet.all_sizes))
    if not isinstance(packet.count, int) or isinstance(packet.count, bool) or not 0 < packet.count < 1 << 32:
        errors.append("--count must be in the packet sequence domain")
    if (not isinstance(packet.duration_s, (int, float)) or isinstance(packet.duration_s, bool)
            or not 0 <= packet.duration_s < 1 << 32
            or not timed_packet_count_fits(packet.pps, packet.duration_s or 1)):
        errors.append("invalid packet rate or duration")
    if not timed_packet_count_fits(epoch.pps, epoch.duration_s):
        errors.append("invalid epoch traffic extent")
    valid_initial = all(isinstance(v, (int, float)) and not isinstance(v, bool)
                        for v in (epoch.initial_duration_s, epoch.duration_s))
    if (not valid_initial or not 0 < epoch.initial_duration_s < epoch.duration_s
            or not isinstance(epoch.overlap_window_ms, int) or isinstance(epoch.overlap_window_ms, bool)
            or not 0 < epoch.overlap_window_ms < 1 << 32):
        errors.append("invalid epoch initial interval or overlap")
    if test in (TestType.EPOCH, TestType.FULL) and not epoch_window_has_capacity(
            epoch.duration_s, epoch.initial_duration_s, epoch.overlap_window_ms, backend == BackendType.DPDK_PCI):
        errors.append("--epoch-duration must contain both load phases, initial interval, overlap and tail")
    if epoch.traffic not in ("ordinary", "occupied"):
        errors.append("unknown epoch traffic population")
    expected = (DeploymentMode.FAN_IN_EDGE_GATEWAY, BackendType.DPDK_PCI,
                StreamTopologyProfile.RX_RSS_6, TestType.EPOCH)
    if epoch.traffic == "occupied" and (
            (deployment, backend, topology, test) != expected or packet.num_flows != 64 or packet.all_sizes
            or (packet.src_ip, packet.dst_ip, packet.base_sport, packet.base_dport) !=
            (PacketConfig.src_ip, PacketConfig.dst_ip, PacketConfig.base_sport, PacketConfig.base_dport)):
        errors.append("occupied traffic requires the RSS6 PCI gateway epoch with 64 flows and fixed endpoints")
    if any(not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535
           for port in (packet.base_sport, packet.base_dport)):
        errors.append("invalid packet UDP port")
    elif isinstance(packet.num_flows, int) and packet.base_sport + packet.num_flows > 65536:
        errors.append("packet source range exceeds UDP port limits")
    for address in (packet.src_ip, packet.dst_ip):
        try:
            if str(ipaddress.IPv4Address(address)) != address:
                errors.append("packet addresses must be canonical dotted-decimal IPv4")
        except ipaddress.AddressValueError:
            errors.append("invalid packet IPv4 address")
    return errors


@dataclass(frozen=True)
class TestConfig:
    """
    Complete test configuration.

    Attributes
    ----------
    deployment : DeploymentMode
        Which pipeline to test.
    test_type : TestType
        What kind of test to run (standard, epoch, full).
    packet : PacketConfig
        Packet generation configuration.
    process : ProcessConfig
        Process configuration.
    epoch : EpochConfig
        Epoch test configuration.
    backend : BackendConfig
        Physical validation profile and traffic-driver metadata.
    traffic : TrafficEndpointConfig
        External traffic endpoint settings for remote traffic drivers.
    stream_topology : StreamTopologyProfile
        Binding topology profile selected before Gluon planning.
    storage_profile : StorageProfile
        Authored storage arrangement selected before Gluon planning.
    output_dir : Path
        Output directory for logs and captures.
    max_loss_pct : float
        Maximum traffic loss percentage; epoch also enforces its fixed 0.1% ceiling.
    verbose : bool
        Enable runtime DEBUG logging, endpoint details, and CLI error tracebacks.
    color : bool
        Permit ANSI color when stderr is a terminal.
    dry_run : bool
        Build and admit the complete deployment without starting packet tests.
    """
    process: ProcessConfig
    deployment: DeploymentMode = DeploymentMode.FAN_IN_EDGE_GATEWAY
    test_type: TestType = TestType.STANDARD
    packet: PacketConfig = field(default_factory=PacketConfig)
    epoch: EpochConfig = field(default_factory=EpochConfig)
    backend: BackendConfig = field(default_factory=BackendConfig)
    traffic: TrafficEndpointConfig = field(default_factory=TrafficEndpointConfig)
    stream_topology: StreamTopologyProfile = StreamTopologyProfile.DEFAULT
    storage_profile: StorageProfile = StorageProfile.SHARED
    output_dir: Path = field(default_factory=lambda: Path("/tmp/kinetum_validation"))
    max_loss_pct: float = CONSTANTS.MAX_ACCEPTABLE_LOSS_PCT
    verbose: bool = False
    color: bool = True
    dry_run: bool = False

    @property
    def spec(self) -> DeploymentSpec:
        """Deployment spec for this test configuration."""
        return DEPLOYMENT_SPECS[self.deployment]

    @property
    def backend_profile(self) -> BackendProfile:
        """Backend profile selected for this test configuration."""
        return self.spec.backend_profile(self.backend.backend_type)

    @property
    def binding(self) -> Binding:
        """Return one exact physical input and expected executable shape."""
        return self.backend_profile.binding_for(self.stream_topology, self.storage_profile)

    @property
    def bindings_file(self) -> str:
        """Bindings filename selected by backend, stream topology, and storage."""
        return self.binding.filename

    def workload_errors(self) -> List[str]:
        """Check the physical population before opening a run or mutating the tester."""
        if not isinstance(self.dry_run, bool) or not isinstance(self.verbose, bool):
            return ["dry-run and verbose options must be booleans"]
        if not isinstance(self.output_dir, Path) or not self.output_dir.is_absolute():
            return ["output directory must be absolute"]
        errors = workload_errors(self.deployment, self.backend.backend_type, self.stream_topology,
                                 self.storage_profile, self.test_type, self.packet, self.epoch)
        if errors:
            return errors
        if not isinstance(self.max_loss_pct, (int, float)) or isinstance(self.max_loss_pct, bool) or not (
                0 <= self.max_loss_pct <= 100):
            errors.append("--max-loss must be between 0 and 100")
        try:
            control_socket_directories(self.process.cp_endpoint, self.process.dp_endpoint)
            profile = self.backend_profile
            errors.extend(traffic_endpoint_errors(
                self.traffic, live=self.backend.backend_type == BackendType.DPDK_PCI and not self.dry_run,
                expected_port_count=len(profile.ports),
            ))
        except ValueError as error:
            errors.append(str(error))
        return errors

    def input_path(self, name: str) -> Path:
        """Resolve a selected source through its registered fixture owner."""
        return self.process.input_path(self.spec.input_location(self.backend_profile, name), name)

    @property
    def required_example_files(self) -> Tuple[str, ...]:
        """Complete example inputs admitted before run-root ownership."""
        return required_scenario_example_files(
            self.spec,
            self.backend_profile,
            self.stream_topology,
            self.storage_profile,
            self.test_type,
        )
