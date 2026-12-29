"""Declare deployment bindings and the scenarios each supports."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Optional, Tuple

from .limits import CONSTANTS


class DeploymentMode(Enum):
    """
    Deployment pipeline to test.

    PASSTHROUGH: Simple RX -> TX forwarding (no processing stages)
                 - Baseline validation, TAP PMD testing
                 - Uses the mandatory explicit module-free bootstrap snapshot
                 - Does not admit module-configuration transition scenarios

    PARSER_QOS: PCI forwarding through the IPv4 parser and QoS module on each ingress lane.

    FAN_IN_EDGE_GATEWAY: Multi-ingress pipeline with a fan-in join
                         - Ingress workers run RX, parsing and ACL
                         - The connection owner processes NAT, QoS and TX
                         - The resolved binding fixes placement and steering
    """
    PASSTHROUGH = "passthrough"
    PARSER_QOS = "parser_qos"
    FAN_IN_EDGE_GATEWAY = "fan_in_edge_gateway"


class TestType(Enum):
    """
    Type of test to run.

    STANDARD: Basic packet forwarding test
              - Send N packets, verify receipt
              - Measure loss and throughput, plus profile-owned latency when available

    MINIMUM_FRAME: Two-port PCI forwarding of 64 untagged IPv4/UDP flows, 60 bytes before FCS.

    EPOCH: boundary-ordering validation for config transitions
           - Continuous traffic while config changes
           - Verify exact packet evidence within the declared validation loss bound
           - Only meaningful for deployments with modules to reconfigure

    COMMIT_CONFIRMED: Commit-confirmed pattern validation
                      - Apply baseline during setup
                      - Apply config with --confirm-timeout
                      - Verify traffic works
                      - Confirm within timeout
                      - Verify auto-rollback if not confirmed

    ROLLBACK: Selective rollback validation
              - Apply multiple configs
              - Rollback specific modules only
              - Verify partial rollback preserves other modules

    GUARDRAILS: Guardrails auto-rollback validation
                - Configure guardrails thresholds
                - Generate traffic that triggers thresholds
                - Verify auto-rollback occurs

    FULL: Run the gateway forwarding, NAT and configuration-transition suite.
    """
    STANDARD = "standard"
    MINIMUM_FRAME = "minimum_frame"
    EPOCH = "epoch"
    COMMIT_CONFIRMED = "commit_confirmed"
    ROLLBACK = "rollback"
    GUARDRAILS = "guardrails"
    FULL = "full"

    @property
    def default_num_flows(self) -> int:
        """Return the flow count selected by this workload when the CLI omits an override."""
        return CONSTANTS.MINIMUM_FRAME_FLOWS if self == TestType.MINIMUM_FRAME else 1


class BackendType(Enum):
    """
    Physical validation-infrastructure profile.

    This selector chooses the test harness's traffic endpoint and host setup.
    It is not propagated into Gluon or the dataplane and does not select a
    runtime provider.

    DPDK_TAP: Linux TAP interfaces attached through DPDK TAP PMD
              - Virtual NICs created by DPDK and configured locally
              - Native TAP traffic driver injects/captures packets

    DPDK_PCI: Real NICs bound by the exact deployment plan
              - Physical PCI ports owned by kinetum_dp
              - External traffic driver required for non-dry-run tests
    """
    DPDK_TAP = "dpdk_tap"
    DPDK_PCI = "dpdk_pci"


class StreamTopologyProfile(Enum):
    """
    Binding topology profile selected before Gluon planning.

    The profile selects authored queue and steering facts for the chosen deployment.
    """
    DEFAULT = "default"
    RX_RSS_2 = "rx_rss_2"
    RX_RSS_6 = "rx_rss_6"


class StorageProfile(Enum):
    """Select authored shared storage or a separate domain for each RX queue."""

    SHARED = "shared"
    PER_RX_QUEUE = "per_rx_queue"


class TrafficDriverType(Enum):
    """
    Packet generation/capture owner for the selected backend.

    NATIVE_TAP is local AF_PACKET traffic against Linux TAP interfaces.
    TREX drives a remote TRex stateless API endpoint for physical-NIC traffic.
    """
    NATIVE_TAP = "native_tap"
    TREX = "trex"


def packet_shape_errors(deployment: DeploymentMode, topology: StreamTopologyProfile, test_type: TestType,
                        packet_size: int, num_flows: int, all_sizes: bool) -> List[str]:
    """Admit the packet population used by the selected deployment, topology and workload."""
    if (any(not isinstance(v, int) or isinstance(v, bool) for v in (packet_size, num_flows))
            or not isinstance(all_sizes, bool)
            or not 64 <= packet_size <= 9000 or not 1 <= num_flows <= 65536 - 10000):
        return ["invalid packet size, UDP population or size selection"]
    if test_type == TestType.MINIMUM_FRAME and (
            packet_size != 64 or num_flows != CONSTANTS.MINIMUM_FRAME_FLOWS or all_sizes is not False):
        return ["minimum-frame requires --packet-size 64 and --num-flows 64 without --all-sizes"]
    if topology != StreamTopologyProfile.DEFAULT:
        if deployment == DeploymentMode.PARSER_QOS and test_type == TestType.EPOCH and num_flows != 64:
            return ["parser-qos RSS epoch requires --num-flows 64 (32 measured flows per queue)"]
        if num_flows < CONSTANTS.RSS_MIN_NUM_FLOWS:
            return [f"RSS requires --num-flows >= {CONSTANTS.RSS_MIN_NUM_FLOWS}"]
    return []


class TransitionType(str, Enum):
    """
    Epoch transition kind for telemetry classification.

    Each value tags a transition_metrics.jsonl record so distributions
    can be sliced by transition category (epoch vs rollback vs commit).
    Inherits from str so .value is directly usable as a JSON string.
    """
    EPOCH = "epoch"
    COMMIT_CONFIRMED = "commit_confirmed"
    COMMIT_CONFIRMED_TIMEOUT_ROLLBACK = "commit_confirmed_timeout_rollback"
    ROLLBACK_APPLY_V1 = "rollback_apply_v1"
    ROLLBACK_APPLY_V2 = "rollback_apply_v2"
    ROLLBACK_SELECTIVE = "rollback_selective"
    ROLLBACK_FULL = "rollback_full"
    GUARDRAILS_ROLLBACK = "guardrails_rollback"


@dataclass(frozen=True)
class PortSpec:
    """
    One traffic-driver port mapping for validation.

    Runtime port truth lives in the Gluon plan generated from bindings. This
    structure only names the traffic-driver role and peer-side interface used
    for injection or capture. For physical-NIC traffic generators,
    runtime_direction and runtime_mac are copied from the generated plan before
    traffic starts.
    """
    logical_name: str
    tap_iface: str
    traffic_role: str
    peer_iface: str = ""
    peer_ip: str = ""
    traffic_port_id: int = -1
    runtime_direction: str = ""
    runtime_mac: str = ""

    @property
    def traffic_iface(self) -> str:
        """Return the local traffic interface name for TAP-style send/capture."""
        return self.tap_iface or self.peer_iface


@dataclass(frozen=True)
class Binding:
    """Declare a single packer input and its expected placement."""

    filename: str
    regions: int
    queues: int = 1


@dataclass(frozen=True)
class BackendProfile:
    """
    Physical validation-infrastructure deployment profile.

    A deployment describes the logical pipeline. This profile selects the
    exact deployment bindings, hardware inventory, and traffic endpoint for a
    concrete validation environment. It also names the exact timestamp,
    rate-control, and optional measured-latency authorities used in artifacts.
    It is not a runtime-provider selector.
    """
    backend_type: BackendType
    bindings: Dict[Tuple[StreamTopologyProfile, StorageProfile], Binding]
    hw_file: str
    ports: Tuple[PortSpec, ...]
    traffic_driver: TrafficDriverType
    timestamp_source: str
    rate_control_source: str
    latency_source: Optional[str]
    input_locations: Dict[str, Tuple[str, str]] = field(default_factory=dict)

    def binding_for(
        self,
        stream_topology: StreamTopologyProfile,
        storage_profile: StorageProfile,
    ) -> Binding:
        """Return the authored bindings for one exact topology/storage pair."""
        try:
            return self.bindings[stream_topology, storage_profile]
        except KeyError as exc:
            raise ValueError(
                f"{self.backend_type.value} has no bindings for stream topology "
                f"{stream_topology.value} with storage profile {storage_profile.value}"
            ) from exc


_GUARDRAILS_TESTS = frozenset({TestType.GUARDRAILS, TestType.FULL})


@dataclass(frozen=True)
class DeploymentSpec:
    """
    Data-driven deployment descriptor.

    Each DeploymentMode maps to exactly one DeploymentSpec via the
    DEPLOYMENT_SPECS registry. The spec carries every deployment-owned input
    needed by scenario choreography; callers never infer a fixture name from
    another snapshot.

    Attributes
    ----------
    example_dir : str
        Deployment subdirectory under its registered source root.
    pipeline_file : str
        Axiom pipeline filename.
    config_snapshot : str
        Mandatory permissive bootstrap snapshot filename.
    config_snapshot_v2 : Optional[str]
        Distinct target for tests that apply a new module configuration.
    guardrails_degradation_snapshot : Optional[str]
        Dedicated degradation snapshot, or ``None`` when guardrails testing is unsupported.
    needs_modules : bool
        Whether bundle construction requires installed module images.
    backend_profiles : Dict[BackendType, BackendProfile]
        Exact physical validation profiles admitted for this deployment.
    source_root : str
        Default root for deployment files; the backend profile names any exceptions.
    supported_tests : frozenset
        Scenarios the deployment can exercise.
    """
    example_dir: str                    # subdirectory under the registered source root
    pipeline_file: str                  # .axiom.pbtxt filename
    config_snapshot: str                # mandatory bootstrap snapshot filename
    config_snapshot_v2: Optional[str]
    guardrails_degradation_snapshot: Optional[str]
    needs_modules: bool                 # bundle requires installed module images
    backend_profiles: Dict[BackendType, BackendProfile]
    source_root: str = "examples"
    supported_tests: frozenset[TestType] = frozenset(TestType) - {TestType.MINIMUM_FRAME}

    def input_location(self, profile: BackendProfile, name: str) -> Tuple[str, str]:
        """Return the registered kit root and directory for this deployment input."""
        return profile.input_locations.get(name, (self.source_root, self.example_dir))

    def backend_profile(self, backend_type: BackendType) -> BackendProfile:
        """Return the backend profile or fail closed for unsupported mappings."""
        try:
            return self.backend_profiles[backend_type]
        except KeyError as exc:
            raise ValueError(
                f"{self.example_dir} does not support backend {backend_type.value}"
            ) from exc

    def requires_transition_snapshot(self, test_type: TestType) -> bool:
        """Include the target for module updates, including the minimum-frame marking check."""
        return self.needs_modules and test_type in {
            TestType.MINIMUM_FRAME, TestType.EPOCH, TestType.COMMIT_CONFIRMED, TestType.ROLLBACK, TestType.FULL,
        }

    def scenario_errors(self, test_type: TestType, backend: BackendType) -> List[str]:
        """Return missing deployment facts for one requested scenario."""
        errors = []
        if test_type not in self.supported_tests:
            errors.append(f"the deployment does not support {test_type.value}")
        if test_type == TestType.MINIMUM_FRAME and backend != BackendType.DPDK_PCI:
            errors.append("minimum-frame requires the two-port PCI forwarding deployment")
        name = test_type.value.replace("_", "-")
        if not self.needs_modules and test_type not in {TestType.STANDARD, TestType.MINIMUM_FRAME}:
            errors.append(f"Test type '{name}' requires a module-based deployment")
        if self.requires_transition_snapshot(test_type):
            if not self.config_snapshot_v2:
                errors.append(f"Test type '{name}' requires an explicit transition snapshot")
            elif self.config_snapshot_v2 == self.config_snapshot:
                errors.append(f"Test type '{name}' requires a transition snapshot distinct from bootstrap")
        if self.needs_modules and test_type in _GUARDRAILS_TESTS:
            if not self.guardrails_degradation_snapshot:
                errors.append(f"Test type '{name}' requires an explicit guardrails degradation snapshot")
            elif self.guardrails_degradation_snapshot in {self.config_snapshot, self.config_snapshot_v2}:
                errors.append(f"Test type '{name}' requires a dedicated guardrails degradation snapshot")
        return errors


def required_scenario_example_files(
    spec: DeploymentSpec,
    backend_profile: BackendProfile,
    stream_topology: StreamTopologyProfile,
    storage_profile: StorageProfile,
    test_type: TestType,
) -> Tuple[str, ...]:
    """Return the complete ordered example-file set needed by one run."""
    names = [
        spec.pipeline_file,
        backend_profile.hw_file,
        backend_profile.binding_for(stream_topology, storage_profile).filename,
        spec.config_snapshot,
    ]
    if spec.requires_transition_snapshot(test_type) and spec.config_snapshot_v2 is not None:
        names.append(spec.config_snapshot_v2)
    if test_type in _GUARDRAILS_TESTS and spec.guardrails_degradation_snapshot is not None:
        names.append(spec.guardrails_degradation_snapshot)
    return tuple(dict.fromkeys(names))


# Deployment Spec Registry - single source of truth for all deployment modes

_D430_HARDWARE = "hardware_inventory_cloudlab_d430.pbtxt"


def _forwarding_pci(binding: str, rss_binding: Optional[str] = None) -> BackendProfile:
    """Bind one d430 ingress/return pair using the gateway's hardware inventory."""
    bindings = {(StreamTopologyProfile.DEFAULT, StorageProfile.SHARED): Binding(binding, 1)}
    if rss_binding is not None:
        bindings[StreamTopologyProfile.RX_RSS_2, StorageProfile.SHARED] = Binding(rss_binding, 1, 2)
    return BackendProfile(
        backend_type=BackendType.DPDK_PCI,
        bindings=bindings,
        hw_file=_D430_HARDWARE,
        ports=(PortSpec("wan0", "", "rx", peer_iface="enp6s0f0np0", peer_ip="10.10.1.1", traffic_port_id=0),
               PortSpec("lan0", "", "tx", peer_iface="enp6s0f1np1", peer_ip="10.10.3.2", traffic_port_id=1)),
        traffic_driver=TrafficDriverType.TREX,
        timestamp_source="trex_port_stats",
        rate_control_source="trex_stl_rate_control",
        latency_source=None,
        input_locations={_D430_HARDWARE: ("examples", "fan_in_edge_gateway")},
    )


DEPLOYMENT_SPECS: Dict[DeploymentMode, DeploymentSpec] = {
    DeploymentMode.PASSTHROUGH: DeploymentSpec(
        example_dir="passthrough",
        supported_tests=frozenset({TestType.STANDARD, TestType.MINIMUM_FRAME}),
        pipeline_file="passthrough.axiom.pbtxt",
        config_snapshot="config_snapshot.pbtxt",
        config_snapshot_v2=None,
        guardrails_degradation_snapshot=None,
        needs_modules=False,
        backend_profiles={
            BackendType.DPDK_PCI: _forwarding_pci("passthrough_pci_bindings.pbtxt"),
            BackendType.DPDK_TAP: BackendProfile(
                backend_type=BackendType.DPDK_TAP,
                bindings={
                    (StreamTopologyProfile.DEFAULT, StorageProfile.SHARED):
                        Binding("passthrough_tap_bindings.pbtxt", 1),
                },
                hw_file="hardware_inventory_tap.pbtxt",
                ports=(
                    PortSpec("wan0", "neb_rx", "rx", traffic_port_id=0),
                    PortSpec("lan0", "neb_tx", "tx", traffic_port_id=1),
                ),
                traffic_driver=TrafficDriverType.NATIVE_TAP,
                timestamp_source="kernel_af_packet",
                rate_control_source="userspace_native_sender",
                latency_source="kernel_af_packet_pcap",
            ),
        },
    ),
    DeploymentMode.PARSER_QOS: DeploymentSpec(
        example_dir="parser_qos", source_root="fixtures",
        supported_tests=frozenset({TestType.MINIMUM_FRAME, TestType.EPOCH}),
        pipeline_file="parser_qos.axiom.pbtxt", config_snapshot="config_snapshot.pbtxt",
        config_snapshot_v2="config_snapshot_v2.pbtxt", guardrails_degradation_snapshot=None,
        needs_modules=True,
        backend_profiles={BackendType.DPDK_PCI: _forwarding_pci(
            "parser_qos_pci_bindings.pbtxt", "parser_qos_pci_rx_rss_2_bindings.pbtxt",
        )},
    ),
    DeploymentMode.FAN_IN_EDGE_GATEWAY: DeploymentSpec(
        example_dir="fan_in_edge_gateway",
        pipeline_file="fan_in_edge_gateway.axiom.pbtxt",
        config_snapshot="config_snapshot.pbtxt",
        config_snapshot_v2="config_snapshot_v2.pbtxt",
        guardrails_degradation_snapshot="config_snapshot_guardrails_degradation.pbtxt",
        needs_modules=True,
        backend_profiles={
            BackendType.DPDK_TAP: BackendProfile(
                backend_type=BackendType.DPDK_TAP,
                bindings={
                    (StreamTopologyProfile.DEFAULT, StorageProfile.SHARED):
                        Binding("fan_in_edge_gateway_tap_bindings.pbtxt", 3),
                },
                hw_file="hardware_inventory_tap.pbtxt",
                ports=(
                    PortSpec("wan0", "neb_rx0", "rx", traffic_port_id=0),
                    PortSpec("wan1", "neb_rx1", "rx", traffic_port_id=1),
                    PortSpec("lan0", "neb_tx", "tx", traffic_port_id=2),
                ),
                traffic_driver=TrafficDriverType.NATIVE_TAP,
                timestamp_source="kernel_af_packet",
                rate_control_source="userspace_native_sender",
                latency_source="kernel_af_packet_pcap",
            ),
            BackendType.DPDK_PCI: BackendProfile(
                backend_type=BackendType.DPDK_PCI,
                bindings={
                    (StreamTopologyProfile.DEFAULT, StorageProfile.SHARED):
                        Binding("fan_in_edge_gateway_cloudlab_d430_bindings.pbtxt", 3),
                    (StreamTopologyProfile.RX_RSS_6, StorageProfile.SHARED):
                        Binding("fan_in_edge_gateway_cloudlab_d430_rx_rss_6_bindings.pbtxt", 1, 6),
                    (StreamTopologyProfile.DEFAULT, StorageProfile.PER_RX_QUEUE):
                        Binding("fan_in_edge_gateway_cloudlab_d430_per_rx_queue_bindings.pbtxt", 3),
                    (StreamTopologyProfile.RX_RSS_6, StorageProfile.PER_RX_QUEUE):
                        Binding("fan_in_edge_gateway_cloudlab_d430_rx_rss_6_per_rx_queue_bindings.pbtxt", 1, 6),
                },
                hw_file="hardware_inventory_cloudlab_d430.pbtxt",
                ports=(
                    PortSpec(
                        logical_name="wan0",
                        tap_iface="",
                        traffic_role="rx",
                        peer_iface="enp6s0f0np0",
                        peer_ip="10.10.1.1",
                        traffic_port_id=0,
                    ),
                    PortSpec(
                        logical_name="wan1",
                        tap_iface="",
                        traffic_role="rx",
                        peer_iface="enp6s0f2np2",
                        peer_ip="10.10.2.1",
                        traffic_port_id=2,
                    ),
                    PortSpec(
                        logical_name="lan0",
                        tap_iface="",
                        traffic_role="tx",
                        peer_iface="enp6s0f1np1",
                        peer_ip="10.10.3.2",
                        traffic_port_id=1,
                    ),
                ),
                traffic_driver=TrafficDriverType.TREX,
                timestamp_source="trex_port_stats",
                rate_control_source="trex_stl_rate_control",
                latency_source=None,
            ),
        },
    ),
}
