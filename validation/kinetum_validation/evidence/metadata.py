"""Verify deployment, instrument and runtime identity in retained run metadata."""

from __future__ import annotations

import ipaddress
import posixpath
from typing import Any, Dict
from pathlib import Path

from ..config.profiles import (
    BackendProfile,
    BackendType,
    DEPLOYMENT_SPECS,
    DeploymentMode,
    StreamTopologyProfile,
    StorageProfile,
    TrafficDriverType,
)
from ..config.run import TrafficEndpointConfig
from ..version_contract import canonical_product_version
from ..json_fields import (
    require_string,
    MAX_TREX_CAPABILITY_TEXT_BYTES,
    JsonContractError,
    require_object,
    require_exact_keys,
    require_array,
    require_int,
    _UINT32_MAX,
    MAX_TREX_RX_CAPABILITIES,
    require_key_contract,
    _UINT64_MAX,
    require_optional_string,
    require_bool,
    require_absolute_path,
    parse_exact_json_object,
    MAX_JSON_DOCUMENT_CHARACTERS,
)
from ..process.installation import is_symlink_free_regular_file


_BACKENDS = frozenset(backend.value for backend in BackendType)
_TRAFFIC_DRIVERS = frozenset(driver.value for driver in TrafficDriverType)
EXPECTED_BUILD_FEATURES = frozenset(
    {"axiom_mlir_frontend", "axiom_mlir_dialect"}
)
EXPECTED_PLATFORM_CAPABILITIES = frozenset(
    {
        "coherent_runtime_telemetry",
        "commit_confirmed",
        "durable_guardrails",
        "exact_bootstrap",
        "ordered_epoch_transitions",
        "owner_worker_module_health",
        "selective_rollback",
        "synchronous_active_stages",
        "tracked_async_epoch_work",
    }
)


def _require_trex_text(value: object, context: str) -> str:
    """Return one bounded printable ASCII instrument observation without rewriting it."""
    text = require_string(value, context)
    if (
        not text.isascii()
        or not text.isprintable()
        or len(text) > MAX_TREX_CAPABILITY_TEXT_BYTES
    ):
        raise JsonContractError(f"{context} is malformed")
    return text


def require_trex_identity(value: object, context: str) -> Dict[str, Any]:
    """Return exact observed server identity and sorted per-port counter capabilities."""
    identity = require_object(value, context)
    require_exact_keys(identity, {"version", "mode", "ports"}, context)
    version = _require_trex_text(identity["version"], f"{context} version")
    mode = require_string(identity["mode"], f"{context} mode")
    if mode != "STL":
        raise JsonContractError(f"{context} mode is not STL")
    ports = []
    for value_row in require_array(identity["ports"], f"{context} ports"):
        row = require_object(value_row, f"{context} port")
        require_exact_keys(row, {"port_id", "driver", "rx_caps", "rx_counters", "rx_filter_mode"}, f"{context} port")
        port_id = require_int(row["port_id"], f"{context} port ID", minimum=0, maximum=_UINT32_MAX)
        capabilities = [
            _require_trex_text(capability, f"{context} RX capability")
            for capability in require_array(row["rx_caps"], f"{context} RX capabilities")
        ]
        if len(capabilities) > MAX_TREX_RX_CAPABILITIES or capabilities != sorted(set(capabilities)):
            raise JsonContractError(f"{context} RX capabilities are not an exact sorted set")
        ports.append({
            "port_id": port_id,
            "driver": _require_trex_text(row["driver"], f"{context} driver"),
            "rx_caps": capabilities,
            "rx_counters": require_int(row["rx_counters"], f"{context} RX counters", minimum=0, maximum=_UINT32_MAX),
            "rx_filter_mode": _require_trex_text(row["rx_filter_mode"], f"{context} RX filter mode"),
        })
    identities = [row["port_id"] for row in ports]
    if not ports or identities != sorted(set(identities)):
        raise JsonContractError(f"{context} port identities are not a nonempty sorted set")
    return {"version": version, "mode": mode, "ports": ports}


def require_validation_profile(deployment: str, backend: str) -> Any:
    """Resolve one profile through the sole deployment registry."""
    try:
        return DEPLOYMENT_SPECS[DeploymentMode(deployment)].backend_profile(
            BackendType(backend)
        )
    except (KeyError, ValueError) as exc:
        raise JsonContractError("artifact has no exact validation profile") from exc


def _run_metadata_profile(
    backend: str,
    traffic_driver: str,
    binding_file: str,
    hardware_inventory: str,
) -> BackendProfile:
    """Resolve one metadata profile from exact registry-owned identities."""
    try:
        backend_type = BackendType(backend)
    except ValueError as exc:
        raise JsonContractError("run metadata backend is undeclared") from exc
    candidates = [
        profile
        for spec in DEPLOYMENT_SPECS.values()
        for profile in spec.backend_profiles.values()
        if profile.backend_type == backend_type
        and profile.traffic_driver.value == traffic_driver
        and profile.hw_file == hardware_inventory
        and any(binding_file == row.filename for row in profile.bindings.values())
    ]
    if len(candidates) != 1:
        raise JsonContractError("run metadata has no exact evidence profile")
    return candidates[0]


def _require_disjoint_release_roots(runtime_root: str, validation_root: str) -> None:
    """Keep a private kit and a public runtime outside each other's trees."""
    if posixpath.commonpath((runtime_root, validation_root)) in {
        runtime_root, validation_root
    }:
        raise JsonContractError("runtime and private validation-kit roots overlap")


def _require_ascii_atom(
    value: object,
    context: str,
    *,
    allow_empty: bool = False,
    maximum_bytes: int = 255,
) -> str:
    """Return one bounded printable ASCII token without whitespace."""
    text = require_string(value, context, allow_empty=allow_empty)
    if text and (
        not text.isascii()
        or len(text) > maximum_bytes
        or any(ord(character) < 0x21 or ord(character) > 0x7E for character in text)
    ):
        raise JsonContractError(f"{context} must be one bounded ASCII atom")
    return text


def _require_canonical_ipv4(
    value: object, context: str, *, allow_empty: bool = False
) -> str:
    """Return one canonical dotted-decimal IPv4 address."""
    text = require_string(value, context, allow_empty=allow_empty)
    if not text:
        return text
    try:
        parsed = ipaddress.IPv4Address(text)
    except ipaddress.AddressValueError as exc:
        raise JsonContractError(f"{context} is not IPv4") from exc
    if str(parsed) != text:
        raise JsonContractError(f"{context} is not canonical IPv4")
    return text


def _require_canonical_mac(
    value: object, context: str, *, allow_empty: bool = False
) -> str:
    """Return one canonical lowercase colon-delimited MAC address."""
    text = require_string(value, context, allow_empty=allow_empty)
    if not text:
        return text
    parts = text.split(":")
    if len(parts) != 6 or any(
        len(part) != 2
        or not part.isascii()
        or any(character not in "0123456789abcdef" for character in part)
        for part in parts
    ):
        raise JsonContractError(f"{context} is not a canonical MAC address")
    return text


def packet_binding_rows(value: object, worker_count: int) -> list[dict]:
    """Validate ordered, presence-qualified bindings from the wire or a retained run manifest."""
    bindings = require_object(value, "worker packet bindings")
    require_exact_keys(bindings, {"rows"}, "worker packet bindings")
    rows = require_array(bindings["rows"], "worker packet bindings")
    if not rows or len(rows) != worker_count:
        raise JsonContractError("packet binding count differs from runtime worker count")
    receivers = set()
    for index, item in enumerate(rows):
        row = require_object(item, "worker packet binding")
        require_exact_keys(row, {"worker_index", "inputs"}, "worker packet binding")
        if require_int(row["worker_index"], "binding index", minimum=0, maximum=_UINT32_MAX) != index:
            raise JsonContractError("packet bindings are out of worker order")
        previous = ""
        for entry in require_array(row["inputs"], "worker packet inputs"):
            source = require_object(entry, "packet input")
            require_key_contract(source, {"rx_stream_id", "representation"}, {"local_egress"}, "packet input")
            rx = require_string(source["rx_stream_id"], "RX binding")
            if rx <= previous or rx in receivers:
                raise JsonContractError("packet RX bindings are duplicated or out of order")
            previous = rx
            receivers.add(rx)
            mode = require_string(source["representation"], "packet representation")
            if mode == "WORKER_PACKET_REPRESENTATION_FULL_RECORD" and "local_egress" not in source:
                continue
            if mode not in {"WORKER_PACKET_REPRESENTATION_DIRECT_NATIVE",
                            "WORKER_PACKET_REPRESENTATION_MAPPED_NATIVE_VIEW"} or "local_egress" not in source:
                raise JsonContractError("packet input has an invalid representation or egress")
            egress = require_object(source["local_egress"], "packet egress")
            require_exact_keys(egress, {"tx_stream_id", "storage_domain_id"}, "packet egress")
            require_string(egress["storage_domain_id"], "binding domain")
            if rx == require_string(egress["tx_stream_id"], "TX binding"):
                raise JsonContractError("packet egress repeats its receiver")
    return rows


def _validate_population(value: dict, profile: BackendProfile) -> None:
    """Join the selected traffic, queue topology and storage to the physical binding."""
    try:
        expected_binding = profile.binding_for(
            StreamTopologyProfile(value["stream_topology"]),
            StorageProfile(value["storage_profile"]),
        )
    except ValueError as exc:
        raise JsonContractError("run metadata has no exact storage/topology profile") from exc
    population = require_string(value["epoch_traffic"], "epoch traffic")
    if population not in ("ordinary", "occupied") or (
            population == "occupied" and value["stream_topology"] != "rx_rss_6"):
        raise JsonContractError("epoch population differs from the selected deployment")
    if value["binding_file"] != expected_binding.filename:
        raise JsonContractError("run metadata binding differs from its storage/topology profile")


def validate_run_metadata(value: Dict[str, Any]) -> None:
    """Validate one complete physical-run identity record before publication."""
    require_key_contract(
        value,
        {
            "backend", "traffic_driver", "stream_topology", "storage_profile", "timestamp_source", "epoch_traffic",
            "rate_control_source", "latency_source", "binding_file", "hardware_inventory",
            "runtime_release", "runtime_root", "validation_root", "bundle_root",
            "plan_file", "dry_run", "ports", "traffic_endpoint",
        },
        {"worker_topology"},
        "run metadata",
    )
    if "worker_topology" in value:
        topology = require_object(value["worker_topology"], "run worker topology")
        require_exact_keys(topology, {"runtime_generation", "worker_count", "bindings"}, "run worker topology")
        require_int(topology["runtime_generation"], "binding generation", minimum=1, maximum=_UINT64_MAX)
        count = require_int(topology["worker_count"], "worker count", minimum=1, maximum=_UINT32_MAX)
        packet_binding_rows(topology["bindings"], count)
        if value["dry_run"]:
            raise JsonContractError("dry run reports a live worker binding")
    backend = require_string(value["backend"], "run metadata backend")
    traffic_driver = require_string(
        value["traffic_driver"], "run metadata traffic driver"
    )
    if (
        backend not in _BACKENDS
        or traffic_driver not in _TRAFFIC_DRIVERS
        or (backend == "dpdk_tap") != (traffic_driver == "native_tap")
        or require_string(
            value["stream_topology"], "run metadata stream topology"
        )
        not in {p.value for p in StreamTopologyProfile}
        or require_string(value["storage_profile"], "run metadata storage profile")
        not in {profile.value for profile in StorageProfile}
    ):
        raise JsonContractError("run metadata scenario identity is undeclared")
    for name in (
        "timestamp_source", "rate_control_source", "binding_file",
        "hardware_inventory",
    ):
        require_string(value[name], f"run metadata {name}")
    latency_source = require_optional_string(
        value["latency_source"], "run metadata latency source"
    )
    profile = _run_metadata_profile(
        backend,
        traffic_driver,
        value["binding_file"],
        value["hardware_inventory"],
    )
    _validate_population(value, profile)
    expected_sources = (
        profile.timestamp_source,
        profile.rate_control_source,
        profile.latency_source,
    )
    if (
        value["timestamp_source"], value["rate_control_source"], latency_source
    ) != expected_sources:
        raise JsonContractError("run metadata evidence sources are foreign")
    require_bool(value["dry_run"], "run metadata dry-run state")
    runtime_root = require_absolute_path(
        value["runtime_root"], "run metadata runtime root"
    )
    validation_root = require_absolute_path(
        value["validation_root"], "run metadata validation root"
    )
    bundle_root = require_absolute_path(
        value["bundle_root"], "run metadata bundle root"
    )
    plan_file = require_absolute_path(
        value["plan_file"], "run metadata plan file"
    )
    _require_disjoint_release_roots(runtime_root, validation_root)
    if plan_file != f"{bundle_root}/configs/plan.pbtxt":
        raise JsonContractError("run metadata path identities disagree")
    validate_runtime_release_record(value["runtime_release"])
    release = require_object(value["runtime_release"], "runtime release metadata")
    if release["source"] != f"{runtime_root}/bin/kinetum-info":
        raise JsonContractError("run metadata release source is foreign")

    ports = require_array(value["ports"], "run metadata ports")
    if len(ports) != len(profile.ports):
        raise JsonContractError("run metadata port membership is inexact")
    port_keys = {
        "logical_name", "traffic_role", "runtime_direction", "tap_iface",
        "peer_iface", "peer_ip", "traffic_port_id", "runtime_mac",
    }
    logical_names = set()
    traffic_port_ids = set()
    profile_fields = (
        "logical_name", "traffic_role", "tap_iface", "peer_iface", "peer_ip",
    )
    # A run retains its configured generator IDs and any explicit overrides.
    # Current authoring defaults cannot reinterpret that recorded mapping.
    if traffic_driver != "trex":
        profile_fields += ("traffic_port_id",)
    for index, (item, expected_port) in enumerate(zip(ports, profile.ports)):
        row = require_object(item, f"run metadata port {index}")
        require_exact_keys(row, port_keys, f"run metadata port {index}")
        if any(
            row[field] != getattr(expected_port, field)
            for field in profile_fields
        ):
            raise JsonContractError("run metadata port identity is foreign")
        logical_name = _require_ascii_atom(
            row["logical_name"], f"run metadata port {index} identity"
        )
        traffic_role = require_string(
            row["traffic_role"], f"run metadata port {index} traffic role"
        )
        runtime_direction = require_string(
            row["runtime_direction"], f"run metadata port {index} direction"
        )
        if (
            logical_name in logical_names
            or traffic_role not in {"rx", "tx"}
            or runtime_direction not in {"rx", "tx", "bidirectional"}
            or runtime_direction not in {"bidirectional", traffic_role}
        ):
            raise JsonContractError("run metadata port identity is contradictory")
        logical_names.add(logical_name)
        tap_iface = _require_ascii_atom(
            row["tap_iface"], f"run metadata port {index} tap interface",
            allow_empty=True, maximum_bytes=15,
        )
        peer_iface = _require_ascii_atom(
            row["peer_iface"], f"run metadata port {index} peer interface",
            allow_empty=True, maximum_bytes=15,
        )
        _require_canonical_ipv4(
            row["peer_ip"], f"run metadata port {index} peer IP",
            allow_empty=True,
        )
        runtime_mac = _require_canonical_mac(
            row["runtime_mac"], f"run metadata port {index} runtime MAC",
            allow_empty=True,
        )
        traffic_port_id = require_int(
            row["traffic_port_id"], f"run metadata port {index} traffic ID",
            minimum=-1, maximum=_UINT32_MAX,
        )
        if traffic_driver == "trex":
            if (
                traffic_port_id < 0
                or traffic_port_id in traffic_port_ids
                or not peer_iface
                or (traffic_role == "rx" and not runtime_mac)
            ):
                raise JsonContractError("run metadata TRex port identity is inexact")
            traffic_port_ids.add(traffic_port_id)
        elif not tap_iface:
            raise JsonContractError("run metadata TAP interface is missing")

    endpoint = require_object(
        value["traffic_endpoint"], "run metadata traffic endpoint"
    )
    require_exact_keys(
        endpoint,
        {
            "host", "ssh_port", "python", "work_dir", "trex_server",
            "trex_api_path", "trex_ports", "trex_identity",
        },
        "run metadata traffic endpoint",
    )
    for name in ("host", "trex_server"):
        require_string(
            endpoint[name], f"run metadata traffic {name}", allow_empty=True
        )
        if endpoint[name] and (
            endpoint[name].startswith("-")
            or not endpoint[name].isprintable()
            or any(character.isspace() for character in endpoint[name])
            or len(endpoint[name].encode("utf-8")) > 255
        ):
            raise JsonContractError(
                f"run metadata traffic {name} is malformed"
            )
    require_int(
        endpoint["ssh_port"], "run metadata SSH port", minimum=0, maximum=65535
    )
    for name in ("python", "work_dir"):
        require_absolute_path(
            endpoint[name], f"run metadata traffic {name}"
        )
    if endpoint["trex_api_path"]:
        require_absolute_path(
            endpoint["trex_api_path"], "run metadata TRex API path"
        )
    if any(
        len(endpoint[name].encode("utf-8")) > 4096
        or not endpoint[name].isprintable()
        for name in ("python", "work_dir", "trex_api_path")
        if endpoint[name]
    ):
        raise JsonContractError("run metadata remote path is malformed")
    trex_ports = [
        require_int(item, "run metadata TRex port", minimum=0, maximum=_UINT32_MAX)
        for item in require_array(endpoint["trex_ports"], "run metadata TRex ports")
    ]
    if len(trex_ports) != len(set(trex_ports)):
        raise JsonContractError("run metadata TRex port overrides are duplicated")
    if trex_ports and len(trex_ports) != len(profile.ports):
        raise JsonContractError("run metadata TRex port override count is inexact")
    trex_identity = (
        None
        if endpoint["trex_identity"] is None
        else require_trex_identity(
            endpoint["trex_identity"], "run metadata TRex identity"
        )
    )
    if traffic_driver == "trex" and not value["dry_run"]:
        if not endpoint["host"]:
            raise JsonContractError("run metadata TRex endpoint host is missing")
        if trex_identity is None:
            raise JsonContractError("run metadata TRex identity is missing")
        expected_ports = set(trex_ports) if trex_ports else traffic_port_ids
        if {row["port_id"] for row in trex_identity["ports"]} != expected_ports:
            raise JsonContractError("run metadata TRex capabilities have foreign port membership")
    if traffic_driver == "native_tap" or value["dry_run"]:
        neutral = TrafficEndpointConfig()
        if endpoint != {
            "host": neutral.host,
            "ssh_port": neutral.ssh_port,
            "python": neutral.python,
            "work_dir": neutral.work_dir,
            "trex_server": neutral.trex_server,
            "trex_api_path": neutral.trex_api_path,
            "trex_ports": list(neutral.trex_ports),
            "trex_identity": None,
        }:
            raise JsonContractError("inactive traffic endpoint retained remote residue")


def validate_runtime_release_record(value: object) -> None:
    """Validate normalized release identity embedded in an artifact."""
    release = require_object(value, "runtime release metadata")
    require_exact_keys(
        release,
        {
            "source", "version", "dpdk_version", "tls_enabled",
            "build_features", "platform_capabilities",
        },
        "runtime release metadata",
    )
    for name in ("source", "version", "dpdk_version"):
        require_string(release[name], f"runtime release {name}")
    require_absolute_path(release["source"], "runtime release source")
    if not release["dpdk_version"].isascii() or not release["dpdk_version"].isprintable():
        raise JsonContractError("runtime DPDK version is malformed")
    try:
        canonical_product_version(release["version"])
    except ValueError as exc:
        raise JsonContractError("runtime release version is malformed") from exc
    require_bool(release["tls_enabled"], "runtime release TLS feature")
    features = require_object(release["build_features"], "runtime build features")
    require_exact_keys(features, EXPECTED_BUILD_FEATURES, "runtime build features")
    for name in EXPECTED_BUILD_FEATURES:
        require_bool(features[name], f"runtime build feature {name}")
    if features["axiom_mlir_dialect"] and not features["axiom_mlir_frontend"]:
        raise JsonContractError("runtime MLIR feature relation is contradictory")
    capabilities = [
        require_string(item, "runtime platform capability")
        for item in require_array(
            release["platform_capabilities"], "runtime platform capabilities"
        )
    ]
    if (
        capabilities != sorted(capabilities)
        or len(capabilities) != len(set(capabilities))
        or frozenset(capabilities) != EXPECTED_PLATFORM_CAPABILITIES
    ):
        raise JsonContractError("runtime platform capability membership is inexact")


def recorded_trex_ports(metadata: dict) -> dict[str, int]:
    """Map each logical port to its tester ID in the admitted deployment order."""
    ports = metadata["ports"]
    ids = metadata["traffic_endpoint"]["trex_ports"] or [p["traffic_port_id"] for p in ports]
    return {p["logical_name"]: port_id for p, port_id in zip(ports, ids, strict=True)}


def read_run_object(path: Path) -> dict:
    """Read one bounded JSON observation from the run's regular files."""
    if not is_symlink_free_regular_file(path):
        raise ValueError(f"missing or indirect observation {path.name}")
    with path.open(encoding="utf-8") as source:
        return parse_exact_json_object(source.read(MAX_JSON_DOCUMENT_CHARACTERS + 1), path.name)
