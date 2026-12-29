"""Execute one admitted TRex action and retire or transfer its port claims."""

import contextlib
import ipaddress
import json
import math
import os
import select
import struct
import sys
import time
from importlib import import_module

from .protocol import (
    REMOTE_REQUEST_KEYS, generation_flow_expected_tx, generation_pgid_layout,
    require_generation_flow_plan, require_marker_ids, require_trex_capacity, require_udp_population,
)
from ..base import EXCHANGE_PACKET_LIMIT as EXCHANGE_PACKET_CAPACITY
from ..base import EXCHANGE_PACKET_BYTES as EXCHANGE_BYTE_CAPACITY
from ..base import EXCHANGE_TIMEOUT_S
from ...json_fields import MAX_JSON_DOCUMENT_CHARACTERS as JSON_DOCUMENT_CAPACITY
from ...json_fields import MAX_TREX_CAPABILITY_TEXT_BYTES as CAPABILITY_TEXT_BYTES
from ...json_fields import MAX_TREX_RX_CAPABILITIES as RX_CAPABILITY_LIMIT


class EndpointError(RuntimeError):
    """Keep the action's original exit code until owned resources have retired."""

    def __init__(self, message, code):
        """Retain the status without terminating before port retirement."""
        super().__init__(message)
        self.code = code


def fail(message, code=1):
    """Interrupt the current request without publishing a premature response."""
    raise EndpointError(message, code)


def trex_api():
    """Load the stateless library only after validating the requested installation."""
    return import_module("trex_stl_lib.api")


def reject_duplicate_pairs(pairs):
    """Build one JSON object while rejecting duplicate member names."""
    result = {}
    for key, value in pairs:
        try:
            key.encode("utf-8")
        except UnicodeError as exc:
            raise ValueError("remote-spec key is not valid UTF-8") from exc
        if key in result:
            raise ValueError(f"duplicate remote-spec key: {key}")
        result[key] = value
    return result


def read_request_frame():
    """Read one bounded newline-terminated JSON frame without consuming the cancellation channel."""
    frame = bytearray()
    while len(frame) <= JSON_DOCUMENT_CAPACITY:
        chunk = os.read(sys.stdin.fileno(), min(65536, JSON_DOCUMENT_CAPACITY + 1 - len(frame)))
        if not chunk:
            raise ValueError("remote spec ended before its frame delimiter")
        frame.extend(chunk)
        if b"\n" in chunk:
            if chunk.index(b"\n") != len(chunk) - 1 or len(frame) == 1:
                raise ValueError("remote spec has extra or empty framing")
            return bytes(frame[:-1])
    raise ValueError("remote spec exceeds its frame bound")


def check_cancellation(timeout_s=0.0):
    """Observe EOF only between client operations, never interrupting a mutating RPC."""
    readable, _, _ = select.select([sys.stdin], [], [], timeout_s)
    if readable:
        if os.read(sys.stdin.fileno(), 1):
            raise ValueError("unexpected input after the remote request")
        raise InterruptedError("remote request channel closed")


def wait_for_traffic(client, ports, timeout):
    """Poll cancellation while traffic runs, then preserve TRex's own RX-filter retirement."""
    deadline = time.monotonic() + timeout
    while client.is_traffic_active(ports=ports):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise RuntimeError("remote traffic completion timed out")
        check_cancellation(min(remaining, 0.01))
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise RuntimeError("remote traffic completion timed out")
    client.wait_on_traffic(ports=ports, timeout=remaining)


def read_request():
    """Read the sole framed request and check the exact keys for its action."""
    try:
        raw_spec = read_request_frame()
        spec = json.loads(
            raw_spec.decode("utf-8"),
            object_pairs_hook=reject_duplicate_pairs,
            parse_constant=lambda value: (_ for _ in ()).throw(
                ValueError(f"non-finite JSON constant: {value}")
            ),
        )
        if not isinstance(spec, dict):
            raise ValueError("remote spec is not an object")
    except (UnicodeError, ValueError, OSError) as exc:
        fail(f"invalid remote spec: {exc}", 2)

    if "action" not in spec or not isinstance(spec["action"], str):
        fail("remote spec omitted its action", 2)
    action = spec["action"]
    spec_keys = REMOTE_REQUEST_KEYS
    extra_keys = ({"lane_sources", "marker_ports"} if "lane_sources" in spec and
                  action in {"run", "generation_start", "generation_finish"} else set())
    if action in {"generation_start", "generation_finish"} and "tuples" in spec and not extra_keys:
        extra_keys = {"tuples", "flow_ids"}
        require_udp_population(spec["tuples"])
    if action == "generation_sample" and "flow_ids" in spec:
        extra_keys = {"flow_ids"}
    if action not in spec_keys or set(spec) != set(spec_keys[action]) | extra_keys:
        fail("remote spec field membership is inexact", 2)
    return spec


def exact_int(value, name, minimum, maximum):
    """Return one exact integer inside the supplied inclusive domain."""
    if (
        not isinstance(value, int)
        or isinstance(value, bool)
        or value < minimum
        or value > maximum
    ):
        fail(f"{name} is outside its exact integer domain", 2)
    return value


def exact_number(value, name, positive=False):
    """Return one finite number with optional strict positivity."""
    if (
        not isinstance(value, (int, float))
        or isinstance(value, bool)
        or not math.isfinite(float(value))
        or (positive and float(value) <= 0.0)
    ):
        fail(f"{name} is outside its exact numeric domain", 2)
    return float(value)


def exact_string(value, name, allow_empty=False):
    """Return one bounded printable UTF-8 string."""
    if not isinstance(value, str) or (not value and not allow_empty):
        fail(f"{name} requires a string", 2)
    if (value and not value.isprintable()) or len(value.encode("utf-8")) > 4096:
        fail(f"{name} is outside its exact string domain", 2)
    return value


def instrument_text(value, name):
    """Require bounded printable ASCII observation text without rewriting it."""
    text = exact_string(value, name)
    if not text.isascii() or len(text) > CAPABILITY_TEXT_BYTES:
        fail(f"{name} is malformed", 1)
    return text


def trex_identity(value, port_info):
    """Project exact server identity and complete per-port observation capabilities."""
    if not isinstance(value, dict) or "version" not in value or "mode" not in value:
        fail("TRex server identity is incomplete", 1)
    version = instrument_text(value["version"], "TRex server version")
    mode = exact_string(value["mode"], "TRex server mode")
    if mode != "STL":
        fail("TRex server is not in stateless mode", 1)
    if not isinstance(port_info, list) or not port_info:
        fail("TRex port information is incomplete", 1)
    ports = []
    for row in port_info:
        if not isinstance(row, dict) or not isinstance(row.get("rx"), dict):
            fail("TRex port capability information is incomplete", 1)
        rx = row["rx"]
        raw_caps = rx.get("caps")
        if not isinstance(raw_caps, list) or len(raw_caps) > RX_CAPABILITY_LIMIT:
            fail("TRex RX capabilities are malformed", 1)
        caps = [instrument_text(capability, "TRex RX capability") for capability in raw_caps]
        if len(caps) != len(set(caps)):
            fail("TRex RX capabilities are duplicated", 1)
        ports.append({
            "port_id": exact_int(row.get("index"), "TRex port index", 0, (1 << 32) - 1),
            "driver": instrument_text(row.get("driver"), "TRex port driver"),
            "rx_caps": sorted(caps),
            "rx_counters": exact_int(rx.get("counters"), "TRex RX counters", 0, (1 << 32) - 1),
            "rx_filter_mode": instrument_text(row.get("rx_filter_mode"), "TRex RX filter mode"),
        })
    ports.sort(key=lambda row: row["port_id"])
    if len({row["port_id"] for row in ports}) != len(ports):
        fail("TRex port information repeats an identity", 1)
    return {"version": version, "mode": mode, "ports": ports}


def observe_instrument(client, ports):
    """Read the complete selected instrument identity without acquiring ports."""
    with contextlib.redirect_stdout(sys.stderr):
        identity = trex_identity(client.get_server_version(), client.get_port_info(ports=ports))
    if [row["port_id"] for row in identity["ports"]] != sorted(ports):
        fail("TRex port capability membership differs from the request", 1)
    return identity


def admit_instrument(client, spec, observation_ports, demand):
    """Recheck setup identity and required counters before the first mutating call."""
    identity = observe_instrument(client, spec["ports"])
    if json.dumps(identity, sort_keys=True) != json.dumps(spec["trex_identity"], sort_keys=True):
        fail("TRex instrument capabilities changed after setup", 1)
    require_trex_capacity(identity, observation_ports, demand)
    return identity


def exact_ipv4(value, name):
    """Return one canonical dotted-decimal IPv4 address."""
    text = exact_string(value, name)
    try:
        parsed = ipaddress.IPv4Address(text)
    except ipaddress.AddressValueError:
        fail(f"{name} is not an IPv4 address", 2)
    if str(parsed) != text:
        fail(f"{name} is not canonical dotted-decimal IPv4", 2)
    return text


def exact_mac(value, name):
    """Return one canonical lowercase colon-delimited MAC address."""
    text = exact_string(value, name)
    parts = text.split(":")
    if len(parts) != 6 or any(
        len(part) != 2
        or not part.isascii()
        or any(character not in "0123456789abcdef" for character in part)
        for part in parts
    ):
        fail(f"{name} is not a canonical lowercase MAC address", 2)
    return text


def exact_int_array(value, name):
    """Return one unique uint32 identity array in authored order."""
    if not isinstance(value, list):
        fail(f"{name} is not an array", 2)
    result = [exact_int(item, name, 0, (1 << 32) - 1) for item in value]
    if len(result) != len(set(result)):
        fail(f"{name} contains duplicate identities", 2)
    return result


def exact_generation_stream_ids(value, ingress_port_ids):
    """Admit exact per-ingress-port initial and next stream ownership."""
    if not isinstance(value, dict):
        fail("generation_stream_ids is not an object", 2)
    expected_ports = {str(port_id) for port_id in ingress_port_ids}
    if not value or set(value) != expected_ports:
        fail("generation_stream_ids has foreign port membership", 2)
    for port_text, row in value.items():
        if (
            port_text not in expected_ports
            or not isinstance(row, dict)
            or set(row) != {"initial", "next"}
        ):
            fail("generation_stream_ids row is malformed", 2)
        initial = exact_int_array(row["initial"], "initial stream ids")
        following = exact_int_array(row["next"], "next stream ids")
        if not initial or len(initial) != len(following):
            fail("generation_stream_ids cardinality is inexact", 2)
        if set(initial) & set(following):
            fail("generation stream identities overlap within a port", 2)
    return value


def exact_port_counters(value, port_ids):
    """Admit one complete per-port uint64 packet and error snapshot."""
    if not isinstance(value, dict) or set(value) != {str(port) for port in port_ids}:
        fail("port counters have inexact port membership", 2)
    for port_text, row in value.items():
        if not isinstance(row, dict) or set(row) != {"opackets", "ipackets", "oerrors", "ierrors"}:
            fail("port counter row has inexact field membership", 2)
        for field, count in row.items():
            exact_int(count, f"port {port_text} {field}", 0, (1 << 64) - 1)
    return value


def exchange_input(spec, ports):
    """Admit one bounded marked datagram prefix and its exact ingress endpoint."""
    ingress = spec["ingress_stream"]
    if not isinstance(ingress, dict) or set(ingress) != {"logical_name", "port_id", "src_mac", "dst_mac"}:
        fail("UDP exchange ingress is malformed", 2)
    exact_string(ingress["logical_name"], "UDP exchange logical ingress")
    port = exact_int(ingress["port_id"], "UDP exchange port", 0, (1 << 32) - 1)
    if port not in ports or port in spec["egress_ports"] or not spec["egress_ports"]:
        fail("UDP exchange port ownership is inexact", 2)
    exact_mac(ingress["src_mac"], "UDP exchange source MAC")
    exact_mac(ingress["dst_mac"], "UDP exchange destination MAC")
    encoded_packets = spec["packets"]
    if not isinstance(encoded_packets, list) or not 0 < len(encoded_packets) <= EXCHANGE_PACKET_CAPACITY:
        fail("UDP exchange packet count is outside its bound", 2)
    try:
        marker_text = exact_string(spec["capture_marker"], "UDP exchange marker")
        marker = bytes.fromhex(marker_text)
        packets = [bytes.fromhex(exact_string(value, "UDP exchange packet")) for value in encoded_packets]
    except ValueError:
        fail("UDP exchange bytes are not hexadecimal", 2)
    if len(marker) != 16 or marker.hex() != marker_text or [packet.hex() for packet in packets] != encoded_packets:
        fail("UDP exchange byte encoding is noncanonical", 2)
    for packet in packets:
        if (not 44 <= len(packet) <= EXCHANGE_BYTE_CAPACITY or (packet[0], packet[9]) != (0x45, 17)
                or int.from_bytes(packet[2:4], "big") != len(packet)
                or int.from_bytes(packet[24:26], "big") != len(packet) - 20 or packet[28:44] != marker):
            fail("UDP exchange datagram is incomplete or unmarked", 2)
    return ingress, packets, marker


def admit_streams(spec, ports):
    """Validate exact stream membership, flow endpoints and timing before any port claim."""
    action = spec["action"]
    duration_s = exact_number(spec["duration_s"], "duration_s", positive=True)
    pps = exact_int(spec["pps"], "pps", 1, 1000000000)
    exact_int(spec["packet_size"], "packet_size", 64, 9000)
    num_flows = exact_int(
        spec["num_flows"], "num_flows", 1, 65535 - 10000 + 1
    )
    if "tuples" in spec:
        if num_flows != len(spec["tuples"]):
            fail("explicit UDP population differs from the requested flow count", 2)
        require_marker_ids(spec["flow_ids"], num_flows * len(spec["ingress_streams"]))
    if "lane_sources" in spec:
        if (num_flows != 64 or not isinstance(spec["lane_sources"], list) or len(spec["lane_sources"]) != 64
                or len(set(spec["lane_sources"])) != 64):
            fail("RSS source membership is invalid", 2)
        if (not isinstance(spec["marker_ports"], list)
                or not 1 <= len(spec["marker_ports"]) <= 2
                or len(set(spec["marker_ports"])) != len(spec["marker_ports"])):
            fail("RSS flow or marker membership is invalid", 2)
        for port in spec["lane_sources"]:
            exact_int(port, "flow source port", 1, 65535)
        if not set(spec["marker_ports"]) <= set(spec["lane_sources"]):
            fail("RSS marker has no verified flow", 2)
    sport = exact_int(spec["sport"], "sport", 1, 65535)
    exact_int(spec["dport"], "dport", 1, 65535)
    if (
        pps * duration_s < 1.0
        or pps * duration_s > (1 << 64) - 1
        or sport + num_flows - 1 > 65535
    ):
        fail("TRex run extent or flow source-port range overflows", 2)
    if action == "run":
        exact_int(spec["generation_tag"], "generation_tag", 0, 65535)
    exact_ipv4(spec["src_ip"], "src_ip")
    exact_ipv4(spec["dst_ip"], "dst_ip")
    if not isinstance(spec["ingress_streams"], list):
        fail("ingress_streams is not an array", 2)
    stream_ports = []
    for stream in spec["ingress_streams"]:
        if not isinstance(stream, dict) or set(stream) != {
            "logical_name", "port_id", "src_mac", "dst_mac"
        }:
            fail("TRex ingress stream shape is inexact", 2)
        stream_port = exact_int(stream["port_id"], "stream port_id", 0, (1 << 32) - 1)
        exact_string(stream["logical_name"], "stream logical_name")
        exact_mac(stream["src_mac"], "stream src_mac")
        exact_mac(stream["dst_mac"], "stream dst_mac")
        stream_ports.append(stream_port)
    if len(stream_ports) != len(set(stream_ports)) or any(
        port_id not in ports for port_id in stream_ports
    ):
        fail("TRex ingress stream ownership is inexact", 2)
    if action in {"run", "generation_start"} and not stream_ports:
        fail("TRex run requires at least one ingress stream", 2)
    if action == "run":
        if exact_string(spec["mode"], "mode") not in {"standard", "timed"}:
            fail("one-shot TRex mode is undeclared", 2)
    if action in {"generation_start", "generation_finish"}:
        try:
            generation_pgid_layout(len(stream_ports), num_flows)
        except RuntimeError as exc:
            fail(str(exc), 2)
        initial_generation_tag = exact_int(
            spec["initial_generation_tag"], "initial_generation_tag", 0, 65535
        )
        next_generation_tag = exact_int(
            spec["next_generation_tag"], "next_generation_tag", 0, 65535
        )
        initial_s = exact_number(
            spec["initial_duration_s"], "initial_duration_s", positive=True
        )
        overlap_window_ms = exact_int(
            spec["overlap_window_ms"], "overlap_window_ms", 1, (1 << 32) - 1
        )
        if (
            initial_generation_tag == next_generation_tag
            or initial_s >= duration_s
            or initial_s + overlap_window_ms / 1000.0 >= duration_s
            or 2 * pps * duration_s > (1 << 64) - 1
        ):
            fail("generation request timing or tag identity is inexact", 2)
    if action == "generation_finish":
        exact_port_counters(spec["port_counter_baseline"], ports)
        exact_number(spec["start_time"], "start_time", positive=True)
        next_start = exact_number(
            spec["next_start_monotonic"], "next_start_monotonic", positive=True
        )
        start_sample = exact_number(
            spec["start_monotonic"], "start_monotonic", positive=True
        )
        initial_pause = exact_number(
            spec["initial_pause_monotonic"], "initial_pause_monotonic", positive=True
        )
        exact_number(spec["next_start_time"], "next_start_time", positive=True)
        exact_number(spec["initial_pause_time"], "initial_pause_time", positive=True)
        if next_start <= start_sample or initial_pause <= next_start:
            fail("generation_finish overlap timestamps regress", 2)
        try:
            require_generation_flow_plan(
                spec["generation_flow_plan"], spec["ingress_streams"], num_flows,
                initial_generation_tag, next_generation_tag, spec.get("lane_sources", ()), spec.get("tuples", ()),
            )
        except RuntimeError as exc:
            fail(str(exc), 2)


def prepare(spec):
    """Return decoded wire inputs after checking every action-specific precondition."""
    action = spec["action"]
    prepared = {}
    egress_ports = []
    ports = exact_int_array(spec["ports"], "ports")
    if action == "prime_udp":
        require_udp_population(spec["ranges"], ranges=True)
        ingress = spec["ingress_stream"]
        if not isinstance(ingress, dict) or set(ingress) != {"logical_name", "port_id", "src_mac", "dst_mac"}:
            fail("invalid preparation ingress", 2)
        exact_mac(ingress["src_mac"], "source MAC")
        exact_mac(ingress["dst_mac"], "destination MAC")
        if (exact_int(ingress["port_id"], "input", 0, (1 << 32) - 1) not in ports
                or ingress["port_id"] in spec["egress_ports"] or len(spec["egress_ports"]) != 1):
            fail("foreign preparation ingress", 2)
    exact_string(spec["trex_server"], "trex_server")
    exact_string(spec["trex_api_path"], "trex_api_path", allow_empty=True)
    exact_string(spec["work_dir"], "work_dir")
    if "egress_ports" in spec:
        egress_ports = exact_int_array(spec["egress_ports"], "egress_ports")
        if any(port_id not in ports for port_id in egress_ports):
            fail("egress_ports are not members of ports", 2)
    if action == "exchange_udp":
        prepared["exchange"] = exchange_input(spec, ports)
    if action == "minimum_frame":
        ingress = exact_int(spec["ingress_port"], "ingress port", 0, (1 << 32) - 1)
        if (len(ports) != 2 or set(ports) != {ingress, *egress_ports} or len(egress_ports) != 1
                or not isinstance(spec["capture"], bool) or not isinstance(spec["frames"], list)):
            fail("minimum-frame request shape is invalid", 2)
        if len(spec["frames"]) != 64:
            fail("minimum-frame traffic requires one ingress, one return port and 64 flows", 2)
        frames = [bytes.fromhex(exact_string(frame, "Ethernet frame")) for frame in spec["frames"]]
        for flow, frame in enumerate(frames):
            if (len(frame) != 60 or frame[12:16] != b"\x08\x00\x45\x00" or frame[16:18] != b"\x00\x2e"
                    or (frame[23], frame[38:40]) != (17, b"\x00\x1a")
                    or frame[42:] != b"KINETUM" + bytes([flow]) + bytes(range(10))):
                fail("minimum-frame input differs from its untagged IPv4/UDP flow", 2)
        rate = exact_int(spec["pps"], "offered packets per second", 1, 1000000000)
        duration = exact_number(spec["duration_s"], "offering duration", positive=True)
        if not 1 <= rate * duration <= (1 << 32) - 1:
            fail("minimum-frame offered population exceeds the packet-count domain", 2)
        prepared["frames"] = frames
    if action == "generation_sample":
        sample = exact_int_array(spec.get("flow_ids", spec["source_ports"]), "marker population")
        if "flow_ids" in spec:
            require_marker_ids(sample, 65535)
            if spec["source_ports"]:
                fail("source ports and explicit marker identities conflict", 2)
        if any(not 1 <= value <= 65535 for value in sample):
            fail("marker identity is outside the admitted domain", 2)
        if len(egress_ports) != 1:
            fail("sample requires one egress", 2)
    if action in {"run", "generation_start", "generation_finish"}:
        admit_streams(spec, ports)
    if action in {
        "generation_resume_next", "generation_pause_initial", "generation_finish"
    }:
        ingress_ports = exact_int_array(spec["ingress_ports"], "ingress_ports")
        if not ingress_ports or any(port_id not in ports for port_id in ingress_ports):
            fail("generation stream ingress membership is inexact", 2)
        exact_generation_stream_ids(spec["generation_stream_ids"], ingress_ports)
    if action == "generation_abort":
        ingress_ports = exact_int_array(spec["ingress_ports"], "ingress_ports")
        if not ingress_ports or any(port_id not in ports for port_id in ingress_ports):
            fail("generation_abort ingress membership is inexact", 2)
    return prepared


def enter_installation(spec):
    """Select the admitted working directory and installed tester API."""
    work_dir = spec["work_dir"]
    try:
        if (
            not isinstance(work_dir, str)
            or not work_dir.startswith("/")
            or not os.path.isdir(work_dir)
            or os.path.realpath(work_dir) != work_dir
        ):
            raise ValueError("work_dir is not an exact existing directory")
        os.chdir(work_dir)
    except (ValueError, OSError) as exc:
        fail(f"failed to enter TRex work_dir {work_dir}: {exc}", 2)

    api_path = spec["trex_api_path"]
    if api_path:
        if (
            not isinstance(api_path, str)
            or not api_path.startswith("/")
            or not os.path.isdir(api_path)
            or os.path.realpath(api_path) != api_path
        ):
            fail("TRex API path is not an exact existing directory", 2)
        sys.path.insert(0, api_path)


def stat_value(stats, port_id, field):
    """Read one exact nonnegative TRex port statistic."""
    candidates = [key for key in (port_id, str(port_id)) if key in stats]
    if len(candidates) != 1 or not isinstance(stats[candidates[0]], dict):
        fail(f"TRex stats omitted exact port {port_id}", 1)
    entry = stats[candidates[0]]
    if field not in entry:
        fail(f"TRex stats omitted {field} for port {port_id}", 1)
    value = entry[field]
    if not isinstance(value, int) or isinstance(value, bool):
        fail(f"TRex {field} for port {port_id} is malformed", 1)
    if value < 0:
        fail(f"TRex {field} for port {port_id} is negative", 1)
    return value


def absolute_port_counters(client, port_ids):
    """Read refreshed port counters without the client's clear_stats baseline.

    The caller first refreshes through get_stats(sync_now=True). PortStats.get
    reads the absolute value; get_stats' returned port rows subtract a reference
    that belongs only to that Python client and does not survive reconnects.
    """
    counters = {}
    for port_id in port_ids:
        stats = client.get_port(port_id).get_stats()
        counters[str(port_id)] = {
            field: stats.get(field)
            for field in ("opackets", "ipackets", "oerrors", "ierrors")
        }
    return exact_port_counters(counters, port_ids)


def port_counter_deltas(current, baseline):
    """Subtract admitted snapshots, rejecting a reset or regression per counter."""
    deltas = {}
    for port_text, row in current.items():
        deltas[port_text] = {}
        for field, count in row.items():
            initial = baseline[port_text][field]
            if count < initial:
                fail(
                    f"TRex port {port_text} {field} regressed: start={initial} finish={count}",
                    1,
                )
            deltas[port_text][field] = count - initial
    return deltas


def payload(packet_size, generation_tag):
    """Build the exact generation-tag payload for one packet profile."""
    api = trex_api()
    header = (
        b"KINETUM"
        + (0).to_bytes(4, "big")
        + int(generation_tag).to_bytes(2, "big")
        + struct.pack(">d", time.time())
    )
    base = api.Ether() / api.IP() / api.UDP() / api.Raw(load=b"")
    payload_len = packet_size - len(base)
    if payload_len < len(header):
        fail("TRex packet size cannot carry the generation header", 2)
    return header + (b"X" * (payload_len - len(header)))


def port_counter(counter_map, port_id):
    """Read one exact nonnegative flow counter for a port."""
    if not isinstance(counter_map, dict):
        fail("TRex flow counter is not an object", 1)
    candidates = [key for key in (port_id, str(port_id)) if key in counter_map]
    if len(candidates) != 1:
        fail(f"TRex flow counter omitted exact port {port_id}", 1)
    value = counter_map[candidates[0]]
    if not isinstance(value, int) or isinstance(value, bool):
        fail(f"TRex flow counter for port {port_id} is malformed", 1)
    if value < 0:
        fail(f"TRex flow counter for port {port_id} is negative", 1)
    return value


def sum_port_counters(counter_map, port_ids):
    """Sum exact counters over the complete requested port membership."""
    return sum(port_counter(counter_map, port_id) for port_id in port_ids)


def stream_ids_from_add_result(result, expected_count):
    """Normalize one exact unique stream-ID result or return no identity."""
    if (
        not isinstance(result, list)
        or len(result) != expected_count
        or not all(
            isinstance(value, int) and not isinstance(value, bool)
            and 0 <= value <= (1 << 32) - 1
            for value in result
        )
        or len(result) != len(set(result))
    ):
        return []
    return list(result)


def flow_stat_entry(flow_stats, pg_id):
    """Return one exact PGID statistics row when uniquely represented."""
    if not isinstance(flow_stats, dict):
        return None
    candidates = [key for key in (pg_id, str(pg_id)) if key in flow_stats]
    if len(candidates) != 1 or not isinstance(flow_stats[candidates[0]], dict):
        return None
    return flow_stats[candidates[0]]


def flow_spec(spec, flow_id):
    """Derive one flow-specific source port from the admitted run spec."""
    flow = dict(spec)
    if "tuples" in spec:
        flow["src_ip"], flow["dst_ip"], flow["sport"], flow["dport"] = spec["tuples"][flow_id]
        flow["flow_id"] = flow_id
        return flow
    flow["sport"] = spec["lane_sources"][flow_id] if "lane_sources" in spec else int(spec["sport"]) + int(flow_id)
    if int(flow["sport"]) > 65535:
        fail(f"TRex flow source port exceeds 65535 for flow {flow_id}", 2)
    return flow


def marker_id(stream, spec):
    """Assign one identity per input and flow, independent of the rewritten tuple."""
    return 1 + spec["ingress_streams"].index(stream) * spec["num_flows"] + spec["flow_id"]


def build_packet(stream, spec, generation_tag):
    """Build one exact Ethernet/IPv4/UDP packet for a stream."""
    api = trex_api()
    data = payload(spec["packet_size"], generation_tag)
    if "tuples" in spec:
        identity = marker_id(stream, spec)
        data = data[:13] + struct.pack("!I", identity) + data[17:]
    return (
        api.Ether(src=stream["src_mac"], dst=stream["dst_mac"])
        / api.IP(src=spec["src_ip"], dst=spec["dst_ip"])
        / api.UDP(sport=int(spec["sport"]), dport=int(spec["dport"]))
        / api.Raw(load=data)
    )


def build_stream(stream, pps, spec, flow_id):
    """Build one ordinary continuous TRex stream."""
    api = trex_api()
    port_id = int(stream["port_id"])
    return api.STLStream(
        name=f"kinetum_{port_id}_flow_{flow_id}",
        packet=api.STLPktBuilder(pkt=build_packet(stream, spec, spec["generation_tag"])),
        mode=api.STLTXCont(pps=float(pps)),
    )


def build_generation_stream(stream, pps, spec, generation_tag, pg_id, flow_id, core_count, start_paused=False):
    """Keep each flow on one sender and stagger first packets over one period of the flow."""
    api = trex_api()
    packet = build_packet(stream, spec, generation_tag)
    builder = api.STLPktBuilder(pkt=packet)
    marker = spec["sport"] in spec.get("marker_ports", ()) or (
        "tuples" in spec and marker_id(stream, spec) in spec["flow_ids"]
    )
    if marker:
        # The four-byte sequence follows KINETUM in the UDP payload of this exact untagged IPv4 frame.
        builder = api.STLPktBuilder(pkt=packet, vm=[
            api.STLVmFlowVar(name="sequence", min_value=0, max_value=0xffffffff, size=4, op="inc"),
            api.STLVmWrFlowVar(fv_name="sequence", pkt_offset=14 + 20 + 8 + 7),
            api.STLVmFixChecksumHw(l3_offset="IP", l4_offset="UDP", l4_type=api.CTRexVmInsFixHwCs.L4_TYPE_UDP),
        ])
    return api.STLStream(
        name=f"kinetum_{stream['port_id']}_flow_{flow_id}_generation_{generation_tag}_pg_{pg_id}",
        packet=builder,
        mode=api.STLTXCont(pps=float(pps)),
        flow_stats=api.STLFlowStats(pg_id=int(pg_id)),
        start_paused=bool(start_paused),
        core_id=flow_id % core_count,
        isg=1_000_000 * flow_id / (pps * spec["num_flows"]),
    )


def generation_counts_from_flow_stats(flow_stats, generation_flow_plan, egress_ports, expected_by_role):
    """Reduce exact PGID rows into generation TX/RX evidence."""
    missing = []
    tx_by_generation = {}
    rx_by_generation = {}
    by_pg_id = {}

    for item in generation_flow_plan:
        pg_id = int(item["pg_id"])
        generation_tag = int(item["generation_tag"])
        entry = flow_stat_entry(flow_stats, pg_id)
        if entry is None:
            missing.append(pg_id)
            continue

        tx_pkts = port_counter(entry["tx_pkts"], int(item["port_id"]))
        rx_pkts = sum_port_counters(entry["rx_pkts"], egress_ports)
        tx_by_generation[generation_tag] = tx_by_generation.get(generation_tag, 0) + tx_pkts
        rx_by_generation[generation_tag] = rx_by_generation.get(generation_tag, 0) + rx_pkts
        by_pg_id[str(pg_id)] = {
            "generation_tag": generation_tag,
            "logical_name": item["logical_name"],
            "port_id": int(item["port_id"]),
            "flow_id": int(item["flow_id"]),
            "role": item["role"],
            "expected_tx": expected_by_role[item["role"]],
            "tx_pkts": tx_pkts,
            "rx_pkts": rx_pkts,
        }

    if missing:
        fail(f"TRex generation-tag evidence missing flow stats for pg_id(s): {missing}", 1)

    return tx_by_generation, rx_by_generation, by_pg_id


def connect_client(client):
    """Connect without rebasing observations at each generation action."""
    hook = "_on_connect_clear_stats"
    if not callable(getattr(client, hook, None)):
        fail("TRex API lacks the required read-only connection hook", 2)
    # TRex clear-on-connect creates client-local port and PGID references.
    # A finish-time PGID reference would exclude traffic already sent. Port
    # observations instead use the absolute baseline retained at session start.

    def preserve_stats_on_connect():
        """Leave PGID observations relative to the newly created stream set."""
        return import_module("trex.common.trex_types").RC_OK()

    setattr(client, hook, preserve_stats_on_connect)
    with contextlib.redirect_stdout(sys.stderr):
        client.connect()


def wait_for_exchange(client, capture, expected):
    """Stop waiting once the marked population arrives. The fetched frames determine the verdict."""
    deadline = time.monotonic() + EXCHANGE_TIMEOUT_S
    while True:
        status = client.get_capture_status().get(capture)
        if not isinstance(status, dict):
            fail("UDP exchange lost its capture", 1)
        count = exact_int(status.get("count"), "UDP capture count", 0, expected + 1)
        remaining = deadline - time.monotonic()
        if count >= expected or remaining <= 0:
            return
        check_cancellation(min(remaining, 0.01))


def exchange_udp(client, ingress, packets, marker, egress_ports, ports):
    """Own one low-rate capture, send explicit Ethernet frames, and retire capture on every edge."""
    api = trex_api()
    captured = []
    packet_filter = " and ".join(
        f"udp[{8 + offset}:4] = 0x{marker[offset:offset + 4].hex()}"
        for offset in range(0, 16, 4)
    )
    with client.service_mode(ports=ports):
        capture = client.start_capture(rx_ports=egress_ports, limit=len(packets) + 1,
                                       mode="fixed", bpf_filter=packet_filter)["id"]
        failure = None
        try:
            # Explicit Scapy Ethernet fields prevent push_packets from replacing
            # the plan-derived destination with the TRex port's L2 defaults.
            frames = [api.Ether(src=ingress["src_mac"], dst=ingress["dst_mac"], type=0x0800) / api.Raw(packet)
                      for packet in packets]
            client.push_packets(frames, ports=[ingress["port_id"]], ipg_usec=1000)
            wait_for_exchange(client, capture, len(packets))
        except BaseException as exc:
            failure = exc
            raise
        finally:
            try:
                client.stop_capture(capture, output=captured)
            except Exception as cleanup:
                if failure is not None:
                    raise RuntimeError(
                        f"UDP exchange failed: {failure}; capture cleanup failed: {cleanup}"
                    ) from cleanup
                raise
    frames = []
    if len(captured) > len(packets) + 1:
        raise RuntimeError("UDP exchange capture exceeded its packet bound")
    for row in captured:
        if (not isinstance(row, dict) or row["origin"] != "RX"
                or not isinstance(row["port"], int) or isinstance(row["port"], bool)
                or row["port"] not in egress_ports):
            raise RuntimeError("UDP exchange capture has foreign origin or port")
        frame = row["binary"]
        if not isinstance(frame, bytes) or not 14 <= len(frame) <= EXCHANGE_BYTE_CAPACITY + 14:
            raise RuntimeError("UDP exchange capture contains incomplete or oversized bytes")
        frames.append(frame.hex())
    return frames


def send_ranges(client, ports, ingress, ranges):
    """Send finite UDP source-port ranges with one stream per range and no per-session counters."""
    api = trex_api()

    streams = []
    for src, dst, first, remote, last in ranges:
        packet = (api.Ether(src=ingress["src_mac"], dst=ingress["dst_mac"]) / api.IP(src=src, dst=dst)
                  / api.UDP(sport=first, dport=remote) / api.Raw(load=b"KINETUM-PRIME-UDP-0000"))
        vm = [
            api.STLVmFlowVar(name="port", min_value=first, max_value=last, size=2, op="inc"),
            api.STLVmWrFlowVar(fv_name="port", pkt_offset="UDP.sport"),
            api.STLVmFixChecksumHw(l3_offset="IP", l4_offset="UDP", l4_type=api.CTRexVmInsFixHwCs.L4_TYPE_UDP),
        ]
        streams.append(api.STLStream(
            packet=api.STLPktBuilder(pkt=packet, vm=vm), core_id=0,
            mode=api.STLTXSingleBurst(total_pkts=last - first + 1, pps=50000),
        ))
    inputs = [ingress["port_id"]]
    client.add_streams(streams, ports=inputs)
    client.get_stats(ports=ports, sync_now=True)
    before = absolute_port_counters(client, ports)
    client.start(ports=inputs, force=True)
    wait_for_traffic(client, inputs, 30.0)
    client.get_stats(ports=ports, sync_now=True)
    return before, absolute_port_counters(client, ports)


def minimum_frame_run(client, ports, ingress, egress, frames, capture, rate, seconds):
    """Verify the finite frame population or time independently sampled port counters."""
    api = trex_api()
    links = [{"port": row["index"], "link": row["link"], "speed": row["speed"]}
             for row in client.get_port_info(ports=ports)]
    samples = []

    def sample():
        """Bracket the native refresh on the tester's monotonic clock."""
        lower = time.monotonic_ns()
        client.get_stats(ports=ports, sync_now=True)
        counters = absolute_port_counters(client, ports)
        samples.append({"before_ns": lower, "after_ns": time.monotonic_ns(), "ports": counters})

    captured = []
    if capture:
        with client.service_mode(ports=ports):
            capture_id = client.start_capture(rx_ports=egress, limit=129, mode="fixed",
                                              bpf_filter="ip and udp")["id"]
            try:
                sample()
                client.push_packets([api.Ether(frame) for frame in frames] * 2, ports=[ingress], ipg_usec=1000)
                check_cancellation(EXCHANGE_TIMEOUT_S)
                sample()
            finally:
                client.stop_capture(capture_id, output=captured)
    else:
        streams = [api.STLStream(
            packet=api.STLPktBuilder(pkt=api.Ether(frame)), mode=api.STLTXCont(pps=rate / len(frames)),
            mac_src_override_by_pkt=True, mac_dst_override_mode=1,
        ) for frame in frames]
        client.add_streams(streams, ports=[ingress])
        sample()
        client.start(ports=[ingress], duration=seconds, force=True)
        origin = time.monotonic()
        for offset in (seconds / 7, seconds * 6 / 7):
            check_cancellation(max(0.0, origin + offset - time.monotonic()))
            if not client.is_traffic_active(ports=[ingress]):
                raise RuntimeError("minimum-frame sampling window lost its active sender")
            sample()
        if not client.is_traffic_active(ports=[ingress]):
            raise RuntimeError("minimum-frame sender finished during an interior counter read")
        wait_for_traffic(client, [ingress], seconds + 30.0)
        check_cancellation(EXCHANGE_TIMEOUT_S)
        sample()
    if any(row["origin"] != "RX" or row["port"] != egress[0] for row in captured):
        raise RuntimeError("minimum-frame capture contains a foreign observation")
    before, after = samples[0]["ports"], samples[-1]["ports"]
    delta = port_counter_deltas(after, before)
    return {"links": links, "captured": [row["binary"].hex() for row in captured], "samples": samples,
            "port_counter_baseline": before, "port_counter_final": after,
            "tx_count": stat_value(delta, ingress, "opackets"), "rx_count": stat_value(delta, egress[0], "ipackets"),
            "errors": stat_value(delta, ingress, "oerrors") + stat_value(delta, egress[0], "ierrors")}


class PortClaim:
    """Track a single endpoint action through acquisition, transfer and retirement."""

    def __init__(self):
        """Start without any claimed port or modified setting."""
        self.attempted = False
        self.release = True
        self.promiscuous = []

    def acquire(self, client, ports):
        """A failed multi-port acquire can still leave an owned prefix."""
        self.attempted = True
        client.acquire(ports=ports, force=True)

    def retire(self, client, ports):
        """Restore only owned ports and always disconnect the exact client."""
        try:
            if self.attempted and self.release:
                acquired = client.get_acquired_ports()
                if any(port not in ports for port in acquired):
                    raise RuntimeError("client acquired a port outside this action")
                if acquired:
                    client.stop(ports=acquired)
                    changed = [p for p in self.promiscuous if p in acquired]
                    if changed:
                        client.set_port_attr(ports=changed, promiscuous=False)
                    client.release(ports=acquired)
        except Exception as exc:
            raise RuntimeError(f"claimed port retirement failed: {exc}") from exc
        finally:
            try:
                client.disconnect(stop_traffic=False, release_ports=False)
            except Exception as exc:
                raise RuntimeError(f"client disconnect failed: {exc}") from exc


def start_generation(client, owner, spec):
    """Claim all ports and start only the first of the two measured traffic populations."""
    ports, egress_ports = spec["ports"], spec["egress_ports"]
    ingress_streams = spec["ingress_streams"]
    generation_layout = generation_pgid_layout(len(ingress_streams), spec["num_flows"])
    ingress_ports = [stream["port_id"] for stream in ingress_streams]
    duration_s = float(spec["duration_s"])
    num_flows = spec["num_flows"]
    admitted_identity = admit_instrument(client, spec, egress_ports, generation_layout["demand"])
    core_count = exact_int(client.get_server_system_info().get("dp_core_count_per_port"),
                           "TRex data cores per port", 1, 255)
    pgids = iter(zip(generation_layout["initial"], generation_layout["next"]))
    per_stream_pps = float(spec["pps"]) / float(
        len(ingress_ports) * num_flows
    )
    initial_generation_tag = spec["initial_generation_tag"]
    next_generation_tag = spec["next_generation_tag"]
    generation_flow_plan = []
    generation_stream_ids = {}

    with contextlib.redirect_stdout(sys.stderr):
        owner.acquire(client, ports)
        client.reset(ports=ports)
        client.clear_stats()
        if egress_ports:
            owner.promiscuous = list(egress_ports)
            client.set_port_attr(ports=egress_ports, promiscuous=True)

        for stream in ingress_streams:
            port_id = int(stream["port_id"])
            generation_stream_ids[str(port_id)] = {"initial": [], "next": []}
            for flow_id in range(num_flows):
                flow = flow_spec(spec, flow_id)
                initial_pg_id, next_pg_id = next(pgids)
                added = client.add_streams(
                    [
                        build_generation_stream(
                            stream=stream,
                            pps=per_stream_pps,
                            spec=flow,
                            generation_tag=initial_generation_tag,
                            pg_id=initial_pg_id,
                            flow_id=flow_id,
                            core_count=core_count,
                            start_paused=False,
                        ),
                        build_generation_stream(
                            stream=stream,
                            pps=per_stream_pps,
                            spec=flow,
                            generation_tag=next_generation_tag,
                            pg_id=next_pg_id,
                            flow_id=flow_id,
                            core_count=core_count,
                            start_paused=True,
                        ),
                    ],
                    ports=[port_id],
                )
                stream_ids = stream_ids_from_add_result(added, 2)
                if len(stream_ids) != 2:
                    fail(
                        f"TRex did not return two stream ids for port {port_id} flow {flow_id}: {added}",
                        1,
                    )
                generation_stream_ids[str(port_id)]["initial"].append(int(stream_ids[0]))
                generation_stream_ids[str(port_id)]["next"].append(int(stream_ids[1]))
                key = {"logical_name": stream["logical_name"], "port_id": port_id, "flow_id": flow_id}
                if "lane_sources" in spec:
                    key["source_port"] = flow["sport"]
                if "tuples" in spec:
                    key["tuple"] = spec["tuples"][flow_id]
                generation_flow_plan.extend([
                    {**key, "pg_id": initial_pg_id, "generation_tag": initial_generation_tag,
                     "role": "pre_overlap"},
                    {**key, "pg_id": next_pg_id, "generation_tag": next_generation_tag,
                     "role": "post_overlap"},
                ])

        client.get_stats(ports=ports)
        port_counter_baseline = absolute_port_counters(client, ports)
        client.start(ports=ingress_ports, force=True)
        start_wall = time.time()
        start_mono = time.monotonic()

    owner.release = False
    return {
        "ok": True,
        "action": "generation_start",
        "trex_identity": admitted_identity,
        "pgid_demand": generation_layout["demand"],
        "duration_s": duration_s,
        "initial_generation_tag": initial_generation_tag,
        "next_generation_tag": next_generation_tag,
        "start_time": start_wall,
        "start_monotonic": start_mono,
        "ingress_ports": ingress_ports,
        "egress_ports": egress_ports,
        "generation_stream_ids": generation_stream_ids,
        "generation_flow_plan": generation_flow_plan,
        "port_counter_baseline": port_counter_baseline,
        "promiscuous_ports": owner.promiscuous,
        "work_dir": os.getcwd(),
    }


def finish_generation(client, owner, spec):
    """Pause the second population and collect the last PGID counters before stopping."""
    ports, egress_ports = spec["ports"], spec["egress_ports"]
    generation_layout = generation_pgid_layout(len(spec["ingress_streams"]), spec["num_flows"])
    ingress_ports = [int(p) for p in spec["ingress_ports"]]
    owner.promiscuous = list(egress_ports)
    generation_flow_plan = list(spec["generation_flow_plan"])
    stream_ids = spec["generation_stream_ids"]
    start_mono = spec["start_monotonic"]
    next_start_mono = spec["next_start_monotonic"]
    initial_pause_mono = spec["initial_pause_monotonic"]

    next_pause_wall = time.time()
    next_pause_mono = time.monotonic()
    with contextlib.redirect_stdout(sys.stderr):
        owner.acquire(client, ports)
        for port_id_text, ids in stream_ids.items():
            port_id = int(port_id_text)
            port_next_ids = [int(stream_id) for stream_id in ids["next"]]
            client.pause_streams(port_id, port_next_ids)
        time.sleep(0.2)
        stats = client.get_stats(ports=ports)
        port_counter_final = absolute_port_counters(client, ports)
        port_stats = port_counter_deltas(
            port_counter_final, spec["port_counter_baseline"]
        )
        client.stop(ports=ingress_ports)
    elapsed_s = time.monotonic() - start_mono
    end_time = time.time()

    port_tx_count = sum(stat_value(port_stats, port_id, "opackets") for port_id in ingress_ports)
    port_rx_count = sum(stat_value(port_stats, port_id, "ipackets") for port_id in egress_ports)
    error_count = (
        sum(stat_value(port_stats, port_id, "oerrors") for port_id in ingress_ports)
        + sum(stat_value(port_stats, port_id, "ierrors") for port_id in egress_ports)
    )
    if not isinstance(stats, dict) or "flow_stats" not in stats:
        fail("TRex PGID result omitted flow_stats", 1)
    flow_stats = stats["flow_stats"]
    expected_by_role = {
        "pre_overlap": generation_flow_expected_tx(
            spec["pps"], len(ingress_ports), spec["num_flows"], initial_pause_mono - start_mono,
        ),
        "post_overlap": generation_flow_expected_tx(
            spec["pps"], len(ingress_ports), spec["num_flows"], next_pause_mono - next_start_mono,
        ),
    }
    tx_by_generation, rx_by_generation, by_pg_id = generation_counts_from_flow_stats(
        flow_stats,
        generation_flow_plan,
        egress_ports,
        expected_by_role,
    )
    tx_count = sum(tx_by_generation.values())
    rx_count = sum(rx_by_generation.values())

    measured_overlap = (
        float(initial_pause_mono) - float(next_start_mono)
    ) * 1000.0
    measured_active_s = (
        float(initial_pause_mono) - float(start_mono)
        + float(next_pause_mono) - float(next_start_mono)
    )
    expected_tx_count = int(round(float(spec["pps"]) * measured_active_s))
    if (
        measured_overlap + 0.001 < float(spec["overlap_window_ms"])
        or measured_active_s <= 0.0
        or expected_tx_count <= 0
        or expected_tx_count > (1 << 64) - 1
    ):
        fail("TRex measured generation intervals are incomplete", 1)

    payload_out = {
        "ok": True,
        "action": "generation_finish",
        "trex_identity": spec["trex_identity"],
        "pgid_demand": generation_layout["demand"],
        "tx_count": tx_count,
        "rx_count": rx_count,
        "errors": error_count,
        "port_tx_count": port_tx_count,
        "port_rx_count": port_rx_count,
        "port_counter_baseline": spec["port_counter_baseline"],
        "port_counter_final": port_counter_final,
        "start_time": float(spec["start_time"]),
        "start_monotonic": start_mono,
        "end_time": end_time,
        "duration_s": elapsed_s,
        "ingress_ports": ingress_ports,
        "egress_ports": egress_ports,
        "promiscuous_ports": egress_ports,
        "work_dir": os.getcwd(),
        "generation_tag_counts": {str(k): v for k, v in tx_by_generation.items()},
        "tag_counts": {str(k): v for k, v in rx_by_generation.items()},
        "generation_flow_plan": generation_flow_plan,
        "generation_pgid_stats": by_pg_id,
        "generation_overlap_method": "orchestrator_controlled_sustained_overlap",
        "initial_duration_s_requested": float(spec["initial_duration_s"]),
        "requested_overlap_window_ms": int(spec["overlap_window_ms"]),
        "overlap_window_ms_measured": measured_overlap,
        "overlap_window_timestamp_source": "trex_endpoint_monotonic",
        "expected_tx_count": expected_tx_count,
        "expected_tx_count_source": "measured_generation_intervals",
        "steady_state_target_pps": int(spec["pps"]),
        "overlap_aggregate_target_pps": int(spec["pps"]) * 2,
        "next_start_time": spec["next_start_time"],
        "initial_pause_time": spec["initial_pause_time"],
        "next_pause_time": next_pause_wall,
        "next_start_monotonic": next_start_mono,
        "initial_pause_monotonic": initial_pause_mono,
        "next_pause_monotonic": next_pause_mono,
    }
    return payload_out


def run_once(client, owner, spec, prepared):
    """Execute one complete timed or minimum-frame measurement."""
    ports, egress_ports = spec["ports"], spec["egress_ports"]
    action = spec["action"]
    ingress_streams = spec.get("ingress_streams", [])
    duration_s = float(spec["duration_s"])
    admitted_identity = admit_instrument(client, spec, egress_ports, 0)
    for operation in ("is_traffic_active", "wait_on_traffic"):
        if not callable(getattr(client, operation, None)):
            fail("TRex API lacks traffic completion operation: " + operation, 2)
    with contextlib.redirect_stdout(sys.stderr):
        owner.acquire(client, ports)
        client.reset(ports=ports)
        client.clear_stats()
        if egress_ports:
            owner.promiscuous = list(egress_ports)
            client.set_port_attr(ports=egress_ports, promiscuous=True)

        if action == "minimum_frame":
            minimum_result = minimum_frame_run(client, ports, spec["ingress_port"], egress_ports,
                                               prepared["frames"], spec["capture"],
                                               spec["pps"], duration_s)
    if action == "minimum_frame":
        return {"ok": True, "action": action, "trex_identity": admitted_identity, "pgid_demand": 0, **minimum_result}

    ingress_ports = [stream["port_id"] for stream in ingress_streams]
    num_flows = spec["num_flows"]
    per_stream_pps = float(spec["pps"]) / float(len(ingress_ports) * num_flows)
    with contextlib.redirect_stdout(sys.stderr):
        for stream in ingress_streams:
            port_id = int(stream["port_id"])
            client.add_streams(
                [
                    build_stream(
                        stream=stream,
                        pps=per_stream_pps,
                        spec=flow_spec(spec, flow_id),
                        flow_id=flow_id,
                    )
                    for flow_id in range(num_flows)
                ],
                ports=[port_id],
            )

        client.get_stats(ports=ports)
        port_counter_baseline = absolute_port_counters(client, ports)

    start_time = time.time()
    start_mono = time.monotonic()
    with contextlib.redirect_stdout(sys.stderr):
        client.start(ports=ingress_ports, duration=duration_s, force=True)
        wait_for_traffic(client, ingress_ports, duration_s + 30.0)
        client.get_stats(ports=ports)
        port_counter_final = absolute_port_counters(client, ports)
    elapsed_s = time.monotonic() - start_mono
    end_time = time.time()

    port_stats = port_counter_deltas(port_counter_final, port_counter_baseline)
    tx_count = sum(stat_value(port_stats, port_id, "opackets") for port_id in ingress_ports)
    rx_count = sum(stat_value(port_stats, port_id, "ipackets") for port_id in egress_ports)
    error_count = (
        sum(stat_value(port_stats, port_id, "oerrors") for port_id in ingress_ports)
        + sum(stat_value(port_stats, port_id, "ierrors") for port_id in egress_ports)
    )

    payload_out = {
        "ok": True,
        "action": "run",
        "trex_identity": admitted_identity,
        "pgid_demand": 0,
        "tx_count": tx_count,
        "rx_count": rx_count,
        "errors": error_count,
        "port_counter_baseline": port_counter_baseline,
        "port_counter_final": port_counter_final,
        "start_time": start_time,
        "end_time": end_time,
        "duration_s": elapsed_s,
        "ingress_ports": ingress_ports,
        "egress_ports": egress_ports,
        "promiscuous_ports": owner.promiscuous,
        "work_dir": os.getcwd(),
        "generation_tag_counts": {str(spec["generation_tag"]): tx_count},
        "tag_counts": {str(spec["generation_tag"]): rx_count},
    }

    return payload_out


def dispatch(client, owner, spec, prepared):
    """Dispatch exactly one admitted action on a connected instrument."""
    ports = spec["ports"]
    action = spec["action"]
    egress_ports = spec.get("egress_ports", [])
    if action == "prime_udp":
        identity = admit_instrument(client, spec, egress_ports, 0)
        with contextlib.redirect_stdout(sys.stderr):
            owner.acquire(client, ports)
            owner.promiscuous = list(egress_ports)
            client.reset(ports=ports)
            client.set_port_attr(ports=egress_ports, promiscuous=True)
            before, after = send_ranges(client, ports, spec["ingress_stream"], spec["ranges"])
        return {"ok": True, "action": action, "trex_identity": identity, "pgid_demand": 0,
                "port_counter_baseline": before, "port_counter_final": after}

    if action == "exchange_udp":
        admitted_identity = admit_instrument(client, spec, egress_ports, 0)
        with contextlib.redirect_stdout(sys.stderr):
            owner.acquire(client, ports)
            owner.promiscuous = list(egress_ports)
            client.set_port_attr(ports=egress_ports, promiscuous=True)
            frames = exchange_udp(client, *prepared["exchange"], egress_ports, ports)
        return {
            "ok": True, "action": "exchange_udp", "frames": frames,
            "trex_identity": admitted_identity, "pgid_demand": 0,
        }

    if action == "probe":
        server_identity = observe_instrument(client, ports)
        return {
            "ok": True,
            "action": "probe",
            "ports": ports,
            "work_dir": os.getcwd(),
            "trex_identity": server_identity,
        }
    if action == "generation_start":
        return start_generation(client, owner, spec)
    if action == "generation_sample":
        marker_ports = spec.get("flow_ids", spec["source_ports"])
        if (not isinstance(marker_ports, list) or not 1 <= len(marker_ports) <= (4 if "flow_ids" in spec else 2)
                or len(set(marker_ports)) != len(marker_ports) or len(spec["egress_ports"]) != 1):
            fail("generation sample needs one observed flow per lane and one egress", 2)
        tag = exact_int(spec["generation_tag"], "sample generation", 0, 65535)
        capture_port = exact_int(spec["egress_ports"][0], "sample egress", 0, (1 << 32) - 1)
        if capture_port not in ports:
            fail("generation sample egress is unowned", 2)
        frames = []
        with contextlib.redirect_stdout(sys.stderr):
            owner.acquire(client, ports)
            with client.service_mode(ports=[capture_port]):
                for sport in marker_ports:
                    exact_int(sport, "sample source port", 1, 65535)
                    entries = []
                    match = "udp[21:4] = {}" if "flow_ids" in spec else "udp src port {}"
                    expression = "ip and " + match.format(sport) + f" and udp[19:2] = {tag}"
                    capture = client.start_capture(rx_ports=[capture_port], limit=4, mode="fixed",
                                                   bpf_filter=expression)["id"]
                    try:
                        time.sleep(0.1)
                    finally:
                        client.stop_capture(capture, output=entries)
                    if len(entries) != 4 or any(
                            row["origin"] != "RX" or row["port"] != capture_port for row in entries):
                        fail(f"generation flow {sport} captured {len(entries)} of 4 RX markers", 1)
                    frames.extend(row["binary"].hex() for row in entries)
        owner.release = False
        return {"ok": True, "action": "generation_sample", "frames": frames}

    if action == "generation_resume_next":
        stream_ids = spec["generation_stream_ids"]
        next_ids = {}
        with contextlib.redirect_stdout(sys.stderr):
            owner.acquire(client, ports)
            for port_id_text, ids in stream_ids.items():
                port_id = int(port_id_text)
                port_next_ids = [int(stream_id) for stream_id in ids["next"]]
                client.resume_streams(port_id, port_next_ids)
                next_ids[port_id_text] = port_next_ids
        resume_wall = time.time()
        resume_mono = time.monotonic()
        owner.release = False
        return {
            "ok": True,
            "action": "generation_resume_next",
            "resumed_stream_ids": next_ids,
            "next_start_time": resume_wall,
            "next_start_monotonic": resume_mono,
            "timestamp_source": "trex_endpoint_monotonic",
        }

    if action == "generation_pause_initial":
        stream_ids = spec["generation_stream_ids"]
        initial_ids = {}
        pause_wall = time.time()
        pause_mono = time.monotonic()
        with contextlib.redirect_stdout(sys.stderr):
            owner.acquire(client, ports)
            for port_id_text, ids in stream_ids.items():
                port_id = int(port_id_text)
                port_initial_ids = [int(stream_id) for stream_id in ids["initial"]]
                client.pause_streams(port_id, port_initial_ids)
                initial_ids[port_id_text] = port_initial_ids
        owner.release = False
        return {
            "ok": True,
            "action": "generation_pause_initial",
            "paused_stream_ids": initial_ids,
            "initial_pause_time": pause_wall,
            "initial_pause_monotonic": pause_mono,
            "timestamp_source": "trex_endpoint_monotonic",
        }
    if action == "generation_finish":
        return finish_generation(client, owner, spec)
    if action == "generation_abort":
        owner.promiscuous = list(egress_ports)
        with contextlib.redirect_stdout(sys.stderr):
            owner.acquire(client, ports)
            client.stop(ports=spec["ingress_ports"])
        return {
            "ok": True,
            "action": "generation_abort",
        }

    if action not in {"run", "minimum_frame"}:
        fail(f"unsupported TRex action: {action}", 2)
    return run_once(client, owner, spec, prepared)


def execute(spec, prepared, owner):
    """Preserve an action failure together with any subsequent retirement failure."""
    check_cancellation()
    client = trex_api().STLClient(server=spec["trex_server"])
    try:
        connect_client(client)
        check_cancellation()
        return dispatch(client, owner, spec, prepared)
    finally:
        owner.retire(client, spec["ports"])


def main():
    """Emit one bounded response after the current request's cleanup has finished."""
    owner = PortClaim()
    try:
        spec = read_request()
        prepared = prepare(spec)
        enter_installation(spec)
        with contextlib.redirect_stdout(sys.stderr):
            response = execute(spec, prepared, owner)
        encoded = json.dumps(response, allow_nan=False, separators=(",", ":"))
        if len(encoded) > JSON_DOCUMENT_CAPACITY:
            raise RuntimeError("TRex response exceeds the JSON limit")
    except Exception as exc:
        status = 130 if isinstance(exc, InterruptedError) else exc.code if isinstance(exc, EndpointError) else 1
        # The serialized response must retain both the initiating exception
        # and failures raised by nested capture, port or client teardown.
        failures = []
        current = exc
        while current is not None and len(failures) < 8:
            message = "TRex remote action cancelled" if isinstance(current, InterruptedError) else str(current)
            failures.append(message[:480] or type(current).__name__)
            current = current.__context__
        print(json.dumps({"ok": False, "error": "; ".join(reversed(failures)), "mutation_attempted": owner.attempted}))
        raise SystemExit(status) from exc
    print(encoded)
    return 0


if __name__ == "__main__":
    sys.exit(main())
