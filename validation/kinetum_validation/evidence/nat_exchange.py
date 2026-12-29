"""Decode translated datagrams and verify exact return mappings."""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import struct
from dataclasses import dataclass
from typing import Dict, Tuple
from pathlib import Path

from ..json_fields import (
    parse_exact_json_object,
    require_array,
    require_int,
    require_object,
    require_string,
    require_exact_keys,
)
from ..traffic.base import EXCHANGE_MARKER_BYTES, EXCHANGE_PACKET_BYTES, EXCHANGE_PACKET_LIMIT, validate_udp_exchange
from ..traffic.udp import internet_checksum, ipv4_udp
from .metadata import read_run_object
from ..plan_metadata import parse_plan_topology


_FLOWS_PER_INGRESS = 16
_REMOTE_IP = "198.51.100.9"
_REMOTE_PORT = 49999


@dataclass(frozen=True)
class Datagram:
    """One exact probe tuple and payload, independent of Ethernet and QoS marking."""

    source_ip: str
    destination_ip: str
    source_port: int
    destination_port: int
    payload: bytes

    def endpoints(self) -> list:
        """Return the direction-specific addresses and ports in traffic-generator order."""
        return [self.source_ip, self.destination_ip, self.source_port, self.destination_port]

    def reverse(self, payload: bytes) -> Datagram:
        """Exchange the packet endpoints for a reply carrying the supplied marker."""
        return Datagram(self.destination_ip, self.source_ip, self.destination_port, self.source_port, payload)

    def encode(self) -> bytes:
        """Build one fixed-header IPv4/UDP datagram with valid complete checksums."""
        return ipv4_udp(self.source_ip, self.destination_ip, self.source_port, self.destination_port, self.payload)


def decode_frame(frame: bytes) -> Datagram:
    """Reject incomplete, fragmented, or checksum-invalid external packet evidence."""
    if len(frame) < 42 or frame[12:14] != b"\x08\x00":
        raise RuntimeError("NAT exchange did not capture a complete Ethernet/IPv4/UDP frame")
    ip = frame[14:]
    total_length = int.from_bytes(ip[2:4], "big")
    if (
        ip[0] != 0x45 or ip[9] != 17 or not 28 <= total_length <= len(ip)
        or int.from_bytes(ip[6:8], "big") & 0x3fff or internet_checksum(ip[:20]) != 0
    ):
        raise RuntimeError("NAT exchange captured malformed IPv4 header evidence")
    udp = ip[20:total_length]
    if int.from_bytes(udp[4:6], "big") != len(udp) or udp[6:8] == b"\x00\x00":
        raise RuntimeError("NAT exchange UDP length or checksum presence is incorrect")
    pseudo = ip[12:20] + struct.pack("!BBH", 0, 17, len(udp))
    if internet_checksum(pseudo + udp) != 0:
        raise RuntimeError("NAT exchange transport checksum is invalid")
    return Datagram(
        str(ipaddress.IPv4Address(ip[12:16])), str(ipaddress.IPv4Address(ip[16:20])),
        int.from_bytes(udp[:2], "big"), int.from_bytes(udp[2:4], "big"), udp[8:],
    )


def captured_datagrams(frames: Tuple[bytes, ...], expected: Tuple[Datagram, ...]) -> Dict[bytes, Datagram]:
    """Require exactly one complete external observation per requested payload."""
    decoded = [decode_frame(frame) for frame in frames]
    by_payload = {packet.payload: packet for packet in decoded}
    if len(by_payload) != len(decoded) or set(by_payload) != {packet.payload for packet in expected}:
        raise RuntimeError("NAT exchange capture has missing, duplicate, or foreign packets")
    return by_payload


def public_ranges(blob: str) -> Tuple[Tuple[int, int, int, int], ...]:
    """Read allocation ranges from the exact currently active canonical NAT policy."""
    policy = parse_exact_json_object(blob, "active NAT policy")
    ranges = []
    for value in require_array(policy.get("pools"), "active NAT pools"):
        pool = require_object(value, "active NAT pool")
        minimum = require_int(pool.get("port_min"), "NAT minimum port", minimum=1, maximum=65535)
        maximum = require_int(pool.get("port_max"), "NAT maximum port", minimum=minimum, maximum=65535)
        for value in require_array(pool.get("public_ip_ranges"), "NAT address ranges"):
            endpoints = require_string(value, "NAT address range").split("-")
            if len(endpoints) != 2:
                raise RuntimeError("canonical gateway NAT probe requires authored address intervals")
            first, last = (int(ipaddress.IPv4Address(endpoint)) for endpoint in endpoints)
            if first > last:
                raise RuntimeError("NAT address interval is reversed")
            ranges.append((first, last, minimum, maximum))
    if not ranges:
        raise RuntimeError("NAT exchange requires a nonempty active public pool")
    return tuple(ranges)


def check_translation(original: Datagram, observed: Datagram, ranges: tuple) -> None:
    """Require a translated source in the policy pool and an unchanged service."""
    address = int(ipaddress.IPv4Address(observed.source_ip))
    if ((original.destination_ip, original.destination_port) !=
            (observed.destination_ip, observed.destination_port) or not any(
                first <= address <= last and low <= observed.source_port <= high
                for first, last, low, high in ranges)):
        raise RuntimeError("NAT exchange outbound endpoint is outside the active allocation policy")


def client_requests(ingress: int, marker: bytes) -> tuple[Datagram, ...]:
    """Return the complete authored cross-ingress test population."""
    return tuple(Datagram(f"10.123.{ingress}.{flow + 1}", _REMOTE_IP, 20000 + flow, _REMOTE_PORT,
                          marker + struct.pack("!H", flow) + bytes(14)) for flow in range(_FLOWS_PER_INGRESS))


def return_payload(marker: bytes, index: int) -> bytes:
    """Identify the flow and direction of one cross-ingress reply."""
    return marker + struct.pack("!H", index) + b"\x01" * 14


def exchange_frames(leg: dict, kind: str, ingress: str) -> tuple[tuple[Datagram, ...], dict]:
    """Correlate each recorded datagram with its unique wire response."""
    require_exact_keys(leg, {"leg", "ingress", "sent", "received"}, "exchange")
    if (leg["leg"], leg["ingress"]) != (kind, ingress):
        raise ValueError("exchange direction or ingress differs")
    requests = require_array(leg["sent"], "requests")
    captures = require_array(leg["received"], "captures")
    if not 0 < len(requests) <= EXCHANGE_PACKET_LIMIT or len(captures) != len(requests):
        raise ValueError("exchange packet population is incomplete or oversized")
    for rows, limit in ((requests, EXCHANGE_PACKET_BYTES), (captures, EXCHANGE_PACKET_BYTES + 14)):
        if any(not isinstance(v, str) or len(v) > limit * 2 for v in rows):
            raise ValueError("exchange packet exceeds the capture bound")
    packets = tuple(bytes.fromhex(v) for v in requests)
    validate_udp_exchange(packets, packets[0][28:28 + EXCHANGE_MARKER_BYTES])
    sent = tuple(decode_frame(bytes(12) + b"\x08\x00" + packet) for packet in packets)
    frames = tuple(bytes.fromhex(v) for v in captures)
    if len({item.payload for item in sent}) != len(sent):
        raise ValueError("exchange request identities repeat")
    return sent, captured_datagrams(frames, sent)


def check_exchange(proof: dict, contexts: tuple[str, ...], ports: tuple[str, ...]) -> int:
    """Recompute the complete NAT verdict independently of a saved pass flag."""
    rows = require_array(proof["exchanges"], "NAT exchanges")
    if len(rows) != 4 or len(ports) != 2 or not contexts or tuple(proof["contexts"]) != contexts:
        raise ValueError("NAT ingress, context or exchange membership is incomplete")
    ranges = public_ranges(require_string(proof["policy"], "NAT policy"))
    endpoints, markers = set(), set()
    for index, port in enumerate(ports):
        sent, observed = exchange_frames(rows[2 * index], "outbound", port)
        replies, returned = exchange_frames(rows[2 * index + 1], "return", ports[1 - index])
        outbound = sent[0].payload[:EXCHANGE_MARKER_BYTES]
        inbound = replies[0].payload[:EXCHANGE_MARKER_BYTES]
        markers.update((outbound, inbound))
        if (len(markers) != 2 * (index + 1) or sent != client_requests(index, outbound)
                or len(replies) != len(sent)):
            raise ValueError("NAT exchange population or marker differs")
        for flow, (request, reply) in enumerate(zip(sent, replies, strict=True)):
            if reply.payload != return_payload(inbound, flow):
                raise ValueError("NAT reply marker differs from its request identity")
            mapped = observed[request.payload]
            check_translation(request, mapped, ranges)
            if mapped.reverse(reply.payload) != reply or request.reverse(reply.payload) != returned[reply.payload]:
                raise RuntimeError("NAT exchange return packet did not restore its exact private endpoint")
            endpoints.add((mapped.source_ip, mapped.source_port))
    if len(endpoints) != 2 * _FLOWS_PER_INGRESS:
        raise RuntimeError("independent NAT sessions share a public endpoint for the same remote tuple")
    if {p % len(contexts) for _, p in endpoints} != set(range(len(contexts))):
        raise RuntimeError("NAT exchange did not exercise every compiled session owner")
    return len(endpoints)


def require_nat_exchange(root: Path, result: dict) -> None:
    """Join a retained NAT result to its plan, snapshot and independently verified packets."""
    if result is None:
        return
    proof = read_run_object(root / "nat_exchange.json")
    if proof.get("passed") is not result["passed"]:
        raise ValueError("NAT exchange result contradicts its packet evidence")
    if not result["passed"]:
        return
    plan = parse_plan_topology(root / "runtime_bundle" / "configs" / "plan.pbtxt")
    stats = read_run_object(root / "dp_stats.json")
    metadata = read_run_object(root / "run_metadata.json")
    contexts, = (d.context_instance_ids for d in plan.module_context_domains if d.module_id == "kinetum.nat44")
    ports = tuple(p["logical_name"] for p in metadata["ports"] if p["traffic_role"] == "rx")
    if ((proof["run_root"], proof["plan"]) != (str(root), plan.content_hash)
            or not plan.content_hash
            or base64.b64decode(stats["transition_plan_content_hash"], validate=True).hex() != plan.content_hash):
        raise ValueError("NAT records belong to a different plan or run")
    if (proof["snapshot"] != stats["active_snapshot_id"] or proof["revision"] != stats["active_revision"]
            or stats["runtime_generation"] != metadata["worker_topology"]["runtime_generation"]
            or hashlib.sha256(proof["policy"].encode()).hexdigest() != proof["policy_hash"]):
        raise ValueError("NAT evidence belongs to another run, policy or deployment")
    count = check_exchange(proof, contexts, ports)
    if (count, count, len(contexts)) != (result["session_count"], result["return_count"], result["context_count"]):
        raise ValueError("NAT exchange result counts disagree with captures")
