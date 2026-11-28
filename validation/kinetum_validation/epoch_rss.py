# Copyright (c) 2026 Fleming Patel. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Measure RSS queue membership and sample marked frames through an epoch change."""

from __future__ import annotations

import ipaddress
from collections import Counter
from dataclasses import replace
from pathlib import Path
from typing import TYPE_CHECKING

from .config.types import CONSTANTS, PacketConfig
from .engine.json_contract import (
    MAX_JSON_DOCUMENT_CHARACTERS, parse_exact_json_object, require_array, require_exact_keys,
    require_int, require_object, require_trex_identity, validate_run_metadata,
)
from .engine.plan_metadata import PlanTopologyMetadata
from .process.installation import is_symlink_free_regular_file
from .traffic.trex import TRexTrafficDriver
from .traffic.trex_protocol import (
    generation_expected_count, port_counter_totals, require_generation_delivery, require_trex_capacity,
)
from .traffic.udp import internet_checksum, ipv4_udp

if TYPE_CHECKING:
    from .scenario_context import ScenarioContext


def _receivers(stats) -> dict:
    """Keep each RX queue's exact packet count and publication time for one probe."""
    return {s.io_stream_id: [s.packets, s.published_monotonic_ns] for s in stats.stream_stats if s.direction == "rx"}


def observed_lane(before: dict, after: dict) -> str:
    """Identify the only queue that admitted the single probe between two fresh owner publications."""
    if len(before) != 2 or before.keys() != after.keys():
        raise ValueError("RSS probe requires the two planned receivers")
    advanced = []
    for stream, initial in before.items():
        final = after[stream]
        if not all(isinstance(row, list) and len(row) == 2 for row in (initial, final)):
            raise ValueError("RSS probe lacks its counter and publication")
        start = require_int(initial[0], "initial queue count", minimum=0)
        end = require_int(final[0], "final queue count", minimum=start, maximum=start + 1)
        stamp = require_int(initial[1], "initial queue publication", minimum=1)
        require_int(final[1], "final queue publication", minimum=stamp + 1)
        if end > start:
            advanced.append(stream)
    if len(advanced) != 1:
        raise ValueError("RSS probe did not reach exactly one queue")
    return advanced[0]


def _select_probe(lanes: dict[int, str], counts: Counter, probe: dict) -> None:
    """Keep the first 32 verified keys on each of the two queues."""
    stream = observed_lane(probe["before"], probe["after"])
    if counts[stream] < 32:
        lanes[probe["sport"]] = stream
        counts[stream] += 1


def _mapped_receivers(plan: PlanTopologyMetadata, rows: list[dict]) -> set[str]:
    """Require each lane's only RX and terminal binding to belong to its compiled worker."""
    plan.check_input_bindings(rows)
    if len(rows) != 2 or any(len(row["inputs"]) != 1 or row["inputs"][0]["representation"] !=
                             "WORKER_PACKET_REPRESENTATION_MAPPED_NATIVE_VIEW" for row in rows):
        raise ValueError("RSS workload requires a mapped input on both workers")
    return {row["inputs"][0]["rx_stream_id"] for row in rows}


def checked_flow_map(proof: dict, receivers: set[str]) -> dict[int, str]:
    """Rebuild the frozen 64-flow population using the retained per-queue deltas."""
    lanes = {}
    counts = Counter()
    probes = require_array(proof["probes"], "RSS probes")
    if not 64 <= len(probes) <= 128:
        raise ValueError("RSS commissioning requires 64 to 128 measured keys")
    for index, probe in enumerate(probes):
        require_exact_keys(probe, {"sport", "before", "after"}, "RSS probe")
        sport = require_int(probe["sport"], "RSS probe source port", minimum=1, maximum=65535)
        before = require_object(probe["before"], "RSS counters before probe")
        if (len(lanes) == 64 or before.keys() != receivers
                or (index and (sport != probes[index - 1]["sport"] + 1 or before != probes[index - 1]["after"]))):
            raise ValueError("RSS probes differ from their compiled receivers or consecutive observations")
        _select_probe(lanes, counts, probe)
    if len(lanes) != 64:
        raise ValueError("RSS flow population does not contain 32 verified flows per queue")
    return lanes


def marker_sources(lanes: dict[int, str]) -> tuple[int, ...]:
    """Select the first frozen source port of each queue in compiled stream order."""
    return tuple(next(port for port, lane in lanes.items() if lane == stream) for stream in sorted(set(lanes.values())))


def check_markers(frames: list, sources: tuple[int, ...], packet: dict, mark: int, previous=None) -> dict:
    """Validate the sampled sequence, IPv4/UDP checksums, flow key, generation tag and QoS mark per lane."""
    cursors = dict(previous or {})
    if len(frames) != 4 * len(sources):
        raise ValueError("RSS capture has an incomplete marker sequence")
    addresses = ipaddress.IPv4Address(packet["src_ip"]).packed + ipaddress.IPv4Address(packet["dst_ip"]).packed
    for index, encoded in enumerate(frames):
        frame = bytes.fromhex(encoded)
        if len(frame) != packet["size"] or frame[12:14] != b"\x08\x00":
            raise ValueError("RSS marker Ethernet type or length changed")
        ip, udp = frame[14:34], frame[34:]
        sport = sources[index // 4]
        expected_ports = sport.to_bytes(2, "big") + packet["dport"].to_bytes(2, "big")
        ip_valid = (ip[0] == 0x45 and ip[1] >> 2 == mark and ip[9] == 17 and ip[12:20] == addresses
                    and int.from_bytes(ip[2:4], "big") == len(frame) - 14
                    and not int.from_bytes(ip[6:8], "big") & 0x3fff)
        checksums_valid = (not internet_checksum(ip) and udp[6:8] != b"\x00\x00"
                           and not internet_checksum(addresses + b"\x00\x11" + udp[4:6] + udp))
        if (not ip_valid or not checksums_valid or udp[:4] != expected_ports
                or int.from_bytes(udp[4:6], "big") != len(udp)
                or (udp[8:15], udp[19:21]) != (b"KINETUM", b"\x00\x01")):
            raise ValueError("RSS marker has foreign bytes, checksum, flow, generation or marking")
        sequence = int.from_bytes(udp[15:19], "big")
        if sport in cursors:
            distance = (sequence - cursors[sport]) & 0xffffffff
            if not 0 < distance < 0x80000000 or (index % 4 and distance != 1):
                raise ValueError("RSS marker sequence skipped, repeated or regressed")
        cursors[sport] = sequence
    return cursors


async def _commission(context: ScenarioContext, driver: TRexTrafficDriver,
                      packet: PacketConfig, proof: dict) -> dict[int, str]:
    """Identify the actual RX queue for each UDP key, then commission the combined offer before the trial."""
    current = await context.get_final_stats_snapshot()
    observed = current.packet_bindings or ()
    receivers = _mapped_receivers(context.plan_topology, [row.wire_row() for row in observed])
    proof.update(packet={"size": packet.packet_size, "src_ip": packet.src_ip, "dst_ip": packet.dst_ip,
                         "dport": packet.base_dport}, probes=[])
    selected = {}
    counts = Counter()
    for sport in range(packet.base_sport, 65536):
        before = _receivers(current)
        marker = b"KINETUM-RSS-MAP" + bytes(1)
        datagram = ipv4_udp(packet.src_ip, packet.dst_ip, sport, packet.base_dport, marker)
        frames = await driver.exchange_udp_packets(context.config.backend.rx_ports[0].logical_name, (datagram,), marker)
        if len(frames) != 1 or frames[0][14:14 + len(datagram)] != ipv4_udp(
                packet.src_ip, packet.dst_ip, sport, packet.base_dport, marker, dscp=10):
            raise ValueError("RSS flow probe did not return its marked datagram")
        current = await context.get_final_stats_snapshot()
        after = _receivers(current)
        proof["probes"].append({"sport": sport, "before": before, "after": after})
        _select_probe(selected, counts, proof["probes"][-1])
        if len(selected) == 64:
            break
        if sport - packet.base_sport >= 127:
            raise ValueError("RSS commissioning could not fill both queues in 128 measured keys")
    lanes = checked_flow_map(proof, receivers)
    driver.bind_epoch_flows(tuple(lanes), marker_sources(lanes))
    offer = replace(packet, pps=2 * packet.pps)
    run = await driver.run_remote_traffic(offer, 3.0, "standard", 0)
    proof["commission"] = {key: run[key] for key in (
        "action", "tx_count", "rx_count", "errors", "expected_tx_count", "ingress_ports", "egress_ports",
        "port_counter_baseline", "port_counter_final",
    )}
    check_commission(proof["commission"], offer.pps, run["ingress_ports"], run["egress_ports"])
    return lanes


def _port_counts(row: dict, action: str, ingress: list[int], egress: list[int]) -> tuple[int, int]:
    """Recompute directional counts using the two tester ports assigned to the workload."""
    if (row["action"] != action or any(
            [require_int(p, "RSS tester port", minimum=0) for p in require_array(row[key], key)] != expected
            for key, expected in (("ingress_ports", ingress), ("egress_ports", egress)))):
        raise ValueError("RSS tester action or port membership differs from the run")
    return port_counter_totals(row, sorted(ingress + egress), ingress, egress)


def check_commission(row: dict, target: int, ingress: list[int], egress: list[int]) -> None:
    """Check the three-second offer and conservation against the commissioning port snapshots."""
    sent, received = _port_counts(row, "run", ingress, egress)
    expected = require_int(row["expected_tx_count"], "commission expected TX", minimum=1)
    if (expected != target * 3 or abs(sent / expected - 1) > CONSTANTS.EPOCH_LOAD_RATE_TOLERANCE
            or received != sent):
        raise ValueError("RSS commissioning offer or conservation failed")


def scored_lane_counts(sidecar: dict, rate: int, lanes: dict[int, str], ingress: dict, egress: list[int]) -> Counter:
    """Reconcile PGIDs, native counters and overlapping active intervals before summing each verified lane."""
    _port_counts(sidecar, "generation_finish", [ingress["port_id"]], egress)
    ports = tuple(lanes)
    require_generation_delivery(sidecar, [ingress], len(ports), rate, 1, 2, ports)
    generation_expected_count(sidecar, rate)
    counts = Counter()
    for row in sidecar["generation_pgid_stats"].values():
        sent, expected = row["tx_pkts"], row["expected_tx"]
        if sent != row["rx_pkts"] or abs(sent / expected - 1) > CONSTANTS.EPOCH_LOAD_RATE_TOLERANCE:
            raise ValueError("RSS PGID offer or delivery differs from its measured active duration")
        counts[lanes[ports[row["flow_id"]]]] += sent
    return counts


def endpoint(stats) -> dict:
    """Retain the summed logical ingress and egress and the exact NIC observations bracketing the trial."""
    exact = "PROVIDER_OBSERVATION_STATE_AVAILABLE_EXACT"
    if len(stats.port_stats) != 2 or any(p.observation_state != exact for p in stats.port_stats):
        raise ValueError("RSS epoch accounting requires exact NIC observations")
    return {"rx": stats.rx_packets, "tx": stats.tx_packets, "drops": stats.dropped_packets,
            "rx_missed": sum(p.rx_missed for p in stats.port_stats),
            "errors": sum(p.rx_errors + p.tx_errors + p.rx_no_buffer for p in stats.port_stats),
            "receivers": _receivers(stats)}


def _read_run_object(path: Path) -> dict:
    """Read one bounded JSON observation from the run's regular files."""
    if not is_symlink_free_regular_file(path):
        raise ValueError(f"missing or indirect RSS observation {path.name}")
    with path.open(encoding="utf-8") as source:
        return parse_exact_json_object(source.read(MAX_JSON_DOCUMENT_CHARACTERS + 1), path.name)


def check_trial(root: Path, proof: dict, rate: int, plan: PlanTopologyMetadata,
                runtime_generation: int, window: tuple[float, int] | None = None) -> dict[int, str]:
    """Reconcile the scored sidecar, wire captures, mapped RX lanes and host counters independently."""
    require_exact_keys(proof, {"packet", "commission", "probes", "old_markers", "new_markers",
                               "dut_before", "dut_after"}, "RSS epoch evidence")
    metadata = _read_run_object(root / "run_metadata.json")
    validate_run_metadata(metadata)
    topology = metadata["worker_topology"]
    if (metadata["plan_file"] != str(root / "runtime_bundle" / "configs" / "plan.pbtxt")
            or topology["runtime_generation"] != runtime_generation or metadata["stream_topology"] != "rx_rss_2"
            or metadata["traffic_driver"] != "trex"):
        raise ValueError("RSS observations belong to another runtime or traffic profile")
    lanes = checked_flow_map(proof, _mapped_receivers(plan, topology["bindings"]["rows"]))
    sources = marker_sources(lanes)
    ingress, = [p for p in metadata["ports"] if p["traffic_role"] == "rx"]
    egress, = [p for p in metadata["ports"] if p["traffic_role"] == "tx"]
    rx, tx = ingress["traffic_port_id"], egress["traffic_port_id"]
    check_commission(proof["commission"], 2 * rate, [rx], [tx])
    previous = check_markers(proof["old_markers"], sources, proof["packet"], 10)
    check_markers(proof["new_markers"], sources, proof["packet"], 20, previous)
    sidecar = _read_run_object(root / "epoch_capture.trex_stats.json")
    identity = require_trex_identity(sidecar["trex_identity"], "scored RSS tester")
    if (identity != metadata["traffic_endpoint"]["trex_identity"] or sidecar["ok"] is not True
            or require_int(sidecar["pgid_demand"], "RSS PGID demand", minimum=0) != 2 * len(lanes)
            or (window is not None and
                (sidecar["initial_duration_s_requested"], sidecar["requested_overlap_window_ms"]) != window)):
        raise ValueError("RSS scoring window or tester identity differs from admission")
    require_trex_capacity(identity, [tx], 2 * len(lanes))
    per_lane = scored_lane_counts(sidecar, rate, lanes, {"port_id": rx, "logical_name": ingress["logical_name"]}, [tx])
    before, after = proof["dut_before"], proof["dut_after"]
    sent = sidecar["tx_count"]
    for key in ("rx", "tx", "drops", "rx_missed", "errors"):
        initial = require_int(before[key], f"initial DUT {key}", minimum=0)
        final = require_int(after[key], f"final DUT {key}", minimum=initial)
        if final - initial != (sent if key in {"rx", "tx"} else 0):
            raise ValueError("RSS epoch tester and DUT counts do not conserve the scored population")
    if set(per_lane) != set(before["receivers"]) or set(per_lane) != set(after["receivers"]):
        raise ValueError("scored RSS ingress membership differs from the flow map")
    for stream, count in per_lane.items():
        first, last = before["receivers"][stream], after["receivers"][stream]
        initial = require_int(first[0], "initial RSS queue count", minimum=0)
        final = require_int(last[0], "final RSS queue count", minimum=initial)
        stamp = require_int(first[1], "initial RSS queue publication", minimum=1)
        require_int(last[1], "final RSS queue publication", minimum=stamp + 1)
        if final - initial != count:
            raise ValueError("scored RSS queue counters disagree with their mapped flows")
    return lanes


class EpochRssRun:
    """Own the verified flow population and its pre-Apply and post-COMPLETE observations."""

    def __init__(self, context: ScenarioContext) -> None:
        """Retain the current two-port driver's traffic and artifact owners."""
        self.context = context
        self.driver = context.require_traffic()
        if not isinstance(self.driver, TRexTrafficDriver):
            raise RuntimeError("RSS epoch qualification requires the assigned PCI tester")
        self.proof: dict = {}
        self.sources: tuple[int, ...] = ()
        self.sequence: dict[int, int] = {}
        self.lane_targets: dict[str, float] = {}

    async def prepare(self, packet: PacketConfig):
        """Commission the offer, freeze lane targets and return the post-commissioning counter baseline."""
        lanes = await _commission(self.context, self.driver, packet, self.proof)
        self.sources = marker_sources(lanes)
        self.lane_targets = {stream: 2 * packet.pps * n / len(lanes) for stream, n in Counter(lanes.values()).items()}
        initial = await self.context.get_final_stats_snapshot()
        self.proof["dut_before"] = endpoint(initial)
        return initial

    async def sample(self, mark: int) -> None:
        """Retain the actual marker frames before interpreting their markings and sequence."""
        frames = await self.driver.sample_epoch_flows()
        self.proof["old_markers" if mark == 10 else "new_markers"] = frames
        self.sequence = check_markers(frames, self.sources, self.proof["packet"], mark, self.sequence)

    async def finish(self):
        """Close the counter window after drain and reconcile it against the scored tester session."""
        final = await self.context.get_final_stats_snapshot()
        self.proof["dut_after"] = endpoint(final)
        epoch = self.context.config.epoch
        check_trial(self.context.config.output_dir, self.proof, epoch.pps, self.context.plan_topology,
                    final.runtime_generation, (epoch.initial_duration_s, epoch.overlap_window_ms))
        return final
