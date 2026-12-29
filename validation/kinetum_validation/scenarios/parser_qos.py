"""Measure the two independent parser and QoS receive lanes under load."""

from __future__ import annotations

from collections import Counter
from dataclasses import replace

from ..config.run import PacketConfig
from ..traffic.trex.driver import TRexTrafficDriver
from ..traffic.udp import ipv4_udp
from .context import ScenarioContext
from ..evidence.parser_qos import (
    _mapped_receivers,
    _receivers,
    _select_probe,
    checked_flow_map,
    marker_sources,
    endpoint,
    check_commission,
    check_markers,
    check_trial,
)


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

    async def finish(self, sidecar: dict):
        """Close the counter window after drain and reconcile it against the scored tester session."""
        final = await self.context.get_final_stats_snapshot()
        self.proof["dut_after"] = endpoint(final)
        epoch = self.context.config.epoch
        check_trial(self.context.config.output_dir, self.proof, epoch.pps, self.context.plan_topology,
                    final.runtime_generation, sidecar, (epoch.initial_duration_s, epoch.overlap_window_ms))
        return final
