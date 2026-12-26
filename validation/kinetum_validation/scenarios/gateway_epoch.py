"""Establish translated traffic using only actual packet replies and observed worker movement."""

from __future__ import annotations

import asyncio
import secrets

from ..config.run import PacketConfig
from ..control.telemetry import StatsResult
from ..evidence.gateway_epoch import (
    CANDIDATE_COUNT, CLIENT, FILL_RANGES, FIRST_PORT, MARKER_IDS, SERVER, SERVICE_PORT, WAN, GatewayPaths, Mapping,
    batches, check_candidates, check_fill, check_scored, choose_sessions, conserve, counters, flow_population,
    observe_replies, require_empty, session_lifetime, verify_markers, verify_originals,
)
from ..evidence.nat_exchange import Datagram
from ..traffic.base import EXCHANGE_PACKET_LIMIT
from ..traffic.trex.driver import TRexTrafficDriver
from .context import ScenarioContext


class GatewayEpoch:
    """Own the temporary connection population, bounded probes and scored counters of one Apply."""

    def __init__(self, context: ScenarioContext) -> None:
        """Bind the admitted PCI circuit without starting traffic."""
        driver = context.require_traffic()
        if not isinstance(driver, TRexTrafficDriver) or context.plan_topology is None or context.control is None:
            raise ValueError("occupied traffic requires a live PCI gateway")
        self.context = context
        self.driver = driver
        self.paths = GatewayPaths.from_plan(context.plan_topology)
        self.proof: dict = {"requests": [], "discovery": [], "originals": {}, "checks": {}}
        self.lane_targets: dict[str, float] = {}
        self.selected: list[tuple[str, Mapping]] = []
        self.sequence: dict = {}

    async def _exchange(self, wan: str, kind: str, requests: list[Datagram]) -> dict:
        """Capture one bounded batch on the external tester and preserve its original identity."""
        packets = tuple(packet.encode() for packet in requests)
        frames = await self.driver.exchange_udp_packets(wan, packets, requests[0].payload[:16])
        return {"leg": kind, "ingress": wan, "sent": [v.hex() for v in packets],
                "received": [v.hex() for v in frames]}

    async def _replies(self, wan: str, candidates: list[Mapping], records: list, before: dict) -> list:
        """Classify one reply per destination at a time and retire every capture before continuing."""
        observed = []
        for batch in batches(candidates):
            marker = secrets.token_bytes(16)
            requests = [mapping.reply(marker + bytes([index]) + bytes(15)) for index, mapping in enumerate(batch)]
            leg = {"wire": await self._exchange(wan, "return", requests)}
            records.append(leg)
            leg["after"] = counters(await self.context.get_final_stats_snapshot())
            observed.extend(observe_replies(leg, batch, self.paths, wan, before))
            before = leg["after"]
        return observed

    async def prepare(self, packet: PacketConfig) -> StatsResult:
        """Establish remote ownership before taking any scored counter baseline."""
        snapshot = await self.context.control.get_active_snapshot()
        module = snapshot.module_by_id()["kinetum.nat44"]
        blob = module.config_blob.decode("utf-8")
        budget = session_lifetime(blob) - packet.duration_s - 5
        if budget <= 0:
            raise ValueError("session lifetime cannot cover the traffic window")
        self.proof.update(policy=blob, policy_hash=module.content_hash, size=packet.packet_size)
        async with asyncio.timeout(budget):
            self.proof["empty"] = counters(await self.context.get_final_stats_snapshot())
            require_empty(self.proof["empty"])
            self.proof["ranges"] = [list(row) for row in FILL_RANGES]
            self.proof["fill"] = await self.driver.prime_udp(self.proof["ranges"])
            self.proof["filled"] = counters(await self.context.get_final_stats_snapshot())
            check_fill(self.proof, self.paths, *self.driver.traffic_ports)
            for start in range(0, CANDIDATE_COUNT, EXCHANGE_PACKET_LIMIT):
                marker = secrets.token_bytes(16)
                requests = [
                    Datagram(CLIENT, SERVER, FIRST_PORT + i, SERVICE_PORT, marker + bytes([i]) + bytes(15))
                    for i in range(start, start + EXCHANGE_PACKET_LIMIT)
                ]
                self.proof["requests"].append(await self._exchange(WAN[0], "outbound", requests))
            before = self.proof["ready"] = counters(await self.context.get_final_stats_snapshot())
            candidates = check_candidates(self.proof, self.paths)
            observed = await self._replies(WAN[0], candidates, self.proof["discovery"], before)
            self.selected = choose_sessions(observed)
            before = self.proof["discovery"][-1]["after"]
            for wan in WAN:
                marker = secrets.token_bytes(16)
                requests = [
                    Datagram(*mapping.request.endpoints(), marker + bytes([i]) + bytes(15))
                    for i, (_, mapping) in enumerate(self.selected)
                ]
                leg = {"wire": await self._exchange(wan, "outbound", requests)}
                leg["after"] = counters(await self.context.get_final_stats_snapshot())
                verify_originals(leg, self.selected, self.paths, wan, before)
                self.proof["originals"][wan] = leg
                before = leg["after"]
                records = self.proof["checks"][wan] = []
                seen = await self._replies(wan, [m for _, m in self.selected], records, before)
                if any(pair not in self.selected for pair in seen):
                    raise ValueError("translated replies changed receiving worker")
                before = records[-1]["after"]
            if await self.context.control.get_active_snapshot() != snapshot:
                raise ValueError("configuration changed while preparing the gateway")
            rows, self.lane_targets = flow_population(self.selected, self.paths, packet.pps)
            initial = await self.context.get_final_stats_snapshot()
            self.proof["start"] = counters(initial)
            conserve(before, self.proof["start"], 0)
            self.driver.bind_epoch_tuples(rows, MARKER_IDS)
            return initial

    async def sample(self, mark: int) -> None:
        """Capture both directions of a session on each ingress with the active marker stream."""
        frames = await self.driver.sample_epoch_flows()
        self.proof["old" if mark == 10 else "new"] = frames
        self.sequence = verify_markers(frames, self.selected, self.proof["size"], mark, self.sequence)

    async def finish(self, sidecar: dict) -> StatsResult:
        """Reconcile the scored interval independently of all setup-time transfers."""
        final = await self.context.get_final_stats_snapshot()
        self.proof["end"] = counters(final)
        self.proof["cuts"] = {b.boundary_id: b.cut_sequence for b in final.boundary_epoch_stats}
        epoch = self.context.config.epoch
        check_scored(self.context.config.output_dir, self.proof, self.context.plan_topology,
                     final.runtime_generation, epoch.pps, (epoch.initial_duration_s, epoch.overlap_window_ms),
                     sidecar, epoch.traffic)
        return final
