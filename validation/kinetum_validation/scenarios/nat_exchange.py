"""Establish NAT mappings and verify replies through the other ingress."""

from __future__ import annotations

import json
import secrets
import time

from ..config.profiles import DeploymentMode
from ..results import NatExchangeResult
from ..traffic.base import EXCHANGE_MARKER_BYTES
from ..process.system_tools import RECOVERABLE_EXCEPTIONS
from .context import ScenarioContext
from ..evidence.nat_exchange import (
    public_ranges,
    client_requests,
    return_payload,
    captured_datagrams,
    check_translation,
    check_exchange,
)


async def _exchange(context: ScenarioContext, evidence: dict) -> NatExchangeResult:
    """Verify mappings and cross-ingress replies under one unchanged active snapshot."""
    if context.config.deployment != DeploymentMode.FAN_IN_EDGE_GATEWAY:
        raise RuntimeError("NAT exchange belongs only to the canonical fan-in scenario")
    if context.control is None or context.plan_topology is None:
        raise RuntimeError("NAT exchange lacks exact control or plan authority")
    domains = [domain for domain in context.plan_topology.module_context_domains if domain.module_id == "kinetum.nat44"]
    ingress = context.config.backend.rx_ports
    if len(domains) != 1 or len(ingress) != 2 or not domains[0].context_instance_ids:
        raise RuntimeError("canonical gateway NAT ownership or ingress population is incomplete")
    context_count = len(domains[0].context_instance_ids)
    before = await context.control.get_active_snapshot()
    policy = before.module_by_id()["kinetum.nat44"]
    evidence.update(snapshot=before.snapshot_id, revision=before.revision, run_root=str(context.config.output_dir),
                    plan=context.plan_topology.content_hash, policy=policy.config_blob.decode("utf-8"),
                    policy_hash=policy.content_hash)
    ranges = public_ranges(evidence["policy"])
    evidence["contexts"] = domains[0].context_instance_ids
    driver = context.require_traffic()
    for ingress_index, port in enumerate(ingress):
        marker = secrets.token_bytes(EXCHANGE_MARKER_BYTES)
        original = client_requests(ingress_index, marker)
        frames = await driver.exchange_udp_packets(
            port.logical_name, tuple(packet.encode() for packet in original), marker,
        )
        evidence["exchanges"].append({"leg": "outbound", "ingress": port.logical_name,
                                      "sent": [packet.encode().hex() for packet in original],
                                      "received": [frame.hex() for frame in frames]})
        observed = captured_datagrams(frames, original)
        replies = []
        return_marker = secrets.token_bytes(EXCHANGE_MARKER_BYTES)
        for flow, packet in enumerate(original):
            translated = observed[packet.payload]
            check_translation(packet, translated, ranges)
            replies.append(translated.reverse(return_payload(return_marker, flow)))
        return_port = ingress[1 - ingress_index].logical_name
        frames = await driver.exchange_udp_packets(
            return_port, tuple(packet.encode() for packet in replies), return_marker,
        )
        evidence["exchanges"].append({"leg": "return", "ingress": return_port,
                                      "sent": [packet.encode().hex() for packet in replies],
                                      "received": [frame.hex() for frame in frames]})
    after = await context.control.get_active_snapshot()
    if after != before:
        raise RuntimeError("active snapshot changed during NAT exchange")
    sessions = check_exchange(evidence, domains[0].context_instance_ids, tuple(p.logical_name for p in ingress))
    return NatExchangeResult(True, sessions, sessions, context_count,
                             message=f"{sessions} mappings and {sessions} cross-ingress replies verified")


async def run_nat_exchange(context: ScenarioContext) -> NatExchangeResult:
    """Run the canonical NAT check after measurement, retaining exact wire evidence."""
    context.reporter.print_step("NAT EXCHANGE")
    started = time.monotonic()
    evidence: dict = {"exchanges": []}
    try:
        result = await _exchange(context, evidence)
    except RECOVERABLE_EXCEPTIONS as exc:
        result = NatExchangeResult(False, message=str(exc))
    result.duration_s = time.monotonic() - started
    evidence.update({"passed": result.passed, "message": result.message})
    with (context.config.output_dir / "nat_exchange.json").open("x", encoding="utf-8") as output:
        json.dump(evidence, output, allow_nan=False, indent=2, sort_keys=True)
        output.write("\n")
    return result
