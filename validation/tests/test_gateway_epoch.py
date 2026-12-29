"""Check reciprocal gateway delivery with independently authored wire and counter observations."""

import copy
import unittest

from kinetum_validation.evidence.gateway_epoch import (
    WAN,
    GatewayPaths,
    Mapping,
    check_cut_sequences,
    check_idle_sequences,
    choose_sessions,
    flow_population,
    observe_replies,
    verify_markers,
    verify_originals,
)
from kinetum_validation.evidence.nat_exchange import Datagram
from kinetum_validation.traffic.trex.protocol import generation_pgid_layout, require_generation_flow_plan
from kinetum_validation.traffic.udp import ipv4_udp


def _population():
    """Use arbitrary stream and edge names with two independent choices for each directed pair."""
    owners = tuple(f"worker-{i}" for i in range(6))
    edges = {f"{wan}/{src}/{dst}": (wan, src, dst)
             for wan in WAN for src in owners for dst in owners if src != dst}
    receivers = {(wan, w): f"{wan}.{w}" for wan in WAN for w in owners}
    paths = GatewayPaths(receivers, owners, tuple(f"ctx{i}" for i in range(6)), edges)
    pairs = []
    for src in owners:
        for ordinal, dst in enumerate(owners):
            if src == dst:
                continue
            for _ in range(2):
                index = len(pairs)
                payload = bytes(16) + bytes([index]) + bytes(15)
                original = Datagram("10.0.0.100", "198.51.100.9", 10000 + index, 9999, payload)
                translated = Datagram("192.0.2.2", original.destination_ip, 12000 + 6 * index + ordinal, 9999, payload)
                pairs.append((src, Mapping(original, translated, dst)))
    return paths, pairs


def _frame(packet: Datagram, dscp: int = 10) -> str:
    """Encode an externally observed Ethernet/IPv4/UDP packet with complete checksums."""
    return (bytes(12) + b"\x08\x00" + ipv4_udp(*packet.endpoints(), packet.payload, dscp=dscp)).hex()


def _markers(chosen, mark, first):
    """Make four sequential observations of one original and reply on each WAN."""
    mapping = chosen[0][1]
    frames = []
    for identity in (1, 33, 65, 97):
        item = mapping.translated if identity in (1, 65) else mapping.request.reverse(b"")
        for number in range(first, first + 4):
            payload = (b"KINETUM" + number.to_bytes(4, "big") + b"\x00\x01" + identity.to_bytes(4, "big") + bytes(5))
            frames.append(_frame(Datagram(*item.endpoints(), payload), mark))
    return frames


class GatewayEpochTest(unittest.TestCase):
    """An idle edge, stale sample or foreign translation cannot qualify the occupied workload."""

    def test_selection_is_exact_and_independent_of_capture_order(self):
        """The first disjoint extras balance both WANs without accepting a missing pair."""
        paths, pairs = _population()
        chosen = choose_sessions(pairs)
        self.assertEqual(chosen, choose_sessions(pairs[::-1]))
        flows, targets = flow_population(chosen, paths, 400000)
        self.assertEqual(len({tuple(row) for row in flows}), 64)
        self.assertEqual(len(targets), 12)
        for wan in WAN:
            rates = sorted(targets[paths.receivers[wan, worker]] for worker in paths.owners)
            self.assertEqual(rates, [62500] * 2 + [68750] * 4)
        with self.assertRaises(ValueError):
            choose_sessions(pairs[2:])
        with self.assertRaises(ValueError):
            choose_sessions(pairs[::2])

    def test_measured_plan_names_both_ports_both_tags_and_exact_direction(self):
        """An index or source port alone cannot substitute for a translated tuple."""
        paths, pairs = _population()
        flows, _ = flow_population(choose_sessions(pairs), paths, 400000)
        ports = [{"logical_name": wan, "port_id": 5 - i} for i, wan in enumerate(WAN)]
        layout = generation_pgid_layout(2, 64)
        plan = [
            dict(port, tuple=flow, flow_id=i, pg_id=layout[which][64 * j + i], role=role, generation_tag=tag)
            for j, port in enumerate(ports) for i, flow in enumerate(flows)
            for tag, which, role in ((1, "initial", "pre_overlap"), (2, "next", "post_overlap"))
        ]
        self.assertEqual(len(plan), 256)
        require_generation_flow_plan(plan, ports, 64, 1, 2, tuples=flows)
        for field, value in (("tuple", flows[1]), ("generation_tag", 2), ("port_id", 4), ("pg_id", plan[1]["pg_id"])):
            damaged = copy.deepcopy(plan)
            damaged[0][field] = value
            with self.assertRaises(RuntimeError):
                require_generation_flow_plan(damaged, ports, 64, 1, 2, tuples=flows)

    def test_ordinary_epoch_excludes_earlier_transfers_but_includes_the_tail(self):
        """Activity before the test is legal. A single new transfer or missing endpoint is not."""
        paths, _ = _population()
        cuts = {edge: i + 1 for i, edge in enumerate(paths.edges)}
        initial = {"num_flows": 64, "start": cuts.copy(), "end": cuts.copy()}
        phase = {"barrier": {"dequeued": cuts}, "samples": [{"dequeued": cuts}]}
        check_idle_sequences(initial, cuts, phase, phase)
        edge = next(iter(cuts))
        initial["end"][edge] += 1
        with self.assertRaises(ValueError):
            check_idle_sequences(initial, cuts, phase, phase)
        del initial["end"][edge]
        with self.assertRaises(ValueError):
            check_idle_sequences(initial, cuts, phase, phase)

    def test_cut_must_split_every_scored_channel(self):
        """Nonzero setup totals cannot replace progress in either qualified phase."""
        paths, _ = _population()

        def sequences(value):
            """Use a distinct nonzero starting sequence on every channel."""
            return {edge: i + value for i, edge in enumerate(paths.edges)}

        proof = {
            "start": {"edges": sequences(100), "enqueued": sequences(100)},
            "cuts": sequences(105),
            "end": {"edges": sequences(110), "enqueued": sequences(110)},
        }
        old, new = ({"samples": [{"dequeued": sequences(i)} for i in range(base, base + 4)]} for base in (101, 106))
        check_cut_sequences(proof, old, new)
        edge = next(iter(paths.edges))
        for name in ("start", "end"):
            queued = copy.deepcopy(proof)
            queued[name]["enqueued"][edge] += 1
            with self.assertRaises(ValueError):
                check_cut_sequences(queued, old, new)
        for value in (99, 100, 110, 111):
            changed = copy.deepcopy(proof)
            changed["cuts"][edge] = value
            with self.assertRaises(ValueError):
                check_cut_sequences(changed, old, new)
        for value in (100, 101, 106):
            stale = copy.deepcopy(old)
            stale["samples"][1]["dequeued"][edge] = value
            with self.assertRaises(ValueError):
                check_cut_sequences(proof, stale, new)
        del new["samples"][0]["dequeued"][edge]
        with self.assertRaises((RuntimeError, ValueError)):
            check_cut_sequences(proof, old, new)

    def test_original_and_return_are_bound_to_the_observed_input_and_owner(self):
        """Follow one translated conversation and reject a substituted physical route."""
        paths, pairs = _population()
        sender, mapping = pairs[0]
        before = {
            "generation": 1, "plan": "id", "epoch": 1, "snapshot": "s", "revision": 1, "time": 1,
            "rx": 0, "tx": 0, "drops": 0, "missed": 0, "errors": 0, "nic_rx": 0, "nic_tx": 0, "nat_errors": 0,
            "enqueued": dict.fromkeys(paths.edges, 0),
            "edges": dict.fromkeys(paths.edges, 0), "streams": dict.fromkeys(paths.receivers.values(), 0),
            "sessions": {},
        }
        for port in WAN:
            after = dict(copy.deepcopy(before), time=2, rx=1, tx=1, nic_rx=1, nic_tx=1)
            after["streams"][paths.receivers[port, mapping.owner]] = 1
            wire = {"leg": "outbound", "ingress": port, "sent": [mapping.request.encode().hex()],
                    "received": [_frame(mapping.translated)]}
            verify_originals({"wire": wire, "after": after}, [pairs[0]], paths, port, before)
            reply = mapping.reply(bytes(32))
            restored = mapping.request.reverse(reply.payload)
            wire = {"leg": "return", "ingress": port, "sent": [reply.encode().hex()], "received": [_frame(restored)]}
            final = dict(copy.deepcopy(after), time=3, rx=2, tx=2, nic_rx=2, nic_tx=2)
            final["streams"][paths.receivers[port, sender]] = 1
            final["edges"][f"{port}/{sender}/{mapping.owner}"] = 1
            final["enqueued"] = final["edges"].copy()
            leg = {"wire": wire, "after": final}
            self.assertEqual(observe_replies(leg, [mapping], paths, port, after), [pairs[0]])
            wire["received"] = [_frame(reply)]
            with self.assertRaises(ValueError):
                observe_replies(leg, [mapping], paths, port, after)
            wire["received"] = [_frame(restored)]
            final["enqueued"] = final["edges"] = before["edges"]
            with self.assertRaises(ValueError):
                observe_replies(leg, [mapping], paths, port, after)

    def test_markers_require_both_directions_on_each_wan(self):
        """Keep ordering independent of rewrites and reject tag, checksum and direction changes."""
        _, pairs = _population()
        chosen = choose_sessions(pairs)
        old = verify_markers(_markers(chosen, 10, 10), chosen, 64, 10)
        new = _markers(chosen, 20, 18)
        self.assertEqual(set(verify_markers(new, chosen, 64, 20, old).values()), {21})
        for frames in (_markers(chosen, 20, 9), _markers(chosen, 10, 18), new[4:] + new[:4], new[:-1],
                       [new[0][:-2] + "ff", *new[1:]]):
            with self.assertRaises((RuntimeError, ValueError)):
                verify_markers(frames, chosen, 64, 20, old)
