# Copyright (c) 2026 Fleming Patel. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Exercise the two RSS queues, captured marks and scored tester populations."""

import copy
import struct
import unittest

from kinetum_validation.evidence import parser_qos as epoch_rss
from kinetum_validation.evidence.epoch_load import check_epoch_counts
from kinetum_validation.evidence.metadata import recorded_trex_ports
from kinetum_validation.config.profiles import (
    BackendType,
    DeploymentMode,
    StorageProfile,
    StreamTopologyProfile,
    TestType as Workload,
)
from kinetum_validation.config.run import EpochConfig, PacketConfig, workload_errors
from kinetum_validation.traffic.trex.protocol import generation_pgid_layout
from kinetum_validation.traffic.udp import ipv4_udp


def _probes() -> dict:
    """Observe 64 consecutive source ports arriving alternately on the two receiving queues."""
    rows = []
    before = {"a": [0, 1], "b": [0, 1]}
    for flow in range(64):
        received = ("a", "b")[flow % 2]
        after = {lane: [count + int(lane == received), stamp + 1] for lane, (count, stamp) in before.items()}
        rows.append({"sport": 10000 + flow, "before": before, "after": after})
        before = after
    return {"probes": rows}


def _scored_offer() -> dict:
    """Two 64-pps populations overlap for one second and conserve two packets per PGID."""
    layout = generation_pgid_layout(1, 64)
    baseline = {str(port): dict.fromkeys(("opackets", "ipackets", "oerrors", "ierrors"), 0) for port in (0, 1)}
    final = copy.deepcopy(baseline)
    final["0"]["opackets"] = final["1"]["ipackets"] = 256
    counts = {"1": 128, "2": 128}
    offer = {
        "action": "generation_finish", "ingress_ports": [0], "egress_ports": [1],
        "generation_overlap_method": "orchestrator_controlled_sustained_overlap",
        "overlap_window_timestamp_source": "trex_endpoint_monotonic",
        "expected_tx_count_source": "measured_generation_intervals", "expected_tx_count": 256,
        "start_monotonic": 10.0, "next_start_monotonic": 11.0, "initial_pause_monotonic": 12.0,
        "next_pause_monotonic": 13.0, "next_start_time": 101.0, "initial_pause_time": 102.0,
        "next_pause_time": 103.0, "overlap_window_ms_measured": 1000.0, "requested_overlap_window_ms": 1000,
        "initial_duration_s_requested": 1, "steady_state_target_pps": 64, "overlap_aggregate_target_pps": 128,
        "port_counter_baseline": baseline, "port_counter_final": final, "errors": 0, "port_tx_count": 256,
        "port_rx_count": 256, "tx_count": 256, "rx_count": 256, "generation_tag_counts": counts.copy(),
        "tag_counts": counts.copy(), "generation_pgid_stats": {}, "generation_flow_plan": [],
    }
    for tag, role, ids in ((1, "pre_overlap", layout["initial"]), (2, "post_overlap", layout["next"])):
        for flow, pgid in enumerate(ids):
            row = {"generation_tag": tag, "logical_name": "uplink", "port_id": 0, "flow_id": flow, "role": role}
            offer["generation_flow_plan"].append({**row, "pg_id": pgid, "source_port": 10000 + flow})
            offer["generation_pgid_stats"][str(pgid)] = {**row, "expected_tx": 2, "tx_pkts": 2, "rx_pkts": 2}
    return offer


class TestEpochRss(unittest.TestCase):
    """Check that each frozen flow and its independent observations belong to the same run."""

    def test_marker_frames_require_both_checksums_order_and_the_requested_policy(self):
        """Each marked witness belongs to its proved UDP key and advances its own per-lane sequence."""
        packet = {"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "dport": 53, "size": 1514}
        ports = (10000, 10017)

        def samples(mark, initial):
            """Construct four packets per flow with their sequence inside the scored generation header."""
            frames = []
            for sport in ports:
                for sequence in range(initial, initial + 4):
                    payload = b"KINETUM" + struct.pack(">IH", sequence, 1)
                    datagram = ipv4_udp(packet["src_ip"], packet["dst_ip"], sport, 53, payload.ljust(1472, b"X"),
                                        dscp=mark)
                    frames.append((bytes(12) + b"\x08\x00" + datagram).hex())
            return frames

        old = samples(10, 1)
        cursor = epoch_rss.check_markers(old, ports, packet, 10)
        target = samples(20, 21)
        self.assertEqual(epoch_rss.check_markers(target, ports, packet, 20, cursor), dict.fromkeys(ports, 24))
        for damaged in (list(reversed(target)), old, target[:4], [target[0][:-2] + "00", *target[1:]]):
            with self.assertRaises(ValueError):
                epoch_rss.check_markers(damaged, ports, packet, 20, cursor)

    def test_flow_map_comes_from_fresh_isolated_queue_deltas(self):
        """A missed, duplicated, cross-queue or stale probe cannot attest RSS membership."""
        first = {"a": [10, 10], "b": [20, 11]}
        last = {"a": [10, 30], "b": [21, 31]}
        self.assertEqual(epoch_rss.observed_lane(first, last), "b")
        for a, b in (([10, 30], [20, 31]), ([11, 30], [21, 31]), ([10, 30], [22, 31]), ([10, 10], [21, 31])):
            with self.assertRaises(ValueError):
                epoch_rss.observed_lane(first, {"a": a, "b": b})

    def test_history_requires_consecutive_probes_on_the_planned_receivers(self):
        """A locally valid queue delta cannot replace a missing interval, a foreign queue or a skipped key."""
        proof = _probes()
        self.assertEqual(len(epoch_rss.checked_flow_map(proof, {"a", "b"})), 64)
        for fault in ("counter", "source", "membership", "duplicate"):
            damaged = copy.deepcopy(proof)
            receivers = {"a", "b"}
            if fault == "counter":
                for side in ("before", "after"):
                    damaged["probes"][7][side] = copy.deepcopy(damaged["probes"][7][side])
                    damaged["probes"][7][side]["a"][0] += 200
            elif fault == "source":
                damaged["probes"][7]["sport"] += 3
            elif fault == "membership":
                receivers = {"a", "foreign"}
            else:
                damaged["probes"].append(damaged["probes"][-1])
            with self.subTest(fault=fault), self.assertRaises(ValueError):
                epoch_rss.checked_flow_map(damaged, receivers)

    def test_replay_uses_the_assigned_ports_and_both_tag_counts(self):
        """A port override and the split between traffic tags must survive replay independently of the totals."""
        metadata = {"ports": [{"logical_name": "uplink", "traffic_port_id": 0},
                              {"logical_name": "return", "traffic_port_id": 1}],
                    "traffic_endpoint": {"trex_ports": [7, 4]}}
        self.assertEqual(recorded_trex_ports(metadata), {"uplink": 7, "return": 4})
        metadata["traffic_endpoint"]["trex_ports"] = []
        self.assertEqual(recorded_trex_ports(metadata), {"uplink": 0, "return": 1})

        offer = _scored_offer()
        counts = {
            "total_sent": 256, "total_received": 256, "initial_generation_sent": 128, "next_generation_sent": 128,
            "initial_generation_received": 128, "next_generation_received": 128,
        }
        check_epoch_counts(counts, offer)
        for direction in ("sent", "received"):
            with self.subTest(direction=direction), self.assertRaises(ValueError):
                changed = dict(counts)
                changed[f"initial_generation_{direction}"] -= 1
                changed[f"next_generation_{direction}"] += 1
                check_epoch_counts(changed, offer)

    def test_scoring_reconciles_absolute_counters_timing_tags_and_source_ports(self):
        """An unchanged packet total cannot hide discrepancies in independent tester observations."""
        lanes = epoch_rss.checked_flow_map(_probes(), {"a", "b"})
        ingress = {"port_id": 0, "logical_name": "uplink"}
        offer = _scored_offer()
        self.assertEqual(epoch_rss.scored_lane_counts(offer, 64, lanes, ingress, [1]), {"a": 128, "b": 128})
        for fault in ("counter", "error", "tag", "time", "key", "expected", "rate"):
            damaged = copy.deepcopy(offer)
            if fault == "counter":
                damaged["port_counter_final"]["0"]["opackets"] -= 19
            elif fault == "error":
                damaged["port_counter_final"]["1"]["ierrors"] += 1
            elif fault == "tag":
                damaged["generation_tag_counts"]["1"] = 0
            elif fault == "time":
                damaged["next_start_monotonic"] += 100
                damaged["next_pause_monotonic"] += 100
            elif fault == "key":
                damaged["generation_flow_plan"][0]["source_port"] += 1
            elif fault == "expected":
                damaged["expected_tx_count"] += 1
            else:
                damaged["generation_pgid_stats"]["1000"]["expected_tx"] += 1
            with self.subTest(fault=fault), self.assertRaises((ValueError, RuntimeError)):
                epoch_rss.scored_lane_counts(damaged, 64, lanes, ingress, [1])

    def test_rss_epoch_flow_admission_is_specific_to_its_population(self):
        """Parser-QoS RSS2 requires exactly 64 flows. Ordinary gateway RSS6 admits 64 or more."""
        for deployment, topology, accepted in (
            (DeploymentMode.PARSER_QOS, StreamTopologyProfile.RX_RSS_2, {64}),
            (DeploymentMode.FAN_IN_EDGE_GATEWAY, StreamTopologyProfile.RX_RSS_6, {64, 65}),
        ):
            for flows in (63, 64, 65):
                with self.subTest(deployment=deployment, topology=topology, flows=flows):
                    errors = workload_errors(
                        deployment, BackendType.DPDK_PCI, topology, StorageProfile.SHARED, Workload.EPOCH,
                        PacketConfig(packet_size=1514, num_flows=flows), EpochConfig(),
                    )
                    self.assertEqual(not errors, flows in accepted, errors)
