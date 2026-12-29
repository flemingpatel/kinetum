"""Reconstruct gateway handoffs from packet captures, plan ownership and DATA sequence observations."""

from __future__ import annotations

import base64
import hashlib
import ipaddress
from collections import Counter, defaultdict
from dataclasses import dataclass
from itertools import combinations
from pathlib import Path

from ..config.limits import CONSTANTS, INITIAL_GENERATION_TAG, NEXT_GENERATION_TAG
from ..config.profiles import StorageProfile
from ..control.telemetry import StatsResult
from ..json_fields import parse_exact_json_object, require_exact_keys, require_int, require_object, require_string
from ..plan_metadata import PlanTopologyMetadata
from ..traffic.trex.protocol import (
    generation_expected_count, generation_pgid_layout, port_counter_totals, require_generation_delivery,
    require_trex_capacity,
)
from .metadata import read_run_object, recorded_trex_ports, validate_run_metadata
from .nat_exchange import Datagram, check_translation, decode_frame, exchange_frames, public_ranges


SERVER = "198.51.100.9"
SERVICE_PORT = 9999
CLIENT = "10.0.0.100"
FIRST_PORT = 10000
CANDIDATE_COUNT = 192
WAN = ("wan0", "wan1")
MARKER_IDS = (1, 33, 65, 97)
FILL_RANGES = (("10.0.0.21", SERVER, 1024, SERVICE_PORT, 46023),
               ("10.0.0.22", SERVER, 1024, SERVICE_PORT, 46023))
FILL_COUNT = sum(last - first + 1 for _, _, first, _, last in FILL_RANGES)


@dataclass(frozen=True)
class GatewayPaths:
    """Join exact RX, ACL, NAT and boundary identities without parsing a generated name."""

    receivers: dict[tuple[str, str], str]
    owners: tuple[str, ...]
    contexts: tuple[str, ...]
    edges: dict[str, tuple[str, str, str]]

    @classmethod
    def from_plan(cls, plan: PlanTopologyMetadata) -> GatewayPaths:
        """Require six complete workers and one directed handoff per nonlocal ACL-to-NAT pair."""
        workers = {w.worker_id for w in plan.workers}
        ports = {p.logical_port_id: p.logical_name for p in plan.ports}
        if len(plan.ports) != 3 or set(ports.values()) != {*WAN, "lan0"}:
            raise ValueError("gateway requires exactly two WAN inputs and one LAN output")
        if (len(plan.workers) != 6 or len(workers) != 6 or {w.worker_index for w in plan.workers} != set(range(6))
                or len({w.region_id for w in plan.workers}) != 1 or len({w.cpu for w in plan.workers}) != 6):
            raise ValueError("gateway requires six distinct workers and cores in one region")

        lanes, queues, owners_by_queue = {}, {}, {}
        for stream in plan.io_streams:
            port = ports.get(stream.logical_port_id)
            worker = stream.owning_worker_id
            queue = stream.driver_queue_id
            direction = "IO_STREAM_DIRECTION_RX" if port in WAN else "IO_STREAM_DIRECTION_TX"
            if port is None or stream.direction != direction or stream.descriptor_count != 2048:
                raise ValueError("gateway port, stream direction or descriptor count differs")
            if (queue not in range(6) or not stream.lane_id
                    or owners_by_queue.setdefault(queue, worker) != worker
                    or lanes.setdefault(stream.lane_id, worker) != worker):
                raise ValueError("gateway queue or lane changed owner between ports")
            queues[port, worker] = stream.io_stream_id
        if (len(plan.io_streams) != 18 or len(set(queues.values())) != 18
                or set(queues) != {(p, w) for p in ports.values() for w in workers}
                or len(lanes) != 6 or set(lanes.values()) != workers):
            raise ValueError("gateway requires one queue per worker on each port")
        if (plan.receive_affinities != (("nat", WAN[0]),)
                or len(plan.steering_profiles) != 2
                or any(p.hash_fields != ("ipv4", "udp", "tcp") for p in plan.steering_profiles)):
            raise ValueError("gateway placement, steering or ownership differs from the selected binding")
        pools = {p.storage_domain_id: p.buffer_count for p in plan.storage_domains}
        expected_count = {1: 131071, 12: 26048}.get(len(pools))
        if expected_count is None or set(pools.values()) != {expected_count}:
            raise ValueError("gateway pool populations differ from the selected binding")
        contexts = {c.context_instance_id: c for c in plan.module_contexts}
        stages = {c.stage_instance_id: (c.logical_stage_id, lanes.get(c.lane_id)) for c in contexts.values()}
        if (len(plan.module_contexts) != 24 or len(contexts) != 24 or len(stages) != 24 or "" in stages
                or set(stages.values()) != {(s, w) for w in workers for s in ("acl0", "acl1", "nat", "qos")}):
            raise ValueError("gateway module population is incomplete")
        domains = {d.module_id: d.context_instance_ids for d in plan.module_context_domains}
        if len(plan.module_context_domains) != 3:
            raise ValueError("gateway requires three module context domains")
        for module, names in (("acl", {"acl0", "acl1"}), ("nat44", {"nat"}), ("qos", {"qos"})):
            expected_contexts = {key for key, value in contexts.items() if value.logical_stage_id in names}
            members = domains.get(f"kinetum.{module}", ())
            if len(members) != len(expected_contexts) or set(members) != expected_contexts:
                raise ValueError("gateway context membership differs from the stage instances")
        domain_ids = domains["kinetum.nat44"]
        owners = tuple(lanes[contexts[c].lane_id] for c in domain_ids)
        if len(owners) != 6 or set(owners) != workers or any(
                contexts[c].logical_stage_id != "nat" for c in domain_ids):
            raise ValueError("gateway translation owners differ from their context ordinals")
        edges = {}
        for edge in plan.boundaries:
            if edge.source not in stages or edge.destination not in stages:
                raise ValueError("gateway handoff references an unknown stage")
            source, sender = stages[edge.source]
            destination, receiver = stages[edge.destination]
            if (source not in ("acl0", "acl1") or destination != "nat" or sender == receiver
                    or (sender, receiver) != (edge.sender_worker_id, edge.receiver_worker_id)
                    or (edge.data_capacity, edge.hold_capacity) != (256, 256)):
                raise ValueError("gateway handoff differs from the compiled stage ownership")
            edges[edge.boundary_id] = (WAN[0] if source == "acl0" else WAN[1], sender, receiver)
        if len(plan.boundaries) != 60 or len(edges) != 60 or len(set(edges.values())) != 60:
            raise ValueError("gateway requires all 60 directed handoffs")
        return cls({k: v for k, v in queues.items() if k[0] in WAN}, owners, domain_ids, edges)


@dataclass(frozen=True)
class Mapping:
    """One observed outbound translation with a unique private source."""

    request: Datagram
    translated: Datagram
    owner: str

    def reply(self, marker: bytes) -> Datagram:
        """Target the actual public endpoint observed on the wire."""
        return self.translated.reverse(marker)


def check_gateway_bindings(plan: PlanTopologyMetadata, metadata: dict) -> GatewayPaths:
    """Match the selected storage and every reported input to the packed gateway."""
    rows = metadata["worker_topology"]["bindings"]["rows"]
    plan.check_storage(StorageProfile(metadata["storage_profile"]))
    plan.check_input_bindings(rows)
    require_full_records(rows)
    return GatewayPaths.from_plan(plan)


def require_full_records(rows: list[dict]) -> None:
    """Require a full provider record for every handoff-capable gateway input."""
    inputs = [item for row in rows for item in row["inputs"]]
    if len(rows) != 6 or len(inputs) != 12 or any("local_egress" in item for item in inputs):
        raise ValueError("gateway requires twelve full-record receivers")


def counters(stats: StatsResult) -> dict:
    """Take a drained observation without conflating queued work with delivered packets."""
    if len(stats.port_stats) != 3 or any(
            p.observation_state != "PROVIDER_OBSERVATION_STATE_AVAILABLE_EXACT" for p in stats.port_stats):
        raise ValueError("gateway needs exact NIC counters")
    refusal = {"nat44.packets_dropped", "nat44.inbound_misses", "nat44.allocation_failures", "nat44.sessions_expired"}
    failures = [s for s in stats.module_counter_stats if s.name in refusal]
    nat_errors = sum(s.value for s in failures)
    if (len({(s.context_instance_id, s.name) for s in failures}) != 6 * len(refusal)
            or stats.first_protocol_fault is not None or any(stats.protocol_fault_counts.values())):
        raise ValueError("gateway counters are incomplete or the protocol reported a fault")
    return {
        "generation": stats.runtime_generation, "plan": stats.transition_plan_content_hash,
        "epoch": stats.active_epoch, "time": stats.collection_monotonic_ns,
        "snapshot": stats.active_snapshot_id, "revision": stats.active_revision,
        "nic_rx": sum(p.rx_packets for p in stats.port_stats), "nic_tx": sum(p.tx_packets for p in stats.port_stats),
        "nat_errors": nat_errors,
        "rx": stats.rx_packets, "tx": stats.tx_packets, "drops": stats.dropped_packets,
        "missed": sum(p.rx_missed for p in stats.port_stats),
        "errors": sum(p.rx_errors + p.tx_errors + p.rx_no_buffer for p in stats.port_stats),
        "streams": {s.io_stream_id: s.packets for s in stats.stream_stats if s.direction == "rx"},
        "enqueued": {b.boundary_id: b.data_enqueued_sequence for b in stats.boundary_epoch_stats},
        "edges": drained_sequences(stats),
        "sessions": {s.context_instance_id: s.value for s in stats.module_counter_stats
                     if s.name == "nat44.sessions_created"},
    }


def increments(before: dict, after: dict) -> dict[str, int]:
    """Require complete monotonic counter membership and return every delta, including zero."""
    if before.keys() != after.keys():
        raise ValueError("counter membership changed during traffic")
    return {k: require_int(v, k, minimum=require_int(before[k], k, minimum=0)) - before[k]
            for k, v in after.items()}


def conserve(first: dict, last: dict, count: int, *, transition: bool = False) -> None:
    """Require exactly one ingress and one egress observation per packet in the same generation."""
    for record in (first, last):
        if record["enqueued"] != record["edges"]:
            raise ValueError("gateway counter baseline contains queued DATA")
    if ((first["generation"], first["plan"]) != (last["generation"], last["plan"])
            or (not transition and any(first[k] != last[k] for k in ("epoch", "revision", "snapshot")))
            or require_int(last["time"], "final time", minimum=1)
            <= require_int(first["time"], "start time", minimum=1)):
        raise ValueError("gateway sample identity or time changed")
    if transition and first["sessions"] != last["sessions"]:
        raise ValueError("session population changed during Apply")
    forwarded = ("rx", "tx", "nic_rx", "nic_tx")
    for name in (*forwarded, "drops", "missed", "errors", "nat_errors"):
        start = require_int(first[name], name, minimum=0)
        if require_int(last[name], name, minimum=start) - start != (count if name in forwarded else 0):
            raise ValueError(f"gateway packet conservation failed at {name}")


def learn(probes: list, paths: GatewayPaths, policy: str) -> list[Mapping]:
    """Validate candidate sessions and recover each public endpoint from captured traffic."""
    ranges = public_ranges(policy)
    seen = set()
    markers = set()
    mappings = []
    for leg in probes:
        sent, observed = exchange_frames(leg, "outbound", WAN[0])
        if len(sent) != 64 or sent[0].payload[:16] in markers:
            raise ValueError("candidate exchanges are incomplete or repeated")
        markers.add(sent[0].payload[:16])
        for request in sent:
            if request.payload != sent[0].payload[:16] + bytes([len(mappings)]) + bytes(15):
                raise ValueError("candidate identity does not match the wire request")
            if request.endpoints() != [CLIENT, SERVER, FIRST_PORT + len(mappings), SERVICE_PORT]:
                raise ValueError("unexpected original UDP population")
            mapped = observed[request.payload]
            check_translation(request, mapped, ranges)
            endpoint = (mapped.source_ip, mapped.source_port)
            if endpoint in seen:
                raise ValueError("independent candidates share a translation")
            seen.add(endpoint)
            mappings.append(Mapping(request, mapped, paths.owners[mapped.source_port % len(paths.owners)]))
    if len(mappings) != CANDIDATE_COUNT or len(probes) != 3:
        raise ValueError("incomplete candidate population")
    return mappings


def batches(mappings: list[Mapping]):
    """Issue at most one probe per distinct destination worker in a counter interval."""
    groups = defaultdict(list)
    for mapping in mappings:
        groups[mapping.owner].append(mapping)
    for i in range(max(map(len, groups.values()))):
        yield [values[i] for values in groups.values() if i < len(values)]


def observe_replies(leg: dict, mappings: list[Mapping], paths: GatewayPaths, port: str,
                    before: dict) -> list[tuple[str, Mapping]]:
    """Attribute one reply per NAT owner using exact changes in the destination's DATA inputs."""
    after = leg["after"]
    conserve(before, after, len(mappings))
    sent, observed = exchange_frames(leg["wire"], "return", port)
    if set(before["edges"]) != set(paths.edges) or before["sessions"] != after["sessions"]:
        raise ValueError("probe lost an expected boundary")
    sources = {}
    for edge, count in increments(before["edges"], after["edges"]).items():
        if count:
            wan, sender, owner = paths.edges[edge]
            if wan != port or count != 1 or owner in sources:
                raise ValueError("ambiguous handoff during reply discovery")
            sources[owner] = sender
    if set(sources) != {m.owner for m in mappings} or len(sent) != len(mappings):
        raise ValueError("incomplete remote owner coverage")
    for request, mapping in zip(sent, mappings, strict=True):
        if (request != mapping.reply(request.payload)
                or observed[request.payload] != mapping.request.reverse(request.payload)):
            raise ValueError("candidate reply did not restore its exact private endpoint")
    expected = Counter(paths.receivers[port, worker] for worker in sources.values())
    if increments(before["streams"], after["streams"]) != {k: expected[k] for k in paths.receivers.values()}:
        raise ValueError("receive queues disagree with observed handoffs")
    return [(sources[m.owner], m) for m in mappings]


def choose_sessions(observations: list[tuple[str, Mapping]]) -> list[tuple[str, Mapping]]:
    """Select a complete directed set plus the first two disjoint extra pairs."""
    pairs = defaultdict(list)
    for sender, mapping in observations:
        pairs[mapping.owner, sender].append(mapping)
    if len(pairs) != 30:
        raise ValueError("reply probes did not cover every remote worker pair")
    ordered = sorted(pairs)
    for group in pairs.values():
        group.sort(key=lambda m: (ipaddress.IPv4Address(m.translated.source_ip), m.translated.source_port))
    eligible = [key for key in ordered if len(pairs[key]) > 1]
    extra = next((a for a in combinations(eligible, 2) if len(set(a[0] + a[1])) == 4), None)
    if extra is None:
        raise ValueError("reply probes cannot balance the complete worker set")
    return [(key[1], pairs[key][0]) for key in ordered] + [(key[1], pairs[key][1]) for key in extra]


def flow_population(chosen: list[tuple[str, Mapping]], paths: GatewayPaths, pps: int) -> tuple[list, dict]:
    """Build directional tuples and each lane's overlap rate from the selected membership."""
    tuples = [m.request.endpoints() for _, m in chosen] + [m.reply(b"").endpoints() for _, m in chosen]
    counts = Counter(worker for sender, m in chosen for worker in (sender, m.owner))
    if len(tuples) != 64 or sorted(counts.values()) != [10, 10, 11, 11, 11, 11]:
        raise ValueError("unbalanced reciprocal population")
    return tuples, {stream: pps * counts[owner] / 64 for (_, owner), stream in paths.receivers.items()}


def verify_markers(frames: list, chosen: list, size: int, mark: int, previous: dict | None = None) -> dict:
    """Verify sampled tuples, ordered marks and monotonic sequence numbers per WAN and direction."""
    if len(frames) != 4 * len(MARKER_IDS):
        raise ValueError("incomplete gateway policy sample")
    last = dict(previous or {})
    for index, value in enumerate(frames):
        # One capture per direction and input. Both WANs use the same first session.
        frame = bytes.fromhex(require_string(value, "policy marker"))
        packet = decode_frame(frame)
        payload = packet.payload
        seq = int.from_bytes(payload[7:11], "big")
        identity = int.from_bytes(payload[13:17], "big")
        expected = MARKER_IDS[index // 4]
        mapping = chosen[0][1]
        result = mapping.translated if (expected - 1) % 64 < len(chosen) else mapping.request.reverse(b"")
        if ((identity, len(frame), frame[15] >> 2) != (expected, size, mark)
                or packet.endpoints() != result.endpoints()
                or payload[:7] != b"KINETUM" or payload[11:13] != b"\x00\x01"):
            raise ValueError("gateway marker identity, checksum, translation or DSCP differs")
        if identity in last:
            distance = (seq - last[identity]) & 0xffffffff
            if not 0 < distance < 1 << 31 or (index % 4 and distance != 1):
                raise ValueError("gateway marker sequence regressed or skipped")
        last[identity] = seq
    return last


def verify_originals(leg: dict, chosen: list[tuple[str, Mapping]], paths: GatewayPaths, wan: str,
                     before: dict) -> None:
    """Require the same learned mapping and local input owner on both original paths."""
    sent, observed = exchange_frames(leg["wire"], "outbound", wan)
    after = leg["after"]
    conserve(before, after, len(chosen))
    expected = Counter()
    for packet, (_, mapping) in zip(sent, chosen, strict=True):
        actual = observed[packet.payload]
        if packet.endpoints() != mapping.request.endpoints() or actual.endpoints() != mapping.translated.endpoints():
            raise ValueError("original flow changed its translation on the selected WAN")
        expected[paths.receivers[wan, mapping.owner]] += 1
    if (increments(before["streams"], after["streams"]) != {k: expected[k] for k in paths.receivers.values()}
            or before["edges"] != after["edges"] or before["sessions"] != after["sessions"]):
        raise ValueError("original path no longer reaches the expected local owner")


def drained_sequences(stats: StatsResult) -> dict[str, int]:
    """Record only a drained DATA prefix, independently of earlier traffic on the channel."""
    edges = stats.boundary_epoch_stats
    sequences = {b.boundary_id: b.data_dequeued_sequence for b in edges}
    if len(sequences) != len(edges) or any(b.data_enqueued_sequence != b.data_dequeued_sequence for b in edges):
        raise ValueError("gateway DATA observation has queued work or duplicate channels")
    return sequences


def check_idle_sequences(proof: dict, cuts: dict, old: dict, new: dict) -> None:
    """Require unchanged sequences across the whole ordinary epoch, including the drained tail."""
    require_exact_keys(proof, {"start", "end", "num_flows"}, "ordinary gateway evidence")
    if len(cuts) != 60:
        raise ValueError("ordinary gateway requires the complete channel set")
    for name in ("start", "end"):
        if any(increments(cuts, require_object(proof[name], name)).values()):
            raise ValueError("ordinary gateway epoch transferred packets between workers")
    for phase in (old, new):
        if any(sample.get("dequeued") != cuts for sample in (phase["barrier"], *phase["samples"])):
            raise ValueError("ordinary gateway traffic moved through a DATA channel")


def session_lifetime(policy: str) -> int:
    """Read the initial UDP session lifetime for commissioning and scored drain."""
    config = parse_exact_json_object(policy, "gateway NAT policy")
    return require_int(config["session_timeout_s"], "session lifetime", minimum=1)


def require_empty(first: dict) -> None:
    """Refuse to commission a gateway that already received traffic or created sessions."""
    if (first["rx"] or first["tx"] or any(first["edges"].values())
            or any(first["streams"].values()) or first["nat_errors"]):
        raise ValueError("occupied traffic requires a fresh packet and session population")
    if len(first["sessions"]) != 6 or any(first["sessions"].values()):
        raise ValueError("gateway requires six empty translation owners")


def check_fill(proof: dict, paths: GatewayPaths, port_ids: list[int], egress: list[int]) -> None:
    """Reconcile the initial fill before sending any further packets."""
    first, filled = proof["empty"], proof["filled"]
    require_empty(first)
    counts = port_counter_totals(proof["fill"], sorted(port_ids + egress), port_ids, egress)
    if tuple(map(tuple, proof["ranges"])) != FILL_RANGES:
        raise ValueError("unexpected fill ranges")
    sent_on_first = (proof["fill"]["port_counter_final"][str(port_ids[0])]["opackets"]
                     - proof["fill"]["port_counter_baseline"][str(port_ids[0])]["opackets"])
    if sent_on_first != FILL_COUNT:
        raise ValueError("setup used a different tester port")
    if (counts != (FILL_COUNT, FILL_COUNT) or proof["fill"]["action"] != "prime_udp"
            or proof["fill"]["ok"] is not True or proof["fill"]["pgid_demand"] != 0
            or hashlib.sha256(proof["policy"].encode()).hexdigest() != proof["policy_hash"]):
        raise ValueError("incorrect preparation traffic")
    conserve(first, filled, FILL_COUNT)
    created = increments(first["sessions"], filled["sessions"])
    fill_by_owner = increments(first["streams"], filled["streams"])
    if (first["edges"] != filled["edges"] or set(fill_by_owner) != set(paths.receivers.values())
            or sum(fill_by_owner.values()) != FILL_COUNT):
        raise ValueError("gateway fill did not stay on the selected ingress queues")
    if set(created) != set(paths.contexts) or sum(created.values()) != FILL_COUNT or not all(created.values()):
        raise ValueError("NAT connection population differs from the fill")
    for context, worker in zip(paths.contexts, paths.owners, strict=True):
        if fill_by_owner[paths.receivers[WAN[0], worker]] != created[context]:
            raise ValueError("session admission differs from the delivered fill on an owner")


def check_candidates(proof: dict, paths: GatewayPaths) -> list[Mapping]:
    """Require every learned public endpoint to agree with actual local session creation."""
    filled, ready = proof["filled"], proof["ready"]
    mappings = learn(proof["requests"], paths, proof["policy"])
    conserve(filled, ready, len(mappings))
    expected = Counter(m.owner for m in mappings)
    added = increments(filled["sessions"], ready["sessions"])
    received = increments(filled["streams"], ready["streams"])
    if filled["edges"] != ready["edges"] or sum(received.values()) != len(mappings):
        raise ValueError("candidate original traffic disagrees with the receive queues or handoffs")
    for context, worker in zip(paths.contexts, paths.owners, strict=True):
        if added[context] != expected[worker] or received[paths.receivers[WAN[0], worker]] != expected[worker]:
            raise ValueError("candidate observations disagree with actual NAT owners")
    return mappings


def check_preparation(proof: dict, paths: GatewayPaths, port_ids: list[int], egress: list[int]) -> list:
    """Rebuild the complete selected population, rejecting any unaccounted preparation traffic."""
    ready = proof["ready"]
    check_fill(proof, paths, port_ids, egress)
    mappings = check_candidates(proof, paths)
    before = ready
    observed = []
    for leg, batch in zip(proof["discovery"], batches(mappings), strict=True):
        observed.extend(observe_replies(leg, batch, paths, WAN[0], before))
        before = leg["after"]
    selected = choose_sessions(observed)
    for port in WAN:
        originals = proof["originals"][port]
        verify_originals(originals, selected, paths, port, before)
        before = originals["after"]
        for leg, batch in zip(proof["checks"][port], batches([m for _, m in selected]), strict=True):
            actual = observe_replies(leg, batch, paths, port, before)
            if any(pair not in selected for pair in actual):
                raise ValueError("the two WANs disagree on a return route")
            before = leg["after"]
    conserve(before, proof["start"], 0)
    if before["edges"] != proof["start"]["edges"] or ready["sessions"] != proof["start"]["sessions"]:
        raise ValueError("session or queue state changed before the scored baseline")
    return selected


def check_scored(root: Path, proof: dict, plan: PlanTopologyMetadata, generation: int, rate: int,
                 window: tuple[float, int] | None, sidecar: dict, traffic: str) -> dict[str, float]:
    """Reconcile both traffic populations and return measured lane targets for occupied traffic."""
    metadata = read_run_object(root / "run_metadata.json")
    validate_run_metadata(metadata)
    ports = recorded_trex_ports(metadata)
    inputs = [{"logical_name": name, "port_id": ports[name]} for name in WAN]
    ingress = [x["port_id"] for x in inputs]
    output = [ports["lan0"]]
    paths = check_gateway_bindings(plan, metadata)
    if (metadata["epoch_traffic"] != traffic or metadata["stream_topology"] != "rx_rss_6"
            or metadata["worker_topology"]["runtime_generation"] != generation
            or metadata["plan_file"] != str(root / "runtime_bundle" / "configs" / "plan.pbtxt")
            or metadata["traffic_endpoint"]["trex_identity"] != sidecar["trex_identity"]):
        raise ValueError("gateway measurements belong to another deployment")
    if (sidecar["ok"] is not True or sidecar["action"] != "generation_finish"
            or sidecar["ingress_ports"] != ingress or sidecar["egress_ports"] != output
            or window not in (None, (sidecar["initial_duration_s_requested"], sidecar["requested_overlap_window_ms"]))):
        raise ValueError("gateway traffic, tester or placement changed")
    flows = 64 if traffic == "occupied" else require_int(
        proof["num_flows"], "ordinary flows", minimum=CONSTANTS.RSS_MIN_NUM_FLOWS, maximum=65536 - 10000,
    )
    demand = generation_pgid_layout(len(inputs), flows)["demand"]
    if (require_int(sidecar["pgid_demand"], "PGID count", minimum=1) != demand
            or require_int(sidecar["target_pps"], "target traffic rate", minimum=1) != rate):
        raise ValueError("gateway PGIDs or rate differ from the requested population")
    require_trex_capacity(sidecar["trex_identity"], output, demand)
    sent, received = port_counter_totals(sidecar, sorted(ports.values()), ingress, output)
    generation_expected_count(sidecar, rate)
    if traffic == "ordinary":
        require_generation_delivery(sidecar, inputs, flows, rate, INITIAL_GENERATION_TAG, NEXT_GENERATION_TAG)
        return {}
    if proof["fill"]["trex_identity"] != sidecar["trex_identity"]:
        raise ValueError("gateway tester changed after preparation")
    require_int(proof["size"], "gateway packet size", minimum=64, maximum=9000)
    selected = check_preparation(proof, paths, ingress, output)
    tuples, targets = flow_population(selected, paths, rate)
    previous = verify_markers(proof["old"], selected, proof["size"], 10)
    verify_markers(proof["new"], selected, proof["size"], 20, previous)
    require_generation_delivery(
        sidecar, inputs, flows, rate, INITIAL_GENERATION_TAG, NEXT_GENERATION_TAG, tuples=tuples,
    )
    initial, final = proof["start"], proof["end"]
    if (not sent or received != sent or initial["generation"] != generation
            or base64.b64decode(initial["plan"], validate=True).hex() != plan.content_hash):
        raise ValueError("occupied gateway requires exact delivery within one generation")
    conserve(initial, final, sent, transition=True)
    if final["time"] - proof["empty"]["time"] >= session_lifetime(proof["policy"]) * 1_000_000_000:
        raise ValueError("gateway population outlived the admitted session window")
    expected_edges = Counter()
    expected_queues = Counter()
    per_port = Counter()
    edge_ids = {v: k for k, v in paths.edges.items()}
    for row in sidecar["generation_pgid_stats"].values():
        index = row["flow_id"]
        reply_sender, mapping = selected[index % 32]
        port = row["logical_name"]
        per_port[port] += row["tx_pkts"]
        sender = mapping.owner if index < 32 else reply_sender
        expected_queues[paths.receivers[port, sender]] += row["tx_pkts"]
        if index >= 32:
            expected_edges[edge_ids[port, sender, mapping.owner]] += row["tx_pkts"]
    for wan in WAN:
        key = str(ports[wan])
        total = sidecar["port_counter_final"][key]["opackets"] - sidecar["port_counter_baseline"][key]["opackets"]
        if total != per_port[wan] or any(12 * expected_queues[paths.receivers[wan, w]] < total for w in paths.owners):
            raise ValueError("scored ingress count or receive balance differs from PGID delivery")
    if (increments(initial["streams"], final["streams"]) != dict(expected_queues)
            or increments(initial["edges"], final["edges"]) != dict(expected_edges)
            or len(expected_edges) != 60 or min(expected_edges.values()) <= 0):
        raise ValueError("gateway transfers disagree with the selected packet population")
    return targets


def check_gateway_epoch(root: Path, evidence: dict, plan: PlanTopologyMetadata, sidecar: dict, window) -> None:
    """Match the admitted WAN traffic to the recorded Apply and its exact DATA movements."""
    traffic = "occupied" if "occupied" in evidence else "ordinary"
    proof = require_object(evidence[traffic], "gateway traffic proof")
    if traffic == "occupied":
        require_exact_keys(proof, {
            "empty", "fill", "filled", "requests", "discovery", "checks", "originals", "ready", "start", "end",
            "old", "new", "cuts", "size", "policy", "policy_hash", "ranges",
        }, "occupied traffic proof")
    old, new = evidence["old"], evidence["new"]
    rate, = set(old["target_pps_by_port"].values())
    if rate != int(rate) or len(old["target_pps_by_port"]) != 2:
        raise ValueError("incorrect gateway port rate")
    targets = check_scored(root, proof, plan, old["identity"]["runtime_generation"], int(rate),
                           window, sidecar, traffic)
    if traffic == "ordinary":
        if old["target_pps_by_stream"] or new["target_pps_by_stream"]:
            raise ValueError("ordinary traffic cannot claim measured lane targets")
        return
    start, end = proof["start"], proof["end"]
    for observation, phase in ((start, old), (end, new)):
        if targets != phase["target_pps_by_stream"]:
            raise ValueError("gateway per-stream rates differ from measured membership")
        identity = phase["identity"]
        if (observation["epoch"], observation["snapshot"], observation["revision"]) != (
                identity["epoch"], identity["snapshot_id"], identity["revision"]):
            raise ValueError("gateway configuration differs from its load phase")
    check_cut_sequences(proof, old, new)


def check_cut_sequences(proof: dict, old: dict, new: dict) -> None:
    """Check both drains and the selected old and new intervals against the same per-edge cuts."""
    start, end = proof["start"], proof["end"]
    cuts = proof["cuts"]
    if start["enqueued"] != start["edges"] or end["enqueued"] != end["edges"]:
        raise ValueError("gateway scored interval has an undrained endpoint")
    if len(cuts) != 60 or len(end["edges"]) != 60:
        raise ValueError("incomplete gateway channel membership")
    require_exact_keys(cuts, set(start["edges"]), "gateway cuts")
    require_exact_keys(end["edges"], set(cuts), "final DATA sequences")
    for edge, first in start["edges"].items():
        if not first < require_int(cuts[edge], edge, minimum=0) < end["edges"][edge]:
            raise ValueError("a gateway channel was idle on one side of its CUT")
    for phase, lower, upper in ((old, start["edges"], cuts), (new, cuts, end["edges"])):
        if len(phase["samples"]) != CONSTANTS.EPOCH_LOAD_REQUIRED_INTERVALS + 1:
            raise ValueError("gateway needs three complete intervals on either side of Apply")
        prior = None
        for sample in phase["samples"]:
            current = require_object(sample["dequeued"], "gateway sequences")
            require_exact_keys(current, set(cuts), "gateway sequence members")
            for edge, value in current.items():
                require_int(value, edge, minimum=lower[edge], maximum=upper[edge])
            if prior is not None and not all(increments(prior, current).values()):
                raise ValueError("gateway interval lacks sustained DATA on every boundary")
            prior = current
