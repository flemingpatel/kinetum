"""Verify compiled queue ownership, storage and live per-stream observations."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional, Tuple

from ..results import StatsValidationResult
from ..config.profiles import StorageProfile, StreamTopologyProfile
from .gateway_epoch import GatewayPaths
from ..config.run import TestConfig
from ..plan_metadata import (
    PlanModuleContextDomainMetadata,
    PlanIoStreamMetadata,
    PlanPortMetadata,
    PlanSteeringProfileMetadata,
    PlanStorageDomainMetadata,
    PlanTopologyMetadata,
)
from ..control.telemetry import StatsResult


@dataclass(frozen=True)
class _IoPlanFacts:
    """Exact plan identities used by stream and storage evidence checks."""

    rx_ports: Tuple[PlanPortMetadata, ...]
    rx_streams: Tuple[PlanIoStreamMetadata, ...]
    tx_streams: Tuple[PlanIoStreamMetadata, ...]
    storage_domains: Tuple[PlanStorageDomainMetadata, ...]
    steering_profiles: Tuple[PlanSteeringProfileMetadata, ...]
    module_context_domains: Tuple[PlanModuleContextDomainMetadata, ...]


@dataclass(frozen=True)
class StreamEvidence:
    """Compare a selected workload with exact plan and counter identities."""

    config: TestConfig
    topology: PlanTopologyMetadata

    def _stream_topology_stats_required(self) -> bool:
        """Return whether selected stream or storage topology requires evidence."""
        return (
            self.config.binding.queues > 1
            or self.config.storage_profile == StorageProfile.PER_RX_QUEUE
        )

    @staticmethod
    def _required_stats_failure(message: str) -> StatsValidationResult:
        """Build a required stream-topology validation failure."""
        return StatsValidationResult(
            required=True,
            passed=False,
            message=message,
        )

    def plan_facts(self) -> _IoPlanFacts:
        """
        Validate and return plan facts for the selected physical stream/storage topology.

        This gate intentionally consumes emitted identities. It does not mirror
        Gluon's ID grammar, infer a provider from the harness profile, or
        hard-code one provider-instance/storage-domain spelling.
        """
        if self.topology is None:
            raise RuntimeError(
                "stream-topology validation requires parsed plan metadata"
            )
        self.topology.check_storage(self.config.storage_profile)
        if self.config.stream_topology == StreamTopologyProfile.RX_RSS_6:
            GatewayPaths.from_plan(self.topology)
        rss = self.config.binding.queues > 1
        expected_queues = tuple(range(self.config.binding.queues))

        port_by_name = {
            port.logical_name: port
            for port in self.topology.ports
        }
        missing_ports = [
            port.logical_name
            for port in self.config.backend.rx_ports
            if port.logical_name not in port_by_name
        ]
        if missing_ports:
            raise RuntimeError(
                "plan.ports[] missing RX topology ports: "
                + ", ".join(missing_ports)
            )
        rx_ports = tuple(
            port_by_name[port.logical_name]
            for port in self.config.backend.rx_ports
        )

        def streams_for(port: PlanPortMetadata, direction: str) -> Tuple[PlanIoStreamMetadata, ...]:
            """Resolve the exact authored queue identities for one selected port role."""
            streams = tuple(sorted(
                (
                    stream for stream in self.topology.io_streams
                    if stream.logical_port_id == port.logical_port_id
                    and stream.direction == direction
                ),
                key=lambda stream: (stream.driver_queue_id, stream.io_stream_id),
            ))
            queue_ids = tuple(stream.driver_queue_id for stream in streams)
            if queue_ids != expected_queues:
                raise RuntimeError(
                    f"stream topology requires exact driver queues {list(expected_queues)} for "
                    f"{port.logical_name}, got {list(queue_ids)}"
                )
            return streams

        rx_streams = tuple(
            stream for port in rx_ports
            for stream in streams_for(port, "IO_STREAM_DIRECTION_RX")
        )
        tx_streams = []
        for port in self.config.backend.tx_ports:
            if port.logical_name not in port_by_name:
                raise RuntimeError(f"plan.ports[] missing TX topology port: {port.logical_name}")
            tx_streams.extend(streams_for(port_by_name[port.logical_name], "IO_STREAM_DIRECTION_TX"))

        referenced_profile_ids = {
            stream.steering_profile_id
            for stream in rx_streams
        }
        if "" in referenced_profile_ids:
            raise RuntimeError(
                "plan contains an RX stream without steering identity"
            )

        profile_by_id = {
            profile.steering_profile_id: profile
            for profile in self.topology.steering_profiles
        }
        missing_profiles = sorted(
            referenced_profile_ids - profile_by_id.keys()
        )
        if missing_profiles:
            raise RuntimeError(
                "plan references missing steering profiles: "
                + ", ".join(missing_profiles)
            )
        for profile_id in sorted(referenced_profile_ids):
            profile = profile_by_id[profile_id]
            required_kind = "TRAFFIC_STEERING_KIND_RSS" if rss else "TRAFFIC_STEERING_KIND_NONE"
            if profile.kind != required_kind:
                raise RuntimeError(
                    "plan references a steering profile incompatible with the selected topology: "
                    f"{profile_id}"
                )
            assigned = {s.io_stream_id for s in rx_streams if s.steering_profile_id == profile_id}
            if set(profile.stream_ids) != assigned or len(profile.stream_ids) != len(assigned):
                raise RuntimeError(
                    "steering profile differs from selected RX streams: "
                    f"{profile_id}"
                )

        storage_by_id = {
            storage.storage_domain_id: storage
            for storage in self.topology.storage_domains
        }
        missing_storage = sorted({
            domain_id
            for stream in rx_streams
            for domain_id in stream.storage_domain_ids
            if domain_id not in storage_by_id
        })
        if missing_storage:
            raise RuntimeError(
                "plan references missing packet-storage domains: "
                + ", ".join(missing_storage)
            )

        return _IoPlanFacts(
            rx_ports=rx_ports,
            rx_streams=rx_streams,
            tx_streams=tuple(tx_streams),
            storage_domains=tuple(
                sorted(
                    self.topology.storage_domains,
                    key=lambda storage: storage.storage_domain_id,
                )
            ),
            steering_profiles=tuple(
                sorted(
                    (
                        profile
                        for profile in self.topology.steering_profiles
                        if profile.kind == "TRAFFIC_STEERING_KIND_RSS"
                    ),
                    key=lambda profile: profile.steering_profile_id,
                )
            ),
            module_context_domains=tuple(
                sorted(
                    self.topology.module_context_domains,
                    key=lambda domain: domain.module_id,
                )
            ),
        )

    def _validate_io_stream_stats(
        self,
        stats: StatsResult,
        expected_streams: Tuple[PlanIoStreamMetadata, ...],
    ) -> Optional[StatsValidationResult]:
        """Validate software transfers and rejections for exact compiled streams."""
        stream_by_id = {
            stream.io_stream_id: stream
            for stream in stats.stream_stats
        }

        missing = [
            stream.io_stream_id
            for stream in expected_streams
            if stream.io_stream_id not in stream_by_id
        ]
        if missing:
            return self._required_stats_failure(
                "missing expected stream stats: " + ", ".join(missing),
            )

        if len(stats.stream_stats) != len(stream_by_id) or len(stream_by_id) != len(expected_streams):
            return self._required_stats_failure("duplicate or foreign stream stats")
        owners = {worker.worker_id: worker.worker_index for worker in self.topology.workers}
        bad_streams = []
        for expected in expected_streams:
            observed = stream_by_id[expected.io_stream_id]
            if observed.worker_index != owners.get(expected.owning_worker_id):
                bad_streams.append(f"{expected.io_stream_id} has the wrong receiving worker")
            if observed.logical_port_id != expected.logical_port_id:
                bad_streams.append(
                    f"{expected.io_stream_id} logical_port_id="
                    f"{observed.logical_port_id}"
                )
            direction = {
                "IO_STREAM_DIRECTION_RX": "rx",
                "IO_STREAM_DIRECTION_TX": "tx",
            }[expected.direction]
            if observed.direction != direction:
                bad_streams.append(
                    f"{expected.io_stream_id} direction={observed.direction}"
                )
            if observed.driver_queue_id != expected.driver_queue_id:
                bad_streams.append(
                    f"{expected.io_stream_id} driver_queue_id="
                    f"{observed.driver_queue_id}"
                )
            if observed.published_monotonic_ns <= 0:
                bad_streams.append(f"{expected.io_stream_id} has no owner publication")
            if observed.packets is None or observed.packets < 0 or (direction == "rx" and observed.packets == 0):
                bad_streams.append(f"{expected.io_stream_id} packets={observed.packets}")
            if observed.bytes is None or observed.rejected_packets is None:
                bad_streams.append(f"{expected.io_stream_id} omitted software counters")
            elif observed.rejected_packets != 0:
                bad_streams.append(f"{expected.io_stream_id} rejected_packets={observed.rejected_packets}")

        if bad_streams:
            return self._required_stats_failure(
                "invalid stream evidence: " + ", ".join(bad_streams),
            )
        return None

    def _validate_rss_stream_balance(
        self,
        stats: StatsResult,
        expected_ports: Tuple[PlanPortMetadata, ...],
        expected_streams: Tuple[PlanIoStreamMetadata, ...],
    ) -> Optional[StatsValidationResult]:
        """
        Validate that RSS did not collapse a logical port onto one RX stream.

        Each observed queue must carry at least half of an equal share of its port's packets.
        """
        stream_by_id = {
            stream.io_stream_id: stream
            for stream in stats.stream_stats
        }
        bad_balance = []

        for port in expected_ports:
            expected_ids = [
                stream.io_stream_id
                for stream in expected_streams
                if stream.logical_port_id == port.logical_port_id
            ]
            denominator = 2 * len(expected_ids)
            observed_packets = [
                stream_by_id[stream_id].packets
                for stream_id in expected_ids
                if stream_id in stream_by_id
            ]
            if any(value is None for value in observed_packets):
                bad_balance.append(f"{port.logical_name} counters unavailable")
                continue
            total_packets = sum(value for value in observed_packets if value is not None)
            if total_packets <= 0:
                bad_balance.append(f"{port.logical_name} total_packets=0")
                continue

            for stream_id in expected_ids:
                stream = stream_by_id.get(stream_id)
                if stream is None or stream.packets is None:
                    continue
                share = stream.packets / total_packets
                if stream.packets * denominator < total_packets:
                    bad_balance.append(
                        f"{stream_id} share={share:.3f} "
                        f"packets={stream.packets} total={total_packets} "
                        f"min_share={1 / denominator:.3f}"
                    )

        if bad_balance:
            return self._required_stats_failure(
                "unbalanced RX stream distribution: " + ", ".join(bad_balance),
            )
        return None

    def _validate_storage_domain_stats(
        self,
        stats: StatsResult,
        expected_domains: Tuple[PlanStorageDomainMetadata, ...],
    ) -> Optional[StatsValidationResult]:
        """Validate exact packet-storage capacity for every selected domain."""
        storage_by_id = {
            storage.storage_domain_id: storage
            for storage in stats.storage_domain_stats
        }
        expected_ids = {
            storage.storage_domain_id
            for storage in expected_domains
        }
        missing = sorted(expected_ids - storage_by_id.keys())
        if missing:
            return self._required_stats_failure(
                "missing expected packet-storage-domain stats: "
                + ", ".join(missing),
            )
        if set(storage_by_id) != expected_ids:
            return self._required_stats_failure(
                "packet-storage-domain stats identities differ from plan: "
                f"expected {sorted(expected_ids)}, "
                f"got {sorted(storage_by_id)}",
            )

        bad_domains = []
        for expected in expected_domains:
            observed = storage_by_id[expected.storage_domain_id]
            if observed.host_numa_node != expected.host_numa_node:
                bad_domains.append(
                    f"{observed.storage_domain_id} host_numa_node="
                    f"{observed.host_numa_node} expected="
                    f"{expected.host_numa_node}"
                )
            if observed.buffer_count != expected.buffer_count:
                bad_domains.append(
                    f"{observed.storage_domain_id} buffers="
                    f"{observed.buffer_count} expected={expected.buffer_count}"
                )
            if observed.required_min_buffers <= 0:
                bad_domains.append(
                    f"{observed.storage_domain_id} required_min_buffers="
                    f"{observed.required_min_buffers}"
                )
            if observed.buffer_count < observed.required_min_buffers:
                bad_domains.append(
                    f"{observed.storage_domain_id} buffers="
                    f"{observed.buffer_count} required_min_buffers="
                    f"{observed.required_min_buffers}"
                )
            if observed.safety_margin <= 0:
                bad_domains.append(
                    f"{observed.storage_domain_id} safety_margin="
                    f"{observed.safety_margin}"
                )
            if observed.observation_state not in (
                "PROVIDER_OBSERVATION_STATE_AVAILABLE_EXACT",
                "PROVIDER_OBSERVATION_STATE_AVAILABLE_APPROXIMATE",
            ):
                bad_domains.append(
                    f"{observed.storage_domain_id} observation_state="
                    f"{observed.observation_state}"
                )
            if observed.available is None or observed.available <= 0:
                bad_domains.append(
                    f"{observed.storage_domain_id} available="
                    f"{observed.available}"
                )
            if observed.in_use is None or observed.in_use < 0:
                bad_domains.append(
                    f"{observed.storage_domain_id} in_use={observed.in_use}"
                )
        if bad_domains:
            return self._required_stats_failure(
                "invalid packet-storage-domain evidence: "
                + ", ".join(bad_domains),
            )
        return None

    def _validate_port_stats(
        self,
        stats: StatsResult,
        expected_ports: Tuple[PlanPortMetadata, ...],
    ) -> Optional[StatsValidationResult]:
        """Validate exact provider counters for the selected logical RX ports."""
        port_by_name = {
            port.logical_name: port
            for port in stats.port_stats
        }
        missing = [
            expected.logical_name
            for expected in expected_ports
            if expected.logical_name not in port_by_name
        ]
        if missing:
            return self._required_stats_failure(
                "missing expected RX port stats: " + ", ".join(missing),
            )

        bad_ports = []
        for expected in expected_ports:
            observed = port_by_name[expected.logical_name]
            if observed.logical_port_id != expected.logical_port_id:
                bad_ports.append(
                    f"{observed.logical_name} logical_port_id="
                    f"{observed.logical_port_id}"
                )
            if (
                observed.io_driver_instance_id
                != expected.io_driver_instance_id
            ):
                bad_ports.append(
                    f"{observed.logical_name} io_driver_instance_id="
                    f"{observed.io_driver_instance_id}"
                )
            if observed.driver_port_id != expected.driver_port_id:
                bad_ports.append(
                    f"{observed.logical_name} "
                    f"driver_port_id={observed.driver_port_id}"
                )
            if (
                observed.observation_state
                != "PROVIDER_OBSERVATION_STATE_AVAILABLE_EXACT"
            ):
                bad_ports.append(
                    f"{observed.logical_name} observation_state="
                    f"{observed.observation_state}"
                )
            if observed.rx_packets is None or observed.rx_packets <= 0:
                bad_ports.append(
                    f"{observed.logical_name} rx_packets={observed.rx_packets}"
                )
            if observed.rx_missed is None or observed.rx_missed != 0:
                bad_ports.append(
                    f"{observed.logical_name} rx_missed={observed.rx_missed}"
                )
            if observed.rx_errors is None or observed.rx_errors != 0:
                bad_ports.append(
                    f"{observed.logical_name} rx_errors={observed.rx_errors}"
                )
            if observed.tx_errors is None or observed.tx_errors != 0:
                bad_ports.append(
                    f"{observed.logical_name} tx_errors={observed.tx_errors}"
                )
            if observed.rx_no_buffer is None or observed.rx_no_buffer != 0:
                bad_ports.append(
                    f"{observed.logical_name} rx_no_buffer="
                    f"{observed.rx_no_buffer}"
                )

        if bad_ports:
            return self._required_stats_failure(
                "invalid RX port evidence: " + ", ".join(bad_ports),
            )
        return None

    def _validate_rss_steering_stats(
        self,
        stats: StatsResult,
        expected_profiles: Tuple[PlanSteeringProfileMetadata, ...],
    ) -> Optional[StatsValidationResult]:
        """Validate RSS traffic-steering profile evidence for every selected input."""
        rss_profiles = [
            profile for profile in stats.traffic_steering_stats
            if profile.kind == "rss"
        ]
        expected_profile_count = len(expected_profiles)
        if len(rss_profiles) != expected_profile_count:
            return self._required_stats_failure(
                "expected "
                f"{expected_profile_count} RSS steering profiles, got "
                f"{len(rss_profiles)}",
            )

        expected_by_id = {
            profile.steering_profile_id: profile
            for profile in expected_profiles
        }
        bad_profiles = []
        for observed in rss_profiles:
            expected = expected_by_id.get(observed.steering_profile_id)
            if expected is None:
                continue
            if tuple(observed.io_stream_ids) != expected.stream_ids:
                bad_profiles.append(
                    f"{observed.steering_profile_id} stream_ids="
                    f"{observed.io_stream_ids} expected="
                    f"{expected.stream_ids}"
                )
        if bad_profiles:
            return self._required_stats_failure(
                "invalid RSS steering evidence: " + ", ".join(bad_profiles),
            )

        observed_profile_ids = {
            profile.steering_profile_id
            for profile in rss_profiles
        }
        expected_profile_ids = set(expected_by_id)
        if observed_profile_ids != expected_profile_ids:
            return self._required_stats_failure(
                "unexpected RSS steering profiles: expected "
                f"{sorted(expected_profile_ids)}, got {sorted(observed_profile_ids)}",
            )
        return None

    def _validate_module_context_domains(
        self,
        stats: StatsResult,
        expected_domains: Tuple[PlanModuleContextDomainMetadata, ...],
    ) -> Optional[StatsValidationResult]:
        """Compare complete module populations and their ordinal order with the plan."""
        observed = {
            domain.module_id: tuple(domain.context_instance_ids)
            for domain in stats.module_context_domains
        }
        expected = {
            domain.module_id: domain.context_instance_ids
            for domain in expected_domains
        }
        if len(observed) != len(stats.module_context_domains) or observed != expected:
            return self._required_stats_failure(
                f"module-context domains differ from plan: expected {expected}, got {observed}",
            )
        return None

    def validate(
        self,
        stats: StatsResult,
    ) -> StatsValidationResult:
        """
        Validate stats-backed evidence for the selected stream topology.

        Multi-queue deployments require complete RSS ownership and balance.
        Separate storage requires pressure evidence for every RX domain.
        """
        if not self._stream_topology_stats_required():
            return StatsValidationResult(
                required=False,
                passed=True,
                message="stream-topology stats validation not required",
            )

        if not stats.success:
            return StatsValidationResult(
                required=True,
                passed=False,
                message="DP stats query failed before stream-topology validation",
            )

        expected = self.plan_facts()

        validations = [
            self._validate_io_stream_stats(stats, expected.rx_streams + expected.tx_streams),
            self._validate_storage_domain_stats(
                stats,
                expected.storage_domains,
            ),
            self._validate_port_stats(stats, expected.rx_ports),
            self._validate_module_context_domains(stats, expected.module_context_domains),
        ]
        if self.config.binding.queues > 1:
            # The occupied trial checks balance against its drained baseline and
            # per-flow transmissions. Lifetime totals include the one-WAN fill.
            if self.config.epoch.traffic != "occupied":
                validations.append(self._validate_rss_stream_balance(stats, expected.rx_ports, expected.rx_streams))
            validations.append(self._validate_rss_steering_stats(stats, expected.steering_profiles))
        for validation in validations:
            if validation is not None:
                return validation

        return StatsValidationResult(
            required=True,
            passed=True,
            message=(
                f"validated {len(expected.rx_streams)} RX streams, "
                f"{len(expected.tx_streams)} TX streams, "
                + (
                    f"{len(expected.steering_profiles)} RSS steering profiles, "
                    f"{len(expected.module_context_domains)} module-context domains, "
                    "stream-balance, storage-domain pressure, and port counters"
                    if self.config.binding.queues > 1
                    else f"{len(expected.storage_domains)} storage domains, "
                    "storage-domain pressure, and port counters"
                )
            ),
        )
