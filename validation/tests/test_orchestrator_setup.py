"""Tests for orchestrator setup fail-closed behavior."""

import asyncio
import base64
import copy
import json
import tempfile
import unittest
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
from textwrap import dedent
from unittest.mock import AsyncMock, patch

from kinetum_validation.results import AnalysisResult, PacketStats
from kinetum_validation.config.run import (
    BackendConfig,
    EpochConfig,
    PacketConfig,
    ProcessConfig,
    TestConfig as ValidationConfig,
)
from kinetum_validation.config.profiles import (
    BackendType,
    DEPLOYMENT_SPECS,
    DeploymentMode,
    PortSpec,
    StreamTopologyProfile,
    StorageProfile,
)
from kinetum_validation.orchestrator import TestOrchestrator as ValidationOrchestrator
from kinetum_validation.control.telemetry_validation import (
    require_active_snapshot_observation,
    boundary_transition_is_complete,
    execution_transition_is_complete,
    require_boundary_owners,
)
from kinetum_validation.scenarios.epoch import run_epoch_test
from kinetum_validation.evidence.transitions import PROTOCOL_FAULT_CODE_ORDER
from kinetum_validation.plan_metadata import (
    PlanBoundaryPlacement,
    PlanStorageTransitionMetadata,
    PlanWorkerPlacement,
)
from kinetum_validation.evidence.qos_accounting import qos_accounting_complete
from kinetum_validation.control.mutations import ApplyConfigResult
from kinetum_validation.control.telemetry import (
    BoundaryEpochStatsResult,
    EpochCertificateStatsResult,
    EpochGraceStatsResult,
    EpochTransactionStatsResult,
    WorkerEpochStatsResult,
    ModuleContextDomainResult,
    ModuleCounterStatsResult,
    PortStatsResult,
    RegionEpochStatsResult,
    StageStatsResult,
    StatsResult,
    StatsSelection,
    StorageDomainStatsResult,
    StreamStatsResult,
    TrafficSteeringStatsResult,
    WorkerCounterStatsResult,
)

from .traffic_fixtures import complete_native_analysis
from .epoch_load_fixtures import load_snapshot, load_topology


_NS_PER_SECOND = 1_000_000_000


class _FakeEpochKinetumCtl:
    """Publish complete fixture counters at a cadence, with configuration changed only by Apply."""

    def __init__(self, sender, complete_boundary: bool = True, baseline_epoch: int = 2) -> None:
        """Bind the source, baseline and optional missing-completion observation."""
        self.sender = sender
        self.complete_boundary = complete_boundary
        self.baseline_epoch = baseline_epoch
        self._activation_ns: int | None = None
        self._packets_at_activation = 0
        self.config_file: Path | None = None
        self.target_rate_ratio = 1.0

    async def get_stats(self, selection: StatsSelection = StatsSelection()) -> StatsResult:
        """Model cadence banks and the early old bank published at activation."""
        del selection
        now_ns = self.sender.current_time_ns()
        published_ns = now_ns // _NS_PER_SECOND * _NS_PER_SECOND
        generation = 10 + now_ns // _NS_PER_SECOND
        epoch = self.baseline_epoch
        observed_epoch = epoch
        activation_ns = self._activation_ns
        if activation_ns is not None:
            epoch += 1
            steps = (now_ns - activation_ns) // _NS_PER_SECOND
            published_ns = activation_ns + steps * _NS_PER_SECOND
            generation = 11 + activation_ns // _NS_PER_SECOND + steps
            observed_epoch = self.baseline_epoch if steps == 0 else epoch
        total = sum(self.sender.population_at(published_ns / _NS_PER_SECOND))
        if activation_ns is not None:
            target_packets = total - self._packets_at_activation
            total = self._packets_at_activation + int(target_packets * self.target_rate_ratio)
        stats = load_snapshot(
            10 + published_ns // _NS_PER_SECOND, offsets=(published_ns % _NS_PER_SECOND,) * 3, epoch=epoch,
            counts=(total // 2 + total % 2, total // 2), generation=generation,
            observation_epoch=observed_epoch, collected=10_000_000_000 + now_ns + 1000,
            packet_size=self.sender.packet_size,
        )
        stats.active_snapshot_id = "v2" if activation_ns is not None else "v1"
        stats.active_revision = 2 if activation_ns is not None else 1
        stats.protocol_fault_counts = {code: 0 for code in PROTOCOL_FAULT_CODE_ORDER}
        stats.boundary_count = 2
        stats.quiescence_reader_count = 3
        stats.boundary_epoch_stats = [
            BoundaryEpochStatsResult(
                boundary_id=f"b{i}", boundary_index=i, from_stage_instance_index=i, to_stage_instance_index=2,
                sender_worker_index=i, receiver_worker_index=2, from_region_id=i, to_region_id=2,
                data_ring_capacity=1024, future_output_hold_capacity=1024,
                data_enqueued_sequence=stats.worker_counters[i].rx_packets,
                data_dequeued_sequence=stats.worker_counters[i].rx_packets,
                sender_phase="BOUNDARY_SENDER_PHASE_OPEN", receiver_phase="BOUNDARY_RECEIVER_PHASE_OPEN",
            ) for i in range(2)
        ]
        stats.region_epoch_stats = [
            RegionEpochStatsResult(
                region_id=i, worker_count=1, minimum_active_epoch=epoch, maximum_active_epoch=epoch,
                minimum_source_epoch=epoch, maximum_source_epoch=epoch, activated_participants=1,
            ) for i in range(3)
        ]
        stats.stage_stats = [StageStatsResult(stage_id="stage0", in_packets=total, out_packets=total)]
        if activation_ns is not None:
            edge = 10_000_000_000 + activation_ns
            if self.complete_boundary:
                stats.latest_terminal = EpochTransactionStatsResult(
                    mutation_sequence=3, from_epoch=self.baseline_epoch, to_epoch=epoch,
                    outcome="EPOCH_TRANSITION_OUTCOME_COMPLETE", failure_code="EPOCH_TRANSITION_FAILURE_CODE_NONE",
                )
                stats.certificate = EpochCertificateStatsResult(
                    runtime_generation=1, transition_generation=3, from_epoch=self.baseline_epoch, to_epoch=epoch,
                    execution_complete=3, execution_total=3, boundary_complete=2, boundary_total=2,
                    reader_complete=3, reader_total=3, state="EPOCH_CERTIFICATE_STATE_RECLAMATION_READY",
                    fault="EPOCH_CERTIFICATE_FAULT_NONE",
                )
                stats.grace = EpochGraceStatsResult(readers_complete=3, readers_total=3, finished_monotonic_ns=edge)
                stats.worker_epoch_stats = [WorkerEpochStatsResult(
                    worker_id=f"w{i}", worker_index=i, active_epoch=epoch, transition_generation=3,
                    from_epoch=self.baseline_epoch, to_epoch=epoch, activation_complete=True,
                ) for i in range(3)]
                cut_total = self._packets_at_activation
                for i, row in enumerate(stats.boundary_epoch_stats):
                    row.transition_generation = 3
                    row.from_epoch = self.baseline_epoch
                    row.to_epoch = epoch
                    row.cut_sequence = cut_total // 2 + int(i == 0 and cut_total % 2 != 0)
                    row.cut_published_monotonic_ns = edge
                    row.cut_observed_monotonic_ns = edge + 10
                    row.cut_drained_monotonic_ns = edge + 30
                    row.activation_monotonic_ns = edge + 35
                    row.ack_published_monotonic_ns = edge + 35
                    row.ack_observed_monotonic_ns = edge + 40
                    row.cut_delivery_duration_ns = 10
                    row.cut_drain_duration_ns = 20
                    row.ack_gate_duration_ns = 40
            else:
                stats.transition_state = "EPOCH_TRANSITION_STATE_COMMITTING"
        return stats

    async def apply_config(self, config_file: Path, expected_revision: int | None = None) -> ApplyConfigResult:
        """Accept one exact CAS and re-arm owner publication after the early old bank."""
        if expected_revision != 1 or self._activation_ns is not None:
            return ApplyConfigResult(success=False, diagnostic="wrong CAS")
        self.config_file = config_file
        self._activation_ns = self.sender.current_time_ns()
        self._packets_at_activation = sum(self.sender.population_at(self._activation_ns / _NS_PER_SECOND))
        return ApplyConfigResult(success=True, snapshot_id="v2", revision=2, epoch=self.baseline_epoch + 1)


class _SequenceStatsKinetumCtl:
    """Kinetumctl replacement that returns a configured stats sequence."""

    def __init__(self, stats: list[StatsResult]) -> None:
        """Retain a nonempty observation sequence in caller order."""
        self._stats = stats
        self.calls = 0
        self.selections: list[StatsSelection] = []

    async def get_stats(self, selection: StatsSelection = StatsSelection()) -> StatsResult:
        """Return the next stats snapshot, repeating the last one."""
        self.selections.append(selection)
        index = min(self.calls, len(self._stats) - 1)
        self.calls += 1
        return self._stats[index]


class _FakeEpochSender:
    """Traffic sender that records orchestrator epoch timing."""

    def __init__(self, clock) -> None:
        """Bind the deterministic test clock and empty session state."""
        self._clock = clock
        self.pps = 1000
        self.packet_size = 64
        self.started_at = -1.0
        self.sustained_overlap = True
        self.active = False
        self.stats = None
        self.stopped_at = None
        self.finish_called_at = -1.0
        self.duration_s = 0.0
        self.initial_generation_tag = 0
        self.next_generation_tag = 0
        self.overlap_started_at = -1.0
        self.overlap_ended_at = -1.0
        self.overlap_start_count = 0
        self.overlap_end_count = 0
        self.overlap_ended = False

    async def begin_generation_tags(
        self, duration_s: float, initial_generation_tag: int,
        next_generation_tag: int,
    ) -> None:
        """Record generation-tag start parameters."""
        self.duration_s = duration_s
        self.started_at = self.current_time()
        self.active = True
        self.initial_generation_tag = initial_generation_tag
        self.next_generation_tag = next_generation_tag

    async def start_generation_overlap(self, next_generation_tag: int) -> None:
        """Record the requested next generation tag."""
        if next_generation_tag != self.next_generation_tag:
            raise RuntimeError("generation tag mismatch")
        self.overlap_started_at = self.current_time()
        self.overlap_start_count += 1

    def current_time_ns(self) -> int:
        """Read the source clock at the resolution of a worker publication."""
        return round(self._clock() * _NS_PER_SECOND)

    def current_time(self) -> float:
        """Return the same clock sample in seconds for traffic generation."""
        return self.current_time_ns() / _NS_PER_SECOND

    def population_at(self, at_time: float) -> tuple[int, int]:
        """Integrate the authored populations through the observed resume and pause edges."""
        if self.started_at < 0:
            return 0, 0
        if self.stopped_at is not None:
            at_time = min(at_time, self.stopped_at)
        initial_end = at_time
        if self.sustained_overlap and self.overlap_ended_at >= 0:
            initial_end = min(initial_end, self.overlap_ended_at)
        if not self.sustained_overlap and self.overlap_started_at >= 0:
            initial_end = min(initial_end, self.overlap_started_at)
        initial = max(0.0, initial_end - self.started_at)
        following = max(0.0, at_time - self.overlap_started_at) if self.overlap_started_at >= 0 else 0.0
        return int(initial * self.pps), int(following * self.pps)

    def require_generation_active(self) -> None:
        """Reject a fixture source after it has reached a terminal session state."""
        if not self.active:
            raise RuntimeError("fixture generation session is not active")

    async def end_generation_overlap(self) -> None:
        """Record that initial-generation overlap ended."""
        self.overlap_ended_at = self.current_time()
        self.overlap_end_count += 1
        self.overlap_ended = True

    async def finish_generation_tags(self) -> PacketStats:
        """Return stats and record when finish was invoked."""
        if self.overlap_start_count != 1 or self.overlap_end_count != 1:
            raise RuntimeError("generation overlap did not complete both edges")
        self.finish_called_at = self.current_time()
        self.stopped_at = self.finish_called_at
        initial, following = self.population_at(self.finish_called_at)
        self.stats = PacketStats(
            tx_count=initial + following, start_time=self.started_at, end_time=self.finish_called_at,
            duration_s=self.finish_called_at - self.started_at,
            generation_tag_counts={1: initial, 2: following},
        )
        self.active = False
        return self.stats

    def cancel(self) -> None:
        """No active subprocess exists in this fake."""

    async def abort(self) -> None:
        """Retire the exact fixture session without inventing a completed overlap."""
        if self.active:
            self.stopped_at = self.current_time()
        self.active = False

    def cleanup(self) -> None:
        """No resources are held by this fake."""


class _FakeEpochTraffic:
    """Traffic driver replacement for epoch timing tests."""

    def __init__(
        self,
        sender: _FakeEpochSender,
        sustained_overlap: bool = True,
    ) -> None:
        """Bind one sender and exact overlap choreography."""
        self.sender = sender
        self.sustained_overlap = sustained_overlap
        self.sender.sustained_overlap = sustained_overlap
        self.pcap_file: Path | None = None
        self.filter_expr = ""
        self.loss_fraction = 0.0
        self.rate_ratio = 1.0
        self.tag_fault = None
        self.analysis = None

    @property
    def requires_sustained_generation_overlap(self) -> bool:
        """Return the choreography selected for this fixture."""
        return self.sustained_overlap

    async def start_capture(self, pcap_file: Path, filter_expr: str) -> None:
        """Accept capture start."""
        self.pcap_file = pcap_file
        self.filter_expr = filter_expr

    async def stop_capture(self) -> None:
        """Retire the accepted capture window."""

    async def analyze_capture(
        self,
        pcap_file: Path,
        expected_count: int,
    ) -> AnalysisResult:
        """Return capture evidence with the configured tag fault or packet loss."""
        del pcap_file
        tags = self.sender.stats.generation_tag_counts
        if not self.sustained_overlap:
            complete = complete_native_analysis(tuple(tags.items()), 2)
            if self.tag_fault == "reversed":
                complete.streams = (
                    replace(complete.streams[0], tag_transition_count=3), complete.streams[1],
                )
            elif self.tag_fault == "counts":
                first, second = complete.streams
                complete.streams = (
                    replace(first, tag_counts={1: first.tag_counts[1] + 1, 2: first.tag_counts[2] - 1}),
                    replace(second, tag_counts={1: second.tag_counts[1] - 1, 2: second.tag_counts[2] + 1}),
                )
            self.analysis = complete
        else:
            missing = int(expected_count * self.loss_fraction)
            self.analysis = AnalysisResult(
                total_rx=expected_count - missing, valid=expected_count - missing, missing_count=missing,
                tag_counts={1: tags[1] - missing, 2: tags[2]},
            )
        return self.analysis

    def make_sender(self, packet_config):
        """Return the fake epoch sender."""
        self.sender.pps = packet_config.pps * self.rate_ratio
        self.sender.packet_size = packet_config.packet_size
        return self.sender


def _bind_epoch_fixture(orchestrator, traffic, *, complete_boundary=True, baseline_epoch=2):
    """Supply the compiled topology and owned source required by the real epoch scenario."""
    orchestrator._traffic = traffic  # pylint: disable=protected-access
    orchestrator._plan_topology = replace(  # pylint: disable=protected-access
        load_topology(), workers=tuple(PlanWorkerPlacement(f"w{i}", i, i, i) for i in range(3)),
        boundaries=tuple(PlanBoundaryPlacement(f"b{i}", f"w{i}", "w2", data_capacity=1024, hold_capacity=1024)
                         for i in range(2)),
    )
    orchestrator._kinetumctl = _FakeEpochKinetumCtl(  # pylint: disable=protected-access
        traffic.sender, complete_boundary=complete_boundary, baseline_epoch=baseline_epoch,
    )


class _FakePackerProcess:
    """Minimal subprocess result for canonical-bundle construction tests."""

    def __init__(self, returncode: int, bundle_root: Path) -> None:
        """Retain the exact simulated exit status and output root."""
        self.returncode = returncode
        self._bundle_root = bundle_root

    async def communicate(self):
        """Emit a canonical plan only when the packer succeeds."""
        if self.returncode == 0:
            plan = self._bundle_root / "configs/plan.pbtxt"
            plan.parent.mkdir(parents=True)
            plan.write_text("plan_id: \"fixture\"\n", encoding="utf-8")
            return b"", b""
        return b"", b"packer rejected fixture"


def _config_with_example_dir(
    root: Path, backend_type: BackendType = BackendType.DPDK_TAP,
) -> ValidationConfig:
    """Build a TestConfig rooted in one temporary installed layout."""
    profile = DEPLOYMENT_SPECS[DeploymentMode.FAN_IN_EDGE_GATEWAY].backend_profile(backend_type)
    return ValidationConfig(
        backend=BackendConfig(backend_type=backend_type, ports=profile.ports),
        process=ProcessConfig(
            runtime_root=root / "runtime",
            validation_root=root / "validation",
        ),
        output_dir=root / "out",
    )


def _stage_bundle_inputs(config: ValidationConfig, include_bootstrap: bool = True) -> None:
    """Stage exact regular inputs consumed by the installed bundle builder."""
    runtime_bin = config.process.runtime_bin_dir
    runtime_bin.mkdir(parents=True)
    packer = runtime_bin / "kinetum_pack"
    packer.write_text("", encoding="utf-8")
    packer.chmod(0o755)
    config.process.module_dir.mkdir(parents=True)

    deployment = config.process.examples_dir / config.spec.example_dir
    deployment.mkdir(parents=True)
    for name in (
        config.spec.pipeline_file,
        config.backend_profile.hw_file,
        config.bindings_file,
    ):
        (deployment / name).write_text("fixture\n", encoding="utf-8")
    if include_bootstrap:
        (deployment / config.spec.config_snapshot).write_text(
            "snapshot_id: \"bootstrap\"\n", encoding="utf-8"
        )


class TestCanonicalBundleConstruction(unittest.IsolatedAsyncioTestCase):
    """The bootstrap snapshot enters runtime only through one sealed bundle."""

    async def test_profile_mismatch_rejects_before_runtime_startup(self):
        """Live and dry runs reject mismatched queues or storage before constructing a supervisor."""
        for dry_run in (False, True):
            for topology, storage in (
                (StreamTopologyProfile.DEFAULT, StorageProfile.SHARED),
                (StreamTopologyProfile.RX_RSS_6, StorageProfile.PER_RX_QUEUE),
            ):
                with self.subTest(dry_run=dry_run, topology=topology, storage=storage):
                    with tempfile.TemporaryDirectory() as tmpdir:
                        root = Path(tmpdir)
                        fixture = TestStreamTopologyStatsValidation
                        orch = fixture._rx_rss_6_orchestrator(root)  # pylint: disable=protected-access
                        orch.config = replace(
                            orch.config, dry_run=dry_run,
                            stream_topology=topology, storage_profile=storage,
                        )
                        with patch.object(
                            orch, "_create_runtime_bundle", new=AsyncMock(return_value=root)
                        ), patch("kinetum_validation.orchestrator.AsyncProcessSupervisor") as supervisor:
                            self.assertFalse(await orch._setup())  # pylint: disable=protected-access
                            supervisor.assert_not_called()

    async def test_missing_bootstrap_snapshot_fails_before_packer(self):
        """A deployment-declared bootstrap snapshot is mandatory."""
        with tempfile.TemporaryDirectory() as tmpdir:
            config = _config_with_example_dir(Path(tmpdir))
            _stage_bundle_inputs(config, include_bootstrap=False)
            orch = ValidationOrchestrator(config)

            with patch(
                "kinetum_validation.orchestrator.asyncio.create_subprocess_exec",
                new=AsyncMock(),
            ) as create_process:
                bundle = await orch._create_runtime_bundle()  # pylint: disable=protected-access

            self.assertIsNone(bundle)
            create_process.assert_not_awaited()

    async def test_indirect_bundle_input_fails_before_packer(self):
        """Every selected installed input path component must be real."""
        with tempfile.TemporaryDirectory() as tmpdir:
            config = _config_with_example_dir(Path(tmpdir))
            _stage_bundle_inputs(config)
            deployment = config.process.examples_dir / config.spec.example_dir
            real_deployment = deployment.with_name(f"{deployment.name}-real")
            deployment.rename(real_deployment)
            deployment.symlink_to(real_deployment, target_is_directory=True)
            orch = ValidationOrchestrator(config)

            with patch(
                "kinetum_validation.orchestrator.asyncio.create_subprocess_exec",
                new=AsyncMock(),
            ) as create_process:
                bundle = await orch._create_runtime_bundle()  # pylint: disable=protected-access

            self.assertIsNone(bundle)
            create_process.assert_not_awaited()

    async def test_packer_receives_the_complete_installed_authority_set(self):
        """The bundle command carries exactly the installed input authority."""
        with tempfile.TemporaryDirectory() as tmpdir:
            config = _config_with_example_dir(Path(tmpdir))
            _stage_bundle_inputs(config)
            orch = ValidationOrchestrator(config)
            bundle_root = config.output_dir / "runtime_bundle"
            process = _FakePackerProcess(0, bundle_root)

            with patch(
                "kinetum_validation.orchestrator.asyncio.create_subprocess_exec",
                new=AsyncMock(return_value=process),
            ) as create_process:
                bundle = await orch._create_runtime_bundle()  # pylint: disable=protected-access

            self.assertEqual(bundle, bundle_root)
            command = create_process.await_args.args
            deployment = (
                config.process.examples_dir / config.spec.example_dir
            )
            self.assertEqual(
                command,
                (
                    str(config.process.runtime_bin_dir / "kinetum_pack"),
                    "--axiom", str(deployment / config.spec.pipeline_file),
                    "--hw", str(deployment / config.backend_profile.hw_file),
                    "--bindings", str(deployment / config.bindings_file),
                    "--bootstrap-snapshot",
                    str(deployment / config.spec.config_snapshot),
                    "--out", str(bundle_root),
                    "--regions", str(config.binding.regions),
                    "--modules-dir", str(config.process.module_dir),
                ),
            )

    async def test_packer_failure_publishes_no_runnable_bundle(self):
        """Rejected or indirect bundle output cannot reach Photon startup."""
        with tempfile.TemporaryDirectory() as tmpdir:
            config = _config_with_example_dir(Path(tmpdir))
            _stage_bundle_inputs(config)
            orch = ValidationOrchestrator(config)
            bundle_root = config.output_dir / "runtime_bundle"
            process = _FakePackerProcess(1, bundle_root)

            with patch(
                "kinetum_validation.orchestrator.asyncio.create_subprocess_exec",
                new=AsyncMock(return_value=process),
            ):
                bundle = await orch._create_runtime_bundle()  # pylint: disable=protected-access

            self.assertIsNone(bundle)
            self.assertFalse(bundle_root.exists())

            config.output_dir.mkdir()
            bundle_root.symlink_to(config.output_dir / "missing-bundle")
            with patch(
                "kinetum_validation.orchestrator.asyncio.create_subprocess_exec",
                new=AsyncMock(),
            ) as create_process:
                bundle = await orch._create_runtime_bundle()  # pylint: disable=protected-access

            self.assertIsNone(bundle)
            self.assertTrue(bundle_root.is_symlink())
            create_process.assert_not_awaited()


@contextmanager
def _epoch_scenario_case():
    """Own a staged target and coherent synthetic source/clock through one scenario.

    No native process is created. The scenario retains its normal admission,
    qualification and cleanup paths; the fixture supplies their exact inputs.
    """
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        clock = _ObservationClock()
        config = _config_with_example_dir(root, BackendType.DPDK_PCI)
        config.output_dir.mkdir()
        candidate = config.process.examples_dir / config.spec.example_dir / config.spec.config_snapshot_v2
        candidate.parent.mkdir(parents=True)
        candidate.write_text('snapshot_id: "v2"\n', encoding="ascii")
        traffic = _FakeEpochTraffic(_FakeEpochSender(clock.monotonic))
        owner = ValidationOrchestrator(config)
        _bind_epoch_fixture(owner, traffic)
        with patch("kinetum_validation.scenarios.context.time", new=clock), patch(
            "kinetum_validation.scenarios.epoch.time", new=clock,
        ), patch("kinetum_validation.scenarios.context.asyncio.sleep", side_effect=clock.sleep):
            yield config, clock, traffic, owner


class TestEpochTiming(unittest.IsolatedAsyncioTestCase):
    """Epoch orchestration must preserve the configured traffic duration."""

    def test_boundary_free_completion_requires_both_workers_readers_and_the_packed_membership(self):
        """A 0/0 boundary certificate earns execution completion only with both planned workers and readers."""
        plan = replace(load_topology((0, 0)), workers=tuple(PlanWorkerPlacement(f"w{i}", i, 0, i) for i in range(2)))
        stats = StatsResult(
            success=True, active_epoch=2, runtime_generation=1, expected_workers=2, boundary_count=0,
            transition_state="EPOCH_TRANSITION_STATE_IDLE", execution_participant_count=2, quiescence_reader_count=2,
            latest_terminal=EpochTransactionStatsResult(
                mutation_sequence=5, from_epoch=1, to_epoch=2,
                outcome="EPOCH_TRANSITION_OUTCOME_COMPLETE", failure_code="EPOCH_TRANSITION_FAILURE_CODE_NONE"),
            certificate=EpochCertificateStatsResult(
                runtime_generation=1, transition_generation=5, from_epoch=1,
                to_epoch=2, execution_complete=2, execution_total=2, reader_complete=2, reader_total=2,
                state="EPOCH_CERTIFICATE_STATE_RECLAMATION_READY", fault="EPOCH_CERTIFICATE_FAULT_NONE"),
            grace=EpochGraceStatsResult(readers_complete=2, readers_total=2, finished_monotonic_ns=77),
            worker_epoch_stats=[WorkerEpochStatsResult(
                worker_id=f"w{i}", worker_index=i, transition_generation=5,
                from_epoch=1, to_epoch=2, active_epoch=2, activation_complete=True) for i in range(2)],
        )
        require_boundary_owners(plan, stats)
        self.assertTrue(execution_transition_is_complete(plan, stats, 1, 2))
        for incomplete in (replace(stats, worker_epoch_stats=stats.worker_epoch_stats[:1]),
                           replace(stats, certificate=replace(stats.certificate, reader_complete=1)),
                           replace(stats, grace=replace(stats.grace, finished_monotonic_ns=None))):
            self.assertFalse(execution_transition_is_complete(plan, incomplete, 1, 2))
        with self.assertRaisesRegex(RuntimeError, "boundary membership"):
            require_boundary_owners(replace(plan, boundaries=(PlanBoundaryPlacement("b", "w0", "w1"),)), stats)

    async def test_completion_rejects_contradictions_while_waiting(self):
        """An unfinished Apply may expose the old or target identity, in that order."""
        with _epoch_scenario_case() as (config, clock, traffic, owner):
            context = owner.scenario_context()
            before = await context.control.get_stats()
            applied = ApplyConfigResult(success=True, epoch=before.active_epoch + 2, snapshot_id="v2", revision=2)
            incomplete = replace(before, active_epoch=applied.epoch, active_snapshot_id="v2", active_revision=2)
            await traffic.sender.begin_generation_tags(config.epoch.duration_s, 1, 2)
            try:
                for polls, message in (
                    ([replace(before, active_epoch=before.active_epoch + 1)], "differs from the Apply result"),
                    ([replace(before, active_revision=applied.revision)], "old snapshot identity changed"),
                    ([replace(before, boundary_epoch_stats=before.boundary_epoch_stats[:-1])], "boundary membership"),
                    ([replace(before, protocol_fault_counts=dict.fromkeys(before.protocol_fault_counts, 1))],
                     "protocol fault delta"),
                    ([incomplete, before], "active epoch regressed"),
                ):
                    with self.subTest(message=message), patch.object(context.control, "get_stats", side_effect=polls):
                        with self.assertRaisesRegex(RuntimeError, message):
                            await context.wait_for_epoch_completion(before, applied, clock.now + 2, traffic.sender)
            finally:
                await traffic.sender.abort()

    async def test_insufficient_old_load_never_dispatches_apply(self):
        """Complete intervals below the rate band cannot authorize configuration mutation."""
        with _epoch_scenario_case() as (config, _clock, traffic, owner):
            traffic.rate_ratio = 0.98
            context = owner.scenario_context()
            with patch.object(context.control, "apply_config", wraps=context.control.apply_config) as apply:
                result = await run_epoch_test(context)
            apply.assert_not_called()
            self.assertFalse(result.passed)
            self.assertFalse(result.load_qualified)
            self.assertFalse(traffic.sender.active)
            self.assertEqual(traffic.sender.overlap_end_count, 0)
            evidence = json.loads((config.output_dir / "epoch_load.json").read_text())
            self.assertIsNone(evidence["apply"])
            self.assertFalse(evidence["load_qualified"])
            self.assertEqual(evidence["old"]["last_rejected_interval"]["reason"], "rate_out_of_band")

    async def test_target_load_failure_preserves_completed_transition_evidence(self):
        """A completed protocol remains recorded when the target ingress cannot meet the rate band."""
        with _epoch_scenario_case() as (config, _clock, traffic, owner):
            owner._kinetumctl.target_rate_ratio = 0.98  # pylint: disable=protected-access
            result = await run_epoch_test(owner.scenario_context())
            self.assertFalse(result.passed)
            self.assertFalse(result.load_qualified)
            self.assertTrue(result.boundary_ordering_validated, result.message)
            self.assertEqual(result.transitions_observed, 1)
            self.assertEqual(result.completed_boundaries, 2)
            self.assertIsNone(result.total_sent)
            self.assertFalse(traffic.sender.active)
            self.assertEqual(traffic.sender.overlap_end_count, 0)
            evidence = json.loads((config.output_dir / "epoch_load.json").read_text())
            self.assertTrue(evidence["old"]["qualified"])
            self.assertFalse(evidence["new"]["qualified"])
            rejection = evidence["new"]["last_rejected_interval"]
            self.assertEqual(rejection["reason"], "rate_out_of_band")
            self.assertEqual(rejection["rates_pps"], {"0": 980, "1": 980})
            records = (config.output_dir / "transition_metrics.jsonl").read_text().splitlines()
            self.assertEqual(len(records), 1)
            record = json.loads(records[0])
            self.assertEqual(record["from_epoch"], 2)
            self.assertEqual(record["to_epoch"], 3)

    async def test_apply_timeout_retires_source_and_collects_late_success(self):
        """An expired workload keeps the mutation owner until its late result is recorded."""
        with _epoch_scenario_case() as (config, clock, traffic, owner):
            context = owner.scenario_context()
            accepted, retired = asyncio.Event(), asyncio.Event()
            original_apply = context.control.apply_config
            original_abort = traffic.sender.abort

            async def late_apply(*args, **keywords):
                """Keep accepted work live until source retirement permits its result."""
                accepted.set()
                await retired.wait()
                return await original_apply(*args, **keywords)

            async def abort_source():
                """Release the source before completing the independent mutation."""
                await original_abort()
                retired.set()

            async def expired_wait(tasks, timeout):
                """Expire the observation wait without cancelling its already-accepted task."""
                await accepted.wait()
                clock.now += timeout
                return set(), set(tasks)

            context.control.apply_config = late_apply
            traffic.sender.abort = abort_source
            with patch("kinetum_validation.scenarios.epoch.asyncio.wait", side_effect=expired_wait):
                result = await run_epoch_test(context)
            self.assertFalse(result.passed)
            self.assertIn("Apply exceeded", result.message)
            self.assertFalse(traffic.sender.active)
            self.assertEqual(traffic.sender.overlap_end_count, 0)
            evidence = json.loads((config.output_dir / "epoch_load.json").read_text())
            self.assertTrue(evidence["apply"]["success"])
            self.assertFalse(evidence["load_qualified"])
            self.assertIsNone(evidence["new"])

    async def test_overlap_control_receipt_must_leave_the_reserved_tail(self):
        """A late resume or pause fails the workload and retires the source at its reached phase."""
        for edge in ("start_generation_overlap", "end_generation_overlap"):
            with self.subTest(edge=edge), _epoch_scenario_case() as (config, clock, traffic, owner):
                late_time = clock.now + config.epoch.duration_s - 0.5

                async def late_receipt(*args, change=getattr(traffic.sender, edge), timer=clock, at=late_time):
                    """Acknowledge the driver's completed action with half a second left in the window."""
                    await change(*args)
                    timer.now = at

                with patch.object(traffic.sender, edge, side_effect=late_receipt):
                    result = await run_epoch_test(owner.scenario_context())
                self.assertFalse(result.passed)
                self.assertIn("exceeded its authored deadline", result.message)
                self.assertFalse(traffic.sender.active)
                self.assertEqual(traffic.sender.finish_called_at, -1.0)
                evidence = json.loads((config.output_dir / "epoch_load.json").read_text())
                self.assertEqual(result.load_qualified, edge == "end_generation_overlap")
                self.assertEqual(result.boundary_ordering_validated, edge == "end_generation_overlap")
                self.assertEqual(evidence["apply"] is None, edge == "start_generation_overlap")

    async def test_artifact_failure_preserves_the_original_load_error(self):
        """Evidence I/O failure cannot hide failed qualification or skip source retirement."""
        with _epoch_scenario_case() as (_config, _clock, traffic, owner):
            traffic.rate_ratio = 0.98
            with patch.object(
                owner.artifacts, "write_epoch_load", side_effect=OSError("evidence denied"),
            ), self.assertRaises(RuntimeError) as raised:
                await run_epoch_test(owner.scenario_context())
            self.assertIn("ingress load", str(raised.exception))
            self.assertIn("evidence denied", str(raised.exception))
            self.assertFalse(traffic.sender.active)

    async def test_retirement_failure_is_retained_after_successful_load_qualification(self):
        """A final cleanup error cannot leave the saved scenario outcome marked successful."""
        with _epoch_scenario_case() as (config, _clock, traffic, owner):
            with patch.object(
                traffic.sender, "cleanup", side_effect=RuntimeError("sender cleanup failed"),
            ), self.assertRaisesRegex(RuntimeError, "sender cleanup failed"):
                await run_epoch_test(owner.scenario_context())
            evidence = json.loads((config.output_dir / "epoch_load.json").read_text())
            self.assertTrue(evidence["load_qualified"])
            self.assertTrue(evidence["apply"]["success"])
            self.assertIn("sender cleanup failed", evidence["failure"])
            self.assertFalse(traffic.sender.active)

    async def test_final_observation_rejects_another_pending_transition(self):
        """An unchanged active epoch does not admit a later transition during the traffic tail."""
        with _epoch_scenario_case() as (config, _clock, traffic, owner):
            context = owner.scenario_context()
            original_read = context.control.get_stats

            async def read_with_later_transition(selection=StatsSelection()):
                """Expose a new preparation beside the retained completed transition after traffic."""
                current = await original_read(selection)
                if traffic.sender.stopped_at is not None:
                    current.transition_state = "EPOCH_TRANSITION_STATE_PREPARING"
                    current.transition_active_epoch = current.active_epoch
                    current.transition_target_epoch = current.active_epoch + 1
                    current.allocated_epoch_high_watermark = current.transition_target_epoch
                    current.mutation_sequence_high_watermark = current.latest_terminal.mutation_sequence + 1
                    current.active_transaction = EpochTransactionStatsResult(
                        mutation_sequence=current.mutation_sequence_high_watermark,
                        from_epoch=current.active_epoch, to_epoch=current.transition_target_epoch,
                        validation_hash=base64.b64encode(b"4" * 32).decode("ascii"),
                        idempotency_key_digest=base64.b64encode(b"k" * 32).decode("ascii"),
                        admitted_monotonic_ns=current.collection_monotonic_ns,
                        outcome="EPOCH_TRANSITION_OUTCOME_NONE", failure_code="EPOCH_TRANSITION_FAILURE_CODE_NONE",
                    )
                return current

            context.control.get_stats = read_with_later_transition
            result = await run_epoch_test(context)
            self.assertFalse(result.passed)
            self.assertTrue(result.load_qualified)
            self.assertFalse(result.boundary_ordering_validated)
            self.assertEqual(result.transitions_observed, 1)
            self.assertEqual(result.completed_boundaries, 2)
            evidence = json.loads((config.output_dir / "epoch_load.json").read_text())
            self.assertTrue(evidence["failure"])

    async def test_impossible_epoch_window_rejects_before_traffic(self):
        """Both the window and packet extent must be representable before capture or Apply."""
        for epoch, message in (
            (EpochConfig(duration_s=12), "cannot contain"),
            (EpochConfig(pps=1 << 4096), "epoch rate or packet count"),
        ):
            with self.subTest(message=message), tempfile.TemporaryDirectory() as directory:
                clock = _ObservationClock()
                config = replace(_config_with_example_dir(Path(directory)), epoch=epoch)
                config.output_dir.mkdir()
                traffic = _FakeEpochTraffic(_FakeEpochSender(clock.monotonic), sustained_overlap=False)
                owner = ValidationOrchestrator(config)
                _bind_epoch_fixture(owner, traffic)
                context = owner.scenario_context()
                with (
                    patch.object(traffic, "start_capture", new=AsyncMock()) as capture,
                    patch.object(context.control, "apply_config", wraps=context.control.apply_config) as apply,
                ):
                    result = await run_epoch_test(context)
                self.assertFalse(result.passed)
                self.assertIn(message, result.message)
                capture.assert_not_awaited()
                apply.assert_not_called()
                self.assertEqual(traffic.sender.started_at, -1.0)

    async def test_epoch_honors_authored_loss_limit_without_weakening_its_ceiling(self):
        """Zero loss is enforceable while a permissive option cannot relax the epoch ceiling."""
        for limit, fraction, passed in ((0, 0, True), (0, 0.0005, False), (1, 0.0005, True),
                                        (1, 0.001, True), (1, 0.0015, False)):
            with self.subTest(limit=limit, fraction=fraction), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                clock = _ObservationClock()
                config = replace(_config_with_example_dir(root, BackendType.DPDK_PCI), max_loss_pct=limit)
                config.output_dir.mkdir()
                candidate = config.process.examples_dir / config.spec.example_dir / config.spec.config_snapshot_v2
                candidate.parent.mkdir(parents=True)
                candidate.write_text('snapshot_id: "v2"\n', encoding="ascii")
                sender = _FakeEpochSender(clock.monotonic)
                traffic = _FakeEpochTraffic(sender)
                traffic.loss_fraction = fraction
                orchestrator = ValidationOrchestrator(config)
                _bind_epoch_fixture(orchestrator, traffic)
                context = orchestrator.scenario_context()
                with patch("kinetum_validation.scenarios.context.time", new=clock), patch(
                    "kinetum_validation.scenarios.epoch.time", new=clock,
                ), patch("kinetum_validation.scenarios.context.asyncio.sleep", side_effect=clock.sleep):
                    result = await run_epoch_test(context)
                self.assertTrue(result.boundary_ordering_validated, result.message)
                self.assertTrue(result.load_qualified, result.message)
                self.assertEqual(result.total_sent, sender.stats.tx_count)
                self.assertEqual(result.total_received, traffic.analysis.valid)
                self.assertEqual(sender.stats.tx_count, traffic.analysis.valid + traffic.analysis.missing_count)
                self.assertAlmostEqual(result.loss_pct, fraction * 100, delta=100 / sender.stats.tx_count)
                self.assertTrue(context.traffic_observation_is_clean(sender.stats, traffic.analysis))
                if traffic.analysis.missing_count:
                    self.assertFalse(context.traffic_observation_is_clean(
                        sender.stats, replace(traffic.analysis, missing_count=0),
                    ))
                self.assertEqual(result.passed, passed, result.message)
                if not passed:
                    self.assertIn("TRAFFIC EVIDENCE FAILED", result.message)

    async def test_epoch_preserves_packet_configuration_for_both_sender_modes(self):
        """Direct-switch and overlapping traffic preserve packet size and flow identity."""
        for size in (64, 512, 1514):
            for sustained_overlap in (False, True):
                with (
                    self.subTest(size=size, sustained_overlap=sustained_overlap),
                    tempfile.TemporaryDirectory() as tmpdir,
                ):
                    root = Path(tmpdir)
                    clock = _ObservationClock()
                    config = replace(
                        _config_with_example_dir(
                            root, BackendType.DPDK_PCI if sustained_overlap else BackendType.DPDK_TAP,
                        ),
                        packet=PacketConfig(
                            pps=123,
                            count=456,
                            duration_s=2.0,
                            packet_size=size,
                            num_flows=8 if sustained_overlap else 1,
                            src_ip="10.20.30.40",
                            dst_ip="192.168.2.1",
                            base_sport=12000,
                            base_dport=10001,
                        ),
                        epoch=EpochConfig(pps=700000, duration_s=60.0),
                        output_dir=root / "out",
                    )
                    config.output_dir.mkdir()
                    config_v2 = (
                        config.process.examples_dir
                        / config.spec.example_dir
                        / config.spec.config_snapshot_v2
                    )
                    config_v2.parent.mkdir(parents=True)
                    config_v2.write_text('snapshot_id: "v2"\n', encoding="utf-8")
                    sender = _FakeEpochSender(clock.monotonic)
                    traffic = _FakeEpochTraffic(sender, sustained_overlap=sustained_overlap)
                    orch = ValidationOrchestrator(config)
                    _bind_epoch_fixture(orch, traffic)

                    with patch.object(traffic, "make_sender", wraps=traffic.make_sender) as make_sender, patch(
                        "kinetum_validation.scenarios.context.time", new=clock,
                    ), patch(
                        "kinetum_validation.scenarios.epoch.time", new=clock,
                    ), patch(
                        "kinetum_validation.scenarios.context.asyncio.sleep", side_effect=clock.sleep,
                    ):
                        result = await run_epoch_test(orch.scenario_context())

                    make_sender.assert_called_once_with(replace(
                        config.packet, pps=config.epoch.pps, duration_s=config.epoch.duration_s,
                    ))
                    self.assertTrue(result.passed, result.message)
                    self.assertEqual(sender.overlap_start_count, 1)
                    self.assertEqual(sender.overlap_end_count, 1)
                    self.assertGreaterEqual(sender.finish_called_at, config.epoch.duration_s)
                    if not sustained_overlap:
                        self.assertEqual(result.total_received, 42_000_000)
                        self.assertEqual(result.avg_latency_us, 10.0)
                        self.assertEqual(
                            [row.transition_seq for row in traffic.analysis.streams], [3_500_000, 3_500_001],
                        )

    async def test_native_epoch_rejects_input_tag_faults_with_a_failed_message(self) -> None:
        """Correct totals cannot hide a reversed generation or wrong per-input tag population."""
        for fault in ("reversed", "counts"):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                clock = _ObservationClock()
                config = _config_with_example_dir(root)
                config.output_dir.mkdir()
                candidate = config.process.examples_dir / config.spec.example_dir / config.spec.config_snapshot_v2
                candidate.parent.mkdir(parents=True)
                candidate.write_text('snapshot_id: "v2"\n', encoding="ascii")
                traffic = _FakeEpochTraffic(_FakeEpochSender(clock.monotonic), sustained_overlap=False)
                traffic.tag_fault = fault
                orchestrator = ValidationOrchestrator(config)
                _bind_epoch_fixture(orchestrator, traffic)
                with patch("kinetum_validation.scenarios.context.time", new=clock), patch(
                    "kinetum_validation.scenarios.epoch.time", new=clock,
                ), patch("kinetum_validation.scenarios.context.asyncio.sleep", side_effect=clock.sleep):
                    result = await run_epoch_test(orchestrator.scenario_context())
                self.assertFalse(result.passed)
                self.assertTrue(result.boundary_ordering_validated, result.message)
                self.assertTrue(result.load_qualified, result.message)
                self.assertIn("GENERATION-TAG EVIDENCE FAILED", result.message)
                self.assertTrue((config.output_dir / "epoch_capture.traffic.json").is_file())

    async def test_orchestrated_epoch_waits_for_duration_before_finish(self):
        """A sustained-overlap driver must run until epoch duration expires."""
        clock = {"now": 0.0}
        sleeps = []

        def monotonic() -> float:
            """Return the deterministic test clock."""
            return clock["now"]

        async def fake_sleep(delay_s: float) -> None:
            """Advance the deterministic clock without blocking."""
            sleeps.append(delay_s)
            clock["now"] += max(0.0, delay_s)

        class _FakeTime:
            """Minimal time module replacement for orchestrator monotonic calls."""

            @staticmethod
            def monotonic() -> float:
                """Return the fake monotonic clock."""
                return monotonic()

        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            config = _config_with_example_dir(root, BackendType.DPDK_PCI)
            config = replace(
                config,
                epoch=EpochConfig(
                    duration_s=15.0,
                    initial_duration_s=5.0,
                    overlap_window_ms=500,
                ),
                output_dir=root / "out",
            )
            config.output_dir.mkdir()
            config_v2 = (
                config.process.examples_dir
                / config.spec.example_dir
                / config.spec.config_snapshot_v2
            )
            config_v2.parent.mkdir(parents=True)
            config_v2.write_text("snapshot_id: \"v2\"\n", encoding="utf-8")

            sender = _FakeEpochSender(monotonic)
            orch = ValidationOrchestrator(config)
            _bind_epoch_fixture(orch, _FakeEpochTraffic(sender))

            with patch(
                "kinetum_validation.scenarios.context.time",
                new=_FakeTime,
            ), patch(
                "kinetum_validation.scenarios.epoch.time",
                new=_FakeTime,
            ), patch(
                "kinetum_validation.scenarios.context.asyncio.sleep",
                side_effect=fake_sleep,
            ):
                result = await run_epoch_test(orch.scenario_context())  # pylint: disable=protected-access

            self.assertTrue(result.passed)
            self.assertGreaterEqual(sender.finish_called_at, config.epoch.duration_s)
            self.assertEqual(sender.overlap_start_count, 1)
            self.assertEqual(sender.overlap_end_count, 1)
            self.assertGreaterEqual(
                sender.overlap_ended_at - sender.overlap_started_at,
                config.epoch.overlap_window_ms / 1000.0,
            )
            self.assertGreater(sender.overlap_ended_at, sender.overlap_started_at + 6.0)
            self.assertTrue(any(abs(delay - (config.epoch.duration_s - sender.overlap_ended_at)) < 0.001
                                for delay in sleeps))
            self.assertTrue((config.output_dir / "transition_metrics.jsonl").is_file())
            self.assertFalse(
                boundary_transition_is_complete(BoundaryEpochStatsResult(
                        transition_generation=3,
                        from_epoch=2,
                        to_epoch=3,
                        cut_sequence=0,
                        sender_phase="BOUNDARY_SENDER_PHASE_OPEN",
                        receiver_phase="BOUNDARY_RECEIVER_PHASE_OPEN",
                        cut_delivery_duration_ns=0,
                        cut_drain_duration_ns=0,
                        ack_gate_duration_ns=0,
                    ), 4, 2, 3)
            )

            unavailable = ValidationOrchestrator(config)
            _bind_epoch_fixture(unavailable, _FakeEpochTraffic(_FakeEpochSender(monotonic)), baseline_epoch=0)
            failed = await run_epoch_test(unavailable.scenario_context())  # pylint: disable=protected-access
            self.assertFalse(failed.passed)
            self.assertIn("omitted active snapshot identity", failed.message)

    async def test_unobserved_trex_gate_requires_exact_ordering_evidence(self):
        """A TRex run cannot pass without observing its required ordered gate."""
        clock = {"now": 0.0}

        def monotonic() -> float:
            """Return the deterministic test clock."""
            return clock["now"]

        async def fake_sleep(delay_s: float) -> None:
            """Advance the deterministic clock without blocking."""
            clock["now"] += max(0.0, delay_s)

        class _FakeTime:
            """Minimal time module replacement for orchestrator monotonic calls."""

            @staticmethod
            def monotonic() -> float:
                """Return the fake monotonic clock."""
                return monotonic()

        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            config = replace(
                _config_with_example_dir(root, BackendType.DPDK_PCI),
                epoch=EpochConfig(
                    duration_s=15.0,
                    initial_duration_s=5.0,
                    overlap_window_ms=500,
                ),
                output_dir=root / "out",
            )
            config.output_dir.mkdir()
            config_v2 = (
                config.process.examples_dir
                / config.spec.example_dir
                / config.spec.config_snapshot_v2
            )
            config_v2.parent.mkdir(parents=True)
            config_v2.write_text("snapshot_id: \"v2\"\n", encoding="utf-8")

            sender = _FakeEpochSender(monotonic)
            orch = ValidationOrchestrator(config)
            _bind_epoch_fixture(orch, _FakeEpochTraffic(sender), complete_boundary=False)

            with patch(
                "kinetum_validation.scenarios.context.time",
                new=_FakeTime,
            ), patch(
                "kinetum_validation.scenarios.epoch.time",
                new=_FakeTime,
            ), patch(
                "kinetum_validation.scenarios.context.asyncio.sleep",
                side_effect=fake_sleep,
            ):
                result = await run_epoch_test(orch.scenario_context())  # pylint: disable=protected-access

            self.assertFalse(result.passed)
            self.assertFalse(result.boundary_ordering_validated)
            self.assertIn("epoch completion", result.message)
            self.assertFalse((config.output_dir / "transition_metrics.jsonl").exists())

    async def test_metadata_cannot_relax_the_observed_gate_requirement(self):
        """Unrecognized build metadata cannot weaken transition evidence."""
        clock = {"now": 0.0}

        def monotonic() -> float:
            """Return the deterministic test clock."""
            return clock["now"]

        async def fake_sleep(delay_s: float) -> None:
            """Advance the deterministic clock without blocking."""
            clock["now"] += max(0.0, delay_s)

        class _FakeTime:
            """Minimal time module replacement for orchestrator monotonic calls."""

            @staticmethod
            def monotonic() -> float:
                """Return the fake monotonic clock."""
                return monotonic()

        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            config = replace(
                _config_with_example_dir(root, BackendType.DPDK_PCI),
                epoch=EpochConfig(
                    duration_s=15.0,
                    initial_duration_s=5.0,
                    overlap_window_ms=500,
                ),
                output_dir=root / "out",
            )
            config.output_dir.mkdir()
            config_v2 = (
                config.process.examples_dir
                / config.spec.example_dir
                / config.spec.config_snapshot_v2
            )
            config_v2.parent.mkdir(parents=True)
            config_v2.write_text("snapshot_id: \"v2\"\n", encoding="utf-8")

            sender = _FakeEpochSender(monotonic)
            orch = ValidationOrchestrator(config)
            orch._release_metadata = {  # pylint: disable=protected-access
                "platform_capabilities": ["unrecognized-description"],
            }
            _bind_epoch_fixture(orch, _FakeEpochTraffic(sender), complete_boundary=False)

            with patch(
                "kinetum_validation.scenarios.context.time",
                new=_FakeTime,
            ), patch(
                "kinetum_validation.scenarios.epoch.time",
                new=_FakeTime,
            ), patch(
                "kinetum_validation.scenarios.context.asyncio.sleep",
                side_effect=fake_sleep,
            ):
                result = await run_epoch_test(orch.scenario_context())  # pylint: disable=protected-access

            self.assertFalse(result.passed)
            self.assertFalse(result.boundary_ordering_validated)
            self.assertIn("epoch completion", result.message)

    async def test_direct_switch_closes_edge_and_requires_observed_gate(self):
        """A direct tag switch closes its logical edge without a sustained wait."""
        clock = {"now": 0.0}

        def monotonic() -> float:
            """Return the deterministic test clock."""
            return clock["now"]

        async def fake_sleep(delay_s: float) -> None:
            """Advance the deterministic clock without blocking."""
            clock["now"] += max(0.0, delay_s)

        class _FakeTime:
            """Minimal time module replacement for orchestrator monotonic calls."""

            @staticmethod
            def monotonic() -> float:
                """Return the fake monotonic clock."""
                return monotonic()

        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            config = replace(
                _config_with_example_dir(root),
                epoch=EpochConfig(
                    duration_s=15.0,
                    initial_duration_s=5.0,
                    overlap_window_ms=500,
                ),
                output_dir=root / "out",
            )
            config.output_dir.mkdir()
            config_v2 = (
                config.process.examples_dir
                / config.spec.example_dir
                / config.spec.config_snapshot_v2
            )
            config_v2.parent.mkdir(parents=True)
            config_v2.write_text("snapshot_id: \"v2\"\n", encoding="utf-8")

            sender = _FakeEpochSender(monotonic)
            orch = ValidationOrchestrator(config)
            _bind_epoch_fixture(orch, _FakeEpochTraffic(sender, sustained_overlap=False), complete_boundary=False)

            with patch(
                "kinetum_validation.scenarios.context.time",
                new=_FakeTime,
            ), patch(
                "kinetum_validation.scenarios.epoch.time",
                new=_FakeTime,
            ), patch(
                "kinetum_validation.scenarios.context.asyncio.sleep",
                side_effect=fake_sleep,
            ):
                result = await run_epoch_test(orch.scenario_context())  # pylint: disable=protected-access

            self.assertFalse(result.passed)
            self.assertFalse(result.boundary_ordering_validated)
            self.assertIn("epoch completion", result.message)
            self.assertEqual(sender.overlap_start_count, 1)
            self.assertEqual(sender.overlap_end_count, 0)
            self.assertEqual(sender.overlap_ended_at, -1.0)
            self.assertFalse(sender.active)


class _ObservationClock:
    """Advance an observation deadline without changing the event loop's clock."""

    def __init__(self) -> None:
        """Start at one deterministic local monotonic origin."""
        self.now = 0.0

    def monotonic(self) -> float:
        """Return the current local observation time."""
        return self.now

    async def sleep(self, duration: float) -> None:
        """Advance only the orchestrator's bounded polling clock."""
        self.now += duration


class TestStatsSnapshot(unittest.IsolatedAsyncioTestCase):
    """Stats evidence uses one exact snapshot without inferred settlement."""

    @staticmethod
    def _final_observation(published: int, collected: int) -> StatsResult:
        """Build a complete stream observation over the authored RSS fixture."""
        stats = TestStreamTopologyStatsValidation._clean_rx_rss_6_stats()  # pylint: disable=protected-access
        stats.collection_monotonic_ns = collected
        stats.latest_bank_publication_monotonic_ns = published
        stats.worker_counters = [
            replace(row, publication_generation=published, published_monotonic_ns=published)
            for row in stats.worker_counters
        ]
        for row in stats.stream_stats:
            row.published_monotonic_ns = published
        return stats

    @staticmethod
    def _final_orchestrator(root: Path) -> ValidationOrchestrator:
        """Reuse the exact authored plan for final-publication membership checks."""
        return TestStreamTopologyStatsValidation._rx_rss_6_orchestrator(root)  # pylint: disable=protected-access

    async def test_final_snapshot_waits_for_every_owner_after_the_barrier(self):
        """Equal-time and partially fresh rows cannot qualify the final observation."""
        with tempfile.TemporaryDirectory() as directory:
            orch = self._final_orchestrator(Path(directory))
            baseline = self._final_observation(100, 200)
            equal = self._final_observation(200, 250)
            partial = self._final_observation(201, 300)
            partial.worker_counters[1] = replace(
                partial.worker_counters[1], publication_generation=200, published_monotonic_ns=200,
            )
            for row in partial.stream_stats:
                if row.worker_index == 1:
                    row.published_monotonic_ns = 200
            fresh = self._final_observation(301, 400)
            client = _SequenceStatsKinetumCtl([baseline, equal, partial, fresh])
            orch._kinetumctl = client  # pylint: disable=protected-access
            clock = _ObservationClock()
            with patch("kinetum_validation.scenarios.context.time", clock), patch(
                "kinetum_validation.scenarios.epoch.time", clock
            ), patch(
                "kinetum_validation.scenarios.context.asyncio.sleep", clock.sleep
            ):
                observed = await orch.scenario_context().get_final_stats_snapshot()  # pylint: disable=protected-access
            self.assertIs(observed, fresh)
            self.assertEqual(client.calls, 4)

    async def test_final_snapshot_waits_for_qos_and_worker_bank_agreement(self):
        """A fresh worker bank does not make an older QoS bank current."""
        with tempfile.TemporaryDirectory() as directory:
            orch = self._final_orchestrator(Path(directory))
            baseline = self._final_observation(100, 200)
            lagging = self._final_observation(301, 400)
            fresh = self._final_observation(401, 500)
            # Each RX stream advances once; worker/stage banks publish before QoS.
            for stats in (lagging, fresh):
                stats.rx_packets += 12
                stats.tx_packets += 12
                stats.rx_bytes += 768
                stats.tx_bytes += 768
                stats.worker_counters = [
                    replace(row, rx_packets=202, tx_packets=202, rx_bytes=12928, tx_bytes=12928)
                    for row in stats.worker_counters
                ]
                for row in stats.stream_stats:
                    increment = 1 if row.direction == "rx" else 2
                    row.packets += increment
                    row.bytes += increment * 64
                stats.stage_stats[0] = StageStatsResult(
                    stage_id="qos", in_packets=1212, out_packets=1212,
                    in_bytes=77568, out_bytes=77568,
                )
            for row in fresh.module_counter_stats:
                if row.name == "qos.packets_allowed":
                    row.value = 202
                elif row.name == "qos.bytes_allowed":
                    row.value = 12928
            client = _SequenceStatsKinetumCtl([baseline, lagging, fresh])
            orch._kinetumctl = client  # pylint: disable=protected-access
            clock = _ObservationClock()
            with patch("kinetum_validation.scenarios.context.time", clock), patch(
                "kinetum_validation.scenarios.context.asyncio.sleep", clock.sleep
            ):
                observed = await orch.scenario_context().get_final_stats_snapshot()
            self.assertIs(observed, fresh)
            self.assertEqual(client.calls, 3)

    async def test_final_snapshot_rejects_invalid_qos_causes_without_retry(self):
        """Coherent cause disagreement is invalid evidence, not publication lag."""
        with tempfile.TemporaryDirectory() as directory:
            orch = self._final_orchestrator(Path(directory))
            baseline = self._final_observation(100, 200)
            invalid = self._final_observation(301, 400)
            next(row for row in invalid.module_counter_stats if row.name == "qos.rate_limit_drops").value = 1
            client = _SequenceStatsKinetumCtl([baseline, invalid, self._final_observation(401, 500)])
            orch._kinetumctl = client  # pylint: disable=protected-access
            with self.assertRaisesRegex(RuntimeError, "drop causes disagree"):
                await orch.scenario_context().get_final_stats_snapshot()
            self.assertEqual(client.calls, 2)

    async def test_final_snapshot_failure_cannot_be_replaced_by_later_success(self):
        """A failed query remains a failure inside the explicit freshness wait."""
        with tempfile.TemporaryDirectory() as directory:
            orch = self._final_orchestrator(Path(directory))
            client = _SequenceStatsKinetumCtl([
                self._final_observation(100, 200),
                StatsResult(success=False, diagnostic="query failed"),
                self._final_observation(301, 400),
            ])
            orch._kinetumctl = client  # pylint: disable=protected-access
            clock = _ObservationClock()
            with patch("kinetum_validation.scenarios.context.time", clock), patch(
                "kinetum_validation.scenarios.epoch.time", clock
            ), patch(
                "kinetum_validation.scenarios.context.asyncio.sleep", clock.sleep
            ), self.assertRaisesRegex(RuntimeError, "observation failed"):
                await orch.scenario_context().get_final_stats_snapshot()  # pylint: disable=protected-access
            self.assertEqual(client.calls, 2)

    async def test_final_snapshot_rejects_identity_membership_and_counter_regression(self):
        """Fresh timestamps cannot legitimize a different or contradictory stream snapshot."""
        baseline = self._final_observation(100, 200)
        fresh = self._final_observation(301, 400)
        changed_generation = copy.deepcopy(fresh)
        changed_generation.runtime_generation += 1
        changed_plan = copy.deepcopy(fresh)
        changed_plan.transition_plan_content_hash = base64.b64encode(b"2" * 32).decode("ascii")
        missing = copy.deepcopy(fresh)
        missing.stream_stats.pop()
        regressed = copy.deepcopy(fresh)
        regressed.stream_stats[0].packets -= 1
        regressed.stream_stats[0].bytes -= 64
        regressed.rx_packets -= 1
        regressed.rx_bytes -= 64
        regressed.worker_counters[0] = replace(
            regressed.worker_counters[0], rx_packets=199, rx_bytes=12736,
        )
        for candidate in (changed_generation, changed_plan, missing, regressed):
            with self.subTest(candidate=candidate), tempfile.TemporaryDirectory() as directory:
                orch = self._final_orchestrator(Path(directory))
                client = _SequenceStatsKinetumCtl([baseline, candidate])
                orch._kinetumctl = client  # pylint: disable=protected-access
                clock = _ObservationClock()
                with patch("kinetum_validation.scenarios.context.time", clock), patch(
                    "kinetum_validation.scenarios.epoch.time", clock
                ), patch(
                    "kinetum_validation.scenarios.context.asyncio.sleep", clock.sleep
                ), self.assertRaises(RuntimeError):
                    await orch.scenario_context().get_final_stats_snapshot()  # pylint: disable=protected-access
                self.assertEqual(client.calls, 2)

    async def test_final_snapshot_deadline_does_not_accept_stale_values(self):
        """Exhausting the publication deadline fails instead of returning the last sample."""
        with tempfile.TemporaryDirectory() as directory:
            orch = self._final_orchestrator(Path(directory))
            client = _SequenceStatsKinetumCtl([self._final_observation(100, 200)])
            orch._kinetumctl = client  # pylint: disable=protected-access
            clock = _ObservationClock()
            with patch("kinetum_validation.scenarios.context.time", clock), patch(
                "kinetum_validation.scenarios.epoch.time", clock
            ), patch(
                "kinetum_validation.scenarios.context.asyncio.sleep", clock.sleep
            ), patch("kinetum_validation.scenarios.context.CONTROL_OBSERVATION_TIMEOUT_S", 0.3), self.assertRaisesRegex(
                RuntimeError, "observation window"
            ):
                await orch.scenario_context().get_final_stats_snapshot()  # pylint: disable=protected-access
            self.assertGreaterEqual(client.calls, 1)

    async def test_final_snapshot_rejects_changed_worker_publication(self):
        """A new retrieval timestamp cannot hide changed contents under one worker generation."""
        for fault in ("worker", "stream"):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as directory:
                orch = self._final_orchestrator(Path(directory))
                baseline = self._final_observation(100, 200)
                changed = self._final_observation(301 if fault == "worker" else 100, 400)
                if fault == "worker":
                    changed.worker_counters = [
                        replace(row, publication_generation=100) for row in changed.worker_counters
                    ]
                else:
                    changed.stream_stats[0].rejected_packets = 1
                client = _SequenceStatsKinetumCtl([baseline, changed])
                orch._kinetumctl = client  # pylint: disable=protected-access
                with self.assertRaisesRegex(RuntimeError, "changed without publication"):
                    await orch.scenario_context().get_final_stats_snapshot()
                self.assertEqual(client.calls, 2)

    async def test_final_snapshot_cancellation_propagates(self):
        """Cancellation leaves the observation incomplete rather than returning old evidence."""
        with tempfile.TemporaryDirectory() as directory:
            orch = self._final_orchestrator(Path(directory))
            client = _SequenceStatsKinetumCtl([self._final_observation(100, 200)])
            orch._kinetumctl = client  # pylint: disable=protected-access
            clock = _ObservationClock()
            query = AsyncMock(side_effect=[self._final_observation(100, 200), asyncio.CancelledError()])
            with patch.object(client, "get_stats", query), patch(
                "kinetum_validation.scenarios.context.time", clock
            ), patch(
                "kinetum_validation.scenarios.epoch.time", clock
            ), patch("kinetum_validation.scenarios.context.asyncio.sleep", clock.sleep), self.assertRaises(
                asyncio.CancelledError
            ):
                await orch.scenario_context().get_final_stats_snapshot()  # pylint: disable=protected-access
            self.assertEqual(query.await_count, 2)

    async def test_queries_one_exact_snapshot_without_hidden_retry(self):
        """A second available response cannot replace the first observation."""
        with tempfile.TemporaryDirectory() as tmpdir:
            config = _config_with_example_dir(Path(tmpdir))
            orch = ValidationOrchestrator(config)
            orch._kinetumctl = _SequenceStatsKinetumCtl([  # pylint: disable=protected-access
                StatsResult(
                    success=True,
                    rx_packets=10,
                ),
                StatsResult(
                    success=True,
                    rx_packets=20,
                ),
            ])

            stats = await orch.scenario_context().get_stats_snapshot()  # pylint: disable=protected-access

            self.assertTrue(stats.success)
            self.assertEqual(stats.rx_packets, 10)
            self.assertEqual(orch._kinetumctl.calls, 1)  # pylint: disable=protected-access
            self.assertEqual(
                orch._kinetumctl.selections,  # pylint: disable=protected-access
                [StatsSelection(
                    include_stage_stats=True,
                    include_worker_epoch_stats=True,
                    include_region_epoch_stats=True,
                    include_boundary_epoch_stats=True,
                )],
            )

    async def test_failed_snapshot_remains_an_exact_failed_observation(self):
        """One failed response is returned without synthetic convergence."""
        with tempfile.TemporaryDirectory() as tmpdir:
            config = _config_with_example_dir(Path(tmpdir))
            orch = ValidationOrchestrator(config)
            orch._kinetumctl = _SequenceStatsKinetumCtl([  # pylint: disable=protected-access
                StatsResult(
                    success=False,
                    diagnostic="application unavailable",
                ),
            ])

            stats = await orch.scenario_context().get_stats_snapshot()  # pylint: disable=protected-access

            self.assertFalse(stats.success)
            self.assertEqual(stats.diagnostic, "application unavailable")
            self.assertEqual(orch._kinetumctl.calls, 1)  # pylint: disable=protected-access
            with self.assertRaisesRegex(RuntimeError, "required observation"):
                require_active_snapshot_observation(stats, "required observation")

            for malformed in (
                StatsResult(success=True, active_snapshot_id="", active_epoch=7),
                StatsResult(success=True, active_snapshot_id="snapshot-a", active_epoch=0),
            ):
                with self.subTest(malformed=malformed), self.assertRaisesRegex(
                    RuntimeError,
                    "omitted active snapshot identity",
                ):
                    require_active_snapshot_observation(malformed, "required observation")

            admitted = StatsResult(
                success=True,
                active_snapshot_id="snapshot-a",
                active_epoch=7,
            )
            self.assertEqual(
                require_active_snapshot_observation(admitted, "required observation"),
                ("snapshot-a", 7),
            )
            with self.assertRaisesRegex(RuntimeError, "disagrees with snapshot-b"):
                require_active_snapshot_observation(admitted, "required observation", "snapshot-b")


class TestStreamTopologyStatsValidation(unittest.TestCase):
    """Stream-topology evidence gates should fail closed."""

    @staticmethod
    def _rx_rss_6_config(root: Path) -> ValidationConfig:
        """Build a d430-style RX/RSS config for stats validation tests."""
        return replace(
            _config_with_example_dir(root),
            backend=BackendConfig(
                backend_type=BackendType.DPDK_PCI,
                ports=(
                    PortSpec("wan0", "", "rx"),
                    PortSpec("wan1", "", "rx"),
                    PortSpec("lan0", "", "tx"),
                ),
            ),
            stream_topology=StreamTopologyProfile.RX_RSS_6,
        )

    @classmethod
    def _rx_rss_6_orchestrator(cls, root: Path) -> ValidationOrchestrator:
        """Build an orchestrator whose evidence identities come from a plan."""
        plan_file = root / "configs" / "plan.pbtxt"
        plan_file.parent.mkdir(parents=True, exist_ok=True)
        parts = [dedent("""
                packet_storage_domains {
                  storage_domain_id: "storage_fixture_primary"
                  buffer_count: 131071
                  host_numa_node: 0
                }
                ports {
                  logical_name: "wan0"
                  io_driver_instance_id: "driver_fixture_primary"
                  driver_port_id: "wan0"
                  direction: PORT_DIRECTION_RX_ONLY
                  resolved_mac_address: "<\\375\\376\\005\\304\\200"
                }
                ports {
                  logical_port_id: 1
                  logical_name: "wan1"
                  io_driver_instance_id: "driver_fixture_primary"
                  driver_port_id: "wan1"
                  direction: PORT_DIRECTION_RX_ONLY
                  resolved_mac_address: "<\\375\\376\\005\\304\\204"
                }
                ports {
                  logical_port_id: 2
                  logical_name: "lan0"
                  io_driver_instance_id: "driver_fixture_primary"
                  driver_port_id: "lan0"
                  direction: PORT_DIRECTION_TX_ONLY
                  resolved_mac_address: "<\\375\\376\\005\\304\\202"
                }
                    """)]
        for lane in range(6):
            parts.append(f"""
worker_placements {{
  worker_id: "w{lane}"
  worker_index: {lane}
  cpu_core_ids: {lane + 1}
}}
""")
            for stage in ("acl0", "acl1", "nat", "qos"):
                parts.append(f"""
stage_instances {{
  stage_instance_id: "{lane}.{stage}"
  lane_id: "lane_{lane}"
  logical_stage_id: "{stage}"
  context_instance_id: "{stage}@lane_{lane}"
}}
""")
        for port_id, port in enumerate(("wan0", "wan1", "lan0")):
            direction = "rx" if port_id < 2 else "tx"
            streams = []
            for lane in range(6):
                stream = f"{port}.{direction}.lane_{lane}"
                streams.append(f'  stream_ids: "{stream}"')
                storage = (f'  steering_profile_id: "steering_rss_{port}"\n'
                           '  rx_storage_domain_id: "storage_fixture_primary"' if direction == "rx"
                           else '  tx_storage {\n    storage_domain_ids: "storage_fixture_primary"\n  }')
                parts.append(f"""
io_streams {{
  io_stream_id: "{stream}"
  logical_port_id: {port_id}
  direction: IO_STREAM_DIRECTION_{direction.upper()}
  lane_id: "lane_{lane}"
  driver_queue_id: {lane}
  owning_worker_id: "w{lane}"
  descriptor_count: 2048
{storage}
}}
""")
            if direction == "tx":
                continue
            parts.extend(["traffic_steering_profiles {", f'  steering_profile_id: "steering_rss_{port}"',
                          "  kind: TRAFFIC_STEERING_KIND_RSS", *streams,
                          '  hash_fields: "ipv4"', '  hash_fields: "udp"', '  hash_fields: "tcp"', "}"])
            for sender in range(6):
                for receiver in range(6):
                    if sender != receiver:
                        parts.append(f"""
boundaries {{
  boundary_id: "edge{port_id}.{sender}.{receiver}"
  from_stage_instance_id: "{sender}.acl{port_id}"
  to_stage_instance_id: "{receiver}.nat"
  sender_worker_id: "w{sender}"
  receiver_worker_id: "w{receiver}"
  data_ring_capacity: 256
  future_output_hold_capacity: 256
}}
""")
        for module, stages in (("acl", ("acl0", "acl1")), ("nat44", ("nat",)), ("qos", ("qos",))):
            parts.extend(["module_context_domains {", f'  module_id: "kinetum.{module}"'])
            parts.extend(f'  context_instance_ids: "{stage}@lane_{lane}"' for stage in stages for lane in range(6))
            parts.append("}")
        parts.extend(["receive_affinities {", '  logical_stage_id: "nat"', '  reference_port: "wan0"', "}"])
        plan_file.write_text("\n".join(parts) + "\n", encoding="utf-8")
        orchestrator = ValidationOrchestrator(cls._rx_rss_6_config(root))
        orchestrator._apply_resolved_plan_ports(  # pylint: disable=protected-access
            plan_file
        )
        return orchestrator

    @staticmethod
    def _clean_rx_rss_6_stats() -> StatsResult:
        """Return a complete successful RX/RSS stats snapshot."""
        return StatsResult(
            success=True,
            runtime_generation=1,
            transition_plan_content_hash=base64.b64encode(b"1" * 32).decode("ascii"),
            collection_monotonic_ns=200,
            latest_bank_publication_monotonic_ns=100,
            rx_packets=1200,
            rx_bytes=76800,
            tx_packets=1200,
            tx_bytes=76800,
            expected_workers=6,
            execution_participant_count=6,
            region_count=1,
            allocated_epoch_high_watermark=1,
            worker_counters=[WorkerCounterStatsResult(
                worker_index=lane, observation_epoch=1, publication_generation=1, published_monotonic_ns=100,
                rx_packets=200, tx_packets=200, dropped_packets=0,
                rx_bytes=12800, tx_bytes=12800, fanout_overflow=0,
            ) for lane in range(6)],
            stream_stats=[
                StreamStatsResult(
                    io_stream_id=f"{port}.rx.lane_{lane}",
                    logical_port_id=port_id,
                    direction="rx",
                    owning_region_id=0,
                    worker_index=lane,
                    driver_queue_id=lane,
                    published_monotonic_ns=100,
                    packets=100,
                    bytes=6400,
                    rejected_packets=0,
                )
                for port_id, port in enumerate(("wan0", "wan1"))
                for lane in range(6)
            ] + [
                StreamStatsResult(
                    io_stream_id=f"lan0.tx.lane_{lane}",
                    logical_port_id=2,
                    direction="tx",
                    owning_region_id=0,
                    worker_index=lane,
                    driver_queue_id=lane,
                    published_monotonic_ns=100,
                    packets=200,
                    bytes=12800,
                    rejected_packets=0,
                )
                for lane in range(6)
            ],
            traffic_steering_stats=[
                TrafficSteeringStatsResult(
                    steering_profile_id=f"steering_rss_{port}",
                    kind="rss",
                    io_stream_ids=[f"{port}.rx.lane_{i}" for i in range(6)],
                )
                for port in ("wan0", "wan1")
            ],
            module_context_domains=[
                ModuleContextDomainResult(
                    module_id=module,
                    context_instance_ids=[f"{stage}@lane_{lane}" for stage in stages for lane in range(6)],
                )
                for module, stages in (
                    ("kinetum.acl", ("acl0", "acl1")),
                    ("kinetum.nat44", ("nat",)),
                    ("kinetum.qos", ("qos",)),
                )
            ],
            module_context_count=24,
            active_epoch=1,
            module_counter_stats=[
                ModuleCounterStatsResult(
                    module_id="kinetum.qos", context_instance_id=f"qos@lane_{lane}",
                    context_index=18 + lane, worker_index=lane, epoch=1, name=name, value=value,
                )
                for lane in range(6)
                for name, value in (
                    ("qos.packets_allowed", 200), ("qos.packets_dropped", 0),
                    ("qos.bytes_allowed", 12800), ("qos.bytes_dropped", 0), ("qos.active_flows", 1),
                    ("qos.unconfigured_drops", 0), ("qos.rate_limit_drops", 0),
                    ("qos.flow_capacity_drops", 0), ("qos.invalid_input_drops", 0),
                )
            ],
            stage_stats=[StageStatsResult(
                stage_id="qos", in_packets=1200, out_packets=1200, dropped_packets=0,
                in_bytes=76800, out_bytes=76800,
            )],
            storage_domain_stats=[
                StorageDomainStatsResult(
                    storage_domain_id="storage_fixture_primary",
                    host_numa_node=0,
                    buffer_count=131071,
                    required_min_buffers=12288,
                    safety_margin=64,
                    observation_state=(
                        "PROVIDER_OBSERVATION_STATE_AVAILABLE_APPROXIMATE"
                    ),
                    in_use=0,
                    available=131071,
                ),
            ],
            port_stats=[
                PortStatsResult(
                    logical_port_id=port_id,
                    logical_name=port,
                    io_driver_instance_id="driver_fixture_primary",
                    driver_port_id=port,
                    observation_state=(
                        "PROVIDER_OBSERVATION_STATE_AVAILABLE_EXACT"
                    ),
                    rx_packets=600,
                    tx_packets=0,
                    rx_bytes=38400,
                    tx_bytes=0,
                    rx_missed=0,
                    rx_errors=0,
                    tx_errors=0,
                    rx_no_buffer=0,
                )
                for port_id, port in enumerate(("wan0", "wan1"))
            ],
        )

    def test_qos_accounting_requires_complete_canonical_context_evidence(self):
        """Missing, repeated, foreign, and contradictory cause rows never become zeros."""
        with tempfile.TemporaryDirectory() as directory:
            orch = self._rx_rss_6_orchestrator(Path(directory))
            topology = orch.scenario_context().plan_topology
            clean = self._clean_rx_rss_6_stats()
            self.assertTrue(qos_accounting_complete(clean, topology))
            for fault in (
                "missing", "duplicate", "foreign", "module", "negative", "boolean", "epoch", "owner", "cause",
            ):
                with self.subTest(fault=fault):
                    stats = copy.deepcopy(clean)
                    row = stats.module_counter_stats[0]
                    if fault == "missing":
                        stats.module_counter_stats.pop()
                    elif fault == "duplicate":
                        stats.module_counter_stats.append(copy.copy(row))
                    elif fault == "foreign":
                        row.context_instance_id = "unknown"
                    elif fault == "module":
                        row.module_id = "unknown"
                    elif fault == "negative":
                        row.value = -1
                    elif fault == "boolean":
                        row.value = True
                    elif fault == "epoch":
                        row.epoch = 0
                    elif fault == "owner":
                        row.worker_index += 1
                    else:
                        invalid = next(
                            item for item in stats.module_counter_stats if item.name == "qos.invalid_input_drops"
                        )
                        invalid.value = 1
                    with self.assertRaises(RuntimeError):
                        qos_accounting_complete(stats, topology)
            absent = copy.deepcopy(clean)
            absent.module_counter_stats = []
            with self.assertRaises(RuntimeError):
                qos_accounting_complete(absent, topology)
            qos, = (domain for domain in topology.module_context_domains if domain.module_id == "kinetum.qos")
            drops = len(qos.context_instance_ids)
            packet_bytes = 64
            for cause in ("unconfigured", "rate_limit", "flow_capacity", "invalid_input"):
                with self.subTest(cause=cause):
                    stats = copy.deepcopy(clean)
                    for row in stats.module_counter_stats:
                        if row.name in (f"qos.{cause}_drops", "qos.packets_dropped"):
                            row.value = 1
                        elif row.name == "qos.bytes_dropped":
                            row.value = packet_bytes
                    self.assertFalse(qos_accounting_complete(stats, topology))
                    # The stage publication must include one drop per planned QoS context.
                    stage, = stats.stage_stats
                    stage.in_packets += drops
                    stage.dropped_packets += drops
                    stage.in_bytes += drops * packet_bytes
                    self.assertTrue(qos_accounting_complete(stats, topology))

    def test_default_topology_does_not_require_stream_stats(self):
        """The default topology needs no additional RSS evidence predicate."""
        with tempfile.TemporaryDirectory() as tmpdir:
            orch = self._rx_rss_6_orchestrator(Path(tmpdir))
            orch.config = _config_with_example_dir(Path(tmpdir))

            result = orch.streams.validate(
                StatsResult(success=True),
            )

            self.assertFalse(result.required)
            self.assertTrue(result.passed)

    def test_per_queue_storage_requires_every_original_domain_without_rss(self):
        """Per-queue storage requires complete evidence with either queue topology."""
        for rss in (False, True):
            with self.subTest(rss=rss), tempfile.TemporaryDirectory() as tmpdir:
                orch = self._rx_rss_6_orchestrator(Path(tmpdir))
                orch.config = replace(
                    orch.config,
                    storage_profile=StorageProfile.PER_RX_QUEUE,
                    stream_topology=(StreamTopologyProfile.RX_RSS_6 if rss else StreamTopologyProfile.DEFAULT),
                )
                topology = orch._plan_topology  # pylint: disable=protected-access
                self.assertIsNotNone(topology)
                retained = tuple(stream for stream in topology.io_streams if rss or stream.driver_queue_id == 0)
                rx = tuple(
                    replace(stream, rx_storage_domain_id=f"pool_{index}")
                    for index, stream in enumerate(retained)
                    if stream.direction == "IO_STREAM_DIRECTION_RX"
                )
                tx = tuple(
                    replace(stream, tx_storage_domain_ids=tuple(
                        source.rx_storage_domain_id for source in rx
                    ))
                    for stream in retained if stream.direction == "IO_STREAM_DIRECTION_TX"
                )
                domains = tuple(
                    replace(topology.storage_domains[0], storage_domain_id=stream.rx_storage_domain_id,
                            buffer_count=26048)
                    for stream in rx
                )
                profiles = tuple(replace(
                    profile,
                    kind=("TRAFFIC_STEERING_KIND_RSS" if rss else "TRAFFIC_STEERING_KIND_NONE"),
                    stream_ids=tuple(stream.io_stream_id for stream in rx
                                     if stream.steering_profile_id == profile.steering_profile_id),
                ) for profile in topology.steering_profiles)
                exact = replace(topology, io_streams=rx + tx, storage_domains=domains, steering_profiles=profiles)
                orch._plan_topology = exact  # pylint: disable=protected-access
                stats = self._clean_rx_rss_6_stats()
                stats.stream_stats = [stream for stream in stats.stream_stats if rss or stream.driver_queue_id == 0]
                stats.rx_packets = sum(stream.packets for stream in stats.stream_stats if stream.direction == "rx")
                stats.rx_bytes = sum(stream.bytes for stream in stats.stream_stats if stream.direction == "rx")
                stats.tx_packets = sum(stream.packets for stream in stats.stream_stats if stream.direction == "tx")
                stats.tx_bytes = sum(stream.bytes for stream in stats.stream_stats if stream.direction == "tx")
                stats.storage_domain_stats = [
                    replace(stats.storage_domain_stats[0], storage_domain_id=domain.storage_domain_id,
                            buffer_count=26048, available=26048)
                    for domain in domains
                ]
                result = orch.streams.validate(stats)
                self.assertTrue(result.required)
                self.assertTrue(result.passed, result.message)
                stats.storage_domain_stats.pop()
                rejected = orch.streams.validate(stats)
                self.assertFalse(rejected.passed)

                malformed = (
                    replace(exact, io_streams=(
                        replace(rx[0], rx_storage_domain_id=rx[1].rx_storage_domain_id),
                    ) + rx[1:] + tx),
                    replace(exact, io_streams=rx + (
                        replace(tx[0], tx_storage_domain_ids=(rx[0].rx_storage_domain_id,)),
                    ) + tx[1:]),
                    replace(exact, storage_transitions=(PlanStorageTransitionMetadata(
                        transition_id="copy", from_storage_domain_id=rx[0].rx_storage_domain_id,
                        to_storage_domain_id=rx[1].rx_storage_domain_id,
                    ),)),
                )
                for changed in malformed:
                    with self.assertRaises(RuntimeError):
                        changed.check_storage(orch.config.storage_profile)

    def test_rx_rss_6_requires_all_rx_streams_and_rss_profiles(self):
        """The RX/RSS topology should pass only with complete clean evidence."""
        with tempfile.TemporaryDirectory() as tmpdir:
            orch = self._rx_rss_6_orchestrator(Path(tmpdir))

            result = orch.streams.validate(
                self._clean_rx_rss_6_stats(),
            )

            self.assertTrue(result.required)
            self.assertTrue(result.passed)
            self.assertIn("validated 12 RX streams", result.message)
            self.assertIn("6 TX streams", result.message)
            self.assertIn("3 module-context domains", result.message)
            self.assertIn("stream-balance", result.message)
            self.assertIn("storage-domain pressure", result.message)
            self.assertIn("port counters", result.message)

            foreign = self._clean_rx_rss_6_stats()
            foreign.module_context_domains.append(
                ModuleContextDomainResult(
                    module_id="foreign_domain"
                )
            )
            rejected = orch.streams.validate(
                foreign
            )
            self.assertFalse(rejected.passed)
            self.assertIn("module-context domains differ from plan", rejected.message)

    def test_rx_rss_6_rejects_foreign_placement_even_with_complete_sets(self):
        """A queue permutation on one WAN must not pass a check of the per-port sets alone."""
        with tempfile.TemporaryDirectory() as directory:
            orch = self._rx_rss_6_orchestrator(Path(directory))
            plan = orch.streams.topology
            other = next(p.logical_port_id for p in plan.ports if p.logical_name == "wan1")
            changed = tuple(
                replace(s, driver_queue_id=(s.driver_queue_id + 1) % 6) if s.logical_port_id == other else s
                for s in plan.io_streams
            )
            for invalid in (
                replace(plan, io_streams=changed),
                replace(plan, workers=(replace(plan.workers[0], region_id=1), *plan.workers[1:])),
                replace(plan, workers=(replace(plan.workers[0], cpu=plan.workers[1].cpu), *plan.workers[1:])),
                replace(plan, module_contexts=plan.module_contexts + plan.module_contexts[:1]),
            ):
                with self.subTest(plan=invalid), self.assertRaises(ValueError):
                    replace(orch.streams, topology=invalid).plan_facts()

    def test_rx_rss_6_rejects_missing_stream_stats(self):
        """Every planned RX and TX stream must have an observation."""
        with tempfile.TemporaryDirectory() as tmpdir:
            orch = self._rx_rss_6_orchestrator(Path(tmpdir))
            for index in (0, -1):
                with self.subTest(stream_index=index):
                    stats = self._clean_rx_rss_6_stats()
                    stats.stream_stats.pop(index)
                    result = orch.streams.validate(stats)
                    self.assertTrue(result.required)
                    self.assertFalse(result.passed)
                    self.assertIn("missing expected stream stats", result.message)

    def test_rx_rss_6_rejects_unclean_stream_stats(self):
        """Software stream rejections invalidate multi-stream evidence."""
        with tempfile.TemporaryDirectory() as tmpdir:
            orch = self._rx_rss_6_orchestrator(Path(tmpdir))
            for index in (0, -1):
                with self.subTest(stream_index=index):
                    stats = self._clean_rx_rss_6_stats()
                    stats.stream_stats[index].rejected_packets = 1
                    result = orch.streams.validate(stats)
                    self.assertTrue(result.required)
                    self.assertFalse(result.passed)
                    self.assertIn("rejected_packets=1", result.message)

    def test_rx_rss_6_rejects_unbalanced_stream_distribution(self):
        """RSS6 accepts one twelfth of a port's packets and rejects one packet less."""
        with tempfile.TemporaryDirectory() as tmpdir:
            orch = self._rx_rss_6_orchestrator(Path(tmpdir))
            # Keep the port total fixed. At the larger scale both shares round to the same float.
            for minimum in (50, 1 << 54):
                for delta in (1, 0, -1):
                    with self.subTest(minimum=minimum, delta=delta):
                        stats = self._clean_rx_rss_6_stats()
                        counts = (minimum + delta, 3 * minimum - delta) + (2 * minimum,) * 4
                        for row, packets in zip(stats.stream_stats[:6], counts, strict=True):
                            row.packets = packets
                            row.bytes = packets * 64
                        stats.rx_packets = sum(row.packets for row in stats.stream_stats if row.direction == "rx")
                        stats.rx_bytes = stats.rx_packets * 64
                        result = orch.streams.validate(stats)
                        self.assertTrue(result.required)
                        self.assertEqual(result.passed, delta >= 0, result.message)
                        if delta < 0:
                            self.assertIn("unbalanced RX stream distribution: wan0.rx.lane_0 ", result.message)
                            self.assertIn("min_share=0.083", result.message)

    def test_rx_rss_6_rejects_missing_rss_steering_evidence(self):
        """Multi-stream RX must be backed by admitted RSS steering profiles."""
        with tempfile.TemporaryDirectory() as tmpdir:
            orch = self._rx_rss_6_orchestrator(Path(tmpdir))
            stats = self._clean_rx_rss_6_stats()
            stats.traffic_steering_stats.pop()

            result = orch.streams.validate(stats)

            self.assertTrue(result.required)
            self.assertFalse(result.passed)
            self.assertIn("expected 2 RSS steering profiles", result.message)

    def test_rx_rss_6_rejects_missing_storage_domain_evidence(self):
        """Multi-stream RX must carry packet-storage pressure evidence."""
        with tempfile.TemporaryDirectory() as tmpdir:
            orch = self._rx_rss_6_orchestrator(Path(tmpdir))
            stats = self._clean_rx_rss_6_stats()
            stats.storage_domain_stats.clear()

            result = orch.streams.validate(stats)

            self.assertTrue(result.required)
            self.assertFalse(result.passed)
            self.assertIn(
                "missing expected packet-storage-domain stats",
                result.message,
            )

    def test_rx_rss_6_rejects_unexpected_storage_domain_shape(self):
        """The selected shared-storage RSS fixture owns exactly one domain."""
        with tempfile.TemporaryDirectory() as tmpdir:
            orch = self._rx_rss_6_orchestrator(Path(tmpdir))
            stats = self._clean_rx_rss_6_stats()
            stats.storage_domain_stats.append(
                StorageDomainStatsResult(
                    storage_domain_id="storage_dpdk_1",
                    host_numa_node=0,
                    buffer_count=131071,
                    required_min_buffers=12288,
                    safety_margin=64,
                    available=131071,
                ),
            )

            result = orch.streams.validate(stats)

            self.assertTrue(result.required)
            self.assertFalse(result.passed)
            self.assertIn(
                "packet-storage-domain stats identities differ from plan",
                result.message,
            )

    def test_rx_rss_6_rejects_incomplete_storage_domain_metadata(self):
        """NUMA and sizing facts are part of compiled storage evidence."""
        with tempfile.TemporaryDirectory() as tmpdir:
            orch = self._rx_rss_6_orchestrator(Path(tmpdir))
            stats = self._clean_rx_rss_6_stats()
            stats.storage_domain_stats[0].host_numa_node = None
            stats.storage_domain_stats[0].required_min_buffers = 0

            result = orch.streams.validate(stats)

            self.assertTrue(result.required)
            self.assertFalse(result.passed)
            self.assertIn("host_numa_node=None", result.message)
            self.assertIn("required_min_buffers=0", result.message)

    def test_rx_rss_6_rejects_unavailable_storage_observation(self):
        """A failed native occupancy read invalidates required evidence."""
        with tempfile.TemporaryDirectory() as tmpdir:
            orch = self._rx_rss_6_orchestrator(Path(tmpdir))
            stats = self._clean_rx_rss_6_stats()
            stats.storage_domain_stats[0].observation_state = (
                "PROVIDER_OBSERVATION_STATE_READ_FAILED"
            )
            stats.storage_domain_stats[0].in_use = None
            stats.storage_domain_stats[0].available = None

            result = orch.streams.validate(stats)

            self.assertTrue(result.required)
            self.assertFalse(result.passed)
            self.assertIn("observation_state=PROVIDER_OBSERVATION_STATE_READ_FAILED", result.message)

    def test_rx_rss_6_rejects_missing_port_evidence(self):
        """Multi-stream RX must expose exact logical-port provider counters."""
        with tempfile.TemporaryDirectory() as tmpdir:
            orch = self._rx_rss_6_orchestrator(Path(tmpdir))
            stats = self._clean_rx_rss_6_stats()
            stats.port_stats.pop()

            result = orch.streams.validate(stats)

            self.assertTrue(result.required)
            self.assertFalse(result.passed)
            self.assertIn("missing expected RX port stats", result.message)

    def test_rx_rss_6_rejects_unclean_port_evidence(self):
        """Port-level misses or read failures invalidate physical RX evidence."""
        with tempfile.TemporaryDirectory() as tmpdir:
            orch = self._rx_rss_6_orchestrator(Path(tmpdir))
            stats = self._clean_rx_rss_6_stats()
            stats.port_stats[0].io_driver_instance_id = "wrong_driver"
            stats.port_stats[0].rx_missed = 1
            stats.port_stats[1].observation_state = (
                "PROVIDER_OBSERVATION_STATE_READ_FAILED"
            )
            stats.port_stats[1].rx_packets = None

            result = orch.streams.validate(stats)

            self.assertTrue(result.required)
            self.assertFalse(result.passed)
            self.assertIn("io_driver_instance_id=wrong_driver", result.message)
            self.assertIn("rx_missed=1", result.message)
            self.assertIn("PROVIDER_OBSERVATION_STATE_READ_FAILED", result.message)

    def test_rx_rss_6_rejects_missing_module_context_domain_evidence(self):
        """Observed module populations must equal the complete compiled populations."""
        with tempfile.TemporaryDirectory() as tmpdir:
            orch = self._rx_rss_6_orchestrator(Path(tmpdir))
            stats = self._clean_rx_rss_6_stats()
            stats.module_context_domains.pop()

            result = orch.streams.validate(stats)

            self.assertTrue(result.required)
            self.assertFalse(result.passed)
            self.assertIn("module-context domains differ from plan", result.message)
