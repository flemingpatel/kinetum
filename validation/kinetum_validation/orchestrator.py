"""Test Orchestrator - coordinate test execution across all components.

The orchestrator manages the full test lifecycle:
1. Build one canonical bundle from installed runtime and validation artifacts
2. Start installed Photon and wait through exact PACKET_READY
3. Setup physical validation resources and the selected traffic driver
4. Run the admitted packet tests
5. Analyze results and generate report

Deployment bindings own file paths, expected queue counts and region counts.
Packet-level NAT qualification is specific to the canonical gateway scenario."""

from __future__ import annotations

import asyncio
import os
import time
from dataclasses import replace
from pathlib import Path
from typing import List, Optional, Tuple, Union

from .config.profiles import BackendType, DeploymentMode, StreamTopologyProfile, TestType
from .results import StatsValidationResult, TestSuiteResult, required_families
from .config.run import TestConfig
from .backend.dpdk_pci import DPDKPCIBackend
from .backend.dpdk_tap import DPDKTapBackend
from .process.runtime_release import collect_runtime_release_metadata
from .scenarios.minimum_frame import run_minimum_frame
from .process.installation import (
    installed_input_errors,
    installed_root_errors,
    is_symlink_free_directory,
    is_symlink_free_regular_file,
)
from .process.system_tools import (
    communicate_bounded_subprocess,
    exact_subprocess_environment,
    RECOVERABLE_EXCEPTIONS,
)
from .process.run_owner import ValidationRunOwner
from .plan_metadata import PlanTopologyMetadata, parse_plan_topology, resolve_runtime_ports
from .process.supervisor import AsyncProcessSupervisor
from .process.kinetumctl import KinetumCtl
from .control.telemetry import StatsSelection
from .report.console import ConsoleReporter
from .traffic.base import TrafficDriver
from .traffic.factory import make_traffic_driver
from .scenarios.context import ScenarioContext
from .report.artifacts import RunArtifacts
from .evidence.streams import StreamEvidence
from .evidence.gateway_epoch import require_full_records
from .scenarios.nat_exchange import run_nat_exchange
from .scenarios.epoch import run_epoch_test
from .scenarios.commit_confirmed import run_commit_confirmed_test
from .scenarios.guardrails import run_guardrails_test
from .scenarios.rollback import run_rollback_test
from .scenarios.standard import run_packet_test


PACKER_COMPLETION_TIMEOUT_S = 300.0


class TestOrchestrator:
    """
    Orchestrate physical-I/O validation test execution.

    Coordinates all test components:
    - Installed Photon supervision of the exact DP/CP pair
    - Backend setup (DPDK TAP or PCI profile)
    - Traffic-driver packet generation and capture
    - Result analysis

    Parameters
    ----------
    config : TestConfig
        Test configuration.
    reporter : ConsoleReporter
        Console reporter for output.
    """

    def __init__(
        self,
        config: TestConfig,
        reporter: Optional[ConsoleReporter] = None,
        release_metadata: Optional[dict] = None,
    ) -> None:
        """Bind one immutable run configuration and reporting authority."""
        self.config = config
        self.reporter = (
            reporter
            if reporter is not None
            else ConsoleReporter(color=config.color)
        )
        self._supervisor: Optional[AsyncProcessSupervisor] = None
        self._backend: Optional[Union[DPDKTapBackend, DPDKPCIBackend]] = None
        self._traffic: Optional[TrafficDriver] = None
        self._kinetumctl: Optional[KinetumCtl] = None
        self._plan_topology: Optional[PlanTopologyMetadata] = None
        self._release_metadata = release_metadata
        self.artifacts = RunArtifacts(config.output_dir, self.reporter)

    def scenario_context(self) -> ScenarioContext:
        """Borrow the exact current resources without transferring coordinator ownership."""
        return ScenarioContext(
            config=self.config, reporter=self.reporter, traffic=self._traffic,
            control=self._kinetumctl, plan_topology=self._plan_topology,
            artifacts=self.artifacts,
        )

    async def run(self) -> TestSuiteResult:
        """
        Run the complete test suite.

        Returns
        -------
        TestSuiteResult
            Combined results from all tests.
        """
        start_time = time.monotonic()
        suite = TestSuiteResult(
            deployment=self.config.deployment, test_type=self.config.test_type, dry_run=self.config.dry_run,
        )
        execution_failure: Optional[BaseException] = None
        try:
            suite.setup_failed = not await self._setup()
            if not suite.setup_failed and not suite.dry_run:
                await self._run_scenarios(suite)
        except BaseException as exc:
            execution_failure = exc
            if isinstance(exc, RECOVERABLE_EXCEPTIONS):
                self.reporter.print_error("Test failed", str(exc))
            raise

        finally:
            try:
                await self._cleanup()
            except BaseException as cleanup_error:
                if execution_failure is not None:
                    raise RuntimeError(
                        "validation execution and cleanup both failed: "
                        f"execution={type(execution_failure).__name__}: {execution_failure}; "
                        f"cleanup={type(cleanup_error).__name__}: {cleanup_error}"
                    ) from cleanup_error
                raise

        suite.total_duration_s = time.monotonic() - start_time
        self.artifacts.save_test_results(suite, self.config.backend_profile)
        return suite

    async def _run_scenarios(self, suite: TestSuiteResult) -> None:
        """Execute the admitted population once, keeping post-run probes outside scored counters."""
        context = self.scenario_context()
        families = required_families(suite.deployment, suite.test_type)
        if suite.test_type == TestType.MINIMUM_FRAME:
            result = await run_minimum_frame(context)
            suite.packet_tests.append(result)
            self.reporter.print_test_result(result)
        elif "packet" in families:
            for size in self.config.packet.sizes_to_test:
                result = await run_packet_test(context, size)
                suite.packet_tests.append(result)
                self.reporter.print_test_result(result)

        if "epoch" in families:
            suite.epoch_test = await run_epoch_test(context)
            self.reporter.print_test_result(suite.epoch_test)
        if "commit_confirmed" in families:
            suite.commit_confirmed_test = await run_commit_confirmed_test(context)
            self.reporter.print_test_result(suite.commit_confirmed_test)
        if "rollback" in families:
            suite.rollback_test = await run_rollback_test(context)
            self.reporter.print_test_result(suite.rollback_test)
        if "guardrails" in families:
            suite.guardrails_test = await run_guardrails_test(context)
            self.reporter.print_test_result(suite.guardrails_test)
        suite.stats_validation = await self._save_dp_stats(context)
        if "nat_exchange" in families:
            suite.nat_exchange = await run_nat_exchange(context)
            self.reporter.print_test_result(suite.nat_exchange)

    async def _setup(self) -> bool:
        """Set up test environment."""
        self.reporter.print_step("SETUP")

        try:
            # Build the only runnable artifact shape. kinetum_pack emits the
            # canonical plan and copies exact regular module images before it
            # seals and self-verifies the bundle manifest.
            bundle_root = await self._create_runtime_bundle()
            if not bundle_root:
                self.reporter.print_error("Failed to create runtime bundle")
                return False
            plan_file = bundle_root / "configs" / "plan.pbtxt"
            self._apply_resolved_plan_ports(plan_file)
            self.streams.plan_facts()

            # Photon is the sole child-process and bootstrap authority.
            self._supervisor = AsyncProcessSupervisor(
                config=self.config.process,
                log_callback=self.reporter.log_callback,
                output_dir=self.config.output_dir,
            )

            if self.config.dry_run:
                self.artifacts.save_run_metadata(self.config, self._release_metadata, plan_file, bundle_root, None)
                self.reporter.print_progress("Dry run complete; DP/CP processes not started")
                return True

            self.reporter.print_progress(
                "Starting installed Photon through PACKET_READY..."
            )
            await self._supervisor.start_runtime(bundle_root, debug_logging=self.config.verbose)

            self._kinetumctl = KinetumCtl(
                runtime_root=self.config.process.runtime_root,
                endpoint=self.config.process.cp_endpoint,
            )

            # Setup validation resources (waits for TAP interfaces).
            self.reporter.print_progress("Setting up validation resources...")
            self._backend = self._make_backend()
            await self._backend.setup()

            # Setup the traffic driver after validation resources are ready. For TAP
            # this means capture/send interfaces exist; for PCI the driver
            # remains external to dataplane provider materialization.
            self.reporter.print_progress("Setting up traffic driver...")
            self._traffic = make_traffic_driver(self.config)
            await self._traffic.setup()

            observed = await self._kinetumctl.get_stats(StatsSelection(include_topology_stats=True))
            if not observed.success or observed.packet_bindings is None:
                raise RuntimeError("packet-ready runtime did not report its worker bindings")
            bindings = [row.wire_row() for row in observed.packet_bindings]
            self._plan_topology.check_input_bindings(bindings)
            if self.config.stream_topology == StreamTopologyProfile.RX_RSS_6:
                require_full_records(bindings)
            self.artifacts.save_run_metadata(
                self.config, self._release_metadata, plan_file,
                bundle_root,
                self._traffic.traffic_generator_identity,
                observed,
            )

            self.reporter.print_progress("Environment ready")
            return True

        except RECOVERABLE_EXCEPTIONS as e:
            self.reporter.print_error("Setup failed", str(e))
            return False

    async def _create_runtime_bundle(self) -> Optional[Path]:
        """
        Build and self-verify one complete runtime bundle with kinetum_pack.

        The installed packer consumes the source pipeline, hardware inventory,
        exact deployment bindings, mandatory bootstrap snapshot, and installed
        regular module images in one operation. No detached-plan compiler path,
        build-tree executable lookup, or module symlink participates.
        """
        spec = self.config.spec
        profile = self.config.backend_profile
        src = self.config.input_path(spec.pipeline_file)
        hw = self.config.input_path(profile.hw_file)
        bindings = self.config.input_path(self.config.bindings_file)
        bootstrap_snapshot = self.config.input_path(spec.config_snapshot)
        regions = self.config.binding.regions

        required_inputs = (
            ("Pipeline source", src),
            ("Hardware inventory", hw),
            ("Deployment bindings", bindings),
            ("Bootstrap snapshot", bootstrap_snapshot),
        )
        for label, path in required_inputs:
            if not is_symlink_free_regular_file(path):
                self.reporter.print_error(
                    f"{label} not found as a regular file: {path}"
                )
                return None

        packer = self.config.process.runtime_bin_dir / "kinetum_pack"
        if (
            not is_symlink_free_regular_file(packer)
            or not os.access(packer, os.X_OK)
        ):
            self.reporter.print_error(
                f"kinetum_pack not found as an executable regular file: {packer}"
            )
            return None

        if spec.needs_modules and (
            not is_symlink_free_directory(self.config.process.module_dir)
        ):
            self.reporter.print_error(
                "Installed module directory not found as a real directory: "
                f"{self.config.process.module_dir}"
            )
            return None

        bundle_root = self.config.output_dir / "runtime_bundle"
        if bundle_root.exists() or bundle_root.is_symlink():
            self.reporter.print_error(
                f"Runtime bundle output already exists: {bundle_root}"
            )
            return None

        command = [
            str(packer),
            "--axiom", str(src),
            "--hw", str(hw),
            "--bindings", str(bindings),
            "--bootstrap-snapshot", str(bootstrap_snapshot),
            "--out", str(bundle_root),
            "--regions", str(regions),
        ]
        if spec.needs_modules:
            command.extend(
                ["--modules-dir", str(self.config.process.module_dir)]
            )

        self.reporter.print_progress(
            f"Creating verified runtime bundle with {packer}"
        )
        proc = await asyncio.create_subprocess_exec(
            *command,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=exact_subprocess_environment(),
            start_new_session=True,
        )
        try:
            _stdout, stderr = await communicate_bounded_subprocess(
                proc,
                PACKER_COMPLETION_TIMEOUT_S,
                5.0,
            )
        except asyncio.TimeoutError as exc:
            raise RuntimeError("kinetum_pack exceeded its bounded completion window") from exc

        if proc.returncode != 0:
            self.reporter.print_error(
                f"kinetum_pack failed: {stderr.decode().strip()}"
            )
            return None

        plan_file = bundle_root / "configs" / "plan.pbtxt"
        if not is_symlink_free_regular_file(plan_file):
            self.reporter.print_error(
                f"kinetum_pack omitted an exact canonical plan: {plan_file}"
            )
            return None

        self.reporter.print_progress(f"Runtime bundle created: {bundle_root}")
        return bundle_root

    def _apply_resolved_plan_ports(self, plan_file: Path) -> None:
        """Update traffic profile with resolved runtime metadata from plan.ports."""
        topology = parse_plan_topology(plan_file)
        updated_ports = resolve_runtime_ports(
            topology,
            self.config.backend.ports,
            self.config.backend_profile.traffic_driver,
        )
        self._plan_topology = topology
        self.config = replace(
            self.config,
            backend=replace(self.config.backend, ports=updated_ports),
        )

    def _make_backend(self) -> Union[DPDKTapBackend, DPDKPCIBackend]:
        """Create the selected physical validation descriptor."""
        if self.config.backend.backend_type == BackendType.DPDK_TAP:
            return DPDKTapBackend(self.config.backend)
        if self.config.backend.backend_type == BackendType.DPDK_PCI:
            return DPDKPCIBackend(self.config.backend)
        raise RuntimeError(f"unsupported backend: {self.config.backend.backend_type.value}")

    @property
    def streams(self) -> StreamEvidence:
        """Bind stream checks to the current compiled plan and resolved configuration."""
        if self._plan_topology is None:
            raise RuntimeError("stream validation requires a packed plan")
        return StreamEvidence(self.config, self._plan_topology)

    async def _save_dp_stats(self, context: ScenarioContext) -> StatsValidationResult:
        """Query and save DP statistics to output folder."""
        if not context.control:
            return StatsValidationResult(
                required=True,
                passed=False,
                message="kinetumctl is unavailable for final telemetry",
            )

        try:
            self.reporter.print_progress("Collecting DP statistics...")
            stats = await context.get_final_stats_snapshot()
            # Save structured stats to file
            self.artifacts.write_stats(stats)
            if not stats.success:
                return StatsValidationResult(
                    required=True,
                    passed=False,
                    message="final Data Plane telemetry is unavailable",
                )
            stats_validation = self.streams.validate(stats)
            if stats_validation.passed and self.config.deployment == DeploymentMode.FAN_IN_EDGE_GATEWAY:
                stats_validation = StatsValidationResult(
                    required=True,
                    passed=True,
                    message=(
                        stats_validation.message + "; QoS cause accounting validated"
                        if stats_validation.required else "QoS cause accounting validated"
                    ),
                )
            if stats_validation.required:
                if stats_validation.passed:
                    self.reporter.print_progress(stats_validation.message)
                else:
                    self.reporter.print_warning(stats_validation.message)
            return stats_validation

        except RECOVERABLE_EXCEPTIONS as e:
            self.reporter.print_warning(f"Could not save DP stats: {e}")
            return StatsValidationResult(
                required=True,
                passed=False,
                message=f"could not save DP stats: {e}",
            )

    async def _cleanup(self) -> None:
        """Attempt every teardown and report all cleanup or child-exit failures."""
        self.reporter.print_step("CLEANUP")
        failures: List[Tuple[str, BaseException]] = []

        if self._traffic:
            try:
                await self._traffic.teardown()
            except BaseException as exc:  # pylint: disable=broad-exception-caught
                self.reporter.print_warning(f"Traffic cleanup failed: {exc}")
                failures.append(("traffic", exc))

        if self._backend:
            try:
                await self._backend.teardown()
            except BaseException as exc:  # pylint: disable=broad-exception-caught
                self.reporter.print_warning(f"Backend cleanup failed: {exc}")
                failures.append(("backend", exc))

        if self._supervisor:
            try:
                await self._supervisor.stop_all()
            except BaseException as exc:  # pylint: disable=broad-exception-caught
                self.reporter.print_warning(f"Process cleanup failed: {exc}")
                failures.append(("process", exc))
        if failures:
            first_error = next(
                (error for _, error in failures if isinstance(error, Exception)), failures[0][1],
            )
            message = (
                "validation cleanup reported failures: "
                + "; ".join(
                    f"{owner}: {type(error).__name__}: {error}"
                    for owner, error in failures
                )
            )
            if not isinstance(first_error, Exception):
                raise first_error
            raise RuntimeError(message) from first_error


async def run_test_suite(
    config: TestConfig,
    run_owner: Optional[ValidationRunOwner] = None,
) -> TestSuiteResult:
    """
    Run complete test suite.

    Parameters
    ----------
    config : TestConfig
        Test configuration.
    run_owner : Optional[ValidationRunOwner]
        Existing batch owner for a benchmark subdirectory. Direct callers omit
        it and this function owns the complete lock/root lifetime.

    Returns
    -------
    TestSuiteResult
        Combined results from all tests.
    """
    scenario_errors = config.workload_errors()
    if scenario_errors:
        raise RuntimeError(
            "validation scenario admission rejected: "
            + "; ".join(scenario_errors)
        )
    installation_errors = installed_root_errors(
        config.process.runtime_root,
        config.process.validation_root,
        config.spec.needs_modules,
    )
    if installation_errors:
        raise RuntimeError(
            "installed validation layout rejected: "
            + "; ".join(installation_errors)
        )
    example_errors = installed_input_errors(
        config.process,
        config.spec,
        config.backend_profile,
        config.required_example_files,
    )
    if example_errors:
        raise RuntimeError(
            "installed scenario inputs rejected: "
            + "; ".join(example_errors)
        )

    if run_owner is None:
        with ValidationRunOwner.acquire(config.output_dir) as acquired_owner:
            return await _run_owned(config, acquired_owner)
    return await _run_owned(config, run_owner)


async def _run_owned(config: TestConfig, run_owner: ValidationRunOwner) -> TestSuiteResult:
    """Execute admitted inputs with an owned root or an exact benchmark child."""
    if not run_owner.owns_directory(config.output_dir):
        raise RuntimeError("validation output directory lacks the live run owner")

    release_metadata = collect_runtime_release_metadata(
        config.process.runtime_root, config.process.validation_root
    )
    reporter = ConsoleReporter(color=config.color)
    reporter.print_banner(release_metadata["version"])
    reporter.print_config(config)

    orchestrator = TestOrchestrator(config, reporter, release_metadata)
    result = await orchestrator.run()

    reporter.print_suite_result(result)
    return result
