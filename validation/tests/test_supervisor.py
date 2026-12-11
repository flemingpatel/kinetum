"""Tests for exact process-supervisor readiness and retirement."""

import asyncio
import json
import os
import pty
import select
import signal
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from kinetum_validation.config.types import ProcessConfig
from kinetum_validation.process.supervisor import AsyncProcessSupervisor, _private_directory
from kinetum_validation.process.kinetumctl import parse_health_ready
from tests.process_signal_fixtures import fixture_command


def _logging_status() -> dict:
    """Author every measured-zero counter explicitly for a valid health fixture."""
    return {
        "destination": "DESTINATION_STATE_AVAILABLE",
        "accepted_records": "0", "queue_rejections": "0",
        "format_rejections": "0", "unavailable_rejections": "0",
        "undelivered_records": "0", "write_failures": "0",
        "console_failures": "0", "truncated_records": "0", "failure": "",
        "packet_thread_rejections": "0", "delivery_timeouts": "0",
    }


def _dp_health(state: str) -> dict:
    """Author an exact DP readiness tuple independently of the reader."""
    packet_ready = state == "STATE_PACKET_READY"
    return {
        "state": state, "version": "0.1.0", "runtime_generation": "1",
        "status": {"code": 0, "error_code": "ERROR_CODE_OK", "message": "", "details": ""},
        "active_epoch": "2" if packet_ready else "0",
        "active_workers": 3 if packet_ready else 0, "expected_workers": 3,
        "logging": _logging_status(),
    }


class TestSupervisorReadiness(unittest.TestCase):
    """Require typed serving and packet authority with complete logging observations."""

    def test_control_ready_cannot_authorize_packet_traffic(self):
        """A complete control-ready tuple remains short of packet readiness."""
        self.assertFalse(parse_health_ready(json.dumps(_dp_health("STATE_CONTROL_READY")), "dp"))
        self.assertTrue(parse_health_ready(json.dumps(_dp_health("STATE_PACKET_READY")), "dp"))

    def test_logging_degradation_does_not_select_packet_readiness(self):
        """Lost diagnostics do not revoke independently proven packet authority."""
        response = _dp_health("STATE_PACKET_READY")
        response["logging"].update(
            destination="DESTINATION_STATE_UNAVAILABLE", write_failures="1", failure="append: errno=28",
        )
        self.assertTrue(parse_health_ready(json.dumps(response), "dp"))
        response["active_workers"] = 2
        with self.assertRaises(ValueError):
            parse_health_ready(json.dumps(response), "dp")

    def test_logging_counters_cannot_default_to_zero(self):
        """Each omitted counter rejects rather than becoming healthy zero evidence."""
        counters = set(_logging_status()) - {"destination", "failure"}
        for counter in counters:
            with self.subTest(counter=counter):
                response = _dp_health("STATE_PACKET_READY")
                del response["logging"][counter]
                with self.assertRaises(ValueError):
                    parse_health_ready(json.dumps(response), "dp")

    def test_cp_serving_and_logging_state_are_independent(self):
        """CP serving state stays authoritative while logging reports its own availability."""
        response = {"status": "STATUS_SERVING", "version": "0.1.0", "uptime_seconds": "1", "logging": _logging_status()}
        self.assertTrue(parse_health_ready(json.dumps(response), "cp"))
        response["status"] = "STATUS_NOT_SERVING"
        self.assertFalse(parse_health_ready(json.dumps(response), "cp"))
        response["status"] = "STATUS_UNSPECIFIED"
        with self.assertRaises(ValueError):
            parse_health_ready(json.dumps(response), "cp")


class TestTypedReadinessPoll(unittest.IsolatedAsyncioTestCase):
    """Only owned child roles followed by both typed RPC observations close startup."""

    async def test_waits_for_child_ownership_and_both_health_observations(self):
        """Intermediate ownership and health observations cannot admit traffic."""
        supervisor = AsyncProcessSupervisor(
            ProcessConfig(runtime_root=Path("/opt/kinetum"), validation_root=Path("/var/tmp/kinetum-validation")),
            Path("/tmp/kinetum-supervisor-test"),
        )
        process = mock.Mock(returncode=None, pid=100)
        cp = mock.Mock(is_ready=mock.AsyncMock(side_effect=[False, True, True]))
        dp = mock.Mock(is_ready=mock.AsyncMock(side_effect=[False, True]))
        with (
            mock.patch.object(supervisor, "_owned_children_started", side_effect=[False, True, True, True]),
            mock.patch("kinetum_validation.process.supervisor.KinetumCtl", side_effect=[cp, dp]),
            mock.patch("kinetum_validation.process.supervisor.asyncio.sleep", new_callable=mock.AsyncMock) as sleep,
        ):
            await supervisor._wait_runtime_ready(process)  # pylint: disable=protected-access
        self.assertEqual(cp.is_ready.await_count, 3)
        self.assertEqual(dp.is_ready.await_count, 2)
        self.assertEqual(sleep.await_count, 3)

    async def test_malformed_success_is_terminal(self):
        """Malformed successful health JSON cannot be treated as transient readiness."""
        supervisor = AsyncProcessSupervisor(
            ProcessConfig(runtime_root=Path("/opt/kinetum"), validation_root=Path("/var/tmp/kinetum-validation")),
            Path("/tmp/kinetum-supervisor-test"),
        )
        process = mock.Mock(returncode=None, pid=100)
        cp = mock.Mock(is_ready=mock.AsyncMock(side_effect=ValueError("missing logging counters")))
        dp = mock.Mock(is_ready=mock.AsyncMock(return_value=True))
        with (
            mock.patch.object(supervisor, "_owned_children_started", return_value=True),
            mock.patch("kinetum_validation.process.supervisor.KinetumCtl", side_effect=[cp, dp]),
        ):
            with self.assertRaisesRegex(ValueError, "missing logging counters"):
                await supervisor._wait_runtime_ready(process)  # pylint: disable=protected-access
        dp.is_ready.assert_not_awaited()


class TestControlDirectory(unittest.TestCase):
    """Use the same Linux directory admission as a live kit launch."""

    def test_role_directory_is_private_and_existing_entries_keep_their_modes(self):
        """Create the exact private role, then refuse a changed mode and an indirect entry."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            root.chmod(0o700)
            parent = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            try:
                directory = _private_directory(parent, "cp", exist_ok=True)
                try:
                    self.assertEqual(stat.S_IMODE(os.fstat(directory).st_mode), 0o700)
                finally:
                    os.close(directory)
                with self.assertRaises(FileExistsError):
                    _private_directory(parent, "cp")
                (root / "cp").chmod(0o750)
                with self.assertRaisesRegex(RuntimeError, "owner or mode"):
                    _private_directory(parent, "cp", exist_ok=True)
                self.assertEqual(stat.S_IMODE((root / "cp").stat().st_mode), 0o750)
                (root / "dp").symlink_to(root / "cp", target_is_directory=True)
                with self.assertRaises(OSError):
                    _private_directory(parent, "dp", exist_ok=True)
            finally:
                os.close(parent)


class TestRuntimeLogging(unittest.IsolatedAsyncioTestCase):
    """The selected diagnostic mode reaches the actual Photon launch command."""

    async def test_debug_selection_reaches_photon_without_changing_output_ownership(self):
        """Both modes preserve console and file logs while selecting the runtime severity."""
        for debug_logging, expected_level in ((False, "info"), (True, "debug")):
            with self.subTest(debug_logging=debug_logging), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary).resolve()
                root.chmod(0o700)
                runtime, bundle, output = root / "runtime", root / "bundle", root / "output"
                cp_dir, dp_dir = root / "cp", root / "dp"
                for directory in (runtime, runtime / "bin", bundle, output, cp_dir, dp_dir):
                    directory.mkdir(mode=0o700)
                    directory.chmod(0o700)
                photon = runtime / "bin" / "kinetum_photon"
                photon.write_text("fixture", encoding="ascii")
                photon.chmod(0o700)
                config = ProcessConfig(runtime_root=runtime, validation_root=root / "kit",
                                       cp_endpoint=f"unix:{cp_dir}/operator.sock",
                                       dp_endpoint=f"unix:{dp_dir}/service.sock")
                supervisor = AsyncProcessSupervisor(
                    config, output,
                )
                with mock.patch.object(supervisor, "_start_process", new_callable=mock.AsyncMock) as start:
                    await supervisor.start_runtime(bundle, debug_logging=debug_logging)
                for directory in (output / "cp_store", output / "logs"):
                    self.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o700)
                start.assert_awaited_once_with("kinetum_photon", [
                    str(photon), "--bundle", str(bundle),
                    "--cp-listen", config.cp_endpoint, "--dp-endpoint", config.dp_endpoint,
                    "--config-store-dir", str(output / "cp_store"),
                    "--log-dir", str(output / "logs"), "--log-level", expected_level, "--log-console",
                ])


class _ExitedProcess:
    """Minimal process object that exited before harness-owned shutdown."""

    returncode = 0

    async def wait(self) -> int:
        """Return the already-owned terminal status."""
        return self.returncode


class TestSupervisorRetirement(unittest.IsolatedAsyncioTestCase):
    """An independently exited Photon cannot be reported as clean teardown."""

    async def test_spawn_failure_releases_log_ownership_and_preserves_the_error(self) -> None:
        """Failed native process creation leaves no child, stream task or open-log owner."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            supervisor = AsyncProcessSupervisor(
                ProcessConfig(runtime_root=root / 'runtime', validation_root=root / 'kit'), root,
            )
            with self.assertRaises(FileNotFoundError):
                await supervisor._start_process(  # pylint: disable=protected-access
                    'kinetum_photon', [str(root / 'missing-photon')],
                )
            self.assertFalse(supervisor._processes)  # pylint: disable=protected-access
            self.assertFalse(supervisor._stream_tasks)  # pylint: disable=protected-access
            self.assertFalse(supervisor._log_handles)  # pylint: disable=protected-access
            self.assertFalse(supervisor._log_files)  # pylint: disable=protected-access

    async def test_pre_stop_exit_fails_after_complete_local_cleanup(self) -> None:
        """Even exit zero is a lifecycle failure when Photon dies early."""
        supervisor = AsyncProcessSupervisor(
            ProcessConfig(runtime_root=Path("/opt/kinetum"), validation_root=Path("/var/tmp/kinetum-validation")),
            Path("/tmp/kinetum-supervisor-test"),
        )
        process = _ExitedProcess()
        supervisor._processes["kinetum_photon"] = process  # pylint: disable=protected-access
        stream_task = asyncio.create_task(asyncio.sleep(0))
        await stream_task
        supervisor._stream_tasks["kinetum_photon"] = stream_task  # pylint: disable=protected-access

        with self.assertRaisesRegex(RuntimeError, "exited before"):
            await supervisor.stop("kinetum_photon")

        self.assertFalse(supervisor._processes)  # pylint: disable=protected-access
        self.assertFalse(supervisor._stream_tasks)  # pylint: disable=protected-access


class TestTerminalInterrupt(unittest.TestCase):
    """A real terminal interrupt cancels the harness without bypassing child ownership."""

    def test_ctrl_c_preserves_ordered_shutdown_and_real_cleanup_failures(self):
        """Spawn, readiness, running and capture cancellation use TERM; bad exits still fail."""
        for phase in ('spawn', 'startup', 'running', 'capture'):
            for child_exit in (0, 7):
                with self.subTest(phase=phase, child_exit=child_exit), tempfile.TemporaryDirectory() as directory:
                    root = Path(directory).resolve()
                    master, slave = pty.openpty()
                    try:
                        with subprocess.Popen(
                            fixture_command('harness', str(root), phase, str(child_exit)),
                            stdin=slave, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            start_new_session=True, bufsize=0,
                        ) as process:
                            os.close(slave)
                            slave = None
                            try:
                                self.assertTrue(select.select([process.stdout], [], [], 10.0)[0])
                                self.assertEqual(process.stdout.readline(), b'INTERRUPT_READY\n')
                                os.write(master, b'\x03')
                                stdout, stderr = process.communicate(timeout=10.0)
                            finally:
                                if process.poll() is None:
                                    os.killpg(process.pid, signal.SIGKILL)
                                    process.wait()
                        self.assertEqual(stdout, b'')
                        self.assertEqual(process.returncode, 130 if child_exit == 0 else 1, stderr.decode())
                        for name in ('child', 'capture') if phase == 'capture' else ('child',):
                            child_identity = json.loads((root / (name + '.json')).read_text())
                            self.assertEqual(child_identity['process_group'], child_identity['pid'])
                            self.assertEqual(child_identity['session'], child_identity['pid'])
                            self.assertEqual((root / (name + '-signal.txt')).read_text(), str(signal.SIGTERM))
                        if child_exit == 0:
                            self.assertIn(b'Interrupted by user', stderr)
                            self.assertNotIn(b'Fatal error', stderr)
                        else:
                            self.assertIn(b'execution=CancelledError', stderr)
                            self.assertIn(b'shutdown did not complete cleanly: 7', stderr)
                    finally:
                        os.close(master)
                        if slave is not None:
                            os.close(slave)
