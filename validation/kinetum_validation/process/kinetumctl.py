"""Run the installed control client with bounded ownership and deadlines."""

from __future__ import annotations

import asyncio
import math
import os
from pathlib import Path
from typing import List, Optional

from ..logger import log_info, log_error
from ..config.run import local_control_path
from ..json_fields import JsonContractError
from .installation import is_symlink_free_regular_file
from .system_tools import communicate_bounded_subprocess, exact_subprocess_environment
from ..control.telemetry import _MAX_EPOCH_ID, _MAX_CONFIG_SNAPSHOT_REVISION, StatsResult, StatsSelection
from ..control.response_reader import (
    _wire_sha256,
    parse_stats_json,
    parse_cli_success,
    protobuf_uint64,
    read_snapshot_id,
)
from ..control.telemetry_validation import stream_totals_are_exact
from ..control.guardrails_observation import GuardrailsPolicyIdentity, GuardrailsRead, parse_guardrails_json
from ..control.mutations import (
    parse_health_ready,
    ApplyConfigResult,
    _parse_apply_result,
    ConfirmResult,
    _parse_confirm_result,
    RollbackResult,
    _parse_rollback_result,
    ActiveSnapshot,
    _parse_active_snapshot,
)


# Native retries take up to 127 seconds. Statistics reads can impose an earlier deadline.
_KINETUMCTL_PROCESS_TIMEOUT_S = 150.0


def _is_exact_regular_file(path: Path) -> bool:
    """Return whether a supplied artifact path is canonical and symlink-free."""
    try:
        return (
            path.is_absolute()
            and path.resolve(strict=True) == path
            and is_symlink_free_regular_file(path)
        )
    except OSError:
        return False


class KinetumCtl:
    """
    Run CP commands or direct DP health checks through the installed kinetumctl.

    Parameters
    ----------
    runtime_root : Path
        Exact installed runtime root containing bin/kinetumctl.
    endpoint : str
        Exact local control socket selected for this role.
    """

    def __init__(
        self,
        runtime_root: Path,
        endpoint: str,
    ) -> None:
        """Bind the installed CLI to a local service socket, rejecting invalid endpoints before use."""
        self.runtime_root = runtime_root
        self.endpoint = f"unix:{local_control_path(endpoint)}"
        self._binary = runtime_root / "bin" / "kinetumctl"

    @property
    def binary_exists(self) -> bool:
        """Return whether kinetumctl is one exact installed executable."""
        try:
            exact_binary = self._binary.resolve(strict=True)
        except OSError:
            return False
        return (
            self._binary.is_absolute()
            and exact_binary == self._binary
            and is_symlink_free_regular_file(self._binary)
            and os.access(self._binary, os.X_OK)
        )

    async def _run(
        self,
        *args: str,
        timeout: float = _KINETUMCTL_PROCESS_TIMEOUT_S,
    ) -> tuple[int, str, str]:
        """
        Run kinetumctl command.

        Parameters
        ----------
        args : str
            Command arguments.
        timeout : float
            Command timeout in seconds.

        Returns
        -------
        tuple[int, str, str]
            (return_code, stdout, stderr)
        """
        cmd = [str(self._binary), "--endpoint", self.endpoint, *args]

        if not self.binary_exists:
            return (-1, "", "installed kinetumctl is not an exact executable")
        if not math.isfinite(timeout) or timeout <= 0.0:
            return (-1, "", "kinetumctl timeout is outside its exact domain")

        proc: Optional[asyncio.subprocess.Process] = None
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=exact_subprocess_environment(),
                start_new_session=True,
            )

            stdout, stderr = await communicate_bounded_subprocess(
                proc,
                timeout,
                5.0,
            )
            return_code = proc.returncode
            if return_code is None:
                return (-1, "", "kinetumctl exited without terminal status")
            standard_output = stdout.decode("utf-8") if stdout else ""
            standard_error = stderr.decode("utf-8") if stderr else ""
            if return_code != 0 and standard_output:
                return (-1, "", "failed kinetumctl emitted stdout payload")
            return return_code, standard_output, standard_error

        except asyncio.TimeoutError:
            if proc is None:
                return (-1, "", "Command timed out before process admission")
            return (-1, "", "Command timed out")

        except (OSError, RuntimeError, UnicodeError) as e:
            if proc is not None and proc.returncode is None:
                raise RuntimeError(
                    "kinetumctl subprocess ownership remains unresolved"
                ) from e
            return (-1, "", str(e))

    async def is_ready(self, service: str) -> bool:
        """Read typed CP/DP readiness; diagnostic degradation never selects the verdict.

        An unavailable command returns false for the bounded startup poll.
        A successful command with malformed JSON raises instead of inventing
        state or zero counters. The native CLI has already admitted runtime
        version and the complete response relation.
        """
        if service not in {"cp", "dp"}:
            raise ValueError("health service must be cp or dp")
        result, output, _diagnostic = await self._run(
            "--retries", "0", "health", "--service", service,
            "--format", "json", timeout=1.0,
        )
        if result != 0:
            return False
        return parse_health_ready(output, service)

    async def apply_config(
        self,
        config_file: Path,
        expected_revision: Optional[int] = None,
    ) -> ApplyConfigResult:
        """
        Apply configuration snapshot.

        Parameters
        ----------
        config_file : Path
            Path to config snapshot .pbtxt file.
        expected_revision : int, optional
            Presence-qualified active revision CAS, including zero.

        Returns
        -------
        ApplyConfigResult
            Exact completed mutation identity, or explicit failure.
        """
        if not _is_exact_regular_file(config_file):
            log_error("kinetumctl", f"config file not found: {config_file}")
            return ApplyConfigResult(
                success=False, diagnostic="config file is not exact"
            )

        log_info("kinetumctl", f"applying config: {config_file}")

        if expected_revision is not None and not (
            0 <= expected_revision <= _MAX_CONFIG_SNAPSHOT_REVISION
        ):
            return ApplyConfigResult(
                success=False, diagnostic="expected revision is outside its domain"
            )

        args = ["set-config", str(config_file)]
        if expected_revision is not None:
            args.extend(["--expected-revision", str(expected_revision)])
        args.extend(["--format", "json"])
        retcode, stdout, stderr = await self._run(*args)

        if retcode != 0:
            log_error("kinetumctl", f"failed to apply config: {stderr or stdout}")
            return ApplyConfigResult(success=False, diagnostic=stderr or stdout)

        try:
            result = _parse_apply_result(stdout)
        except (JsonContractError, TypeError, ValueError) as exc:
            log_error("kinetumctl", "set-config returned malformed success")
            return ApplyConfigResult(
                success=False,
                diagnostic=(stdout + stderr + f"\n{exc}").strip(),
            )
        log_info(
            "kinetumctl",
            f"config applied: {result.snapshot_id} epoch={result.epoch} "
            f"revision={result.revision}",
        )
        return result

    async def get_stats(self, selection: StatsSelection = StatsSelection()) -> StatsResult:
        """Query one native statistics response with the selected optional families.

        The default requests only mandatory runtime and engine observations.
        Returns the admitted response or an explicit failed observation.
        """
        log_info("kinetumctl", "querying stats...")

        args = ["stats", "--format", "json"]
        if selection.include_stage_stats:
            args.append("--stage-stats")
        if selection.include_module_metrics:
            args.append("--module-metrics")
        if selection.include_module_health:
            args.append("--module-health")
        if selection.include_worker_epoch_stats:
            args.append("--worker-epoch-stats")
        if selection.include_region_epoch_stats:
            args.append("--region-epoch-stats")
        if selection.include_boundary_epoch_stats:
            args.append("--boundary-epoch-stats")
        if selection.include_stream_stats:
            args.append("--stream-stats")
        if selection.include_storage_domain_stats:
            args.append("--storage-domain-stats")
        if selection.include_port_stats:
            args.append("--port-stats")
        if selection.include_topology_stats:
            args.append("--topology-stats")

        retcode, stdout, stderr = await self._run(*args)

        if retcode != 0:
            log_error("kinetumctl", f"failed to get stats: {stderr or stdout}")
            return StatsResult(success=False, diagnostic=stderr or stdout)

        # Parse JSON output from kinetumctl stats --format json
        result = parse_stats_json(stdout, selection)
        if result.success and selection.include_stream_stats and not stream_totals_are_exact(result):
            return StatsResult(success=False, diagnostic="engine and selected stream totals disagree")
        if result.success and selection.include_topology_stats and result.module_context_count != sum(
            len(domain.context_instance_ids) for domain in result.module_context_domains
        ):
            return StatsResult(success=False, diagnostic="selected module-context domains omit admitted contexts")

        if not result.success:
            result.diagnostic = stdout
            log_error("kinetumctl", f"failed to parse stats JSON: {stdout[:200]}")
            return result

        log_info(
            "kinetumctl",
            f"stats: RX={result.rx_packets}, TX={result.tx_packets}, "
            f"drops={result.dropped_packets}, epoch={result.active_epoch}, "
            f"snapshot={result.active_snapshot_id}",
        )

        return result

    # =========================================================================
    # Commit-Confirmed Pattern
    # =========================================================================

    async def apply_config_with_confirm(
        self,
        config_file: Path,
        confirm_timeout_ms: int,
        expected_revision: Optional[int] = None,
    ) -> ApplyConfigResult:
        """
        Apply configuration with commit-confirmed mode.

        The configuration will auto-rollback if not confirmed within
        confirm_timeout_ms. Use confirm() to make the config permanent.
        CP requires an active snapshot to restore if confirmation expires.

        Parameters
        ----------
        config_file : Path
            Path to config snapshot .pbtxt file.
        confirm_timeout_ms : int
            Timeout for confirmation in milliseconds.
            Must be > 0 to enable commit-confirmed mode.
        expected_revision : int, optional
            Presence-qualified active revision CAS, including zero.

        Returns
        -------
        ApplyConfigResult
            Result containing success, exact snapshot/revision/epoch identity,
            and commit-confirmed info.

        CLI equivalent:
            kinetumctl set-config <config_file> --confirm-timeout <ms>
        """
        if not _is_exact_regular_file(config_file):
            log_error("kinetumctl", f"config file not found: {config_file}")
            return ApplyConfigResult(success=False, diagnostic=f"file not found: {config_file}")

        if confirm_timeout_ms <= 0:
            log_error("kinetumctl", "confirm_timeout_ms must be > 0 for commit-confirmed mode")
            return ApplyConfigResult(success=False, diagnostic="invalid confirm_timeout_ms")
        if expected_revision is not None and not (
            0 <= expected_revision <= _MAX_CONFIG_SNAPSHOT_REVISION
        ):
            return ApplyConfigResult(
                success=False, diagnostic="expected revision is outside its domain"
            )

        log_info(
            "kinetumctl",
            f"applying config with commit-confirmed: {config_file} "
            f"(timeout={confirm_timeout_ms}ms)",
        )

        args = [
            "set-config", str(config_file),
            "--confirm-timeout", str(confirm_timeout_ms),
        ]
        if expected_revision is not None:
            args.extend(["--expected-revision", str(expected_revision)])
        args.extend(["--format", "json"])
        retcode, stdout, stderr = await self._run(*args)

        if retcode != 0:
            log_error("kinetumctl", f"failed to apply config: {stderr or stdout}")
            return ApplyConfigResult(
                success=False,
                diagnostic=stderr or stdout,
            )
        try:
            result = _parse_apply_result(stdout)
        except (JsonContractError, TypeError, ValueError) as exc:
            log_error("kinetumctl", "commit-confirmed apply returned malformed success")
            return ApplyConfigResult(
                success=False,
                diagnostic=(stdout + stderr + f"\n{exc}").strip(),
            )
        log_info(
            "kinetumctl",
            "commit-confirmed config applied: "
            f"{result.snapshot_id} epoch={result.epoch} revision={result.revision}",
        )
        return result

    async def confirm(
        self,
        snapshot_id: str,
        epoch: int,
        revision: int,
    ) -> ConfirmResult:
        """
        Confirm a pending configuration (commit-confirmed pattern).

        This durably records the exact terminal confirmation and prevents
        auto-rollback. The retained result remains retryable until the next
        successful epoch allocation clears it atomically.

        Parameters
        ----------
        snapshot_id : str
            Snapshot ID to confirm (must match the pending snapshot).
        epoch : int
            Exact nonzero epoch to confirm.
        revision : int
            Exact revision to confirm; zero is valid.

        Returns
        -------
        ConfirmResult
            Result containing the exact confirmed identity and remaining time.

        CLI equivalent:
            kinetumctl confirm <snapshot_id> --epoch <n> --revision <n>
        """
        try:
            read_snapshot_id(snapshot_id, "confirm snapshot_id")
        except JsonContractError:
            log_error("kinetumctl", "snapshot_id is outside the confirm domain")
            return ConfirmResult(
                success=False, diagnostic="snapshot_id is outside its domain"
            )

        if epoch <= 0 or epoch > _MAX_EPOCH_ID:
            log_error("kinetumctl", "exact nonzero epoch is required for confirm")
            return ConfirmResult(success=False, diagnostic="invalid confirm epoch")

        if revision < 0 or revision > _MAX_CONFIG_SNAPSHOT_REVISION:
            log_error("kinetumctl", "exact bounded revision is required for confirm")
            return ConfirmResult(success=False, diagnostic="invalid confirm revision")

        log_info("kinetumctl", f"confirming config: {snapshot_id}")

        args = [
            "confirm", snapshot_id,
            "--epoch", str(epoch),
            "--revision", str(revision),
            "--format", "json",
        ]

        retcode, stdout, stderr = await self._run(*args)

        if retcode != 0:
            log_error("kinetumctl", f"failed to confirm config: {stderr or stdout}")
            return ConfirmResult(success=False, diagnostic=stderr or stdout)
        try:
            result = _parse_confirm_result(stdout)
            if (
                result.snapshot_id != snapshot_id
                or result.epoch != epoch
                or result.revision != revision
            ):
                raise JsonContractError("confirmation identity does not echo the request")
        except (JsonContractError, TypeError, ValueError) as exc:
            log_error("kinetumctl", "confirm returned malformed success")
            return ConfirmResult(
                success=False,
                diagnostic=(stdout + stderr + f"\n{exc}").strip(),
            )
        log_info(
            "kinetumctl",
            f"config confirmed: {snapshot_id} "
            f"(time_remaining={result.time_remaining_ms}ms)",
        )
        return result

    # =========================================================================
    # Selective Rollback
    # =========================================================================

    async def rollback(
        self,
        snapshot_id: str,
        module_ids: Optional[List[str]] = None,
        expected_revision: Optional[int] = None,
    ) -> RollbackResult:
        """
        Rollback to a previous snapshot (full or selective).

        Parameters
        ----------
        snapshot_id : str
            Target snapshot ID to rollback to.
        module_ids : List[str], optional
            Modules to rollback (selective rollback).
            If None or empty, performs full rollback (all modules).
        expected_revision : int, optional
            Presence-qualified active revision CAS, including zero.

        Returns
        -------
        RollbackResult
            Result containing success status, new_snapshot_id, and rollback info.

        CLI equivalent:
            kinetumctl rollback <snapshot_id> [--modules <m1,m2,...>]
                [--expected-revision <n>]
        """
        try:
            read_snapshot_id(snapshot_id, "rollback snapshot_id")
        except JsonContractError:
            log_error("kinetumctl", "snapshot_id is outside the rollback domain")
            return RollbackResult(
                success=False, diagnostic="snapshot_id is outside its domain"
            )

        selective = module_ids is not None and len(module_ids) > 0
        if selective and (
            any(
                not module_id
                or not module_id.isprintable()
                or any(character.isspace() for character in module_id)
                or "," in module_id
                for module_id in module_ids
            )
            or len(set(module_ids)) != len(module_ids)
        ):
            return RollbackResult(
                success=False, diagnostic="module identities must be nonempty and unique"
            )
        if expected_revision is not None and not (
            0 <= expected_revision <= _MAX_CONFIG_SNAPSHOT_REVISION
        ):
            return RollbackResult(
                success=False, diagnostic="expected revision is outside its domain"
            )
        if selective:
            log_info("kinetumctl", f"selective rollback to {snapshot_id}: modules={module_ids}")
        else:
            log_info("kinetumctl", f"full rollback to {snapshot_id}")

        args = ["rollback", snapshot_id]
        if selective:
            args.extend(["--modules", ",".join(module_ids)])
        if expected_revision is not None:
            args.extend(["--expected-revision", str(expected_revision)])
        args.extend(["--format", "json"])

        retcode, stdout, stderr = await self._run(*args)

        if retcode != 0:
            log_error("kinetumctl", f"rollback failed: {stderr or stdout}")
            return RollbackResult(
                success=False,
                diagnostic=stderr or stdout,
            )
        try:
            result = _parse_rollback_result(stdout)
            if not selective and result.new_snapshot_id != snapshot_id:
                raise JsonContractError("full rollback did not echo target content")
        except (JsonContractError, TypeError, ValueError) as exc:
            log_error("kinetumctl", "rollback returned malformed success")
            return RollbackResult(
                success=False,
                diagnostic=(stdout + stderr + f"\n{exc}").strip(),
            )
        log_info(
            "kinetumctl",
            f"rollback succeeded: new_snapshot={result.new_snapshot_id}, "
            f"revision={result.new_revision}, epoch={result.epoch}",
        )
        return result

    async def get_active_snapshot(self) -> ActiveSnapshot:
        """Return the complete exact active configuration snapshot.

        Returns
        -------
        ActiveSnapshot
            Canonical active snapshot content admitted from one CLI result.

        Raises
        ------
        RuntimeError
            If the command or its success payload is not exact.
        """
        retcode, stdout, stderr = await self._run(
            "get-active", "--format", "json"
        )
        if retcode != 0:
            log_error(
                "kinetumctl", f"failed to get active snapshot: {stderr or stdout}"
            )
            raise RuntimeError("kinetumctl get-active failed")
        try:
            snapshot = _parse_active_snapshot(stdout)
        except (JsonContractError, TypeError, ValueError) as exc:
            raise RuntimeError("get-active returned malformed success") from exc
        log_info(
            "kinetumctl",
            f"active snapshot: {snapshot.snapshot_id} revision={snapshot.revision}",
        )
        return snapshot

    # =========================================================================
    # Guardrails Configuration
    # =========================================================================

    async def configure_guardrails(
        self,
        enabled: bool,
        poll_interval_ms: Optional[int] = None,
        evaluation_window_ms: Optional[int] = None,
        max_drop_ratio: Optional[float] = None,
        min_tx_ratio: Optional[float] = None,
        min_packets_per_window: Optional[int] = None,
    ) -> Optional[GuardrailsPolicyIdentity]:
        """
        Configure guardrails policy.

        Parameters
        ----------
        enabled : bool
            Whether to enable guardrails.
        poll_interval_ms : int, optional
            Polling interval in milliseconds.
        evaluation_window_ms : int, optional
            Evaluation window in milliseconds.
        max_drop_ratio : float, optional
            Maximum drop ratio threshold (0.0-1.0).
        min_tx_ratio : float, optional
            Minimum TX ratio threshold (0.0-1.0).
        min_packets_per_window : int, optional
            Minimum packets per window for evaluation.

        Returns
        -------
        GuardrailsPolicyIdentity, optional
            Exact configured generation/hash, or None on failure.

        CLI equivalent:
            kinetumctl guardrails on --poll-ms <ms> --window-ms <ms>
                                      --max-drop-ratio <r> --min-tx-ratio <r>
                                      [--min-packets <n>]
            kinetumctl guardrails off
        """
        mode = "on" if enabled else "off"
        log_info("kinetumctl", f"configuring guardrails: {mode}")

        if enabled:
            missing = []
            if poll_interval_ms is None:
                missing.append("poll_interval_ms")
            if evaluation_window_ms is None:
                missing.append("evaluation_window_ms")
            if max_drop_ratio is None:
                missing.append("max_drop_ratio")
            if min_tx_ratio is None:
                missing.append("min_tx_ratio")
            if missing:
                log_error(
                    "kinetumctl",
                    f"guardrails on missing required fields: {', '.join(missing)}",
                )
                return None
        elif any(
            v is not None
            for v in (
                poll_interval_ms,
                evaluation_window_ms,
                max_drop_ratio,
                min_tx_ratio,
                min_packets_per_window,
            )
        ):
            log_error("kinetumctl", "guardrails off does not accept policy fields")
            return None

        args = ["guardrails", mode]
        if poll_interval_ms is not None:
            args.extend(["--poll-ms", str(poll_interval_ms)])
        if evaluation_window_ms is not None:
            args.extend(["--window-ms", str(evaluation_window_ms)])
        if max_drop_ratio is not None:
            args.extend(["--max-drop-ratio", str(max_drop_ratio)])
        if min_tx_ratio is not None:
            args.extend(["--min-tx-ratio", str(min_tx_ratio)])
        if min_packets_per_window is not None:
            args.extend(["--min-packets", str(min_packets_per_window)])
        args.extend(["--format", "json"])

        retcode, stdout, stderr = await self._run(*args)

        if retcode != 0:
            log_error("kinetumctl", f"failed to configure guardrails: {stderr or stdout}")
            return None
        try:
            response = parse_cli_success(
                stdout,
                frozenset({"policy_generation", "policy_hash"}),
                "guardrails response",
            )
            generation = protobuf_uint64(
                response["policy_generation"], "guardrails policy_generation"
            )
            if generation in {0, (1 << 64) - 1}:
                raise JsonContractError("guardrails generation is outside its domain")
            policy_hash = _wire_sha256(response["policy_hash"])
        except (JsonContractError, TypeError, ValueError):
            log_error("kinetumctl", "guardrails returned malformed success")
            return None
        log_info("kinetumctl", f"guardrails configured: {mode}")
        return GuardrailsPolicyIdentity(generation, policy_hash)

    async def get_guardrails(self) -> GuardrailsRead:
        """Read exact policy and evaluator evidence through one native command.

        Native retry remains the sole RPC retry owner. Failed or malformed
        responses raise; missing evaluator evidence remains an ordinary absence.
        """
        retcode, stdout, stderr = await self._run("guardrails", "show", "--format", "json")
        if retcode != 0:
            raise RuntimeError(f"guardrails read failed: {stderr or stdout}")
        return parse_guardrails_json(stdout)
