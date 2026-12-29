"""Run captured policy checks and uncaptured minimum-frame forwarding."""

from __future__ import annotations

import json
import time
from dataclasses import asdict
from pathlib import Path

from ..config.profiles import DeploymentMode
from ..results import TestResult
from ..json_fields import MAX_JSON_DOCUMENT_CHARACTERS
from ..process.system_tools import RECOVERABLE_EXCEPTIONS
from ..control.telemetry import StatsResult
from .context import CONTROL_OBSERVATION_TIMEOUT_S, ScenarioContext
from ..traffic.trex.driver import TRexTrafficDriver
from ..evidence.minimum_frame import (
    _plan_facts,
    _configuration,
    _dut_observation,
    _check_configuration_changes,
    _reconcile,
    packet_rates,
)


def _host_observation() -> dict:
    """Read the default IPv4 management route and bindings of the DUT's PCI network controllers."""
    routes = []
    for line in Path("/proc/net/route").read_text(encoding="ascii").splitlines()[1:]:
        fields = line.split()
        if fields[1] == fields[7] == "00000000" and int(fields[3], 16) & 1:
            routes.append({"interface": fields[0], "gateway_hex": fields[2], "metric": int(fields[6])})
    if not routes:
        raise RuntimeError("DUT lacks an observable default management route")
    devices = {}
    for device in Path("/sys/bus/pci/devices").iterdir():
        if int((device / "class").read_text(encoding="ascii"), 16) >> 16 == 2:
            driver = device / "driver"
            devices[device.name] = driver.resolve(strict=True).name if driver.is_symlink() else None
    routes.sort(key=lambda route: (route["metric"], route["interface"], route["gateway_hex"]))
    return {"default_routes": routes, "pci_network_drivers": devices}


def _finish_evidence(run_root: Path, evidence: dict) -> None:
    """Record the closing host observation and retain any earlier failure before reporting a restoration error."""
    host_error = None
    if "host_before" in evidence:
        try:
            evidence["host_after"] = _host_observation()
            if evidence["host_before"] != evidence["host_after"]:
                host_error = "DUT PCI bindings or the management route changed"
        except RECOVERABLE_EXCEPTIONS as exc:
            host_error = f"DUT closing host observation failed: {exc}"
    if host_error:
        evidence["passed"] = False
        evidence["host_error"] = host_error
    encoded = json.dumps(evidence, allow_nan=False, sort_keys=True, indent=2) + "\n"
    if len(encoded) > MAX_JSON_DOCUMENT_CHARACTERS:
        raise RuntimeError("minimum-frame evidence exceeds the kit document bound")
    with (run_root / "minimum_frame.json").open("x", encoding="utf-8") as output:
        output.write(encoded)
    if host_error:
        raise RuntimeError(host_error)


async def run_minimum_frame(context: ScenarioContext) -> TestResult:
    """Verify the returned frames under each configuration, then measure forwarding with capture disabled.

    The caller supplies a fresh run directory and an admitted two-port TRex driver. A failed
    observation returns a failed result. Cancellation propagates after the scenario records
    its partial evidence. Failure to finalize the evidence raises.
    """
    start = time.monotonic()
    config = context.config
    packet = config.packet
    plan = context.plan_topology
    driver = context.require_traffic()
    if plan is None or not isinstance(driver, TRexTrafficDriver):
        raise RuntimeError("minimum-frame workload requires a packed plan and the TRex PCI circuit")
    evidence = {"run_root": str(config.output_dir), "plan": _plan_facts(plan), "software_bytes": 60,
                "wire_bytes": 64, "flow_count": 64, "captures": [], "passed": False, "pps": packet.pps,
                "max_loss_pct": config.max_loss_pct, "duration_s": packet.duration_s or packet.count / packet.pps,
                "tester_retired": False}

    async def capture(initial: StatsResult, dscp: int) -> StatsResult:
        """Bracket one finite capture with the same active configuration and drain its counters before proceeding."""
        configuration = _configuration(initial)
        action = await driver.minimum_frame(capture=True, expected_dscp=dscp)
        current = await context.get_final_stats_snapshot()
        if _configuration(current) != configuration:
            raise RuntimeError("DUT configuration changed during a minimum-frame capture")
        evidence["captures"].append({**action, "configuration": configuration})
        return current

    try:
        evidence["host_before"] = _host_observation()
        module = config.deployment == DeploymentMode.PARSER_QOS
        stats = await capture(await context.get_final_stats_snapshot(), 10 if module else 0)
        if module:
            if context.control is None or config.spec.config_snapshot_v2 is None:
                raise RuntimeError("parser/QoS workload lacks its target snapshot or control client")
            target = config.input_path(config.spec.config_snapshot_v2)
            applied = await context.control.apply_config(target, expected_revision=stats.active_revision)
            evidence["apply"] = asdict(applied)
            if not applied.success:
                raise RuntimeError(applied.diagnostic)
            active = await context.wait_for_active_snapshot(
                applied.snapshot_id, stats.active_epoch, stats.runtime_generation,
                time.monotonic() + CONTROL_OBSERVATION_TIMEOUT_S,
            )
            if (active.active_epoch, active.active_revision) != (applied.epoch, applied.revision):
                raise RuntimeError("parser/QoS Apply identity differs from the active target")
            stats = await capture(active, 20)
        evidence["before"] = _dut_observation(stats, plan, config.deployment.value)
        trial = await driver.minimum_frame(capture=False)
        evidence["timed"] = trial
        evidence["tester_retired"] = True
        evidence["after"] = _dut_observation(await context.get_final_stats_snapshot(), plan, config.deployment.value)
        _check_configuration_changes(evidence, module)
        _reconcile(evidence["before"], evidence["after"], trial)
        sent, received = trial["tx_count"], trial["rx_count"]
        loss = 100.0 * (sent - received) / sent
        rates = packet_rates(trial)
        evidence["rates"] = rates
        evidence["passed"] = received > 0 and loss <= config.max_loss_pct
        return TestResult(64, evidence["passed"], sent, received, loss, throughput_pps=rates["offered"]["midpoint_pps"],
                          duration_s=time.monotonic() - start, message=f"{sent - received} frames missed")
    except RECOVERABLE_EXCEPTIONS as exc:
        evidence["failure"] = str(exc)
        return TestResult(64, False, duration_s=time.monotonic() - start, message=str(exc))
    except BaseException as exc:
        evidence["failure"] = f"{type(exc).__name__}: {exc}"
        raise
    finally:
        try:
            _finish_evidence(config.output_dir, evidence)
        except RECOVERABLE_EXCEPTIONS as exc:
            if "failure" in evidence:
                raise RuntimeError(f"{evidence['failure']}; minimum-frame finalization: {exc}") from exc
            raise
