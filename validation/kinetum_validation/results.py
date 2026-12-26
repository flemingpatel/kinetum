"""Record measured outcomes and compute suite verdicts."""

from __future__ import annotations

from dataclasses import dataclass, field
import math
from typing import Dict, List, Optional, Tuple

from .statistics import validate_percentile_population
from .config.profiles import DeploymentMode, TestType


@dataclass
class PacketStats:
    """
    Statistics from packet generation.

    Mutable for incremental updates during generation.
    """
    tx_count: int = 0
    errors: int = 0
    generation_tag_counts: Dict[int, int] = field(default_factory=dict)
    start_time: float = 0.0
    end_time: float = 0.0
    duration_s: float = 0.0  # Observed monotonic sender interval; zero before completion.

    @property
    def actual_pps(self) -> float:
        """Return successful TX per measured monotonic second, or zero before completion."""
        return self.tx_count / self.duration_s if self.duration_s > 0 else 0.0


@dataclass(frozen=True)
class StreamAnalysisResult:
    """Exact membership and ordering evidence for one authored TAP ingress."""

    stream_index: int
    expected_count: int
    valid: int
    duplicates: int
    out_of_order: int
    missing_count: int
    transition_seq: int
    tag_transition_count: int
    first_tag: Optional[int]
    last_tag: Optional[int]
    tag_counts: Dict[int, int]


@dataclass
class AnalysisResult:
    """
    Results from packet capture analysis.
    """
    total_rx: int = 0
    valid: int = 0
    invalid: int = 0
    duplicates: int = 0
    missing_count: int = 0
    max_gap: Optional[int] = None
    tag_counts: Dict[int, int] = field(default_factory=dict)
    streams: Optional[Tuple[StreamAnalysisResult, ...]] = None

    @property
    def out_of_order(self) -> Optional[int]:
        """Return measured within-input reversals, or None for counter-only evidence."""
        return None if self.streams is None else sum(row.out_of_order for row in self.streams)

    @property
    def transition_seq(self) -> int:
        """Return the lowest observed input tag-change packet ID, or -1 when absent."""
        if self.streams is None:
            return -1
        return min(
            (row.transition_seq for row in self.streams if row.transition_seq >= 0),
            default=-1,
        )

    @property
    def tag_transition_count(self) -> Optional[int]:
        """Return measured tag changes summed across inputs, or None when unmeasured."""
        return None if self.streams is None else sum(row.tag_transition_count for row in self.streams)

    def loss_pct(self, expected: int) -> Optional[float]:
        """Return measured nonnegative loss, or None when no packets were sent."""
        if expected <= 0:
            return None
        return max(0, expected - self.valid) / expected * 100

    # Sole validated latency publication from the native analyzer.
    _latency_stats_cache: Optional[Dict[str, float]] = field(
        default=None, init=False, repr=False
    )

    def set_latency_stats(self, stats: Dict[str, float]) -> None:
        """Store one validated native-analyzer latency publication."""
        expected = {"avg", "min", "max", "p50", "p99"}
        if self._latency_stats_cache is not None or set(stats) != expected:
            raise ValueError("latency statistics are not one valid publication")
        if any(
            not isinstance(value, (int, float)) or isinstance(value, bool)
            for value in stats.values()
        ):
            raise ValueError("latency statistics are not one valid publication")
        try:
            normalized = {name: float(value) for name, value in stats.items()}
        except (OverflowError, ValueError) as exc:
            raise ValueError(
                "latency statistics are not one valid publication"
            ) from exc
        if (
            any(not math.isfinite(value) or value <= 0.0 for value in normalized.values())
            or not normalized["min"]
            <= normalized["p50"]
            <= normalized["p99"]
            <= normalized["max"]
            or not normalized["min"] <= normalized["avg"] <= normalized["max"]
        ):
            raise ValueError("latency statistics are not one valid publication")
        validate_percentile_population(self.valid, {
            0: normalized["min"], 50: normalized["p50"], 99: normalized["p99"], 100: normalized["max"],
        })
        self._latency_stats_cache = normalized

    def latency_stats(self) -> Optional[Dict[str, float]]:
        """Return a copy of measured latency or explicit unavailability."""
        return (
            dict(self._latency_stats_cache)
            if self._latency_stats_cache is not None
            else None
        )


@dataclass
class TestResult:
    """
    Result of a single test run.

    ``avg_latency_us`` is present only when the selected profile owns a
    measured latency source; unsupported or unobserved latency is ``None``.
    """
    packet_size: int
    passed: bool
    tx_count: Optional[int] = None
    rx_count: Optional[int] = None
    loss_pct: Optional[float] = None
    avg_latency_us: Optional[float] = None
    throughput_pps: Optional[float] = None
    duration_s: Optional[float] = None
    message: str = ""


@dataclass
class NatExchangeResult:
    """Packet-level translation evidence outside the measured traffic window."""

    passed: bool
    session_count: int = 0
    return_count: int = 0
    context_count: int = 0
    duration_s: float = 0.0
    message: str = ""


@dataclass
class EpochTestResult:
    """
    Result of epoch transition test.

    ``avg_latency_us`` follows the selected profile's nullable latency law.
    Load qualification is independent of packet conservation and the boundary
    proof; success requires all three.
    """
    passed: bool
    duration_s: Optional[float] = None
    total_sent: Optional[int] = None
    total_received: Optional[int] = None
    initial_generation_sent: Optional[int] = None
    next_generation_sent: Optional[int] = None
    initial_generation_received: Optional[int] = None
    next_generation_received: Optional[int] = None
    generation_tag_transition_seq: int = -1
    transitions_observed: Optional[int] = None
    loss_pct: Optional[float] = None
    avg_latency_us: Optional[float] = None
    # Exact ordered-CUT proof from final runtime telemetry.
    boundary_count: Optional[int] = None
    completed_boundaries: Optional[int] = None
    protocol_faults_observed: Optional[int] = None
    backpressure_events: Optional[int] = None
    execution_transition_validated: bool = False
    boundary_ordering_validated: bool = False
    load_qualified: bool = False
    message: str = ""

    @property
    def zero_loss(self) -> Optional[bool]:
        """Return the measured conservation fact, or None without a positive TX population."""
        if self.total_sent is None or self.total_received is None or self.total_sent <= 0:
            return None
        return self.total_sent == self.total_received


@dataclass
class CommitConfirmedTestResult:
    """
    Result of commit-confirmed pattern test.

    ``avg_latency_us`` follows the selected profile's nullable latency law.
    """
    passed: bool
    duration_s: Optional[float] = None
    # Confirm scenario
    confirm_success: bool = False
    confirm_snapshot_id: str = ""
    confirm_time_remaining_ms: int = 0
    confirmed_survived_deadline: bool = False
    confirmed_survival_elapsed_ms: int = 0
    # Timeout scenario (optional - if we test auto-rollback)
    timeout_rollback_occurred: bool = False
    timeout_rollback_snapshot_id: str = ""
    # Traffic-under-transition metrics
    tx_count: Optional[int] = None
    rx_count: Optional[int] = None
    loss_pct: Optional[float] = None
    avg_latency_us: Optional[float] = None
    message: str = ""


@dataclass
class RollbackTestResult:
    """
    Result of rollback test.

    ``avg_latency_us`` follows the selected profile's nullable latency law.
    """
    passed: bool
    duration_s: Optional[float] = None
    # Full rollback
    full_rollback_success: bool = False
    full_rollback_snapshot_id: str = ""
    # Selective rollback
    selective_rollback_success: bool = False
    selective_rollback_modules: List[str] = field(default_factory=list)
    selective_rollback_snapshot_id: str = ""
    # Traffic-under-transition metrics
    tx_count: Optional[int] = None
    rx_count: Optional[int] = None
    loss_pct: Optional[float] = None
    avg_latency_us: Optional[float] = None
    message: str = ""


@dataclass
class GuardrailsTestResult:
    """Result of one telemetry-driven durable automatic rollback scenario.

    Attributes
    ----------
    passed : bool
        Whether the complete deterministic degradation and rollback proof held.
    duration_s : float
        Scenario duration in seconds.
    policy_configured : bool
        Whether the exact guardrails policy was durably admitted.
    baseline_snapshot_id : str
        Permissive content identity used to build the positive baseline.
    candidate_snapshot_id : str
        Dedicated degradation content activated by the scenario.
    rollback_snapshot_id : str
        Content identity restored by automatic rollback.
    candidate_epoch : int or None
        Exact completed candidate epoch.
    rollback_epoch : int or None
        Exact later automatic-rollback epoch.
    protocol_faults_observed : int or None
        Protocol-fault delta across the rollback transition.
    message : str
        Human-readable terminal verdict.
    """

    passed: bool
    duration_s: Optional[float] = None
    policy_configured: bool = False
    baseline_snapshot_id: str = ""
    candidate_snapshot_id: str = ""
    rollback_snapshot_id: str = ""
    candidate_epoch: Optional[int] = None
    rollback_epoch: Optional[int] = None
    protocol_faults_observed: Optional[int] = None
    message: str = ""


@dataclass
class StatsValidationResult:
    """
    Result of post-run dataplane evidence validation.

    The packet tests prove forwarding behavior. Some physical-I/O profiles also
    require topology evidence from final DP stats, for example multi-stream RSS
    runs where every requested RX stream must be materialized and exercised.

    Attributes
    ----------
    required : bool
        Whether this run shape required stats-backed evidence validation.
    passed : bool
        Whether the required evidence was present and clean.
    message : str
        Human-readable verdict or failure reason.
    """
    required: bool = False
    passed: bool = True
    message: str = ""


def required_families(deployment: DeploymentMode, test: TestType) -> frozenset[str]:
    """Resolve the executable scenario families for both the runner and evidence readers."""
    if test == TestType.MINIMUM_FRAME:
        return frozenset({"packet"})
    if test not in (TestType.STANDARD, TestType.FULL):
        return frozenset({test.value})
    families = {"packet"}
    if deployment == DeploymentMode.FAN_IN_EDGE_GATEWAY:
        families.add("nat_exchange")
    if test == TestType.FULL:
        families.update(("epoch", "commit_confirmed", "rollback", "guardrails"))
    return frozenset(families)


@dataclass(frozen=True)
class SuiteVerdict:
    """Reduce only the observed tests, requiring complete membership for success."""

    total: int
    passed: int
    complete: bool


def suite_verdict(required: frozenset[str], packets: list[bool], optional: dict[str, bool],
                  stats: bool | None, *, dry_run: bool, setup_failed: bool) -> SuiteVerdict:
    """Compute the same totals for live results and independently decoded evidence."""
    observed = set(optional)
    if packets:
        observed.add("packet")
    if observed - required:
        raise ValueError("test-results scenario membership contains a foreign family")
    outcomes = [*packets, *optional.values()]
    if stats is not None:
        outcomes.append(stats)
    if (dry_run or setup_failed) and outcomes:
        raise ValueError("setup-only result retained live test evidence")
    complete = not setup_failed and (dry_run or (observed == required and all(outcomes)))
    return SuiteVerdict(len(outcomes), sum(outcomes), complete)


@dataclass
class TestSuiteResult:
    """
    Complete test suite results.
    """
    deployment: DeploymentMode
    test_type: TestType
    packet_tests: List[TestResult] = field(default_factory=list)
    nat_exchange: Optional[NatExchangeResult] = None
    epoch_test: Optional[EpochTestResult] = None
    commit_confirmed_test: Optional[CommitConfirmedTestResult] = None
    rollback_test: Optional[RollbackTestResult] = None
    guardrails_test: Optional[GuardrailsTestResult] = None
    stats_validation: StatsValidationResult = field(default_factory=StatsValidationResult)
    total_duration_s: float = 0.0
    setup_failed: bool = False  # True if setup failed before tests could run
    dry_run: bool = False

    @property
    def verdict(self) -> SuiteVerdict:
        """Join every observed family to the selected deployment and workload."""
        cases = {
            "nat_exchange": self.nat_exchange,
            "epoch": self.epoch_test,
            "commit_confirmed": self.commit_confirmed_test,
            "rollback": self.rollback_test,
            "guardrails": self.guardrails_test,
        }
        return suite_verdict(
            required_families(self.deployment, self.test_type),
            [row.passed for row in self.packet_tests],
            {name: row.passed for name, row in cases.items() if row is not None},
            self.stats_validation.passed if self.stats_validation.required else None,
            dry_run=self.dry_run, setup_failed=self.setup_failed,
        )

    @property
    def all_passed(self) -> bool:
        """Return true only for successful setup and a complete admitted result."""
        return self.verdict.complete

    @property
    def total_tests(self) -> int:
        """Count observed tests, including a required statistics check."""
        return self.verdict.total

    @property
    def passed_tests(self) -> int:
        """Count successful observations."""
        return self.verdict.passed

    @property
    def failed_tests(self) -> int:
        """Count failed observations."""
        verdict = self.verdict
        return verdict.total - verdict.passed
