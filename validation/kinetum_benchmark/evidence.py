"""Admit a terminal benchmark and its exact sequence of attempted run directories."""

from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

from kinetum_validation.evidence.metadata import read_run_object
from kinetum_validation.evidence.transitions import read_transition_metrics, validate_transition_metric_record
from kinetum_validation.json_fields import MAX_JSON_DOCUMENT_CHARACTERS, parse_exact_json_object
from kinetum_validation.process.installation import is_symlink_free_regular_file
from .contracts import (
    validate_benchmark_transition_multiset,
    validate_benchmark_manifest,
    validate_benchmark_run_artifacts,
    validate_benchmark_result_identity,
    validate_benchmark_epoch_load,
)


def _read_manifest(root: Path, policy: str | None) -> dict:
    """Require a verified terminal manifest and the requested inclusion policy."""
    if not root.is_dir() or root.is_symlink():
        raise ValueError("benchmark input directory is indirect")
    manifest = read_run_object(root / "manifest.json")
    validate_benchmark_manifest(manifest, completed=True)
    if policy is not None and policy != manifest["inclusion_policy"]:
        raise ValueError("inclusion policy disagrees with the terminal manifest")
    return manifest


def _run_directories(root: Path, manifest: dict) -> list[Path]:
    """Match the complete ordered attempted prefix before reading any run."""
    expected = [f"run_{row['run_id']:03d}" for row in manifest["results"]["runs"]]
    actual = sorted(path for path in root.iterdir() if path.name.startswith("run_"))
    if (not actual or [p.name for p in actual] != expected
            or any(not path.is_dir() or path.is_symlink() for path in actual)):
        raise ValueError("benchmark run-directory membership disagrees with manifest")
    return actual


def _read_run(directory: Path, manifest: dict, passed: bool) -> tuple[dict | None, dict | None]:
    """Validate an attempted run, including partial results and all present physical evidence."""
    path = directory / "test_results.json"
    result = None
    if path.exists() or path.is_symlink():
        result = read_run_object(path)
        validate_benchmark_result_identity(result, manifest)
        if passed != result["all_passed"]:
            raise ValueError(f"{directory.name} manifest and test result disagree")
        validate_benchmark_epoch_load(result, manifest, directory)
    elif passed:
        raise ValueError(f"{directory.name} manifest success has no test results")
    path = directory / "run_metadata.json"
    if not path.exists() and not path.is_symlink():
        if result is not None and not result["setup_failed"]:
            raise ValueError(f"{directory.name} omitted run metadata")
        return result, None
    metadata = read_run_object(path)
    validate_benchmark_run_artifacts(result, metadata, manifest, str(directory))
    return result, metadata["traffic_endpoint"]["trex_identity"]


def selected_trex_identity(
    results_by_run: dict[str, dict],
    identities_by_run: dict[str, dict],
    include_all: bool,
    traffic_driver: str,
) -> dict | None:
    """Return one homogeneous TRex identity for the selected run population."""
    if traffic_driver != "trex":
        return None
    identities = []
    for run_name, result in results_by_run.items():
        if not include_all and not result["all_passed"]:
            continue
        identity = identities_by_run.get(run_name)
        if identity is None:
            if result["setup_failed"]:
                continue
            raise ValueError("selected TRex run omitted its observed identity")
        identities.append(identity)
    if not identities:
        return None
    if any(identity != identities[0] for identity in identities[1:]):
        raise ValueError("selected benchmark runs used different TRex identities")
    return dict(identities[0])


@dataclass(frozen=True)
class BenchmarkEvidence:
    """Keep the complete attempted ledger distinct from the selected observations."""

    manifest: dict
    results: dict[str, dict]
    transitions: dict[str, list[dict]]
    included: frozenset[str]
    trex_identity: dict | None

    def ledger(self) -> Iterator[dict]:
        """Yield every checked transition in run order, including excluded failures."""
        for name, records in self.transitions.items():
            for record in records:
                yield {**record, "_run": name}

    def selected_transitions(self) -> Iterator[tuple[str, dict]]:
        """Keep the run identity on each transition used for distributions and raw samples."""
        for name, records in self.transitions.items():
            if name in self.included:
                for record in records:
                    yield name, record

    def verify_ledger(self, root: Path) -> None:
        """Reject missing, reordered, extra or modified rows before any derived publication."""
        path = root / "merged_transitions.jsonl"
        if not is_symlink_free_regular_file(path):
            raise ValueError("missing or indirect merged transition ledger")
        with path.open(encoding="utf-8") as stream:
            for expected in self.ledger():
                line = stream.readline(MAX_JSON_DOCUMENT_CHARACTERS + 2)
                if not line.endswith("\n"):
                    raise ValueError("merged transition evidence is incomplete or oversized")
                row = parse_exact_json_object(line[:-1], "merged transition")
                if row.pop("_run", None) != expected.pop("_run"):
                    raise ValueError("merged transition belongs to another run")
                validate_transition_metric_record(row)
                if row != expected:
                    raise ValueError("merged transition evidence disagrees with per-run truth")
            if stream.read(1):
                raise ValueError("merged transition evidence has extra records")


def _read_transitions(directory: Path, test: str, passed: bool) -> list[dict]:
    """Read the exact permitted transition multiset, including a failed run's completed prefix."""
    path = directory / "transition_metrics.jsonl"
    records = []
    if path.exists() or path.is_symlink():
        if not is_symlink_free_regular_file(path):
            raise ValueError(f"{directory.name} transition metrics are indirect")
        with path.open(encoding="utf-8") as stream:
            records = list(read_transition_metrics(stream))
    validate_benchmark_transition_multiset((row["transition_type"] for row in records), test, complete=passed)
    return records


def read_evidence(root: Path, policy: str | None = None) -> BenchmarkEvidence:
    """Replay one terminal benchmark before computing or consuming any distributions."""
    manifest = _read_manifest(root, policy)
    directories = _run_directories(root, manifest)
    include_all = manifest["inclusion_policy"] == "all_runs"
    results, identities, transitions = {}, {}, {}
    included = set()
    for directory, row in zip(directories, manifest["results"]["runs"], strict=True):
        name = directory.name
        result, identity = _read_run(directory, manifest, row["passed"])
        if result is not None:
            results[name] = result
        if identity is not None:
            identities[name] = identity
        transitions[name] = _read_transitions(directory, manifest["scenario"]["test_type"], row["passed"])
        if include_all or row["passed"]:
            included.add(name)
    tester = selected_trex_identity(results, identities, include_all, manifest["scenario"]["traffic_driver"])
    return BenchmarkEvidence(manifest, results, transitions, frozenset(included), tester)
