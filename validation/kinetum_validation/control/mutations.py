"""Decode exact snapshot, mutation and readiness responses."""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
from dataclasses import dataclass
from typing import Dict, Tuple

from ..json_fields import (
    JsonContractError,
    parse_exact_json_object,
    require_array,
    require_key_contract,
    require_object,
    require_string,
)
from .telemetry import _MAX_EPOCH_ID, _MAX_CONFIG_SNAPSHOT_REVISION
from .response_reader import (
    wire_uint,
    wire_int32,
    wire_string,
    wire_enum,
    message_shape,
    parse_cli_success,
    protobuf_uint64,
    protobuf_int64,
    read_snapshot_id,
)


@dataclass
class ApplyConfigResult:
    """
    Result from apply_config operation.

    Attributes
    ----------
    success : bool
        Whether config was applied successfully.
    snapshot_id : str
        Snapshot ID that was applied.
    revision : int
        Exact active revision returned by the mutation.
    epoch : int
        Exact CP-allocated completed epoch.
    diagnostic : str
        Failure diagnostic; empty on success.
    """
    success: bool
    snapshot_id: str = ""
    revision: int = 0
    epoch: int = 0
    diagnostic: str = ""


@dataclass
class ConfirmResult:
    """
    Result from confirm operation.

    Attributes
    ----------
    success : bool
        Whether confirm succeeded.
    snapshot_id : str
        Confirmed snapshot ID.
    revision : int
        Exact confirmed revision.
    epoch : int
        Exact confirmed epoch.
    time_remaining_ms : int
        Time remaining before auto-rollback would have occurred.
    diagnostic : str
        Failure diagnostic; empty on success.
    """
    success: bool
    snapshot_id: str = ""
    revision: int = 0
    epoch: int = 0
    time_remaining_ms: int = 0
    diagnostic: str = ""


@dataclass
class RollbackResult:
    """
    Result from rollback operation.

    Attributes
    ----------
    success : bool
        Whether rollback succeeded.
    new_snapshot_id : str
        New snapshot ID created by rollback.
    new_revision : int
        Revision of the new snapshot.
    epoch : int
        Exact completed rollback epoch.
    diagnostic : str
        Failure diagnostic; empty on success.
    """
    success: bool
    new_snapshot_id: str = ""
    new_revision: int = 0
    epoch: int = 0
    diagnostic: str = ""


@dataclass(frozen=True)
class SnapshotModule:
    """One canonical module configuration returned by ``get-active``.

    Attributes
    ----------
    module_id : str
        Exact module identity.
    revision : int
        Module revision retained in the snapshot.
    config_blob : bytes
        Exact opaque module-policy bytes.
    content_type : str
        Informational content-type spelling.
    content_hash : str
        Lowercase SHA-256 claim over ``config_blob``.
    schema_id : str
        Optional tooling schema identity.
    """

    module_id: str
    revision: int
    config_blob: bytes
    content_type: str
    content_hash: str
    schema_id: str

    @property
    def policy_identity(self) -> Tuple[bytes, str, str, str]:
        """Return content identity without generated revision metadata."""
        return (
            self.config_blob,
            self.content_type,
            self.content_hash,
            self.schema_id,
        )


@dataclass(frozen=True)
class ActiveSnapshot:
    """One exact canonical active snapshot returned by ``get-active``.

    Attributes
    ----------
    snapshot_id : str
        Exact active snapshot identity.
    revision : int
        Snapshot content revision.
    created_unix_ms : int
        Nonnegative creation timestamp.
    modules : Tuple[SnapshotModule, ...]
        Canonically ordered module configurations.
    description : str
        Snapshot description.
    author : str
        Snapshot author.
    parent_snapshot_id : str
        Exact parent identity when one exists.
    labels : Tuple[Tuple[str, str], ...]
        Canonically ordered label projection.
    content_hash : str
        Lowercase canonical snapshot SHA-256 identity.
    """

    snapshot_id: str
    revision: int
    created_unix_ms: int
    modules: Tuple[SnapshotModule, ...]
    description: str
    author: str
    parent_snapshot_id: str
    labels: Tuple[Tuple[str, str], ...]
    content_hash: str

    def module_by_id(self) -> Dict[str, SnapshotModule]:
        """Return the already-validated unique module projection."""
        return {module.module_id: module for module in self.modules}


def _sha256_hex(value: object, context: str) -> str:
    """Parse one exact lowercase SHA-256 hexadecimal identity."""
    digest = require_string(value, context)
    if not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise JsonContractError(f"{context} is not a lowercase SHA-256 digest")
    return digest


def _optional_string(
    value: Dict[str, object], field_name: str, context: str
) -> str:
    """Read one protobuf-JSON string whose default may be omitted."""
    if field_name not in value:
        return ""
    return require_string(
        value[field_name], f"{context} {field_name}", allow_empty=True
    )


def _parse_active_snapshot(raw_json: str) -> ActiveSnapshot:
    """Parse one exact canonical ``GetActiveSnapshot`` success payload."""
    response = parse_cli_success(
        raw_json, frozenset({"snapshot"}), "get-active response"
    )
    snapshot = require_object(response["snapshot"], "active snapshot")
    require_key_contract(
        snapshot,
        {"snapshot_id", "content_hash"},
        {
            "revision", "created_unix_ms", "modules",
            "description", "author", "parent_snapshot_id", "labels",
        },
        "active snapshot",
    )
    revision = (
        protobuf_int64(snapshot["revision"], "active snapshot revision")
        if "revision" in snapshot else 0
    )
    created_unix_ms = (
        protobuf_int64(
            snapshot["created_unix_ms"], "active snapshot creation time"
        )
        if "created_unix_ms" in snapshot else 0
    )
    if (
        not 0 <= revision <= _MAX_CONFIG_SNAPSHOT_REVISION
        or created_unix_ms < 0
    ):
        raise JsonContractError("active snapshot scalar identity is out of range")

    modules = []
    prior_module_id = ""
    module_values = (
        require_array(snapshot["modules"], "active snapshot modules")
        if "modules" in snapshot else []
    )
    for index, item in enumerate(module_values):
        module = require_object(item, f"active snapshot module {index}")
        require_key_contract(
            module,
            {"module_id", "content_hash"},
            {"revision", "config_blob", "content_type", "schema_id"},
            f"active snapshot module {index}",
        )
        module_id = require_string(
            module["module_id"], f"active snapshot module {index} identity"
        )
        if (
            not module_id.isascii()
            or not module_id.isprintable()
            or any(character.isspace() for character in module_id)
            or prior_module_id and module_id <= prior_module_id
        ):
            raise JsonContractError("active snapshot modules are not strictly ordered")
        prior_module_id = module_id
        module_revision = (
            protobuf_int64(
                module["revision"], f"active snapshot module {index} revision"
            )
            if "revision" in module else 0
        )
        if not 0 <= module_revision <= _MAX_CONFIG_SNAPSHOT_REVISION:
            raise JsonContractError("active snapshot module revision is out of range")
        encoded_blob = _optional_string(
            module, "config_blob", f"active snapshot module {index}"
        )
        try:
            config_blob = base64.b64decode(encoded_blob, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise JsonContractError(
                "active snapshot module config_blob is not canonical base64"
            ) from exc
        if base64.b64encode(config_blob).decode("ascii") != encoded_blob:
            raise JsonContractError(
                "active snapshot module config_blob is not canonical base64"
            )
        content_hash = _sha256_hex(
            module["content_hash"],
            f"active snapshot module {index} content hash",
        )
        if hashlib.sha256(config_blob).hexdigest() != content_hash:
            raise JsonContractError(
                "active snapshot module content hash disagrees with config_blob"
            )
        modules.append(
            SnapshotModule(
                module_id=module_id,
                revision=module_revision,
                config_blob=config_blob,
                content_type=_optional_string(
                    module, "content_type", f"active snapshot module {index}"
                ),
                content_hash=content_hash,
                schema_id=_optional_string(
                    module, "schema_id", f"active snapshot module {index}"
                ),
            )
        )

    label_values: Tuple[Tuple[str, str], ...] = ()
    if "labels" in snapshot:
        labels = require_object(snapshot["labels"], "active snapshot labels")
        label_values = tuple(sorted(
            (
                require_string(key, "active snapshot label key"),
                require_string(value, f"active snapshot label {key}", allow_empty=True),
            )
            for key, value in labels.items()
        ))

    return ActiveSnapshot(
        snapshot_id=read_snapshot_id(
            snapshot["snapshot_id"], "active snapshot identity"
        ),
        revision=revision,
        created_unix_ms=created_unix_ms,
        modules=tuple(modules),
        description=_optional_string(snapshot, "description", "active snapshot"),
        author=_optional_string(snapshot, "author", "active snapshot"),
        parent_snapshot_id=_optional_string(
            snapshot, "parent_snapshot_id", "active snapshot"
        ),
        labels=label_values,
        content_hash=_sha256_hex(
            snapshot["content_hash"], "active snapshot content hash"
        ),
    )


def _parse_apply_result(raw_json: str) -> ApplyConfigResult:
    """Parse one exact successful SetConfigSnapshot response."""
    response = parse_cli_success(
        raw_json,
        frozenset({"snapshot_id", "revision", "epoch"}),
        "set-config response",
    )
    snapshot_id = read_snapshot_id(response["snapshot_id"], "set-config snapshot_id")
    revision = protobuf_int64(response["revision"], "set-config revision")
    epoch = protobuf_uint64(response["epoch"], "set-config epoch")
    if not 0 <= revision <= _MAX_CONFIG_SNAPSHOT_REVISION or not 0 < epoch <= _MAX_EPOCH_ID:
        raise JsonContractError("set-config success identity is outside its domain")
    return ApplyConfigResult(
        success=True,
        snapshot_id=snapshot_id,
        revision=revision,
        epoch=epoch,
    )


def _parse_confirm_result(raw_json: str) -> ConfirmResult:
    """Parse one exact successful ConfirmConfig response."""
    response = parse_cli_success(
        raw_json,
        frozenset(
            {"snapshot_id", "time_remaining_ms", "epoch", "revision"}
        ),
        "confirm response",
    )
    snapshot_id = read_snapshot_id(response["snapshot_id"], "confirm snapshot_id")
    revision = protobuf_int64(response["revision"], "confirm revision")
    epoch = protobuf_uint64(response["epoch"], "confirm epoch")
    remaining = protobuf_uint64(
        response["time_remaining_ms"], "confirm time_remaining_ms"
    )
    if (
        not 0 <= revision <= _MAX_CONFIG_SNAPSHOT_REVISION
        or not 0 < epoch <= _MAX_EPOCH_ID
        or remaining == 0
    ):
        raise JsonContractError("confirm success identity is outside its domain")
    return ConfirmResult(
        success=True,
        snapshot_id=snapshot_id,
        revision=revision,
        epoch=epoch,
        time_remaining_ms=remaining,
    )


def _parse_rollback_result(raw_json: str) -> RollbackResult:
    """Parse one exact successful Rollback response."""
    response = parse_cli_success(
        raw_json,
        frozenset({"new_snapshot_id", "new_revision", "epoch"}),
        "rollback response",
    )
    snapshot_id = read_snapshot_id(
        response["new_snapshot_id"], "rollback new_snapshot_id"
    )
    revision = protobuf_int64(response["new_revision"], "rollback revision")
    epoch = protobuf_uint64(response["epoch"], "rollback epoch")
    if not 0 <= revision <= _MAX_CONFIG_SNAPSHOT_REVISION or not 0 < epoch <= _MAX_EPOCH_ID:
        raise JsonContractError("rollback success identity is outside its domain")
    return RollbackResult(
        success=True,
        new_snapshot_id=snapshot_id,
        new_revision=revision,
        epoch=epoch,
    )


def parse_health_ready(text: str, service: str) -> bool:
    """Admit exact native health JSON and return only its typed readiness decision."""
    if service not in {"cp", "dp"}:
        raise ValueError("health service must be cp or dp")
    required = (
        frozenset({"status", "version", "uptime_seconds", "logging"})
        if service == "cp" else
        frozenset({"state", "status", "version", "runtime_generation",
                   "active_epoch", "active_workers", "expected_workers", "logging"})
    )
    response = message_shape(
        parse_exact_json_object(text, context="health response"),
        required, context="health response",
    )
    if not wire_string(response["version"]):
        raise ValueError("health version is empty")
    counters = frozenset({
        "accepted_records", "queue_rejections", "format_rejections",
        "unavailable_rejections", "undelivered_records", "write_failures",
        "console_failures", "truncated_records",
        "packet_thread_rejections", "delivery_timeouts",
    })
    logging = message_shape(
        response["logging"], counters | {"destination", "failure"},
        context="logging status",
    )
    for counter in counters:
        wire_uint(logging[counter])
    destination = wire_enum(logging["destination"], frozenset({
        "DESTINATION_STATE_AVAILABLE", "DESTINATION_STATE_UNAVAILABLE",
        "DESTINATION_STATE_CLOSED",
    }))
    failure = wire_string(logging["failure"])
    if (
        len(failure) > 255
        or any(ord(character) < 32 or ord(character) > 126 for character in failure)
    ):
        raise ValueError("logging destination contradicts its failure evidence")
    if (
        (destination == "DESTINATION_STATE_AVAILABLE" and failure)
        or (destination == "DESTINATION_STATE_UNAVAILABLE" and (
            not failure or wire_uint(logging["write_failures"]) == 0
        ))
    ):
        raise ValueError("logging destination contradicts its failure evidence")
    if service == "cp":
        wire_uint(response["uptime_seconds"])
        return wire_enum(response["status"], frozenset({
            "STATUS_SERVING", "STATUS_NOT_SERVING",
        })) == "STATUS_SERVING"
    status = message_shape(
        response["status"], frozenset({"code", "error_code", "message", "details"}),
        context="DP health status",
    )
    if (
        wire_int32(status["code"]) != 0
        or status["error_code"] != "ERROR_CODE_OK"
        or wire_string(status["message"])
        or wire_string(status["details"])
    ):
        raise ValueError("successful health command has no exact application success")
    state = wire_enum(response["state"], frozenset({
        "STATE_STARTING", "STATE_CONTROL_READY", "STATE_PACKET_READY",
    }))
    generation = wire_uint(response["runtime_generation"])
    epoch = wire_uint(response["active_epoch"])
    active = wire_uint(response["active_workers"], bits=32)
    expected = wire_uint(response["expected_workers"], bits=32)
    if state == "STATE_STARTING":
        if any((generation, epoch, active, expected)):
            raise ValueError("starting DP health retains runtime identity")
        return False
    if generation == 0 or generation > (1 << 32) - 1 or expected == 0:
        raise ValueError("DP health has incomplete runtime identity")
    if state == "STATE_CONTROL_READY":
        if epoch != 0 or active != 0:
            raise ValueError("control-ready DP health retains packet identity")
        return False
    if epoch == 0 or epoch > _MAX_EPOCH_ID or active != expected:
        raise ValueError("packet-ready DP health has incomplete packet ownership")
    return True
