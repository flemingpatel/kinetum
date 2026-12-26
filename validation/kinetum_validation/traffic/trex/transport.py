"""Build the fixed SSH command independently of the traffic request."""

import ast
import base64
import inspect
from functools import cache
from importlib.resources import files
import shlex

from ...json_fields import MAX_JSON_DOCUMENT_CHARACTERS, MAX_TREX_CAPABILITY_TEXT_BYTES, MAX_TREX_RX_CAPABILITIES
from ..base import EXCHANGE_PACKET_LIMIT, EXCHANGE_PACKET_BYTES, EXCHANGE_TIMEOUT_S
from .protocol import (
    REMOTE_REQUEST_KEYS, generation_flow_expected_tx, generation_pgid_layout,
    require_generation_flow_plan, require_marker_ids, require_trex_capacity, require_udp_population,
)


_REMOTE_BOOTSTRAP = (
    "import base64,sys; "
    "exec(base64.b64decode(sys.argv[1]).decode('utf-8'))"
)


@cache
def endpoint_source() -> str:
    """Compose the installed endpoint and its shared, self-contained protocol definitions."""
    values = {
        "JSON_DOCUMENT_CAPACITY": MAX_JSON_DOCUMENT_CHARACTERS,
        "EXCHANGE_PACKET_CAPACITY": EXCHANGE_PACKET_LIMIT,
        "EXCHANGE_BYTE_CAPACITY": EXCHANGE_PACKET_BYTES,
        "EXCHANGE_TIMEOUT_S": EXCHANGE_TIMEOUT_S,
        "CAPABILITY_TEXT_BYTES": MAX_TREX_CAPABILITY_TEXT_BYTES,
        "RX_CAPABILITY_LIMIT": MAX_TREX_RX_CAPABILITIES,
        "REMOTE_REQUEST_KEYS": {name: sorted(fields) for name, fields in REMOTE_REQUEST_KEYS.items()},
    }
    helpers = (require_udp_population, require_marker_ids, generation_pgid_layout, generation_flow_expected_tx,
               require_generation_flow_plan, require_trex_capacity)
    # The isolated interpreter has no kit installation. Replace only the relative
    # imports with the very same definitions, keeping the executable body intact.
    source = files(__package__).joinpath("endpoint.py").read_text(encoding="utf-8")
    lines = source.splitlines()
    imports = [node for node in ast.parse(source).body if isinstance(node, ast.ImportFrom) and node.level]
    projected = set(values) | {helper.__name__ for helper in helpers}
    if projected != {item.asname or item.name for node in imports for item in node.names}:
        raise RuntimeError("endpoint and projected protocol imports differ")
    for node in reversed(imports):
        del lines[node.lineno - 1:node.end_lineno]
    return "\n".join([
        *(f"{key} = {value!r}" for key, value in values.items()),
        *(inspect.getsource(helper) for helper in helpers),
        *lines,
    ])


def remote_command(interpreter: str) -> str:
    """Encode immutable code only. Refuse an oversized command before acquiring tester resources."""
    payload = base64.b64encode(endpoint_source().encode("utf-8")).decode("ascii")
    command = shlex.join([interpreter, "-I", "-c", _REMOTE_BOOTSTRAP, payload])
    if len(command.encode("utf-8")) >= 128 * 1024:
        raise RuntimeError("TRex executable command exceeds the supported argument size")
    return command
