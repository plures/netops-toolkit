"""Fixed read-only collection plugin observation, shared by consuming probes."""

from __future__ import annotations

import json
import os
import subprocess
import threading
import time
from pathlib import Path

__all__: tuple[str, ...] = ()

_PLUGIN = "ansible.netcommon.network_cli"
_LIMIT = 65536
_QUERY = """
import os, runpy, sys
os.environ['ANSIBLE_COLLECTIONS_PATH'] = sys.argv[1]
sys.argv = ['ansible-doc', '--type', 'connection', '--json', 'ansible.netcommon.network_cli']
runpy.run_module('ansible.cli.doc', run_name='__main__')
"""


def _plugin_command(python: str, paths: tuple[str, ...]) -> tuple[str, ...]:
    """Bind the fixed documentation lookup to the selected interpreter and roots."""
    return (python, "-I", "-B", "-c", _QUERY, os.pathsep.join(paths))


def _validate_plugin_output(raw: bytes, paths: tuple[str, ...]) -> None:
    """Reject missing, malformed, oversized or ambient-context plugin receipts."""
    if not raw or len(raw) > _LIMIT or not paths:
        raise ValueError("collection-plugin-receipt-invalid")
    try:
        payload = json.loads(raw)
        if type(payload) is not dict or set(payload) != {_PLUGIN}:
            raise ValueError()
        doc = payload[_PLUGIN]["doc"]
        filename = doc["filename"]
        if (
            doc["collection"] != "ansible.netcommon"
            or type(filename) is not str or len(filename) > 4096
            or "\0" in filename
        ):
            raise ValueError()
        observed = Path(filename)
        if not observed.is_absolute() or ".." in observed.parts:
            raise ValueError()
        member = (
            Path("ansible_collections") / "ansible" / "netcommon"
            / "plugins" / "connection" / "network_cli.py"
        )
        roots = tuple(Path(root) for root in paths if Path(root).is_absolute())
        if not any(
            observed == root / member and observed.resolve() == root.resolve() / member
            for root in roots
        ):
            raise ValueError()
    except (ValueError, KeyError, TypeError, OSError, RuntimeError) as error:
        raise ValueError("collection-plugin-receipt-invalid") from error


def _probe_plugin(
    python: str, paths: tuple[str, ...], environment: dict[str, str], deadline: float,
) -> bytes:
    """Observe bounded output under the adapter's original deadline, never a shell."""
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError()
    process = subprocess.Popen(
        list(_plugin_command(python, paths)), stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, env=environment, shell=False,
    )
    output: list[bytes] = []

    def read_bounded() -> None:
        if process.stdout is not None:
            output.append(process.stdout.read(_LIMIT + 1))
            if len(output[0]) > _LIMIT:
                process.kill()

    reader = threading.Thread(target=read_bounded, daemon=True)
    reader.start()
    try:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError()
        process.wait(timeout=min(5.0, remaining))
    except (subprocess.TimeoutExpired, TimeoutError):
        process.kill()
        process.wait()
        raise TimeoutError() from None
    finally:
        reader.join(timeout=1.0)
        if process.stdout is not None and not reader.is_alive():
            process.stdout.close()
    if reader.is_alive() or time.monotonic() >= deadline:
        raise TimeoutError()
    raw = b"".join(output)
    if process.returncode != 0:
        raise ValueError("collection-plugin-unavailable")
    _validate_plugin_output(raw, paths)
    return raw
