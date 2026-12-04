"""Collection observations only: no installed assets, policy loading or lifecycle fixtures."""

import ast
import io
import json
import os
import platform
import subprocess
import sys
import time
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from netops.ansible import contracts as c
from netops.dependencies import ConsumingContext, DependencyRegistry, LocalDependencyAdapter
from netops.dependencies import _installation as installation

PLUGIN = "ansible.netcommon.network_cli"
SENTINEL = "PRIVATE_COLLECTION_SENTINEL"
SELECTED = Path.cwd() / ".sdlc" / "collection-observation-virtual-only"


@pytest.fixture(autouse=True)
def _no_candidate_imports():
    forbidden = (
        "netops.dependencies._owned_build", "netops.dependencies._default_family",
        "tests.test_i02_public_flow", "tests.test_owned_source_author",
    )
    assert not any(name in sys.modules for name in forbidden)
    yield
    assert not any(name in sys.modules for name in forbidden)


def _listing(collections):
    return json.dumps({str(collections): {"ansible.netcommon": {"version": "6.0.1"}}}).encode()


def _plugin_receipt(collections, mode):
    if mode == "missing":
        return 1, SENTINEL.encode()
    if mode == "malformed":
        return 0, b"not-json"
    if mode == "oversized":
        return 0, b"x" * (1024 * 1024 + 1)
    if mode == "empty":
        return 0, b""
    if mode == "missing-doc":
        return 0, json.dumps({PLUGIN: {}}).encode()
    if mode == "null-doc":
        return 0, json.dumps({PLUGIN: {"doc": None}}).encode()
    root = collections if mode != "outside" else SELECTED / "ambient"
    filename = root / "ansible_collections" / "ansible" / "netcommon" / "plugins" / "connection" / "network_cli.py"
    if mode == "relative":
        filename = Path("ansible_collections") / "ansible" / "netcommon" / "plugins" / "connection" / "network_cli.py"
    elif mode == "traversal":
        filename = root / "escape" / ".." / "ansible_collections" / "ansible" / "netcommon" / "plugins" / "connection" / "network_cli.py"
    return 0, json.dumps({
        PLUGIN: {"doc": {
            "filename": str(filename),
            "collection": "ambient.collection" if mode == "wrong-collection" else "ansible.netcommon",
        }},
    }).encode()


def _is_plugin_query(command):
    text = " ".join(command)
    if PLUGIN not in text:
        return False
    assert not any(token in text for token in (".connect(", "._connect(", ".run(", "exec("))
    return True


def _assert_fixed_plugin_query(command, python, roots):
    assert tuple(command[:4]) == (python, "-I", "-B", "-c")
    assert len(command) == 6
    assert command[5] == os.pathsep.join(map(str, roots))
    tree = ast.parse(command[4])
    assignments = {
        ast.unparse(node.targets[0]): node.value
        for node in tree.body if isinstance(node, ast.Assign)
    }
    assert ast.literal_eval(assignments["sys.argv"]) == [
        "ansible-doc", "--type", "connection", "--json", PLUGIN,
    ]
    assert ast.unparse(assignments["os.environ['ANSIBLE_COLLECTIONS_PATH']"]) == "sys.argv[1]"
    calls = [node for node in ast.walk(tree) if isinstance(node, ast.Call)]
    assert len(calls) == 1
    assert ast.unparse(calls[0].func) == "runpy.run_module"
    assert [ast.literal_eval(arg) for arg in calls[0].args] == ["ansible.cli.doc"]
    assert {item.arg: ast.literal_eval(item.value) for item in calls[0].keywords} == {
        "run_name": "__main__",
    }


def _selected():
    return ConsumingContext(
        id="selected-controller", platform=sys.platform, architecture=platform.machine(),
        python=str(SELECTED / "python.exe"), path=str(SELECTED / "bin"), role="controller",
        collection_paths=(str(SELECTED / "collections"),),
    )


def _adapter_observation(monkeypatch, mode):
    selected = _selected()
    calls = []
    now = [time.monotonic()]
    monkeypatch.setattr("netops.dependencies.adapters.time.monotonic", lambda: now[0])

    class Process:
        def __init__(self, command, **kwargs):
            kwargs["wait_timeouts"] = []
            calls.append((command, kwargs))
            self.options = kwargs
            assert command[:3] == [selected.python, "-I", "-B"]
            assert kwargs["shell"] is False
            assert kwargs["env"]["PATH"] == selected.path
            assert kwargs["env"]["ANSIBLE_COLLECTIONS_PATH"] == os.pathsep.join(
                selected.collection_paths,
            )
            self.plugin = _is_plugin_query(command)
            if self.plugin:
                self.returncode, payload = _plugin_receipt(Path(selected.collection_paths[0]), mode)
            else:
                assert command[3:] == [
                    "-m", "ansible.cli.galaxy", "collection", "list",
                    "ansible.netcommon", "--format", "json",
                ]
                self.returncode, payload = 0, _listing(selected.collection_paths[0])
                if mode == "aggregate-limit":
                    listing = json.loads(payload)
                    listing[selected.collection_paths[0]]["ansible.netcommon"]["padding"] = "x" * 65200
                    payload = json.dumps(listing).encode()
                    assert len(payload) < 65536
            self.stdout = io.BytesIO(payload)

        def wait(self, timeout=None):
            if timeout is not None:
                assert 0 < timeout <= 5.0
                self.options["wait_timeouts"].append(timeout)
            if not self.plugin:
                now[0] += 3.0 if mode == "expired" else 0.75
            elif mode == "expired-after-query":
                now[0] += 3.0
            if self.plugin and mode == "timeout" and self.returncode == 0:
                raise subprocess.TimeoutExpired("fixed-collection-query", timeout)
            return self.returncode

        def kill(self):
            self.returncode = 1

    monkeypatch.setattr("netops.dependencies.adapters.subprocess.Popen", Process)
    entry = replace(
        DependencyRegistry.load().entry("ansible.netcommon"), platforms=(sys.platform,),
    )
    result = LocalDependencyAdapter({"controller": selected}).probe(
        entry, selected, time.monotonic() + 2.0,
    )
    return result, selected, calls


@pytest.mark.parametrize(
    "mode", [
        "missing", "malformed", "oversized", "outside", "timeout", "expired",
        "empty", "missing-doc", "null-doc", "wrong-collection", "relative", "traversal",
        "expired-after-query", "aggregate-limit",
    ],
)
def test_listing_does_not_make_unusable_selected_plugin_reusable(monkeypatch, mode):
    result, selected, _ = _adapter_observation(monkeypatch, mode)
    assert result.status != "available", "Galaxy listing cannot prove required plugin readiness"
    assert result.evidence_digest is None
    assert result.next_action != "none"
    assert result.context_digest == selected.digest
    assert len(result.reason) <= 128
    assert SENTINEL not in repr(result)


def test_adapter_compatible_observation_preserves_selected_context(monkeypatch):
    result, selected, calls = _adapter_observation(monkeypatch, "success")
    assert result.status == "available"
    assert result.version == "6.0.1"
    assert result.context_digest == selected.digest
    assert result.evidence_digest
    assert len(calls) == 2
    _assert_fixed_plugin_query(calls[1][0], selected.python, selected.collection_paths)
    assert calls[0][1]["wait_timeouts"] == [pytest.approx(2.0)]
    assert calls[1][1]["wait_timeouts"] == [pytest.approx(1.25)]


def _consumer_observation(monkeypatch, mode):
    # Data-only descriptor: consume does not install or validate archive members.
    spec = SimpleNamespace(
        wheels=(), tools=(), libraries=(), controller=True, controller_installation=None,
        collections=(SimpleNamespace(name="ansible.netcommon", version="6.0.1"),),
    )
    manifest = SimpleNamespace(generation_id="collection-observation", installation=spec)
    consumer = installation._OfflineInstallation(SimpleNamespace(path=str(SELECTED)))
    target, managed = consumer.path(manifest), str(consumer.python(manifest))
    calls = []
    clock, cancel, deadline = object(), object(), 1234.0

    def fake_run(command, cwd, received_clock, received_cancel, received_deadline, **kwargs):
        calls.append(command)
        assert command[:3] == (managed, "-I", "-B")
        assert cwd == target
        assert received_clock is clock and received_cancel is cancel
        assert received_deadline == deadline
        assert kwargs.get("accepted", (0,)) == (0,)
        if _is_plugin_query(command):
            if mode == "timeout":
                raise c.ContractError()
            status, payload = _plugin_receipt(target / "collections", mode)
            if status:
                raise c.ContractError()
            return payload
        args = command[3:]
        if args == ("-m", "pip", "--isolated", "--disable-pip-version-check", "check"):
            return b""
        if len(args) == 3 and args[:2] == ("-c", installation._CLOSURE):
            return json.dumps({"python": managed, "prefix": str(target), "versions": {}}).encode()
        if args == ("-m", "netops", "--help"):
            return b"usage: netops"
        if len(args) == 3 and args[0] == "-m" and args[2] == "--version":
            assert args[1] in ("ansible.cli.playbook", "ansible.cli.inventory", "ansible.cli.vault")
            return b"ansible [core 2.16.8]"
        if args[:4] == ("-m", "ansible.cli.galaxy", "collection", "list"):
            assert args[4:] == (
                "ansible.netcommon", "--format", "json",
                "--collections-path", str(target / "collections"),
            )
            return _listing(target / "collections")
        if args == (
            "-c", "from netops.ansible.action_plugins.netops_workflow import NetopsWorkflowAction;"
            "from ansible.plugins.action import ActionBase;"
            "assert issubclass(NetopsWorkflowAction, ActionBase)",
        ):
            return b""
        pytest.fail("Unexpected consumer process request; boundary is closed")

    monkeypatch.setattr(consumer, "_run", fake_run)
    return consumer, manifest, clock, cancel, deadline, calls


@pytest.mark.parametrize("mode", [
    "missing", "malformed", "oversized", "outside", "timeout",
    "empty", "missing-doc", "null-doc", "wrong-collection", "relative", "traversal",
])
def test_installed_consume_rejects_unusable_selected_plugin(monkeypatch, mode):
    consumer, manifest, clock, cancel, deadline, _ = _consumer_observation(monkeypatch, mode)
    with pytest.raises(c.ContractError) as failure:
        consumer.consume(manifest, clock, cancel, deadline)
    assert SENTINEL not in repr(failure.value)


def test_consume_compatible_observation_uses_exact_installed_context(monkeypatch):
    consumer, manifest, clock, cancel, deadline, calls = _consumer_observation(monkeypatch, "success")
    assert consumer.consume(manifest, clock, cancel, deadline) is None
    queries = [command for command in calls if _is_plugin_query(command)]
    assert len(queries) == 1
    _assert_fixed_plugin_query(
        queries[0], str(consumer.python(manifest)), (consumer.path(manifest) / "collections",),
    )
    listing_index = next(i for i, command in enumerate(calls) if command[3:7] == (
        "-m", "ansible.cli.galaxy", "collection", "list",
    ))
    assert calls[listing_index + 1] == queries[0]
