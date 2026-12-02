"""Original public entrypoint regressions; no service or controller startup."""

import json
import sys
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

import pytest

from netops import __main__ as cli
from netops._companion import _Clock, _load_request, _main, _planning_service, _run
from netops.ansible import contracts as c
from netops.ansible.workflows import hydrate_inputs
from netops.dependencies.service import DependencyRegistry, _packaged_identity


@pytest.fixture
def operation_request():
    return c.OperationRequest(
        "e9c85d98-b991-4d8c-a92b-a7c3e3437816", "health.gather", c.Mode.PREVIEW,
        c.Scope(("second", "first")),
        c.Context("controller-local", "a" * 64, "selected", "a" * 64,
                  _packaged_identity(), "a" * 64, "a" * 64),
    )


@pytest.mark.parametrize("area", ["scan", "inventory", "vault", "config", "health", "compare", "report"])
def test_unified_companion_area_help_is_available_without_logging(area, capsys):
    with patch.object(sys, "argv", ["netops", "ansible", area, "--help"]), patch(
        "netops.logging_setup.setup_logging", side_effect=AssertionError("help wrote logs"),
    ):
        with pytest.raises(SystemExit) as result:
            cli.main()
    assert result.value.code == 0
    assert area in capsys.readouterr().out


def test_unified_setup_forwards_exact_arguments_and_non_success():
    with patch.object(sys, "argv", ["netops", "setup", "plan", "--root", "selected-root"]), patch(
        "netops.setup.main", return_value=3,
    ) as setup, patch(
        "netops.logging_setup.setup_logging", side_effect=AssertionError("plan wrote logs"),
    ):
        assert cli.main() == 3
    setup.assert_called_once_with(["plan", "--root", "selected-root"])


def test_companion_catalog_uses_shared_schema_and_all_operations(capsys):
    with patch.object(sys, "argv", ["netops", "ansible", "catalog", "--json"]), patch(
        "netops.logging_setup.setup_logging", side_effect=AssertionError("catalog wrote logs"),
    ):
        assert cli.main() == 0
    from netops.ansible import contracts as c

    catalog = json.loads(capsys.readouterr().out)
    assert catalog == c.wire(c.CapabilityCatalog())
    assert [item["area"] for item in catalog["capabilities"]] == [
        item.area for item in c.CAPABILITIES
    ]


def test_native_health_dispatch_remains_native():
    with patch.object(sys, "argv", ["netops", "health", "--help"]), patch(
        "netops.check.health.main",
    ) as health, patch("netops.logging_setup.setup_logging"):
        assert cli.main() == 0
    health.assert_called_once_with()


def test_shared_adapter_keeps_real_blocked_outcome_target_order_and_exit(operation_request):
    request = operation_request
    service = _planning_service()
    request = replace(request, mode=c.Mode.OBSERVE)
    loaded = hydrate_inputs(request, (), _Clock())
    outcome, code = _run(service, request, loaded)
    assert code == 3
    assert c.wire(outcome) == c.wire(service.execute(request))
    assert [item["target_id"] for item in c.wire(outcome)["targets"]] == ["second", "first"]
    assert c.wire(outcome)["provenance"]["execution_performed"] is False


def test_real_compare_preview_uses_bound_native_payload_without_logging(tmp_path, operation_request):
    request = operation_request
    import hashlib

    before, after = tmp_path / "before.txt", tmp_path / "after.txt"
    before.write_bytes(b"hostname old\n")
    after.write_bytes(b"hostname new\n")
    refs = tuple(c.InputRef(kind, str(path), hashlib.sha256(path.read_bytes()).hexdigest())
                 for kind, path in (("before", before), ("after", after)))
    request = replace(request, operation="compare.compare", inputs=refs)
    selected = tmp_path / "request.json"
    selected.write_bytes(c.canonical_bytes(request))
    loaded_request, loaded = _load_request(selected, "compare.compare", "preview")
    with patch("netops.logging_setup.setup_logging", side_effect=AssertionError("preview logging")):
        result, code = _run(_planning_service(), loaded_request, loaded)
    assert code == 0
    from netops.change.diff import diff_configs, format_json

    projection = c.wire(result)["native_payload"]
    assert projection["native_payload"] == json.loads(
        format_json(diff_configs("hostname old\n", "hostname new\n")),
    )
    assert projection["execution_performed"] is False
    assert before.read_bytes() == b"hostname old\n"
    assert after.read_bytes() == b"hostname new\n"


@pytest.mark.parametrize("change", ["operation", "mode", "schema", "secret", "duplicate"])
def test_invalid_cli_request_never_reaches_service_or_falls_back(tmp_path, operation_request, change, capsys):
    request = operation_request
    data = c.wire(request)
    if change == "operation":
        data["operation"] = "config.collect"
    elif change == "mode":
        data["mode"] = "observe"
    elif change == "schema":
        data["schema_version"] = "2.0"
    elif change == "secret":
        data["password"] = "DO_NOT_ECHO_SENTINEL"
    encoded = json.dumps(data).encode()
    if change == "duplicate":
        encoded = encoded[:-1] + b', "operation": "health.gather"}'
    selected = tmp_path / "request.json"
    selected.write_bytes(encoded)
    service = _planning_service()
    with patch.object(service, "preview", side_effect=AssertionError("invalid dispatch")), patch.object(
        service, "execute", side_effect=AssertionError("invalid execution"),
    ):
        assert _main(
            ["health", "gather", "--request", str(selected), "--mode", "preview", "--json"],
            service=service,
        ) == 2
    assert "DO_NOT_ECHO_SENTINEL" not in str(capsys.readouterr())


def test_request_file_digest_mismatch_and_directory_are_rejected(tmp_path, operation_request):
    request = operation_request
    source = tmp_path / "inventory.json"
    source.write_bytes(b'{"devices":{}}')
    request = replace(request, operation="inventory.validate",
                      inputs=(c.InputRef("inventory", str(source), "0" * 64),))
    selected = tmp_path / "request.json"
    selected.write_bytes(c.canonical_bytes(request))
    with pytest.raises(c.ContractError):
        _load_request(selected, "inventory.validate")
    with pytest.raises(c.ContractError):
        _load_request(tmp_path, "inventory.validate")


@pytest.mark.parametrize("size", [524289, c.MAX_CONTENT_BYTES])
def test_surface_input_boundary_matches_shared_preview(tmp_path, operation_request, size, capsys):
    import hashlib

    content = b"x" * size
    refs = []
    for kind in ("before", "after"):
        selected = tmp_path / (kind + ".txt")
        selected.write_bytes(content)
        refs.append(c.InputRef(kind, str(selected), hashlib.sha256(content).hexdigest()))
    request = replace(operation_request, operation="compare.compare", inputs=tuple(refs))
    selected_request = tmp_path / "request.json"
    selected_request.write_bytes(c.canonical_bytes(request))
    sources = tuple(c.InputSource(ref, "text", content, "parser-1", "vendor-1") for ref in refs)
    expected = _planning_service().preview(request, hydrate_inputs(request, sources, _Clock()))
    actual_request, loaded = _load_request(selected_request, request.operation)
    assert c.wire(_planning_service().preview(actual_request, loaded)) == c.wire(expected)
    assert _main(["compare", "compare", "--request", str(selected_request)]) == 0
    assert json.loads(capsys.readouterr().out) == c.wire(expected)


@pytest.mark.parametrize("timeout", [False, True])
def test_textual_cancel_aborts_actual_guided_saved_install(timeout):
    import queue

    from netops.dependencies._guided import _choose, _Component, _Diagnosis, _Selection
    from netops.tui._companions import _CompanionScreen

    prompts = []
    screen = _CompanionScreen()

    class App:
        screen = None

        def call_from_thread(self, callback, *args):
            return callback(*args)

        def push_screen(self, modal, callback):
            prompts.append(modal)
            if not timeout:
                callback(None)

    diagnosis = _Diagnosis(None, None, (
        _Component("python", "python", "native", "3", (), "local", (), None,
                   ("install", "decline"), "decline"),
    ))
    previous = _Selection((("python", "install"),))
    with patch.object(_CompanionScreen, "app", new_callable=lambda: property(lambda self: App())):
        with patch("netops.tui._companions.queue.Queue.get", side_effect=queue.Empty) if timeout else (
            patch.object(screen, "_expire_prompt", wraps=screen._expire_prompt)
        ):
            from netops.setup import main

            def execute(args, review, metadata):
                _choose(diagnosis, previous, review.ask, review.display)
                pytest.fail("cancelled selection continued into setup")

            with patch("netops.dependencies._setup._execute", side_effect=execute):
                assert main(["plan"], ask=screen._ask, display=lambda message: None) == 3
    assert len(prompts) == 1
    assert screen._pending_answer is None


@pytest.mark.parametrize("count", [16, 17])
def test_surface_combined_budget_stops_incrementally(operation_request, count):
    import hashlib

    content = b"x" * c.MAX_CONTENT_BYTES
    refs = tuple(c.InputRef("before", str(index), hashlib.sha256(content).hexdigest())
                 for index in range(count))
    request = replace(operation_request, inputs=refs)
    with patch("netops._companion._read_selected",
               side_effect=[c.canonical_bytes(request)] + [content] * count) as read, patch(
        "netops._companion.hydrate_inputs",
    ) as hydrate:
        if count == 16:
            _load_request(Path("request.json"), request.operation)
            hydrate.assert_called_once()
        else:
            with pytest.raises(c.ContractError):
                _load_request(Path("request.json"), request.operation)
            hydrate.assert_not_called()
        assert read.call_count == count + 1


def test_surface_rejects_oversize_single_input(tmp_path, operation_request):
    import hashlib

    content = b"x" * (c.MAX_CONTENT_BYTES + 1)
    source = tmp_path / "before.txt"
    source.write_bytes(content)
    request = replace(operation_request, inputs=(
        c.InputRef("before", str(source), hashlib.sha256(content).hexdigest()),
    ))
    selected = tmp_path / "request.json"
    selected.write_bytes(c.canonical_bytes(request))
    with patch("netops._companion.hydrate_inputs") as hydrate:
        with pytest.raises(c.ContractError):
            _load_request(selected, request.operation)
    hydrate.assert_not_called()


@pytest.mark.parametrize("alias,action", [("apply", "install"), ("status", "verify")])
def test_setup_aliases_use_original_owner_and_exact_interaction(tmp_path, alias, action):
    from netops.dependencies import _setup
    from netops.setup import main

    ask, display = lambda prompt: "declined", lambda message: None
    with patch.object(_setup, "_execute", return_value=3) as execute:
        assert main([alias, "--root", str(tmp_path)], ask=ask, display=display) == 3
    args, review, metadata = execute.call_args.args
    assert args.action == action
    assert review.ask is ask
    assert review.display is display
    assert metadata is None


def test_default_setup_root_uses_original_platform_owner_without_creating_it(tmp_path):
    from netops.dependencies import _setup
    from netops.setup import main

    selected = tmp_path / "not-created"
    with patch("netops.ansible.artifacts.selected_state_root", return_value=selected), patch.object(
        _setup, "_execute", return_value=3,
    ) as execute:
        assert main(["plan"]) == 3
    assert execute.call_args.args[0].root == selected
    assert not selected.exists()


def test_real_first_run_plan_through_unified_setup_has_no_grant_or_root(tmp_path, capsys):
    root = tmp_path / "absent"
    with patch.object(sys, "argv", ["netops", "setup", "plan", "--root", str(root)]), patch(
        "netops.logging_setup.setup_logging", side_effect=AssertionError("plan logging"),
    ), patch("builtins.input", side_effect=AssertionError("plan requested consent")):
        assert cli.main() == 3
    output = capsys.readouterr().out
    assert '"full_toolkit":true' in output
    assert '"consent_issued":false' in output
    assert not root.exists()


def test_new_textual_action_remains_registered():
    DependencyRegistry.load().validate_public_sources(Path(__file__).resolve().parents[1] / "netops")


@pytest.mark.parametrize("item", c.CAPABILITIES, ids=lambda item: item.id)
def test_every_public_operation_cli_matches_real_owner_plan(tmp_path, operation_request, item, capsys):
    import hashlib

    refs = []
    for kind in item.required_inputs:
        content = b"hostname selected\n" if kind in ("before", "after") else b"{}"
        selected = tmp_path / (kind + ".json")
        selected.write_bytes(content)
        refs.append(c.InputRef(kind, str(selected), hashlib.sha256(content).hexdigest()))
    request = replace(operation_request, operation=item.id, inputs=tuple(refs))
    selected_request = tmp_path / "request.json"
    selected_request.write_bytes(c.canonical_bytes(request))
    service = _planning_service()
    request, loaded = _load_request(selected_request, item.id)
    expected = c.wire(service.preview(request, loaded))
    with patch("netops.logging_setup.setup_logging", side_effect=AssertionError("preview logging")):
        assert _main(
            [item.area, item.operation, "--request", str(selected_request), "--json"],
            service=service,
        ) == 0
    assert json.loads(capsys.readouterr().out) == expected


def test_broken_packaged_policy_is_failure_not_invalid_user_input(capsys):
    with patch("netops._companion.load_policy", side_effect=ValueError("PRIVATE_SENTINEL")):
        assert _main(["catalog", "--json"]) == 5
    output = capsys.readouterr()
    assert "PRIVATE_SENTINEL" not in str(output)
    assert json.loads(output.err)["category"] == "policy"


@pytest.mark.parametrize("status,expected", [
    (c.OutcomeStatus.FAILED, 4), (c.OutcomeStatus.BLOCKED, 4),
    (c.OutcomeStatus.CANCELLED, 4), (c.OutcomeStatus.SUCCEEDED, 0),
])
def test_cli_preserves_actual_mixed_aggregate_and_nested_payload_order(
    tmp_path, operation_request, status, expected, capsys,
):
    request = replace(operation_request, mode=c.Mode.OBSERVE)
    selected_request = tmp_path / "request.json"
    selected_request.write_bytes(c.canonical_bytes(request))
    payload = c.public_object({"output": {"show second": "B", "show first": "A"}})
    outcome = c.aggregate_outcome(
        request,
        (c.TargetOutcome("second", c.OutcomeStatus.SUCCEEDED, True, native_payload=payload),
         c.TargetOutcome("first", status, status == c.OutcomeStatus.SUCCEEDED,
                         native_payload=payload if status == c.OutcomeStatus.SUCCEEDED else c.FrozenObject())),
    )
    service = _planning_service()
    with patch.object(service, "execute", return_value=outcome) as execute:
        assert _main(
            ["health", "gather", "--request", str(selected_request), "--json"],
            service=service,
        ) == expected
    execute.assert_called_once_with(request)
    assert json.loads(capsys.readouterr().out) == c.wire(outcome)


@pytest.mark.asyncio
@pytest.mark.parametrize("size", [0, 524289, c.MAX_CONTENT_BYTES])
async def test_textual_catalog_and_request_share_exact_owner(tmp_path, operation_request, size):
    request = operation_request
    import hashlib

    from textual.widgets import Input, Select

    from netops.tui import NetopsTUI
    from netops.tui._companions import _CompanionScreen

    if size:
        content = b"x" * size
        refs = []
        for kind in ("before", "after"):
            source = tmp_path / (kind + ".txt")
            source.write_bytes(content)
            refs.append(c.InputRef(kind, str(source), hashlib.sha256(content).hexdigest()))
        request = replace(request, operation="compare.compare", inputs=tuple(refs))
    selected = tmp_path / "request.json"
    selected.write_bytes(c.canonical_bytes(request))
    service = _planning_service()
    with patch("netops.tui.load_inventory", return_value={"devices": {}}), patch(
        "netops.tui.setup_logging", return_value=tmp_path / "unused.log",
    ):
        app = NetopsTUI()
    async with app.run_test(size=(140, 70)) as pilot:
        app.action_companions()
        await pilot.pause()
        assert isinstance(app.screen, _CompanionScreen)
        screen = app.screen
        screen._service = service
        screen.query_one("#companion-operation", Select).value = request.operation
        screen.query_one("#companion-request", Input).value = str(selected)
        with patch.object(service, "preview", wraps=service.preview) as preview:
            await pilot.click("#companion-run")
            await app.workers.wait_for_complete()
            await pilot.pause()
        assert preview.call_count == 1
        assert preview.call_args.args[0] == request
        assert app.inventory == {"devices": {}}
        assert app.is_running


@pytest.mark.asyncio
async def test_textual_exact_setup_prompt_decline_cannot_become_consent(tmp_path):
    from netops.tui import NetopsTUI
    from netops.tui._companions import _CompanionScreen, _SetupPrompt

    def setup_owner(argv, *, ask, display):
        display("Original exact plan and separate consent boundaries")
        with pytest.raises(ValueError):
            ask("Type initialize exact-digest to consent:")
        return 3

    with patch("netops.tui.load_inventory", return_value={"devices": {}}), patch(
        "netops.tui.setup_logging", return_value=tmp_path / "unused.log",
    ):
        app = NetopsTUI()
    async with app.run_test(size=(140, 70)) as pilot:
        app.push_screen(_CompanionScreen())
        await pilot.pause()
        with patch("netops.setup.main", side_effect=setup_owner) as owner:
            await pilot.click("#companion-setup")
            await pilot.pause()
            assert isinstance(app.screen, _SetupPrompt)
            await pilot.click("#setup-decline")
            await app.workers.wait_for_complete()
        assert owner.call_args.args == (["plan"],)
        assert isinstance(app.screen, _CompanionScreen)
