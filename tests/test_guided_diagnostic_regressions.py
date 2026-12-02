"""Independent AC-001/AC-011 controls, not installed-runtime qualification."""

import json
from dataclasses import replace

import pytest

from netops.dependencies import _guided as guided
from netops.dependencies import _setup
from netops.dependencies._guided_metadata import _Metadata
from netops.dependencies._installation import _predictable_path_limit
from tests.test_guided_first_run_author import service_case
from tests.test_owned_source_author import source_case


@pytest.mark.parametrize("enhanced", [False, True])
def test_preview_separates_default_molecule_from_opt_in_container_tier(
    tmp_path, monkeypatch, capsys, enhanced,
):
    """Full default includes daemon-free lifecycle without granting container effects."""
    def forbidden(*args, **kwargs):
        pytest.fail("pure preview attempted probing, prompting or owned-root creation")

    monkeypatch.setattr(_setup.LocalDependencyAdapter, "probe", forbidden)
    monkeypatch.setattr(_setup, "_owned", forbidden)
    monkeypatch.setattr("builtins.input", forbidden)
    root = tmp_path / "must-remain-absent"
    argv = ["plan", "--root", str(root)] + (["--enhanced"] if enhanced else [])
    assert _setup._main(argv) == 3
    output = capsys.readouterr().out
    reports = [
        json.loads(line[line.index('{"checkpoint"'):])
        for line in output.splitlines() if '{"checkpoint"' in line
    ]
    assert len(reports) == 1
    report = reports[0]
    dependencies = {item["dependency"] for item in report["closure"]}
    assert {"molecule", "molecule-cli", "ansible-core", "controller-python"} <= dependencies
    container_only = {"molecule-plugins", "container-runtime", "container-image"}
    assert dependencies & container_only == (container_only if enhanced else set())
    assert report["status"] == "Planned"
    assert report["readiness"] is None
    assert report["effects_performed"] == []
    assert report["consent_issued"] is False
    assert all(item["observation"] is None for item in report["closure"])
    assert not root.exists()


@pytest.mark.parametrize("platform,blocked", [("win32", True), ("linux", False)])
def test_predictable_path_admission_is_platform_specific_without_relocation(
    tmp_path, platform, blocked,
):
    """A known overlong Windows destination is not silently relocated or staged."""
    _, _, manifest = source_case(tmp_path)
    spec = replace(manifest.installation, platform=platform)
    root = "C:\\" + "x" * 260
    assert _predictable_path_limit(root, manifest.generation_id, spec) is blocked
    assert _predictable_path_limit("C:\\d8", manifest.generation_id, spec) is False


def test_long_root_reports_actionable_replan_before_metadata_pin_or_creation(tmp_path, monkeypatch):
    """Unsafe path topology gets an explicit fresh-plan action, never implicit consent."""
    root = tmp_path / ("x" * 220)
    _, _, manifest = source_case(tmp_path)
    _, selected, context, service, _ = service_case(root, monkeypatch)
    diagnosis = guided._diagnose(service, selected, context, probe=True)
    spec = replace(manifest.installation, platform="win32")
    candidate, needs = _Metadata(spec, generation_id=manifest.generation_id).resolve(
        diagnosis, guided._Selection((("native-python", "reuse"),)),
        selected, root, service.registry,
    )
    assert candidate is None
    assert needs and {need.reason for need in needs} == {"shorter-user-owned-root-required"}
    assert all(need.fields == ("explicit-shorter-root-choice", "fresh-plan-and-consent")
               for need in needs)
    assert not root.exists()
