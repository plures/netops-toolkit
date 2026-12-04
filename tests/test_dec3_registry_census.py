"""Original registry-totality regressions; AST fixtures never import source modules."""

import json
from importlib import resources
from pathlib import Path

import pytest

from netops.dependencies import DependencyRegistry, RegistryError


def _registry(*modules: str) -> DependencyRegistry:
    """Build a validated extensible registry without changing packaged resources."""
    packaged = json.loads(
        resources.files("netops.dependencies").joinpath("registry.json").read_text(encoding="utf-8"),
    )
    interpreter = next(entry for entry in packaged["entries"] if entry["id"] == "native-python")
    interpreter["consumers"] = ["native.example"]
    return DependencyRegistry.from_data(
        {
            "schema_version": "1.0",
            "catalog_revision": "census-fixture",
            "package_requirements": {"base": []},
            "entries": [interpreter],
        },
        {
            "schema_version": "1.0",
            "catalog_revision": "census-fixture",
            "native_baseline": ["native-python"],
            "operations": [
                {
                    "module": module,
                    "exports": ["operation"],
                    "capability": "native.example",
                    "tier": "native",
                    "dependencies": [],
                    "intents": {},
                }
                for module in modules
            ],
        },
        {"schema_version": "1.0", "qualified": []},
    )


def _source(root: Path, relative: str, name: str = "operation") -> None:
    """Write parse-only source whose module body must never execute."""
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        "raise AssertionError('public census must not import source modules')\n"
        f"def {name}():\n"
        "    return None\n",
        encoding="utf-8",
    )


@pytest.mark.parametrize("relative", [
    "settings.py", "contracts.py", "plugins/settings.py", "plugins/contracts.py",
    "plugins/helper.py",
])
def test_unregistered_extension_module_fails_census_regardless_of_basename(
    tmp_path: Path, relative: str,
) -> None:
    root = tmp_path / "netops"
    _source(root, "example.py")
    _source(root, relative)
    registry = _registry("netops.example")

    with pytest.raises(RegistryError, match="public-manifest-drift"):
        registry.validate_public_sources(root)


@pytest.mark.parametrize("relative", [
    "settings.py", "contracts.py", "plugins/settings.py", "plugins/contracts.py",
    "plugins/helper.py",
])
def test_registered_extension_module_is_discovered_regardless_of_basename(
    tmp_path: Path, relative: str,
) -> None:
    root = tmp_path / "netops"
    _source(root, "example.py")
    _source(root, relative)
    module = ".".join(("netops", *Path(relative).with_suffix("").parts))
    registry = _registry("netops.example", module)

    registry.validate_public_sources(root)


@pytest.mark.parametrize("relative", ["ansible/contracts.py", "ansible/settings.py"])
def test_existing_exact_declaration_module_exemptions_remain_unchanged(
    tmp_path: Path, relative: str,
) -> None:
    root = tmp_path / "netops"
    _source(root, "example.py")
    _source(root, relative)

    _registry("netops.example").validate_public_sources(root)


def test_registered_settings_export_mismatch_still_fails_census(tmp_path: Path) -> None:
    root = tmp_path / "netops"
    _source(root, "example.py")
    _source(root, "plugins/settings.py", name="unregistered_operation")
    registry = _registry("netops.example", "netops.plugins.settings")

    with pytest.raises(RegistryError, match="public-manifest-drift"):
        registry.validate_public_sources(root)
