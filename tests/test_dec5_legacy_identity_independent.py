"""Independent legacy identity controls; no live lifecycle authority is created."""

import hashlib
import json
from copy import deepcopy
from types import SimpleNamespace

import pytest

from netops.ansible import contracts as c
from netops.ansible.policy.authorization import AuthorizationError
from netops.dependencies._composition import ManagedLifecycleState
from netops.dependencies._family_codec import _decode_lock, _release
from tests.test_dec5_ubuntu_provenance_independent import resolve as ubuntu_lock
from tests.test_family_provider_author import release, resolve


def canonical(document):
    return json.dumps(
        document, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False,
    ).encode("utf-8")


def persisted_reader(lock, persisted):
    retained = SimpleNamespace(payload=c.public_object({
        "schema": "i02-managed-generations-v1",
        "root_manifest": {
            "control_resource": "control", "registered_manifests": [],
            "family_locks": [["generation", persisted]],
        },
        "generations": [],
    }))
    return SimpleNamespace(
        _read=lambda resource: retained, _facts_resource="facts",
        _control_resource="control", manifests=(), _observation=None,
        _family_locks={"generation": lock}, qualifications=(),
    ), retained


@pytest.mark.parametrize("explicit_empty", [False, True])
def test_independent_legacy_bytes_digest_and_exact_persisted_comparison(explicit_empty):
    result, _ = resolve((release(),))
    legacy = c.wire(result.lock)
    for record in (legacy["releases"][0], legacy["observations"][0]["releases"][0]):
        record.pop("package_version", None)
    expected = canonical(legacy)
    incoming = deepcopy(legacy)
    if explicit_empty:
        incoming["releases"][0]["package_version"] = ""
        incoming["observations"][0]["releases"][0]["package_version"] = ""
    decoded = _decode_lock(incoming)
    assert c.canonical_bytes(decoded) == expected
    assert decoded.digest == hashlib.sha256(expected).hexdigest()
    assert c.canonical_bytes(decoded.releases[0]) == canonical(legacy["releases"][0])
    assert c.wire(decoded) == legacy
    owner, retained = persisted_reader(decoded, legacy)
    assert ManagedLifecycleState._facts(owner) is retained
    owner._control_resource = "unrelated-control"
    with pytest.raises(AuthorizationError):
        ManagedLifecycleState._facts(owner)


@pytest.mark.parametrize("role", ["native", "controller"])
def test_independent_nonempty_revision_remains_bound_in_persisted_root(monkeypatch, role):
    _, lock = ubuntu_lock(monkeypatch, role)
    original = c.wire(lock)
    altered = deepcopy(original)
    for record in (altered["releases"][0], altered["observations"][0]["releases"][0]):
        assert record["package_version"] == "3.12.3-1ubuntu0.8"
        record["package_version"] = "3.12.3-1ubuntu0.9"
    changed = _decode_lock(altered)
    assert changed.digest != lock.digest
    assert c.digest(changed.releases[0]) != c.digest(lock.releases[0])
    owner, retained = persisted_reader(lock, original)
    assert ManagedLifecycleState._facts(owner) is retained
    owner._family_locks = {"generation": changed}
    with pytest.raises(AuthorizationError):
        ManagedLifecycleState._facts(owner)
    selected_only = deepcopy(original)
    selected_only["releases"][0]["package_version"] = "3.12.3-1ubuntu0.9"
    _release(selected_only["releases"][0])
    with pytest.raises(c.ContractError):
        _decode_lock(selected_only)
