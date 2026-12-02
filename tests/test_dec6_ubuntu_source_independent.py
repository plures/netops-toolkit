"""Independent AC001/011 prerequisite diagnostics; no platform qualification."""

from __future__ import annotations

import hashlib
import json
from dataclasses import replace

import pytest

from netops.ansible import contracts as c
from netops.dependencies import _family_lock as lock
from netops.dependencies import _official_profiles as official
from netops.dependencies._assets import AssetResponse, HttpsAssetTransport
from netops.dependencies._family_codec import _decode_lock, _release
from netops.dependencies._family_integration import _supported
from netops.dependencies._managed import ManagedMember
from netops.dependencies._platform_host import _supported_release

SOURCE = "os-package-manager"
INDEX = "https://archive.ubuntu.com/ubuntu/dists/noble/main/binary-amd64/Packages"
SHA = "a" * 64
REGISTRY = "b" * 64


class Clock:
    def monotonic(self):
        return 10.0


class Cancel:
    def is_cancelled(self):
        return False


def target(context="native", digest=SHA):
    return lock._Target(context, "linux", "AMD64", "3.12.3", "cp312", (), digest)


def edge(name, version="1.0-2", context="native", source=SOURCE):
    return lock._Requirement(name, "library", source, context, "==" + version)


def record(name, version, fields="", architecture="amd64", filename=None):
    filename = filename or f"pool/main/t/{name}/{name}.deb"
    return (
        f"Package: {name}\nVersion: {version}\nArchitecture: {architecture}\n"
        f"Filename: {filename}\nSize: 17\nSHA256: {SHA}\n{fields}"
    ).encode()


def pin(name, version, content, consuming=None, requires=()):
    consuming = consuming or target()
    context = official._PublisherContext(
        "linux", consuming,
        "native" if consuming.context == "native" else "direct-controller", "24.04",
    )
    return official._OfficialPin(
        "ubuntu-packages", SOURCE, name, "library", name, version, context,
        INDEX, hashlib.sha256(content).hexdigest(),
        f"https://archive.ubuntu.com/ubuntu/pool/main/t/{name}/{name}.deb",
        SHA, 17, "c" * 64, "MIT", "d" * 64, "host-package", requires=requires,
    )


def provider(monkeypatch, pins, content):
    calls = []

    def read(self, url, timeout, limit, clock, cancel):
        calls.append(url)
        assert 0 < timeout <= 60
        assert limit == 1024 * 1024 + 1
        return AssetResponse(url, content)

    monkeypatch.setattr(HttpsAssetTransport, "read_bounded", read)
    return official._OfficialMetadata(SOURCE, pins, HttpsAssetTransport()), calls


@pytest.mark.parametrize("context", ["native", "controller"])
def test_full_snapshot_resolves_predepends_and_depends_without_refetch(monkeypatch, context):
    consuming = target(context)
    content = b"\n".join((
        record("viewer", "2:4.0~rc1-3ubuntu1",
               "Pre-Depends: loader (>= 1.0-2)\nDepends: absent | raster (<< 3.0)\n"),
        record("loader", "1.0-2"),
        record("raster", "2.9-10"),
    ))
    pins = (
        pin("viewer", "2:4.0~rc1-3ubuntu1", content, consuming, (
            edge("loader", context=context), edge("raster", "2.9-10", context),
        )),
        pin("loader", "1.0-2", content, consuming),
        pin("raster", "2.9-10", content, consuming),
    )
    port, calls = provider(monkeypatch, pins, content)
    source = lock._RegisteredSource(
        SOURCE, ("library",), ("archive.ubuntu.com",), port.digest, port,
    )
    result = lock._FamilyResolver((source,)).resolve(
        (pins[0].release().requirement,), (consuming,), REGISTRY, Clock(), Cancel(), 60.0,
    )
    assert result.needs == ()
    assert result.lock is not None
    assert [item.requirement.name for item in result.lock.releases] == [
        "loader", "raster", "viewer",
    ]
    assert len(result.lock.observations) == 1
    assert len(calls) == 3
    retained = _decode_lock(json.loads(c.canonical_bytes(result.lock)))
    assert retained == result.lock
    assert retained.digest == result.lock.digest
    assert retained.releases[-1].version == "2:4.0~rc1-3ubuntu1"
    assert all(not _supported_release(item) for item in retained.releases)
    assert not _supported(retained)
    assert all(item.scopes == ("os",) and item.artifact is None for item in retained.releases)
    with pytest.raises(c.ContractError):
        replace(retained, roots=(replace(retained.roots[0], version=">=2"),))


def test_snapshot_contains_unrequested_independently_pinned_package(monkeypatch):
    content = b"\n".join((record("alpha", "1.0-1"), record("beta", "1.0-2")))
    pins = (pin("alpha", "1.0-1", content), pin("beta", "1.0-2", content))
    port, calls = provider(monkeypatch, pins, content)
    snapshot = port.observe(pins[0].release().requirement, target(), Clock(), Cancel(), 60.0)
    assert {(item.requirement.name, item.version) for item in snapshot.releases} == {
        ("alpha", "1.0-1"), ("beta", "1.0-2"),
    }
    assert calls == [INDEX, INDEX]


def test_snapshot_ignores_foreign_consuming_context_pin(monkeypatch):
    content = b"\n".join((record("alpha", "1.0-1"), record("beta", "1.0-2")))
    pins = (
        pin("alpha", "1.0-1", content),
        pin("beta", "1.0-2", content, target(digest="e" * 64)),
    )
    port, calls = provider(monkeypatch, pins, content)
    snapshot = port.observe(pins[0].release().requirement, target(), Clock(), Cancel(), 60.0)
    assert [item.requirement.name for item in snapshot.releases] == ["alpha"]
    assert calls == [INDEX]


def test_bad_unrequested_pin_poisoning_is_not_hidden_by_requested_package(monkeypatch):
    content = b"\n".join((record("alpha", "1.0-1"), record("beta", "1.0-2")))
    pins = (pin("alpha", "1.0-1", content), pin("beta", "1.0-3", content))
    port, _ = provider(monkeypatch, pins, content)
    with pytest.raises(lock._SourceUnavailable):
        port.observe(pins[0].release().requirement, target(), Clock(), Cancel(), 60.0)


def test_dependency_record_without_independent_pin_cannot_resolve(monkeypatch):
    content = b"\n".join((
        record("viewer", "4.0-1", "Depends: raster\n"), record("raster", "1.0-2"),
    ))
    selected = pin("viewer", "4.0-1", content, requires=(edge("raster"),))
    port, calls = provider(monkeypatch, (selected,), content)
    source = lock._RegisteredSource(
        SOURCE, ("library",), ("archive.ubuntu.com",), port.digest, port,
    )
    result = lock._FamilyResolver((source,)).resolve(
        (selected.release().requirement,), (target(),), REGISTRY, Clock(), Cancel(), 60.0,
    )
    assert result.lock is None
    assert any(item.requirement.name == "raster" for item in result.needs)
    assert calls == [INDEX]


def test_snapshot_rejects_raw_bytes_not_matching_independent_metadata_digest(monkeypatch):
    content = record("viewer", "4.0-1")
    selected = pin("viewer", "4.0-1", content)
    port, _ = provider(monkeypatch, (selected,), content + b"\n")
    with pytest.raises(lock._SourceUnavailable):
        port.observe(selected.release().requirement, target(), Clock(), Cancel(), 60.0)


@pytest.mark.parametrize(("field", "clause", "version"), [
    ("Depends", "raster", "1.0-2"),
    ("Pre-Depends", "raster (>= 1.0-1)", "1.0-2"),
    ("Depends", "absent | raster (= 1.0-2)", "1.0-2"),
    ("Depends", "raster (<< 1.0)", "1.0~rc1-1"),
    ("Depends", "raster (<= 1.0-2)", "1.0-2"),
    ("Depends", "raster (>> 9:0)", "10:0-1"),
])
def test_raw_dependency_clauses_accept_independently_selected_debian_edge(field, clause, version):
    content = record("viewer", "4.0-1", f"{field}: {clause}\n")
    selected = pin("viewer", "4.0-1", content, requires=(edge("raster", version),))
    official._verify_document(selected, content)


@pytest.mark.parametrize("fault", [
    "omitted", "extra", "wrong-source", "wrong-context", "range", "too-old",
    "unsatisfied-predepends", "architecture-restriction", "multiarch", "provides-alias",
])
def test_raw_dependency_closure_rejects_unproven_or_unjustified_edge(fault):
    clause = "raster (>= 1.0-2)"
    edges = (edge("raster"),)
    extra_field = ""
    if fault == "omitted":
        edges = ()
    elif fault == "extra":
        edges += (edge("unrelated"),)
    elif fault == "wrong-source":
        edges = (edge("raster", source="other-source"),)
    elif fault == "wrong-context":
        edges = (edge("raster", context="controller"),)
    elif fault == "range":
        edges = (replace(edge("raster"), version=">=1.0"),)
    elif fault == "too-old":
        edges = (edge("raster", "1.0-1"),)
    elif fault == "unsatisfied-predepends":
        extra_field = "Pre-Depends: loader\n"
    elif fault == "architecture-restriction":
        clause = "raster [amd64]"
    elif fault == "multiarch":
        clause = "raster:any"
    elif fault == "provides-alias":
        clause = "virtual-renderer"
    content = record("viewer", "4.0-1", f"Depends: {clause}\n{extra_field}")
    selected = pin("viewer", "4.0-1", content, requires=edges)
    with pytest.raises(c.ContractError):
        official._verify_document(selected, content)


@pytest.mark.parametrize("fault", ["revision", "architecture", "path-prefix", "duplicate"])
def test_exact_publisher_record_identity_is_mandatory(fault):
    content = record("viewer", "4.0-1")
    selected = pin("viewer", "4.0-1", content)
    if fault == "revision":
        content = record("viewer", "4.0-2")
    elif fault == "architecture":
        content = record("viewer", "4.0-1", architecture="arm64")
    elif fault == "path-prefix":
        selected = replace(
            selected, artifact_url=selected.artifact_url.replace("/pool/", "/pool/decoy/pool/"),
        )
    elif fault == "duplicate":
        content += b"\n" + content
    with pytest.raises(c.ContractError):
        official._verify_document(selected, content)


@pytest.mark.parametrize(("left", "right", "expected"), [
    ("1.0~rc1", "1.0", -1),
    ("1.0~~", "1.0~", -1),
    ("1.0-9", "1.0-10", -1),
    ("1.0-1ubuntu9", "1.0-1ubuntu10", -1),
    ("2:0", "1:9999", 1),
    ("1.01-1", "1.1-1", 0),
    ("1.0", "1.0-0", 0),
    ("1.0+a", "1.0a", 1),
])
def test_debian_order_is_not_pep440(left, right, expected):
    assert lock._debian_compare(left, right) == expected
    assert lock._debian_compare(right, left) == -expected


@pytest.mark.parametrize("constraint", ["==1.01-1", "==1.1-1", ">=1.01-1", ""])
def test_retained_raw_revision_matching_is_byte_exact_not_semantic_alias(constraint):
    content = record("raster", "1.01-1")
    release = pin("raster", "1.01-1", content).release()
    assert lock._release_matches(release, constraint) is (constraint in ("", "==1.01-1"))


@pytest.mark.parametrize(("site", "constraint"), [
    ("root", "==1.1-1"),
    ("root", ">=1.01-1"),
    ("dependency", "==1.1-1"),
    ("dependency", ">=1.01-1"),
])
def test_retained_lock_rejects_nonexact_revision_at_root_and_dependency(site, constraint):
    content = record("raster", "1.01-1")
    dependency = pin("raster", "1.01-1", content).release()
    wanted = replace(dependency.requirement, version=constraint)
    roots = (wanted,)
    releases = (dependency,)
    if site == "dependency":
        root = pin("viewer", "4.0-1", content).release()
        root = replace(root, requires=(wanted,))
        roots = (root.requirement,)
        releases += (root,)
    snapshot = lock._PublisherSnapshot(
        SOURCE, c.digest(target()), releases, SHA, 10.0, 60.0,
    )
    with pytest.raises(c.ContractError):
        lock._FamilyLock(roots, (target(),), releases, (snapshot,), REGISTRY)


def test_optional_runtime_provenance_preserves_legacy_canonical_bytes():
    requirement = lock._Requirement("raster", "library", SOURCE, "native", "==1.0-1")
    release = lock._Release(
        requirement, "1.0-1", "host-package", ("linux",), ("AMD64",), (), SHA,
        scopes=("os",),
    )
    expected = {
        "requirement": {
            "name": "raster", "family": "library", "source": SOURCE, "context": "native",
            "version": "==1.0-1", "extras": [],
        },
        "version": "1.0-1", "format": "host-package", "platforms": ["linux"],
        "architectures": ["AMD64"], "requires": [], "metadata_digest": SHA,
        "artifact": None, "python": "", "abis": [], "wheel_tags": [], "scopes": ["os"],
        "resource": None, "members": [], "extra_requires": [],
    }
    canonical = json.dumps(expected, sort_keys=True, separators=(",", ":")).encode()
    assert c.canonical_bytes(release) == canonical
    assert c.digest(release) == hashlib.sha256(canonical).hexdigest()
    assert _release(json.loads(canonical)) == release
    assert not _supported_release(release)


@pytest.mark.parametrize("context", ["native", "controller"])
@pytest.mark.parametrize("site", ["root", "transitive"])
def test_logical_name_cannot_substitute_verified_other_publisher(monkeypatch, context, site):
    consuming = target(context)
    content = b"\n".join((
        record("viewer", "4.0-1", "Depends: raster\n"),
        record("unrelated", "1.0-2"),
        record("raster", "1.0-2"),
    ))
    aliased = replace(
        pin("unrelated", "1.0-2", content, consuming), name="raster",
    )
    root = aliased if site == "root" else pin(
        "viewer", "4.0-1", content, consuming, (edge("raster", context=context),),
    )
    foreign = pin("raster", "1.0-2", content, target(context, "e" * 64))
    pins = (aliased, foreign) if site == "root" else (root, aliased, foreign)
    port, calls = provider(monkeypatch, pins, content)
    source = lock._RegisteredSource(
        SOURCE, ("library",), ("archive.ubuntu.com",), port.digest, port,
    )
    result = lock._FamilyResolver((source,)).resolve(
        (root.release().requirement,), (consuming,), REGISTRY, Clock(), Cancel(), 60.0,
    )
    assert result.lock is None
    assert result.needs
    assert calls
    with pytest.raises(lock._SourceUnavailable):
        port.observe(root.release().requirement, consuming, Clock(), Cancel(), 60.0)


@pytest.mark.parametrize("context", ["native", "controller"])
@pytest.mark.parametrize("field", ["Depends", "Pre-Depends"])
def test_selected_edge_requires_raw_revision_not_debian_equivalent(monkeypatch, context, field):
    consuming = target(context)
    content = b"\n".join((
        record("viewer", "4.0-1", f"{field}: raster (= 1.1-1)\n"),
        record("raster", "1.01-1"),
    ))
    root = pin(
        "viewer", "4.0-1", content, consuming, (edge("raster", "1.1-1", context),),
    )
    dependency = pin("raster", "1.01-1", content, consuming)
    port, _ = provider(monkeypatch, (root, dependency), content)
    with pytest.raises(lock._SourceUnavailable):
        port.observe(root.release().requirement, consuming, Clock(), Cancel(), 60.0)
    exact_root = replace(root, requires=(edge("raster", "1.01-1", context),))
    exact_port, _ = provider(monkeypatch, (exact_root, dependency), content)
    snapshot = exact_port.observe(
        exact_root.release().requirement, consuming, Clock(), Cancel(), 60.0,
    )
    assert {item.version for item in snapshot.releases} == {"4.0-1", "1.01-1"}
    assert snapshot.releases[0].requires == exact_root.requires


@pytest.mark.parametrize("context", ["native", "controller"])
def test_qualified_interpreter_mapping_retains_package_and_runtime_versions(monkeypatch, context):
    consuming = target(context)
    content = record("python3.12", "3.12.3-1ubuntu1")
    selected = replace(
        pin("python3.12", "3.12.3-1ubuntu1", content, consuming),
        name="native-python" if context == "native" else "controller-python",
        family="python", python_version="3.12.3",
        members=(ManagedMember("usr/bin/python3.12", SHA, 17, True),),
    )
    port, calls = provider(monkeypatch, (selected,), content)
    snapshot = port.observe(
        selected.release().requirement, consuming, Clock(), Cancel(), 60.0,
    )
    release, = snapshot.releases
    assert release.requirement.name == selected.name
    assert release.requirement.version == "==3.12.3"
    assert release.version == "3.12.3"
    assert release.package_version == "3.12.3-1ubuntu1"
    assert release.scopes == ("os",)
    assert release.artifact is None
    assert not _supported_release(release)
    assert _release(json.loads(c.canonical_bytes(release))) == release
    assert calls == [INDEX]
    with pytest.raises(c.ContractError):
        replace(selected, family="library")
    with pytest.raises(c.ContractError):
        replace(selected, python_version="3.12.4")
