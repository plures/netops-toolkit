"""Independent AC001 source controls; synthetic data is not Ubuntu qualification."""

import hashlib
from dataclasses import replace
from pathlib import Path

import pytest

from netops.ansible import contracts as c
from netops.dependencies._assets import AssetResponse, HttpsAssetTransport
from netops.dependencies._family_codec import _decode_lock, _release
from netops.dependencies._family_integration import _supported
from netops.dependencies._family_lock import _contributions, _FamilyResolver, _Requirement, _Target
from netops.dependencies._lock_layout import _LayoutUnavailable, _LockLayout
from netops.dependencies._managed import ManagedMember
from netops.dependencies._official_profiles import (
    _decode_pin,
    _official_sources,
    _OfficialMetadata,
    _OfficialPin,
    _PublisherContext,
)

D = "a" * 64
MEMBER = "b" * 64


class Clock:
    def monotonic(self):
        return 10.0


class Cancel:
    def is_cancelled(self):
        return False


def case(role="native"):
    target = _Target(role, "linux", "x86_64", "3.12.3", "cp312", (), D)
    raw = (
        "Package: python3.12-minimal\nVersion: 3.12.3-1ubuntu0.8\nArchitecture: amd64\n"
        f"Filename: pool/main/p/python3.12/runtime.deb\nSize: 91\nSHA256: {D}\n"
    ).encode()
    pin = _OfficialPin(
        "ubuntu-packages", "os-package-manager", role + "-python", "python",
        "python3.12-minimal", "3.12.3-1ubuntu0.8",
        _PublisherContext("linux", target,
                          "native" if role == "native" else "direct-controller", "noble"),
        "https://archive.ubuntu.com/ubuntu/dists/noble/main/binary-amd64/Packages",
        hashlib.sha256(raw).hexdigest(),
        "https://archive.ubuntu.com/ubuntu/pool/main/p/python3.12/runtime.deb",
        D, 91, "c" * 64, "Python-2.0", "d" * 64, "host-package",
        members=(ManagedMember("usr/bin/python3.12", MEMBER, 31, True),),
        python_version="3.12.3",
    )
    return pin, raw


def resolve(monkeypatch, role="native"):
    pin, raw = case(role)
    calls = []

    def read(self, url, timeout, limit, clock, cancel):
        assert url == pin.metadata_url
        calls.append(url)
        return AssetResponse(url, raw)

    monkeypatch.setattr(HttpsAssetTransport, "read_bounded", read)
    root = _Requirement(pin.name, "python", pin.source, role, ">=3.12,<3.13")
    result = _FamilyResolver(_official_sources((pin,))).resolve(
        (root,), (pin.context.consuming,), D, Clock(), Cancel(), 50.0,
    )
    assert not result.needs and result.lock is not None
    assert calls == [pin.metadata_url]
    return pin, result.lock


@pytest.mark.parametrize("role", ["native", "controller"])
def test_independent_retains_three_distinct_provenance_identities(monkeypatch, role):
    pin, lock = resolve(monkeypatch, role)
    release, = lock.releases
    assert release.version == lock.targets[0].python == "3.12.3"
    assert release.package_version == pin.version == "3.12.3-1ubuntu0.8"
    assert release.members[0].digest == MEMBER != pin.artifact_digest
    assert release.members[0].size == 31 != pin.artifact_size
    assert release.artifact is None and release.scopes == ("os",)
    assert not _contributions(lock.releases) and not _supported(lock)
    assert _decode_lock(c.wire(lock)) == lock
    assert _decode_pin(c.wire(pin)) == pin


@pytest.mark.parametrize("path,value", [
    (("version",), "3.12.4"),
    (("package_version",), ""),
    (("package_version",), "3.12.4-1ubuntu0.8"),
    (("package_version",), 42),
    (("requirement", "context"), "controller"),
    (("requirement", "source"), "python.org"),
    (("requirement", "family"), "executable"),
    (("format",), "tar.gz"),
    (("platforms",), ["win32"]),
    (("scopes",), []),
    (("members", 0, "path"), "usr/bin/python3.11"),
    (("members", 0, "path"), "../python3.12"),
    (("members", 0, "digest"), "not-a-digest"),
    (("members", 0, "executable"), False),
    (("members", 0, "size"), -1),
])
def test_independent_codec_rejects_relabelled_package_facts(path, value):
    pin, _ = case()
    document = c.wire(pin.release())
    parent = document
    for key in path[:-1]:
        parent = parent[key]
    parent[path[-1]] = value
    with pytest.raises(c.ContractError):
        _release(document)


@pytest.mark.parametrize("field,value", [
    ("package_version", "3.12.3-1ubuntu0.9"),
    ("members", [c.wire(ManagedMember("usr/bin/python3.12", "e" * 64, 31, True))]),
])
def test_independent_full_lock_rejects_locally_valid_unobserved_facts(monkeypatch, field, value):
    _, lock = resolve(monkeypatch)
    document = c.wire(lock)
    document["releases"][0][field] = value
    _release(document["releases"][0])
    with pytest.raises(c.ContractError):
        _decode_lock(document)


@pytest.mark.parametrize("field,value", [
    ("python_version", "3.13.0"),
    ("profile", "msys2"),
    ("name", "controller-python"),
    ("publisher_name", "../python"),
    ("artifact_url", "https://example.invalid/runtime.deb"),
    ("metadata_url", "https://example.invalid/Packages"),
])
def test_independent_pin_rejects_cross_context_or_cross_origin(field, value):
    pin, _ = case()
    document = c.wire(pin)
    document[field] = value
    with pytest.raises(c.ContractError):
        _decode_pin(document)


def test_independent_compiler_rejects_unqualified_linux_host_without_reading(monkeypatch):
    pin, lock = resolve(monkeypatch)
    context = replace(pin.context, consuming=replace(pin.context.consuming, abi="cp311"))
    reads = []

    def deny_read(self, *args, **kwargs):
        reads.append(self)
        raise AssertionError("Cross-platform compile must fail before interpreter reads")

    monkeypatch.setattr(Path, "open", deny_read)
    with pytest.raises(_LayoutUnavailable) as failure:
        _LockLayout(contexts=(context,)).compile(
            lock, Path.cwd() / "dec5-never-created", Clock(), Cancel(), 50.0,
        )
    assert failure.value.reason == "independent-publisher-layout-profile-mismatch"
    assert not reads


def test_independent_legacy_package_facts_do_not_gain_executable_members():
    pin, _ = case()
    legacy = replace(pin, python_version="", members=())
    wire = c.wire(legacy)
    del wire["python_version"]
    assert _decode_pin(wire) == legacy
    wire = c.wire(legacy.release())
    wire.pop("package_version", None)
    assert "package_version" not in wire
    decoded = _release(wire)
    assert decoded.version == "3.12.3-1ubuntu0.8"
    assert decoded.package_version == "" and not decoded.members


@pytest.mark.parametrize("old,new", [
    (b"3.12.3-1ubuntu0.8", b"3.12.3-1ubuntu0.9"),
    (b"Architecture: amd64", b"Architecture: arm64"),
    (b"Size: 91", b"Size: 92"),
    (D.encode(), MEMBER.encode()),
    (b"runtime.deb", b"other.deb"),
    (b"Size: 91", b"Depends: libc6 (>= 2.38)\nSize: 91"),
    (b"Size: 91", b"Size: 91\nSize: 91"),
])
def test_independent_raw_source_conflicts_fail_even_with_matching_document_digest(
    monkeypatch, old, new,
):
    pin, raw = case()
    raw = raw.replace(old, new)
    pin = replace(pin, metadata_digest=hashlib.sha256(raw).hexdigest())

    def read(self, url, timeout, limit, clock, cancel):
        assert url == pin.metadata_url
        return AssetResponse(url, raw)

    monkeypatch.setattr(HttpsAssetTransport, "read_bounded", read)
    with pytest.raises(c.ContractError):
        _OfficialMetadata(pin.source, (pin,), HttpsAssetTransport()).observe(
            pin.release().requirement, pin.context.consuming, Clock(), Cancel(), 50.0,
        )
