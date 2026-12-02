"""Portable shipped-policy coherence and original-consumer regressions."""

import hashlib
import importlib.util
import json
from dataclasses import replace
from pathlib import Path

import pytest

from netops.ansible.policy import PolicyIdentity, PolicyLoadError, load_policy

ROOT = Path(__file__).resolve().parents[1]


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


@pytest.fixture(scope="module")
def delivery():
    root = ROOT / "netops" / "ansible" / "policy"
    source = (root / "ansible_molecule.px").read_bytes()
    contracts = (root / "ansible_molecule.contracts.px").read_bytes()
    bundle = (root / "bundle.json").read_bytes()
    metadata = json.loads(bundle)
    identity = PolicyIdentity(
        canonical_revision=metadata["canonical_revision"],
        source_sha256=sha(source),
        contracts_sha256=sha(contracts),
        bundle_sha256=sha(bundle),
        rule_manifest=tuple(row["id"] for row in metadata["manifest"]),
        reducer_version=metadata["reducer_version"],
    )
    return source, contracts, bundle, identity


def test_shipped_bytes_match_bundle_and_corpus_identity(delivery):
    source, contracts, bundle, identity = delivery
    metadata = json.loads(bundle)
    corpus = json.loads((ROOT / "tests" / "policy" / "canonical-corpus.json").read_bytes())
    assert metadata["source_digests"] == {"source": sha(source), "contracts": sha(contracts)}
    for field in ("canonical_revision", "numeric_profile", "profile", "schema"):
        assert corpus[field] == metadata[field]
    assert corpus["bundle_content_digest"] == metadata["content_digest"]
    member = b',"content_digest":"' + metadata["content_digest"].encode("ascii") + b'"'
    assert bundle.count(member) == 1
    assert sha(bundle.replace(member, b"", 1)) == metadata["content_digest"]
    assert load_policy(source, contracts, bundle, identity) is not None


@pytest.mark.parametrize("mutation", ("source-pin", "outer-identity", "internal-digest"))
def test_strict_loader_rejects_tamper_even_with_updated_outer_pin(delivery, mutation):
    source, contracts, bundle, identity = delivery
    assert load_policy(source, contracts, bundle, identity) is not None
    if mutation == "source-pin":
        source += b"\n"
        identity = replace(identity, source_sha256=sha(source))
    elif mutation == "outer-identity":
        identity = replace(identity, bundle_sha256="0" * 64)
    else:
        bundle = bundle.rstrip(b"\n") + b"\r\n"
        identity = replace(identity, bundle_sha256=sha(bundle))
    with pytest.raises(PolicyLoadError, match="^policy-load-invalid$"):
        load_policy(source, contracts, bundle, identity)


def test_original_descriptor_consumer_uses_shipped_policy_without_reopening(tmp_path, monkeypatch):
    original_path = Path(__file__).with_name("test_c01_independent_nov17.py")
    spec = importlib.util.spec_from_file_location("dec7_original_consumer", original_path)
    assert spec is not None and spec.loader is not None
    original = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(original)
    # Keep the original fixture, assertions and handle ownership contract intact.
    # Only its scratch location is supplied by pytest instead of a session journal.
    monkeypatch.setattr(original, "RUN", tmp_path)
    with monkeypatch.context() as context:
        context.chdir(ROOT)
        environment = original.environment.__wrapped__()
    original.test_descriptor_hydration_owns_no_handle_and_preview_never_reopens(environment)
    assert not (tmp_path / "tester-nov17-selected-inventory.json").exists()
