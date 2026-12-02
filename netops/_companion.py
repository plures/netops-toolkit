"""Thin local CLI/Textual composition over the original workflow owner.

The default composition supports real pure planning, not controller admission.
An explicitly composed WorkflowService can be injected by the existing host;
no request field, CLI flag or catalog manufactures that host or a grant.
"""

from __future__ import annotations

import argparse
import os
import stat
import sys
import time
from collections.abc import Sequence
from datetime import datetime, timezone
from importlib import resources
from pathlib import Path
from typing import cast

from netops.ansible import contracts as c
from netops.ansible.policy import LocalReferencePolicyEngine, load_policy
from netops.ansible.workflows import PolicyFailure, WorkflowService, hydrate_inputs
from netops.dependencies.service import _packaged_identity


class _Clock:
    def monotonic(self) -> float:
        return time.monotonic()

    def utc_now(self) -> datetime:
        return datetime.now(timezone.utc)


def _planning_service() -> WorkflowService:
    """Load the actual packaged policy, without creating any effectful owner."""
    try:
        packaged = resources.files("netops.ansible.policy")
        policy = LocalReferencePolicyEngine(load_policy(
            packaged.joinpath("ansible_molecule.px").read_bytes(),
            packaged.joinpath("ansible_molecule.contracts.px").read_bytes(),
            packaged.joinpath("bundle.json").read_bytes(), _packaged_identity(),
        ))
    except (OSError, ValueError, KeyError, TypeError):
        raise PolicyFailure("policy-evaluation-failed") from None
    return WorkflowService(
        policy, cast(c.AuthorizationBroker, None), cast(c.DependencyPort, None),
        cast(c.ControllerPort, None), cast(c.NativeWorkflowPort, None),
        cast(c.ArtifactPort, None), _Clock(), cast(c.EventPort, None),
    )


def _read_selected(path: Path) -> bytes:
    """Read only one explicitly selected regular file through a checked handle."""
    for selected in (path, *path.parents):
        info = selected.lstat()
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
            raise c.ContractError()
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or path.is_symlink():
        raise c.ContractError()
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0))
    with os.fdopen(fd, "rb") as stream:
        opened = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(opened.st_mode)
            or (before.st_dev, before.st_ino) != (opened.st_dev, opened.st_ino)
            or opened.st_size > c.MAX_CONTENT_BYTES
        ):
            raise c.ContractError()
        content = stream.read(c.MAX_CONTENT_BYTES + 1)
        after = os.fstat(stream.fileno())
        current = path.lstat()
        if (
            len(content) > c.MAX_CONTENT_BYTES
            or (opened.st_size, opened.st_mtime_ns) != (after.st_size, after.st_mtime_ns)
            or (opened.st_dev, opened.st_ino) != (current.st_dev, current.st_ino)
            or not stat.S_ISREG(current.st_mode)
        ):
            raise c.ContractError()
        return content


def _load_request(
    path: Path, operation: str, mode: str | None = None,
) -> tuple[c.OperationRequest, c.LoadedInputContext]:
    request = c.OperationRequest.from_json(_read_selected(path))
    if request.operation != operation or (mode is not None and request.mode.value != mode):
        raise c.ContractError()
    sources = []
    total = 0
    for ref in request.inputs:
        selected = Path(ref.ref)
        fmt = (
            "text" if ref.kind in ("before", "after")
            else "yaml" if selected.suffix.lower() in (".yaml", ".yml") else "json"
        )
        content = _read_selected(selected)
        total += len(content)
        if total > c.MAX_TOTAL_CONTENT_BYTES:
            raise c.ContractError()
        sources.append(c.InputSource(ref, fmt, content, "parser-1", "vendor-1"))
    return request, hydrate_inputs(request, tuple(sources), _Clock())


def _run(
    service: WorkflowService, request: c.OperationRequest, loaded: c.LoadedInputContext,
) -> tuple[object, int]:
    """Use the same owner and wire schemas on CLI and Textual; never infer consent."""
    if request.mode in (c.Mode.PREVIEW, c.Mode.CHECK):
        return service.preview(request, loaded), 0
    outcome = service.execute(request)
    return outcome, outcome.exit_code


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="netops ansible",
        description="Explicit companion plans and outcomes; native commands remain independent.",
        epilog="Execution requires a qualified composed host and separate fresh consent. "
        "A catalog is not readiness. Use netops setup for full-toolkit setup.",
    )
    areas = parser.add_subparsers(dest="area", required=True)
    catalog = areas.add_parser("catalog", help="All seven areas and their qualification boundary")
    catalog.add_argument("--json", action="store_true")
    for area in dict.fromkeys(item.area for item in c.CAPABILITIES):
        area_parser = areas.add_parser(area, help=f"Explicit {area} companions")
        operations = area_parser.add_subparsers(dest="operation", required=True)
        for item in c.CAPABILITIES:
            if item.area != area:
                continue
            operation = operations.add_parser(item.operation, help=f"{item.id} via WorkflowService")
            operation.add_argument("--request", type=Path, required=True)
            operation.add_argument("--mode", choices=[mode.value for mode in item.modes])
            operation.add_argument("--json", action="store_true")
    return parser


def _main(argv: Sequence[str] | None = None, *, service: WorkflowService | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        selected = service if service is not None else _planning_service()
        result: object
        if args.area == "catalog":
            result, exit_code = selected.catalog(), 0
        else:
            request, loaded = _load_request(
                args.request, args.area + "." + args.operation, args.mode,
            )
            result, exit_code = _run(selected, request, loaded)
        # Both display modes intentionally retain every schema field and target.
        print(c.canonical_bytes(result).decode("utf-8"))
        return exit_code
    except PolicyFailure as error:
        print(c.canonical_bytes(error.error).decode("utf-8"), file=sys.stderr)
        return error.exit_code
    except (c.ContractError, OSError, ValueError):
        print(
            "Invalid companion request or selected input; review schema, operation, mode, "
            "source digests and nonsecret local files. No native fallback was selected.",
            file=sys.stderr,
        )
        return 2
    except KeyboardInterrupt:
        return 130
