"""Explicit Textual adapters; policy, setup and execution remain shared owners."""

from __future__ import annotations

import queue
from pathlib import Path

from textual import work
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, Checkbox, Input, Select, Static

from netops._companion import _load_request, _planning_service, _run
from netops.ansible import contracts as c
from netops.ansible.workflows import PolicyFailure, WorkflowService
from netops.terminal import terminal_text
from netops.tui import TerminalLog


class _SetupCancelled(ValueError):
    """Abort the guided owner rather than accept its saved selection default."""


class _SetupPrompt(ModalScreen[str]):
    BINDINGS = [Binding("escape", "dismiss(None)", "Decline")]

    def __init__(self, prompt: str) -> None:
        super().__init__()
        self._prompt = prompt

    def compose(self) -> ComposeResult:
        with Vertical():
            yield Static(terminal_text(self._prompt), markup=False)
            yield Input(placeholder="Exact response; no reusable blanket consent", id="setup-answer")
            with Horizontal():
                yield Button("Respond", id="setup-respond")
                yield Button("Decline", id="setup-decline")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss(
            self.query_one("#setup-answer", Input).value
            if event.button.id == "setup-respond" else None,
        )


class _CompanionScreen(ModalScreen[None]):
    BINDINGS = [Binding("escape", "close", "Close")]

    def __init__(self, service: WorkflowService | None = None) -> None:
        super().__init__()
        self._service = service
        self._pending_answer: queue.Queue[str | None] | None = None
        self._busy = False

    def compose(self) -> ComposeResult:
        with VerticalScroll(id="companion-modal"):
            yield Static("Explicit companions and full-toolkit setup", markup=False)
            yield Static(
                "Catalog declarations are unqualified, not readiness. Native actions are unchanged. "
                "Plans are read-only; execution requires a separately composed host and fresh consent.",
                markup=False,
            )
            yield Select(
                [(item.id, item.id) for item in c.CAPABILITIES],
                value=c.CAPABILITIES[0].id, allow_blank=False, id="companion-operation",
            )
            yield Input(placeholder="Selected nonsecret version-1 request JSON file", id="companion-request")
            yield Button("Run request in its declared mode", id="companion-run")
            yield Static("Setup: full toolkit by default; grants remain exact and separate.", markup=False)
            yield Input(placeholder="Owned setup root (blank uses user-local default)", id="companion-root")
            yield Select(
                [(value, value) for value in ("plan", "apply", "status", "resume", "restore", "uninstall")],
                value="plan", allow_blank=False, id="companion-setup-action",
            )
            yield Input(placeholder="Selection checkpoint for guided continuation (optional)", id="companion-checkpoint")
            yield Input(placeholder="Installation ID for resume (optional)", id="companion-installation")
            yield Input(placeholder="Exact retained generation for restore (optional)", id="companion-generation")
            yield Checkbox("Select enhanced container tier (not an install/start grant)", id="companion-enhanced")
            with Horizontal():
                yield Button("Review setup action", id="companion-setup")
                yield Button("Catalog", id="companion-catalog")
                yield Button("Close", id="companion-close")
            yield TerminalLog(id="companion-log", highlight=False)

    def _write(self, message: str) -> None:
        self.query_one("#companion-log", TerminalLog).write_line(message)

    def on_mount(self) -> None:
        self._catalog()

    def _catalog(self) -> None:
        # A declaration query must not load a policy or probe the host.
        catalog = self._service.catalog() if self._service is not None else c.CapabilityCatalog()
        self._write(c.canonical_bytes(catalog).decode("utf-8"))

    def on_button_pressed(self, event: Button.Pressed) -> None:
        event.stop()
        if self._busy:
            self._write("An owned request is active; finish or decline its current prompt first.")
            return
        if event.button.id == "companion-close":
            self.action_close()
        elif event.button.id == "companion-catalog":
            self._catalog()
        elif event.button.id == "companion-run":
            path = self.query_one("#companion-request", Input).value.strip()
            operation = str(self.query_one("#companion-operation", Select).value)
            self._busy = True
            self._request(path, operation)
        elif event.button.id == "companion-setup":
            action = str(self.query_one("#companion-setup-action", Select).value)
            args = [action]
            for name, flag in (
                ("root", "--root"), ("checkpoint", "--checkpoint"),
                ("installation", "--installation-id"), ("generation", "--generation-id"),
            ):
                value = self.query_one("#companion-" + name, Input).value.strip()
                if value:
                    args.extend((flag, value))
            if self.query_one("#companion-enhanced", Checkbox).value:
                args.append("--enhanced")
            self._busy = True
            self._setup(args)

    @work(thread=True, exclusive=True, group="companion-request")
    def _request(self, path: str, operation: str) -> None:
        try:
            request, loaded = _load_request(Path(path), operation)
            service = self._service if self._service is not None else _planning_service()
            result, exit_code = _run(service, request, loaded)
            self.app.call_from_thread(self._write, c.canonical_bytes(result).decode("utf-8"))
            self.app.call_from_thread(self._write, f"Companion exit: {exit_code}")
        except PolicyFailure as error:
            self.app.call_from_thread(self._write, c.canonical_bytes(error.error).decode("utf-8"))
            self.app.call_from_thread(self._write, f"Companion exit: {error.exit_code}")
        except (c.ContractError, OSError, ValueError):
            self.app.call_from_thread(self._write, "Invalid selected request/input; companion exit: 2")
        finally:
            self._busy = False

    def _ask(self, prompt: str) -> str:
        answers: queue.Queue[str | None] = queue.Queue()
        screen = _SetupPrompt(prompt)
        self._pending_answer = answers
        self.app.call_from_thread(self.app.push_screen, screen, answers.put)
        try:
            result = answers.get(timeout=300.0)
        except queue.Empty:
            self.app.call_from_thread(self._expire_prompt, screen)
            raise _SetupCancelled() from None
        finally:
            self._pending_answer = None
        if result is None:
            raise _SetupCancelled()
        return result

    def _expire_prompt(self, screen: _SetupPrompt) -> None:
        if self.app.screen is screen:
            screen.dismiss()

    def action_close(self) -> None:
        """Do not abandon a live owned setup or accidentally renew its consent."""
        if self._busy:
            self._write("Finish or decline the active action before closing this screen.")
        else:
            self.dismiss()

    @work(thread=True, exclusive=True, group="companion-setup")
    def _setup(self, args: list[str]) -> None:
        from netops.setup import main

        try:
            exit_code = main(
                args, ask=self._ask,
                display=lambda message: self.app.call_from_thread(self._write, message),
            )
            self.app.call_from_thread(self._write, f"Setup exit: {exit_code}")
        finally:
            self._busy = False

    def on_unmount(self) -> None:
        if self._pending_answer is not None:
            self._pending_answer.put(None)
