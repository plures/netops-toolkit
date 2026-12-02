"""Service-free runner API seams; not real Ansible/platform qualification."""

import sys
from pathlib import Path
from types import ModuleType, SimpleNamespace

import pytest

from netops.ansible import controller_runner


@pytest.mark.parametrize("api", ["2.16", "2.21"])
@pytest.mark.parametrize("run_error", [False, True])
def test_runner_uses_named_quiet_callback_and_preserves_cleanup(monkeypatch, api, run_error):
    events = []
    callback_paths = []
    modules = {}

    def module(name, **values):
        result = ModuleType(name)
        result.__dict__.update(values)
        modules[name] = result
        return result

    class Loader:
        def cleanup_all_tmp_files(self):
            events.append("loader-cleanup")

    class Inventory:
        def __init__(self, loader, sources):
            assert sources == []

        def add_host(self, name, group):
            assert group == "all"
            return name

        def get_host(self, name):
            return SimpleNamespace(set_variable=lambda *args: None)

    class Queue:
        def run(self, play):
            events.append("run")
            if run_error:
                raise RuntimeError("synthetic run failure")
            return 2

        def cleanup(self):
            events.append("queue-cleanup")

    def capture(callback, additional):
        assert callback == "netops_quiet"
        assert additional is False
        assert callback_paths == [
            str(Path(controller_runner.__file__).resolve().parent / "callback_plugins"),
        ]
        events.append("constructed")

    # Match the real positional-or-keyword signatures, not a permissive **kwargs fake.
    class OldQueue(Queue):
        def __init__(self, inventory, variable_manager, loader, passwords,
                     stdout_callback=None, run_additional_callbacks=True,
                     run_tree=False, forks=None):
            capture(stdout_callback, run_additional_callbacks)

    class CurrentQueue(Queue):
        def __init__(self, inventory, variable_manager, loader, passwords,
                     stdout_callback_name=None, run_additional_callbacks=True,
                     run_tree=False, forks=None):
            capture(stdout_callback_name, run_additional_callbacks)

    module("ansible", context=SimpleNamespace())
    module("ansible.executor")
    module("ansible.executor.task_queue_manager",
           TaskQueueManager=OldQueue if api == "2.16" else CurrentQueue)
    module("ansible.inventory")
    module("ansible.inventory.manager", InventoryManager=Inventory)
    module("ansible.module_utils")
    module("ansible.module_utils.common")
    module("ansible.module_utils.common.collections", ImmutableDict=dict)
    module("ansible.parsing")
    module("ansible.parsing.dataloader", DataLoader=Loader)
    module("ansible.playbook")
    module("ansible.playbook.play", Play=lambda: SimpleNamespace(load=lambda *a, **k: object()))
    module("ansible.plugins")
    module("ansible.plugins.callback", CallbackBase=object)
    module("ansible.plugins.loader",
           action_loader=SimpleNamespace(add_directory=lambda path: None),
           callback_loader=SimpleNamespace(add_directory=callback_paths.append))
    module("ansible.vars")
    module("ansible.vars.manager", VariableManager=lambda **kwargs: object())
    for name, value in modules.items():
        monkeypatch.setitem(sys.modules, name, value)
    monkeypatch.setattr(controller_runner, "os", SimpleNamespace(name="posix"))
    monkeypatch.setattr(controller_runner, "_install_client",
                        lambda client: events.append("installed" if client else "uninstalled"))
    client = SimpleNamespace(_intents={"synthetic-handle": object()})
    if run_error:
        with pytest.raises(RuntimeError, match="synthetic run failure"):
            controller_runner._run(client, 1)
    else:
        assert controller_runner._run(client, 1) == 0
    assert events == [
        "installed", "constructed", "run", "queue-cleanup", "loader-cleanup", "uninstalled",
    ]
