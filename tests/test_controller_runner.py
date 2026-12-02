"""Service-free runner API seams; not real Ansible/platform qualification."""

import sys
from pathlib import Path
from types import ModuleType, SimpleNamespace

import pytest

from netops.ansible import controller_runner


@pytest.mark.parametrize("api", ["2.16", "2.21"])
@pytest.mark.parametrize("run_error", [False, True])
@pytest.mark.parametrize("trust_error", [False, True])
def test_runner_uses_named_quiet_callback_and_preserves_cleanup(
    monkeypatch, api, run_error, trust_error,
):
    events = []
    callback_paths = []
    modules = {}
    trusted = type("TrustedTemplate", (str,), {})
    trusted_inputs = []
    inventory_values = []
    untrusted = "{{ untrusted_device_value }}"
    handle = "{{ untrusted_handle_value }}"

    def trust_as_template(value):
        trusted_inputs.append(value)
        assert type(value) is str
        assert value == "{{ netops_handle }}"
        if trust_error:
            raise RuntimeError("synthetic trust failure")
        return trusted(value)

    def load_play(source, **kwargs):
        template = source["tasks"][0]["netops_workflow"]["handle"]
        if api == "2.21":
            assert isinstance(template, trusted)
            assert trusted_inputs == ["{{ netops_handle }}"]
        else:
            assert type(template) is str
            assert trusted_inputs == []
        assert type(handle) is str
        assert type(untrusted) is str
        assert ("netops_handle", handle) in inventory_values
        assert type(controller_runner._PLAY["tasks"][0]["netops_workflow"]["handle"]) is str
        return object()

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
            return SimpleNamespace(set_variable=lambda *args: inventory_values.append(args))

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

    template_module = module("ansible.template")
    if api == "2.21":
        template_module.trust_as_template = trust_as_template
    module("ansible", context=SimpleNamespace(), template=template_module)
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
    module("ansible.playbook.play", Play=lambda: SimpleNamespace(load=load_play))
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
    client = SimpleNamespace(_intents={handle: untrusted})
    if trust_error and api == "2.21":
        with pytest.raises(RuntimeError, match="synthetic trust failure"):
            controller_runner._run(client, 1)
        assert "run" not in events
        return
    if run_error:
        with pytest.raises(RuntimeError, match="synthetic run failure"):
            controller_runner._run(client, 1)
    else:
        assert controller_runner._run(client, 1) == 0
    assert events == [
        "installed", "constructed", "run", "queue-cleanup", "loader-cleanup", "uninstalled",
    ]
