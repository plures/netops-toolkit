"""Discard Ansible result callbacks; only the private broker returns safe facts."""

from ansible.plugins.callback import CallbackBase


class CallbackModule(CallbackBase):
    """Keep the base class's no-op callbacks, without rendering task payloads."""

    CALLBACK_VERSION = 2.0
    CALLBACK_TYPE = "stdout"
    CALLBACK_NAME = "netops_quiet"
