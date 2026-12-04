# This file is Copyright 2026 Bassel Abdelkader, Mahmoud Ikhlaf and Kaloyan Andreev (University of Amsterdam)
# and licensed under the Volatility Software License 1.0,
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""Claude Code (Anthropic's agentic coding CLI) in memory: one set of plugins for every supported OS.

    vol -p plugins -f IMAGE claudecode.Sessions        (and Prompts, Commands, Files, Transcript, Screen)

Each plugin finds out which operating system the image holds and runs the matching implementation
(``linux.claudecode.*`` or ``windows.claudecode.*``). Both give the same columns, so one command and one
way of reading the output work for Linux and Windows images. macOS images are recognised and reported as
not supported.
"""

from __future__ import annotations

import logging
from typing import Dict, List, Optional, Type

from volatility3.framework import exceptions, interfaces
from volatility3.framework.configuration import requirements
from volatility3.plugins.linux import claudecode as linux_cc
from volatility3.plugins.windows import claudecode as windows_cc

vollog = logging.getLogger(__name__)

#: A symbol only that OS's kernel has: how the plugins tell the OS of an image.
_OS_MARKERS = (("windows", "PsActiveProcessHead"), ("linux", "init_task"), ("mac", "_kernproc"))

#: Requirement types that hold user options or the kernel. Version/plugin requirements of the OS
#: implementations are checked when that implementation is created, not here.
_CONFIG_REQUIREMENTS = (
    requirements.ModuleRequirement,
    requirements.BooleanRequirement,
    requirements.IntRequirement,
    requirements.StringRequirement,
    requirements.ListRequirement,
)


def image_os(context: interfaces.context.ContextInterface, kernel_name: str) -> Optional[str]:
    """``linux``, ``windows`` or ``mac`` for the kernel module Volatility found, or None."""
    table = context.symbol_space[context.modules[kernel_name].symbol_table_name]
    for os_name, symbol in _OS_MARKERS:
        try:
            table.get_symbol(symbol)
            return os_name
        except (exceptions.SymbolError, AttributeError, KeyError):
            continue
    return None


class _CrossOS(interfaces.plugins.PluginInterface):
    """Runs the Linux or Windows implementation of a claudecode plugin, whichever fits the image."""

    _required_framework_version = (2, 13, 0)
    _version = (1, 0, 0)
    hidden = True  # the base class is not a plugin; each subclass below sets hidden = False
    #: OS name -> implementing plugin class; set by each subclass.
    _impl: Dict[str, Type[interfaces.plugins.PluginInterface]] = {}

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        out: Dict[str, interfaces.configuration.RequirementInterface] = {}
        for impl in cls._impl.values():
            for r in impl.get_requirements():
                if isinstance(r, _CONFIG_REQUIREMENTS) and r.name not in out:
                    if isinstance(r, requirements.ModuleRequirement):
                        r = requirements.ModuleRequirement(
                            name=r.name,
                            description="Kernel of the image (Linux or Windows)",
                            architectures=["Intel32", "Intel64"],
                        )
                    out[r.name] = r
        return list(out.values())

    def run(self):
        os_name = image_os(self.context, self.config["kernel"])
        impl = self._impl.get(os_name or "")
        if impl is None:
            raise exceptions.PluginRequirementException(
                f"claudecode: {os_name or 'this'} memory images are not supported (Linux and Windows are)"
            )
        vollog.info(f"claudecode: {os_name} image, running {impl.__module__.split('.')[-2]}.claudecode.{impl.__name__}")
        # Same configuration path: the implementation reads the options the user gave this plugin.
        return impl(self.context, self.config_path, self._progress_callback).run()


class Sessions(_CrossOS):
    """One row per running Claude Code process: version, folder, session IDs, account and secret inventory."""

    hidden = False
    _impl = {"linux": linux_cc.Sessions, "windows": windows_cc.Sessions}


class Prompts(_CrossOS):
    """What the person typed (with time, session and project) and what Claude answered, wrote and ran."""

    hidden = False
    _impl = {"linux": linux_cc.Prompts, "windows": windows_cc.Prompts}


class Commands(_CrossOS):
    """Shell commands run by Claude Code's Bash (or PowerShell) tool, live and recovered from memory."""

    hidden = False
    _impl = {"linux": linux_cc.Commands, "windows": windows_cc.Commands}


class Files(_CrossOS):
    """Claude Code files the OS still knows about, including what ``claude purge`` leaves behind."""

    hidden = False
    _impl = {"linux": linux_cc.Files, "windows": windows_cc.Files}


class Transcript(_CrossOS):
    """Transcript records in conversation order, with conflicting copies (possible forgeries) shown."""

    hidden = False
    _impl = {"linux": linux_cc.Transcript, "windows": windows_cc.Transcript}


class Screen(_CrossOS):
    """The conversation as drawn on Claude Code's terminal, from its render buffers."""

    hidden = False
    _impl = {"linux": linux_cc.Screen, "windows": windows_cc.Screen}
