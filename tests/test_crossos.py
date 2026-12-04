"""The cross-OS front end (plugins/claudecode.py): one visible plugin per job, options of both OSes.

Imported through volatility3's plugin path; no memory image needed.
"""

import os

import pytest

constants = pytest.importorskip("volatility3.framework.constants")

PLUGINS = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "plugins"))
if PLUGINS not in constants.PLUGINS_PATH:
    constants.PLUGINS_PATH.insert(0, PLUGINS)

from volatility3 import framework  # noqa: E402
from volatility3.framework.configuration import requirements  # noqa: E402
from volatility3.plugins import claudecode as cc  # noqa: E402

NAMES = ("Sessions", "Prompts", "Commands", "Files", "Transcript", "Screen")


def test_only_crossos_names_are_listed():
    listed = [n for n in framework.list_plugins() if "claudecode." in n]
    assert sorted(listed) == sorted(f"claudecode.{n}" for n in NAMES)


@pytest.mark.parametrize("name", NAMES)
def test_requirements_merge_both_oses(name):
    plugin = getattr(cc, name)
    reqs = plugin.get_requirements()
    names = [r.name for r in reqs]
    assert len(names) == len(set(names)), "duplicate option"
    assert "kernel" in names
    assert not any(isinstance(r, requirements.VersionRequirement) for r in reqs)
    for impl in plugin._impl.values():
        impl_opts = {r.name for r in impl.get_requirements() if isinstance(r, cc._CONFIG_REQUIREMENTS)}
        assert impl_opts <= set(names), impl_opts - set(names)


def test_same_options_on_both_oses():
    # a user option that exists on one OS only would be silently ignored on the other
    for name in NAMES:
        plugin = getattr(cc, name)
        opts = [
            {r.name for r in impl.get_requirements() if isinstance(r, cc._CONFIG_REQUIREMENTS)}
            for impl in plugin._impl.values()
        ]
        assert opts[0] == opts[1], (name, opts[0] ^ opts[1])
