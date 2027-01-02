#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The YANG section holds what is configured, not the values of a profile.

r1 runs zebra and staticd with a text configuration and a model bgpd.
BGP view v1 sets neighbor-defaults timers holdtime and leaves
log-neighbor-state-changes unset, a leaf with no YANG default but a value
per profile (frr-bgp.yang: traditional false, datacenter true). In both
profiles `info detail` shows the unset leaf with the profile's value,
while the section of show running-config and the file write memory saves
carry the set leaf and the profile, never the unset leaf.
"""

import json
import os

import pytest
from lib.md_cli import body, md_ok
from lib.topogen import Topogen
from lib.topolog import logger

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

CWD = os.path.dirname(os.path.realpath(__file__))
DIVIDER = "yang-config json"
CONF = "/etc/frr/frr.conf"
VIEW = '/configure bgp view "v1"'
LOG = "log-neighbor-state-changes"
SHOWN = {"traditional": "false", "datacenter": "true"}


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    r1.load_frr_config(
        os.path.join(CWD, "r1/frr.conf"),
        daemons=["zebra", "staticd", ("bgpd", "--model")],
    )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


@pytest.fixture(autouse=True)
def skip_on_failure(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)


def configure(node, lines):
    "Commit lines in an exclusive session of their own."
    md_ok(node, ["edit-config exclusive"] + lines + ["commit", "quit-config"])


def section_of(text):
    "The parsed YANG section of a configuration text."
    _, sep, section = text.partition("\n" + DIVIDER + "\n")
    assert sep, "no YANG section in:\n" + text
    return json.loads(section)


def expected(profile):
    "The section: the view with its set leaf, the profile where it is set."
    data = {
        "frr-bgp:bgp": {
            "view": [
                {
                    "name": "v1",
                    "autonomous-system": 65100,
                    "neighbor-defaults": {"timers": {"holdtime": 30}},
                }
            ]
        }
    }
    if profile:
        # the section writes an identity of the leaf's own module bare
        data["frr-defaults:defaults"] = {"profile": profile}
    return data


@pytest.mark.parametrize("profile", [None, "datacenter", "traditional"])
def test_section_and_save_without_unset_leaves(tgen, profile):
    """The unset leaf shows in info detail with the profile's value, and is
    in neither the section of show running-config nor the saved file."""
    r1 = tgen.gears["r1"]
    lines = [
        VIEW + " autonomous-system 65100",
        VIEW + " neighbor-defaults timers holdtime 30",
    ]
    if profile:
        lines.append("/configure defaults profile " + profile)
    configure(r1, lines)

    shown = body(md_ok(r1, ["info detail %s %s" % (VIEW, LOG)]))
    assert shown == "    %s %s" % (LOG, SHOWN[profile or "traditional"]), shown

    section = section_of(r1.vtysh_cmd("show running-config"))
    assert section == expected(profile), section

    out = r1.vtysh_cmd("write memory")
    assert "[OK]" in out, out
    saved = r1.cmd_raises("cat " + CONF)
    logger.info("frr.conf after write memory:\n%s", saved)
    assert section_of(saved) == expected(profile), saved
    assert LOG not in saved, saved


if __name__ == "__main__":
    import sys

    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
