#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The setting malformed-route-handling where no BGP instance owns EVPN.

r1 has one BGP instance, of VRF red, which imports VRF blue. The import
makes bgpd create a default instance of its own, hidden: it has no AS
number and the configuration does not show it. r2 has one BGP instance,
of VRF red, and no default instance at all. The setting is one value of
the bgpd process, set by the global command `bgp evpn
malformed-route-handling` outside `router bgp`. It must not hang on an
instance, hidden or not:

- the running configuration names it exactly once, in its global part
- it survives a restart from the saved configuration
- `show bgp router` shows it in text and JSON without an instance that
  owns EVPN

What each value does with a malformed route is tested in
bgp_evpn_irb_edge, test_irb_receive_malformed*.py.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.mgmt_edit import config
from lib.topogen import Topogen, get_topogen

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.skip(
        reason="tests a classic BGP command that is gone: bgp evpn malformed-route-handling and its running-config line"
    ),
]

VALUES = ["withdraw-single-nlri", "withdraw-update", "disable-safi", "reset-session"]

# the routers, each with the AS number and the number of BGP instances
# bgpd holds: r1 has the hidden default instance next to the one of VRF red
ROUTERS = {"r1": (65001, 2), "r2": (65002, 1)}

SETTING = "bgp evpn malformed-route-handling"


def setup_module(mod):
    tgen = Topogen({None: tuple(ROUTERS)}, mod.__name__)
    tgen.start_topology()
    for name in ROUTERS:
        tgen.gears[name].load_frr_config(os.path.join(CWD, name, "frr.conf"))
    tgen.start_router()


def teardown_module(_mod):
    get_topogen().stop_topology()


def _router(name):
    """The router name. Each test sets the value it needs first, so a
    test runs also behind one that failed."""
    return get_topogen().gears[name]


def set_handling(r1, value):
    "The setting, None for unset."
    line = "%s %s" % (SETTING, value) if value else "no " + SETTING
    config(r1, "configure terminal\n" + line)


def handling_json(r1):
    "The setting in effect, from the JSON output."
    out = r1.vtysh_cmd("show bgp router json", isjson=True)
    return out.get("evpnMalformedRouteHandling")


def handling_text(r1):
    "The setting in effect, from the text output."
    out = r1.vtysh_cmd("show bgp router")
    lines = [
        l for l in out.splitlines() if l.startswith("EVPN malformed route handling:")
    ]
    return lines[0].split(":")[1].strip() if lines else None


def config_lines(text, word):
    "The lines of a configuration text that contain word."
    return [line for line in text.splitlines() if word in line]


def check_handling(r1, value):
    got = (handling_json(r1), handling_text(r1))
    if got != (value, value):
        return "%s shows %s (JSON) and %s (text), expected %s" % (
            (r1.name,) + got + (value,)
        )
    return None


def expect(fn, *args):
    _, result = topotest.run_and_expect(lambda: fn(*args), None, count=30, wait=1)
    assert result is None, result


def check_instances(r1):
    "The configuration of r1 shows the instance of VRF red and no other."
    out = r1.vtysh_cmd("show running-config")
    got = config_lines(out, "router bgp")
    if got != ["router bgp %d vrf red" % ROUTERS[r1.name][0]]:
        return "%s: instances in the configuration: %s" % (r1.name, got)
    return None


@pytest.mark.parametrize("name", ROUTERS)
def test_only_a_vrf_instance_is_shown(name):
    """The start of every case: bgpd is up with the instance of VRF red
    as the only one its configuration shows. On r1 bgpd holds a second
    instance, the hidden default, on r2 none."""
    r1 = _router(name)
    expect(check_instances, r1)
    out = r1.vtysh_cmd("show bgp router json", isjson=True)
    assert out["bgpInstanceCount"] == ROUTERS[name][1], out


@pytest.mark.parametrize("name", ROUTERS)
@pytest.mark.parametrize("value", [None] + VALUES)
def test_shown_without_evpn_instance(value, name):
    """Text and JSON show the value in effect, every value and unset, on
    a bgpd whose only visible instance is one of a VRF, with and without
    a default instance behind it."""
    r1 = _router(name)
    set_handling(r1, value)
    assert check_handling(r1, value or VALUES[0]) is None
    set_handling(r1, None)


@pytest.mark.parametrize("name", ROUTERS)
@pytest.mark.parametrize("value", [None] + VALUES)
def test_written_once(value, name):
    """The running configuration names the setting exactly once when it
    is not the default, and not at all when it is."""
    r1 = _router(name)
    set_handling(r1, value)
    got = config_lines(r1.vtysh_cmd("show running-config"), "malformed-route-handling")
    want = [] if value in (None, VALUES[0]) else ["%s %s" % (SETTING, value)]
    assert got == want
    set_handling(r1, None)


@pytest.mark.parametrize("name", ROUTERS)
def test_survives_restart(name):
    """The setting is in the saved configuration and in effect again
    after bgpd started from it.

    Control: the instance of VRF red, saved the same way, is back too."""
    r1 = _router(name)
    set_handling(r1, "reset-session")
    r1.vtysh_cmd("write memory")
    r1.stop()
    r1.start()

    expect(check_instances, r1)
    saved = r1.run("cat /etc/frr/frr.conf")
    assert config_lines(saved, "malformed-route-handling") == [
        SETTING + " reset-session"
    ]
    got = config_lines(r1.vtysh_cmd("show running-config"), "malformed-route-handling")
    assert got == [SETTING + " reset-session"]
    assert check_handling(r1, "reset-session") is None
