#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The setting malformed-route-handling where no BGP instance owns EVPN.

r1 has one BGP instance, of VRF red, which imports VRF blue. The import
makes bgpd create a default instance of its own, hidden: it has no AS
number and the configuration does not show it. The setting is one value
of the bgpd process. It must not hang on an instance, hidden or not:

- the running configuration names it exactly once
- it survives a restart from the saved configuration
- the text and the JSON output show it without an instance that owns
  EVPN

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

pytestmark = [pytest.mark.bgpd]

VALUES = ["withdraw-single-nlri", "withdraw-update", "disable-safi", "reset-session"]

EVPN = "configure terminal\nrouter bgp 65001 vrf red\naddress-family l2vpn evpn\n"


def setup_module(mod):
    tgen = Topogen({None: "r1"}, mod.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    r1.load_frr_config(os.path.join(CWD, "r1/frr.conf"))
    tgen.start_router()


def teardown_module(_mod):
    get_topogen().stop_topology()


def _r1():
    """r1. Each test sets the value it needs first, so a test runs also
    behind one that failed."""
    return get_topogen().gears["r1"]


def set_handling(r1, value):
    "The setting, None for unset."
    line = "malformed-route-handling %s" % value if value else None
    config(r1, EVPN + (line or "no malformed-route-handling"))


def handling_json(r1):
    "The setting in effect, from the JSON output."
    out = r1.vtysh_cmd("show bgp l2vpn evpn vni json", isjson=True)
    return out.get("malformedRouteHandling")


def handling_text(r1):
    "The setting in effect, from the text output."
    out = r1.vtysh_cmd("show bgp l2vpn evpn vni")
    lines = [l for l in out.splitlines() if l.startswith("Malformed route handling:")]
    return lines[0].split(":")[1].strip() if lines else None


def config_lines(text, word):
    "The lines of a configuration text that contain word."
    return [line for line in text.splitlines() if word in line]


def check_handling(r1, value):
    got = (handling_json(r1), handling_text(r1))
    if got != (value, value):
        return "r1 shows %s (JSON) and %s (text), expected %s" % (got + (value,))
    return None


def expect(fn, *args):
    _, result = topotest.run_and_expect(lambda: fn(*args), None, count=30, wait=1)
    assert result is None, result


def test_default_instance_is_hidden():
    """The start of every case: bgpd is up with the instance of VRF red
    as the only one its configuration shows, next to a second instance
    the configuration does not show."""
    r1 = _r1()

    def check():
        out = r1.vtysh_cmd("show running-config")
        got = config_lines(out, "router bgp")
        if got != ["router bgp 65001 vrf red"]:
            return "r1: instances in the configuration: %s" % got
        return None

    expect(check)
    # the instance of VRF red and the default instance bgpd created
    out = r1.vtysh_cmd("show bgp router json", isjson=True)
    assert out["bgpInstanceCount"] == 2, out


@pytest.mark.parametrize("value", [None] + VALUES)
def test_shown_without_evpn_instance(value):
    """Text and JSON show the value in effect, every value and unset, on
    a bgpd whose only visible instance is one of a VRF."""
    r1 = _r1()
    set_handling(r1, value)
    assert check_handling(r1, value or VALUES[0]) is None
    set_handling(r1, None)


@pytest.mark.parametrize("value", [None] + VALUES)
def test_written_once(value):
    """The running configuration names the setting exactly once when it
    is not the default, and not at all when it is."""
    r1 = _r1()
    set_handling(r1, value)
    got = config_lines(r1.vtysh_cmd("show running-config"), "malformed-route-handling")
    want = 0 if value in (None, VALUES[0]) else 1
    assert len(got) == want and all(value in line for line in got), got
    set_handling(r1, None)


def test_survives_restart():
    """The setting is in the saved configuration and in effect again
    after bgpd started from it.

    Control: the instance of VRF red, saved the same way, is back too."""
    r1 = _r1()
    set_handling(r1, "reset-session")
    r1.vtysh_cmd("write memory")
    r1.stop()
    r1.start()

    def check():
        out = r1.vtysh_cmd("show running-config")
        if config_lines(out, "router bgp") != ["router bgp 65001 vrf red"]:
            return "r1: bgpd has not read its configuration yet"
        return None

    expect(check)
    saved = r1.run("cat /etc/frr/frr.conf")
    assert len(config_lines(saved, "malformed-route-handling reset-session")) == 1
    got = config_lines(r1.vtysh_cmd("show running-config"), "malformed-route-handling")
    assert len(got) == 1 and "reset-session" in got[0], got
    assert check_handling(r1, "reset-session") is None
