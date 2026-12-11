#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The value an unset leaf with profile blocks has, where defaults are shown.

r1 runs zebra and staticd with a text configuration and a model bgpd. The
tests make BGP view v1 and read two of its leaves that have no YANG
default but a value per profile (frr-bgp.yang): log-neighbor-state-changes
(traditional false, datacenter true) and neighbor-defaults timers holdtime
(traditional 180, datacenter 9).

Where defaults are shown (MD-CLI `info detail` in every format and of one
leaf, `show mgmt get-data` with all and all-tag, `show configuration
running with-defaults` of mgmtd and of bgpd) an unset leaf shows with the
value of the profile of the datastore shown, marked as a default. Where
they are not (plain `info`, get-data explicit and trim, the stored
datastores, compare) nothing of it shows. A set leaf, also one set to the
profile's value, shows as set in both profiles. A profile changed in the
shared candidate shows in the candidate at once, running keeps the
running profile's values until the commit.
"""

import json
import os

import pytest
from lib.md_cli import body, md, md_ok
from lib.mgmt_edit import datastore
from lib.topogen import Topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

CWD = os.path.dirname(os.path.realpath(__file__))

MODULE = "frr-bgp:bgp"
VIEW = '/configure bgp view "v1"'
VIEW_XPATH = "/frr-bgp:bgp/view[name='v1']"
LOG = "log-neighbor-state-changes"
VALUES = {
    "traditional": {"log": False, "hold": 180},
    "datacenter": {"log": True, "hold": 9},
}
TAG = "ietf-netconf-with-defaults:default"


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
    configure(r1, [VIEW + " autonomous-system 65100"])
    yield tgen
    tgen.stop_topology()


@pytest.fixture(autouse=True)
def skip_on_failure(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)


#
# helpers
#


def configure(node, lines):
    "Commit lines in an exclusive session of their own."
    md_ok(node, ["edit-config exclusive"] + lines + ["commit", "quit-config"])


def set_profile(node, profile):
    "Commit the profile (None: delete the leaf)."
    if profile is None:
        configure(node, ["delete /configure defaults profile"])
    else:
        configure(node, ["/configure defaults profile " + profile])


def view_of(data):
    "View v1 in a JSON tree of frr-bgp, {} when it is not there."
    for view in data.get(MODULE, {}).get("view", []):
        if view.get("name") == "v1":
            return view
    return {}


def stored_view(node, ds):
    "View v1 as a datastore of mgmtd stores it (the node itself is printed)."
    for view in datastore(node, ds, VIEW_XPATH).get("frr-bgp:view", []):
        if view.get("name") == "v1":
            return view
    return {}


def log_hold(view):
    "The two leaves of a view as JSON, None where one is not there."
    hold = view.get("neighbor-defaults", {}).get("timers", {}).get("holdtime")
    return view.get(LOG), hold


def info_json(node, words="detail"):
    "MD-CLI info json of view v1 with the words (source, detail)."
    out = md_ok(node, ["info json %s %s" % (words, VIEW)])
    return view_of(json.loads(body(out)))


def info_leaf(node, words, leaf):
    "MD-CLI info of one leaf of view v1: its line, '' when it shows none."
    return body(md_ok(node, ["info %s %s %s" % (words, VIEW, leaf)]))


def get_data(node, ds, wd=None):
    "show mgmt get-data of view v1 from a datastore, with a with-defaults mode."
    cmd = "show mgmt get-data %s datastore %s only-config" % (VIEW_XPATH, ds)
    if wd:
        cmd += " with-defaults " + wd
    return view_of(json.loads(node.vtysh_cmd(cmd + " json")))


def show_running(node, daemon, with_defaults=True):
    "show configuration running json [with-defaults] of a daemon: view v1."
    cmd = "show configuration running json %s%s" % (
        "with-defaults " if with_defaults else "",
        daemon,
    )
    return view_of(json.loads(node.vtysh_cmd(cmd)))


def want(profile):
    return VALUES[profile]["log"], VALUES[profile]["hold"]


def check_unset_shown(node, profile):
    "Both leaves unset: shown where defaults show, with profile's values."
    log, hold = want(profile)
    assert log_hold(info_json(node)) == (log, hold)
    tree = body(md_ok(node, ["info detail " + VIEW])).splitlines()
    lines = [line.strip() for line in tree]
    assert "%s %s" % (LOG, str(log).lower()) in lines, tree
    assert "holdtime %d" % hold in lines, tree
    assert info_leaf(node, "detail", LOG) == "    %s %s" % (LOG, str(log).lower())
    leaf = info_leaf(node, "detail", "neighbor-defaults timers holdtime")
    assert leaf == "    holdtime %d" % hold, leaf

    assert log_hold(get_data(node, "running", "all")) == (log, hold)
    tagged = get_data(node, "running", "all-tag")
    assert tagged.get(LOG) == log and tagged.get("@" + LOG) == {TAG: True}, tagged
    for daemon in ("mgmtd", "bgpd"):
        got = log_hold(show_running(node, daemon))
        assert got == (log, hold), "%s shows %s" % (daemon, got)


def check_unset_hidden(node):
    "Both leaves unset: not shown where defaults are not shown."
    assert log_hold(info_json(node, "")) == (None, None)
    assert info_leaf(node, "", LOG) == ""
    for wd in (None, "trim"):
        assert log_hold(get_data(node, "running", wd)) == (None, None)
    for daemon in ("mgmtd", "bgpd"):
        assert log_hold(show_running(node, daemon, False)) == (None, None)
    stored = stored_view(node, "running")
    assert stored.get("name") == "v1" and log_hold(stored) == (None, None), stored


#
# tests
#


def test_unset_traditional(tgen):
    "No profile set: the values of traditional, shown only with the defaults."
    r1 = tgen.gears["r1"]
    check_unset_shown(r1, "traditional")
    check_unset_hidden(r1)


def test_unset_datacenter(tgen):
    "Profile datacenter: the values of datacenter, shown only with the defaults."
    r1 = tgen.gears["r1"]
    set_profile(r1, "datacenter")
    check_unset_shown(r1, "datacenter")
    check_unset_hidden(r1)
    set_profile(r1, "traditional")
    check_unset_shown(r1, "traditional")
    set_profile(r1, None)
    check_unset_shown(r1, "traditional")


def test_set_leaves_stay_set(tgen):
    """A leaf set to the value of traditional and one set to another value
    show as set in both profiles, also without the defaults."""
    r1 = tgen.gears["r1"]
    configure(
        r1,
        [
            VIEW + " %s false" % LOG,
            VIEW + " neighbor-defaults timers holdtime 30",
        ],
    )
    for profile in ("traditional", "datacenter"):
        set_profile(r1, profile)
        assert log_hold(info_json(r1)) == (False, 30), profile
        assert log_hold(info_json(r1, "")) == (False, 30), profile
        assert info_leaf(r1, "", LOG) == "    %s false" % LOG
        tagged = get_data(r1, "running", "all-tag")
        assert log_hold(tagged) == (False, 30), tagged
        assert "@" + LOG not in tagged, tagged
        for daemon in ("mgmtd", "bgpd"):
            assert log_hold(show_running(r1, daemon)) == (False, 30), daemon
    configure(
        r1,
        [
            "delete %s %s" % (VIEW, LOG),
            "delete %s neighbor-defaults timers holdtime" % VIEW,
        ],
    )
    check_unset_shown(r1, "datacenter")
    set_profile(r1, None)
    check_unset_shown(r1, "traditional")


def test_candidate_against_running(tgen):
    """A profile changed in the shared candidate: the candidate shows the
    values of its profile, running those of the running profile, the stored
    candidate holds no added leaf and compare shows the profile only. After
    the commit running shows the new values."""
    r1 = tgen.gears["r1"]
    out = md_ok(
        r1,
        ["edit-config global", "/configure defaults profile datacenter", "quit-config"],
    )
    assert "The shared candidate keeps the changes" in out, out

    assert log_hold(info_json(r1, "detail candidate")) == want("datacenter")
    assert log_hold(info_json(r1, "detail running")) == want("traditional")
    assert log_hold(info_json(r1, "detail")) == want("traditional")
    leaf = "neighbor-defaults timers holdtime"
    assert info_leaf(r1, "detail candidate", leaf) == "    holdtime 9"
    assert info_leaf(r1, "detail running", leaf) == "    holdtime 180"
    assert log_hold(get_data(r1, "candidate", "all")) == want("datacenter")
    assert log_hold(get_data(r1, "running", "all")) == want("traditional")
    stored = stored_view(r1, "candidate")
    assert stored.get("name") == "v1" and log_hold(stored) == (None, None), stored
    for daemon in ("mgmtd", "bgpd"):
        assert log_hold(show_running(r1, daemon)) == want("traditional"), daemon

    out = md(r1, ["edit-config global", "compare", "commit", "quit-config"])
    assert "profile" in out, out
    assert LOG not in out and "holdtime" not in out, out

    assert log_hold(info_json(r1, "detail running")) == want("datacenter")
    assert log_hold(info_json(r1, "detail candidate")) == want("datacenter")
    for daemon in ("mgmtd", "bgpd"):
        assert log_hold(show_running(r1, daemon)) == want("datacenter"), daemon
    set_profile(r1, None)
    check_unset_shown(r1, "traditional")


if __name__ == "__main__":
    import sys

    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
