# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What the two commands answer and change that make and end an instance:
`router bgp` and `no router bgp`, in the forms and with the refusals and
notes that the comment of each table names (no more: a spelling or a
notation is not repeated in every table, and the repeated forms are the
ones a table lists twice). The tables are built and checked as
test_bgp_core_api_instance.py
says, on the helpers of instance_tables.py. Their recorded files are
under vty_rows_lifecycle/, taken from the code before the commands were touched
(pytest option --vty-record) and never written by a comparing run.

Every table starts from the configuration r1 starts with and passes
alone. router_bgp_entry makes and ends nothing. router_bgp_made ends the
instances it made in its last rows and keeps the two of r1/frr.conf. The
three other tables end those two as well and make them again in their
last rows (INSTANCES_AGAIN). All five end at the configuration r1
started with.

What a test checks behind its table, and what the fixture checks when
r1 has started (these two moments, not every row): the configuration
bgpd prints is the one r1 started with, AND bgpd has two instances
(bgpInstanceCount of `show bgp router json`, the count of its list, in
which an instance that the configuration does not print counts). A test
whose table failed, or whose table did not leave that state, takes the
instances back (instances_back()): every command of that is checked, one
that is refused does not stop the others and is an error of the test.
The same two checks run once more as the last thing of every test,
whatever happened before, so a test that leaves another state for the
table behind it says so itself. No step of this module is taken on the
router outside bgpd (no device, no address), so nothing is registered
with lib/owned_steps.py.

A row sees the answer, the result code and what the configuration
prints. It does not see an instance that the configuration does not
print (a hidden default instance, an instance that EVPN made), which
instance a session is in afterwards, or any call. The unit programs
tests/bgpd/test_bgp_instance_life.c and test_bgp_instance_cli_lifecycle.c have
those.

Not in a table: the answer for an AS number that does not parse behind
the token matcher (the matcher uses the same parser, so no command line
gets there), and the two refusals for an instance with an L3VNI (no
table of this module has a VNI).
"""

import contextlib
import os
import sys

import pytest
from lib import vty_recorder
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from instance_tables import (
    strict_json,
    DEF,
    RED,
    observe,
    table_differences,
    tables_with_another_start,
    to_baseline,
)

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.skip(
        reason="tests a classic BGP command that is gone: the recorded vty answers of the classic instance commands"
    ),
]

ROWS = os.path.join(CWD, "vty_rows_lifecycle")

# The configuration tree of bgpd when r1 had started.
STARTED = {}

# Outside any instance: the configuration mode.
CONFIG = []
V1 = ["router bgp 65010 view V1"]
RED_V4 = RED + ["address-family ipv4 unicast"]
RED_V6 = RED + ["address-family ipv6 unicast"]
BLUE = ["router bgp 65001 vrf BLUE"]
BLUE_V4 = BLUE + ["address-family ipv4 unicast"]

ROUTER = "router bgp"
NO_ROUTER = "no router bgp"

# The instances of r1/frr.conf made again, for a table that removed them.
INSTANCES_AGAIN = [
    (CONFIG, "router bgp 65001"),
    (DEF, "bgp router-id 10.0.0.1"),
    (DEF, "neighbor 192.0.2.2 remote-as 65002"),
    (CONFIG, "router bgp 65001 vrf RED"),
    (RED, "bgp router-id 10.0.0.1"),
    (RED, "neighbor 192.0.2.6 remote-as 65002"),
]


def config(commands):
    "The commands in the configuration mode."
    return [(CONFIG, command) for command in commands]


TABLES = {
    # The entry of an instance that is there (the two forms of a number
    # alone and of a number with the VRF twice, the others once), and
    # these refusals of the entry: no number while there are two instances,
    # another number for the name, another kind for the name. The two
    # reserved numbers with their note, both ends of the range of a number
    # and one step outside each, spellings of a number, a line that ends
    # early, and the command given inside an instance. Nothing is made.
    "router_bgp_entry": config(
        [
            ROUTER,
            ROUTER + " 65001",
            ROUTER + " 65001",
            ROUTER + " 65001 vrf RED",
            ROUTER + " 65001 vrf RED",
            ROUTER + " 65001 vrf default",
            ROUTER + " 65001 as-notation dot",
            ROUTER + " 65001 as-notation dot+",
            ROUTER + " 65001 as-notation plain",
            ROUTER + " 65001 vrf RED as-notation dot",
            ROUTER + " 0.65001",
            ROUTER + " 65001abc",
            ROUTER + " 65009",
            ROUTER + " 65009 vrf RED",
            ROUTER + " 65001 view RED",
            ROUTER + " 65535",
            ROUTER + " 4294967295",
            ROUTER + " 1",
            ROUTER + " 0",
            ROUTER + " 4294967296",
            ROUTER + " 0.0",
            ROUTER + " 1.",
            ROUTER + " 1.5abc",
            ROUTER + " 65001 vrf",
            ROUTER + " 65001 as-notation",
            ROUTER + " 65001 as-notation wide",
            ROUTER + " 65001 vr RED",
            ROUTER + " 65001 vi RED",
        ]
    )
    + [
        (DEF, ROUTER + " 65001 vrf RED"),
        (DEF, ROUTER + " 65009"),
        (RED, ROUTER),
        (RED, ROUTER + " 65001"),
    ],
    # Instances that are made: a view, twice, with another number and as
    # another kind, the notation at the making and behind it, numbers in
    # other spellings, the two reserved numbers, a VRF, a view with the
    # name of the default VRF, and one made from inside another instance.
    # The last rows end every instance the table made.
    "router_bgp_made": config(
        [
            ROUTER + " 65010 view V1",
            ROUTER + " 65010 view V1",
            ROUTER + " 65011 view V1",
            ROUTER + " 65010 vrf V1",
            ROUTER + " 65010 view V1 as-notation dot",
            ROUTER + " 65020 view V2 as-notation dot",
            ROUTER + " 65020 view V2 as-notation plain",
            ROUTER + " 65020 view V2",
            ROUTER + " 1.5 view V3",
            ROUTER + " 65541 view V3",
            ROUTER + " 65536 view V4 as-notation dot+",
            ROUTER + " 65535 view V5",
            ROUTER + " 4294967295 view V6",
            ROUTER + " 65030abc view V7",
            ROUTER + " 65001 vrf BLUE",
            ROUTER + " 65001 vrf BLUE",
            ROUTER + " 65009 vrf BLUE",
            ROUTER + " 65001 view BLUE",
            ROUTER + " 65040 vrf default",
            ROUTER + " 65001 view default",
            ROUTER + " 65001 view default",
        ]
    )
    + [
        (V1, ROUTER + " 65050 view V8"),
        (V1, ROUTER + " 65051 view V8"),
    ]
    + config(
        [
            NO_ROUTER + " 65010 view V1",
            NO_ROUTER + " 65020 view V2",
            NO_ROUTER + " 65541 view V3",
            NO_ROUTER + " 65536 view V4",
            NO_ROUTER + " 65535 view V5",
            NO_ROUTER + " 4294967295 view V6",
            NO_ROUTER + " 65030 view V7",
            NO_ROUTER + " 65001 vrf BLUE",
            NO_ROUTER + " 65050 view V8",
            NO_ROUTER + " 65001 view default",
        ]
    ),
    # The removal: the refusals that name no instance, the keyword of
    # the kind (the removal looks only at the number and the name, and
    # reads an abbreviated keyword as no name at all), the notation, which
    # it takes and does not look at, and the removal from inside an
    # instance. Then the process without any instance and with one: the
    # forms without a number. The last rows make the instances again.
    "no_router_bgp": config(
        [
            NO_ROUTER,
            NO_ROUTER + " 65009",
            NO_ROUTER + " 65001 vrf NONE",
            NO_ROUTER + " 65009 vrf RED",
            NO_ROUTER + " 65535",
            NO_ROUTER + " 0",
            NO_ROUTER + " 4294967296",
            NO_ROUTER + " 65001 vrf",
            ROUTER + " 65010 view V1",
            NO_ROUTER + " 65010 view V1 as-notation dot",
            NO_ROUTER + " 65010 view V1",
            ROUTER + " 65010 view V1",
            NO_ROUTER + " 65011 view V1",
            NO_ROUTER + " 65010 vi V1",
            NO_ROUTER + " 65010 vrf V1",
            ROUTER + " 65001 view default",
            NO_ROUTER + " 65001 view default",
            ROUTER + " 65001 vrf BLUE",
            NO_ROUTER + " 65001 view BLUE",
            ROUTER + " 65010 view V1",
        ]
    )
    + [
        (V1, NO_ROUTER + " 65010 view V1"),
        (DEF, NO_ROUTER + " 65009"),
        (DEF, NO_ROUTER + " 65001 vrf RED"),
    ]
    + config(
        [
            NO_ROUTER + " 65001 vrf default",
            ROUTER,
            NO_ROUTER,
            NO_ROUTER + " 65001",
            ROUTER + " 65001",
            ROUTER,
            ROUTER + " 65009",
            NO_ROUTER,
            NO_ROUTER,
            ROUTER + " 65001",
            ROUTER + " 65001 vrf RED",
            NO_ROUTER + " 65001 vr RED",
            NO_ROUTER + " 65001 vrf RED as-notation plain",
        ]
    )
    + INSTANCES_AGAIN,
    # The default instance while an instance of a VRF depends on it: the
    # VRF imports from the VPN table (IPv4, IPv6), exports to it, or is
    # imported by another VRF. A VRF that imports from another VRF does
    # not hold the default instance: it ends while the instance of the VRF
    # stays, and the forms without a number then find no default instance.
    # The last rows end what is left and make the instances again.
    "no_router_bgp_dependent": [
        (RED_V4, "import vpn"),
        (CONFIG, NO_ROUTER + " 65001"),
        (CONFIG, NO_ROUTER + " 65001 vrf default"),
        (CONFIG, NO_ROUTER),
        (RED_V4, "no import vpn"),
        (RED_V6, "import vpn"),
        (CONFIG, NO_ROUTER + " 65001"),
        (RED_V6, "no import vpn"),
        (RED_V4, "export vpn"),
        (CONFIG, NO_ROUTER + " 65001"),
        (RED_V4, "no export vpn"),
        (CONFIG, ROUTER + " 65001 vrf BLUE"),
        (BLUE_V4, "import vrf RED"),
        (CONFIG, NO_ROUTER + " 65001"),
        (BLUE_V4, "no import vrf RED"),
        (RED_V4, "import vrf BLUE"),
        (CONFIG, NO_ROUTER + " 65001 vrf BLUE"),
        (CONFIG, NO_ROUTER + " 65001"),
        (CONFIG, ROUTER),
        (CONFIG, NO_ROUTER),
        (CONFIG, NO_ROUTER + " 65001 vrf RED"),
    ]
    + INSTANCES_AGAIN,
    # A default instance that the configuration does not print: a VRF
    # that imports from another VRF while there is no default instance
    # makes one without a number. The forms without a number count it.
    # A number takes it over, and it is an instance like any other then.
    # With its VRF gone it is the one instance, and `router bgp` enters
    # it. The last rows end what is left and make the instances again.
    "router_bgp_hidden": [
        (CONFIG, NO_ROUTER + " 65001"),
        (RED_V4, "import vrf BLUE"),
        (CONFIG, ROUTER),
        (CONFIG, NO_ROUTER),
        (CONFIG, NO_ROUTER + " 65001"),
        (CONFIG, ROUTER + " 65002 vrf RED"),
        (CONFIG, ROUTER + " 65002"),
        (CONFIG, ROUTER + " 65001"),
        (CONFIG, ROUTER),
        (RED_V4, "no import vrf BLUE"),
        (CONFIG, NO_ROUTER + " 65002"),
        (RED_V4, "import vrf BLUE"),
        (CONFIG, NO_ROUTER + " 65001 vrf RED"),
        (CONFIG, ROUTER),
        (CONFIG, ROUTER + " 65001"),
        (CONFIG, NO_ROUTER),
    ]
    + INSTANCES_AGAIN,
}


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"

    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    # from here on the topology is ended whatever fails, the start included
    try:
        tgen.start_topology()
        for router in tgen.routers().values():
            router.load_frr_config()
        tgen.start_router()
        r1 = tgen.gears["r1"]
        STARTED["tree"] = observe(r1)
        count = instance_count(r1)
        assert count == 2, "bgpd started with %d instances where 2 were due" % count
        yield tgen
    finally:
        tgen.stop_topology()


def test_tables_start_alike(tgen):
    """Every recorded table of this module starts from the same
    configuration: the one r1 starts with."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    if vty_recorder.recording():
        pytest.skip("the tables are being recorded")
    other = tables_with_another_start(ROWS, set(TABLES), STARTED["tree"])
    assert not other, "tables with another start: %s" % other


def instance_count(r1):
    """The number of instances bgpd on r1 has, printed by the
    configuration or not: the count of its list."""
    enable, reply = vty_recorder.Recorder(r1).run(["enable", "show bgp router json"])
    assert (enable.code, reply.code) == (
        vty_recorder.CMD_SUCCESS,
        vty_recorder.CMD_SUCCESS,
    ), (enable, reply)
    count = strict_json(vty_recorder.text(reply.output))["bgpInstanceCount"]
    assert type(count) is int, count
    return count


def baseline_errors(r1):
    """What bgpd on r1 has that is not the state r1 started with: the
    configuration it prints, and two instances in its list. Both are
    looked at, each gives a line, and a look that fails by itself (a reply
    that cannot be read) gives a line too and does not stop the other."""
    errors = []
    try:
        change = vty_recorder.tree_delta(STARTED["tree"], observe(r1))
        if change:
            errors.append("not the configuration r1 started with: %s" % change)
    except Exception as error:  # pylint: disable=broad-except
        errors.append("the configuration could not be read: %r" % error)
    try:
        count = instance_count(r1)
        if count != 2:
            errors.append("bgpd has %d instances where 2 were due" % count)
    except Exception as error:  # pylint: disable=broad-except
        errors.append("the number of instances could not be read: %r" % error)
    return errors


def baseline_due(r1):
    "bgpd on r1 is in the state r1 started with (baseline_errors())."
    errors = baseline_errors(r1)
    assert not errors, "\n".join(errors)


def instances_back(r1):
    """The two instances of r1/frr.conf, whatever a table left: every
    instance that the configuration prints is ended, the ones with a name
    first. `router bgp 65001` then makes a default instance or takes over
    one that the configuration does not print, and the baseline makes both
    instances anew.

    Every reply that the recorder returns is kept and checked. A command
    that is refused does not stop the ones behind it, and the baseline is
    still tried and still compared: a step that fails by itself (the first
    look at the configuration, the session of the lines, the baseline) is
    a line of the error and the steps behind it still run. When the
    session of the lines itself fails, the replies it had are lost with it. Raises with every refusal and every
    difference when there is one. An instance that the configuration does
    not print and that no command here names is not ended by name (ending
    the default instance ends the VRF instances that EVPN made with it):
    one that is left shows in the count of instances, which is compared
    too, and fails the test."""
    errors = []
    printed = []
    try:
        printed = [
            line.split()
            for path, line in observe(r1)
            if not path and line.startswith("router bgp ")
        ]
    except Exception as error:  # pylint: disable=broad-except
        errors.append("the configuration could not be read: %r" % error)
    named = [words for words in printed if words[3:4] in (["view"], ["vrf"])]
    plain = [words for words in printed if words not in named]
    lines = ["enable", "configure terminal"]
    lines += ["no " + " ".join(words[:5]) for words in named]
    lines += ["no " + " ".join(words[:3]) for words in plain]
    # the baseline ends both instances first, so both have to be there
    lines += ["router bgp 65001", "exit", "router bgp 65001 vrf RED"]
    try:
        replies = vty_recorder.Recorder(r1).run(lines)
        errors += [
            "%r: %s" % (line, vty_recorder.code_name(reply.code))
            for line, reply in zip(lines, replies)
            if reply.code != vty_recorder.CMD_SUCCESS
        ]
        if len(replies) != len(lines):
            errors.append("%d replies to %d lines" % (len(replies), len(lines)))
    except Exception as error:  # pylint: disable=broad-except
        # the replies of the lines before the failure are the recorder's and lost
        errors.append("the lines that end the instances: %r" % error)
    try:
        to_baseline(r1, STARTED["tree"])
    except Exception as error:  # pylint: disable=broad-except
        errors.append("the baseline: %r" % error)
    errors += baseline_errors(r1)
    assert not errors, "the instances were not put back:\n" + "\n".join(errors)


@pytest.mark.parametrize("name", sorted(TABLES))
def test_table(tgen, name):
    """The steps of the table answer and change what its recorded table
    says, and the table leaves the state r1 started with: the
    configuration and two instances. When it does not, the instances are
    put back before the next table, and the state is compared once more
    as the last thing, whatever failed before."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    with contextlib.ExitStack() as last:
        # registered first, so it runs last, also behind a failed recovery
        last.callback(baseline_due, r1)
        with contextlib.ExitStack() as recovery:
            # only when the table or the comparison behind it failed
            recovery.callback(instances_back, r1)
            bad = table_differences(
                r1,
                STARTED["tree"],
                TABLES[name],
                ROWS,
                name,
                tgen.logdir,
            )
            assert not bad, "\n".join(bad)
            # the table itself left the state r1 started with
            baseline_due(r1)
            recovery.pop_all()
