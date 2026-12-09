# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The command sequences of the neighbor commands, each as a table: the exact
bytes and the result code of every answer, taken from bgpd's vty socket, and the
complete change of bgpd's running configuration (lib/vty_recorder.py).

The tables are built like the ones of test_bgp_core_api_neighbor.py, on
neighbor_tables.py: each is a list of steps (context, command), what is
due is the recorded table of the same name under vty_rows_sequences/. They are
recorded on the code from before the extraction: bgpd of a0b416d419, the
first revision with the fixture of this suite (r1/frr.conf,
neighbor_tables.py, lib/core_api_tables.py) and the production code of
5a1c068ba8, with this module copied into its tree (pytest option
--vty-record). Every table starts from the configuration r1 starts with
and passes alone. The comment at a table says what the code of both
revisions was READ to do: what is due is the recorded file.

A table sees no call out of a command. The clear of graceful-shutdown by
the text of the command needs an interface whose name reads as an
address: the probe of the calls shows it
(tests/bgpd/test_bgp_neighbor_cli_graceful.c, "graceful-shutdown of an
interface neighbor named by an address").
"""

import os
import sys

import pytest
from lib import vty_recorder
from lib.mgmt_edit import config_loads_ok
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from neighbor_tables import (
    DEF,
    observe,
    table_differences,
    tables_with_another_start,
)

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.skip(
        reason="tests a classic BGP command that is gone: the recorded vty answers of the classic neighbor commands"
    ),
]

ROWS = os.path.join(CWD, "vty_rows_sequences")

# The configuration tree of bgpd when r1 had started.
STARTED = {}


def step(command, context=None):
    "The step that gives the command in the default instance or in context."
    return (context or DEF, command)


# The member 192.0.2.3 gets strict-capability-match of its own, then its
# group PG override-capability: the group has no strict-capability-match,
# so it accepts, and copies the flag to the member without a look at the
# member's. The member then holds both, and peer_flag_modify() refuses
# every flag set on it. rpki strict and bfd strict answer with that code
# of bgpd.c as their own (BGP_ERR_PEER_FLAG_CONFLICT, 246 on the socket)
# and print nothing. The flag commands behind the check of the helper,
# shutdown with a message or an rtt (which store before the flag) and
# graceful-shutdown print "% Can't set override-capability and
# strict-capability-match at the same time" with
# CMD_WARNING_CONFIG_FAILED. bfd strict hold-time does not look at the
# answer of the flag. The removals and the group itself are not refused.
CAPABILITY_CONFLICT = [
    step("neighbor 192.0.2.3 strict-capability-match"),
    step("neighbor PG override-capability"),
    step("neighbor 192.0.2.3 rpki strict"),
    step("neighbor 192.0.2.3 bfd strict"),
    step("no neighbor 192.0.2.3 rpki strict"),
    step("no neighbor 192.0.2.3 bfd strict"),
    step("neighbor 192.0.2.3 passive"),
    step("neighbor 192.0.2.3 shutdown message maintenance"),
    step("neighbor 192.0.2.3 shutdown"),
    step("neighbor 192.0.2.3 shutdown rtt 200 count 4"),
    step("neighbor 192.0.2.3 graceful-shutdown"),
    step("neighbor 192.0.2.3 capability fqdn"),
    step("neighbor 192.0.2.3 bfd strict hold-time 10"),
    step("neighbor PG rpki strict"),
    step("neighbor PG bfd strict"),
]

# An empty group whose remote AS is removed keeps its cached sort
# (external). A refused local-as (the AS of the instance) refreshes that
# sort first (peer_local_as_set() asks whether the group is multihop
# before it refuses), so the path-attribute behind it is refused for a
# group that is not external: "% Can discard path-attribute LOCAL_PREF
# only for eBGP, ignoring." and nothing stored. Once for each of the three
# forms of local-as, each time from the stale sort again.
REFUSED_LOCAL_AS = [
    step("neighbor NRG peer-group"),
    step("neighbor NRG remote-as 65002"),
    step("no neighbor NRG remote-as 65002"),
    step("neighbor NRG local-as 65001"),
    step("neighbor NRG path-attribute discard 5"),
    step("neighbor NRG remote-as 65002"),
    step("no neighbor NRG remote-as 65002"),
    step("neighbor NRG local-as 65001 no-prepend"),
    step("neighbor NRG path-attribute discard 5"),
    step("neighbor NRG remote-as 65002"),
    step("no neighbor NRG remote-as 65002"),
    step("neighbor NRG local-as 65001 no-prepend replace-as"),
    step("neighbor NRG path-attribute discard 5"),
    step("neighbor NRG remote-as 65002"),
    step("no neighbor NRG remote-as 65002"),
    step("neighbor NRG local-as 65001 no-prepend replace-as dual-as"),
    step("neighbor NRG path-attribute discard 5"),
]

# classic_only: enforce-first-as of neighbors made on both sides of a
# change of the instance's default (peer_defaults_apply()). The writer
# prints what a neighbor holds where it differs from the default as it is
# now, which a read-back makes it with (bgpd.h, peer_default_flag_line()).
# While the instance does not enforce, the neighbors made before (they
# enforce) print "neighbor X enforce-first-as"; 192.0.2.53, made then,
# does not enforce and prints "no neighbor 192.0.2.53 enforce-first-as"
# once the instance enforces again. Set on 192.0.2.53, that line goes;
# set on 192.0.2.54 (made while the instance enforces), nothing changes.
# Removed from either, "no neighbor X enforce-first-as" comes.
NEW_NEIGHBOR_ENFORCE_FIRST_AS = [
    step("no bgp enforce-first-as"),
    step("neighbor 192.0.2.53 remote-as 65053"),
    step("bgp enforce-first-as"),
    step("neighbor 192.0.2.54 remote-as 65054"),
    step("neighbor 192.0.2.53 enforce-first-as"),
    step("neighbor 192.0.2.54 enforce-first-as"),
    step("no neighbor 192.0.2.53 enforce-first-as"),
    step("no neighbor 192.0.2.54 enforce-first-as"),
]

TABLES = {
    "capability_conflict": CAPABILITY_CONFLICT,
    "refused_local_as": REFUSED_LOCAL_AS,
    "classic_only_new_neighbor_enforce_first_as": NEW_NEIGHBOR_ENFORCE_FIRST_AS,
}


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"

    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    for router in tgen.routers().values():
        router.load_frr_config()
    tgen.start_router()
    config_loads_ok(tgen.gears["r1"])
    STARTED["tree"] = observe(tgen.gears["r1"])
    yield tgen
    tgen.stop_topology()


def test_tables_start_alike(tgen):
    """Every recorded table of this module starts from the configuration r1
    starts with."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    if vty_recorder.recording():
        pytest.skip("the tables are being recorded")
    other = tables_with_another_start(ROWS, set(TABLES), STARTED["tree"])
    assert not other, "tables with another start: %s" % other


@pytest.mark.parametrize("name", sorted(TABLES))
def test_table(tgen, name):
    "The steps of the table answer and change what its recorded table says."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    bad = table_differences(
        tgen.gears["r1"],
        STARTED["tree"],
        TABLES[name],
        ROWS,
        name,
        tgen.logdir,
    )
    assert not bad, "\n".join(bad)
