# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
What the tables of this suite share: the two instances of r1 and the way
back to the configuration r1 starts with.

Every table starts from that configuration, the baseline, whichever
tables ran before it. to_baseline() removes both instances and makes them
anew with the lines of r1/frr.conf, so nothing an earlier command stored
in an instance is left, printed in the configuration or not.

A module of the suite holds the tables of one group of commands and their
recorded files in a directory of its own. It checks them with
table_differences() and tables_with_another_start(). r1/frr.conf and
BASELINE belong to all modules: what one group needs beyond them is part
of its own steps.
"""

import glob
import json
import os

from lib import vty_recorder

DEF = ["router bgp 65001"]
RED = ["router bgp 65001 vrf RED"]

# The instances of r1/frr.conf, removed and made anew.
BASELINE = [
    "enable",
    "configure terminal",
    "no router bgp 65001 vrf RED",
    "no router bgp 65001",
    "router bgp 65001",
    "bgp router-id 10.0.0.1",
    "neighbor 192.0.2.2 remote-as 65002",
    "exit",
    "router bgp 65001 vrf RED",
    "bgp router-id 10.0.0.1",
    "neighbor 192.0.2.6 remote-as 65002",
]


def observe(r1):
    "The configuration tree of bgpd on r1 now."
    return vty_recorder.Recorder(r1).observe()


def strict_json(text):
    """A reply of a daemon as a JSON document, read strictly: a name that
    stands twice in one object is an error (the standard reader keeps the
    last and drops what the first said), and so is a number that JSON does
    not have (NaN, an infinity). What is read is the text as the recorder
    hands it over: the encoding of the reply's bytes is not judged, so two
    spellings of one name outside ASCII are two names here."""

    def no_repeats(pairs):
        names = [name for name, _ in pairs]
        # raised, not asserted: this file is no test module, and python -O
        # takes the assertions of such a file away
        if len(names) != len(set(names)):
            raise ValueError("a name twice in one object: %r" % names)
        return dict(pairs)

    def no_constant(name):
        raise ValueError("not a JSON number: %s" % name)

    return json.loads(text, object_pairs_hook=no_repeats, parse_constant=no_constant)


def to_baseline(r1, baseline):
    """Make both instances of r1 anew and check that bgpd's configuration
    is baseline, the tree observed when the router had started."""
    replies = vty_recorder.Recorder(r1).run(BASELINE)
    bad = [
        "%r: %s" % (line, vty_recorder.code_name(reply.code))
        for line, reply in zip(BASELINE, replies)
        if reply.code != vty_recorder.CMD_SUCCESS
    ]
    assert not bad, "\n".join(bad)
    assert_baseline(r1, baseline)


def assert_baseline(r1, baseline):
    "bgpd's configuration on r1 is baseline."
    change = vty_recorder.tree_delta(baseline, observe(r1))
    assert not change, "not the configuration r1 started with: %s" % change


def table_differences(r1, started, steps, rows_dir, name, logdir):
    """Make the instances of r1 anew, give the steps of the table `name`
    and return what differs from its recorded file in rows_dir. started is
    the tree observed when the router had started."""
    to_baseline(r1, started)
    return vty_recorder.check_table(
        r1,
        steps,
        os.path.join(rows_dir, name + ".json"),
        logdir,
        vty_recorder.recording(),
    )


def tables_with_another_start(rows_dir, names, started):
    """The recorded files of rows_dir are the tables `names` and no others.
    Returns the ones that do not start from started, the tree observed when
    the router had started."""
    paths = sorted(glob.glob(os.path.join(rows_dir, "*.json")))
    found = {os.path.basename(path)[: -len(".json")] for path in paths}
    assert found == set(names), sorted(found ^ set(names))
    return [
        os.path.basename(path)
        for path in paths
        if vty_recorder.load_table(path)["start"] != started
    ]
