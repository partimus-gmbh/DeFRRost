# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
What the suites of recorded tables of bgpd's configuration API share
(bgp_core_api_instance, bgp_core_api_neighbor): the way back to the
configuration a router starts with, and the checks of a table against its
recorded file.

Every table of such a suite starts from that configuration, the baseline,
whichever tables ran before it. A suite names the lines that make it anew
(its baseline lines, given in one session from the configuration mode on)
and passes them here. to_baseline() gives them and checks that bgpd's
configuration is then the tree observed when the router had started.

Every check of this file is raised, none is an assert statement: the file
is no test module, pytest does not rewrite it, and python -O takes the
assert statements of such a file away.
"""

import glob
import json
import os

from lib import vty_recorder


def observe(r1):
    "The configuration tree of bgpd on r1 now."
    return vty_recorder.Recorder(r1).observe()


def strict_json(text):
    """A reply of a daemon as a JSON document, read strictly: a name that
    stands twice in one object is an error (the standard reader keeps the
    last and drops what the first said), and so is a number that JSON does
    not have (NaN, an infinity). What is read is the text as the recorder
    hands it over: the encoding of the reply's bytes is not judged, so the
    recorder can make two names of two spellings of one name outside ASCII."""

    def no_repeats(pairs):
        names = [name for name, _ in pairs]
        if len(names) != len(set(names)):
            raise ValueError("a name twice in one object: %r" % names)
        return dict(pairs)

    def no_constant(name):
        raise ValueError("not a JSON number: %s" % name)

    return json.loads(text, object_pairs_hook=no_repeats, parse_constant=no_constant)


def to_baseline(r1, lines, baseline):
    """Give lines, the baseline lines of a suite, in one session and check
    that each succeeded and that bgpd's configuration is baseline, the tree
    observed when the router had started."""
    replies = vty_recorder.Recorder(r1).run(lines)
    bad = [
        "%r: %s" % (line, vty_recorder.code_name(reply.code))
        for line, reply in zip(lines, replies)
        if reply.code != vty_recorder.CMD_SUCCESS
    ]
    if bad:
        raise AssertionError("\n".join(bad))
    assert_baseline(r1, baseline)


def assert_baseline(r1, baseline):
    "bgpd's configuration on r1 is baseline."
    change = vty_recorder.tree_delta(baseline, observe(r1))
    if change:
        raise AssertionError("not the configuration r1 started with: %s" % change)


def table_differences(r1, lines, started, steps, rows_dir, name, logdir):
    """Make the baseline anew with lines, give the steps of the table `name`
    and return what differs from its recorded file in rows_dir. started is
    the tree observed when the router had started."""
    to_baseline(r1, lines, started)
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
    if found != set(names):
        raise AssertionError(sorted(found ^ set(names)))
    return [
        os.path.basename(path)
        for path in paths
        if vty_recorder.load_table(path)["start"] != started
    ]
