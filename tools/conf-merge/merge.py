#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Merge the per-daemon configuration files of topotest suites into one
frr.conf per router, and rewrite the test programs to load it.

A one-off tool: the merged files and the rewritten programs are what is
committed and reviewed. A suite the script cannot convert whole is left as
it is and listed with the reason: it is converted by hand.

  merge.py [--write] [--report FILE] [--black BLACK] [--yang DIR]
           TOPOTESTS [SUITE...]

Without --write the script prints what it would do. A second run over
converted suites changes nothing.

The files of a router are the DAEMON.conf files the test programs load
(conffiles.py has the rules of the merge, testloads.py the rules of the
rewrite). A suite started by lib/ltemplate.py loads every DAEMON.conf of
each router. Files no program loads stay and are listed.
"""

import argparse
import glob
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import conffiles  # noqa: E402
import testloads  # noqa: E402

ALL = testloads.ALL


class SuiteResult:
    def __init__(self, name):
        raise NotImplementedError


def _routers(sdir):
    raise NotImplementedError


# a daemon's file, also under another name (bgpd_vrf.conf), not frr.conf
_VARIANT = re.compile(r"^(%s)([._-].*)?\.conf$" % "|".join(conffiles.ORDER))


def _per_daemon(rdir):
    raise NotImplementedError


def convert_suite(sdir, keys):
    raise NotImplementedError


def write(res, black):
    raise NotImplementedError


def yang_texts(yangdir):
    raise NotImplementedError


def main(argv=None):
    raise NotImplementedError


if __name__ == "__main__":
    sys.exit(main())
