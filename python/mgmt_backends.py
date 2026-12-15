# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The daemons that mgmtd owns a part of or that start with it, one entry
each, and what that part is. Every place that names such a daemon takes it
from here.

- owned: mgmtd owns the daemon's host and logging configuration and reads
  the daemon's file DAEMON.conf when it starts (mgmtd/mgmt_vty_frontend.c).
  vtysh sends the host and logging commands to mgmtd and the debug command
  of the client of mgmtd to the daemon (VTYSH_MGMT_BACKEND).
  The daemon installs no host or logging commands of its own, and its
  client subscribes to them and takes the logging RPCs and the debug
  command (lib/mgmt_be_daemon.c).
  tools/frrcommon.sh looks for the profile of defaults in its file.
  A topotest waits for its connection to mgmtd.
- always: started with every configuration (tools/frrcommon.sh), and with
  zebra in a topotest.

The build generates lib/mgmt_backends.h from this file (--header with the
daemons it builds), and checks the table first: a name that is no daemon
of the source tree (vtysh_daemons in a subdir.am) or an unknown fact fails
it. configure takes the lists of tools/frrcommon.sh from it (--always,
--owned-files). The topotests read it (tests/topotests/lib/topotest.py).
"""

import argparse
import os
import re
import sys

DAEMONS = {
    "mgmtd": {"always": True},
    "zebra": {"always": True, "owned": True},
    "staticd": {"always": True, "owned": True},
}

KEYS = {"always", "owned"}


def always():
    "The daemons started with every configuration, in the order of the table."
    return [d for d, facts in DAEMONS.items() if facts.get("always")]


def owned():
    "The daemons whose host, logging and file mgmtd owns."
    return [d for d, facts in DAEMONS.items() if facts.get("owned")]


def source_daemons(top_srcdir):
    "The daemons of the source tree: each subdir.am adds its to vtysh_daemons."
    names = set()
    for entry in sorted(os.listdir(top_srcdir)):
        path = os.path.join(top_srcdir, entry, "subdir.am")
        if not os.path.isfile(path):
            continue
        with open(path, encoding="utf-8") as f:
            names.update(re.findall(r"^vtysh_daemons \+= (\S+)$", f.read(), re.M))
    return names


def check(top_srcdir):
    "The errors of the table: unknown facts and names that are no daemon."
    errors = []
    known = source_daemons(top_srcdir)
    for daemon, facts in DAEMONS.items():
        if daemon not in known:
            errors.append("%s is no daemon of the source tree" % daemon)
        for key in sorted(set(facts) - KEYS):
            errors.append("%s: unknown fact %s" % (daemon, key))
    if "mgmtd" in owned():
        errors.append("mgmtd cannot own itself")
    return errors


def header(built):
    "lib/mgmt_backends.h for a build of the daemons built."
    out = [
        "/* generated from python/mgmt_backends.py, do not edit */",
        "#ifndef _FRR_MGMT_BACKENDS_H",
        "#define _FRR_MGMT_BACKENDS_H",
        "",
        "/* The daemons whose host, logging and file mgmtd owns, as vtysh's mask */",
        "#define VTYSH_MGMT_BACKEND (%s)"
        % " | ".join("VTYSH_" + d.upper() for d in owned()),
        "",
        "/* The same daemons by name, those of this build: an initializer */",
        "#define MGMT_OWNED_DAEMONS %s"
        % " ".join('"%s",' % d for d in owned() if d in built),
        "",
        "#endif /* _FRR_MGMT_BACKENDS_H */",
    ]
    return "\n".join(out) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--srcdir", default=os.path.dirname(os.path.dirname(__file__)))
    what = parser.add_mutually_exclusive_group(required=True)
    what.add_argument("--header", nargs="*", metavar="BUILT")
    what.add_argument("--always", action="store_true")
    what.add_argument("--owned-files", action="store_true")
    args = parser.parse_args()

    errors = check(args.srcdir or ".")
    if errors:
        for error in errors:
            sys.stderr.write("python/mgmt_backends.py: %s\n" % error)
        sys.exit(1)
    if args.header is not None:
        sys.stdout.write(header(set(args.header)))
    elif args.always:
        print(" ".join(always()))
    else:
        print(" ".join(owned()))


if __name__ == "__main__":
    main()
