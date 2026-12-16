# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The daemons that mgmtd owns a part of, that start with it or that can have
a client of it, one entry each, and what that part is. Every place that
names such a daemon takes it from here.

- owned: mgmtd reads the daemon's file DAEMON.conf when it starts
  (mgmtd/mgmt_vty_frontend.c). tools/frrcommon.sh looks for the profile of
  defaults in its file. A topotest waits for its connection to mgmtd.
- always: started with every configuration (tools/frrcommon.sh), and with
  zebra in a topotest.
- client: the daemon's process can have a client of mgmtd that takes
  configuration (lib/mgmt_be_daemon.c): its frr_daemon_info has a
  description of the client or FRR_POLICY_BACKEND. A reload of one daemon
  (tools/frr-reload.py) takes a daemon without it to take nothing of the
  YANG section, and one with it that has not subscribed since mgmtd started
  to take any module. Every daemon of the source tree but mgmtd is a
  client.

What every client takes from mgmtd is CLIENT_CONFIG and CLIENT_RPC, each
root where the daemon's process loads its module: the access- and
prefix-lists, the route-maps, the profile of defaults, the host, the
logging and the key chains, and the logging RPCs. A client installs no
host, logging or key chain commands of its own (lib/libfrr.c,
lib/keychain.c), and vtysh sends them to mgmtd alone
(python/xref2vtysh.py). Every client has the debug command of the client
(VTYSH_MGMT_CLIENT).

The build generates lib/mgmt_backends.h from this file (--header with the
daemons it builds), and checks the table first: a name that is no daemon
of the source tree (vtysh_daemons in a subdir.am) or an unknown fact fails
it, and so does a "client" that the daemon's source does not declare or a
daemon that declares one without it. That check reads the frr_daemon_info
of each daemon (FRR_DAEMON_INFO) in its directory and the assignments to
NAME_di.flags and NAME_di.mgmt_backend there. It cannot tell a run-time
condition: ldpd sets the flag in its parent process only, which is the
process the name stands for. A daemon that creates a client of its own
(mgmt_be_client_create()) fails it too: only mgmtd does, as the server.
configure takes the lists of tools/frrcommon.sh (--always, --owned-files)
and of tools/frr-reload.py (--clients) from it. The topotests read it
(tests/topotests/lib/topotest.py).
"""

import argparse
import os
import re
import sys

DAEMONS = {
    "mgmtd": {"always": True},
    "zebra": {"always": True, "owned": True, "client": True},
    "staticd": {"always": True, "owned": True, "client": True},
    "bgpd": {"owned": True, "client": True},
    "bfdd": {"owned": True, "client": True},
    "fabricd": {"client": True},
    "isisd": {"owned": True, "client": True},
    "ldpd": {"client": True},
    "ospf6d": {"client": True},
    "ospfd": {"client": True},
    "pathd": {"client": True},
    "pbrd": {"client": True},
    "pim6d": {"client": True},
    "pimd": {"client": True},
    "sharpd": {"client": True},
    "vrrpd": {"owned": True, "client": True},
}

KEYS = {"always", "owned", "client"}

# The roots of every client, in this order: (module, xpath)
CLIENT_CONFIG = [
    ("frr-filter", "/frr-filter:lib"),
    ("frr-route-map", "/frr-route-map:lib"),
    ("frr-defaults", "/frr-defaults:defaults"),
    ("frr-host", "/frr-host:host"),
    ("frr-logging", "/frr-logging:logging"),
    ("frr-system", "/frr-system:system"),
    ("ietf-key-chain", "/ietf-key-chain:key-chains"),
    ("frr-key-chain", "/frr-key-chain:key-chains"),
]
CLIENT_RPC = [("frr-logging", "/frr-logging")]


def always():
    "The daemons started with every configuration, in the order of the table."
    return [d for d, facts in DAEMONS.items() if facts.get("always")]


def owned():
    "The daemons whose file mgmtd reads."
    return [d for d, facts in DAEMONS.items() if facts.get("owned")]


def clients():
    "The daemons that can have a client of mgmtd."
    return [d for d, facts in DAEMONS.items() if facts.get("client")]


def source_daemons(top_srcdir):
    """The daemons of the source tree, each with its directory: each
    subdir.am adds its to vtysh_daemons."""
    names = {}
    for entry in sorted(os.listdir(top_srcdir)):
        path = os.path.join(top_srcdir, entry, "subdir.am")
        if not os.path.isfile(path):
            continue
        with open(path, encoding="utf-8") as f:
            for name in re.findall(r"^vtysh_daemons \+= (\S+)$", f.read(), re.M):
                names[name] = entry
    return names


def c_code(path):
    "The text of a C file without its comments."
    with open(path, encoding="utf-8", errors="replace") as f:
        text = f.read()
    return re.sub(r"/\*.*?\*/|//[^\n]*", " ", text, flags=re.S)


def daemon_infos(code):
    """The FRR_DAEMON_INFO(...) invocations of C code: (names, text). A name
    is the first argument, more than one under #ifdef (isisd and fabricd)."""
    for match in re.finditer(r"\bFRR_DAEMON_INFO\s*\(", code):
        depth, end = 1, match.end()
        while depth and end < len(code):
            depth += {"(": 1, ")": -1}.get(code[end], 0)
            end += 1
        text = code[match.end() : end]
        names = re.findall(
            r"(?:^|\A)\s*([a-z][a-z0-9_]*)\s*,\s*[A-Z][A-Z0-9_]*\s*,", text, re.M
        )
        yield names, text


CLIENT_DECLARED = re.compile(r"\.mgmt_backend\s*=|\bFRR_POLICY_BACKEND\b")


def source_clients(top_srcdir, daemons):
    """The daemons of daemons ({name: directory}) whose source declares a
    client of mgmtd, and the errors of a client created by hand."""
    found, errors = set(), []
    for directory in sorted(set(daemons.values())):
        base = os.path.join(top_srcdir, directory)
        for entry in sorted(os.listdir(base)):
            if not entry.endswith(".c"):
                continue
            code = c_code(os.path.join(base, entry))
            for names, text in daemon_infos(code):
                if CLIENT_DECLARED.search(text):
                    found.update(names)
            for name in re.findall(
                r"\b([a-z][a-z0-9_]*)_di\s*\.\s*(?:flags\s*\|=[^;]*\bFRR_POLICY_BACKEND\b"
                r"|mgmt_backend\s*=)",
                code,
            ):
                found.add(name)
            if directory != "mgmtd" and re.search(
                r"\bmgmt_be_client_create\s*\(", code
            ):
                errors.append(
                    "%s/%s creates a client of mgmtd of its own, not from its"
                    " frr_daemon_info" % (directory, entry)
                )
    return found & set(daemons), errors


def check(top_srcdir):
    """The errors of the table: unknown facts, names that are no daemon and
    a "client" fact the daemons' source does not agree with."""
    errors = []
    known = source_daemons(top_srcdir)
    for daemon, facts in DAEMONS.items():
        if daemon not in known:
            errors.append("%s is no daemon of the source tree" % daemon)
        for key in sorted(set(facts) - KEYS):
            errors.append("%s: unknown fact %s" % (daemon, key))
    if "mgmtd" in owned():
        errors.append("mgmtd cannot own itself")
    declared, created = source_clients(top_srcdir, known)
    errors.extend(created)
    for daemon in sorted(declared - set(clients())):
        errors.append("%s declares a client of mgmtd: give it the fact client" % daemon)
    for daemon in sorted(set(clients()) & set(known) - declared):
        errors.append("%s declares no client of mgmtd: drop its fact client" % daemon)
    for daemon in sorted(set(known) - set(clients()) - {"mgmtd"}):
        errors.append(
            "%s has no client of mgmtd: vtysh sends its host, logging and key"
            " chain commands to mgmtd alone" % daemon
        )
    return errors


def header(built):
    "lib/mgmt_backends.h for a build of the daemons built."
    out = [
        "/* generated from python/mgmt_backends.py, do not edit */",
        "#ifndef _FRR_MGMT_BACKENDS_H",
        "#define _FRR_MGMT_BACKENDS_H",
        "",
        "/* The daemons with a client of mgmtd, as vtysh's mask */",
        "#define VTYSH_MGMT_CLIENT (%s)"
        % " | ".join("VTYSH_" + d.upper() for d in clients()),
        "",
        "/* The daemons whose file mgmtd reads, those of this build: an initializer */",
        "#define MGMT_OWNED_DAEMONS %s"
        % " ".join('"%s",' % d for d in owned() if d in built),
        "",
        "/* What every client takes where its process loads the module: initializers */",
        "#define MGMT_CLIENT_CONFIG %s"
        % " ".join('{ "%s", "%s" },' % root for root in CLIENT_CONFIG),
        "#define MGMT_CLIENT_RPC %s"
        % " ".join('{ "%s", "%s" },' % root for root in CLIENT_RPC),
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
    what.add_argument("--clients", action="store_true")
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
    elif args.clients:
        print(" ".join(clients()))
    else:
        print(" ".join(owned()))


if __name__ == "__main__":
    main()
