# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
frr-system's host settings and logging in a test: the MD-CLI lines that
set and delete them, committed in one exclusive MD-CLI session.
"""

from lib import topotest
from lib.md_cli import md_ok
from lib.mgmt_edit import refused, vtysh_lines, vtysh_ok

SYSTEM = "/configure system"
LOGGING = SYSTEM + " logging"


def name(value):
    "The line that sets the router's name."
    return '%s name "%s"' % (SYSTEM, value)


def domain_name(value):
    "The line that sets the router's domain name."
    return '%s domain-name "%s"' % (SYSTEM, value)


def logging(leaf, value):
    "The line that sets a leaf of the logging, as 'timestamp-precision 6'."
    return "%s %s %s" % (LOGGING, leaf, value)


def destination(kind, severity=None, path=None):
    """The lines that log to a destination: stdout, syslog, file or
    filtered-file, with its severity and path when given."""
    lines = []
    if path is not None:
        lines.append('%s %s path "%s"' % (LOGGING, kind, path))
    if severity is not None:
        lines.append("%s %s severity %s" % (LOGGING, kind, severity))
    if not lines:
        lines.append("%s %s" % (LOGGING, kind))
    return lines


def delete(*words):
    "The line that deletes a node below system, as delete('logging', 'file')."
    return "delete %s %s" % (SYSTEM, " ".join(words))


def commit(node, lines):
    "Commit lines in an exclusive MD-CLI session: every line must be accepted."
    return md_ok(
        node,
        ["edit-config exclusive"] + list(lines) + ["commit", "exit all", "quit-config"],
    )


# What mgmtd answers a session while it holds running itself: its start's
# configuration, a backend's first configuration
BUSY = (
    "could not lock running DS",
    "held by mgmtd for the initial configuration of a backend",
)


def commit_at_start(node, lines):
    """Commit lines as commit() does, right after mgmtd started: while mgmtd
    holds running for the configuration it sends at its start, the commit
    is tried again. Every line must be accepted."""
    session = ["/!md-cli", "edit-config exclusive"] + list(lines)
    session += ["commit", "exit all", "quit-config"]
    result = {}

    def committed():
        result["run"] = vtysh_lines(node, session)
        return not any(busy in result["run"][1] for busy in BUSY)

    topotest.run_and_expect(committed, True, count=30, wait=1)
    status, out = result["run"]
    vtysh_ok(node, "MD-CLI", status, out)
    return out


def commit_refused(node, lines, message):
    "lines committed in an exclusive MD-CLI session must be refused with message."
    status, out = vtysh_lines(
        node,
        ["/!md-cli", "edit-config exclusive"] + list(lines) + ["commit", "quit-config"],
    )
    refused(node, "%s" % lines, status, out, message)
