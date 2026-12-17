# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The loads of per-daemon files in a test program, rewritten to the load of
the router's one frr.conf.

A run is a sequence of statements, one after the other in one block, that
each load a daemon's configuration on the same router object:

    router.load_config(TopoRouter.RD_ZEBRA, os.path.join(CWD, "{}/zebra.conf".format(rname)))
    router.load_config(TopoRouter.RD_BGP, os.path.join(CWD, "{}/bgpd.conf".format(rname)), "--model")

becomes one load of the file beside them, with the same daemons and their
parameters:

    router.load_frr_config(
        os.path.join(CWD, "{}/frr.conf".format(rname)),
        daemons=["zebra", ("bgpd", "--model")],
    )

The older interface topotest.Router.loadConf() gets a load of "frr" and
the daemons' loads without a file. A run whose loads name no file stays as
it is. A load the script cannot follow (a file named by a variable, a file
not named DAEMON.conf, an instance) is a problem: the program is left for
a hand conversion.
"""

import ast
import re

import conffiles

RD = {
    "RD_ZEBRA": "zebra",
    "RD_OSPF": "ospfd",
    "RD_OSPF6": "ospf6d",
    "RD_ISIS": "isisd",
    "RD_BGP": "bgpd",
    "RD_LDP": "ldpd",
    "RD_PIM": "pimd",
    "RD_PIM6": "pim6d",
    "RD_STATIC": "staticd",
    "RD_BFD": "bfdd",
    "RD_SHARP": "sharpd",
    "RD_PBRD": "pbrd",
    "RD_PATH": "pathd",
    "RD_MGMTD": "mgmtd",
    "RD_VRRP": "vrrpd",
}
NO_FILE = ("", "/dev/null")
PER_DAEMON = re.compile(r"\b(%s)\.conf(?![\w.])" % "|".join(conffiles.ORDER))
ALL = "*"


class Load:
    """One statement that loads a daemon's configuration."""

    def __init__(self, stmt, src):
        raise NotImplementedError

    def text(self, name):
        raise NotImplementedError

    def literal(self, name):
        raise NotImplementedError


def _load(stmt):
    """Whether stmt is a load of a daemon's configuration."""
    raise NotImplementedError


def _frr_load(stmt):
    """Whether stmt loads a frr.conf (load_frr_config(), RD_FRR, "frr"). A
    load in a nested block runs on another path."""
    raise NotImplementedError


def _blocks(tree):
    raise NotImplementedError


def _strings(node):
    """The string constants of an expression, with f-string parts."""
    raise NotImplementedError


def _router_of(load, const, routers):
    """The router whose directory a file is in: a name of routers, ALL, or
    None when the script cannot tell."""
    raise NotImplementedError


def _parent_fstring(node, const):
    raise NotImplementedError


def _file(load, routers):
    """(router, frr expression text) of a load that names a file, or a
    problem string."""
    raise NotImplementedError


def _item(load):
    raise NotImplementedError


class Result:
    def __init__(self):
        raise NotImplementedError

    def add(self, router, daemon):
        raise NotImplementedError


def rewrite(src, routers, exists):
    """src rewritten, the files it loads and its problems. routers: the
    names of the router directories, exists(router, daemon): whether that
    router's directory holds DAEMON.conf."""
    raise NotImplementedError


def _paths(tree):
    """The string constants of a program that can name a file: not its
    docstrings, not the reason of a skip."""
    raise NotImplementedError


class _Gap:
    stmt = None


def _run(run, src, routers, exists, frr_here, res):
    raise NotImplementedError
