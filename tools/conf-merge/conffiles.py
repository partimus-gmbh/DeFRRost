# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The per-daemon configuration files of one router merged into one frr.conf.

A part is the text of one file before its YANG section. The parts follow
in the order of the daemons in tools/frrcommon.sh.in (ORDER): vtysh sends
each line of frr.conf to the daemons that have its command, so every
daemon gets the lines of its old file. The sections of the files become
one section at the end of the merged file (lib/model_driven.h), merged in
the same order: a list entry that two sections hold is one entry, a leaf
that two sections set to different values refuses the merge.

What a part loses:
- a file of comments only gives no part,
- `end`, `exit` and `quit` behind the last command of a file: in frr.conf
  an `exit` at the top level ends the read of the whole file, and the next
  part's first line leaves the node it would have closed,
- a global line (GLOBAL_LINES) that an earlier part holds already; the
  same command with another value in two parts refuses the merge.
"""

import json
import re

# tools/frrcommon.sh.in, DAEMONS
ORDER = (
    "mgmtd zebra bfdd bgpd ospfd ospf6d isisd pimd pim6d ldpd sharpd pbrd "
    "staticd fabricd vrrpd pathd"
).split()

DIVIDER = "yang-config json"
_DIVIDER = re.compile(r"^\s*yang-config\s+json(\s+replace)?\s*$")
_ENDS = re.compile(r"^\s*(end|exit|quit)\s*$")
# commands of the router as a whole: the word that names them, the rest is
# their value
GLOBAL_LINES = (
    "hostname",
    "password",
    "enable password",
    "frr version",
    "frr defaults",
)


class Refused(Exception):
    """A merge the script does not make: the reason is the message."""


def _is_comment(line):
    raise NotImplementedError


def split_file(text):
    """The lines of a file's text before its section, and the section as a
    document (None without one)."""
    raise NotImplementedError


def comments_only(lines):
    raise NotImplementedError


def trim_part(lines):
    """The lines of a part without the end of read lines behind its last
    command."""
    raise NotImplementedError


def _global(line):
    """(command, value) of a global line, None for another line."""
    raise NotImplementedError


def _parse_keys(text):
    """list name -> key leaves, of one YANG module's text."""
    raise NotImplementedError


def yang_keys(texts):
    """list name -> set of key tuples, over the texts of YANG modules."""
    raise NotImplementedError


def _local(name):
    raise NotImplementedError


def _merge(into, other, keys, path):
    raise NotImplementedError


def _merge_list(have, value, keys, where):
    raise NotImplementedError


def merge_sections(docs, keys):
    """One document of the documents, in their order."""
    raise NotImplementedError


def _bare(line):
    """Whether line is blank or a bare "!"."""
    raise NotImplementedError


def _strip_bare(lines):
    raise NotImplementedError


def merge(files, keys):
    """The text of frr.conf of files, a dict daemon -> file text. Raises
    Refused.

    The parts are separated by one "!". The comments in front of a file's
    section speak of the section: they move in front of the merged one."""
    raise NotImplementedError
