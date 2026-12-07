# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The YANG section of a router's frr.conf: the tree a router with a model
bgpd starts with ('yang-config json' and the JSON document after it, to the
end of the file). A test that changes the tree at run time takes the parts
it does not change from here, so that the commit and the file agree.
"""

import copy
import json

MARK = "\nyang-config json\n"

_CACHE = {}


def yang_section(path):
    """The tree of the YANG section of the frr.conf at path, a fresh copy
    on every call (the caller may change it)."""
    if path not in _CACHE:
        with open(path) as conf:
            text = conf.read()
        assert MARK in text, "%s has no 'yang-config json' section" % path
        _CACHE[path] = json.loads(text.split(MARK, 1)[1])
    return copy.deepcopy(_CACHE[path])
