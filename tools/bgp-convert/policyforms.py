# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The modules that name a routing policy, and what became of the name of a
binding.
"""

import re

# the daemons behind these take their configuration from mgmtd, which
# refuses a name that is not there
STRICT = ("frr-bgp", "frr-router", "frr-services")
LOOSE = ("frr-gmp", "frr-isisd", "frr-ospfd", "frr-pim", "frr-pim-rp")
MODULES = ("frr-filter",) + STRICT + LOOSE


def new_name(name):
    "The name of a binding with a route-map in the format with /policy."
    return re.sub(r"route-map$", "policy", name)
