# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Tests marked mh_df_dataplane check what zebra does not have the Linux
dataplane do for an all-active Ethernet segment: known unicast past a leaf
whose segment port is down, and with a VXLAN device for one VNI the DF role.
They are collected only when the marker expression (-m) names the marker.
"""

MARKERS = {
    "mh_df_dataplane": "the redirect at port loss of an all-active Ethernet "
    "segment, and its DF role with a VXLAN device for one VNI",
}


def pytest_configure(config):
    for marker, text in MARKERS.items():
        config.addinivalue_line("markers", "%s: %s" % (marker, text))


def pytest_collection_modifyitems(session, config, items):
    del session
    named = config.getoption("markexpr") or ""
    kept, dropped = [], []
    for item in items:
        gated = [m for m in MARKERS if item.get_closest_marker(m) and m not in named]
        (dropped if gated else kept).append(item)
    if dropped:
        config.hook.pytest_deselected(items=dropped)
        items[:] = kept
