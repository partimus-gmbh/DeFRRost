# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Tests marked mh_df_dataplane check what the Linux dataplane does with the
BUM of an all-active Ethernet segment: none from a VTEP of the same
segment goes onto it (local bias). They are collected only when the
marker expression (-m) names the marker.
"""

MARKERS = {
    "mh_df_dataplane": "the Linux dataplane enforces the DF role, local bias "
    "and the redirect at port loss of an all-active Ethernet segment",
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
