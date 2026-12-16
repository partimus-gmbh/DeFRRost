#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# test_frr_reload_rt_emit.py
#
# Copyright (c) 2026 by Nvidia, Inc.
#
"""Unit tests for frr-reload's grouped and batched deletes (no daemons)."""

import importlib.util
import os
import shutil

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))

# CI runs the topotests tree detached from the source tree, so the in-tree
# tools/ directory is not always reachable; fall back to the installed script.
FRR_RELOAD_CANDIDATES = (
    os.environ.get("FRR_RELOAD_PY"),
    os.path.abspath(os.path.join(CWD, "../../../tools/frr-reload.py")),
    "/usr/lib/frr/frr-reload.py",
    shutil.which("frr-reload.py"),
)


def _find_reload():
    for path in FRR_RELOAD_CANDIDATES:
        if path and os.path.isfile(path):
            return path
    return None


def _load_reload(path):
    spec = importlib.util.spec_from_file_location("frr_reload", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(scope="module")
def reload():
    path = _find_reload()
    if path is None:
        pytest.skip(
            "frr-reload.py not found (looked in {})".format(
                ", ".join(p for p in FRR_RELOAD_CANDIDATES if p)
            )
        )
    return _load_reload(path)


VRF_CTX = ("vrf vrf1",)


def _text(blocks):
    return "\n".join(blocks)


def _config(reload, lines):
    config = reload.Config(None)
    config.lines = lines
    config.load_contexts()
    return config


def test_vrf_context_still_grouped(reload):
    """Non-RT VRF lines still share one vrf stanza (grouping is not RT-only)."""
    entries = [
        (VRF_CTX, "vni 4001"),
        (VRF_CTX, "vni 4002"),
    ]
    text = _text(reload.emit_grouped_config(entries, True))
    assert text.count("vrf vrf1") == 1
    assert " no vni 4001" in text
    assert " no vni 4002" in text


@pytest.mark.parametrize(
    "entry",
    [
        (VRF_CTX, "vni 4001"),
        (("route-map RM permit 10",), None),
    ],
)
def test_single_delete_matches_lines_to_config(reload, entry):
    """Batching keeps lines_to_config output for every entry shape."""
    expected = "\n".join(reload.lines_to_config(entry[0], entry[1], True)) + "\n"
    assert reload.emit_grouped_config([entry], True) == [expected]


@pytest.mark.parametrize(
    "entry",
    [
        (("no debug zebra events",), None),
        (("ip route 192.0.2.0/24 192.0.2.1",), None),
        (("no bgp community-list standard CL",), None),
        (VRF_CTX, "vni 4001"),
    ],
)
def test_add_matches_lines_to_config(reload, entry):
    """Every add keeps the exact lines_to_config representation."""
    expected = "\n".join(reload.lines_to_config(entry[0], entry[1], False)) + "\n"
    assert reload.emit_add_config([entry]) == [expected]


@pytest.mark.parametrize(
    "ctx_keys, line, expect",
    [
        (("vrf vrf1",), "vni 4001", True),
        (("vrf vrf1",), None, True),
        (("route-map RM permit 10",), None, True),
        (("interface swp1",), "ip address 1.1.1.1/24", False),
        (("interface swp1",), None, True),
        ((), "vni 4001", False),
    ],
)
def test_delete_via_vtysh_file_gate(reload, ctx_keys, line, expect):
    """Scaled VRF, route-map, whole-VRF and whole-interface deletes use vtysh -f."""
    assert reload.delete_via_vtysh_file(ctx_keys, line) is expect


def test_dropped_vrf_stanza_emits_no_vrf_after_inner_lines(reload):
    """Removing a VRF stanza deletes inner lines, then 'no vrf NAME'."""
    running = _config(reload, ["vrf vrf1", "vni 4001", "exit"])
    target = _config(reload, [])
    _adds, dels = reload.compare_context_objects(target, running)
    assert dels == [(("vrf vrf1",), "vni 4001"), (("vrf vrf1",), None)]

    inner = [entry for entry in dels if not reload.is_vrf_context_delete(*entry)]
    ctx = [entry for entry in dels if reload.is_vrf_context_delete(*entry)]
    inner_text = _text(reload.emit_grouped_config(inner, True))
    ctx_text = _text(reload.emit_grouped_config(ctx, True))
    assert "no vni 4001" in inner_text
    assert "no vrf" not in inner_text
    assert ctx_text.strip() == "no vrf vrf1"


def test_dropped_interface_emits_no_interface_after_inner_lines(reload):
    """Removing an interface stanza deletes inner lines, then 'no interface NAME'."""
    running = _config(reload, ["interface swp1", "ip address 1.1.1.1/24", "exit"])
    target = _config(reload, [])
    _adds, dels = reload.compare_context_objects(target, running)
    assert dels == [
        (("interface swp1",), "ip address 1.1.1.1/24"),
        (("interface swp1",), None),
    ]
    assert all(not reload.is_vrf_context_delete(ctx, line) for ctx, line in dels)
    entry = [e for e in dels if reload.is_entry_delete(*e)]
    assert entry == [(("interface swp1",), None)]
    assert _text(reload.emit_grouped_config(entry, True)).strip() == "no interface swp1"


def test_dropped_interface_and_vrf_entries_go_last(reload):
    """'no interface' and 'no vrf' follow every inner delete, interfaces first."""
    running = _config(
        reload,
        [
            "vrf vrf1",
            "vni 4001",
            "exit",
            "interface swp1",
            "description gone",
            "exit",
        ],
    )
    target = _config(reload, [])
    _adds, dels = reload.compare_context_objects(target, running)
    assert dels[-2:] == [(("interface swp1",), None), (("vrf vrf1",), None)]
    assert all(not reload.is_entry_delete(*e) for e in dels[:-2])


def test_kept_interface_suppresses_no_vrf(reload):
    """vrf-lite 'no vrf NAME' also destroys interface NAME, so keep the stanza."""
    running = _config(
        reload,
        [
            "vrf vrftest",
            "vni 1001",
            "exit",
            "interface vrftest",
            "description keep me",
            "exit",
        ],
    )
    target = _config(
        reload,
        [
            "interface vrftest",
            "description keep me",
            "exit",
        ],
    )
    _adds, dels = reload.compare_context_objects(target, running)
    assert (("vrf vrftest",), "vni 1001") in dels
    assert all(not reload.is_vrf_context_delete(ctx, line) for ctx, line in dels)
    text = _text(reload.emit_grouped_config(dels, True))
    assert "no vni 1001" in text
    assert "no vrf" not in text
    assert "description" not in text


def test_no_vrf_follows_bgp_instance_deletes(reload):
    """'no vrf' is queued after BGP deletes that delete_move_lines() moves last."""
    running = _config(
        reload,
        [
            "router bgp 65000",
            "bgp router-id 1.1.1.1",
            "exit",
            "router bgp 65000 vrf blue",
            "bgp router-id 2.2.2.2",
            "exit",
            "vrf blue",
            "vni 4001",
            "exit",
        ],
    )
    target = _config(reload, [])
    _adds, dels = reload.compare_context_objects(target, running)
    vrf_at = dels.index((("vrf blue",), None))
    bgp_deletes = [
        i
        for i, (ctx, line) in enumerate(dels)
        if ctx[0].startswith("router bgp") and line is None
    ]
    assert bgp_deletes
    assert vrf_at > max(bgp_deletes)
