# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
"""
The selector's own tests: one body per shape it admits, and bodies it must
decline, each with the reason it has to name. C text under
fixtures/selector/, no build, no daemon.

    python3 -m pytest -q tools/bgp-extraction/test_selector.py
"""

import os

import pytest

import selector
from gate import DirTree

HERE = os.path.dirname(os.path.abspath(__file__))
TREE = os.path.join(HERE, "fixtures", "selector")
VTY = "bgpd/bgp_vty.c"

ADMITTED = {
    "fx_ok_flag": "flag write",
    "fx_ok_field": "field write",
    "fx_ok_flag_call": "flag write, call",
    "fx_ok_late_warning": "field write, call with a late warning",
    "fx_ok_branch": "branch",
    "fx_ok_loop": "local, field write, loop",
    "fx_ok_defpy_unused": "field write",
}

# handler: every reason it has, in the order of the report
DECLINED = {
    "fx_unproved_macro": [
        "unresolved: FX_NAME (the macro pastes tokens)",
        "unresolved: recalc (no declaration in the headers)",
    ],
    "fx_conditional_macro": [
        "conditional definition: FX_LIMIT (2 #define or #undef in lib/zebra.h)"
    ],
    "fx_log": ["source-sensitive: zlog_info"],
    "fx_wrapped_file_name": ["source-sensitive: FX_TRACE > __FILE__"],
    "fx_compiler_name": ["source-sensitive: __FILE_NAME__"],
    "fx_captured_local": ["captured local: value"],
    "fx_binding": ["DEFPY binding as input: secs"],
    "fx_binding_no": ["DEFPY binding as input: no"],
    "fx_argv": ["argv read", "unresolved: strtoul (no declaration in the headers)"],
    "fx_vty_use": ["vty use after the lookup"],
    "fx_message": ["message: vty_out"],
    "fx_conditional_code": ["conditional code: directive at line 253"],
    "fx_conditional_definition": [
        "conditional definition: the handler stands under line 261"
    ],
    "fx_local_static": ["function-local static"],
    "fx_static_helper": ["local to the handler file: fx_helper (static)"],
    "fx_file_macro": ["local to the handler file: FX_FILE_VALUE (macro)"],
    "fx_other_header": [
        "outside the destination includes: fx_vty_side (bgpd/fx_vty_only.h)"
    ],
    "fx_check": ["needs a check apart from the setter: return CMD_WARNING"],
    "fx_late_refusal": ["refusal after a write: return CMD_WARNING_CONFIG_FAILED"],
    "fx_computed_return": [
        "unsupported return: return fx_zebra_update ( bgp ) ;",
        "unsupported return: the body does not end in a return",
    ],
    "fx_no_lookup": ["no recognized context lookup"],
    "fx_other_lookup": [
        "context lookup not recognized: VTY_DECLVAR_CONTEXT ( fx_peer , peer ) ;"
    ],
    "fx_c_library": ["unresolved: strlen (no declaration in the headers)"],
    "fx_macro_block": [
        "unresolved: FX_EACH (no declaration in the headers)",
        "unresolved: the bindings of a command string with a macro",
        "unresolved: the statement at line 384 (FX_EACH) is not understood",
    ],
}


@pytest.fixture(scope="module", name="units")
def fixture_units():
    return selector.Units(DirTree(TREE), VTY)


def test_the_fixture_names_every_handler(units):
    assert set(units.cf.defuns) == set(ADMITTED) | set(DECLINED)


@pytest.mark.parametrize("name", sorted(ADMITTED))
def test_an_admitted_body_is_eligible(units, name):
    assert selector.judge(units, name) == {
        "eligible": True,
        "shape": ADMITTED[name],
        "reasons": [],
    }


@pytest.mark.parametrize("name", sorted(DECLINED))
def test_a_declined_body_names_its_reasons(units, name):
    got = selector.judge(units, name)
    assert (got["eligible"], got["reasons"]) == (False, DECLINED[name])


def test_every_reason_is_of_a_known_kind():
    for reasons in DECLINED.values():
        for reason in reasons:
            assert selector.kind_of(reason) in selector.KINDS, reason


def test_a_header_of_the_destination_decides_the_other_header(units):
    "The same body is eligible once the destination includes the header."
    wider = selector.DEST_INCLUDES + ("bgpd/fx_vty_only.h",)
    units = selector.Units(DirTree(TREE), VTY, wider)
    assert selector.judge(units, "fx_other_header")["eligible"]
    assert not selector.judge(units, "fx_static_helper")["eligible"]


def test_the_branch_of_another_language_is_no_definition(units):
    "fx_cast has a C++ and a C definition, a C file reads the second only."
    assert units.resolve("fx_cast") == []
    assert units.resolve("FX_LIMIT") != []


INVENTORY = [
    ("fx flag", "fx_ok_flag", "yes"),
    ("fx flag-alias", "fx_ok_flag", "yes"),
    ("no fx  timer [(1-10)]", "fx_ok_field", "yes"),
    ("fx macro-block @FX_WORDS", "fx_macro_block", "no"),
    ("fx timer (1-10)$secs", "fx_binding", "no"),
    ("fx missing", "-", "unmatched"),
]


def test_the_inventory_is_matched_by_command_string(tmp_path, capsys):
    inventory, out = str(tmp_path / "inventory.tsv"), str(tmp_path / "out.tsv")
    with open(inventory, "w", encoding="utf-8") as f:
        f.write("area\tfile:line\tcommand\town_logic\n")
        f.write("neighbor\t%s:1\tfx branch\tnone\n" % VTY)
        for command, _, _ in INVENTORY:
            f.write("instance\t%s:9999\t%s\tnone\n" % (VTY, command))
    args = ["--tree", TREE, "--inventory", inventory, "--out", out]
    assert selector.main(args) == 0
    with open(out, encoding="utf-8") as f:
        rows = [line.rstrip("\n").split("\t") for line in f]
    assert rows[0] == [
        "handler",
        "file:line",
        "command",
        "eligible",
        "shape",
        "reasons",
    ]
    assert [(row[0], row[3]) for row in rows[1:]] == [
        (handler, eligible) for _, handler, eligible in INVENTORY
    ]
    assert rows[1][1] == VTY + ":35" and rows[2][1] == VTY + ":35"
    assert rows[5][5] == "DEFPY binding as input: secs"
    printed = capsys.readouterr().out.splitlines()
    assert printed[0] == "rows 6, matched 5, distinct handlers 4, eligible 2"
    assert "unmatched: %s fx missing" % VTY in printed
    assert "reason [DEFPY binding as input]: 1 handlers, the only kind for 1" in printed
    assert "reason [unresolved]: 1 handlers, the only kind for 1" in printed
