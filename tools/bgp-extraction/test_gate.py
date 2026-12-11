# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
"""
The gate's own tests: one moved handler it accepts and changed moves that
must each reach their named check and fail there. Pairs of C text under
fixtures/, no build, no daemon. Every case goes through gate.main(), the
entry point of a batch.

    python3 -m pytest -q tools/bgp-extraction/test_gate.py
"""

import json
import os
import shutil

import pytest

import gate

HERE = os.path.dirname(os.path.abspath(__file__))
VTY, CFG, CFG_H = "bgpd/bgp_vty.c", "bgpd/fx_cfg.c", "bgpd/fx_cfg.h"

SET_CALL = "\t\t\tret = fx_metric_set(bgp, AFI_IP6, metric);\n"
SETTER = """{
	bgp->metric[afi] = metric + 5;
	fx_refresh(bgp, afi);
	return BGP_CFG_OK;
}
"""
DISPATCH = """	if (no) {
		ret = fx_metric_unset(bgp, AFI_IP6);
	} else {
		ret = fx_metric_set_check(bgp, &out);
		if (ret == BGP_CFG_OK)
			ret = fx_metric_set(bgp, AFI_IP6, metric);
	}
"""
ALIAS_OLD = """
	*p = 7;
	fx_record(bgp, value);
	return CMD_SUCCESS;
"""
ALIAS_NEW = """	struct bgp_cfg_out out = BGP_CFG_VTY_OUT(vty);
	enum bgp_cfg_result ret;

	ret = fx_alias_set(bgp, p, value);
	return bgp_cfg_vty_result(vty, ret, &out);
"""
ALIAS_SETTER = """
enum bgp_cfg_result fx_alias_set(struct bgp *bgp, uint32_t *p, uint32_t value)
{
	*p = 7;
	fx_record(bgp, value);
	return BGP_CFG_OK;
}
"""


def run(tmp_path, capsys, edits=(), handlers="fx_metric", append=None):
    """Build the two trees, change the new one, run the gate's entry point."""
    for side in ("old", "new"):
        shutil.copytree(os.path.join(HERE, "fixtures", "common"), tmp_path / side)
        shutil.copytree(
            os.path.join(HERE, "fixtures", side), tmp_path / side, dirs_exist_ok=True
        )
    for path, was, now in edits:
        text = (tmp_path / "new" / path).read_text()
        assert text.count(was) == 1, "the edit of %s must apply once" % path
        (tmp_path / "new" / path).write_text(text.replace(was, now))
    for path, text in (append or {}).items():
        with open(tmp_path / "new" / path, "a") as f:
            f.write(text)
    status = gate.main(
        [
            "--old-dir",
            str(tmp_path / "old"),
            "--new-dir",
            str(tmp_path / "new"),
            "--handlers",
            handlers,
            "--json",
        ]
    )
    return status, json.loads(capsys.readouterr().out)


def rejected(report, status, handler, check, *texts):
    """The handler went to the reader at check, and at no other check."""
    h = report["handlers"][handler]
    assert status == 1 and h["verdict"] == "reader"
    assert h["failed"] == [check], h["reason"]
    # the checks before the named one were reached and passed
    before = gate.CHECKS[: gate.CHECKS.index(check)]
    assert [c for c in before if c not in h["passed"]] == [], h
    for text in texts:
        assert text in h["details"][check], h["details"][check]


def test_accepted(tmp_path, capsys):
    status, report = run(tmp_path, capsys)
    h = report["handlers"]["fx_metric"]
    assert report["range"] == []
    assert h["verdict"] == "no finding" and h["passed"] == list(gate.CHECKS)
    assert status == 0 and report["ok"]


def test_afi_ip_for_an_ipv6_command(tmp_path, capsys):
    edits = [(VTY, SET_CALL, SET_CALL.replace("AFI_IP6", "AFI_IP"))]
    status, report = run(tmp_path, capsys, edits)
    rejected(
        report,
        status,
        "fx_metric",
        "round-trip",
        "`metric [ AFI_IP6 ] = metric` against the moved code",
        "`metric [ AFI_IP ] = metric`",
    )


def test_second_setter_call(tmp_path, capsys):
    status, report = run(tmp_path, capsys, [(VTY, SET_CALL, SET_CALL + SET_CALL)])
    h = report["handlers"]["fx_metric"]
    assert status == 1 and h["failed"] == ["wrapper"] and "registration" in h["passed"]
    assert "3 statements" in h["details"]["wrapper"]
    assert (
        "'fx_metric_set_check', 'fx_metric_set', 'fx_metric_set'"
        in h["details"]["wrapper"]
    )


def test_dropped_statement(tmp_path, capsys):
    now = SETTER.replace("\tfx_refresh(bgp, afi);\n", "")
    status, report = run(tmp_path, capsys, [(CFG, SETTER, now)])
    rejected(
        report,
        status,
        "fx_metric",
        "round-trip",
        "`5 ; fx_refresh ( bgp ,` against the moved code",
        "`5 ; } return CMD_SUCCESS ;`",
    )


def test_two_statements_swapped(tmp_path, capsys):
    now = SETTER.replace(
        "\tbgp->metric[afi] = metric + 5;\n\tfx_refresh(bgp, afi);\n",
        "\tfx_refresh(bgp, afi);\n\tbgp->metric[afi] = metric + 5;\n",
    )
    status, report = run(tmp_path, capsys, [(CFG, SETTER, now)])
    rejected(
        report,
        status,
        "fx_metric",
        "round-trip",
        "`CMD_WARNING_CONFIG_FAILED ; bgp -> metric [` against the moved code",
        "`CMD_WARNING_CONFIG_FAILED ; fx_refresh ( bgp ,`",
    )


def test_changed_constant(tmp_path, capsys):
    status, report = run(tmp_path, capsys, [(CFG, "metric + 5", "metric + 6")])
    rejected(
        report, status, "fx_metric", "round-trip", "`metric + 5 ;", "`metric + 6 ;"
    )


def test_changed_result_mapping(tmp_path, capsys):
    edits = [(CFG, "return BGP_CFG_WARNED;", "return BGP_CFG_REFUSED;")]
    status, report = run(tmp_path, capsys, edits)
    h = report["handlers"]["fx_metric"]
    assert status == 1 and h["failed"] == ["result-mapping"]
    # the round trip is where the other result showed, every check before it passed
    assert h["skipped"] == ["round-trip"]
    assert h["passed"][:6] == list(gate.CHECKS[:6])
    assert "return CMD_WARNING ;" in h["details"]["result-mapping"]
    assert "return CMD_WARNING_CONFIG_FAILED ;" in h["details"]["result-mapping"]


def test_set_and_unset_swapped(tmp_path, capsys):
    now = """	if (no) {
		ret = fx_metric_set_check(bgp, &out);
		if (ret == BGP_CFG_OK)
			ret = fx_metric_set(bgp, AFI_IP6, metric);
	} else {
		ret = fx_metric_unset(bgp, AFI_IP6);
	}
"""
    status, report = run(tmp_path, capsys, [(VTY, DISPATCH, now)])
    rejected(
        report,
        status,
        "fx_metric",
        "round-trip",
        "`bgp -> metric [ AFI_IP6 ]` against the moved code",
        "`bgp -> frozen ) return CMD_WARNING_CONFIG_FAILED`",
    )


def test_uint32_argument_into_uint16_parameter(tmp_path, capsys):
    edits = [
        (CFG, "afi_t afi, uint32_t metric)", "afi_t afi, uint16_t metric)"),
        (CFG_H, "afi_t afi, uint32_t metric)", "afi_t afi, uint16_t metric)"),
    ]
    status, report = run(tmp_path, capsys, edits)
    rejected(
        report,
        status,
        "fx_metric",
        "types",
        "argument 3 `metric` has type `uint32_t`, parameter `metric` has type `uint16_t`",
    )


def test_aliased_by_value_move(tmp_path, capsys):
    """
    The old body writes 7 through p and then records value. The setter gets
    p and a copy of value, so it records 1. Types and tokens are equal.
    """
    status, report = run(
        tmp_path,
        capsys,
        [(VTY, ALIAS_OLD, ALIAS_NEW)],
        handlers="fx_metric,fx_alias",
        append={CFG: ALIAS_SETTER},
    )
    assert report["handlers"]["fx_metric"]["verdict"] == "no finding"
    rejected(report, status, "fx_alias", "values", "the address of `value` is taken")
    # every other check passes, the round trip and the types included
    assert report["handlers"]["fx_alias"]["passed"] == [
        c for c in gate.CHECKS if c != "values"
    ]


def test_moved_log_goes_to_the_reader(tmp_path, capsys):
    was = "\tfx_refresh(bgp, afi);\n\treturn BGP_CFG_OK;\n}\n\nenum bgp_cfg_result fx_metric_set_check"
    now = was.replace(
        "\tfx_refresh", '\tzlog_debug("%s: cleared", __func__);\n\tfx_refresh'
    )
    status, report = run(tmp_path, capsys, [(CFG, was, now)])
    h = report["handlers"]["fx_metric"]
    assert status == 1 and "source-sensitive" in h["failed"]
    assert "zlog_debug > _zlog_ecref uses __FILE__" in h["details"]["source-sensitive"]
    assert "uses __func__" in h["details"]["source-sensitive"]
    assert [x["function"] for x in h["logs"]] == ["fx_metric_unset"]


def test_message_goes_to_the_reader(tmp_path, capsys):
    was = "\tif (bgp->frozen)\n\t\treturn BGP_CFG_REFUSED;\n"
    now = '\tif (bgp->frozen) {\n\t\tbgp_cfg_out_add(out, "frozen\\n");\n\t\treturn BGP_CFG_REFUSED;\n\t}\n'
    status, report = run(tmp_path, capsys, [(CFG, was, now)])
    h = report["handlers"]["fx_metric"]
    assert status == 1 and "message" in h["failed"]


def test_static_helper_of_the_same_name(tmp_path, capsys):
    """fx_note() is static in the handler file, the new file has another one."""
    edits = [
        (
            CFG,
            "enum bgp_cfg_result fx_metric_unset",
            "static void fx_note(struct bgp *bgp)\n{\n}\n\nenum bgp_cfg_result fx_metric_unset",
        ),
        (
            CFG,
            "\tbgp->metric[afi] = 0;\n",
            "\tbgp->metric[afi] = 0;\n\tfx_note(bgp);\n",
        ),
    ]
    status, report = run(tmp_path, capsys, edits)
    h = report["handlers"]["fx_metric"]
    assert status == 1 and "names" in h["failed"]
    assert (
        "`fx_note` is static or a macro of the old handler file"
        in h["details"]["names"]
    )


def test_unaudited_callee_of_a_check(tmp_path, capsys):
    was = "\tif (bgp->frozen)\n\t\treturn BGP_CFG_REFUSED;\n"
    now = "\tif (fx_peek(bgp))\n\t\treturn BGP_CFG_REFUSED;\n"
    status, report = run(tmp_path, capsys, [(CFG, was, now)])
    h = report["handlers"]["fx_metric"]
    assert status == 1 and "callees" in h["failed"]
    assert "fx_peek is not on the audited list" in h["details"]["callees"]
    assert report["subjects"]["fx_metric_set_check"] != []


def test_range_violations(tmp_path, capsys):
    edits = [
        (VTY, "\tfx_record(bgp, 0);\n", "\tfx_record(bgp, 1);\n"),
        (
            CFG,
            "#include <zebra.h>\n",
            '#include <zebra.h>\n#include "vty.h"\nstruct vty *fx_vty;\n',
        ),
        ("bgpd/fx.h", "extern bool fx_peek", "extern int fx_peek"),
    ]
    status, report = run(tmp_path, capsys, edits)
    text = "\n".join(report["range"])
    assert status == 1 and not report["ok"]
    assert "bgpd/bgp_vty.c changed outside the claimed handlers" in text
    assert "bgpd/fx_cfg.c: vty identifier at line" in text
    assert "bgpd/fx.h changed, a mechanical move changes" in text
    # the range does not suppress the verdict of the handler
    assert report["handlers"]["fx_metric"]["failed"] == []


def test_registration(tmp_path, capsys):
    status, report = run(
        tmp_path, capsys, [(VTY, '"[no] fx ipv6 cost"', '"[no] fx ipv6 costs"')]
    )
    h = report["handlers"]["fx_metric"]
    assert status == 1 and h["failed"] == ["registration"]
    assert "ALIAS" in h["details"]["registration"]


@pytest.mark.parametrize(
    "cmd, want",
    [
        (
            "[no] sid vpn export <(1-4294967295)$sid_idx|auto$sid_auto|explicit$sid_explicit X:X::X:X$sid_value>",
            {
                "no": "const char *",
                "sid_idx": "int64_t",
                "sid_idx_str": "const char *",
                "sid_auto": "const char *",
                "sid_explicit": "const char *",
                "sid_value": "struct in6_addr",
                "sid_value_str": "const char *",
            },
        ),
        (
            "[no] nexthop vpn export [<A.B.C.D|X:X::X:X>$nexthop_su]",
            {
                "no": "const char *",
                "nexthop_su": "const union sockunion *",
                "nexthop_su_str": "const char *",
            },
        ),
        # a name the text of another token can give as well stays unknown
        ("neighbor A.B.C.D$neighbor", {}),
        ("show thing [<A.B.C.D [json]>$addr]", {}),
    ],
)
def test_defpy_bindings(cmd, want):
    assert gate.defpy_bindings(cmd)[0] == want
