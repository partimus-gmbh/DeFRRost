# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Tests of sites.py and runtime.py on small test programs. python3 -m
pytest.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import runtime  # noqa: E402
import sites  # noqa: E402

START = {
    "r1": (
        "router bgp 65001\n"
        " neighbor 10.0.0.2 remote-as 65002\n"
        " address-family ipv4 unicast\n"
        "  network 10.0.0.0/24\n"
        " exit-address-family\n"
    )
}

HEAD = (
    "import os\n"
    "from lib.topogen import get_topogen\n"
    "\n"
    "\n"
    "def setup_module(mod):\n"
    "    pass\n"
    "\n"
    "\n"
)


def convert(body, start=START):
    return runtime.convert_program(HEAD + body, start)


def reasons(pres):
    return [r[2] for r in pres.refusals]


def test_vtysh_cmd_with_one_bgp_line_becomes_edit_ok():
    pres = convert(
        "def test_shut():\n"
        "    tgen = get_topogen()\n"
        '    r1 = tgen.gears["r1"]\n'
        "    r1.vtysh_cmd(\n"
        '        """\n'
        "        configure terminal\n"
        "        router bgp 65001\n"
        "         neighbor 10.0.0.2 shutdown\n"
        '        """\n'
        "    )\n"
        "    assert True\n"
    )
    assert not pres.refusals
    assert pres.src == HEAD.replace(
        "from lib.topogen import get_topogen\n",
        "from lib.topogen import get_topogen\n" "from lib.mgmt_edit import edit_ok\n",
    ) + (
        "def test_shut():\n"
        "    tgen = get_topogen()\n"
        '    r1 = tgen.gears["r1"]\n'
        '    edit_ok(r1, "merge", "/frr-bgp:bgp", {"frr-bgp:bgp": {"neighbor": '
        '[{"address": "10.0.0.2", "admin-state": "disable"}]}})\n'
        "    assert True\n"
    )


def test_snippets_of_a_module_run_in_order_of_the_source():
    pres = convert(
        "def test_a():\n"
        '    get_topogen().gears["r1"].vtysh_cmd("configure terminal\\n'
        'router bgp 65001\\nneighbor 10.0.0.3 remote-as 3")\n'
        "\n"
        "\n"
        "def test_b():\n"
        '    get_topogen().gears["r1"].vtysh_cmd("configure terminal\\n'
        'router bgp 65001\\nno neighbor 10.0.0.3")\n'
    )
    assert not pres.refusals
    assert (
        'edit_ok(get_topogen().gears["r1"], "delete", '
        "\"/frr-bgp:bgp/neighbor[address='10.0.0.3']\")" in pres.src
    )
    assert [s[2] for s in pres.sites] == ["converted", "converted"]


def test_several_edits_become_one_commit():
    pres = convert(
        "def test_a():\n"
        '    r1 = get_topogen().gears["r1"]\n'
        '    r1.vtysh_cmd("configure terminal\\nrouter bgp 65001\\n'
        "address-family ipv4 unicast\\nno network 10.0.0.0/24\\n"
        'network 10.1.0.0/24")\n'
    )
    assert 'edits_ok(r1, [("delete"' in pres.src
    assert "from lib.mgmt_edit import edits_ok\n" in pres.src


def test_other_lines_stay_in_a_classic_call_around_the_edits():
    pres = convert(
        "def test_a():\n"
        '    r1 = get_topogen().gears["r1"]\n'
        "    r1.vtysh_cmd(\n"
        '        """\n'
        "        configure terminal\n"
        "        ip route 10.5.0.0/16 Null0\n"
        "        router bgp 65001\n"
        "         address-family ipv4 unicast\n"
        "          redistribute static\n"
        "        end\n"
        "        clear bgp *\n"
        '        """\n'
        "    )\n"
    )
    assert not pres.refusals
    body = pres.src.split("def test_a():\n")[1]
    lines = body.split("\n")
    assert lines[1].startswith('    r1.vtysh_cmd("""')
    assert "ip route 10.5.0.0/16 Null0" in lines[3]
    assert "edit_ok(r1" in body.split('"""')[2].split("\n")[1]
    assert body.rstrip().endswith('end\n        clear bgp *\n        """)')


def test_a_snippet_without_bgp_is_left_alone():
    body = (
        "def test_a():\n"
        '    r1 = get_topogen().gears["r1"]\n'
        '    r1.vtysh_cmd("configure terminal\\nip route 10.5.0.0/16 Null0")\n'
    )
    pres = convert(body)
    assert pres.src == HEAD + body
    assert [s[2] for s in pres.sites] == ["no-bgp"]


def test_a_no_form_that_undoes_nothing_goes_with_its_line():
    pres = convert(
        "def test_a():\n"
        '    r1 = get_topogen().gears["r1"]\n'
        '    r1.vtysh_cmd("configure terminal\\nrouter bgp 65001\\n'
        'no neighbor 10.0.0.9")\n'
        "    assert True\n"
    )
    assert (
        pres.src == HEAD + "def test_a():\n"
        '    r1 = get_topogen().gears["r1"]\n' + ("    assert True\n")
    )


def test_a_snippet_in_a_loop_is_refused():
    pres = convert(
        "def test_a():\n"
        "    for name in ['r1']:\n"
        '        get_topogen().gears["r1"].vtysh_cmd("configure terminal\\n'
        'router bgp 65001\\nbgp router-id 1.1.1.1")\n'
    )
    assert reasons(pres) == [runtime.REASON_ORDER + ": in a loop"]


def test_a_snippet_in_a_helper_is_refused():
    pres = convert(
        "def _set(r):\n"
        '    r.vtysh_cmd("configure terminal\\nrouter bgp 65001\\n'
        'bgp router-id 1.1.1.1")\n'
    )
    assert reasons(pres) == [runtime.REASON_ORDER + ": in a helper function"]


def test_a_snippet_built_by_formatting_is_refused():
    pres = convert(
        "def test_a():\n"
        '    r1 = get_topogen().gears["r1"]\n'
        '    r1.vtysh_cmd("configure terminal\\nrouter bgp {}\\n'
        'bgp router-id 1.1.1.1".format(65001))\n'
    )
    assert reasons(pres) == [runtime.REASON_ORDER + ": the text is built at run time"]


def test_bgp_lines_handed_to_a_helper_are_refused():
    pres = convert(
        "def _configure(router, lines):\n"
        "    router.vtysh_cmd('\\n'.join(['configure terminal'] + lines))\n"
        "\n"
        "\n"
        "def test_a():\n"
        '    _configure(get_topogen().gears["r1"], ["router bgp 65001", '
        '"bgp router-id 1.1.1.1"])\n'
    )
    assert runtime.REASON_TEXT + (
        ": BGP configuration passed to a helper function"
    ) in reasons(pres)


def test_the_output_of_a_snippet_used_is_refused():
    pres = convert(
        "def test_a():\n"
        '    r1 = get_topogen().gears["r1"]\n'
        '    out = r1.vtysh_cmd("configure terminal\\nrouter bgp 65001\\n'
        'bgp router-id 1.1.1.1")\n'
    )
    assert reasons(pres) == [runtime.REASON_ORDER + ": the result of the call is used"]


def test_a_restart_after_a_change_is_refused():
    pres = convert(
        "def test_a():\n"
        '    r1 = get_topogen().gears["r1"]\n'
        '    r1.vtysh_cmd("configure terminal\\nrouter bgp 65001\\n'
        'bgp router-id 1.1.1.1")\n'
        "\n"
        "\n"
        "def test_b():\n"
        '    kill_router_daemons(get_topogen(), "r1", ["bgpd"])\n'
    )
    assert reasons(pres) == [runtime.REASON_RESTART]


def test_shell_vtysh_and_raw_config_forms():
    found, loose = sites.find(
        "def test_a():\n"
        '    r1 = get_topogen().gears["r1"]\n'
        '    r1.cmd(\'vtysh -c "configure terminal" -c "router bgp 1" '
        '-c "bgp router-id 1.1.1.1"\')\n'
        "    apply_raw_config(tgen, {'r2': {'raw_config': ['router bgp 2', "
        "'bgp router-id 2.2.2.2']}})\n"
    )
    assert not loose
    assert [(s.form, s.routers, s.reason) for s in found] == [
        (
            "cmd(vtysh -c)",
            {"r1": ["configure terminal", "router bgp 1", "bgp router-id 1.1.1.1"]},
            None,
        ),
        (
            "apply_raw_config",
            {
                "r2": [
                    "configure terminal",
                    "router bgp 2",
                    "bgp router-id 2.2.2.2",
                ]
            },
            None,
        ),
    ]


def test_messages_and_exec_commands_are_not_configuration():
    found, loose = sites.find(
        "def test_a():\n"
        '    r1 = get_topogen().gears["r1"]\n'
        '    r1.vtysh_cmd("clear bgp *")\n'
        '    step("neighbor 10.0.0.2 goes down")\n'
        '    assert ok, "router bgp did not converge"\n'
    )
    assert found == [] and loose == []


def test_a_show_command_built_at_run_time_is_no_site():
    found, loose = sites.find(
        "def test_a():\n"
        '    r1 = get_topogen().gears["r1"]\n'
        '    r1.vtysh_cmd("show bgp neighbor {} json".format(PEER))\n'
        '    r1.vtysh_cmd("configure terminal\\nip route {} Null0".format(P))\n'
    )
    assert found == [] and loose == []
