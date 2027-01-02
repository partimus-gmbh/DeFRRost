# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
"""
The suite layer's tests: the start of bgpd in a test program and the
per-daemon files. No FRR, no daemon.

    python3 -m pytest -q tools/bgp-convert/test_suite.py
"""

import ast
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import runtime  # noqa: E402
import sites  # noqa: E402
import suite  # noqa: E402


def test_start_of_bgpd_in_a_test_program():
    src = (
        "router.load_frr_config()\n"
        'r.load_frr_config(os.path.join(CWD, "r1/frr.conf"))\n'
        "r.load_config(TopoRouter.RD_BGP, os.path.join(CWD, f))\n"
        'r.load_config(TopoRouter.RD_BGP, f, "-M snmp")\n'
        'r.load_frr_config(daemons=["zebra", "bgpd"])\n'
        "r.load_config(TopoRouter.RD_ZEBRA, f)\n"
    )
    new, problems = suite.model_start(src, False)
    assert problems == []
    assert new == (
        'router.load_frr_config(extra_daemons=[("bgpd", "--model")])\n'
        'r.load_frr_config(os.path.join(CWD, "r1/frr.conf"), extra_daemons=[("bgpd", "--model")])\n'
        'r.load_config(TopoRouter.RD_BGP, os.path.join(CWD, f), "--model")\n'
        'r.load_config(TopoRouter.RD_BGP, f, "-M snmp --model")\n'
        'r.load_frr_config(daemons=["zebra", ("bgpd", "--model")])\n'
        "r.load_config(TopoRouter.RD_ZEBRA, f)\n"
    )


def test_a_start_it_cannot_rewrite_is_reported():
    new, problems = suite.model_start("r.load_config(daemon, path)\n", True)
    assert problems and "variable" in problems[0][1]


def test_a_per_daemon_suite_moves_bgp_into_zebra_conf(tmp_path):
    r1 = tmp_path / "s" / "r1"
    r1.mkdir(parents=True)
    (r1 / "zebra.conf").write_text("interface r1-eth0\n ip address 10.0.0.1/24\n")
    (r1 / "bgpd.conf").write_text(
        "debug bgp updates\nrouter bgp 1\n neighbor 10.0.0.2 remote-as 2\n"
    )
    (tmp_path / "s" / "test_s.py").write_text("r.load_config(TopoRouter.RD_BGP, f)\n")
    sres = suite.convert_suite(str(tmp_path / "s"))
    assert sres.ok, sres.refusals
    assert sres.outputs["r1/bgpd.conf"] == "debug bgp updates\n"
    zebra = sres.outputs["r1/zebra.conf"]
    assert zebra.startswith("interface r1-eth0\n ip address 10.0.0.1/24\n!\n")
    assert json.loads(zebra.split("\nyang-config json\n")[1])["frr-services:services"][
        "l3vpn"
    ] == [
        {
            "name": "default",
            "frr-bgp:bgp": {
                "autonomous-system": 1,
                "neighbor": [{"address": "10.0.0.2", "remote-as": 2}],
            },
        }
    ]
    assert (
        sres.outputs["test_s.py"] == 'r.load_config(TopoRouter.RD_BGP, f, "--model")\n'
    )


INTEGRATED = (
    "interface r1-eth0\n ip address 10.0.0.1/24\n!\n"
    "router bgp 1\n neighbor 10.0.0.2 remote-as 2\n"
)
START_PROGRAM = (
    "def setup_module(mod):\n"
    '    r.load_frr_config(os.path.join(CWD, "r1/frr.conf"))\n'
    "\n\n"
    "def test_load():\n"
)


def _suite(tmp_path, files, body):
    root = tmp_path / "s"
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    (root / "test_s.py").write_text(START_PROGRAM + body)
    return suite.convert_suite(str(root))


def _load_refusals(sres):
    return [r for r in sres.refusals if "loaded by vtysh" in r[3]]


def test_a_rewritten_per_daemon_file_loaded_by_vtysh_after_a_change_is_refused(
    tmp_path,
):
    sres = _suite(
        tmp_path,
        {
            "r1/zebra.conf": "interface r1-eth0\n ip address 10.0.0.1/24\n",
            "r1/bgpd.conf": "router bgp 1\n neighbor 10.0.0.2 remote-as 2\n",
        },
        '    tgen.gears["r1"].vtysh_cmd("configure terminal\\nrouter bgp 1\\n'
        'neighbor 10.0.0.3 remote-as 3")\n'
        '    tgen.net["r1"].cmd("vtysh -f {}".format('
        'os.path.join(CWD, "r1/bgpd.conf")))\n',
    )
    assert not sres.ok
    assert [(r[0], r[1]) for r in _load_refusals(sres)] == [("test_s.py", 7)]


def test_the_installed_integrated_file_loaded_after_a_change_is_refused(tmp_path):
    sres = _suite(
        tmp_path,
        {"r1/frr.conf": INTEGRATED},
        '    tgen.gears["r1"].vtysh_cmd("configure terminal\\nrouter bgp 1\\n'
        'neighbor 10.0.0.3 remote-as 3")\n'
        '    r1.run("vtysh -b -f /etc/frr/frr.conf >/dev/null 2>&1 || true")\n',
    )
    assert _load_refusals(sres)


def test_a_start_file_loaded_by_a_program_without_run_time_bgp_is_kept(tmp_path):
    # the model holds the file's section at the load: loading it again
    # changes nothing, as the classic lines change nothing
    sres = _suite(
        tmp_path,
        {"r1/frr.conf": INTEGRATED},
        '    r1.run("vtysh -b -f /etc/frr/frr.conf >/dev/null 2>&1 || true")\n',
    )
    assert sres.ok, sres.refusals
    assert "vtysh -b -f /etc/frr/frr.conf" in sres.outputs["test_s.py"]


def test_a_start_file_rewritten_at_run_time_and_loaded_is_refused(tmp_path):
    sres = _suite(
        tmp_path,
        {"r1/frr.conf": INTEGRATED},
        "    r1.run(\"sed -i -e '/^ network 10.0.0.0.24$/d' /etc/frr/frr.conf\")\n"
        '    r1.run("vtysh -b -f /etc/frr/frr.conf >/dev/null 2>&1 || true")\n',
    )
    assert [(r[0], r[1]) for r in _load_refusals(sres)] == [("test_s.py", 7)]


def test_a_file_of_a_router_with_two_bgp_files_loaded_by_vtysh_is_refused(tmp_path):
    sres = _suite(
        tmp_path,
        {
            "r1/frr.conf": INTEGRATED,
            "r1/frr_up.conf": INTEGRATED + " neighbor 10.0.0.2 timers connect 1\n",
        },
        '    r1.run("vtysh -f {}/r1/frr_up.conf".format(CWD))\n',
    )
    assert _load_refusals(sres)


def test_a_file_loaded_by_vtysh_not_known_from_the_source_is_refused(tmp_path):
    sres = _suite(
        tmp_path,
        {"r1/frr.conf": INTEGRATED},
        '    cmd = f"vtysh -f {source_config}"\n    r1.cmd(cmd)\n',
    )
    assert _load_refusals(sres)


def test_a_file_with_bgp_loaded_by_vtysh_is_refused_unconverted(tmp_path):
    sres = _suite(
        tmp_path,
        {
            "r1/frr.conf": INTEGRATED,
            "r1/frr.conf.after": "router bgp 1\n neighbor 10.0.0.3 remote-as 3\n",
        },
        '    r1.cmd("vtysh -f {}/r1/frr.conf.after".format(CWD))\n',
    )
    assert _load_refusals(sres)


def test_a_file_without_bgp_loaded_by_vtysh_is_kept(tmp_path):
    sres = _suite(
        tmp_path,
        {
            "r1/frr.conf": INTEGRATED,
            "r1/ospfd.conf.after": "router ospf\n network 10.0.0.0/24 area 0\n",
        },
        '    tgen.net["r1"].cmd("vtysh -f {}/r1/ospfd.conf.after".format(CWD))\n',
    )
    assert sres.ok, sres.refusals


def test_vtysh_file_loads_in_every_string_form_are_found():
    src = (
        "def test_x():\n"
        '    step("vtysh -f replays the file")\n'
        '    r1.cmd("vtysh -f %s" % os.path.join(CWD, "r1/frr.conf"))\n'
        '    r1.run("vtysh -b")\n'
        '    r1.cmd("vtysh --inputfile {}/r2/bgpd.conf".format(CWD))\n'
        "    r1.cmd(\"vtysh -c 'show bgp summary'\")\n"
    )
    assert sites.config_loads(src) == [
        (3, ["frr.conf"]),
        (4, []),
        (5, ["bgpd.conf"]),
    ]


def test_bgpd_in_a_daemons_list_starts_in_model_mode_in_every_form():
    src = (
        "r.load_frr_config(f, [(TopoRouter.RD_ZEBRA, None), (TopoRouter.RD_BGP, None)])\n"
        "r.load_frr_config(f, daemons=[TopoRouter.RD_BGP])\n"
        'r.load_frr_config(f, [("bgpd", "-M snmp")])\n'
        'r.load_frr_config(f, ["zebra", ("bgpd", None)])\n'
        'r.load_frr_config(f, ["zebra", "ospfd"])\n'
    )
    new, problems = suite.model_start(src, False)
    assert problems == []
    assert new == (
        "r.load_frr_config(f, [(TopoRouter.RD_ZEBRA, None), "
        '(TopoRouter.RD_BGP, "--model")])\n'
        'r.load_frr_config(f, daemons=[(TopoRouter.RD_BGP, "--model")])\n'
        'r.load_frr_config(f, [("bgpd", "-M snmp --model")])\n'
        'r.load_frr_config(f, ["zebra", ("bgpd", "--model")])\n'
        'r.load_frr_config(f, ["zebra", "ospfd"])\n'
    )


def test_bgpd_starts_in_model_mode_beside_extra_daemons():
    src = (
        'r.load_frr_config("frr.conf", extra_daemons=["bfdd"])\n'
        "r.load_frr_config(f, extra_daemons=[])\n"
        'r.load_frr_config(f, extra_daemons=["bfdd", "bgpd"])\n'
        'r.load_frr_config(f, extra_daemons=[(TopoRouter.RD_BGP, "-M bmp")])\n'
        'r.load_frr_config(f, ["zebra", "bgpd"], extra_daemons=["bfdd"])\n'
    )
    new, problems = suite.model_start(src, False)
    assert problems == []
    assert new == (
        'r.load_frr_config("frr.conf", extra_daemons=["bfdd", ("bgpd", "--model")])\n'
        'r.load_frr_config(f, extra_daemons=[("bgpd", "--model")])\n'
        'r.load_frr_config(f, extra_daemons=["bfdd", ("bgpd", "--model")])\n'
        'r.load_frr_config(f, extra_daemons=[(TopoRouter.RD_BGP, "-M bmp --model")])\n'
        'r.load_frr_config(f, ["zebra", ("bgpd", "--model")], extra_daemons=["bfdd"])\n'
    )


def test_bgpd_already_in_model_mode_is_left_as_it_is():
    src = (
        'r.load_frr_config(f, extra_daemons=[("bgpd", "--model -M bmp")])\n'
        'r.load_frr_config(f, [(TopoRouter.RD_BGP, "-M bmp --model")])\n'
    )
    new, problems = suite.model_start(src, False)
    assert problems == []
    assert new == src


def test_extra_daemons_not_a_list_are_reported():
    new, problems = suite.model_start(
        "r.load_frr_config(f, extra_daemons=more)\n", False
    )
    assert problems and "extra_daemons not a list" in problems[0][1]


def test_bgpd_in_a_daemons_list_with_options_not_a_string_is_reported():
    new, problems = suite.model_start(
        "r.load_frr_config(f, [(TopoRouter.RD_BGP, opts)])\n", False
    )
    assert problems and "options not a string" in problems[0][1]
    new, problems = suite.model_start("r.load_frr_config(f, daemon_list)\n", False)
    assert problems and "daemons" in problems[0][1]


def test_bgp_text_looked_for_in_the_running_configuration_is_found():
    src = (
        "def test_x():\n"
        '    output = r3.vtysh_cmd("write terminal")\n'
        '    if "neighbor PG graceful-restart" not in output:\n'
        "        return 1\n"
        '    running = r1.vtysh_cmd("show running-config")\n'
        '    assert "  rt vpn both 65000:100\\n" in running\n'
        '    assert re.search(r"redistribute connected", running)\n'
        '    WANT = "router bgp 65001 vrf RED"\n'
        "    assert WANT in running\n"
    )
    assert [lineno for lineno, _ in sites.running_config_checks(src)] == [3, 6, 7, 9]


def test_every_instance_line_the_tool_converts_is_a_bgp_line_to_look_for():
    lines = (
        "nexthop prefer-global",
        "advertisement-delay 20",
        "use-underlays-nexthop-weight",
        "coalesce-time 100",
        "update-delay 10",
    )
    src = 'def test_x():\n    out = r1.vtysh_cmd("show running-config")\n' + "".join(
        '    assert "%s" in out\n' % line for line in lines
    )
    assert [n for n, _ in sites.running_config_checks(src)] == [3, 4, 5, 6, 7]


def test_other_text_looked_for_in_the_running_configuration_is_no_check():
    src = (
        "def test_x():\n"
        '    output = r1.vtysh_cmd("show running-config")\n'
        '    assert "ip mroute r1-eth1 239.9.9.9 10.0.0.9" in output\n'
        '    assert "debug agentx" in output\n'
        '    step("neighbor PG graceful-restart is in show running-config")\n'
    )
    assert sites.running_config_checks(src) == []
    src = 'def test_x():\n    assert "neighbor PG graceful-restart" in out\n'
    assert sites.running_config_checks(src) == []


def test_a_program_looking_for_bgp_in_the_running_configuration_is_refused(
    tmp_path,
):
    sres = _suite(
        tmp_path,
        {"r1/frr.conf": INTEGRATED},
        '    out = r1.vtysh_cmd("show running-config")\n'
        '    assert "neighbor 10.0.0.2 remote-as 2" in out\n',
    )
    assert [r[3] for r in sres.refusals] == [suite.RUNNING_CONFIG_REASON]


def test_bgp_text_in_a_regular_expression_on_the_running_configuration_is_found():
    src = (
        "def test_x():\n"
        '    cfg = r1.vtysh_cmd("show running-config")\n'
        '    assert re.search(r"address-family\\s+ipv4\\s+unreachability", cfg)\n'
        '    assert re.search(r"neighbor\\s+192\\.168\\.12\\.2\\s+activate", cfg)\n'
        '    assert re.findall(r"^\\s*router\\s+bgp\\s+\\d+", cfg, re.M)\n'
        '    assert re.search(r"(?:interface|neighbor)\\s+\\S+\\s+remote-as", cfg)\n'
        '    PEER = re.compile(r"neighbor\\s+10\\.0\\.0\\.2\\s+bfd")\n'
        "    assert PEER.search(cfg)\n"
    )
    assert [lineno for lineno, _ in sites.running_config_checks(src)] == [
        3,
        4,
        5,
        6,
        7,
    ]


def test_other_text_in_a_regular_expression_on_the_running_configuration_is_no_check():
    src = (
        "def test_x():\n"
        '    cfg = r1.vtysh_cmd("show running-config")\n'
        '    assert re.search(r"ip\\s+route\\s+10\\.0\\.0\\.0/8\\s+Null0", cfg)\n'
        '    assert re.search(r"interface\\s+r1-eth0", cfg)\n'
        '    assert re.search(r"ipv6\\s+address\\s+[0-9a-f:]+/64", cfg)\n'
        '    assert not re.search(r"debug\\s+(zebra|ospf)", cfg)\n'
        '    assert re.search(r"[(", "x") is None\n'
    )
    assert sites.running_config_checks(src) == []
    src = (
        "def test_x():\n"
        '    out = r1.vtysh_cmd("show bgp summary")\n'
        '    assert re.search(r"neighbor\\s+10\\.0\\.0\\.2\\s+activate", out)\n'
    )
    assert sites.running_config_checks(src) == []


def test_a_program_with_bgp_in_a_regular_expression_on_the_running_configuration_is_refused(
    tmp_path,
):
    sres = _suite(
        tmp_path,
        {"r1/frr.conf": INTEGRATED},
        '    cfg = r1.vtysh_cmd("show running-config")\n'
        '    assert re.search(r"neighbor\\s+10\\.0\\.0\\.2\\s+remote-as\\s+2", cfg)\n',
    )
    assert [r[3] for r in sres.refusals] == [suite.RUNNING_CONFIG_REASON]
    sres = _suite(
        tmp_path / "other",
        {"r1/frr.conf": INTEGRATED},
        '    cfg = r1.vtysh_cmd("show running-config")\n'
        '    assert re.search(r"interface\\s+r1-eth0", cfg)\n',
    )
    assert sres.ok


PER_DAEMON = {
    "r1/zebra.conf": "interface r1-eth0\n ip address 10.0.0.1/24\n",
    "r1/bgpd.conf": "router bgp 1\n neighbor 10.0.0.2 remote-as 2\n",
}


def test_a_load_of_an_emptied_file_after_its_instance_goes_is_an_edit(tmp_path):
    sres = _suite(
        tmp_path,
        PER_DAEMON,
        '    tgen.gears["r1"].vtysh_cmd("configure terminal\\nno router bgp 1")\n'
        '    tgen.net["r1"].cmd("vtysh -f {}".format('
        'os.path.join(CWD, "r1/bgpd.conf")))\n',
    )
    assert sres.ok, sres.refusals
    program = sres.outputs["test_s.py"]
    assert "vtysh -f" not in program
    assert program.endswith(
        '    edit_ok(tgen.gears["r1"], "delete", '
        "\"/frr-services:services/l3vpn[name='default']/frr-bgp:bgp\")\n"
        '    edit_ok(tgen.gears["r1"], "merge", "/frr-services:services", '
        '{"frr-services:services": {"l3vpn": [{"name": "default", "frr-bgp:bgp": '
        '{"autonomous-system": 1, "neighbor": [{"address": "10.0.0.2", '
        '"remote-as": 2}]}}]}})\n'
    )


def _two_starts(tmp_path, programs):
    root = tmp_path / "s"
    (root / "r1").mkdir(parents=True)
    (root / "r1" / "frr.conf").write_text(INTEGRATED)
    (root / "r1" / "frr_up.conf").write_text(
        INTEGRATED + " neighbor 10.0.0.2 timers connect 1\n"
    )
    for name, start in programs.items():
        (root / name).write_text(
            "def setup_module(mod):\n"
            "    for router in tgen.routers().values():\n"
            "        router.load_frr_config(%s)\n"
            "\n\n"
            "def test_x():\n"
            '    tgen.gears["r1"].vtysh_cmd("configure terminal\\nrouter bgp 1\\n'
            'neighbor 10.0.0.2 timers connect 1")\n' % start
        )
    return suite.convert_suite(str(root))


def test_a_router_with_two_start_files_starts_from_the_one_its_program_names(
    tmp_path,
):
    sres = _two_starts(
        tmp_path,
        {"test_s.py": '"frr.conf"', "test_s_up.py": '"frr_up.conf"'},
    )
    assert not [r for r in sres.refusals if "two files" in r[3]], sres.refusals
    # the edit sets a timer frr.conf lacks, and changes nothing in frr_up.conf
    assert "edit_ok(" in sres.outputs["test_s.py"]
    assert [r[:2] for r in sres.refusals] == [("test_s_up.py", 7)]


def test_a_router_with_two_start_files_its_program_does_not_name_is_refused(
    tmp_path,
):
    sres = _two_starts(tmp_path, {"test_s.py": "name"})
    assert [r for r in sres.refusals if "two files" in r[3]]


def test_a_load_of_another_routers_emptied_file_is_refused(tmp_path):
    sres = _suite(
        tmp_path,
        PER_DAEMON,
        '    tgen.gears["r2"].vtysh_cmd("configure terminal\\nno router bgp 1")\n'
        '    tgen.net["r2"].cmd("vtysh -f {}".format('
        'os.path.join(CWD, "r1/bgpd.conf")))\n',
    )
    assert _load_refusals(sres)


def test_files_copied_or_loaded_at_run_time_are_found():
    src = (
        "def setup_module(mod):\n"
        '    r1.load_config(TopoRouter.RD_BGP, "r1/bgpd.conf")\n'
        "\n\n"
        "@pytest.fixture(scope='module')\n"
        "def tgen(request):\n"
        '    r1.load_frr_config("r1/frr.conf")\n'
        "\n\n"
        "def test_x():\n"
        '    r1.vtysh_cmd("copy /etc/frr/r1/frr.conf running-config")\n'
        '    r1.load_config(TopoRouter.RD_BGP, "r1/bgpd.conf")\n'
        '    with open(os.path.join(CWD, "r1/frr.conf")) as f:\n'
        "        r1.vtysh_cmd(f.read())\n"
        '    with open(os.path.join(CWD, "expected.json")) as f:\n'
        "        pass\n"
    )
    assert sites.config_loads(src) == [
        (11, ["frr.conf"]),
        (12, ["bgpd.conf"]),
        (13, ["frr.conf"]),
    ]


def test_a_rewritten_file_copied_at_run_time_after_a_change_is_refused(tmp_path):
    sres = _suite(
        tmp_path,
        {"r1/frr.conf": INTEGRATED},
        '    tgen.gears["r1"].vtysh_cmd("configure terminal\\nrouter bgp 1\\n'
        'neighbor 10.0.0.3 remote-as 3")\n'
        '    r1.vtysh_cmd("copy {}/r1/frr.conf running-config".format(CWD))\n',
    )
    assert _load_refusals(sres)


def test_bgpd_loaded_per_daemon_starts_in_model_mode():
    src = (
        'net["r1"].loadConf("bgpd", "{}/r1/bgpd.conf".format(d))\n'
        'net["r1"].loadConf("bgpd")\n'
        'net["r1"].loadConf("zebra", "r1/zebra.conf")\n'
    )
    new, problems = suite.model_start(src, True)
    assert problems == []
    assert new == (
        'net["r1"].loadConf("bgpd", "{}/r1/bgpd.conf".format(d), "--model")\n'
        'net["r1"].loadConf("bgpd", None, "--model")\n'
        'net["r1"].loadConf("zebra", "r1/zebra.conf")\n'
    )


def test_bgpd_loaded_per_daemon_with_options_is_reported():
    new, problems = suite.model_start('r.loadConf("bgpd", f, "-M rpki")\n', True)
    assert problems and "loadConf" in problems[0][1]


def test_strings_a_loop_appends_to_a_show_command_are_no_configuration():
    src = (
        "def test_x():\n"
        '    for arguments in ["neighbor 10.0.0.1 terse", "remote-as 100 terse"]:\n'
        "        out = r.cmd('vtysh -c \"show ip bgp summary ' + arguments + '\"')\n"
        '        if "terse" in arguments:\n'
        '            title = "SUMMARY " + arguments.upper()\n'
    )
    assert _bgp_strings(src) == []


def test_strings_a_loop_sends_as_configuration_are_still_found():
    src = (
        "def test_x():\n"
        '    for line in ["neighbor 10.0.0.1 remote-as 2"]:\n'
        "        r.cmd('vtysh -c \"show ip bgp summary\"')\n"
        "        r.vtysh_cmd(line)\n"
    )
    assert _bgp_strings(src) == ["neighbor 10.0.0.1 remote-as 2"]


def _bgp_strings(src):
    finder = sites._Finder(src)
    finder.visit(ast.parse(src))
    return [node.value for node in finder.bgp_strings]


# --------------------------------------------------------- policy only

PER_DAEMON_PROGRAM = (
    "def setup_module(mod):\n"
    "    r.load_config(TopoRouter.RD_ZEBRA, z)\n"
    "    r.load_config(TopoRouter.RD_BGP, b)\n"
)
POLICY_BGPD = (
    "bgp community-list standard C permit 1:1\n"
    "router bgp 1\n"
    " neighbor 10.0.0.2 remote-as 2\n"
    " neighbor 10.0.0.2 advertise-map A exist-map E\n"
    " neighbor 10.0.0.2 route-map M in\n"
    "!\n"
    "ip prefix-list P seq 5 permit 10.0.0.0/8\n"
    "route-map M permit 10\n"
    " match ip address prefix-list P\n"
    " match community C\n"
    "!\n"
)


def _tree(tmp_path, files, program=PER_DAEMON_PROGRAM):
    root = tmp_path / "s"
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    (root / "test_s.py").write_text(program)
    return suite.convert_suite(str(root))


def _doc(text):
    return json.loads(text.split("\nyang-config json\n")[1])


def test_a_suite_whose_bgp_is_refused_gets_its_policy_converted(tmp_path):
    sres = _tree(
        tmp_path,
        {
            "r1/zebra.conf": "interface r1-eth0\n",
            "r1/bgpd.conf": POLICY_BGPD,
            "r1/ospfd.conf": "router ospf\n redistribute bgp route-map M\n!\n"
            "route-map M permit 10\n match ip address prefix-list P\n match community C\n",
        },
    )
    assert not sres.ok and sres.refusals
    assert sres.state == "policy only"
    pres = sres.policy_only
    assert pres.refusals == []
    assert sres.written == pres.outputs
    # BGP, its lists and every binding stay: bgpd stays classic
    assert pres.outputs["r1/bgpd.conf"] == (
        "bgp community-list standard C permit 1:1\n"
        "router bgp 1\n"
        " neighbor 10.0.0.2 remote-as 2\n"
        " neighbor 10.0.0.2 advertise-map A exist-map E\n"
        " neighbor 10.0.0.2 route-map M in\n"
        "!\n"
        "!\n"
    )
    assert pres.outputs["r1/ospfd.conf"] == (
        "router ospf\n redistribute bgp route-map M\n!\n"
    )
    zebra = pres.outputs["r1/zebra.conf"]
    assert zebra.startswith("interface r1-eth0\n")
    doc = _doc(zebra)
    assert sorted(doc) == ["frr-filter:lib", "frr-route-map:lib"]
    assert [m["name"] for m in doc["frr-route-map:lib"]["route-map"]] == ["M"]
    # the program is not touched
    assert "test_s.py" not in pres.outputs


def test_a_suite_without_bgp_gets_its_policy_converted(tmp_path):
    sres = _tree(
        tmp_path,
        {
            "r1/frr.conf": "hostname r1\nip prefix-list P seq 5 permit 10.0.0.0/8\n"
            "router ospf\n",
        },
    )
    assert not sres.has_bgp
    assert sres.state == "policy only"
    text = sres.written["r1/frr.conf"]
    assert text.split("\nyang-config json\n")[0].startswith(
        "hostname r1\nrouter ospf\n!\n"
    )
    assert _doc(text)["frr-filter:lib"]["prefix-list"][0]["name"] == "P"


def test_a_per_daemon_router_with_policy_and_no_zebra_conf_is_refused(tmp_path):
    sres = _tree(tmp_path, {"r1/ospfd.conf": "access-list A seq 5 permit any\n"})
    assert sres.state == "refused"
    assert sres.policy_only.refusals == [
        ("r1/ospfd.conf", 0, "", suite.NO_ZEBRA_CONF, False)
    ]
    assert sres.written == {}


def test_policy_in_a_file_whose_pairing_is_not_known_is_refused(tmp_path):
    sres = _tree(
        tmp_path,
        {
            "r1/zebra.conf": "!\n",
            "r1/ospfd_v2.conf": "access-list A seq 5 permit any\n",
        },
    )
    assert sres.state == "refused"
    assert [r[:2] + r[3:4] for r in sres.policy_only.refusals] == [
        ("r1/ospfd_v2.conf", 0, suite.UNPAIRED_POLICY)
    ]


def test_a_suite_with_neither_bgp_nor_policy_is_unchanged(tmp_path):
    sres = _tree(tmp_path, {"r1/frr.conf": "hostname r1\n"})
    assert sres.state == "unchanged"
    assert sres.written == {}


def test_a_router_without_bgp_in_a_converted_suite_loses_its_policy(tmp_path):
    sres = _tree(
        tmp_path,
        {
            "r1/zebra.conf": "!\n",
            "r1/bgpd.conf": "router bgp 1\n neighbor 10.0.0.2 remote-as 2\n",
            "r2/zebra.conf": "!\n",
            "r2/ospfd.conf": "router ospf\n!\nroute-map R permit 10\n",
        },
    )
    assert sres.ok, sres.refusals
    assert sres.state == "converted"
    assert sres.outputs["r2/ospfd.conf"] == "router ospf\n!\n"
    assert [
        m["name"]
        for m in _doc(sres.outputs["r2/zebra.conf"])["frr-route-map:lib"]["route-map"]
    ] == ["R"]


def test_policy_joins_a_section_the_file_has_already(tmp_path):
    services = {"frr-services:services": {"l3vpn": [{"name": "default"}]}}
    sres = _tree(
        tmp_path,
        {
            "r1/frr.conf": "access-list A seq 5 permit any\n!\nyang-config json\n"
            + json.dumps(services)
            + "\n",
        },
    )
    assert sres.state == "policy only", sres.policy_only.refusals
    text = sres.written["r1/frr.conf"]
    assert text.split("\nyang-config json\n")[0] == (
        "!\n! BGP is the tree below (bgpd --model).\n!"
    )
    doc = _doc(text)
    assert doc["frr-services:services"] == services["frr-services:services"]
    assert doc["frr-filter:lib"]["access-list"][0]["name"] == "A"


def test_the_summary_names_the_state(tmp_path):
    import convert

    sres = _tree(tmp_path, {"r1/frr.conf": "ip prefix-list P seq 5 permit any\n"})
    summary = convert.summary(sres)
    assert summary["state"] == "policy only"
    assert summary["policy_refusals"] == []


# ------------------------------------------- run-time policy of a suite

POLICY_PROGRAM = (
    "import os\n"
    "from lib.topogen import get_topogen\n"
    "\n"
    "\n"
    "def setup_module(mod):\n"
    "    r.load_config(TopoRouter.RD_ZEBRA, z)\n"
    "    r.load_config(TopoRouter.RD_BGP, b)\n"
    "\n"
    "\n"
    "def test_a():\n"
    '    r1 = get_topogen().gears["r1"]\n'
    "    r1.vtysh_cmd(\n"
    '        """\n'
    "        configure terminal\n"
    "        %s\n"
    '        """\n'
    "    )\n"
)
OSPF_POLICY = "router ospf\n!\nroute-map R permit 10\n set tag 1\n"


def test_a_policy_only_suite_converts_its_run_time_policy(tmp_path):
    sres = _tree(
        tmp_path,
        {"r1/zebra.conf": "!\n", "r1/bgpd.conf": POLICY_BGPD},
        POLICY_PROGRAM % "route-map M deny 20",
    )
    assert sres.state == "policy only", sres.policy_only.refusals
    pres = sres.policy_only
    new = pres.outputs["test_s.py"]
    assert "vtysh_cmd" not in new.split("def test_a():")[1]
    assert '"deny"' in new and '"sequence": 20' in new
    assert [s[0] + s[3] for s in pres.sites] == ["test_s.pyconverted"]
    assert sres.written["test_s.py"] == new


def test_a_policy_only_suite_with_a_run_time_line_it_cannot_map_is_refused(
    tmp_path,
):
    sres = _tree(
        tmp_path,
        {"r1/zebra.conf": "!\n", "r1/bgpd.conf": POLICY_BGPD},
        POLICY_PROGRAM % "access-list A permit tcp any any",
    )
    assert sres.state == "refused"
    assert [r[0] for r in sres.policy_only.refusals] == ["test_s.py"]
    assert sres.written == {}


def test_a_policy_only_suite_starts_from_the_policy_of_every_daemon_file(tmp_path):
    sres = _tree(
        tmp_path,
        {
            "r1/zebra.conf": "!\n",
            "r1/bgpd.conf": POLICY_BGPD,
            "r1/ospfd.conf": OSPF_POLICY,
        },
        POLICY_PROGRAM % "no route-map R permit 10",
    )
    assert sres.state == "policy only", sres.policy_only.refusals
    new = sres.policy_only.outputs["test_s.py"]
    assert "route-map[name='R']/entry[sequence='10']" in new


def test_a_model_suite_starts_from_the_policy_of_every_daemon_file(tmp_path):
    sres = _tree(
        tmp_path,
        {
            "r1/zebra.conf": "!\n",
            "r1/bgpd.conf": "router bgp 1\n neighbor 10.0.0.2 remote-as 2\n",
            "r1/ospfd.conf": OSPF_POLICY,
        },
        POLICY_PROGRAM % "no route-map R permit 10",
    )
    assert sres.ok, sres.refusals
    new = sres.outputs["test_s.py"]
    assert "route-map[name='R']/entry[sequence='10']" in new


# -------------------------------------- a suite converted to a model bgpd

MODEL_PROGRAM = (
    "import os\n"
    "from lib.topogen import get_topogen\n"
    "\n"
    "\n"
    "def setup_module(mod):\n"
    '    r.load_frr_config(f, extra_daemons=[("bgpd", "--model")])\n'
    "\n"
    "\n"
    "def test_a():\n"
    '    r1 = get_topogen().gears["r1"]\n'
    "    r1.vtysh_cmd(\n"
    '        """\n'
    "        configure terminal\n"
    "        %s\n"
    '        """\n'
    "    )\n"
)
MODEL_POLICY = (
    "bgp community-list standard C permit 1:1\n"
    "route-map M permit 10\n"
    " match community C\n"
    "!\n"
)


def _model_frr_conf(policy_text=MODEL_POLICY):
    """An integrated file a conversion made before: BGP in its section,
    its policy text left."""
    import conffile

    new, fres = conffile.convert_text(
        "router bgp 1\n neighbor 10.0.0.2 remote-as 2\n"
        " address-family ipv4 unicast\n  neighbor 10.0.0.2 route-map M in\n"
        "route-map M permit 10\n"
    )
    doc = _doc(new)
    doc.pop("frr-route-map:lib")
    return conffile.with_section("interface lo\n!\n" + policy_text, doc)


def test_a_model_suite_moves_the_lists_of_bgp_into_its_section(tmp_path):
    sres = _tree(
        tmp_path,
        {"r1/frr.conf": _model_frr_conf()},
        MODEL_PROGRAM % "bgp community-list standard D permit 2:2",
    )
    assert sres.state == "policy only", sres.policy_only.refusals
    out = sres.policy_only.outputs
    text = out["r1/frr.conf"]
    assert "community-list" not in text.split("yang-config json")[0]
    doc = _doc(text)
    assert "frr-services:services" in doc
    lists = doc["frr-bgp-policy:bgp-policy"]["community-list"]
    assert [c["name"] for c in lists] == ["C"]
    new = out["test_s.py"]
    assert "vtysh_cmd" not in new.split("def test_a():")[1]
    assert "frr-bgp-policy:bgp-policy" in new and '"name": "D"' in new


def test_a_model_suite_refuses_a_site_that_removes_a_map_its_start_binds(tmp_path):
    sres = _tree(
        tmp_path, {"r1/frr.conf": _model_frr_conf()}, MODEL_PROGRAM % "no route-map M"
    )
    assert sres.state == "refused"
    assert [r[0] for r in sres.policy_only.refusals] == ["test_s.py"]
    assert "route-map M" in sres.policy_only.refusals[0][3]


def test_a_model_suite_refuses_bgp_text_beside_policy_at_run_time(tmp_path):
    import runtime

    sres = _tree(
        tmp_path,
        {"r1/frr.conf": _model_frr_conf()},
        MODEL_PROGRAM
        % "route-map M deny 20\nrouter bgp 1\n neighbor 10.0.0.3 remote-as 3",
    )
    assert sres.state == "refused"
    assert [r[3] for r in sres.policy_only.refusals] == [runtime.REASON_MODEL_START]


def test_a_model_suite_leaves_its_own_bgp_text_at_run_time(tmp_path):
    """The suite's BGP was converted before: BGP text left in it is what
    its programs mean to send a model bgpd (refused lines, for one)."""
    sres = _tree(
        tmp_path,
        {"r1/frr.conf": _model_frr_conf()},
        MODEL_PROGRAM % "router bgp 1\n neighbor 10.0.0.3 remote-as 3",
    )
    assert sres.policy_only.refusals == []
    assert "test_s.py" not in sres.policy_only.outputs


def test_a_suite_starting_bgpd_in_both_modes_refuses_the_lists_of_bgp(tmp_path):
    root = tmp_path / "s"
    (root / "r1").mkdir(parents=True)
    (root / "r1" / "frr.conf").write_text(_model_frr_conf())
    (root / "test_s.py").write_text(MODEL_PROGRAM % "route-map M deny 20")
    (root / "test_t.py").write_text(
        "def setup_module(mod):\n    r.load_frr_config(f)\n"
    )
    sres = suite.convert_suite(str(root))
    assert sres.state == "refused"
    assert [r[3] for r in sres.policy_only.refusals] == [suite.MIXED_MODES]
    (root / "r1" / "frr.conf").write_text(_model_frr_conf("route-map M permit 10\n!\n"))
    sres = suite.convert_suite(str(root))
    assert sres.state == "policy only", sres.policy_only.refusals


# ------------------------------- routers whose files are in other folders

GROUP_PROGRAM = (
    "import os\n"
    "from lib.topogen import get_topogen\n"
    "\n"
    "\n"
    "def setup_module(mod):\n"
    "    r.load_frr_config(os.path.join(CWD, %s, rname, 'frr.conf'))\n"
    "\n"
    "\n"
    "def test_a():\n"
    '    r1 = get_topogen().gears["r1"]\n'
    "    r1.vtysh_cmd(\n"
    '        """\n'
    "        configure terminal\n"
    "        no route-map R permit 10\n"
    '        """\n'
    "    )\n"
)


def _groups(tmp_path, files, group):
    return _tree(tmp_path, files, GROUP_PROGRAM % group)


def test_a_router_in_a_folder_of_its_program_starts_from_its_files(tmp_path):
    files = {
        "a/r1/frr.conf": OSPF_POLICY,
        "b/r1/frr.conf": "router ospf\n!\nroute-map R permit 20\n set tag 2\n",
    }
    sres = _groups(tmp_path, files, '"a"')
    assert sres.state == "policy only", sres.policy_only.refusals
    new = sres.policy_only.outputs["test_s.py"]
    assert "route-map[name='R']/entry[sequence='10']" in new


def test_a_router_whose_folders_agree_needs_no_folder_named(tmp_path):
    files = {"a/r1/frr.conf": OSPF_POLICY, "b/r1/frr.conf": OSPF_POLICY}
    sres = _groups(tmp_path, files, "group")
    assert sres.state == "policy only", sres.policy_only.refusals
    new = sres.policy_only.outputs["test_s.py"]
    assert "route-map[name='R']/entry[sequence='10']" in new


def test_a_router_whose_start_cannot_be_told_refuses_its_sites(tmp_path):
    import runtime

    files = {
        "a/r1/frr.conf": OSPF_POLICY,
        "b/r1/frr.conf": "router ospf\n!\nroute-map R permit 20\n set tag 2\n",
    }
    sres = _groups(tmp_path, files, "group")
    assert sres.state == "refused"
    assert [r[3] for r in sres.policy_only.refusals] == [runtime.REASON_START_UNKNOWN]
    sres = _tree(tmp_path, {"r1_frr.conf": OSPF_POLICY}, GROUP_PROGRAM % '"x"')
    assert sres.state == "refused"
    assert [r[3] for r in sres.policy_only.refusals] == [runtime.REASON_START_UNKNOWN]


def _folders(tmp_path, files, start):
    root = tmp_path / "s"
    for rel, text in files.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text)
    (root / "test_s.py").write_text(
        "def setup_module(mod):\n"
        "    for router in tgen.routers().values():\n"
        "        router.load_frr_config(%s)\n"
        "\n\n"
        "def test_x():\n"
        '    tgen.gears["r1"].vtysh_cmd("configure terminal\\nrouter bgp 1\\n'
        'neighbor 10.0.0.2 timers connect 1")\n' % start
    )
    return suite.convert_suite(str(root))


def test_the_bgp_start_of_a_router_comes_from_the_folder_its_program_names(
    tmp_path,
):
    files = {
        "a/r1/frr.conf": INTEGRATED,
        "b/r1/frr.conf": INTEGRATED + " neighbor 10.0.0.2 timers connect 1\n",
    }
    sres = _folders(tmp_path, files, 'os.path.join(CWD, "a", "r1/frr.conf")')
    assert not [r for r in sres.refusals if "two files" in r[3]], sres.refusals
    assert "edit_ok(" in sres.outputs["test_s.py"]
    # b's start has the timer already: the line changes nothing there
    sres = _folders(tmp_path, files, 'os.path.join(CWD, "b", "r1/frr.conf")')
    assert [r[:2] for r in sres.refusals] == [("test_s.py", 7)], sres.refusals


def test_bgp_in_a_file_that_names_no_router_refuses_a_converted_site(tmp_path):
    sres = _folders(tmp_path, {"r1_frr.conf": INTEGRATED}, '"r1_frr.conf"')
    assert [r[3] for r in sres.refusals] == [runtime.REASON_START_UNKNOWN]


def test_the_rd_written_on_an_import_source_is_a_note_of_the_suite(tmp_path):
    text = INTEGRATED + (
        "router bgp 1 vrf a\n address-family ipv4 unicast\n  import vrf b\n"
        " exit-address-family\nexit\nrouter bgp 1 vrf b\nexit\n"
    )
    sres = _suite(tmp_path, {"r1/frr.conf": text}, "    pass\n")
    assert sres.ok, sres.refusals
    assert sres.notes == [
        "r1/frr.conf: RD 1:1 written on l3vpn b (ipv4-unicast), which another"
        " instance imports"
    ]


# ------------------------------------- a section of route-maps and lists

ANY_START_PROGRAM = (
    "def setup_module(mod):\n" "    for r in routers:\n" "        r.load_frr_config()\n"
)
SECTION_BGPD = (
    "bgp community-list standard C permit 1:1\n"
    "router bgp 1\n"
    " neighbor 10.0.0.2 remote-as 2\n"
    " address-family ipv4 unicast\n"
    "  neighbor 10.0.0.2 route-map M in\n"
    " exit-address-family\n"
    "!\n"
    "ip prefix-list P seq 5 permit 10.0.0.0/8\n"
    "route-map M permit 10\n"
    " match ip address prefix-list P\n"
    " match community C\n"
    "!\n"
)


def _converted_tree(tmp_path, name, files, program):
    """The files of a suite after its conversion, and its SuiteResult."""
    root = tmp_path / name
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    (root / "test_s.py").write_text(program)
    sres = suite.convert_suite(str(root))
    out = dict(files, **{"test_s.py": program})
    out.update(sres.outputs)
    return out, sres


def _policy_first(files):
    """The files after a conversion of their policy alone, BGP classic."""
    staged = dict(files)
    staged.update(suite.convert_policy(files).outputs)
    return staged


def _same_as_converted_together(tmp_path, files, program):
    together, sres = _converted_tree(tmp_path, "together", files, program)
    assert sres.ok, sres.refusals
    staged = _policy_first(files)
    assert any("yang-config json" in text for text in staged.values())
    after, sres = _converted_tree(tmp_path, "staged", staged, program)
    assert sres.ok, sres.refusals
    assert _configuration(after) == _configuration(together)


def _configuration(files):
    """Each file as what it configures: its lines that are no comment, and
    its section."""
    import conffile

    out = {}
    for rel, text in files.items():
        head, doc = conffile.split_section(text)
        lines = [line for line in head.splitlines() if line.strip() and line[:1] != "!"]
        out[rel] = (lines, doc)
    return out


def test_bgp_joins_the_policy_section_of_its_integrated_file(tmp_path):
    _same_as_converted_together(
        tmp_path,
        {
            "r1/frr.conf": "interface r1-eth0\n ip address 10.0.0.1/24\n!\n"
            + SECTION_BGPD
        },
        START_PROGRAM + "    pass\n",
    )


def test_bgp_of_bgpd_conf_joins_the_policy_section_of_zebra_conf(tmp_path):
    _same_as_converted_together(
        tmp_path,
        {
            "r1/zebra.conf": "interface r1-eth0\n ip address 10.0.0.1/24\n",
            "r1/bgpd.conf": SECTION_BGPD,
            "r1/ospfd.conf": "router ospf\n!\nroute-map O permit 10\n",
        },
        PER_DAEMON_PROGRAM,
    )


def test_the_lists_of_bgp_join_the_policy_section_of_a_router_without_bgp(
    tmp_path,
):
    _same_as_converted_together(
        tmp_path,
        {
            "r1/frr.conf": "router bgp 1\n neighbor 10.0.0.2 remote-as 2\n",
            "r2/frr.conf": "hostname r2\n!\n"
            "bgp community-list standard C permit 1:1\n"
            "route-map R permit 10\n match community C\n!\n",
        },
        ANY_START_PROGRAM + "    pass\n",
    )


def test_a_binding_names_a_map_of_the_section(tmp_path):
    staged = _policy_first({"r1/frr.conf": SECTION_BGPD})
    head = staged["r1/frr.conf"].split("yang-config json")[0]
    assert "route-map M permit" not in head
    _, sres = _converted_tree(
        tmp_path,
        "s",
        {
            "r1/frr.conf": staged["r1/frr.conf"].replace(
                "route-map M in", "route-map X in"
            )
        },
        START_PROGRAM + "    pass\n",
    )
    assert [r[3] for r in sres.refusals] == [
        "names route-map X that the router does not define "
        "(classic denies the routes, the model refuses the reference)"
    ]


def test_a_map_of_the_section_defined_again_in_text_differently_is_refused(
    tmp_path,
):
    staged = _policy_first({"r1/frr.conf": SECTION_BGPD})
    _, sres = _converted_tree(
        tmp_path,
        "s",
        {"r1/frr.conf": "route-map M deny 10\n!\n" + staged["r1/frr.conf"]},
        START_PROGRAM + "    pass\n",
    )
    assert [r[3] for r in sres.refusals] == [
        "route-map M is defined differently in r1/frr.conf and r1/frr.conf"
    ]


def test_a_section_with_more_than_policy_is_refused_beside_bgp_text(tmp_path):
    import conffile

    services = {"frr-services:services": {"l3vpn": [{"name": "default"}]}}
    text = conffile.with_section(
        "router bgp 1\n neighbor 10.0.0.2 remote-as 2\n", services
    )
    _, sres = _converted_tree(
        tmp_path, "s", {"r1/frr.conf": text}, START_PROGRAM + "    pass\n"
    )
    assert [r[3] for r in sres.refusals] == [conffile.SECTION_NOT_POLICY]
    _, sres = _converted_tree(
        tmp_path,
        "p",
        {
            "r1/zebra.conf": conffile.with_section("!\n", services),
            "r1/bgpd.conf": "router bgp 1\n neighbor 10.0.0.2 remote-as 2\n",
        },
        PER_DAEMON_PROGRAM,
    )
    assert [r[:1] + r[3:4] for r in sres.refusals] == [
        ("r1/zebra.conf", conffile.SECTION_NOT_POLICY)
    ]


def test_run_time_bgp_starts_from_a_file_with_a_policy_section(tmp_path):
    _same_as_converted_together(
        tmp_path,
        {"r1/frr.conf": SECTION_BGPD},
        START_PROGRAM
        + '    tgen.gears["r1"].vtysh_cmd("configure terminal\\nrouter bgp 1\\n'
        "address-family ipv4 unicast\\n"
        'neighbor 10.0.0.2 route-map M out")\n',
    )


# ------------------------------------------------------- the frr lines

DATACENTER = {"profile": "frr-defaults:datacenter"}


def test_a_router_without_bgp_in_a_converted_suite_loses_its_frr_lines(tmp_path):
    sres = _tree(
        tmp_path,
        {
            "r1/frr.conf": INTEGRATED,
            "r2/frr.conf": "frr version 9.1\nfrr defaults datacenter\nhostname r2\n",
        },
        START_PROGRAM + "    pass\n",
    )
    assert sres.ok, sres.refusals
    head, doc = suite.conffile.split_section(sres.written["r2/frr.conf"])
    assert head.startswith("hostname r2\n") and "frr " not in head, head
    assert doc == {"frr-defaults:defaults": DATACENTER}
    assert any("r2/frr.conf: 1: frr version 9.1: dropped" in n for n in sres.notes)


def test_a_suite_without_bgp_loses_its_frr_lines(tmp_path):
    sres = _tree(
        tmp_path,
        {
            "r1/frr.conf": "frr defaults datacenter\nhostname r1\n",
            "r2/frr.conf": "frr defaults traditional\nhostname r2\n",
        },
        START_PROGRAM + "    pass\n",
    )
    head, doc = suite.conffile.split_section(sres.written["r1/frr.conf"])
    assert head.startswith("hostname r1\n") and "frr " not in head, head
    assert doc == {"frr-defaults:defaults": DATACENTER}
    assert sres.written["r2/frr.conf"] == "hostname r2\n"


BGPD = "router bgp 1\n neighbor 10.0.0.2 remote-as 2\n"


def _profile_refusals(refusals):
    "The reasons of refusals that the profiles of a router's files differ."
    return [r[3] for r in refusals if r[3].startswith(suite.PROFILES_DIFFER)]


def test_the_frr_lines_of_daemon_files_go_into_the_section_of_zebra_conf(tmp_path):
    """Every daemon file of the router runs with datacenter: the section of
    zebra.conf sets it, the lines go."""
    sres = _tree(
        tmp_path,
        {
            "r1/zebra.conf": "frr version 9.1\nfrr defaults datacenter\ninterface r1-eth0\n",
            "r1/bgpd.conf": "frr defaults datacenter\n" + BGPD,
            "r1/ospfd.conf": "frr defaults datacenter\nrouter ospf\n",
        },
    )
    assert sres.ok, sres.refusals
    assert sres.outputs["r1/ospfd.conf"] == "router ospf\n"
    head, doc = suite.conffile.split_section(sres.outputs["r1/zebra.conf"])
    assert head.startswith("interface r1-eth0\n") and "frr " not in head, head
    assert doc["frr-defaults:defaults"] == DATACENTER
    assert "frr-services:services" in doc


def test_a_profile_in_one_daemon_file_is_refused(tmp_path):
    """Classic daemons read only their own file: ospfd.conf's datacenter
    leaves bgpd and zebra at traditional. One profile for the router would
    change what bgpd runs with, so the conversion is refused and names
    every file with the profile it runs with."""
    for bgpd in ("", BGPD):
        files = {
            "r1/zebra.conf": "interface r1-eth0\n",
            "r1/ospfd.conf": "frr defaults datacenter\nrouter ospf\n",
        }
        if bgpd:
            files["r1/bgpd.conf"] = bgpd
        sres = _tree(tmp_path / str(len(bgpd)), files)
        refusals = sres.refusals if bgpd else sres.policy_only.refusals
        named = ", ".join(
            "%s %s" % (rel, "datacenter" if "ospfd" in rel else "traditional")
            for rel in sorted(files)
        )
        assert _profile_refusals(refusals) == [
            "%s: %s" % (suite.PROFILES_DIFFER, named)
        ], refusals
        assert sres.written == {}


def test_daemon_files_that_all_run_traditional_convert(tmp_path):
    """An explicit traditional in one file and none in the others is one
    profile: the conversion goes on and sets no leaf."""
    for bgpd in ("", BGPD):
        files = {
            "r1/zebra.conf": "frr defaults traditional\ninterface r1-eth0\n",
            "r1/ospfd.conf": "router ospf\n",
        }
        if bgpd:
            files["r1/bgpd.conf"] = bgpd
        sres = _tree(tmp_path / str(len(bgpd)), files)
        refusals = sres.refusals if bgpd else sres.policy_only.refusals
        assert refusals == [], refusals
        head, doc = suite.conffile.split_section(sres.written["r1/zebra.conf"])
        assert "frr " not in head, head
        assert "frr-defaults:defaults" not in (doc or {}), doc


def test_daemon_files_that_choose_different_profiles_are_refused(tmp_path):
    for bgpd in ("", "router bgp 1\n neighbor 10.0.0.2 remote-as 2\n"):
        files = {
            "r1/zebra.conf": "frr defaults traditional\ninterface r1-eth0\n",
            "r1/ospfd.conf": "frr defaults datacenter\nrouter ospf\n",
        }
        if bgpd:
            files["r1/bgpd.conf"] = bgpd
        sres = _tree(tmp_path / str(len(bgpd)), files)
        refusals = sres.refusals if bgpd else sres.policy_only.refusals
        assert len(_profile_refusals(refusals)) == 1, refusals
        assert [r for r in refusals if r[3] not in _profile_refusals(refusals)] == []
        assert sres.written == {}


def _zebra_profile(sres):
    "The defaults container of the section of r1/zebra.conf, None if none."
    _, doc = suite.conffile.split_section(sres.written["r1/zebra.conf"])
    return (doc or {}).get("frr-defaults:defaults")


def test_the_section_profile_of_bgpd_conf_goes_into_zebra_conf(tmp_path):
    files = {
        "r1/zebra.conf": "frr defaults datacenter\ninterface r1-eth0\n",
        "r1/bgpd.conf": suite.conffile.with_section(
            BGPD, {"frr-defaults:defaults": DATACENTER}
        ),
    }
    sres = _tree(tmp_path, files)
    assert sres.ok, sres.refusals
    assert _zebra_profile(sres) == DATACENTER


def test_a_section_decides_for_its_file_before_files_are_compared(tmp_path):
    """The section of a file follows the file's lines: zebra.conf's
    traditional line is overridden by its datacenter section, which agrees
    with the datacenter lines of the other files. An empty defaults
    container sets nothing, the line decides."""
    for zsection in (DATACENTER, {}):
        for bgpd in ("", BGPD):
            files = {
                "r1/zebra.conf": suite.conffile.with_section(
                    "frr defaults %s\ninterface r1-eth0\n"
                    % ("traditional" if zsection else "datacenter"),
                    {"frr-defaults:defaults": zsection},
                ),
                "r1/ospfd.conf": "frr defaults datacenter\nrouter ospf\n",
            }
            if bgpd:
                files["r1/bgpd.conf"] = "frr defaults datacenter\n" + bgpd
            sres = _tree(tmp_path / ("%d-%d" % (len(zsection), len(bgpd))), files)
            refusals = sres.refusals if bgpd else sres.policy_only.refusals
            assert refusals == [], (zsection, bgpd, refusals)
            assert _zebra_profile(sres) == DATACENTER, (zsection, bgpd)


def test_a_section_profile_against_another_files_line_is_refused(tmp_path):
    traditional = {"profile": "frr-defaults:traditional"}
    for bgpd in ("", BGPD):
        files = {
            "r1/zebra.conf": suite.conffile.with_section(
                "interface r1-eth0\n", {"frr-defaults:defaults": traditional}
            ),
            "r1/ospfd.conf": "frr defaults datacenter\nrouter ospf\n",
        }
        if bgpd:
            files["r1/bgpd.conf"] = bgpd
        sres = _tree(tmp_path / str(len(bgpd)), files)
        refusals = sres.refusals if bgpd else sres.policy_only.refusals
        assert len(_profile_refusals(refusals)) == 1, refusals
        assert sres.written == {}


def test_an_empty_section_in_a_suite_converts(tmp_path):
    files = {
        "r1/frr.conf": "hostname r1\nyang-config json\n",
        "r2/frr.conf": "frr defaults datacenter\nhostname r2\nyang-config json\n",
    }
    sres = _tree(tmp_path, files, START_PROGRAM + "    pass\n")
    refusals = sres.refusals or sres.policy_only.refusals
    assert refusals == [], refusals
    _, doc = suite.conffile.split_section(sres.written["r2/frr.conf"])
    assert doc == {"frr-defaults:defaults": DATACENTER}


def test_frr_lines_in_a_file_whose_pairing_is_not_known_are_refused(tmp_path):
    sres = _tree(
        tmp_path,
        {"r1/zebra.conf": "!\n", "r1/ospfd_v2.conf": "frr defaults datacenter\n"},
    )
    assert [r[:2] + r[3:4] for r in sres.policy_only.refusals] == [
        ("r1/ospfd_v2.conf", 0, suite.UNPAIRED_PROFILE)
    ]


# A section that a reader of policy does not take whole: a member named
# with its module and a list keyed by its components.
KEPT_SECTION = """{
  "frr-route-map:lib": {
    "frr-route-map:route-map": [
      {"name":"R","entry":[{"sequence":10,"action":"permit"}]}
    ]
  },
  "frr-bgp-policy:bgp-policy": {
    "community-alias": [
      {"global-admin":65001,"local-admin":7,"alias":"BLUE"}
    ]
  }
}
"""


PROFILE_MEMBER = re.compile(r'\s*"frr-defaults:defaults"\s*:\s*\{[^{}]*\}\s*,?')


def _profile_set_in_place(old_body, new_text):
    """The section of new_text is old_body with only the profile leaf set:
    without their defaults member both are the same text, and the member
    of new_text sets datacenter."""
    _, new_body, _ = suite.conffile.split_text(new_text)
    assert new_body is not None, new_text
    assert PROFILE_MEMBER.sub("", new_body) == PROFILE_MEMBER.sub("", old_body), (
        old_body,
        new_body,
    )
    assert json.loads(new_body).get("frr-defaults:defaults") == DATACENTER, new_body


def test_a_section_only_given_the_profile_keeps_its_modules(tmp_path):
    """A router without BGP whose only conversion is its frr defaults line:
    the section is not read back through the policy reader, every byte of
    it stays and the profile leaf is set in place, in an integrated and in
    a per-daemon file, with and without an empty defaults container."""
    empty = KEPT_SECTION.replace("{\n", '{\n  "frr-defaults:defaults": {},\n', 1)
    for n, body in enumerate((KEPT_SECTION, empty)):
        text = "frr defaults datacenter\nhostname r1\n!\nyang-config json\n" + body
        sres = _tree(
            tmp_path / ("i%d" % n), {"r1/frr.conf": text}, START_PROGRAM + "    pass\n"
        )
        assert sres.policy_only.refusals == [] and sres.refusals == [], sres.refusals
        out = sres.written["r1/frr.conf"]
        assert out.startswith("hostname r1\n") and "frr " not in out, out
        _profile_set_in_place(body, out)

        sres = _tree(
            tmp_path / ("d%d" % n),
            {
                "r1/zebra.conf": text.replace("hostname", "interface"),
                "r1/ospfd.conf": "frr defaults datacenter\nrouter ospf\n",
            },
        )
        assert sres.policy_only.refusals == [], sres.policy_only.refusals
        out = sres.written["r1/zebra.conf"]
        assert "frr " not in out, out
        _profile_set_in_place(body, out)
