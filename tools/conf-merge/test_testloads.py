# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
"""
The rewrite of a test program's loads. No FRR, no daemon.

    python3 -m pytest -q tools/conf-merge
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import testloads  # noqa: E402

ROUTERS = ["r1", "r2"]


def every(router, daemon):
    return True


def none(router, daemon):
    return False


def test_a_run_of_loads_in_a_loop_becomes_one_load():
    src = (
        "for rname, router in router_list.items():\n"
        "    router.load_config(\n"
        '        TopoRouter.RD_ZEBRA, os.path.join(CWD, "{}/zebra.conf".format(rname))\n'
        "    )\n"
        "    # bgpd\n"
        "    router.load_config(\n"
        "        TopoRouter.RD_BGP,\n"
        '        os.path.join(CWD, "{}/bgpd.conf".format(rname)),\n'
        '        "--model",\n'
        "    )\n"
        "tgen.start_router()\n"
    )
    res = testloads.rewrite(src, ROUTERS, every)
    assert res.problems == []
    assert res.text == (
        "for rname, router in router_list.items():\n"
        '    router.load_frr_config(os.path.join(CWD, "{}/frr.conf".format(rname)),'
        ' daemons=["zebra", ("bgpd", "--model")])\n'
        "tgen.start_router()\n"
    )
    assert res.files == {"*": {"zebra", "bgpd"}}


def test_daemons_started_without_a_file_stay_in_the_run():
    src = (
        'r1.load_config(TopoRouter.RD_ZEBRA, os.path.join(CWD, "r1/zebra.conf"))\n'
        'r1.load_config(TopoRouter.RD_SHARP, "")\n'
        "r1.load_config(TopoRouter.RD_STATIC, None)\n"
    )
    res = testloads.rewrite(src, ROUTERS, none)
    assert res.text == (
        'r1.load_frr_config(os.path.join(CWD, "r1/frr.conf"),'
        ' daemons=["zebra", "sharpd", "staticd"])\n'
    )
    assert res.files == {"r1": {"zebra"}}


def test_a_load_without_a_source_takes_the_file_of_the_router():
    src = 'tgen.gears["r2"].load_config(TopoRouter.RD_ZEBRA)\n'
    res = testloads.rewrite(src, ROUTERS, every)
    assert (
        res.text == 'tgen.gears["r2"].load_frr_config("frr.conf", daemons=["zebra"])\n'
    )
    assert res.files == {"r2": {"zebra"}}
    assert testloads.rewrite(src, ROUTERS, none).text == src


def test_a_run_without_files_stays():
    src = 'router.load_config(TopoRouter.RD_ZEBRA, "")\nrouter.load_config(TopoRouter.RD_BGP, "/dev/null")\n'
    res = testloads.rewrite(src, ROUTERS, every)
    assert res.text == src and res.files == {}


def test_the_older_interface_loads_frr_and_the_daemons():
    src = (
        "net[router].loadConf('zebra', '%s/%s/zebra.conf' % (thisDir, router))\n"
        "net[router].loadConf('bgpd', '%s/%s/bgpd.conf' % (thisDir, router), '--model')\n"
    )
    res = testloads.rewrite(src, ROUTERS, every)
    assert res.problems == []
    assert res.text == (
        "net[router].loadConf(\"frr\", '%s/%s/frr.conf' % (thisDir, router))\n"
        'net[router].loadConf("zebra", "")\n'
        'net[router].loadConf("bgpd", "", \'--model\')\n'
    )


def test_a_file_named_by_a_variable_is_a_problem():
    src = "router.load_config(TopoRouter.RD_ZEBRA, daemon_file)\n"
    res = testloads.rewrite(src, ROUTERS, every)
    assert res.text == src
    assert res.problems and "cannot follow" in res.problems[0]


def test_a_file_under_another_name_is_a_problem():
    src = 'router.load_config(TopoRouter.RD_BGP, os.path.join(CWD, "{}/bgpd_vrf.conf".format(r)))\n'
    res = testloads.rewrite(src, ROUTERS, every)
    assert res.text == src and res.problems


def test_files_of_different_places_in_one_run_are_a_problem():
    src = (
        'r1.load_config(TopoRouter.RD_ZEBRA, os.path.join(CWD, "r1/zebra.conf"))\n'
        'r1.load_config(TopoRouter.RD_BGP, os.path.join(CWD, "r2/bgpd.conf"))\n'
    )
    res = testloads.rewrite(src, ROUTERS, every)
    assert res.text == src and "different places" in res.problems[0]


def test_a_block_that_loads_frr_conf_too_is_a_problem():
    src = (
        'r1.load_config(TopoRouter.RD_FRR, "frr.conf")\n'
        'r1.load_config(TopoRouter.RD_ZEBRA, "zebra.conf")\n'
    )
    res = testloads.rewrite(src, ROUTERS, every)
    assert res.text == src and res.problems


def test_a_load_of_frr_conf_on_another_path_is_no_problem():
    src = (
        "for rname, router in routers:\n"
        '    if rname == "r2":\n'
        "        router.load_frr_config()\n"
        "        continue\n"
        '    router.load_config(TopoRouter.RD_ZEBRA, "zebra.conf")\n'
    )
    res = testloads.rewrite(src, ROUTERS, every)
    assert res.problems == []
    assert 'router.load_frr_config("frr.conf", daemons=["zebra"])' in res.text


def test_paths_left_in_the_program_are_named():
    src = (
        'router.load_config(TopoRouter.RD_ZEBRA, "zebra.conf")\n'
        'router.run("cp r1/ospfd.conf /etc/frr/")\n'
        'logger.info("ospfd.conf is not read")\n'
        'router.run("vtysh -f r1/ospfd.conf.after")\n'
    )
    res = testloads.rewrite(src, ROUTERS, every)
    assert res.names == {"ospfd"}


def test_docstrings_and_skip_reasons_name_no_file():
    src = (
        '"""What zebra.conf holds."""\n'
        'pytestmark = pytest.mark.skip(reason="refused (r1/bgpd.conf:20)")\n'
    )
    assert testloads.rewrite(src, ROUTERS, every).names == set()
