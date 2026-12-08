# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Tests of runtime.py on test programs that send policy at run time, to a
router with a model bgpd and to one with a classic bgpd. python3 -m
pytest.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import policy  # noqa: E402
import runtime  # noqa: E402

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

RM_MERGE = (
    '"merge", "/frr-route-map:lib", {"frr-route-map:lib": {"route-map": '
    '[{"name": "RM", "entry": [{"sequence": 10, "action": "permit", '
    '"set-action": [{"action": "frr-route-map:set-metric", '
    '"rmap-set-action": {"value": 5}}]}]}]}}'
)


def model(body, start=START, **kw):
    return runtime.convert_program(HEAD + body, start, **kw)


def classic(body, start=START, **kw):
    return runtime.convert_program(HEAD + body, start, classic_bgp=True, **kw)


def reasons(pres):
    return [r[2] for r in pres.refusals]


def function(pres, name="test_a"):
    "The body of a function of the converted program."
    return pres.src.split("def %s():\n" % name)[1]


MIXED = (
    "def test_a():\n"
    '    r1 = get_topogen().gears["r1"]\n'
    "    r1.vtysh_cmd(\n"
    '        """\n'
    "        configure terminal\n"
    "        route-map RM permit 10\n"
    "         set metric 5\n"
    "        exit\n"
    "        bgp community-list standard C permit 1:1\n"
    "        router bgp 65001\n"
    "         address-family ipv4 unicast\n"
    "          neighbor 10.0.0.2 route-map RM in\n"
    '        """\n'
    "    )\n"
)


# ------------------------------------------------------------ model bgpd


def test_a_binding_and_its_map_commit_together_on_a_model_bgpd():
    pres = model(MIXED)
    assert not pres.refusals
    body = function(pres)
    assert body.count("edits_ok(") == 1 and "vtysh_cmd" not in body
    call = body.split("edits_ok(")[1]
    assert call.index(RM_MERGE) < call.index('"/frr-services:services"')
    assert '"/frr-bgp-policy:bgp-policy"' in call
    assert '"import-route-map": "RM"' in call
    assert "from lib.mgmt_edit import edits_ok\n" in pres.src
    assert [s[2] for s in pres.sites] == ["converted"]
    assert pres.policy == {11}


def test_policy_alone_is_an_edit_and_the_other_lines_follow_it():
    pres = model(
        "def test_a():\n"
        '    r1 = get_topogen().gears["r1"]\n'
        '    r1.vtysh_cmd("configure terminal\\nroute-map RM permit 10\\n'
        'set metric 5\\nexit\\nip route 10.5.0.0/16 Null0")\n'
    )
    assert not pres.refusals
    assert function(pres) == (
        '    r1 = get_topogen().gears["r1"]\n'
        "    edit_ok(r1, %s)\n"
        '    r1.vtysh_cmd("configure terminal\\nip route 10.5.0.0/16 Null0")\n'
        % RM_MERGE
    )


def test_a_policy_no_form_deletes_what_the_start_policy_holds():
    starts = {"r1": policy.modules(policy.read("route-map RM permit 10\n", "").objects)}
    pres = model(
        "def test_a():\n"
        '    r1 = get_topogen().gears["r1"]\n'
        '    r1.vtysh_cmd("configure terminal\\nno route-map RM")\n',
        policy_starts=starts,
    )
    assert not pres.refusals
    assert (
        'edit_ok(r1, "delete", "/frr-route-map:lib/route-map[name=\'RM\']")' in pres.src
    )


def test_the_start_policy_is_read_from_the_start_text_when_not_given():
    start = {"r1": START["r1"] + "route-map RM permit 10\n set metric 5\n"}
    pres = model(
        "def test_a():\n"
        '    r1 = get_topogen().gears["r1"]\n'
        '    r1.vtysh_cmd("configure terminal\\nroute-map RM permit 10\\n'
        'no set metric")\n',
        start,
    )
    assert not pres.refusals
    assert '"delete", "/frr-route-map:lib/route-map[name=\'RM\']' in pres.src


def test_policy_sites_of_a_module_run_in_order():
    pres = model(
        "def test_a():\n"
        '    get_topogen().gears["r1"].vtysh_cmd("configure terminal\\n'
        'ip prefix-list PL permit 10.0.0.0/8")\n'
        "\n"
        "\n"
        "def test_b():\n"
        '    get_topogen().gears["r1"].vtysh_cmd("configure terminal\\n'
        'no ip prefix-list PL permit 10.0.0.0/8")\n'
    )
    assert not pres.refusals
    assert (
        "\"delete\", \"/frr-filter:lib/prefix-list[type='ipv4'][name='PL']"
        "/entry[sequence='5']\"" in function(pres, "test_b")
    )


def test_a_policy_line_the_reader_does_not_map_refuses_the_site():
    pres = model(
        "def test_a():\n"
        '    r1 = get_topogen().gears["r1"]\n'
        '    r1.vtysh_cmd("configure terminal\\nroute-map RM permit 10\\n'
        'set frobnicate 5")\n'
    )
    assert pres.refusals == [(11, "set frobnicate 5", policy.UNMAPPED)]
    assert [s[2] for s in pres.sites] == ["refused"]


# ---------------------------------------------------------- classic bgpd


def test_policy_goes_first_on_a_classic_bgpd_and_the_rest_stays_text():
    pres = classic(MIXED)
    assert not pres.refusals
    assert function(pres) == (
        '    r1 = get_topogen().gears["r1"]\n'
        "    edit_ok(r1, %s)\n"
        '    r1.vtysh_cmd("""\n'
        "        configure terminal\n"
        "        bgp community-list standard C permit 1:1\n"
        "        router bgp 65001\n"
        "        address-family ipv4 unicast\n"
        "        neighbor 10.0.0.2 route-map RM in\n"
        '        """)\n' % RM_MERGE
    )
    assert "from lib.mgmt_edit import edit_ok\n" in pres.src
    assert [s[2] for s in pres.sites] == ["converted"]


def test_bgp_alone_is_left_on_a_classic_bgpd():
    body = (
        "def test_a():\n"
        '    r1 = get_topogen().gears["r1"]\n'
        '    r1.vtysh_cmd("configure terminal\\nrouter bgp 65001\\n'
        'neighbor 10.0.0.2 shutdown")\n'
    )
    pres = classic(body)
    assert not pres.refusals
    assert pres.src == HEAD + body
    assert [s[2] for s in pres.sites] == ["no-bgp"]
    assert pres.policy == set()


def test_the_lists_of_bgp_alone_are_left_on_a_classic_bgpd():
    body = (
        "def test_a():\n"
        '    r1 = get_topogen().gears["r1"]\n'
        '    r1.vtysh_cmd("configure terminal\\n'
        'bgp as-path access-list AP permit ^65")\n'
    )
    pres = classic(body)
    assert pres.src == HEAD + body and not pres.refusals


def test_policy_lines_of_two_routers_on_classic_bgpds():
    pres = classic(
        "def test_a():\n"
        "    tgen = get_topogen()\n"
        '    for rname in ["r1", "r2"]:\n'
        '        tgen.gears[rname].vtysh_cmd("configure terminal\\n'
        'access-list A permit any")\n',
        policy_starts={},
    )
    assert not pres.refusals
    assert function(pres).count('"/frr-filter:lib"') == 1
    assert [s[2] for s in pres.sites] == ["converted"]


def test_a_classic_bgpd_starts_from_the_policy_given():
    pres = classic(
        "def test_a():\n"
        '    r1 = get_topogen().gears["r1"]\n'
        '    r1.vtysh_cmd("configure terminal\\nno access-list A seq 5")\n',
        policy_starts={
            "r1": policy.modules(policy.read("access-list A permit any\n", "").objects)
        },
    )
    assert not pres.refusals
    assert (
        'edit_ok(r1, "delete", "/frr-filter:lib/access-list[type=\'ipv4\']'
        "[name='A']/entry[sequence='5']\")" in pres.src
    )


def test_bgp_text_the_source_does_not_fix_does_not_refuse_a_classic_bgpd():
    body = (
        "def test_a():\n"
        "    for asn in os.environ:\n"
        '        get_topogen().gears["r1"].vtysh_cmd("configure terminal\\n'
        'router bgp %s\\nbgp router-id 1.1.1.1" % asn)\n'
    )
    assert classic(body).refusals == []
    assert model(body).refusals != []


def test_policy_text_the_source_does_not_fix_refuses():
    body = (
        "def test_a():\n"
        "    for name in os.environ:\n"
        '        get_topogen().gears["r1"].vtysh_cmd("configure terminal\\n'
        'route-map %s permit 10\\nset metric 1" % name)\n'
    )
    assert reasons(classic(body)) == [
        runtime.REASON_POLICY_ORDER + ": the text is built at run time"
    ]
    assert reasons(model(body)) == [
        runtime.REASON_ORDER + ": the text is built at run time"
    ]


def test_policy_lines_in_a_loop_the_source_does_not_fix_are_refused():
    body = (
        "def test_a():\n"
        "    for name in os.environ:\n"
        '        get_topogen().gears["r1"].vtysh_cmd("configure terminal\\n'
        'access-list A permit any")\n'
    )
    pres = classic(body)
    assert [s[2] for s in pres.sites] == ["refused"]
    assert reasons(pres) == [
        runtime.REASON_POLICY_ORDER + ": in a loop or under a "
        "condition the source does not fix"
    ]


def test_policy_sent_by_a_helper_whose_runs_differ_is_refused():
    pres = classic(
        "def send(router, text):\n"
        "    router.vtysh_cmd(text)\n"
        "    return router\n"
        "\n"
        "\n"
        "def test_a():\n"
        '    send(get_topogen().gears["r1"], "configure terminal\\n'
        'ip prefix-list PL permit any")\n'
        '    send(get_topogen().gears["r1"], "configure terminal\\n'
        'ip prefix-list PL deny any")\n'
    )
    assert reasons(pres) == [
        runtime.REASON_POLICY_ORDER + ": " + runtime.REASON_DIFFERS
    ]
    assert [s[2] for s in pres.sites] == ["held"]


def test_a_policy_string_handed_to_a_helper_is_refused():
    pres = classic(
        "def test_a():\n"
        '    r1 = get_topogen().gears["r1"]\n'
        '    helper(r1, "route-map RM permit 10")\n'
    )
    assert reasons(pres) == [
        runtime.REASON_POLICY_TEXT + ": policy configuration not at a "
        "recognized call"
    ]


def test_a_helper_that_only_sends_policy_is_replaced_at_its_calls():
    pres = classic(
        "def send(router):\n"
        '    router.vtysh_cmd("configure terminal\\naccess-list A permit any")\n'
        "\n"
        "\n"
        "def test_a():\n"
        '    send(get_topogen().gears["r1"])\n'
    )
    assert not pres.refusals
    assert "def send" not in pres.src
    assert function(pres).startswith('    edit_ok(get_topogen().gears["r1"], ')


def test_the_result_of_a_policy_call_used_is_refused():
    pres = classic(
        "def test_a():\n"
        '    r1 = get_topogen().gears["r1"]\n'
        '    out = r1.vtysh_cmd("configure terminal\\naccess-list A permit any")\n'
    )
    assert reasons(pres) == [
        runtime.REASON_POLICY_ORDER + ": the result of the call is used"
    ]


def test_a_restart_after_a_policy_change_is_refused_on_a_classic_bgpd():
    pres = classic(
        "def test_a():\n"
        '    r1 = get_topogen().gears["r1"]\n'
        '    r1.vtysh_cmd("configure terminal\\naccess-list A permit any")\n'
        "\n"
        "\n"
        "def test_b():\n"
        '    kill_router_daemons(get_topogen(), "r1", ["zebra"])\n'
    )
    assert reasons(pres) == [runtime.REASON_RESTART_POLICY]


def test_a_route_map_name_in_data_is_no_policy_text():
    body = (
        "def test_a():\n"
        '    input_dict = {"r1": {"attribute": "route-map RM_OUT"}}\n'
        "    assert input_dict\n"
    )
    pres = classic(body)
    assert pres.src == HEAD + body and not pres.refusals


# ----------------------------------------------------- references

BOUND = {
    "r1": (
        "router bgp 65001\n"
        " neighbor 10.0.0.2 remote-as 65002\n"
        " address-family ipv4 unicast\n"
        "  neighbor 10.0.0.2 route-map RM in\n"
        " exit-address-family\n"
        "!\n"
        "ip prefix-list PL seq 5 permit any\n"
        "route-map RM permit 10\n"
        " match ip address prefix-list PL\n"
        "route-map FREE permit 10\n"
    )
}


def site(lines):
    return (
        "def test_a():\n"
        '    r1 = get_topogen().gears["r1"]\n'
        '    r1.vtysh_cmd("configure terminal\\n%s")\n' % "\\n".join(lines)
    )


def test_a_site_that_removes_a_bound_map_is_refused_on_a_model_bgpd():
    pres = model(site(["no route-map RM"]), BOUND)
    assert reasons(pres) == [policy.UNDEFINED % ("route-map", "RM")]


def test_a_site_that_removes_a_list_a_bound_map_names_is_refused():
    pres = model(site(["no ip prefix-list PL"]), BOUND)
    assert reasons(pres) == [policy.UNDEFINED % ("prefix-list", "ipv4 PL")]


def test_a_site_that_binds_a_map_defined_nowhere_is_refused():
    lines = [
        "router bgp 65001",
        "address-family ipv4 unicast",
        "neighbor 10.0.0.2 route-map NONE out",
    ]
    pres = model(site(lines), BOUND)
    assert reasons(pres) == [policy.UNDEFINED % ("route-map", "NONE")]


def test_a_later_site_that_removes_a_map_an_earlier_site_binds_is_refused():
    bind = [
        "router bgp 65001",
        "address-family ipv4 unicast",
        "neighbor 10.0.0.2 route-map FREE out",
    ]
    pres = model(
        site(bind) + '    r1.vtysh_cmd("configure terminal\\nno route-map FREE")\n',
        BOUND,
    )
    assert reasons(pres) == [policy.UNDEFINED % ("route-map", "FREE")]


def test_a_site_that_removes_a_map_and_its_binding_together_converts():
    lines = [
        "no route-map RM",
        "router bgp 65001",
        "address-family ipv4 unicast",
        "no neighbor 10.0.0.2 route-map RM in",
    ]
    pres = model(site(lines), BOUND)
    assert not pres.refusals
    pres = model(site(["no route-map FREE"]), BOUND)
    assert not pres.refusals


def test_a_classic_bgpd_binds_by_name_late():
    pres = classic(site(["no route-map RM"]), BOUND)
    assert not pres.refusals


def test_the_names_of_model_data_are_the_names_the_reader_records():
    text = (
        "route-map M permit 10\n"
        " match ip address prefix-list P\n"
        " match ipv6 address A6\n"
        " match ip next-hop N\n"
        " match ipv6 next-hop prefix-list P6\n"
        " match community C exact-match\n"
        " match large-community L\n"
        " match extcommunity E\n"
        " match as-path AP\n"
        " match ip multicast-group prefix-list G\n"
        " set comm-list CD delete\n"
        " set large-comm-list LD delete\n"
        " set extended-comm-list ED delete\n"
        " set as-path exclude as-path-access-list X\n"
        " call OTHER\n"
    )
    (obj,) = policy.read(text, "").objects.values()
    doc = policy.modules({("route-map", "M"): obj})
    (back,) = policy.objects_of_modules(doc).values()
    assert sorted(back.refs, key=str) == sorted(obj.refs, key=str)


# ------------------------------------------- lib.mgmt_edit.config()

CONFIG_HEAD = HEAD.replace(
    "from lib.topogen import get_topogen\n",
    "from lib.topogen import get_topogen\nfrom lib.mgmt_edit import config\n",
)
PL_MERGE = '"merge", "/frr-filter:lib"'


def test_policy_sent_through_mgmt_edit_config_is_an_edit():
    src = CONFIG_HEAD + (
        'PL_TEXT = """ip prefix-list PL seq 5 permit 10.0.0.0/8\n"""\n'
        "\n\n"
        "def test_a():\n"
        '    r1 = get_topogen().gears["r1"]\n'
        '    config(r1, "configure terminal\\nno ip prefix-list PL\\n")\n'
        '    config(r1, "configure terminal\\n" + PL_TEXT)\n'
        '    config(r1, "configure terminal\\nip prefix-list Q seq 5 permit any\\n'
        'interface r1-eth0\\n")\n'
    )
    start = {"r1": "ip prefix-list PL seq 5 permit 10.0.0.0/8\n"}
    starts = {"r1": policy.modules(policy.read(start["r1"], "").objects)}
    pres = runtime.convert_program(src, {}, classic_bgp=True, policy_starts=starts)
    assert not pres.refusals, pres.refusals
    body = function(pres)
    assert body.count("edit_ok(r1, ") == 3, body
    assert "\"delete\", \"/frr-filter:lib/prefix-list[type='ipv4'][name='PL']\"" in body
    assert body.count(PL_MERGE) == 2
    assert 'config(r1, "configure terminal\\ninterface r1-eth0")' in body
    assert [s[2] for s in pres.sites] == ["converted"] * 3


def test_a_config_function_of_another_module_is_no_site():
    src = HEAD + (
        "def config(r, text):\n"
        "    pass\n"
        "\n\n"
        "def test_a():\n"
        '    r1 = get_topogen().gears["r1"]\n'
        '    config(r1, "configure terminal\\nip prefix-list Q seq 5 permit any\\n")\n'
    )
    pres = runtime.convert_program(src, {}, classic_bgp=True, policy_starts={})
    assert pres.sites == []
