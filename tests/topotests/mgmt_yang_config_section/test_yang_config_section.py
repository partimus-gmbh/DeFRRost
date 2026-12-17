#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The YANG section of the configuration file.

The configuration of the model-driven modules (frr-services here) has no
text form. It is saved after the text configuration, behind the line
"yang-config json", as JSON with the explicit values only, and loaded from
there in a commit of its own after the text part. Without model-driven
configuration there is no section, and the output is what it was before
the section existed.

r1 has a text configuration for zebra and staticd, and runs a model bgpd
(bgpd --model) without BGP configuration of its own. The tests put an
l3vpn with a vpls and an IRB into frr-services, save, restart the daemons
and find both parts again: the text part in the daemons, the YANG part in
mgmtd's running datastore and in zebra's operational state. A section that
does not parse, does not validate, holds a list key with a quote or holds a
module that is not model-driven is refused whole: the text part still loads
and the section is kept in frr.conf.yang-rejected. The same holds for mgmtd's own file of
the per-daemon configuration. vtysh -C, vtysh -m and frr-reload.py know the
section too.
"""

import contextlib
import json
import os
import signal
import subprocess
import time

import pytest
from lib import topotest
from lib.md_cli import md_ok, terminal
from lib.mgmt_apply_order import HOLD, RELEASE, apply_state, hook
from lib.mgmt_edit import (
    backend_init_held,
    config_subscribers,
    datastore,
    edit_ok,
    native_edit_refused,
    vtysh_ok,
)
from lib.static_sids import SID_LINE, has_sid, sid_appears, sid_stays_absent, sid_text
from lib.topogen import Topogen
from lib.topolog import logger
from lib.topotest import write_daemon_file

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd, pytest.mark.staticd]

CWD = os.path.dirname(os.path.realpath(__file__))

DIVIDER = "yang-config json"
REPLACE_DIVIDER = DIVIDER + " replace"
ROOT = "/frr-services:services"
MODULE = "frr-services:services"
CONF = "/etc/frr/frr.conf"
REJECTED = CONF + ".yang-rejected"
MGMTD_CONF = "/etc/frr/mgmtd.conf"
MAC = "02:00:00:00:64:01"
GW = "10.0.100.1"

T20 = {MODULE: {"l3vpn": [{"name": "T20", "vrf": "t20"}]}}
RELOAD = "/usr/lib/frr/frr-reload.py"

EXPECTED = {
    MODULE: {
        "domain": [{"name": "dc", "transport": {"vxlan": {}}}],
        "l3vpn": [
            {
                "name": "T10",
                "vrf": "t10",
                "vpls": [
                    {
                        "name": "bd100",
                        "domain": [{"name": "dc", "evpn": {"vni": 100}}],
                        "irb": {
                            "unsolicited-neighbor-learning": "enable",
                            "anycast": [{"name": "gw", "mac": MAC, "ipv4": [GW]}],
                        },
                    }
                ],
            }
        ],
    }
}


def copy(data):
    return json.loads(json.dumps(data))


def dataplane(r1):
    "VRF t10, a VLAN-aware bridge with vxlan0 carrying VNI 100, SVI vlan100."
    for cmd in (
        "ip link add t10 type vrf table 10",
        "ip link set t10 up",
        "ip link add bridge type bridge stp_state 0 vlan_filtering 1",
        "ip link set bridge addrgenmode none",
        "ip link set bridge up",
        "ip link add vxlan0 type vxlan dstport 4789 local 10.10.10.10"
        " nolearning external",
        "ip link set vxlan0 master bridge addrgenmode none",
        "bridge link set dev vxlan0 vlan_tunnel on",
        "bridge link set dev vxlan0 learning off",
        "bridge vlan del vid 1 dev vxlan0",
        "bridge vlan add vid 100 dev vxlan0",
        "bridge vlan add vid 100 dev vxlan0 tunnel_info id 100",
        "bridge vlan add vid 100 dev bridge self",
        "ip link set vxlan0 up",
        "ip link add link bridge name vlan100 type vlan id 100",
        "ip link set vlan100 address " + MAC,
        "ip link set vlan100 master t10",
        "ip link set vlan100 up",
    ):
        r1.cmd_raises(cmd)


# the static SID of r1/frr.conf, its line and its line in the text part
BASE_SID = "fcbb:bbbb:1:fe00::/64"
BASE_LINE = SID_LINE % BASE_SID
BASE_TEXT_LINE = "   " + BASE_LINE


@pytest.fixture(scope="module")
def tgen(request):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    dataplane(r1)
    r1.load_frr_config(
        os.path.join(CWD, "r1/frr.conf"),
        daemons=["zebra", "staticd", ("bgpd", "--model")],
    )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


@pytest.fixture(autouse=True)
def skip_on_failure(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)


#
# helpers
#


def services(node, name="running"):
    "The frr-services configuration of a datastore, {} if it has none."
    return datastore(node, name, ROOT).get(MODULE, {})


def split(text):
    "A configuration text at the divider: the text part and the parsed section."
    head, sep, section = text.partition("\n" + DIVIDER + "\n")
    assert sep, "no YANG section in:\n" + text
    return head, json.loads(section)


def running_config(node):
    "show running-config: the text part and the parsed YANG section."
    return split(node.vtysh_cmd("show running-config"))


def oper_vpls(node):
    "The vpls bd100 with its operational state, as mgmtd gets it from zebra."
    xpath = ROOT + "/l3vpn[name='T10']/vpls[name='bd100']"
    out = json.loads(node.vtysh_cmd("show mgmt get-data %s with-config json" % xpath))
    for l3vpn in out.get(MODULE, {}).get("l3vpn", []):
        for vpls in l3vpn.get("vpls", []):
            return vpls
    return {}


def check_irb_resolved(node):
    irb = oper_vpls(node).get("irb", {})
    if irb.get("svi-state") != "resolved" or irb.get("oper-svi") != "vlan100":
        return "irb not resolved: %s" % irb
    return None


def stripped(text):
    "The lines of text without their indentation."
    return [line.strip() for line in text.splitlines()]


def check_text_config(node):
    "The text part reached its daemons: staticd's static SID."
    if not has_sid(node, BASE_SID):
        return "staticd has no static SID %s" % BASE_SID
    text = stripped(node.vtysh_cmd("show running-config"))
    line = BASE_LINE
    if line not in text:
        return "%r missing from show running-config" % line
    return None


def expect(fn, *args):
    _, result = topotest.run_and_expect(lambda: fn(*args), None, count=30, wait=1)
    assert result is None, result


def start_held(node, script, args, out="/dev/null"):
    """Start python3 script with args in a session of its own in node and
    hold it (claim_process()): what stop_held() stops is this process, not
    one that took its number later. setsid of a background job does not
    fork, so $! is the script's own process, but it runs the script only
    once bash and then setsid have exec'd: the claim, which asks for the
    script at python3's script position, is tried until then. Only that
    script, a file of its own, passes it, whatever runs under the number."""
    pid = node.cmd_raises(
        "setsid python3 %s %s < /dev/null > %s 2>&1 & echo $!" % (script, args, out)
    ).strip()
    name = os.path.basename(script)
    end = time.monotonic() + 5
    while True:
        proc = node.claim_process(pid, name)
        if proc is not None or time.monotonic() > end:
            break
        time.sleep(0.05)
    assert proc is not None, "%s does not run (pid %r): %s" % (
        script,
        pid,
        node.cmd("cat %s" % out) if out != "/dev/null" else "no output kept",
    )
    return proc


def stop_held(node, proc):
    "Stop a process of start_held(), if any and if it still runs."
    if proc is not None:
        node.signal_process(proc, "TERM")


def restart(tgen):
    "Stop and start every daemon of r1, the start loads /etc/frr/frr.conf."
    r1 = tgen.gears["r1"]
    r1.stop()
    r1.start()
    expect(check_text_config, r1)


def text_part(node):
    "The text part of the saved frr.conf."
    saved = node.cmd_raises("cat " + CONF)
    return saved.partition("\n" + DIVIDER + "\n")[0]


def with_section(text, section):
    "A file: the text, the divider, the section (a string or JSON data)."
    if not isinstance(section, str):
        section = json.dumps(section, indent=2) + "\n"
    return text + "\n" + DIVIDER + "\n" + section


def vtysh_status(node, args):
    status, out, err = node.net.cmd_status("vtysh " + args, warn=False)
    return status, out + err


def l3vpns(node, name="running"):
    "The names of the l3vpn entries of a datastore, sorted."
    return sorted(e["name"] for e in services(node, name).get("l3vpn", []))


def cli_engines(node, name="running"):
    "cli-engine of a datastore, [] when unset."
    data = datastore(node, name, "/frr-cli:cli")
    return data.get("frr-cli:cli", {}).get("cli-engine", [])


def l3vpn_line(name):
    "The MD-CLI line that adds l3vpn name with a VRF of the same name."
    return '/configure services l3vpn "%s" vrf %s' % (name, name.lower())


def contents(name):
    "A shell step of a terminal: frr-services in datastore name, as JSON."
    return {
        "shell": "vtysh -c 'show mgmt datastore-contents %s xpath %s json'"
        % (name, ROOT)
    }


def names_of(text):
    "The l3vpn names in the JSON of a contents() step, sorted."
    data = json.loads(text)
    return sorted(e["name"] for e in data.get(MODULE, {}).get("l3vpn", []))


def configure(node, data):
    "Replace frr-services with data (a {MODULE: ...} object, or {})."
    if data:
        edit_ok(node, "replace", ROOT, data)
    else:
        edit_ok(node, "remove", ROOT)


#
# tests
#


def test_no_section_without_model_driven_config(tgen):
    """Without model-driven configuration there is no section: show
    running-config ends with "end" and write memory saves no divider, as
    before the section existed."""
    r1 = tgen.gears["r1"]
    out = r1.vtysh_cmd("show running-config")
    assert DIVIDER not in out, out
    assert out.rstrip().endswith("\nend"), out
    assert BASE_LINE in stripped(out), out

    out = r1.vtysh_cmd("write memory")
    assert "[OK]" in out, out
    saved = r1.cmd_raises("cat " + CONF)
    assert DIVIDER not in saved, saved


def test_show_running_config(tgen):
    """show running-config: the text part, then the divider and the JSON of
    frr-services after the "end" line. No frr-services line is in the text
    part."""
    r1 = tgen.gears["r1"]
    configure(r1, EXPECTED)
    text, section = running_config(r1)
    assert BASE_LINE in stripped(text), text
    assert "services" not in text, text
    assert section == EXPECTED, section
    expect(check_irb_resolved, r1)


def test_write_memory_and_restart(tgen):
    """write memory saves both parts, a restart of all daemons loads both
    back: mgmtd's running datastore, zebra's oper state, the text part."""
    r1 = tgen.gears["r1"]
    _, before = running_config(r1)

    out = r1.vtysh_cmd("write memory")
    assert "[OK]" in out, out
    saved = r1.cmd_raises("cat " + CONF)
    logger.info("frr.conf after write memory:\n%s", saved)
    text, section = split(saved)
    assert section == EXPECTED
    assert BASE_LINE in stripped(text), saved

    restart(tgen)
    assert {MODULE: services(r1)} == EXPECTED
    assert {MODULE: services(r1, "candidate")} == EXPECTED
    expect(check_irb_resolved, r1)
    _, after = running_config(r1)
    assert after == before


def test_mark_file(tgen):
    """vtysh -m (frr-reload's parser) ends the text with "end" and copies the
    section unchanged after it."""
    r1 = tgen.gears["r1"]
    status, out = vtysh_status(r1, "-m -f " + CONF)
    assert status == 0, out
    text, section = split(out)
    assert text.rstrip().endswith("end"), text
    assert section == EXPECTED


def test_replace_divider_kept(tgen):
    """The operator's divider survives: vtysh -m copies
    "yang-config json replace" and the marked file still replaces (T10 is
    gone after a load of {}), and a refused section is saved behind the
    divider the file had, by vtysh -f and by frr-reload."""
    r1 = tgen.gears["r1"]
    text = text_part(r1)
    replace = DIVIDER + " replace"
    path, marked = "/tmp/replace.conf", "/tmp/marked.conf"
    invalid = copy(EXPECTED)
    del invalid[MODULE]["l3vpn"][0]["vpls"][0]["domain"][0]["evpn"]["vni"]
    invalid = json.dumps(invalid, indent=2) + "\n"
    try:
        for section, loader in (
            (invalid, "vtysh -f "),
            (invalid, RELOAD + " --reload "),
        ):
            r1.cmd("rm -f %s.yang-rejected" % path)
            write_daemon_file(r1, path, text + "\n" + replace + "\n" + section)
            status, out, err = r1.net.cmd_status(loader + path, warn=False)
            assert status != 0, "%s of an invalid section succeeded" % loader
            kept = r1.cmd_raises("cat %s.yang-rejected" % path)
            assert kept == replace + "\n" + section, (loader, kept)
            assert {MODULE: services(r1)} == EXPECTED

        write_daemon_file(r1, path, text + "\n" + replace + "\n{}\n")
        status, out = vtysh_status(r1, "-m -f " + path)
        assert status == 0, out
        assert replace in out.splitlines(), (
            "vtysh -m dropped the replace divider:\n" + out
        )
        write_daemon_file(r1, marked, out)
        status, out = vtysh_status(r1, "-f " + marked)
        vtysh_ok(r1, "vtysh -f", status, out)
        assert services(r1) == {}, "the marked file merged instead of replacing"
    finally:
        r1.cmd("rm -f %s.yang-rejected" % path)
        configure(r1, EXPECTED)
    assert {MODULE: services(r1)} == EXPECTED


def test_dry_run(tgen):
    """vtysh -C checks that the section is one JSON object in strict JSON
    syntax (no comments, no single quotes, no trailing comma) and nothing
    after it, or empty."""
    r1 = tgen.gears["r1"]
    text = text_part(r1)
    cases = [
        (with_section(text, EXPECTED), True),
        (with_section(text, "{}GARBAGE\n"), False),
        (with_section(text, '{ "frr-services:services": '), False),
        (with_section(text, "null\n"), False),
        (with_section(text, "[]\n"), False),
        (with_section(text, "{/*comment*/}\n"), False),
        (with_section(text, "{'frr-cli:cli':{}}\n"), False),
        (with_section(text, '{"frr-cli:cli":{},}\n'), False),
        (with_section(text, "\n"), True),
    ]
    for content, ok in cases:
        path = "/tmp/dry-run.conf"
        write_daemon_file(r1, path, content)
        status, out = vtysh_status(r1, "-C -f " + path)
        if ok:
            assert status == 0, out
        else:
            assert status != 0, content + out
            assert "The YANG section is not one JSON object" in out, out
    assert {MODULE: services(r1)} == EXPECTED


# Sections no loader may take: whitespace and a NUL byte before a valid
# object (a C string of it is empty), and a byte that is no UTF-8 in a
# string.
BAD_BYTES = [
    b"\n\x00" + json.dumps(T20).encode() + b"\n",
    b'{"frr-services:services": {"l3vpn": [{"name": "T\xff", "vrf": "t21"}]}}\n',
]


def same_bytes(node, cmd, section):
    "The bytes cmd prints are those of section."
    node.cmd_raises("rm -f /tmp/section.bin")
    write_daemon_file(node, "/tmp/section.bin", section)
    return "same" in node.cmd("%s | cmp - /tmp/section.bin && echo same" % cmd)


def test_section_bytes(tgen):
    """A section with a NUL byte or a byte that is no UTF-8, behind the
    replace divider, over running T10: vtysh -C refuses it, vtysh -m keeps
    its bytes, vtysh -f and a reload are refused with its bytes in the
    sidecar, and T10 stays."""
    r1 = tgen.gears["r1"]
    text = text_part(r1).encode()
    path = "/tmp/bytes.conf"
    after = "sed -n '/^yang-config json/,$p' %s | tail -n +2"
    for section in BAD_BYTES:
        write_daemon_file(
            r1, path, text + b"\n" + REPLACE_DIVIDER.encode() + b"\n" + section
        )
        status, out = vtysh_status(r1, "-C -f " + path)
        assert status != 0, (section, out)
        assert "The YANG section is not one JSON object" in out, out

        r1.cmd_raises(
            "rm -f /tmp/bytes-marked.conf; vtysh -m -f %s > /tmp/bytes-marked.conf"
            % path
        )
        assert same_bytes(r1, after % "/tmp/bytes-marked.conf", section), r1.cmd(
            "cat -v /tmp/bytes-marked.conf"
        )

        for cmd in ("vtysh -f " + path, RELOAD + " --reload " + path):
            r1.cmd("rm -f %s.yang-rejected" % path)
            status, out, err = r1.net.cmd_status(cmd, warn=False)
            assert status != 0, (cmd, section, out + err)
            assert {MODULE: services(r1)} == EXPECTED, (cmd, section)
            assert {MODULE: services(r1, "candidate")} == EXPECTED, (cmd, section)
            first = r1.cmd("head -1 %s.yang-rejected" % path).strip()
            assert first == REPLACE_DIVIDER, (cmd, first)
            assert same_bytes(r1, "tail -n +2 %s.yang-rejected" % path, section), (
                cmd,
                r1.cmd("cat -v %s.yang-rejected" % path),
            )
    r1.cmd(
        "rm -f %s %s.yang-rejected /tmp/bytes-marked.conf /tmp/section.bin"
        % (path, path)
    )


def refused_section(tgen, section, message):
    """Start r1 with a YANG section that mgmtd refuses: the text part loads,
    frr-services stays empty, the section is kept in frr.conf.yang-rejected,
    and loading the file again says why."""
    r1 = tgen.gears["r1"]
    text = text_part(r1)
    r1.cmd("rm -f " + REJECTED)
    write_daemon_file(r1, CONF, with_section(text, section))

    restart(tgen)
    assert services(r1) == {}
    assert services(r1, "candidate") == {}
    kept = r1.cmd_raises("cat " + REJECTED)
    assert kept == DIVIDER + "\n" + section, kept

    status, out = vtysh_status(r1, "-f " + CONF)
    assert status != 0, out
    assert message in out, out
    assert "it is saved in " + REJECTED in out, out
    expect(check_text_config, r1)
    assert services(r1) == {}

    # Saving now writes the empty section, the refused one stays aside.
    assert "[OK]" in r1.vtysh_cmd("write memory")
    assert r1.cmd_raises("cat " + REJECTED) == kept
    write_daemon_file(r1, CONF, with_section(text, EXPECTED))
    r1.cmd("rm -f " + REJECTED)


def test_section_does_not_parse(tgen):
    "A YANG section that is not JSON."
    refused_section(
        tgen,
        '{\n  "frr-services:services": {\n    "l3vpn": [ { "name": "T10", \n',
        "The YANG section does not parse",
    )


def test_section_does_not_validate(tgen):
    "A YANG section that parses but fails validation: the vni is mandatory."
    section = copy(EXPECTED)
    del section[MODULE]["l3vpn"][0]["vpls"][0]["domain"][0]["evpn"]["vni"]
    refused_section(tgen, json.dumps(section, indent=2) + "\n", 'Mandatory node "vni"')


def test_section_of_legacy_module(tgen):
    """A YANG section with configuration of a module that is not
    model-driven (frr-staticd's tree has a text form) is refused whole."""
    section = copy(EXPECTED)
    section["frr-routing:routing"] = {}
    refused_section(
        tgen,
        json.dumps(section, indent=2) + "\n",
        "holds configuration of frr-routing, which is not model-driven",
    )


# A list key with a quote breaks a path a daemon builds by a format string:
# mgmtd refuses it at the commit, whichever source the commit comes from.
QUOTED_VIEWS = {"o'neil": 65011, 'say"hi"': 65012}


def quoted_key_refusal(name):
    "The refusal of a view whose name holds a quote."
    return "/frr-bgp:bgp/view: key name is %s, a list key cannot hold a quote" % name


def test_section_with_a_quote_in_a_key(tgen):
    """A YANG section with a view whose name holds a quote is refused whole,
    for a single and for a double quote."""
    for name, number in QUOTED_VIEWS.items():
        section = copy(EXPECTED)
        section["frr-bgp:bgp"] = {"view": [{"name": name, "autonomous-system": number}]}
        refused_section(
            tgen, json.dumps(section, indent=2) + "\n", quoted_key_refusal(name)
        )
        views = datastore(tgen.gears["r1"], "running", "/frr-bgp:bgp")
        assert "view" not in views.get("frr-bgp:bgp", {}), views


def test_native_edit_with_a_quote_in_a_key(tgen):
    """A native edit that adds a view whose name holds a quote is refused
    and changes nothing."""
    r1 = tgen.gears["r1"]
    for name, number in QUOTED_VIEWS.items():
        native_edit_refused(
            r1,
            "merge",
            "/frr-bgp:bgp",
            {"frr-bgp:bgp": {"view": [{"name": name, "autonomous-system": number}]}},
            quoted_key_refusal(name),
            ["/frr-bgp:bgp", ROOT],
        )


PROFILE = "/frr-defaults:defaults/profile"
DEFAULT_TAG = {"ietf-netconf-with-defaults:default": True}
VIEW = {
    "frr-bgp:bgp": {
        "view": [
            {
                "name": "v1",
                "autonomous-system": 65100,
                "neighbor": [{"address": "192.0.2.3", "remote-as": 65003}],
            }
        ]
    }
}


def default_refused(path):
    "The refusal of a section that holds a node marked as a default."
    return "holds the default of %s, which is not configuration" % path


def canonical(node, section):
    "XFRR_yang_section_canonical of section: (exit status, output)."
    fname = topotest.get_file(section)
    try:
        return vtysh_status(node, "-c 'XFRR_yang_section_canonical %s'" % fname)
    finally:
        os.unlink(fname)


def test_section_with_a_default_annotation(tgen):
    """A section whose profile carries the annotation of a default value
    (RFC 6243) is refused whole, by the load and by the canonical form
    frr-reload compares in: the leaf would be datacenter to mgmtd and a
    reset to its backends."""
    section = copy(EXPECTED)
    section["frr-defaults:defaults"] = {
        "profile": "frr-defaults:datacenter",
        "@profile": DEFAULT_TAG,
    }
    section = json.dumps(section, indent=2) + "\n"
    # vtysh -c exits 0 on a command's warning: frr-reload tells the refusal
    # by the canonical form it does not get, as here
    _, out = canonical(tgen.gears["r1"], section)
    assert default_refused(PROFILE) in out, out
    assert "{" not in out, out
    refused_section(tgen, section, default_refused(PROFILE))


def tagged(node, xpath):
    "The configuration under xpath with the defaults, tagged (RFC 6243)."
    return json.loads(
        node.vtysh_cmd(
            "show mgmt get-data %s datastore running only-config"
            " with-defaults all-tag json" % xpath
        )
    )


def tagged_paths(data, path=""):
    "The paths (keys left out) of the members of data tagged as defaults."
    found = []
    if isinstance(data, list):
        for entry in data:
            found += tagged_paths(entry, path)
    elif isinstance(data, dict):
        for name, value in data.items():
            if name.startswith("@"):
                if isinstance(value, dict) and value.get(
                    "ietf-netconf-with-defaults:default"
                ):
                    found.append("%s/%s" % (path, name[1:]))
                continue
            found += tagged_paths(value, "%s/%s" % (path, name))
    return found


def unset_profile_leaves_file(node):
    "A file with the services, datacenter and a view with no profile leaf set."
    section = copy(EXPECTED)
    section.update(copy(DATACENTER))
    section.update(copy(VIEW))
    return with_section(text_part(node), section), section


def test_tagged_output_loaded_back(tgen):
    """The output of get-data with the defaults tagged, loaded back as a
    section, is refused naming a node: a value shown for an unset profile
    leaf never becomes configuration."""
    r1 = tgen.gears["r1"]
    path = "/tmp/tagged.conf"
    conf, section = unset_profile_leaves_file(r1)
    try:
        write_daemon_file(r1, path, conf)
        status, out = vtysh_status(r1, "-f " + path)
        assert status == 0, out
        before = datastore(r1, "running", "/frr-bgp:bgp")
        shown = tagged(r1, "/frr-bgp:bgp")
        paths = tagged_paths(shown)
        assert "/frr-bgp:bgp/view/ebgp-requires-policy" in paths, shown

        section = copy(EXPECTED)
        section.update(copy(DATACENTER))
        section.update(shown)
        r1.cmd("rm -f %s.yang-rejected" % path)
        write_daemon_file(r1, path, with_section(text_part(r1), section))
        status, out = vtysh_status(r1, "-f " + path)
        assert status != 0, out
        assert "holds the default of /frr-bgp:bgp/" in out, out
        assert datastore(r1, "running", "/frr-bgp:bgp") == before
    finally:
        r1.cmd("rm -f %s %s.yang-rejected" % (path, path))


def test_saved_unset_profile_leaves_load_back(tgen):
    """Saving a configuration whose profile leaves are unset under
    datacenter writes no default annotation, and the saved file loads back
    unrefused at the start and through frr-reload, to the same running
    configuration."""
    r1 = tgen.gears["r1"]
    conf, section = unset_profile_leaves_file(r1)
    text = text_part(r1)
    try:
        write_daemon_file(r1, CONF, conf)
        restart(tgen)
        assert "[OK]" in r1.vtysh_cmd("write memory")
        saved = r1.cmd_raises("cat " + CONF)
        assert "ietf-netconf-with-defaults" not in saved, saved
        head, data = split(saved)
        # write names an identity of the leaf's own module without its
        # prefix (RFC 7951, 6.8)
        written = copy(section)
        written["frr-defaults:defaults"] = {"profile": "datacenter"}
        assert data == written, data
        before = running_config(r1)

        r1.cmd("rm -f " + REJECTED)
        restart(tgen)
        assert r1.cmd("ls %s 2>/dev/null" % REJECTED).strip() == ""
        assert running_config(r1) == before

        status, out, err = r1.net.cmd_status(
            "%s --reload %s" % (RELOAD, CONF), warn=False
        )
        assert status == 0, out + err
        assert "ietf-netconf-with-defaults" not in out + err
        assert r1.cmd("ls %s 2>/dev/null" % REJECTED).strip() == ""
        assert running_config(r1) == before
    finally:
        r1.cmd("rm -f " + REJECTED)
        write_daemon_file(r1, CONF, with_section(text, EXPECTED))
    restart(tgen)
    assert {MODULE: services(r1)} == EXPECTED


def test_section_restored(tgen):
    "The good section loads into the running daemons with vtysh -f."
    r1 = tgen.gears["r1"]
    restart(tgen)
    assert {MODULE: services(r1)} == EXPECTED
    configure(r1, {})
    assert services(r1) == {}
    status, out = vtysh_status(r1, "-f " + CONF)
    vtysh_ok(r1, "vtysh -f", status, out)
    assert {MODULE: services(r1)} == EXPECTED
    expect(check_irb_resolved, r1)


def test_file_without_section(tgen):
    """vtysh -f merges: a file without a section and a file with an empty
    section leave frr-services alone."""
    r1 = tgen.gears["r1"]
    path = "/tmp/text-only.conf"
    for content in (text_part(r1), with_section(text_part(r1), "{}\n")):
        write_daemon_file(r1, path, content)
        status, out = vtysh_status(r1, "-f " + path)
        vtysh_ok(r1, "vtysh -f", status, out)
        assert {MODULE: services(r1)} == EXPECTED
        assert {MODULE: services(r1, "candidate")} == EXPECTED
        expect(check_text_config, r1)


def test_file_load_merges(tgen):
    """vtysh -f merges the section into the model-driven configuration,
    frr-reload replaces it with the section. With T10 and cli-engine
    running, a file with T20 only and then one with {} add T20 and remove
    nothing. A reload of the T20 file leaves T20 alone, also after write
    memory and a restart."""
    r1 = tgen.gears["r1"]
    text = text_part(r1)
    md_ok(
        r1,
        [
            "edit-config exclusive",
            "/configure cli cli-engine [legacy-cli md-cli]",
            "commit",
            "quit-config",
        ],
    )
    path = "/tmp/t20.conf"
    try:
        for section in (T20, {}):
            write_daemon_file(r1, path, with_section(text, section))
            status, out = vtysh_status(r1, "-f " + path)
            vtysh_ok(r1, "vtysh -f", status, out)
            assert l3vpns(r1) == ["T10", "T20"], services(r1)
            assert cli_engines(r1) == ["legacy-cli", "md-cli"]
            assert services(r1, "candidate") == services(r1)

        write_daemon_file(r1, path, with_section(text, T20))
        r1.cmd_raises("%s --reload %s" % (RELOAD, path))
        assert {MODULE: services(r1)} == T20
        assert cli_engines(r1) == []
        assert "[OK]" in r1.vtysh_cmd("write memory")
        restart(tgen)
        assert {MODULE: services(r1)} == T20
        assert cli_engines(r1) == []
    finally:
        write_daemon_file(r1, CONF, with_section(text, EXPECTED))
        restart(tgen)
    assert {MODULE: services(r1)} == EXPECTED
    assert cli_engines(r1) == []


def test_file_load_refused_with_global_edits(tgen):
    """While a global MD-CLI session has model-driven changes in the
    candidate that are not committed, a file load with a YANG section is
    refused before either datastore changes: vtysh -f of a file that sets
    the leaf the session changed, vtysh -f of a file with another tenant,
    and a reload. This holds for a pending change of T10's VRF and for a
    pending new tenant T31."""
    r1 = tgen.gears["r1"]
    text = text_part(r1)
    same = copy(EXPECTED)
    same[MODULE]["l3vpn"][0]["vrf"] = "from-file"
    files = ["/tmp/same.conf", "/tmp/t20.conf"]
    write_daemon_file(r1, files[0], with_section(text, same))
    write_daemon_file(r1, files[1], with_section(text, T20))
    t10 = copy(EXPECTED)
    t10[MODULE]["l3vpn"][0]["vrf"] = "pending"
    t31 = copy(EXPECTED)
    t31[MODULE]["l3vpn"].append({"name": "T31", "vrf": "t31"})
    pending = [
        ('/configure services l3vpn "T10" vrf pending', t10),
        (l3vpn_line("T31"), t31),
    ]
    loads = ["vtysh -f " + path for path in files] + [RELOAD + " --reload " + files[1]]
    try:
        for line, candidate in pending:
            steps = [
                {"send": "/!md-cli"},
                {"send": "edit-config global"},
                {"send": line},
            ]
            for cmd in loads:
                steps += [
                    {"shell": "%s 2>&1; echo rc=$?" % cmd},
                    contents("running"),
                    contents("candidate"),
                ]
            steps += [{"send": "discard"}, {"send": "quit-config"}]
            res = terminal(r1, steps)
            for k, cmd in enumerate(loads):
                out, running, cand = res[3 + 3 * k : 6 + 3 * k]
                assert "rc=0" not in out, "%s was not refused: %s" % (cmd, out)
                if cmd.startswith("vtysh"):
                    assert "changes that are not committed" in out, out
                assert json.loads(running) == EXPECTED, (cmd, running)
                assert json.loads(cand) == candidate, (cmd, cand)
    finally:
        r1.cmd("rm -f /tmp/same.conf.yang-rejected /tmp/t20.conf.yang-rejected")
    assert {MODULE: services(r1)} == EXPECTED
    assert {MODULE: services(r1, "candidate")} == EXPECTED
    expect(check_irb_resolved, r1)


TEST_ROOT = "/frr-test-config:frr-test-config"


def test_file_load_refused_with_explicit_default(tgen):
    """A global MD-CLI session sets test-default to its default value 10, an
    explicit value running does not have. A file load with a new text SID
    and an unrelated section is refused like for any other pending change:
    status not 0, the SID applied, the section in the sidecar, and the
    explicit 10 still in the candidate."""
    r1 = tgen.gears["r1"]
    new_sid = "fcbb:bbbb:1:fe20::/64"
    path = "/tmp/default.conf"
    section = json.dumps(T20, indent=2) + "\n"
    write_daemon_file(
        r1,
        path,
        with_section(text_part(r1) + "\n" + sid_text(new_sid), section),
    )
    show = "vtysh -c 'show mgmt datastore-contents %s xpath " + TEST_ROOT + " json'"
    try:
        res = terminal(
            r1,
            [
                {"send": "/!md-cli"},
                {"send": "edit-config global"},
                {"send": "/configure frr-test-config test-default 10"},
                {"shell": "vtysh -f %s 2>&1; echo rc=$?" % path},
                {"shell": show % "candidate"},
                {"shell": show % "running"},
                {"send": "discard"},
                {"send": "quit-config"},
            ],
        )
        out, cand, running = res[3:6]
        assert "rc=0" not in out, "the load was not refused: " + out
        assert "changes that are not committed" in out, out
        assert '"test-default": 10' in cand, "the explicit 10 is gone: " + cand
        assert "test-default" not in running, running
        kept = r1.cmd_raises("cat %s.yang-rejected" % path)
        assert kept == DIVIDER + "\n" + section, kept
        assert sid_appears(r1, new_sid)
        assert {MODULE: services(r1)} == EXPECTED
    finally:
        r1.cmd("rm -f %s %s.yang-rejected" % (path, path))
        r1.vtysh_cmd("configure terminal\n" + sid_text(new_sid, no=True))


def big_services(count):
    "frr-services with count tenants, larger than one chunk of the load."
    data = copy(EXPECTED)
    for i in range(count):
        data[MODULE]["l3vpn"].append(
            {"name": "tenant-%03d" % i, "vrf": "vrf-tenant-%03d" % i}
        )
    return data


def test_section_in_chunks(tgen):
    """A section larger than the 3000 bytes vtysh sends in one line loads
    whole, and is saved whole."""
    r1 = tgen.gears["r1"]
    data = big_services(200)
    section = json.dumps(data, indent=2) + "\n"
    assert (len(section.encode()) + 2999) // 3000 > 3
    content = with_section(text_part(r1), section)
    path = "/tmp/big.conf"
    write_daemon_file(r1, path, content)
    status, out = vtysh_status(r1, "-f " + path)
    vtysh_ok(r1, "vtysh -f", status, out)
    assert {MODULE: services(r1)} == data
    _, section = running_config(r1)
    assert section == data

    # a merge of the smaller file removes nothing
    status, out = vtysh_status(r1, "-f " + CONF)
    vtysh_ok(r1, "vtysh -f", status, out)
    assert {MODULE: services(r1)} == data
    configure(r1, EXPECTED)
    assert {MODULE: services(r1)} == EXPECTED


# A vty socket that answers every line with success, as mgmtd's would,
# and drops the connection in the middle of a section's delivery: after it
# acknowledged the first chunk ("chunk"), or when the load comes, without a
# reply ("load"). It accepts a new connection afterwards.
FAKE_MGMTD = r"""
import os, socket, sys

path, mode, log = sys.argv[1:4]
if os.path.exists(path):
    os.unlink(path)
srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
srv.bind(path)
srv.listen(5)
dropped = False
while True:
    conn, _ = srv.accept()
    buf = b""
    while True:
        data = conn.recv(65536)
        if not data:
            break
        buf += data
        while b"\0" in buf:
            line, buf = buf.split(b"\0", 1)
            word = line.split(b" ")[0].decode(errors="replace")
            with open(log, "a") as fh:
                fh.write(word + "\n")
            if not dropped and mode == "load" and word == "XFRR_yang_section_load":
                dropped = True
                conn.close()
                break
            conn.sendall(b"\0\0\0\0")
            if not dropped and mode == "chunk" and word == "XFRR_yang_section_data":
                dropped = True
                conn.close()
                break
        if conn.fileno() < 0:
            break
"""


def test_section_delivery_lost(tgen):
    """mgmtd's connection goes away while vtysh delivers a section of
    several chunks, after an acknowledged chunk or before the reply to the
    load: vtysh -f fails and keeps the whole section in the sidecar, a lost
    reply to the load says that the outcome is unknown."""
    r1 = tgen.gears["r1"]
    sockdir = "/tmp/fakevty"
    path = "/tmp/lost.conf"
    section = json.dumps(big_services(100), indent=2) + "\n"
    assert len(section) > 2 * 3000
    write_daemon_file(r1, path, with_section("!", section))
    script = topotest.get_file(FAKE_MGMTD)
    fake = None
    try:
        for mode in ("chunk", "load"):
            r1.cmd("rm -rf %s %s.yang-rejected; mkdir -p %s" % (sockdir, path, sockdir))
            fake = start_held(
                r1, script, "%s/mgmtd.vty %s %s/log" % (sockdir, mode, sockdir)
            )
            wait = (
                "for i in $(seq 50); do [ -S %s/mgmtd.vty ] && break; sleep 0.1; done"
            )
            r1.cmd(wait % sockdir)
            status, out, err = r1.net.cmd_status(
                "timeout 60 vtysh --vty_socket %s -f %s" % (sockdir, path), warn=False
            )
            log = r1.cmd("cat %s/log" % sockdir)
            stop_held(r1, fake)
            fake = None
            assert "XFRR_yang_section_data" in log, (mode, log, out + err)
            assert status != 0, (mode, out + err, log)
            kept = r1.cmd("cat %s.yang-rejected" % path)
            assert kept == DIVIDER + "\n" + section, (mode, kept[:200], out + err)
            if mode == "load":
                assert "unknown" in out + err, out + err
    finally:
        stop_held(r1, fake)
        os.unlink(script)
        r1.cmd("rm -rf %s %s %s.yang-rejected" % (sockdir, path, path))


# A relay between vtysh and mgmtd's vty socket that logs the first word of
# every line with the number of its connection. On the first connection it
# drops vtysh right after the reply to the last of its chunks: it stops
# reading from vtysh before that reply (a write of vtysh fails from then on)
# and closes both sides after it. Later connections are relayed as they are.
RELAY_MGMTD = r"""
import os, socket, sys

path, upstream, chunks, log = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
if os.path.exists(path):
    os.unlink(path)
srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
srv.bind(path)
srv.listen(5)


def reply(up):
    buf = b""
    while True:
        i = buf.find(b"\0\0\0")
        if i >= 0 and len(buf) > i + 3:
            return buf
        data = up.recv(65536)
        if not data:
            return None
        buf += data


nconn = 0
while True:
    conn, _ = srv.accept()
    nconn += 1
    up = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    up.connect(upstream)
    buf, seen = b"", 0
    while True:
        data = conn.recv(65536)
        if not data:
            break
        buf += data
        dropped = False
        while b"\0" in buf:
            line, buf = buf.split(b"\0", 1)
            word = line.split(b" ")[0].decode(errors="replace")
            with open(log, "a") as fh:
                fh.write("%d %s\n" % (nconn, word))
            up.sendall(line + b"\0")
            answer = reply(up)
            if answer is None:
                dropped = True
                break
            if nconn == 1 and word == "XFRR_yang_section_data":
                seen += 1
                if seen == chunks:
                    conn.shutdown(socket.SHUT_RD)
                    conn.sendall(answer)
                    dropped = True
                    break
            conn.sendall(answer)
        if dropped:
            break
    conn.close()
    up.close()
"""


def test_section_load_not_retried(tgen):
    """mgmtd's connection goes away after the reply to the last chunk of a
    replacement and before vtysh sends the load: vtysh -f fails and keeps
    the whole section in the sidecar, no other connection gets a load (its
    vty has none of the chunks, the empty replacement would clear
    frr-services), and running keeps T10."""
    r1 = tgen.gears["r1"]
    sockdir = "/tmp/relayvty"
    path = "/tmp/retry.conf"
    section = json.dumps(big_services(100), indent=2) + "\n"
    chunks = (len(section.encode()) + 2999) // 3000
    assert chunks > 2
    write_daemon_file(r1, path, "!\n" + REPLACE_DIVIDER + "\n" + section)
    script = topotest.get_file(RELAY_MGMTD)
    r1.cmd("rm -rf %s %s.yang-rejected; mkdir -p %s" % (sockdir, path, sockdir))
    relay = None
    try:
        relay = start_held(
            r1,
            script,
            "%s/mgmtd.vty /var/run/frr/mgmtd.vty %d %s/log"
            % (sockdir, chunks, sockdir),
        )
        r1.cmd(
            "for i in $(seq 50); do [ -S %s/mgmtd.vty ] && break; sleep 0.1; done"
            % sockdir
        )
        status, out, err = r1.net.cmd_status(
            "timeout 60 vtysh --vty_socket %s -f %s" % (sockdir, path), warn=False
        )
        log = r1.cmd("cat %s/log" % sockdir)
        logger.info("relay log:\n%s", log)
        lines = [line.split() for line in log.splitlines() if line.strip()]
        data = [w for n, w in lines if n == "1" and w == "XFRR_yang_section_data"]
        assert len(data) == chunks, (chunks, log)
        loads = [n for n, w in lines if w == "XFRR_yang_section_load" and n != "1"]
        assert not loads, "a load went to connection %s:\n%s" % (loads, log)
        assert status != 0, out + err
        assert {MODULE: services(r1)} == EXPECTED
        kept = r1.cmd("cat %s.yang-rejected" % path)
        assert kept == REPLACE_DIVIDER + "\n" + section, (kept[:200], out + err)
    finally:
        stop_held(r1, relay)
        os.unlink(script)
        r1.cmd("rm -rf %s %s %s.yang-rejected" % (sockdir, path, path))
        if {MODULE: services(r1)} != EXPECTED:
            configure(r1, EXPECTED)


# A read error in a configuration file: the file is a FIFO, the reader gets
# part a of it, and once it has read all of a, the FIFO is made
# non-blocking in the reader's own open file (pidfd_getfd(2)). Part b goes
# after that, so the read after b fails with EAGAIN while the writer keeps
# the FIFO open. "spawn" runs a command with {} as the FIFO and exits with
# its status, "wait" takes the first other process that opens the FIFO.
# "spawnall" is "spawn" for a command whose children read the FIFO too
# (vtysh -f forks one per daemon): every process gets its descriptors
# changed, and part b goes again and again until the command ends, since a
# reader that already waited in read(2) only fails on its next one.
INJECT = r"""
import ctypes, fcntl, os, struct, subprocess, sys, termios, time

fifo, mode, a, b = sys.argv[1:5]
cmd = sys.argv[5:]
a, b = open(a, "rb").read(), open(b, "rb").read()
libc = ctypes.CDLL(None, use_errno=True)


def reader():
    for pid in os.listdir("/proc"):
        if not pid.isdigit() or int(pid) == os.getpid():
            continue
        try:
            for fd in os.listdir("/proc/%s/fd" % pid):
                if os.readlink("/proc/%s/fd/%s" % (pid, fd)) == fifo:
                    return int(pid), int(fd)
        except OSError:
            pass
    return None


def fds_of(pid):
    "The descriptors of pid on the FIFO: a reader may hold more than one."
    fds = []
    for fd in os.listdir("/proc/%d/fd" % pid):
        try:
            if os.readlink("/proc/%d/fd/%s" % (pid, fd)) == fifo:
                fds.append(int(fd))
        except OSError:
            pass
    return fds


def readers():
    "Every other process with the FIFO open."
    pids = []
    for pid in os.listdir("/proc"):
        if not pid.isdigit() or int(pid) == os.getpid():
            continue
        try:
            if fds_of(int(pid)):
                pids.append(int(pid))
        except OSError:
            pass
    return pids


def nonblocking(pid):
    "Make the FIFO non-blocking in the open files of pid, False if it is gone."
    try:
        pidfd = os.pidfd_open(pid)
        fds = fds_of(pid)
    except OSError:
        return False
    for fd in fds:
        dup = libc.syscall(438, pidfd, fd, 0)
        if dup < 0:
            os.close(pidfd)
            return False
        flags = fcntl.fcntl(dup, fcntl.F_GETFL)
        fcntl.fcntl(dup, fcntl.F_SETFL, flags | os.O_NONBLOCK)
        os.close(dup)
    os.close(pidfd)
    return True


def pending(fd):
    return struct.unpack("i", fcntl.ioctl(fd, termios.FIONREAD, b"\0" * 4))[0]


if os.path.lexists(fifo):
    os.unlink(fifo)
os.mkfifo(fifo, 0o644)
if os.getuid() == 0:
    os.system("chown frr:frr %s" % fifo)
child = None
if mode in ("spawn", "spawnall"):
    child = subprocess.Popen([fifo if c == "{}" else c for c in cmd])
w = os.open(fifo, os.O_WRONLY)
end = time.monotonic() + 30
found = None
while not found and time.monotonic() < end:
    found = reader()
pid = found[0]
os.write(w, a)
while pending(w) and time.monotonic() < end:
    time.sleep(0.01)
# the one that read a is open now (vtysh -f also holds one for its flock)
if not nonblocking(pid):
    sys.exit("pidfd_getfd: " + os.strerror(ctypes.get_errno()))
os.write(w, b)
if mode == "spawnall":
    end = time.monotonic() + 60
    while child.poll() is None and time.monotonic() < end:
        for other in readers():
            nonblocking(other)
        try:
            if not pending(w):
                os.write(w, b)
        except OSError:
            break
        time.sleep(0.05)
if child:
    try:
        rc = child.wait(timeout=1 if mode == "spawnall" else 60)
    except subprocess.TimeoutExpired:
        # the end of the FIFO would be an end of file: no section must load
        child.kill()
        child.wait()
        rc = 124
    os.close(w)
    sys.exit(rc)
while reader() and time.monotonic() < end + 30:
    time.sleep(0.1)
os.close(w)
"""


def read_error_parts(text, where):
    """The parts a and b of a file with a replacement section that INJECT
    gives a reader: the error comes in the text part after its third line,
    right after the divider, or after a complete JSON object (T20)."""
    if where == "text":
        return "\n".join(text.split("\n")[:3]), "\n"
    if where == "divider":
        return text + "\n" + REPLACE_DIVIDER, "\n"
    return text + "\n" + REPLACE_DIVIDER + "\n" + json.dumps(T20), "\n"


def put_parts(node, a, b):
    "The parts in /tmp/part-a and /tmp/part-b of node."
    write_daemon_file(node, "/tmp/part-a", a)
    write_daemon_file(node, "/tmp/part-b", b)


# what a reader says about a read error, by the place of the error
READ_ERROR = {
    "text": "Could not read the configuration file",
    "divider": "Could not read the YANG section",
    "object": "Could not read the YANG section",
}


def test_section_read_error(tgen):
    """A read error in the text part, right after the divider or after a
    complete JSON object of the YANG section is no end of file: vtysh -C,
    vtysh -m and vtysh -f fail with the reader's message and status, and a
    reload (vtysh -m on its file) fails before it changes anything, its new
    SID included. Running keeps T10. In the text part the reader has three
    lines of the file by then: a reload that took them for the file would
    remove the rest of the text (the static SID of r1/frr.conf) and
    all of frr-services, so the reload goes first there. The same for vtysh
    -f without mgmtd, where the child for mgmtd only looks for the section."""
    r1 = tgen.gears["r1"]
    new_sid = "fcbb:bbbb:1:fe31::/64"
    text = text_part(r1) + "\n" + sid_text(new_sid)
    script = topotest.get_file(INJECT)
    fifo = "/tmp/section.fifo"
    wrapdir = "/tmp/vtyshwrap"
    sockdir = "/tmp/vtysh-staticd"
    path = "/tmp/read-error.conf"
    inject = "python3 %s %s " % (script, fifo)
    # frr-reload's vtysh: its vtysh -m of the file reads the FIFO instead
    vtysh = r1.cmd_raises("command -v vtysh").strip()
    wrapper = (
        "#!/usr/bin/env python3\n"
        "import os, sys\n"
        "args = sys.argv[1:]\n"
        "if '-m' in args and %r in args:\n"
        "    args = ['{}' if a == %r else a for a in args]\n"
        "    cmd = %r.split() + ['spawn', '/tmp/part-a', '/tmp/part-b', %r]\n"
        "    os.execvp('python3', cmd + args)\n"
        "os.execv(%r, [%r] + args)\n" % (path, path, inject, vtysh, vtysh, vtysh)
    )
    try:
        r1.cmd_raises("mkdir -p %s" % wrapdir)
        write_daemon_file(r1, wrapdir + "/vtysh", wrapper)
        r1.cmd_raises("chmod 0755 %s/vtysh" % wrapdir)

        def reload(where):
            # the status is frr-reload's own: 124 would be INJECT's timeout
            status, out, err = r1.net.cmd_status(
                "%s --bindir %s --reload %s" % (RELOAD, wrapdir, path), warn=False
            )
            logger.info("%s, reload: %d\n%s%s", where, status, out, err)
            assert status == 1, (where, status, out + err)
            assert READ_ERROR[where] in out + err, (where, out + err)
            assert {MODULE: services(r1)} == EXPECTED, where
            assert check_text_config(r1) is None, (where, check_text_config(r1))
            assert sid_stays_absent(r1, new_sid), (
                "the reload applied its text: %s" % where
            )

        for where in ("text", "divider", "object"):
            a, b = read_error_parts(text, where)
            put_parts(r1, a, b)
            write_daemon_file(r1, path, a + b)
            if where == "text":
                reload(where)
            for args in ("-C -f {}", "-m -f {}", "--no-fork -f {}"):
                cmd = inject + "spawn /tmp/part-a /tmp/part-b vtysh " + args
                r1.cmd("rm -f %s.yang-rejected" % fifo)
                status, out, err = r1.net.cmd_status(cmd, warn=False)
                logger.info("%s, %s: %d\n%s%s", where, args, status, out, err)
                # vtysh's own status: 124 would be INJECT's timeout
                assert status == 13, (where, args, status, out + err)
                assert READ_ERROR[where] in out + err, (where, args, out + err)
                assert {MODULE: services(r1)} == EXPECTED, (where, args)
                assert {MODULE: services(r1, "candidate")} == EXPECTED, (where, args)
            r1.vtysh_cmd("configure terminal\n" + sid_text(new_sid, no=True))
            if where != "text":
                reload(where)

        # mgmtd is not there for this vtysh (its socket directory has
        # staticd only): the child for mgmtd looks for the section, the
        # child for staticd reads the text, and both get the read error
        a, b = read_error_parts(text, "text")
        put_parts(r1, a, b)
        r1.cmd_raises(
            "mkdir -p %s && ln -sf /var/run/frr/staticd.vty %s/" % (sockdir, sockdir)
        )
        cmd = "%sspawnall /tmp/part-a /tmp/part-b vtysh --vty_socket %s -f {}" % (
            inject,
            sockdir,
        )
        status, out, err = r1.net.cmd_status(cmd, warn=False)
        logger.info("without mgmtd: %d\n%s%s", status, out, err)
        assert status == 13, (status, out + err)
        assert "to find its YANG section" in out + err, out + err
        assert READ_ERROR["text"] + " after line" in out + err, out + err
        assert {MODULE: services(r1)} == EXPECTED
    finally:
        os.unlink(script)
        r1.cmd(
            "rm -rf %s %s %s %s %s.yang-rejected /tmp/part-a /tmp/part-b"
            % (fifo, wrapdir, sockdir, path, path)
        )
        r1.vtysh_cmd("configure terminal\n" + sid_text(new_sid, no=True))
        # a reload that took a part of the file for the file removed the rest
        if check_text_config(r1) is not None:
            r1.cmd("vtysh -f " + CONF)
        if {MODULE: services(r1)} != EXPECTED:
            configure(r1, EXPECTED)


def test_mgmtd_own_file_read_error(tgen):
    """mgmtd's own file with a read error in its section after a complete
    JSON object (T20): mgmtd starts without the section and says why."""
    r1 = tgen.gears["r1"]
    text = text_part(r1)
    script = topotest.get_file(INJECT)
    log = os.path.join(r1.gearlogdir, "mgmtd.log")
    inject = None
    try:
        write_daemon_file(r1, CONF, text + "\n")
        a, b = read_error_parts("!", "object")
        put_parts(r1, a, b)
        inject = start_held(
            r1,
            script,
            "%s wait /tmp/part-a /tmp/part-b" % MGMTD_CONF,
            "/tmp/inject.log",
        )
        r1.cmd(
            "for i in $(seq 50); do [ -p %s ] && break; sleep 0.1; done" % MGMTD_CONF
        )
        before = r1.cmd("grep -c 'Could not read the YANG section' %s" % log)
        restart(tgen)
        assert services(r1) == {}, "mgmtd took the section"
        after = r1.cmd("grep -c 'Could not read the YANG section' %s" % log)
        assert int(after or 0) > int(before or 0), r1.cmd("cat /tmp/inject.log")
    finally:
        stop_held(r1, inject)
        os.unlink(script)
        r1.cmd(
            "rm -f %s %s.yang-rejected /tmp/part-a /tmp/part-b"
            % (MGMTD_CONF, MGMTD_CONF)
        )
        write_daemon_file(r1, CONF, with_section(text, EXPECTED))
    restart(tgen)
    assert {MODULE: services(r1)} == EXPECTED


def test_mgmtd_own_file_text_read_error(tgen):
    """A read error in the text of mgmtd's own file at its start, after the
    file's first line: mgmtd says so in its log. The reader is the one all
    daemons read their own files with (lib/command.c), and no caller of it
    looks at its result. frr.conf loads as before."""
    r1 = tgen.gears["r1"]
    script = topotest.get_file(INJECT)
    message = "Could not read the configuration file"
    log = os.path.join(r1.gearlogdir, "mgmtd.log")
    inject = None
    try:
        put_parts(r1, "!", "\n")
        inject = start_held(
            r1,
            script,
            "%s wait /tmp/part-a /tmp/part-b" % MGMTD_CONF,
            "/tmp/inject.log",
        )
        r1.cmd(
            "for i in $(seq 50); do [ -p %s ] && break; sleep 0.1; done" % MGMTD_CONF
        )
        before = r1.cmd("grep -c '%s' %s" % (message, log))
        restart(tgen)
        after = r1.cmd("grep -c '%s' %s" % (message, log))
        assert int(after or 0) == int(before or 0) + 1, r1.cmd("cat /tmp/inject.log")
        assert {MODULE: services(r1)} == EXPECTED
    finally:
        stop_held(r1, inject)
        os.unlink(script)
        r1.cmd(
            "rm -f %s %s.yang-rejected /tmp/part-a /tmp/part-b"
            % (MGMTD_CONF, MGMTD_CONF)
        )
    restart(tgen)
    assert {MODULE: services(r1)} == EXPECTED


CONTROL_BYTES = ["\f\n", "\v\n"]


def test_section_control_bytes(tgen):
    """A section of a form feed or a vertical tab is no empty section (JSON
    white space is space, tab, LF and CR): behind the replace divider over
    running T10 the dry run, vtysh -f, a reload, the MD-CLI's load replace
    and mgmtd's own file refuse it, and T10 stays."""
    r1 = tgen.gears["r1"]
    text = text_part(r1)
    path = "/tmp/control.conf"
    load = "/tmp/control.json"
    try:
        for byte in CONTROL_BYTES:
            write_daemon_file(r1, path, text + "\n" + REPLACE_DIVIDER + "\n" + byte)
            status, out = vtysh_status(r1, "-C -f " + path)
            assert status != 0, (repr(byte), out)
            for cmd in ("vtysh -f " + path, RELOAD + " --reload " + path):
                r1.cmd("rm -f %s.yang-rejected" % path)
                status, out, err = r1.net.cmd_status(cmd, warn=False)
                assert status != 0, (cmd, repr(byte), out + err)
                assert {MODULE: services(r1)} == EXPECTED, (cmd, repr(byte))
                assert {MODULE: services(r1, "candidate")} == EXPECTED, (
                    cmd,
                    repr(byte),
                )
            write_daemon_file(r1, load, byte)
            status, out = vtysh_status(
                r1,
                "-c '/!md-cli' -c 'edit-config exclusive' -c 'load replace %s'"
                " -c 'compare' -c 'quit-config'" % load,
            )
            assert "%" in out, (repr(byte), out)
            assert {MODULE: services(r1)} == EXPECTED, repr(byte)

        # mgmtd's own file: refused and kept aside at the start
        write_daemon_file(
            r1, MGMTD_CONF, "!\n" + REPLACE_DIVIDER + "\n" + CONTROL_BYTES[0]
        )
        r1.cmd("rm -f %s.yang-rejected" % MGMTD_CONF)
        restart(tgen)
        kept = r1.cmd("cat %s.yang-rejected" % MGMTD_CONF)
        assert kept == REPLACE_DIVIDER + "\n" + CONTROL_BYTES[0], repr(kept)
        assert {MODULE: services(r1)} == EXPECTED
    finally:
        r1.cmd(
            "rm -f %s %s.yang-rejected %s %s %s.yang-rejected"
            % (path, path, load, MGMTD_CONF, MGMTD_CONF)
        )
    restart(tgen)
    assert {MODULE: services(r1)} == EXPECTED


def test_frr_reload_c_locale(tgen):
    """frr-reload in the C locale with Python's UTF-8 mode off keeps the
    bytes of the section: a section with a literal non-ASCII string loads,
    a refused one with UTF-8 text and a byte that is no UTF-8 is kept in
    the sidecar byte for byte."""
    r1 = tgen.gears["r1"]
    text = text_part(r1).encode()
    path = "/tmp/locale.conf"
    reload = "LC_ALL=C PYTHONUTF8=0 %s --reload %s" % (RELOAD, path)
    data = copy(EXPECTED)
    data["frr-test-config:frr-test-config"] = {"test-value": "caf\u00e9"}
    section = json.dumps(data, indent=2, ensure_ascii=False).encode() + b"\n"
    assert b"caf\xc3\xa9" in section
    try:
        write_daemon_file(
            r1, path, text + b"\n" + REPLACE_DIVIDER.encode() + b"\n" + section
        )
        status, out, err = r1.net.cmd_status(reload, warn=False)
        assert status == 0, out + err
        value = datastore(r1, "running", TEST_ROOT)
        value = value.get("frr-test-config:frr-test-config", {}).get("test-value")
        assert value == "caf\u00e9", value

        bad = section.replace(b'"T10"', b'"T10\xff"')
        assert bad != section
        write_daemon_file(
            r1, path, text + b"\n" + REPLACE_DIVIDER.encode() + b"\n" + bad
        )
        r1.cmd("rm -f %s.yang-rejected" % path)
        status, out, err = r1.net.cmd_status(reload, warn=False)
        assert status != 0, out + err
        first = r1.cmd("head -1 %s.yang-rejected" % path).strip()
        assert first == REPLACE_DIVIDER, (first, out + err)
        assert same_bytes(r1, "tail -n +2 %s.yang-rejected" % path, bad), r1.cmd(
            "cat -v %s.yang-rejected" % path
        )
    finally:
        r1.cmd("rm -f %s %s.yang-rejected /tmp/section.bin" % (path, path))
        configure(r1, EXPECTED)
        edit_ok(r1, "remove", TEST_ROOT + "/test-value")


# Vtysh.__call__() of frr-reload.py (vtysh -c, the per-line path a reload
# falls back to) with a command that is not ASCII.
PER_COMMAND = r"""
import importlib.machinery, importlib.util, sys

loader = importlib.machinery.SourceFileLoader("frr_reload", sys.argv[1])
spec = importlib.util.spec_from_loader("frr_reload", loader)
reload = importlib.util.module_from_spec(spec)
loader.exec_module(reload)
vtysh = reload.Vtysh(sys.argv[2], "/etc/frr")
vtysh(["configure", "interface lo", "description caf\u00e9 direct"])
"""


def test_frr_reload_c_locale_text(tgen):
    """Nothing frr-reload reads or writes depends on the locale of its
    process. In the C locale with Python's UTF-8 mode off, with text that is
    not ASCII (a description, a string of the section, the names of a
    prefix-list and a route-map of the section, a comment in vtysh.conf):
    --test-reset prints its delta byte for byte, a reload adds the three
    (the description by the file of lines to add, the lists by the
    section), a reload removes them again, neither with a logging error,
    and a command goes to vtysh -c."""
    r1 = tgen.gears["r1"]
    env = "LC_ALL=C PYTHONUTF8=0 "
    text = text_part(r1)
    desc = "description caf\u00e9 uplink"
    name = "caf\u00e9"
    plist = "/frr-filter:lib/prefix-list[type='ipv4'][name='%s']" % name
    rmap = "/frr-route-map:lib/route-map[name='%s']" % name
    more = text.replace("interface lo\n", "interface lo\n " + desc + "\n", 1)
    assert more != text, text
    data = copy(EXPECTED)
    data["frr-test-config:frr-test-config"] = {"test-value": "caf\u00e9"}
    section = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
    old_section = json.dumps(EXPECTED, indent=2) + "\n"
    policy = copy(EXPECTED)
    policy["frr-filter:lib"] = {
        "prefix-list": [
            {
                "type": "ipv4",
                "name": name,
                "entry": [
                    {"sequence": 5, "action": "permit", "ipv4-prefix": "10.0.0.0/8"}
                ],
            }
        ]
    }
    policy["frr-route-map:lib"] = {
        "route-map": [{"name": name, "entry": [{"sequence": 10, "action": "permit"}]}]
    }
    policy_section = json.dumps(policy, indent=2, ensure_ascii=False) + "\n"
    path = "/tmp/locale-text.conf"
    vtysh_conf = "/etc/frr/vtysh.conf"
    saved = r1.cmd("cat %s 2>/dev/null" % vtysh_conf)
    script = topotest.get_file(PER_COMMAND)
    problems = []

    def running():
        return r1.vtysh_cmd("show running-config").splitlines()

    def held():
        """The objects of plist and rmap that mgmtd's running datastore
        holds. It shows an absent one as (null)."""
        found = []
        for xpath in (plist, rmap):
            cmd = "show mgmt datastore-contents running xpath %s json" % xpath
            out = r1.vtysh_cmd(cmd).strip()
            if out != "(null)" and json.loads(out):
                found.append(xpath)
        return found

    def reload(what, content):
        write_daemon_file(r1, path, content.encode())
        status, out, err = r1.net.cmd_status(
            "%s%s --reload %s" % (env, RELOAD, path), warn=False
        )
        logger.info("%s: %d\n%s%s", what, status, out, err)
        if status != 0 or "Logging error" in out + err or "Traceback" in out + err:
            problems.append("%s: status %d\n%s%s" % (what, status, out, err))

    try:
        # the whole output of --test-reset: the lines to add, then the
        # section behind the divider that asks for replacement
        now = r1.vtysh_cmd("show running-config no-header")
        write_daemon_file(r1, "/tmp/locale-running.conf", now.encode())
        write_daemon_file(r1, path, (more + "\n" + DIVIDER + "\n" + section).encode())
        status = r1.cmd(
            "%s%s --test-reset --input /tmp/locale-running.conf --test %s"
            " > /tmp/locale-reset.out 2> /tmp/locale-reset.err; echo $?"
            % (env, RELOAD, path)
        ).strip()
        expected = "interface lo\n%s\nexit\n%s\n%s" % (desc, REPLACE_DIVIDER, section)
        if status != "0" or not same_bytes(
            r1, "cat /tmp/locale-reset.out", expected.encode()
        ):
            problems.append(
                "--test-reset: status %s, stdout:\n%s\nstderr:\n%s"
                % (
                    status,
                    r1.cmd("cat -v /tmp/locale-reset.out"),
                    r1.cmd("cat /tmp/locale-reset.err"),
                )
            )

        reload("reload that adds", "\n".join([more, DIVIDER, policy_section]))
        now = running()
        if " " + desc not in now or held() != [plist, rmap]:
            problems.append(
                "the reload did not add a line or a list: %s\n%s"
                % (held(), "\n".join(now))
            )

        reload("reload that deletes", text + "\n" + DIVIDER + "\n" + old_section)
        now = running()
        if " " + desc in now or held():
            problems.append(
                "the reload left a line or a list: %s\n%s" % (held(), "\n".join(now))
            )

        vtysh = r1.cmd_raises("command -v vtysh").strip()
        status, out, err = r1.net.cmd_status(
            "%spython3 %s %s %s" % (env, script, RELOAD, os.path.dirname(vtysh)),
            warn=False,
        )
        if status != 0 or " description caf\u00e9 direct" not in running():
            problems.append("vtysh -c: status %d\n%s%s" % (status, out, err))

        # frr-reload reads vtysh.conf, here with a comment that is not ASCII
        write_daemon_file(r1, vtysh_conf, (saved + "! caf\u00e9\n").encode())
        status, out, err = r1.net.cmd_status(
            "%s%s --test %s" % (env, RELOAD, path), warn=False
        )
        if status != 0:
            problems.append("vtysh.conf: status %d\n%s%s" % (status, out, err))

        assert not problems, "\n".join(problems)
    finally:
        os.unlink(script)
        write_daemon_file(r1, vtysh_conf, saved.encode())
        r1.cmd(
            "rm -f %s %s.yang-rejected /tmp/locale-* /tmp/section.bin" % (path, path)
        )
        r1.vtysh_cmd("configure terminal\ninterface lo\nno description")
        for xpath in held():
            edit_ok(r1, "remove", xpath)
        if {MODULE: services(r1)} != EXPECTED:
            configure(r1, EXPECTED)


def test_frr_reload(tgen):
    """frr-reload.py compares the YANG section as data and loads a changed
    one, an object the file no longer has is removed, and a reload of a
    daemon that reads the change is refused and never touches it. frr-reload replaces the configuration
    with the file's, so a file without a section means no model-driven
    configuration: the reload removes frr-services."""
    r1 = tgen.gears["r1"]
    text = text_part(r1)
    new = copy(EXPECTED)
    new[MODULE]["l3vpn"].append({"name": "T30", "vrf": "t30"})

    def reload(mode, content, daemon=None):
        fname = topotest.get_file(content)
        try:
            cmd = "/usr/lib/frr/frr-reload.py --%s %s" % (mode, fname)
            if daemon:
                cmd += " --daemon " + daemon
            out = r1.cmd_raises(cmd)
        finally:
            os.unlink(fname)
        logger.info("%s:\n%s", cmd, out)
        return out

    out = reload("test", with_section(text, new))
    assert "YANG Section To Load" in out, out
    assert {MODULE: services(r1)} == EXPECTED

    # staticd reads the vrf of every l3vpn: a reload of staticd alone cannot
    # add one, it is refused and leaves the section as it was
    fname = topotest.get_file(with_section(text, new))
    try:
        refused_for(r1, fname, ("staticd",), ("frr-services",))
    finally:
        os.unlink(fname)
    assert {MODULE: services(r1)} == EXPECTED

    reload("reload", with_section(text, new))
    assert {MODULE: services(r1)} == new
    out = reload("test", with_section(text, new))
    assert "YANG Section To Load" not in out, out

    out = reload("test", text + "\n")
    assert "YANG Section To Load" in out, out
    assert {MODULE: services(r1)} == new
    reload("reload", text + "\n")
    assert services(r1) == {}
    assert services(r1, "candidate") == {}
    expect(check_text_config, r1)
    out = reload("test", text + "\n")
    assert "YANG Section To Load" not in out, out

    reload("reload", with_section(text, EXPECTED))
    assert {MODULE: services(r1)} == EXPECTED
    expect(check_irb_resolved, r1)


def test_frr_reload_strings_as_written(tgen):
    """Only an identity may name its module or not: a string that starts
    with the name of its module is another string than the one without
    it, and the preview finds the change. The same section finds nothing.
    The string is only previewed: a VRF device cannot have the name."""
    r1 = tgen.gears["r1"]
    text = text_part(r1)
    plain = copy(EXPECTED)
    plain[MODULE]["l3vpn"].append({"name": "T30", "vrf": "t3"})
    prefixed = copy(EXPECTED)
    prefixed[MODULE]["l3vpn"].append({"name": "T30", "vrf": "frr-services:t3"})

    def reload(mode, data):
        fname = topotest.get_file(with_section(text, data))
        try:
            cmd = "%s --%s %s" % (RELOAD, mode, fname)
            out = r1.cmd_raises(cmd)
        finally:
            os.unlink(fname)
        logger.info("%s:\n%s", cmd, out)
        return out

    reload("reload", plain)
    assert {MODULE: services(r1)} == plain
    out = reload("test", prefixed)
    assert "YANG Section To Load" in out, out
    out = reload("test", plain)
    assert "YANG Section To Load" not in out, out

    reload("reload", EXPECTED)
    assert {MODULE: services(r1)} == EXPECTED


def test_frr_reload_temp_dir_with_spaces(tgen):
    """frr-reload compares a section in mgmtd's form also when the
    temporary directory's path holds spaces: the same profile with and
    without the module of its identity is no change. mgmtd prints an
    identity of the leaf's own module without the module."""
    r1 = tgen.gears["r1"]
    text = text_part(r1)
    tmpdir = "/tmp/frr reload tmp"

    def section(profile):
        data = copy(EXPECTED)
        data["frr-defaults:defaults"] = {"profile": profile}
        return with_section(text, data)

    prefixed = topotest.get_file(section("frr-defaults:traditional"))
    plain = topotest.get_file(section("traditional"))
    try:
        r1.cmd_raises("%s --reload %s" % (RELOAD, plain))
        r1.cmd_raises("mkdir -p '%s'" % tmpdir)
        out = r1.cmd_raises("TMPDIR='%s' %s --test %s" % (tmpdir, RELOAD, prefixed))
        assert "YANG Section To Load" not in out, out
    finally:
        os.unlink(prefixed)
        os.unlink(plain)
        r1.cmd("rm -rf '%s'" % tmpdir)
    fname = topotest.get_file(with_section(text, EXPECTED))
    try:
        r1.cmd_raises("%s --reload %s" % (RELOAD, fname))
    finally:
        os.unlink(fname)
    assert {MODULE: services(r1)} == EXPECTED


def test_frr_reload_empty_containers(tgen):
    """An empty container that is no presence container is no
    configuration: a section that holds such containers, at the top and
    below a list entry, is no change to --test."""
    r1 = tgen.gears["r1"]
    data = copy(EXPECTED)
    data["frr-defaults:defaults"] = {}
    data[MODULE]["l3vpn"][0]["evpn"] = {"rt2-irb-model": {}}
    fname = topotest.get_file(with_section(text_part(r1), data))
    try:
        out = r1.cmd_raises("%s --test %s" % (RELOAD, fname))
    finally:
        os.unlink(fname)
    assert "YANG Section To Load" not in out, out
    assert {MODULE: services(r1)} == EXPECTED


def test_frr_reload_daemon_held_by_mgmtd(tgen):
    """A reload of one daemon whose configuration in the file's YANG section
    changed fails and names mgmtd, as preview and as reload: the section is
    mgmtd's, so that reload would apply none of it. A daemon whose
    configuration the change leaves alone reloads: staticd takes nothing of
    a bridge domain."""
    r1 = tgen.gears["r1"]
    text = text_part(r1)
    new = copy(EXPECTED)
    new[MODULE]["l3vpn"].append({"name": "T31", "vrf": "t31"})
    fname = topotest.get_file(with_section(text, new))
    try:
        for daemon in ("bgpd", "zebra", "staticd"):
            for mode in ("test", "reload"):
                cmd = "%s --%s %s --daemon %s" % (RELOAD, mode, fname, daemon)
                status, out, err = r1.net.cmd_status(cmd, warn=False)
                assert status == 1, (cmd, out, err)
                assert "mgmtd" in err and "frr-services" in err, (cmd, err)
                assert "YANG Section To Load" not in out, (cmd, out)
                assert {MODULE: services(r1)} == EXPECTED

        vni = copy(EXPECTED)
        vni[MODULE]["l3vpn"][0]["vpls"][0]["domain"][0]["evpn"]["vni"] = 101
        other = topotest.get_file(with_section(text, vni))
        try:
            r1.cmd_raises("%s --reload %s --daemon staticd" % (RELOAD, other))
        finally:
            os.unlink(other)
        assert {MODULE: services(r1)} == EXPECTED

        r1.cmd_raises("%s --reload %s" % (RELOAD, fname))
        assert {MODULE: services(r1)} == new
        # the section equals running now: nothing is left out
        r1.cmd_raises("%s --test %s --daemon bgpd" % (RELOAD, fname))
    finally:
        os.unlink(fname)

    fname = topotest.get_file(with_section(text, EXPECTED))
    try:
        r1.cmd_raises("%s --reload %s" % (RELOAD, fname))
    finally:
        os.unlink(fname)
    assert {MODULE: services(r1)} == EXPECTED
    expect(check_irb_resolved, r1)


def test_frr_reload_daemon_file_without_section(tgen):
    """A file without a YANG section means no model-driven configuration:
    a reload of one daemon whose configuration running holds there would
    remove it, so it fails and names mgmtd, as preview and as reload, and
    the configuration stays."""
    r1 = tgen.gears["r1"]
    fname = topotest.get_file(text_part(r1) + "\n")
    try:
        for daemon in ("bgpd", "zebra", "staticd"):
            for mode in ("test", "reload"):
                cmd = "%s --%s %s --daemon %s" % (RELOAD, mode, fname, daemon)
                status, out, err = r1.net.cmd_status(cmd, warn=False)
                assert status == 1, (cmd, out, err)
                assert "mgmtd" in err and "frr-services" in err, (cmd, err)
                assert {MODULE: services(r1)} == EXPECTED
    finally:
        os.unlink(fname)
    expect(check_irb_resolved, r1)


def reload_daemon(node, mode, fname, daemon):
    "frr-reload of one daemon: (status, stdout, stderr)."
    cmd = "%s --%s %s --daemon %s" % (RELOAD, mode, fname, daemon)
    return node.net.cmd_status(cmd, warn=False)


def refused_for(node, fname, daemons, modules):
    """A reload of each of daemons fails and names mgmtd and modules, as
    preview and as reload."""
    for daemon in daemons:
        for mode in ("test", "reload"):
            status, out, err = reload_daemon(node, mode, fname, daemon)
            assert status == 1, (daemon, mode, out, err)
            assert "mgmtd" in err, (daemon, mode, err)
            for module in modules:
                assert module in err, (daemon, mode, module, err)


POLICY = {
    "frr-filter:lib": {
        "prefix-list": [
            {
                "type": "ipv4",
                "name": "PL",
                "entry": [
                    {"sequence": 5, "action": "permit", "ipv4-prefix": "10.0.0.0/8"}
                ],
            }
        ]
    },
    "frr-route-map:lib": {
        "route-map": [{"name": "M", "entry": [{"sequence": 10, "action": "permit"}]}]
    },
}


def test_frr_reload_daemon_policy_held_by_mgmtd(tgen):
    """A daemon that takes the route-maps or the lists from mgmtd, as a
    backend or through its policy client, may not reload alone a file that
    removes them, with or without a section. mgmtd tells which daemon takes
    what, by what each subscribed: a daemon that does not run (ospfd, isisd,
    pimd, bfdd, pbrd here) subscribed nothing and may take any module some
    daemon takes. staticd takes the lists and no route-map."""
    r1 = tgen.gears["r1"]
    text = text_part(r1)
    policy = copy(EXPECTED)
    policy.update(copy(POLICY))
    lists = copy(policy)
    del lists["frr-route-map:lib"]
    files = []
    try:
        fname = topotest.get_file(with_section(text, policy))
        files.append(fname)
        r1.cmd_raises("%s --reload %s" % (RELOAD, fname))
        both = ("frr-filter", "frr-route-map")
        for target in (text + "\n", with_section(text, EXPECTED)):
            fname = topotest.get_file(target)
            files.append(fname)
            refused_for(r1, fname, ("ospfd", "zebra", "bgpd"), both)
            refused_for(r1, fname, ("staticd",), ("frr-filter",))
        fname = topotest.get_file(with_section(text, lists))
        files.append(fname)
        not_running = ("ospfd", "isisd", "pimd", "bfdd", "pbrd")
        refused_for(r1, fname, not_running, ("frr-route-map",))
        status, out, err = reload_daemon(r1, "test", fname, "staticd")
        assert "frr-route-map" not in err, ("staticd", out, err)
        assert datastore(r1, "running", "/frr-route-map:lib")
    finally:
        fname = topotest.get_file(with_section(text, EXPECTED))
        files.append(fname)
        r1.cmd_raises("%s --reload %s" % (RELOAD, fname))
        for fname in files:
            os.unlink(fname)
    assert not datastore(r1, "running", "/frr-route-map:lib")
    assert {MODULE: services(r1)} == EXPECTED


def test_frr_reload_daemon_services_part(tgen):
    """Of frr-services bgpd takes the parts it subscribes to: a change of
    the IRB of a bridge domain is zebra's alone, a change of the VNI of a
    bridge domain is bgpd's as well."""
    r1 = tgen.gears["r1"]
    text = text_part(r1)
    irb = copy(EXPECTED)
    vpls = irb[MODULE]["l3vpn"][0]["vpls"][0]
    vpls["irb"]["unsolicited-neighbor-learning"] = "disable"
    vni = copy(EXPECTED)
    vni[MODULE]["l3vpn"][0]["vpls"][0]["domain"][0]["evpn"]["vni"] = 200
    files = []
    try:
        fname = topotest.get_file(with_section(text, irb))
        files.append(fname)
        refused_for(r1, fname, ("zebra",), ("frr-services",))
        r1.cmd_raises("%s --test %s --daemon bgpd" % (RELOAD, fname))
        fname = topotest.get_file(with_section(text, vni))
        files.append(fname)
        refused_for(r1, fname, ("zebra", "bgpd"), ("frr-services",))
    finally:
        for fname in files:
            os.unlink(fname)
    assert {MODULE: services(r1)} == EXPECTED


def test_frr_reload_daemon_section_not_compared(tgen):
    """A reload of one daemon whose file's section is no configuration
    cannot tell what the file changes of that daemon: it fails and names
    the section, as preview and as reload, with route-maps running."""
    r1 = tgen.gears["r1"]
    text = text_part(r1)
    policy = copy(EXPECTED)
    policy.update(copy(POLICY))
    files = []
    try:
        fname = topotest.get_file(with_section(text, policy))
        files.append(fname)
        r1.cmd_raises("%s --reload %s" % (RELOAD, fname))
        fname = topotest.get_file(with_section(text, '{\n  "frr-route-map:lib": \n'))
        files.append(fname)
        for daemon in ("bgpd", "zebra", "staticd"):
            for mode in ("test", "reload"):
                status, out, err = reload_daemon(r1, mode, fname, daemon)
                assert status == 1, (daemon, mode, out, err)
                assert "YANG section" in err and "not JSON" in err, (daemon, err)
                assert "YANG Section To Load" not in out, (daemon, mode, out)
        assert datastore(r1, "running", "/frr-route-map:lib")
    finally:
        fname = topotest.get_file(with_section(text, EXPECTED))
        files.append(fname)
        r1.cmd_raises("%s --reload %s" % (RELOAD, fname))
        for fname in files:
            os.unlink(fname)
    assert {MODULE: services(r1)} == EXPECTED


# A mgmtd vty socket that takes one connection and is gone at its first
# command: mgmtd is lost while it answers and does not come back.
LOST_MGMTD = r"""
import os, socket, sys

path = sys.argv[1]
if os.path.exists(path):
    os.unlink(path)
srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
srv.bind(path)
srv.listen(5)
conn, _ = srv.accept()
os.unlink(path)
srv.close()
conn.recv(65536)
conn.close()
"""


def test_running_config_without_mgmtd_answer(tgen):
    """show running-config fails when mgmtd is lost while it answers and
    another daemon answers: what it prints lacks the model-driven
    configuration. A reload, of one daemon or of all, then has no running
    configuration to compare with and fails, as preview and as reload."""
    r1 = tgen.gears["r1"]
    sockdir = "/tmp/lostvty"
    fname = topotest.get_file(text_part(r1) + "\n")
    script = topotest.get_file(LOST_MGMTD)
    fake = None

    def with_lost_mgmtd(run, *args, **kwargs):
        "run(*args, **kwargs) while vtysh finds the mgmtd of LOST_MGMTD."
        nonlocal fake
        stop_held(r1, fake)
        fake = start_held(r1, script, "%s/mgmtd.vty" % sockdir)
        r1.cmd(
            "for i in $(seq 50); do [ -S %s/mgmtd.vty ] && break; sleep 0.1; done"
            % sockdir
        )
        return run(*args, **kwargs)

    try:
        r1.cmd_raises("rm -rf %s; mkdir -p %s" % (sockdir, sockdir))
        r1.cmd_raises("ln -s /var/run/frr/zebra.vty %s/zebra.vty" % sockdir)
        for daemon in ("", "mgmtd"):
            args = "--vty_socket %s -c 'show running-config %s'" % (sockdir, daemon)
            status, out = with_lost_mgmtd(vtysh_status, r1, args)
            assert status != 0, (daemon, out)
            assert "mgmtd did not give its configuration" in out, (daemon, out)
        args = "--vty_socket %s -c 'show running-config zebra'" % sockdir
        status, out = with_lost_mgmtd(vtysh_status, r1, args)
        assert status == 0, out
        for daemon in ("", " --daemon zebra"):
            for mode in ("test", "reload"):
                cmd = "%s --vty_socket %s --%s %s%s" % (
                    RELOAD,
                    sockdir,
                    mode,
                    fname,
                    daemon,
                )
                status, out, err = with_lost_mgmtd(r1.net.cmd_status, cmd, warn=False)
                assert status == 1, (cmd, out, err)
                assert "running configuration" in out + err, (cmd, out, err)
                assert "YANG Section To Load" not in out, (cmd, out)
    finally:
        stop_held(r1, fake)
        os.unlink(script)
        os.unlink(fname)
        r1.cmd("rm -rf %s" % sockdir)
    assert {MODULE: services(r1)} == EXPECTED


def test_frr_reload_test_reset(tgen):
    """The delta of frr-reload.py --test-reset, which the topotests' reset
    of a router to its configuration file (lib/common_config.py) applies
    with vtysh -f: it carries the section the file asks for, behind a divider
    that asks for replacement. A file with an equal section adds none, a
    changed one replaces frr-services, and a file without a section removes
    it, as the reset replaces the configuration."""
    r1 = tgen.gears["r1"]
    text = text_part(r1)
    new = copy(EXPECTED)
    new[MODULE]["l3vpn"].append({"name": "T30", "vrf": "t30"})

    def reset(content):
        running = r1.vtysh_cmd("show running-config no-header")
        rname = topotest.get_file(running)
        tname = topotest.get_file(content)
        try:
            delta = r1.cmd_raises(
                "/usr/lib/frr/frr-reload.py --test-reset --input %s --test %s"
                % (rname, tname)
            )
        finally:
            os.unlink(rname)
            os.unlink(tname)
        logger.info("delta:\n%s", delta)
        dname = topotest.get_file(delta)
        try:
            status, out = vtysh_status(r1, "-f " + dname)
        finally:
            os.unlink(dname)
        vtysh_ok(r1, "vtysh -f of the delta", status, out)
        return delta

    assert {MODULE: services(r1)} == EXPECTED
    delta = reset(with_section(text, EXPECTED))
    assert DIVIDER not in delta, delta
    assert {MODULE: services(r1)} == EXPECTED

    delta = reset(with_section(text, new))
    assert DIVIDER + " replace" in delta.splitlines(), delta
    assert {MODULE: services(r1)} == new

    delta = reset(text + "\n")
    assert DIVIDER + " replace" in delta.splitlines(), delta
    assert services(r1) == {}
    expect(check_text_config, r1)

    delta = reset(text + "\n")
    assert DIVIDER not in delta, delta

    reset(with_section(text, EXPECTED))
    assert {MODULE: services(r1)} == EXPECTED
    expect(check_irb_resolved, r1)


def test_frr_reload_test_target_not_loaded(tgen):
    """frr-reload.py --test computes no delta from a configuration that did
    not load. With a target that vtysh -m refuses and a running input that
    has the text and frr-services, --test and --test --test-reset fail and
    print nothing: a delta against the empty target would delete every line
    and replace frr-services with {}, and the topotests' reset applies what
    --test-reset prints. The same for a running input that vtysh -m refuses
    and for one whose section is no configuration."""
    r1 = tgen.gears["r1"]
    text = text_part(r1)
    running = r1.vtysh_cmd("show running-config no-header")
    assert DIVIDER in running.splitlines(), running
    good = with_section(text, EXPECTED)
    unknown = "this is no command\n"
    cases = (
        ("target", running, unknown + good),
        ("running", unknown + running, good),
        ("running section", with_section(text, '{"a": 1'), text + "\n"),
    )
    for name, run, target in cases:
        rname = topotest.get_file(run)
        tname = topotest.get_file(target)
        try:
            for mode in ("--test", "--test --test-reset"):
                status, out, err = r1.net.cmd_status(
                    "%s %s --input %s %s" % (RELOAD, mode, rname, tname), warn=False
                )
                logger.info(
                    "%s, %s: %d\nstdout:\n%sstderr:\n%s", name, mode, status, out, err
                )
                assert status == 1, (name, mode, status, out + err)
                assert out == "", (name, mode, out)
        finally:
            os.unlink(rname)
            os.unlink(tname)
    assert {MODULE: services(r1)} == EXPECTED


# A vtysh for frr-reload's --bindir whose show running-config prints a line
# that is no command and then far more than a pipe holds. Every other call
# is the real vtysh.
BIG_RUNNING = r"""#!/usr/bin/env python3
import os, sys

args = sys.argv[1:]
if any(a.startswith("show running-config") for a in args):
    out = sys.stdout.buffer
    try:
        out.write(b"this is no command\n")
        for _ in range(4096):
            out.write(b"affinity-map big bit-position 2\n" * 64)
        out.flush()
    except BrokenPipeError:
        os._exit(1)
    sys.exit(0)
os.execv(VTYSH, [VTYSH] + args)
"""


def bindir(node, path, script):
    "A --bindir for frr-reload: script as its vtysh, VTYSH the real one."
    vtysh = node.cmd_raises("command -v vtysh").strip()
    node.cmd_raises("mkdir -p %s" % path)
    write_daemon_file(node, path + "/vtysh", script.replace("VTYSH", repr(vtysh)))
    node.cmd_raises("chmod 0755 %s/vtysh" % path)


def test_frr_reload_marker_rejects_early(tgen):
    """frr-reload ends when vtysh -m refuses a line early in a large running
    configuration. The marker leaves at that line, and show running-config
    still has megabytes to write into the pipe between the two: the reload
    must not wait for it. --test and --test --test-reset fail within the
    timeout and print no delta, --reload fails and changes nothing."""
    r1 = tgen.gears["r1"]
    wrapdir = "/tmp/vtysh-big"
    path = "/tmp/big-running.conf"
    try:
        bindir(r1, wrapdir, BIG_RUNNING)
        write_daemon_file(r1, path, with_section(text_part(r1), EXPECTED))
        for mode in ("--test", "--test --test-reset", "--reload"):
            # 124 is the timeout: the reload waited for show running-config
            status, out, err = r1.net.cmd_status(
                "timeout 60 %s %s --bindir %s %s" % (RELOAD, mode, wrapdir, path),
                warn=False,
            )
            logger.info("%s: %d\nstdout:\n%sstderr:\n%s", mode, status, out, err)
            assert status == 1, (mode, status, out + err)
            if "--test" in mode:
                assert out == "", (mode, out)
            assert check_text_config(r1) is None, (mode, check_text_config(r1))
            assert {MODULE: services(r1)} == EXPECTED, mode
    finally:
        r1.cmd("rm -rf %s %s %s.yang-rejected" % (wrapdir, path, path))


# A vtysh for frr-reload's --bindir that logs the name and the permissions
# of every file of the reload's run directory it is to read. With STOP it
# does not read the file of the YANG section: it creates RUNDIR.reached and
# waits until RUNDIR.release exists, as the reload is interrupted. Every other
# call is the real vtysh.
APPLY_FILES = r"""#!/usr/bin/env python3
import os, stat, sys, time

args = sys.argv[1:]
if "-f" in args:
    path = args[args.index("-f") + 1]
    name = os.path.basename(path)
    if os.path.dirname(path) == RUNDIR:
        with open(RUNDIR + ".log", "a") as fh:
            fh.write("%s %o\n" % (name, stat.S_IMODE(os.stat(path).st_mode)))
        if STOP and name.startswith("reload-yang"):
            open(RUNDIR + ".reached", "w").close()
            deadline = time.time() + 120
            while not os.path.exists(RUNDIR + ".release") and time.time() < deadline:
                time.sleep(0.1)
            sys.exit(1)
os.execv(VTYSH, [VTYSH] + args)
"""


def test_frr_reload_apply_files(tgen):
    """The files a reload hands to vtysh -f, of lines to add, of lines to
    delete and of the YANG section, are the owner's alone whatever the
    umask, and none is left in the run directory, also when the reload is
    interrupted while vtysh reads one."""
    r1 = tgen.gears["r1"]
    wrapdir = "/tmp/vtysh-apply"
    rundir = "/tmp/reload-apply-run"
    text = text_part(r1)
    line = BASE_TEXT_LINE + "\n"
    assert line in text, text
    more = text.replace(line, line + BASE_TEXT_LINE.replace("fe00", "fe01") + "\n", 1)
    new = copy(EXPECTED)
    new[MODULE]["l3vpn"].append({"name": "T31", "vrf": "t31"})
    files = []
    reached = rundir + ".reached"
    release = rundir + ".release"
    pidfile = rundir + ".pid"

    def reload_cmd(content, stop):
        script = APPLY_FILES.replace("RUNDIR", repr(rundir)).replace("STOP", str(stop))
        bindir(r1, wrapdir, script)
        fname = topotest.get_file(content)
        files.append(fname)
        return "%s --reload --bindir %s --rundir %s %s" % (
            RELOAD,
            wrapdir,
            rundir,
            fname,
        )

    def reload(content):
        return r1.net.cmd_status("umask 022; " + reload_cmd(content, False), warn=False)

    try:
        r1.cmd_raises(
            "rm -rf %s %s.log %s %s %s; mkdir -p %s"
            % (rundir, rundir, reached, release, pidfile, rundir)
        )
        status, out, err = reload(with_section(more, new))
        assert status == 0, (out, err)
        status, out, err = reload(with_section(text, EXPECTED))
        assert status == 0, (out, err)
        seen = r1.cmd_raises("cat %s.log" % rundir).split("\n")
        seen = [line.split() for line in seen if line]
        kinds = {name.rsplit("-", 1)[0] for name, _ in seen}
        assert {"reload", "reload-yang"} <= kinds, seen
        assert any(kind.endswith("-del") for kind in kinds), seen
        assert all(mode == "600" for _, mode in seen), seen
        assert r1.cmd_raises("ls -A %s" % rundir) == "", seen
        assert {MODULE: services(r1)} == EXPECTED

        # the reload is its own process: its shell execs it, so the pidfile
        # names it
        cmd = reload_cmd(with_section(text, new), True)
        proc = r1.net.popen(
            "umask 022; echo $$ > %s; exec %s" % (pidfile, cmd),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            ok, _ = topotest.run_and_expect(
                lambda: r1.cmd("test -e %s && echo yes" % reached).strip(),
                "yes",
                count=60,
                wait=1,
            )
            assert ok, "vtysh did not reach the file of the YANG section"
            held = r1.claim_pidfile(pidfile, os.path.basename(RELOAD))
            assert r1.signal_process(held, signal.SIGINT), "the reload is gone"
            r1.cmd_raises("touch %s" % release)
            out, err = proc.communicate(timeout=60)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
        assert proc.returncode != 0, (out, err)
        assert r1.cmd_raises("ls -A %s" % rundir) == "", (out, err)
        assert {MODULE: services(r1)} == EXPECTED
    finally:
        r1.cmd(
            "rm -rf %s %s %s.log %s %s %s"
            % (wrapdir, rundir, rundir, reached, release, pidfile)
        )
        for fname in files:
            os.unlink(fname)
    expect(check_text_config, r1)


def test_rejected_section_kept_private(tgen):
    """A section mgmtd refuses is kept next to its file, by vtysh -f and by
    frr-reload, the owner's alone whatever the umask, also where an older
    copy was readable by others."""
    r1 = tgen.gears["r1"]
    path = "/tmp/rejected-private.conf"
    section = copy(EXPECTED)
    section["frr-routing:routing"] = {}
    write_daemon_file(r1, path, with_section(text_part(r1), section))
    try:
        for cmd in ("vtysh -f %s" % path, "%s --reload %s" % (RELOAD, path)):
            r1.cmd("rm -f %s.yang-rejected" % path)
            for older in (False, True):
                if older:
                    r1.cmd_raises("chmod 0644 %s.yang-rejected" % path)
                status, out, err = r1.net.cmd_status("umask 022; " + cmd, warn=False)
                assert status != 0, (cmd, out, err)
                mode = r1.cmd_raises("stat -c %%a %s.yang-rejected" % path).strip()
                assert mode == "600", (cmd, older, mode)
    finally:
        r1.cmd("rm -f %s %s.yang-rejected" % (path, path))
    assert {MODULE: services(r1)} == EXPECTED
    expect(check_text_config, r1)


# A vtysh for frr-reload's --bindir whose show running-config has legacy
# text in Latin-1: a description of lo and a banner line, each with the
# byte 0xe9, which is no UTF-8.
LATIN1_RUNNING = r"""#!/usr/bin/env python3
import os, subprocess, sys

args = sys.argv[1:]
if any(a.startswith("show running-config") for a in args):
    done = subprocess.run([VTYSH] + args, stdout=subprocess.PIPE)
    text = done.stdout.replace(
        b"interface lo\n", b"interface lo\n description caf\xe9 uplink\n", 1
    )
    out = sys.stdout.buffer
    out.write(b"banner motd line caf\xe9\n" + text)
    out.flush()
    sys.exit(done.returncode)
os.execv(VTYSH, [VTYSH] + args)
"""


def test_frr_reload_running_not_utf8(tgen):
    """frr-reload takes a running configuration with text that is no UTF-8
    as it takes such a file: byte for byte. With a description and a
    banner line in Latin-1 in show running-config and a file without the
    two, --test prints the lines that remove them, the banner with its
    byte, in any locale."""
    r1 = tgen.gears["r1"]
    wrapdir = "/tmp/vtysh-latin1"
    path = "/tmp/latin1.conf"
    gone = b"no banner motd line caf\xe9\n"
    problems = []
    try:
        bindir(r1, wrapdir, LATIN1_RUNNING)
        write_daemon_file(r1, path, with_section(text_part(r1), EXPECTED))
        # the fixture: both lines are in what frr-reload reads
        write_daemon_file(r1, "/tmp/latin1.pattern", b"caf\xe9\n")
        count = r1.cmd(
            "%s/vtysh -c 'show running-config no-header'"
            " | LC_ALL=C grep -a -c -F -f /tmp/latin1.pattern" % wrapdir
        ).strip()
        assert count == "2", count

        write_daemon_file(r1, "/tmp/latin1.pattern", gone)
        for env in ("", "LC_ALL=C PYTHONUTF8=0 "):
            status = r1.cmd(
                "%s%s --test --bindir %s %s > /tmp/latin1.out 2> /tmp/latin1.err;"
                " echo $?" % (env, RELOAD, wrapdir, path)
            ).strip()
            out = r1.cmd("cat -v /tmp/latin1.out")
            err = r1.cmd("cat -v /tmp/latin1.err")
            logger.info("%r: %s\nstdout:\n%s\nstderr:\n%s", env, status, out, err)
            count = r1.cmd(
                "LC_ALL=C grep -a -c -x -F -f /tmp/latin1.pattern /tmp/latin1.out"
            ).strip()
            if (
                status != "0"
                or count != "1"
                or "interface lo\n no description" not in out
            ):
                problems.append(
                    "%r: status %s, %s banner lines\nstdout:\n%s\nstderr:\n%s"
                    % (env, status, count, out, err)
                )
        assert not problems, "\n".join(problems)
    finally:
        r1.cmd("rm -rf %s %s /tmp/latin1.*" % (wrapdir, path))


def test_frr_reload_section_equal_to_running(tgen):
    """A reload sends a section to mgmtd even when it equals running: with
    T31 pending in a global session, the reload of a file with a new SID
    and running's section T10 is refused (status, sidecar), the SID is
    applied, running keeps T10 and the candidate T31. A section with a
    duplicate member ("vni" twice) is no configuration: the reload fails
    with the section in the sidecar, running and the candidate keep T10."""
    r1 = tgen.gears["r1"]
    new_sid = "fcbb:bbbb:1:fe21::/64"
    path = "/tmp/equal.conf"
    section = json.dumps(EXPECTED, indent=2) + "\n"
    write_daemon_file(
        r1,
        path,
        with_section(text_part(r1) + "\n" + sid_text(new_sid), section),
    )
    t31 = copy(EXPECTED)
    t31[MODULE]["l3vpn"].append({"name": "T31", "vrf": "t31"})
    try:
        res = terminal(
            r1,
            [
                {"send": "/!md-cli"},
                {"send": "edit-config global"},
                {"send": l3vpn_line("T31")},
                {"shell": "%s --reload %s 2>&1; echo rc=$?" % (RELOAD, path)},
                contents("running"),
                contents("candidate"),
                {"send": "discard"},
                {"send": "quit-config"},
            ],
        )
        out, running, cand = res[3:6]
        assert "rc=0" not in out, "the reload was not refused: " + out
        assert json.loads(running) == EXPECTED, running
        assert json.loads(cand) == t31, cand
        kept = r1.cmd_raises("cat %s.yang-rejected" % path)
        assert kept == DIVIDER + "\n" + section, kept
        assert sid_appears(r1, new_sid)

        r1.cmd("rm -f %s.yang-rejected" % path)
        dup = section.replace('"vni": 100', '"vni": "invalid", "vni": 100')
        assert dup != section
        write_daemon_file(r1, path, with_section(text_part(r1), dup))
        status, out, err = r1.net.cmd_status(RELOAD + " --reload " + path, warn=False)
        assert status != 0, out + err
        kept = r1.cmd_raises("cat %s.yang-rejected" % path)
        assert kept == DIVIDER + "\n" + dup, kept
        assert {MODULE: services(r1)} == EXPECTED
        assert {MODULE: services(r1, "candidate")} == EXPECTED
    finally:
        r1.cmd("rm -f %s %s.yang-rejected" % (path, path))
        r1.vtysh_cmd("configure terminal\n" + sid_text(new_sid, no=True))


BAD_SECTIONS = [
    "null\n",
    "false\n",
    "0\n",
    "[]\n",
    "{}GARBAGE\n",
    '{\n  "frr-services:services": \n',
]


def test_frr_reload_bad_section(tgen):
    """A reload of a file whose section is no configuration applies the
    text, leaves the model-driven configuration alone, fails, and keeps the
    section as the file has it in FILE.yang-rejected. A section mgmtd
    refuses is kept there too, not in the run directory: one that does not
    validate, and one that equals running as Python data but not as JSON
    (VNI 100.0 for running's 100). A reload of staticd alone cannot tell
    what such a section changes of staticd: it fails and applies nothing."""
    r1 = tgen.gears["r1"]
    text = text_part(r1)
    new_sid = "fcbb:bbbb:1:fe50::/64"
    path = "/tmp/bad-section.conf"
    invalid = copy(EXPECTED)
    del invalid[MODULE]["l3vpn"][0]["vpls"][0]["domain"][0]["evpn"]["vni"]
    invalid = json.dumps(invalid, indent=2) + "\n"
    as_float = copy(EXPECTED)
    as_float[MODULE]["l3vpn"][0]["vpls"][0]["domain"][0]["evpn"]["vni"] = 100.0
    as_float = json.dumps(as_float, indent=2) + "\n"
    assert '"vni": 100.0' in as_float

    def sid_there():
        return None if has_sid(r1, new_sid) else "no SID %s" % new_sid

    try:
        for bad in BAD_SECTIONS + [invalid, as_float]:
            r1.cmd("rm -f %s.yang-rejected /var/run/frr/reload-yang-*" % path)
            r1.vtysh_cmd("configure terminal\n" + sid_text(new_sid, no=True))
            content = with_section(text + "\n" + sid_text(new_sid), bad)
            write_daemon_file(r1, path, content)
            status, out, err = r1.net.cmd_status(
                "%s --reload %s" % (RELOAD, path), warn=False
            )
            logger.info("reload of section %r: %d\n%s%s", bad, status, out, err)
            assert status != 0, "a reload of section %r succeeded" % bad
            expect(sid_there)
            assert {MODULE: services(r1)} == EXPECTED, bad
            kept = r1.cmd_raises("cat %s.yang-rejected" % path)
            assert kept == DIVIDER + "\n" + bad, kept
            left = r1.cmd("ls /var/run/frr/ | grep reload-yang")
            assert not left.strip(), left

        r1.vtysh_cmd("configure terminal\n" + sid_text(new_sid, no=True))
        static = text + "\n" + sid_text(new_sid)
        r1.cmd("rm -f %s.yang-rejected" % path)
        write_daemon_file(r1, path, with_section(static, BAD_SECTIONS[-1]))
        status, out, err = r1.net.cmd_status(
            "%s --reload --daemon staticd %s" % (RELOAD, path), warn=False
        )
        assert status == 1, (out, err)
        assert "no configuration" in err, err
        assert sid_there() is not None
        assert r1.cmd("ls %s.yang-rejected 2>/dev/null" % path).strip() == ""
        assert {MODULE: services(r1)} == EXPECTED
    finally:
        r1.vtysh_cmd("configure terminal\n" + sid_text(new_sid, no=True))
        write_daemon_file(r1, CONF, with_section(text, EXPECTED))
    expect(check_text_config, r1)


# A vtysh for frr-reload's --bindir that refuses what REFUSE names, the
# real one for everything else: "adds", the file of the lines a reload
# adds (exit 13, as for a refused line), "configure", the check that the
# configuration is available, "write", the save at the end.
REFUSING = r"""#!/usr/bin/env python3
import os, re, sys

args = sys.argv[1:]
refuse = REFUSE
if refuse == "adds" and "-f" in args:
    name = os.path.basename(args[args.index("-f") + 1])
    if re.fullmatch(r"reload-[a-z0-9_]+\.txt", name):
        sys.stderr.write("line 1: %% refused for the test: %s\n" % name)
        sys.exit(13)
if refuse in ("configure", "write") and args[-2:] == ["-c", refuse]:
    sys.stderr.write("%% refused for the test: %s\n" % refuse)
    sys.exit(1)
os.execv(VTYSH, [VTYSH] + args)
"""


def test_frr_reload_failed_step_not_saved(tgen):
    """A reload of a file other than frr.conf saves running into frr.conf
    only when every step succeeded. When vtysh refuses the lines to add
    after the lines to delete were applied, frr.conf stays as it was and
    the reload fails. A vtysh that fails the check that the configuration
    is available, or the save, ends the reload with a message and status
    1, no traceback, frr.conf as it was."""
    r1 = tgen.gears["r1"]
    wrapdir = "/tmp/vtysh-refusing"
    path = "/tmp/failed-step.conf"
    text = text_part(r1)
    new_sid = BASE_LINE
    added = SID_LINE % "fcbb:bbbb:1:fe50::/64"
    assert BASE_TEXT_LINE + "\n" in text, text
    new_text = text.replace(BASE_TEXT_LINE + "\n", "   " + added + "\n", 1)
    saved = r1.cmd_raises("cat " + CONF)

    def reload(refuse):
        bindir(r1, wrapdir, REFUSING.replace("REFUSE", repr(refuse)))
        write_daemon_file(r1, path, with_section(new_text, EXPECTED))
        status, out, err = r1.net.cmd_status(
            "%s --reload --bindir %s %s" % (RELOAD, wrapdir, path), warn=False
        )
        logger.info("reload, vtysh refuses %s: %d\n%s%s", refuse, status, out, err)
        return status, out + err

    def running():
        return [
            line.strip() for line in r1.vtysh_cmd("show running-config").splitlines()
        ]

    def restore():
        r1.vtysh_cmd(
            "configure terminal\n"
            + sid_text(BASE_SID)
            + sid_text("fcbb:bbbb:1:fe50::/64", no=True)
        )
        write_daemon_file(r1, CONF, saved)

    try:
        status, out = reload("adds")
        assert new_sid not in running() and added not in running(), out
        now = r1.cmd_raises("cat " + CONF)
        assert now == saved, "a reload whose lines to add were refused saved:\n" + now
        assert status != 0, out

        for refuse in ("configure", "write"):
            restore()
            status, out = reload(refuse)
            assert status == 1, (refuse, out)
            assert "Traceback" not in out, (refuse, out)
            assert refuse in out, (refuse, out)
            assert r1.cmd_raises("cat " + CONF) == saved, refuse

        status, out = reload(None)
        assert status == 0, out
        now = [line.strip() for line in r1.cmd_raises("cat " + CONF).splitlines()]
        assert added in now and new_sid not in now, now
    finally:
        restore()
        r1.cmd("rm -rf %s %s" % (wrapdir, path))
    expect(check_text_config, r1)


def test_frr_reload_daemon_mgmtd(tgen):
    """frr-reload --daemon mgmtd reaches the YANG section: --test shows a
    changed one, --reload loads it. The text is the whole configuration."""
    r1 = tgen.gears["r1"]
    text = text_part(r1)
    new = copy(EXPECTED)
    new[MODULE]["l3vpn"].append({"name": "T30", "vrf": "t30"})
    path = "/tmp/mgmtd.conf"
    write_daemon_file(r1, path, with_section(text, new))
    out = r1.cmd_raises("%s --test --daemon mgmtd %s" % (RELOAD, path))
    assert "YANG Section To Load" in out, out
    r1.cmd_raises("%s --reload --daemon mgmtd %s" % (RELOAD, path))
    assert {MODULE: services(r1)} == new
    write_daemon_file(r1, path, with_section(text, EXPECTED))
    r1.cmd_raises("%s --reload --daemon mgmtd %s" % (RELOAD, path))
    assert {MODULE: services(r1)} == EXPECTED


def test_section_without_mgmtd(tgen):
    """mgmtd does not run: vtysh -f of a file with a section fails, forked
    (a child per daemon) or not, and keeps the section next to the file."""
    r1 = tgen.gears["r1"]
    section = json.dumps(T20, indent=2) + "\n"
    path = "/tmp/no-mgmtd.conf"
    write_daemon_file(r1, path, with_section(text_part(r1), section))
    mgmtd = r1.claim_locked_pidfile("/var/run/frr/mgmtd.pid")
    assert mgmtd is not None, "mgmtd does not run"
    try:
        assert mgmtd.signal("TERM"), "mgmtd ended before it was stopped"
        # a zombie has exited too
        _, running = topotest.run_and_expect(mgmtd.running, False, count=30, wait=1)
        assert not running, "mgmtd still runs"
        for args in ("-f", "--no-fork -f"):
            r1.cmd("rm -f %s.yang-rejected" % path)
            status, out = vtysh_status(r1, "%s %s" % (args, path))
            assert status != 0, "vtysh %s: %s" % (args, out)
            assert "mgmtd is not running" in out, out
            kept = r1.cmd_raises("cat %s.yang-rejected" % path)
            assert kept == DIVIDER + "\n" + section, kept
    finally:
        mgmtd.close()
        restart(tgen)
    assert {MODULE: services(r1)} == EXPECTED


def test_write_memory_without_mgmtd(tgen):
    """mgmtd does not run: write memory fails with a message and leaves
    frr.conf as it was, the section included, and its backup too."""
    r1 = tgen.gears["r1"]
    assert "[OK]" in r1.vtysh_cmd("write memory")
    before = r1.cmd_raises("cat " + CONF)
    assert split(before)[1] == EXPECTED, before
    backup = r1.cmd("cat %s.sav" % CONF)
    mgmtd = r1.claim_locked_pidfile("/var/run/frr/mgmtd.pid")
    assert mgmtd is not None, "mgmtd does not run"
    try:
        assert mgmtd.signal("TERM"), "mgmtd ended before it was stopped"
        _, running = topotest.run_and_expect(mgmtd.running, False, count=30, wait=1)
        assert not running, "mgmtd still runs"
        out = r1.vtysh_cmd("write memory")
        assert "[OK]" not in out, out
        assert "mgmtd did not give its configuration whole" in out, out
        assert r1.cmd_raises("cat " + CONF) == before
        assert r1.cmd("cat %s.sav" % CONF) == backup
    finally:
        mgmtd.close()
        # the start loads the file as it was before the save, either way
        write_daemon_file(r1, CONF, before)
        restart(tgen)
    assert {MODULE: services(r1)} == EXPECTED


# A mgmtd that answers vtysh's collection of the configuration with a text
# part and the start of a YANG section. Mode "cut" ends the connection in
# the middle of the section, mode "whole" sends all of it and the result.
FAKE_WRITER = r"""
import os, socket, sys

path, mode = sys.argv[1:3]
if os.path.exists(path):
    os.unlink(path)
srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
srv.bind(path)
srv.listen(5)
head = b"banner motd line fake\n!\nyang-config json\n{\n"
tail = b'  "frr-services:services": {\n    "l3vpn": [{"name": "F", "vrf": "f"}]\n  }\n}\n'
while True:
    conn, _ = srv.accept()
    buf = b""
    while True:
        data = conn.recv(65536)
        if not data:
            break
        buf += data
        while b"\0" in buf:
            line, buf = buf.split(b"\0", 1)
            if line != b"do write terminal":
                conn.sendall(b"\0\0\0\0")
            elif mode == "cut":
                conn.sendall(head)
                conn.close()
                break
            else:
                conn.sendall(head + tail + b"\0\0\0\0")
        if conn.fileno() < 0:
            break
"""


def test_write_without_the_whole_section(tgen):
    """mgmtd's connection ends in the middle of its YANG section while vtysh
    -w collects the configuration: vtysh fails and leaves the file as it
    was. The same mgmtd sending all of it gets the file replaced."""
    r1 = tgen.gears["r1"]
    sockdir = "/tmp/fakewrite"
    confdir = "/tmp/fakewrite-conf"
    conf = confdir + "/frr.conf"
    old = "! the file before the save\n"
    script = topotest.get_file(FAKE_WRITER)
    fake = None
    try:
        for mode in ("cut", "whole"):
            r1.cmd(
                "rm -rf %s %s; mkdir -p %s %s" % (sockdir, confdir, sockdir, confdir)
            )
            write_daemon_file(r1, conf, old)
            fake = start_held(r1, script, "%s/mgmtd.vty %s" % (sockdir, mode))
            wait = (
                "for i in $(seq 50); do [ -S %s/mgmtd.vty ] && break; sleep 0.1; done"
            )
            r1.cmd(wait % sockdir)
            status, out, err = r1.net.cmd_status(
                "timeout 60 vtysh --vty_socket %s --config_dir %s -w"
                % (sockdir, confdir),
                warn=False,
            )
            stop_held(r1, fake)
            fake = None
            saved = r1.cmd("cat " + conf)
            if mode == "cut":
                assert status != 0, (out + err, saved)
                assert "[OK]" not in out + err, out + err
                assert "mgmtd did not give its configuration whole" in out + err
                assert saved == old, (saved, out + err)
            else:
                assert status == 0, (out + err, saved)
                assert "[OK]" in out, out + err
                text, section = split(saved)
                assert "banner motd line fake" in text.splitlines(), saved
                assert section == {
                    MODULE: {"l3vpn": [{"name": "F", "vrf": "f"}]}
                }, saved
    finally:
        stop_held(r1, fake)
        os.unlink(script)
        r1.cmd("rm -rf %s %s" % (sockdir, confdir))


def test_startup_without_section(tgen):
    """Startup (vtysh -b) starts from no configuration: a frr.conf without a
    section starts without frr-services, whatever was configured before."""
    r1 = tgen.gears["r1"]
    text = text_part(r1)
    assert {MODULE: services(r1)} == EXPECTED
    try:
        write_daemon_file(r1, CONF, text + "\n")
        restart(tgen)
        assert services(r1) == {}
    finally:
        write_daemon_file(r1, CONF, with_section(text, EXPECTED))
    restart(tgen)
    assert {MODULE: services(r1)} == EXPECTED


DATACENTER = {"frr-defaults:defaults": {"profile": "frr-defaults:datacenter"}}
# (file, its text, whether the service script takes it as a choice of the
# profile): only the leaf in a section counts, wherever the file has it
PROFILE_FILES = [
    ("frr", with_section("!\n", DATACENTER), True),
    ("frr", "!\n" + DIVIDER + "\n" + json.dumps(DATACENTER) + "\n", True),
    ("mgmtd", with_section("!\n", DATACENTER), True),
    ("zebra", with_section("!\n", DATACENTER), True),
    ("staticd", with_section("!\n", DATACENTER), True),
    ("bgpd", with_section("!\n", DATACENTER), True),
    ("frr", '! no "frr-defaults:defaults" here\n', False),
    ("frr", with_section("!\n", {"frr-defaults:defaults": {}}), False),
    ("frr", "!\n" + DIVIDER + "\n" + '{"frr-defaults:defaults": { }}\n', False),
    (
        "frr",
        with_section('interface lo\n description "frr-defaults:defaults"\n', {}),
        False,
    ),
    ("ospfd", with_section("!\n", DATACENTER), False),
]


def test_service_script_profile_choice(tgen):
    """The service script (frrcommon.sh) takes a configuration as having
    chosen its profile only where a section of a file mgmtd reads holds
    the leaf: not for a comment, not for an empty container, not for a
    file mgmtd does not read."""
    r1 = tgen.gears["r1"]
    space = "profile-choice"
    confdir = "/etc/frr/" + space
    common = "/usr/lib/frr/frrcommon.sh"
    problems = []
    try:
        for name, content, chosen in PROFILE_FILES:
            r1.cmd_raises("rm -rf %s; mkdir -p %s" % (confdir, confdir))
            write_daemon_file(r1, confdir + "/daemons", "")
            write_daemon_file(r1, "%s/%s.conf" % (confdir, name), content)
            status, out, err = r1.net.cmd_status(
                [
                    "bash",
                    "-c",
                    "FRR_PATHSPACE=%s; . %s; profile_chosen" % (space, common),
                ],
                warn=False,
            )
            if (status == 0) != chosen or err:
                problems.append((name, content, chosen, status, out, err))
    finally:
        r1.cmd("rm -rf %s" % confdir)
    assert not problems, problems


PROFILE_REFUSED = "no longer selects the profile of defaults"


def service_script(node, space, args, cwd="/"):
    "frrinit.sh with args in the path space: (exit status, output)."
    status, out, err = node.net.cmd_status(
        "cd %s && /usr/lib/frr/frrinit.sh %s" % (cwd, args), warn=False
    )
    return status, out + err


def test_service_script_profile_check_first(tgen):
    """A setting that used to choose the profile fails start, restart and
    reload before anything is stopped, while the daemons are still listed
    for status and stop, which do not fail on it."""
    r1 = tgen.gears["r1"]
    space = "profile-check"
    confdir = "/etc/frr/" + space
    workdir = "/tmp/" + space
    common = "/usr/lib/frr/frrcommon.sh"
    try:
        r1.cmd_raises("rm -rf %s %s; mkdir -p %s %s" % ((confdir, workdir) * 2))
        write_daemon_file(r1, confdir + "/daemons", "frr_profile=datacenter\n")

        status, out, err = r1.net.cmd_status(
            [
                "bash",
                "-c",
                'FRR_PATHSPACE=%s; . %s; daemon_list on off; echo "$on"'
                % (space, common),
            ],
            warn=False,
        )
        listed = out.split()
        assert status == 0 and {"mgmtd", "zebra", "staticd"} <= set(listed), (
            status,
            out,
            err,
        )

        for command in ("start", "restart", "reload"):
            status, out = service_script(r1, space, "%s %s" % (command, space), workdir)
            assert status != 0, (command, out)
            assert PROFILE_REFUSED in out, (command, out)
            assert "Cannot stop" not in out and "Stopped" not in out, (command, out)

        status, out = service_script(r1, space, "status " + space)
        assert "Status of zebra" in out and "Status of mgmtd" in out, out
        status, out = service_script(r1, space, "stop " + space)
        assert status == 0, out
        assert PROFILE_REFUSED not in out, out
    finally:
        r1.cmd("rm -rf %s %s /var/run/frr/%s" % (confdir, workdir, space))


# watchfrr for the service script (watchfrr_wrap of the daemons file): a
# process that the signal of a stop (INT, which a background job of sh
# ignores) or of a reload (USR1) ends, named in watchfrr's pidfile
FAKE_WATCHFRR = r"""#!/bin/sh
python3 -c 'import signal, time
signal.signal(signal.SIGINT, signal.SIG_DFL)
time.sleep(300)' < /dev/null > /dev/null 2>&1 &
echo $! > RUNDIR/watchfrr.pid
"""

# the reload tool of the service scripts (RELOAD_SCRIPT of the daemons
# file): it keeps its arguments and exits with the status its file holds
FAKE_RELOAD = r"""#!/bin/sh
echo "$@" > WORKDIR/reload.args
exit $(cat WORKDIR/reload.status)
"""


def fake_reload_tool(node, workdir, status):
    "Make FAKE_RELOAD in workdir exit with status, its arguments unset."
    write_daemon_file(node, workdir + "/reload.status", "%d\n" % status)
    node.cmd_raises("rm -f %s/reload.args" % workdir)


INIT_SCRIPT = "/usr/lib/frr/frr"
INIT_DAEMONS = "/etc/frr/daemons"


@contextlib.contextmanager
def fake_service(node, space):
    """The path space space, whose daemons file makes frrinit.sh start
    FAKE_WATCHFRR for watchfrr and run FAKE_RELOAD for the reload tool.
    Yields the directory of the two (the tool is its reload). /etc/frr/daemons
    makes the init script frr run the tool too: the init script knows no
    path space. Everything is stopped and removed after the block."""
    confdir = "/etc/frr/" + space
    workdir = "/tmp/" + space
    rundir = "/var/run/frr/" + space
    tool = workdir + "/reload"
    had_daemons = node.cmd("test -e %s && echo yes" % INIT_DAEMONS).strip() == "yes"
    saved_daemons = node.cmd("cat %s 2>/dev/null" % INIT_DAEMONS)
    try:
        node.cmd_raises(
            "rm -rf %s %s %s; mkdir -p %s %s"
            % ((confdir, workdir, rundir) + (confdir, workdir))
        )
        for name, script in (("watchfrr", FAKE_WATCHFRR), ("reload", FAKE_RELOAD)):
            text = script.replace("RUNDIR", rundir).replace("WORKDIR", workdir)
            write_daemon_file(node, "%s/%s" % (workdir, name), text, mode=0o755)
        write_daemon_file(
            node,
            confdir + "/daemons",
            "watchfrr_wrap=%s/watchfrr\nRELOAD_SCRIPT=%s\n" % (workdir, tool),
        )
        write_daemon_file(node, confdir + "/frr.conf", "!\n")
        write_daemon_file(node, INIT_DAEMONS, "RELOAD_SCRIPT=%s\n" % tool)
        assert node.cmd("test -x %s && echo yes" % INIT_SCRIPT).strip() == "yes"
        yield workdir
    finally:
        service_script(node, space, "stop " + space, workdir)
        if had_daemons:
            write_daemon_file(node, INIT_DAEMONS, saved_daemons)
        else:
            node.cmd("rm -f %s" % INIT_DAEMONS)
        node.cmd("rm -rf %s %s %s" % (confdir, workdir, rundir))


def init_script(node, args, cwd="/"):
    "The init script frr with args: (exit status, output, error output)."
    return node.net.cmd_status("cd %s && %s %s" % (cwd, INIT_SCRIPT, args), warn=False)


def test_service_script_reload_status(tgen):
    """A reload of the service scripts (frrinit.sh, which the systemd units
    run for a reload, and the init script frr) exits with the status of the
    reload tool. It fails when the tool is missing, and frrinit.sh fails
    when it cannot restart watchfrr."""
    r1 = tgen.gears["r1"]
    space = "reload-status"
    with fake_service(r1, space) as workdir:
        tool = workdir + "/reload"

        status, out = service_script(r1, space, "start " + space, workdir)
        assert status == 0, out
        fake_reload_tool(r1, workdir, 0)
        status, out = service_script(r1, space, "reload " + space, workdir)
        assert status == 0, out
        assert r1.cmd("cat %s/reload.args" % workdir).strip(), out

        fake_reload_tool(r1, workdir, 3)
        status, out = service_script(r1, space, "reload " + space, workdir)
        assert status == 3, "a failed reload tool, frrinit.sh exits %d: %s" % (
            status,
            out,
        )

        # watchfrr is not running: the reload cannot restart it
        status, out = service_script(r1, space, "stop " + space, workdir)
        assert status == 0, out
        fake_reload_tool(r1, workdir, 0)
        status, out = service_script(r1, space, "reload " + space, workdir)
        assert status != 0, out
        assert "Cannot stop watchfrr" in out, out

        r1.cmd_raises("mv %s %s.gone" % (tool, tool))
        status, out = service_script(r1, space, "reload " + space, workdir)
        assert status != 0, out
        r1.cmd_raises("mv %s.gone %s" % (tool, tool))

        for want in (0, 3):
            fake_reload_tool(r1, workdir, want)
            status, out, err = init_script(r1, "reload", workdir)
            assert status == want, (want, status, out + err)
            assert r1.cmd("cat %s/reload.args" % workdir).strip(), out + err
        write_daemon_file(r1, INIT_DAEMONS, "RELOAD_SCRIPT=%s.gone\n" % tool)
        status, out, err = init_script(r1, "reload", workdir)
        assert status != 0, "frr reload without its tool exits 0: %s" % (out + err)
        assert "frr-pythontools" in err, (out, err)


def test_service_script_reload_file(tgen):
    """A reload of the service scripts loads frr.conf of the configuration
    directory, the one of the path space for frrinit.sh: the second word is
    the path space of frrinit.sh and a daemon to the init script frr, no
    file."""
    r1 = tgen.gears["r1"]
    space = "reload-file"
    with fake_service(r1, space) as workdir:
        status, out = service_script(r1, space, "start " + space)
        assert status == 0, out
        fake_reload_tool(r1, workdir, 0)
        status, out = service_script(r1, space, "reload " + space)
        assert status == 0, out
        args = r1.cmd_raises("cat %s/reload.args" % workdir).split()
        assert "/etc/frr/%s/frr.conf" % space in args, args
        assert args[-2:] == ["-N", space], args

        for words in ("reload", "reload staticd"):
            fake_reload_tool(r1, workdir, 0)
            status, out, err = init_script(r1, words)
            assert status == 0, (words, out + err)
            args = r1.cmd_raises("cat %s/reload.args" % workdir).split()
            assert args[-1] == "/etc/frr/frr.conf", (words, args)


def test_mgmtd_own_file(tgen):
    """The per-daemon configuration: mgmtd's own file may hold a section
    too. mgmtd loads it at startup with the text part of its files, and
    keeps a section that does not validate next to the file, behind the
    divider the file had, loading the rest."""
    r1 = tgen.gears["r1"]
    text = text_part(r1)
    try:
        write_daemon_file(r1, CONF, text + "\n")
        write_daemon_file(r1, MGMTD_CONF, with_section("!", EXPECTED))
        restart(tgen)
        assert {MODULE: services(r1)} == EXPECTED
        expect(check_irb_resolved, r1)

        bad = copy(EXPECTED)
        del bad[MODULE]["l3vpn"][0]["vpls"][0]["domain"][0]["evpn"]["vni"]
        bad = json.dumps(bad, indent=2) + "\n"
        r1.cmd("rm -f %s.yang-rejected" % MGMTD_CONF)
        write_daemon_file(r1, MGMTD_CONF, with_section("!", bad))
        restart(tgen)
        assert services(r1) == {}
        kept = r1.cmd_raises("cat %s.yang-rejected" % MGMTD_CONF)
        assert kept == DIVIDER + "\n" + bad, kept

        # a refused replacement keeps its divider in the sidecar
        r1.cmd("rm -f %s.yang-rejected" % MGMTD_CONF)
        write_daemon_file(r1, MGMTD_CONF, "!\n" + REPLACE_DIVIDER + "\n" + bad)
        restart(tgen)
        assert services(r1) == {}
        kept = r1.cmd_raises("cat %s.yang-rejected" % MGMTD_CONF)
        assert kept == REPLACE_DIVIDER + "\n" + bad, kept
    finally:
        r1.cmd("rm -f %s %s.yang-rejected" % (MGMTD_CONF, MGMTD_CONF))
        write_daemon_file(r1, CONF, with_section(text, EXPECTED))
    restart(tgen)
    assert {MODULE: services(r1)} == EXPECTED


#
# a load and the initial configuration of a backend
#


def log_offset(node, name):
    "The size of the log of daemon name: the records after it are new."
    return os.path.getsize(os.path.join(node.gearlogdir, name + ".log"))


def log_records(node, name, offset, words):
    "The records of the log of name after offset that hold each of words."
    with open(os.path.join(node.gearlogdir, name + ".log"), "rb") as log:
        log.seek(offset)
        text = log.read().decode("utf-8", "replace")
    return [line for line in text.splitlines() if all(w in line for w in words)]


def backend_state(node, name):
    """The test hook's state of backend name ({} while it does not answer):
    'connected', and 'initialConfig' once mgmtd sent CFG_INIT_DONE on that
    connection."""
    out = node.cmd("vtysh -d %s -c '%s' 2>&1" % (name, "mgmt backend test apply-state"))
    try:
        state = json.loads(out)
    except ValueError:
        return {}
    return state if isinstance(state, dict) else {}


def check_initial_config(node, name):
    state = backend_state(node, name)
    if state.get("connected") and state.get("initialConfig"):
        return None
    return "%s has no initial configuration from mgmtd: %s" % (name, state)


def blocked_reading(node, pid, path):
    """Whether process pid of node sleeps in a read of path:
    /proc/PID/syscall gives the number of the call (read: 0 on x86_64, 63 on
    arm64) and its arguments, the first the descriptor."""
    fields = node.cmd("cat /proc/%s/syscall 2>/dev/null" % pid).split()
    if len(fields) < 2 or fields[0] not in ("0", "63"):
        return False
    target = node.cmd("readlink /proc/%s/fd/%d 2>/dev/null" % (pid, int(fields[1], 16)))
    return target.strip() == path


def ended(proc):
    return None if proc.poll() is not None else "pid %d still runs" % proc.pid


def stop(proc):
    if proc is not None and proc.poll() is None:
        proc.kill()
        proc.wait()


def staticd_back(node):
    "Start staticd if it does not run: it takes what mgmtd sends it."
    if "staticd" not in [name for name, _ in node.net.listDaemons()]:
        node.net.startRouterDaemons(["staticd"], replay_config=False)
    expect(check_initial_config, node, "staticd")
    expect(check_text_config, node)


def test_a_backend_that_registers_during_a_load_waits_for_its_section(tgen):
    """A backend that registers while a load of a file is between its text
    part and its YANG section gets its initial configuration after the
    section. The load keeps running locked from the text part to the
    section: the init of the backend, which needs the locks of every engine,
    finds running locked and retries. Without that the init took running
    between the parts and the section was refused (exit 13, "could not lock
    running DS"), its configuration only in the .yang-rejected file.

    vtysh --no-fork reads the file from a FIFO whose writer stops after the
    divider, so vtysh waits in a read for the section. staticd starts in that
    wait. Its init comes 50 ms after it registered, and nothing else holds
    a lock then: either the init retries, or staticd has its configuration
    already."""
    r1 = tgen.gears["r1"]
    fifo = "/tmp/lock-span.fifo"
    go = "/tmp/lock-span.go"
    parts = ("/tmp/lock-span-a", "/tmp/lock-span-b")
    pidfile = "/tmp/lock-span.pid"
    out = "/tmp/lock-span.out"
    head, sep, tail = with_section(text_part(r1), T20).partition("\n" + DIVIDER + "\n")
    writer = load = None
    try:
        write_daemon_file(r1, parts[0], head + sep)
        write_daemon_file(r1, parts[1], tail)
        r1.cmd_raises("rm -f %s %s %s.yang-rejected" % (fifo, go, fifo))
        r1.cmd_raises("mkfifo -m 0644 %s %s" % (fifo, go))
        r1.net.killRouterDaemons(["staticd"])
        offset = log_offset(r1, "mgmtd")
        writer = r1.net.popen(
            [
                "sh",
                "-c",
                "exec 3>%s; cat %s >&3; read word < %s; cat %s >&3"
                % (fifo, parts[0], go, parts[1]),
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        load = r1.net.popen(
            [
                "sh",
                "-c",
                "echo $$ > %s; exec vtysh --no-fork -f %s > %s 2>&1"
                % (pidfile, fifo, out),
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        def between_the_parts():
            if not log_records(r1, "mgmtd", offset, ("XFRR_end_configuration",)):
                return "mgmtd did not get the end of the text part"
            pid = r1.cmd("cat %s 2>/dev/null" % pidfile).strip()
            if not pid or not blocked_reading(r1, pid, fifo):
                return "vtysh (pid %r) does not wait for the section" % pid
            return None

        expect(between_the_parts)

        offset = log_offset(r1, "mgmtd")
        error = r1.net.startRouterDaemons(["staticd"], replay_config=False)
        assert error == "", "starting staticd: %s" % error
        retries = ("init config of BE client 'staticd' will retry",)

        def init_retries():
            if log_records(r1, "mgmtd", offset, retries):
                return None
            return "the init of staticd did not find running locked: %s" % (
                backend_state(r1, "staticd")
            )

        expect(init_retries)

        r1.cmd_raises("echo go > %s" % go)
        expect(ended, load)
        output = r1.cmd("cat %s" % out)
        assert load.returncode == 0, "vtysh -f exited %s\n%s" % (
            load.returncode,
            output,
        )
        rejected = r1.cmd("ls %s.yang-rejected 2>&1" % fifo)
        assert "No such file" in rejected, (rejected, output)
        assert l3vpns(r1) == ["T10", "T20"], services(r1)
        expect(check_initial_config, r1, "staticd")
        expect(check_text_config, r1)
    finally:
        stop(writer)
        stop(load)
        r1.cmd(
            "rm -f %s %s %s.yang-rejected %s %s %s %s"
            % (fifo, go, fifo, parts[0], parts[1], pidfile, out)
        )
        staticd_back(r1)
        configure(r1, EXPECTED)
    assert {MODULE: services(r1)} == EXPECTED


def test_a_load_waits_for_the_initial_configuration_of_a_backend(tgen):
    """A load of a file that starts while mgmtd holds running for the initial
    configuration of a backend waits for its end and then loads the text
    part and the section. The refusal of its lock names the holder, and
    vtysh asks again. staticd's init is kept in its apply by the backend's
    test hook (hold-apply), set while a barrier holds the init back."""
    r1 = tgen.gears["r1"]
    path = "/tmp/lock-wait.conf"
    holder = ("held by mgmtd for the initial configuration of a backend",)
    load = None
    released = False
    try:
        write_daemon_file(r1, path, with_section(text_part(r1), T20))
        r1.cmd_raises("rm -f %s.yang-rejected" % path)
        r1.net.killRouterDaemons(["staticd"])
        offset = log_offset(r1, "mgmtd")
        with backend_init_held(r1):
            error = r1.net.startRouterDaemons(["staticd"], replay_config=False)
            assert error == "", "starting staticd: %s" % error
            registers = ("Backend daemon: staticd registers",)
            expect(
                lambda: None
                if log_records(r1, "mgmtd", offset, registers)
                else "staticd did not register"
            )
            hook(r1, "staticd", HOLD)
        expect(
            lambda: None
            if apply_state(r1, "staticd").get("held")
            else "staticd keeps no apply: %s" % apply_state(r1, "staticd")
        )

        offset = log_offset(r1, "mgmtd")
        load = r1.net.popen(
            ["vtysh", "-f", path],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        expect(
            lambda: None
            if log_records(r1, "mgmtd", offset, holder)
            else "no lock refusal names the init: %s"
            % log_records(r1, "mgmtd", offset, ("Locking for DS",))
        )
        assert load.poll() is None, "vtysh -f ended while the init held running"

        hook(r1, "staticd", RELEASE)
        released = True
        output, _ = load.communicate(timeout=120)
        assert load.returncode == 0, "vtysh -f exited %s\n%s" % (
            load.returncode,
            output,
        )
        rejected = r1.cmd("ls %s.yang-rejected 2>&1" % path)
        assert "No such file" in rejected, (rejected, output)
        assert l3vpns(r1) == ["T10", "T20"], services(r1)
        expect(check_initial_config, r1, "staticd")
        expect(check_text_config, r1)
    finally:
        if not released:
            r1.cmd("vtysh -d staticd -c '%s'" % RELEASE)
        stop(load)
        r1.cmd("rm -f %s %s.yang-rejected" % (path, path))
        staticd_back(r1)
        configure(r1, EXPECTED)
    assert {MODULE: services(r1)} == EXPECTED


#
# a reload of one daemon by what the daemon can take
#


def test_frr_reload_client_not_running(tgen):
    """sharpd can have a client of mgmtd and does not run here, so it has
    not subscribed since mgmtd started: a reload of sharpd alone that
    changes a module other daemons take is refused, as preview and as
    reload, and leaves the section alone."""
    r1 = tgen.gears["r1"]
    new = copy(EXPECTED)
    new[MODULE]["l3vpn"].append({"name": "T32", "vrf": "t32"})
    fname = topotest.get_file(with_section(text_part(r1), new))
    try:
        assert any(x.startswith(ROOT) for x in config_subscribers(r1))
        assert "sharpd" not in [name for name, _ in r1.net.listDaemons()]
        for mode in ("test", "reload"):
            status, out, err = reload_daemon(r1, mode, fname, "sharpd")
            assert status == 1 and "mgmtd holds" in err, (mode, out, err)
            assert "frr-services" in err and "sharpd" in err, (mode, err)
            assert {MODULE: services(r1)} == EXPECTED
    finally:
        os.unlink(fname)
    expect(check_irb_resolved, r1)


BGP_ROOT = "/frr-bgp:bgp"
BGP_MODULE = "frr-bgp:bgp"


def bgp_view(number):
    return {BGP_MODULE: {"view": [{"name": "V1", "autonomous-system": number}]}}


def unsubscribed(node, daemon):
    "None when no client of daemon subscribed at mgmtd to any config path."
    taken = [x for x, names in config_subscribers(node).items() if daemon in names]
    return None if not taken else "%s subscribed to %s" % (daemon, taken)


def test_frr_reload_daemon_not_subscribed(tgen):
    """A fresh mgmtd holds BGP configuration that no bgpd subscribed to
    yet: nothing in mgmtd's registry says bgpd takes frr-bgp. bgpd can have
    a client, so every changed module may be its own: a reload of bgpd
    alone that changes only frr-bgp is refused, as reload with --overwrite
    and as preview, and running is not saved over the file."""
    r1 = tgen.gears["r1"]
    saved = r1.cmd_raises("cat " + CONF)
    text = text_part(r1)
    old = copy(EXPECTED)
    old.update(bgp_view(65100))
    new = copy(EXPECTED)
    new.update(bgp_view(65101))
    try:
        write_daemon_file(r1, CONF, with_section(text, old))
        r1.net.killRouterDaemons(["bgpd"])
        r1.net.killRouterDaemons(["mgmtd"])
        error = r1.net.startRouterDaemons(["mgmtd"])
        assert error == "", error
        assert datastore(r1, "running", BGP_ROOT) == bgp_view(65100)
        assert {MODULE: services(r1)} == EXPECTED
        assert unsubscribed(r1, "bgpd") is None

        written = with_section(text, new)
        write_daemon_file(r1, CONF, written)
        for mode in ("reload --overwrite", "test"):
            status, out, err = reload_daemon(r1, mode, CONF, "bgpd")
            kept = r1.cmd_raises("cat " + CONF) == written
            assert status == 1 and "mgmtd holds" in err and "frr-bgp" in err, (
                mode,
                status,
                "file kept" if kept else "file overwritten",
                out,
                err,
            )
            assert kept, mode
        assert datastore(r1, "running", BGP_ROOT) == bgp_view(65100)
        assert unsubscribed(r1, "bgpd") is None
    finally:
        write_daemon_file(r1, CONF, saved)
        if "bgpd" not in [name for name, _ in r1.net.listDaemons()]:
            r1.net.startRouterDaemons(["bgpd"], replay_config=False)
        restart(tgen)
    assert not datastore(r1, "running", BGP_ROOT)
    assert {MODULE: services(r1)} == EXPECTED


if __name__ == "__main__":
    import sys

    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
