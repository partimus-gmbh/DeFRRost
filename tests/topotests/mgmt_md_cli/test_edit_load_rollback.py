#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The MD-CLI commands that put whole trees into the candidate: edit (a YANG
data tree at an xpath), load (a JSON file mgmtd reads) and rollback (a
record of mgmtd's commit history). Each changes the model-driven modules
of the candidate only, and the user commits.

frr-services is model-driven, frr-staticd and frr-interface are not.

- edit: every operation (create, delete, merge, replace, remove) in the
  exclusive and the global mode, JSON and XML, the errors of each (create
  of what exists, delete of what does not, missing data, data where none
  belongs), an xpath of a legacy module, the root, data that carries a
  legacy module next to a model-driven one, the operational and the
  read-only mode, a value marked as a default (RFC 6243) in JSON and XML,
  through the MD-CLI and through mgmtd's native edit;
- load: merge and replace, the output of info json loaded back, an empty
  file, a file that does not parse, one with a legacy module, one that
  does not exist, the operational and the read-only mode;
- rollback: to an older slot and commit, the legacy configuration made
  after that record stays, a slot that does not exist, a record that does
  not parse, a record with a value marked as a default, the operational
  and the read-only mode.
"""

import json
import os

import pytest
from lib import topotest
from lib.md_cli import body, md, md_ok
from lib.mgmt_edit import datastore, native_edit_ok, native_edit_refused
from lib.topogen import Topogen
from lib.topolog import logger
from lib.topotest import write_daemon_file

pytestmark = [pytest.mark.mgmtd, pytest.mark.staticd]

CWD = os.path.dirname(os.path.realpath(__file__))

ROOT = "/frr-services:services"
MODULE = "frr-services:services"
FILE = "/tmp/md-load.json"


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(
        os.path.join(CWD, "r1/frr.conf"), daemons=["zebra", "staticd"]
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
    return datastore(node, name, ROOT).get(MODULE, {})


def names(node, name="running"):
    "The names of the l3vpn entries of a datastore."
    return [e["name"] for e in services(node, name).get("l3vpn", [])]


def entry(name):
    "An l3vpn entry with a VRF of the same name, as data."
    return {"name": name, "vrf": name.lower()}


def tree(*entries):
    "frr-services with these l3vpn entries, as JSON data."
    return {MODULE: {"l3vpn": [entry(n) for n in entries]}}


def l3(*entries):
    "l3vpn entries as data below frr-services."
    return {"frr-services:l3vpn": [entry(n) for n in entries]}


def dumps(data):
    return json.dumps(data, separators=(",", ":"))


def l3vpn_xpath(name):
    return ROOT + "/l3vpn[name='%s']" % name


def commit_lines(node, lines, mode="exclusive"):
    "Run lines in a session of mode and commit: every line must be accepted."
    return md_ok(node, ["edit-config " + mode] + lines + ["commit", "quit-config"])


def refused(node, lines, message, mode="exclusive"):
    """The last of lines is refused with message and changes nothing: a
    commit after it leaves running as it was."""
    before = services(node)
    session = ["edit-config " + mode] if mode else []
    out = md(node, session + lines + (["commit", "quit-config"] if mode else []))
    assert message in out, out
    assert services(node) == before
    return out


def set_entries(node, *entries):
    "Make the l3vpn entries of running these."
    commit_lines(node, ["edit replace %s %s" % (ROOT, dumps(tree(*entries)))])
    assert names(node) == list(entries)


def has_route(node, prefix):
    out = json.loads(node.vtysh_cmd("show ip route %s json" % prefix))
    return prefix in out


def expect_route(node, prefix, present=True):
    _, result = topotest.run_and_expect(
        lambda: has_route(node, prefix), present, count=30, wait=1
    )
    assert result == present, "route %s %s" % (
        prefix,
        "missing" if present else "still there",
    )


#
# edit
#


@pytest.mark.parametrize("mode", ["exclusive", "global"])
def test_edit_operations(tgen, mode):
    """Every edit operation changes the candidate, compare shows it, commit
    applies it."""
    r1 = tgen.gears["r1"]
    set_entries(r1)

    out = commit_lines(r1, ["edit create %s %s" % (ROOT, dumps(l3("A")))], mode)
    assert names(r1) == ["A"], out

    out = md_ok(
        r1,
        [
            "edit-config " + mode,
            "edit merge %s %s" % (l3vpn_xpath("B"), dumps(l3("B"))),
            "compare",
            "commit",
            "quit-config",
        ],
    )
    assert "B" in body(out), out
    assert names(r1) == ["A", "B"]

    commit_lines(
        r1,
        [
            "edit replace %s %s" % (ROOT, dumps(tree("C"))),
            "edit delete " + l3vpn_xpath("C"),
        ],
        mode,
    )
    assert names(r1) == []

    set_entries(r1, "A", "B")
    commit_lines(
        r1,
        [
            "edit remove " + l3vpn_xpath("A"),
            "edit remove " + l3vpn_xpath("Z"),
            "edit merge %s %s"
            % (
                l3vpn_xpath("B"),
                dumps({"frr-services:l3vpn": [{"name": "B", "vrf": "x"}]}),
            ),
        ],
        mode,
    )
    assert services(r1)["l3vpn"] == [{"name": "B", "vrf": "x"}]


def test_edit_xml(tgen):
    "edit takes XML with the word xml, JSON is the default and may be named."
    r1 = tgen.gears["r1"]
    set_entries(r1)
    xml = (
        '<services xmlns="http://frrouting.org/yang/services">'
        "<l3vpn><name>X</name><vrf>x</vrf></l3vpn></services>"
    )
    commit_lines(
        r1,
        [
            "edit merge %s xml %s" % (ROOT, xml),
            "edit merge %s json %s" % (l3vpn_xpath("J"), dumps(l3("J"))),
        ],
    )
    assert names(r1) == ["J", "X"] or names(r1) == ["X", "J"]


def test_edit_errors(tgen):
    "An edit that fails changes nothing and says why."
    r1 = tgen.gears["r1"]
    set_entries(r1, "A")
    a = dumps(l3("A"))
    refused(r1, ["edit create %s %s" % (ROOT, a)], "Data already exists")
    refused(r1, ["edit delete " + l3vpn_xpath("Z")], "Data missing")
    refused(r1, ["edit merge " + ROOT], "edit merge needs data")
    refused(r1, ["edit remove %s %s" % (ROOT, a)], "edit remove takes no data")
    refused(r1, ["edit merge %s {" % ROOT], "% ")
    refused(r1, ["edit move %s" % ROOT], "Unknown edit move")
    refused(r1, ["edit merge"], "edit merge needs an xpath")
    assert names(r1) == ["A"]


def test_edit_refuses_legacy_modules(tgen):
    """edit changes model-driven modules only: an xpath of a legacy module,
    the root and data that carries a legacy module next to frr-services are
    refused, the candidate keeps none of it."""
    r1 = tgen.gears["r1"]
    set_entries(r1, "A")
    lib = {"frr-interface:lib": {"interface": [{"name": "dummy9"}]}}
    iface = {"frr-interface:interface": [{"name": "dummy9"}]}
    refused(
        r1,
        ["edit merge /frr-interface:lib %s" % dumps(iface)],
        "frr-interface is not model-driven, the legacy CLI configures it",
    )
    refused(
        r1,
        ["edit replace / %s" % dumps(tree("B"))],
        "edit needs the xpath of a node of a model-driven module",
    )
    both = dict(tree("B"), **lib)
    out = md(
        r1,
        [
            "edit-config exclusive",
            "edit merge %s %s" % (ROOT, dumps(both)),
            "info candidate json /configure",
            "quit-config",
        ],
    )
    assert "a module that is not model-driven" in out, out
    assert '"B"' not in out, out
    assert datastore(r1, "candidate", "/frr-interface:lib") == datastore(
        r1, "running", "/frr-interface:lib"
    )
    assert "dummy9" not in json.dumps(datastore(r1, "candidate", "/frr-interface:lib"))
    assert names(r1) == ["A"]


def test_edit_needs_a_writable_mode(tgen):
    "edit in the operational and in the read-only mode is refused."
    r1 = tgen.gears["r1"]
    set_entries(r1, "A")
    line = "edit merge %s %s" % (ROOT, dumps(tree("B")))
    refused(r1, [line], "Not in a configuration mode", mode=None)
    refused(r1, [line], "The read-only mode cannot change", mode="read-only")
    assert names(r1) == ["A"]


# the admin-state of a domain's VXLAN transport, zebra's alone
DOMAIN = ROOT + "/domain[name='dc']"
ADMIN = DOMAIN + "/transport/vxlan/admin-state"
# RFC 6243's annotation of a default: as JSON (RFC 7952), and as an XML
# attribute in the namespace of RFC 6243 (section 6) and in that of the
# module ietf-netconf-with-defaults
DEFAULT_TAG = {"ietf-netconf-with-defaults:default": True}
XML_TAGS = {
    "rfc6243": 'xmlns:wd="urn:ietf:params:xml:ns:netconf:default:1.0"'
    ' wd:default="true"',
    "module": 'xmlns:ncwd="urn:ietf:params:xml:ns:yang:ietf-netconf-with-defaults"'
    ' ncwd:default="true"',
}


def default_refused(what, path=ADMIN):
    "The refusal of data that holds a value marked as a default."
    return "%s holds the default of %s, which is not configuration" % (what, path)


def admin_json(tag):
    """frr-services with the domain dc whose VXLAN admin-state is set to a
    value other than its schema default, marked as a default with tag."""
    vxlan = {"admin-state": "disable"}
    if tag:
        vxlan["@admin-state"] = DEFAULT_TAG
    return {MODULE: {"domain": [{"name": "dc", "transport": {"vxlan": vxlan}}]}}


def admin_xml(tag):
    "admin_json() as XML, tag one of XML_TAGS or None."
    return (
        '<services xmlns="http://frrouting.org/yang/services"><domain>'
        "<name>dc</name><transport><vxlan><admin-state%s>disable</admin-state>"
        "</vxlan></transport></domain></services>"
        % (" " + XML_TAGS[tag] if tag else "")
    )


def admin_of(node, name="running"):
    "The admin-state of the domain dc in a datastore, None where unset."
    for domain in services(node, name).get("domain", []):
        if domain["name"] == "dc":
            return domain.get("transport", {}).get("vxlan", {}).get("admin-state")
    return None


# the forms of the data: (format, tag)
FORMS = [("json", "json"), ("xml", "rfc6243"), ("xml", "module")]


def admin_data(fmt, tag):
    "The data of an edit of admin-state in fmt, marked by tag or not."
    return dumps(admin_json(tag)) if fmt == "json" else admin_xml(tag)


@pytest.mark.parametrize("fmt,tag", FORMS)
def test_edit_default_annotation(tgen, fmt, tag):
    """edit refuses data that marks a value as a default, as get-data with
    tagged defaults shows it, naming the node: running and the candidate
    stay as they were. The same data without the mark commits."""
    r1 = tgen.gears["r1"]
    set_entries(r1, "A")
    before = services(r1, "candidate")
    line = "edit merge %s %s %s" % (ROOT, fmt, admin_data(fmt, tag))
    refused(r1, [line], default_refused("The data"))
    assert "domain" not in services(r1)
    assert services(r1, "candidate") == before

    commit_lines(r1, ["edit merge %s %s %s" % (ROOT, fmt, admin_data(fmt, None))])
    assert admin_of(r1) == "disable"
    assert names(r1) == ["A"]
    commit_lines(r1, ["edit remove " + DOMAIN])
    assert "domain" not in services(r1)


@pytest.mark.parametrize("fmt,tag", FORMS)
def test_native_edit_default_annotation(tgen, fmt, tag):
    """mgmtd's native edit refuses data that marks a value as a default,
    naming the node: running and the candidate stay as they were. The same
    data without the mark commits."""
    r1 = tgen.gears["r1"]
    set_entries(r1, "A")
    data = admin_json(tag) if fmt == "json" else admin_xml(tag)
    native_edit_refused(
        r1, "merge", ROOT, data, default_refused("The data"), [ROOT], fmt=fmt
    )
    assert "domain" not in services(r1)

    data = admin_json(None) if fmt == "json" else admin_xml(None)
    native_edit_ok(r1, "merge", ROOT, data, fmt=fmt)
    assert admin_of(r1) == "disable"
    assert names(r1) == ["A"]
    native_edit_ok(r1, "remove", DOMAIN)
    assert "domain" not in services(r1)


#
# load
#


def test_load_merge_replace(tgen):
    "load merge adds to the candidate, load replace replaces frr-services."
    r1 = tgen.gears["r1"]
    set_entries(r1, "A")
    write_daemon_file(r1, FILE, dumps(tree("B")))
    commit_lines(r1, ["load merge " + FILE])
    assert names(r1) == ["A", "B"]

    write_daemon_file(r1, FILE, dumps(tree("C")))
    commit_lines(r1, ["load replace " + FILE])
    assert names(r1) == ["C"]

    write_daemon_file(r1, FILE, "")
    commit_lines(r1, ["load merge " + FILE])
    assert names(r1) == ["C"]
    commit_lines(r1, ["load replace " + FILE])
    assert services(r1) == {}


def test_load_info_json(tgen):
    "The output of info json of /configure loads back as it was."
    r1 = tgen.gears["r1"]
    set_entries(r1, "A", "B")
    out = body(md_ok(r1, ["info json /configure"]))
    logger.info("info json:\n%s", out)
    write_daemon_file(r1, FILE, out)
    set_entries(r1)
    commit_lines(r1, ["load replace " + FILE])
    assert names(r1) == ["A", "B"]


def test_load_errors(tgen):
    "A file that cannot be loaded changes nothing and says why."
    r1 = tgen.gears["r1"]
    set_entries(r1, "A")
    write_daemon_file(r1, FILE, "{")
    refused(r1, ["load replace " + FILE], FILE + " does not parse")
    write_daemon_file(
        r1, FILE, dumps({"frr-interface:lib": {"interface": [{"name": "d9"}]}})
    )
    refused(
        r1,
        ["load merge " + FILE],
        "holds configuration of frr-interface, which is not model-driven",
    )
    refused(r1, ["load replace /tmp/no-such-file"], "Cannot read /tmp/no-such-file")
    refused(r1, ["load copy " + FILE], "load merge|replace FILE")
    write_daemon_file(r1, FILE, dumps(tree("B")))
    refused(r1, ["load merge " + FILE], "Not in a configuration mode", mode=None)
    refused(
        r1, ["load merge " + FILE], "The read-only mode cannot change", mode="read-only"
    )
    assert names(r1) == ["A"]


#
# rollback
#


def test_rollback(tgen):
    """rollback puts the model-driven configuration of a slot of the commit
    history into the candidate, the commit applies it. Slot 0 is the newest
    commit. Legacy configuration made after the record stays as it is."""
    r1 = tgen.gears["r1"]
    set_entries(r1, "A")
    set_entries(r1, "A", "B")
    r1.vtysh_cmd("configure terminal\nip route 198.51.100.0/24 blackhole")
    expect_route(r1, "198.51.100.0/24")

    out = md_ok(r1, ["/show mgmt commit-history"])
    assert "Slot" in out, out

    out = md_ok(
        r1, ["edit-config exclusive", "rollback 1", "compare", "commit", "quit-config"]
    )
    assert "B" in body(out), out
    assert names(r1) == ["A"]
    expect_route(r1, "198.51.100.0/24")

    commit_lines(r1, ["rollback 1"])
    assert names(r1) == ["A", "B"]
    expect_route(r1, "198.51.100.0/24")
    r1.vtysh_cmd("configure terminal\nno ip route 198.51.100.0/24 blackhole")


def test_rollback_errors(tgen):
    "A slot that does not exist and a mode that cannot change are refused."
    r1 = tgen.gears["r1"]
    set_entries(r1, "A")
    refused(r1, ["rollback 99"], "There is no commit in slot 99")
    refused(r1, ["rollback last"], "rollback SLOT")
    refused(r1, ["rollback 1"], "Not in a configuration mode", mode=None)
    refused(r1, ["rollback 1"], "The read-only mode cannot change", mode="read-only")
    assert names(r1) == ["A"]


def test_rollback_record_not_parsing(tgen):
    """A history record that does not parse is refused with its commit id,
    the candidate and running stay as they were."""
    r1 = tgen.gears["r1"]
    set_entries(r1, "A")
    set_entries(r1, "A", "B")
    out = md_ok(r1, ["/show mgmt commit-history"])
    slots = dict(
        line.split()[:2] for line in body(out).splitlines() if line[:4].strip() == "1"
    )
    cmtid = slots["1"]
    path = "/var/lib/frr/commit-%s.json" % cmtid
    r1.cmd_raises("test -s " + path)
    # the record belongs to mgmtd's user, root here has no override
    r1.cmd_raises("runuser -u frr -- sh -c \"echo '{' > %s\"" % path)
    refused(r1, ["rollback 1"], "%% The commit %s does not parse" % cmtid)
    assert names(r1) == ["A", "B"]
    assert names(r1, "candidate") == ["A", "B"]


def test_rollback_record_default_annotation(tgen):
    """A history record that marks a value as a default is refused with its
    commit id and the node, the candidate and running stay as they were."""
    r1 = tgen.gears["r1"]
    set_entries(r1, "A")
    set_entries(r1, "A", "B")
    out = md_ok(r1, ["/show mgmt commit-history"])
    slots = dict(
        line.split()[:2] for line in body(out).splitlines() if line[:4].strip() == "1"
    )
    cmtid = slots["1"]
    path = "/var/lib/frr/commit-%s.json" % cmtid
    record = json.loads(r1.cmd_raises("cat " + path))
    record[MODULE].update(admin_json(True)[MODULE])
    write_daemon_file(r1, FILE, dumps(record))
    # the record belongs to mgmtd's user, root here has no override
    r1.cmd_raises("runuser -u frr -- sh -c 'cat > %s' < %s" % (path, FILE))
    refused(r1, ["rollback 1"], "%% %s" % default_refused("The commit " + cmtid))
    assert names(r1) == ["A", "B"]
    assert names(r1, "candidate") == ["A", "B"]
    assert "domain" not in services(r1)


if __name__ == "__main__":
    import sys

    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
