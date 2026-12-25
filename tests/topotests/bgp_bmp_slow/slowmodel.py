#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The model configuration of the routers that run BMP in this suite (bgpd
--model -M bmp): xpaths and the edits the tests make.
"""

import json
import time

from lib.mgmt_edit import datastore, edit_ok, edits_ok
from lib.topolog import logger

BGPD_MODEL = "--model -M bmp"

# The TCP send buffer of the BMP sessions, at most: a held collector stops
# the walk after this much, whatever the runner's defaults (the topotest
# namespaces let a buffer grow to 16 MB, a whole table's sync).
SEND_BUFFER = (4096, 16384, 65536)


def bound_send_buffer(router):
    """Bounds the TCP send buffers of router's namespace to SEND_BUFFER, before
    its daemons open a session."""
    want = " ".join(str(v) for v in SEND_BUFFER)
    router.run("sysctl -w net.ipv4.tcp_wmem='%s'" % want)
    got = " ".join(router.run("sysctl -n net.ipv4.tcp_wmem").split())
    assert got == want, "%s: tcp_wmem %s, not %s" % (router.name, got, want)


# An edit is one line of at most 8 KB to mgmtd, and the edits of a vtysh
# call go in one argument of at most 128 KB. Many networks go in edits of
# at most EDIT_BYTES of JSON each, and in commits of at most SESSION_BYTES
# of edits each.
EDIT_BYTES = 3000
SESSION_BYTES = 60000
# More removals than this go in one replace of the family's container with
# what stays: an edit line per route costs mgmtd a fraction of a second
# each.
BULK_REMOVALS = 50


def bgp_xpath(l3vpn="default"):
    "The xpath of the BGP instance of an l3vpn."
    return "/frr-services:services/l3vpn[name='%s']/frr-bgp:bgp" % l3vpn


def bmp_xpath(l3vpn="default"):
    "The xpath of the BMP configuration of an l3vpn's BGP instance."
    return bgp_xpath(l3vpn) + "/frr-bgp-bmp:bmp"


def station_group_xpath(name, l3vpn="default"):
    "The xpath of a BMP station-group of an l3vpn's BGP instance."
    return bmp_xpath(l3vpn) + "/station-group[name='%s']" % name


def connect(host, port, min_retry, max_retry):
    "A connect entry of a station-group."
    return {"host": host, "port": port, "min-retry": min_retry, "max-retry": max_retry}


def station_group_merge(router, name, leaves, l3vpn="default"):
    """Merge leaves into the BMP station-group name of an l3vpn and commit.
    Returns the output of the commit."""
    group = {"name": name}
    group.update(leaves)
    return edit_ok(
        router,
        "merge",
        bmp_xpath(l3vpn),
        {"frr-bgp-bmp:bmp": {"station-group": [group]}},
    )


def station_group_remove(router, name, l3vpn="default"):
    "Remove the BMP station-group name of an l3vpn."
    return edit_ok(router, "remove", station_group_xpath(name, l3vpn))


def monitor_instance(router, group, instance, present, l3vpn="default"):
    "Add or remove the l3vpn instance in monitor-instance of a station-group."
    if present:
        return station_group_merge(
            router, group, {"monitor-instance": [instance]}, l3vpn
        )
    return edit_ok(
        router,
        "remove",
        station_group_xpath(group, l3vpn) + "/monitor-instance[.='%s']" % instance,
    )


def _family(prefix):
    return "ipv6-unicast" if ":" in prefix else "ipv4-unicast"


def _size(edit):
    op, xpath, data = edit
    return len(op) + len(xpath) + (len(json.dumps(data)) if data is not None else 0)


def _timed(router, edits):
    "edits_ok() of edits, its time logged."
    start = time.time()
    edits_ok(router, edits)
    logger.info(
        "%s: commit of %d edits (%d bytes) took %.1f s"
        % (router.name, len(edits), sum(_size(e) for e in edits), time.time() - start)
    )


def _commit(router, edits):
    "Commit edits in as few commits as the size limits allow, in their order."
    session, size = [], 0
    for edit in edits:
        if session and size + _size(edit) > SESSION_BYTES:
            _timed(router, session)
            session, size = [], 0
        session.append(edit)
        size += _size(edit)
    if session:
        _timed(router, session)


def _family_config(router, l3vpn, family):
    """The running configuration of the container family (ipv4-unicast, ...)
    of the address-family of an l3vpn's BGP instance, {} where it has none.
    The l3vpn's BGP must be there."""
    tree = datastore(router, "running", "/frr-services:services")
    for entry in tree.get("frr-services:services", {}).get("l3vpn", []):
        if entry.get("name") == l3vpn:
            assert "frr-bgp:bgp" in entry, "l3vpn %s has no BGP" % l3vpn
            return entry["frr-bgp:bgp"].get("address-family", {}).get(family, {})
    raise AssertionError("no l3vpn %s in the running configuration" % l3vpn)


def _replace_family(router, l3vpn, family, config):
    "Replace the container family of an l3vpn's BGP with config, in one commit."
    data = {"frr-bgp:" + family: config}
    assert _size(("replace", "", data)) <= EDIT_BYTES, "what stays is too large"
    _timed(
        router,
        [("replace", bgp_xpath(l3vpn) + "/address-family/" + family, data)],
    )


def _merges(l3vpn, entries, tree):
    """Merges of entries into the BGP of an l3vpn, tree(entries) the data of
    one, each of at most EDIT_BYTES."""
    edits, chunk = [], []
    for entry in entries:
        chunk.append(entry)
        if len(json.dumps(tree(chunk))) > EDIT_BYTES and len(chunk) > 1:
            chunk.pop()
            edits.append(("merge", bgp_xpath(l3vpn), tree(chunk)))
            chunk = [entry]
    if chunk:
        edits.append(("merge", bgp_xpath(l3vpn), tree(chunk)))
    return edits


def _unicast_tree(prefixes):
    families = {}
    for prefix in prefixes:
        family = families.setdefault(_family(prefix), {"network": []})
        family["network"].append({"prefix": prefix})
    return {"frr-bgp:bgp": {"address-family": families}}


def _removals(prefixes, l3vpn):
    return [
        (
            "remove",
            bgp_xpath(l3vpn)
            + "/address-family/%s/network[prefix='%s']" % (_family(p), p),
            None,
        )
        for p in prefixes
    ]


def networks(router, prefixes, present=True, l3vpn="default"):
    "Add or remove the unicast networks prefixes of an l3vpn's BGP instance."
    if present:
        _commit(router, _merges(l3vpn, prefixes, _unicast_tree))
    elif len(prefixes) <= BULK_REMOVALS:
        _commit(router, _removals(prefixes, l3vpn))
    else:
        for family in sorted({_family(p) for p in prefixes}):
            config = _family_config(router, l3vpn, family)
            gone = {p for p in prefixes if _family(p) == family}
            config["network"] = [
                n for n in config.get("network", []) if n["prefix"] not in gone
            ]
            if not config["network"]:
                del config["network"]
            _replace_family(router, l3vpn, family, config)


def change_networks(router, add, remove, l3vpn="default"):
    """Add the unicast networks add and remove the networks remove of an
    l3vpn's BGP instance in one commit."""
    return edits_ok(
        router, _merges(l3vpn, add, _unicast_tree) + _removals(remove, l3vpn)
    )


def _vpn_key(rd, prefix):
    administrator, number = rd.split(":")
    return "[administrator='%s'][assigned-number='%s'][prefix='%s']" % (
        administrator,
        number,
        prefix,
    )


def vpn_networks(router, networks_, present=True, label=100, l3vpn="default"):
    """Add or remove the IPv4 VPN networks networks_, a list of (rd, prefix)
    with an RD ASN:NN, with label."""
    if not present and len(networks_) <= BULK_REMOVALS:
        path = bgp_xpath(l3vpn) + "/address-family/ipv4-vpn/network/rd-as2"
        _commit(
            router,
            [("remove", path + _vpn_key(rd, prefix), None) for rd, prefix in networks_],
        )
        return
    if not present:
        config = _family_config(router, l3vpn, "ipv4-vpn")
        gone = set(networks_)
        stays = [
            n
            for n in config.get("network", {}).get("rd-as2", [])
            if ("%s:%s" % (n["administrator"], n["assigned-number"]), n["prefix"])
            not in gone
        ]
        config.setdefault("network", {})["rd-as2"] = stays
        if not stays:
            del config["network"]["rd-as2"]
        if not config["network"]:
            del config["network"]
        _replace_family(router, l3vpn, "ipv4-vpn", config)
        return

    def tree(chunk):
        entries = [
            {
                "administrator": int(rd.split(":")[0]),
                "assigned-number": int(rd.split(":")[1]),
                "prefix": prefix,
                "label": label,
            }
            for rd, prefix in chunk
        ]
        return {
            "frr-bgp:bgp": {
                "address-family": {"ipv4-vpn": {"network": {"rd-as2": entries}}}
            }
        }

    _commit(router, _merges(l3vpn, networks_, tree))
