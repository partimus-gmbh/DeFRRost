# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The labels r1 gives labeled-unicast prefixes, after a change of what
decides them, in both modes (test_bgp_lu_labels_classic.py and
test_bgp_lu_labels_model.py import these cases; the topology and r1's
configuration are lu_owner_lib's).

- zebra restarted: the label pool forgets every label it gave (zebra's
  label manager is new) and gives each requester a label again. While
  zebra is away r3 receives none of the labels r1 gave: neither a pool's
  nor the one zebra derived from INDEXED's Prefix-SID label index. Each
  prefix r1 sends to r3 has a label of the pool's records afterwards, the
  one r3 receives, and no two prefixes share one; INDEXED is registered
  with the new zebra again and r3 receives its derived label; the same
  after a later change (r2's labeled unicast off and on: its prefixes
  take labels again).
- explicit-null toggled with a local labeled-unicast route: r3 receives
  the null label of the setting at once (0 for IPv4 explicit null, 3 for
  implicit null), as a start with the setting gives it.
"""

import json

from lib.mgmt_edit import config, edit_ok
from lu_owner_lib import (
    BGP,
    LEARNED,
    MODULE,
    NO_ANSWER,
    SHARED,
    is_now,
    r1_selected,
    R2,
    step,
    vtysh_json,
    wait_for,
)

# what r1 sends to r3 with a label of the pool: both learned prefixes
POOLED = (LEARNED, SHARED)

# r2's prefix with Prefix-SID label index 5: r1's zebra derives its label
# from the default global block (8000)
INDEXED = "172.16.3.0/24"
INDEXED_LABEL = 8005

IMPLICIT_NULL = 3
IPV4_EXPLICIT_NULL = 0


def pool_records(r1):
    """The labels of r1's label pool by prefix (show bgp labelpool inuse
    json, a list)."""
    try:
        reply = json.loads(r1.vtysh_cmd("show bgp labelpool inuse json"))
    except ValueError:
        reply = None
    found = {}
    for entry in reply if isinstance(reply, list) else []:
        found.setdefault(entry.get("prefix"), set()).add(entry.get("label"))
    return found


def local_label(r1, prefix):
    """The label r1 holds for prefix in its unicast RIB, None without one,
    NO_ANSWER where bgpd did not answer."""
    reply = vtysh_json(r1, "show bgp ipv4 unicast %s json" % prefix)
    if reply is None:
        return NO_ANSWER
    return reply.get("localLabel")


def r3_labels(r3, prefix):
    "The label stacks of r3's paths of prefix, NO_ANSWER where bgpd did not answer."
    route = vtysh_json(r3, "show bgp ipv4 unicast %s json" % prefix)
    if route is None:
        return NO_ANSWER
    return [path.get("remoteLabels") for path in route.get("paths", [])]


def labels_of_the_pool(r1, r3):
    """A check: each prefix of POOLED has a label at r1 that the pool's
    records give that prefix, r3 receives that label alone, and no two
    prefixes share a label."""

    def check():
        records = pool_records(r1)
        held = {}
        for prefix in POOLED:
            label = local_label(r1, prefix)
            if label in (None, NO_ANSWER):
                return "r1 holds no label for %s: %s" % (prefix, label)
            if label not in records.get(prefix, set()):
                return "r1 holds label %s for %s, the pool has %s" % (
                    label,
                    prefix,
                    records,
                )
            got = r3_labels(r3, prefix)
            if got != [[label]]:
                return "r3 has %s for %s, r1 sends %s" % (got, prefix, label)
            held[prefix] = label
        if len(set(held.values())) != len(held):
            return "two prefixes with one label: %s" % held
        return None

    return check


def reconnects(r1):
    "How often r1's label pool saw zebra come back, None where bgpd did not answer."
    return (vtysh_json(r1, "show bgp labelpool summary json") or {}).get("reconnects")


def bgpd_on_zebra(r1):
    "A check: bgpd is a client of the zebra that runs now."

    def check():
        out = r1.vtysh_cmd("show zebra client summary")
        return None if "bgp" in out else "bgpd is no client of zebra: %s" % out

    return check


def indexed_fec_registered(r1):
    "A check: r1's zebra holds INDEXED's FEC with its label index, bgpd its client."

    def check():
        out = r1.vtysh_cmd("show mpls fec %s" % INDEXED)
        if not out.startswith(INDEXED + "\n"):
            return "r1's zebra has no FEC of %s: %s" % (INDEXED, out)
        if "Label: %d, Label Index: 5" % INDEXED_LABEL not in out:
            return "r1's zebra has another label for %s: %s" % (INDEXED, out)
        if "Client list: bgp(" not in out:
            return "bgpd is no client of the FEC of %s: %s" % (INDEXED, out)
        return None

    return check


def r3_has_no_label_from_r1(r3, prefixes):
    """A check: r3 has no path of any of prefixes (r1 sends a labeled
    unicast prefix only with a label)."""

    def check():
        for prefix in prefixes:
            got = r3_labels(r3, prefix)
            if got != []:
                return "r3 has %s for %s" % (got, prefix)
        return None

    return check


def labels_after_zebra_restart(tgen, model):
    """r1's zebra stops and starts again (it takes its configuration from
    mgmtd); then r2's labeled unicast is disabled and enabled."""
    r1, r3 = tgen.gears["r1"], tgen.gears["r3"]
    wait_for(labels_of_the_pool(r1, r3), "the labels before the restart", count=90)
    wait_for(indexed_fec_registered(r1), "INDEXED's FEC before the restart")
    wait_for(r3_label_is(r3, INDEXED, INDEXED_LABEL), "INDEXED at r3 before")
    before = reconnects(r1)
    assert before is not None, "r1 printed no label pool summary"
    r1.net.killRouterDaemons(["zebra"])
    wait_for(
        r3_has_no_label_from_r1(r3, POOLED + (INDEXED,)),
        "r3 kept a label r1 gave before zebra went",
    )
    error = r1.net.startRouterDaemons(["zebra"], replay_config=False)
    assert error == "", "starting zebra: %s" % error
    wait_for(bgpd_on_zebra(r1), "bgpd did not come back to zebra")
    wait_for(
        is_now(lambda: (reconnects(r1) or 0) > before, True, "r1's label pool"),
        "the label pool did not see zebra again",
    )
    wait_for(labels_of_the_pool(r1, r3), "the labels after the restart", count=90)
    wait_for(indexed_fec_registered(r1), "INDEXED's FEC after the restart")
    wait_for(r3_label_is(r3, INDEXED, INDEXED_LABEL), "INDEXED at r3 after")

    # a later change: r2's prefixes take labels of the pool again
    step(tgen, model, lu=False)
    wait_for(
        is_now(lambda: local_label(r1, LEARNED), None, "r1"), "LEARNED kept a label"
    )
    step(tgen, model, lu=True)
    wait_for(is_now(lambda: r1_selected(r1, LEARNED), (R2, 0), "r1"), "back at r1")
    wait_for(labels_of_the_pool(r1, r3), "the labels after the change", count=90)


def r3_label_is(r3, prefix, label):
    "A check: r3 receives prefix with label alone."

    def check():
        got = r3_labels(r3, prefix)
        return (
            None
            if got == [[label]]
            else "r3 has %s for %s, not %s"
            % (
                got,
                prefix,
                label,
            )
        )

    return check


def explicit_null(tgen, model, on):
    "r1's IPv4 explicit-null setting on or off (removed)."
    r1 = tgen.gears["r1"]
    if model:
        if on:
            edit_ok(
                r1, "merge", BGP, {MODULE: {"labeled-unicast-explicit-null": "ipv4"}}
            )
        else:
            edit_ok(r1, "remove", BGP + "/labeled-unicast-explicit-null")
    else:
        config(
            r1,
            "configure terminal\nrouter bgp 65001\n %sbgp labeled-unicast ipv4-explicit-null\n"
            % ("" if on else "no "),
        )


def explicit_null_toggled(tgen, model):
    """r1 originates LEARNED in labeled unicast (implicit null at r3); IPv4
    explicit-null on gives r3 label 0, off label 3 again."""
    r3 = tgen.gears["r3"]
    step(tgen, model, network=True)
    wait_for(r3_label_is(r3, LEARNED, IMPLICIT_NULL), "the origination at r3")
    explicit_null(tgen, model, True)
    wait_for(r3_label_is(r3, LEARNED, IPV4_EXPLICIT_NULL), "explicit null at r3")
    explicit_null(tgen, model, False)
    wait_for(r3_label_is(r3, LEARNED, IMPLICIT_NULL), "implicit null at r3 again")
