# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The Ethernet segments of a node: entries of the list ethernet-segment of
frr-services. An entry has the name of its interface where a test does not
give it another one.
"""

from lib.mgmt_edit import datastore, edit_ok

SERVICES = "/frr-services:services"
SEGMENTS = SERVICES + "/ethernet-segment"


def type3(mac, number):
    "The ESI of a system MAC and a local number, RFC 7432 section 5."
    return "03:%s:%s" % (mac, ":".join("%02x" % o for o in number.to_bytes(3, "big")))


def segment_path(name):
    return "%s[name='%s']" % (SEGMENTS, name)


def segment_entry(name, esi, interface=None, preference=None):
    "One entry. Without a preference it has the default."
    entry = {"name": name, "esi": esi, "interface": interface or name}
    if preference is not None:
        entry["df-election"] = {"preference": preference}
    return {"frr-services:ethernet-segment": [entry]}


def segment_ok(node, name, esi, interface=None, preference=None):
    "The segment is configured, in place of an entry of that name."
    data = segment_entry(name, esi, interface, preference)
    return edit_ok(node, "replace", segment_path(name), data)


def beside_segments(node, services=None):
    """The edit that makes the services of node those of services, a document
    of frr-services:services (None: no service), and leaves its segments as
    they are now. A document that has segments of its own is taken as it is."""
    module = SERVICES[1:]
    document = dict((services or {}).get(module, {}))
    if "ethernet-segment" not in document:
        running = datastore(node, "running", SERVICES).get(module, {})
        if running.get("ethernet-segment"):
            document["ethernet-segment"] = running["ethernet-segment"]
    if not document:
        return ("remove", SERVICES, None)
    return ("replace", SERVICES, {module: document})


def no_segment_ok(node, name):
    "The entry goes."
    return edit_ok(node, "delete", segment_path(name))


def ac_influenced_ok(node, name, value):
    "The entry gets ac-influenced, None: the default. All else of it stays."
    path = segment_path(name)
    if value is None:
        return edit_ok(node, "delete", path + "/df-election/ac-influenced")
    entry = {"name": name, "df-election": {"ac-influenced": value}}
    return edit_ok(node, "merge", path, {"frr-services:ethernet-segment": [entry]})


def preference_ok(node, name, preference):
    "The entry gets the preference, None: the default. All else of it stays."
    path = segment_path(name)
    if preference is None:
        return edit_ok(node, "delete", path + "/df-election/preference")
    entry = {"name": name, "df-election": {"preference": preference}}
    return edit_ok(node, "merge", path, {"frr-services:ethernet-segment": [entry]})
