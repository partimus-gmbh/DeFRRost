#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Rewrite the YANG section of a stored configuration file (lib/model_driven.h,
"yang-config json") from the list services/l3vpn to the root list
frr-vrf:vrf. The lines before the section stay byte for byte; the section
is written again as JSON with an indent of two.

  migrate.py FILE...                    print each file migrated
  migrate.py --write [--counts] FILE... rewrite the files that change
  migrate.py --validate YANGDIR FILE... check each section with yanglint

The rules, on one document:

1. Each services/l3vpn entry is a frr-vrf:vrf entry of the same name, its
   leaf vrf is linux-vrf. What other modules put into it moves along.
2. Its domain list and its evpn go into its frr-services:l3vpn block.
3. Its vpls entries go to services/vpls with vrf naming it. A vpls of
   default is routed there with an irb or with
   advertise-subnet-prefix-route enabled in a domain of its list. Any
   other is a pure layer 2 bridge domain: no vrf.
4. A services/domain names its underlay-vrf: underlay-l3vpn, else default.
   A default the document has no entry of gets one.
5. A static next hop's l3vpn is vrf.
6. type: underlay where the entry's BGP writes the family l2vpn-evpn,
   ipv4-vpn or ipv6-vpn (instance, neighbor, group, interface neighbor,
   neighbor defaults) or a session's domain, or a domain names the entry
   as its underlay. tenant where the entry has an l3vpn block, a vpls
   names it, or a unicast family leaks with the VPN table (a switch on,
   a route target, the RD, the label or the next hop of its vpn-leaking
   container written). Both:
   shared. Neither: plain, the default, not written.
7. A vpls name of two tenants gets the tenant's name as a prefix, with a
   note.

A document without services/l3vpn whose domains all name underlay-vrf is
of the new shape. Two rules apply to it: a vpls without vrf that
advertises its subnets gets vrf default (subnets_in_default()), and rule 6
(typed()), where a type it has is kept and joined with the one its content
asks. A file without a section is left as it is.
"""

import argparse
import json
import os
import subprocess
import sys
import tempfile

DIVIDER = "yang-config json"
SVC = "frr-services:services"
VRF = "frr-vrf:vrf"
L3VPN_BLOCK = "frr-services:l3vpn"
BGP = "frr-bgp:bgp"
STATIC = "frr-static:static-routes"

UNDERLAY_FAMILIES = ("l2vpn-evpn", "ipv4-vpn", "ipv6-vpn")
LEAKING_FAMILIES = ("ipv4-unicast", "ipv6-unicast")
SESSION_LISTS = ("neighbor", "group", "interface-neighbor")
# of a vpn-leaking container, beside its two switches
LEAKING_RT_SETS = ("import-route-target", "export-route-target")
LEAKING_NODES = (
    "export-label",
    "export-next-hop",
    "export-label-allocation",
    "export-route-distinguisher",
)

# modules whose identities a module's defaults name, so yanglint must
# implement them too
IMPLEMENTS = {"frr-system": {"ietf-syslog-types"}}

TYPES = {
    (False, False): None,
    (True, False): "underlay",
    (False, True): "tenant",
    (True, True): "shared",
}


class MigrateError(ValueError):
    "A document or file the rules cannot migrate."


def _local(key, module="frr-services"):
    "A member name of module without its prefix."
    prefix = module + ":"
    return key[len(prefix) :] if key.startswith(prefix) else key


def _is_old(svc, complete):
    if not isinstance(svc, dict):
        return False
    if any(_local(k) == "l3vpn" for k in svc):
        return True
    if not complete:
        return any("underlay-l3vpn" in d for d in _domains(svc))
    return any("underlay-vrf" not in d for d in _domains(svc))


def _domains(svc):
    for k, v in svc.items():
        if _local(k) == "domain":
            return v or []
    return []


def _written(value):
    return value not in (None, {}, [])


def _families_written(bgp):
    "The families with a node written: instance, sessions, neighbor defaults."
    out = set()

    def af(container):
        for k, v in (container or {}).items():
            if _written(v):
                out.add(_local(k, "frr-bgp"))

    af(bgp.get("address-family"))
    for lst in SESSION_LISTS:
        for s in bgp.get(lst) or []:
            af(s.get("address-family"))
    af((bgp.get("neighbor-defaults") or {}).get("address-family"))
    return out


def _session_domain(bgp):
    for lst in SESSION_LISTS:
        for s in bgp.get(lst) or []:
            if s.get("domain"):
                return True
    return bool((bgp.get("neighbor-defaults") or {}).get("domain"))


def _leaks_vpn(bgp):
    """Whether a vpn-leaking container leaks with the VPN table as bgpd's
    type rule reads it (vpn_leaking_node() with the export side): a switch
    written true, a route target set that holds one, or one of the nodes
    of LEAKING_NODES written."""
    afs = bgp.get("address-family") or {}
    for fam in LEAKING_FAMILIES:
        vl = (afs.get(fam) or {}).get("vpn-leaking") or {}
        if vl.get("export-to-vpn") is True or vl.get("import-from-vpn") is True:
            return True
        if any(_written(vl.get(rt)) for rt in LEAKING_RT_SETS):
            return True
        if any(_written(vl.get(n)) for n in LEAKING_NODES):
            return True
    return False


def entry_type(entry, underlays, vpls_vrfs):
    """The type of a migrated vrf entry: underlay, tenant, shared, or None
    for plain."""
    bgp = entry.get(BGP) or {}
    underlay = (
        entry["name"] in underlays
        or bool(_families_written(bgp) & set(UNDERLAY_FAMILIES))
        or _session_domain(bgp)
    )
    block = entry.get(L3VPN_BLOCK) or {}
    tenant = (
        any(_written(v) for v in block.values())
        or entry["name"] in vpls_vrfs
        or _leaks_vpn(bgp)
    )
    return TYPES[(underlay, tenant)]


def _rename_static(node):
    "A static next hop's leaf l3vpn is vrf, at its place, everywhere below."
    if isinstance(node, list):
        return [_rename_static(n) for n in node]
    if not isinstance(node, dict):
        return node
    out = {}
    for k, v in node.items():
        if _local(k, "frr-static") == "l3vpn" and isinstance(v, str):
            out["vrf"] = v
        else:
            out[k] = _rename_static(v)
    return out


def _with_after(d, after, key, value):
    "d with key: value put after the first of after that d has, else last."
    out = {}
    placed = False
    for k, v in d.items():
        out[k] = v
        if not placed and k in after:
            out[key] = value
            placed = True
    if not placed:
        out[key] = value
    return out


def _advertises_subnets(vpls):
    "A domain of the vpls has advertise-subnet-prefix-route enabled."
    return any(
        (d.get("evpn") or {}).get("advertise-subnet-prefix-route") == "enable"
        for d in _domains(vpls)
    )


def subnets_in_default(doc):
    """doc, a document of the new shape, with vrf default at each vpls that
    advertises its subnets and names no vrf. doc itself when there is none,
    else a copy: doc is not changed."""
    svc = doc.get(SVC)
    if not isinstance(svc, dict):
        return doc
    out = {}
    changed = False
    for k, v in svc.items():
        if _local(k) == "vpls":
            new = [
                (
                    _with_after(e, ("name",), "vrf", "default")
                    if "vrf" not in e and _advertises_subnets(e)
                    else e
                )
                for e in v or []
            ]
            if any(a is not b for a, b in zip(new, v or [])):
                changed = True
                v = new
        out[k] = v
    if not changed:
        return doc
    return {k: (out if k == SVC else v) for k, v in doc.items()}


def migrate_doc(doc, complete=True):
    """(the document of the new shape, notes). The document itself when it
    is not of the old shape. MigrateError for one that mixes both.

    complete is false for an edit document, which is merged into a stored
    configuration: a domain it writes without underlay-l3vpn keeps the
    stored underlay, so it gets no underlay-vrf, and no entry is added."""
    svc = doc.get(SVC)
    if not _is_old(svc, complete):
        return doc, []
    if VRF in doc:
        raise MigrateError("the section has both %s and services/l3vpn" % VRF)
    notes = []
    old_entries = []
    rest = {}
    for k, v in svc.items():
        if _local(k) == "l3vpn":
            old_entries = v or []
            rest[None] = None  # the place of the vpls list
        else:
            rest[k] = v

    # steps 1, 2, 5: the entries
    entries = []
    vpls_of = []
    for old in old_entries:
        new = {}
        block = {}
        for k, v in old.items():
            name = _local(k)
            if name == "name":
                new["name"] = v
            elif name == "vrf":
                new["linux-vrf"] = v
            elif name in ("domain", "evpn"):
                if L3VPN_BLOCK not in new:
                    new[L3VPN_BLOCK] = block
                block[name] = v
            elif name == "vpls":
                vpls_of.append((old["name"], v or []))
            elif _local(k, "frr-static") == "static-routes":
                new[k] = _rename_static(v)
            else:
                new[k] = v
        entries.append(new)

    # step 7: vpls names of two tenants
    tenants_of = {}
    for tenant, vplss in vpls_of:
        for v in vplss:
            tenants_of.setdefault(v["name"], []).append(tenant)
    clashes = {n for n, t in tenants_of.items() if len(t) > 1}
    for n in sorted(clashes):
        notes.append(
            "vpls %s is in %s: named <vrf>-%s" % (n, ", ".join(tenants_of[n]), n)
        )

    # step 3: the vpls list
    vplss = []
    vpls_vrfs = set()
    for tenant, vlist in vpls_of:
        for v in vlist:
            new = {}
            for k, val in v.items():
                if _local(k) == "name":
                    new["name"] = "%s-%s" % (tenant, val) if val in clashes else val
                    if tenant != "default" or "irb" in v or _advertises_subnets(v):
                        new["vrf"] = tenant
                        vpls_vrfs.add(tenant)
                else:
                    new[k] = val
            vplss.append(new)

    # step 4: the domains name their underlay
    svc_new = {}
    underlays = set()
    for k, v in rest.items():
        if k is None:
            if vplss:
                svc_new["vpls"] = vplss
            continue
        if _local(k) != "domain":
            svc_new[k] = v
            continue
        domains = []
        for d in v or []:
            if "underlay-l3vpn" in d:
                d = {
                    ("underlay-vrf" if dk == "underlay-l3vpn" else dk): dv
                    for dk, dv in d.items()
                }
            elif complete and "underlay-vrf" not in d:
                after = ("transport",) if "transport" in d else ("name",)
                d = _with_after(d, after, "underlay-vrf", "default")
            if "underlay-vrf" in d:
                underlays.add(d["underlay-vrf"])
            domains.append(d)
        svc_new[k] = domains

    names = [e["name"] for e in entries]
    for u in sorted(underlays - set(names)) if complete else ():
        if u != "default":
            raise MigrateError("a domain's underlay %s has no l3vpn entry" % u)
        entries.insert(0, {"name": "default"})
        notes.append("vrf default added: a domain runs over it")

    # step 6: the types
    for i, e in enumerate(entries):
        t = entry_type(e, underlays, vpls_vrfs)
        if t is not None:
            entries[i] = _with_after(e, ("name",), "type", t)

    out = {}
    for k, v in doc.items():
        if k == SVC:
            if entries:
                out[VRF] = entries
            if svc_new:
                out[SVC] = svc_new
        else:
            out[k] = v
    return out, notes


# what each type permits: (underlay, tenant)
_PERMITS = {
    None: (False, False),
    "plain": (False, False),
    "underlay": (True, False),
    "tenant": (False, True),
    "shared": (True, True),
}


def typed(doc):
    """doc, a document of the new shape, with the type of each vrf entry
    joined with what its content asks (rule 6): underlay and tenant make
    shared, plain is not written. doc itself when no type changes, else a
    copy: doc is not changed."""
    entries = doc.get(VRF)
    if not isinstance(entries, list):
        return doc
    svc = doc.get(SVC) or {}
    underlays = {
        d["underlay-vrf"]
        for d in _domains(svc)
        if isinstance(d, dict) and "underlay-vrf" in d
    }
    vpls_vrfs = set()
    for k, v in svc.items():
        if _local(k) == "vpls":
            vpls_vrfs |= {e["vrf"] for e in v or [] if "vrf" in e}
    out = []
    for entry in entries:
        derived = _PERMITS[entry_type(entry, underlays, vpls_vrfs)]
        written = _PERMITS[entry.get("type")]
        want = TYPES[(derived[0] or written[0], derived[1] or written[1])]
        if want is None or want == entry.get("type"):
            out.append(entry)
        elif "type" in entry:
            out.append(dict(entry, type=want))
        else:
            out.append(_with_after(entry, ("name",), "type", want))
    if all(a is b for a, b in zip(out, entries)):
        return doc
    return {k: (out if k == VRF else v) for k, v in doc.items()}


def split_text(text):
    """(the text up to and with the divider line, the section's text), or
    (text, None) for a file without a section."""
    lines = text.splitlines(True)
    for i, line in enumerate(lines):
        if line.split()[:2] == DIVIDER.split():
            return "".join(lines[: i + 1]), "".join(lines[i + 1 :])
    return text, None


def migrate_text(text):
    """(the file's text migrated, notes). The text itself when nothing
    changes. MigrateError for a section that is no JSON object or that the
    rules cannot migrate."""
    head, body = split_text(text)
    if body is None or not body.strip():
        return text, []
    try:
        doc = json.loads(body)
    except ValueError:
        raise MigrateError("the YANG section is no JSON") from None
    if not isinstance(doc, dict):
        raise MigrateError("the YANG section is no JSON object")
    new, notes = migrate_doc(doc)
    new = typed(subnets_in_default(new))
    if new is doc:
        return text, []
    if not head.endswith("\n"):
        head += "\n"
    return head + json.dumps(new, indent=2) + "\n", notes


def count(doc, counts):
    "Add what a new document holds to counts (a dict of numbers)."

    def add(key, n=1):
        counts[key] = counts.get(key, 0) + n

    for e in doc.get(VRF) or []:
        add("vrf entries")
        if e["name"] == "default":
            add("of them default")
        if "linux-vrf" in e:
            add("with linux-vrf")
        add("type " + e.get("type", "plain"))
        if e["name"] == "default":
            add("default type " + e.get("type", "plain"))
        if L3VPN_BLOCK in e:
            add("with an l3vpn block")
    svc = doc.get(SVC) or {}
    for d in svc.get("domain") or []:
        add("domain entries")
        add(
            "domains over default"
            if d.get("underlay-vrf") == "default"
            else "domains over another vrf"
        )
    for v in svc.get("vpls") or []:
        add("vpls entries")
        if "vrf" not in v:
            add("vpls without vrf")
        elif v["vrf"] == "default":
            add("vpls in vrf default")
        else:
            add("vpls in another vrf")


def _modules(doc, out):
    if isinstance(doc, dict):
        for k, v in doc.items():
            if ":" in k:
                out.add(k.split(":", 1)[0])
            _modules(v, out)
    elif isinstance(doc, list):
        for v in doc:
            _modules(v, out)


def validate(text, yang_dir):
    "yanglint's complaint about the file's section, None when it validates."
    _, body = split_text(text)
    if body is None or not body.strip():
        return None
    mods = set()
    _modules(json.loads(body), mods)
    # a module another one's defaults need is loaded before it
    first = set()
    for m in mods:
        first |= IMPLEMENTS.get(m, set())
    dirs = [yang_dir, os.path.join(yang_dir, "ietf")]
    files = []
    for m in sorted(first) + sorted(mods - first):
        paths = [os.path.join(d, m + ".yang") for d in dirs]
        found = [p for p in paths if os.path.exists(p)]
        files.append(found[0] if found else m)
    with tempfile.NamedTemporaryFile("w", suffix=".json") as tmp:
        tmp.write(body)
        tmp.flush()
        proc = subprocess.run(
            ["yanglint", "-D", "-p", dirs[0], "-p", dirs[1], "-t", "config"]
            + files
            + [tmp.name],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            universal_newlines=True,
        )
    if proc.returncode:
        return proc.stdout.strip().replace(tmp.name, "<section>") or "yanglint failed"
    return None


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--write", action="store_true", help="rewrite the files")
    ap.add_argument("--counts", action="store_true", help="print what they hold")
    ap.add_argument("--validate", metavar="YANGDIR", help="check with yanglint")
    ap.add_argument("files", nargs="+")
    args = ap.parse_args(argv)
    rc = 0
    counts = {}
    for path in args.files:
        with open(path) as f:
            text = f.read()
        if args.validate:
            err = validate(text, args.validate)
            if err:
                print("%s: invalid: %s" % (path, err.splitlines()[0]))
                rc = 1
            continue
        try:
            new, notes = migrate_text(text)
        except MigrateError as err:
            print("%s: not migrated: %s" % (path, err), file=sys.stderr)
            rc = 1
            continue
        for n in notes:
            print("%s: %s" % (path, n), file=sys.stderr)
        if args.counts:
            _, body = split_text(new)
            if body and body.strip():
                count(json.loads(body), counts)
        if args.write:
            if new != text:
                with open(path, "w") as f:
                    f.write(new)
        elif not args.counts:
            sys.stdout.write(new)
    for k in sorted(counts):
        print("%-28s %d" % (k, counts[k]))
    return rc


if __name__ == "__main__":
    sys.exit(main())
