// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The two next hops of a route that is copied between a VRF and the VPN: the
 * one its packets go to, and the one that other routers are told.
 *
 * A route of the VRF blue is exported to the VPN and imported in the VRF red,
 * or a route of a VPN neighbor is imported in red. Every combination of the
 * source and its next hop, the next hop of the export and of an import map, a
 * SID, and what is reachable or an address of this router is worked out by the
 * rule and compared with what blue does. Beside that, blue's own path: the
 * address that an IP prefix route is made of, and an update that the neighbor
 * sends for it. Then the same with one wrong rule at a time, each of which has to
 * be found.
 */

#include <zebra.h>

#include "bgpd/bgp_path_nht.h"

enum fault {
	NO_FAULT = 0,
	INSTALL_AS_TOLD,
	OWN_CHECK_AS_TOLD,
	NO_OWN_CHECK,
	TRACKED_AS_TOLD,
	FAMILY_OF_THE_COPY,
	NO_LINK,
	NO_DEVICE_FOR_EVPN,
	NO_DEVICE_WITHOUT_NEXT_HOP,
	NO_DEVICE_FOR_ACCEPT_OWN,
	IMPORT_MAP_STEERS,
	SID_IS_THE_NEXT_HOP,
	EXPORT_KEEPS_THE_OTHER_FAMILY,
	MOVE_NOT_TOLD,
	TOLD_AS_FORWARDED,
	MAPPED_KEPT,
	CHECK_IS_A_NEXT_HOP,
	UPDATE_BY_THE_OLD_ENTRY,
	FAULTS,
};

static const char *const fault_names[FAULTS] = {
	[NO_FAULT] = "none",
	[INSTALL_AS_TOLD] = "the install takes the next hop of the export",
	[OWN_CHECK_AS_TOLD] = "the check for own addresses takes that of the export",
	[NO_OWN_CHECK] = "no check for own addresses",
	[TRACKED_AS_TOLD] = "the next hop of the export is tracked",
	[FAMILY_OF_THE_COPY] = "a copy of another family is not valid",
	[NO_LINK] = "a link-local next hop without its link",
	[NO_DEVICE_FOR_EVPN] = "an EVPN route of a VRF goes to its VTEP",
	[NO_DEVICE_WITHOUT_NEXT_HOP] = "a route without a next hop goes to that of the export",
	[NO_DEVICE_FOR_ACCEPT_OWN] = "a route that came back goes to this router",
	[IMPORT_MAP_STEERS] = "an import map moves the packets",
	[SID_IS_THE_NEXT_HOP] = "the packets go to the SID and not to the next hop",
	[EXPORT_KEEPS_THE_OTHER_FAMILY] = "an export keeps the next hop of the other family",
	[MOVE_NOT_TOLD] = "zebra is not told that the source goes elsewhere",
	[TOLD_AS_FORWARDED] = "other routers are told where the packets go",
	[MAPPED_KEPT] = "an IPv4 address in its mapped form is looked at as IPv6",
	[CHECK_IS_A_NEXT_HOP] = "a network goes to the prefix that its import check looks for",
	[UPDATE_BY_THE_OLD_ENTRY] = "an update is judged by the next hop that it replaces",
};

static enum fault fault;

/*
 * Where the packets of a path go.
 */
enum bgp_path_hop {
	/* to the next hop of its own attribute */
	BGP_PATH_HOP_OWN = 0,
	/* to its gateway in the tenant */
	BGP_PATH_HOP_GATEWAY,
	/* to the next hop of the path it was copied from first */
	BGP_PATH_HOP_SOURCE,
	/* to the device of the VRF of that path, which looks again */
	BGP_PATH_HOP_DEVICE,
};

struct bgp_path_hop_facts {
	/* a copy between a VRF and the VPN */
	bool leaked;
	bool gateway;
	/* an instance of this router exported it */
	bool local;
	/* its first source is an EVPN route, and it forwards by the L3VNI */
	bool evpn, by_evpn;
	/* its first source has no next hop: a network, an aggregate, a connected route */
	bool no_next_hop;
	/* accept-own admitted it: a VPN neighbor sent back what an instance of this router exported */
	bool accept_own;
	/* a route map of the import gave it a next hop */
	bool import_map;
};

static enum bgp_path_hop bgp_path_hop(const struct bgp_path_hop_facts *facts)
{
	if (facts->gateway)
		return BGP_PATH_HOP_GATEWAY;
	if (!facts->leaked)
		return BGP_PATH_HOP_OWN;
	if (facts->no_next_hop || facts->accept_own ||
	    (facts->local && facts->evpn && !facts->by_evpn))
		return BGP_PATH_HOP_DEVICE;
	/* that next hop is for others as well, nobody asks whether it is reachable */
	if (facts->import_map)
		return fault == IMPORT_MAP_STEERS ? BGP_PATH_HOP_OWN : BGP_PATH_HOP_SOURCE;
	return BGP_PATH_HOP_SOURCE;
}

/* what the entry says that a path is on */
enum bgp_path_entry_says {
	BGP_PATH_ENTRY_NOTHING = 0,
	/* its next hop */
	BGP_PATH_ENTRY_NEXT_HOP,
	/* that its prefix is in the RIB: the import check of a network */
	BGP_PATH_ENTRY_PREFIX,
	/* that its SID is reachable */
	BGP_PATH_ENTRY_SID,
};

/*
 * Whether the address of a path's next hop is that of the entry it is on, else
 * it is in the attribute. In an update the attribute is not the path's yet, and
 * the entry is that of the one before.
 */
static bool bgp_path_entry_has_hop(enum bgp_path_entry_says says, bool update)
{
	if (update && fault != UPDATE_BY_THE_OLD_ENTRY)
		return false;
	return says == BGP_PATH_ENTRY_NEXT_HOP ||
	       (fault == CHECK_IS_A_NEXT_HOP && says == BGP_PATH_ENTRY_PREFIX) ||
	       (fault == SID_IS_THE_NEXT_HOP && says == BGP_PATH_ENTRY_SID);
}

/* MAPPED: an IPv4 address in the IPv6 field, as an IPv6 route over IPv4 has it */
enum family { NONE = 0, V4, V6, LINK_LOCAL, MAPPED };

/*
 * addresses: of the source, of a second source, of this router, elsewhere, the
 * SID, a gateway, and the prefix of a network
 */
enum { NOTHING = 0, FIRST, SECOND, OURS, ELSEWHERE, BY_MAP, SID, GATEWAY_IP, PREFIX };

struct address {
	enum family family;
	unsigned int id, link;
};

struct attribute {
	struct address v4, v6;
	bool is_v6;
};

enum source {
	RECEIVED = 0,
	NETWORK,
	AGGREGATE,
	REDISTRIBUTED,
	EVPN,
	EVPN_GATEWAY,
	OF_VPN,
	PROJECTION,
	CAME_BACK,
	SOURCES
};

struct world {
	enum source source;
	struct address hop;
	/* the next hop of the export and of the import map */
	struct address exported, mapped;
	bool sid;
	/* the family's setting for EVPN routes of a VRF is direct */
	bool direct;
	/* the next hop of the source is reachable, any other one is */
	bool up, others_up;
	/* the next hop of the source is an address of this router */
	bool ours;
	/* the network has to be in the RIB */
	bool checked;
};

/* where packets go: device alone, or an address, maybe with a SID or on the L3VNI */
struct way {
	bool device, l3vni, sid;
	struct address to;
};

static bool same_address(const struct address *a, const struct address *b)
{
	return a->family == b->family && a->id == b->id && a->link == b->link;
}

static bool same_way(const struct way *a, const struct way *b)
{
	return a->device == b->device && a->l3vni == b->l3vni && a->sid == b->sid &&
	       same_address(&a->to, &b->to);
}

static bool is_local(const struct world *w)
{
	return w->source != OF_VPN && w->source != PROJECTION && w->source != CAME_BACK;
}

static void attribute_set(struct attribute *attr, const struct address *hop, bool clears)
{
	if (clears)
		*attr = (struct attribute){};
	attr->is_v6 = hop->family > V4;
	if (attr->is_v6)
		attr->v6 = *hop;
	else
		attr->v4 = *hop;
}

/* The address in the form of the entry that tracks it */
static struct address normal(struct address a)
{
	if (a.family == MAPPED && fault != MAPPED_KEPT)
		a.family = V4;
	return a;
}

static struct address attribute_hop(const struct attribute *attr)
{
	return attr->is_v6 ? attr->v6 : attr->v4;
}

/* The entry that the source is on, and its address */
static enum bgp_path_entry_says entry_of(const struct world *w, const struct address *hop,
					 struct address *address)
{
	*address = (struct address){};
	if (w->source == NETWORK && w->checked) {
		*address = (struct address){ V4, PREFIX, 0 };
		return BGP_PATH_ENTRY_PREFIX;
	}
	if (w->sid) {
		*address = (struct address){ V6, SID, 0 };
		return BGP_PATH_ENTRY_SID;
	}
	if (w->source != RECEIVED && w->source != OF_VPN && w->source != PROJECTION)
		return BGP_PATH_ENTRY_NOTHING;
	*address = normal(*hop);
	return BGP_PATH_ENTRY_NEXT_HOP;
}

/*
 * The address of the next hop in attr, for the source. stored: the next hop of
 * the entry that it is on, which is the one of attr except in an update.
 */
static struct address source_hop(const struct world *w, const struct attribute *attr,
				 const struct address *stored, bool update)
{
	struct address address;
	const enum bgp_path_entry_says says = entry_of(w, stored, &address);

	return bgp_path_entry_has_hop(says, update) ? address : normal(attribute_hop(attr));
}

/* The attributes along the way: of the source, of its VPN copy, of the import */
struct chain {
	struct attribute source, vpn, import;
};

static struct chain copied(const struct world *w)
{
	struct chain c = {};

	attribute_set(&c.source, &w->hop, true);
	c.vpn = c.source;
	if (is_local(w) && w->exported.family)
		attribute_set(&c.vpn, &w->exported, fault != EXPORT_KEEPS_THE_OTHER_FAMILY);
	c.import = c.vpn;
	if (w->mapped.family)
		attribute_set(&c.import, &w->mapped, true);
	return c;
}

static struct way way_of(const struct world *w, const struct chain *c, const struct attribute *copy)
{
	const struct bgp_path_hop_facts facts = {
		.leaked = true,
		.gateway = w->source == EVPN_GATEWAY,
		.local = is_local(w),
		.evpn = (w->source == EVPN || w->source == PROJECTION) &&
			fault != NO_DEVICE_FOR_EVPN,
		.by_evpn = w->source == EVPN && w->direct,
		.no_next_hop = !w->hop.family && fault != NO_DEVICE_WITHOUT_NEXT_HOP,
		.accept_own = w->source == CAME_BACK && fault != NO_DEVICE_FOR_ACCEPT_OWN,
		.import_map = w->mapped.family && copy == &c->import,
	};
	struct way way = { .l3vni = facts.by_evpn, .sid = w->sid };

	switch (bgp_path_hop(&facts)) {
	case BGP_PATH_HOP_GATEWAY:
		way.to = (struct address){ V4, GATEWAY_IP, 0 };
		return way;
	case BGP_PATH_HOP_DEVICE:
		way.device = true;
		return way;
	case BGP_PATH_HOP_OWN:
		way.to = attribute_hop(copy);
		break;
	case BGP_PATH_HOP_SOURCE:
		way.to = source_hop(w, &c->source, &w->hop, false);
		break;
	}
	if (fault == INSTALL_AS_TOLD || (fault == NO_DEVICE_WITHOUT_NEXT_HOP && !w->hop.family))
		way.to = attribute_hop(copy);
	if (fault == NO_LINK)
		way.to.link = 0;
	return way;
}

static bool reachable(const struct world *w, const struct address *a)
{
	/* zebra finds a link-local address on any link, or on a wrong one */
	if (a->family == LINK_LOCAL && !a->link)
		return false;
	return a->id == FIRST || a->id == SID || a->id == GATEWAY_IP ? w->up : w->others_up;
}

static bool is_ours(const struct world *w, const struct address *a)
{
	/* the table of them has an IPv4 address as such */
	return a->id == OURS || (a->id == FIRST && w->ours && a->family != MAPPED);
}

/* Whether blue has a valid path */
static bool source_valid(const struct world *w)
{
	switch (w->source) {
	case RECEIVED:
		return w->up && !w->ours;
	case EVPN_GATEWAY:
	case OF_VPN:
	case PROJECTION:
		return w->up;
	case NETWORK:
	case AGGREGATE:
	case REDISTRIBUTED:
	case EVPN:
	case CAME_BACK:
	case SOURCES:
		break;
	}
	return true;
}

/* The verdict on a copy: by bgpd's own rule for what it asks */
static bool copy_valid(const struct world *w, const struct chain *c, const struct attribute *copy,
		       bool import)
{
	static const enum bgp_path_nht_source sources[SOURCES] = {
		[RECEIVED] = BGP_PNHT_SOURCE_RECEIVED,
		[NETWORK] = BGP_PNHT_SOURCE_NETWORK,
		[AGGREGATE] = BGP_PNHT_SOURCE_AGGREGATE,
		[REDISTRIBUTED] = BGP_PNHT_SOURCE_REDISTRIBUTED,
		[EVPN] = BGP_PNHT_SOURCE_EVPN,
		[EVPN_GATEWAY] = BGP_PNHT_SOURCE_EVPN,
		[OF_VPN] = BGP_PNHT_SOURCE_RECEIVED,
		[PROJECTION] = BGP_PNHT_SOURCE_PROJECTION,
		[CAME_BACK] = BGP_PNHT_SOURCE_ACCEPTED_OWN,
	};
	const struct address told = attribute_hop(copy);
	const bool labeled = import && !is_local(w);
	const struct bgp_path_nht_facts facts = {
		.kind = BGP_PNHT_COPY,
		.table = import ? BGP_PNHT_TABLE_UNICAST : BGP_PNHT_TABLE_VPN,
		.gateway = w->source == EVPN_GATEWAY,
		.source = sources[w->source],
		.source_valid = source_valid(w),
		.labeled = labeled,
		.holds = BGP_PNHT_HOLDS_ADDRESS,
		.other_family = fault == FAMILY_OF_THE_COPY && copy->is_v6 != c->source.is_v6,
	};
	const struct bgp_path_nht_want want = bgp_path_nht_want(&facts);
	struct address asked = normal(attribute_hop(&c->source)), checked = asked;

	if (want.ask == BGP_PNHT_ASK_NONE)
		return want.valid;
	if (want.ask == BGP_PNHT_ASK_NEXT_HOP)
		return w->up;
	if (fault == TRACKED_AS_TOLD)
		asked = told;
	if (w->sid)
		asked = (struct address){ V6, SID, 0 };
	if (fault == OWN_CHECK_AS_TOLD)
		checked = told;
	/* the path of an L3VPN with a label is not checked for that */
	if (!labeled && fault != NO_OWN_CHECK && is_ours(w, &checked))
		return false;
	return reachable(w, &asked);
}

/* Where blue's packets go, or those of the VPN neighbor's route: written down, not worked out */
static struct way expected_way(const struct world *w)
{
	const struct address hop = { w->hop.family == MAPPED ? V4 : w->hop.family, w->hop.id,
				     w->hop.link };
	const struct way to_source = { .to = hop };

	switch (w->source) {
	case NETWORK:
	case AGGREGATE:
	case CAME_BACK:
		return (struct way){ .device = true };
	case EVPN:
		return w->direct ? (struct way){ .l3vni = true, .to = hop }
				 : (struct way){ .device = true };
	case EVPN_GATEWAY:
		return (struct way){ .to = { V4, GATEWAY_IP, 0 } };
	case OF_VPN:
		return (struct way){ .sid = w->sid, .to = hop };
	case RECEIVED:
	case REDISTRIBUTED:
	case PROJECTION:
	case SOURCES:
		break;
	}
	return to_source;
}

static unsigned long worlds;

/* What is wrong with blue's own path */
static const char *look_at_source(const struct world *w, const struct chain *c)
{
	const struct address expected = normal(w->hop),
			     second = { w->hop.family, SECOND, w->hop.link };
	struct address address = source_hop(w, &c->source, &w->hop, false);
	struct attribute update;

	if (!same_address(&address, &expected))
		return "an IP prefix route names another gateway than the next hop";
	if (w->source != RECEIVED || !w->hop.family)
		return NULL;
	/* the neighbor sends another next hop, or the one of now in the place of another */
	attribute_set(&update, &second, true);
	address = source_hop(w, &update, &w->hop, true);
	if (is_ours(w, &address))
		return "an update with a good next hop is refused";
	address = source_hop(w, &c->source, &second, true);
	if (is_ours(w, &address) != w->ours)
		return "an update with an address of this router is taken";
	return NULL;
}

/* What is wrong in a world, NULL for nothing */
static const char *look(const struct world *w)
{
	const struct chain c = copied(w);
	const struct way want = expected_way(w), has = way_of(w, &c, &c.import);
	struct world other = *w;
	struct chain oc;
	struct way ow;
	struct address told = attribute_hop(&c.vpn);
	bool told_again, differ;

	const char *wrong = look_at_source(w, &c);

	worlds++;
	if (wrong)
		return wrong;
	if (copy_valid(w, &c, &c.import, true) != source_valid(w))
		return "the import is not valid as its source is";
	if (is_local(w) && copy_valid(w, &c, &c.vpn, false) != source_valid(w))
		return "the VPN copy is not valid as its source is";
	if (source_valid(w) && !same_way(&has, &want))
		return "the import goes elsewhere";
	if (is_local(w) && w->exported.family) {
		if (fault == TOLD_AS_FORWARDED)
			told = w->hop;
		if (!same_address(&told, &w->exported))
			return "others are told another next hop than the export's";
		if (c.vpn.v4.family && c.vpn.v6.family)
			return "the copy names two next hops for others";
	}

	/* the source moves to another next hop */
	if (!w->hop.family)
		return NULL;
	other.hop.id = SECOND;
	oc = copied(&other);
	ow = way_of(&other, &oc, &oc.import);
	differ = !same_way(&has, &ow);
	told_again = fault != MOVE_NOT_TOLD || memcmp(&c.import, &oc.import, sizeof(c.import)) != 0;
	if (differ && !told_again)
		return "zebra keeps the way of before";
	return NULL;
}

/* What there is not: a network with a next hop, a SID of a neighbor that is none */
static bool there_is(const struct world *w)
{
	if ((w->source == NETWORK || w->source == AGGREGATE) != !w->hop.family)
		return false;
	return !(w->sid && w->source != OF_VPN) && !(w->direct && w->source != EVPN) &&
	       !(w->ours && w->source != RECEIVED) && !(w->checked && w->source != NETWORK) &&
	       !(w->exported.family && !is_local(w));
}

static const char *every_world(struct world *at)
{
	static const struct address hops[] = { { V4, FIRST, 0 },
					       { V6, FIRST, 0 },
					       { LINK_LOCAL, FIRST, 7 },
					       { MAPPED, FIRST, 0 },
					       { NONE, NOTHING, 0 } };
	static const struct address exports[] = { { NONE, NOTHING, 0 },
						  { V4, ELSEWHERE, 0 },
						  { V4, OURS, 0 },
						  { V6, ELSEWHERE, 0 },
						  { V6, OURS, 0 } };
	static const struct address maps[] = { { NONE, NOTHING, 0 },
					       { V4, BY_MAP, 0 },
					       { V6, BY_MAP, 0 } };
	const unsigned int n_hops = array_size(hops), n_exports = array_size(exports);
	const unsigned int n_maps = array_size(maps);

	for (unsigned int i = 0; i < SOURCES * n_hops * n_exports * n_maps * 64; i++) {
		const unsigned int bits = i % 64, map = i / 64 % n_maps;
		const unsigned int export = i / 64 / n_maps % n_exports;
		const unsigned int hop = i / 64 / n_maps / n_exports % n_hops;
		const struct world w = {
			.source = i / 64 / n_maps / n_exports / n_hops,
			.hop = hops[hop],
			.exported = exports[export],
			.mapped = maps[map],
			.sid = bits & 1,
			.direct = bits & 2,
			.up = bits & 4,
			.others_up = bits & 8,
			.ours = bits & 16,
			.checked = bits & 32,
		};
		const char *wrong = there_is(&w) ? look(&w) : NULL;

		if (wrong) {
			*at = w;
			return wrong;
		}
	}
	return NULL;
}

static int failed;

static void check(const char *what, const char *name, bool ok)
{
	printf("%s%s: %s\n", what, name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

int main(int argc, char **argv)
{
	struct world at = {};
	const char *wrong = every_world(&at);

	if (wrong)
		printf("%s: source %d, next hop %d, export %d/%u, map %d, sid %d, direct %d, up %d, ours %d\n",
		       wrong, at.source, at.hop.family, at.exported.family, at.exported.id,
		       at.mapped.family, at.sid, at.direct, at.up, at.ours);
	printf("%lu worlds\n", worlds);
	check("", "a copy goes where its source goes, and others are told the export's next hop",
	      !wrong);
	for (fault = NO_FAULT + 1; fault < FAULTS; fault++) {
		wrong = every_world(&at);
		if (wrong)
			printf("  by: %s\n", wrong);
		check("found: ", fault_names[fault], wrong != NULL);
	}
	return failed;
}
