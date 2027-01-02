// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The order of the paths of one destination (bgp_path_info_cmp()): of two
 * paths one is the better one, in whichever order they are compared, no
 * three paths beat each other in a circle, and the path a destination
 * selects (bgp_best_selection()) is the same in whichever order its paths
 * came, as are the paths that share the load with it.
 *
 * On a model bgpd with the tenants BLUE, GREEN and RED. The first table is
 * GREEN's IPv4 unicast. It holds each kind of path that can be there: of
 * neighbors of every type, twice of one neighbor with path identifiers,
 * networks, aggregates and redistributed routes, imports from EVPN and from
 * the VPN by two route distinguishers and of two EVPN routes to one prefix,
 * routes of BLUE and RED leaked through the VPN, received there, imported
 * there and made there, one of them with a label and with an SRv6 SID. All
 * attributes are equal, so that only what a path is and where it comes from
 * is left. Every pair and every triple is compared, in each state that the
 * last steps read (which path is selected, sessions down, stale paths) and
 * with each option of the selection that reaches them.
 *
 * A route of BLUE or RED that leaked into GREEN does not share the load with a
 * best path that is GREEN's own, one that came from EVPN or from the VPN
 * included. With a leaked best path every equal path shares it.
 *
 * With a domain id of D-PATH at GREEN a leaked route is worse than each of
 * GREEN's own that has the same preference, whatever the later steps say, and
 * the two never share the load.
 *
 * The administrative distance counts between a redistributed route and one of
 * a neighbor alone. So three paths can beat each other in a circle, and the best
 * redistributed one is compared with the best of the others.
 *
 * The second table is the one of the MACs of a VNI: the paths of a MAC by
 * next hop, sequence number, proxy and sticky mark, and Ethernet segment.
 *
 * The third one is the one of the addresses of a VNI: the paths of an address by
 * MAC, two of three MACs bound to it, each by one path with the immutable flag.
 *
 * Besides, the label field of a path that forwards by EVPN holds a VNI: which
 * number it is says nothing about the order of two paths, nor whether both
 * can be ways of one route.
 */

#include <zebra.h>

#include "memory.h"
#include "prefix.h"
#include "printfrr.h"
#include "sockunion.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_community.h"
#include "bgpd/bgp_copy.h"
#include "bgpd/bgp_dpath_wire.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_binding.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_label.h"
#include "bgpd/bgp_mpath.h"
#include "bgpd/bgp_path.h"
#include "bgpd/bgp_rd.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_vpn_export.h"

#include "tests/bgpd/test_bgp_model_process.h"

#define PATHS_MAX 40

static struct bgp *bgp, *blue, *green, *red;
static struct peer *ebgp[2], *ibgp[2], *oad[2];
static struct bgp_table *table;

static char case_bad[4096];
static int failed;

static void bad(const char *fmt, ...) PRINTFRR(1, 2);
static void bad(const char *fmt, ...)
{
	size_t len = strlen(case_bad);
	va_list ap;

	if (len > sizeof(case_bad) - 300)
		return;
	len += snprintfrr(case_bad + len, sizeof(case_bad) - len, "  ");
	va_start(ap, fmt);
	len += vsnprintfrr(case_bad + len, sizeof(case_bad) - len, fmt, ap);
	va_end(ap);
	snprintfrr(case_bad + len, sizeof(case_bad) - len, "\n");
}

static void end(const char *name)
{
	if (!case_bad[0])
		printf("best path order, %s: OK\n", name);
	else {
		printf("best path order, %s: failed\n%s", name, case_bad);
		failed = 1;
	}
	case_bad[0] = '\0';
}

/* What a path of the table is made of: again for each destination it is put into. */
struct recipe {
	const char *name;
	struct peer *peer;
	/* the source of an import, NULL: a path of the table's own instance */
	struct bgp_path_info *parent;
	uint32_t path_id;
	uint8_t type;
	uint8_t sub_type;
	/* an import from another tenant of this router */
	bool leaked;
	/* NULL: equal_attr */
	struct attr *attr;
};

static struct recipe recipes[PATHS_MAX];
static unsigned int n_recipes;

/* The paths and destinations that the imports come from, for the end. */
static struct bgp_path_info *sources[PATHS_MAX];
static unsigned int n_sources;

static struct attr *equal_attr;

static struct bgp_path_info *path_add(struct bgp_dest *dest, struct peer *peer, uint8_t type,
				      uint8_t sub_type, uint32_t path_id,
				      struct bgp_path_info *parent, enum bgp_copy_kind kind,
				      uint8_t transport)
{
	struct bgp_path_info *pi = info_make(type, sub_type, 0, peer, bgp_attr_intern(equal_attr),
					     dest);

	pi->addpath_rx_id = path_id;
	if (parent) {
		bgp_path_info_extra_get(pi)->vrfleak =
			XCALLOC(MTYPE_BGP_ROUTE_EXTRA_VRFLEAK,
				sizeof(struct bgp_path_info_extra_vrfleak));
		bgp_path_info_leak_parent_set(pi, parent, kind, transport);
	}
	bgp_path_info_flags_init(pi, BGP_PATH_VALID);
	bgp_path_info_add(dest, pi);
	bgp_path_dest_selection_taken(dest);
	return pi;
}

static void path_drop(struct bgp_path_info *pi)
{
	struct bgp_dest *dest = pi->net;

	bgp_path_info_reap(dest, pi);
	bgp_path_dest_selection_taken(dest);
	bgp_dest_unlock_node(dest);
}

/* A path in a RIB that the table imports from, directly or over another one. */
static struct bgp_path_info *source_add(struct bgp *inst, afi_t afi, safi_t safi, const char *rd,
					const struct prefix *p, struct peer *peer, uint8_t sub_type,
					uint32_t path_id, struct bgp_path_info *parent,
					enum bgp_copy_kind kind, uint8_t transport)
{
	struct prefix_rd prd = {};
	struct bgp_dest *dest;

	assert(n_sources < array_size(sources));
	if (rd)
		assert(str2prefix_rd(rd, &prd));
	dest = bgp_afi_node_get(inst->rib[afi][safi], afi, safi, p, rd ? &prd : NULL);
	sources[n_sources] = path_add(dest, peer, ZEBRA_ROUTE_BGP, sub_type, path_id, parent, kind,
				      transport);
	return sources[n_sources++];
}

static void recipe_add(const char *name, struct peer *peer, uint8_t type, uint8_t sub_type,
		       uint32_t path_id, struct bgp_path_info *parent)
{
	struct recipe *r = &recipes[n_recipes++];

	assert(n_recipes <= array_size(recipes));
	r->name = name;
	r->peer = peer;
	r->type = type;
	r->sub_type = sub_type;
	r->path_id = path_id;
	r->parent = parent;
	r->leaked = false;
	r->attr = NULL;
}

static struct bgp_path_info *cook(struct bgp_dest *dest, const struct recipe *r)
{
	enum bgp_copy_kind kind = BGP_COPY_VRF_IMPORT;
	struct attr *plain = equal_attr;
	struct bgp_path_info *pi;

	if (r->parent && bgp_dest_table(r->parent->net)->safi == SAFI_EVPN)
		kind = BGP_COPY_EVPN_IMPORT;
	if (r->attr)
		equal_attr = r->attr;
	/* the destination is held once for each of its paths */
	bgp_dest_lock_node(dest);
	pi = path_add(dest, r->peer, r->type, r->sub_type, r->path_id, r->parent, kind, 0);
	equal_attr = plain;
	return pi;
}

static struct prefix the_prefix;

static struct bgp_path_info *received(struct peer *peer, struct prefix_evpn *evp, const char *rd)
{
	return source_add(bgp, AFI_L2VPN, SAFI_EVPN, rd, (struct prefix *)evp, peer,
			  BGP_ROUTE_NORMAL, 0, NULL, 0, 0);
}

static struct bgp_path_info *vpn(struct bgp_path_info *parent, struct bgp *from, const char *rd,
				 uint8_t transport)
{
	struct bgp_path_info *pi = source_add(bgp, AFI_IP, SAFI_MPLS_VPN, rd, &the_prefix,
					      from->peer_self, BGP_ROUTE_IMPORTED, 0, parent,
					      BGP_COPY_VPN_EXPORT, transport);

	pi->extra->vrfleak->bgp_orig = bgp_lock(from);
	return pi;
}

static struct bgp_path_info *tenant(struct bgp *inst, struct peer *peer, uint8_t sub_type,
				    struct bgp_path_info *parent)
{
	return source_add(inst, AFI_IP, SAFI_UNICAST, NULL, &the_prefix, peer, sub_type, 0, parent,
			  BGP_COPY_EVPN_IMPORT, 0);
}

static void imports(const char *name, struct bgp_path_info *parent)
{
	recipe_add(name, green->peer_self, ZEBRA_ROUTE_BGP, BGP_ROUTE_IMPORTED, 0, parent);
}

static void leaks(const char *name, struct bgp_path_info *parent)
{
	imports(name, parent);
	recipes[n_recipes - 1].leaked = true;
}

static void recipes_make(void)
{
	struct prefix_evpn type5 = {}, type5_tag, type2 = {};
	struct bgp_path_info *evpn, *in_red, *in_blue, *local;

	str2prefix("10.9.0.0/24", &the_prefix);
	type5.family = AF_EVPN;
	type5.prefixlen = EVPN_ROUTE_PREFIXLEN;
	type5.prefix.route_type = BGP_EVPN_IP_PREFIX_ROUTE;
	type5.prefix.prefix_addr.ip_prefix_length = 24;
	type5.prefix.prefix_addr.ip.ipa_type = IPADDR_V4;
	type5.prefix.prefix_addr.ip.ipaddr_v4 = the_prefix.u.prefix4;
	type5_tag = type5;
	type5_tag.prefix.prefix_addr.eth_tag = 7;
	type2.family = AF_EVPN;
	type2.prefixlen = EVPN_ROUTE_PREFIXLEN;
	type2.prefix.route_type = BGP_EVPN_MAC_IP_ROUTE;
	type2.prefix.macip_addr.mac.octet[0] = 2;
	type2.prefix.macip_addr.ip.ipa_type = IPADDR_V4;
	type2.prefix.macip_addr.ip.ipaddr_v4 = the_prefix.u.prefix4;

	recipe_add("network", green->peer_self, ZEBRA_ROUTE_BGP, BGP_ROUTE_STATIC, 0, NULL);
	recipe_add("aggregate", green->peer_self, ZEBRA_ROUTE_BGP, BGP_ROUTE_AGGREGATE, 0, NULL);
	recipe_add("redistributed connected", green->peer_self, ZEBRA_ROUTE_CONNECT,
		   BGP_ROUTE_REDISTRIBUTE, 0, NULL);
	recipe_add("redistributed static", green->peer_self, ZEBRA_ROUTE_STATIC,
		   BGP_ROUTE_REDISTRIBUTE, 0, NULL);
	recipe_add("redistributed ospf", green->peer_self, ZEBRA_ROUTE_OSPF,
		   BGP_ROUTE_REDISTRIBUTE, 0, NULL);

	recipe_add("ebgp 1, id 1", ebgp[0], ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL, 1, NULL);
	recipe_add("ebgp 1, id 2", ebgp[0], ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL, 2, NULL);
	recipe_add("ebgp 2", ebgp[1], ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL, 0, NULL);
	recipe_add("ibgp 1, id 1", ibgp[0], ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL, 1, NULL);
	recipe_add("ibgp 1, id 2", ibgp[0], ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL, 2, NULL);
	recipe_add("ibgp 2", ibgp[1], ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL, 0, NULL);
	recipe_add("oad 1", oad[0], ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL, 0, NULL);
	recipe_add("oad 2", oad[1], ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL, 0, NULL);

	evpn = received(ibgp[0], &type5, "192.0.2.21:5");
	imports("evpn of ibgp 1, rd :5", evpn);
	imports("evpn of ibgp 1, rd :6", received(ibgp[0], &type5, "192.0.2.21:6"));
	imports("evpn of ibgp 1, rd :5, tag 7", received(ibgp[0], &type5_tag, "192.0.2.21:5"));
	imports("evpn of ibgp 1, rd :5, type 2", received(ibgp[0], &type2, "192.0.2.21:5"));
	imports("evpn of ibgp 2, rd :5", received(ibgp[1], &type5, "192.0.2.21:5"));
	imports("evpn of ebgp 1, rd :5", received(ebgp[0], &type5, "192.0.2.21:5"));
	imports("evpn of ebgp 1, rd :6", received(ebgp[0], &type5, "192.0.2.21:6"));
	imports("evpn of ebgp 2, rd :6", received(ebgp[1], &type5, "192.0.2.21:6"));
	imports("vpn of ibgp 1, rd :5",
		source_add(bgp, AFI_IP, SAFI_MPLS_VPN, "192.0.2.21:5", &the_prefix, ibgp[0],
			   BGP_ROUTE_NORMAL, 0, NULL, 0, 0));

	in_red = tenant(red, red->peer_self, BGP_ROUTE_IMPORTED, evpn);
	in_blue = tenant(blue, blue->peer_self, BGP_ROUTE_IMPORTED, evpn);
	leaks("the evpn route over RED", vpn(in_red, red, "192.0.2.1:1", BGP_VPN_EXPORT_MPLS));
	leaks("the evpn route over RED, SRv6",
	      vpn(in_red, red, "192.0.2.1:1", BGP_VPN_EXPORT_SRV6));
	/* the later name has the lower route distinguisher */
	leaks("the evpn route over BLUE", vpn(in_blue, blue, "192.0.2.1:2", BGP_VPN_EXPORT_MPLS));
	local = tenant(red, red->peer_self, BGP_ROUTE_STATIC, NULL);
	leaks("a network of RED", vpn(local, red, "192.0.2.1:1", BGP_VPN_EXPORT_MPLS));
	local = tenant(red, red->peer_self, BGP_ROUTE_AGGREGATE, NULL);
	leaks("an aggregate of RED", vpn(local, red, "192.0.2.1:1", BGP_VPN_EXPORT_MPLS));
	local = tenant(blue, blue->peer_self, BGP_ROUTE_STATIC, NULL);
	leaks("a network of BLUE", vpn(local, blue, "192.0.2.1:2", BGP_VPN_EXPORT_MPLS));
	local = tenant(red, ebgp[0], BGP_ROUTE_NORMAL, NULL);
	leaks("ebgp 1 of RED", vpn(local, red, "192.0.2.1:1", BGP_VPN_EXPORT_MPLS));
	local = tenant(blue, ibgp[1], BGP_ROUTE_NORMAL, NULL);
	leaks("ibgp 2 of BLUE", vpn(local, blue, "192.0.2.1:2", BGP_VPN_EXPORT_MPLS));
}

/* What the last steps read beside the paths. */
struct state {
	const char *name;
	uint64_t bgp_flags;
	/* all routes of the neighbors stale, their sessions down */
	bool stale;
	/* of the first neighbor of each type alone */
	bool stale_first;
	/* the attribute with the community LLGR_STALE */
	bool llgr;
	/* GREEN and the others have a domain id of D-PATH */
	bool domain;
};

static const struct state states[] = {
	{ .name = "no option" },
	{ .name = "compare-routerid", .bgp_flags = BGP_FLAG_COMPARE_ROUTER_ID },
	{ .name = "as-path ignore", .bgp_flags = BGP_FLAG_ASPATH_IGNORE },
	{ .name = "multipath-relax", .bgp_flags = BGP_FLAG_ASPATH_MULTIPATH_RELAX },
	{ .name = "peer-type multipath-relax", .bgp_flags = BGP_FLAG_PEERTYPE_MULTIPATH_RELAX },
	{ .name = "imported attributes", .bgp_flags = BGP_FLAG_BESTPATH_USE_IMPORTED_ATTRS },
	{ .name = "MPLS over SRv6", .bgp_flags = BGP_FLAG_BESTPATH_PREFER_MPLS_OVER_SRV6 },
	{ .name = "deterministic-med", .bgp_flags = BGP_FLAG_DETERMINISTIC_MED },
	{ .name = "sessions down", .stale = true },
	{ .name = "one session of each type down", .stale_first = true },
	{ .name = "LLGR_STALE", .llgr = true },
	{ .name = "a domain id", .domain = true },
	{ .name = "a domain id and load sharing across types",
	  .bgp_flags = BGP_FLAG_ASPATH_MULTIPATH_RELAX | BGP_FLAG_PEERTYPE_MULTIPATH_RELAX,
	  .domain = true },
};

static void session(struct peer *peer, uint32_t id, bool down)
{
	struct peer_connection *connection = peer->connection;

	if (connection->su_remote)
		sockunion_free(connection->su_remote);
	connection->su_remote = down ? NULL : sockunion_dup(&connection->su);
	peer->remote_id.s_addr = down ? 0 : htonl(id);
	connection->status = down ? Idle : Established;
	/* a graceful restart of the neighbor holds its paths */
	if (down)
		SET_FLAG(peer->sflags, PEER_STATUS_NSF_WAIT);
	else
		UNSET_FLAG(peer->sflags, PEER_STATUS_NSF_WAIT);
}

static void state_set(const struct state *s)
{
	unsigned int i;

	green->flags |= s->bgp_flags;
	green->dpath = (struct bgp_dpath_tenant){
		.has_id = s->domain,
		.id = { .global_admin = 65000, .local_admin = 101 },
	};
	/* both of a type with one identifier: their addresses are left */
	for (i = 0; i < 2; i++) {
		bool down = s->stale || (s->stale_first && i == 0);

		session(ebgp[i], 0x0a000001, down);
		session(ibgp[i], 0x0a000002, down);
		session(oad[i], 0x0a000003, down);
	}
}

static void path_stale(struct bgp_path_info *pi)
{
	if (pi->sub_type == BGP_ROUTE_NORMAL && !pi->peer->connection->su_remote)
		bgp_path_info_set_flag(pi->net, pi, BGP_PATH_STALE);
	else
		bgp_path_info_unset_flag(pi->net, pi, BGP_PATH_STALE);
	bgp_path_dest_selection_taken(pi->net);
}

static bool better(struct bgp *inst, struct bgp_path_info *a, struct bgp_path_info *b, afi_t afi,
		   safi_t safi, enum bgp_path_selection_reason *reason)
{
	char buf[PREFIX2STR_BUFFER] = "";
	int equal;

	*reason = bgp_path_selection_none;
	return bgp_path_info_cmp(inst, a, b, &equal, NULL, false, buf, afi, safi, reason);
}

/* Every pair and every triple of the n paths. */
static void ordered(const char *where, struct bgp *inst, struct bgp_path_info **pi,
		    const char *const *names, unsigned int n, afi_t afi, safi_t safi)
{
	static bool wins[PATHS_MAX][PATHS_MAX];
	enum bgp_path_selection_reason ab, ba;
	unsigned int a, b, c;

	for (a = 0; a < n; a++)
		for (b = a + 1; b < n; b++) {
			wins[a][b] = better(inst, pi[a], pi[b], afi, safi, &ab);
			wins[b][a] = better(inst, pi[b], pi[a], afi, safi, &ba);
			if (wins[a][b] == wins[b][a])
				bad("%s: %s and %s: %s wins (%s, %s)", where, names[a], names[b],
				    wins[a][b] ? "each" : "none", bgp_path_selection_reason2str(ab),
				    bgp_path_selection_reason2str(ba));
			else if (ab != ba || ab == bgp_path_selection_none ||
				 ab == bgp_path_selection_default)
				bad("%s: %s and %s: the reason is %s and %s", where, names[a],
				    names[b], bgp_path_selection_reason2str(ab),
				    bgp_path_selection_reason2str(ba));
		}
	for (a = 0; a < n; a++)
		for (b = a + 1; b < n; b++)
			for (c = a + 1; c < n; c++)
				if (c != b && wins[a][b] && wins[b][c] && wins[c][a])
					bad("%s: %s over %s over %s over the first", where,
					    names[a], names[b], names[c]);
}

/* What a destination uses: its best path, and all that share the load, a bit for each recipe. */
struct used {
	const struct recipe *best;
	uint64_t shared;
};

/*
 * What a destination with these n paths uses, one put in behind the other. A path
 * shares the load if it is equal to the best one, but for a leaked one beside a
 * best path that is not.
 */
static struct used used_of(const struct recipe *const *r, unsigned int n, uint16_t maxpaths)
{
	static uint32_t serial;
	struct bgp_maxpaths_cfg mpath = { .maxpaths_ebgp = maxpaths, .maxpaths_ibgp = maxpaths };
	struct bgp_path_info_pair result = {};
	enum bgp_path_selection_reason reason;
	struct used used = {};
	struct bgp_path_info *pi[3];
	struct bgp_dest *dest;
	struct prefix p = { .family = AF_INET, .prefixlen = 32 };
	char buf[PREFIX2STR_BUFFER] = "";
	unsigned int i;
	int equal;

	p.u.prefix4.s_addr = htonl(0x0b000000 | (++serial & 0xffff));
	dest = bgp_node_get(table, &p);
	for (i = 0; i < n; i++) {
		pi[i] = cook(dest, r[i]);
		path_stale(pi[i]);
	}
	bgp_best_selection(green, dest, &mpath, &result, AFI_IP, SAFI_UNICAST);
	for (i = 0; i < n; i++)
		if (result.new == pi[i])
			used.best = r[i];
	for (i = 0; used.best && i < n; i++) {
		bool shares = CHECK_FLAG(pi[i]->flags, BGP_PATH_MULTIPATH), due;

		if (pi[i] == result.new) {
			used.shared |= UINT64_C(1) << (r[i] - recipes);
			continue;
		}
		bgp_path_info_cmp(green, pi[i], result.new, &equal, &mpath, false, buf, AFI_IP,
				  SAFI_UNICAST, &reason);
		due = maxpaths > 1 && equal && (used.best->leaked || !r[i]->leaked);
		if (shares != due)
			bad("%s %s the load with %s", r[i]->name,
			    shares ? "shares" : "does not share", used.best->name);
		if (shares)
			used.shared |= UINT64_C(1) << (r[i] - recipes);
	}
	for (i = 0; i < n; i++)
		path_drop(pi[i]);
	bgp_dest_unlock_node(dest);
	return used;
}

/* The best path of every three, and which of them share the load (maxpaths above 1). */
static void insertion_case(uint16_t maxpaths)
{
	static const uint8_t orders[6][3] = { { 0, 1, 2 }, { 0, 2, 1 }, { 1, 0, 2 },
					      { 1, 2, 0 }, { 2, 0, 1 }, { 2, 1, 0 } };
	unsigned int a, b, c, o;

	for (a = 0; a < n_recipes; a++)
		for (b = a + 1; b < n_recipes; b++)
			for (c = b + 1; c < n_recipes; c++) {
				const struct recipe *const set[3] = { &recipes[a], &recipes[b],
								      &recipes[c] };
				struct used first = {};

				for (o = 0; o < array_size(orders); o++) {
					const struct recipe *const r[3] = { set[orders[o][0]],
									    set[orders[o][1]],
									    set[orders[o][2]] };
					struct used used = used_of(r, 3, maxpaths);

					if (!o)
						first = used;
					if (!used.best || used.best != first.best ||
					    used.shared != first.shared) {
						bad("%s, %s, %s: %s, paths %#" PRIx64
						    ", and in the order %s, %s, %s: %s, paths %#" PRIx64,
						    set[0]->name, set[1]->name, set[2]->name,
						    first.best ? first.best->name : "none",
						    first.shared, r[0]->name, r[1]->name,
						    r[2]->name,
						    used.best ? used.best->name : "none",
						    used.shared);
						break;
					}
				}
			}
}

/* domains: how many the route has passed. written: this router put the last one there. */
static struct attr *attr_with(uint8_t distance, uint32_t local_pref, unsigned int domains,
			      bool written, uint32_t weight)
{
	struct attr attr;

	bgp_attr_dup_into(&attr, equal_attr);
	attr.distance = distance;
	attr.weight = weight;
	if (local_pref) {
		bgp_attr_set(&attr, BGP_ATTR_LOCAL_PREF);
		attr.local_pref = local_pref;
	}
	for (unsigned int i = 0; i < domains; i++) {
		const struct bgp_dpath_domain domain = { { 65000, 201 + i }, BGP_DPATH_ISF_LOCAL };
		struct bgp_dpath_wire *in = bgp_attr_get_dpath(&attr);
		struct bgp_dpath_wire *out = bgp_dpath_wire_prepend(in, &domain);

		bgp_dpath_wire_unintern(&in);
		/* one that came with the route came as octets */
		if (!written || i + 1 < domains) {
			in = out;
			out = bgp_dpath_wire_read(in->octets, in->size);
			bgp_dpath_wire_unintern(&in);
		}
		bgp_attr_set_dpath(&attr, out);
	}
	return bgp_attr_intern(&attr);
}

static struct attr *attr_of(uint8_t distance, uint32_t local_pref, unsigned int domains)
{
	return attr_with(distance, local_pref, domains, false, equal_attr->weight);
}

/* What leaks has the domain that this router writes at the leak, or none has one */
static void leaks_marked(bool marked)
{
	for (unsigned int i = 0; i < n_recipes; i++) {
		if (!recipes[i].leaked)
			continue;
		if (recipes[i].attr)
			bgp_attr_unintern(&recipes[i].attr);
		/* what is not the last reference leaves the pointer */
		recipes[i].attr = marked ? attr_with(equal_attr->distance, 0, 1, true,
						     equal_attr->weight)
					 : NULL;
	}
}

static const struct recipe *recipe_of(const char *name)
{
	unsigned int i;

	for (i = 0; i < n_recipes; i++)
		if (!strcmp(recipes[i].name, name))
			return &recipes[i];
	assert(!"a recipe with that name");
	return NULL;
}

/* Which of two or three paths share the load with the best one. */
static void sharing_case(void)
{
	static const struct {
		const char *best;
		/* another path that shares the load, and one that does not */
		const char *with;
		const char *without;
	} rows[] = {
		/* the direct route from EVPN, and what another tenant has of it */
		{ "evpn of ibgp 1, rd :5", NULL, "the evpn route over RED" },
		{ "evpn of ibgp 1, rd :5", "evpn of ibgp 2, rd :5", "the evpn route over RED" },
		{ "vpn of ibgp 1, rd :5", "evpn of ibgp 2, rd :5", "the evpn route over BLUE" },
		/* a customer router in each of two tenants */
		{ "ebgp 1, id 1", "ebgp 2", "ebgp 1 of RED" },
		{ "ibgp 1, id 1", "ibgp 2", "ibgp 2 of BLUE" },
		/* a leaked best path: another leaked one, and the tenant's own */
		{ "the evpn route over BLUE", "the evpn route over RED", NULL },
		{ "ebgp 1 of RED", "ebgp 2", NULL },
		/* no leaked path at all */
		{ "evpn of ibgp 1, rd :5", "evpn of ibgp 1, rd :6", NULL },
	};

	/* and once more with domain ids */
	for (unsigned int k = 0; k < 2 * array_size(rows); k++) {
		const unsigned int i = k % array_size(rows);
		const struct recipe *r[3] = { recipe_of(rows[i].best) };
		unsigned int n = 1;
		struct used used;

		green->dpath.has_id = k >= array_size(rows);
		leaks_marked(green->dpath.has_id);
		if (rows[i].with)
			r[n++] = recipe_of(rows[i].with);
		if (rows[i].without)
			r[n++] = recipe_of(rows[i].without);
		used = used_of(r, n, 64);
		if (used.best != r[0])
			bad("%s is the best path, not %s", used.best ? used.best->name : "none",
			    r[0]->name);
		if (rows[i].with &&
		    !CHECK_FLAG(used.shared, UINT64_C(1) << (recipe_of(rows[i].with) - recipes)))
			bad("%s does not share the load with %s", rows[i].with, rows[i].best);
		if (rows[i].without &&
		    CHECK_FLAG(used.shared, UINT64_C(1) << (recipe_of(rows[i].without) - recipes)))
			bad("%s shares the load with %s", rows[i].without, rows[i].best);
	}
	green->dpath.has_id = false;
	leaks_marked(false);
	end("which paths share the load");
}

static void unicast_cases(void)
{
	struct attr *plain = equal_attr, attr;
	struct bgp_path_info *pi[PATHS_MAX];
	const char *names[PATHS_MAX];
	struct bgp_dest *dest;
	unsigned int i, s, sel;
	uint64_t flags = green->flags;
	char where[200];

	for (s = 0; s < array_size(states); s++) {
		green->flags = flags;
		state_set(&states[s]);
		for (i = 0; i < n_sources; i++)
			path_stale(sources[i]);
		if (states[s].llgr) {
			bgp_attr_dup_into(&attr, plain);
			bgp_attr_add_llgr_community(&attr);
			equal_attr = bgp_attr_intern(&attr);
		}
		leaks_marked(states[s].domain);

		dest = bgp_node_get(table, &the_prefix);
		for (i = 0; i < n_recipes; i++) {
			pi[i] = cook(dest, &recipes[i]);
			names[i] = recipes[i].name;
			path_stale(pi[i]);
		}
		/* none selected, or each in turn, its sources as well as those of others */
		for (sel = 0; sel <= n_recipes; sel++) {
			for (i = 0; i < n_sources; i++)
				bgp_dest_select(sources[i]->net, sel ? sources[i] : NULL);
			bgp_dest_select(dest, sel ? pi[sel - 1] : NULL);
			snprintfrr(where, sizeof(where), "%s, selected: %s", states[s].name,
				   sel ? names[sel - 1] : "none");
			ordered(where, green, pi, names, n_recipes, AFI_IP, SAFI_UNICAST);
		}
		for (i = 0; i < n_sources; i++)
			bgp_dest_select(sources[i]->net, NULL);
		for (i = 0; i < n_recipes; i++)
			path_drop(pi[i]);
		bgp_dest_unlock_node(dest);
		snprintfrr(where, sizeof(where), "every pair and triple, %s", states[s].name);
		end(where);

		insertion_case(1);
		snprintfrr(where, sizeof(where), "the order of insertion, %s", states[s].name);
		end(where);

		insertion_case(64);
		snprintfrr(where, sizeof(where), "the order of insertion, load sharing, %s",
			   states[s].name);
		end(where);

		if (states[s].llgr) {
			bgp_attr_unintern(&equal_attr);
			equal_attr = plain;
		}
	}
	green->flags = flags;
	state_set(&states[0]);
	leaks_marked(false);
}

/* Which of two is the better one, where the attributes do not say it. */
static void choice(struct bgp_path_info **pi, const char *winner, const char *loser,
		   const char *why)
{
	enum bgp_path_selection_reason reason;
	unsigned int i, w = n_recipes, l = n_recipes;

	for (i = 0; i < n_recipes; i++) {
		if (!strcmp(recipes[i].name, winner))
			w = i;
		if (!strcmp(recipes[i].name, loser))
			l = i;
	}
	assert(w < n_recipes && l < n_recipes);
	if (!better(green, pi[w], pi[l], AFI_IP, SAFI_UNICAST, &reason))
		bad("%s loses to %s (%s)", winner, loser, bgp_path_selection_reason2str(reason));
	if (strcmp(bgp_path_selection_reason2str(reason), why))
		bad("%s and %s: the reason is %s, not %s", winner, loser,
		    bgp_path_selection_reason2str(reason), why);
}

static void choices_case(void)
{
	struct bgp_path_info *pi[PATHS_MAX];
	struct bgp_dest *dest = bgp_node_get(table, &the_prefix);
	unsigned int i;

	for (i = 0; i < n_recipes; i++)
		pi[i] = cook(dest, &recipes[i]);

	/* a route made here over one that was made in another tenant */
	choice(pi, "network", "a network of RED", "Local Route");
	choice(pi, "redistributed static", "a network of RED", "Local Route");
	/* the order of the kinds of local routes */
	choice(pi, "network", "aggregate", "Path Source");
	choice(pi, "network", "redistributed connected", "Path Source");
	choice(pi, "redistributed connected", "redistributed static", "Path Source");
	/* the fewer imports */
	choice(pi, "ibgp 1, id 1", "evpn of ibgp 1, rd :5", "Path Source");
	choice(pi, "evpn of ibgp 1, rd :6", "the evpn route over RED", "Path Source");
	/* the source: tenant, route distinguisher, prefix, then the path identifier */
	choice(pi, "a network of BLUE", "a network of RED", "Path Source");
	choice(pi, "the evpn route over BLUE", "the evpn route over RED", "Path Source");
	choice(pi, "evpn of ibgp 1, rd :5", "evpn of ibgp 1, rd :6", "Path Source");
	choice(pi, "evpn of ibgp 1, rd :5, type 2", "evpn of ibgp 1, rd :5", "Path Source");
	choice(pi, "evpn of ibgp 1, rd :5", "evpn of ibgp 1, rd :5, tag 7", "Path Source");
	choice(pi, "ibgp 1, id 1", "ibgp 1, id 2", "Path Source");
	/* the option prefer-mpls-over-srv6 turns this one */
	choice(pi, "the evpn route over RED, SRv6", "the evpn route over RED", "Path Source");
	/* two neighbors are told apart before that */
	choice(pi, "evpn of ibgp 1, rd :5", "evpn of ibgp 2, rd :5", "Neighbor IP");
	/* the external path that is selected here, not the one selected where it comes from */
	bgp_dest_select(dest, NULL);
	for (i = 0; i < n_recipes; i++)
		if (!strcmp(recipes[i].name, "evpn of ebgp 1, rd :6"))
			bgp_dest_select(dest, pi[i]);
	choice(pi, "evpn of ebgp 1, rd :6", "evpn of ebgp 1, rd :5", "Older Path");

	bgp_dest_select(dest, NULL);
	for (i = 0; i < n_recipes; i++)
		path_drop(pi[i]);
	bgp_dest_unlock_node(dest);
	end("which path wins where only its source is left");
}

/*
 * Two reflectors send one VPN route, and accept-own is on. The route that came with
 * ACCEPT_OWN wins (RFC 7611, section 3), also where the import policy has taken the
 * community off it.
 */
static void accept_own_case(void)
{
	enum bgp_path_selection_reason reason;
	struct bgp_path_info *plain, *own;
	struct prefix_rd prd = {};
	struct community *com;
	struct bgp_dest *dest;
	struct attr attr;

	assert(str2prefix_rd("65000:7", &prd));
	dest = bgp_afi_node_get(bgp->rib[AFI_IP][SAFI_MPLS_VPN], AFI_IP, SAFI_MPLS_VPN,
				&the_prefix, &prd);
	plain = path_add(dest, ibgp[0], ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL, 0, NULL, 0, 0);
	/* each path_drop() gives one lock back */
	bgp_dest_lock_node(dest);
	own = path_add(dest, ibgp[1], ZEBRA_ROUTE_BGP, BGP_ROUTE_IMPORTED, 0, NULL, 0, 0);
	SET_FLAG(ibgp[1]->af_flags[AFI_IP][SAFI_MPLS_VPN], PEER_FLAG_ACCEPT_OWN);
	if (!better(bgp, plain, own, AFI_IP, SAFI_MPLS_VPN, &reason))
		bad("the first neighbor loses without ACCEPT_OWN");

	bgp_path_info_note_set(own, BGP_PATH_ACCEPT_OWN);
	if (!better(bgp, own, plain, AFI_IP, SAFI_MPLS_VPN, &reason) ||
	    reason != bgp_path_selection_accept_own)
		bad("taken off by the policy: loses (%s)", bgp_path_selection_reason2str(reason));
	if (better(bgp, plain, own, AFI_IP, SAFI_MPLS_VPN, &reason) ||
	    reason != bgp_path_selection_accept_own)
		bad("taken off by the policy, the other way round: loses (%s)",
		    bgp_path_selection_reason2str(reason));

	/* one that is not from here and has the community */
	bgp_path_info_note_unset(own, BGP_PATH_ACCEPT_OWN);
	bgp_attr_dup_into(&attr, own->attr);
	com = community_str2com("accept-own");
	bgp_attr_set_community(&attr, community_intern(com));
	bgp_path_attr_set(dest, own, bgp_attr_intern(&attr), BGP_PATH_ATTR_SET_ROUTE);
	if (!better(bgp, own, plain, AFI_IP, SAFI_MPLS_VPN, &reason) ||
	    reason != bgp_path_selection_accept_own)
		bad("with the community: loses (%s)", bgp_path_selection_reason2str(reason));

	UNSET_FLAG(ibgp[1]->af_flags[AFI_IP][SAFI_MPLS_VPN], PEER_FLAG_ACCEPT_OWN);
	path_drop(own);
	path_drop(plain);
	end("the route that came with ACCEPT_OWN");
}

/* A route of the tenant and one that leaked into it: with ids the same one is better. */
static void domain_case(void)
{
	static const struct {
		const char *own;
		const char *leaked;
		/* why the leaked one is better, NULL: it is not */
		const char *why;
	} rows[] = {
		{ "evpn of ibgp 1, rd :5", "ebgp 1 of RED", "Peer Type" },
		{ "ibgp 2", "ebgp 1 of RED", "Peer Type" },
		{ "ebgp 1, id 1", "ebgp 1 of RED", NULL },
		{ "evpn of ibgp 1, rd :5", "the evpn route over RED", NULL },
		{ "network", "a network of RED", NULL },
		{ "redistributed static", "a network of RED", NULL },
	};
	struct bgp_path_info *pi[PATHS_MAX], *preferred;
	enum bgp_path_selection_reason reason;
	struct attr *liked = attr_of(0, 200, 0);
	const struct recipe *own;
	struct recipe leaked;
	struct bgp_dest *dest;
	unsigned int i;

	for (unsigned int id = 0; id < 2; id++) {
		green->dpath.has_id = id;
		leaks_marked(id);
		dest = bgp_node_get(table, &the_prefix);
		for (i = 0; i < n_recipes; i++)
			pi[i] = cook(dest, &recipes[i]);
		for (i = 0; i < array_size(rows); i++) {
			own = recipe_of(rows[i].own);
			leaked = *recipe_of(rows[i].leaked);
			if (rows[i].why)
				choice(pi, rows[i].leaked, rows[i].own, rows[i].why);
			else if (!better(green, pi[own - recipes],
					 pi[recipe_of(rows[i].leaked) - recipes], AFI_IP,
					 SAFI_UNICAST, &reason))
				bad("id %u: %s loses to %s", id, rows[i].own, rows[i].leaked);
			/* but before the distance the domain of the leak does count */
			else if (id && own->sub_type == BGP_ROUTE_REDISTRIBUTE &&
				 reason != bgp_path_selection_dpath)
				bad("%s and %s: the reason is %s", rows[i].own, rows[i].leaked,
				    bgp_path_selection_reason2str(reason));

			/* the preference stands before it */
			leaked.attr = liked;
			preferred = cook(dest, &leaked);
			if (own->sub_type != BGP_ROUTE_REDISTRIBUTE &&
			    (!better(green, preferred, pi[own - recipes], AFI_IP, SAFI_UNICAST,
				     &reason) ||
			     reason != bgp_path_selection_local_pref))
				bad("%s with a higher LOCAL_PREF against %s: %s", rows[i].leaked,
				    rows[i].own, bgp_path_selection_reason2str(reason));
			path_drop(preferred);
		}
		for (i = 0; i < n_recipes; i++)
			path_drop(pi[i]);
		bgp_dest_unlock_node(dest);
	}
	green->dpath.has_id = false;
	leaks_marked(false);
	bgp_attr_unintern(&liked);
	end("the domain of this router's leak puts no route of the tenant in front");
}

/*
 * A redistributed route of distance 110, one of an external neighbor (20) and one
 * of an internal neighbor (200) with a higher LOCAL_PREF: each beats another one. The
 * best of the neighbors is the internal one, and the redistributed one beats it.
 */
static void circle_case(void)
{
	static const uint8_t orders[6][3] = { { 0, 1, 2 }, { 0, 2, 1 }, { 1, 0, 2 },
					      { 1, 2, 0 }, { 2, 0, 1 }, { 2, 1, 0 } };
	struct recipe set[3] = { *recipe_of("redistributed ospf"), *recipe_of("ebgp 1, id 1"),
				 *recipe_of("ibgp 1, id 1") };
	struct bgp_maxpaths_cfg one = { .maxpaths_ebgp = 1, .maxpaths_ibgp = 1 };
	struct bgp_path_info *pi[3];
	struct bgp_dest *dest;

	set[0].attr = attr_of(110, 0, 0);
	set[1].attr = attr_of(0, 100, 0);
	set[2].attr = attr_of(0, 200, 0);
	for (unsigned int o = 0; o < array_size(orders); o++) {
		const uint8_t *order = orders[o];
		struct bgp_path_info_pair result = {};

		dest = bgp_node_get(table, &the_prefix);
		for (unsigned int i = 0; i < 3; i++) {
			pi[order[i]] = cook(dest, &set[order[i]]);
			bgp_best_selection(green, dest, &one, &result, AFI_IP, SAFI_UNICAST);
			bgp_dest_select(dest, result.new);
		}
		if (result.new != pi[0])
			bad("%s, %s, %s: not the redistributed one", set[order[0]].name,
			    set[order[1]].name, set[order[2]].name);
		if (result.new != bgp_dest_get_bgp_path_info(dest))
			bad("%s, %s, %s: the best path is not the first one", set[order[0]].name,
			    set[order[1]].name, set[order[2]].name);
		bgp_dest_select(dest, NULL);
		for (unsigned int i = 0; i < 3; i++)
			path_drop(pi[i]);
		bgp_dest_unlock_node(dest);
	}
	for (unsigned int i = 0; i < 3; i++)
		bgp_attr_unintern(&set[i].attr);
	end("a redistributed route and two neighbors, in every order");
}

/*
 * The number of domains that a route came with counts behind LOCAL_PREF, with an id and
 * without one. The one that this router wrote at a leak counts against a redistributed
 * route alone, before the administrative distance.
 */
static void length_case(void)
{
	static const struct {
		const char *winner, *loser;
		uint32_t winner_pref, loser_pref;
		uint8_t winner_domains, loser_domains;
		enum bgp_path_selection_reason reason;
		uint32_t winner_weight, loser_weight;
	} rows[] = {
		{ "evpn of ibgp 1, rd :5", "evpn of ebgp 1, rd :5", 0, 0, 0, 1,
		  bgp_path_selection_dpath },
		{ "evpn of ibgp 1, rd :5", "evpn of ebgp 1, rd :5", 0, 0, 1, 2,
		  bgp_path_selection_dpath },
		{ "evpn of ebgp 1, rd :5", "evpn of ibgp 1, rd :5", 0, 0, 2, 2,
		  bgp_path_selection_peer },
		{ "evpn of ebgp 1, rd :5", "evpn of ibgp 1, rd :5", 200, 100, 3, 0,
		  bgp_path_selection_local_pref },
		/* leaked here: in front of the copy of another gateway */
		{ "a network of RED", "evpn of ebgp 1, rd :5", 0, 0, 1, 2,
		  bgp_path_selection_dpath },
		{ "ibgp 2 of BLUE", "evpn of ebgp 1, rd :5", 0, 0, 1, 1, bgp_path_selection_dpath },
		{ "ibgp 2 of BLUE", "evpn of ebgp 1, rd :5", 0, 0, 2, 2, bgp_path_selection_dpath },
		/* beside what came with as many domains the steps behind decide */
		{ "evpn of ebgp 1, rd :5", "ibgp 2 of BLUE", 0, 0, 0, 1, bgp_path_selection_peer },
		{ "ebgp 1 of RED", "evpn of ibgp 1, rd :5", 0, 0, 1, 0, bgp_path_selection_peer },
		{ "evpn of ebgp 1, rd :5", "ibgp 2 of BLUE", 0, 0, 1, 2, bgp_path_selection_peer },
		{ "evpn of ibgp 1, rd :5", "ebgp 1 of RED", 0, 0, 0, 2, bgp_path_selection_dpath },
		{ "evpn of ibgp 1, rd :5", "ebgp 1 of RED", 200, 100, 3, 1,
		  bgp_path_selection_local_pref },
		/* the redistributed one has distance 110, the other one 20 */
		{ "redistributed ospf", "evpn of ebgp 1, rd :5", 0, 0, 0, 1,
		  bgp_path_selection_dpath },
		{ "evpn of ebgp 1, rd :5", "redistributed ospf", 0, 0, 0, 0,
		  bgp_path_selection_admin_distance },
		{ "evpn of ebgp 1, rd :5", "redistributed ospf", 200, 100, 1, 0,
		  bgp_path_selection_admin_distance },
		{ "redistributed ospf", "ebgp 1 of RED", 0, 0, 0, 1, bgp_path_selection_dpath },
		/* the weights they have, and a higher one: then the distance decides */
		{ "redistributed ospf", "evpn of ebgp 1, rd :5", 0, 0, 0, 1,
		  bgp_path_selection_dpath, BGP_ATTR_DEFAULT_WEIGHT, 0 },
		{ "evpn of ebgp 1, rd :5", "redistributed ospf", 0, 0, 1, 0,
		  bgp_path_selection_admin_distance, 40000, BGP_ATTR_DEFAULT_WEIGHT },
		{ "redistributed ospf", "evpn of ibgp 1, rd :5", 0, 0, 0, 1,
		  bgp_path_selection_admin_distance, BGP_ATTR_DEFAULT_WEIGHT, 40000 },
	};
	struct bgp_maxpaths_cfg all = { .maxpaths_ebgp = 64, .maxpaths_ibgp = 64 };

	for (unsigned int id = 0; id < 2; id++) {
		green->dpath.has_id = id;
		for (unsigned int i = 0; i < array_size(rows); i++) {
			const uint8_t ospf = 110;
			struct recipe winner = *recipe_of(rows[i].winner);
			struct recipe loser = *recipe_of(rows[i].loser);
			enum bgp_path_selection_reason reason;
			struct bgp_path_info_pair result = {};
			struct bgp_path_info *w, *l;
			struct bgp_dest *dest = bgp_node_get(table, &the_prefix);

			winner.attr = attr_with(winner.sub_type == BGP_ROUTE_REDISTRIBUTE ? ospf
											  : 0,
						rows[i].winner_pref, rows[i].winner_domains,
						winner.leaked, rows[i].winner_weight);
			loser.attr = attr_with(loser.sub_type == BGP_ROUTE_REDISTRIBUTE ? ospf : 0,
					       rows[i].loser_pref, rows[i].loser_domains,
					       loser.leaked, rows[i].loser_weight);
			l = cook(dest, &loser);
			w = cook(dest, &winner);
			if (!better(green, w, l, AFI_IP, SAFI_UNICAST, &reason) ||
			    better(green, l, w, AFI_IP, SAFI_UNICAST, &reason) ||
			    reason != rows[i].reason)
				bad("row %u, id %u: %s and %s: %s", i, id, winner.name, loser.name,
				    bgp_path_selection_reason2str(reason));
			bgp_best_selection(green, dest, &all, &result, AFI_IP, SAFI_UNICAST);
			if (result.new != w)
				bad("row %u, id %u: %s is not selected", i, id, winner.name);
			if (rows[i].reason == bgp_path_selection_dpath &&
			    CHECK_FLAG(l->flags, BGP_PATH_MULTIPATH))
				bad("row %u, id %u: %s shares the load", i, id, loser.name);
			path_drop(w);
			path_drop(l);
			bgp_dest_unlock_node(dest);
			bgp_attr_unintern(&winner.attr);
			bgp_attr_unintern(&loser.attr);
		}
	}
	green->dpath.has_id = false;
	end("the fewer domains before the distance");
}

/*
 * Two routes of one prefix and one route distinguisher, as a reflector and a leaf have
 * them, and two of one neighbor with a path id each. In the tables of EVPN and of the VPN
 * nobody asks for the domains (RFC 10039, section 6.1), in that of a tenant they count.
 */
static void other_tables_case(void)
{
	static const struct {
		afi_t afi;
		safi_t safi;
	} tables[] = {
		{ AFI_L2VPN, SAFI_EVPN },
		{ AFI_IP, SAFI_MPLS_VPN },
		{ AFI_IP, SAFI_UNICAST },
	};
	static const struct {
		const char *longer, *shorter;
		enum bgp_path_selection_reason reason;
	} rows[] = {
		{ "ebgp 1, id 1", "ibgp 1, id 1", bgp_path_selection_peer },
		{ "ebgp 1, id 1", "ebgp 1, id 2", bgp_path_selection_source },
	};
	struct attr *two = attr_of(0, 0, 2), *one = attr_of(0, 0, 1);

	for (unsigned int i = 0; i < array_size(tables) * array_size(rows) * 2; i++) {
		const afi_t afi = tables[i / 4].afi;
		const safi_t safi = tables[i / 4].safi;
		struct recipe longer = *recipe_of(rows[i / 2 % 2].longer);
		struct recipe shorter = *recipe_of(rows[i / 2 % 2].shorter);
		struct bgp_dest *dest = bgp_node_get(table, &the_prefix);
		const bool counts = safi == SAFI_UNICAST;
		enum bgp_path_selection_reason reason;
		struct bgp_path_info *l, *s;

		longer.attr = two;
		shorter.attr = i % 2 ? one : NULL;
		l = cook(dest, &longer);
		s = cook(dest, &shorter);
		if (better(counts ? green : bgp, l, s, afi, safi, &reason) == counts ||
		    better(counts ? green : bgp, s, l, afi, safi, &reason) != counts ||
		    reason != (counts ? bgp_path_selection_dpath : rows[i / 2 % 2].reason))
			bad("%s, %s and %s: %s", safi2str(safi), longer.name, shorter.name,
			    bgp_path_selection_reason2str(reason));
		path_drop(l);
		path_drop(s);
		bgp_dest_unlock_node(dest);
	}
	bgp_attr_unintern(&one);
	bgp_attr_unintern(&two);
	end("the domains count in the table of a tenant alone");
}

/* The paths of a MAC in the table of a VNI. */
struct mac_path {
	char name[80];
	/* 0: an IPv4 next hop, 1: IPv6, 2: IPv6 with a link-local one, 3: with one preferred to it */
	unsigned int family;
	unsigned int host;
	unsigned int neighbor;
	uint32_t seq;
	bool sticky;
	bool segment;
	bool proxy;
	bool local;
	/* the MAC of a path of an address, 0 for a path of the MAC itself */
	unsigned int mac;
	bool immutable;
	struct bgp_path_info *pi;
};

static struct mac_path macs[PATHS_MAX];
static unsigned int n_macs;

static void v6(struct in6_addr *address, const char *base, unsigned int host)
{
	assert(inet_pton(AF_INET6, base, address) == 1);
	address->s6_addr[15] = host;
}

static void mac_add(struct bgp_dest *dest, struct mac_path m)
{
	static const esi_t esi = { .val = { 3, 0, 1, 2, 3, 4, 5, 0, 0, 1 } };
	struct attr attr = {};
	struct peer *peer = m.local ? bgp->peer_self : ibgp[m.neighbor];

	assert(n_macs < array_size(macs));
	bgp_attr_default_set(&attr, bgp, BGP_ORIGIN_IGP);
	attr.nexthop.s_addr = INADDR_ANY;
	if (!m.family) {
		attr.nexthop.s_addr = htonl(0xc0000200 | m.host);
		attr.mp_nexthop_global_in = attr.nexthop;
		attr.mp_nexthop_len = BGP_ATTR_NHLEN_IPV4;
	} else {
		v6(&attr.mp_nexthop_global, "2001:db8::", m.host);
		v6(&attr.mp_nexthop_local, "fe80::", 9 - m.host);
		attr.mp_nexthop_len = m.family == 1 ? BGP_ATTR_NHLEN_IPV6_GLOBAL
						    : BGP_ATTR_NHLEN_IPV6_GLOBAL_AND_LL;
		if (m.family == 3)
			SET_FLAG(attr.nh_flags, BGP_ATTR_NH_MP_PREFER_GLOBAL);
	}
	if (m.seq)
		bgp_attr_set_mm_seqnum(&attr, m.seq);
	if (m.sticky)
		bgp_attr_set_evpn_flags(&attr, ATTR_EVPN_FLAG_STICKY);
	if (m.segment)
		bgp_attr_set_esi(&attr, &esi);
	if (m.proxy)
		bgp_attr_set_es_flags(&attr, ATTR_ES_PROXY_ADVERT);

	if (m.immutable)
		bgp_attr_set_evpn_flags(&attr, bgp_attr_get_evpn_flags(&attr) |
						       ATTR_EVPN_FLAG_ARP_ND |
						       ATTR_EVPN_FLAG_IMMUTABLE);

	snprintfrr(m.name, sizeof(m.name), "MAC %u, %s%s %u of %s %u, seq %u%s%s%s%s", m.mac,
		   m.local ? "local " : "",
		   m.family == 0   ? "IPv4"
		   : m.family == 1 ? "IPv6"
		   : m.family == 2 ? "IPv6 link-local"
				   : "IPv6 global preferred",
		   m.host, m.local ? "self" : "ibgp", m.neighbor + 1, m.seq,
		   m.sticky ? ", sticky" : "", m.segment ? ", segment" : "",
		   m.proxy ? ", proxy" : "", m.immutable ? ", immutable" : "");
	m.pi = info_make(ZEBRA_ROUTE_BGP, m.local ? BGP_ROUTE_STATIC : BGP_ROUTE_NORMAL, 0, peer,
			 bgp_attr_intern(&attr), dest);
	m.pi->addpath_rx_id = n_macs + 1;
	if (m.mac)
		bgp_evpn_path_info_extra_get(m.pi)->evpn->vni_info.mac.octet[5] = m.mac;
	bgp_dest_lock_node(dest);
	bgp_path_info_add(dest, m.pi);
	bgp_path_dest_selection_taken(dest);
	macs[n_macs++] = m;
}

static void macs_checked(const char *what, bool segment)
{
	struct bgp_path_info *pi[PATHS_MAX];
	const char *names[PATHS_MAX];
	unsigned int i, j;

	for (i = 0; i < n_macs; i++) {
		pi[i] = macs[i].pi;
		names[i] = macs[i].name;
	}
	for (i = 0; i < n_macs; i++)
		for (j = i; j < n_macs; j++) {
			int ij = bgp_path_info_nexthop_cmp(pi[i], pi[j]);
			int ji = bgp_path_info_nexthop_cmp(pi[j], pi[i]);

			if ((ij > 0) != (ji < 0) || (ij < 0) != (ji > 0))
				bad("the next hops of %s and %s: %d and %d", names[i], names[j],
				    ij, ji);
		}
	/*
	 * With a segment only two by two: a path of this router wins over any
	 * other one of its segment, but not over a higher sequence number of a
	 * third path.
	 */
	if (segment)
		for (i = 0; i < n_macs; i++)
			for (j = i + 1; j < n_macs; j++) {
				struct bgp_path_info *two[2] = { pi[i], pi[j] };
				const char *two_names[2] = { names[i], names[j] };

				ordered(what, bgp, two, two_names, 2, AFI_L2VPN, SAFI_EVPN);
			}
	else
		ordered(what, bgp, pi, names, n_macs, AFI_L2VPN, SAFI_EVPN);
	while (n_macs)
		path_drop(macs[--n_macs].pi);
	end(what);
}

static void mac_cases(void)
{
	static struct interface eth[2] = { { .name = "eth1", .ifindex = 7 },
					   { .name = "eth2", .ifindex = 3 } };
	struct bgp_table *vni = bgp_table_init(bgp, AFI_L2VPN, SAFI_EVPN);
	struct prefix_evpn evp = { .family = AF_EVPN, .prefixlen = EVPN_ROUTE_PREFIXLEN };
	struct bgp_dest *dest;
	unsigned int family, host, neighbor, i;

	vni->owner_selects = true;
	evp.prefix.route_type = BGP_EVPN_MAC_IP_ROUTE;
	evp.prefix.macip_addr.mac.octet[0] = 2;
	dest = bgp_node_get(vni, (struct prefix *)&evp);

	for (i = 0; i < 2; i++)
		ibgp[i]->ifp = &eth[i];
	for (family = 0; family < 4; family++)
		for (host = 1; host < 3; host++)
			for (neighbor = 0; neighbor < 2; neighbor++)
				mac_add(dest, (struct mac_path){ .family = family,
								 .host = host,
								 .neighbor = neighbor });
	for (i = 0; i < 4; i++)
		mac_add(dest, (struct mac_path){ .host = 1 + i % 2, .seq = 1, .sticky = i / 2 });
	mac_add(dest, (struct mac_path){ .host = 1, .sticky = true });
	/* the same again, told apart by its path identifier alone */
	mac_add(dest, (struct mac_path){ .host = 1 });
	macs_checked("the paths of a MAC", false);

	for (i = 0; i < 16; i++)
		mac_add(dest, (struct mac_path){ .host = 1 + i % 2,
						 .segment = true,
						 .local = i & 2,
						 .proxy = i & 4,
						 .seq = i / 8 });
	macs_checked("the paths of a MAC behind one segment, two by two", true);

	for (i = 0; i < 2; i++)
		ibgp[i]->ifp = NULL;
	bgp_dest_unlock_node(dest);
	bgp_table_unlock(vni);
}

/* What bgp_evpn_immutable_mark() does before a selection. */
static void addresses_marked(void)
{
	struct bgp_evpn_binding_path paths[PATHS_MAX] = {};
	unsigned int i;

	for (i = 0; i < n_macs; i++) {
		paths[i].mac = *evpn_type2_path_info_get_mac(macs[i].pi);
		paths[i].usable = true;
		paths[i].immutable = macs[i].immutable;
	}
	if (!bgp_evpn_binding_judge(paths, n_macs, true))
		bad("two MACs are bound, and no conflict");
	for (i = 0; i < n_macs; i++) {
		if (paths[i].bound != (macs[i].mac < 3))
			bad("%s is %sbound", macs[i].name, paths[i].bound ? "" : "not ");
		if (paths[i].bound)
			bgp_path_select_flags_set(macs[i].pi, BGP_PATH_EVPN_BOUND);
	}
}

static void address_cases(void)
{
	struct bgp_table *vni = bgp_table_init(bgp, AFI_L2VPN, SAFI_EVPN);
	struct prefix_evpn evp = { .family = AF_EVPN, .prefixlen = EVPN_ROUTE_PREFIXLEN };
	struct bgp_dest *dest;
	unsigned int i;

	vni->owner_selects = true;
	evp.prefix.route_type = BGP_EVPN_MAC_IP_ROUTE;
	SET_IPADDR_V4(&evp.prefix.macip_addr.ip);
	evp.prefix.macip_addr.ip.ipaddr_v4.s_addr = htonl(0x0a000001);
	dest = bgp_node_get(vni, (struct prefix *)&evp);
	/* MAC 1 and 2 are bound by their path with the lowest number, MAC 3 is not */
	for (i = 0; i < 24; i++)
		mac_add(dest, (struct mac_path){ .mac = 1 + i / 8,
						 .immutable = i == 0 || i == 8,
						 .host = 1 + i % 2,
						 .seq = i / 2 % 2,
						 .sticky = i / 4 % 2 });
	addresses_marked();
	macs_checked("the paths of an address, two MACs bound", false);
	bgp_dest_unlock_node(dest);
	bgp_table_unlock(vni);
}

/* A VNI with the bit that marks an MPLS label, one without, and no label at all. */
static const vni_t vnis[] = { 2234, 2236, 0 };

/* A path, and what its label field and the one of the route it comes from hold. */
struct labelled {
	const char *name;
	struct bgp_path_info *pi;
	/* the EVPN route it comes from, NULL: from no EVPN route */
	struct bgp_path_info *route;
	bool evpn; /* it forwards by EVPN: a VNI */
	bool mpls; /* an MPLS label */
};

static void label_set(struct bgp_path_info *pi, mpls_label_t label)
{
	struct bgp_labels labels = { .num_labels = label ? 1 : 0, .label = { label } };

	bgp_path_labels_set(pi->net, pi, &labels);
	bgp_path_dest_selection_taken(pi->net);
}

static void vni_set(const struct labelled *l, vni_t vni)
{
	mpls_label_t label = 0;

	vni2label(vni, &label);
	if (l->route)
		label_set(l->route, label);
	if (l->evpn)
		label_set(l->pi, label);
}

struct verdict {
	bool wins;
	int equal;
	enum bgp_path_selection_reason reason;
};

static struct verdict compare(const struct labelled *a, const struct labelled *b)
{
	struct verdict v = { .reason = bgp_path_selection_none };
	char buf[PREFIX2STR_BUFFER] = "";

	v.wins = bgp_path_info_cmp(green, a->pi, b->pi, &v.equal, NULL, false, buf, AFI_IP,
				   SAFI_UNICAST, &v.reason);
	return v;
}

/*
 * What a VNI in the label field changes in the verdict on two paths: nothing,
 * whatever its number is. An MPLS label keeps a path apart from one without.
 */
static void vni_pair(const char *where, const struct labelled *a, const struct labelled *b)
{
	struct verdict none, got;
	unsigned int i, k;

	vni_set(a, 0);
	vni_set(b, 0);
	none = compare(a, b);
	if (none.equal && a->mpls != b->mpls)
		bad("%s: %s and %s are equal, one of them has an MPLS label", where, a->name,
		    b->name);

	for (i = 0; i < array_size(vnis); i++)
		for (k = 0; k < array_size(vnis); k++) {
			vni_set(a, vnis[i]);
			vni_set(b, vnis[k]);
			got = compare(a, b);
			if (got.equal != none.equal)
				bad("%s: %s with VNI %u and %s with VNI %u: %s", where, a->name,
				    vnis[i], b->name, b->route ? vnis[k] : 0,
				    got.equal ? "equal" : "not equal");
			if (got.wins != none.wins || got.reason != none.reason)
				bad("%s: %s with VNI %u and %s with VNI %u: the %s wins (%s), without a label the %s (%s)",
				    where, a->name, vnis[i], b->name, b->route ? vnis[k] : 0,
				    got.wins ? "first" : "second",
				    bgp_path_selection_reason2str(got.reason),
				    none.wins ? "first" : "second",
				    bgp_path_selection_reason2str(none.reason));
		}
	vni_set(a, 0);
	vni_set(b, 0);
}

static void vni_cases(void)
{
	/* a copy out of another tenant that keeps the forwarding of its EVPN source */
	static const char *const kept = "the evpn route over BLUE";
	struct labelled l[PATHS_MAX] = {};
	struct bgp_dest *dest = bgp_node_get(table, &the_prefix);
	uint64_t flags = green->flags;
	unsigned int i, k, s, n_equal = 0, n_mpls = 0;
	mpls_label_t mpls = mpls_lse_encode(80, 0, 0, 1);

	bgp_set_valid_label(&mpls);
	for (i = 0; i < n_recipes; i++) {
		struct bgp_path_info *route;
		safi_t safi;

		l[i].name = recipes[i].name;
		l[i].pi = cook(dest, &recipes[i]);
		route = bgp_get_imported_bpi_ultimate(l[i].pi);
		safi = bgp_dest_table(route->net)->safi;
		if (safi == SAFI_EVPN)
			l[i].route = route;
		if (!strcmp(l[i].name, kept))
			l[i].pi->extra->vrfleak->evpn_forwarding = true;
		l[i].evpn = bgp_path_forwards_by_evpn(l[i].pi);
		/* the VPN copy of an EVPN route has one, as a route a VPN peer sent */
		l[i].mpls = !l[i].evpn && (safi == SAFI_EVPN || safi == SAFI_MPLS_VPN);
		if (l[i].mpls) {
			label_set(l[i].pi, mpls);
			n_mpls++;
		}
	}
	if (!n_mpls)
		bad("no path with an MPLS label");

	for (i = 0; i < n_recipes; i++)
		for (k = 0; k < array_size(vnis); k++) {
			vni_set(&l[i], vnis[k]);
			if (bgp_path_info_has_valid_label(l[i].pi) != l[i].mpls)
				bad("%s with VNI %u: %s", l[i].name, vnis[k],
				    l[i].mpls ? "no MPLS label" : "an MPLS label");
			vni_set(&l[i], 0);
		}
	end("a VNI is no MPLS label");

	for (s = 0; s < array_size(states); s++) {
		if (states[s].stale || states[s].stale_first || states[s].llgr)
			continue;
		green->flags = flags | states[s].bgp_flags;
		for (i = 0; i < n_recipes; i++)
			for (k = 0; l[i].evpn && k < n_recipes; k++) {
				if (k == i)
					continue;
				vni_pair(states[s].name, &l[i], &l[k]);
				n_equal += compare(&l[i], &l[k]).equal;
			}
	}
	green->flags = flags;
	if (!n_equal)
		bad("no two paths are equal");
	end("the number of a VNI and the order of two paths");

	for (i = 0; i < n_recipes; i++)
		path_drop(l[i].pi);
	bgp_dest_unlock_node(dest);
}

static struct peer *lookup(const char *address)
{
	union sockunion su;
	struct peer *peer;

	assert(!str2sockunion(address, &su));
	peer = peer_lookup(bgp, &su);
	assert(peer);
	return peer;
}

int main(void)
{
	static const char *const tree[] = {
		"{\"frr-vrf:vrf\":[{\"name\":\"default\",\"type\":\"shared\",",
		"\"frr-bgp:bgp\":{\"autonomous-system\":65001,\"router-id\":\"192.0.2.1\",",
		"\"neighbor\":[{\"address\":\"192.0.2.11\",\"remote-as\":65011},",
		"{\"address\":\"192.0.2.12\",\"remote-as\":65011},",
		"{\"address\":\"192.0.2.13\",\"remote-as\":65011},",
		"{\"address\":\"192.0.2.14\",\"remote-as\":65011},",
		"{\"address\":\"192.0.2.21\",\"remote-as\":65001},",
		"{\"address\":\"192.0.2.22\",\"remote-as\":65001}]}},",
		"{\"name\":\"BLUE\",\"type\":\"tenant\",\"linux-vrf\":\"BLUE\",",
		"\"frr-bgp:bgp\":{\"autonomous-system\":65001}},",
		"{\"name\":\"GREEN\",\"type\":\"tenant\",\"linux-vrf\":\"GREEN\",",
		"\"frr-bgp:bgp\":{\"autonomous-system\":65001}},",
		"{\"name\":\"RED\",\"type\":\"tenant\",\"linux-vrf\":\"RED\",",
		"\"frr-bgp:bgp\":{\"autonomous-system\":65001}}]}",
	};
	char text[2048] = "";
	struct attr attr = {};
	unsigned int i;

	for (i = 0; i < array_size(tree); i++)
		strlcat(text, tree[i], sizeof(text));
	model_process_startup();
	if (!model_committed(text)) {
		printf("the commit refused: %s\n", model_refusal());
		return 2;
	}
	bgp = bgp_get_default();
	blue = bgp_lookup_by_name("BLUE");
	green = bgp_lookup_by_name("GREEN");
	red = bgp_lookup_by_name("RED");
	assert(bgp && blue && green && red);
	ebgp[0] = lookup("192.0.2.11");
	ebgp[1] = lookup("192.0.2.12");
	oad[0] = lookup("192.0.2.13");
	oad[1] = lookup("192.0.2.14");
	ibgp[0] = lookup("192.0.2.21");
	ibgp[1] = lookup("192.0.2.22");
	for (i = 0; i < 2; i++)
		oad[i]->sub_sort = BGP_PEER_EBGP_OAD;
	state_set(&states[0]);

	table = bgp_table_init(green, AFI_IP, SAFI_UNICAST);
	table->owner_selects = true;
	bgp_attr_default_set(&attr, green, BGP_ORIGIN_IGP);
	equal_attr = bgp_attr_intern(&attr);
	recipes_make();

	choices_case();
	accept_own_case();
	domain_case();
	circle_case();
	length_case();
	other_tables_case();
	sharing_case();
	unicast_cases();
	mac_cases();
	address_cases();
	vni_cases();

	while (n_sources)
		path_drop(sources[--n_sources]);
	bgp_attr_unintern(&equal_attr);
	bgp_table_unlock(table);
	for (i = 0; i < 2; i++) {
		session(ebgp[i], 0, true);
		session(ibgp[i], 0, true);
		session(oad[i], 0, true);
		UNSET_FLAG(ebgp[i]->sflags, PEER_STATUS_NSF_WAIT);
		UNSET_FLAG(ibgp[i]->sflags, PEER_STATUS_NSF_WAIT);
		UNSET_FLAG(oad[i]->sflags, PEER_STATUS_NSF_WAIT);
		oad[i]->sub_sort = 0;
	}
	model_process_shutdown();
	return failed;
}
