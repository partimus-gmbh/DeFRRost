// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The copies of the MAC/IP routes of an address that has moved, where a tenant
 * selects among them (bgp_best_selection()).
 *
 * On a model bgpd with the tenants GREEN and RED. Leaves announce one address
 * to GREEN, each by a route distinguisher of its own. The copies are in a table
 * of GREEN, their copies in one of the VPN and the copies of those in one of
 * RED. In each of the three the routes of a set come in every order and go in
 * every order. After each step the paths in use, the best one and its
 * multipaths, are those that bgp_evpn_mobility_judge() calls up to date: its
 * own program says that this is the right answer.
 *
 * Then the newest route stays in the table and is not to be used: it is
 * invalid, its neighbor is gone, it is LLGR_STALE or unreachable (UPA). It
 * says nothing about the others then. And what is no MAC/IP route, or one of a
 * default gateway, is used beside them.
 *
 * Last a host of this node has the address in a bridge domain of GREEN. Where
 * its route is the newest and is what this node announces, no copy is in use. A
 * route that is beaten, waits, stands for a peer or is of another tenant changes
 * nothing. And the numbers of two tenants are not compared. Where the two import
 * from each other, a host that comes or goes is asked where its tenant's route has
 * a copy, once, and nowhere where that changes nothing.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "frrevent.h"
#include "memory.h"
#include "monotime.h"
#include "prefix.h"
#include "printfrr.h"
#include "workqueue.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_community.h"
#include "bgpd/bgp_copy.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_mobility.h"
#include "bgpd/bgp_evpn_outdated.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_mpath.h"
#include "bgpd/bgp_path.h"
#include "bgpd/bgp_rd.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_vpn_export.h"

#include "tests/bgpd/test_bgp_model_process.h"

#define LEAVES 4
#define LEVELS 3

static struct bgp *bgp, *tenants[2];
static struct peer *reflector[2];
static struct prefix host;
static int failed;
static char bad[512];

static const char *const level_names[LEVELS] = { "the tenant", "the VPN table",
						 "a tenant that imports from it" };

static void check(const char *what, unsigned int got, unsigned int want)
{
	size_t len = strlen(bad);

	if (got != want && len < sizeof(bad) - 160)
		snprintfrr(bad + len, sizeof(bad) - len, "  %s: in use are %x, not %x\n", what,
			   got, want);
}

static void end(const char *name, const char *where)
{
	printf("evpn outdated, %s, %s: %s\n%s", name, where, bad[0] ? "failed" : "OK", bad);
	failed |= bad[0] != '\0';
	bad[0] = '\0';
}

/* The route of a leaf. mac 0: an IP prefix route. */
struct leaf {
	uint8_t mac;
	uint8_t segment;
	uint32_t number;
	uint8_t flags;
	/* the neighbor that sent it */
	uint8_t neighbor;
	/* the tenant that imports it, where the copies are behind a leak */
	uint8_t tenant;
	/* its copies have the community LLGR_STALE */
	bool stale;
};

static struct attr *leaf_attr(const struct leaf *leaf, unsigned int i, bool llgr)
{
	esi_t esi = { .val = { 0, 1, [9] = leaf->segment } };
	struct attr attr = {}, *interned;

	bgp_attr_default_set(&attr, bgp, BGP_ORIGIN_IGP);
	attr.nexthop.s_addr = htonl(0xc0000265 + i);
	attr.mp_nexthop_global_in = attr.nexthop;
	attr.mp_nexthop_len = BGP_ATTR_NHLEN_IPV4;
	bgp_attr_set_mm_seqnum(&attr, leaf->number);
	if (leaf->flags)
		bgp_attr_set_evpn_flags(&attr, leaf->flags);
	if (leaf->segment)
		bgp_attr_set_esi(&attr, &esi);
	if (llgr)
		bgp_attr_set_community(&attr, community_str2com("llgr-stale"));
	interned = bgp_attr_intern(&attr);
	return interned;
}

static struct bgp_path_info *path_add(struct bgp_dest *dest, struct peer *peer, uint8_t sub_type,
				      struct attr *attr, struct bgp_path_info *parent,
				      enum bgp_copy_kind kind)
{
	struct bgp_path_info *pi = info_make(ZEBRA_ROUTE_BGP, sub_type, 0, peer, attr, dest);

	/* the destination is held once for each of its paths */
	bgp_dest_lock_node(dest);
	if (parent) {
		bgp_path_info_extra_get(pi)->vrfleak =
			XCALLOC(MTYPE_BGP_ROUTE_EXTRA_VRFLEAK,
				sizeof(struct bgp_path_info_extra_vrfleak));
		bgp_path_info_leak_parent_set(pi, parent, kind,
					      kind == BGP_COPY_VPN_EXPORT ? BGP_VPN_EXPORT_MPLS
									  : 0);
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

/* The leaves of a case with their routes, and one destination of each level. */
struct fabric {
	const struct leaf *leaves;
	unsigned int n;
	/* routes[level]: 0 the received one, else what the copies at level - 1 are copies of */
	struct bgp_path_info *routes[LEVELS][LEAVES];
	struct bgp_table *tables[LEVELS];
	struct bgp_dest *dests[LEVELS];
	struct bgp_path_info *copies[LEVELS][LEAVES];
};

static const struct prefix *leaf_prefix(const struct leaf *leaf, struct prefix_evpn *evp)
{
	*evp = (struct prefix_evpn){ .family = AF_EVPN, .prefixlen = EVPN_ROUTE_PREFIXLEN };
	if (!leaf->mac) {
		evp->prefix.route_type = BGP_EVPN_IP_PREFIX_ROUTE;
		evp->prefix.prefix_addr.ip_prefix_length = 32;
		SET_IPADDR_V4(&evp->prefix.prefix_addr.ip);
		evp->prefix.prefix_addr.ip.ipaddr_v4 = host.u.prefix4;
	} else {
		evp->prefix.route_type = BGP_EVPN_MAC_IP_ROUTE;
		evp->prefix.macip_addr.mac.octet[0] = 2;
		evp->prefix.macip_addr.mac.octet[5] = leaf->mac;
		SET_IPADDR_V4(&evp->prefix.macip_addr.ip);
		evp->prefix.macip_addr.ip.ipaddr_v4 = host.u.prefix4;
	}
	return (const struct prefix *)evp;
}

static struct bgp_dest *rd_dest(afi_t afi, safi_t safi, const struct prefix *p, unsigned int leaf)
{
	struct prefix_rd prd = {};
	char rd[32];

	snprintfrr(rd, sizeof(rd), "192.0.2.%u:%u", 101 + leaf, safi == SAFI_EVPN ? 1 : 2);
	assert(str2prefix_rd(rd, &prd));
	return bgp_afi_node_get(bgp->rib[afi][safi], afi, safi, p, &prd);
}

static struct bgp_path_info *source_add(struct bgp_dest *dest, struct peer *peer, uint8_t sub_type,
					struct attr *attr, struct bgp_path_info *parent,
					enum bgp_copy_kind kind)
{
	struct bgp_path_info *pi = path_add(dest, peer, sub_type, attr, parent, kind);

	bgp_dest_unlock_node(dest);
	return pi;
}

static void fabric_start(struct fabric *f, const struct leaf *leaves, unsigned int n)
{
	struct prefix_evpn evp;

	*f = (struct fabric){ .leaves = leaves, .n = n };
	f->tables[0] = bgp_table_init(tenants[0], AFI_IP, SAFI_UNICAST);
	f->tables[1] = bgp_table_init(bgp, AFI_IP, SAFI_MPLS_VPN);
	f->tables[2] = bgp_table_init(tenants[1], AFI_IP, SAFI_UNICAST);
	for (unsigned int level = 0; level < LEVELS; level++) {
		f->tables[level]->owner_selects = true;
		f->dests[level] = bgp_node_get(f->tables[level], &host);
	}
	for (unsigned int i = 0; i < n; i++) {
		struct peer *peer = reflector[leaves[i].neighbor];
		const struct prefix *p = leaf_prefix(&leaves[i], &evp);

		f->routes[0][i] = source_add(rd_dest(AFI_L2VPN, SAFI_EVPN, p, i), peer,
					     BGP_ROUTE_NORMAL, leaf_attr(&leaves[i], i, false),
					     NULL, 0);
		f->routes[1][i] =
			source_add(bgp_node_get(tenants[leaves[i].tenant]->rib[AFI_IP][SAFI_UNICAST],
						&host),
				   peer, BGP_ROUTE_IMPORTED, leaf_attr(&leaves[i], i, false),
				   f->routes[0][i], BGP_COPY_EVPN_IMPORT);
		f->routes[2][i] = source_add(rd_dest(AFI_IP, SAFI_MPLS_VPN, &host, i),
					     bgp->peer_self, BGP_ROUTE_IMPORTED,
					     leaf_attr(&leaves[i], i, false), f->routes[1][i],
					     BGP_COPY_VPN_EXPORT);
	}
}

static void come(struct fabric *f, unsigned int level, unsigned int i)
{
	static const enum bgp_copy_kind kinds[LEVELS] = { BGP_COPY_EVPN_IMPORT, BGP_COPY_VPN_EXPORT,
							  BGP_COPY_VRF_IMPORT };
	struct peer *peer = level == 0	 ? f->routes[0][i]->peer
			    : level == 1 ? bgp->peer_self
					 : tenants[1]->peer_self;

	f->copies[level][i] = path_add(f->dests[level], peer, BGP_ROUTE_IMPORTED,
				       leaf_attr(&f->leaves[i], i, f->leaves[i].stale),
				       f->routes[level][i], kinds[level]);
}

/* The selection at a level as its owner runs it: the paths in use, a bit for each leaf. */
static unsigned int selected(struct fabric *f, unsigned int level)
{
	struct bgp_maxpaths_cfg ways = { .maxpaths_ebgp = 8, .maxpaths_ibgp = 8 };
	struct bgp_dest *dest = f->dests[level];
	struct bgp_path_info_pair pair = {};
	struct bgp_path_info *pi, *next;
	unsigned int used = 0;

	bgp_best_selection(f->tables[level]->bgp, dest, &ways, &pair, AFI_IP,
			   f->tables[level]->safi);
	bgp_dest_select(dest, pair.new);
	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = next) {
		next = pi->next;
		if (CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
			path_drop(pi);
	}
	bgp_path_dest_selection_taken(dest);
	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
		for (unsigned int i = 0; i < f->n; i++)
			if (pi == f->copies[level][i] &&
			    (pi == pair.new || CHECK_FLAG(pi->flags, BGP_PATH_MULTIPATH)))
				used |= 1U << i;
	return used;
}

/* What bgp_process() does with a path that changed */
static void changed(struct bgp_path_info *pi)
{
	bgp_path_dest_selection_taken(pi->net);
	bgp_path_info_unsorted(pi->net, pi);
}

static void go(struct fabric *f, unsigned int level, unsigned int i)
{
	bgp_path_info_mark_for_delete(f->dests[level], f->copies[level][i]);
	changed(f->copies[level][i]);
	f->copies[level][i] = NULL;
}

static void fabric_end(struct fabric *f)
{
	for (unsigned int level = 0; level < LEVELS; level++) {
		for (unsigned int i = 0; i < f->n; i++)
			if (f->copies[level][i])
				go(f, level, i);
		selected(f, level);
		bgp_dest_unlock_node(f->dests[level]);
		bgp_table_unlock(f->tables[level]);
	}
	for (unsigned int level = LEVELS; level-- > 0;) {
		for (unsigned int i = 0; i < f->n; i++) {
			bgp_dest_lock_node(f->routes[level][i]->net);
			path_drop(f->routes[level][i]);
		}
	}
}

/* What the rule says of the leaves that are there: those up to date */
static unsigned int up_to_date(const struct fabric *f, unsigned int there)
{
	struct bgp_evpn_mobility_path paths[LEAVES] = {};
	unsigned int used = 0;

	for (unsigned int i = 0; i < f->n; i++) {
		const struct leaf *leaf = &f->leaves[i];

		if (!(there & (1U << i)))
			continue;
		paths[i].judged = leaf->mac && !(leaf->flags & ATTR_EVPN_FLAG_DEFAULT_GW);
		paths[i].mac.octet[5] = leaf->mac;
		paths[i].esi.val[9] = leaf->segment;
		paths[i].number = leaf->number;
		paths[i].is_static = leaf->flags & ATTR_EVPN_FLAG_STICKY;
		paths[i].immutable = leaf->flags & ATTR_EVPN_FLAG_IMMUTABLE;
	}
	bgp_evpn_mobility_judge(paths, f->n);
	for (unsigned int i = 0; i < f->n; i++)
		if ((there & (1U << i)) && !paths[i].outdated)
			used |= 1U << i;
	return used;
}

static bool next_order(unsigned int *order, unsigned int n)
{
	unsigned int i = n - 1, j = n - 1, was;

	while (i > 0 && order[i - 1] > order[i])
		i--;
	if (!i)
		return false;
	while (order[j] < order[i - 1])
		j--;
	was = order[i - 1];
	order[i - 1] = order[j];
	order[j] = was;
	for (j = n - 1; i < j; i++, j--) {
		was = order[i];
		order[i] = order[j];
		order[j] = was;
	}
	return true;
}

static void every_order(const char *name, const struct leaf *leaves, unsigned int n)
{
	struct fabric f;
	char what[160];

	fabric_start(&f, leaves, n);
	for (unsigned int level = 0; level < LEVELS; level++) {
		unsigned int in[LEAVES] = { 0, 1, 2, 3 };

		do {
			unsigned int out[LEAVES] = { 0, 1, 2, 3 };

			do {
				unsigned int there = 0;

				for (unsigned int i = 0; i < n; i++) {
					there |= 1U << in[i];
					come(&f, level, in[i]);
					snprintfrr(what, sizeof(what), "%s, %x came",
						   level_names[level], there);
					check(what, selected(&f, level), up_to_date(&f, there));
				}
				for (unsigned int i = 0; i < n; i++) {
					there &= ~(1U << out[i]);
					go(&f, level, out[i]);
					snprintfrr(what, sizeof(what), "%s, %x are left",
						   level_names[level], there);
					check(what, selected(&f, level), up_to_date(&f, there));
				}
			} while (next_order(out, n));
		} while (next_order(in, n));
		end(name, level_names[level]);
	}
	fabric_end(&f);
}

static void session(struct peer *peer, bool up)
{
	peer->connection->status = up ? Established : Idle;
}

/* The newest route is there and not to be used, by each way that has. */
static void unusable_cases(void)
{
	static const struct leaf leaves[] = {
		{ .mac = 1, .number = 1 },
		{ .mac = 1, .number = 1 },
		{ .mac = 1, .number = 2, .neighbor = 1 },
	};
	struct bgp_dest *dest;
	struct bgp_path_info *newest;
	struct fabric f;

	fabric_start(&f, leaves, array_size(leaves));
	dest = f.dests[0];
	for (unsigned int i = 0; i < array_size(leaves); i++)
		come(&f, 0, i);
	newest = f.copies[0][2];
	check("the newest route", selected(&f, 0), 4);

	bgp_path_info_unset_flag(dest, newest, BGP_PATH_VALID);
	changed(newest);
	check("the newest is invalid", selected(&f, 0), 3);
	bgp_path_info_set_flag(dest, newest, BGP_PATH_VALID);
	changed(newest);
	check("the newest is valid again", selected(&f, 0), 4);

	session(reflector[1], false);
	check("the neighbor of the newest is gone", selected(&f, 0), 3);
	session(reflector[1], true);
	bgp_path_info_unsorted(dest, newest);
	check("the neighbor of the newest is back", selected(&f, 0), 4);

	bgp_path_attr_set(dest, newest, leaf_attr(&leaves[2], 2, true), BGP_PATH_ATTR_SET_ROUTE);
	changed(newest);
	check("the newest is LLGR_STALE", selected(&f, 0), 3);
	bgp_path_attr_set(dest, newest, leaf_attr(&leaves[2], 2, false), BGP_PATH_ATTR_SET_ROUTE);
	changed(newest);
	check("the newest is fresh again", selected(&f, 0), 4);

	bgp_path_info_set_flag(dest, newest, BGP_PATH_UPA);
	changed(newest);
	check("the newest is unreachable", selected(&f, 0), 3);
	bgp_path_info_unset_flag(dest, newest, BGP_PATH_UPA);
	changed(newest);
	fabric_end(&f);
	end("a route that cannot be used says nothing", level_names[0]);
}

/* The first route gets a higher number where it is, and a third leaf the number of the second. */
static void changes_case(void)
{
	static const struct leaf leaves[] = {
		{ .mac = 1, .number = 1 },
		{ .mac = 1, .number = 2 },
	};
	static const struct leaf later = { .mac = 1, .number = 3 },
				 same = { .mac = 1, .number = 2 };
	struct bgp_dest *dest;
	struct fabric f;

	fabric_start(&f, leaves, array_size(leaves));
	dest = f.dests[0];
	come(&f, 0, 0);
	come(&f, 0, 1);
	check("it moved to the second leaf", selected(&f, 0), 2);
	bgp_path_attr_set(dest, f.copies[0][0], leaf_attr(&later, 0, false),
			  BGP_PATH_ATTR_SET_ROUTE);
	changed(f.copies[0][0]);
	check("it moved back", selected(&f, 0), 1);
	bgp_path_attr_set(dest, f.copies[0][0], leaf_attr(&same, 0, false),
			  BGP_PATH_ATTR_SET_ROUTE);
	changed(f.copies[0][0]);
	check("both have one number", selected(&f, 0), 3);
	fabric_end(&f);
	end("a route changes its number", level_names[0]);
}

/* This node's own host with the address, in a bridge domain that is linked to a tenant. */
static struct evpn_evi own_evi;
static struct evpn_bd own_bd = { .evi = &own_evi };
static struct bgp_path_info *own;

static void own_says(uint32_t number, uint16_t es_flags)
{
	struct attr attr = {};

	bgp_attr_default_set(&attr, bgp, BGP_ORIGIN_IGP);
	bgp_attr_set_mm_seqnum(&attr, number);
	if (es_flags)
		bgp_attr_set_es_flags(&attr, es_flags);
	bgp_path_attr_set(own->net, own, bgp_attr_intern(&attr), BGP_PATH_ATTR_SET_ROUTE);
	bgp_path_dest_selection_taken(own->net);
}

static void own_start(void)
{
	const struct leaf leaf = { .mac = 1 };
	struct prefix_evpn evp;
	struct bgp_dest *dest;

	leaf_prefix(&leaf, &evp);
	memset(&evp.prefix.macip_addr.mac, 0, ETH_ALEN);
	own_bd.vni = 100;
	/* the number of its automatic RD */
	own_evi.rd_id = 7;
	own_bd.ip_table = bgp_table_init(bgp, AFI_L2VPN, SAFI_EVPN);
	own_bd.ip_table->owner_selects = true;
	dest = bgp_node_get(own_bd.ip_table, (const struct prefix *)&evp);
	own = path_add(dest, bgp->peer_self, BGP_ROUTE_STATIC, leaf_attr(&leaf, 0, false), NULL, 0);
	bgp_dest_unlock_node(dest);
	bgp_evpn_path_info_extra_get(own)->evpn->vni_info.mac.octet[0] = 2;
	bgp_evpn_path_info_extra_get(own)->evpn->vni_info.mac.octet[5] = 1;
	listnode_add(tenants[0]->l2vnis, &own_bd);
}

static void own_end(void)
{
	struct bgp_dest *dest = own->net;

	bgp_dest_select(dest, NULL);
	bgp_dest_lock_node(dest);
	path_drop(own);
	listnode_delete(tenants[0]->l2vnis, &own_bd);
	bgp_table_unlock(own_bd.ip_table);
}

static void own_cases(void)
{
	static const struct leaf leaves[] = {
		{ .mac = 1, .number = 1 },
		{ .mac = 1, .number = 2 },
	};
	struct bgp_dest *host_dest;
	struct fabric f;

	own_start();
	host_dest = own->net;
	fabric_start(&f, leaves, array_size(leaves));
	for (unsigned int level = 0; level < LEVELS; level++) {
		bgp_dest_select(host_dest, NULL);
		own_says(3, 0);
		come(&f, level, 0);
		come(&f, level, 1);
		check("the own route is beaten", selected(&f, level), 2);
		bgp_dest_select(host_dest, own);
		check("the own route is the newest", selected(&f, level), 0);
		check("the same is asked again", selected(&f, level), 0);
		go(&f, level, 1);
		check("the own route is newer than the one left", selected(&f, level), 0);
		come(&f, level, 1);
		check("an older route comes", selected(&f, level), 0);
		own_says(2, 0);
		check("a route has the number of the own one", selected(&f, level), 2);
		own_says(1, 0);
		check("a route is newer than the own one", selected(&f, level), 2);
		own_says(3, ATTR_ES_PROXY_ADVERT);
		check("the own route stands for a peer's", selected(&f, level), 2);
		own_says(3, 0);
		check("it is this node's again", selected(&f, level), 0);
		SET_FLAG(host_dest->flags, BGP_NODE_SELECT_DEFER);
		check("the selection of the host waits", selected(&f, level), 2);
		UNSET_FLAG(host_dest->flags, BGP_NODE_SELECT_DEFER);
		check("it waits no more", selected(&f, level), 0);
		own_evi.rd_id = 0;
		check("the bridge domain has no RD", selected(&f, level), 2);
		own_evi.rd_id = 7;
		check("it has one again", selected(&f, level), 0);
		listnode_delete(tenants[0]->l2vnis, &own_bd);
		listnode_add(tenants[1]->l2vnis, &own_bd);
		check("the host is another tenant's", selected(&f, level), 2);
		listnode_delete(tenants[1]->l2vnis, &own_bd);
		listnode_add(tenants[0]->l2vnis, &own_bd);
		check("it is the tenant's again", selected(&f, level), 0);
		bgp_dest_select(host_dest, NULL);
		check("the host has gone", selected(&f, level), 2);
		end("the own host has the address", level_names[level]);
	}
	fabric_end(&f);
	own_end();
}

/*
 * A path that is kept as the last choice alone. Beside this node's own host it leads
 * away from it, whatever it is of. Where the host is another tenant's, it is there.
 */
static void last_choice_cases(void)
{
	static const struct leaf leaves[] = {
		{ .mac = 1, .number = 1 },
		{ .mac = 1, .number = 2, .stale = true },
		{ .stale = true },
		{ .mac = 1, .number = 1, .tenant = 1, .stale = true },
	};
	struct bgp_path_info *unreachable;
	struct bgp_dest *host_dest;
	struct fabric f;

	own_start();
	host_dest = own->net;
	own_says(3, 0);
	fabric_start(&f, leaves, array_size(leaves));
	for (unsigned int level = 0; level < LEVELS; level++) {
		bgp_dest_select(host_dest, NULL);
		come(&f, level, 1);
		check("a stale route alone", selected(&f, level), 2);
		bgp_dest_select(host_dest, own);
		check("a stale route and the host is here", selected(&f, level), 0);
		come(&f, level, 0);
		check("an older route comes to it", selected(&f, level), 0);
		go(&f, level, 1);
		come(&f, level, 2);
		check("a stale IP prefix route", selected(&f, level), 0);
		go(&f, level, 0);
		check("a stale IP prefix route alone", selected(&f, level), 0);
		bgp_dest_select(host_dest, NULL);
		check("the host has gone", selected(&f, level), 4);
		go(&f, level, 2);
		come(&f, level, 0);
		unreachable = f.copies[level][0];
		bgp_path_info_set_flag(f.dests[level], unreachable, BGP_PATH_UPA);
		changed(unreachable);
		check("an unreachable one alone", selected(&f, level), 1);
		bgp_dest_select(host_dest, own);
		check("an unreachable one and the host is here", selected(&f, level), 0);
		bgp_path_info_unset_flag(f.dests[level], unreachable, BGP_PATH_UPA);
		changed(unreachable);
		/* the level of the tenant itself has no route of another one */
		if (level) {
			come(&f, level, 3);
			check("a stale route of another tenant", selected(&f, level), 8);
		}
		end("the last choice", level_names[level]);
	}
	fabric_end(&f);
	own_end();
}

/* Behind a leak the copies of two tenants meet: each has its own newest one. */
static void tenants_case(void)
{
	static const struct leaf leaves[] = {
		{ .mac = 1, .number = 1 },
		{ .mac = 1, .number = 5 },
		{ .mac = 1, .number = 2, .tenant = 1 },
	};
	struct fabric f;

	own_start();
	fabric_start(&f, leaves, array_size(leaves));
	for (unsigned int level = 1; level < LEVELS; level++) {
		bgp_dest_select(own->net, NULL);
		for (unsigned int i = 0; i < array_size(leaves); i++)
			come(&f, level, i);
		check("two tenants", selected(&f, level), 6);
		own_says(9, 0);
		bgp_dest_select(own->net, own);
		check("one of them has the host here", selected(&f, level), 4);
		end("two tenants are not compared", level_names[level]);
	}
	fabric_end(&f);
	own_end();
}

/* The processing of every instance, until no destination waits */
static void run_queues(void)
{
	struct event ev = { .master = bm->master, .yield = ULONG_MAX };
	struct listnode *node;
	struct bgp *instance;
	bool ran;

	monotime(&ev.real);
	do {
		ran = false;
		for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, instance)) {
			if (!instance->process_queue || work_queue_empty(instance->process_queue))
				continue;
			ev.arg = instance->process_queue;
			work_queue_run(&ev);
			ran = true;
		}
	} while (ran);
}

/* Two tenants that import from each other, each with a route of its own for the address */
struct both {
	struct fabric f;
	/* imports[i]: the copy of leaf i's route in the other tenant */
	struct bgp_path_info *imports[2];
	/* by tenant, the destination in its table and that of its export */
	struct bgp_dest *unicast[2], *vpn[2];
};

/* The places that wait for a selection, a bit each: GREEN, RED, the export of GREEN and of RED */
static unsigned int waiting(const struct both *b)
{
	unsigned int got = 0;

	for (unsigned int i = 0; i < 2; i++) {
		if (CHECK_FLAG(b->unicast[i]->flags, BGP_NODE_PROCESS_SCHEDULED))
			got |= 1U << i;
		if (CHECK_FLAG(b->vpn[i]->flags, BGP_NODE_PROCESS_SCHEDULED))
			got |= 4U << i;
	}
	return got;
}

/* The places where a copy of leaf i's route is outdated, in the order of waiting() */
static unsigned int outdated_in(const struct both *b, unsigned int i)
{
	const struct bgp_path_info *here = b->f.routes[1][i];
	unsigned int got = 0;

	if (bgp_evpn_outdated(here))
		got |= 1U << i;
	if (bgp_evpn_outdated(b->imports[i]))
		got |= 1U << !i;
	if (bgp_evpn_outdated(b->f.routes[2][i]))
		got |= 4U << i;
	return got;
}

static void both_start(struct both *b, const struct leaf *leaves)
{
	fabric_start(&b->f, leaves, 2);
	for (unsigned int i = 0; i < 2; i++) {
		b->unicast[i] = b->f.routes[1][i]->net;
		b->vpn[i] = b->f.routes[2][i]->net;
	}
	for (unsigned int i = 0; i < 2; i++)
		b->imports[i] = path_add(b->unicast[!i], tenants[!i]->peer_self,
					 BGP_ROUTE_IMPORTED, leaf_attr(&leaves[i], i, false),
					 b->f.routes[2][i], BGP_COPY_VRF_IMPORT);
	for (unsigned int i = 0; i < 2; i++) {
		bgp_process(tenants[i], b->unicast[i], NULL, AFI_IP, SAFI_UNICAST);
		bgp_process(bgp, b->vpn[i], NULL, AFI_IP, SAFI_MPLS_VPN);
	}
	run_queues();
}

static void both_end(struct both *b)
{
	for (unsigned int i = 0; i < 2; i++) {
		bgp_dest_select(b->unicast[i], NULL);
		bgp_dest_select(b->vpn[i], NULL);
	}
	for (unsigned int i = 0; i < 2; i++)
		path_drop(b->imports[i]);
	fabric_end(&b->f);
}

/*
 * The host of one tenant comes here and goes. Selected again are its destination and
 * those of the copies of its route, each where the event changes what is outdated, and
 * the route of the other tenant is asked nowhere.
 */
static void both_ways_case(void)
{
	static const struct leaf leaves[] = {
		{ .mac = 1, .number = 1 },
		{ .mac = 1, .number = 1, .tenant = 1 },
	};
	const struct prefix_evpn *evp;
	struct bgp_dest *host_dest;
	struct both b;

	own_start();
	own_says(3, 0);
	host_dest = own->net;
	evp = (const struct prefix_evpn *)bgp_dest_get_prefix(host_dest);
	both_start(&b, leaves);
	for (unsigned int i = 0; i < 2; i++) {
		const unsigned int places = 3 | 4U << i;

		if (i) {
			listnode_delete(tenants[0]->l2vnis, &own_bd);
			listnode_add(tenants[1]->l2vnis, &own_bd);
		}
		bgp_evpn_outdated_host_changed(tenants[i], evp);
		check("a host that is not selected", waiting(&b), 0);
		bgp_dest_select(host_dest, own);
		bgp_evpn_outdated_host_changed(tenants[i], evp);
		check("the host comes", waiting(&b), places);
		run_queues();
		check("its tenant's route is outdated", outdated_in(&b, i), places);
		check("the other tenant's route is not", outdated_in(&b, !i), 0);
		bgp_evpn_outdated_host_changed(tenants[i], evp);
		check("the host comes again", waiting(&b), 0);
		own_says(4, 0);
		bgp_evpn_outdated_host_changed(tenants[i], evp);
		check("it has a higher number", waiting(&b), 0);
		own_says(1, 0);
		bgp_evpn_outdated_host_changed(tenants[i], evp);
		check("it has the number of the route", waiting(&b), places);
		run_queues();
		check("no route is outdated", outdated_in(&b, i) | outdated_in(&b, !i), 0);
		own_says(3, 0);
		bgp_evpn_outdated_host_changed(tenants[i], evp);
		check("it has a higher one again", waiting(&b), places);
		run_queues();
		bgp_dest_select(host_dest, NULL);
		bgp_evpn_outdated_host_changed(tenants[i], evp);
		check("the host goes", waiting(&b), places);
		run_queues();
		check("no route is outdated behind it", outdated_in(&b, i) | outdated_in(&b, !i),
		      0);
		bgp_evpn_outdated_host_changed(tenants[i], evp);
		check("the host goes again", waiting(&b), 0);
	}
	listnode_delete(tenants[1]->l2vnis, &own_bd);
	listnode_add(tenants[0]->l2vnis, &own_bd);
	both_end(&b);
	own_end();
	end("two tenants import from each other", "each of them");
}

int main(void)
{
	static const char *const tree[] = {
		"{\"frr-vrf:vrf\":[{\"name\":\"default\",\"type\":\"shared\",",
		"\"frr-bgp:bgp\":{\"autonomous-system\":65001,\"router-id\":\"192.0.2.1\",",
		"\"neighbor\":[{\"address\":\"192.0.2.21\",\"remote-as\":65001},",
		"{\"address\":\"192.0.2.22\",\"remote-as\":65001}]}},",
		"{\"name\":\"GREEN\",\"type\":\"tenant\",\"linux-vrf\":\"GREEN\",",
		"\"frr-bgp:bgp\":{\"autonomous-system\":65001}},",
		"{\"name\":\"RED\",\"type\":\"tenant\",\"linux-vrf\":\"RED\",",
		"\"frr-bgp:bgp\":{\"autonomous-system\":65001}}]}",
	};
	char text[2048] = "";
	static const struct leaf moved[] = {
		{ .mac = 1, .number = 1 },
		{ .mac = 1, .number = 3 },
		{ .mac = 1, .number = 2 },
		{ .mac = 1, .number = 3 },
	};
	static const struct leaf segments[] = {
		{ .mac = 1, .number = 1, .segment = 1 },
		{ .mac = 1, .number = 3, .segment = 1 },
		{ .mac = 1, .number = 2 },
		{ .mac = 1, .number = 2, .segment = 2 },
	};
	static const struct leaf fixed[] = {
		{ .mac = 1, .flags = ATTR_EVPN_FLAG_STICKY },
		{ .mac = 1, .number = 5 },
		{ .mac = 1, .flags = ATTR_EVPN_FLAG_STICKY },
		{ .mac = 1, .number = 6, .flags = ATTR_EVPN_FLAG_DEFAULT_GW },
	};
	static const struct leaf macs[] = {
		{ .mac = 1, .number = 32 },
		{ .mac = 2, .number = 0 },
		{ .mac = 3, .number = 33 },
		{ .mac = 4, .number = 1, .flags = ATTR_EVPN_FLAG_IMMUTABLE },
	};
	static const struct leaf others[] = {
		{ .mac = 1, .number = 1 },
		{ .number = 9 },
		{ .mac = 1, .number = 2 },
	};
	union sockunion su[2];

	for (size_t i = 0; i < array_size(tree); i++)
		strlcat(text, tree[i], sizeof(text));
	model_process_startup();
	if (!model_committed(text)) {
		printf("the commit refused: %s\n", model_refusal());
		return 2;
	}
	bgp = bgp_get_default();
	tenants[0] = bgp_lookup_by_name("GREEN");
	tenants[1] = bgp_lookup_by_name("RED");
	assert(bgp && tenants[0] && tenants[1]);
	for (unsigned int i = 0; i < 2; i++) {
		assert(!str2sockunion(i ? "192.0.2.22" : "192.0.2.21", &su[i]));
		reflector[i] = peer_lookup(bgp, &su[i]);
		assert(reflector[i]);
		reflector[i]->remote_id.s_addr = htonl(0x0a000001);
		reflector[i]->connection->su_remote = sockunion_dup(&su[i]);
		session(reflector[i], true);
	}
	str2prefix("10.9.0.1/32", &host);

	every_order("the newest routes alone are used", moved, array_size(moved));
	every_order("the leaves of a segment stay together", segments, array_size(segments));
	every_order("static ones first, a default gateway is not judged", fixed, array_size(fixed));
	every_order("the routes of several MACs", macs, array_size(macs));
	every_order("an IP prefix route is not judged", others, array_size(others));
	unusable_cases();
	changes_case();
	own_cases();
	last_choice_cases();
	tenants_case();
	both_ways_case();

	for (unsigned int i = 0; i < 2; i++) {
		session(reflector[i], false);
		sockunion_free(reflector[i]->connection->su_remote);
		reflector[i]->connection->su_remote = NULL;
	}
	model_process_shutdown();
	return failed;
}
