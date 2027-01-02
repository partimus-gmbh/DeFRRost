// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The rules of frr-static that read the configuration alone. mgmtd runs
 * them on every commit that changes frr-static or the Linux VRF of a vrf,
 * before any backend sees it.
 *
 * - The outer source of SRv6 is a unicast address other than ::1.
 * - A blackhole is an ECMP set of its own: a next hop that forwards in its
 *   table, distance and metric is refused (static_plan_mixed()).
 * - The routes whose monitored gateways are one BFD session agree on its
 *   profile, and no two monitored gateways are tuples that bfdd can find
 *   as one session without being one tuple (static_plan_bfd_pair()),
 *   across the routes of every vrf whose next hops are in the same Linux
 *   VRF.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/bfd_key.h"
#include "lib/vrf.h"
#include "lib/memory.h"
#include "lib/northbound.h"
#include "lib/printfrr.h"
#include "lib/yang.h"

#include "staticd/static_model_rules.h"

static bool schema_is(const struct lyd_node *node, const char *name)
{
	return node->schema && !strcmp(node->schema->name, name);
}

static bool is_route(const struct lyd_node *node)
{
	return schema_is(node, "route") || schema_is(node, "source-specific-route") ||
	       schema_is(node, "multicast-route");
}

/* The first route entry at or after node among its siblings, the routes of tables included. */
static const struct lyd_node *route_from(const struct lyd_node *node)
{
	const struct lyd_node *route;

	for (; node; node = node->next) {
		if (is_route(node))
			return node;
		if (schema_is(node, "table")) {
			route = route_from(lyd_child(node));
			if (route)
				return route;
		}
	}
	return NULL;
}

const struct lyd_node *static_model_route_next(const struct lyd_node *routes,
					       const struct lyd_node *prev)
{
	const struct lyd_node *route, *parent;

	if (!routes)
		return NULL;
	if (!prev)
		return route_from(lyd_child(routes));
	route = route_from(prev->next);
	if (route)
		return route;
	parent = lyd_parent(prev);
	/* the last route of a table: the routes after the table */
	if (parent && parent != routes)
		return route_from(parent->next);
	return NULL;
}

/* Whether node is an entry of /frr-vrf:vrf. */
static bool is_vrf_entry(const struct lyd_node *node)
{
	return schema_is(node, "vrf") && !lyd_parent(node) &&
	       !strcmp(node->schema->module->name, "frr-vrf");
}

const struct lyd_node *static_model_vrf_next(const struct lyd_node *root,
					     const struct lyd_node *prev)
{
	const struct lyd_node *node;

	if (prev) {
		node = prev->next;
	} else {
		node = root;
		while (node && lyd_parent(node))
			node = lyd_parent(node);
		node = node ? lyd_first_sibling(node) : NULL;
	}
	for (; node; node = node->next)
		if (is_vrf_entry(node))
			return node;
	return NULL;
}

const struct lyd_node *static_model_routes(const struct lyd_node *vrf)
{
	return yang_dnode_get(vrf, "frr-static:static-routes");
}

/* The outer source of SRv6 of a next hop of route. */
static int encap_source_check(const struct lyd_node *route, char *errmsg, size_t errmsg_len)
{
	const struct lyd_node *nh, *src;
	char path[XPATH_MAXLEN];
	struct in6_addr addr;

	LY_LIST_FOR (lyd_child(route), nh) {
		src = yang_dnode_get(nh, "srv6/encap-source");
		if (!src)
			continue;
		yang_dnode_get_ipv6(&addr, src, NULL);
		if (!IN6_IS_ADDR_UNSPECIFIED(&addr) && !IN6_IS_ADDR_LOOPBACK(&addr) &&
		    !IN6_IS_ADDR_MULTICAST(&addr))
			continue;
		yang_dnode_get_path(src, path, sizeof(path));
		snprintfrr(errmsg, errmsg_len,
			   "%s: the outer source of SRv6 is a unicast address other than ::1, not %s",
			   path, yang_dnode_get_string(src, NULL));
		return NB_ERR_VALIDATION;
	}
	return NB_OK;
}

/* The entry of /frr-vrf:vrf of node, a node below it. */
static const struct lyd_node *vrf_of(const struct lyd_node *node)
{
	while (node && !is_vrf_entry(node))
		node = lyd_parent(node);
	return node;
}

size_t static_model_nh_count(const struct lyd_node *route)
{
	const struct lyd_node *child;
	size_t n = 0;

	LY_LIST_FOR (lyd_child(route), child)
		n += schema_is(child, "blackhole") || schema_is(child, "gateway") ||
		     schema_is(child, "gateway-on-interface") || schema_is(child, "interface");
	return n;
}

/* What every next hop carries: its set, its tag. */
static void read_path(const struct lyd_node *node, struct static_plan_nh *nh)
{
	nh->distance = yang_dnode_exists(node, "distance") ? yang_dnode_get_uint8(node, "distance")
							   : 1;
	nh->metric = yang_dnode_exists(node, "metric") ? yang_dnode_get_uint32(node, "metric") : 0;
	nh->tag = yang_dnode_exists(node, "tag") ? yang_dnode_get_uint32(node, "tag") : 0;
}

/* What a next hop that forwards carries: its VRF, weight, labels and SRv6. */
static void read_forwarding(const struct lyd_node *node, const char *vrf, struct static_plan_nh *nh)
{
	const struct lyd_node *child, *srv6 = yang_dnode_get(node, "srv6");
	const struct lyd_node *leak;

	read_path(node, nh);
	strlcpy(nh->vrf, vrf, sizeof(nh->vrf));
	if (yang_dnode_exists(node, "vrf")) {
		leak = yang_dnode_getf(node, STATIC_MODEL_VRF "[name=%pSX]",
				       yang_dnode_get_string(node, "vrf"));
		/* the leafref keeps the target; a tree not validated yet may lack it */
		if (leak)
			strlcpy(nh->vrf, vrf_model_linux_vrf(leak, NULL), sizeof(nh->vrf));
	}
	if (yang_dnode_exists(node, "weight"))
		nh->weight = yang_dnode_get_uint16(node, "weight");
	if (yang_dnode_exists(node, "color"))
		nh->color = yang_dnode_get_uint32(node, "color");
	LY_LIST_FOR (lyd_child(node), child)
		if (schema_is(child, "label") && nh->num_labels < MPLS_MAX_LABELS)
			nh->labels[nh->num_labels++] = yang_dnode_get_uint32(child, NULL);
	if (!srv6)
		return;
	LY_LIST_FOR (lyd_child(srv6), child)
		if (schema_is(child, "segment") && nh->num_segs < SRV6_MAX_SIDS)
			yang_dnode_get_ipv6(&nh->segs[nh->num_segs++], child, NULL);
	nh->encap_behavior = yang_dnode_exists(srv6, "encap-behavior") &&
					     !strcmp(yang_dnode_get_string(srv6, "encap-behavior"),
						     "h-encaps-red")
				     ? SRV6_HEADEND_BEHAVIOR_H_ENCAPS_RED
				     : SRV6_HEADEND_BEHAVIOR_H_ENCAPS;
	if (yang_dnode_exists(srv6, "encap-source"))
		yang_dnode_get_ipv6(&nh->encap_source, srv6, "encap-source");
}

/* The BFD monitoring of gw, a gateway entry, into bfd. */
static void read_bfd(const struct lyd_node *gw, struct static_plan_bfd *bfd)
{
	const struct lyd_node *node = yang_dnode_get(gw, "bfd");

	memset(bfd, 0, sizeof(*bfd));
	if (!node)
		return;
	bfd->on = true;
	bfd->multi_hop = yang_dnode_exists(node, "multi-hop") &&
			 yang_dnode_get_bool(node, "multi-hop");
	if (yang_dnode_exists(node, "source-address")) {
		bfd->has_source = true;
		yang_dnode_get_ip(&bfd->source, node, "source-address");
	}
	if (yang_dnode_exists(node, "profile"))
		strlcpy(bfd->profile, yang_dnode_get_string(node, "profile"), sizeof(bfd->profile));
}

size_t static_model_read(const struct lyd_node *route, struct static_plan_nh *nhs)
{
	const struct lyd_node *parent = lyd_parent(route), *child;
	const char *vrf = vrf_model_linux_vrf(vrf_of(route), NULL);
	uint32_t table = schema_is(parent, "table") ? yang_dnode_get_uint32(parent, "id") : 0;
	size_t n = 0;

	LY_LIST_FOR (lyd_child(route), child) {
		struct static_plan_nh *nh = &nhs[n];

		memset(nh, 0, sizeof(*nh));
		nh->table = table;
		if (schema_is(child, "blackhole")) {
			nh->kind = STATIC_PLAN_BLACKHOLE;
			read_path(child, nh);
			strlcpy(nh->vrf, vrf, sizeof(nh->vrf));
			nh->drop = yang_dnode_exists(child, "action") &&
						   !strcmp(yang_dnode_get_string(child, "action"),
							   "reject")
					   ? STATIC_PLAN_REJECT
					   : STATIC_PLAN_DISCARD;
		} else if (schema_is(child, "gateway")) {
			nh->kind = STATIC_PLAN_GATEWAY;
			yang_dnode_get_ip(&nh->addr, child, "address");
			read_forwarding(child, vrf, nh);
			read_bfd(child, &nh->bfd);
		} else if (schema_is(child, "gateway-on-interface")) {
			nh->kind = STATIC_PLAN_GATEWAY_IF;
			yang_dnode_get_ip(&nh->addr, child, "address");
			strlcpy(nh->ifname, yang_dnode_get_string(child, "interface"),
				sizeof(nh->ifname));
			nh->onlink = yang_dnode_exists(child, "onlink") &&
				     yang_dnode_get_bool(child, "onlink");
			read_forwarding(child, vrf, nh);
			read_bfd(child, &nh->bfd);
		} else if (schema_is(child, "interface")) {
			nh->kind = STATIC_PLAN_INTERFACE;
			strlcpy(nh->ifname, yang_dnode_get_string(child, "name"),
				sizeof(nh->ifname));
			read_forwarding(child, vrf, nh);
		} else {
			continue;
		}
		n++;
	}
	return n;
}

/* The next hops of a route as staticd plans them, with room for their sets. */
struct route_nhs {
	struct static_plan_nh *nhs;
	struct static_plan_path *paths;
	size_t *idx;
	size_t size, count;
};

/* The next hops of route into r. */
static void route_read(struct route_nhs *r, const struct lyd_node *route)
{
	size_t n = static_model_nh_count(route);

	if (n > r->size) {
		r->size = n;
		r->nhs = XREALLOC(MTYPE_TMP, r->nhs, n * sizeof(*r->nhs));
		r->paths = XREALLOC(MTYPE_TMP, r->paths, n * sizeof(*r->paths));
		r->idx = XREALLOC(MTYPE_TMP, r->idx, n * sizeof(*r->idx));
	}
	r->count = static_model_read(route, r->nhs);
}

static void route_nhs_free(struct route_nhs *r)
{
	XFREE(MTYPE_TMP, r->nhs);
	XFREE(MTYPE_TMP, r->paths);
	XFREE(MTYPE_TMP, r->idx);
}

/* A blackhole is an ECMP set of its own: a set with a forwarding next hop beside it is refused. */
static int blackhole_check(const struct lyd_node *route, struct route_nhs *r, char *errmsg,
			   size_t errmsg_len)
{
	const struct static_plan_path *mixed;
	char path[XPATH_MAXLEN];

	mixed = static_plan_mixed(r->paths, static_plan_paths(r->nhs, r->count, r->paths, r->idx));
	if (!mixed)
		return NB_OK;
	yang_dnode_get_path(route, path, sizeof(path));
	snprintfrr(errmsg, errmsg_len,
		   "%s: the blackhole and a next hop that forwards share distance %u and metric %u: a blackhole is an ECMP set of its own",
		   path, mixed->distance, mixed->metric);
	return NB_ERR_VALIDATION;
}

/* A monitored gateway of frr-static: its next hop, its route and its key. */
struct monitored {
	struct static_plan_nh nh;
	const struct lyd_node *route;
	struct bfd_key key;
};

struct monitored_list {
	struct monitored *items;
	size_t count, size;
};

/* The monitored gateways of route, its next hops r, into list. */
static void monitored_add(struct monitored_list *list, const struct lyd_node *route,
			  const struct route_nhs *r)
{
	for (size_t i = 0; i < r->count; i++) {
		struct monitored *m;

		if (!r->nhs[i].bfd.on)
			continue;
		if (list->count == list->size) {
			list->size = list->size ? list->size * 2 : 64;
			list->items = XREALLOC(MTYPE_TMP, list->items,
					       list->size * sizeof(*list->items));
		}
		m = &list->items[list->count++];
		m->nh = r->nhs[i];
		m->route = route;
		static_plan_bfd_key(&m->nh, &m->key);
	}
}

/* Whether a and b can be one session: one VRF, one gateway. */
static bool candidates(const struct bfd_key *a, const struct bfd_key *b)
{
	return !strcmp(a->vrfname, b->vrfname) && a->family == b->family &&
	       !memcmp(&a->peer, &b->peer, sizeof(a->peer));
}

/* The order of keys: the candidates next to each other, and within them equal keys. */
static int key_cmp(const struct bfd_key *a, const struct bfd_key *b)
{
	int r = strcmp(a->vrfname, b->vrfname);

	if (r)
		return r;
	if (a->family != b->family)
		return a->family < b->family ? -1 : 1;
	r = memcmp(&a->peer, &b->peer, sizeof(a->peer));
	return r ? r : memcmp(a, b, sizeof(*a));
}

static int monitored_cmp(const void *pa, const void *pb)
{
	return key_cmp(&(*(const struct monitored *const *)pa)->key,
		       &(*(const struct monitored *const *)pb)->key);
}

static bool local_set(const struct bfd_key *key)
{
	static const struct in6_addr none;

	return memcmp(&key->local, &none, sizeof(none)) != 0;
}

/* The refusal of a and b, one tuple with two profiles. */
static int bfd_session_differs(const struct monitored *a, const struct monitored *b, char *errmsg,
			       size_t errmsg_len)
{
	char one[XPATH_MAXLEN], two[XPATH_MAXLEN];

	yang_dnode_get_path(a->route, one, sizeof(one));
	yang_dnode_get_path(b->route, two, sizeof(two));
	snprintfrr(errmsg, errmsg_len,
		   "%s and %s are one BFD session to %pIA in VRF %s with a different profile: give their gateways the same BFD settings",
		   one, two, &a->nh.addr, a->nh.vrf);
	return NB_ERR_VALIDATION;
}

/* How the field name of a (value va, unset where empty) and b differ, into buf. */
static void field_unset(struct fbuf *fb, const char *name, const char *va, const char *vb)
{
	if (!strcmp(va, vb))
		return;
	bprintfrr(fb, "%sthe %s is %s on the first and %s on the second",
		  fb->pos > fb->buf ? ", " : "", name, va[0] ? va : "unset", vb[0] ? vb : "unset");
}

/* The source address of m's key as text, empty where unset. */
static void local_text(const struct monitored *m, char *buf, size_t len)
{
	buf[0] = '\0';
	if (local_set(&m->key))
		inet_ntop(m->key.family, &m->key.local, buf, len);
}

/*
 * The refusal of a and b, two tuples that bfdd can find as one session:
 * which field is unset on which. The two are named in the order of their
 * routes' paths.
 */
static int bfd_session_overlaps(const struct monitored *a, const struct monitored *b, char *errmsg,
				size_t errmsg_len)
{
	char one[XPATH_MAXLEN], two[XPATH_MAXLEN], la[INET6_ADDRSTRLEN], lb[INET6_ADDRSTRLEN];
	char fields[256];
	struct fbuf fb = { .buf = fields, .pos = fields, .len = sizeof(fields) - 1 };

	yang_dnode_get_path(a->route, one, sizeof(one));
	yang_dnode_get_path(b->route, two, sizeof(two));
	if (strcmp(one, two) > 0)
		return bfd_session_overlaps(b, a, errmsg, errmsg_len);
	local_text(a, la, sizeof(la));
	local_text(b, lb, sizeof(lb));
	field_unset(&fb, "interface", a->key.ifname, b->key.ifname);
	field_unset(&fb, "source-address", la, lb);
	*fb.pos = '\0';
	snprintfrr(errmsg, errmsg_len,
		   "%s and %s can be one BFD session to %pIA in VRF %s: %s. Set each of these on both gateways, to one value or to two",
		   one, two, &a->nh.addr, a->nh.vrf, fields);
	return NB_ERR_VALIDATION;
}

/* The monitored gateway of key in sorted (n of them), NULL for none. */
static const struct monitored *monitored_find(struct monitored *const *sorted, size_t n,
					      const struct bfd_key *key)
{
	struct monitored probe = { .key = *key };
	const struct monitored *pp = &probe;
	struct monitored *const *found = bsearch(&pp, sorted, n, sizeof(*sorted), monitored_cmp);

	return found ? *found : NULL;
}

/*
 * A monitored gateway of sorted (n of them) whose tuple overlaps m's
 * where m's has more fields set: m's tuple with its interface, its
 * source or both unset. NULL for none.
 */
static const struct monitored *overlap_below(struct monitored *const *sorted, size_t n,
					     const struct monitored *m)
{
	const struct monitored *found = NULL;
	struct bfd_key key;

	for (int unset = 1; unset <= 3 && !found; unset++) {
		if ((unset & 1) && !m->key.ifname[0])
			continue;
		if ((unset & 2) && !local_set(&m->key))
			continue;
		key = m->key;
		if (unset & 1)
			memset(key.ifname, 0, sizeof(key.ifname));
		if (unset & 2)
			memset(&key.local, 0, sizeof(key.local));
		found = monitored_find(sorted, n, &key);
	}
	return found;
}

/*
 * The monitored gateways of every vrf that are one BFD session agree on
 * its settings, and no two of them are tuples that bfdd can find as one
 * session without being one tuple (static_plan_bfd_pair()). Sorted, the
 * gateways of one VRF and address are next to each other, and so are
 * equal tuples: a gateway is compared with the first of its tuple.
 * Overlapping tuples differ where one of them is unset. The one with more
 * fields set finds the other by its tuple with those fields unset, apart
 * from a tuple with a source only beside one with an interface only,
 * which are found as the first of each of one VRF, address and hop mode.
 * A search per tuple keeps the check at n log n.
 */
static int bfd_session_check(const struct monitored_list *list, char *errmsg, size_t errmsg_len)
{
	struct monitored **sorted;
	const struct monitored *first = NULL, *below;
	/* per hop mode, the first tuple with a source only and with an interface only */
	const struct monitored *source_only[2] = {}, *ifname_only[2] = {};
	int ret = NB_OK;
	size_t n = list->count;

	sorted = XCALLOC(MTYPE_TMP, n * sizeof(*sorted) + 1);
	for (size_t i = 0; i < n; i++)
		sorted[i] = &list->items[i];
	qsort(sorted, n, sizeof(*sorted), monitored_cmp);

	for (size_t i = 0; i < n && ret == NB_OK; i++) {
		const struct monitored *m = sorted[i];
		bool mhop = m->key.mhop;

		if (first && !memcmp(&first->key, &m->key, sizeof(m->key))) {
			if (static_plan_bfd_pair(&first->nh, &m->nh) == STATIC_PLAN_BFD_DIFFER)
				ret = bfd_session_differs(first, m, errmsg, errmsg_len);
			continue;
		}
		if (!first || !candidates(&first->key, &m->key)) {
			memset(source_only, 0, sizeof(source_only));
			memset(ifname_only, 0, sizeof(ifname_only));
		}
		first = m;
		below = overlap_below(sorted, n, m);
		if (below && static_plan_bfd_pair(&below->nh, &m->nh) == STATIC_PLAN_BFD_OVERLAP) {
			ret = bfd_session_overlaps(below, m, errmsg, errmsg_len);
			continue;
		}
		if (local_set(&m->key) && !m->key.ifname[0] && !source_only[mhop])
			source_only[mhop] = m;
		if (!local_set(&m->key) && m->key.ifname[0] && !ifname_only[mhop])
			ifname_only[mhop] = m;
		if (source_only[mhop] && ifname_only[mhop] &&
		    static_plan_bfd_pair(&source_only[mhop]->nh, &ifname_only[mhop]->nh) ==
			    STATIC_PLAN_BFD_OVERLAP)
			ret = bfd_session_overlaps(source_only[mhop], ifname_only[mhop], errmsg,
						   errmsg_len);
	}
	XFREE(MTYPE_TMP, sorted);
	return ret;
}

int static_model_check(const struct lyd_node *root, char *errmsg, size_t errmsg_len)
{
	const struct lyd_node *vrf, *routes, *route, *first;
	struct monitored_list monitored = {};
	struct route_nhs r = {};
	int ret = NB_OK;

	for (vrf = static_model_vrf_next(root, NULL); vrf; vrf = static_model_vrf_next(root, vrf)) {
		routes = static_model_routes(vrf);
		first = static_model_route_next(routes, NULL);
		for (route = first; route && ret == NB_OK;
		     route = static_model_route_next(routes, route)) {
			route_read(&r, route);
			if (encap_source_check(route, errmsg, errmsg_len) != NB_OK ||
			    blackhole_check(route, &r, errmsg, errmsg_len) != NB_OK)
				ret = NB_ERR_VALIDATION;
			else
				monitored_add(&monitored, route, &r);
		}
		if (ret != NB_OK)
			break;
	}
	if (ret == NB_OK)
		ret = bfd_session_check(&monitored, errmsg, errmsg_len);
	route_nhs_free(&r);
	XFREE(MTYPE_TMP, monitored.items);
	return ret;
}

int static_model_validate_candidate(const struct nb_config *candidate,
				    const struct nb_config_cbs *changes, char *errmsg,
				    size_t errmsg_len)
{
	return static_model_check(candidate->dnode, errmsg, errmsg_len);
}

/*
 * The nodes of other modules whose change runs the rules: the Linux VRF
 * of a vrf, which moves its routes into another Linux VRF.
 */
const char *const static_model_validate_on[] = {
	STATIC_MODEL_VRF "/linux-vrf",
	NULL,
};

const struct frr_yang_module_info frr_static_cli_info = {
	.name = "frr-static",
	.ignore_cfg_cbs = true,
	.validate_candidate = static_model_validate_candidate,
	.validate_on = static_model_validate_on,
	.nodes = { { .xpath = NULL } },
};
