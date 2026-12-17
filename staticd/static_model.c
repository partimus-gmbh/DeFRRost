// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * staticd as a backend of mgmtd for frr-static.
 *
 * Each route entry of an l3vpn (a route, a route of a kernel table, a
 * source-specific and a multicast route) is one northbound object
 * (F_NB_CB_FINISH_OBJECT): its apply_finish reads the entry whole
 * (static_model_read()), compares it with the next hops staticd holds for
 * the prefix (static_plan_diff()) and changes only what differs, through
 * the layer the classic commands use (static_routes.c). Where a route is
 * held is its location: the VRF of its l3vpn, the family, the RIB
 * (unicast or multicast), the prefix, the source prefix and the table.
 *
 * The VRF of a route and of a next hop that leaks come from an l3vpn,
 * whose vrf leaf can change without any change below the route. The l3vpn
 * entry is an object too: when its VRF changes, its routes move from the
 * old VRF to the new, and the routes that leak into it are applied again.
 * Every apply compares with what staticd holds, so applying a route twice
 * in one commit, from its own object and from its l3vpn's, changes nothing
 * the second time.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/vrf.h"
#include "lib/memory.h"
#include "lib/northbound.h"
#include "lib/printfrr.h"
#include "lib/srcdest_table.h"
#include "lib/yang.h"

#include "staticd/static_model.h"
#include "staticd/static_model_plan.h"
#include "staticd/static_model_rules.h"
#include "staticd/static_routes.h"
#include "staticd/static_vrf.h"

DEFINE_MTYPE_STATIC(STATIC, STATIC_PLAN, "Static route plan");

/* Where staticd holds the next hops of a route entry. */
struct static_model_loc {
	char vrf[VRF_NAMSIZ + 1];
	afi_t afi;
	safi_t safi;
	struct prefix p;
	struct prefix_ipv6 src;
	bool has_src;
	uint32_t table;
};

static bool schema_is(const struct lyd_node *node, const char *name)
{
	return node && node->schema && !strcmp(node->schema->name, name);
}

/* The l3vpn entry of node, a node below it. */
static const struct lyd_node *l3vpn_of(const struct lyd_node *node)
{
	while (node && !schema_is(node, "l3vpn"))
		node = lyd_parent(node);
	return node;
}

/* The location of route, a route entry, in the tree it is in. */
static void loc_of(const struct lyd_node *route, struct static_model_loc *loc)
{
	const struct lyd_node *parent = lyd_parent(route);

	memset(loc, 0, sizeof(*loc));
	strlcpy(loc->vrf, vrf_of_l3vpn(l3vpn_of(route), NULL), sizeof(loc->vrf));
	yang_dnode_get_prefix(&loc->p, route, "prefix");
	loc->afi = family2afi(loc->p.family);
	loc->safi = schema_is(route, "multicast-route") ? SAFI_MULTICAST : SAFI_UNICAST;
	if (schema_is(route, "source-specific-route")) {
		yang_dnode_get_ipv6p(&loc->src, route, "source-prefix");
		loc->has_src = true;
	}
	loc->table = schema_is(parent, "table") ? yang_dnode_get_uint32(parent, "id") : 0;
}

static bool loc_same(const struct static_model_loc *a, const struct static_model_loc *b)
{
	return !strcmp(a->vrf, b->vrf) && a->safi == b->safi && prefix_same(&a->p, &b->p) &&
	       a->has_src == b->has_src &&
	       (!a->has_src || prefix_same((struct prefix *)&a->src, (struct prefix *)&b->src)) &&
	       a->table == b->table;
}

static enum static_nh_type nh_type(const struct static_plan_nh *nh)
{
	bool v4 = IS_IPADDR_V4(&nh->addr);

	switch (nh->kind) {
	case STATIC_PLAN_BLACKHOLE:
		return STATIC_BLACKHOLE;
	case STATIC_PLAN_GATEWAY:
		return v4 ? STATIC_IPV4_GATEWAY : STATIC_IPV6_GATEWAY;
	case STATIC_PLAN_GATEWAY_IF:
		return v4 ? STATIC_IPV4_GATEWAY_IFNAME : STATIC_IPV6_GATEWAY_IFNAME;
	case STATIC_PLAN_INTERFACE:
		break;
	}
	return STATIC_IFNAME;
}

/* A next hop staticd holds, as the plan sees it. */
void static_nexthop_plan(const struct static_nexthop *nh, struct static_plan_nh *out)
{
	const struct static_path *pn = nh->pn;

	memset(out, 0, sizeof(*out));
	switch (nh->type) {
	case STATIC_BLACKHOLE:
		out->kind = STATIC_PLAN_BLACKHOLE;
		break;
	case STATIC_IPV4_GATEWAY:
	case STATIC_IPV6_GATEWAY:
		out->kind = STATIC_PLAN_GATEWAY;
		break;
	case STATIC_IPV4_GATEWAY_IFNAME:
	case STATIC_IPV6_GATEWAY_IFNAME:
		out->kind = STATIC_PLAN_GATEWAY_IF;
		break;
	case STATIC_IFNAME:
		out->kind = STATIC_PLAN_INTERFACE;
		break;
	}
	if (nh->type == STATIC_IPV4_GATEWAY || nh->type == STATIC_IPV4_GATEWAY_IFNAME) {
		out->addr.ipa_type = IPADDR_V4;
		out->addr.ipaddr_v4 = nh->addr.ipv4;
	} else if (nh->type == STATIC_IPV6_GATEWAY || nh->type == STATIC_IPV6_GATEWAY_IFNAME) {
		out->addr.ipa_type = IPADDR_V6;
		out->addr.ipaddr_v6 = nh->addr.ipv6;
	}
	strlcpy(out->ifname, nh->ifname, sizeof(out->ifname));
	strlcpy(out->vrf, nh->nh_vrfname, sizeof(out->vrf));
	out->table = pn->table_id;
	out->distance = pn->distance;
	out->metric = pn->metric;
	out->tag = nh->tag;
	out->weight = nh->weight;
	out->color = nh->color;
	out->onlink = nh->onlink;
	out->drop = nh->bh_type == STATIC_BLACKHOLE_REJECT ? STATIC_PLAN_REJECT
							   : STATIC_PLAN_DISCARD;
	out->num_labels = nh->snh_label.num_labels;
	memcpy(out->labels, nh->snh_label.label, sizeof(out->labels));
	out->num_segs = nh->snh_seg.num_segs;
	memcpy(out->segs, nh->snh_seg.seg, sizeof(out->segs));
	out->encap_behavior = nh->snh_seg.encap_behavior;
	out->encap_source = nh->snh_seg.encap_source;
	if (nh->bsp) {
		out->bfd.on = true;
		out->bfd.multi_hop = nh->bfd.multi_hop;
		out->bfd.has_source = nh->bfd.has_source;
		out->bfd.source = nh->bfd.source;
		strlcpy(out->bfd.profile, nh->bfd.profile, sizeof(out->bfd.profile));
	}
}

/* What a configured next hop carries, onto the held one. */
static void settings_set(struct static_nexthop *nh, const struct static_plan_nh *want)
{
	nh->tag = want->tag;
	nh->weight = want->weight;
	nh->color = want->color;
	nh->onlink = want->onlink;
	nh->bh_type = want->drop == STATIC_PLAN_REJECT ? STATIC_BLACKHOLE_REJECT
						       : STATIC_BLACKHOLE_DROP;
	nh->snh_label.num_labels = want->num_labels;
	memcpy(nh->snh_label.label, want->labels, sizeof(nh->snh_label.label));
	nh->snh_seg.num_segs = want->num_segs;
	memcpy(nh->snh_seg.seg, want->segs, sizeof(nh->snh_seg.seg));
	nh->snh_seg.encap_behavior = want->encap_behavior;
	nh->snh_seg.encap_source = want->encap_source;
	nh->state = STATIC_START;
}

/* The BFD part of an operation on nh, monitored as want says. */
static void bfd_apply(struct static_nexthop *nh, enum static_plan_bfd_op op,
		      const struct static_plan_nh *want)
{
	struct static_bfd_settings bfd = {
		.multi_hop = want->bfd.multi_hop,
		.has_source = want->bfd.has_source,
		.source = want->bfd.source,
	};

	switch (op) {
	case STATIC_PLAN_BFD_KEEP:
		break;
	case STATIC_PLAN_BFD_START:
	case STATIC_PLAN_BFD_CHANGE:
		strlcpy(bfd.profile, want->bfd.profile, sizeof(bfd.profile));
		static_next_hop_bfd_monitor_enable(nh, &bfd);
		break;
	case STATIC_PLAN_BFD_STOP:
		static_next_hop_bfd_monitor_disable(nh);
		break;
	}
}

/* One operation of the plan on the node rn. */
static void op_apply(struct route_node *rn, const struct static_plan_op *op,
		     struct static_nexthop **held, const struct static_plan_nh *want)
{
	const struct static_plan_nh *w = op->want >= 0 ? &want[op->want] : NULL;
	struct static_nexthop *nh = op->held >= 0 ? held[op->held] : NULL;
	struct static_path *pn;
	struct ipaddr addr;

	switch (op->kind) {
	case STATIC_PLAN_ADD:
		pn = static_add_path(rn, w->table, w->distance, w->metric);
		addr = w->addr;
		nh = static_nexthop_new(pn, nh_type(w), &addr, w->ifname[0] ? w->ifname : NULL,
					w->vrf, w->color);
		settings_set(nh, w);
		bfd_apply(nh, op->bfd, w);
		static_path_recalc_tag(pn);
		static_install_nexthop(nh);
		break;
	case STATIC_PLAN_MOVE:
		settings_set(nh, w);
		bfd_apply(nh, op->bfd, w);
		static_nexthop_move(nh, w->distance, w->metric);
		break;
	case STATIC_PLAN_UPDATE:
		settings_set(nh, w);
		bfd_apply(nh, op->bfd, w);
		static_path_recalc_tag(nh->pn);
		static_install_nexthop(nh);
		break;
	case STATIC_PLAN_REMOVE:
		static_nexthop_remove(nh);
		break;
	}
}

/*
 * Make what staticd holds at loc the configured next hops want[0..nwant)
 * (each of loc's table). The next hops of the prefix's other tables stay.
 */
static void loc_apply(const struct static_model_loc *loc, const struct static_plan_nh *want,
		      size_t nwant)
{
	struct static_vrf *svrf = static_vrf_get(loc->vrf);
	struct route_node *rn = static_route_get(loc->afi, loc->safi, &loc->p,
						 loc->has_src ? &loc->src : NULL, svrf);
	struct static_route_info *si = rn->info;
	struct static_plan_nh *held;
	struct static_nexthop **held_nh;
	struct static_plan_op *ops;
	struct static_path *pn;
	struct static_nexthop *nh;
	size_t nheld = 0, nops;

	frr_each (static_path_list, &si->path_list, pn)
		nheld += static_nexthop_list_count(&pn->nexthop_list);
	held = XCALLOC(MTYPE_STATIC_PLAN, (nheld + 1) * sizeof(*held));
	held_nh = XCALLOC(MTYPE_STATIC_PLAN, (nheld + 1) * sizeof(*held_nh));
	ops = XCALLOC(MTYPE_STATIC_PLAN, (nheld + nwant + 1) * sizeof(*ops));
	nheld = 0;
	frr_each (static_path_list, &si->path_list, pn)
		frr_each (static_nexthop_list, &pn->nexthop_list, nh) {
			static_nexthop_plan(nh, &held[nheld]);
			held_nh[nheld++] = nh;
		}

	nops = static_plan_diff(held, nheld, want, nwant, loc->table, ops);
	for (size_t i = 0; i < nops; i++)
		op_apply(rn, &ops[i], held_nh, want);

	XFREE(MTYPE_STATIC_PLAN, held);
	XFREE(MTYPE_STATIC_PLAN, held_nh);
	XFREE(MTYPE_STATIC_PLAN, ops);
	static_route_release(rn);
	static_vrf_put(svrf);
}

/* Apply route, a route entry of the configuration committed, at its location. */
static void route_apply(const struct lyd_node *route)
{
	size_t n = static_model_nh_count(route);
	struct static_plan_nh *want = XCALLOC(MTYPE_STATIC_PLAN, (n + 1) * sizeof(*want));
	struct static_model_loc loc;

	loc_of(route, &loc);
	n = static_model_read(route, want);
	loc_apply(&loc, want, n);
	XFREE(MTYPE_STATIC_PLAN, want);
}

/* Take what staticd holds for route, a route entry of the previous configuration. */
static void route_withdraw(const struct lyd_node *route)
{
	struct static_model_loc loc;

	loc_of(route, &loc);
	loc_apply(&loc, NULL, 0);
}

static void static_model_route_finish(struct nb_cb_apply_finish_args *args)
{
	struct static_model_loc old, new;

	if (args->deleted) {
		route_withdraw(args->dnode);
		return;
	}
	/* a route whose l3vpn moved to another VRF in this commit leaves the old one */
	if (args->old_dnode) {
		loc_of(args->old_dnode, &old);
		loc_of(args->dnode, &new);
		if (!loc_same(&old, &new))
			route_withdraw(args->old_dnode);
	}
	route_apply(args->dnode);
}

/* Whether a next hop of route leaks into the l3vpn name. */
static bool leaks_into(const struct lyd_node *route, const char *name)
{
	const struct lyd_node *nh;

	LY_LIST_FOR (lyd_child(route), nh)
		if (yang_dnode_exists(nh, "l3vpn") &&
		    !strcmp(yang_dnode_get_string(nh, "l3vpn"), name))
			return true;
	return false;
}

/*
 * The VRF of an l3vpn changed: its routes of the previous configuration
 * leave the old VRF, those of the new enter the new one, and the routes
 * that leak into it are applied again with their next hops' new VRF.
 */
static void static_model_l3vpn_finish(struct nb_cb_apply_finish_args *args)
{
	const struct lyd_node *services, *l3vpn, *routes, *route;
	const char *name = yang_dnode_get_string(args->dnode, "name");

	if (args->deleted || !args->old_dnode ||
	    !strcmp(vrf_of_l3vpn(args->old_dnode, NULL), vrf_of_l3vpn(args->dnode, NULL)))
		return;

	routes = static_model_routes(args->old_dnode);
	for (route = static_model_route_next(routes, NULL); route;
	     route = static_model_route_next(routes, route))
		route_withdraw(route);

	services = lyd_parent(args->dnode);
	LY_LIST_FOR (lyd_child(services), l3vpn) {
		if (!schema_is(l3vpn, "l3vpn"))
			continue;
		routes = static_model_routes(l3vpn);
		for (route = static_model_route_next(routes, NULL); route;
		     route = static_model_route_next(routes, route))
			if (l3vpn == args->dnode || leaks_into(route, name))
				route_apply(route);
	}
}

/* The route entry of frr-static at or above node, NULL if none. */
static const struct lyd_node *route_of(const struct lyd_node *node)
{
	for (; node; node = lyd_parent(node))
		if ((schema_is(node, "route") || schema_is(node, "source-specific-route") ||
		     schema_is(node, "multicast-route")) &&
		    !strcmp(node->schema->module->name, "frr-static"))
			return node;
	return NULL;
}

/* What zebra and the kernel take, on route: ECMP sets no larger than zebra's, labels with MPLS. */
static int route_runtime_check(const struct lyd_node *route, char *errmsg, size_t errmsg_len)
{
	size_t n = static_model_nh_count(route);
	struct static_plan_nh *nhs = XCALLOC(MTYPE_STATIC_PLAN, (n + 1) * sizeof(*nhs));
	struct static_plan_path *paths = XCALLOC(MTYPE_STATIC_PLAN, (n + 1) * sizeof(*paths));
	size_t *idx = XCALLOC(MTYPE_STATIC_PLAN, (n + 1) * sizeof(*idx));
	char path[XPATH_MAXLEN];
	size_t np;
	int ret = NB_OK;

	n = static_model_read(route, nhs);
	np = static_plan_paths(nhs, n, paths, idx);
	yang_dnode_get_path(route, path, sizeof(path));
	for (size_t i = 0; i < np && ret == NB_OK; i++)
		if (paths[i].count > zebra_ecmp_count) {
			snprintfrr(errmsg, errmsg_len,
				   "%s: %zu next hops share distance %u and metric %u, zebra takes %u in one route",
				   path, paths[i].count, paths[i].distance, paths[i].metric,
				   zebra_ecmp_count);
			ret = NB_ERR_VALIDATION;
		}
	for (size_t i = 0; i < n && ret == NB_OK; i++)
		if (nhs[i].num_labels && !mpls_enabled) {
			snprintfrr(errmsg, errmsg_len,
				   "%s: MPLS labels, and MPLS is not on in the kernel", path);
			ret = NB_ERR_VALIDATION;
		}
	XFREE(MTYPE_STATIC_PLAN, nhs);
	XFREE(MTYPE_STATIC_PLAN, paths);
	XFREE(MTYPE_STATIC_PLAN, idx);
	return ret;
}

/*
 * staticd's check of a commit: the rules mgmtd runs, and what zebra and
 * the kernel take on each route the commit changes.
 */
static int static_model_staticd_validate(const struct nb_config *candidate,
					 const struct nb_config_cbs *changes, char *errmsg,
					 size_t errmsg_len)
{
	const struct lyd_node *route, *cand;
	struct nb_config_cb *cb;
	char path[XPATH_MAXLEN];

	if (static_model_validate_candidate(candidate, changes, errmsg, errmsg_len) != NB_OK)
		return NB_ERR_VALIDATION;
	RB_FOREACH (cb, nb_config_cbs, (struct nb_config_cbs *)changes) {
		route = route_of(cb->dnode);
		if (!route)
			continue;
		/* a change's node may be of the previous configuration */
		yang_dnode_get_path(route, path, sizeof(path));
		cand = yang_dnode_get(candidate->dnode, path);
		if (cand && route_runtime_check(cand, errmsg, errmsg_len) != NB_OK)
			return NB_ERR_VALIDATION;
	}
	return NB_OK;
}

/* clang-format off */
const struct frr_yang_module_info frr_static_info = {
	.name = "frr-static",
	.ignore_cfg_cbs = true,
	.validate_candidate = static_model_staticd_validate,
	.validate_on = static_model_validate_on,
	.nodes = {
		{
			.xpath = STATIC_MODEL_ROUTES "/route",
			.cbs.apply_finish = static_model_route_finish,
			.cbs.flags = F_NB_CB_FINISH_OBJECT,
		},
		{
			.xpath = STATIC_MODEL_ROUTES "/table/route",
			.cbs.apply_finish = static_model_route_finish,
			.cbs.flags = F_NB_CB_FINISH_OBJECT,
		},
		{
			.xpath = STATIC_MODEL_ROUTES "/source-specific-route",
			.cbs.apply_finish = static_model_route_finish,
			.cbs.flags = F_NB_CB_FINISH_OBJECT,
		},
		{
			.xpath = STATIC_MODEL_ROUTES "/multicast-route",
			.cbs.apply_finish = static_model_route_finish,
			.cbs.flags = F_NB_CB_FINISH_OBJECT,
		},
		{
			.xpath = NULL,
		},
	}
};

/* the l3vpn entries: their VRF */
const struct frr_yang_module_info frr_services_staticd_info = {
	.name = "frr-services",
	.ignore_cfg_cbs = true,
	.nodes = {
		{
			.xpath = STATIC_MODEL_L3VPN,
			.cbs.apply_finish = static_model_l3vpn_finish,
			.cbs.flags = F_NB_CB_FINISH_OBJECT,
		},
		{
			.xpath = NULL,
		},
	}
};

/*
 * frr-bfd in staticd: the profiles are held for the validation of the
 * leafref of a gateway's BFD profile, bfdd applies them.
 */
const struct frr_yang_module_info frr_bfd_staticd_info = {
	.name = "frr-bfd",
	.ignore_cfg_cbs = true,
	.nodes = {
		{
			.xpath = NULL,
		},
	}
};
/* clang-format on */
