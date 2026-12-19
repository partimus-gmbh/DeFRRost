// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * staticd as a backend of mgmtd for frr-static.
 *
 * When a transaction is applied, the static routes of the configuration
 * before and after are collected per destination (VRF as zebra sees it,
 * table, family, RIB, prefix and source), next hop VRFs through the l3vpn
 * names of each tree. Every destination whose configured next hops differ
 * goes through phase A: what staticd holds there becomes what is
 * configured (static_plan_diff()), memory only, and the destination is
 * requested from the publisher, which sends at the end of the transaction.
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
#include "staticd/static_publish.h"
#include "staticd/static_publisher.h"
#include "staticd/static_routes.h"
#include "staticd/static_vrf.h"

DEFINE_MTYPE_STATIC(STATIC, STATIC_PLAN, "Static route plan");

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

/* One operation of the plan on the node rn: memory only, the publisher sends. */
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
		/* tracked before BFD starts, so the session finds the answer */
		static_nexthop_track(nh);
		bfd_apply(nh, op->bfd, w);
		break;
	case STATIC_PLAN_MOVE:
		settings_set(nh, w);
		bfd_apply(nh, op->bfd, w);
		static_nexthop_move(nh, w->distance, w->metric);
		break;
	case STATIC_PLAN_UPDATE:
		settings_set(nh, w);
		bfd_apply(nh, op->bfd, w);
		break;
	case STATIC_PLAN_REMOVE:
		static_nexthop_remove(nh);
		break;
	}
}

/*
 * Phase A of the destination dest: what staticd holds there becomes the
 * configured next hops want[0..nwant), the path records follow, and the
 * destination is requested.
 */
static void dest_apply(const struct static_pub_dest *dest, const struct static_plan_nh *want,
		       size_t nwant)
{
	struct static_vrf *svrf = static_vrf_get(dest->vrf);
	struct route_node *rn = static_route_get(dest->afi, dest->safi, &dest->dst,
						 dest->src.prefixlen ? &dest->src : NULL, svrf);
	struct static_route_info *si = rn->info;
	struct static_dest *d = static_dest_get(rn, dest->table);
	struct static_plan_nh *held;
	struct static_nexthop **held_nh;
	struct static_plan_op *ops;
	struct static_path *pn;
	struct static_nexthop *nh;
	size_t nheld = 0, nops;

	frr_each (static_path_list, &si->path_list, pn)
		if (pn->table_id == dest->table)
			nheld += static_nexthop_list_count(&pn->nexthop_list);
	held = XCALLOC(MTYPE_STATIC_PLAN, (nheld + 1) * sizeof(*held));
	held_nh = XCALLOC(MTYPE_STATIC_PLAN, (nheld + 1) * sizeof(*held_nh));
	ops = XCALLOC(MTYPE_STATIC_PLAN, (nheld + nwant + 1) * sizeof(*ops));
	nheld = 0;
	frr_each (static_path_list, &si->path_list, pn) {
		if (pn->table_id != dest->table)
			continue;
		frr_each (static_nexthop_list, &pn->nexthop_list, nh) {
			static_nexthop_plan(nh, &held[nheld]);
			held_nh[nheld++] = nh;
		}
	}

	d->recs = XREALLOC(MTYPE_STATIC_DEST_RECS, d->recs,
			   (d->nrecs + nwant + 1) * sizeof(*d->recs));
	nops = static_pub_phase_a(held, nheld, want, nwant, dest->table, ops, d->recs, &d->nrecs,
				  &d->rec, static_pub_generation());
	for (size_t i = 0; i < nops; i++)
		op_apply(rn, &ops[i], held_nh, want);

	XFREE(MTYPE_STATIC_PLAN, held);
	XFREE(MTYPE_STATIC_PLAN, held_nh);
	XFREE(MTYPE_STATIC_PLAN, ops);
	static_pub_request(rn, dest->table);
	static_vrf_put(svrf);
}

/*
 * A transaction is applied: every destination whose configured paths differ
 * between the configuration before and after goes through phase A. A whole
 * table or l3vpn deleted, two l3vpns that exchange VRFs and a leak into a
 * moved VRF are destinations that differ, a delete and a recreation of
 * equal data is none.
 */
static int static_model_applied(const struct nb_transaction_applied_args *args)
{
	struct static_pub_conf from, to;
	struct static_pub_dest *touched;
	size_t n;

	static_pub_collect(args->old_tree, &from);
	static_pub_collect(args->new_tree, &to);
	touched = XCALLOC(MTYPE_STATIC_PLAN, (from.ndests + to.ndests + 1) * sizeof(*touched));
	n = static_pub_touched(&from, &to, touched);
	for (size_t i = 0; i < n; i++) {
		const struct static_pub_conf_dest *c = static_pub_conf_find(&to, &touched[i]);

		dest_apply(&touched[i], c ? &to.nhs[c->first] : NULL, c ? c->count : 0);
	}
	XFREE(MTYPE_STATIC_PLAN, touched);
	static_pub_conf_free(&from);
	static_pub_conf_free(&to);
	return 0;
}

static int static_model_apply_begin(void)
{
	static_pub_hold();
	return 0;
}

static int static_model_apply_end(void)
{
	static_pub_release();
	return 0;
}

void static_model_init(void)
{
	hook_register(nb_transaction_apply_begin, static_model_apply_begin);
	hook_register(nb_transaction_applied, static_model_applied);
	hook_register(nb_transaction_apply_end, static_model_apply_end);
}

static bool schema_is(const struct lyd_node *node, const char *name)
{
	return node && node->schema && !strcmp(node->schema->name, name);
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

/* The next hops of route (NULL: none) into a new array: their count. */
static size_t route_nhs(const struct lyd_node *route, struct static_plan_nh **nhs)
{
	size_t n = route ? static_model_nh_count(route) : 0;

	*nhs = XCALLOC(MTYPE_STATIC_PLAN, (n + 1) * sizeof(**nhs));
	return route ? static_model_read(route, *nhs) : 0;
}

/*
 * Whether the commit may take route as the candidate has it (to), running
 * having from (NULL: none there): the commit adds no reason to its paths,
 * or the transaction is one whose configuration is taken as it is
 * (nb_runtime_check()).
 */
static int route_runtime_check(const struct lyd_node *from, const struct lyd_node *to,
			       char *errmsg, size_t errmsg_len)
{
	const struct nb_context *context = nb_validate_candidate_context();
	struct static_plan_nh *fnhs, *tnhs;
	size_t nf = route_nhs(from, &fnhs), nt = route_nhs(to, &tnhs);
	struct static_pub_added added = {};
	char path[XPATH_MAXLEN], why[256];
	bool ok;

	ok = static_pub_commit_known(fnhs, nf, tnhs, nt, context && context->connect_proposed,
				     &added);
	XFREE(MTYPE_STATIC_PLAN, fnhs);
	XFREE(MTYPE_STATIC_PLAN, tnhs);
	if (nb_runtime_check(context, ok) != NB_RUNTIME_REFUSE)
		return NB_OK;
	yang_dnode_get_path(to, path, sizeof(path));
	if (added.reasons & STATIC_PUB_R_ECMP)
		snprintfrr(errmsg, errmsg_len,
			   "%s: %zu next hops share distance %u and metric %u, zebra takes %u in one route",
			   path, added.count, added.key.distance, added.key.metric, added.ecmp);
	else
		snprintfrr(errmsg, errmsg_len,
			   "%s: distance %u and metric %u would be inactive: %s", path,
			   added.key.distance, added.key.metric,
			   static_pub_reasons_str(added.reasons, why, sizeof(why)));
	return NB_ERR_VALIDATION;
}

/*
 * staticd's check of a commit: the rules mgmtd runs, and that the commit
 * makes no path of a route it changes inactive by what zebra and the
 * kernel take.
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
		if (cand && route_runtime_check(yang_dnode_get(running_config->dnode, path), cand,
						errmsg, errmsg_len) != NB_OK)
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

static const char *const staticd_config_xpaths[] = {
	"/frr-vrf:lib",
	"/frr-interface:lib",
	"/frr-routing:routing/control-plane-protocols/control-plane-protocol/frr-staticd:staticd",
	/* the l3vpn entries with their VRF, and their routes */
	STATIC_MODEL_L3VPN "/vrf",
	STATIC_MODEL_ROUTES,
	/*
	 * The BFD profiles a gateway names (a leafref): staticd validates
	 * them as mgmtd does, bfdd applies them (frr_bfd_staticd_info). The
	 * key chains the profiles name come with every client's roots, staticd
	 * loads frr-key-chain to validate them (frr_key_chain_validate_info).
	 */
	"/frr-bfd:bfd/profile",
};

static const char *const staticd_oper_xpaths[] = {
	"/frr-backend:clients",
};

const struct mgmt_be_client_cbs staticd_mgmt_backend = {
	.config_xpaths = staticd_config_xpaths,
	.nconfig_xpaths = array_size(staticd_config_xpaths),
	.oper_xpaths = staticd_oper_xpaths,
	.noper_xpaths = array_size(staticd_oper_xpaths),
};
/* clang-format on */
