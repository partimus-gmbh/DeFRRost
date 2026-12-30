// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The policies that zebra's configuration names (zebra_policy_bind.h).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "darr.h"
#include "policy_chain.h"
#include "policy_check.h"
#include "policy_config.h"
#include "policy_release.h"
#include "policy_hold.h"
#include "policy_module.h"
#include "vrf.h"

#include "zebra/debug.h"
#include "zebra/redistribute.h"
#include "zebra/zebra_policy_bind.h"
#include "zebra/zebra_policy_clauses.h"
#include "zebra/zebra_policy_vote.h"
#include "zebra/zebra_rnh.h"
#include "zebra/zebra_router.h"

/* the chains of the table imports, held */
static struct policy_chain *imports[AFI_MAX][SAFI_MAX][ZEBRA_KERNEL_TABLE_MAX];
static uint32_t delay = ZEBRA_RMAP_DEFAULT_UPDATE_TIMER;
static struct event *evaluation;

/* The chain becomes the one of the text. False when it is that one already. */
static bool chain_bind(struct policy_chain **chain, const char *policies)
{
	struct policy_chain *old = *chain;
	const char **names = NULL;
	char *text, *rest, *name;

	if (!old && !policies)
		return false;
	if (old && policies && strmatch(old->text, policies))
		return false;
	text = rest = policies ? XSTRDUP(MTYPE_TMP, policies) : NULL;
	while ((name = strsep(&rest, " ")))
		*darr_append(names) = name;
	*chain = policy_chain_hold_names(POLICY_STATEMENT, names, darr_len(names));
	policy_chain_release(old);
	darr_free(names);
	XFREE(MTYPE_TMP, text);
	return true;
}

/* What a policy says of next hops changed, those of unicast and of multicast routing alike. */
static void next_hops_evaluate(struct zebra_vrf *zvrf, afi_t afi)
{
	zebra_evaluate_rnh(zvrf, afi, 1, NULL, SAFI_UNICAST);
	zebra_evaluate_rnh(zvrf, afi, 1, NULL, SAFI_MULTICAST);
}

void zebra_policy_install_bind(struct zebra_vrf *zvrf, afi_t afi, int type, const char *policies)
{
	struct route_table *table;

	if (!chain_bind(&zvrf->proto_rm[afi][type].chain, policies))
		return;
	if (IS_ZEBRA_DEBUG_RIB_DETAILED)
		zlog_debug("%u: %s install filter of protocol %d changed, scheduling RIB processing",
			   zvrf->vrf->vrf_id, afi2str(afi), type);
	table = zebra_vrf_table(afi, SAFI_UNICAST, zvrf->vrf->vrf_id);
	if (table)
		rib_update_table(table, RIB_UPDATE_RMAP_CHANGE, type);
}

void zebra_policy_next_hop_bind(struct zebra_vrf *zvrf, afi_t afi, int type, const char *policies)
{
	if (chain_bind(&zvrf->nht_rm[afi][type].chain, policies))
		next_hops_evaluate(zvrf, afi);
}

void zebra_policy_import_bind(afi_t afi, safi_t safi, uint32_t table, const char *policies)
{
	chain_bind(&imports[afi][safi][table], policies);
}

const char *zebra_policy_import_names(afi_t afi, safi_t safi, uint32_t table)
{
	const struct policy_chain *chain = imports[afi][safi][table];

	return chain ? chain->text : NULL;
}

/*
 * The policies of the chain about one next hop of a route of the family. src is
 * for a place that takes it from them, NULL for one that only wants the answer.
 */
static bool chain_ask(const struct policy_chain *chain, afi_t afi, const struct route_entry *re,
		      const struct prefix *p, const struct nexthop *nexthop, struct ipaddr *src)
{
	struct zebra_policy_object object = { .re = re, .nexthop = nexthop };
	const struct policy_route route = {
		.family = afi == AFI_IP6 ? POLICY_FAMILY_IPV6_UNICAST : POLICY_FAMILY_IPV4_UNICAST,
		.prefix = p,
		.match = &object,
		.set = &object,
		.ops = src ? &zebra_policy_route_ops : NULL,
	};

	if (!policy_chain_apply(chain, &route, NULL))
		return false;
	if (src)
		*src = object.src;
	return true;
}

/* The chain that a protocol has for itself. */
static const struct policy_chain *own_chain(const struct zebra_rmap *filters, int type)
{
	return type >= 0 && type < ZEBRA_ROUTE_MAX ? filters[type].chain : NULL;
}

bool zebra_policy_install_ask(const struct zebra_vrf *zvrf, afi_t afi,
			      const struct route_entry *re, const struct prefix *p,
			      const struct nexthop *nexthop, union g_addr *src)
{
	const struct policy_chain *chain = own_chain(zvrf->proto_rm[afi], re->type);
	struct ipaddr given = {};

	if (!chain)
		chain = zvrf->proto_rm[afi][ZEBRA_ROUTE_ALL].chain;
	if (chain && !chain_ask(chain, afi, re, p, nexthop, &given))
		return false;
	memset(src, 0, sizeof(*src));
	if (IS_IPADDR_V4(&given))
		src->ipv4 = given.ipaddr_v4;
	else if (IS_IPADDR_V6(&given))
		src->ipv6 = given.ipaddr_v6;
	return true;
}

static bool is_missing(const struct policy_object *obj)
{
	return !obj->present;
}

bool zebra_policy_next_hop_ask(const struct zebra_vrf *zvrf, afi_t afi, int client_type,
			       const struct route_entry *re, const struct prefix *p,
			       const struct nexthop *nexthop)
{
	const struct policy_chain *chain = own_chain(zvrf->nht_rm[afi], client_type);

	if (!chain || policy_chain_any(chain, is_missing))
		chain = zvrf->nht_rm[afi][ZEBRA_ROUTE_MAX].chain;
	if (!chain || policy_chain_any(chain, is_missing))
		return true;
	return chain_ask(chain, afi, re, p, nexthop, NULL);
}

bool zebra_policy_import_ask(afi_t afi, safi_t safi, uint32_t table, const struct route_entry *re,
			     const struct prefix *p, const struct nexthop *nexthop)
{
	const struct policy_chain *chain = imports[afi][safi][table];

	return !chain || chain_ask(chain, afi, re, p, nexthop, NULL);
}

static bool chain_waits(const struct policy_chain *chain)
{
	return policy_chain_any(chain, policy_release_kept);
}

bool zebra_policy_import_waits(afi_t afi, safi_t safi, uint32_t table)
{
	return chain_waits(imports[afi][safi][table]);
}

/* The routes of each protocol whose policies wait go through them again. */
static void vrf_routes_evaluate(struct zebra_vrf *zvrf)
{
	for (afi_t afi = AFI_IP; afi <= AFI_IP6; afi++) {
		struct route_table *table = zvrf->table[afi][SAFI_UNICAST];

		for (int type = 0; table && type <= ZEBRA_ROUTE_ALL; type++)
			if (chain_waits(zvrf->proto_rm[afi][type].chain))
				rib_update_table(table, RIB_UPDATE_RMAP_CHANGE, type);
	}
}

/* The tracked next hops of a family are evaluated once, whichever of its policies wait. */
static void vrf_next_hops_evaluate(struct zebra_vrf *zvrf)
{
	for (afi_t afi = AFI_IP; afi <= AFI_IP6; afi++) {
		bool waits = false;

		for (int type = 0; !waits && type <= ZEBRA_ROUTE_MAX; type++)
			waits = chain_waits(zvrf->nht_rm[afi][type].chain);
		if (waits && zvrf->table[afi][SAFI_UNICAST])
			next_hops_evaluate(zvrf, afi);
	}
}

/* What hangs on the policies that wait, once, however many of them changed. */
static void evaluate(struct event *event)
{
	struct zebra_vrf *zvrf;
	struct vrf *vrf;

	if (IS_ZEBRA_DEBUG_EVENT)
		zlog_debug("the delay behind a change of a policy is over");
	RB_FOREACH (vrf, vrf_name_head, &vrfs_by_name) {
		zvrf = vrf->info;
		if (!zvrf)
			continue;
		if (vrf_is_enabled(vrf))
			zebra_import_table_policies_update(zvrf);
		vrf_routes_evaluate(zvrf);
		vrf_next_hops_evaluate(zvrf);
	}
	policy_release_kept_over();
}

/* ask is true for a policy that zebra is bound to. */
static bool any_bound(bool (*ask)(const struct policy_object *obj))
{
	struct zebra_vrf *zvrf;
	struct vrf *vrf;

	RB_FOREACH (vrf, vrf_name_head, &vrfs_by_name) {
		zvrf = vrf->info;
		if (!zvrf)
			continue;
		for (afi_t afi = AFI_IP; afi <= AFI_IP6; afi++)
			for (int type = 0; type <= ZEBRA_ROUTE_MAX; type++)
				if (policy_chain_any(zvrf->proto_rm[afi][type].chain, ask) ||
				    policy_chain_any(zvrf->nht_rm[afi][type].chain, ask))
					return true;
	}
	for (afi_t afi = AFI_IP; afi < AFI_MAX; afi++)
		for (safi_t safi = SAFI_UNICAST; safi < SAFI_MAX; safi++)
			for (uint32_t table = 0; table < ZEBRA_KERNEL_TABLE_MAX; table++)
				if (policy_chain_any(imports[afi][safi][table], ask))
					return true;
	return false;
}

void zebra_policy_bind_step(void)
{
	if (!any_bound(policy_release_touched))
		return;
	policy_release_keep();
	event_cancel(&evaluation);
	event_add_timer(zrouter.master, evaluate, NULL, delay, &evaluation);
}

uint32_t zebra_policy_bind_delay(void)
{
	return delay;
}

void zebra_policy_bind_delay_set(uint32_t seconds)
{
	delay = seconds;
	/* behind the commit that says so, which can change bindings and policies too */
	if (delay || !evaluation)
		return;
	event_cancel(&evaluation);
	event_add_event(zrouter.master, evaluate, NULL, 0, &evaluation);
}

void zebra_policy_bind_vrf_delete(struct zebra_vrf *zvrf)
{
	for (afi_t afi = AFI_IP; afi < AFI_MAX; afi++)
		for (int type = 0; type <= ZEBRA_ROUTE_MAX; type++) {
			chain_bind(&zvrf->proto_rm[afi][type].chain, NULL);
			chain_bind(&zvrf->nht_rm[afi][type].chain, NULL);
		}
}

void zebra_policy_bind_init(void)
{
	policy_module_start(&zebra_policy_daemon, zebra_policy_vote);
	policy_hold_step_set(zebra_policy_bind_step);
}

void zebra_policy_bind_finish(void)
{
	event_cancel(&evaluation);
	policy_hold_step_set(NULL);
	policy_release_kept_over();
	for (afi_t afi = AFI_IP; afi < AFI_MAX; afi++)
		for (safi_t safi = SAFI_UNICAST; safi < SAFI_MAX; safi++)
			for (uint32_t table = 0; table < ZEBRA_KERNEL_TABLE_MAX; table++)
				zebra_policy_import_bind(afi, safi, table, NULL);
}
