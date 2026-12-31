// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * IS-IS Rout(e)ing protocol - isis_redist.c
 *
 * Copyright (C) 2013-2015 Christian Franke <chris@opensourcerouting.org>
 */

#include <zebra.h>

#include "command.h"
#include "if.h"
#include "linklist.h"
#include "memory.h"
#include "northbound.h"
#include "policy_chain.h"
#include "policy_check.h"
#include "policy_config.h"
#include "prefix.h"
#include "stream.h"
#include "table.h"
#include "vty.h"
#include "srcdest_table.h"
#include "zclient.h"
#include "darr.h"

#include "isisd/isis_constants.h"
#include "isisd/isis_common.h"
#include "isisd/isis_flags.h"
#include "isisd/isis_misc.h"
#include "isisd/isis_circuit.h"
#include "isisd/isisd.h"
#include "isisd/isis_lsp.h"
#include "isisd/isis_policy_bind.h"
#include "isisd/isis_policy_clauses.h"
#include "isisd/isis_route.h"
#include "isisd/isis_zebra.h"

DEFINE_MTYPE_STATIC(ISISD, ISIS_EXT_ROUTE, "ISIS redistributed route");
DEFINE_MTYPE_STATIC(ISISD, ISIS_EXT_INFO, "ISIS redistributed route info");
DEFINE_MTYPE_STATIC(ISISD, ISIS_REDISTRIBUTE, "ISIS redistribute");

static int redist_protocol(int family)
{
	if (family == AF_INET)
		return 0;
	if (family == AF_INET6)
		return 1;

	assert(!"Unsupported address family!");
	return 0;
}

int afi_skt_for_redist_protocol(int protocol)
{
	if (protocol == 0)
		return AF_INET;
	if (protocol == 1)
		return AF_INET6;

	assert(!"Unknown redist protocol!");
	return AF_INET;
}

afi_t afi_for_redist_protocol(int protocol)
{
	if (protocol == 0)
		return AFI_IP;
	if (protocol == 1)
		return AFI_IP6;

	assert(!"Unknown redist protocol!");
	return AFI_IP;
}

static struct route_table *get_ext_info(struct isis *i, int family)
{
	int protocol = redist_protocol(family);

	return i->ext_info[protocol];
}

static bool isis_redist_info_matches(const struct isis_ext_info *info, int type, uint16_t table)
{
	return info->origin == type && info->table == table;
}

static bool is_the_default(const struct prefix *p, const struct prefix *src_p)
{
	return is_default_prefix(p) && (!src_p || !src_p->prefixlen);
}

/* The default route is announced by its own redistribution alone, whatever its type is. */
static bool is_redistributed_by(const struct isis_ext_info *info, const struct prefix *p,
				const struct prefix *src_p, int type, uint16_t table)
{
	if (type == DEFAULT_ROUTE || is_the_default(p, src_p))
		return type == DEFAULT_ROUTE && is_the_default(p, src_p);
	return isis_redist_info_matches(info, type, table);
}

static struct isis_redist *isis_redist_lookup(struct isis_area *area,
					      int family, int type, int level,
					      uint16_t table)
{
	int protocol = redist_protocol(family);
	struct listnode *node;
	struct isis_redist *red;

	if (area->redist_settings[protocol][type][level - 1]) {
		for (ALL_LIST_ELEMENTS_RO(area->redist_settings[protocol][type]
							       [level - 1],
					  node, red))
			if (red->table == table)
				return red;
	}
	return NULL;
}

static struct isis_redist *isis_redist_get(struct isis_area *area, int family,
					   int type, int level, uint16_t table)
{
	struct isis_redist *red;
	int protocol;

	red = isis_redist_lookup(area, family, type, level, table);
	if (red)
		return red;

	protocol = redist_protocol(family);
	if (area->redist_settings[protocol][type][level - 1] == NULL)
		area->redist_settings[protocol][type][level - 1] = list_new();

	red = XCALLOC(MTYPE_ISIS_REDISTRIBUTE, sizeof(struct isis_redist));
	red->table = table;

	listnode_add(area->redist_settings[protocol][type][level - 1], red);
	return red;
}

struct route_table *get_ext_reach(struct isis_area *area, int family, int level)
{
	int protocol = redist_protocol(family);

	return area->ext_reach[protocol][level - 1];
}

/* Install external reachability information into a
 * specific area for a specific level.
 * Schedule an lsp regenerate if necessary */
static void isis_redist_install(struct isis_area *area, int level,
				const struct prefix *p,
				const struct prefix_ipv6 *src_p,
				struct isis_ext_info *info)
{
	int family = p->family;
	struct route_table *er_table = get_ext_reach(area, family, level);
	struct route_node *er_node;

	if (!er_table) {
		zlog_warn(
			"%s: External reachability table of area %s is not initialized.",
			__func__, area->area_tag);
		return;
	}

	er_node = srcdest_rnode_get(er_table, p, src_p);
	if (er_node->info) {
		route_unlock_node(er_node);

		/* Don't update/reschedule lsp generation if nothing changed. */
		if (!memcmp(er_node->info, info, sizeof(*info)))
			return;
	} else {
		er_node->info = XMALLOC(MTYPE_ISIS_EXT_INFO, sizeof(*info));
	}

	memcpy(er_node->info, info, sizeof(*info));
	lsp_regenerate_schedule(area, level, 0);
}

/* Remove external reachability information from a
 * specific area for a specific level.
 * Schedule an lsp regenerate if necessary. */
static void isis_redist_uninstall(struct isis_area *area, int level,
				  const struct prefix *p,
				  const struct prefix_ipv6 *src_p)
{
	int family = p->family;
	struct route_table *er_table = get_ext_reach(area, family, level);
	struct route_node *er_node;

	if (!er_table) {
		zlog_warn(
			"%s: External reachability table of area %s is not initialized.",
			__func__, area->area_tag);
		return;
	}

	er_node = srcdest_rnode_lookup(er_table, p, src_p);
	if (!er_node)
		return;
	else
		route_unlock_node(er_node);

	if (!er_node->info)
		return;

	XFREE(MTYPE_ISIS_EXT_INFO, er_node->info);
	route_unlock_node(er_node);
	lsp_regenerate_schedule(area, level, 0);
}

bool isis_redistribute_policy(const struct policy_chain *chain, const struct prefix *prefix,
			      struct isis_ext_info *info, struct policy_result *result)
{
	struct policy_route route = {
		.family = prefix->family == AF_INET ? POLICY_FAMILY_IPV4_UNICAST
						    : POLICY_FAMILY_IPV6_UNICAST,
		.prefix = prefix,
		.match = info,
		.set = info,
		.ops = &isis_policy_route_ops,
	};

	return policy_chain_apply(chain, &route, result);
}

/* Update external reachability info of area for a given level
 * and prefix, using the given redistribution settings. */
static void isis_redist_update_ext_reach(struct isis_area *area, int level,
					 struct isis_redist *redist,
					 const struct prefix *p,
					 const struct prefix_ipv6 *src_p,
					 struct isis_ext_info *info)
{
	struct isis_ext_info area_info;

	memcpy(&area_info, info, sizeof(area_info));
	area_info.metric = redist->metric;

	if (redist->policy && !isis_redistribute_policy(redist->policy, p, &area_info, NULL))
		area_info.distance = 255;

	/* Allow synthesized default routes only on always originate */
	if (area_info.origin == DEFAULT_ROUTE
	    && redist->redist != DEFAULT_ORIGINATE_ALWAYS)
		area_info.distance = 255;

	if (area_info.distance < 255)
		isis_redist_install(area, level, p, src_p, &area_info);
	else
		isis_redist_uninstall(area, level, p, src_p);
}

static void isis_redist_ensure_default(struct isis *isis, int family)
{
	struct prefix p;
	struct route_table *ei_table = get_ext_info(isis, family);
	struct route_node *ei_node;
	struct isis_ext_info *info;

	if (family == AF_INET) {
		p.family = AF_INET;
		p.prefixlen = 0;
		memset(&p.u.prefix4, 0, sizeof(p.u.prefix4));
	} else if (family == AF_INET6) {
		p.family = AF_INET6;
		p.prefixlen = 0;
		memset(&p.u.prefix6, 0, sizeof(p.u.prefix6));
	} else
		assert(!"Unknown family!");

	ei_node = srcdest_rnode_get(ei_table, &p, NULL);
	if (ei_node->info) {
		route_unlock_node(ei_node);
		return;
	}

	ei_node->info =
		XCALLOC(MTYPE_ISIS_EXT_INFO, sizeof(struct isis_ext_info));

	info = ei_node->info;
	info->origin = DEFAULT_ROUTE;
	info->distance = 254;
	info->metric = MAX_WIDE_PATH_METRIC;
	info->table = 0;
}

/* Handle notification about route being added */
void isis_redist_add(struct isis *isis, int type, struct prefix *p,
		     struct prefix_ipv6 *src_p, uint8_t distance,
		     uint32_t metric, const route_tag_t tag, uint16_t table)
{
	int family = p->family;
	struct route_table *ei_table = get_ext_info(isis, family);
	struct route_node *ei_node;
	struct isis_ext_info *info;
	struct isis_area *area;
	int level;
	struct isis_redist *redist;

	/* DEFAULT_ROUTE is not a zebra route type: isis_redist_delete() re-adds a
	 * removed default under it for "default-information originate always".
	 */
	zlog_debug("%s: New route (%s:%u:%u)%pFX from %s: distance %d.", __func__,
		   ISIS_DEBUG_VRF(isis), p,
		   type == DEFAULT_ROUTE ? "default-information" : zebra_route_string(type),
		   distance);

	if (!ei_table) {
		zlog_warn("%s: External information table not initialized.",
			  __func__);
		return;
	}

	ei_node = srcdest_rnode_get(ei_table, p, src_p);
	if (ei_node->info) {
		info = ei_node->info;
		/*
		 * Zebra uses replace semantics for redistribution: when the
		 * selected source changes, the new ADD isn't preceded by a DEL.
		 * Remove reachability derived from the old source before replacing
		 * the shared external information entry.
		 */
		if (!isis_redist_info_matches(info, type, table)) {
			frr_each (isis_area_list, &isis->area_list, area)
				for (level = ISIS_LEVEL1; level <= ISIS_LEVEL2; level++) {
					if (!get_ext_reach(area, family, level))
						continue;
					isis_redist_uninstall(area, level, p, src_p);
				}
		}
		route_unlock_node(ei_node);
	} else {
		ei_node->info = XCALLOC(MTYPE_ISIS_EXT_INFO, sizeof(struct isis_ext_info));
	}

	info = ei_node->info;
	info->origin = type;
	info->distance = distance;
	info->metric = metric;
	info->tag = tag;
	info->table = table;
	/* the one of "default-information originate always" is not from zebra */
	info->told = type == DEFAULT_ROUTE ? ZAPI_SESSION_NONE : zclient_told_now();

	if (is_default_prefix(p)
	    && (!src_p || !src_p->prefixlen)) {
		/* its redistribution has no instance, whatever that of the route is */
		type = DEFAULT_ROUTE;
		table = 0;
	}

	frr_each (isis_area_list, &isis->area_list, area)
		for (level = 1; level <= ISIS_LEVELS; level++) {
			redist = isis_redist_lookup(area, family, type, level,
						    table);
			if (!redist || !redist->redist)
				continue;

			isis_redist_update_ext_reach(area, level, redist, p,
						     src_p, info);
		}
}

void isis_redist_delete(struct isis *isis, int type, struct prefix *p,
			struct prefix_ipv6 *src_p, uint16_t table)
{
	int family = p->family;
	struct route_table *ei_table = get_ext_info(isis, family);
	struct route_node *ei_node;
	struct isis_area *area;
	int level;
	struct isis_redist *redist;

	zlog_debug("%s: Removing route (%s:%u:%u)%pFX from %s.", __func__, ISIS_DEBUG_VRF(isis), p,
		   zebra_route_string(type));

	if (!ei_table) {
		zlog_warn("%s: External information table not initialized.",
			  __func__);
		return;
	}

	ei_node = srcdest_rnode_lookup(ei_table, p, src_p);
	if (!ei_node || !ei_node->info) {
		zlog_warn("%s: Got a delete for %s route (%s:%u:%u)%pFX, but that route was never added.",
			  __func__, zebra_route_string(type), ISIS_DEBUG_VRF(isis), p);
		if (ei_node)
			route_unlock_node(ei_node);
		return;
	}
	if (!isis_redist_info_matches(ei_node->info, type, table)) {
		zlog_debug("%s: Ignoring delete for replaced %s route (%s:%u:%u)%pFX table %u.",
			   __func__, zebra_route_string(type), ISIS_DEBUG_VRF(isis), p, table);
		route_unlock_node(ei_node);
		return;
	}

	if (is_default_prefix(p) && (!src_p || !src_p->prefixlen)) {
		/* Don't remove default route but add synthetic route for use
		 * by "default-information originate always". Areas without the
		 * "always" setting will ignore routes with origin
		 * DEFAULT_ROUTE. */
		route_unlock_node(ei_node);
		isis_redist_add(isis, DEFAULT_ROUTE, p, NULL, 254, MAX_WIDE_PATH_METRIC, 0, 0);
		return;
	}
	route_unlock_node(ei_node);

	frr_each (isis_area_list, &isis->area_list, area)
		for (level = ISIS_LEVEL1; level <= ISIS_LEVEL2; level++) {
			redist = isis_redist_lookup(area, family, type, level,
						    table);
			if (!redist || !redist->redist)
				continue;

			isis_redist_uninstall(area, level, p, src_p);
		}

	XFREE(MTYPE_ISIS_EXT_INFO, ei_node->info);
	route_unlock_node(ei_node);
}

void isis_redist_default_learned(struct isis *isis, struct prefix *p)
{
	/* what "default-information originate always" announces without a table's */
	isis_redist_add(isis, DEFAULT_ROUTE, p, NULL, 254, MAX_WIDE_PATH_METRIC, 0, 0);
}

struct isis_redistributed {
	int origin;
	uint16_t table;
	struct prefix p;
	struct prefix_ipv6 src_p;
};

void isis_redist_given(struct isis *isis, int family)
{
	struct route_table *ei_table = get_ext_info(isis, family);
	struct isis_redistributed *gone = NULL;
	struct isis_redistributed *each;
	const struct isis_ext_info *info;
	const struct prefix *p, *src_p;
	struct route_node *rn;

	if (!ei_table)
		return;

	for (rn = route_top(ei_table); rn; rn = srcdest_route_next(rn)) {
		info = rn->info;
		if (!info || !zclient_told_before(info->told))
			continue;
		srcdest_rnode_prefixes(rn, &p, &src_p);
		each = darr_append_nz(gone, 1);
		each->origin = info->origin;
		each->table = info->table;
		each->p = *p;
		if (src_p)
			prefix_copy(&each->src_p, src_p);
	}

	if (IS_DEBUG_EVENTS)
		zlog_debug("%s: VRF %s: %u routes went while zebra was away", __func__, isis->name,
			   darr_len(gone));
	darr_foreach_p (gone, each)
		isis_redist_delete(isis, each->origin, &each->p,
				   each->src_p.prefixlen ? &each->src_p : NULL, each->table);
	darr_free(gone);
}

void isis_redist_free(struct isis *isis)
{
	struct route_node *rn;
	int i;

	for (i = 0; i < REDIST_PROTOCOL_COUNT; i++) {
		if (!isis->ext_info[i])
			continue;

		for (rn = route_top(isis->ext_info[i]); rn;
		     rn = srcdest_route_next(rn)) {
			if (rn->info)
				XFREE(MTYPE_ISIS_EXT_INFO, rn->info);
		}

		route_table_finish(isis->ext_info[i]);
		isis->ext_info[i] = NULL;
	}
}

void isis_redist_update(struct isis_area *area, int level, int family, int type, uint16_t table)
{
	struct isis_redist *redist;
	struct route_table *ei_table;
	struct route_node *rn;
	struct isis_ext_info *info;

	redist = isis_redist_lookup(area, family, type, level, table);
	if (!redist)
		return;

	ei_table = get_ext_info(area->isis, family);
	for (rn = route_top(ei_table); rn; rn = srcdest_route_next(rn)) {
		if (!rn->info)
			continue;
		info = rn->info;

		const struct prefix *p, *src_p;

		srcdest_rnode_prefixes(rn, &p, &src_p);

		if (!is_redistributed_by(info, p, src_p, type, table))
			continue;

		isis_redist_update_ext_reach(area, level, redist, p,
					     (const struct prefix_ipv6 *)src_p, info);
	}
}

void isis_redist_set(struct isis_area *area, int level, int family, int type, uint32_t metric,
		     const char *policy, int originate_type, uint16_t table)
{
	int protocol = redist_protocol(family);
	struct isis_redist *redist = isis_redist_get(area, family, type, level,
						     table);
	int i;
	struct route_table *ei_table;
	struct route_node *rn;
	struct isis_ext_info *info;

	redist->redist = (type == DEFAULT_ROUTE) ? originate_type : 1;
	redist->metric = metric;
	isis_policy_bind(&redist->policy, policy);

	if (!area->ext_reach[protocol][level - 1]) {
		area->ext_reach[protocol][level - 1] = srcdest_table_init();
	}

	for (i = 0; i < REDIST_PROTOCOL_COUNT; i++) {
		if (!area->isis->ext_info[i]) {
			area->isis->ext_info[i] = srcdest_table_init();
		}
	}

	isis_zebra_redistribute_set(afi_for_redist_protocol(protocol), type,
				    area->isis->vrf_id, redist->table);

	if (type == DEFAULT_ROUTE && originate_type == DEFAULT_ORIGINATE_ALWAYS)
		isis_redist_ensure_default(area->isis, family);

	ei_table = get_ext_info(area->isis, family);
	for (rn = route_top(ei_table); rn; rn = srcdest_route_next(rn)) {
		if (!rn->info)
			continue;
		info = rn->info;

		const struct prefix *p, *src_p;

		srcdest_rnode_prefixes(rn, &p, &src_p);

		if (!is_redistributed_by(info, p, src_p, type, table))
			continue;

		isis_redist_update_ext_reach(area, level, redist, p,
					     (const struct prefix_ipv6 *)src_p,
					     info);
	}
}

static bool is_asked_for(struct isis *isis, int family, int type, uint16_t table)
{
	struct isis_area *area;

	frr_each (isis_area_list, &isis->area_list, area)
		for (int level = ISIS_LEVEL1; level <= ISIS_LEVEL2; level++)
			if (isis_redist_lookup(area, family, type, level, table))
				return true;
	return false;
}

/*
 * One redistribution less asks for the routes of the type. With the last one zebra
 * ends to tell of them, also that they are gone, and the VRF holds them no longer.
 */
static void ask_no_more(struct isis *isis, int family, int type, uint16_t table)
{
	struct route_table *ei_table = get_ext_info(isis, family);
	const struct prefix *p, *src_p;
	struct isis_ext_info *info;
	struct route_node *rn;

	if (is_asked_for(isis, family, type, table))
		return;
	isis_zebra_redistribute_unset(afi_for_redist_protocol(redist_protocol(family)), type,
				      isis->vrf_id, table);
	if (!ei_table)
		return;

	for (rn = route_top(ei_table); rn; rn = srcdest_route_next(rn)) {
		info = rn->info;
		/* the one of the setting is not from zebra */
		if (!info || info->origin == DEFAULT_ROUTE)
			continue;
		srcdest_rnode_prefixes(rn, &p, &src_p);
		if (is_asked_for(isis, family, info->origin, info->table) ||
		    (is_the_default(p, src_p) && is_asked_for(isis, family, DEFAULT_ROUTE, 0)))
			continue;
		XFREE(MTYPE_ISIS_EXT_INFO, rn->info);
		route_unlock_node(rn);
	}
}

void isis_redist_unset(struct isis_area *area, int level, int family, int type,
		       uint16_t table)
{
	struct isis_redist *redist = isis_redist_lookup(area, family, type,
							level, table);
	struct route_table *er_table = get_ext_reach(area, family, level);
	struct route_node *rn;
	struct isis_ext_info *info;
	struct list *redist_list;
	int protocol = redist_protocol(family);

	if (!redist || !redist->redist)
		return;

	redist->redist = 0;

	redist_list = area->redist_settings[protocol][type][level - 1];
	listnode_delete(redist_list, redist);
	isis_policy_bind(&redist->policy, NULL);
	XFREE(MTYPE_ISIS_REDISTRIBUTE, redist);

	if (!er_table) {
		zlog_warn("%s: External reachability table uninitialized.",
			  __func__);
		return;
	}

	for (rn = route_top(er_table); rn; rn = srcdest_route_next(rn)) {
		if (!rn->info)
			continue;
		info = rn->info;

		const struct prefix *p, *src_p;
		srcdest_rnode_prefixes(rn, &p, &src_p);

		if (!is_redistributed_by(info, p, src_p, type, table))
			continue;

		XFREE(MTYPE_ISIS_EXT_INFO, rn->info);
		route_unlock_node(rn);
	}

	lsp_regenerate_schedule(area, level, 0);
	ask_no_more(area->isis, family, type, table);
}

void isis_redist_unset_all(struct isis_area *area, int level, int family, int type)
{
	struct list *settings = area->redist_settings[redist_protocol(family)][type][level - 1];
	struct listnode *node, *nnode;
	struct isis_redist *redist;

	if (!settings)
		return;
	for (ALL_LIST_ELEMENTS(settings, node, nnode, redist))
		isis_redist_unset(area, level, family, type, redist->table);
}

void isis_redist_area_finish(struct isis_area *area)
{
	struct route_node *rn;
	int protocol;
	int level;
	int type;
	struct isis_redist *redist;
	struct listnode *node, *nnode;
	struct list *redist_list;

	for (protocol = 0; protocol < REDIST_PROTOCOL_COUNT; protocol++)
		for (level = 0; level < ISIS_LEVELS; level++) {
			for (type = 0; type < ZEBRA_ROUTE_MAX + 1; type++) {
				redist_list = area->redist_settings[protocol]
								   [type][level];
				if (!redist_list)
					continue;
				for (ALL_LIST_ELEMENTS(redist_list, node, nnode,
						       redist)) {
					const uint16_t table = redist->table;

					redist->redist = 0;
					isis_policy_bind(&redist->policy, NULL);
					listnode_delete(redist_list, redist);
					XFREE(MTYPE_ISIS_REDISTRIBUTE, redist);
					ask_no_more(area->isis,
						    afi_skt_for_redist_protocol(protocol), type,
						    table);
				}
				/* the next types and levels look at what the area still asks for */
				list_delete(&area->redist_settings[protocol][type][level]);
			}
			if (!area->ext_reach[protocol][level])
				continue;
			for (rn = route_top(area->ext_reach[protocol][level]);
			     rn; rn = srcdest_route_next(rn)) {
				if (rn->info)
					XFREE(MTYPE_ISIS_EXT_INFO, rn->info);
			}
			route_table_finish(area->ext_reach[protocol][level]);
			area->ext_reach[protocol][level] = NULL;
		}
}

#ifdef FABRICD
/* A line does not name a policy that its place can not apply, as no commit brings one. */
static bool vty_policy_taken(struct vty *vty, const struct isis_area *area, int family, int type,
			     const char *name)
{
	char errmsg[BUFSIZ];

	if (!name || isis_policy_binding_check(running_config->dnode, area, family, type, name,
					       errmsg, sizeof(errmsg)))
		return true;
	vty_out(vty, "%% %s\n", errmsg);
	return false;
}

DEFUN (isis_redistribute,
       isis_redistribute_cmd,
       "redistribute <ipv4 " PROTO_IP_REDIST_STR "|ipv6 " PROTO_IP6_REDIST_STR ">"
       " [{metric (0-16777215)|route-map RMAP_NAME}]",
       REDIST_STR
       "Redistribute IPv4 routes\n"
       PROTO_IP_REDIST_HELP
       "Redistribute IPv6 routes\n"
       PROTO_IP6_REDIST_HELP
       "Metric for redistributed routes\n"
       "ISIS default metric\n"
       "The policy that the routes pass\n"
       "Name of a policy of /policy\n")
{
	int idx_afi = 1;
	int idx_protocol = 2;
	int idx_metric_rmap = 1;
	VTY_DECLVAR_CONTEXT(isis_area, area);
	int family;
	int afi;
	uint8_t type;
	int level;
	unsigned long metric = 0;
	const char *policy = NULL;

	family = str2family(argv[idx_afi]->text);
	if (family < 0)
		return CMD_WARNING_CONFIG_FAILED;

	afi = family2afi(family);
	if (!afi)
		return CMD_WARNING_CONFIG_FAILED;

	type = proto_redistnum(afi, argv[idx_protocol]->text);
	if (type == ZEBRA_ROUTE_ERROR)
		return CMD_WARNING_CONFIG_FAILED;

	level = 2;

	if ((area->is_type & level) != level) {
		vty_out(vty, "Node is not a level-%d IS\n", level);
		return CMD_WARNING_CONFIG_FAILED;
	}

	if (argv_find(argv, argc, "metric", &idx_metric_rmap)) {
		metric = strtoul(argv[idx_metric_rmap + 1]->arg, NULL, 10);
	}

	idx_metric_rmap = 1;
	if (argv_find(argv, argc, "route-map", &idx_metric_rmap)) {
		policy = argv[idx_metric_rmap + 1]->arg;
	}

	if (!vty_policy_taken(vty, area, family, type, policy))
		return CMD_WARNING_CONFIG_FAILED;

	isis_redist_set(area, level, family, type, metric, policy, 0, 0);
	return 0;
}

DEFUN (no_isis_redistribute,
       no_isis_redistribute_cmd,
       "no redistribute <ipv4 " PROTO_IP_REDIST_STR "|ipv6 " PROTO_IP6_REDIST_STR ">",
       NO_STR
       REDIST_STR
       "Redistribute IPv4 routes\n"
       PROTO_IP_REDIST_HELP
       "Redistribute IPv6 routes\n"
       PROTO_IP6_REDIST_HELP)
{
	int idx_afi = 2;
	int idx_protocol = 3;
	VTY_DECLVAR_CONTEXT(isis_area, area);
	int type;
	int level;
	int family;
	int afi;

	family = str2family(argv[idx_afi]->arg);
	if (family < 0)
		return CMD_WARNING_CONFIG_FAILED;

	afi = family2afi(family);
	if (!afi)
		return CMD_WARNING_CONFIG_FAILED;

	type = proto_redistnum(afi, argv[idx_protocol]->text);
	if (type == ZEBRA_ROUTE_ERROR)
		return CMD_WARNING_CONFIG_FAILED;

	level = 2;

	isis_redist_unset(area, level, family, type, 0);
	return 0;
}

DEFUN (isis_default_originate,
       isis_default_originate_cmd,
       "default-information originate <ipv4|ipv6> [always] [{metric (0-16777215)|route-map RMAP_NAME}]",
       "Control distribution of default information\n"
       "Distribute a default route\n"
       "Distribute default route for IPv4\n"
       "Distribute default route for IPv6\n"
       "Always advertise default route\n"
       "Metric for default route\n"
       "ISIS default metric\n"
       "The policy that the routes pass\n"
       "Name of a policy of /policy\n")
{
	int idx_afi = 2;
	int idx_always = fabricd ? 3 : 4;
	int idx_metric_rmap = 1;
	VTY_DECLVAR_CONTEXT(isis_area, area);
	int family;
	int originate_type = DEFAULT_ORIGINATE;
	int level;
	unsigned long metric = 0;
	const char *policy = NULL;

	family = str2family(argv[idx_afi]->text);
	if (family < 0)
		return CMD_WARNING_CONFIG_FAILED;

	level = 2;

	if ((area->is_type & level) != level) {
		vty_out(vty, "Node is not a level-%d IS\n", level);
		return CMD_WARNING_CONFIG_FAILED;
	}

	if (argc > idx_always && strmatch(argv[idx_always]->text, "always")) {
		originate_type = DEFAULT_ORIGINATE_ALWAYS;
		idx_metric_rmap++;
	}

	if (argv_find(argv, argc, "metric", &idx_metric_rmap)) {
		metric = strtoul(argv[idx_metric_rmap + 1]->arg, NULL, 10);
	}

	idx_metric_rmap = 1;
	if (argv_find(argv, argc, "route-map", &idx_metric_rmap)) {
		policy = argv[idx_metric_rmap + 1]->arg;
	}

	if (!vty_policy_taken(vty, area, family, DEFAULT_ROUTE, policy))
		return CMD_WARNING_CONFIG_FAILED;

	if (family == AF_INET6 && originate_type != DEFAULT_ORIGINATE_ALWAYS) {
		vty_out(vty,
			"Zebra doesn't implement default-originate for IPv6 yet\n");
		vty_out(vty,
			"so use with care or use default-originate always.\n");
	}

	isis_redist_set(area, level, family, DEFAULT_ROUTE, metric, policy, originate_type, 0);
	return 0;
}

DEFUN (no_isis_default_originate,
       no_isis_default_originate_cmd,
       "no default-information originate <ipv4|ipv6>",
       NO_STR
       "Control distribution of default information\n"
       "Distribute a default route\n"
       "Distribute default route for IPv4\n"
       "Distribute default route for IPv6\n")
{
	int idx_afi = 3;
	VTY_DECLVAR_CONTEXT(isis_area, area);
	int family;
	int level;

	family = str2family(argv[idx_afi]->text);
	if (family < 0)
		return CMD_WARNING_CONFIG_FAILED;

	level = 2;

	isis_redist_unset(area, level, family, DEFAULT_ROUTE, 0);
	return 0;
}
#endif /* ifdef FABRICD */

int isis_redist_config_write(struct vty *vty, struct isis_area *area,
			     int family)
{
	int type;
	int level;
	int write = 0;
	struct isis_redist *redist;
	struct list *redist_list;
	const char *family_str;
	struct listnode *node;

	if (family == AF_INET)
		family_str = "ipv4";
	else if (family == AF_INET6)
		family_str = "ipv6";
	else
		return 0;

	for (type = 0; type < ZEBRA_ROUTE_MAX; type++) {
		if (type == PROTO_TYPE)
			continue;

		for (level = 1; level <= ISIS_LEVELS; level++) {
			redist_list = area->redist_settings[redist_protocol(
				family)][type][level - 1];
			if (!redist_list)
				continue;
			for (ALL_LIST_ELEMENTS_RO(redist_list, node, redist)) {
				if (!redist->redist)
					continue;
				vty_out(vty, " redistribute %s %s", family_str,
					zebra_route_string(type));
				if (type == ZEBRA_ROUTE_TABLE)
					vty_out(vty, " %u", redist->table);
				if (!fabricd)
					vty_out(vty, " level-%d", level);
				if (redist->metric)
					vty_out(vty, " metric %u",
						redist->metric);
				if (redist->policy)
					vty_out(vty, " route-map %s", redist->policy->text);
				vty_out(vty, "\n");
				write++;
			}
		}
	}

	for (level = 1; level <= ISIS_LEVELS; level++) {
		redist = isis_redist_lookup(area, family, DEFAULT_ROUTE, level,
					    0);
		if (!redist)
			continue;
		if (!redist->redist)
			continue;
		vty_out(vty, " default-information originate %s",
			family_str);
		if (!fabricd)
			vty_out(vty, " level-%d", level);
		if (redist->redist == DEFAULT_ORIGINATE_ALWAYS)
			vty_out(vty, " always");
		if (redist->metric)
			vty_out(vty, " metric %u", redist->metric);
		if (redist->policy)
			vty_out(vty, " route-map %s", redist->policy->text);
		vty_out(vty, "\n");
		write++;
	}

	return write;
}

void isis_redist_init(void)
{
#ifdef FABRICD
	install_element(ROUTER_NODE, &isis_redistribute_cmd);
	install_element(ROUTER_NODE, &no_isis_redistribute_cmd);

	install_element(ROUTER_NODE, &isis_default_originate_cmd);
	install_element(ROUTER_NODE, &no_isis_default_originate_cmd);
#endif /* ifdef FABRICD */
}
