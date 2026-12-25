// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Configuration API of the address families of an instance, see
 * bgp_af_cfg.h. The bodies of the setters are the ones of the classic CLI
 * handlers: the same order of side effects, the same result when the
 * value is already set.
 */

#include <zebra.h>

#ifdef GNU_LINUX
#include <linux/rtnetlink.h> //RT_TABLE_XXX
#endif

#include "command.h"
#include "linklist.h"
#include "log.h"
#include "memory.h"
#include "mpls.h"
#include "prefix.h"
#include "routemap.h"
#include "vrf.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_af_cfg.h"
#include "bgpd/bgp_cfg.h"
#include "bgpd/bgp_clear.h"
#include "bgpd/bgp_damp.h"
#include "bgpd/bgp_debug.h"
#include "bgpd/bgp_ls.h"
#include "bgpd/bgp_memory.h"
#include "bgpd/bgp_mpath.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_session_hold.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_zebra.h"

/* Networks, aggregates, table-map, distance, dampening. */

enum bgp_cfg_result bgp_af_network_unset_rule(bool configured, struct bgp_cfg_out *out)
{
	if (!configured) {
		bgp_cfg_out_add(out, "%% Can't find static route specified\n");
		return BGP_CFG_REFUSED;
	}

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_af_network_unset_match_rule(uint32_t label_index,
						    uint32_t configured_label_index,
						    const char *rmap, const char *configured_rmap,
						    struct bgp_cfg_out *out)
{
	if ((label_index != BGP_INVALID_LABEL_INDEX) && (label_index != configured_label_index)) {
		bgp_cfg_out_add(out, "%% label-index doesn't match static route\n");
		return BGP_CFG_REFUSED;
	}

	if ((rmap && configured_rmap) && strcmp(rmap, configured_rmap)) {
		bgp_cfg_out_add(out, "%% route-map name doesn't match static route\n");
		return BGP_CFG_REFUSED;
	}

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_af_network_set_rule(uint32_t label_index, uint32_t old_label_index,
					    struct bgp_cfg_out *out)
{
	if (old_label_index != label_index) {
		bgp_cfg_out_add(out, "%% cannot change label-index\n");
		return BGP_CFG_REFUSED;
	}

	return BGP_CFG_OK;
}

/*
 * The table of the networks of one RD of vpn and evpn. The RD's node in
 * static_routes holds one lock for it while the RD has a network, as
 * bgp_afi_node_get() does in the RIB: got for a network that is set, made
 * when the RD has none; every other lock taken here is given back.
 */
static struct bgp_table *network_rd_table_get(struct bgp *bgp, afi_t afi, safi_t safi,
					      const struct prefix_rd *prd)
{
	struct bgp_dest *pdest;

	pdest = bgp_node_get(bgp->static_routes[afi][safi], (const struct prefix *)prd);
	if (!bgp_dest_has_bgp_path_info_data(pdest))
		bgp_dest_set_bgp_table_info(pdest, bgp_table_init(bgp, afi, safi));
	else
		bgp_dest_unlock_node(pdest);
	return bgp_dest_get_bgp_table_info(pdest);
}

/* The RD's table goes with its last network, and the RD's node with it. */
static void network_rd_table_release(struct bgp_dest *pdest)
{
	struct bgp_table *table = bgp_dest_get_bgp_table_info(pdest);

	if (bgp_table_count(table))
		return;
	bgp_dest_table_detach(pdest);
}

/* The EVPN attributes of a network that holds none: each one given (NULL: none). */
static void network_evpn_set(struct bgp_static *bgp_static, const esi_t *esi,
			     const struct ethaddr *routermac, const struct prefix *gw_ip)
{
	if (esi) {
		bgp_static->eth_s_id = XCALLOC(MTYPE_ATTR, sizeof(esi_t));
		*bgp_static->eth_s_id = *esi;
	}
	if (routermac) {
		bgp_static->router_mac = XCALLOC(MTYPE_ATTR, ETH_ALEN + 1);
		memcpy(bgp_static->router_mac, routermac, ETH_ALEN);
	}
	if (gw_ip)
		prefix_copy(&bgp_static->gatewayIp, gw_ip);
}

/* The body of upstream FRR's bgp_static_set() (bgp_route.c), the part behind the parse. */
enum bgp_cfg_result bgp_af_network_set(struct bgp *bgp, afi_t afi, safi_t safi,
				       const struct prefix *p, const struct prefix_rd *prd,
				       const char *rd_str, mpls_label_t label, const char *rmap,
				       int backdoor, uint32_t label_index, const esi_t *esi,
				       const struct ethaddr *routermac, const struct prefix *gw_ip,
				       struct bgp_cfg_out *out)
{
	enum bgp_cfg_result ret;
	struct bgp_static *bgp_static;
	struct bgp_dest *dest;
	struct bgp_table *table;
	uint8_t need_update = 0;
	bool backdoor_changed = false;

	if (safi == SAFI_MPLS_VPN || safi == SAFI_EVPN)
		table = network_rd_table_get(bgp, afi, safi, prd);
	else
		table = bgp->static_routes[afi][safi];

	dest = bgp_node_get(table, p);

	bgp_static = bgp_dest_get_bgp_static_info(dest);
	if (bgp_static) {
		/* Configuration change. */
		/* Label index cannot be changed. */
		ret = bgp_af_network_set_rule(label_index, bgp_static->label_index, out);
		if (ret != BGP_CFG_OK) {
			bgp_dest_unlock_node(dest);
			return ret;
		}

		/* Check previous routes are installed into BGP.  */
		if (bgp_static->valid && bgp_static->backdoor != backdoor)
			need_update = 1;
		backdoor_changed = !!bgp_static->backdoor != !!backdoor;

		bgp_static->backdoor = backdoor;

		/*
		 * The label of vpn and evpn is replaced in place, as a new
		 * network stores it: bgp_static_update() below sends the
		 * path again with it.
		 */
		if (safi == SAFI_MPLS_VPN || safi == SAFI_EVPN)
			bgp_static->label = label;

		if (rmap) {
			XFREE(MTYPE_ROUTE_MAP_NAME, bgp_static->rmap.name);
			route_map_counter_decrement(bgp_static->rmap.map);
			bgp_static->rmap.name = XSTRDUP(MTYPE_ROUTE_MAP_NAME, rmap);
			bgp_static->rmap.map = route_map_lookup_by_name(rmap);
			route_map_counter_increment(bgp_static->rmap.map);
		} else {
			XFREE(MTYPE_ROUTE_MAP_NAME, bgp_static->rmap.name);
			route_map_counter_decrement(bgp_static->rmap.map);
			bgp_static->rmap.map = NULL;
			bgp_static->valid = 0;
		}

		/* the EVPN attributes are the ones given, NULL takes one away */
		if (safi == SAFI_EVPN) {
			XFREE(MTYPE_ATTR, bgp_static->eth_s_id);
			XFREE(MTYPE_ATTR, bgp_static->router_mac);
			memset(&bgp_static->gatewayIp, 0, sizeof(bgp_static->gatewayIp));
			network_evpn_set(bgp_static, esi, routermac, gw_ip);
		}
		bgp_dest_unlock_node(dest);
	} else {
		/* New configuration. */
		backdoor_changed = !!backdoor;
		bgp_static = bgp_static_new();
		bgp_static->backdoor = backdoor;
		bgp_static->valid = 0;
		bgp_static->igpmetric = 0;
		bgp_static->igpnexthop.s_addr = INADDR_ANY;
		bgp_static->label_index = label_index;
		bgp_static->label = label;
		if (prd)
			bgp_static->prd = *prd;

		if (rd_str)
			bgp_static->prd_pretty = XSTRDUP(MTYPE_BGP_NAME, rd_str);

		if (rmap) {
			XFREE(MTYPE_ROUTE_MAP_NAME, bgp_static->rmap.name);
			route_map_counter_decrement(bgp_static->rmap.map);
			bgp_static->rmap.name = XSTRDUP(MTYPE_ROUTE_MAP_NAME, rmap);
			bgp_static->rmap.map = route_map_lookup_by_name(rmap);
			route_map_counter_increment(bgp_static->rmap.map);
		}

		if (safi == SAFI_EVPN)
			network_evpn_set(bgp_static, esi, routermac, gw_ip);

		bgp_dest_set_bgp_static_info(dest, bgp_static);
	}

	bgp_static->valid = 1;
	if (need_update)
		bgp_static_withdraw(bgp, p, afi, safi, NULL);

	if (!bgp_static->backdoor)
		bgp_static_update(bgp, p, bgp_static, afi, safi);

	/*
	 * A backdoor gives the routes of p from peers the local distance
	 * (bgp_distance_apply()): zebra gets the one it holds again. Where
	 * the network's own path takes over or gives way, the best path
	 * selection sends what changes.
	 */
	if (backdoor_changed)
		bgp_zebra_announce_prefix(bgp, afi, safi, p);

	return BGP_CFG_OK;
}

/* The body of upstream FRR's bgp_static_set() (bgp_route.c), the part behind the parse. */
enum bgp_cfg_result bgp_af_network_unset(struct bgp *bgp, afi_t afi, safi_t safi,
					 const struct prefix *p, struct prefix_rd *prd,
					 uint32_t label_index, const char *rmap,
					 struct bgp_cfg_out *out)
{
	enum bgp_cfg_result ret;
	struct bgp_static *bgp_static;
	struct bgp_dest *pdest = NULL;
	struct bgp_dest *dest = NULL;
	struct bgp_table *table = NULL;
	bool backdoor;

	/*
	 * An RD without a network has no node: a network under an RD that
	 * has none is refused as any network that is not there.
	 */
	if (safi == SAFI_MPLS_VPN || safi == SAFI_EVPN) {
		pdest = bgp_node_lookup(bgp->static_routes[afi][safi], (const struct prefix *)prd);
		if (pdest) {
			table = bgp_dest_get_bgp_table_info(pdest);
			/* the lookup's lock; the RD's own stays while it has a network */
			bgp_dest_unlock_node(pdest);
		}
	} else {
		table = bgp->static_routes[afi][safi];
	}

	/* Set BGP static route configuration. */
	if (table)
		dest = bgp_node_lookup(table, p);

	ret = bgp_af_network_unset_rule(dest != NULL, out);
	if (ret != BGP_CFG_OK)
		return ret;

	bgp_static = bgp_dest_get_bgp_static_info(dest);
	backdoor = bgp_static && bgp_static->backdoor;
	if (bgp_static) {
		ret = bgp_af_network_unset_match_rule(label_index, bgp_static->label_index, rmap,
						      bgp_static->rmap.name, out);
		if (ret != BGP_CFG_OK) {
			bgp_dest_unlock_node(dest);
			return ret;
		}

		/* Update BGP RIB. */
		if (!bgp_static->backdoor) {
			if (safi == SAFI_MPLS_VPN || safi == SAFI_EVPN)
				bgp_static_withdraw(bgp, p, afi, safi, prd);
			else
				bgp_static_withdraw(bgp, p, afi, safi, NULL);
		}

		/* Clear configuration. */
		bgp_static_free(bgp_static);
	}

	bgp_dest_set_bgp_static_info(dest, NULL);
	dest = bgp_dest_unlock_node(dest);
	assert(dest);
	bgp_dest_unlock_node(dest);
	if (pdest)
		network_rd_table_release(pdest);

	/* the routes of p from peers lose the local distance of the backdoor */
	if (backdoor)
		bgp_zebra_announce_prefix(bgp, afi, safi, p);

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_af_aggregate_unset_rule(bool configured, struct bgp_cfg_out *out)
{
	if (!configured) {
		bgp_cfg_out_add(out, "%% There is no aggregate-address configuration.\n");
		return BGP_CFG_REFUSED;
	}

	return BGP_CFG_OK;
}

/* The body of upstream FRR's bgp_aggregate_unset() (bgp_route.c), the part behind the parse. */
enum bgp_cfg_result bgp_af_aggregate_unset(struct bgp *bgp, afi_t afi, safi_t safi,
					   const struct prefix *p, struct bgp_cfg_out *out)
{
	enum bgp_cfg_result ret;
	struct bgp_dest *dest;
	struct bgp_aggregate *aggregate;

	/* Old configuration check. */
	dest = bgp_node_lookup(bgp->aggregate[afi][safi], p);
	ret = bgp_af_aggregate_unset_rule(dest != NULL, out);
	if (ret != BGP_CFG_OK)
		return ret;

	aggregate = bgp_dest_get_bgp_aggregate_info(dest);
	ret = bgp_af_aggregate_unset_rule(aggregate != NULL, out);
	if (ret != BGP_CFG_OK) {
		bgp_dest_unlock_node(dest);
		return ret;
	}

	/*
	 * The aggregate's UPA goes with it, while it is still on the node: a
	 * prefix the global UPA wants is handed to it, the others withdrawn.
	 */
	if (aggregate->upa_enabled)
		bgp_upa_withdraw_all(bgp, p, afi, safi);

	bgp_aggregate_delete(bgp, p, afi, safi, aggregate);

	/*
	 * Ensure count is 0 to force bgp_aggregate_install() to uninstall.
	 * bgp_aggregate_delete() should have already decremented the count,
	 * but we set it explicitly to be certain.
	 */
	aggregate->count = 0;

	bgp_aggregate_install(bgp, afi, safi, p, 0, NULL, NULL, NULL, NULL, 0, aggregate);

	/* Unlock aggregate address configuration. */
	bgp_dest_set_bgp_aggregate_info(dest, NULL);

	bgp_free_aggregate_info(aggregate);
	dest = bgp_dest_unlock_node(dest);
	assert(dest);
	bgp_dest_unlock_node(dest);

	return BGP_CFG_OK;
}

/* The body of upstream FRR's bgp_aggregate_set() (bgp_route.c), the part behind the parse. */
enum bgp_cfg_result bgp_af_aggregate_set(struct bgp *bgp, afi_t afi, safi_t safi,
					 const struct prefix *p, const char *rmap,
					 uint8_t summary_only, uint8_t as_set, uint8_t origin,
					 bool match_med, const char *suppress_map,
					 bool upa_enabled, bool upa_drop, uint32_t upa_max_routes,
					 struct bgp_cfg_out *out)
{
	struct bgp_dest *dest;
	struct bgp_aggregate *aggregate;
	bool replaced = false;

	/* Old configuration check. */
	dest = bgp_node_get(bgp->aggregate[afi][safi], p);
	aggregate = bgp_dest_get_bgp_aggregate_info(dest);

	if (aggregate) {
		/* Check for duplicate configs */
		if (bgp_aggregate_cmp_params(aggregate, rmap, summary_only, as_set, origin,
					     match_med, suppress_map, upa_enabled, upa_drop,
					     upa_max_routes)) {
			bgp_dest_unlock_node(dest);
			return BGP_CFG_OK;
		}

		bgp_cfg_out_add(out, "There is already same aggregate network.\n");
		/* try to remove the old entry */
		if (bgp_af_aggregate_unset(bgp, afi, safi, p, out) != BGP_CFG_OK) {
			bgp_cfg_out_add(out, "Error deleting aggregate.\n");
			bgp_dest_unlock_node(dest);
			return BGP_CFG_REFUSED;
		}
		replaced = true;
	}

	/* Make aggregate address structure. */
	aggregate = bgp_aggregate_new();
	aggregate->summary_only = summary_only;
	aggregate->match_med = match_med;

	/* Network operators MUST NOT locally generate any new
	 * announcements containing AS_SET or AS_CONFED_SET. If they have
	 * announced routes with AS_SET or AS_CONFED_SET in them, then they
	 * SHOULD withdraw those routes and re-announce routes for the
	 * aggregate or component prefixes (i.e., the more-specific routes
	 * subsumed by the previously aggregated route) without AS_SET
	 * or AS_CONFED_SET in the updates.
	 */
	if (bgp->reject_as_sets) {
		if (as_set == AGGREGATE_AS_SET) {
			zlog_warn("%s: Ignoring as-set because `bgp reject-as-sets` is enabled.",
				  "bgp_aggregate_set");
			bgp_cfg_out_add(out,
					"Ignoring as-set because `bgp reject-as-sets` is enabled.\n");
		}
	}

	aggregate->as_set = as_set;

	/* Override ORIGIN attribute if defined.
	 * E.g.: Cisco and Juniper set ORIGIN for aggregated address
	 * to IGP which is not what rfc4271 says.
	 * This enables the same behavior, optionally.
	 */
	aggregate->origin = origin;

	if (rmap) {
		XFREE(MTYPE_ROUTE_MAP_NAME, aggregate->rmap.name);
		route_map_counter_decrement(aggregate->rmap.map);
		aggregate->rmap.name = XSTRDUP(MTYPE_ROUTE_MAP_NAME, rmap);
		aggregate->rmap.map = route_map_lookup_by_name(rmap);
		route_map_counter_increment(aggregate->rmap.map);
	}

	if (suppress_map) {
		XFREE(MTYPE_ROUTE_MAP_NAME, aggregate->suppress_map_name);
		route_map_counter_decrement(aggregate->suppress_map);

		aggregate->suppress_map_name = XSTRDUP(MTYPE_ROUTE_MAP_NAME, suppress_map);
		aggregate->suppress_map = route_map_lookup_by_name(aggregate->suppress_map_name);
		route_map_counter_increment(aggregate->suppress_map);
	}

	/* UPA (Unreachable Prefix Announcement) configuration */
	aggregate->upa_enabled = upa_enabled;
	aggregate->upa_drop = upa_drop;
	aggregate->upa_max_routes = upa_max_routes;

	if (BGP_DEBUG(upa, UPA))
		zlog_debug("%s: aggregate %pFX upa_enabled=%d upa_drop=%d upa_max_routes=%u",
			   "bgp_aggregate_set", p, upa_enabled, upa_drop, upa_max_routes);

	bgp_dest_set_bgp_aggregate_info(dest, aggregate);

	/* Aggregate address insert into BGP routing table. */
	if (!bgp_aggregate_route(bgp, p, afi, safi, aggregate)) {
		/* Keep table state consistent and avoid stale aggregate pointer. */
		bgp_dest_set_bgp_aggregate_info(dest, NULL);
		bgp_aggregate_free(aggregate);
		bgp_dest_unlock_node(dest);
		/* kept: the old aggregate was removed before this refusal */
		return replaced ? BGP_CFG_STORED_REFUSED : BGP_CFG_REFUSED;
	}

	/*
	 * UPA: an aggregate replaced took its UPA back at its removal
	 * (bgp_af_aggregate_unset()). The new one, with UPA, wants the
	 * unreachable prefixes it covers, with its own D-bit and maximum.
	 */
	if (upa_enabled) {
		if (BGP_DEBUG(upa, UPA))
			zlog_debug("%s: UPA enabled on aggregate %pFX, originating UPA routes",
				   "bgp_aggregate_set", p);
		bgp_upa_originate_all(bgp, p, afi, safi, aggregate);
	}

	return BGP_CFG_OK;
}

/* The body of upstream FRR's bgp_table_map_set() (bgp_route.c). */
enum bgp_cfg_result bgp_af_table_map_set(struct bgp *bgp, afi_t afi, safi_t safi, const char *name)
{
	struct bgp_rmap *rmap;

	rmap = &bgp->table_map[afi][safi];
	XFREE(MTYPE_ROUTE_MAP_NAME, rmap->name);
	route_map_counter_decrement(rmap->map);
	rmap->name = XSTRDUP(MTYPE_ROUTE_MAP_NAME, name);
	rmap->map = route_map_lookup_by_name(name);
	route_map_counter_increment(rmap->map);

	if (bgp_fibupd_safi(safi))
		bgp_zebra_announce_table(bgp, afi, safi);

	return BGP_CFG_OK;
}

/* The body of upstream FRR's bgp_table_map_unset() (bgp_route.c). */
enum bgp_cfg_result bgp_af_table_map_unset(struct bgp *bgp, afi_t afi, safi_t safi)
{
	struct bgp_rmap *rmap;

	rmap = &bgp->table_map[afi][safi];
	XFREE(MTYPE_ROUTE_MAP_NAME, rmap->name);
	route_map_counter_decrement(rmap->map);
	rmap->map = NULL;

	if (bgp_fibupd_safi(safi))
		bgp_zebra_announce_table(bgp, afi, safi);

	return BGP_CFG_OK;
}

/* The three distances of afi/safi written, without the walk: true where one changed. */
bool bgp_af_distance_write(struct bgp *bgp, afi_t afi, safi_t safi, uint8_t distance_ebgp,
			   uint8_t distance_ibgp, uint8_t distance_local)
{
	if (bgp->distance_ebgp[afi][safi] == distance_ebgp &&
	    bgp->distance_ibgp[afi][safi] == distance_ibgp &&
	    bgp->distance_local[afi][safi] == distance_local)
		return false;

	bgp->distance_ebgp[afi][safi] = distance_ebgp;
	bgp->distance_ibgp[afi][safi] = distance_ibgp;
	bgp->distance_local[afi][safi] = distance_local;
	return true;
}

enum bgp_cfg_result bgp_af_distance_source_unset_rule(bool configured, int distance,
						      int configured_distance,
						      struct bgp_cfg_out *out)
{
	if (!configured) {
		bgp_cfg_out_add(out, "Can't find specified prefix\n");
		return BGP_CFG_REFUSED;
	}

	if (configured_distance != distance) {
		bgp_cfg_out_add(out, "Distance does not match configured\n");
		return BGP_CFG_REFUSED;
	}

	return BGP_CFG_OK;
}

/* The body of upstream FRR's bgp_distance_set() (bgp_route.c), the part behind the parse. */
enum bgp_cfg_result bgp_af_distance_source_set(struct bgp *bgp, afi_t afi, safi_t safi,
					       const struct prefix *p, uint8_t distance,
					       const char *access_list)
{
	struct bgp_dest *dest;
	struct bgp_distance *bdistance;

	/* Get BGP distance node. */
	dest = bgp_node_get(bgp->distance_table[afi][safi], p);
	bdistance = bgp_dest_get_bgp_distance_info(dest);
	if (bdistance)
		bgp_dest_unlock_node(dest);
	else {
		bdistance = bgp_distance_new();
		bgp_dest_set_bgp_distance_info(dest, bdistance);
	}

	/* Set distance value. */
	bdistance->distance = distance;

	/* Reset access-list configuration. */
	XFREE(MTYPE_AS_LIST, bdistance->access_list);
	if (access_list)
		bdistance->access_list = XSTRDUP(MTYPE_AS_LIST, access_list);

	return BGP_CFG_OK;
}

/* The body of upstream FRR's bgp_distance_unset() (bgp_route.c), the part behind the parse. */
enum bgp_cfg_result bgp_af_distance_source_unset(struct bgp *bgp, afi_t afi, safi_t safi,
						 const struct prefix *p, int distance,
						 struct bgp_cfg_out *out)
{
	enum bgp_cfg_result ret;
	struct bgp_dest *dest;
	struct bgp_distance *bdistance;

	dest = bgp_node_lookup(bgp->distance_table[afi][safi], p);
	if (!dest)
		return bgp_af_distance_source_unset_rule(false, distance, 0, out);

	bdistance = bgp_dest_get_bgp_distance_info(dest);

	ret = bgp_af_distance_source_unset_rule(true, distance, bdistance->distance, out);
	if (ret != BGP_CFG_OK) {
		bgp_dest_unlock_node(dest);
		return ret;
	}

	XFREE(MTYPE_AS_LIST, bdistance->access_list);
	bgp_distance_free(bdistance);

	bgp_dest_set_bgp_path_info(dest, NULL);
	dest = bgp_dest_unlock_node(dest);
	assert(dest);
	bgp_dest_unlock_node(dest);

	return BGP_CFG_OK;
}

/* The body of upstream FRR's bgp_damp_set (bgp_route.c). */
enum bgp_cfg_result bgp_af_dampening_set(struct bgp *bgp, afi_t afi, safi_t safi, time_t half,
					 unsigned int reuse, unsigned int suppress, time_t max)
{
	/* returns 0 on every path (bgp_damp.c) */
	bgp_damp_enable(bgp, afi, safi, half, reuse, suppress, max);
	return BGP_CFG_OK;
}

/* The body of upstream FRR's bgp_damp_unset (bgp_route.c). */
enum bgp_cfg_result bgp_af_dampening_unset(struct bgp *bgp, afi_t afi, safi_t safi)
{
	/* returns 0 on every path (bgp_damp.c) */
	bgp_damp_disable(bgp, afi, safi);
	return BGP_CFG_OK;
}

/* Redistribution, maximum-paths, prefer-global, upa. */

/* The route-map step of bgp_af_redistribute_set(): whether it changed the entry. */
static bool bgp_af_redistribute_rmap_step(struct bgp_redist *red,
					  enum bgp_af_redistribute_option option,
					  const char *rmap_name, struct route_map *route_map)
{
	switch (option) {
	case BGP_AF_REDISTRIBUTE_GIVE:
		return bgp_redistribute_rmap_set(red, rmap_name, route_map);
	case BGP_AF_REDISTRIBUTE_REMOVE:
		return bgp_redistribute_rmap_unset(red);
	case BGP_AF_REDISTRIBUTE_KEEP:
		break;
	}

	return false;
}

/* The metric step of bgp_af_redistribute_set(): whether it changed the entry. */
static bool bgp_af_redistribute_metric_step(struct bgp *bgp, struct bgp_redist *red, afi_t afi,
					    int type, enum bgp_af_redistribute_option option,
					    uint32_t metric)
{
	switch (option) {
	case BGP_AF_REDISTRIBUTE_GIVE:
		return bgp_redistribute_metric_set(bgp, red, afi, type, metric);
	case BGP_AF_REDISTRIBUTE_REMOVE:
		return bgp_redistribute_metric_unset(bgp, red, afi, type);
	case BGP_AF_REDISTRIBUTE_KEEP:
		break;
	}

	return false;
}

/*
 * Upstream FRR: bgp_vty.c (bgp_redistribute_ipv4, bgp_redistribute_ipv4_rmap,
 * bgp_redistribute_ipv4_metric, bgp_redistribute_ipv4_rmap_metric,
 * bgp_redistribute_ipv4_metric_rmap, the five bgp_redistribute_ipv4_ospf
 * forms, their IPv6 counterparts and bgp_redistribute_ipv6_table).
 */
enum bgp_cfg_result bgp_af_redistribute_set(struct bgp *bgp, afi_t afi, int type,
					    unsigned short instance,
					    enum bgp_af_redistribute_option rmap_option,
					    const char *rmap_name, struct route_map *route_map,
					    enum bgp_af_redistribute_option metric_option,
					    uint32_t metric, bool metric_first)
{
	struct bgp_redist *red;
	bool changed = false;
	/* given again is a fact of the configuration */
	bool given_again = bgp_redist_lookup(bgp, afi, type, instance) != NULL;

	red = bgp_redist_add(bgp, afi, type, instance);
	if (metric_first)
		changed |= bgp_af_redistribute_metric_step(bgp, red, afi, type, metric_option,
							   metric);
	changed |= bgp_af_redistribute_rmap_step(red, rmap_option, rmap_name, route_map);
	if (!metric_first)
		changed |= bgp_af_redistribute_metric_step(bgp, red, afi, type, metric_option,
							   metric);

	/*
	 * kept: the warning for an entry given again comes behind the writes of
	 * the entry, the route-map and the metric, decided by the configuration
	 * (the entry was there and nothing of it changed), not by the
	 * registration in the zclient: one answer for an instance with a VRF ID
	 * and one without (which has no registration), the same before and
	 * after zebra restarted
	 */
	bgp_redistribute_set(bgp, afi, type, instance, changed);
	if (given_again && !changed)
		return BGP_CFG_STORED_WARNED;

	return BGP_CFG_OK;
}

/*
 * Upstream FRR: bgp_vty.c (no_bgp_redistribute_ipv4_ospf,
 * no_bgp_redistribute_ipv4, no_bgp_redistribute_ipv6_table,
 * no_bgp_redistribute_ipv6).
 */
enum bgp_cfg_result bgp_af_redistribute_unset(struct bgp *bgp, afi_t afi, int type,
					      unsigned short instance)
{
	bgp_redistribute_unset(bgp, afi, type, instance);

	return BGP_CFG_OK;
}

/* The body of upstream FRR's bgp_af_nexthop_prefer_global (bgp_vty.c), both forms. */
static void bgp_af_nexthop_prefer_global_write(struct bgp *bgp, afi_t afi, safi_t safi, bool enable)
{
	safi_t rx_safi;

	if (bgp->nexthop_prefer_global[afi][safi] == enable)
		return;
	bgp->nexthop_prefer_global[afi][safi] = enable;
	/*
	 * Every wire family that reads the setting from this slot
	 * (bgp_cfg_safi()) takes its routes again: labeled unicast too, for
	 * the slot of unicast. The hold is bgp_clear_soft_in()'s.
	 */
	FOREACH_SAFI (rx_safi)
		if (bgp_cfg_safi(BGP_CFG_RX_PATH, rx_safi) == safi)
			bgp_clear_soft_in(bgp, afi, rx_safi);
}

enum bgp_cfg_result bgp_af_nexthop_prefer_global_set(struct bgp *bgp, afi_t afi, safi_t safi)
{
	bgp_af_nexthop_prefer_global_write(bgp, afi, safi, true);

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_af_nexthop_prefer_global_unset(struct bgp *bgp, afi_t afi, safi_t safi)
{
	bgp_af_nexthop_prefer_global_write(bgp, afi, safi, false);

	return BGP_CFG_OK;
}

/* The body of upstream FRR's upa_originate_all (bgp_vty.c). */
enum bgp_cfg_result bgp_af_upa_originate_all_set(struct bgp *bgp, afi_t afi, safi_t safi)
{
	/* Enable global UPA */
	bgp->upa_enabled[afi][safi] = true;

	/* Originate UPA routes for all currently unreachable prefixes */
	bgp_upa_originate_global(bgp, afi, safi);

	return BGP_CFG_OK;
}

/* The body of upstream FRR's no_upa_originate_all (bgp_vty.c). */
enum bgp_cfg_result bgp_af_upa_originate_all_unset(struct bgp *bgp, afi_t afi, safi_t safi)
{
	/* Withdraw all global UPA routes */
	bgp_upa_withdraw_global(bgp, afi, safi);

	/* Disable global UPA */
	bgp->upa_enabled[afi][safi] = false;

	return BGP_CFG_OK;
}

/* The body of upstream FRR's upa_max_routes_global (bgp_vty.c). */
enum bgp_cfg_result bgp_af_upa_max_routes_set(struct bgp *bgp, afi_t afi, safi_t safi, uint32_t max)
{
	bgp->upa_max_routes[afi][safi] = max;

	return BGP_CFG_OK;
}

/* The body of upstream FRR's no_upa_max_routes_global (bgp_vty.c). */
enum bgp_cfg_result bgp_af_upa_max_routes_unset(struct bgp *bgp, afi_t afi, safi_t safi)
{
	/* Reset to unlimited (0) */
	bgp->upa_max_routes[afi][safi] = 0;

	return BGP_CFG_OK;
}

/* The body of upstream FRR's upa_drop_global and no_upa_drop_global (bgp_vty.c). */
static void bgp_af_upa_drop_write(struct bgp *bgp, afi_t afi, safi_t safi, bool drop)
{
	bgp->upa_drop[afi][safi] = drop;

	/* If global UPA is already enabled, re-originate with new D-bit setting */
	if (bgp->upa_enabled[afi][safi]) {
		bgp_upa_withdraw_global(bgp, afi, safi);
		bgp_upa_originate_global(bgp, afi, safi);
	}
}

enum bgp_cfg_result bgp_af_upa_drop_set(struct bgp *bgp, afi_t afi, safi_t safi)
{
	bgp_af_upa_drop_write(bgp, afi, safi, true);

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_af_upa_drop_unset(struct bgp *bgp, afi_t afi, safi_t safi)
{
	bgp_af_upa_drop_write(bgp, afi, safi, false);

	return BGP_CFG_OK;
}

/* The body of upstream FRR's bgp_ls_distribute_bgp_fabric (bgp_vty.c). */
enum bgp_cfg_result bgp_af_ls_distribute_set(struct bgp *bgp, uint64_t instance_id,
					     struct bgp_cfg_out *out)
{
	if (!bgp->ls_info) {
		bgp_cfg_out_add(out, "%% BGP-LS not initialized\n");
		return BGP_CFG_REFUSED;
	}

	if (bgp->ls_info->enable_distribution && bgp->ls_info->instance_id == instance_id)
		return BGP_CFG_OK;

	/* the routes carry the identifier in their key: the old ones go first */
	if (bgp->ls_info->enable_distribution)
		bgp_ls_withdraw_all(bgp);

	bgp->ls_info->instance_id = instance_id;
	bgp->ls_info->enable_distribution = true;

	bgp_redist_add(bgp, AFI_IP6, ZEBRA_ROUTE_ALL, 0);
	if (bgp_redistribute_set(bgp, AFI_IP6, ZEBRA_ROUTE_ALL, 0, false) != CMD_SUCCESS)
		zlog_warn("%s: failed to subscribe to IPv6 ZEBRA_ROUTE_ALL redistribution",
			  __func__);

	if (bgp_zclient && bgp_zclient->sock >= 0)
		bgp_zebra_srv6_manager_get_locator(NULL);

	bgp_ls_export_bgp_topology(bgp);

	if (BGP_DEBUG(linkstate, LINKSTATE))
		zlog_debug("BGP-LS: BGP fabric topology export enabled (instance-id %" PRIu64 ")",
			   instance_id);

	return BGP_CFG_OK;
}

/* The body of upstream FRR's no_bgp_ls_distribute_bgp_fabric (bgp_vty.c). */
enum bgp_cfg_result bgp_af_ls_distribute_unset(struct bgp *bgp)
{
	if (!bgp->ls_info || !bgp->ls_info->enable_distribution)
		return BGP_CFG_OK;

	bgp_redistribute_unset(bgp, AFI_IP6, ZEBRA_ROUTE_ALL, 0);

	bgp->ls_info->enable_distribution = false;
	bgp->ls_info->instance_id = 0;
	bgp_ls_withdraw_all(bgp);

	if (BGP_DEBUG(linkstate, LINKSTATE))
		zlog_debug("BGP-LS: BGP fabric topology export disabled");

	return BGP_CFG_OK;
}
