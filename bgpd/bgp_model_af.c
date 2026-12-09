// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The scalar settings of the address families of an instance of the BGP
 * model (frr-bgp): maximum-paths, dampening, distance, the global
 * unreachable prefix announcement (UPA) and prefer-global-next-hop, of the
 * default instance and of the views; and the lists: network with the rd
 * lists of VPN and EVPN, aggregate, the four redistribute lists (not of a view) and
 * distance-by-source; and the BGP-LS fabric topology of link-state. The
 * same in the BGP of a tenant (no VPN family, no
 * labeled unicast there), the instance a parameter: what a tenant's families hold
 * is its instance's, its redistribution is registered for its own VRF.
 *
 * A leaf is applied in the families and kinds of instance where the table
 * bgp_model_af_built (bgpd/bgp_model_af_rules.c) has its row; elsewhere
 * the shared rules refuse it before anything is applied. Each owner below
 * compares the tree with what bgpd holds and calls the setters of the
 * configuration API (bgpd/bgp_af_cfg.h) only where the two differ.
 *
 * A route-map an entry names is written through the entry's setter, as
 * the classic command gives it. An edit of the map alone is applied by
 * bgpd's route-map hooks inside the commit that carries it
 * (bgp_route_map_process_update()).
 *
 * An entry of a list is compared with the entry bgpd holds for its key.
 * One apply (bgp_model_af_apply()) runs in two passes: first every
 * entry bgpd holds that the tree no longer has, or has with a value its
 * setter cannot change in place, is taken out, in every family, the
 * aggregates before the networks they may cover; then the scalars; then
 * every entry of the tree is made or changed in place. So an entry going
 * and another of the same prefix coming in one commit (a network removed,
 * an aggregate of its prefix added) never meet.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "frrdistance.h"
#include "linklist.h"
#include "log.h"
#include "memory.h"
#include "mpls.h"
#include "northbound.h"
#include "prefix.h"
#include "printfrr.h"
#include "routemap.h"
#include "yang.h"
#include "yang_wrappers.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_af_cfg.h"
#include "bgpd/bgp_cfg.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_damp.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_label.h"
#include "bgpd/bgp_ls.h"
#include "bgpd/bgp_model.h"
#include "bgpd/bgp_mpath.h"
#include "bgpd/bgp_pbr.h"
#include "bgpd/bgp_rd.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_zebra.h"

/* The shared rules resolve an unset threshold as bgpd does (bgp_model.h). */
_Static_assert(BGP_MODEL_DAMP_REUSE == DEFAULT_REUSE, "unset reuse-threshold");
_Static_assert(BGP_MODEL_DAMP_SUPPRESS == DEFAULT_SUPPRESS, "unset suppress-threshold");

/*
 * Whether af is a family of an instance that has scalars or lists bgpd
 * builds: a row of bgp_model_af_built has it, in any kind of instance
 * (the family table of bgp_model.h, no list of its own).
 */
static bool af_builds(enum bgp_model_af af)
{
	const struct bgp_model_af_row *row;

	for (row = bgp_model_af_built; row->path; row++)
		if (CHECK_FLAG(row->families, 1u << af))
			return true;
	return false;
}

/* One family of one instance as the owners see it. */
struct af_at {
	struct bgp *bgp;
	/*
	 * the distance or a distance of a source changed: zebra gets the
	 * routes of the family once, at the end of the apply
	 */
	bool distance_changed;
	/* the family container of the tree, NULL where the tree has none */
	const struct lyd_node *node;
	/*
	 * the same container in the tree bgpd ran with before this apply
	 * (running_config, replaced after the apply), NULL where it had none:
	 * at the start of bgpd and in an instance made by this commit
	 */
	const struct lyd_node *was;
	enum bgp_model_af af;
	/* the kind its rows are read with, bgp_model_af_rows_kind() */
	unsigned int kind;
	afi_t afi;
	safi_t safi;
};

/* Whether bgpd builds the leaf path in the family of at (bgp_model_af_built). */
static bool built(const struct af_at *at, const char *path)
{
	const struct bgp_model_af_row *row;

	for (row = bgp_model_af_built; row->path; row++)
		if (bgp_model_af_row_has(row, path, at->af, at->kind))
			return true;
	return false;
}

static bool onoff(const struct af_at *at, const char *path, bool dflt)
{
	if (!bgp_model_written(at->node, path))
		return dflt;
	return yang_dnode_get_bool(at->node, "%s", path);
}

static uint32_t number(const struct af_at *at, const char *path, uint32_t dflt)
{
	return bgp_model_leaf_number(at->node, path, dflt);
}

/*
 * maximum-paths: unset is the -e of bgpd (multipath_num), a larger value
 * is used as -e (the tree is valid under another -e). The
 * log line comes where the tree's value or the -e it is clamped to is new:
 * where the tree bgpd ran with before held another value or none (-e
 * changes only with a start of bgpd, which runs with no tree before), not
 * at every commit that leaves the value alone.
 */
static uint16_t maximum_paths_want(const struct af_at *at, const char *path)
{
	uint32_t want = number(at, path, multipath_num);
	char xpath[XPATH_MAXLEN];

	if (want <= multipath_num)
		return want;
	if (bgp_model_written(at->was, path) && bgp_model_leaf_number(at->was, path, 0) == want)
		return multipath_num;
	yang_dnode_get_path(at->node, xpath, sizeof(xpath));
	zlog_warn("BGP model: %s/%s %u is above the paths bgpd was started with (-e %u): %u is used",
		  xpath, path, want, multipath_num, multipath_num);
	return multipath_num;
}

/*
 * The effective pair, ebgp and (ibgp, equal-cluster-length), written by
 * bgp_maximum_paths_set() (never the iBGP unset, which clears
 * equal-cluster-length). Answers whether it changed: the caller
 * recalculates the best paths once for all families.
 */
static bool maximum_paths_apply(const struct af_at *at)
{
	struct bgp_maxpaths_cfg *has = &at->bgp->maxpaths[at->afi][at->safi];
	uint16_t ebgp, ibgp;
	bool same_clusterlen, changed = false;

	if (!built(at, "maximum-paths/ebgp"))
		return false;
	ebgp = maximum_paths_want(at, "maximum-paths/ebgp");
	ibgp = maximum_paths_want(at, "maximum-paths/ibgp");
	same_clusterlen = onoff(at, "maximum-paths/ibgp-equal-cluster-length", false);
	if (has->maxpaths_ebgp != ebgp) {
		bgp_maximum_paths_set(at->bgp, at->afi, at->safi, BGP_PEER_EBGP, ebgp, false);
		changed = true;
	}
	if (has->maxpaths_ibgp != ibgp || has->same_clusterlen != same_clusterlen) {
		bgp_maximum_paths_set(at->bgp, at->afi, at->safi, BGP_PEER_IBGP, ibgp,
				      same_clusterlen);
		changed = true;
	}
	return changed;
}

/*
 * Dampening: the effective 4-tuple, in seconds where bgpd holds seconds
 * (unset: 15 minutes, 750, 2000, four times the half-life). enabled false
 * disables it; a changed tuple replaces the one in place
 * (bgp_damp_enable() disables and enables again, as the classic command).
 */
static void dampening_apply(const struct af_at *at)
{
	struct bgp_damp_config *has = &at->bgp->damp[at->afi][at->safi];
	bool on = onoff(at, "dampening/enabled", false);
	bool has_on = CHECK_FLAG(at->bgp->af_flags[at->afi][at->safi], BGP_CONFIG_DAMPENING);
	time_t half, max;
	unsigned int reuse, suppress;

	if (!built(at, "dampening/enabled"))
		return;
	if (!on) {
		if (has_on)
			bgp_af_dampening_unset(at->bgp, at->afi, at->safi);
		return;
	}
	half = (time_t)number(at, "dampening/half-life", DEFAULT_HALF_LIFE) * 60;
	reuse = number(at, "dampening/reuse-threshold", DEFAULT_REUSE);
	suppress = number(at, "dampening/suppress-threshold", DEFAULT_SUPPRESS);
	max = bgp_model_written(at->node, "dampening/max-suppress-time")
		      ? (time_t)number(at, "dampening/max-suppress-time", 0) * 60
		      : 4 * half;
	if (has_on && has->half_life == half && has->reuse_limit == reuse &&
	    has->suppress_value == suppress && has->max_suppress_time == max)
		return;
	/* the shared rules refused suppress below reuse (bgp_af_dampening_set_rule()) */
	bgp_af_dampening_set(at->bgp, at->afi, at->safi, half, reuse, suppress, max);
}

/*
 * Distance: the defaults of all three (20, 200, 200) are held as unset
 * (0, 0, 0), as after the classic `no distance bgp`; bgpd reads 0 as the
 * default (bgp_distance_apply()). Written without the walk: zebra gets
 * the routes of the family once, with distance-by-source, at the end of
 * the apply.
 */
static void distance_apply(struct af_at *at)
{
	uint8_t ebgp, ibgp, local;

	if (!built(at, "distance/external"))
		return;
	ebgp = number(at, "distance/external", ZEBRA_EBGP_DISTANCE_DEFAULT);
	ibgp = number(at, "distance/internal", ZEBRA_IBGP_DISTANCE_DEFAULT);
	local = number(at, "distance/local", ZEBRA_IBGP_DISTANCE_DEFAULT);
	if (ebgp == ZEBRA_EBGP_DISTANCE_DEFAULT && ibgp == ZEBRA_IBGP_DISTANCE_DEFAULT &&
	    local == ZEBRA_IBGP_DISTANCE_DEFAULT)
		ebgp = ibgp = local = 0;
	if (bgp_af_distance_write(at->bgp, at->afi, at->safi, ebgp, ibgp, local))
		at->distance_changed = true;
}

/* prefer-global-next-hop: false where unset (the YANG default, and bgpd's in every profile). */
static void prefer_global_apply(const struct af_at *at)
{
	bool want;

	if (!built(at, "prefer-global-next-hop"))
		return;
	want = onoff(at, "prefer-global-next-hop", false);
	if (at->bgp->nexthop_prefer_global[at->afi][at->safi] == want)
		return;
	if (want)
		bgp_af_nexthop_prefer_global_set(at->bgp, at->afi, at->safi);
	else
		bgp_af_nexthop_prefer_global_unset(at->bgp, at->afi, at->safi);
}

/* The route-map an entry names (NULL: none). */
static const char *route_map_want(const struct lyd_node *entry)
{
	return bgp_model_written(entry, "route-map") ? yang_dnode_get_string(entry, "route-map")
						     : NULL;
}

/* Whether a held route-map name is the one wanted (NULL: none). */
static bool route_map_same(const char *has, const char *want)
{
	return has ? want && !strcmp(has, want) : !want;
}

/*
 * rib-route-map, the classic table-map: written through its setters,
 * which give zebra the routes of the family again.
 */
static void rib_map_apply(const struct af_at *at)
{
	const char *want = built(at, "rib-route-map") &&
					   bgp_model_written(at->node, "rib-route-map")
				   ? yang_dnode_get_string(at->node, "rib-route-map")
				   : NULL;

	if (route_map_same(at->bgp->table_map[at->afi][at->safi].name, want))
		return;
	if (want)
		bgp_af_table_map_set(at->bgp, at->afi, at->safi, want);
	else
		bgp_af_table_map_unset(at->bgp, at->afi, at->safi);
}

/*
 * The global UPA: one owner of originate-for-all-prefixes, drop and
 * maximum-routes (unset: 0, no limit). Off: the routes are taken back
 * first, with the values they were made with. Then drop and
 * maximum-routes are written, and one re-origination makes a UPA that
 * stays on follow them at once: the drop setter re-originates itself, a
 * changed maximum alone re-originates here (the classic max-routes setter
 * waits for the next origination). On: the origination last, with the
 * values in place.
 */
static void upa_apply(const struct af_at *at)
{
	const char *on_path = "unreachable-prefix-announcement/originate-for-all-prefixes";
	struct bgp *bgp = at->bgp;
	afi_t afi = at->afi;
	safi_t safi = at->safi;
	bool on, drop, has_on, max_changed;
	uint32_t max;

	if (!built(at, on_path))
		return;
	on = onoff(at, on_path, false);
	drop = onoff(at, "unreachable-prefix-announcement/drop", false);
	max = number(at, "unreachable-prefix-announcement/maximum-routes", 0);
	has_on = bgp->upa_enabled[afi][safi];
	max_changed = bgp->upa_max_routes[afi][safi] != max;

	if (has_on && !on)
		bgp_af_upa_originate_all_unset(bgp, afi, safi);
	if (max_changed) {
		if (max)
			bgp_af_upa_max_routes_set(bgp, afi, safi, max);
		else
			bgp_af_upa_max_routes_unset(bgp, afi, safi);
	}
	if (bgp->upa_drop[afi][safi] != drop) {
		if (drop)
			bgp_af_upa_drop_set(bgp, afi, safi);
		else
			bgp_af_upa_drop_unset(bgp, afi, safi);
	} else if (has_on && on && max_changed) {
		bgp_upa_withdraw_global(bgp, afi, safi);
		bgp_upa_originate_global(bgp, afi, safi);
	}
	if (!has_on && on)
		bgp_af_upa_originate_all_set(bgp, afi, safi);
}

/*
 * The lists.
 */

/* What a setter answered: a refusal is a defect of the validation, into the log. */
static void applied(const struct af_at *at, const char *what, enum bgp_cfg_result ret,
		    struct bgp_cfg_out *out)
{
	char text[256];

	bgp_model_out_line(out, text, sizeof(text));
	if (ret != BGP_CFG_OK && ret != BGP_CFG_STORED_WARNED)
		zlog_err("BGP model: %s %s: %s was not applied (%s)", at->bgp->name_pretty,
			 bgp_model_af_name(at->af), what, text);
}

/*
 * The BGP-LS fabric topology of the link-state family: on with its
 * instance-id (unset: 0), or off. A changed instance-id while on is one
 * call of the setter, which takes the old routes back before it
 * advertises the new ones. The instance-id is not held while off.
 */
static void link_state_apply(const struct af_at *at)
{
	const char *id_path = "distribute-fabric-topology/instance-id";
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	struct bgp_ls *ls = at->bgp->ls_info;
	uint64_t id = 0;
	bool on;

	if (!built(at, "distribute-fabric-topology/enabled"))
		return;
	on = onoff(at, "distribute-fabric-topology/enabled", false);
	if (bgp_model_written(at->node, id_path))
		id = yang_dnode_get_uint64(at->node, "%s", id_path);
	if (!on) {
		if (ls && ls->enable_distribution)
			bgp_af_ls_distribute_unset(at->bgp);
		return;
	}
	if (ls && ls->enable_distribution && ls->instance_id == id)
		return;
	applied(at, "distribute-fabric-topology", bgp_af_ls_distribute_set(at->bgp, id, &out),
		&out);
}

/* The next entry of the list name below parent after at (NULL: the first), NULL after the last. */
static const struct lyd_node *next_entry(const struct lyd_node *parent, const char *name,
					 const struct lyd_node *at)
{
	const struct lyd_node *node = at ? at->next : (parent ? lyd_child(parent) : NULL);

	for (; node; node = node->next)
		if (!strcmp(node->schema->name, name))
			return node;
	return NULL;
}

static bool entry_onoff(const struct lyd_node *entry, const char *path)
{
	return bgp_model_written(entry, path) && yang_dnode_get_bool(entry, "%s", path);
}

static void entry_prefix(const struct lyd_node *entry, struct prefix *p)
{
	yang_dnode_get_prefix(p, entry, "prefix");
	apply_mask(p);
}

/*
 * What the walk of a table of bgpd finds to take out: taken out after the
 * walk, which holds a lock on the node it is at.
 */
struct gone {
	struct prefix p;
	struct prefix_rd prd;
	int distance;
	int type;
	unsigned short instance;
};

struct gones {
	struct gone *at;
	size_t count, size;
};

static struct gone *gone_add(struct gones *gones)
{
	if (gones->count == gones->size) {
		gones->size = gones->size ? 2 * gones->size : 8;
		gones->at = XREALLOC(MTYPE_TMP, gones->at, gones->size * sizeof(*gones->at));
	}
	memset(&gones->at[gones->count], 0, sizeof(*gones->at));
	return &gones->at[gones->count++];
}

/* network, not of VPN: the label index of the entry, BGP_INVALID_LABEL_INDEX where unset. */
static uint32_t label_index_want(const struct lyd_node *entry)
{
	return bgp_model_leaf_number(entry, "label-index", BGP_INVALID_LABEL_INDEX);
}

static bool backdoor_want(const struct af_at *at, const struct lyd_node *entry)
{
	return built(at, "network/backdoor") && entry_onoff(entry, "backdoor");
}

/* The entry of the tree of the network of p, NULL where the tree has none. */
static const struct lyd_node *network_entry(const struct af_at *at, const struct prefix *p)
{
	if (!at->node || !built(at, "network"))
		return NULL;
	return yang_dnode_getf(at->node, "network[prefix='%pFX']", p);
}

/*
 * The networks of a family but VPN that go: not in the tree, or with
 * another label index, which the setter refuses to change
 * (bgp_af_network_set_rule()): unset here, set again in pass I.
 */
static void networks_remove(struct af_at *at)
{
	struct bgp_table *table = at->bgp->static_routes[at->afi][at->safi];
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	const struct lyd_node *entry;
	struct bgp_static *has;
	struct gones gones = {};
	struct bgp_dest *dest;
	struct gone *gone;
	char what[PREFIX_STRLEN + 16];
	size_t i;

	for (dest = bgp_table_top(table); dest; dest = bgp_route_next(dest)) {
		has = bgp_dest_get_bgp_static_info(dest);
		if (!has)
			continue;
		entry = network_entry(at, bgp_dest_get_prefix(dest));
		if (entry && has->label_index == label_index_want(entry))
			continue;
		gone = gone_add(&gones);
		prefix_copy(&gone->p, bgp_dest_get_prefix(dest));
	}
	for (i = 0; i < gones.count; i++) {
		gone = &gones.at[i];
		snprintfrr(what, sizeof(what), "network %pFX", &gone->p);
		applied(at, what,
			bgp_af_network_unset(at->bgp, at->afi, at->safi, &gone->p, NULL,
					     BGP_INVALID_LABEL_INDEX, NULL, &out),
			&out);
	}
	XFREE(MTYPE_TMP, gones.at);
}

/* The networks of the tree in a family but VPN, made or changed in place (backdoor). */
static void networks_install(struct af_at *at)
{
	struct bgp_table *table = at->bgp->static_routes[at->afi][at->safi];
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	const struct lyd_node *entry = NULL;
	struct bgp_static *has;
	struct bgp_dest *dest;
	char what[PREFIX_STRLEN + 16];
	struct prefix p;
	bool backdoor;

	if (!built(at, "network"))
		return;
	while ((entry = next_entry(at->node, "network", entry))) {
		entry_prefix(entry, &p);
		backdoor = backdoor_want(at, entry);
		has = NULL;
		dest = bgp_node_lookup(table, &p);
		if (dest) {
			has = bgp_dest_get_bgp_static_info(dest);
			bgp_dest_unlock_node(dest);
		}
		/*
		 * pass R took out a network of another label index; the setter
		 * tells zebra of a changed backdoor (bgp_af_network_set()) and
		 * originates the network again with a changed route-map
		 */
		if (has && !!has->backdoor == backdoor &&
		    route_map_same(has->rmap.name, route_map_want(entry)))
			continue;
		snprintfrr(what, sizeof(what), "network %pFX", &p);
		applied(at, what,
			bgp_af_network_set(at->bgp, at->afi, at->safi, &p, NULL, NULL,
					   MPLS_INVALID_LABEL, route_map_want(entry), backdoor,
					   label_index_want(entry), NULL, NULL, NULL, &out),
			&out);
	}
}

/*
 * VPN and EVPN networks. The list of an entry gives the type of its RD, the keys
 * its fields: rd-as2 and rd-as4 of 65000:7 are two RDs, which no text
 * of the RD tells apart (str2prefix_rd() takes the type from the number).
 */
static const char *const rd_lists[] = {
	[RD_TYPE_AS] = "rd-as2",
	[RD_TYPE_IP] = "rd-ipv4",
	[RD_TYPE_AS4] = "rd-as4",
};

/* Whether bgpd builds the rd list of type in the family of at. */
static bool rd_built(const struct af_at *at, size_t type)
{
	char path[32];

	snprintfrr(path, sizeof(path), "network/%s", rd_lists[type]);
	return built(at, path);
}

static void put_u16(uint8_t *pnt, uint16_t value)
{
	pnt[0] = value >> 8;
	pnt[1] = value;
}

static void put_u32(uint8_t *pnt, uint32_t value)
{
	put_u16(pnt, value >> 16);
	put_u16(pnt + 2, value);
}

/* The RD of an entry of the rd list of type. */
static void rd_of_entry(const struct lyd_node *entry, int type, struct prefix_rd *prd)
{
	uint32_t number = bgp_model_leaf_number(entry, "assigned-number", 0);
	uint8_t *pnt = prd->val;
	struct in_addr ip;

	memset(prd, 0, sizeof(*prd));
	prd->family = AF_UNSPEC;
	prd->prefixlen = 64;
	put_u16(pnt, type);
	switch (type) {
	case RD_TYPE_AS:
		put_u16(pnt + 2, bgp_model_leaf_number(entry, "administrator", 0));
		put_u32(pnt + 4, number);
		break;
	case RD_TYPE_IP:
		yang_dnode_get_ipv4(&ip, entry, "administrator");
		memcpy(pnt + 2, &ip, sizeof(ip));
		put_u16(pnt + 6, number);
		break;
	case RD_TYPE_AS4:
		put_u32(pnt + 2, bgp_model_leaf_number(entry, "administrator", 0));
		put_u16(pnt + 6, number);
		break;
	}
}

/*
 * The key of an entry of an rd list in the static table of bgpd: the
 * prefix in VPN, the EVPN IP prefix route of the Ethernet tag and the
 * prefix in EVPN, built as bgpd builds the ones it receives.
 */
static void rd_entry_prefix(const struct af_at *at, const struct lyd_node *entry, struct prefix *p)
{
	struct prefix ip;

	if (at->safi != SAFI_EVPN) {
		entry_prefix(entry, p);
		return;
	}
	entry_prefix(entry, &ip);
	memset(p, 0, sizeof(*p));
	build_type5_prefix_from_ip_prefix((struct prefix_evpn *)p, &ip);
	p->u.prefix_evpn.prefix_addr.eth_tag = bgp_model_leaf_number(entry, "ethernet-tag", 0);
}

/*
 * The keys of the entry of p after the RD, as a predicate: of the Ethernet
 * tag and the prefix in EVPN, of the prefix in VPN.
 */
static void rd_entry_keys(const struct af_at *at, const struct prefix *p, char *buf, size_t size)
{
	const struct evpn_addr *evpn = &p->u.prefix_evpn;
	struct prefix ip = {};

	if (at->safi != SAFI_EVPN) {
		snprintfrr(buf, size, "[prefix='%pFX']", p);
		return;
	}
	if (evpn->prefix_addr.ip.ipa_type == IPADDR_V6) {
		ip.family = AF_INET6;
		ip.u.prefix6 = evpn->prefix_addr.ip.ipaddr_v6;
	} else {
		ip.family = AF_INET;
		ip.u.prefix4 = evpn->prefix_addr.ip.ipaddr_v4;
	}
	ip.prefixlen = evpn->prefix_addr.ip_prefix_length;
	snprintfrr(buf, size, "[ethernet-tag='%u'][prefix='%pFX']", evpn->prefix_addr.eth_tag, &ip);
}

/* The entry of the tree of the network of prd and p, NULL where the tree has none. */
static const struct lyd_node *rd_network_entry(const struct af_at *at, const struct prefix_rd *prd,
					       const struct prefix *p)
{
	uint16_t type = decode_rd_type(prd->val);
	char keys[INET6_ADDRSTRLEN + 64];
	struct rd_as rd_as;
	struct rd_ip rd_ip;

	if (!at->node || type >= array_size(rd_lists) || !rd_lists[type] || !rd_built(at, type))
		return NULL;
	rd_entry_keys(at, p, keys, sizeof(keys));
	if (type == RD_TYPE_IP) {
		decode_rd_ip(prd->val + 2, &rd_ip);
		return yang_dnode_getf(at->node,
				       "network/%s[administrator='%pI4'][assigned-number='%u']%s",
				       rd_lists[type], &rd_ip.ip, rd_ip.val, keys);
	}
	if (type == RD_TYPE_AS)
		decode_rd_as(prd->val + 2, &rd_as);
	else
		decode_rd_as4(prd->val + 2, &rd_as);
	return yang_dnode_getf(at->node, "network/%s[administrator='%u'][assigned-number='%u']%s",
			       rd_lists[type], rd_as.as, rd_as.val, keys);
}

/*
 * The label of an entry of an rd list, as bgpd holds it: encode_label()
 * writes three bytes, the fourth stays the one of MPLS_INVALID_LABEL, as
 * in bgp_static_set().
 */
static mpls_label_t vpn_label_want(const struct lyd_node *entry)
{
	mpls_label_t label = MPLS_INVALID_LABEL;

	encode_label(bgp_model_leaf_number(entry, "label", 0), &label);
	return label;
}

/*
 * The networks of the rd lists that go: not in the tree. A changed label,
 * route-map, ESI, gateway IP or router MAC is set in place in pass I.
 */
static void rd_networks_remove(struct af_at *at)
{
	struct bgp_table *rds = at->bgp->static_routes[at->afi][at->safi];
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	struct bgp_dest *rd_dest, *dest;
	struct bgp_static *has;
	struct bgp_table *table;
	struct gones gones = {};
	struct gone *gone;
	char rd[RD_ADDRSTRLEN];
	char what[PREFIX_STRLEN + RD_ADDRSTRLEN + 16];
	size_t i;

	for (rd_dest = bgp_table_top(rds); rd_dest; rd_dest = bgp_route_next(rd_dest)) {
		table = bgp_dest_get_bgp_table_info(rd_dest);
		if (!table)
			continue;
		for (dest = bgp_table_top(table); dest; dest = bgp_route_next(dest)) {
			has = bgp_dest_get_bgp_static_info(dest);
			if (!has || rd_network_entry(at, &has->prd, bgp_dest_get_prefix(dest)))
				continue;
			gone = gone_add(&gones);
			prefix_copy(&gone->p, bgp_dest_get_prefix(dest));
			gone->prd = has->prd;
		}
	}
	for (i = 0; i < gones.count; i++) {
		gone = &gones.at[i];
		prefix_rd2str(&gone->prd, rd, sizeof(rd), at->bgp->asnotation);
		snprintfrr(what, sizeof(what), "network %pFX rd %s", &gone->p, rd);
		applied(at, what,
			bgp_af_network_unset(at->bgp, at->afi, at->safi, &gone->p, &gone->prd,
					     BGP_INVALID_LABEL_INDEX, NULL, &out),
			&out);
	}
	XFREE(MTYPE_TMP, gones.at);
}

/* The EVPN attributes of an entry of an rd list, as the setter takes them (NULL: unset). */
struct evpn_want {
	esi_t esi_value;
	struct ethaddr mac_value;
	struct prefix gw_value;
	const esi_t *esi;
	const struct ethaddr *mac;
	const struct prefix *gw;
};

static void evpn_want_of(const struct lyd_node *entry, struct evpn_want *want)
{
	struct ipaddr gw;

	memset(want, 0, sizeof(*want));
	if (bgp_model_written(entry, "esi")) {
		/* the YANG type holds 10 octets in the text str_to_esi() reads */
		str_to_esi(yang_dnode_get_string(entry, "esi"), &want->esi_value);
		want->esi = &want->esi_value;
	}
	if (bgp_model_written(entry, "router-mac")) {
		yang_dnode_get_mac(&want->mac_value, entry, "router-mac");
		want->mac = &want->mac_value;
	}
	if (bgp_model_written(entry, "gateway-ip")) {
		yang_dnode_get_ip(&gw, entry, "gateway-ip");
		if (gw.ipa_type == IPADDR_V6) {
			want->gw_value.family = AF_INET6;
			want->gw_value.prefixlen = IPV6_MAX_BITLEN;
			want->gw_value.u.prefix6 = gw.ipaddr_v6;
		} else {
			want->gw_value.family = AF_INET;
			want->gw_value.prefixlen = IPV4_MAX_BITLEN;
			want->gw_value.u.prefix4 = gw.ipaddr_v4;
		}
		want->gw = &want->gw_value;
	}
}

/* Whether the network has holds the EVPN attributes of want. */
static bool evpn_same(const struct bgp_static *has, const struct evpn_want *want)
{
	if (!has->eth_s_id != !want->esi ||
	    (want->esi && memcmp(has->eth_s_id, want->esi, sizeof(*want->esi))))
		return false;
	if (!has->router_mac != !want->mac ||
	    (want->mac && memcmp(has->router_mac, want->mac->octet, ETH_ALEN)))
		return false;
	if (want->gw)
		return prefix_same(&has->gatewayIp, want->gw);
	return has->gatewayIp.family == AF_UNSPEC;
}

/*
 * The networks of the rd lists of the tree, made or with their label,
 * route-map or EVPN attributes changed in place.
 */
static void rd_networks_install(struct af_at *at)
{
	const struct lyd_node *networks = at->node ? yang_dnode_get(at->node, "network") : NULL;
	struct bgp_table *rds = at->bgp->static_routes[at->afi][at->safi];
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	const struct lyd_node *entry;
	struct bgp_dest *rd_dest, *dest;
	struct bgp_static *has;
	struct bgp_table *table;
	struct prefix_rd prd;
	struct prefix p;
	struct evpn_want evpn = {};
	bool is_evpn = at->safi == SAFI_EVPN;
	mpls_label_t label;
	char rd[RD_ADDRSTRLEN];
	char what[PREFIX_STRLEN + RD_ADDRSTRLEN + 16];
	size_t type;

	for (type = 0; type < array_size(rd_lists); type++) {
		if (!rd_lists[type] || !rd_built(at, type))
			continue;
		entry = NULL;
		while ((entry = next_entry(networks, rd_lists[type], entry))) {
			rd_of_entry(entry, type, &prd);
			rd_entry_prefix(at, entry, &p);
			label = vpn_label_want(entry);
			if (is_evpn)
				evpn_want_of(entry, &evpn);
			has = NULL;
			rd_dest = bgp_node_lookup(rds, (const struct prefix *)&prd);
			if (rd_dest) {
				table = bgp_dest_get_bgp_table_info(rd_dest);
				dest = table ? bgp_node_lookup(table, &p) : NULL;
				if (dest) {
					has = bgp_dest_get_bgp_static_info(dest);
					bgp_dest_unlock_node(dest);
				}
				bgp_dest_unlock_node(rd_dest);
			}
			if (has && has->label == label &&
			    route_map_same(has->rmap.name, route_map_want(entry)) &&
			    (!is_evpn || evpn_same(has, &evpn)))
				continue;
			prefix_rd2str(&prd, rd, sizeof(rd), at->bgp->asnotation);
			snprintfrr(what, sizeof(what), "network %pFX rd %s", &p, rd);
			applied(at, what,
				bgp_af_network_set(at->bgp, at->afi, at->safi, &p, &prd, rd, label,
						   route_map_want(entry), 0,
						   BGP_INVALID_LABEL_INDEX,
						   is_evpn ? evpn.esi : NULL,
						   is_evpn ? evpn.mac : NULL,
						   is_evpn ? evpn.gw : NULL, &out),
				&out);
		}
	}
}

/* Aggregates: the values of an entry as the setter takes them. */
struct aggregate_want {
	uint8_t summary_only;
	uint8_t as_set;
	uint8_t origin;
	bool match_med;
	/* the route-map and the suppress map (NULL: none) */
	const char *rmap;
	const char *suppress_map;
	bool upa;
	bool upa_drop;
	uint32_t upa_max;
};

/*
 * The UPA of an aggregate: drop and maximum-routes are held only while it
 * is enabled (the classic command's form has no drop without upa); unset
 * maximum-routes is 0, no limit.
 */
static void aggregate_want(const struct lyd_node *entry, struct aggregate_want *want)
{
	want->summary_only = entry_onoff(entry, "summary-only");
	want->as_set = entry_onoff(entry, "as-set") ? AGGREGATE_AS_SET : AGGREGATE_AS_UNSET;
	want->match_med = entry_onoff(entry, "matching-med-only");
	want->rmap = route_map_want(entry);
	want->suppress_map = bgp_model_written(entry, "suppress-route-map")
				     ? yang_dnode_get_string(entry, "suppress-route-map")
				     : NULL;
	if (bgp_model_value_is(entry, "origin", "igp"))
		want->origin = BGP_ORIGIN_IGP;
	else if (bgp_model_value_is(entry, "origin", "egp"))
		want->origin = BGP_ORIGIN_EGP;
	else if (bgp_model_value_is(entry, "origin", "incomplete"))
		want->origin = BGP_ORIGIN_INCOMPLETE;
	else
		want->origin = BGP_ORIGIN_UNSPECIFIED;
	want->upa = entry_onoff(entry, "unreachable-prefix-announcement/enabled");
	want->upa_drop = want->upa && entry_onoff(entry, "unreachable-prefix-announcement/drop");
	want->upa_max =
		want->upa ? bgp_model_leaf_number(entry,
						  "unreachable-prefix-announcement/maximum-routes",
						  0)
			  : 0;
}

static bool aggregate_same(struct bgp_aggregate *has, const struct aggregate_want *want)
{
	return bgp_aggregate_cmp_params(has, want->rmap, want->summary_only, want->as_set,
					want->origin, want->match_med, want->suppress_map,
					want->upa, want->upa_drop, want->upa_max);
}

/*
 * The aggregates that go: not in the tree, or changed, which is an unset
 * and a set. An aggregate with UPA hands a prefix the global UPA
 * wants to it at its removal (bgp_af_aggregate_unset()).
 */
static void aggregates_remove(struct af_at *at)
{
	struct bgp_table *table = at->bgp->aggregate[at->afi][at->safi];
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	struct aggregate_want want;
	const struct lyd_node *entry;
	struct bgp_aggregate *has;
	struct gones gones = {};
	struct bgp_dest *dest;
	struct gone *gone;
	char what[PREFIX_STRLEN + 16];
	size_t i;

	for (dest = bgp_table_top(table); dest; dest = bgp_route_next(dest)) {
		has = bgp_dest_get_bgp_aggregate_info(dest);
		if (!has)
			continue;
		entry = at->node && built(at, "aggregate")
				? yang_dnode_getf(at->node, "aggregate[prefix='%pFX']",
						  bgp_dest_get_prefix(dest))
				: NULL;
		if (entry) {
			aggregate_want(entry, &want);
			if (aggregate_same(has, &want))
				continue;
		}
		gone = gone_add(&gones);
		prefix_copy(&gone->p, bgp_dest_get_prefix(dest));
	}
	for (i = 0; i < gones.count; i++) {
		gone = &gones.at[i];
		snprintfrr(what, sizeof(what), "aggregate %pFX", &gone->p);
		applied(at, what,
			bgp_af_aggregate_unset(at->bgp, at->afi, at->safi, &gone->p, &out), &out);
	}
	XFREE(MTYPE_TMP, gones.at);
}

/* The aggregates of the tree that bgpd does not hold (pass R took out the changed ones). */
static void aggregates_install(struct af_at *at)
{
	struct bgp_table *table = at->bgp->aggregate[at->afi][at->safi];
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	const struct lyd_node *entry = NULL;
	struct aggregate_want want;
	struct bgp_dest *dest;
	char what[PREFIX_STRLEN + 16];
	struct prefix p;
	bool has;

	if (!built(at, "aggregate"))
		return;
	while ((entry = next_entry(at->node, "aggregate", entry))) {
		entry_prefix(entry, &p);
		dest = bgp_node_lookup(table, &p);
		has = dest && bgp_dest_get_bgp_aggregate_info(dest);
		if (dest)
			bgp_dest_unlock_node(dest);
		if (has)
			continue;
		aggregate_want(entry, &want);
		snprintfrr(what, sizeof(what), "aggregate %pFX", &p);
		/* the shared rules refused a host route (bgp_af_aggregate_prefix_rule()) */
		applied(at, what,
			bgp_af_aggregate_set(at->bgp, at->afi, at->safi, &p, want.rmap,
					     want.summary_only, want.as_set, want.origin,
					     want.match_med, want.suppress_map, want.upa,
					     want.upa_drop, want.upa_max, &out),
			&out);
	}
}

/*
 * Redistribution, of IPv4 and IPv6 unicast of the default instance and of
 * the BGP of a tenant: the
 * route type of a protocol of the list redistribute by the AFI
 * (ZEBRA_ROUTE_MAX: none, eigrp in IPv6, which the shared rules refuse).
 */
static const struct {
	const char *name;
	int type[AFI_MAX];
} protocols[] = {
	{ "babel", { [AFI_IP] = ZEBRA_ROUTE_BABEL, [AFI_IP6] = ZEBRA_ROUTE_BABEL } },
	{ "connected", { [AFI_IP] = ZEBRA_ROUTE_CONNECT, [AFI_IP6] = ZEBRA_ROUTE_CONNECT } },
	{ "eigrp", { [AFI_IP] = ZEBRA_ROUTE_EIGRP, [AFI_IP6] = ZEBRA_ROUTE_MAX } },
	{ "isis", { [AFI_IP] = ZEBRA_ROUTE_ISIS, [AFI_IP6] = ZEBRA_ROUTE_ISIS } },
	{ "kernel", { [AFI_IP] = ZEBRA_ROUTE_KERNEL, [AFI_IP6] = ZEBRA_ROUTE_KERNEL } },
	{ "local", { [AFI_IP] = ZEBRA_ROUTE_LOCAL, [AFI_IP6] = ZEBRA_ROUTE_LOCAL } },
	{ "nhrp", { [AFI_IP] = ZEBRA_ROUTE_NHRP, [AFI_IP6] = ZEBRA_ROUTE_NHRP } },
	{ "openfabric", { [AFI_IP] = ZEBRA_ROUTE_OPENFABRIC, [AFI_IP6] = ZEBRA_ROUTE_OPENFABRIC } },
	{ "ospf", { [AFI_IP] = ZEBRA_ROUTE_OSPF, [AFI_IP6] = ZEBRA_ROUTE_OSPF6 } },
	{ "rip", { [AFI_IP] = ZEBRA_ROUTE_RIP, [AFI_IP6] = ZEBRA_ROUTE_RIPNG } },
	{ "sharp", { [AFI_IP] = ZEBRA_ROUTE_SHARP, [AFI_IP6] = ZEBRA_ROUTE_SHARP } },
	{ "static", { [AFI_IP] = ZEBRA_ROUTE_STATIC, [AFI_IP6] = ZEBRA_ROUTE_STATIC } },
};

/* Whether at is a family with redistribution: unicast, IPv4 or IPv6. */
static bool redistributes(const struct af_at *at)
{
	return at->safi == SAFI_UNICAST && built(at, "redistribute");
}

/*
 * The entry of the tree of what bgpd redistributes of type and instance,
 * NULL where the tree has none: numbered OSPF and the tables by their
 * number, the other protocols in the list redistribute.
 */
static const struct lyd_node *redistribute_entry(const struct af_at *at, int type,
						 unsigned short instance)
{
	size_t i;

	if (!at->node)
		return NULL;
	if (type == ZEBRA_ROUTE_TABLE)
		return built(at, "redistribute-table")
			       ? yang_dnode_getf(at->node, "redistribute-table[table-id='%u']",
						 instance)
			       : NULL;
	if (type == ZEBRA_ROUTE_TABLE_DIRECT)
		return built(at, "redistribute-table-direct")
			       ? yang_dnode_getf(at->node,
						 "redistribute-table-direct[table-id='%u']",
						 instance)
			       : NULL;
	if (type == ZEBRA_ROUTE_OSPF && instance)
		return built(at, "redistribute-ospf-instance")
			       ? yang_dnode_getf(at->node,
						 "redistribute-ospf-instance[instance='%u']",
						 instance)
			       : NULL;
	if (instance)
		return NULL;
	for (i = 0; i < array_size(protocols); i++)
		if (protocols[i].type[at->afi] == type)
			return yang_dnode_getf(at->node, "redistribute[protocol='%s']",
					       protocols[i].name);
	return NULL;
}

/* Whether red holds the metric and the route-map of entry (unset: none). */
static bool redistribute_same(const struct bgp_redist *red, const struct lyd_node *entry)
{
	if (!route_map_same(red->rmap.name, route_map_want(entry)))
		return false;
	if (!bgp_model_written(entry, "metric"))
		return !red->redist_metric_flag;
	return red->redist_metric_flag &&
	       red->redist_metric == bgp_model_leaf_number(entry, "metric", 0);
}

/*
 * What bgpd redistributes that the tree does not have. A changed metric is
 * set in pass I. The subscription to every route (ZEBRA_ROUTE_ALL) is
 * not a redistribution of the tree: the BGP-LS fabric distribution owns
 * it (bgp_af_ls_distribute_set()).
 */
static void redistribute_remove(struct af_at *at)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	struct gones gones = {};
	struct bgp_redist *red;
	struct listnode *node;
	struct gone *gone;
	char what[64];
	size_t i;
	int type;

	if (at->safi != SAFI_UNICAST)
		return;
	for (type = 0; type < ZEBRA_ROUTE_MAX; type++) {
		if (type == ZEBRA_ROUTE_ALL || !at->bgp->redist[at->afi][type])
			continue;
		for (ALL_LIST_ELEMENTS_RO(at->bgp->redist[at->afi][type], node, red)) {
			if (redistributes(at) && redistribute_entry(at, type, red->instance))
				continue;
			gone = gone_add(&gones);
			gone->type = type;
			gone->instance = red->instance;
		}
	}
	/* the last unset of a type frees its list */
	for (i = 0; i < gones.count; i++) {
		gone = &gones.at[i];
		snprintfrr(what, sizeof(what), "redistribute %s %u",
			   zebra_route_string(gone->type), gone->instance);
		applied(at, what,
			bgp_af_redistribute_unset(at->bgp, at->afi, gone->type, gone->instance),
			&out);
	}
	XFREE(MTYPE_TMP, gones.at);
}

/*
 * One entry of the tree redistributed with its metric and route-map, where
 * bgpd holds it otherwise.
 */
static void redistribute_one(struct af_at *at, const struct lyd_node *entry, int type,
			     unsigned short instance)
{
	struct bgp_redist *red = bgp_redist_lookup(at->bgp, at->afi, type, instance);
	bool metric = bgp_model_written(entry, "metric");
	const char *rmap = route_map_want(entry);
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	char what[64];

	if (red && redistribute_same(red, entry))
		return;
	snprintfrr(what, sizeof(what), "redistribute %s %u", zebra_route_string(type), instance);
	applied(at, what,
		bgp_af_redistribute_set(at->bgp, at->afi, type, instance,
					rmap ? BGP_AF_REDISTRIBUTE_GIVE
					     : BGP_AF_REDISTRIBUTE_REMOVE,
					rmap, rmap ? route_map_lookup_by_name(rmap) : NULL,
					metric ? BGP_AF_REDISTRIBUTE_GIVE
					       : BGP_AF_REDISTRIBUTE_REMOVE,
					bgp_model_leaf_number(entry, "metric", 0), true),
		&out);
}

static void redistribute_install(struct af_at *at)
{
	const struct lyd_node *entry = NULL;
	size_t i;

	if (!redistributes(at))
		return;
	while ((entry = next_entry(at->node, "redistribute", entry)))
		for (i = 0; i < array_size(protocols); i++)
			if (bgp_model_value_is(entry, "protocol", protocols[i].name) &&
			    protocols[i].type[at->afi] != ZEBRA_ROUTE_MAX)
				redistribute_one(at, entry, protocols[i].type[at->afi], 0);
	entry = NULL;
	while (built(at, "redistribute-ospf-instance") &&
	       (entry = next_entry(at->node, "redistribute-ospf-instance", entry)))
		redistribute_one(at, entry, ZEBRA_ROUTE_OSPF,
				 bgp_model_leaf_number(entry, "instance", 0));
	entry = NULL;
	while (built(at, "redistribute-table") &&
	       (entry = next_entry(at->node, "redistribute-table", entry)))
		redistribute_one(at, entry, ZEBRA_ROUTE_TABLE,
				 bgp_model_leaf_number(entry, "table-id", 0));
	entry = NULL;
	while (built(at, "redistribute-table-direct") &&
	       (entry = next_entry(at->node, "redistribute-table-direct", entry)))
		redistribute_one(at, entry, ZEBRA_ROUTE_TABLE_DIRECT,
				 bgp_model_leaf_number(entry, "table-id", 0));
}

/*
 * distance-by-source: an entry is made or its distance written in place
 * (the access-list is not built: none). The setters tell zebra nothing:
 * the family is announced once at the end of the apply.
 */
static void distance_sources_remove(struct af_at *at)
{
	struct bgp_table *table = at->bgp->distance_table[at->afi][at->safi];
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	struct bgp_distance *has;
	struct gones gones = {};
	struct bgp_dest *dest;
	struct gone *gone;
	char what[PREFIX_STRLEN + 32];
	size_t i;

	for (dest = bgp_table_top(table); dest; dest = bgp_route_next(dest)) {
		has = bgp_dest_get_bgp_distance_info(dest);
		if (!has)
			continue;
		if (at->node && built(at, "distance-by-source") &&
		    yang_dnode_getf(at->node, "distance-by-source[prefix='%pFX']",
				    bgp_dest_get_prefix(dest)))
			continue;
		gone = gone_add(&gones);
		prefix_copy(&gone->p, bgp_dest_get_prefix(dest));
		gone->distance = has->distance;
	}
	for (i = 0; i < gones.count; i++) {
		gone = &gones.at[i];
		snprintfrr(what, sizeof(what), "distance-by-source %pFX", &gone->p);
		applied(at, what,
			bgp_af_distance_source_unset(at->bgp, at->afi, at->safi, &gone->p,
						     gone->distance, &out),
			&out);
		at->distance_changed = true;
	}
	XFREE(MTYPE_TMP, gones.at);
}

static void distance_sources_install(struct af_at *at)
{
	struct bgp_table *table = at->bgp->distance_table[at->afi][at->safi];
	const struct lyd_node *entry = NULL;
	struct bgp_distance *has;
	struct bgp_dest *dest;
	struct prefix p;
	uint8_t distance;

	if (!built(at, "distance-by-source"))
		return;
	while ((entry = next_entry(at->node, "distance-by-source", entry))) {
		entry_prefix(entry, &p);
		distance = bgp_model_leaf_number(entry, "distance", 0);
		has = NULL;
		dest = bgp_node_lookup(table, &p);
		if (dest) {
			has = bgp_dest_get_bgp_distance_info(dest);
			bgp_dest_unlock_node(dest);
		}
		if (has && has->distance == distance && !has->access_list)
			continue;
		/* no refusal */
		bgp_af_distance_source_set(at->bgp, at->afi, at->safi, &p, distance, NULL);
		at->distance_changed = true;
	}
}

/*
 * install-interface of a flowspec family: the interfaces its rules are
 * installed for, every interface where the list is empty (also where the
 * family has no container). The rules bgpd holds are sent again with a
 * changed list (bgp_pbr_interfaces_set()).
 */
static void install_interface_apply(const struct af_at *at)
{
	const struct lyd_node *child;
	const char **names = NULL;
	size_t count = 0, i = 0;

	if (!built(at, "install-interface"))
		return;
	if (at->node) {
		LY_LIST_FOR (lyd_child(at->node), child)
			if (strmatch(child->schema->name, "install-interface"))
				count++;
	}
	if (count) {
		names = XCALLOC(MTYPE_TMP, count * sizeof(*names));
		LY_LIST_FOR (lyd_child(at->node), child)
			if (strmatch(child->schema->name, "install-interface"))
				names[i++] = lyd_get_value(child);
	}
	if (bgp_pbr_interfaces_set(at->bgp, at->afi, names, count))
		zlog_info("BGP model: install-interface of %s flowspec: %zu interface(s)",
			  afi2str(at->afi), count);
	XFREE(MTYPE_TMP, names);
}

/* Pass R of one family: the entries that go or are made again, users first. */
static void lists_remove(struct af_at *at)
{
	aggregates_remove(at);
	if (at->safi == SAFI_MPLS_VPN || at->safi == SAFI_EVPN)
		rd_networks_remove(at);
	else
		networks_remove(at);
	redistribute_remove(at);
	distance_sources_remove(at);
}

/* Pass I of one family: the entries of the tree, what they cover before the aggregates. */
static void lists_install(struct af_at *at)
{
	if (at->safi == SAFI_MPLS_VPN || at->safi == SAFI_EVPN) {
		rd_networks_install(at);
		return;
	}
	networks_install(at);
	aggregates_install(at);
	redistribute_install(at);
	distance_sources_install(at);
}

void bgp_model_af_apply(struct bgp *bgp, const struct lyd_node *inst)
{
	const struct lyd_node *afs = yang_dnode_get(inst, "address-family");
	struct af_at ats[BGP_MODEL_AF_COUNT] = {};
	char xpath[XPATH_MAXLEN];
	bool recalculate = false;
	const struct bgp_model_fam_row *row;
	enum bgp_model_af af;
	struct af_at *at;
	size_t i, count = 0;

	for (af = 0; af < BGP_MODEL_AF_COUNT; af++) {
		if (!af_builds(af))
			continue;
		row = bgp_model_fam(bgp_model_fam_of_af(af));
		at = &ats[count++];
		at->bgp = bgp;
		at->kind = bgp_model_af_rows_kind(af, inst);
		at->af = af;
		at->afi = row->afi;
		at->safi = row->safi;
		at->node = afs ? yang_dnode_get(afs, bgp_model_af_name(at->af)) : NULL;
		at->was = NULL;
		if (at->node && running_config->dnode) {
			yang_dnode_get_path(at->node, xpath, sizeof(xpath));
			at->was = yang_dnode_get(running_config->dnode, xpath);
		}
	}
	/* pass R: in every family before anything is made */
	for (i = 0; i < count; i++)
		lists_remove(&ats[i]);
	for (i = 0; i < count; i++) {
		at = &ats[i];
		if (maximum_paths_apply(at))
			recalculate = true;
		dampening_apply(at);
		distance_apply(at);
		prefer_global_apply(at);
		upa_apply(at);
		rib_map_apply(at);
		install_interface_apply(at);
		link_state_apply(at);
	}
	/* pass I */
	for (i = 0; i < count; i++)
		lists_install(&ats[i]);
	for (i = 0; i < count; i++)
		if (ats[i].distance_changed)
			bgp_announce_routes_distance_update(bgp, ats[i].afi, ats[i].safi);
	if (recalculate)
		bgp_recalculate_all_bestpaths(bgp);
}
