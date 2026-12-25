// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The immutable flag of received MAC/IP routes in the selection.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "frrevent.h"
#include "ipaddr.h"
#include "jhash.h"
#include "json.h"
#include "log.h"
#include "monotime.h"
#include "vty.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_attr_evpn.h"
#include "bgpd/bgp_community.h"
#include "bgpd/bgp_errors.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_binding.h"
#include "bgpd/bgp_evpn_immutable.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_memory.h"
#include "bgpd/bgp_path.h"
#include "bgpd/bgp_path_walk.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"

DEFINE_MTYPE_STATIC(BGPD, EVPN_BINDING_PATHS, "BGP EVPN paths of an address");

DEFINE_MTYPE_STATIC(BGPD, EVPN_CONFLICT, "BGP EVPN immutable conflict");

struct immutable_conflict {
	struct bgp_evpn_conflicts_item item;
	struct ipaddr ip;
	/* the operator was told that it began, and not that it is over */
	bool told;
	/* to be looked at: a selection found something else than what was told */
	bool look;
};

static int conflict_cmp(const struct immutable_conflict *a, const struct immutable_conflict *b)
{
	return ipaddr_cmp(&a->ip, &b->ip);
}

static uint32_t conflict_hash(const struct immutable_conflict *conflict)
{
	return ipaddr_hash(&conflict->ip);
}

DECLARE_HASH(bgp_evpn_conflicts, struct immutable_conflict, item, conflict_cmp, conflict_hash);

static void conflict_look(struct event *event);

/* A selection of dest found a conflict, or none. */
static void conflict_note(struct evpn_bd *vpn, const struct bgp_dest *dest, bool is)
{
	struct bgp_evpn_immutable_bd *of = &vpn->immutable;
	struct immutable_conflict *conflict, ref = {};

	if (!is && !bgp_evpn_conflicts_count(&of->conflicts))
		return;
	ref.ip = ((const struct prefix_evpn *)bgp_dest_get_prefix(dest))->prefix.macip_addr.ip;
	conflict = bgp_evpn_conflicts_find(&of->conflicts, &ref);
	if (is == (conflict && conflict->told))
		return;
	if (!conflict) {
		conflict = XCALLOC(MTYPE_EVPN_CONFLICT, sizeof(*conflict));
		conflict->ip = ref.ip;
		bgp_evpn_conflicts_add(&of->conflicts, conflict);
	}
	conflict->look = true;
	event_add_event(bm->master, conflict_look, vpn, 0, &of->t_look);
}

/* pi was received with I. This node's own paths carry what it tells others. */
static bool immutable_received(const struct bgp_path_info *pi)
{
	return pi->sub_type == BGP_ROUTE_IMPORTED &&
	       CHECK_FLAG(bgp_attr_get_evpn_flags(pi->attr), ATTR_EVPN_FLAG_IMMUTABLE);
}

/* The selection can take pi, and not as the last choice alone (RFC 9494). */
static bool immutable_usable(const struct bgp *bgp, const struct bgp_path_info *pi)
{
	struct community *com = bgp_attr_get_community(pi->attr);

	return !BGP_PATH_HOLDDOWN(pi) && !bgp_path_peer_down(bgp, pi) &&
	       !(com && community_include(com, COMMUNITY_LLGR_STALE));
}

/* dest is an address of a bridge domain, not a MAC. */
static bool immutable_is_address(const struct bgp_dest *dest)
{
	const struct prefix_evpn *evp = (const struct prefix_evpn *)bgp_dest_get_prefix(dest);

	return evp->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE && !is_evpn_prefix_ipaddr_none(evp);
}

/* There is something to judge: a route with I, or a mark that one has left. */
static bool immutable_asks(struct bgp_dest *dest)
{
	const struct bgp_path_info *pi;

	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
		if (bgp_evpn_immutable_bound(pi) || immutable_received(pi))
			return true;
	return false;
}

/* The paths of an address as they are judged: locked in the walk, which the caller ends. */
struct immutable_address {
	struct bgp_path_walk walk;
	struct bgp_evpn_binding_path *paths;
	struct bgp_evpn_binding_path few[BGP_PATH_WALK_FEW];
	bool conflict;
};

static void immutable_judge(struct bgp *bgp, struct evpn_bd *vpn, struct bgp_dest *dest,
			    struct immutable_address *address)
{
	struct bgp_path_info *pi;

	bgp_path_walk_start(&address->walk, dest);
	address->paths = address->few;
	if (address->walk.count > array_size(address->few))
		address->paths = XCALLOC(MTYPE_EVPN_BINDING_PATHS,
					 address->walk.count * sizeof(*address->paths));
	for (unsigned int i = 0; i < address->walk.count; i++) {
		pi = address->walk.paths[i];
		address->paths[i] = (struct bgp_evpn_binding_path){
			.mac = *evpn_type2_path_info_get_mac(pi),
			.usable = immutable_usable(bgp, pi),
			.immutable = immutable_received(pi),
			/* zebra gives the static flag to the addresses of an IRB set alone */
			.own = pi->sub_type != BGP_ROUTE_IMPORTED &&
			       CHECK_FLAG(bgp_attr_get_evpn_flags(pi->attr), ATTR_EVPN_FLAG_STICKY),
		};
	}
	address->conflict = bgp_evpn_binding_judge(address->paths, address->walk.count,
						   !vpn->ignore_immutable);
}

static void immutable_judged(struct immutable_address *address)
{
	bgp_path_walk_end(&address->walk);
	if (address->paths != address->few)
		XFREE(MTYPE_EVPN_BINDING_PATHS, address->paths);
}

void bgp_evpn_immutable_mark(struct bgp *bgp, struct evpn_bd *vpn, struct bgp_dest *dest,
			     void (*set)(struct bgp_dest *dest, struct bgp_path_info *pi,
					 bool bound))
{
	struct immutable_address address;
	struct bgp_path_info *pi;

	if (!vpn || !immutable_is_address(dest))
		return;
	if (!immutable_asks(dest)) {
		conflict_note(vpn, dest, false);
		return;
	}
	immutable_judge(bgp, vpn, dest, &address);
	/* nothing is reaped on the way: each path of the walk comes, in its order */
	for (unsigned int i = 0; (pi = bgp_path_walk_next(&address.walk)); i++) {
		/* one that goes can still have to be told, as what it was */
		if (!CHECK_FLAG(pi->flags, BGP_PATH_REMOVED) &&
		    address.paths[i].bound != bgp_evpn_immutable_bound(pi))
			set(dest, pi, address.paths[i].bound);
	}
	conflict_note(vpn, dest, address.conflict);
	immutable_judged(&address);
}

bool bgp_evpn_immutable_bound(const struct bgp_path_info *pi)
{
	return CHECK_FLAG(pi->flags, BGP_PATH_EVPN_BOUND);
}

int bgp_evpn_immutable_mac_cmp(const struct bgp_path_info *a, const struct bgp_path_info *b)
{
	if (!bgp_evpn_immutable_bound(a) || !bgp_evpn_immutable_bound(b))
		return 0;
	return memcmp(evpn_type2_path_info_get_mac(a), evpn_type2_path_info_get_mac(b), ETH_ALEN);
}

bool bgp_evpn_immutable_told_other(const struct bgp_path_info *pi)
{
	const struct bgp_dest *dest = pi->net;

	return immutable_is_address(dest) && dest->za_told &&
	       dest->za_immutable != bgp_evpn_immutable_bound(pi);
}

void bgp_evpn_immutable_setting_changed(struct bgp *bgp, struct evpn_bd *vpn)
{
	struct bgp_path_info *pi;
	struct bgp_dest *dest;

	for (dest = bgp_table_top(vpn->ip_table); dest; dest = bgp_route_next(dest)) {
		for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
			if (immutable_received(pi) && !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
				break;
		if (pi)
			evpn_route_select_install(bgp, vpn, dest, pi);
	}
}

/* The address ip in the table of vpn, locked. NULL without one. */
static struct bgp_dest *conflict_dest(struct evpn_bd *vpn, struct ipaddr *ip)
{
	struct ethaddr no_mac = {};
	struct prefix_evpn p;

	build_evpn_type2_prefix(&p, vpn->eth_tag, &no_mac, ip);
	return evpn_bd_node_lookup(vpn, &p, NULL);
}

/*
 * The path that stands for the MAC of path i, in the order of the selection:
 * the selected one, else the first that binds it. NULL where i is not it, or
 * the MAC is not one of the conflict.
 */
static const struct bgp_path_info *conflict_mac(const struct immutable_address *address,
						unsigned int i)
{
	const struct bgp_evpn_binding_path *paths = address->paths;
	const struct bgp_path_info *pi, *stands = NULL;

	for (unsigned int k = 0; k < address->walk.count; k++) {
		if (memcmp(&paths[k].mac, &paths[i].mac, ETH_ALEN))
			continue;
		pi = address->walk.paths[k];
		if (bgp_path_is_selected(pi) && paths[k].bound)
			return k == i ? pi : NULL;
		if (!stands && paths[k].usable && paths[k].immutable)
			stands = pi;
	}
	return stands == address->walk.paths[i] ? stands : NULL;
}

/* One line, if the bridge domain has one left in this minute. */
static void conflict_say(struct evpn_bd *vpn, const struct ipaddr *ip, bool begins,
			 const struct immutable_address *address)
{
	const struct bgp_path_info *pi, *used = NULL, *other = NULL;
	struct ipaddr used_vtep = {}, other_vtep = {};
	char left[48] = "", mac[ETHER_ADDR_STRLEN + 4] = "no MAC";
	uint32_t left_out;

	if (!bgp_evpn_binding_may_log(&vpn->immutable.log, monotime(NULL), &left_out))
		return;
	if (left_out)
		snprintfrr(left, sizeof(left), " (%u more not logged)", left_out);
	for (unsigned int i = 0; address && i < address->walk.count; i++) {
		pi = address->walk.paths[i];
		if (bgp_path_is_selected(pi))
			used = pi;
		else if (!other && begins && conflict_mac(address, i))
			other = pi;
	}
	if (used)
		snprintfrr(mac, sizeof(mac), "MAC %pEA", evpn_type2_path_info_get_mac(used));
	if (!begins) {
		zlog_warn("VNI %u: %pIA has one immutable binding at most, %s is used%s", vpn->vni,
			  ip, mac, left);
		return;
	}
	if (used)
		bgp_evpn_path_vtep(used, &used_vtep);
	if (other)
		bgp_evpn_path_vtep(other, &other_vtep);
	flog_warn(EC_BGP_EVPN_IMMUTABLE_CONFLICT,
		  "VNI %u: %pIA has two immutable bindings, %s from VTEP %pIA is used, MAC %pEA from VTEP %pIA is not%s",
		  vpn->vni, ip, mac, &used_vtep,
		  other ? evpn_type2_path_info_get_mac(other) : NULL, &other_vtep, left);
}

static void conflict_look(struct event *event)
{
	struct evpn_bd *vpn = EVENT_ARG(event);
	struct bgp_evpn_immutable_bd *of = &vpn->immutable;
	struct immutable_conflict *conflict;
	struct immutable_address address;
	enum bgp_evpn_binding_event what;
	struct bgp_dest *dest;

	frr_each_safe (bgp_evpn_conflicts, &of->conflicts, conflict) {
		if (!conflict->look)
			continue;
		conflict->look = false;
		dest = conflict_dest(vpn, &conflict->ip);
		/* the selection at the end of a wait notes the address again */
		if (dest && CHECK_FLAG(dest->flags, BGP_NODE_SELECT_DEFER) &&
		    bgp_dest_has_bgp_path_info_data(dest)) {
			bgp_dest_unlock_node(dest);
			continue;
		}
		if (dest)
			immutable_judge(vpn->ip_table->bgp, vpn, dest, &address);
		what = bgp_evpn_binding_event(conflict->told, dest && address.conflict);
		if (what != BGP_EVPN_BINDING_SAME)
			conflict_say(vpn, &conflict->ip, what == BGP_EVPN_BINDING_CONFLICT_BEGINS,
				     dest ? &address : NULL);
		conflict->told = dest && address.conflict;
		if (dest) {
			immutable_judged(&address);
			bgp_dest_unlock_node(dest);
		}
		if (!conflict->told) {
			bgp_evpn_conflicts_del(&of->conflicts, conflict);
			XFREE(MTYPE_EVPN_CONFLICT, conflict);
		}
	}
}

void bgp_evpn_immutable_bd_init(struct evpn_bd *vpn)
{
	bgp_evpn_conflicts_init(&vpn->immutable.conflicts);
}

void bgp_evpn_immutable_bd_end(struct evpn_bd *vpn)
{
	struct immutable_conflict *conflict;

	event_cancel(&vpn->immutable.t_look);
	while ((conflict = bgp_evpn_conflicts_pop(&vpn->immutable.conflicts)))
		XFREE(MTYPE_EVPN_CONFLICT, conflict);
	bgp_evpn_conflicts_fini(&vpn->immutable.conflicts);
	/* one that only gives its routes back goes on */
	bgp_evpn_conflicts_init(&vpn->immutable.conflicts);
}

static void conflict_show(struct vty *vty, json_object *json_bindings,
			  const struct immutable_address *address)
{
	const struct bgp_path_info *pi;
	json_object *json_mac;
	struct ipaddr vtep;
	uint32_t number;
	bool used;

	for (unsigned int i = 0; i < address->walk.count; i++) {
		pi = conflict_mac(address, i);
		if (!pi)
			continue;
		vtep = (struct ipaddr){};
		bgp_evpn_path_vtep(pi, &vtep);
		number = bgp_attr_get_mm_seqnum(pi->attr);
		used = bgp_path_is_selected(pi);
		if (!json_bindings) {
			vty_out(vty, "      MAC %pEA VTEP %pIA sequence %u%s\n",
				evpn_type2_path_info_get_mac(pi), &vtep, number,
				used ? ", used" : "");
			continue;
		}
		json_mac = json_object_new_object();
		json_object_string_addf(json_mac, "mac", "%pEA", evpn_type2_path_info_get_mac(pi));
		json_object_string_addf(json_mac, "vtep", "%pIA", &vtep);
		json_object_int_add(json_mac, "sequence", number);
		json_object_boolean_add(json_mac, "selected", used);
		json_object_array_add(json_bindings, json_mac);
	}
}

void bgp_evpn_immutable_show(struct vty *vty, json_object *json, struct evpn_bd *vpn)
{
	json_object *json_conflicts = NULL, *json_conflict, *json_bindings;
	struct immutable_conflict *conflict;
	struct immutable_address address;
	struct bgp_dest *dest;
	bool header = false;

	if (json) {
		json_conflicts = json_object_new_array();
		json_object_object_add(json, "immutableConflicts", json_conflicts);
	}
	frr_each (bgp_evpn_conflicts, &vpn->immutable.conflicts, conflict) {
		dest = conflict_dest(vpn, &conflict->ip);
		if (!dest)
			continue;
		immutable_judge(vpn->ip_table->bgp, vpn, dest, &address);
		if (address.conflict && json) {
			json_conflict = json_object_new_object();
			json_object_string_addf(json_conflict, "ip", "%pIA", &conflict->ip);
			json_bindings = json_object_new_array();
			json_object_object_add(json_conflict, "bindings", json_bindings);
			conflict_show(vty, json_bindings, &address);
			json_object_array_add(json_conflicts, json_conflict);
		} else if (address.conflict) {
			if (!header)
				vty_out(vty, "  Addresses with two immutable bindings:\n");
			header = true;
			vty_out(vty, "    %pIA\n", &conflict->ip);
			conflict_show(vty, NULL, &address);
		}
		immutable_judged(&address);
		bgp_dest_unlock_node(dest);
	}
}
