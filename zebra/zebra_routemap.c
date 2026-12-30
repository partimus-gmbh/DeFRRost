// SPDX-License-Identifier: GPL-2.0-or-later
/* zebra routemap.
 * Copyright (C) 2006 IBM Corporation
 */

#include <zebra.h>

#include "darr.h"
#include "memory.h"
#include "prefix.h"
#include "rib.h"
#include "vty.h"
#include "routemap.h"
#include "routemap_clauses.h"
#include "command.h"
#include "filter.h"
#include "plist.h"
#include "nexthop.h"
#include "lib/route_types.h"
#include "vrf.h"
#include "frrstr.h"
#include "lib/json.h"

#include "policy_hold.h"
#include "policy_release.h"

#include "zebra/zebra_router.h"
#include "zebra/redistribute.h"
#include "zebra/debug.h"
#include "zebra/zebra_rnh.h"
#include "zebra/zebra_routemap.h"
#include "zebra/zebra_vrf.h"

#include "zebra/zebra_routemap_clippy.c"

static uint32_t zebra_rmap_update_timer = ZEBRA_RMAP_DEFAULT_UPDATE_TIMER;
static struct event *zebra_t_rmap_update = NULL;
/* the chains of the table imports, held. They are not among the users that "show route-map" counts. */
static struct policy_chain *import_table_rm[AFI_MAX][SAFI_MAX][ZEBRA_KERNEL_TABLE_MAX];

/*
 * What a walk over one of zebra's route-maps reads and what it writes. The
 * next hop can be a member of a group that other routes share: a walk only
 * reads it. The caller makes the object for one walk, takes src after an accept
 * and drops it after a deny, which can follow a set of an earlier entry.
 */
struct zebra_rmap_obj {
	const struct nexthop *nexthop;
	const struct route_entry *re;
	/* the source of "set src", all zero without one */
	union g_addr src;
};

/* 'match tag TAG'
 * Match function return 1 if match is success else return 0
 */
static enum route_map_cmd_result_t
route_match_tag(void *rule, const struct prefix *prefix, void *object)
{
	route_tag_t *tag;
	struct zebra_rmap_obj *rm_data;

	tag = rule;
	rm_data = object;

	if (rm_data->re->tag == *tag)
		return RMAP_MATCH;

	return RMAP_NOMATCH;
}

/* Route map commands for tag matching */
static const struct route_map_rule_cmd route_match_tag_cmd = {
	"tag",
	route_match_tag,
	route_map_rule_tag_compile,
	route_map_rule_tag_free,
};


/* `match interface IFNAME' */
/* Match function return 1 if match is success else return zero. */
static enum route_map_cmd_result_t
route_match_interface(void *rule, const struct prefix *prefix, void *object)
{
	struct zebra_rmap_obj *rm_data;
	char *ifname = rule;
	ifindex_t ifindex;

	if (strcasecmp(ifname, "any") == 0)
		return RMAP_MATCH;
	rm_data = object;
	if (!rm_data || !rm_data->nexthop)
		return RMAP_NOMATCH;
	ifindex = ifname2ifindex(ifname, rm_data->nexthop->vrf_id);
	if (ifindex == 0)
		return RMAP_NOMATCH;
	if (rm_data->nexthop->ifindex == ifindex)
		return RMAP_MATCH;

	return RMAP_NOMATCH;
}

/* Route map `match interface' match statement. `arg' is IFNAME value */
static void *route_match_interface_compile(const char *arg)
{
	return XSTRDUP(MTYPE_ROUTE_MAP_COMPILED, arg);
}

/* Free route map's compiled `match interface' value. */
static void route_match_interface_free(void *rule)
{
	XFREE(MTYPE_ROUTE_MAP_COMPILED, rule);
}

/* The name that the binding has, NULL for none. */
static const char *rm_name(const struct zebra_rmap *rm)
{
	return rm->chain ? rm->chain->text : NULL;
}

static struct route_map *rm_of(const struct policy_object *obj)
{
	return container_of(obj, struct route_map, obj);
}

/* A map of the chain changed, and what hangs on it was not evaluated since. */
static bool rm_waits(const struct policy_object *obj)
{
	return rm_of(obj)->to_be_processed;
}

static bool chain_waits(const struct policy_chain *chain)
{
	return policy_chain_any(chain, rm_waits);
}

static void show_vrf_proto_rm(struct vty *vty, struct zebra_vrf *zvrf,
			      int af_type)
{
	int i;

	vty_out(vty, "Protocol                  : route-map\n");
	vty_out(vty, "-------------------------------------\n");

	for (i = 0; i < ZEBRA_ROUTE_MAX; i++) {
		if (!zebra_route_type_valid(i))
			continue;

		if (rm_name(&zvrf->proto_rm[af_type][i]))
			vty_out(vty, "%-24s  : %-10s\n", zebra_route_string(i),
				rm_name(&zvrf->proto_rm[af_type][i]));
		else
			vty_out(vty, "%-24s  : none\n", zebra_route_string(i));
	}

}

static void show_vrf_nht_rm(struct vty *vty, struct zebra_vrf *zvrf,
			    int af_type, json_object *json)
{
	int i;

	if (!json) {
		vty_out(vty, "Protocol                  : route-map\n");
		vty_out(vty, "-------------------------------------\n");
	}

	for (i = 0; i < ZEBRA_ROUTE_MAX; i++) {
		if (!zebra_route_type_valid(i))
			continue;

		if (json) {
			if (rm_name(&zvrf->nht_rm[af_type][i]))
				json_object_string_add(json, zebra_route_string(i),
						       rm_name(&zvrf->nht_rm[af_type][i]));
			else
				json_object_string_add(
					json, zebra_route_string(i), "none");
		} else {
			if (rm_name(&zvrf->nht_rm[af_type][i]))
				vty_out(vty, "%-24s  : %-10s\n", zebra_route_string(i),
					rm_name(&zvrf->nht_rm[af_type][i]));
			else
				vty_out(vty, "%-24s  : none\n",
					zebra_route_string(i));
		}
	}

	if (json) {
		if (rm_name(&zvrf->nht_rm[af_type][i]))
			json_object_string_add(json, "any", rm_name(&zvrf->nht_rm[af_type][i]));
		else
			json_object_string_add(json, "any", "none");
	} else {
		if (rm_name(&zvrf->nht_rm[af_type][i]))
			vty_out(vty, "%-24s  : %-10s\n", "any", rm_name(&zvrf->nht_rm[af_type][i]));
		else
			vty_out(vty, "%-24s  : none\n", "any");
	}
}

static int show_proto_rm(struct vty *vty, int af_type, const char *vrf_all,
			 const char *vrf_name)
{
	struct zebra_vrf *zvrf;

	if (vrf_all) {
		struct vrf *vrf;

		RB_FOREACH (vrf, vrf_name_head, &vrfs_by_name) {
			zvrf = (struct zebra_vrf *)vrf->info;
			if (zvrf == NULL)
				continue;
			vty_out(vty, "VRF: %s\n", zvrf->vrf->name);
			show_vrf_proto_rm(vty, zvrf, af_type);
		}
	} else {
		vrf_id_t vrf_id = VRF_DEFAULT;

		if (vrf_name) {
			if (!vrf_get_id(vty, &vrf_id, vrf_name, false))
				return CMD_WARNING;
		}

		zvrf = zebra_vrf_lookup_by_id(vrf_id);
		if (!zvrf)
			return CMD_SUCCESS;

		vty_out(vty, "VRF: %s\n", zvrf->vrf->name);
		show_vrf_proto_rm(vty, zvrf, af_type);
	}

	return CMD_SUCCESS;
}

static int show_nht_rm(struct vty *vty, int af_type, const char *vrf_all,
		       const char *vrf_name, bool use_json)
{
	struct zebra_vrf *zvrf;
	vrf_id_t vrf_id = VRF_DEFAULT;
	json_object *json = NULL;
	json_object *json_vrfs = NULL;

	/* Check for single vrf name. Note that this macro returns on error. */
	if (vrf_all == NULL && vrf_name != NULL) {
		if (!vrf_get_id(vty, &vrf_id, vrf_name, false))
			return CMD_WARNING;
	}

	if (use_json) {
		json = json_object_new_object();
		json_vrfs = json_object_new_object();
		json_object_string_add(json, "afi",
				       (af_type == AFI_IP) ? "ipv4" : "ipv6");
	}

	if (vrf_all) {
		struct vrf *vrf;

		if (use_json)
			json_object_object_add(json, "vrfs", json_vrfs);

		RB_FOREACH (vrf, vrf_name_head, &vrfs_by_name) {
			zvrf = (struct zebra_vrf *)vrf->info;
			if (zvrf == NULL)
				continue;

			if (use_json) {
				json_object *json_proto = NULL;
				json_object *json_vrf = NULL;
				json_vrf = json_object_new_object();
				json_object_object_add(
					json_vrfs, zvrf->vrf->name, json_vrf);
				json_proto = json_object_new_object();
				json_object_object_add(json_vrf, "protocols",
						       json_proto);
				show_vrf_nht_rm(vty, zvrf, af_type, json_proto);
			} else {
				vty_out(vty, "VRF: %s\n", zvrf->vrf->name);
				show_vrf_nht_rm(vty, zvrf, af_type, NULL);
			}
		}
	} else {
		json_object *json_proto = NULL;
		json_object *json_vrf = NULL;

		zvrf = zebra_vrf_lookup_by_id(vrf_id);
		if (!zvrf) {
			json_object_free(json);
			json_object_free(json_vrfs);
			return CMD_SUCCESS;
		}

		if (use_json) {
			json_object_object_add(json, "vrfs", json_vrfs);
			json_vrf = json_object_new_object();
			json_object_object_add(json_vrfs, zvrf->vrf->name,
					       json_vrf);
			json_proto = json_object_new_object();
			json_object_object_add(json_vrf, "protocols",
					       json_proto);
			show_vrf_nht_rm(vty, zvrf, af_type, json_proto);
		} else {
			vty_out(vty, "VRF: %s\n", zvrf->vrf->name);
			show_vrf_nht_rm(vty, zvrf, af_type, NULL);
		}
	}

	if (use_json)
		vty_json(vty, json);

	return CMD_SUCCESS;
}

/* Route map commands for interface matching */
static const struct route_map_rule_cmd route_match_interface_cmd = {
	"interface",
	route_match_interface,
	route_match_interface_compile,
	route_match_interface_free
};

/* The binding gets the chain of the name, false when it has it already. */
static bool rm_bind(struct zebra_rmap *rm, const char *name)
{
	struct policy_chain *old = policy_chain_hold(rm->chain);
	bool other;

	route_map_chain_bind(&rm->chain, &name, 1);
	other = rm->chain != old;
	policy_chain_release(old);
	return other;
}

/* The binding ends, false when it is none, or one to another name. NULL: any name. */
static bool rm_unbind(struct zebra_rmap *rm, const char *name)
{
	if (!rm->chain || (name && strcmp(rm->chain->text, name)))
		return false;
	route_map_chain_bind(&rm->chain, NULL, 0);
	return true;
}

int ip_protocol_rm_add(struct zebra_vrf *zvrf, const char *rmap, int rtype,
		       afi_t afi, safi_t safi)
{
	struct route_table *table;

	if (!rm_bind(&zvrf->proto_rm[afi][rtype], rmap))
		return CMD_SUCCESS;

	if (IS_ZEBRA_DEBUG_RIB_DETAILED)
		zlog_debug("%u: %s Routemap config for protocol %d scheduling RIB processing",
			   zvrf->vrf->vrf_id, afi2str(afi), rtype);
	/* Process routes of interested address-families. */
	table = zebra_vrf_table(afi, safi, zvrf->vrf->vrf_id);
	if (table)
		rib_update_table(table, RIB_UPDATE_RMAP_CHANGE, rtype);
	return CMD_SUCCESS;
}

int ip_protocol_rm_del(struct zebra_vrf *zvrf, const char *rmap, int rtype,
		       afi_t afi, safi_t safi)
{
	struct route_table *table;

	if (!rm_unbind(&zvrf->proto_rm[afi][rtype], rmap))
		return CMD_SUCCESS;

	if (IS_ZEBRA_DEBUG_RIB_DETAILED)
		zlog_debug("%u: %s Routemap unconfig for protocol %d, scheduling RIB processing",
			   zvrf->vrf->vrf_id, afi2str(afi), rtype);
	/* Process routes of interested address-families. */
	table = zebra_vrf_table(afi, safi, zvrf->vrf->vrf_id);
	if (table)
		rib_update_table(table, RIB_UPDATE_RMAP_CHANGE, rtype);
	return CMD_SUCCESS;
}

/* The user asks the map for its answer alone: say that a set does nothing. */
static void rm_log_sets(const struct route_map *map, const char *user)
{
	const struct route_map_index *entry;

	for (entry = map ? map->head : NULL; entry; entry = entry->next) {
		if (!entry->set_list.head)
			continue;
		zlog_warn("route-map %s of %s: \"set %s\" of entry %d has no effect there",
			  map->name, user, entry->set_list.head->cmd->str, entry->pref);
		return;
	}
}

/*
 * What a filter of next hop tracking says changed. It is asked about the next
 * hops of unicast and of multicast routing alike.
 */
static void nht_filter_changed(struct zebra_vrf *zvrf, afi_t afi)
{
	zebra_evaluate_rnh(zvrf, afi, 1, NULL, SAFI_UNICAST);
	zebra_evaluate_rnh(zvrf, afi, 1, NULL, SAFI_MULTICAST);
}

/*
 * The next hops are evaluated whenever the binding changes, also when the map of
 * the old or of the new one is not there: the commit that takes a filter away can
 * take its map as well, and the answers of the map stand until then.
 */
int ip_nht_rm_add(struct zebra_vrf *zvrf, const char *rmap, int rtype, int afi)
{
	struct zebra_rmap *rm = &zvrf->nht_rm[afi][rtype];

	if (!rm_bind(rm, rmap))
		return CMD_SUCCESS;

	rm_log_sets(route_map_chain_only(rm->chain), "next hop tracking");
	nht_filter_changed(zvrf, afi);
	return CMD_SUCCESS;
}

int ip_nht_rm_del(struct zebra_vrf *zvrf, const char *rmap, int rtype, int afi)
{
	struct zebra_rmap *rm = &zvrf->nht_rm[afi][rtype];

	if (!rm_unbind(rm, rmap))
		return CMD_SUCCESS;

	if (IS_ZEBRA_DEBUG_RIB_DETAILED)
		zlog_debug("%u: %s Routemap unconfig for protocol %d, scheduling RIB processing",
			   zvrf->vrf->vrf_id, afi2str(afi), rtype);
	nht_filter_changed(zvrf, afi);
	return CMD_SUCCESS;
}

DEFPY (show_ip_protocol,
       show_ip_protocol_cmd,
       "show ip protocol [vrf <NAME$vrf_name|all$vrf_all>]",
       SHOW_STR
       IP_STR
       "IP protocol filtering status\n"
       VRF_FULL_CMD_HELP_STR)
{
	int ret = show_proto_rm(vty, AFI_IP, vrf_all, vrf_name);

	return ret;
}

DEFPY (show_ipv6_protocol,
       show_ipv6_protocol_cmd,
       "show ipv6 protocol [vrf <NAME$vrf_name|all$vrf_all>]",
       SHOW_STR
       IP6_STR
       "IPv6 protocol filtering status\n"
       VRF_FULL_CMD_HELP_STR)
{
	int ret = show_proto_rm(vty, AFI_IP6, vrf_all, vrf_name);

	return ret;
}

DEFPY (show_ip_protocol_nht,
       show_ip_protocol_nht_cmd,
       "show ip nht route-map [vrf <NAME$vrf_name|all$vrf_all>] [json]",
       SHOW_STR
       IP_STR
       "IPv4 nexthop tracking table\n"
       "IPv4 Next Hop tracking filtering status\n"
       VRF_CMD_HELP_STR
       "All VRFs\n"
       JSON_STR)
{
	int ret;
	bool uj = use_json(argc, argv);

	ret = show_nht_rm(vty, AFI_IP, vrf_all, vrf_name, uj);

	return ret;
}

DEFPY (show_ipv6_protocol_nht,
       show_ipv6_protocol_nht_cmd,
       "show ipv6 nht route-map [vrf <NAME$vrf_name|all$vrf_all>] [json]",
       SHOW_STR
       IP6_STR
       "IPv6 nexthop tracking table\n"
       "IPv6 Next Hop tracking filtering status\n"
       VRF_CMD_HELP_STR
       "All VRFs\n"
       JSON_STR)
{
	int ret;
	bool uj = use_json(argc, argv);

	ret = show_nht_rm(vty, AFI_IP6, vrf_all, vrf_name, uj);

	return ret;
}

/*XXXXXXXXXXXXXXXXXXXXXXXXXXXX*/

/*
 * The IPv4 gateway of nexthop as a host prefix. False for a next hop without
 * one. The clauses about a next hop go by its family, whatever the family of
 * the route is.
 */
static bool nexthop_gate_ipv4(const struct nexthop *nexthop, struct prefix *p)
{
	switch (nexthop->type) {
	case NEXTHOP_TYPE_IPV4_IFINDEX:
	case NEXTHOP_TYPE_IPV4:
		memset(p, 0, sizeof(*p));
		p->family = AF_INET;
		p->u.prefix4 = nexthop->gate.ipv4;
		p->prefixlen = IPV4_MAX_BITLEN;
		return true;
	case NEXTHOP_TYPE_IFINDEX:
	case NEXTHOP_TYPE_IPV6:
	case NEXTHOP_TYPE_IPV6_IFINDEX:
	case NEXTHOP_TYPE_BLACKHOLE:
		return false;
	}
	return false;
}

/* `match ip next-hop IP_ACCESS_LIST' */

/* Match function return 1 if match is success else return zero. */
static enum route_map_cmd_result_t route_match_ip_next_hop(void *rule, const struct prefix *prefix,
							   void *object)
{
	struct zebra_rmap_obj *rm_data = object;
	struct prefix p;

	if (!rm_data || !nexthop_gate_ipv4(rm_data->nexthop, &p))
		return RMAP_NOMATCH;
	return route_map_match_access_list(AFI_IP, rule, &p);
}

/* Route map `ip next-hop' match statement.  `arg' should be
   access-list name. */
static void *route_match_ip_next_hop_compile(const char *arg)
{
	return XSTRDUP(MTYPE_ROUTE_MAP_COMPILED, arg);
}

/* Free route map's compiled `. */
static void route_match_ip_next_hop_free(void *rule)
{
	XFREE(MTYPE_ROUTE_MAP_COMPILED, rule);
}

/* Route map commands for ip next-hop matching. */
static const struct route_map_rule_cmd route_match_ip_next_hop_cmd = {
	"ip next-hop",
	route_match_ip_next_hop,
	route_match_ip_next_hop_compile,
	route_match_ip_next_hop_free
};

/* `match ip next-hop prefix-list PREFIX_LIST' */

static enum route_map_cmd_result_t
route_match_ip_next_hop_prefix_list(void *rule, const struct prefix *prefix,
				    void *object)
{
	struct zebra_rmap_obj *rm_data = object;
	struct prefix p;

	if (!rm_data || !nexthop_gate_ipv4(rm_data->nexthop, &p))
		return RMAP_NOMATCH;
	return route_map_match_prefix_list(AFI_IP, rule, &p, false);
}

static void *route_match_ip_next_hop_prefix_list_compile(const char *arg)
{
	return XSTRDUP(MTYPE_ROUTE_MAP_COMPILED, arg);
}

static void route_match_ip_next_hop_prefix_list_free(void *rule)
{
	XFREE(MTYPE_ROUTE_MAP_COMPILED, rule);
}

static const struct route_map_rule_cmd
		route_match_ip_next_hop_prefix_list_cmd = {
	"ip next-hop prefix-list",
	route_match_ip_next_hop_prefix_list,
	route_match_ip_next_hop_prefix_list_compile,
	route_match_ip_next_hop_prefix_list_free
};

/* `match ip address IP_ACCESS_LIST' */

/* Match function should return 1 if match is success else return
   zero. */

static enum route_map_cmd_result_t
route_match_ip_address(void *rule, const struct prefix *prefix, void *object)
{
	return route_map_match_access_list(AFI_IP, rule, prefix);
}

static enum route_map_cmd_result_t
route_match_ipv6_address(void *rule, const struct prefix *prefix, void *object)
{
	return route_map_match_access_list(AFI_IP6, rule, prefix);
}

/* Route map `ip address' match statement.  `arg' should be
   access-list name. */
static void *route_match_address_compile(const char *arg)
{
	return XSTRDUP(MTYPE_ROUTE_MAP_COMPILED, arg);
}

/* Free route map's compiled `ip address' value. */
static void route_match_address_free(void *rule)
{
	XFREE(MTYPE_ROUTE_MAP_COMPILED, rule);
}

/* Route map commands for ip address matching. */
static const struct route_map_rule_cmd route_match_ip_address_cmd = {
	"ip address",
	route_match_ip_address,
	route_match_address_compile,
	route_match_address_free
};

/* Route map commands for ipv6 address matching. */
static const struct route_map_rule_cmd route_match_ipv6_address_cmd = {
	"ipv6 address",
	route_match_ipv6_address,
	route_match_address_compile,
	route_match_address_free
};

/* `match ip address prefix-list PREFIX_LIST' */

static enum route_map_cmd_result_t
route_match_ip_address_prefix_list(void *rule, const struct prefix *prefix,
				   void *object)
{
	return route_map_match_prefix_list(AFI_IP, rule, prefix, false);
}

static void *route_match_address_prefix_list_compile(const char *arg)
{
	return XSTRDUP(MTYPE_ROUTE_MAP_COMPILED, arg);
}

static void route_match_address_prefix_list_free(void *rule)
{
	XFREE(MTYPE_ROUTE_MAP_COMPILED, rule);
}

static const struct route_map_rule_cmd
		route_match_ip_address_prefix_list_cmd = {
	"ip address prefix-list",
	route_match_ip_address_prefix_list,
	route_match_address_prefix_list_compile,
	route_match_address_prefix_list_free
};

static enum route_map_cmd_result_t
route_match_ipv6_address_prefix_list(void *rule, const struct prefix *prefix,
				     void *object)
{
	return route_map_match_prefix_list(AFI_IP6, rule, prefix, false);
}

static const struct route_map_rule_cmd
		route_match_ipv6_address_prefix_list_cmd = {
	"ipv6 address prefix-list",
	route_match_ipv6_address_prefix_list,
	route_match_address_prefix_list_compile,
	route_match_address_prefix_list_free
};

/* `match ipv6 next-hop type <TYPE>' */

static enum route_map_cmd_result_t
route_match_ipv6_next_hop_type(void *rule, const struct prefix *prefix,
			       void *object)
{
	struct zebra_rmap_obj *rm_data;

	if (prefix->family == AF_INET6) {
		rm_data = (struct zebra_rmap_obj *)object;
		if (!rm_data)
			return RMAP_NOMATCH;

		if (rm_data->nexthop->type == NEXTHOP_TYPE_BLACKHOLE)
			return RMAP_MATCH;
	}

	return RMAP_NOMATCH;
}

static void *route_match_ipv6_next_hop_type_compile(const char *arg)
{
	return XSTRDUP(MTYPE_ROUTE_MAP_COMPILED, arg);
}

static void route_match_ipv6_next_hop_type_free(void *rule)
{
	XFREE(MTYPE_ROUTE_MAP_COMPILED, rule);
}

static const struct route_map_rule_cmd
		route_match_ipv6_next_hop_type_cmd = {
	"ipv6 next-hop type",
	route_match_ipv6_next_hop_type,
	route_match_ipv6_next_hop_type_compile,
	route_match_ipv6_next_hop_type_free
};

/* `match ip address prefix-len PREFIXLEN' */

static enum route_map_cmd_result_t
route_match_ip_address_prefix_len(void *rule, const struct prefix *prefix, void *object)
{
	uint32_t *prefixlen = rule;

	return prefix->family == AF_INET && prefix->prefixlen == *prefixlen ? RMAP_MATCH
									    : RMAP_NOMATCH;
}

static enum route_map_cmd_result_t
route_match_ipv6_address_prefix_len(void *rule, const struct prefix *prefix, void *object)
{
	uint32_t *prefixlen = rule;

	return prefix->family == AF_INET6 && prefix->prefixlen == *prefixlen ? RMAP_MATCH
									     : RMAP_NOMATCH;
}

static void *route_match_address_prefix_len_compile(const char *arg)
{
	uint32_t *prefix_len;
	char *endptr = NULL;
	unsigned long tmpval;

	/* prefix len value should be integer. */
	if (!all_digit(arg))
		return NULL;

	errno = 0;
	tmpval = strtoul(arg, &endptr, 10);
	if (*endptr != '\0' || errno || tmpval > UINT32_MAX)
		return NULL;

	prefix_len = XMALLOC(MTYPE_ROUTE_MAP_COMPILED, sizeof(uint32_t));

	*prefix_len = tmpval;
	return prefix_len;
}

static void route_match_address_prefix_len_free(void *rule)
{
	XFREE(MTYPE_ROUTE_MAP_COMPILED, rule);
}

static const struct route_map_rule_cmd route_match_ip_address_prefix_len_cmd = {
	"ip address prefix-len", route_match_ip_address_prefix_len,
	route_match_address_prefix_len_compile, route_match_address_prefix_len_free
};

static const struct route_map_rule_cmd route_match_ipv6_address_prefix_len_cmd = {
	"ipv6 address prefix-len", route_match_ipv6_address_prefix_len,
	route_match_address_prefix_len_compile, route_match_address_prefix_len_free
};

/* `match ip nexthop prefix-len PREFIXLEN' */

static enum route_map_cmd_result_t
route_match_ip_nexthop_prefix_len(void *rule, const struct prefix *prefix,
				  void *object)
{
	uint32_t *prefixlen = (uint32_t *)rule;
	struct zebra_rmap_obj *rm_data = object;
	struct prefix p;

	if (!rm_data || !rm_data->nexthop || !nexthop_gate_ipv4(rm_data->nexthop, &p))
		return RMAP_NOMATCH;
	return p.prefixlen == *prefixlen ? RMAP_MATCH : RMAP_NOMATCH;
}

static const struct route_map_rule_cmd
		route_match_ip_nexthop_prefix_len_cmd = {
	"ip next-hop prefix-len",
	route_match_ip_nexthop_prefix_len,
	route_match_address_prefix_len_compile, /* reuse */
	route_match_address_prefix_len_free     /* reuse */
};

/* `match ip next-hop type <blackhole>' */

static enum route_map_cmd_result_t
route_match_ip_next_hop_type(void *rule, const struct prefix *prefix,
			     void *object)
{
	struct zebra_rmap_obj *rm_data;

	if (prefix->family == AF_INET) {
		rm_data = (struct zebra_rmap_obj *)object;
		if (!rm_data)
			return RMAP_NOMATCH;

		if (rm_data->nexthop->type == NEXTHOP_TYPE_BLACKHOLE)
			return RMAP_MATCH;
	}

	return RMAP_NOMATCH;
}

static void *route_match_ip_next_hop_type_compile(const char *arg)
{
	return XSTRDUP(MTYPE_ROUTE_MAP_COMPILED, arg);
}

static void route_match_ip_next_hop_type_free(void *rule)
{
	XFREE(MTYPE_ROUTE_MAP_COMPILED, rule);
}

static const struct route_map_rule_cmd
		route_match_ip_next_hop_type_cmd = {
	"ip next-hop type",
	route_match_ip_next_hop_type,
	route_match_ip_next_hop_type_compile,
	route_match_ip_next_hop_type_free
};

/* `match source-protocol PROTOCOL' */

static enum route_map_cmd_result_t
route_match_source_protocol(void *rule, const struct prefix *p, void *object)
{
	int32_t *rib_type = (int32_t *)rule;
	struct zebra_rmap_obj *rm_data;

	rm_data = (struct zebra_rmap_obj *)object;
	if (!rm_data)
		return RMAP_NOMATCH;

	return ((rm_data->re->type == *rib_type) ? RMAP_MATCH : RMAP_NOMATCH);
}

static void *route_match_source_protocol_compile(const char *arg)
{
	uint32_t *rib_type;
	int i;

	i = proto_name2num(arg);
	if (i == -1)
		return NULL;
	rib_type = XMALLOC(MTYPE_ROUTE_MAP_COMPILED, sizeof(uint32_t));

	*rib_type = i;

	return rib_type;
}

static void route_match_source_protocol_free(void *rule)
{
	XFREE(MTYPE_ROUTE_MAP_COMPILED, rule);
}

static const struct route_map_rule_cmd route_match_source_protocol_cmd = {
	"source-protocol",
	route_match_source_protocol,
	route_match_source_protocol_compile,
	route_match_source_protocol_free
};

/* `source-instance` */
static enum route_map_cmd_result_t
route_match_source_instance(void *rule, const struct prefix *p, void *object)
{
	uint8_t *instance = (uint8_t *)rule;
	struct zebra_rmap_obj *rm_data;

	rm_data = (struct zebra_rmap_obj *)object;
	if (!rm_data)
		return RMAP_NOMATCH;

	return (rm_data->re->instance == *instance) ? RMAP_MATCH : RMAP_NOMATCH;
}

static void *route_match_source_instance_compile(const char *arg)
{
	uint8_t *instance;
	int i;

	i = atoi(arg);
	instance = XMALLOC(MTYPE_ROUTE_MAP_COMPILED, sizeof(uint8_t));

	*instance = i;

	return instance;
}

static void route_match_source_instance_free(void *rule)
{
	XFREE(MTYPE_ROUTE_MAP_COMPILED, rule);
}

static const struct route_map_rule_cmd route_match_source_instance_cmd = {
	"source-instance",
	route_match_source_instance,
	route_match_source_instance_compile,
	route_match_source_instance_free
};

/* `set src A.B.C.D' */

/* Set src. */
static enum route_map_cmd_result_t
route_set_src(void *rule, const struct prefix *prefix, void *object)
{
	struct zebra_rmap_obj *rm_data;

	rm_data = (struct zebra_rmap_obj *)object;
	rm_data->src = *(union g_addr *)rule;

	return RMAP_OKAY;
}

/* set src compilation. */
static void *route_set_src_compile(const char *arg)
{
	union g_addr src = {}, *psrc;

	/* IPv4 first, to ensure no garbage in the 12 unused bytes */
	if ((inet_pton(AF_INET, arg, &src.ipv4) == 1) ||
	    (inet_pton(AF_INET6, arg, &src.ipv6) == 1)) {
		psrc = XMALLOC(MTYPE_ROUTE_MAP_COMPILED, sizeof(union g_addr));
		*psrc = src;
		return psrc;
	}
	return NULL;
}

/* Free route map's compiled `set src' value. */
static void route_set_src_free(void *rule)
{
	XFREE(MTYPE_ROUTE_MAP_COMPILED, rule);
}

static bool route_set_src_check(const char *arg, char *errmsg, size_t errmsg_len)
{
	struct prefix p;

	if (str2prefix(arg, &p) && zebra_check_addr(&p))
		return true;
	snprintfrr(errmsg, errmsg_len, "%s is no address that a route can have as its source", arg);
	return false;
}

/* Set src rule structure. */
static const struct route_map_rule_cmd route_set_src_cmd = {
	"src",
	route_set_src,
	route_set_src_compile,
	route_set_src_free,
	.func_check = route_set_src_check,
};

/* The routes of each protocol whose map waits go through it again. */
static void zebra_rib_table_rm_update(struct zebra_vrf *zvrf)
{
	/* There is single rib table for all protocols */
	for (int i = 0; i <= ZEBRA_ROUTE_MAX; i++) {
		for (afi_t afi = AFI_IP; afi <= AFI_IP6; afi++) {
			if (!chain_waits(zvrf->proto_rm[afi][i].chain))
				continue;
			if (IS_ZEBRA_DEBUG_EVENT)
				zlog_debug("%s : %s rmap %s, route type %s", __func__,
					   afi2str(afi), rm_name(&zvrf->proto_rm[afi][i]),
					   zebra_route_string(i));
			if (zvrf->table[afi][SAFI_UNICAST])
				rib_update_table(zvrf->table[afi][SAFI_UNICAST],
						 RIB_UPDATE_RMAP_CHANGE, i);
		}
	}
}

/* The tracked next hops of a family are evaluated once, whichever of its maps wait. */
static void zebra_nht_rm_update(struct zebra_vrf *zvrf)
{
	for (afi_t afi = AFI_IP; afi <= AFI_IP6; afi++) {
		bool waits = false;

		for (int i = 0; i <= ZEBRA_ROUTE_MAX; i++) {
			if (!chain_waits(zvrf->nht_rm[afi][i].chain))
				continue;
			waits = true;
			if (IS_ZEBRA_DEBUG_EVENT)
				zlog_debug("%s : %s rmap %s, route type %s", __func__, afi2str(afi),
					   rm_name(&zvrf->nht_rm[afi][i]), zebra_route_string(i));
		}
		if (waits && zvrf->table[afi][SAFI_UNICAST])
			nht_filter_changed(zvrf, afi);
	}
}

static void chain_foreach(const struct policy_chain *chain, const char *user,
			  void (*fn)(struct route_map *map, const char *user))
{
	unsigned int i;

	for (i = 0; chain && i < chain->count; i++)
		fn(rm_of(chain->policies[i]), user);
}

/* fn for every map that zebra is bound to, once for each binding, with the user of it. */
static void rm_foreach(void (*fn)(struct route_map *map, const char *user))
{
	struct zebra_vrf *zvrf;
	struct vrf *vrf;

	RB_FOREACH (vrf, vrf_name_head, &vrfs_by_name) {
		zvrf = vrf->info;
		if (!zvrf)
			continue;
		for (afi_t afi = AFI_IP; afi <= AFI_IP6; afi++)
			for (int i = 0; i <= ZEBRA_ROUTE_MAX; i++) {
				chain_foreach(zvrf->proto_rm[afi][i].chain, NULL, fn);
				chain_foreach(zvrf->nht_rm[afi][i].chain, "next hop tracking", fn);
			}
	}
	for (afi_t afi = AFI_IP; afi < AFI_MAX; afi++)
		for (safi_t safi = SAFI_UNICAST; safi < SAFI_MAX; safi++)
			for (uint32_t id = 0; id < ZEBRA_KERNEL_TABLE_MAX; id++)
				chain_foreach(import_table_rm[afi][safi][id], "a table import", fn);
}

/* a map and a use of it that the log has, in the evaluation that runs */
struct rm_told {
	const struct route_map *map;
	const char *user;
};
static struct rm_told *rm_told;

/* A map can be bound many times for one use: what it sets is said once. */
static void rm_log_waiting(struct route_map *map, const char *user)
{
	struct rm_told *told;

	if (!user || !map->to_be_processed)
		return;
	darr_foreach_p (rm_told, told)
		if (told->map == map && !strcmp(told->user, user))
			return;
	*darr_append(rm_told) = (struct rm_told){ .map = map, .user = user };
	rm_log_sets(route_map_live(map), user);
}

static void rm_waits_no_more(char *rmap_name)
{
	if (IS_ZEBRA_DEBUG_EVENT)
		zlog_debug("Event handler for route-map: %s", rmap_name);
}

/* What hangs on the maps that wait, once, however many of them changed. */
static void zebra_route_map_update_timer(struct event *event)
{
	struct zebra_vrf *zvrf;
	struct vrf *vrf;

	if (IS_ZEBRA_DEBUG_EVENT)
		zlog_debug("Event driven route-map update triggered");

	if (IS_ZEBRA_DEBUG_RIB_DETAILED)
		zlog_debug(
			"%u: Routemap update-timer fired, scheduling RIB processing",
			VRF_DEFAULT);

	RB_FOREACH (vrf, vrf_name_head, &vrfs_by_name) {
		zvrf = vrf->info;
		if (!zvrf)
			continue;
		if (vrf_is_enabled(vrf))
			zebra_import_table_policies_update(zvrf);
		zebra_rib_table_rm_update(zvrf);
		zebra_nht_rm_update(zvrf);
	}
	rm_foreach(rm_log_waiting);
	darr_free(rm_told);
	route_map_walk_update_list(rm_waits_no_more);
}

uint32_t zebra_route_map_get_delay_timer(void)
{
	return zebra_rmap_update_timer;
}

void zebra_route_map_set_delay_timer(uint32_t value)
{
	zebra_rmap_update_timer = value;
	/*
	 * A pending update waits no longer. It runs behind the commit that says
	 * so, which can change bindings and maps too.
	 */
	if (!value && zebra_t_rmap_update) {
		event_cancel(&zebra_t_rmap_update);
		event_add_event(zrouter.master, zebra_route_map_update_timer, NULL, 0,
				&zebra_t_rmap_update);
	}
}

void zebra_routemap_finish(void)
{
	afi_t afi;
	safi_t safi;
	uint32_t table;

	/* Set zebra_rmap_update_timer to 0 so that it wont schedule again */
	zebra_rmap_update_timer = 0;
	/* Thread off if any scheduled already */
	event_cancel(&zebra_t_rmap_update);

	policy_hold_step_set(NULL);

	/* A table import that is still configured holds its map. */
	for (afi = AFI_IP; afi < AFI_MAX; afi++) {
		for (safi = SAFI_UNICAST; safi < SAFI_MAX; safi++) {
			for (table = 0; table < ZEBRA_KERNEL_TABLE_MAX; table++)
				zebra_del_import_table_route_map(afi, safi, table);
		}
	}

	route_map_finish();
}

route_map_result_t zebra_route_map_check(afi_t family, const struct route_entry *re,
					 const struct prefix *p, const struct nexthop *nexthop,
					 struct zebra_vrf *zvrf, union g_addr *src)
{
	struct route_map *bound = NULL;
	route_map_result_t ret = RMAP_PERMITMATCH;
	struct zebra_rmap_obj rm_obj = { .nexthop = nexthop, .re = re };

	if (re->type >= 0 && re->type < ZEBRA_ROUTE_MAX)
		bound = route_map_chain_only(zvrf->proto_rm[family][re->type].chain);
	if (!bound)
		bound = route_map_chain_only(zvrf->proto_rm[family][ZEBRA_ROUTE_ALL].chain);
	if (bound && !route_map_live(bound))
		return RMAP_DENYMATCH;
	if (bound)
		ret = route_map_apply(bound, p, &rm_obj);
	if (ret != RMAP_DENYMATCH)
		*src = rm_obj.src;

	return ret;
}

const char *zebra_get_import_table_route_map(afi_t afi, safi_t safi, uint32_t table)
{
	const struct policy_chain *chain = import_table_rm[afi][safi][table];

	return chain ? chain->text : NULL;
}

bool zebra_import_table_route_map_waits(afi_t afi, safi_t safi, uint32_t table)
{
	return chain_waits(import_table_rm[afi][safi][table]);
}

void zebra_add_import_table_route_map(afi_t afi, safi_t safi, const char *rmap_name, uint32_t table)
{
	struct policy_chain *old = import_table_rm[afi][safi][table];

	/* the name can be the one in the old chain */
	import_table_rm[afi][safi][table] = policy_chain_hold_names(POLICY_ROUTE_MAP, &rmap_name,
								    1);
	policy_chain_release(old);
	rm_log_sets(route_map_live(route_map_chain_only(import_table_rm[afi][safi][table])),
		    "a table import");
}

void zebra_del_import_table_route_map(afi_t afi, safi_t safi, uint32_t table)
{
	policy_chain_release(import_table_rm[afi][safi][table]);
	import_table_rm[afi][safi][table] = NULL;
}

/*
 * The answer of a table import's map and that of next hop tracking are all that
 * counts: neither takes what the map sets (rm_log_sets()).
 */
route_map_result_t zebra_import_table_route_map_check(int family, const struct route_entry *re,
						      const struct prefix *p,
						      const struct nexthop *nexthop,
						      const char *rmap_name)
{
	struct route_map *rmap = NULL;
	route_map_result_t ret = RMAP_DENYMATCH;
	struct zebra_rmap_obj rm_obj = { .nexthop = nexthop, .re = re };

	if (re->type >= 0 && re->type < ZEBRA_ROUTE_MAX)
		rmap = route_map_lookup_by_name(rmap_name);
	if (rmap)
		ret = route_map_apply(rmap, p, &rm_obj);

	return ret;
}

route_map_result_t zebra_nht_route_map_check(afi_t afi, int client_proto, const struct prefix *p,
					     struct zebra_vrf *zvrf, const struct route_entry *re,
					     const struct nexthop *nexthop)
{
	struct route_map *rmap = NULL;
	route_map_result_t ret = RMAP_PERMITMATCH;
	struct zebra_rmap_obj rm_obj = { .nexthop = nexthop, .re = re };

	if (client_proto >= 0 && client_proto < ZEBRA_ROUTE_MAX)
		rmap = route_map_live(route_map_chain_only(zvrf->nht_rm[afi][client_proto].chain));
	if (!rmap)
		rmap = route_map_live(
			route_map_chain_only(zvrf->nht_rm[afi][ZEBRA_ROUTE_MAX].chain));
	if (rmap)
		ret = route_map_apply(rmap, p, &rm_obj);

	return ret;
}

static bool step_marked;

static void rm_mark(struct route_map *map, const char *user)
{
	if (policy_release_touched(&map->obj) && route_map_mark_updated(map->name) == 0)
		step_marked = true;
}

/*
 * The release step of zebra. The policies are the new ones from now on, what
 * hangs on them is evaluated when the delay is over: once for all changes that
 * come until then, each of which starts the delay again.
 */
static void zebra_policy_step(void)
{
	step_marked = false;
	rm_foreach(rm_mark);
	if (!step_marked)
		return;
	if (zebra_rmap_update_timer)
		event_cancel(&zebra_t_rmap_update);
	event_add_timer(zrouter.master, zebra_route_map_update_timer, NULL,
			zebra_rmap_update_timer, &zebra_t_rmap_update);
}

void zebra_routemap_vrf_delete(struct zebra_vrf *zvrf)
{
	afi_t afi;
	uint8_t type;

	for (afi = AFI_IP; afi < AFI_MAX; afi++) {
		for (type = 0; type <= ZEBRA_ROUTE_MAX; type++) {
			rm_unbind(&zvrf->proto_rm[afi][type], NULL);
			rm_unbind(&zvrf->nht_rm[afi][type], NULL);
		}
	}
}

void zebra_route_map_init(void)
{
	install_element(VIEW_NODE, &show_ip_protocol_cmd);
	install_element(VIEW_NODE, &show_ipv6_protocol_cmd);
	install_element(VIEW_NODE, &show_ip_protocol_nht_cmd);
	install_element(VIEW_NODE, &show_ipv6_protocol_nht_cmd);

	route_map_init_new(true);
	routemap_clauses_daemon_set(ROUTEMAP_DAEMON_ZEBRA);

	policy_hold_step_set(zebra_policy_step);

	route_map_install_match(&route_match_tag_cmd);
	route_map_install_match(&route_match_interface_cmd);
	route_map_install_match(&route_match_ip_next_hop_cmd);
	route_map_install_match(&route_match_ip_next_hop_prefix_list_cmd);
	route_map_install_match(&route_match_ip_address_cmd);
	route_map_install_match(&route_match_ipv6_address_cmd);
	route_map_install_match(&route_match_ip_address_prefix_list_cmd);
	route_map_install_match(&route_match_ipv6_address_prefix_list_cmd);
	route_map_install_match(&route_match_ip_address_prefix_len_cmd);
	route_map_install_match(&route_match_ipv6_address_prefix_len_cmd);
	route_map_install_match(&route_match_ip_nexthop_prefix_len_cmd);
	route_map_install_match(&route_match_ip_next_hop_type_cmd);
	route_map_install_match(&route_match_ipv6_next_hop_type_cmd);
	route_map_install_match(&route_match_source_protocol_cmd);
	route_map_install_match(&route_match_source_instance_cmd);

	/* */
	route_map_install_set(&route_set_src_cmd);
}
