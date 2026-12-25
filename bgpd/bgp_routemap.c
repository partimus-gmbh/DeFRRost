// SPDX-License-Identifier: GPL-2.0-or-later
/* Route map function of bgpd.
 * Copyright (C) 1998, 1999 Kunihiro Ishiguro
 */

#include <zebra.h>

#include "prefix.h"
#include "filter.h"
#include "routemap.h"
#include "command.h"
#include "linklist.h"
#include "plist.h"
#include "memory.h"
#include "log.h"
#include "frrlua.h"
#include "frrscript.h"
#include "buffer.h"
#include "sockunion.h"
#include "hash.h"
#include "queue.h"
#include "frrstr.h"
#include "network.h"
#include "lib/northbound_cli.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_aspath.h"
#include "bgpd/bgp_packet.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_zebra.h"
#include "bgpd/bgp_regex.h"
#include "bgpd/bgp_community.h"
#include "bgpd/bgp_community_alias.h"
#include "bgpd/bgp_clist.h"
#include "bgpd/bgp_filter.h"
#include "bgpd/bgp_mplsvpn.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_lcommunity.h"
#include "bgpd/bgp_vty.h"
#include "bgpd/bgp_debug.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_evpn_vty.h"
#include "bgpd/bgp_mplsvpn.h"
#include "bgpd/bgp_pbr.h"
#include "bgpd/bgp_flowspec_util.h"
#include "bgpd/bgp_encap_types.h"
#include "bgpd/bgp_membership.h"
#include "bgpd/bgp_mpath.h"
#include "bgpd/bgp_script.h"
#include "bgpd/bgp_encap_types.h"
#include "bgpd/bgp_errors.h"
#include "bgpd/bgp_model.h"

/* generic value manipulation to be shared in multiple rules */

#define RMAP_VALUE_SET 0
#define RMAP_VALUE_ADD 1
#define RMAP_VALUE_SUB 2

#define RMAP_VALUE_TYPE_RTT  1
#define RMAP_VALUE_TYPE_IGP  2
#define RMAP_VALUE_TYPE_AIGP 3

struct rmap_value {
	uint8_t action;
	uint8_t variable;
	uint32_t value;
};

static int route_value_match(struct rmap_value *rv, uint32_t value)
{
	if (rv->variable == 0 && value == rv->value)
		return RMAP_MATCH;

	return RMAP_NOMATCH;
}

static uint32_t route_value_adjust(struct rmap_value *rv, uint32_t current,
				   struct bgp_path_info *bpi)
{
	uint32_t value;
	struct peer *peer = bpi->peer;

	switch (rv->variable) {
	case RMAP_VALUE_TYPE_RTT:
		value = peer->rtt;
		break;
	case RMAP_VALUE_TYPE_IGP:
		value = bpi->extra ? bpi->extra->igpmetric : 0;
		break;
	case RMAP_VALUE_TYPE_AIGP:
		value = MIN(bgp_attr_get_aigp_metric(bpi->attr), UINT32_MAX);
		break;
	default:
		value = rv->value;
		break;
	}

	switch (rv->action) {
	case RMAP_VALUE_ADD:
		if (current > UINT32_MAX - value)
			return UINT32_MAX;
		return current + value;
	case RMAP_VALUE_SUB:
		if (current <= value)
			return 0;
		return current - value;
	default:
		return value;
	}
}

static void *route_value_compile(const char *arg)
{
	uint8_t action = RMAP_VALUE_SET, var = 0;
	unsigned long larg = 0;
	char *endptr = NULL;
	struct rmap_value *rv;

	if (arg[0] == '+') {
		action = RMAP_VALUE_ADD;
		arg++;
	} else if (arg[0] == '-') {
		action = RMAP_VALUE_SUB;
		arg++;
	}

	if (all_digit(arg)) {
		errno = 0;
		larg = strtoul(arg, &endptr, 10);
		if (*arg == 0 || *endptr != 0 || errno || larg > UINT32_MAX)
			return NULL;
	} else if (strmatch(arg, "rtt")) {
		var = RMAP_VALUE_TYPE_RTT;
	} else if (strmatch(arg, "igp")) {
		var = RMAP_VALUE_TYPE_IGP;
	} else if (strmatch(arg, "aigp")) {
		var = RMAP_VALUE_TYPE_AIGP;
	} else {
		return NULL;
	}

	rv = XMALLOC(MTYPE_ROUTE_MAP_COMPILED, sizeof(struct rmap_value));

	rv->action = action;
	rv->variable = var;
	rv->value = larg;
	return rv;
}

static void route_value_free(void *rule)
{
	XFREE(MTYPE_ROUTE_MAP_COMPILED, rule);
}

/* generic as path object to be shared in multiple rules */

static void *route_aspath_compile(const char *arg)
{
	struct aspath *aspath;

	aspath = aspath_str2aspath(arg, bgp_get_asnotation(NULL));
	if (!aspath)
		return NULL;
	return aspath;
}

static void route_aspath_free(void *rule)
{
	struct aspath *aspath = rule;
	aspath_free(aspath);
}

struct bgp_match_peer_compiled {
	char *interface;
	union sockunion su;
};

/* 'match peer (A.B.C.D|X:X::X:X|WORD)' */

/* Compares the peer specified in the 'match peer' clause with the peer
    received in bgp_path_info->peer. If it is the same, or if the peer structure
    received is a peer_group containing it, returns RMAP_MATCH. */
static enum route_map_cmd_result_t
route_match_peer(void *rule, const struct prefix *prefix, void *object)
{
	struct bgp_match_peer_compiled *pc;
	union sockunion *su;
	union sockunion su_def = {
		.sin = {.sin_family = AF_INET, .sin_addr.s_addr = INADDR_ANY}};
	struct peer_group *group;
	struct peer *peer;
	struct listnode *node, *nnode;
	const char *group_name;

	pc = rule;
	su = &pc->su;
	peer = ((struct bgp_path_info *)object)->peer;

	if (pc->interface) {
		/* the group of a bgpd peer-group or of a model neighbor */
		group_name = peer_group_name(peer);

		if (!peer->conf_if && !group_name)
			return RMAP_NOMATCH;

		if (peer->conf_if && strcmp(peer->conf_if, pc->interface) == 0)
			return RMAP_MATCH;

		if (group_name && strcmp(group_name, pc->interface) == 0)
			return RMAP_MATCH;

		return RMAP_NOMATCH;
	}

	/* If su='0.0.0.0' (command 'match peer local'), and it's a
	   NETWORK,
	   REDISTRIBUTE, AGGREGATE-ADDRESS or DEFAULT_GENERATED route
	   => return RMAP_MATCH
	*/
	if (sockunion_same(su, &su_def)) {
		int ret;
		if (CHECK_FLAG(peer->rmap_type, PEER_RMAP_TYPE_NETWORK)
		    || CHECK_FLAG(peer->rmap_type, PEER_RMAP_TYPE_REDISTRIBUTE)
		    || CHECK_FLAG(peer->rmap_type, PEER_RMAP_TYPE_AGGREGATE)
		    || CHECK_FLAG(peer->rmap_type, PEER_RMAP_TYPE_DEFAULT))
			ret = RMAP_MATCH;
		else
			ret = RMAP_NOMATCH;
		return ret;
	}

	if (!CHECK_FLAG(peer->sflags, PEER_STATUS_GROUP)) {
		if (sockunion_same(su, &peer->connection->su))
			return RMAP_MATCH;

		return RMAP_NOMATCH;
	} else {
		group = peer->group;
		for (ALL_LIST_ELEMENTS(group->peer, node, nnode, peer)) {
			if (sockunion_same(su, &peer->connection->su))
				return RMAP_MATCH;
		}
		return RMAP_NOMATCH;
	}

	return RMAP_NOMATCH;
}

static void *route_match_peer_compile(const char *arg)
{
	struct bgp_match_peer_compiled *pc;
	int ret;

	pc = XCALLOC(MTYPE_ROUTE_MAP_COMPILED,
		     sizeof(struct bgp_match_peer_compiled));

	ret = str2sockunion(strcmp(arg, "local") ? arg : "0.0.0.0", &pc->su);
	if (ret < 0) {
		pc->interface = XSTRDUP(MTYPE_ROUTE_MAP_COMPILED, arg);
		return pc;
	}

	return pc;
}

/* Free route map's compiled `ip address' value. */
static void route_match_peer_free(void *rule)
{
	struct bgp_match_peer_compiled *pc = rule;

	XFREE(MTYPE_ROUTE_MAP_COMPILED, pc->interface);

	XFREE(MTYPE_ROUTE_MAP_COMPILED, rule);
}

/* Route map commands for ip address matching. */
static const struct route_map_rule_cmd route_match_peer_cmd = {
	"peer",
	route_match_peer,
	route_match_peer_compile,
	route_match_peer_free
};

static enum route_map_cmd_result_t route_match_src_peer(void *rule, const struct prefix *prefix,
							void *object)
{
	struct bgp_match_peer_compiled *pc;
	union sockunion *su;
	struct peer_group *group;
	struct peer *peer;
	struct listnode *node, *nnode;
	struct bgp_path_info *bpi;
	const char *group_name;

	pc = rule;
	su = &pc->su;
	bpi = object;
	peer = bpi->from;

	/* Fallback to destination (current) peer. This is mostly
	 * happens if `match src-peer ...` is used at incoming direction.
	 */
	if (!peer)
		peer = bpi->peer;

	if (!peer)
		return RMAP_NOMATCH;

	if (pc->interface) {
		/* the group of a bgpd peer-group or of a model neighbor */
		group_name = peer_group_name(peer);

		if (!peer->conf_if && !group_name)
			return RMAP_NOMATCH;

		if (peer->conf_if && strcmp(peer->conf_if, pc->interface) == 0)
			return RMAP_MATCH;

		if (group_name && strcmp(group_name, pc->interface) == 0)
			return RMAP_MATCH;

		return RMAP_NOMATCH;
	}

	if (!CHECK_FLAG(peer->sflags, PEER_STATUS_GROUP)) {
		if (sockunion_same(su, &peer->connection->su))
			return RMAP_MATCH;

		return RMAP_NOMATCH;
	}

	group = peer->group;
	for (ALL_LIST_ELEMENTS(group->peer, node, nnode, peer)) {
		if (sockunion_same(su, &peer->connection->su))
			return RMAP_MATCH;
	}

	return RMAP_NOMATCH;
}

static const struct route_map_rule_cmd route_match_src_peer_cmd = {
	"src-peer",
	route_match_src_peer,
	route_match_peer_compile,
	route_match_peer_free
};

#ifdef HAVE_SCRIPTING

enum frrlua_rm_status {
	/*
	 * Script function run failure.  This will translate into a deny
	 */
	LUA_RM_FAILURE = 0,
	/*
	 * No Match was found for the route map function
	 */
	LUA_RM_NOMATCH,
	/*
	 * Match was found but no changes were made to the incoming data.
	 */
	LUA_RM_MATCH,
	/*
	 * Match was found and data was modified, so figure out what changed
	 */
	LUA_RM_MATCH_AND_CHANGE,
};

static enum route_map_cmd_result_t
route_match_script(void *rule, const struct prefix *prefix, void *object)
{
	const char *scriptname = rule;
	const char *routematch_function = "route_match";
	struct bgp_path_info *path = (struct bgp_path_info *)object;

	struct frrscript *fs = frrscript_new(scriptname);

	if (frrscript_load(fs, routematch_function, NULL)) {
		flog_err(EC_BGP_ROUTE_MAP_SCRIPT,
			 "Issue loading script or function; defaulting to no match");
		return RMAP_NOMATCH;
	}

	struct attr newattr;

	bgp_attr_dup_into(&newattr, path->attr);

	int result = frrscript_call(
		fs, routematch_function, ("prefix", prefix),
		("attributes", &newattr), ("peer", path->peer),
		("RM_FAILURE", LUA_RM_FAILURE), ("RM_NOMATCH", LUA_RM_NOMATCH),
		("RM_MATCH", LUA_RM_MATCH),
		("RM_MATCH_AND_CHANGE", LUA_RM_MATCH_AND_CHANGE));

	if (result) {
		flog_err(EC_BGP_ROUTE_MAP_SCRIPT,
			 "Issue running script rule; defaulting to no match");
		bgp_attr_extra_discard(&newattr);
		return RMAP_NOMATCH;
	}

	int *action = frrscript_get_result(fs, routematch_function, "action", lua_tointegerp);

	int status = RMAP_NOMATCH;

	switch (*action) {
	case LUA_RM_FAILURE:
		flog_err(EC_BGP_ROUTE_MAP_SCRIPT,
			 "Executing route-map match script '%s' failed; defaulting to no match",
			 scriptname);
		status = RMAP_NOMATCH;
		break;
	case LUA_RM_NOMATCH:
		status = RMAP_NOMATCH;
		break;
	case LUA_RM_MATCH_AND_CHANGE:
		status = RMAP_MATCH;
		zlog_debug("Updating attribute based on script's values");

		uint32_t locpref = 0;

		path->attr->med = newattr.med;

		if (bgp_attr_exists(path->attr, BGP_ATTR_LOCAL_PREF))
			locpref = path->attr->local_pref;
		if (locpref != newattr.local_pref) {
			bgp_attr_set(path->attr, BGP_ATTR_LOCAL_PREF);
			path->attr->local_pref = newattr.local_pref;
		}
		break;
	case LUA_RM_MATCH:
		status = RMAP_MATCH;
		break;
	}

	XFREE(MTYPE_SCRIPT_RES, action);

	frrscript_delete(fs);

	bgp_attr_extra_discard(&newattr);

	return status;
}

static void *route_match_script_compile(const char *arg)
{
	char *scriptname;

	scriptname = XSTRDUP(MTYPE_ROUTE_MAP_COMPILED, arg);

	return scriptname;
}

static void route_match_script_free(void *rule)
{
	XFREE(MTYPE_ROUTE_MAP_COMPILED, rule);
}

static const struct route_map_rule_cmd route_match_script_cmd = {
	"script",
	route_match_script,
	route_match_script_compile,
	route_match_script_free
};

#endif /* HAVE_SCRIPTING */

/* `match ip address IP_ACCESS_LIST' */

/* Match function should return 1 if match is success else return
   zero. */
static enum route_map_cmd_result_t
route_match_ip_address(void *rule, const struct prefix *prefix, void *object)
{
	struct access_list *alist;

	if (prefix->family == AF_INET) {
		alist = access_list_lookup(AFI_IP, (char *)rule);
		if (alist == NULL) {
			if (unlikely(CHECK_FLAG(rmap_debug,
						DEBUG_ROUTEMAP_DETAIL)))
				zlog_debug(
					"%s: Access-List Specified: %s does not exist defaulting to NO_MATCH",
					__func__, (char *)rule);
			return RMAP_NOMATCH;
		}

		return (access_list_apply(alist, prefix) == FILTER_DENY
				? RMAP_NOMATCH
				: RMAP_MATCH);
	}
	return RMAP_NOMATCH;
}

/* Route map `ip address' match statement.  `arg' should be
   access-list name. */
static void *route_match_ip_address_compile(const char *arg)
{
	struct access_list *alist;

	alist = access_list_lookup(AFI_IP, arg);
	if (!alist)
		zlog_warn(
			"Access List specified %s does not exist yet, default will be NO_MATCH until it is created",
			arg);
	return XSTRDUP(MTYPE_ROUTE_MAP_COMPILED, arg);
}

/* Free route map's compiled `ip address' value. */
static void route_match_ip_address_free(void *rule)
{
	XFREE(MTYPE_ROUTE_MAP_COMPILED, rule);
}

/* Route map commands for ip address matching. */
static const struct route_map_rule_cmd route_match_ip_address_cmd = {
	"ip address",
	route_match_ip_address,
	route_match_ip_address_compile,
	route_match_ip_address_free
};

/* `match ip next-hop <IP_ADDRESS_ACCESS_LIST_NAME>' */

/* Match function return 1 if match is success else return zero. */
static enum route_map_cmd_result_t
route_match_ip_next_hop(void *rule, const struct prefix *prefix, void *object)
{
	struct access_list *alist;
	struct bgp_path_info *path;
	struct prefix_ipv4 p;

	if (prefix->family == AF_INET) {
		path = object;
		p.family = AF_INET;
		p.prefix = path->attr->nexthop;
		p.prefixlen = IPV4_MAX_BITLEN;

		alist = access_list_lookup(AFI_IP, (char *)rule);
		if (alist == NULL) {
			if (unlikely(CHECK_FLAG(rmap_debug,
						DEBUG_ROUTEMAP_DETAIL)))
				zlog_debug(
					"%s: Access-List Specified: %s does not exist defaulting to NO_MATCH",
					__func__, (char *)rule);

			return RMAP_NOMATCH;
		}

		return (access_list_apply(alist, &p) == FILTER_DENY
				? RMAP_NOMATCH
				: RMAP_MATCH);
	}
	return RMAP_NOMATCH;
}

/* Route map `ip next-hop' match statement. `arg' is
   access-list name. */
static void *route_match_ip_next_hop_compile(const char *arg)
{
	return XSTRDUP(MTYPE_ROUTE_MAP_COMPILED, arg);
}

/* Free route map's compiled `ip address' value. */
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

/* `match ip route-source ACCESS-LIST' */

/* Match function return 1 if match is success else return zero. */
static enum route_map_cmd_result_t
route_match_ip_route_source(void *rule, const struct prefix *pfx, void *object)
{
	struct access_list *alist;
	struct bgp_path_info *path;
	struct peer *peer;
	struct prefix_ipv4 p;

	if (pfx->family == AF_INET) {
		path = object;
		peer = path->peer;

		if (!peer || sockunion_family(&peer->connection->su) != AF_INET)
			return RMAP_NOMATCH;

		p.family = AF_INET;
		p.prefix = peer->connection->su.sin.sin_addr;
		p.prefixlen = IPV4_MAX_BITLEN;

		alist = access_list_lookup(AFI_IP, (char *)rule);
		if (alist == NULL) {
			if (unlikely(CHECK_FLAG(rmap_debug,
						DEBUG_ROUTEMAP_DETAIL)))
				zlog_debug(
					"%s: Access-List Specified: %s does not exist defaulting to NO_MATCH",
					__func__, (char *)rule);

			return RMAP_NOMATCH;
		}

		return (access_list_apply(alist, &p) == FILTER_DENY
				? RMAP_NOMATCH
				: RMAP_MATCH);
	}
	return RMAP_NOMATCH;
}

/* Route map `ip route-source' match statement. `arg' is
   access-list name. */
static void *route_match_ip_route_source_compile(const char *arg)
{
	return XSTRDUP(MTYPE_ROUTE_MAP_COMPILED, arg);
}

/* Free route map's compiled `ip address' value. */
static void route_match_ip_route_source_free(void *rule)
{
	XFREE(MTYPE_ROUTE_MAP_COMPILED, rule);
}

/* Route map commands for ip route-source matching. */
static const struct route_map_rule_cmd route_match_ip_route_source_cmd = {
	"ip route-source",
	route_match_ip_route_source,
	route_match_ip_route_source_compile,
	route_match_ip_route_source_free
};

static enum route_map_cmd_result_t
route_match_prefix_list_flowspec(afi_t afi, struct prefix_list *plist,
				 const struct prefix *p)
{
	int ret;
	struct bgp_pbr_entry_main api;

	memset(&api, 0, sizeof(api));

	if (family2afi(p->u.prefix_flowspec.family) != afi)
		return RMAP_NOMATCH;

	/* extract match from flowspec entries */
	ret = bgp_flowspec_match_rules_fill(
					    (uint8_t *)p->u.prefix_flowspec.ptr,
					    p->u.prefix_flowspec.prefixlen, &api,
					    afi);
	if (ret < 0)
		return RMAP_NOMATCH;
	if (CHECK_FLAG(api.match_bitmask, PREFIX_DST_PRESENT) ||
	    CHECK_FLAG(api.match_bitmask_iprule, PREFIX_DST_PRESENT)) {
		if (family2afi((&api.dst_prefix)->family) != afi)
			return RMAP_NOMATCH;
		return prefix_list_apply(plist, &api.dst_prefix) == PREFIX_DENY
			? RMAP_NOMATCH
			: RMAP_MATCH;
	} else if (CHECK_FLAG(api.match_bitmask, PREFIX_SRC_PRESENT) ||
		   CHECK_FLAG(api.match_bitmask_iprule, PREFIX_SRC_PRESENT)) {
		if (family2afi((&api.src_prefix)->family) != afi)
			return RMAP_NOMATCH;
		return (prefix_list_apply(plist, &api.src_prefix) == PREFIX_DENY
			? RMAP_NOMATCH
			: RMAP_MATCH);
	}
	return RMAP_NOMATCH;
}

static enum route_map_cmd_result_t
route_match_prefix_list_evpn(afi_t afi, struct prefix_list *plist,
			     const struct prefix *p)
{
	/* Convert to match a general plist */
	struct prefix new;

	if (evpn_prefix2prefix(p, &new))
		return RMAP_NOMATCH;

	return (prefix_list_apply(plist, &new) == PREFIX_DENY ? RMAP_NOMATCH
							      : RMAP_MATCH);
}

static enum route_map_cmd_result_t
route_match_address_prefix_list(void *rule, afi_t afi,
				const struct prefix *prefix, void *object)
{
	struct prefix_list *plist;

	plist = prefix_list_lookup(afi, (char *)rule);
	if (plist == NULL) {
		if (unlikely(CHECK_FLAG(rmap_debug, DEBUG_ROUTEMAP_DETAIL)))
			zlog_debug("%s: Prefix List %s (%s) specified does not exist defaulting to NO_MATCH",
				   __func__, (char *)rule, afi2str(afi));
		return RMAP_NOMATCH;
	}

	if (prefix->family == AF_FLOWSPEC)
		return route_match_prefix_list_flowspec(afi, plist,
							prefix);

	else if (prefix->family == AF_EVPN)
		return route_match_prefix_list_evpn(afi, plist, prefix);

	return (prefix_list_apply(plist, prefix) == PREFIX_DENY ? RMAP_NOMATCH
								: RMAP_MATCH);
}

static enum route_map_cmd_result_t
route_match_ip_address_prefix_list(void *rule, const struct prefix *prefix,
				   void *object)
{
	return route_match_address_prefix_list(rule, AFI_IP, prefix, object);
}

static void *route_match_ip_address_prefix_list_compile(const char *arg)
{
	return XSTRDUP(MTYPE_ROUTE_MAP_COMPILED, arg);
}

static void route_match_ip_address_prefix_list_free(void *rule)
{
	XFREE(MTYPE_ROUTE_MAP_COMPILED, rule);
}

static const struct route_map_rule_cmd
		route_match_ip_address_prefix_list_cmd = {
	"ip address prefix-list",
	route_match_ip_address_prefix_list,
	route_match_ip_address_prefix_list_compile,
	route_match_ip_address_prefix_list_free
};

/* `match ip next-hop prefix-list PREFIX_LIST' */

static enum route_map_cmd_result_t
route_match_ip_next_hop_prefix_list(void *rule, const struct prefix *prefix,
				    void *object)
{
	struct prefix_list *plist;
	struct bgp_path_info *path;
	struct prefix_ipv4 p;

	if (prefix->family == AF_INET) {
		path = object;
		p.family = AF_INET;
		p.prefix = path->attr->nexthop;
		p.prefixlen = IPV4_MAX_BITLEN;

		plist = prefix_list_lookup(AFI_IP, (char *)rule);
		if (plist == NULL) {
			if (unlikely(CHECK_FLAG(rmap_debug,
						DEBUG_ROUTEMAP_DETAIL)))
				zlog_debug(
					"%s: Prefix List %s specified does not exist defaulting to NO_MATCH",
					__func__, (char *)rule);
			return RMAP_NOMATCH;
		}

		return (prefix_list_apply(plist, &p) == PREFIX_DENY
				? RMAP_NOMATCH
				: RMAP_MATCH);
	}
	return RMAP_NOMATCH;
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

/* `match ipv6 next-hop prefix-list PREFIXLIST_NAME' */
static enum route_map_cmd_result_t
route_match_ipv6_next_hop_prefix_list(void *rule, const struct prefix *prefix,
				      void *object)
{
	struct prefix_list *plist;
	struct bgp_path_info *path;
	struct prefix_ipv6 p;

	if (prefix->family == AF_INET6) {
		path = object;
		p.family = AF_INET6;
		p.prefix = path->attr->mp_nexthop_global;
		p.prefixlen = IPV6_MAX_BITLEN;

		plist = prefix_list_lookup(AFI_IP6, (char *)rule);
		if (!plist) {
			if (unlikely(CHECK_FLAG(rmap_debug,
						DEBUG_ROUTEMAP_DETAIL)))
				zlog_debug(
					"%s: Prefix List %s specified does not exist defaulting to NO_MATCH",
					__func__, (char *)rule);
			return RMAP_NOMATCH;
		}

		if (prefix_list_apply(plist, &p) == PREFIX_PERMIT)
			return RMAP_MATCH;

		if (path->attr->mp_nexthop_len
		    == BGP_ATTR_NHLEN_IPV6_GLOBAL_AND_LL) {
			p.prefix = path->attr->mp_nexthop_local;
			if (prefix_list_apply(plist, &p) == PREFIX_PERMIT)
				return RMAP_MATCH;
		}
	}

	return RMAP_NOMATCH;
}

static void *route_match_ipv6_next_hop_prefix_list_compile(const char *arg)
{
	return XSTRDUP(MTYPE_ROUTE_MAP_COMPILED, arg);
}

static void route_match_ipv6_next_hop_prefix_list_free(void *rule)
{
	XFREE(MTYPE_ROUTE_MAP_COMPILED, rule);
}

static const struct route_map_rule_cmd
		route_match_ipv6_next_hop_prefix_list_cmd = {
	"ipv6 next-hop prefix-list",
	route_match_ipv6_next_hop_prefix_list,
	route_match_ipv6_next_hop_prefix_list_compile,
	route_match_ipv6_next_hop_prefix_list_free
};

/* `match ip next-hop type <blackhole>' */

static enum route_map_cmd_result_t
route_match_ip_next_hop_type(void *rule, const struct prefix *prefix,
			     void *object)
{
	struct bgp_path_info *path;

	if (prefix->family == AF_INET) {
		path = (struct bgp_path_info *)object;
		if (!path)
			return RMAP_NOMATCH;

		/* If nexthop interface's index can't be resolved and nexthop is
		   set to any address then mark it as type `blackhole`.
		   This logic works for matching kernel/static routes like:
		   `ip route add blackhole 10.0.0.1`. */
		if (path->attr->nexthop.s_addr == INADDR_ANY
		    && !path->attr->nh_ifindex)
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

/* `match source-protocol` */
static enum route_map_cmd_result_t
route_match_source_protocol(void *rule, const struct prefix *prefix,
			    void *object)
{
	struct bgp_path_info *path = object;
	int *protocol = rule;

	if (!path)
		return RMAP_NOMATCH;

	if (path->type == *protocol)
		return RMAP_MATCH;

	return RMAP_NOMATCH;
}

static void *route_match_source_protocol_compile(const char *arg)
{
	int *protocol;

	protocol = XMALLOC(MTYPE_ROUTE_MAP_COMPILED, sizeof(*protocol));
	*protocol = proto_name2num(arg);

	return protocol;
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

/* `match ip route-source prefix-list PREFIX_LIST' */

static enum route_map_cmd_result_t
route_match_ip_route_source_prefix_list(void *rule, const struct prefix *prefix,
					void *object)
{
	struct prefix_list *plist;
	struct bgp_path_info *path;
	struct peer *peer;
	struct prefix_ipv4 p;

	if (prefix->family == AF_INET) {
		path = object;
		peer = path->peer;

		if (!peer || sockunion_family(&peer->connection->su) != AF_INET)
			return RMAP_NOMATCH;

		p.family = AF_INET;
		p.prefix = peer->connection->su.sin.sin_addr;
		p.prefixlen = IPV4_MAX_BITLEN;

		plist = prefix_list_lookup(AFI_IP, (char *)rule);
		if (plist == NULL) {
			if (unlikely(CHECK_FLAG(rmap_debug,
						DEBUG_ROUTEMAP_DETAIL)))
				zlog_debug(
					"%s: Prefix List %s specified does not exist defaulting to NO_MATCH",
					__func__, (char *)rule);
			return RMAP_NOMATCH;
		}

		return (prefix_list_apply(plist, &p) == PREFIX_DENY
				? RMAP_NOMATCH
				: RMAP_MATCH);
	}
	return RMAP_NOMATCH;
}

static void *route_match_ip_route_source_prefix_list_compile(const char *arg)
{
	return XSTRDUP(MTYPE_ROUTE_MAP_COMPILED, arg);
}

static void route_match_ip_route_source_prefix_list_free(void *rule)
{
	XFREE(MTYPE_ROUTE_MAP_COMPILED, rule);
}

static const struct route_map_rule_cmd
		route_match_ip_route_source_prefix_list_cmd = {
	"ip route-source prefix-list",
	route_match_ip_route_source_prefix_list,
	route_match_ip_route_source_prefix_list_compile,
	route_match_ip_route_source_prefix_list_free
};

/* `match evpn default-route' */

/* Match function should return 1 if match is success else 0 */
static enum route_map_cmd_result_t
route_match_evpn_default_route(void *rule, const struct prefix *p, void *object)
{
	if (is_evpn_prefix_default(p))
		return RMAP_MATCH;

	return RMAP_NOMATCH;
}

/* Route map commands for default-route matching. */
static const struct route_map_rule_cmd
		route_match_evpn_default_route_cmd = {
	"evpn default-route",
	route_match_evpn_default_route,
	NULL,
	NULL
};

/* `match mac address MAC_ACCESS_LIST' */

/* Match function should return 1 if match is success else return
   zero. */
static enum route_map_cmd_result_t
route_match_mac_address(void *rule, const struct prefix *prefix, void *object)
{
	struct access_list *alist;
	struct prefix p;

	alist = access_list_lookup(AFI_L2VPN, (char *)rule);
	if (alist == NULL) {
		if (unlikely(CHECK_FLAG(rmap_debug, DEBUG_ROUTEMAP_DETAIL)))
			zlog_debug(
				"%s: Access-List Specified: %s does not exist defaulting to NO_MATCH",
				__func__, (char *)rule);

		return RMAP_NOMATCH;
	}
	if (prefix->u.prefix_evpn.route_type != BGP_EVPN_MAC_IP_ROUTE) {
		if (unlikely(CHECK_FLAG(rmap_debug, DEBUG_ROUTEMAP_DETAIL)))
			zlog_debug(
				"%s: Prefix %pFX is not a EVPN MAC IP ROUTE defaulting to NO_MATCH",
				__func__, prefix);
		return RMAP_NOMATCH;
	}

	p.family = AF_ETHERNET;
	p.prefixlen = ETH_ALEN * 8;
	p.u.prefix_eth = prefix->u.prefix_evpn.macip_addr.mac;

	return (access_list_apply(alist, &p) == FILTER_DENY ? RMAP_NOMATCH
							    : RMAP_MATCH);
}

/* Route map `mac address' match statement.  `arg' should be
   access-list name. */
static void *route_match_mac_address_compile(const char *arg)
{
	return XSTRDUP(MTYPE_ROUTE_MAP_COMPILED, arg);
}

/* Free route map's compiled `ip address' value. */
static void route_match_mac_address_free(void *rule)
{
	XFREE(MTYPE_ROUTE_MAP_COMPILED, rule);
}

/* Route map commands for mac address matching. */
static const struct route_map_rule_cmd route_match_mac_address_cmd = {
	"mac address",
	route_match_mac_address,
	route_match_mac_address_compile,
	route_match_mac_address_free
};

/*
 * The EVPN NLRI labels of the route as the sets of this route-map so far left
 * them, so a later match sees a label an earlier entry set or removed.
 */
static uint8_t rmap_evpn_labels(const struct bgp_path_info *path, mpls_label_t *labels)
{
	uint8_t num_labels = MIN(BGP_PATH_INFO_NUM_LABELS(path), BGP_MAX_LABELS);

	if (num_labels)
		memcpy(labels, path->extra->labels->label, num_labels * sizeof(*labels));
	bgp_attr_evpn_labels_apply(path->attr, labels, &num_labels);

	return num_labels;
}

/*
 * Match function returns:
 * ...RMAP_MATCH if match is found.
 * ...RMAP_NOMATCH if match is not found.
 * ...RMAP_NOOP to ignore this match check.
 */
static enum route_map_cmd_result_t
route_match_vni(void *rule, const struct prefix *prefix, void *object)
{
	vni_t vni = 0;
	unsigned int label_cnt;
	mpls_label_t labels[BGP_MAX_LABELS];
	uint8_t num_labels;
	struct bgp_path_info *path = NULL;
	struct prefix_evpn *evp = (struct prefix_evpn *) prefix;

	vni = *((vni_t *)rule);
	path = (struct bgp_path_info *)object;

	/*
	 * This rmap filter is valid for vxlan tunnel type only.
	 * For any other tunnel type, return noop to ignore
	 * this check.
	 */
	if (path->attr->encap_tunneltype != BGP_ENCAP_TYPE_VXLAN)
		return RMAP_NOOP;

	/*
	 * Apply filter to type 1, 2, 5 routes only.
	 * Other route types do not have vni label.
	 */
	if (evp
	    && (evp->prefix.route_type != BGP_EVPN_AD_ROUTE
		&& evp->prefix.route_type != BGP_EVPN_MAC_IP_ROUTE
		&& evp->prefix.route_type != BGP_EVPN_IP_PREFIX_ROUTE))
		return RMAP_NOOP;

	num_labels = rmap_evpn_labels(path, labels);
	for (label_cnt = 0; label_cnt < num_labels; label_cnt++) {
		if (vni == label2vni(&labels[label_cnt]))
			return RMAP_MATCH;
	}

	return RMAP_NOMATCH;
}

/* Route map `vni' match statement. */
static void *route_match_vni_compile(const char *arg)
{
	vni_t *vni = NULL;
	char *end = NULL;

	vni = XMALLOC(MTYPE_ROUTE_MAP_COMPILED, sizeof(vni_t));

	*vni = strtoul(arg, &end, 10);
	if (*end != '\0') {
		XFREE(MTYPE_ROUTE_MAP_COMPILED, vni);
		return NULL;
	}

	return vni;
}

/* Free route map's compiled `vni' value. */
static void route_match_vni_free(void *rule)
{
	XFREE(MTYPE_ROUTE_MAP_COMPILED, rule);
}

/* Route map commands for vni matching. */
static const struct route_map_rule_cmd route_match_evpn_vni_cmd = {
	"evpn vni",
	route_match_vni,
	route_match_vni_compile,
	route_match_vni_free
};

/*
 * The EVPN NLRI label fields that the clauses evpn-<field> act on. The VNI forms
 * only act on VXLAN routes. The MPLS Label forms act on every encapsulation
 * and take a VNI on VXLAN routes and an MPLS label on all others.
 */
enum rmap_evpn_label_field {
	RMAP_EVPN_L2VNI,
	RMAP_EVPN_L3VNI,
	RMAP_EVPN_RT2_MPLS_LABEL1,
	RMAP_EVPN_RT2_MPLS_LABEL2,
	RMAP_EVPN_RT5_MPLS_LABEL,
};

struct rmap_evpn_label {
	enum rmap_evpn_label_field field;
	uint32_t value;
	/* set evpn rt2-mpls-label2 none: omit the field */
	bool none;
};

/*
 * Position in the NLRI of the label field for this route, 0 for RT-2 MPLS
 * Label1 or RT-5 MPLS Label, 1 for RT-2 MPLS Label2. -1 if the route has no
 * such field.
 */
static int rmap_evpn_label_idx(enum rmap_evpn_label_field field, const struct prefix *prefix,
			       bool vxlan)
{
	const struct prefix_evpn *evp = (const struct prefix_evpn *)prefix;
	bool rt2, rt5;

	if (prefix->family != AF_EVPN)
		return -1;

	rt2 = evp->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE;
	rt5 = evp->prefix.route_type == BGP_EVPN_IP_PREFIX_ROUTE;

	switch (field) {
	case RMAP_EVPN_L2VNI:
		return vxlan && rt2 ? 0 : -1;
	case RMAP_EVPN_L3VNI:
		if (vxlan && rt2)
			return 1;
		return vxlan && rt5 ? 0 : -1;
	case RMAP_EVPN_RT2_MPLS_LABEL1:
		return rt2 ? 0 : -1;
	case RMAP_EVPN_RT2_MPLS_LABEL2:
		return rt2 ? 1 : -1;
	case RMAP_EVPN_RT5_MPLS_LABEL:
		return rt5 ? 0 : -1;
	}

	return -1;
}

static bool rmap_evpn_is_vxlan(const struct bgp_path_info *path)
{
	return path->attr->encap_tunneltype == BGP_ENCAP_TYPE_VXLAN;
}

static enum route_map_cmd_result_t route_match_evpn_label(void *rule, const struct prefix *prefix,
							  void *object)
{
	struct rmap_evpn_label *rl = rule;
	struct bgp_path_info *path = object;
	bool vxlan = rmap_evpn_is_vxlan(path);
	mpls_label_t labels[BGP_MAX_LABELS];
	uint32_t value;
	int idx;

	idx = rmap_evpn_label_idx(rl->field, prefix, vxlan);
	if (idx < 0 || idx >= rmap_evpn_labels(path, labels))
		return RMAP_NOMATCH;

	value = vxlan ? label2vni(&labels[idx]) : decode_label(&labels[idx]);

	return value == rl->value ? RMAP_MATCH : RMAP_NOMATCH;
}

static void *rmap_evpn_label_compile(const char *arg, enum rmap_evpn_label_field field)
{
	struct rmap_evpn_label *rl;
	char *end = NULL;
	unsigned long value;

	value = strtoul(arg, &end, 10);
	if (end == arg || *end != '\0' || value > 0xFFFFFF)
		return NULL;

	rl = XCALLOC(MTYPE_ROUTE_MAP_COMPILED, sizeof(*rl));
	rl->field = field;
	rl->value = value;

	return rl;
}

static void *rmap_evpn_l2vni_compile(const char *arg)
{
	return rmap_evpn_label_compile(arg, RMAP_EVPN_L2VNI);
}

static void *rmap_evpn_l3vni_compile(const char *arg)
{
	return rmap_evpn_label_compile(arg, RMAP_EVPN_L3VNI);
}

static void *rmap_evpn_rt2_mpls_label1_compile(const char *arg)
{
	return rmap_evpn_label_compile(arg, RMAP_EVPN_RT2_MPLS_LABEL1);
}

static void *rmap_evpn_rt2_mpls_label2_compile(const char *arg)
{
	return rmap_evpn_label_compile(arg, RMAP_EVPN_RT2_MPLS_LABEL2);
}

static void *rmap_evpn_rt5_mpls_label_compile(const char *arg)
{
	return rmap_evpn_label_compile(arg, RMAP_EVPN_RT5_MPLS_LABEL);
}

static void rmap_evpn_label_free(void *rule)
{
	XFREE(MTYPE_ROUTE_MAP_COMPILED, rule);
}

static const struct route_map_rule_cmd route_match_evpn_l2vni_cmd = {
	"evpn l2vni", route_match_evpn_label, rmap_evpn_l2vni_compile, rmap_evpn_label_free
};

static const struct route_map_rule_cmd route_match_evpn_l3vni_cmd = {
	"evpn l3vni", route_match_evpn_label, rmap_evpn_l3vni_compile, rmap_evpn_label_free
};

static const struct route_map_rule_cmd route_match_evpn_rt2_mpls_label1_cmd = {
	"evpn rt2-mpls-label1", route_match_evpn_label, rmap_evpn_rt2_mpls_label1_compile,
	rmap_evpn_label_free
};

static const struct route_map_rule_cmd route_match_evpn_rt2_mpls_label2_cmd = {
	"evpn rt2-mpls-label2", route_match_evpn_label, rmap_evpn_rt2_mpls_label2_compile,
	rmap_evpn_label_free
};

static const struct route_map_rule_cmd route_match_evpn_rt5_mpls_label_cmd = {
	"evpn rt5-mpls-label", route_match_evpn_label, rmap_evpn_rt5_mpls_label_compile,
	rmap_evpn_label_free
};

/* `match evpn route-type' */

/* Match function should return 1 if match is success else return
   zero. */
static enum route_map_cmd_result_t
route_match_evpn_route_type(void *rule, const struct prefix *pfx, void *object)
{
	uint8_t route_type = 0;

	route_type = *((uint8_t *)rule);

	if (route_type == pfx->u.prefix_evpn.route_type)
		return RMAP_MATCH;

	return RMAP_NOMATCH;
}

/* Route map `route-type' match statement. */
static void *route_match_evpn_route_type_compile(const char *arg)
{
	uint8_t *route_type = NULL;

	route_type = XMALLOC(MTYPE_ROUTE_MAP_COMPILED, sizeof(uint8_t));

	if (strncmp(arg, "ea", 2) == 0)
		*route_type = BGP_EVPN_AD_ROUTE;
	else if (strncmp(arg, "ma", 2) == 0)
		*route_type = BGP_EVPN_MAC_IP_ROUTE;
	else if (strncmp(arg, "mu", 2) == 0)
		*route_type = BGP_EVPN_IMET_ROUTE;
	else if (strncmp(arg, "es", 2) == 0)
		*route_type = BGP_EVPN_ES_ROUTE;
	else
		*route_type = BGP_EVPN_IP_PREFIX_ROUTE;

	return route_type;
}

/* Free route map's compiled `route-type' value. */
static void route_match_evpn_route_type_free(void *rule)
{
	XFREE(MTYPE_ROUTE_MAP_COMPILED, rule);
}

/* Route map commands for evpn route-type  matching. */
static const struct route_map_rule_cmd route_match_evpn_route_type_cmd = {
	"evpn route-type",
	route_match_evpn_route_type,
	route_match_evpn_route_type_compile,
	route_match_evpn_route_type_free
};

/* `match rd' */

/* Match function should return 1 if match is success else return zero. */
static enum route_map_cmd_result_t
route_match_rd(void *rule, const struct prefix *prefix, void *object)
{
	struct prefix_rd *prd_rule = NULL;
	const struct prefix_rd *prd_route = NULL;
	struct bgp_path_info *path = NULL;

	if (prefix->family != AF_EVPN)
		return RMAP_NOMATCH;

	prd_rule = (struct prefix_rd *)rule;
	path = (struct bgp_path_info *)object;

	prd_route = path->net ? bgp_dest_rd(path->net) : NULL;
	if (!prd_route)
		return RMAP_NOMATCH;

	if (memcmp(prd_route->val, prd_rule->val, ECOMMUNITY_SIZE) == 0)
		return RMAP_MATCH;

	return RMAP_NOMATCH;
}

/* Route map `rd' match statement. */
static void *route_match_rd_compile(const char *arg)
{
	struct prefix_rd *prd;
	int ret;

	prd = XMALLOC(MTYPE_ROUTE_MAP_COMPILED, sizeof(struct prefix_rd));

	ret = str2prefix_rd(arg, prd);
	if (!ret) {
		XFREE(MTYPE_ROUTE_MAP_COMPILED, prd);
		return NULL;
	}

	return prd;
}

/* Free route map's compiled `rd' value. */
static void route_match_rd_free(void *rule)
{
	XFREE(MTYPE_ROUTE_MAP_COMPILED, rule);
}

/* Route map commands for rd matching. */
static const struct route_map_rule_cmd route_match_evpn_rd_cmd = {
	"evpn rd",
	route_match_rd,
	route_match_rd_compile,
	route_match_rd_free
};

/* `match community-limit' */

/* Match function should return :
 * - RMAP_MATCH if the bgp update community list count
 * is less or equal to the configured limit.
 * - RMAP_NOMATCH if the community list count is greater than the
 * configured limit.
 */
static enum route_map_cmd_result_t
route_match_community_limit(void *rule, const struct prefix *prefix, void *object)
{
	struct bgp_path_info *path = NULL;
	struct community *picomm = NULL;
	uint16_t count = 0;
	uint16_t *limit_rule = rule;

	path = (struct bgp_path_info *)object;

	picomm = bgp_attr_get_community(path->attr);
	if (picomm)
		count = picomm->size;

	if (count <= *limit_rule)
		return RMAP_MATCH;

	return RMAP_NOMATCH;
}

/* Route map `community-limit' match statement. */
static void *route_match_community_limit_compile(const char *arg)
{
	uint16_t *limit = NULL;
	char *end = NULL;

	limit = XMALLOC(MTYPE_ROUTE_MAP_COMPILED, sizeof(uint16_t));
	*limit = strtoul(arg, &end, 10);
	if (*end != '\0') {
		XFREE(MTYPE_ROUTE_MAP_COMPILED, limit);
		return NULL;
	}
	return limit;
}

/* Free route map's compiled `community-limit' value. */
static void route_match_community_limit_free(void *rule)
{
	XFREE(MTYPE_ROUTE_MAP_COMPILED, rule);
}

/* Route map commands for community limit matching. */
static const struct route_map_rule_cmd route_match_community_limit_cmd = {
	"community-limit", route_match_community_limit,
	route_match_community_limit_compile, route_match_community_limit_free
};

/* `match extcommunity-limit' */

/* Match function should return :
 * - RMAP_MATCH if the bgp update extcommunity list count
 * is less or equal to the configured limit.
 * - RMAP_NOMATCH if the extcommunity list count is greater than the
 * configured limit.
 */
static enum route_map_cmd_result_t
route_match_extcommunity_limit(void *rule, const struct prefix *prefix, void *object)
{
	struct bgp_path_info *path = NULL;
	struct ecommunity *piextcomm = NULL, *pi6extcomm = NULL;
	uint16_t count = 0;
	uint16_t *limit_rule = rule;

	path = (struct bgp_path_info *)object;

	piextcomm = bgp_attr_get_ecommunity(path->attr);
	if (piextcomm)
		count = piextcomm->size;

	pi6extcomm = bgp_attr_get_ipv6_ecommunity(path->attr);
	if (pi6extcomm)
		count += pi6extcomm->size;

	if (count <= *limit_rule)
		return RMAP_MATCH;

	return RMAP_NOMATCH;
}

/* Route map `extcommunity-limit' match statement. */
static void *route_match_extcommunity_limit_compile(const char *arg)
{
	uint16_t *limit = NULL;
	char *end = NULL;

	limit = XMALLOC(MTYPE_ROUTE_MAP_COMPILED, sizeof(uint16_t));
	*limit = strtoul(arg, &end, 10);
	if (*end != '\0') {
		XFREE(MTYPE_ROUTE_MAP_COMPILED, limit);
		return NULL;
	}
	return limit;
}

/* Free route map's compiled `community-limit' value. */
static void route_match_extcommunity_limit_free(void *rule)
{
	XFREE(MTYPE_ROUTE_MAP_COMPILED, rule);
}

/* Route map commands for community limit matching. */
static const struct route_map_rule_cmd route_match_extcommunity_limit_cmd = {
	"extcommunity-limit", route_match_extcommunity_limit,
	route_match_extcommunity_limit_compile, route_match_extcommunity_limit_free
};

static enum route_map_cmd_result_t
route_set_evpn_gateway_ip(void *rule, const struct prefix *prefix, void *object)
{
	struct ipaddr *gw_ip = rule;
	struct bgp_path_info *path;
	struct prefix_evpn *evp;
	struct bgp_route_evpn *old;
	struct bgp_route_evpn *bre;

	if (prefix->family != AF_EVPN)
		return RMAP_OKAY;

	evp = (struct prefix_evpn *)prefix;
	if (evp->prefix.route_type != BGP_EVPN_IP_PREFIX_ROUTE)
		return RMAP_OKAY;

	if ((is_evpn_prefix_ipaddr_v4(evp) && IPADDRSZ(gw_ip) != 4)
	    || (is_evpn_prefix_ipaddr_v6(evp) && IPADDRSZ(gw_ip) != 16))
		return RMAP_OKAY;

	path = object;

	/* Set gateway-ip value. */
	bre = XCALLOC(MTYPE_BGP_EVPN_OVERLAY, sizeof(struct bgp_route_evpn));
	bre->type = OVERLAY_INDEX_GATEWAY_IP;
	bre->gw_ip = *gw_ip;
	old = bgp_attr_get_evpn_overlay(path->attr);
	bgp_attr_set_evpn_overlay(path->attr, bre);
	/* a part that is not interned belongs to the attribute */
	if (old && !old->refcnt)
		evpn_overlay_free(old);

	return RMAP_OKAY;
}

/*
 * Route map `evpn gateway-ip' compile function.
 * Given string is converted to struct ipaddr structure
 */
static void *route_set_evpn_gateway_ip_compile(const char *arg)
{
	struct ipaddr *gw_ip = NULL;
	int ret;

	gw_ip = XMALLOC(MTYPE_ROUTE_MAP_COMPILED, sizeof(struct ipaddr));

	ret = str2ipaddr(arg, gw_ip);
	if (ret < 0) {
		XFREE(MTYPE_ROUTE_MAP_COMPILED, gw_ip);
		return NULL;
	}
	return gw_ip;
}

/* Free route map's compiled `evpn gateway_ip' value. */
static void route_set_evpn_gateway_ip_free(void *rule)
{
	struct ipaddr *gw_ip = rule;

	XFREE(MTYPE_ROUTE_MAP_COMPILED, gw_ip);
}

/* Route map commands for set evpn gateway-ip ipv4. */
struct route_map_rule_cmd route_set_evpn_gateway_ip_ipv4_cmd = {
	"evpn gateway-ip ipv4", route_set_evpn_gateway_ip,
	route_set_evpn_gateway_ip_compile, route_set_evpn_gateway_ip_free};

/* Route map commands for set evpn gateway-ip ipv6. */
struct route_map_rule_cmd route_set_evpn_gateway_ip_ipv6_cmd = {
	"evpn gateway-ip ipv6", route_set_evpn_gateway_ip,
	route_set_evpn_gateway_ip_compile, route_set_evpn_gateway_ip_free};

static enum route_map_cmd_result_t
route_set_evpn_router_mac(void *rule, const struct prefix *prefix, void *object)
{
	struct ethaddr *rmac = rule;
	const struct prefix_evpn *evp;
	struct bgp_path_info *path;
	struct ecommunity *old_ecom;
	struct ecommunity *new_ecom;
	struct ecommunity_val rmac_eval;

	if (prefix->family != AF_EVPN)
		return RMAP_OKAY;

	evp = (const struct prefix_evpn *)prefix;
	/*
	 * Only Route Type 2 and Route Type 5 can carry the EVPN Router's MAC
	 * Extended Community. This is applied to every Route Type 2 on purpose,
	 * whether or not it has an IP address or an MPLS Label2 (L3VNI), to give
	 * the user maximum freedom. To limit it to Route Type 2 with an IP or an
	 * L3VNI, add the matching match clauses to the route-map.
	 */
	if (evp->prefix.route_type != BGP_EVPN_IP_PREFIX_ROUTE &&
	    evp->prefix.route_type != BGP_EVPN_MAC_IP_ROUTE)
		return RMAP_OKAY;

	path = object;

	encode_rmac_extcomm(&rmac_eval, rmac);

	old_ecom = bgp_attr_get_ecommunity(path->attr);
	if (old_ecom) {
		new_ecom = ecommunity_dup(old_ecom);
		ecommunity_strip(new_ecom, ECOMMUNITY_ENCODE_EVPN,
				 ECOMMUNITY_EVPN_SUBTYPE_ROUTERMAC);
		ecommunity_add_val(new_ecom, &rmac_eval, true, true);
		if (!old_ecom->refcnt)
			ecommunity_free(&old_ecom);
	} else {
		new_ecom = ecommunity_new();
		ecommunity_add_val(new_ecom, &rmac_eval, true, true);
	}

	bgp_attr_set_ecommunity(path->attr, new_ecom);
	bgp_attr_set_rmac(path->attr, rmac);

	return RMAP_OKAY;
}

static void *route_set_evpn_router_mac_compile(const char *arg)
{
	struct ethaddr *rmac;

	rmac = XMALLOC(MTYPE_ROUTE_MAP_COMPILED, sizeof(struct ethaddr));
	if (!prefix_str2mac(arg, rmac)) {
		XFREE(MTYPE_ROUTE_MAP_COMPILED, rmac);
		return NULL;
	}
	return rmac;
}

static void route_set_evpn_router_mac_free(void *rule)
{
	XFREE(MTYPE_ROUTE_MAP_COMPILED, rule);
}

struct route_map_rule_cmd route_set_evpn_router_mac_cmd = { "extcommunity evpn rmac",
							    route_set_evpn_router_mac,
							    route_set_evpn_router_mac_compile,
							    route_set_evpn_router_mac_free };

/*
 * `set evpn <field>`. The value is written as is, 0 included. A Label2 is
 * added to an RT-2 that has none, whether or not it carries an IP address.
 * `set evpn rt2-mpls-label2 none` omits the Label2 instead.
 */
static enum route_map_cmd_result_t route_set_evpn_label(void *rule, const struct prefix *prefix,
							void *object)
{
	struct rmap_evpn_label *rl = rule;
	struct bgp_path_info *path = object;
	bool vxlan = rmap_evpn_is_vxlan(path);
	mpls_label_t label = 0;
	int idx;

	idx = rmap_evpn_label_idx(rl->field, prefix, vxlan);
	if (idx < 0)
		return RMAP_OKAY;

	if (rl->none) {
		bgp_attr_set_evpn_label2_none(path->attr);
		return RMAP_OKAY;
	}

	if (!vxlan && rl->value > MPLS_LABEL_MAX) {
		/* coded, it would be cut to another label */
		if (unlikely(CHECK_FLAG(rmap_debug, DEBUG_ROUTEMAP_DETAIL)))
			zlog_debug("%s: %u is no MPLS label, %pFX is not a VXLAN route", __func__,
				   rl->value, prefix);
		return RMAP_OKAY;
	}

	if (vxlan)
		vni2label(rl->value, &label);
	else
		encode_label(rl->value, &label);

	bgp_attr_set_evpn_label(path->attr, idx, label);

	return RMAP_OKAY;
}

/* The set takes a value more than the match: none. */
static void *route_set_evpn_rt2_mpls_label2_compile(const char *arg)
{
	struct rmap_evpn_label *rl;

	if (!strmatch(arg, "none"))
		return rmap_evpn_rt2_mpls_label2_compile(arg);

	rl = XCALLOC(MTYPE_ROUTE_MAP_COMPILED, sizeof(*rl));
	rl->field = RMAP_EVPN_RT2_MPLS_LABEL2;
	rl->none = true;
	return rl;
}

static const struct route_map_rule_cmd route_set_evpn_l2vni_cmd = {
	"evpn l2vni", route_set_evpn_label, rmap_evpn_l2vni_compile, rmap_evpn_label_free
};

static const struct route_map_rule_cmd route_set_evpn_l3vni_cmd = {
	"evpn l3vni", route_set_evpn_label, rmap_evpn_l3vni_compile, rmap_evpn_label_free
};

static const struct route_map_rule_cmd route_set_evpn_rt2_mpls_label1_cmd = {
	"evpn rt2-mpls-label1", route_set_evpn_label, rmap_evpn_rt2_mpls_label1_compile,
	rmap_evpn_label_free
};

static const struct route_map_rule_cmd route_set_evpn_rt2_mpls_label2_cmd = {
	"evpn rt2-mpls-label2", route_set_evpn_label, route_set_evpn_rt2_mpls_label2_compile,
	rmap_evpn_label_free
};

static const struct route_map_rule_cmd route_set_evpn_rt5_mpls_label_cmd = {
	"evpn rt5-mpls-label", route_set_evpn_label, rmap_evpn_rt5_mpls_label_compile,
	rmap_evpn_label_free
};

/* Route map commands for VRF route leak with source vrf matching */
static enum route_map_cmd_result_t
route_match_vrl_source_vrf(void *rule, const struct prefix *prefix,
			   void *object)
{
	struct bgp_path_info *path;
	char *vrf_name;

	vrf_name = rule;
	path = (struct bgp_path_info *)object;

	if (strncmp(vrf_name, "n/a", VRF_NAMSIZ) == 0)
		return RMAP_NOMATCH;

	if (path->extra == NULL || path->extra->vrfleak == NULL ||
	    path->extra->vrfleak->bgp_orig == NULL)
		return RMAP_NOMATCH;

	if (strncmp(vrf_name,
		    vrf_id_to_name(path->extra->vrfleak->bgp_orig->vrf_id),
		    VRF_NAMSIZ) == 0)
		return RMAP_MATCH;

	return RMAP_NOMATCH;
}

static void *route_match_vrl_source_vrf_compile(const char *arg)
{
	uint8_t *vrf_name = NULL;

	vrf_name = XSTRDUP(MTYPE_ROUTE_MAP_COMPILED, arg);

	return vrf_name;
}

/* Free route map's compiled `route-type' value. */
static void route_match_vrl_source_vrf_free(void *rule)
{
	XFREE(MTYPE_ROUTE_MAP_COMPILED, rule);
}

static const struct route_map_rule_cmd route_match_vrl_source_vrf_cmd = {
	"source-vrf",
	route_match_vrl_source_vrf,
	route_match_vrl_source_vrf_compile,
	route_match_vrl_source_vrf_free
};

/* `match alias` */
static enum route_map_cmd_result_t
route_match_alias(void *rule, const struct prefix *prefix, void *object)
{
	char *alias = rule;
	struct bgp_path_info *path = object;
	char **communities;
	int num;
	bool found;

	if (bgp_attr_get_community(path->attr)) {
		found = false;
		frrstr_split(bgp_attr_get_community(path->attr)->str, " ",
			     &communities, &num);
		for (int i = 0; i < num; i++) {
			const char *com2alias =
				bgp_community2alias(communities[i]);
			if (!found && strcmp(alias, com2alias) == 0)
				found = true;
			XFREE(MTYPE_TMP, communities[i]);
		}
		XFREE(MTYPE_TMP, communities);
		if (found)
			return RMAP_MATCH;
	}

	if (bgp_attr_get_lcommunity(path->attr)) {
		found = false;
		frrstr_split(bgp_attr_get_lcommunity(path->attr)->str, " ",
			     &communities, &num);
		for (int i = 0; i < num; i++) {
			const char *com2alias =
				bgp_community2alias(communities[i]);
			if (!found && strcmp(alias, com2alias) == 0)
				found = true;
			XFREE(MTYPE_TMP, communities[i]);
		}
		XFREE(MTYPE_TMP, communities);
		if (found)
			return RMAP_MATCH;
	}

	return RMAP_NOMATCH;
}

static void *route_match_alias_compile(const char *arg)
{

	return XSTRDUP(MTYPE_ROUTE_MAP_COMPILED, arg);
}

static void route_match_alias_free(void *rule)
{
	XFREE(MTYPE_ROUTE_MAP_COMPILED, rule);
}

static const struct route_map_rule_cmd route_match_alias_cmd = {
	"alias", route_match_alias, route_match_alias_compile,
	route_match_alias_free};

/* `match local-preference LOCAL-PREF' */

/* Match function return 1 if match is success else return zero. */
static enum route_map_cmd_result_t
route_match_local_pref(void *rule, const struct prefix *prefix, void *object)
{
	uint32_t *local_pref;
	struct bgp_path_info *path;

	local_pref = rule;
	path = object;

	if (path->attr->local_pref == *local_pref)
		return RMAP_MATCH;
	else
		return RMAP_NOMATCH;
}

/*
 * Route map `match local-preference' match statement.
 * `arg' is local-pref value
 */
static void *route_match_local_pref_compile(const char *arg)
{
	uint32_t *local_pref;
	char *endptr = NULL;
	unsigned long tmpval;

	errno = 0;
	tmpval = strtoul(arg, &endptr, 10);
	if (*endptr != '\0' || errno || tmpval > UINT32_MAX)
		return NULL;

	local_pref = XMALLOC(MTYPE_ROUTE_MAP_COMPILED, sizeof(uint32_t));

	*local_pref = tmpval;
	return local_pref;
}

/* Free route map's compiled `match local-preference' value. */
static void route_match_local_pref_free(void *rule)
{
	XFREE(MTYPE_ROUTE_MAP_COMPILED, rule);
}

/* Route map commands for metric matching. */
static const struct route_map_rule_cmd route_match_local_pref_cmd = {
	"local-preference",
	route_match_local_pref,
	route_match_local_pref_compile,
	route_match_local_pref_free
};

/* `match metric METRIC' */

/* Match function return 1 if match is success else return zero. */
static enum route_map_cmd_result_t
route_match_metric(void *rule, const struct prefix *prefix, void *object)
{
	struct rmap_value *rv;
	struct bgp_path_info *path;

	rv = rule;
	path = object;
	return route_value_match(rv, path->attr->med);
}

/* Route map commands for metric matching. */
static const struct route_map_rule_cmd route_match_metric_cmd = {
	"metric",
	route_match_metric,
	route_value_compile,
	route_value_free,
};

/* `match as-path ASPATH' */

/* Match function for as-path match.  I assume given object is */
static enum route_map_cmd_result_t
route_match_aspath(void *rule, const struct prefix *prefix, void *object)
{

	struct as_list *as_list;
	struct bgp_path_info *path;

	as_list = as_list_lookup((char *)rule);
	if (as_list == NULL)
		return RMAP_NOMATCH;

	path = object;

	/* Perform match. */
	return ((as_list_apply(as_list, path->attr->aspath) == AS_FILTER_DENY)
			? RMAP_NOMATCH
			: RMAP_MATCH);
}

/* Compile function for as-path match. */
static void *route_match_aspath_compile(const char *arg)
{
	return XSTRDUP(MTYPE_ROUTE_MAP_COMPILED, arg);
}

/* Compile function for as-path match. */
static void route_match_aspath_free(void *rule)
{
	XFREE(MTYPE_ROUTE_MAP_COMPILED, rule);
}

/* Route map commands for aspath matching. */
static const struct route_map_rule_cmd route_match_aspath_cmd = {
	"as-path",
	route_match_aspath,
	route_match_aspath_compile,
	route_match_aspath_free
};

/* `match as-path-count' */

/* Match function should return :
 * - RMAP_MATCH if the bgp update aspath  count
 * is less or equal to the configured limit.
 * - RMAP_NOMATCH if the aspath count is greater than the
 * configured limit.
 */
static enum route_map_cmd_result_t route_match_aspath_count(void *rule, const struct prefix *prefix,
							    void *object)
{
	struct bgp_path_info *path = object;
	uint16_t count = 0;
	uint16_t *limit_rule = rule;

	count = path->attr->aspath->count;

	if (count <= *limit_rule)
		return RMAP_MATCH;

	return RMAP_NOMATCH;
}

/* Route map `as-path-count' match statement. */
static void *route_match_aspath_count_compile(const char *arg)
{
	uint16_t *count = NULL;
	char *end = NULL;

	count = XMALLOC(MTYPE_ROUTE_MAP_COMPILED, sizeof(uint16_t));
	*count = strtoul(arg, &end, 10);
	if (*end != '\0') {
		XFREE(MTYPE_ROUTE_MAP_COMPILED, count);
		return NULL;
	}
	return count;
}

/* Free route map's compiled `as-path-count' value. */
static void route_match_aspath_count_free(void *rule)
{
	XFREE(MTYPE_ROUTE_MAP_COMPILED, rule);
}

/* Route map commands for as-path-count matching. */
static const struct route_map_rule_cmd route_match_aspath_count_cmd = {
	"as-path-count", route_match_aspath_count, route_match_aspath_count_compile,
	route_match_aspath_count_free
};

/* `match community COMMUNIY' */
struct rmap_community {
	char *name;
	uint32_t name_hash;
	bool exact;
	bool any;
	bool add;
	bool delete;
};

/* Match function for community match. */
static enum route_map_cmd_result_t
route_match_community(void *rule, const struct prefix *prefix, void *object)
{
	struct community_list *list;
	struct bgp_path_info *path;
	struct rmap_community *rcom = rule;

	path = object;
	rcom = rule;

	list = community_list_lookup(bgp_clist, rcom->name, rcom->name_hash,
				     COMMUNITY_LIST_MASTER);
	if (!list)
		return RMAP_NOMATCH;

	if (rcom->exact) {
		if (community_list_exact_match(
			    bgp_attr_get_community(path->attr), list))
			return RMAP_MATCH;
	} else if (rcom->any) {
		if (!bgp_attr_get_community(path->attr))
			return RMAP_OKAY;
		if (community_list_any_match(bgp_attr_get_community(path->attr),
					     list))
			return RMAP_MATCH;
	} else {
		if (community_list_match(bgp_attr_get_community(path->attr),
					 list))
			return RMAP_MATCH;
	}

	return RMAP_NOMATCH;
}

/* Compile function for community match. */
static void *route_match_community_compile(const char *arg)
{
	struct rmap_community *rcom;
	int len;
	const char *p;

	rcom = XCALLOC(MTYPE_ROUTE_MAP_COMPILED, sizeof(struct rmap_community));

	p = strchr(arg, ' ');
	if (p) {
		len = p - arg;
		rcom->name = XCALLOC(MTYPE_ROUTE_MAP_COMPILED, len + 1);
		memcpy(rcom->name, arg, len);
		p++;
		if (*p == 'e')
			rcom->exact = true;
		else
			rcom->any = true;
	} else {
		rcom->name = XSTRDUP(MTYPE_ROUTE_MAP_COMPILED, arg);
		rcom->exact = false;
		rcom->any = false;
	}

	rcom->name_hash = bgp_clist_hash_key(rcom->name);
	return rcom;
}

/* Compile function for community match. */
static void route_match_community_free(void *rule)
{
	struct rmap_community *rcom = rule;

	XFREE(MTYPE_ROUTE_MAP_COMPILED, rcom->name);
	XFREE(MTYPE_ROUTE_MAP_COMPILED, rcom);
}

/*
 * In routemap processing there is a need to add the
 * name as a rule_key in the dependency table. Routemap
 * lib is unaware of rule_key when exact-match clause
 * is in use. routemap lib uses the compiled output to
 * get the rule_key value.
 */
static void *route_match_get_community_key(void *rule)
{
	struct rmap_community *rcom;

	rcom = rule;
	return rcom->name;
}

/* Route map commands for community matching. */
static const struct route_map_rule_cmd route_match_community_cmd = {
	"community",
	route_match_community,
	route_match_community_compile,
	route_match_community_free,
	route_match_get_community_key
};

/* Match function for lcommunity match. */
static enum route_map_cmd_result_t
route_match_lcommunity(void *rule, const struct prefix *prefix, void *object)
{
	struct community_list *list;
	struct bgp_path_info *path;
	struct rmap_community *rcom = rule;

	path = object;

	list = community_list_lookup(bgp_clist, rcom->name, rcom->name_hash,
				     LARGE_COMMUNITY_LIST_MASTER);
	if (!list)
		return RMAP_NOMATCH;

	if (rcom->exact) {
		if (lcommunity_list_exact_match(
			    bgp_attr_get_lcommunity(path->attr), list))
			return RMAP_MATCH;
	} else if (rcom->any) {
		if (!bgp_attr_get_lcommunity(path->attr))
			return RMAP_OKAY;
		if (lcommunity_list_any_match(bgp_attr_get_lcommunity(path->attr),
					      list))
			return RMAP_MATCH;
	} else {
		if (lcommunity_list_match(bgp_attr_get_lcommunity(path->attr),
					  list))
			return RMAP_MATCH;
	}

	return RMAP_NOMATCH;
}

/* Compile function for community match. */
static void *route_match_lcommunity_compile(const char *arg)
{
	struct rmap_community *rcom;
	int len;
	const char *p;

	rcom = XCALLOC(MTYPE_ROUTE_MAP_COMPILED, sizeof(struct rmap_community));

	p = strchr(arg, ' ');
	if (p) {
		len = p - arg;
		rcom->name = XCALLOC(MTYPE_ROUTE_MAP_COMPILED, len + 1);
		memcpy(rcom->name, arg, len);
		p++;
		if (*p == 'e')
			rcom->exact = true;
		else
			rcom->any = true;
	} else {
		rcom->name = XSTRDUP(MTYPE_ROUTE_MAP_COMPILED, arg);
		rcom->exact = false;
		rcom->any = false;
	}

	rcom->name_hash = bgp_clist_hash_key(rcom->name);
	return rcom;
}

/* Compile function for community match. */
static void route_match_lcommunity_free(void *rule)
{
	struct rmap_community *rcom = rule;

	XFREE(MTYPE_ROUTE_MAP_COMPILED, rcom->name);
	XFREE(MTYPE_ROUTE_MAP_COMPILED, rcom);
}

/* Route map commands for community matching. */
static const struct route_map_rule_cmd route_match_lcommunity_cmd = {
	"large-community",
	route_match_lcommunity,
	route_match_lcommunity_compile,
	route_match_lcommunity_free,
	route_match_get_community_key
};

/* Match function for extcommunity match. */
static enum route_map_cmd_result_t
route_match_ecommunity(void *rule, const struct prefix *prefix, void *object)
{
	struct community_list *list;
	struct bgp_path_info *path;
	struct rmap_community *rcom = rule;

	path = object;

	list = community_list_lookup(bgp_clist, rcom->name, rcom->name_hash,
				     EXTCOMMUNITY_LIST_MASTER);
	if (!list)
		return RMAP_NOMATCH;

	if (rcom->exact) {
		if (ecommunity_list_exact_match(bgp_attr_get_ecommunity(path->attr), list))
			return RMAP_MATCH;
	} else if (rcom->any) {
		if (!bgp_attr_get_ecommunity(path->attr))
			return RMAP_OKAY;
		if (ecommunity_list_any_match(bgp_attr_get_ecommunity(path->attr), list))
			return RMAP_MATCH;
	} else {
		if (ecommunity_list_match(bgp_attr_get_ecommunity(path->attr), list))
			return RMAP_MATCH;
	}

	return RMAP_NOMATCH;
}

/* Compile function for extcommunity match. */
static void *route_match_ecommunity_compile(const char *arg)
{
	struct rmap_community *rcom;
	int len;
	const char *p;

	rcom = XCALLOC(MTYPE_ROUTE_MAP_COMPILED, sizeof(struct rmap_community));

	p = strchr(arg, ' ');
	if (p) {
		len = p - arg;
		rcom->name = XCALLOC(MTYPE_ROUTE_MAP_COMPILED, len + 1);
		memcpy(rcom->name, arg, len);
		p++;
		if (*p == 'e')
			rcom->exact = true;
		else
			rcom->any = true;
	} else {
		rcom->name = XSTRDUP(MTYPE_ROUTE_MAP_COMPILED, arg);
		rcom->exact = false;
		rcom->any = false;
	}

	rcom->name_hash = bgp_clist_hash_key(rcom->name);
	return rcom;
}

/* Compile function for extcommunity match. */
static void route_match_ecommunity_free(void *rule)
{
	struct rmap_community *rcom = rule;

	XFREE(MTYPE_ROUTE_MAP_COMPILED, rcom->name);
	XFREE(MTYPE_ROUTE_MAP_COMPILED, rcom);
}

/* Route map commands for community matching. */
static const struct route_map_rule_cmd route_match_ecommunity_cmd = {
	"extcommunity",
	route_match_ecommunity,
	route_match_ecommunity_compile,
	route_match_ecommunity_free
};

/* `match nlri` and `set nlri` are replaced by `address-family ipv4`
   and `address-family vpnv4'.  */

/* `match origin' */
static enum route_map_cmd_result_t
route_match_origin(void *rule, const struct prefix *prefix, void *object)
{
	uint8_t *origin;
	struct bgp_path_info *path;

	origin = rule;
	path = object;

	if (path->attr->origin == *origin)
		return RMAP_MATCH;

	return RMAP_NOMATCH;
}

static void *route_match_origin_compile(const char *arg)
{
	uint8_t *origin;

	origin = XMALLOC(MTYPE_ROUTE_MAP_COMPILED, sizeof(uint8_t));

	if (strcmp(arg, "igp") == 0)
		*origin = 0;
	else if (strcmp(arg, "egp") == 0)
		*origin = 1;
	else
		*origin = 2;

	return origin;
}

/* Free route map's compiled `ip address' value. */
static void route_match_origin_free(void *rule)
{
	XFREE(MTYPE_ROUTE_MAP_COMPILED, rule);
}

/* Route map commands for origin matching. */
static const struct route_map_rule_cmd route_match_origin_cmd = {
	"origin",
	route_match_origin,
	route_match_origin_compile,
	route_match_origin_free
};

/* match probability  { */

static enum route_map_cmd_result_t
route_match_probability(void *rule, const struct prefix *prefix, void *object)
{
	long r = frr_weak_random();

	switch (*(long *)rule) {
	case 0:
		break;
	case RAND_MAX:
		return RMAP_MATCH;
	default:
		if (r < *(long *)rule) {
			return RMAP_MATCH;
		}
	}

	return RMAP_NOMATCH;
}

static void *route_match_probability_compile(const char *arg)
{
	long *lobule;
	unsigned perc;

	perc = atoi(arg);
	lobule = XMALLOC(MTYPE_ROUTE_MAP_COMPILED, sizeof(long));

	switch (perc) {
	case 0:
		*lobule = 0;
		break;
	case 100:
		*lobule = RAND_MAX;
		break;
	default:
		*lobule = RAND_MAX / 100 * perc;
	}

	return lobule;
}

static void route_match_probability_free(void *rule)
{
	XFREE(MTYPE_ROUTE_MAP_COMPILED, rule);
}

static const struct route_map_rule_cmd route_match_probability_cmd = {
	"probability",
	route_match_probability,
	route_match_probability_compile,
	route_match_probability_free
};

/* `match interface IFNAME' */
/* Match function should return 1 if match is success else return
   zero. */
static enum route_map_cmd_result_t
route_match_interface(void *rule, const struct prefix *prefix, void *object)
{
	struct interface *ifp;
	struct bgp_path_info *path;

	path = object;

	if (!path || !path->peer || !path->peer->bgp)
		return RMAP_NOMATCH;

	ifp = if_lookup_by_name((char *)rule, path->peer->bgp->vrf_id);

	if (ifp == NULL || ifp->ifindex != path->attr->nh_ifindex)
		return RMAP_NOMATCH;

	return RMAP_MATCH;
}

/* Route map `interface' match statement.  `arg' should be
   interface name. */
static void *route_match_interface_compile(const char *arg)
{
	return XSTRDUP(MTYPE_ROUTE_MAP_COMPILED, arg);
}

/* Free route map's compiled `interface' value. */
static void route_match_interface_free(void *rule)
{
	XFREE(MTYPE_ROUTE_MAP_COMPILED, rule);
}

/* Route map commands for ip address matching. */
static const struct route_map_rule_cmd route_match_interface_cmd = {
	"interface",
	route_match_interface,
	route_match_interface_compile,
	route_match_interface_free
};

/* } */

/* `set ip next-hop IP_ADDRESS' */

/* Match function return 1 if match is success else return zero. */
static enum route_map_cmd_result_t
route_match_tag(void *rule, const struct prefix *prefix, void *object)
{
	route_tag_t *tag;
	struct bgp_path_info *path;

	tag = rule;
	path = object;

	return ((path->attr->tag == *tag) ? RMAP_MATCH : RMAP_NOMATCH);
}

/* Route map commands for tag matching. */
static const struct route_map_rule_cmd route_match_tag_cmd = {
	"tag",
	route_match_tag,
	route_map_rule_tag_compile,
	route_map_rule_tag_free,
};

static enum route_map_cmd_result_t
route_set_srte_color(void *rule, const struct prefix *prefix, void *object)
{
	uint32_t *srte_color = rule;
	struct bgp_path_info *path;

	path = object;

	bgp_path_info_extra_get(path)->srte_color = *srte_color;

	return RMAP_OKAY;
}

/* Route map `sr-te color' compile function */
static void *route_set_srte_color_compile(const char *arg)
{
	uint32_t *color;

	color = XMALLOC(MTYPE_ROUTE_MAP_COMPILED, sizeof(uint32_t));
	*color = atoi(arg);

	return color;
}

/* Free route map's compiled `sr-te color' value. */
static void route_set_srte_color_free(void *rule)
{
	XFREE(MTYPE_ROUTE_MAP_COMPILED, rule);
}

/* Route map commands for sr-te color set. */
struct route_map_rule_cmd route_set_srte_color_cmd = {
	"sr-te color", route_set_srte_color, route_set_srte_color_compile,
	route_set_srte_color_free};

/* Set nexthop to object.  object must be pointer to struct attr. */
struct rmap_ip_nexthop_set {
	struct in_addr *address;
	int peer_address;
	int unchanged;
};

static enum route_map_cmd_result_t
route_set_ip_nexthop(void *rule, const struct prefix *prefix, void *object)
{
	struct rmap_ip_nexthop_set *rins = rule;
	struct bgp_path_info *path;
	struct peer *peer;

	if (prefix->family == AF_INET6)
		return RMAP_OKAY;

	path = object;
	peer = path->peer;

	if (rins->unchanged) {
		SET_FLAG(path->attr->rmap_change_flags,
			 BATTR_RMAP_NEXTHOP_UNCHANGED);
	} else if (rins->peer_address) {
		if ((CHECK_FLAG(peer->rmap_type, PEER_RMAP_TYPE_IN)) &&
		    peer->connection->su_remote &&
		    sockunion_family(peer->connection->su_remote) == AF_INET) {
			path->attr->nexthop.s_addr = sockunion2ip(peer->connection->su_remote);
			bgp_attr_set(path->attr, BGP_ATTR_NEXT_HOP);
		} else if (CHECK_FLAG(peer->rmap_type, PEER_RMAP_TYPE_OUT)) {
			/* The next hop value will be set as part of
			 * packet rewrite.  Set the flags here to indicate
			 * that rewrite needs to be done.
			 * Also, clear the value.
			 */
			SET_FLAG(path->attr->rmap_change_flags,
				 BATTR_RMAP_NEXTHOP_PEER_ADDRESS);
			path->attr->nexthop.s_addr = INADDR_ANY;
		}
	} else {
		/* Set next hop value. */
		bgp_attr_set(path->attr, BGP_ATTR_NEXT_HOP);
		path->attr->nexthop = *rins->address;
		SET_FLAG(path->attr->rmap_change_flags,
			 BATTR_RMAP_IPV4_NHOP_CHANGED);
		/* case for MP-BGP : MPLS VPN */
		path->attr->mp_nexthop_global_in = *rins->address;
		path->attr->mp_nexthop_len = sizeof(*rins->address);
	}

	return RMAP_OKAY;
}

/* Route map `ip nexthop' compile function.  Given string is converted
   to struct in_addr structure. */
static void *route_set_ip_nexthop_compile(const char *arg)
{
	struct rmap_ip_nexthop_set *rins;
	struct in_addr *address = NULL;
	int peer_address = 0;
	int unchanged = 0;
	int ret;

	if (strcmp(arg, "peer-address") == 0)
		peer_address = 1;
	else if (strcmp(arg, "unchanged") == 0)
		unchanged = 1;
	else {
		address = XMALLOC(MTYPE_ROUTE_MAP_COMPILED,
				  sizeof(struct in_addr));
		ret = inet_aton(arg, address);

		if (ret == 0) {
			XFREE(MTYPE_ROUTE_MAP_COMPILED, address);
			return NULL;
		}
	}

	rins = XCALLOC(MTYPE_ROUTE_MAP_COMPILED,
		       sizeof(struct rmap_ip_nexthop_set));

	rins->address = address;
	rins->peer_address = peer_address;
	rins->unchanged = unchanged;

	return rins;
}

/* Free route map's compiled `ip nexthop' value. */
static void route_set_ip_nexthop_free(void *rule)
{
	struct rmap_ip_nexthop_set *rins = rule;

	XFREE(MTYPE_ROUTE_MAP_COMPILED, rins->address);

	XFREE(MTYPE_ROUTE_MAP_COMPILED, rins);
}

/* Route map commands for ip nexthop set. */
static const struct route_map_rule_cmd route_set_ip_nexthop_cmd = {
	"ip next-hop",
	route_set_ip_nexthop,
	route_set_ip_nexthop_compile,
	route_set_ip_nexthop_free
};

/* `set l3vpn next-hop encapsulation l3vpn gre' */

/* Set nexthop to object */
struct rmap_l3vpn_nexthop_encapsulation_set {
	enum zebra_iftype zif_type;
};

static enum route_map_cmd_result_t
route_set_l3vpn_nexthop_encapsulation(void *rule, const struct prefix *prefix,
				      void *object)
{
	struct rmap_l3vpn_nexthop_encapsulation_set *rins = rule;
	struct bgp_path_info *path;

	path = object;

	if (rins->zif_type == ZEBRA_IF_GRE)
		SET_FLAG(path->attr->rmap_change_flags, BATTR_RMAP_L3VPN_ACCEPT_GRE);
	if (rins->zif_type == ZEBRA_IF_GRETAP)
		SET_FLAG(path->attr->rmap_change_flags, BATTR_RMAP_L3VPN_ACCEPT_GRETAP);

	return RMAP_OKAY;
}

/* Route map `l3vpn nexthop encapsulation' compile function. */
static void *route_set_l3vpn_nexthop_encapsulation_compile(const char *arg)
{
	struct rmap_l3vpn_nexthop_encapsulation_set *rins;

	rins = XCALLOC(MTYPE_ROUTE_MAP_COMPILED,
		       sizeof(struct rmap_l3vpn_nexthop_encapsulation_set));

	/* GRE IPv4 and IPv6 modes are covered under gre keyword
	 * GRETAP IPv4 and IPv6 modes are covered under gretap keyword
	 */
	if (strmatch(arg, "gretap"))
		rins->zif_type = ZEBRA_IF_GRETAP;
	else
		rins->zif_type = ZEBRA_IF_GRE;

	return rins;
}

/* Free route map's compiled `ip nexthop' value. */
static void route_set_l3vpn_nexthop_encapsulation_free(void *rule)
{
	XFREE(MTYPE_ROUTE_MAP_COMPILED, rule);
}

/* Route map commands for l3vpn next-hop encapsulation set. */
static const struct route_map_rule_cmd
	route_set_l3vpn_nexthop_encapsulation_cmd = {
		"l3vpn next-hop encapsulation",
		route_set_l3vpn_nexthop_encapsulation,
		route_set_l3vpn_nexthop_encapsulation_compile,
		route_set_l3vpn_nexthop_encapsulation_free};

/* `set local-preference LOCAL_PREF' */

/* Set local preference. */
static enum route_map_cmd_result_t
route_set_local_pref(void *rule, const struct prefix *prefix, void *object)
{
	struct rmap_value *rv;
	struct bgp_path_info *path;
	uint32_t locpref = 0;

	/* Fetch routemap's rule information. */
	rv = rule;
	path = object;
	locpref = path->peer->bgp->default_local_pref;

	/* Set local preference value. */
	if (path->attr->local_pref)
		locpref = path->attr->local_pref;

	bgp_attr_set(path->attr, BGP_ATTR_LOCAL_PREF);
	path->attr->local_pref = route_value_adjust(rv, locpref, path);

	return RMAP_OKAY;
}

/* Set local preference rule structure. */
static const struct route_map_rule_cmd route_set_local_pref_cmd = {
	"local-preference",
	route_set_local_pref,
	route_value_compile,
	route_value_free,
};

/* `set weight WEIGHT' */

/* Set weight. */
static enum route_map_cmd_result_t
route_set_weight(void *rule, const struct prefix *prefix, void *object)
{
	struct rmap_value *rv;
	struct bgp_path_info *path;

	/* Fetch routemap's rule information. */
	rv = rule;
	path = object;

	/* Set weight value. */
	path->attr->weight = route_value_adjust(rv, 0, path);

	return RMAP_OKAY;
}

/* Set local preference rule structure. */
static const struct route_map_rule_cmd route_set_weight_cmd = {
	"weight",
	route_set_weight,
	route_value_compile,
	route_value_free,
};

/* `set distance DISTANCE */
static enum route_map_cmd_result_t
route_set_distance(void *rule, const struct prefix *prefix, void *object)
{
	struct bgp_path_info *path = object;
	struct rmap_value *rv = rule;

	path->attr->distance = rv->value;

	return RMAP_OKAY;
}

/* set distance rule structure */
static const struct route_map_rule_cmd route_set_distance_cmd = {
	"distance",
	route_set_distance,
	route_value_compile,
	route_value_free,
};

/* `set metric METRIC' */

/* Set metric to attribute. */
static enum route_map_cmd_result_t
route_set_metric(void *rule, const struct prefix *prefix, void *object)
{
	struct rmap_value *rv;
	struct bgp_path_info *path;
	uint32_t med = 0;

	/* Fetch routemap's rule information. */
	rv = rule;
	path = object;

	if (bgp_attr_exists(path->attr, BGP_ATTR_MULTI_EXIT_DISC))
		med = path->attr->med;

	bgp_attr_set_med(path->attr, route_value_adjust(rv, med, path));

	return RMAP_OKAY;
}

/* Set metric rule structure. */
static const struct route_map_rule_cmd route_set_metric_cmd = {
	"metric",
	route_set_metric,
	route_value_compile,
	route_value_free,
};

/* `set table (1-4294967295)' */

static enum route_map_cmd_result_t
route_set_table_id(void *rule, const struct prefix *prefix,

		   void *object)
{
	struct rmap_value *rv;
	struct bgp_path_info *path;

	/* Fetch routemap's rule information. */
	rv = rule;
	path = object;

	path->attr->rmap_table_id = rv->value;

	return RMAP_OKAY;
}

/* Set table_id rule structure. */
static const struct route_map_rule_cmd route_set_table_id_cmd = {
	"table",
	route_set_table_id,
	route_value_compile,
	route_value_free
};

/* `set as-path prepend ASPATH' */

/* For AS path prepend mechanism. */
static enum route_map_cmd_result_t
route_set_aspath_prepend(void *rule, const struct prefix *prefix, void *object)
{
	struct aspath *aspath;
	struct aspath *new;
	struct bgp_path_info *path;

	path = object;

	if (path->attr->aspath->refcnt)
		new = aspath_dup(path->attr->aspath);
	else
		new = path->attr->aspath;

	if ((uintptr_t)rule > 10) {
		aspath = rule;
		aspath_prepend(aspath, new);
	} else {
		as_t as = aspath_leftmost(new);
		if (as)
			new = aspath_add_seq_n(new, as, (uintptr_t)rule);
	}

	path->attr->aspath = new;

	return RMAP_OKAY;
}

static void *route_set_aspath_prepend_compile(const char *arg)
{
	unsigned int num;

	if (sscanf(arg, "last-as %u", &num) == 1 && num > 0 && num <= 10)
		return (void *)(uintptr_t)num;

	return route_aspath_compile(arg);
}

static void route_set_aspath_prepend_free(void *rule)
{
	if ((uintptr_t)rule > 10)
		route_aspath_free(rule);
}

/* Set as-path prepend rule structure. */
static const struct route_map_rule_cmd route_set_aspath_prepend_cmd = {
	"as-path prepend",
	route_set_aspath_prepend,
	route_set_aspath_prepend_compile,
	route_set_aspath_prepend_free,
};

static void *route_aspath_exclude_compile(const char *arg)
{
	struct aspath_exclude *ase;
	struct as_list *aux_aslist;
	const char *str = arg;
	static const char asp_acl[] = "as-path-access-list";

	ase = XCALLOC(MTYPE_ROUTE_MAP_COMPILED, sizeof(struct aspath_exclude));
	if (strmatch(str, "all"))
		ase->exclude_all = true;
	else if (!strncmp(str, asp_acl, strlen(asp_acl))) {
		str += strlen(asp_acl);
		while (*str == ' ')
			str++;
		ase->exclude_aspath_acl_name = XSTRDUP(MTYPE_TMP, str);
		aux_aslist = as_list_lookup(str);
		if (!aux_aslist)
			/* new orphan filter */
			as_exclude_set_orphan(ase);
		else
			as_list_list_add_head(&aux_aslist->exclude_rule, ase);

		ase->exclude_aspath_acl = aux_aslist;
	} else
		ase->aspath = aspath_str2aspath(str, bgp_get_asnotation(NULL));

	return ase;
}

static void route_aspath_exclude_free(void *rule)
{
	struct aspath_exclude *ase = rule;
	struct as_list *acl;

	/* manage references to that rule*/
	if (ase->exclude_aspath_acl) {
		acl = ase->exclude_aspath_acl;
		as_list_list_del(&acl->exclude_rule, ase);
	} else if (ase->exclude_aspath_acl_name) {
		/* no ref to acl, this aspath exclude is orphan */
		as_exclude_remove_orphan(ase);
	}

	aspath_free(ase->aspath);
	if (ase->exclude_aspath_acl_name)
		XFREE(MTYPE_TMP, ase->exclude_aspath_acl_name);
	XFREE(MTYPE_ROUTE_MAP_COMPILED, ase);
}

/* For ASN exclude mechanism.
 * Iterate over ASns requested and filter them from the given AS_PATH one by
 * one.
 * Make a deep copy of existing AS_PATH, but for the first ASn only.
 */
static enum route_map_cmd_result_t
route_set_aspath_exclude(void *rule, const struct prefix *dummy, void *object)
{
	struct aspath *new_path;
	struct bgp_path_info *path;
	struct aspath_exclude *ase = rule;

	path = object;

	if (path->peer->sort != BGP_PEER_EBGP) {
		zlog_warn(
			"`set as-path exclude` is supported only for EBGP peers");
		return RMAP_NOOP;
	}

	/* an AS path list not defined yet takes nothing out */
	if (!ase->aspath && !ase->exclude_all && !ase->exclude_aspath_acl)
		return RMAP_OKAY;

	/* a filter consumes the path it is given: an interned one is copied first */
	if (path->attr->aspath->refcnt)
		new_path = aspath_dup(path->attr->aspath);
	else
		new_path = path->attr->aspath;

	if (ase->aspath)
		path->attr->aspath =
			aspath_filter_exclude(new_path, ase->aspath);
	else if (ase->exclude_all)
		path->attr->aspath = aspath_filter_exclude_all(new_path);
	else
		path->attr->aspath = aspath_filter_exclude_acl(new_path, ase->exclude_aspath_acl);

	return RMAP_OKAY;
}

/*
 * The AS path list a set clause of the AS path names ("as-path-access-list
 * NAME", for exclude and replace, replace has the AS after the name): the
 * route-map depends on it as `match as-path` does, so a change of the list
 * makes bgpd evaluate the route-map anew. The name is returned as a span of
 * arg: it has no length limit of its own.
 */
static const char *route_aspath_list_dependency(const char *arg, size_t *len,
						route_map_event_t *event)
{
	static const char prefix[] = "as-path-access-list";

	if (strncmp(arg, prefix, strlen(prefix)))
		return NULL;
	arg += strlen(prefix);
	while (*arg == ' ')
		arg++;
	*len = strcspn(arg, " ");
	*event = RMAP_EVENT_ASLIST_ADDED;
	return arg;
}

/* Set ASn exclude rule structure. */
static const struct route_map_rule_cmd route_set_aspath_exclude_cmd = {
	"as-path exclude",
	route_set_aspath_exclude,
	route_aspath_exclude_compile,
	route_aspath_exclude_free,
	NULL,
	route_aspath_list_dependency,
};

/*
 * The next word of the text of a rule at *text, up to a blank or the end:
 * its start, its length into *len. *text moves past it. NULL when no word
 * is left.
 */
static const char *rule_word(const char **text, size_t *len)
{
	const char *word = *text + strspn(*text, " ");

	if (*word == '\0')
		return NULL;
	*len = strcspn(word, " ");
	*text = word + *len;
	return word;
}

/*
 * The AS number the word of len characters at word spells into *asn. A
 * word too long for any AS number is none: it is not copied.
 */
static bool rule_word_asn(const char *word, size_t len, as_t *asn)
{
	char text[ASN_STRING_MAX_SIZE];

	if (len >= sizeof(text))
		return false;
	memcpy(text, word, len);
	text[len] = '\0';
	return asn_str2asn(text, asn);
}

/*
 * `set as-path replace <any|ASN> [ASN]`
 * `set as-path replace as-path-access-list NAME [ASN]`
 */
struct aspath_replace {
	/* replace what the as-path access-list matches, NULL: any or replace_asn */
	char *acl_name;
	/* replace every AS number */
	bool any;
	as_t replace_asn;
	/* the AS number put in their place, else the peer's local AS */
	bool configured;
	as_t configured_asn;
};

static void aspath_replace_free(struct aspath_replace *ar)
{
	XFREE(MTYPE_ROUTE_MAP_COMPILED, ar->acl_name);
	XFREE(MTYPE_ROUTE_MAP_COMPILED, ar);
}

static void aspath_replace_refuse(char *errmsg, size_t errmsg_len, const char *fmt, ...)
	PRINTFRR(3, 4);
static void aspath_replace_refuse(char *errmsg, size_t errmsg_len, const char *fmt, ...)
{
	va_list ap;

	if (!errmsg)
		return;
	va_start(ap, fmt);
	vsnprintfrr(errmsg, errmsg_len, fmt, ap);
	va_end(ap);
}

/*
 * The AS number of the word of len characters at word into *asn; false with
 * the reason in errmsg for a word too long to be one or that is none
 * (invalid: the start of that text, as the classic command words it).
 */
static bool aspath_replace_asn(const char *word, size_t len, as_t *asn, const char *invalid,
			       char *errmsg, size_t errmsg_len)
{
	if (len >= ASN_STRING_MAX_SIZE) {
		aspath_replace_refuse(errmsg, errmsg_len,
				      "The AS number %.*s of set as-path replace is longer than %d characters",
				      (int)len, word, ASN_STRING_MAX_SIZE - 1);
		return false;
	}
	if (!rule_word_asn(word, len, asn)) {
		aspath_replace_refuse(errmsg, errmsg_len, "%s %.*s", invalid, (int)len, word);
		return false;
	}
	return true;
}

/*
 * The rule of the text arg, as the classic commands and the northbound leaf
 * replace-as-path spell it; NULL with the reason in errmsg (when given) for
 * a text that is none. Every word is checked here, where the rule is
 * compiled: applying it parses nothing.
 */
static struct aspath_replace *aspath_replace_parse(const char *arg, char *errmsg, size_t errmsg_len)
{
	static const char asp_acl[] = "as-path-access-list";
	struct aspath_replace *ar;
	const char *rest = arg;
	const char *word;
	size_t len;

	ar = XCALLOC(MTYPE_ROUTE_MAP_COMPILED, sizeof(*ar));

	word = rule_word(&rest, &len);
	if (!word) {
		aspath_replace_refuse(errmsg, errmsg_len,
				      "set as-path replace needs any, an AS number or an as-path-access-list");
		aspath_replace_free(ar);
		return NULL;
	}

	if (len == strlen(asp_acl) && !strncmp(word, asp_acl, len)) {
		word = rule_word(&rest, &len);
		if (!word) {
			aspath_replace_refuse(errmsg, errmsg_len,
					      "set as-path replace needs the name of the as-path-access-list");
			aspath_replace_free(ar);
			return NULL;
		}
		ar->acl_name = XCALLOC(MTYPE_ROUTE_MAP_COMPILED, len + 1);
		memcpy(ar->acl_name, word, len);
	} else if (len == strlen("any") && !strncmp(word, "any", len)) {
		ar->any = true;
	} else if (!aspath_replace_asn(word, len, &ar->replace_asn, "Invalid AS value", errmsg,
				       errmsg_len)) {
		aspath_replace_free(ar);
		return NULL;
	}

	word = rule_word(&rest, &len);
	if (!word)
		return ar;
	if (!aspath_replace_asn(word, len, &ar->configured_asn, "Invalid AS configured value",
				errmsg, errmsg_len)) {
		aspath_replace_free(ar);
		return NULL;
	}
	ar->configured = true;

	word = rule_word(&rest, &len);
	if (word) {
		aspath_replace_refuse(errmsg, errmsg_len,
				      "set as-path replace takes nothing after the AS number: %s",
				      word);
		aspath_replace_free(ar);
		return NULL;
	}
	return ar;
}

bool bgp_route_set_aspath_replace_check(const char *arg, char *errmsg, size_t errmsg_len)
{
	struct aspath_replace *ar = aspath_replace_parse(arg, errmsg, errmsg_len);

	if (!ar)
		return false;
	aspath_replace_free(ar);
	return true;
}

static void *route_aspath_replace_compile(const char *arg)
{
	return aspath_replace_parse(arg, NULL, 0);
}

static void route_aspath_replace_free(void *rule)
{
	aspath_replace_free(rule);
}

static enum route_map_cmd_result_t
route_set_aspath_replace(void *rule, const struct prefix *dummy, void *object)
{
	struct aspath_replace *ar = rule;
	struct aspath *aspath_new;
	struct bgp_path_info *path = object;
	as_t configured_asn;
	struct as_list *aspath_acl = NULL;

	if (path->peer->sort != BGP_PEER_EBGP) {
		zlog_warn(
			"`set as-path replace` is supported only for EBGP peers");
		return RMAP_NOOP;
	}

	if (ar->acl_name) {
		aspath_acl = as_list_lookup(ar->acl_name);
		if (!aspath_acl) {
			zlog_warn("`set as-path replace`, invalid as-path-access-list name: %s",
				  ar->acl_name);
			return RMAP_NOOP;
		}
	}

	if (ar->configured)
		configured_asn = ar->configured_asn;
	else
		configured_asn = path->peer->change_local_as ? path->peer->change_local_as
							     : path->peer->local_as;

	if (path->attr->aspath->refcnt)
		aspath_new = aspath_dup(path->attr->aspath);
	else
		aspath_new = path->attr->aspath;

	if (aspath_acl) {
		path->attr->aspath = aspath_replace_regex_asn(aspath_new,
							      aspath_acl,
							      configured_asn);
	} else if (ar->any) {
		path->attr->aspath =
			aspath_replace_all_asn(aspath_new, configured_asn);
	} else {
		path->attr->aspath = aspath_replace_specific_asn(aspath_new, ar->replace_asn,
								 configured_asn);
	}
	aspath_free(aspath_new);

	return RMAP_OKAY;
}

static const struct route_map_rule_cmd route_set_aspath_replace_cmd = {
	"as-path replace",
	route_set_aspath_replace,
	route_aspath_replace_compile,
	route_aspath_replace_free,
	NULL,
	route_aspath_list_dependency,
};

/* `set community COMMUNITY' */
struct rmap_com_set {
	struct community *com;
	int additive;
	int none;
};

/* For community set mechanism. */
static enum route_map_cmd_result_t
route_set_community(void *rule, const struct prefix *prefix, void *object)
{
	struct rmap_com_set *rcs;
	struct bgp_path_info *path;
	struct attr *attr;
	struct community *new = NULL;
	struct community *old;
	struct community *merge;

	rcs = rule;
	path = object;
	attr = path->attr;
	old = bgp_attr_get_community(attr);

	/* "none" case.  */
	if (rcs->none) {
		bgp_attr_set_community(attr, NULL);
		/* See the longer comment down below. */
		if (old && old->refcnt == 0)
			community_free(&old);
		return RMAP_OKAY;
	}

	/* "additive" case.  */
	if (rcs->additive && old) {
		merge = community_merge(community_dup(old), rcs->com);

		new = community_uniq_sort(merge);
		community_free(&merge);
	} else
		new = community_dup(rcs->com);

	/* HACK: if the old community is not intern'd,
	 * we should free it here, or all reference to it may be
	 * lost.
	 * Really need to cleanup attribute caching sometime.
	 */
	if (old && old->refcnt == 0)
		community_free(&old);

	/* will be interned by caller if required */
	bgp_attr_set_community(attr, new);

	return RMAP_OKAY;
}

/* Compile function for set community. */
static void *route_set_community_compile(const char *arg)
{
	struct rmap_com_set *rcs;
	struct community *com = NULL;
	char *sp;
	int additive = 0;
	int none = 0;

	if (strcmp(arg, "none") == 0)
		none = 1;
	else {
		sp = strstr((char *)arg, "additive");

		if (sp && sp > arg) {
			/* "additive" keyword is included.  */
			additive = 1;
			*(sp - 1) = '\0';
		}

		com = community_str2com(arg);

		if (additive)
			*(sp - 1) = ' ';

		if (!com)
			return NULL;
	}

	rcs = XCALLOC(MTYPE_ROUTE_MAP_COMPILED, sizeof(struct rmap_com_set));
	rcs->com = com;
	rcs->additive = additive;
	rcs->none = none;

	return rcs;
}

/* Free function for set community. */
static void route_set_community_free(void *rule)
{
	struct rmap_com_set *rcs = rule;

	if (rcs->com)
		community_free(&rcs->com);
	XFREE(MTYPE_ROUTE_MAP_COMPILED, rcs);
}

/* Set community rule structure. */
static const struct route_map_rule_cmd route_set_community_cmd = {
	"community",
	route_set_community,
	route_set_community_compile,
	route_set_community_free,
};

/* `set community COMMUNITY' */
struct rmap_lcom_set {
	struct lcommunity *lcom;
	int additive;
	int none;
};

/* For lcommunity set mechanism. */
static enum route_map_cmd_result_t
route_set_lcommunity(void *rule, const struct prefix *prefix, void *object)
{
	struct rmap_lcom_set *rcs;
	struct bgp_path_info *path;
	struct attr *attr;
	struct lcommunity *new = NULL;
	struct lcommunity *old;
	struct lcommunity *merge;

	rcs = rule;
	path = object;
	attr = path->attr;
	old = bgp_attr_get_lcommunity(attr);

	/* "none" case.  */
	if (rcs->none) {
		bgp_attr_set_lcommunity(attr, NULL);

		/* See the longer comment down below. */
		if (old && old->refcnt == 0)
			lcommunity_free(&old);
		return RMAP_OKAY;
	}

	if (rcs->additive && old) {
		merge = lcommunity_merge(lcommunity_dup(old), rcs->lcom);

		new = lcommunity_uniq_sort(merge);
		lcommunity_free(&merge);
	} else
		new = lcommunity_dup(rcs->lcom);

	/* HACK: if the old large-community is not intern'd,
	 * we should free it here, or all reference to it may be
	 * lost.
	 * Really need to cleanup attribute caching sometime.
	 */
	if (old && old->refcnt == 0)
		lcommunity_free(&old);

	/* will be intern()'d or attr_flush()'d by bgp_update_main() */
	bgp_attr_set_lcommunity(attr, new);

	return RMAP_OKAY;
}

/* Compile function for set community. */
static void *route_set_lcommunity_compile(const char *arg)
{
	struct rmap_lcom_set *rcs;
	struct lcommunity *lcom = NULL;
	char *sp;
	int additive = 0;
	int none = 0;

	if (strcmp(arg, "none") == 0)
		none = 1;
	else {
		sp = strstr((char *)arg, "additive");

		if (sp && sp > arg) {
			/* "additive" keyword is included.  */
			additive = 1;
			*(sp - 1) = '\0';
		}

		lcom = lcommunity_str2com(arg);

		if (additive)
			*(sp - 1) = ' ';

		if (!lcom)
			return NULL;
	}

	rcs = XCALLOC(MTYPE_ROUTE_MAP_COMPILED, sizeof(struct rmap_com_set));
	rcs->lcom = lcom;
	rcs->additive = additive;
	rcs->none = none;

	return rcs;
}

/* Free function for set lcommunity. */
static void route_set_lcommunity_free(void *rule)
{
	struct rmap_lcom_set *rcs = rule;

	if (rcs->lcom) {
		lcommunity_free(&rcs->lcom);
	}
	XFREE(MTYPE_ROUTE_MAP_COMPILED, rcs);
}

/* Set community rule structure. */
static const struct route_map_rule_cmd route_set_lcommunity_cmd = {
	"large-community",
	route_set_lcommunity,
	route_set_lcommunity_compile,
	route_set_lcommunity_free,
};

/*
 * The community list a set clause of a community kind names: the first word
 * of its text, as the compile functions below read it ("NAME" for
 * large-comm-list and extended-comm-list, "NAME delete|add|replace" for the
 * three comm-list rules). The route-map depends on the list as `match
 * community` does on its own, so a change of the list makes bgpd evaluate
 * the route-map anew, wherever the map is applied. Without it a list edit
 * changed nothing until some other event evaluated the map. The name is
 * returned as a span of arg: it has no length limit of its own.
 */
static const char *route_comm_list_dependency(const char *arg, size_t *len)
{
	*len = strcspn(arg, " ");
	return arg;
}

static const char *route_set_clist_dependency(const char *arg, size_t *len,
					      route_map_event_t *event)
{
	*event = RMAP_EVENT_CLIST_ADDED;
	return route_comm_list_dependency(arg, len);
}

static const char *route_set_lclist_dependency(const char *arg, size_t *len,
					       route_map_event_t *event)
{
	*event = RMAP_EVENT_LLIST_ADDED;
	return route_comm_list_dependency(arg, len);
}

static const char *route_set_eclist_dependency(const char *arg, size_t *len,
					       route_map_event_t *event)
{
	*event = RMAP_EVENT_ECLIST_ADDED;
	return route_comm_list_dependency(arg, len);
}

/* `set large-comm-list (<1-99>|<100-500>|WORD) delete' */

/* For large community set mechanism. */
static enum route_map_cmd_result_t
route_set_lcommunity_delete(void *rule, const struct prefix *pfx, void *object)
{
	struct community_list *list;
	struct lcommunity *new;
	struct lcommunity *old;
	struct bgp_path_info *path;
	struct rmap_community *rcom = rule;

	if (!rcom)
		return RMAP_OKAY;

	path = object;
	list = community_list_lookup(bgp_clist, rcom->name, rcom->name_hash,
				     LARGE_COMMUNITY_LIST_MASTER);
	old = bgp_attr_get_lcommunity(path->attr);

	if (list && old) {
		new = lcommunity_list_match_delete(lcommunity_dup(old), list);

		/* HACK: if the old community is not intern'd,
		 * we should free it here, or all reference to it may be
		 * lost.
		 * Really need to cleanup attribute caching sometime.
		 */
		if (old->refcnt == 0)
			lcommunity_free(&old);

		if (new->size == 0) {
			bgp_attr_set_lcommunity(path->attr, NULL);
			lcommunity_free(&new);
		} else {
			bgp_attr_set_lcommunity(path->attr, new);
		}
	}

	return RMAP_OKAY;
}

/* Compile function for set lcommunity. */
static void *route_set_lcommunity_delete_compile(const char *arg)
{
	struct rmap_community *rcom;
	char **splits = NULL;
	int num = 0;

	frrstr_split(arg, " ", &splits, &num);

	if (splits == NULL)
		return NULL;

	rcom = XCALLOC(MTYPE_ROUTE_MAP_COMPILED, sizeof(struct rmap_community));
	rcom->name = XSTRDUP(MTYPE_ROUTE_MAP_COMPILED, splits[0]);
	rcom->name_hash = bgp_clist_hash_key(rcom->name);

	for (int i = 0; i < num; i++)
		XFREE(MTYPE_TMP, splits[i]);
	XFREE(MTYPE_TMP, splits);

	return rcom;
}

/* Free function for set lcommunity. */
static void route_set_lcommunity_delete_free(void *rule)
{
	struct rmap_community *rcom = rule;

	XFREE(MTYPE_ROUTE_MAP_COMPILED, rcom->name);
	XFREE(MTYPE_ROUTE_MAP_COMPILED, rcom);
}

/* Set lcommunity rule structure. */
static const struct route_map_rule_cmd route_set_lcommunity_delete_cmd = {
	"large-comm-list",
	route_set_lcommunity_delete,
	route_set_lcommunity_delete_compile,
	route_set_lcommunity_delete_free,
	NULL,
	route_set_lclist_dependency,
};

/* `set comm-list (<1-99>|<100-500>|WORD) delete' */

/* For community set mechanism. */
static enum route_map_cmd_result_t
route_set_community_change(void *rule, const struct prefix *prefix, void *object)
{
	struct community_list *list;
	struct community *merge;
	struct community *new;
	struct community *old;
	struct bgp_path_info *path;
	struct rmap_community *rcom = rule;

	if (!rcom)
		return RMAP_OKAY;

	path = object;
	list = community_list_lookup(bgp_clist, rcom->name, rcom->name_hash,
				     COMMUNITY_LIST_MASTER);
	old = bgp_attr_get_community(path->attr);

	if (!old && rcom->delete)
		return RMAP_OKAY;

	if (!list)
		return RMAP_OKAY;

	if (rcom->delete)
		merge = community_list_match_delete(community_dup(old), list);
	else if (rcom->add && old)
		merge = community_list_add(community_dup(old), list);
	else /* replace case or add without old */
		merge = community_list_add(community_new(), list);

	new = community_uniq_sort(merge);
	community_free(&merge);

	/* HACK: if the old community is not intern'd,
	 * we should free it here, or all reference to it may be
	 * lost.
	 * Really need to cleanup attribute caching sometime.
	 */
	if (old && old->refcnt == 0)
		community_free(&old);

	if (new->size == 0) {
		bgp_attr_set_community(path->attr, NULL);
		community_free(&new);
	} else {
		bgp_attr_set_community(path->attr, new);
	}

	return RMAP_OKAY;
}

/* Compile function for set community. */
static void *route_set_community_change_compile(const char *arg)
{
	struct rmap_community *rcom = NULL;
	char **splits = NULL;
	int num = 0;

	frrstr_split(arg, " ", &splits, &num);

	if (splits && splits[1]) {
		rcom = XCALLOC(MTYPE_ROUTE_MAP_COMPILED, sizeof(struct rmap_community));
		if (strncmp(splits[1], "delete", strlen("delete") + 1) == 0)
			rcom->delete = true;
		else if (strncmp(splits[1], "add", strlen("add") + 1) == 0)
			rcom->add = true;

		rcom->name = XSTRDUP(MTYPE_ROUTE_MAP_COMPILED, splits[0]);
		rcom->name_hash = bgp_clist_hash_key(rcom->name);
	}

	if (splits) {
		for (int i = 0; i < num; i++)
			if (splits[i])
				XFREE(MTYPE_TMP, splits[i]);
		XFREE(MTYPE_TMP, splits);
	}
	return rcom;
}

/* Free function for set community. */
static void route_set_community_change_free(void *rule)
{
	struct rmap_community *rcom = rule;

	XFREE(MTYPE_ROUTE_MAP_COMPILED, rcom->name);
	XFREE(MTYPE_ROUTE_MAP_COMPILED, rcom);
}

/* Set community rule structure. */
static const struct route_map_rule_cmd route_set_community_delete_cmd = {
	"comm-list-delete",
	route_set_community_change,
	route_set_community_change_compile,
	route_set_community_change_free,
	NULL,
	route_set_clist_dependency,
};

static const struct route_map_rule_cmd route_set_community_add_cmd = {
	"comm-list-add",
	route_set_community_change,
	route_set_community_change_compile,
	route_set_community_change_free,
	NULL,
	route_set_clist_dependency,
};

static const struct route_map_rule_cmd route_set_community_replace_cmd = {
	"comm-list-replace",
	route_set_community_change,
	route_set_community_change_compile,
	route_set_community_change_free,
	NULL,
	route_set_clist_dependency,
};

/* `set extcomm-list (<1-99>|<100-500>|WORD) delete' */
static enum route_map_cmd_result_t
route_set_ecommunity_delete(void *rule, const struct prefix *prefix,
			   void *object)
{
	struct community_list *list;
	struct ecommunity *new;
	struct ecommunity *old;
	struct bgp_path_info *path;
	struct rmap_community *rcom = rule;

	if (!rcom)
		return RMAP_OKAY;

	path = object;
	list = community_list_lookup(bgp_clist, rcom->name, rcom->name_hash,
				     EXTCOMMUNITY_LIST_MASTER);
	old = bgp_attr_get_ecommunity(path->attr);
	if (list && old) {
		new = ecommunity_list_match_delete(ecommunity_dup(old), list);

		/* HACK: if the old community is not intern'd,
		 * we should free it here, or all reference to it may be
		 * lost.
		 * Really need to cleanup attribute caching sometime.
		 */
		if (old->refcnt == 0)
			ecommunity_free(&old);

		if (new->size == 0) {
			bgp_attr_set_ecommunity(path->attr, NULL);
			ecommunity_free(&new);
		} else {
			bgp_attr_set_ecommunity(path->attr, new);
		}
	}

	return RMAP_OKAY;
}

static void *route_set_ecommunity_delete_compile(const char *arg)
{
	struct rmap_community *rcom;
	char **splits = NULL;
	int num = 0;

	frrstr_split(arg, " ", &splits, &num);

	rcom = XCALLOC(MTYPE_ROUTE_MAP_COMPILED, sizeof(struct rmap_community));
	rcom->name = XSTRDUP(MTYPE_ROUTE_MAP_COMPILED, splits[0]);
	rcom->name_hash = bgp_clist_hash_key(rcom->name);

	for (int i = 0; i < num; i++)
		XFREE(MTYPE_TMP, splits[i]);
	XFREE(MTYPE_TMP, splits);

	return rcom;
}

static void route_set_ecommunity_delete_free(void *rule)
{
	struct rmap_community *rcom = rule;

	XFREE(MTYPE_ROUTE_MAP_COMPILED, rcom->name);
	XFREE(MTYPE_ROUTE_MAP_COMPILED, rcom);
}

static const struct route_map_rule_cmd route_set_ecommunity_delete_cmd = {
	"extended-comm-list",
	route_set_ecommunity_delete,
	route_set_ecommunity_delete_compile,
	route_set_ecommunity_delete_free,
	NULL,
	route_set_eclist_dependency,
};

/* `set extcommunity rt COMMUNITY' */

struct rmap_ecom_set {
	struct ecommunity *ecom;
	bool none;
};

/* For community set mechanism.  Used by _rt and _soo. */
static enum route_map_cmd_result_t
route_set_ecommunity(void *rule, const struct prefix *prefix, void *object)
{
	struct rmap_ecom_set *rcs;
	struct ecommunity *new_ecom;
	struct ecommunity *old_ecom;
	struct bgp_path_info *path;
	struct attr *attr;

	rcs = rule;
	path = object;
	attr = path->attr;
	old_ecom = bgp_attr_get_ecommunity(attr);

	/* "none": a list not interned is the attribute's, as below */
	if (rcs->none) {
		bgp_attr_set_ecommunity(attr, NULL);
		if (old_ecom && !old_ecom->refcnt)
			ecommunity_free(&old_ecom);
		return RMAP_OKAY;
	}

	if (!rcs->ecom)
		return RMAP_OKAY;

	/* We assume additive for Extended Community. */
	if (old_ecom) {
		new_ecom =
			ecommunity_merge(ecommunity_dup(old_ecom), rcs->ecom);

		/* old_ecom->refcnt = 1 => owned elsewhere, e.g.
		 * bgp_update_receive()
		 *         ->refcnt = 0 => set by a previous route-map
		 * statement */
		if (!old_ecom->refcnt)
			ecommunity_free(&old_ecom);
	} else
		new_ecom = ecommunity_dup(rcs->ecom);

	/* will be intern()'d or attr_flush()'d by bgp_update_main() */
	bgp_attr_set_ecommunity(path->attr, new_ecom);

	return RMAP_OKAY;
}

static void *route_set_ecommunity_none_compile(const char *arg)
{
	struct rmap_ecom_set *rcs;
	bool none = false;

	if (strncmp(arg, "none", 4) == 0)
		none = true;

	rcs = XCALLOC(MTYPE_ROUTE_MAP_COMPILED, sizeof(struct rmap_ecom_set));
	rcs->ecom = NULL;
	rcs->none = none;

	return rcs;
}

static void *route_set_ecommunity_rt_compile(const char *arg)
{
	struct rmap_ecom_set *rcs;
	struct ecommunity *ecom;

	ecom = ecommunity_str2com(arg, ECOMMUNITY_ROUTE_TARGET, 0);
	if (!ecom)
		return NULL;

	rcs = XCALLOC(MTYPE_ROUTE_MAP_COMPILED, sizeof(struct rmap_ecom_set));
	rcs->ecom = ecommunity_intern(ecom);
	rcs->none = false;

	return rcs;
}

/* Free function for set community.  Used by _rt and _soo */
static void route_set_ecommunity_free(void *rule)
{
	struct rmap_ecom_set *rcs = rule;

	if (rcs->ecom)
		ecommunity_unintern(&rcs->ecom);

	XFREE(MTYPE_ROUTE_MAP_COMPILED, rcs);
}

static const struct route_map_rule_cmd route_set_ecommunity_none_cmd = {
	"extcommunity",
	route_set_ecommunity,
	route_set_ecommunity_none_compile,
	route_set_ecommunity_free,
};

/* Set community rule structure. */
static const struct route_map_rule_cmd route_set_ecommunity_rt_cmd = {
	"extcommunity rt",
	route_set_ecommunity,
	route_set_ecommunity_rt_compile,
	route_set_ecommunity_free,
};

/* `set extcommunity soo COMMUNITY' */

/* Compile function for set community. */
static void *route_set_ecommunity_soo_compile(const char *arg)
{
	struct rmap_ecom_set *rcs;
	struct ecommunity *ecom;

	ecom = ecommunity_str2com(arg, ECOMMUNITY_SITE_ORIGIN, 0);
	if (!ecom)
		return NULL;

	rcs = XCALLOC(MTYPE_ROUTE_MAP_COMPILED, sizeof(struct rmap_ecom_set));
	rcs->ecom = ecommunity_intern(ecom);
	rcs->none = false;

	return rcs;
}

/* Set community rule structure. */
static const struct route_map_rule_cmd route_set_ecommunity_soo_cmd = {
	"extcommunity soo",
	route_set_ecommunity,
	route_set_ecommunity_soo_compile,
	route_set_ecommunity_free,
};

static void *route_set_ecommunity_nt_compile(const char *arg)
{
	struct rmap_ecom_set *rcs;
	struct ecommunity *ecom;

	ecom = ecommunity_str2com(arg, ECOMMUNITY_NODE_TARGET, 0);
	if (!ecom)
		return NULL;

	rcs = XCALLOC(MTYPE_ROUTE_MAP_COMPILED, sizeof(struct rmap_ecom_set));
	rcs->ecom = ecommunity_intern(ecom);
	rcs->none = false;

	return rcs;
}

static const struct route_map_rule_cmd route_set_ecommunity_nt_cmd = {
	"extcommunity nt",
	route_set_ecommunity,
	route_set_ecommunity_nt_compile,
	route_set_ecommunity_free,
};

/* `set extcommunity bandwidth' */

struct rmap_ecomm_lb_set {
	uint8_t lb_type;
#define RMAP_ECOMM_LB_SET_VALUE 1
#define RMAP_ECOMM_LB_SET_CUMUL 2
#define RMAP_ECOMM_LB_SET_NUM_MPATH 3
	bool non_trans;
	uint64_t bw;
};

static enum route_map_cmd_result_t
route_set_ecommunity_lb(void *rule, const struct prefix *prefix, void *object)
{
	struct rmap_ecomm_lb_set *rels = rule;
	struct bgp_path_info *path;
	struct peer *peer;
	struct ecommunity ecom_lb = {0};
	uint64_t bw_bytes = 0;
	uint16_t mpath_count = 0;
	struct ecommunity *new_ecom;
	struct ecommunity *old_ecom;
	as_t as;

	path = object;
	peer = path->peer;
	if (!peer || !peer->bgp)
		return RMAP_ERROR;

	/* Build link bandwidth extended community. The 2-byte (classic)
	 * encoding below falls back to BGP_AS_TRANS for a 4-byte AS; the
	 * extended (4-byte) encoding has no such limit and must use the
	 * real AS. Use confederation ID if configured and sending to
	 * external eBGP peer, similar to AS_PATH handling. When route-map
	 * is applied at origination (network command), peer is peer_self.
	 * The AS number set here will be replaced later in
	 * subgroup_announce_check() based on the actual destination peer.
	 */
	as = bgp_local_as_for_peer(peer);
	if (rels->lb_type == RMAP_ECOMM_LB_SET_VALUE) {
		bw_bytes = (rels->bw * 1000 * 1000) / 8;
	} else if (rels->lb_type == RMAP_ECOMM_LB_SET_CUMUL) {
		/* process this only for the best path. */
		if (!bgp_path_is_selected(path))
			return RMAP_OKAY;

		bw_bytes = bgp_path_info_mpath_cumbw(path->net);
		if (!bw_bytes)
			return RMAP_OKAY;

	} else if (rels->lb_type == RMAP_ECOMM_LB_SET_NUM_MPATH) {

		/* process this only for the best path. */
		if (!bgp_path_is_selected(path))
			return RMAP_OKAY;

		bw_bytes = (peer->bgp->lb_ref_bw * 1000 * 1000) / 8;
		mpath_count = bgp_path_info_mpath_count(path->net);
		bw_bytes *= mpath_count;
	}

	if (CHECK_FLAG(peer->flags, PEER_FLAG_EXTENDED_LINK_BANDWIDTH)) {
		struct ecommunity_val_ipv6 lb_eval;

		encode_lb_extended_extcomm(as, bw_bytes, rels->non_trans,
					   &lb_eval);

		old_ecom = bgp_attr_get_ipv6_ecommunity(path->attr);
		if (old_ecom) {
			new_ecom = ecommunity_dup(old_ecom);
			ecommunity_add_val_ipv6(new_ecom, &lb_eval, true, true);
			if (!old_ecom->refcnt)
				ecommunity_free(&old_ecom);
		} else {
			ecom_lb.size = 1;
			ecom_lb.unit_size = IPV6_ECOMMUNITY_SIZE;
			ecom_lb.disable_ieee_floating = false;
			ecom_lb.val = (uint8_t *)lb_eval.val;
			new_ecom = ecommunity_dup(&ecom_lb);
		}

		bgp_attr_set_ipv6_ecommunity(path->attr, new_ecom);
	} else {
		struct ecommunity_val lb_eval;

		encode_lb_extcomm(as > BGP_AS_MAX ? BGP_AS_TRANS : as, bw_bytes,
				  rels->non_trans, &lb_eval,
				  CHECK_FLAG(peer->flags,
					     PEER_FLAG_DISABLE_LINK_BW_ENCODING_IEEE));

		old_ecom = bgp_attr_get_ecommunity(path->attr);
		if (old_ecom) {
			new_ecom = ecommunity_dup(old_ecom);
			new_ecom->disable_ieee_floating =
				CHECK_FLAG(peer->flags, PEER_FLAG_DISABLE_LINK_BW_ENCODING_IEEE);
			ecommunity_add_val(new_ecom, &lb_eval, true, true);
			if (!old_ecom->refcnt)
				ecommunity_free(&old_ecom);
		} else {
			ecom_lb.size = 1;
			ecom_lb.unit_size = ECOMMUNITY_SIZE;
			ecom_lb.disable_ieee_floating =
				CHECK_FLAG(peer->flags, PEER_FLAG_DISABLE_LINK_BW_ENCODING_IEEE);
			ecom_lb.val = (uint8_t *)lb_eval.val;
			new_ecom = ecommunity_dup(&ecom_lb);
		}

		bgp_attr_set_ecommunity(path->attr, new_ecom);
	}

	/* Mark that route-map has set link bandwidth; used in attribute
	 * setting decisions.
	 */
	SET_FLAG(path->attr->rmap_change_flags, BATTR_RMAP_LINK_BW_SET);

	return RMAP_OKAY;
}

static void *route_set_ecommunity_lb_compile(const char *arg)
{
	struct rmap_ecomm_lb_set *rels;
	uint8_t lb_type;
	uint64_t bw = 0;
	char bw_str[40] = {0};
	const char *p, *str;
	bool non_trans = false;

	str = (char *)arg;
	p = strchr(arg, ' ');
	if (p) {
		size_t len = p - arg;

		/* a word that does not fit is no bandwidth: it is not copied */
		if (len >= sizeof(bw_str))
			return NULL;
		memcpy(bw_str, arg, len);
		non_trans = true;
		str = bw_str;
	}

	if (strcmp(str, "cumulative") == 0)
		lb_type = RMAP_ECOMM_LB_SET_CUMUL;
	else if (strcmp(str, "num-multipaths") == 0)
		lb_type = RMAP_ECOMM_LB_SET_NUM_MPATH;
	else {
		char *end = NULL;

		bw = strtoul(str, &end, 10);
		if (*end != '\0')
			return NULL;
		lb_type = RMAP_ECOMM_LB_SET_VALUE;
	}

	rels = XCALLOC(MTYPE_ROUTE_MAP_COMPILED,
		       sizeof(struct rmap_ecomm_lb_set));
	rels->lb_type = lb_type;
	rels->bw = bw;
	rels->non_trans = non_trans;

	return rels;
}

static enum route_map_cmd_result_t
route_set_ecommunity_color(void *rule, const struct prefix *prefix,
			   void *object)
{
	route_set_ecommunity(rule, prefix, object);

	return RMAP_OKAY;
}

static void *route_set_ecommunity_color_compile(const char *arg)
{
	struct rmap_ecom_set *rcs;
	struct ecommunity *ecom;

	ecom = ecommunity_str2com(arg, ECOMMUNITY_COLOR, 0);
	if (!ecom)
		return NULL;

	rcs = XCALLOC(MTYPE_ROUTE_MAP_COMPILED, sizeof(struct rmap_ecom_set));
	rcs->ecom = ecommunity_intern(ecom);
	rcs->none = false;

	return rcs;
}

static const struct route_map_rule_cmd route_set_ecommunity_color_cmd = {
	"extcommunity color",
	route_set_ecommunity_color,
	route_set_ecommunity_color_compile,
	route_set_ecommunity_free,
};

static void route_set_ecommunity_lb_free(void *rule)
{
	XFREE(MTYPE_ROUTE_MAP_COMPILED, rule);
}

/* Set community rule structure. */
struct route_map_rule_cmd route_set_ecommunity_lb_cmd = {
	"extcommunity bandwidth",
	route_set_ecommunity_lb,
	route_set_ecommunity_lb_compile,
	route_set_ecommunity_lb_free,
};

/* `set origin ORIGIN' */

/* For origin set. */
static enum route_map_cmd_result_t
route_set_origin(void *rule, const struct prefix *prefix, void *object)
{
	uint8_t *origin;
	struct bgp_path_info *path;

	origin = rule;
	path = object;

	path->attr->origin = *origin;

	return RMAP_OKAY;
}

/* Compile function for origin set. */
static void *route_set_origin_compile(const char *arg)
{
	uint8_t *origin;

	origin = XMALLOC(MTYPE_ROUTE_MAP_COMPILED, sizeof(uint8_t));

	if (strcmp(arg, "igp") == 0)
		*origin = BGP_ORIGIN_IGP;
	else if (strcmp(arg, "egp") == 0)
		*origin = BGP_ORIGIN_EGP;
	else
		*origin = BGP_ORIGIN_INCOMPLETE;

	return origin;
}

/* Compile function for origin set. */
static void route_set_origin_free(void *rule)
{
	XFREE(MTYPE_ROUTE_MAP_COMPILED, rule);
}

/* Set origin rule structure. */
static const struct route_map_rule_cmd route_set_origin_cmd = {
	"origin",
	route_set_origin,
	route_set_origin_compile,
	route_set_origin_free,
};

/* `set atomic-aggregate' */

/* For atomic aggregate set. */
static enum route_map_cmd_result_t
route_set_atomic_aggregate(void *rule, const struct prefix *pfx, void *object)
{
	struct bgp_path_info *path;

	path = object;
	bgp_attr_set(path->attr, BGP_ATTR_ATOMIC_AGGREGATE);

	return RMAP_OKAY;
}

/* Compile function for atomic aggregate. */
static void *route_set_atomic_aggregate_compile(const char *arg)
{
	return (void *)1;
}

/* Compile function for atomic aggregate. */
static void route_set_atomic_aggregate_free(void *rule)
{
	return;
}

/* Set atomic aggregate rule structure. */
static const struct route_map_rule_cmd route_set_atomic_aggregate_cmd = {
	"atomic-aggregate",
	route_set_atomic_aggregate,
	route_set_atomic_aggregate_compile,
	route_set_atomic_aggregate_free,
};

/* AIGP TLV Metric */
static enum route_map_cmd_result_t
route_set_aigp_metric(void *rule, const struct prefix *pfx, void *object)
{
	const char *aigp_metric = rule;
	struct bgp_path_info *path = object;
	uint64_t aigp;

	/* Note: the metric is stored as MED for a locally redistributed. */
	if (strmatch(aigp_metric, "igp-metric"))
		aigp = path->nexthop ? path->nexthop->metric : path->attr->med;
	else if (aigp_metric[0] == '+') {
		if (!bgp_attr_exists(path->attr, BGP_ATTR_AIGP))
			return RMAP_OKAY;
		aigp = bgp_aigp_metric_add(bgp_attr_get_aigp_metric(path->attr),
					   strtoul(aigp_metric + 1, NULL, 10));
	} else
		aigp = strtoul(aigp_metric, NULL, 10);

	bgp_attr_set_aigp_metric(path->attr, aigp);

	return RMAP_OKAY;
}

static void *route_set_aigp_metric_compile(const char *arg)
{
	return XSTRDUP(MTYPE_ROUTE_MAP_COMPILED, arg);
}

static void route_set_aigp_metric_free(void *rule)
{
	XFREE(MTYPE_ROUTE_MAP_COMPILED, rule);
}

static const struct route_map_rule_cmd route_set_aigp_metric_cmd = {
	"aigp-metric",
	route_set_aigp_metric,
	route_set_aigp_metric_compile,
	route_set_aigp_metric_free,
};

/* `set aggregator as AS A.B.C.D' */
struct aggregator {
	as_t as;
	struct in_addr address;
};

static enum route_map_cmd_result_t
route_set_aggregator_as(void *rule, const struct prefix *prefix, void *object)
{
	struct bgp_path_info *path;
	struct aggregator *aggregator;

	path = object;
	aggregator = rule;

	path->attr->aggregator_as = aggregator->as;
	path->attr->aggregator_addr = aggregator->address;
	bgp_attr_set(path->attr, BGP_ATTR_AGGREGATOR);

	return RMAP_OKAY;
}

static void *route_set_aggregator_as_compile(const char *arg)
{
	struct aggregator *aggregator;
	const char *rest = arg;
	const char *word;
	size_t len;
	char address[20];
	int ret;

	aggregator =
		XCALLOC(MTYPE_ROUTE_MAP_COMPILED, sizeof(struct aggregator));
	/*
	 * A word too long for its buffer is refused, not cut: a cut AS number
	 * left its rest to be read as the address.
	 */
	word = rule_word(&rest, &len);
	if (!word || !rule_word_asn(word, len, &aggregator->as)) {
		XFREE(MTYPE_ROUTE_MAP_COMPILED, aggregator);
		return NULL;
	}

	word = rule_word(&rest, &len);
	if (!word || len >= sizeof(address)) {
		XFREE(MTYPE_ROUTE_MAP_COMPILED, aggregator);
		return NULL;
	}
	memcpy(address, word, len);
	address[len] = '\0';

	ret = inet_aton(address, &aggregator->address);
	if (ret == 0) {
		XFREE(MTYPE_ROUTE_MAP_COMPILED, aggregator);
		return NULL;
	}
	return aggregator;
}

static void route_set_aggregator_as_free(void *rule)
{
	XFREE(MTYPE_ROUTE_MAP_COMPILED, rule);
}

static const struct route_map_rule_cmd route_set_aggregator_as_cmd = {
	"aggregator as",
	route_set_aggregator_as,
	route_set_aggregator_as_compile,
	route_set_aggregator_as_free,
};

/* Set tag to object. object must be pointer to struct bgp_path_info */
static enum route_map_cmd_result_t
route_set_tag(void *rule, const struct prefix *prefix, void *object)
{
	route_tag_t *tag;
	struct bgp_path_info *path;

	tag = rule;
	path = object;

	/* Set tag value */
	path->attr->tag = *tag;

	return RMAP_OKAY;
}

/* Route map commands for tag set. */
static const struct route_map_rule_cmd route_set_tag_cmd = {
	"tag",
	route_set_tag,
	route_map_rule_tag_compile,
	route_map_rule_tag_free,
};

/* Set label-index to object. object must be pointer to struct bgp_path_info */
static enum route_map_cmd_result_t
route_set_label_index(void *rule, const struct prefix *prefix, void *object)
{
	struct rmap_value *rv;
	struct bgp_path_info *path;
	uint32_t label_index;

	/* Fetch routemap's rule information. */
	rv = rule;
	path = object;

	/* Set label-index value. */
	label_index = rv->value;
	if (label_index) {
		path->attr->label_index = label_index;
		bgp_attr_set(path->attr, BGP_ATTR_PREFIX_SID);
	}

	return RMAP_OKAY;
}

/* Route map commands for label-index set. */
static const struct route_map_rule_cmd route_set_label_index_cmd = {
	"label-index",
	route_set_label_index,
	route_value_compile,
	route_value_free,
};

/* `match ipv6 address IP_ACCESS_LIST' */

static enum route_map_cmd_result_t
route_match_ipv6_address(void *rule, const struct prefix *prefix, void *object)
{
	struct access_list *alist;

	if (prefix->family == AF_INET6) {
		alist = access_list_lookup(AFI_IP6, (char *)rule);
		if (alist == NULL) {
			if (unlikely(CHECK_FLAG(rmap_debug,
						DEBUG_ROUTEMAP_DETAIL)))
				zlog_debug(
					"%s: Access-List Specified: %s does not exist defaulting to NO_MATCH",
					__func__, (char *)rule);

			return RMAP_NOMATCH;
		}

		return (access_list_apply(alist, prefix) == FILTER_DENY
				? RMAP_NOMATCH
				: RMAP_MATCH);
	}
	return RMAP_NOMATCH;
}

static void *route_match_ipv6_address_compile(const char *arg)
{
	struct access_list *alist;

	alist = access_list_lookup(AFI_IP6, arg);
	if (!alist)
		zlog_warn(
			"Access List specified %s does not exist yet, default will be NO_MATCH until it is created",
			arg);

	return XSTRDUP(MTYPE_ROUTE_MAP_COMPILED, arg);
}

static void route_match_ipv6_address_free(void *rule)
{
	XFREE(MTYPE_ROUTE_MAP_COMPILED, rule);
}

/* Route map commands for ip address matching. */
static const struct route_map_rule_cmd route_match_ipv6_address_cmd = {
	"ipv6 address",
	route_match_ipv6_address,
	route_match_ipv6_address_compile,
	route_match_ipv6_address_free
};

/* `match ipv6 next-hop ACCESSLIST6_NAME' */
static enum route_map_cmd_result_t
route_match_ipv6_next_hop(void *rule, const struct prefix *prefix, void *object)
{
	struct bgp_path_info *path;
	struct access_list *alist;
	struct prefix_ipv6 p;

	if (prefix->family == AF_INET6) {
		path = object;
		p.family = AF_INET6;
		p.prefix = path->attr->mp_nexthop_global;
		p.prefixlen = IPV6_MAX_BITLEN;

		alist = access_list_lookup(AFI_IP6, (char *)rule);
		if (!alist) {
			if (unlikely(CHECK_FLAG(rmap_debug,
						DEBUG_ROUTEMAP_DETAIL)))
				zlog_debug(
					"%s: Access-List Specified: %s does not exist defaulting to NO_MATCH",
					__func__, (char *)rule);

			return RMAP_NOMATCH;
		}

		if (access_list_apply(alist, &p) == FILTER_PERMIT)
			return RMAP_MATCH;

		if (path->attr->mp_nexthop_len
		    == BGP_ATTR_NHLEN_IPV6_GLOBAL_AND_LL) {
			p.prefix = path->attr->mp_nexthop_local;
			if (access_list_apply(alist, &p) == FILTER_PERMIT)
				return RMAP_MATCH;
		}
	}

	return RMAP_NOMATCH;
}

static void *route_match_ipv6_next_hop_compile(const char *arg)
{
	return XSTRDUP(MTYPE_ROUTE_MAP_COMPILED, arg);
}

static void route_match_ipv6_next_hop_free(void *rule)
{
	XFREE(MTYPE_ROUTE_MAP_COMPILED, rule);
}

static const struct route_map_rule_cmd route_match_ipv6_next_hop_cmd = {
	"ipv6 next-hop",
	route_match_ipv6_next_hop,
	route_match_ipv6_next_hop_compile,
	route_match_ipv6_next_hop_free
};

/* `match ipv6 next-hop IP_ADDRESS' */

static enum route_map_cmd_result_t
route_match_ipv6_next_hop_address(void *rule, const struct prefix *prefix,
				  void *object)
{
	struct in6_addr *addr = rule;
	struct bgp_path_info *path;

	path = object;

	if (IPV6_ADDR_SAME(&path->attr->mp_nexthop_global, addr))
		return RMAP_MATCH;

	if (path->attr->mp_nexthop_len == BGP_ATTR_NHLEN_IPV6_GLOBAL_AND_LL
	    && IPV6_ADDR_SAME(&path->attr->mp_nexthop_local, rule))
		return RMAP_MATCH;

	return RMAP_NOMATCH;
}

static void *route_match_ipv6_next_hop_address_compile(const char *arg)
{
	struct in6_addr *address;
	int ret;

	address = XMALLOC(MTYPE_ROUTE_MAP_COMPILED, sizeof(struct in6_addr));

	ret = inet_pton(AF_INET6, arg, address);
	if (!ret) {
		XFREE(MTYPE_ROUTE_MAP_COMPILED, address);
		return NULL;
	}

	return address;
}

static void route_match_ipv6_next_hop_address_free(void *rule)
{
	XFREE(MTYPE_ROUTE_MAP_COMPILED, rule);
}

static const struct route_map_rule_cmd route_match_ipv6_next_hop_address_cmd = {
	"ipv6 next-hop address",
	route_match_ipv6_next_hop_address,
	route_match_ipv6_next_hop_address_compile,
	route_match_ipv6_next_hop_address_free
};

/* `match ip next-hop address IP_ADDRESS' */

static enum route_map_cmd_result_t
route_match_ipv4_next_hop(void *rule, const struct prefix *prefix, void *object)
{
	struct in_addr *addr = rule;
	struct bgp_path_info *path;

	path = object;

	if (path->attr->nexthop.s_addr == addr->s_addr
	    || (path->attr->mp_nexthop_len == BGP_ATTR_NHLEN_IPV4
		&& IPV4_ADDR_SAME(&path->attr->mp_nexthop_global_in, addr)))
		return RMAP_MATCH;

	return RMAP_NOMATCH;
}

static void *route_match_ipv4_next_hop_compile(const char *arg)
{
	struct in_addr *address;
	int ret;

	address = XMALLOC(MTYPE_ROUTE_MAP_COMPILED, sizeof(struct in_addr));

	ret = inet_pton(AF_INET, arg, address);
	if (!ret) {
		XFREE(MTYPE_ROUTE_MAP_COMPILED, address);
		return NULL;
	}

	return address;
}

static void route_match_ipv4_next_hop_free(void *rule)
{
	XFREE(MTYPE_ROUTE_MAP_COMPILED, rule);
}

static const struct route_map_rule_cmd route_match_ipv4_next_hop_cmd = {
	"ip next-hop address",
	route_match_ipv4_next_hop,
	route_match_ipv4_next_hop_compile,
	route_match_ipv4_next_hop_free
};

/* `match ipv6 address prefix-list PREFIX_LIST' */

static enum route_map_cmd_result_t
route_match_ipv6_address_prefix_list(void *rule, const struct prefix *prefix,
				     void *object)
{
	return route_match_address_prefix_list(rule, AFI_IP6, prefix, object);
}

static void *route_match_ipv6_address_prefix_list_compile(const char *arg)
{
	return XSTRDUP(MTYPE_ROUTE_MAP_COMPILED, arg);
}

static void route_match_ipv6_address_prefix_list_free(void *rule)
{
	XFREE(MTYPE_ROUTE_MAP_COMPILED, rule);
}

static const struct route_map_rule_cmd
		route_match_ipv6_address_prefix_list_cmd = {
	"ipv6 address prefix-list",
	route_match_ipv6_address_prefix_list,
	route_match_ipv6_address_prefix_list_compile,
	route_match_ipv6_address_prefix_list_free
};

/* `match ipv6 next-hop type <TYPE>' */

static enum route_map_cmd_result_t
route_match_ipv6_next_hop_type(void *rule, const struct prefix *prefix,
			       void *object)
{
	struct bgp_path_info *path;
	struct in6_addr *addr = rule;

	if (prefix->family == AF_INET6) {
		path = (struct bgp_path_info *)object;
		if (!path)
			return RMAP_NOMATCH;

		if (IPV6_ADDR_SAME(&path->attr->mp_nexthop_global, addr)
		    && !path->attr->nh_ifindex)
			return RMAP_MATCH;
	}

	return RMAP_NOMATCH;
}

static void *route_match_ipv6_next_hop_type_compile(const char *arg)
{
	struct in6_addr *address;
	int ret;

	address = XMALLOC(MTYPE_ROUTE_MAP_COMPILED, sizeof(struct in6_addr));

	ret = inet_pton(AF_INET6, "::0", address);
	if (!ret) {
		XFREE(MTYPE_ROUTE_MAP_COMPILED, address);
		return NULL;
	}

	return address;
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

/* `set ipv6 nexthop global IP_ADDRESS' */

/* Set nexthop to object.  object must be pointer to struct attr. */
static enum route_map_cmd_result_t
route_set_ipv6_nexthop_global(void *rule, const struct prefix *p, void *object)
{
	struct in6_addr *address;
	struct bgp_path_info *path;

	/* Fetch routemap's rule information. */
	address = rule;
	path = object;

	/* Set next hop value. */
	path->attr->mp_nexthop_global = *address;

	/* Set nexthop length. */
	if (path->attr->mp_nexthop_len == 0)
		path->attr->mp_nexthop_len = BGP_ATTR_NHLEN_IPV6_GLOBAL;

	SET_FLAG(path->attr->rmap_change_flags,
		 BATTR_RMAP_IPV6_GLOBAL_NHOP_CHANGED);

	return RMAP_OKAY;
}

/* Route map `ip next-hop' compile function.  Given string is converted
   to struct in_addr structure. */
static void *route_set_ipv6_nexthop_global_compile(const char *arg)
{
	int ret;
	struct in6_addr *address;

	address = XMALLOC(MTYPE_ROUTE_MAP_COMPILED, sizeof(struct in6_addr));

	ret = inet_pton(AF_INET6, arg, address);

	if (ret == 0) {
		XFREE(MTYPE_ROUTE_MAP_COMPILED, address);
		return NULL;
	}

	return address;
}

/* Free route map's compiled `ip next-hop' value. */
static void route_set_ipv6_nexthop_global_free(void *rule)
{
	XFREE(MTYPE_ROUTE_MAP_COMPILED, rule);
}

/* Route map commands for ip nexthop set. */
static const struct route_map_rule_cmd
		route_set_ipv6_nexthop_global_cmd = {
	"ipv6 next-hop global",
	route_set_ipv6_nexthop_global,
	route_set_ipv6_nexthop_global_compile,
	route_set_ipv6_nexthop_global_free
};

/* Set next-hop preference value. */
static enum route_map_cmd_result_t
route_set_ipv6_nexthop_prefer_global(void *rule, const struct prefix *prefix,
				     void *object)
{
	struct bgp_path_info *path;
	struct peer *peer;

	/* Fetch routemap's rule information. */
	path = object;
	peer = path->peer;

	if (CHECK_FLAG(peer->rmap_type, PEER_RMAP_TYPE_IN)) {
		/* Set next hop preference to global */
		SET_FLAG(path->attr->nh_flags, BGP_ATTR_NH_MP_PREFER_GLOBAL);
		SET_FLAG(path->attr->rmap_change_flags,
			 BATTR_RMAP_IPV6_PREFER_GLOBAL_CHANGED);
	} else {
		UNSET_FLAG(path->attr->nh_flags, BGP_ATTR_NH_MP_PREFER_GLOBAL);
		SET_FLAG(path->attr->rmap_change_flags,
			 BATTR_RMAP_IPV6_PREFER_GLOBAL_CHANGED);
	}

	return RMAP_OKAY;
}

static void *route_set_ipv6_nexthop_prefer_global_compile(const char *arg)
{
	int *rins = NULL;

	rins = XCALLOC(MTYPE_ROUTE_MAP_COMPILED, sizeof(int));
	*rins = 1;

	return rins;
}

/* Free route map's compiled `ip next-hop' value. */
static void route_set_ipv6_nexthop_prefer_global_free(void *rule)
{
	XFREE(MTYPE_ROUTE_MAP_COMPILED, rule);
}

/* Route map commands for ip nexthop set preferred. */
static const struct route_map_rule_cmd
		route_set_ipv6_nexthop_prefer_global_cmd = {
	"ipv6 next-hop prefer-global",
	route_set_ipv6_nexthop_prefer_global,
	route_set_ipv6_nexthop_prefer_global_compile,
	route_set_ipv6_nexthop_prefer_global_free
};

/* `set ipv6 nexthop local IP_ADDRESS' */

/* Set nexthop to object.  object must be pointer to struct attr. */
static enum route_map_cmd_result_t
route_set_ipv6_nexthop_local(void *rule, const struct prefix *p, void *object)
{
	struct in6_addr *address;
	struct bgp_path_info *path;
	struct bgp_dest *dest;
	struct bgp_table *table = NULL;

	/* Fetch routemap's rule information. */
	address = rule;
	path = object;
	dest = path->net;

	if (!dest)
		return RMAP_OKAY;

	table = bgp_dest_table(dest);
	if (!table)
		return RMAP_OKAY;

	/* Set next hop value. */
	path->attr->mp_nexthop_local = *address;

	/* Set nexthop length. */
	if (table->safi == SAFI_MPLS_VPN || table->safi == SAFI_ENCAP ||
	    table->safi == SAFI_EVPN)
		path->attr->mp_nexthop_len = BGP_ATTR_NHLEN_VPNV6_GLOBAL_AND_LL;
	else
		path->attr->mp_nexthop_len = BGP_ATTR_NHLEN_IPV6_GLOBAL_AND_LL;

	SET_FLAG(path->attr->rmap_change_flags,
		 BATTR_RMAP_IPV6_LL_NHOP_CHANGED);

	return RMAP_OKAY;
}

/* Route map `ip nexthop' compile function.  Given string is converted
   to struct in_addr structure. */
static void *route_set_ipv6_nexthop_local_compile(const char *arg)
{
	int ret;
	struct in6_addr *address;

	address = XMALLOC(MTYPE_ROUTE_MAP_COMPILED, sizeof(struct in6_addr));

	ret = inet_pton(AF_INET6, arg, address);

	if (ret == 0) {
		XFREE(MTYPE_ROUTE_MAP_COMPILED, address);
		return NULL;
	}

	return address;
}

/* Free route map's compiled `ip nexthop' value. */
static void route_set_ipv6_nexthop_local_free(void *rule)
{
	XFREE(MTYPE_ROUTE_MAP_COMPILED, rule);
}

/* Route map commands for ip nexthop set. */
static const struct route_map_rule_cmd
		route_set_ipv6_nexthop_local_cmd = {
	"ipv6 next-hop local",
	route_set_ipv6_nexthop_local,
	route_set_ipv6_nexthop_local_compile,
	route_set_ipv6_nexthop_local_free
};

/* `set ipv6 nexthop peer-address' */

/* Set nexthop to object.  object must be pointer to struct attr. */
static enum route_map_cmd_result_t
route_set_ipv6_nexthop_peer(void *rule, const struct prefix *pfx, void *object)
{
	struct in6_addr peer_address;
	struct bgp_path_info *path;
	struct peer *peer;

	/* Fetch routemap's rule information. */
	path = object;
	peer = path->peer;

	if ((CHECK_FLAG(peer->rmap_type, PEER_RMAP_TYPE_IN)) && peer->connection->su_remote &&
	    sockunion_family(peer->connection->su_remote) == AF_INET6) {
		peer_address = peer->connection->su_remote->sin6.sin6_addr;
		/* Set next hop value and length in attribute. */
		if (IN6_IS_ADDR_LINKLOCAL(&peer_address)) {
			path->attr->mp_nexthop_local = peer_address;
			if (path->attr->mp_nexthop_len
			    != BGP_ATTR_NHLEN_IPV6_GLOBAL_AND_LL)
				path->attr->mp_nexthop_len =
					BGP_ATTR_NHLEN_IPV6_GLOBAL_AND_LL;
		} else {
			path->attr->mp_nexthop_global = peer_address;
			if (path->attr->mp_nexthop_len == 0)
				path->attr->mp_nexthop_len =
					BGP_ATTR_NHLEN_IPV6_GLOBAL;
		}
	} else if (CHECK_FLAG(peer->rmap_type, PEER_RMAP_TYPE_OUT)) {
		/* The next hop value will be set as part of packet
		 * rewrite.
		 * Set the flags here to indicate that rewrite needs to
		 * be done.
		 * Also, clear the value - we clear both global and
		 * link-local
		 * nexthops, whether we send one or both is determined
		 * elsewhere.
		 */
		SET_FLAG(path->attr->rmap_change_flags,
			 BATTR_RMAP_NEXTHOP_PEER_ADDRESS);
		/* clear next hop value. */
		memset(&(path->attr->mp_nexthop_global), 0,
		       sizeof(struct in6_addr));
		memset(&(path->attr->mp_nexthop_local), 0,
		       sizeof(struct in6_addr));
	}

	return RMAP_OKAY;
}

/* Route map `ip next-hop' compile function.  Given string is converted
   to struct in_addr structure. */
static void *route_set_ipv6_nexthop_peer_compile(const char *arg)
{
	int *rins = NULL;

	rins = XCALLOC(MTYPE_ROUTE_MAP_COMPILED, sizeof(int));
	*rins = 1;

	return rins;
}

/* Free route map's compiled `ip next-hop' value. */
static void route_set_ipv6_nexthop_peer_free(void *rule)
{
	XFREE(MTYPE_ROUTE_MAP_COMPILED, rule);
}

/* Route map commands for ip nexthop set. */
static const struct route_map_rule_cmd route_set_ipv6_nexthop_peer_cmd = {
	"ipv6 next-hop peer-address",
	route_set_ipv6_nexthop_peer,
	route_set_ipv6_nexthop_peer_compile,
	route_set_ipv6_nexthop_peer_free
};

/* `set ipv4 vpn next-hop A.B.C.D' */

static enum route_map_cmd_result_t
route_set_vpnv4_nexthop(void *rule, const struct prefix *prefix, void *object)
{
	struct in_addr *address;
	struct bgp_path_info *path;

	/* Fetch routemap's rule information. */
	address = rule;
	path = object;

	/* Set next hop value. */
	path->attr->mp_nexthop_global_in = *address;
	path->attr->mp_nexthop_len = BGP_ATTR_NHLEN_IPV4;

	SET_FLAG(path->attr->rmap_change_flags, BATTR_RMAP_VPNV4_NHOP_CHANGED);

	return RMAP_OKAY;
}

static void *route_set_vpnv4_nexthop_compile(const char *arg)
{
	int ret;
	struct in_addr *address;

	address = XMALLOC(MTYPE_ROUTE_MAP_COMPILED, sizeof(struct in_addr));

	ret = inet_aton(arg, address);

	if (ret == 0) {
		XFREE(MTYPE_ROUTE_MAP_COMPILED, address);
		return NULL;
	}

	return address;
}

/* `set ipv6 vpn next-hop A.B.C.D' */

static enum route_map_cmd_result_t
route_set_vpnv6_nexthop(void *rule, const struct prefix *prefix, void *object)
{
	struct in6_addr *address;
	struct bgp_path_info *path;

	/* Fetch routemap's rule information. */
	address = rule;
	path = object;

	/* Set next hop value. */
	memcpy(&path->attr->mp_nexthop_global, address,
	       sizeof(struct in6_addr));
	path->attr->mp_nexthop_len = BGP_ATTR_NHLEN_VPNV6_GLOBAL;

	SET_FLAG(path->attr->rmap_change_flags,
		 BATTR_RMAP_VPNV6_GLOBAL_NHOP_CHANGED);

	return RMAP_OKAY;
}

static void *route_set_vpnv6_nexthop_compile(const char *arg)
{
	int ret;
	struct in6_addr *address;

	address = XMALLOC(MTYPE_ROUTE_MAP_COMPILED, sizeof(struct in6_addr));
	ret = inet_pton(AF_INET6, arg, address);

	if (ret == 0) {
		XFREE(MTYPE_ROUTE_MAP_COMPILED, address);
		return NULL;
	}

	return address;
}

static void route_set_vpn_nexthop_free(void *rule)
{
	XFREE(MTYPE_ROUTE_MAP_COMPILED, rule);
}

/* Route map commands for ipv4 next-hop set. */
static const struct route_map_rule_cmd route_set_vpnv4_nexthop_cmd = {
	"ipv4 vpn next-hop",
	route_set_vpnv4_nexthop,
	route_set_vpnv4_nexthop_compile,
	route_set_vpn_nexthop_free
};

/* Route map commands for ipv6 next-hop set. */
static const struct route_map_rule_cmd route_set_vpnv6_nexthop_cmd = {
	"ipv6 vpn next-hop",
	route_set_vpnv6_nexthop,
	route_set_vpnv6_nexthop_compile,
	route_set_vpn_nexthop_free
};

/* `set originator-id' */

/* For origin set. */
static enum route_map_cmd_result_t
route_set_originator_id(void *rule, const struct prefix *prefix, void *object)
{
	struct in_addr *address;
	struct bgp_path_info *path;

	address = rule;
	path = object;

	bgp_attr_set(path->attr, BGP_ATTR_ORIGINATOR_ID);
	path->attr->originator_id = *address;

	return RMAP_OKAY;
}

/* Compile function for originator-id set. */
static void *route_set_originator_id_compile(const char *arg)
{
	int ret;
	struct in_addr *address;

	address = XMALLOC(MTYPE_ROUTE_MAP_COMPILED, sizeof(struct in_addr));

	ret = inet_aton(arg, address);

	if (ret == 0) {
		XFREE(MTYPE_ROUTE_MAP_COMPILED, address);
		return NULL;
	}

	return address;
}

/* Compile function for originator_id set. */
static void route_set_originator_id_free(void *rule)
{
	XFREE(MTYPE_ROUTE_MAP_COMPILED, rule);
}

/* Set originator-id rule structure. */
static const struct route_map_rule_cmd route_set_originator_id_cmd = {
	"originator-id",
	route_set_originator_id,
	route_set_originator_id_compile,
	route_set_originator_id_free,
};

static enum route_map_cmd_result_t
route_match_rpki_extcommunity(void *rule, const struct prefix *prefix,
			      void *object)
{
	struct bgp_path_info *path;
	struct ecommunity *ecomm;
	struct ecommunity_val *ecomm_val;
	enum rpki_states *rpki_status = rule;
	enum rpki_states ecomm_rpki_status = RPKI_NOT_BEING_USED;

	path = object;

	ecomm = bgp_attr_get_ecommunity(path->attr);
	if (!ecomm)
		return RMAP_NOMATCH;

	ecomm_val = ecommunity_lookup(ecomm, ECOMMUNITY_ENCODE_OPAQUE_NON_TRANS,
				      ECOMMUNITY_ORIGIN_VALIDATION_STATE);
	if (!ecomm_val)
		return RMAP_NOMATCH;

	/* The Origin Validation State is encoded in the last octet of
	 * the extended community.
	 */
	switch (ecomm_val->val[7]) {
	case ECOMMUNITY_ORIGIN_VALIDATION_STATE_VALID:
		ecomm_rpki_status = RPKI_VALID;
		break;
	case ECOMMUNITY_ORIGIN_VALIDATION_STATE_NOTFOUND:
		ecomm_rpki_status = RPKI_NOTFOUND;
		break;
	case ECOMMUNITY_ORIGIN_VALIDATION_STATE_INVALID:
		ecomm_rpki_status = RPKI_INVALID;
		break;
	case ECOMMUNITY_ORIGIN_VALIDATION_STATE_NOTUSED:
		break;
	}

	if (ecomm_rpki_status == *rpki_status)
		return RMAP_MATCH;

	return RMAP_NOMATCH;
}

static void *route_match_extcommunity_compile(const char *arg)
{
	int *rpki_status;

	rpki_status = XMALLOC(MTYPE_ROUTE_MAP_COMPILED, sizeof(int));

	if (strcmp(arg, "valid") == 0)
		*rpki_status = RPKI_VALID;
	else if (strcmp(arg, "invalid") == 0)
		*rpki_status = RPKI_INVALID;
	else
		*rpki_status = RPKI_NOTFOUND;

	return rpki_status;
}

static const struct route_map_rule_cmd route_match_rpki_extcommunity_cmd = {
	"rpki-extcommunity",
	route_match_rpki_extcommunity,
	route_match_extcommunity_compile,
	route_value_free
};

static enum route_map_cmd_result_t
route_match_vpn_dataplane(void *rule, const struct prefix *prefix, void *object)
{
	struct bgp_path_info *path_vpn;
	bgp_encap_types *bgp_encap_type = rule;
	struct bgp_dest *dest;
	struct bgp_table *table = NULL;

	/* Fetch routemap's rule information. */
	path_vpn = object;
	dest = path_vpn->net;

	assert(path_vpn->attr);

	if (dest)
		table = bgp_dest_table(dest);

	if (!table || table->safi == SAFI_UNICAST)
		/* applied to unicast packet, find out the path_vpn origin. XXX */
		return RMAP_OKAY;

	/* for L2VPN */
	if (table->safi == SAFI_EVPN) {
		if (path_vpn->attr->encap_tunneltype == *bgp_encap_type)
			return RMAP_MATCH;
		return RMAP_NOMATCH;
	}
	/* for L3VPN */
	if (*bgp_encap_type == BGP_ENCAP_TYPE_MPLS &&
	    bgp_mplsvpn_path_uses_valid_mpls_label(path_vpn))
		return RMAP_MATCH;

	if (*bgp_encap_type == BGP_ENCAP_TYPE_SRV6 &&
	    (bgp_attr_get_srv6_l3service(path_vpn->attr) || bgp_attr_get_srv6_vpn(path_vpn->attr)))
		return RMAP_MATCH;

	return RMAP_NOMATCH;
}

static void *route_match_vpn_dataplane_compile(const char *arg)
{
	uint16_t *tunnel_type;

	tunnel_type = XCALLOC(MTYPE_ROUTE_MAP_COMPILED, sizeof(uint32_t));

	if (strmatch(arg, "vxlan"))
		*tunnel_type = BGP_ENCAP_TYPE_VXLAN;
	else if (strmatch(arg, "mpls"))
		*tunnel_type = BGP_ENCAP_TYPE_MPLS;
	else if (strmatch(arg, "srv6"))
		*tunnel_type = BGP_ENCAP_TYPE_SRV6;

	return tunnel_type;
}

static const struct route_map_rule_cmd route_match_vpn_dataplane_cmd = {
	"vpn dataplane", route_match_vpn_dataplane, route_match_vpn_dataplane_compile,
	route_value_free
};

/*
 * This is the workhorse routine for processing in/out routemap
 * modifications.
 */
static void bgp_route_map_process_peer(const char *rmap_name,
				       struct route_map *map, struct peer *peer,
				       int afi, int safi, int route_update)
{
	struct bgp_filter *filter;

	if (!peer || !rmap_name)
		return;

	filter = &peer->filter[afi][safi];
	/*
	 * in is for non-route-server clients,
	 * out is for all peers
	 */
	if (filter->map[RMAP_IN].name
	    && (strcmp(rmap_name, filter->map[RMAP_IN].name) == 0)) {
		route_map_binding_resolve(&filter->map[RMAP_IN].map, map);

		/*
		 * the inbound replay of the peer, inside the hold of the commit
		 * that changed the map (planned there, once)
		 */
		if (route_update)
			peer_on_policy_change(peer, afi, safi, 0);
	}

	/*
	 * For outbound, unsuppress and default-originate map change (content or
	 * map created), merely update the "config" here, the actual route
	 * announcement happens at the group level.
	 */
	if (filter->map[RMAP_OUT].name
	    && (strcmp(rmap_name, filter->map[RMAP_OUT].name) == 0))
		route_map_binding_resolve(&filter->map[RMAP_OUT].map, map);

	if (filter->usmap.name && (strcmp(rmap_name, filter->usmap.name) == 0))
		route_map_binding_resolve(&filter->usmap.map, map);

	/*
	 * A change of the advertise-map or the condition map is one of the
	 * family's conditional configuration, for the scanner; the conditional
	 * advertisement is sent again at once, as the other outbound bindings
	 */
	if ((filter->advmap.aname && strcmp(rmap_name, filter->advmap.aname) == 0) ||
	    (filter->advmap.cname && strcmp(rmap_name, filter->advmap.cname) == 0)) {
		if (filter->advmap.aname && strcmp(rmap_name, filter->advmap.aname) == 0)
			route_map_binding_resolve(&filter->advmap.amap, map);
		if (filter->advmap.cname && strcmp(rmap_name, filter->advmap.cname) == 0)
			filter->advmap.cmap = map;
		peer->advmap_config_change[afi][safi] = true;
		if (route_update)
			peer_on_policy_change(peer, afi, safi, 1);
	}

	if (peer->default_rmap[afi][safi].name
	    && (strcmp(rmap_name, peer->default_rmap[afi][safi].name) == 0))
		route_map_binding_resolve(&peer->default_rmap[afi][safi].map, map);

	/*
	 * Update allowas-in route-map cache; replayed inbound, as for the
	 * inbound map
	 */
	if (peer->allowas_in_rmap[afi][safi].name &&
	    (strcmp(rmap_name, peer->allowas_in_rmap[afi][safi].name) == 0)) {
		peer->allowas_in_rmap[afi][safi].rmap = map;
		if (route_update)
			peer_on_policy_change(peer, afi, safi, 0);
	}
}

static void bgp_route_map_update_peer_group(const char *rmap_name,
					    struct route_map *map,
					    struct bgp *bgp)
{
	struct peer_group *group;
	struct listnode *node, *nnode;
	struct bgp_filter *filter;
	int afi, safi;
	int direct;

	if (!bgp)
		return;

	/* All the peers have been updated correctly already. This is
	 * just updating the placeholder data. No real update required.
	 */
	for (ALL_LIST_ELEMENTS(bgp->group, node, nnode, group)) {
		FOREACH_AFI_SAFI (afi, safi) {
			filter = &group->conf->filter[afi][safi];

			for (direct = RMAP_IN; direct < RMAP_MAX; direct++) {
				if ((filter->map[direct].name)
				    && (strcmp(rmap_name,
					       filter->map[direct].name)
					== 0))
					route_map_binding_resolve(&filter->map[direct].map, map);
			}

			if (group->conf->default_rmap[afi][safi].name &&
			    strmatch(group->conf->default_rmap[afi][safi].name, rmap_name))
				route_map_binding_resolve(&group->conf->default_rmap[afi][safi].map,
							  map);

			if (filter->usmap.name
			    && (strcmp(rmap_name, filter->usmap.name) == 0))
				route_map_binding_resolve(&filter->usmap.map, map);

			if (filter->advmap.aname &&
			    (strcmp(rmap_name, filter->advmap.aname) == 0))
				route_map_binding_resolve(&filter->advmap.amap, map);

			if (filter->advmap.cname &&
			    (strcmp(rmap_name, filter->advmap.cname) == 0))
				filter->advmap.cmap = map;

			/* Update allowas-in route-map cache for peer-group */
			if (group->conf->allowas_in_rmap[afi][safi].name &&
			    (strcmp(rmap_name, group->conf->allowas_in_rmap[afi][safi].name) == 0)) {
				struct peer *member;
				struct listnode *m_node, *m_nnode;

				group->conf->allowas_in_rmap[afi][safi].rmap = map;

				/*
				 * Refresh the cached map pointer on every
				 * peer-group member that inherits the same
				 * allowas-in route-map name, so a route-map
				 * rename/recreate is reflected immediately
				 * without waiting for a session reset.
				 */
				for (ALL_LIST_ELEMENTS(group->peer, m_node, m_nnode, member)) {
					if (member->allowas_in_rmap[afi][safi].name &&
					    strcmp(rmap_name,
						   member->allowas_in_rmap[afi][safi].name) == 0)
						member->allowas_in_rmap[afi][safi].rmap = map;
				}
			}
		}
	}
}

/*
 * The network of dest (a node of a static_routes table that holds a
 * bgp_static) follows the route-map rmap_name: its pointer is bound to map
 * (NULL when the map is gone, the network then is denied) and, with
 * route_update, the network is evaluated anew.
 */
static void bgp_route_map_process_static(struct bgp *bgp, const char *rmap_name,
					 struct route_map *map, struct bgp_dest *dest, afi_t afi,
					 safi_t safi, bool route_update)
{
	struct bgp_static *bgp_static = bgp_dest_get_bgp_static_info(dest);
	const struct prefix *p;

	if (!bgp_static || !bgp_static->rmap.name || strcmp(rmap_name, bgp_static->rmap.name) != 0)
		return;

	route_map_binding_resolve(&bgp_static->rmap.map, map);

	if (!route_update || bgp_static->backdoor)
		return;

	p = bgp_dest_get_prefix(dest);
	if (bgp_debug_zebra(p))
		zlog_debug("Processing route_map %s(%s:%s) update on static route %pFX", rmap_name,
			   afi2str(afi), safi2str(safi), p);
	bgp_static_update(bgp, p, bgp_static, afi, safi);
}

/*
 * Every network of bgp that names rmap_name follows it, in every family.
 * The networks of a VPN, ENCAP or EVPN family sit one level down, in a
 * table per RD in an RD root (bgp_static_add() walks them the same
 * way); each holds its own RD for bgp_static_update(). A walk that
 * read only the one-level tables of the families that update the FIB
 * would leave a VPN or EVPN network with the map it had when it was
 * configured (none, if the map came later: denied for good), never
 * evaluated again on a change of its map or of a list the map names.
 */
static void bgp_route_map_process_statics(struct bgp *bgp, const char *rmap_name,
					  struct route_map *map, afi_t afi, safi_t safi,
					  bool route_update)
{
	struct bgp_rib_iter it;
	struct bgp_dest *dest;

	for (dest = bgp_rib_first(&it, bgp->static_routes[afi][safi]); dest;
	     dest = bgp_rib_next(&it))
		bgp_route_map_process_static(bgp, rmap_name, map, dest, afi, safi, route_update);
}

/*
 * Note that if an extreme number (tens of thousands) of route-maps are in use
 * and if bgp has an extreme number of peers, network statements, etc then this
 * function can consume a lot of cycles. This is due to this function being
 * called for each route-map and within this function we walk the list of peers,
 * network statements, etc looking to see if they use this route-map.
 */
static void bgp_route_map_process_update(struct bgp *bgp, const char *rmap_name,
					 bool route_update)
{
	int i;
	bool matched;
	afi_t afi;
	safi_t safi;
	struct peer *peer;
	struct bgp_dest *bn;
	struct bgp_aggregate *aggregate;
	struct listnode *node, *nnode;
	struct route_map *map;
	char buf[INET6_ADDRSTRLEN];

	map = route_map_lookup_by_name(rmap_name);

	for (ALL_LIST_ELEMENTS(bgp->peer, node, nnode, peer)) {

		/* Ignore dummy peer-group structure */
		if (CHECK_FLAG(peer->sflags, PEER_STATUS_GROUP))
			continue;

		FOREACH_AFI_SAFI (afi, safi) {
			/* process in/out/import/export/default-orig
			 * route-maps */
			bgp_route_map_process_peer(rmap_name, map, peer, afi,
						   safi, route_update);
		}
	}

	/* for outbound/default-orig route-maps, process for groups */
	update_group_policy_update(bgp, BGP_POLICY_ROUTE_MAP, rmap_name,
				   route_update, 0);

	/* update peer-group config (template) */
	bgp_route_map_update_peer_group(rmap_name, map, bgp);

	/* For network route-map updates, in every family. */
	FOREACH_AFI_SAFI (afi, safi)
		bgp_route_map_process_statics(bgp, rmap_name, map, afi, safi, route_update);

	FOREACH_AFI_SAFI (afi, safi) {
		/* For table route-map updates. */
		if (!bgp_fibupd_safi(safi))
			continue;

		if (bgp->table_map[afi][safi].name
		    && (strcmp(rmap_name, bgp->table_map[afi][safi].name)
			== 0)) {
			route_map_binding_resolve(&bgp->table_map[afi][safi].map, map);

			if (BGP_DEBUG(zebra, ZEBRA))
				zlog_debug(
					"Processing route_map %s(%s:%s) update on table map",
					rmap_name, afi2str(afi),
					safi2str(safi));
			if (route_update)
				bgp_zebra_announce_table(bgp, afi, safi);
		}

		/* For aggregate-address route-map updates. */
		for (bn = bgp_table_top(bgp->aggregate[afi][safi]); bn;
		     bn = bgp_route_next(bn)) {
			aggregate = bgp_dest_get_bgp_aggregate_info(bn);
			if (!aggregate)
				continue;

			matched = false;

			/* Update suppress map pointer. */
			if (aggregate->suppress_map_name
			    && strmatch(aggregate->suppress_map_name,
					rmap_name)) {
				route_map_binding_resolve(&aggregate->suppress_map, map);

				bgp_aggregate_toggle_suppressed(
					aggregate, bgp, bgp_dest_get_prefix(bn),
					afi, safi, false);

				matched = true;
			}

			if (aggregate->rmap.name
			    && strmatch(rmap_name, aggregate->rmap.name)) {
				route_map_binding_resolve(&aggregate->rmap.map, map);

				matched = true;
			}

			if (matched && route_update) {
				const struct prefix *bn_p =
					bgp_dest_get_prefix(bn);

				if (bgp_debug_zebra(bn_p))
					zlog_debug(
						"Processing route_map %s(%s:%s) update on aggregate-address route %s",
						rmap_name, afi2str(afi),
						safi2str(safi),
						inet_ntop(bn_p->family,
							  &bn_p->u.prefix, buf,
							  sizeof(buf)));
				(void)bgp_aggregate_route(bgp, bn_p, afi, safi,
							  aggregate);
			}
		}
	}

	/* For redistribute route-map updates. */
	for (afi = AFI_IP; afi < AFI_MAX; afi++)
		for (i = 0; i < ZEBRA_ROUTE_MAX; i++) {
			struct list *red_list;
			struct bgp_redist *red;

			red_list = bgp->redist[afi][i];
			if (!red_list)
				continue;

			for (ALL_LIST_ELEMENTS_RO(red_list, node, red)) {
				if (!red->rmap.name
				    || (strcmp(rmap_name, red->rmap.name) != 0))
					continue;

				route_map_binding_resolve(&red->rmap.map, map);

				if (!route_update)
					continue;

				if (BGP_DEBUG(zebra, ZEBRA))
					zlog_debug(
						"Processing route_map %s(%s:%s) update on redistributed routes",
						rmap_name, afi2str(afi),
						safi2str(safi));

				bgp_redistribute_resend(bgp, afi, i,
							red->instance);
			}
		}

	/* the route-map of the SID export of a family */
	for (afi = AFI_IP; afi < AFI_MAX; afi++)
		if (bgp->srv6_unicast[afi].rmap_name &&
		    strmatch(rmap_name, bgp->srv6_unicast[afi].rmap_name))
			route_map_binding_resolve(&bgp->srv6_unicast[afi].rmap, map);

	/* for type5 command route-maps */
	FOREACH_AFI_SAFI (afi, safi) {
		if (!bgp->adv_cmd_rmap[afi][safi].name
		    || strcmp(rmap_name, bgp->adv_cmd_rmap[afi][safi].name)
			       != 0)
			continue;

		route_map_binding_resolve(&bgp->adv_cmd_rmap[afi][safi].map, map);

		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug(
				"Processing route_map %s(%s:%s) update on advertise type5 route command",
				rmap_name, afi2str(afi), safi2str(safi));

		if (route_update && (advertise_type5_routes_bestpath(bgp, afi, safi) ||
				     advertise_type5_routes_multipath(bgp, afi, safi))) {
			bgp_evpn_withdraw_type5_routes(bgp, afi, safi);
			bgp_evpn_advertise_type5_routes(bgp, afi, safi);
		}
	}
}

/*
 * A map changed. Its hooks run inside the commit that changed it
 * (bgp_model_transaction_applied()): every user of the map takes it at
 * once, under the hold of the commit.
 */
static void bgp_route_map_changed(const char *rmap_name)
{
	struct listnode *node, *nnode;
	struct bgp *bgp;

	for (ALL_LIST_ELEMENTS(bm->bgp, node, nnode, bgp))
		bgp_route_map_process_update(bgp, rmap_name, true);
	vpn_policy_routemap_event(rmap_name);
}

static void bgp_route_map_add(const char *rmap_name)
{
	bgp_route_map_changed(rmap_name);
	route_map_notify_dependencies(rmap_name, RMAP_EVENT_MATCH_ADDED);
}

static void bgp_route_map_delete(const char *rmap_name)
{
	bgp_route_map_changed(rmap_name);
	route_map_notify_dependencies(rmap_name, RMAP_EVENT_MATCH_DELETED);
}

bool bgp_route_map_has_extcommunity_rt(const struct route_map *map)
{
	struct route_map_index *index = NULL;
	struct route_map_rule *set = NULL;

	assert(map);

	for (index = map->head; index; index = index->next) {
		for (set = index->set_list.head; set; set = set->next) {
			if (set->cmd && set->cmd->str &&
			    (strmatch(set->cmd->str, "extcommunity rt") ||
			     strmatch(set->cmd->str, "extended-comm-list")))
				return true;
		}
	}
	return false;
}

static void bgp_route_map_event(const char *rmap_name)
{
	bgp_route_map_changed(rmap_name);
	route_map_notify_dependencies(rmap_name, RMAP_EVENT_MATCH_ADDED);
}

/* Initialization of route map. */
void bgp_route_map_init(void)
{
	/* mgmtd owns the route-maps: no commands for them */
	route_map_init_new(true);

	route_map_add_hook(bgp_route_map_add);
	route_map_delete_hook(bgp_route_map_delete);
	route_map_event_hook(bgp_route_map_event);

	route_map_match_interface_hook(generic_match_add);
	route_map_no_match_interface_hook(generic_match_delete);

	route_map_match_ip_address_hook(generic_match_add);
	route_map_no_match_ip_address_hook(generic_match_delete);

	route_map_match_ip_address_prefix_list_hook(generic_match_add);
	route_map_no_match_ip_address_prefix_list_hook(generic_match_delete);

	route_map_match_ip_next_hop_hook(generic_match_add);
	route_map_no_match_ip_next_hop_hook(generic_match_delete);

	route_map_match_ipv6_next_hop_hook(generic_match_add);
	route_map_no_match_ipv6_next_hop_hook(generic_match_delete);

	route_map_match_ip_next_hop_prefix_list_hook(generic_match_add);
	route_map_no_match_ip_next_hop_prefix_list_hook(generic_match_delete);

	route_map_match_ip_next_hop_type_hook(generic_match_add);
	route_map_no_match_ip_next_hop_type_hook(generic_match_delete);

	route_map_match_ipv6_address_hook(generic_match_add);
	route_map_no_match_ipv6_address_hook(generic_match_delete);

	route_map_match_ipv6_address_prefix_list_hook(generic_match_add);
	route_map_no_match_ipv6_address_prefix_list_hook(generic_match_delete);

	route_map_match_ipv6_next_hop_type_hook(generic_match_add);
	route_map_no_match_ipv6_next_hop_type_hook(generic_match_delete);

	route_map_match_ipv6_next_hop_prefix_list_hook(generic_match_add);
	route_map_no_match_ipv6_next_hop_prefix_list_hook(generic_match_delete);

	route_map_match_metric_hook(generic_match_add);
	route_map_no_match_metric_hook(generic_match_delete);

	route_map_match_tag_hook(generic_match_add);
	route_map_no_match_tag_hook(generic_match_delete);

	route_map_set_srte_color_hook(generic_set_add);
	route_map_no_set_srte_color_hook(generic_set_delete);

	route_map_set_ip_nexthop_hook(generic_set_add);
	route_map_no_set_ip_nexthop_hook(generic_set_delete);

	route_map_set_ipv6_nexthop_local_hook(generic_set_add);
	route_map_no_set_ipv6_nexthop_local_hook(generic_set_delete);

	route_map_set_metric_hook(generic_set_add);
	route_map_no_set_metric_hook(generic_set_delete);

	route_map_set_tag_hook(generic_set_add);
	route_map_no_set_tag_hook(generic_set_delete);

	route_map_install_match(&route_match_peer_cmd);
	route_map_install_match(&route_match_src_peer_cmd);
	route_map_install_match(&route_match_alias_cmd);
	route_map_install_match(&route_match_local_pref_cmd);
#ifdef HAVE_SCRIPTING
	route_map_install_match(&route_match_script_cmd);
#endif
	route_map_install_match(&route_match_ip_address_cmd);
	route_map_install_match(&route_match_ip_next_hop_cmd);
	route_map_install_match(&route_match_ip_route_source_cmd);
	route_map_install_match(&route_match_ip_address_prefix_list_cmd);
	route_map_install_match(&route_match_ip_next_hop_prefix_list_cmd);
	route_map_install_match(&route_match_ip_next_hop_type_cmd);
	route_map_install_match(&route_match_source_protocol_cmd);
	route_map_install_match(&route_match_ip_route_source_prefix_list_cmd);
	route_map_install_match(&route_match_aspath_cmd);
	route_map_install_match(&route_match_aspath_count_cmd);
	route_map_install_match(&route_match_community_cmd);
	route_map_install_match(&route_match_lcommunity_cmd);
	route_map_install_match(&route_match_ecommunity_cmd);
	route_map_install_match(&route_match_local_pref_cmd);
	route_map_install_match(&route_match_metric_cmd);
	route_map_install_match(&route_match_origin_cmd);
	route_map_install_match(&route_match_probability_cmd);
	route_map_install_match(&route_match_interface_cmd);
	route_map_install_match(&route_match_tag_cmd);
	route_map_install_match(&route_match_mac_address_cmd);
	route_map_install_match(&route_match_evpn_vni_cmd);
	route_map_install_match(&route_match_evpn_l2vni_cmd);
	route_map_install_match(&route_match_evpn_l3vni_cmd);
	route_map_install_match(&route_match_evpn_rt2_mpls_label1_cmd);
	route_map_install_match(&route_match_evpn_rt2_mpls_label2_cmd);
	route_map_install_match(&route_match_evpn_rt5_mpls_label_cmd);
	route_map_install_match(&route_match_evpn_route_type_cmd);
	route_map_install_match(&route_match_evpn_rd_cmd);
	route_map_install_match(&route_match_community_limit_cmd);
	route_map_install_match(&route_match_extcommunity_limit_cmd);
	route_map_install_match(&route_match_evpn_default_route_cmd);
	route_map_install_match(&route_match_vrl_source_vrf_cmd);

	route_map_install_set(&route_set_evpn_gateway_ip_ipv4_cmd);
	route_map_install_set(&route_set_evpn_gateway_ip_ipv6_cmd);
	route_map_install_set(&route_set_evpn_router_mac_cmd);
	route_map_install_set(&route_set_evpn_l2vni_cmd);
	route_map_install_set(&route_set_evpn_l3vni_cmd);
	route_map_install_set(&route_set_evpn_rt2_mpls_label1_cmd);
	route_map_install_set(&route_set_evpn_rt2_mpls_label2_cmd);
	route_map_install_set(&route_set_evpn_rt5_mpls_label_cmd);
	route_map_install_set(&route_set_table_id_cmd);
	route_map_install_set(&route_set_srte_color_cmd);
	route_map_install_set(&route_set_ip_nexthop_cmd);
	route_map_install_set(&route_set_local_pref_cmd);
	route_map_install_set(&route_set_weight_cmd);
	route_map_install_set(&route_set_label_index_cmd);
	route_map_install_set(&route_set_metric_cmd);
	route_map_install_set(&route_set_distance_cmd);
	route_map_install_set(&route_set_aspath_prepend_cmd);
	route_map_install_set(&route_set_aspath_exclude_cmd);
	route_map_install_set(&route_set_aspath_replace_cmd);
	route_map_install_set(&route_set_origin_cmd);
	route_map_install_set(&route_set_atomic_aggregate_cmd);
	route_map_install_set(&route_set_aigp_metric_cmd);
	route_map_install_set(&route_set_aggregator_as_cmd);
	route_map_install_set(&route_set_community_cmd);
	route_map_install_set(&route_set_community_delete_cmd);
	route_map_install_set(&route_set_community_add_cmd);
	route_map_install_set(&route_set_community_replace_cmd);
	route_map_install_set(&route_set_ecommunity_delete_cmd);
	route_map_install_set(&route_set_lcommunity_cmd);
	route_map_install_set(&route_set_lcommunity_delete_cmd);
	route_map_install_set(&route_set_vpnv4_nexthop_cmd);
	route_map_install_set(&route_set_vpnv6_nexthop_cmd);
	route_map_install_set(&route_set_originator_id_cmd);
	route_map_install_set(&route_set_ecommunity_rt_cmd);
	route_map_install_set(&route_set_ecommunity_nt_cmd);
	route_map_install_set(&route_set_ecommunity_soo_cmd);
	route_map_install_set(&route_set_ecommunity_lb_cmd);
	route_map_install_set(&route_set_ecommunity_color_cmd);
	route_map_install_set(&route_set_ecommunity_none_cmd);
	route_map_install_set(&route_set_tag_cmd);
	route_map_install_set(&route_set_label_index_cmd);
	route_map_install_set(&route_set_l3vpn_nexthop_encapsulation_cmd);

	route_map_install_match(&route_match_ipv6_address_cmd);
	route_map_install_match(&route_match_ipv6_next_hop_cmd);
	route_map_install_match(&route_match_ipv6_next_hop_address_cmd);
	route_map_install_match(&route_match_ipv6_next_hop_prefix_list_cmd);
	route_map_install_match(&route_match_ipv4_next_hop_cmd);
	route_map_install_match(&route_match_ipv6_address_prefix_list_cmd);
	route_map_install_match(&route_match_ipv6_next_hop_type_cmd);
	route_map_install_set(&route_set_ipv6_nexthop_global_cmd);
	route_map_install_set(&route_set_ipv6_nexthop_prefer_global_cmd);
	route_map_install_set(&route_set_ipv6_nexthop_local_cmd);
	route_map_install_set(&route_set_ipv6_nexthop_peer_cmd);
	route_map_install_match(&route_match_rpki_extcommunity_cmd);
	route_map_install_match(&route_match_vpn_dataplane_cmd);
}

void bgp_route_map_terminate(void)
{
	/* ToDo: Cleanup all the used memory */
	route_map_finish();
}
