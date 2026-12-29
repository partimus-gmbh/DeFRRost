// SPDX-License-Identifier: GPL-2.0-or-later
/* Route map function.
 * Copyright (C) 1998, 1999 Kunihiro Ishiguro
 */

#include <zebra.h>

#include "linklist.h"
#include "memory.h"
#include "command.h"
#include "vector.h"
#include "prefix.h"
#include "vty.h"
#include "routemap.h"
#include "routemap_walk.h"
#include "filter.h"
#include "plist.h"
#include "plist_int.h"
#include "routemap_clauses.h"
#include "command.h"
#include "log.h"
#include "hash.h"
#include "libfrr.h"
#include "lib_errors.h"
#include "table.h"
#include "json.h"
#include "jhash.h"
#include "policy_hold.h"
#include "policy_hold_engines.h"

#include "lib/routemap_clippy.c"

DEFINE_MTYPE_STATIC(LIB, ROUTE_MAP, "Route map");
DEFINE_MTYPE(LIB, ROUTE_MAP_NAME, "Route map name");
DEFINE_MTYPE_STATIC(LIB, ROUTE_MAP_INDEX, "Route map index");
DEFINE_MTYPE(LIB, ROUTE_MAP_RULE, "Route map rule");
DEFINE_MTYPE_STATIC(LIB, ROUTE_MAP_RULE_STR, "Route map rule str");
DEFINE_MTYPE(LIB, ROUTE_MAP_COMPILED, "Route map compiled");
DEFINE_MTYPE_STATIC(LIB, ROUTE_MAP_DEP, "Route map dependency");
DEFINE_MTYPE_STATIC(LIB, ROUTE_MAP_DEP_DATA, "Route map dependency data");

DEFINE_QOBJ_TYPE(route_map_index);
DEFINE_QOBJ_TYPE(route_map);

static int rmap_cmd_name_cmp(const struct route_map_rule_cmd_proxy *a,
			     const struct route_map_rule_cmd_proxy *b)
{
	return strcmp(a->cmd->str, b->cmd->str);
}

static uint32_t rmap_cmd_name_hash(const struct route_map_rule_cmd_proxy *item)
{
	return jhash(item->cmd->str, strlen(item->cmd->str), 0xbfd69320);
}

DECLARE_HASH(rmap_cmd_name, struct route_map_rule_cmd_proxy, itm,
	     rmap_cmd_name_cmp, rmap_cmd_name_hash);

static struct rmap_cmd_name_head rmap_match_cmds[1] = {
	INIT_HASH(rmap_match_cmds[0]),
};
static struct rmap_cmd_name_head rmap_set_cmds[1] = {
	INIT_HASH(rmap_set_cmds[0]),
};

static struct hash *route_map_get_dep_hash(route_map_event_t event);

struct route_map_match_set_hooks rmap_match_set_hook;

/* match interface */
void route_map_match_interface_hook(int (*func)(
	struct route_map_index *index, const char *command,
	const char *arg, route_map_event_t type,
	char *errmsg, size_t errmsg_len))
{
	rmap_match_set_hook.match_interface = func;
}

/* no match interface */
void route_map_no_match_interface_hook(int (*func)(
	struct route_map_index *index, const char *command,
	const char *arg, route_map_event_t type,
	char *errmsg, size_t errmsg_len))
{
	rmap_match_set_hook.no_match_interface = func;
}

/* match ip address */
void route_map_match_ip_address_hook(int (*func)(
	struct route_map_index *index, const char *command,
	const char *arg, route_map_event_t type,
	char *errmsg, size_t errmsg_len))
{
	rmap_match_set_hook.match_ip_address = func;
}

/* no match ip address */
void route_map_no_match_ip_address_hook(int (*func)(
	struct route_map_index *index, const char *command,
	const char *arg, route_map_event_t type,
	char *errmsg, size_t errmsg_len))
{
	rmap_match_set_hook.no_match_ip_address = func;
}

/* match ip address prefix list */
void route_map_match_ip_address_prefix_list_hook(int (*func)(
	struct route_map_index *index, const char *command,
	const char *arg, route_map_event_t type,
	char *errmsg, size_t errmsg_len))
{
	rmap_match_set_hook.match_ip_address_prefix_list = func;
}

/* no match ip address prefix list */
void route_map_no_match_ip_address_prefix_list_hook(int (*func)(
	struct route_map_index *index, const char *command,
	const char *arg, route_map_event_t type,
	char *errmsg, size_t errmsg_len))
{
	rmap_match_set_hook.no_match_ip_address_prefix_list = func;
}

/* match ip next hop */
void route_map_match_ip_next_hop_hook(int (*func)(
	struct route_map_index *index, const char *command,
	const char *arg, route_map_event_t type,
	char *errmsg, size_t errmsg_len))
{
	rmap_match_set_hook.match_ip_next_hop = func;
}

/* no match ip next hop */
void route_map_no_match_ip_next_hop_hook(int (*func)(
	struct route_map_index *index, const char *command,
	const char *arg, route_map_event_t type,
	char *errmsg, size_t errmsg_len))
{
	rmap_match_set_hook.no_match_ip_next_hop = func;
}

/* match ipv6 next-hop */
void route_map_match_ipv6_next_hop_hook(int (*func)(
	struct route_map_index *index, const char *command, const char *arg,
	route_map_event_t type, char *errmsg, size_t errmsg_len))
{
	rmap_match_set_hook.match_ipv6_next_hop = func;
}

/* no match ipv6 next-hop */
void route_map_no_match_ipv6_next_hop_hook(int (*func)(
	struct route_map_index *index, const char *command, const char *arg,
	route_map_event_t type, char *errmsg, size_t errmsg_len))
{
	rmap_match_set_hook.no_match_ipv6_next_hop = func;
}

/* match ip next hop prefix list */
void route_map_match_ip_next_hop_prefix_list_hook(int (*func)(
	struct route_map_index *index, const char *command,
	const char *arg, route_map_event_t type,
	char *errmsg, size_t errmsg_len))
{
	rmap_match_set_hook.match_ip_next_hop_prefix_list = func;
}

/* no match ip next hop prefix list */
void route_map_no_match_ip_next_hop_prefix_list_hook(int (*func)(
	struct route_map_index *index, const char *command,
	const char *arg, route_map_event_t type,
	char *errmsg, size_t errmsg_len))
{
	rmap_match_set_hook.no_match_ip_next_hop_prefix_list = func;
}

/* match ip next-hop type */
void route_map_match_ip_next_hop_type_hook(int (*func)(
	struct route_map_index *index, const char *command,
	const char *arg, route_map_event_t type,
	char *errmsg, size_t errmsg_len))
{
	rmap_match_set_hook.match_ip_next_hop_type = func;
}

/* no match ip next-hop type */
void route_map_no_match_ip_next_hop_type_hook(int (*func)(
	struct route_map_index *index, const char *command,
	const char *arg, route_map_event_t type,
	char *errmsg, size_t errmsg_len))
{
	rmap_match_set_hook.no_match_ip_next_hop_type = func;
}

/* match ipv6 address */
void route_map_match_ipv6_address_hook(int (*func)(
	struct route_map_index *index, const char *command,
	const char *arg, route_map_event_t type,
	char *errmsg, size_t errmsg_len))
{
	rmap_match_set_hook.match_ipv6_address = func;
}

/* no match ipv6 address */
void route_map_no_match_ipv6_address_hook(int (*func)(
	struct route_map_index *index, const char *command,
	const char *arg, route_map_event_t type,
	char *errmsg, size_t errmsg_len))
{
	rmap_match_set_hook.no_match_ipv6_address = func;
}


/* match ipv6 address prefix list */
void route_map_match_ipv6_address_prefix_list_hook(int (*func)(
	struct route_map_index *index, const char *command,
	const char *arg, route_map_event_t type,
	char *errmsg, size_t errmsg_len))
{
	rmap_match_set_hook.match_ipv6_address_prefix_list = func;
}

/* no match ipv6 address prefix list */
void route_map_no_match_ipv6_address_prefix_list_hook(int (*func)(
	struct route_map_index *index, const char *command,
	const char *arg, route_map_event_t type,
	char *errmsg, size_t errmsg_len))
{
	rmap_match_set_hook.no_match_ipv6_address_prefix_list = func;
}

/* match ipv6 next-hop type */
void route_map_match_ipv6_next_hop_type_hook(int (*func)(
	struct route_map_index *index, const char *command,
	const char *arg, route_map_event_t type,
	char *errmsg, size_t errmsg_len))
{
	rmap_match_set_hook.match_ipv6_next_hop_type = func;
}

/* no match ipv6 next-hop type */
void route_map_no_match_ipv6_next_hop_type_hook(int (*func)(
	struct route_map_index *index, const char *command,
	const char *arg, route_map_event_t type,
	char *errmsg, size_t errmsg_len))
{
	rmap_match_set_hook.no_match_ipv6_next_hop_type = func;
}

/* match ipv6 next-hop prefix-list */
void route_map_match_ipv6_next_hop_prefix_list_hook(int (*func)(
	struct route_map_index *index, const char *command, const char *arg,
	route_map_event_t type, char *errmsg, size_t errmsg_len))
{
	rmap_match_set_hook.match_ipv6_next_hop_prefix_list = func;
}

/* no match ipv6 next-hop prefix-list */
void route_map_no_match_ipv6_next_hop_prefix_list_hook(int (*func)(
	struct route_map_index *index, const char *command, const char *arg,
	route_map_event_t type, char *errmsg, size_t errmsg_len))
{
	rmap_match_set_hook.no_match_ipv6_next_hop_prefix_list = func;
}

/* match metric */
void route_map_match_metric_hook(int (*func)(
	struct route_map_index *index, const char *command,
	const char *arg, route_map_event_t type,
	char *errmsg, size_t errmsg_len))
{
	rmap_match_set_hook.match_metric = func;
}

/* no match metric */
void route_map_no_match_metric_hook(int (*func)(
	struct route_map_index *index, const char *command,
	const char *arg, route_map_event_t type,
	char *errmsg, size_t errmsg_len))
{
	rmap_match_set_hook.no_match_metric = func;
}

/* match tag */
void route_map_match_tag_hook(int (*func)(struct route_map_index *index,
					  const char *command, const char *arg,
					  route_map_event_t type,
					  char *errmsg, size_t errmsg_len))
{
	rmap_match_set_hook.match_tag = func;
}

/* no match tag */
void route_map_no_match_tag_hook(int (*func)(
	struct route_map_index *index, const char *command,
	const char *arg, route_map_event_t type,
	char *errmsg, size_t errmsg_len))
{
	rmap_match_set_hook.no_match_tag = func;
}

/* set sr-te color */
void route_map_set_srte_color_hook(int (*func)(struct route_map_index *index,
					       const char *command,
					       const char *arg,
					       char *errmsg, size_t errmsg_len))
{
	rmap_match_set_hook.set_srte_color = func;
}

/* no set sr-te color */
void route_map_no_set_srte_color_hook(int (*func)(struct route_map_index *index,
						  const char *command,
						  const char *arg,
						  char *errmsg, size_t errmsg_len))
{
	rmap_match_set_hook.no_set_srte_color = func;
}

/* set ip nexthop */
void route_map_set_ip_nexthop_hook(int (*func)(struct route_map_index *index,
					       const char *command,
					       const char *arg,
					       char *errmsg, size_t errmsg_len))
{
	rmap_match_set_hook.set_ip_nexthop = func;
}

/* no set ip nexthop */
void route_map_no_set_ip_nexthop_hook(int (*func)(struct route_map_index *index,
						  const char *command,
						  const char *arg,
						  char *errmsg,
						  size_t errmsg_len))
{
	rmap_match_set_hook.no_set_ip_nexthop = func;
}

/* set ipv6 nexthop local */
void route_map_set_ipv6_nexthop_local_hook(
	int (*func)(struct route_map_index *index,
		    const char *command, const char *arg,
		    char *errmsg, size_t errmsg_len))
{
	rmap_match_set_hook.set_ipv6_nexthop_local = func;
}

/* no set ipv6 nexthop local */
void route_map_no_set_ipv6_nexthop_local_hook(
	int (*func)(struct route_map_index *index,
		    const char *command, const char *arg,
		    char *errmsg, size_t errmsg_len))
{
	rmap_match_set_hook.no_set_ipv6_nexthop_local = func;
}

/* set metric */
void route_map_set_metric_hook(int (*func)(struct route_map_index *index,
					   const char *command,
					   const char *arg,
					   char *errmsg, size_t errmsg_len))
{
	rmap_match_set_hook.set_metric = func;
}

/* no set metric */
void route_map_no_set_metric_hook(int (*func)(struct route_map_index *index,
					      const char *command,
					      const char *arg,
					      char *errmsg, size_t errmsg_len))
{
	rmap_match_set_hook.no_set_metric = func;
}
/* set min-metric */
void route_map_set_min_metric_hook(int (*func)(struct route_map_index *index,
					       const char *command,
					       const char *arg, char *errmsg,
					       size_t errmsg_len))
{
	rmap_match_set_hook.set_min_metric = func;
}

/* no set min-metric */
void route_map_no_set_min_metric_hook(int (*func)(struct route_map_index *index,
						  const char *command,
						  const char *arg, char *errmsg,
						  size_t errmsg_len))
{
	rmap_match_set_hook.no_set_min_metric = func;
}
/* set max-metric */
void route_map_set_max_metric_hook(int (*func)(struct route_map_index *index,
					       const char *command,
					       const char *arg, char *errmsg,
					       size_t errmsg_len))
{
	rmap_match_set_hook.set_max_metric = func;
}

/* no set max-metric */
void route_map_no_set_max_metric_hook(int (*func)(struct route_map_index *index,
						  const char *command,
						  const char *arg, char *errmsg,
						  size_t errmsg_len))
{
	rmap_match_set_hook.no_set_max_metric = func;
}

/* set tag */
void route_map_set_tag_hook(int (*func)(struct route_map_index *index,
					const char *command, const char *arg,
					char *errmsg, size_t errmsg_len))
{
	rmap_match_set_hook.set_tag = func;
}

/* no set tag */
void route_map_no_set_tag_hook(int (*func)(struct route_map_index *index,
					   const char *command,
					   const char *arg,
					   char *errmsg, size_t errmsg_len))
{
	rmap_match_set_hook.no_set_tag = func;
}

int generic_match_add(struct route_map_index *index,
		      const char *command, const char *arg,
		      route_map_event_t type,
		      char *errmsg, size_t errmsg_len)
{
	enum rmap_compile_rets ret;

	ret = route_map_add_match(index, command, arg, type);
	switch (ret) {
	case RMAP_RULE_MISSING:
		snprintf(errmsg, errmsg_len, "%% [%s] Can't find rule.",
			 frr_protonameinst);
		return CMD_WARNING_CONFIG_FAILED;
	case RMAP_COMPILE_ERROR:
		snprintf(errmsg, errmsg_len,
			 "%% [%s] Argument form is unsupported or malformed.",
			 frr_protonameinst);
		return CMD_WARNING_CONFIG_FAILED;
	case RMAP_COMPILE_SUCCESS:
		/*
		 * Nothing to do here move along
		 */
		break;
	}

	return CMD_SUCCESS;
}

int generic_match_delete(struct route_map_index *index,
			 const char *command, const char *arg,
			 route_map_event_t type,
			 char *errmsg, size_t errmsg_len)
{
	enum rmap_compile_rets ret;
	int retval = CMD_SUCCESS;
	char *dep_name = NULL;
	const char *tmpstr;
	char *rmap_name = NULL;

	if (type != RMAP_EVENT_MATCH_DELETED) {
		/* ignore the mundane, the types without any dependency */
		if (arg == NULL) {
			if ((tmpstr = route_map_get_match_arg(index, command))
			    != NULL)
				dep_name =
					XSTRDUP(MTYPE_ROUTE_MAP_RULE, tmpstr);
		} else {
			dep_name = XSTRDUP(MTYPE_ROUTE_MAP_RULE, arg);
		}
		rmap_name = XSTRDUP(MTYPE_ROUTE_MAP_NAME, index->map->name);
	}

	ret = route_map_delete_match(index, command, dep_name, type);
	switch (ret) {
	case RMAP_RULE_MISSING:
		snprintf(errmsg, errmsg_len, "%% [%s] Can't find rule.",
			 frr_protonameinst);
		retval = CMD_WARNING_CONFIG_FAILED;
		break;
	case RMAP_COMPILE_ERROR:
		snprintf(errmsg, errmsg_len,
			 "%% [%s] Argument form is unsupported or malformed.",
			 frr_protonameinst);
		retval = CMD_WARNING_CONFIG_FAILED;
		break;
	case RMAP_COMPILE_SUCCESS:
		/*
		 * Nothing to do here
		 */
		break;
	}

	XFREE(MTYPE_ROUTE_MAP_RULE, dep_name);
	XFREE(MTYPE_ROUTE_MAP_NAME, rmap_name);

	return retval;
}

int generic_set_add(struct route_map_index *index,
		    const char *command, const char *arg,
		    char *errmsg, size_t errmsg_len)
{
	enum rmap_compile_rets ret;

	ret = route_map_add_set(index, command, arg);
	switch (ret) {
	case RMAP_RULE_MISSING:
		snprintf(errmsg, errmsg_len,
			 "%% [%s] Can't find rule.", frr_protonameinst);
		return CMD_WARNING_CONFIG_FAILED;
	case RMAP_COMPILE_ERROR:
		snprintf(errmsg, errmsg_len,
			 "%% [%s] Argument form is unsupported or malformed.",
			frr_protonameinst);
		return CMD_WARNING_CONFIG_FAILED;
	case RMAP_COMPILE_SUCCESS:
		break;
	}

	return CMD_SUCCESS;
}

int generic_set_delete(struct route_map_index *index,
		       const char *command, const char *arg,
		       char *errmsg, size_t errmsg_len)
{
	enum rmap_compile_rets ret;

	ret = route_map_delete_set(index, command, arg);
	switch (ret) {
	case RMAP_RULE_MISSING:
			snprintf(errmsg, errmsg_len, "%% [%s] Can't find rule.",
				 frr_protonameinst);
		return CMD_WARNING_CONFIG_FAILED;
	case RMAP_COMPILE_ERROR:
			snprintf(errmsg, errmsg_len,
				 "%%  [%s] Argument form is unsupported or malformed.",
				 frr_protonameinst);
		return CMD_WARNING_CONFIG_FAILED;
	case RMAP_COMPILE_SUCCESS:
		break;
	}

	return CMD_SUCCESS;
}


/*
 * The daemon's hooks of a map. They are reached only through
 * rmap_hook_add(), rmap_hook_delete() and rmap_hook_event(), which hold
 * them during a transaction.
 */
static struct {
	void (*add)(const char *name);
	void (*delete)(const char *name);
	void (*event)(const char *name);
} rmap_daemon_hooks;
enum route_map_upd8_type {
	ROUTE_MAP_ADD = 1,
	ROUTE_MAP_DEL,
};

/* all possible route-map dependency types */
enum route_map_dep_type {
	ROUTE_MAP_DEP_RMAP = 1,
	ROUTE_MAP_DEP_CLIST,
	ROUTE_MAP_DEP_ECLIST,
	ROUTE_MAP_DEP_LCLIST,
	ROUTE_MAP_DEP_PLIST,
	ROUTE_MAP_DEP_ASPATH,
	ROUTE_MAP_DEP_FILTER,
	ROUTE_MAP_DEP_ALIAS,
	ROUTE_MAP_DEP_MAX,
};

struct route_map_dep {
	char *dep_name;
	struct hash *dep_rmap_hash;
	struct hash *this_hash; /* ptr to the hash structure this is part of */
};

struct route_map_dep_data {
	/* Route-map name.
	 */
	char *rname;
	/* Count of number of sequences of this
	 * route-map that depend on the same entity.
	 */
	uint16_t  refcnt;
};

/* Hashes maintaining dependency between various sublists used by route maps */
static struct hash *route_map_dep_hash[ROUTE_MAP_DEP_MAX];

static unsigned int route_map_dep_hash_make_key(const void *p);
static void route_map_rule_delete(struct route_map_index *index, struct route_map_rule_list *,
				  struct route_map_rule *);
static void route_map_rule_dep_update(struct route_map_index *index, struct route_map_rule *rule,
				      bool depends);
static route_map_event_t get_route_map_delete_event(route_map_event_t type);
static int route_map_dep_update(struct hash *dephash, const char *dep_name, const char *rmap_name,
				route_map_event_t type);

uint32_t rmap_debug;

/*
 * The daemon's hooks of a map. Under the policy hold they record the map
 * instead: the hold calls them once per map when it ends.
 */
static void rmap_hook_add(const char *name)
{
	if (policy_hold_active())
		policy_hold_record(POLICY_ROUTE_MAP, 0, name);
	else
		rmap_daemon_hooks.add(name);
}

static void rmap_hook_delete(const char *name)
{
	if (policy_hold_active())
		policy_hold_record(POLICY_ROUTE_MAP, 0, name);
	else
		rmap_daemon_hooks.delete(name);
}

static void rmap_hook_event(const char *name)
{
	if (policy_hold_active())
		policy_hold_record(POLICY_ROUTE_MAP, 0, name);
	else
		rmap_daemon_hooks.event(name);
}

void route_map_notify_event(const char *name)
{
	if (!rmap_daemon_hooks.event)
		return;
	rmap_hook_event(name);
	route_map_notify_dependencies(name, RMAP_EVENT_CALL_ADDED);
}

static struct route_map *route_map_of(struct policy_object *obj)
{
	return obj ? container_of(obj, struct route_map, obj) : NULL;
}

static struct policy_object *route_map_object_new(const char *name)
{
	struct route_map *map = XCALLOC(MTYPE_ROUTE_MAP, sizeof(struct route_map));

	map->name = XSTRDUP(MTYPE_ROUTE_MAP_NAME, name);
	map->obj.name = map->name;
	QOBJ_REG(map, route_map);
	return &map->obj;
}

static void route_map_object_free(struct policy_object *obj)
{
	struct route_map *map = route_map_of(obj);

	QOBJ_UNREG(map);
	rmap_index_free(map);
	XFREE(MTYPE_ROUTE_MAP_NAME, map->name);
	XFREE(MTYPE_ROUTE_MAP, map);
}

static void route_map_entry_exchange(struct policy_object *obj, void *out, void *in);
static void route_map_entry_free(struct policy_object *obj, void *part);

/* A part of a map is one entry (struct route_map_index). */
static const struct policy_object_ops route_map_object_ops = {
	.object_new = route_map_object_new,
	.object_free = route_map_object_free,
	.exchange = route_map_entry_exchange,
	.part_free = route_map_entry_free,
};

static void __attribute__((_CONSTRUCTOR(1000))) route_map_object_setup(void)
{
	policy_object_ops_set(POLICY_ROUTE_MAP, &route_map_object_ops);
}

struct route_map *route_map_next(struct route_map *map)
{
	struct policy_object *obj = map ? &map->obj : NULL;

	do
		obj = policy_object_next(POLICY_ROUTE_MAP, 0, POLICY_SPACE_CONFIG, obj);
	while (obj && !obj->present);
	return route_map_of(obj);
}

/* Something defines the name again, or for the first time. */
static struct route_map *route_map_add(const char *name)
{
	struct route_map *map;

	map = route_map_of(policy_object_define(POLICY_ROUTE_MAP, 0, POLICY_SPACE_CONFIG, name));
	map->optimization_disabled = false;
	map->applied = 0;
	map->applied_clear = 0;
	map->time_ns = 0;

	/* Execute hook. */
	if (rmap_daemon_hooks.add) {
		rmap_hook_add(name);
		route_map_notify_dependencies(name, RMAP_EVENT_CALL_ADDED);
	}

	if (unlikely(CHECK_FLAG(rmap_debug, DEBUG_ROUTEMAP)))
		zlog_debug("Add route-map %s", name);
	return map;
}

/* Nothing defines the map any more. The object stays for whoever holds it. */
void route_map_delete(struct route_map *map)
{
	const char *name = map->name;

	policy_object_hold(&map->obj);
	if (unlikely(CHECK_FLAG(rmap_debug, DEBUG_ROUTEMAP)))
		zlog_debug("Deleting route-map %s", name);

	while (map->head)
		route_map_index_delete(map->head, 0);
	policy_object_undefine(&map->obj);

	/* Execute deletion hook. */
	if (rmap_daemon_hooks.delete) {
		rmap_hook_delete(name);
		route_map_notify_dependencies(name, RMAP_EVENT_CALL_DELETED);
	}
	if (policy_hold_active())
		policy_hold_record(POLICY_ROUTE_MAP, 0, name);
	else
		map->use_count = 0;
	policy_object_release(&map->obj);
}

/* Lookup route map by route map name string. */
struct route_map *route_map_lookup_by_name(const char *name)
{
	struct policy_object *obj;

	if (!name)
		return NULL;
	obj = policy_object_find(POLICY_ROUTE_MAP, 0, POLICY_SPACE_CONFIG, name);
	return obj && obj->present ? route_map_of(obj) : NULL;
}

struct route_map *route_map_hold(const char *name)
{
	struct route_map *map = route_map_of(
		policy_object_hold_name(POLICY_ROUTE_MAP, 0, POLICY_SPACE_CONFIG, name));

	map->holders++;
	return map;
}

void route_map_release(struct route_map *map)
{
	if (!map)
		return;
	assert(map->holders > 0);
	map->holders--;
	policy_object_release(&map->obj);
}

/* Simple helper to warn if route-map does not exist. */
struct route_map *route_map_lookup_warn_noexist(struct vty *vty, const char *name)
{
	struct route_map *route_map = route_map_lookup_by_name(name);

	if (!route_map)
		if (vty_is_shell_serv(vty))
			vty_out(vty, "The route-map '%s' does not exist.\n", name);

	return route_map;
}

int route_map_mark_updated(const char *name)
{
	struct route_map *map;

	if (!name)
		return -1;
	map = route_map_of(policy_object_find(POLICY_ROUTE_MAP, 0, POLICY_SPACE_CONFIG, name));
	if (!map)
		return -1;
	if (!map->to_be_processed) {
		/* the update that is to come holds the map, which may be gone then */
		policy_object_hold(&map->obj);
		map->to_be_processed = true;
	}
	return 0;
}

static void route_map_clear_updated(struct route_map *map)
{
	if (!map->to_be_processed)
		return;
	map->to_be_processed = false;
	policy_object_release(&map->obj);
}

/* Lookup route map.  If there isn't route map create one and return
   it. */
struct route_map *route_map_get(const char *name)
{
	struct route_map *map;

	map = route_map_lookup_by_name(name);
	if (map == NULL)
		map = route_map_add(name);

	return map;
}

/* The map behind map in the order of the names, whether something defines it or not. */
static struct route_map *route_map_object_next(struct route_map *map)
{
	return route_map_of(policy_object_next(POLICY_ROUTE_MAP, 0, POLICY_SPACE_CONFIG,
					       map ? &map->obj : NULL));
}

/* The daemon acts on every marked name, also on one that is gone, then the marks go. */
void route_map_walk_update_list(void (*route_map_update_fn)(char *name))
{
	struct route_map *map, *next;

	/* DD: Should we add any thread yield code here */
	for (map = route_map_object_next(NULL); map; map = route_map_object_next(map))
		if (map->to_be_processed)
			route_map_update_fn(map->name);

	for (map = route_map_object_next(NULL); map; map = next) {
		next = route_map_object_next(map);
		route_map_clear_updated(map);
	}
}

static const char *route_map_action_reason2str(enum route_map_action_reason reason)
{
	switch (reason) {
	case route_map_action_none:
		return "none";
	case route_map_action_map_null:
		return "route-map is null";
	case route_map_action_no_index:
		return "no index";
	case route_map_action_next_deny:
		return "next statement is deny";
	case route_map_action_exit:
		return "exit policy";
	case route_map_action_goto_null:
		return "goto index is null";
	case route_map_action_index_deny:
		return "deny index";
	}

	return "Invalid reason";
}

/* Return route map's type string. */
static const char *route_map_type_str(enum route_map_type type)
{
	switch (type) {
	case RMAP_PERMIT:
		return "permit";
	case RMAP_DENY:
		return "deny";
	case RMAP_ANY:
		return "";
	}

	return "";
}

static const char *route_map_cmd_result_str(enum route_map_cmd_result_t res)
{
	switch (res) {
	case RMAP_MATCH:
		return "match";
	case RMAP_NOMATCH:
		return "no match";
	case RMAP_NOOP:
		return "noop";
	case RMAP_ERROR:
		return "error";
	case RMAP_OKAY:
		return "okay";
	}

	return "invalid";
}

static const char *route_map_result_str(route_map_result_t res)
{
	switch (res) {
	case RMAP_DENYMATCH:
		return "deny";
	case RMAP_PERMITMATCH:
		return "permit";
	}

	return "invalid";
}

/* show route-map */
/* Why a clause makes its entry inactive in this process, for the show. */
static const char *rmap_inactive_reason(const struct routemap_hook_context *rhc)
{
	return rhc->rhc_unavailable ? "applied by this daemon, not available in this run"
				    : "not applied by this daemon";
}

static void vty_show_route_map_entry(struct vty *vty, struct route_map *map,
				     json_object *json)
{
	struct route_map_index *index;
	struct route_map_rule *rule;
	json_object *json_rmap = NULL;
	json_object *json_rules = NULL;

	if (json) {
		json_rmap = json_object_new_object();
		json_object_object_add(json, map->name, json_rmap);

		json_rules = json_object_new_array();
		json_object_int_add(json_rmap, "invoked",
				    map->applied - map->applied_clear);
		json_object_boolean_add(json_rmap, "disabledOptimization",
					map->optimization_disabled);
		json_object_boolean_add(json_rmap, "processedChange",
					map->to_be_processed);
		json_object_int_add(json_rmap, "useCount", map->holders + map->use_count);
		json_object_object_add(json_rmap, "rules", json_rules);
		json_object_int_add(json_rmap, "cpuTimeMS", map->time_ns / 1000000);
	} else {
		vty_out(vty,
			"route-map: %s Invoked: %" PRIu64 " (%" PRIu64
			" milliseconds total) Optimization: %s Processed Change: %s\n",
			map->name, map->applied - map->applied_clear, map->time_ns / 1000000,
			map->optimization_disabled ? "disabled" : "enabled",
			map->to_be_processed ? "true" : "false");
	}

	for (index = map->head; index; index = index->next) {
		if (json) {
			json_object *json_rule;
			json_object *json_matches;
			json_object *json_sets;
			char action[BUFSIZ] = {};

			json_rule = json_object_new_object();
			json_object_array_add(json_rules, json_rule);

			json_object_int_add(json_rule, "sequenceNumber",
					    index->pref);
			json_object_string_add(json_rule, "type",
					       route_map_type_str(index->type));
			json_object_int_add(json_rule, "invoked",
					    index->applied
						    - index->applied_clear);
			json_object_int_add(json_rule, "cpuTimeMS", index->time_ns / 1000000);

			/* Description */
			if (index->description)
				json_object_string_add(json_rule, "description",
						       index->description);

			if (index->inactive_clauses) {
				struct routemap_hook_context *rhc;
				json_object *json_inactive = json_object_new_array();
				json_object *json_clause;

				TAILQ_FOREACH (rhc, &index->rhclist, rhc_entry) {
					if (!rhc->rhc_inactive)
						continue;
					json_clause = json_object_new_object();
					json_object_string_add(json_clause, "clause",
							       rhc->rhc_inactive);
					json_object_string_add(json_clause, "reason",
							       rmap_inactive_reason(rhc));
					json_object_array_add(json_inactive, json_clause);
				}
				json_object_object_add(json_rule, "inactiveClauses", json_inactive);
			}

			/* Match clauses */
			json_matches = json_object_new_array();
			json_object_object_add(json_rule, "matchClauses",
					       json_matches);
			for (rule = index->match_list.head; rule;
			     rule = rule->next) {
				char buf[BUFSIZ];

				snprintf(buf, sizeof(buf), "%s %s",
					 rule->cmd->str, rule->rule_str);
				json_array_string_add(json_matches, buf);
			}

			/* Set clauses */
			json_sets = json_object_new_array();
			json_object_object_add(json_rule, "setClauses",
					       json_sets);
			for (rule = index->set_list.head; rule;
			     rule = rule->next) {
				char buf[BUFSIZ];

				snprintf(buf, sizeof(buf), "%s %s",
					 rule->cmd->str, rule->rule_str ? rule->rule_str : "");
				json_array_string_add(json_sets, buf);
			}

			/* Call clause */
			if (index->nextrm)
				json_object_string_add(json_rule, "callClause",
						       index->nextrm);

			/* Exit Policy */
			if (index->exitpolicy == RMAP_GOTO)
				snprintf(action, sizeof(action), "Goto %d",
					 index->nextpref);
			else if (index->exitpolicy == RMAP_NEXT)
				snprintf(action, sizeof(action),
					 "Continue to next entry");
			else if (index->exitpolicy == RMAP_EXIT)
				snprintf(action, sizeof(action),
					 "Exit routemap");
			if (action[0] != '\0')
				json_object_string_add(json_rule, "action",
						       action);
		} else {
			vty_out(vty,
				" %s, sequence %d Invoked %" PRIu64 " (%" PRIu64
				" milliseconds total)\n",
				route_map_type_str(index->type), index->pref,
				index->applied - index->applied_clear, index->time_ns / 1000000);

			/* Description */
			if (index->description)
				vty_out(vty, "  Description:\n    %s\n",
					index->description);

			if (index->inactive_clauses) {
				struct routemap_hook_context *rhc;

				vty_out(vty, "  Inactive here, never matches:\n");
				TAILQ_FOREACH (rhc, &index->rhclist, rhc_entry)
					if (rhc->rhc_inactive)
						vty_out(vty, "    %s: %s\n", rhc->rhc_inactive,
							rmap_inactive_reason(rhc));
			}

			/* Match clauses */
			vty_out(vty, "  Match clauses:\n");
			for (rule = index->match_list.head; rule;
			     rule = rule->next)
				vty_out(vty, "    %s %s\n", rule->cmd->str,
					rule->rule_str);

			/* Set clauses */
			vty_out(vty, "  Set clauses:\n");
			for (rule = index->set_list.head; rule;
			     rule = rule->next)
				vty_out(vty, "    %s %s\n", rule->cmd->str,
					rule->rule_str ? rule->rule_str : "");

			/* Call clause */
			vty_out(vty, "  Call clause:\n");
			if (index->nextrm)
				vty_out(vty, "    Call %s\n", index->nextrm);

			/* Exit Policy */
			vty_out(vty, "  Action:\n");
			if (index->exitpolicy == RMAP_GOTO)
				vty_out(vty, "    Goto %d\n", index->nextpref);
			else if (index->exitpolicy == RMAP_NEXT)
				vty_out(vty, "    Continue to next entry\n");
			else if (index->exitpolicy == RMAP_EXIT)
				vty_out(vty, "    Exit routemap\n");
		}
	}
}

static int vty_show_route_map(struct vty *vty, const char *name, bool use_json)
{
	struct route_map *map;
	json_object *json = NULL;

	if (use_json)
		json = json_object_new_object();
	else
		vty_out(vty, "%s:\n", frr_protonameinst);

	if (name) {
		map = route_map_lookup_by_name(name);

		if (map) {
			vty_show_route_map_entry(vty, map, json);
		} else if (!use_json) {
			vty_out(vty, "%s: 'route-map %s' not found\n",
				frr_protonameinst, name);
		}
	} else {
		for (map = route_map_next(NULL); map; map = route_map_next(map))
			vty_show_route_map_entry(vty, map, json);
	}

	return vty_json(vty, json);
}

/* Unused route map details */
static int vty_show_unused_route_map(struct vty *vty, bool uj)
{
	struct route_map *map;
	json_object *json = NULL;
	bool unused = false;

	if (uj)
		json = json_object_new_object();

	/* no protocol is using the map */
	for (map = route_map_next(NULL); map; map = route_map_next(map)) {
		if (map->holders || map->use_count)
			continue;
		if (!unused && !uj)
			vty_out(vty, "\n%s:\n", frr_protonameinst);
		unused = true;
		vty_show_route_map_entry(vty, map, json);
	}
	if (!unused && !uj)
		vty_out(vty, "\n%s: None\n", frr_protonameinst);

	if (uj)
		vty_json(vty, json);

	return CMD_SUCCESS;
}

/* New route map allocation. Please note route map's name must be
   specified. */
static struct route_map_index *route_map_index_new(void)
{
	struct route_map_index *new;

	new = XCALLOC(MTYPE_ROUTE_MAP_INDEX, sizeof(struct route_map_index));
	new->exitpolicy = RMAP_EXIT; /* Default to Cisco-style */
	TAILQ_INIT(&new->rhclist);
	QOBJ_REG(new, route_map_index);
	return new;
}

/*
 * What rule, or the entry's call of a map, depends on is in the tables while
 * the entry is one of its map (linked).
 */
static void route_map_entry_depend(struct route_map_index *index, bool depends)
{
	struct route_map_rule *rule;

	for (rule = index->match_list.head; rule; rule = rule->next)
		route_map_rule_dep_update(index, rule, depends);
	for (rule = index->set_list.head; rule; rule = rule->next)
		route_map_rule_dep_update(index, rule, depends);
	/* lib/routemap_northbound.c registers a call it gives to an entry of a map */
	if (index->nextrm && route_map_dep_hash[ROUTE_MAP_DEP_RMAP])
		route_map_dep_update(route_map_dep_hash[ROUTE_MAP_DEP_RMAP], index->nextrm,
				     index->map->name,
				     depends ? RMAP_EVENT_CALL_ADDED : RMAP_EVENT_CALL_DELETED);
}

static void route_map_entry_unlink(struct route_map *map, struct route_map_index *index)
{
	rmap_index_entry_leaves(index);
	route_map_entry_depend(index, false);

	if (index->next)
		index->next->prev = index->prev;
	else
		map->tail = index->prev;
	if (index->prev)
		index->prev->next = index->next;
	else
		map->head = index->next;
	index->next = index->prev = NULL;
	index->linked = false;
}

/* The place of an entry is its sequence. */
static void route_map_entry_link(struct route_map *map, struct route_map_index *index)
{
	struct route_map_index *prev = map->tail;

	while (prev && prev->pref >= index->pref)
		prev = prev->prev;
	index->prev = prev;
	index->next = prev ? prev->next : map->head;
	if (index->next)
		index->next->prev = index;
	else
		map->tail = index;
	if (prev)
		prev->next = index;
	else
		map->head = index;
	index->linked = true;

	route_map_entry_depend(index, true);
	rmap_index_entry_enters(index);
}

static void route_map_entry_exchange(struct policy_object *obj, void *out, void *in)
{
	struct route_map *map = route_map_of(obj);

	if (out)
		route_map_entry_unlink(map, out);
	if (in)
		route_map_entry_link(map, in);
}

/* The entry is none of its map any more. */
static void route_map_entry_free(struct policy_object *obj, void *part)
{
	struct route_map_index *index = part;
	struct routemap_hook_context *rhc;
	struct route_map_rule *rule;

	QOBJ_UNREG(index);

	/* Free route map entry description. */
	XFREE(MTYPE_TMP, index->description);

	/* Free route map northbound hook contexts. */
	while ((rhc = TAILQ_FIRST(&index->rhclist)) != NULL)
		routemap_hook_context_free(rhc);

	while ((rule = index->match_list.head) != NULL)
		route_map_rule_delete(index, &index->match_list, rule);
	while ((rule = index->set_list.head) != NULL)
		route_map_rule_delete(index, &index->set_list, rule);

	XFREE(MTYPE_ROUTE_MAP_NAME, index->nextrm);
	XFREE(MTYPE_ROUTE_MAP_INDEX, index);
}

/* Take an entry out of its map. */
void route_map_index_delete(struct route_map_index *index, int notify)
{
	struct route_map *map = index->map;

	if (unlikely(CHECK_FLAG(rmap_debug, DEBUG_ROUTEMAP)))
		zlog_debug("Deleting route-map %s sequence %d", map->name, index->pref);

	policy_object_edit(&map->obj, index, NULL);

	/* Execute event hook. */
	if (notify)
		route_map_notify_event(map->name);
}

/* Lookup index from route map. */
static struct route_map_index *route_map_index_lookup(struct route_map *map,
						      enum route_map_type type,
						      int pref)
{
	struct route_map_index *index;

	for (index = map->head; index; index = index->next)
		if ((index->type == type || type == RMAP_ANY)
		    && index->pref == pref)
			return index;
	return NULL;
}

/* Add new index to route map. */
static struct route_map_index *
route_map_index_add(struct route_map *map, enum route_map_type type, int pref)
{
	struct route_map_index *index;

	/* Allocate new route map inex. */
	index = route_map_index_new();
	index->map = map;
	index->type = type;
	index->pref = pref;

	policy_object_edit(&map->obj, NULL, index);

	/* Execute event hook. */
	route_map_notify_event(map->name);

	if (unlikely(CHECK_FLAG(rmap_debug, DEBUG_ROUTEMAP)))
		zlog_debug("Route-map %s add sequence %d, type: %s",
			   map->name, pref, route_map_type_str(type));

	return index;
}

/* Get route map index. */
struct route_map_index *
route_map_index_get(struct route_map *map, enum route_map_type type, int pref)
{
	struct route_map_index *index;

	index = route_map_index_lookup(map, RMAP_ANY, pref);
	if (index && index->type != type) {
		/* Delete index from route map. */
		route_map_index_delete(index, 1);
		index = NULL;
	}
	if (index == NULL)
		index = route_map_index_add(map, type, pref);
	return index;
}

/* New route map rule */
static struct route_map_rule *route_map_rule_new(void)
{
	struct route_map_rule *new;

	new = XCALLOC(MTYPE_ROUTE_MAP_RULE, sizeof(struct route_map_rule));
	return new;
}

/* Install rule command to the match list. */
void _route_map_install_match(struct route_map_rule_cmd_proxy *proxy)
{
	rmap_cmd_name_add(rmap_match_cmds, proxy);
}

/* Install rule command to the set list. */
void _route_map_install_set(struct route_map_rule_cmd_proxy *proxy)
{
	rmap_cmd_name_add(rmap_set_cmds, proxy);
}

/* Lookup rule command from match list. */
static const struct route_map_rule_cmd *route_map_lookup_match(const char *name)
{
	struct route_map_rule_cmd refcmd = {.str = name};
	struct route_map_rule_cmd_proxy ref = {.cmd = &refcmd};
	struct route_map_rule_cmd_proxy *res;

	res = rmap_cmd_name_find(rmap_match_cmds, &ref);
	if (res)
		return res->cmd;
	return NULL;
}

/* Lookup rule command from set list. */
static const struct route_map_rule_cmd *route_map_lookup_set(const char *name)
{
	struct route_map_rule_cmd refcmd = {.str = name};
	struct route_map_rule_cmd_proxy ref = {.cmd = &refcmd};
	struct route_map_rule_cmd_proxy *res;

	res = rmap_cmd_name_find(rmap_set_cmds, &ref);
	if (res)
		return res->cmd;
	return NULL;
}

const struct route_map_rule_cmd *route_map_rule_cmd_find(bool set, const char *name)
{
	return set ? route_map_lookup_set(name) : route_map_lookup_match(name);
}

void route_map_rule_cmd_walk(bool set, void (*fn)(const struct route_map_rule_cmd *cmd, void *arg),
			     void *arg)
{
	struct route_map_rule_cmd_proxy *proxy;

	frr_each (rmap_cmd_name, set ? rmap_set_cmds : rmap_match_cmds, proxy)
		fn(proxy->cmd, arg);
}

bool route_map_rule_compiles(bool set, const char *name, const char *arg)
{
	const struct route_map_rule_cmd *cmd = route_map_rule_cmd_find(set, name);
	void *compiled;

	if (!cmd || !cmd->func_compile)
		return true;
	compiled = cmd->func_compile(arg);
	if (!compiled)
		return false;
	if (cmd->func_free)
		cmd->func_free(compiled);
	return true;
}

/* Add a match rule to the rule list, last. */
static void route_map_rule_add(struct route_map_rule_list *list,
			       struct route_map_rule *rule)
{
	rule->next = NULL;
	rule->prev = list->tail;
	if (list->tail)
		list->tail->next = rule;
	else
		list->head = rule;
	list->tail = rule;
}

/*
 * Put a set rule at its place: this alone decides the order in which the
 * sets of an entry run, no caller sorts. It is the order of the clause
 * inventory, whatever the order of the arrivals. A rule whose command is
 * no clause of the inventory runs after those that are, in the order of
 * arrival; no daemon installs such a command.
 */
static void route_map_set_rule_insert(struct route_map_rule_list *list, struct route_map_rule *rule)
{
	struct route_map_rule *prev = list->tail;

	while (prev && routemap_clause_set_cmp(rule->clause, prev->clause) < 0)
		prev = prev->prev;

	rule->prev = prev;
	rule->next = prev ? prev->next : list->head;
	if (rule->next)
		rule->next->prev = rule;
	else
		list->tail = rule;
	if (prev)
		prev->next = rule;
	else
		list->head = rule;
}

/* Whether event is the ADDED event of a kind of named entity a rule can depend on. */
static bool route_map_event_is_dependency(route_map_event_t event)
{
	switch (event) {
	case RMAP_EVENT_CALL_ADDED:
	case RMAP_EVENT_PLIST_ADDED:
	case RMAP_EVENT_CLIST_ADDED:
	case RMAP_EVENT_ECLIST_ADDED:
	case RMAP_EVENT_LLIST_ADDED:
	case RMAP_EVENT_ASLIST_ADDED:
	case RMAP_EVENT_FILTER_ADDED:
	case RMAP_EVENT_ALIAS_ADDED:
		return true;
	case RMAP_EVENT_SET_ADDED:
	case RMAP_EVENT_SET_DELETED:
	case RMAP_EVENT_SET_REPLACED:
	case RMAP_EVENT_MATCH_ADDED:
	case RMAP_EVENT_MATCH_DELETED:
	case RMAP_EVENT_MATCH_REPLACED:
	case RMAP_EVENT_INDEX_ADDED:
	case RMAP_EVENT_INDEX_DELETED:
	case RMAP_EVENT_CALL_DELETED:
	case RMAP_EVENT_PLIST_DELETED:
	case RMAP_EVENT_CLIST_DELETED:
	case RMAP_EVENT_ECLIST_DELETED:
	case RMAP_EVENT_LLIST_DELETED:
	case RMAP_EVENT_ASLIST_DELETED:
	case RMAP_EVENT_FILTER_DELETED:
	case RMAP_EVENT_ALIAS_DELETED:
		break;
	}
	return false;
}

/*
 * rule of index registers its dependency on the name of len bytes at name
 * under event (an ADDED event, anything else registers nothing). The rule
 * keeps the registration until route_map_rule_delete(). The name is copied
 * whole, whatever its length. A dependency the rule declares and that
 * cannot be registered is logged: a rule that silently depends on nothing
 * misses every change of its list.
 */
static void route_map_rule_depend(struct route_map_index *index, struct route_map_rule *rule,
				  route_map_event_t event, const char *name, size_t len)
{
	struct hash *dephash;

	if (!route_map_event_is_dependency(event))
		return;
	dephash = route_map_get_dep_hash(event);
	if (!name || !len || !dephash) {
		zlog_warn("route-map %s: dependency of a rule (event %d) not registered: %s",
			  index->map->name, event,
			  dephash ? "empty name" : "no table for the event");
		return;
	}
	rule->dep_name = XMALLOC(MTYPE_ROUTE_MAP_NAME, len + 1);
	memcpy(rule->dep_name, name, len);
	rule->dep_name[len] = '\0';
	rule->dep_event = event;
	if (index->linked)
		route_map_rule_dep_update(index, rule, true);
}

/* Register the dependency of rule, if it has one, or take it back. */
static void route_map_rule_dep_update(struct route_map_index *index, struct route_map_rule *rule,
				      bool depends)
{
	route_map_event_t event = rule->dep_event;
	struct hash *dephash;

	if (!rule->dep_name)
		return;
	if (!depends)
		event = get_route_map_delete_event(event);
	dephash = route_map_get_dep_hash(event);
	if (dephash)
		route_map_dep_update(dephash, rule->dep_name, index->map->name, event);
}

/*
 * Delete rule from rule list of index, with the dependency the rule
 * registered: every way a rule goes (its own delete, its replacement, the
 * delete of its sequence or of its whole map) passes here.
 */
static void route_map_rule_delete(struct route_map_index *index, struct route_map_rule_list *list,
				  struct route_map_rule *rule)
{
	if (index->linked)
		route_map_rule_dep_update(index, rule, false);
	XFREE(MTYPE_ROUTE_MAP_NAME, rule->dep_name);

	if (rule->cmd->func_free)
		(*rule->cmd->func_free)(rule->value);

	XFREE(MTYPE_ROUTE_MAP_RULE_STR, rule->rule_str);

	if (rule->next)
		rule->next->prev = rule->prev;
	else
		list->tail = rule->prev;
	if (rule->prev)
		rule->prev->next = rule->next;
	else
		list->head = rule->next;

	XFREE(MTYPE_ROUTE_MAP_RULE, rule);
}

/* strcmp wrapper function which don't crush even argument is NULL. */
static int rulecmp(const char *dst, const char *src)
{
	if (dst == NULL) {
		if (src == NULL)
			return 0;
		else
			return 1;
	} else {
		if (src == NULL)
			return 1;
		else
			return strcmp(dst, src);
	}
	return 1;
}

/* Use this to return the already specified argument for this match. This is
 * useful to get the specified argument with a route map match rule when the
 * rule is being deleted and the argument is not provided.
 */
const char *route_map_get_match_arg(struct route_map_index *index,
				    const char *match_name)
{
	struct route_map_rule *rule;
	const struct route_map_rule_cmd *cmd;

	/* First lookup rule for add match statement. */
	cmd = route_map_lookup_match(match_name);
	if (cmd == NULL)
		return NULL;

	for (rule = index->match_list.head; rule; rule = rule->next)
		if (rule->cmd == cmd && rule->rule_str != NULL)
			return (rule->rule_str);

	return NULL;
}

static route_map_event_t get_route_map_delete_event(route_map_event_t type)
{
	switch (type) {
	case RMAP_EVENT_CALL_ADDED:
		return RMAP_EVENT_CALL_DELETED;
	case RMAP_EVENT_PLIST_ADDED:
		return RMAP_EVENT_PLIST_DELETED;
	case RMAP_EVENT_CLIST_ADDED:
		return RMAP_EVENT_CLIST_DELETED;
	case RMAP_EVENT_ECLIST_ADDED:
		return RMAP_EVENT_ECLIST_DELETED;
	case RMAP_EVENT_LLIST_ADDED:
		return RMAP_EVENT_LLIST_DELETED;
	case RMAP_EVENT_ASLIST_ADDED:
		return RMAP_EVENT_ASLIST_DELETED;
	case RMAP_EVENT_FILTER_ADDED:
		return RMAP_EVENT_FILTER_DELETED;
	case RMAP_EVENT_ALIAS_ADDED:
		return RMAP_EVENT_ALIAS_DELETED;
	case RMAP_EVENT_SET_ADDED:
	case RMAP_EVENT_SET_DELETED:
	case RMAP_EVENT_SET_REPLACED:
	case RMAP_EVENT_MATCH_ADDED:
	case RMAP_EVENT_MATCH_DELETED:
	case RMAP_EVENT_MATCH_REPLACED:
	case RMAP_EVENT_INDEX_ADDED:
	case RMAP_EVENT_INDEX_DELETED:
	case RMAP_EVENT_CALL_DELETED:
	case RMAP_EVENT_PLIST_DELETED:
	case RMAP_EVENT_CLIST_DELETED:
	case RMAP_EVENT_ECLIST_DELETED:
	case RMAP_EVENT_LLIST_DELETED:
	case RMAP_EVENT_ASLIST_DELETED:
	case RMAP_EVENT_FILTER_DELETED:
	case RMAP_EVENT_ALIAS_DELETED:
		/* This function returns the appropriate 'deleted' event type
		 * for every 'added' event type passed to this function.
		 * This is done only for named entities used in the
		 * route-map match commands.
		 * This function is not to be invoked for any of the other event
		 * types.
		 */
		assert(0);
	}

	assert(0);
	/*
	 * Return to make c happy but if we get here something has gone
	 * terribly terribly wrong, so yes this return makes no sense.
	 */
	return RMAP_EVENT_CALL_ADDED;
}

/* Add match statement to route map. */
enum rmap_compile_rets route_map_add_match(struct route_map_index *index,
					   const char *match_name,
					   const char *match_arg,
					   route_map_event_t type)
{
	struct route_map_rule *rule;
	struct route_map_rule *next;
	const struct route_map_rule_cmd *cmd;
	void *compile;
	const char *rule_key;

	/* First lookup rule for add match statement. */
	cmd = route_map_lookup_match(match_name);
	if (cmd == NULL)
		return RMAP_RULE_MISSING;

	/* Next call compile function for this match statement. */
	if (cmd->func_compile) {
		compile = (*cmd->func_compile)(match_arg);
		if (compile == NULL)
			return RMAP_COMPILE_ERROR;
	} else
		compile = NULL;
	/* use the compiled results if applicable */
	if (compile && cmd->func_get_rmap_rule_key)
		rule_key = (*cmd->func_get_rmap_rule_key)
			   (compile);
	else
		rule_key = match_arg;

	/* If argument is completely same ignore it. */
	for (rule = index->match_list.head; rule; rule = next) {
		next = rule->next;
		if (rule->cmd == cmd) {
			/* If the configured route-map match rule is exactly
			 * the same as the existing configuration then,
			 * ignore the duplicate configuration.
			 */
			if (rulecmp(match_arg, rule->rule_str) == 0) {
				if (cmd->func_free)
					(*cmd->func_free)(compile);

				return RMAP_COMPILE_SUCCESS;
			}

			/* the dependency of the replaced rule goes with it */
			rmap_index_entry_leaves(index);
			route_map_rule_delete(index, &index->match_list, rule);
		}
	}

	/* Add new route map match rule. */
	rule = route_map_rule_new();
	rule->cmd = cmd;
	rule->value = compile;
	if (match_arg)
		rule->rule_str = XSTRDUP(MTYPE_ROUTE_MAP_RULE_STR, match_arg);
	else
		rule->rule_str = NULL;

	/* Add new route match rule to linked list. */
	rmap_index_entry_leaves(index);
	route_map_rule_add(&index->match_list, rule);
	rmap_index_entry_enters(index);

	/* Execute event hook. */
	route_map_notify_event(index->map->name);
	route_map_rule_depend(index, rule, type, rule_key, rule_key ? strlen(rule_key) : 0);

	return RMAP_COMPILE_SUCCESS;
}

/* Delete specified route match rule. */
enum rmap_compile_rets route_map_delete_match(struct route_map_index *index,
					      const char *match_name,
					      const char *match_arg,
					      route_map_event_t type)
{
	struct route_map_rule *rule;
	const struct route_map_rule_cmd *cmd;

	cmd = route_map_lookup_match(match_name);
	if (cmd == NULL)
		return RMAP_RULE_MISSING;

	for (rule = index->match_list.head; rule; rule = rule->next)
		if (rule->cmd == cmd && (rulecmp(rule->rule_str, match_arg) == 0
					 || match_arg == NULL)) {
			/* Execute event hook. */
			route_map_notify_event(index->map->name);
			/*
			 * The rule takes back the dependency it registered
			 * under its own key: type is not needed for that, and
			 * match_arg may be NULL ("no match community").
			 */
			rmap_index_entry_leaves(index);
			route_map_rule_delete(index, &index->match_list, rule);
			rmap_index_entry_enters(index);

			return RMAP_COMPILE_SUCCESS;
		}
	/* Can't find matched rule. */
	return RMAP_RULE_MISSING;
}

/* Add route-map set statement to the route map. */
enum rmap_compile_rets route_map_add_set(struct route_map_index *index,
					 const char *set_name,
					 const char *set_arg)
{
	struct route_map_rule *rule;
	struct route_map_rule *next;
	const struct route_map_rule_cmd *cmd;
	void *compile;
	const char *dep_name = NULL;
	size_t dep_len = 0;
	route_map_event_t dep_event;

	cmd = route_map_lookup_set(set_name);
	if (cmd == NULL)
		return RMAP_RULE_MISSING;

	/* Next call compile function for this match statement. */
	if (cmd->func_compile) {
		compile = (*cmd->func_compile)(set_arg);
		if (compile == NULL)
			return RMAP_COMPILE_ERROR;
	} else
		compile = NULL;

	/* Add by WJL. if old set command of same kind exist, delete it first
	   to ensure only one set command of same kind exist under a
	   route_map_index. */
	for (rule = index->set_list.head; rule; rule = next) {
		next = rule->next;
		if (rule->cmd == cmd)
			route_map_rule_delete(index, &index->set_list, rule);
	}

	/* Add new route map match rule. */
	rule = route_map_rule_new();
	rule->cmd = cmd;
	rule->value = compile;
	if (set_arg)
		rule->rule_str = XSTRDUP(MTYPE_ROUTE_MAP_RULE_STR, set_arg);
	else
		rule->rule_str = NULL;

	rule->clause = routemap_clause_by_set_rule(cmd->str);
	route_map_set_rule_insert(&index->set_list, rule);

	/* a set rule that names a list depends on it as a match does */
	if (set_arg && cmd->func_get_dependency)
		dep_name = cmd->func_get_dependency(set_arg, &dep_len, &dep_event);
	if (dep_name)
		route_map_rule_depend(index, rule, dep_event, dep_name, dep_len);

	/* Execute event hook. */
	route_map_notify_event(index->map->name);
	return RMAP_COMPILE_SUCCESS;
}

/* Delete route map set rule. */
enum rmap_compile_rets route_map_delete_set(struct route_map_index *index,
					    const char *set_name,
					    const char *set_arg)
{
	struct route_map_rule *rule;
	const struct route_map_rule_cmd *cmd;

	cmd = route_map_lookup_set(set_name);
	if (cmd == NULL)
		return RMAP_RULE_MISSING;

	for (rule = index->set_list.head; rule; rule = rule->next)
		if ((rule->cmd == cmd) && (rulecmp(rule->rule_str, set_arg) == 0
					   || set_arg == NULL)) {
			route_map_rule_delete(index, &index->set_list, rule);
			/* Execute event hook. */
			route_map_notify_event(index->map->name);
			return RMAP_COMPILE_SUCCESS;
		}
	/* Can't find matched rule. */
	return RMAP_RULE_MISSING;
}

enum route_map_cmd_result_t route_map_match_prefix_list(afi_t afi, const char *name,
							const struct prefix *prefix,
							bool address_mode)
{
	struct prefix_list *plist;

	if (family2afi(prefix->family) != afi)
		return RMAP_NOMATCH;
	plist = prefix_list_lookup(afi, name);
	if (!plist) {
		if (unlikely(CHECK_FLAG(rmap_debug, DEBUG_ROUTEMAP_DETAIL)))
			zlog_debug("%s: Prefix List %s (%s) specified does not exist defaulting to NO_MATCH",
				   __func__, name, afi2str(afi));
		return RMAP_NOMATCH;
	}
	/* prefix_list_apply() permits everything there */
	if (!plist->count)
		return RMAP_NOMATCH;
	return prefix_list_apply_ext(plist, NULL, prefix, address_mode) == PREFIX_PERMIT
		       ? RMAP_MATCH
		       : RMAP_NOMATCH;
}

enum route_map_cmd_result_t route_map_match_access_list(afi_t afi, const char *name,
							const struct prefix *prefix)
{
	struct access_list *alist;

	if (family2afi(prefix->family) != afi)
		return RMAP_NOMATCH;
	alist = access_list_lookup(afi, name);
	if (!alist) {
		if (unlikely(CHECK_FLAG(rmap_debug, DEBUG_ROUTEMAP_DETAIL)))
			zlog_debug("%s: Access-List Specified: %s (%s) does not exist defaulting to NO_MATCH",
				   __func__, name, afi2str(afi));
		return RMAP_NOMATCH;
	}
	return access_list_apply(alist, prefix) == FILTER_DENY ? RMAP_NOMATCH : RMAP_MATCH;
}

static enum route_map_cmd_result_t
route_map_apply_match(struct route_map_rule_list *match_list,
		      const struct prefix *prefix, void *object)
{
	enum route_map_cmd_result_t ret = RMAP_NOMATCH;
	struct route_map_rule *match;
	bool is_matched = false;


	/* Check all match rule and if there is no match rule, go to the
	   set statement. */
	if (!match_list->head)
		ret = RMAP_MATCH;
	else {
		for (match = match_list->head; match; match = match->next) {
			/*
			 * Try each match statement. If any match does not
			 * return RMAP_MATCH or RMAP_NOOP, return.
			 * Otherwise continue on to next match statement.
			 * All match statements must MATCH for
			 * end-result to be a match.
			 * (Exception:If match stmts result in a mix of
			 * MATCH/NOOP, then also end-result is a match)
			 * If all result in NOOP, end-result is NOOP.
			 */
			ret = (*match->cmd->func_apply)(match->value, prefix, object);

			/*
			 * If the consolidated result of func_apply is:
			 *   -----------------------------------------------
			 *   |  MATCH  | NOMATCH  |  NOOP   |  Final Result |
			 *   ------------------------------------------------
			 *   |   yes   |   yes    |  yes    |     NOMATCH   |
			 *   |   no    |   no     |  yes    |     NOOP      |
			 *   |   yes   |   no     |  yes    |     MATCH     |
			 *   |   no    |   yes    |  yes    |     NOMATCH   |
			 *   |-----------------------------------------------
			 *
			 *  Traditionally, all rules within route-map
			 *  should match for it to MATCH.
			 *  If there are noops within the route-map rules,
			 *  it follows the above matrix.
			 *
			 *   Eg: route-map rm1 permit 10
			 *         match rule1
			 *         match rule2
			 *         match rule3
			 *         ....
			 *       route-map rm1 permit 20
			 *         match ruleX
			 *         match ruleY
			 *         ...
			 */

			switch (ret) {
			case RMAP_MATCH:
				is_matched = true;
				break;

			case RMAP_NOMATCH:
				return ret;

			case RMAP_NOOP:
				if (is_matched)
					ret = RMAP_MATCH;
				break;

			case RMAP_OKAY:
			case RMAP_ERROR:
				/* the answers of a set: no match */
				return RMAP_NOMATCH;
			}

		}
	}
	return ret;
}

/* The match of one entry: an entry with an inactive clause never matches. */
static enum route_map_cmd_result_t route_map_index_match(struct route_map_index *index,
							 const struct prefix *prefix, void *object)
{
	if (index->inactive_clauses)
		return RMAP_NOMATCH;
	return route_map_apply_match(&index->match_list, prefix, object);
}

struct route_map_list_change {
	const char *name;
	const struct prefix *prefix;
};

static void route_map_index_correct_bucket(struct hash_bucket *bucket, void *arg)
{
	const struct route_map_dep_data *dep_data = bucket->data;
	struct route_map *map = route_map_lookup_by_name(dep_data->rname);
	const struct route_map_list_change *change = arg;

	if (map)
		rmap_index_correct(map, change->name, change->prefix);
}

void route_map_prefix_list_changed(const char *name, const struct prefix *prefix)
{
	struct hash *hash = route_map_get_dep_hash(RMAP_EVENT_PLIST_ADDED);
	struct route_map_dep *dep = hash ? hash_lookup(hash, (void *)name) : NULL;
	struct route_map_list_change change = { .name = name, .prefix = prefix };

	if (dep)
		hash_iterate(dep->dep_rmap_hash, route_map_index_correct_bucket, &change);
}

/* Apply route map's each index to the object.

   The matrix for a route-map looks like this:
   (note, this includes the description for the "NEXT"
   and "GOTO" frobs now

	   |   Match   |   No Match   | No op
	   |-----------|--------------|-------
    permit |   action  |     cont     | cont.
	   |           | default:deny | default:permit
    -------------------+-----------------------
	   |   deny    |     cont     | cont.
    deny   |           | default:deny | default:permit
	   |-----------|--------------|--------

   action)
      -Apply Set statements, accept route
      -If Call statement is present jump to the specified route-map, if it
	 denies the route we finish.
      -If NEXT is specified, goto NEXT statement
      -If GOTO is specified, goto the first clause where pref > nextpref
      -If nothing is specified, do as Cisco and finish
   deny)
      -Route is denied by route-map.
   cont)
      -Goto Next index

   If we get no matches after we've processed all updates, then the route
   is dropped too.

   Some notes on the new "CALL", "NEXT" and "GOTO"
     call WORD        - If this clause is matched, then the set statements
			are executed and then we jump to route-map 'WORD'. If
			this route-map denies the route, we finish, in other
   case we
			do whatever the exit policy (EXIT, NEXT or GOTO) tells.
     on-match next    - If this clause is matched, then the set statements
			are executed and then we drop through to the next clause
     on-match goto n  - If this clause is matched, then the set statements
			are executed and then we goto the nth clause, or the
			first clause greater than this. In order to ensure
			route-maps *always* exit, you cannot jump backwards.
			Sorry ;)

   We need to make sure our route-map processing matches the above
*/
route_map_result_t route_map_apply_ext(struct route_map *map,
				       const struct prefix *prefix,
				       void *match_object, void *set_object,
				       int *pref)
{
	/* the maps that called this one */
	static unsigned int depth;
	enum route_map_action_reason reason = route_map_action_no_index;
	struct route_map_index *entry, *index, *decider = NULL;
	enum rmap_walk_next next = RMAP_WALK_ON;
	struct rmap_candidates candidates;
	enum route_map_cmd_result_t answer;
	struct route_map_rule *set;
	struct route_map *nextrm;
	route_map_result_t called;
	uint64_t start_ns = 0, entry_ns = 0;
	struct rmap_walk walk = { .ret = RMAP_DENYMATCH };

	if (map)
		map->applied++;

	if (depth > RMAP_RECURSION_LIMIT) {
		flog_warn(EC_LIB_RMAP_RECURSION_LIMIT,
			  "route-map recursion limit (%d) reached, discarding route",
			  RMAP_RECURSION_LIMIT);
		return RMAP_DENYMATCH;
	}

	if (!map || !map->head) {
		entry = NULL;
		reason = route_map_action_map_null;
	} else {
		entry = map->head;
		if (unlikely(CHECK_FLAG(rmap_debug, DEBUG_ROUTEMAP_TIMING)))
			start_ns = monotime_ns();
		rmap_walk_start(&walk, prefix->family);
		rmap_candidates_start(&candidates, map, prefix);
	}

	while (entry && next != RMAP_WALK_END) {
		index = rmap_candidates_next(&candidates, entry);
		if (index != entry)
			rmap_walk_left_out(&walk);
		if (!index)
			break;

		if (start_ns)
			entry_ns = monotime_ns();
		index->applied++;
		answer = route_map_index_match(index, prefix, match_object);
		if (unlikely(CHECK_FLAG(rmap_debug, DEBUG_ROUTEMAP)))
			zlog_debug("Route-map: %s, sequence: %d, prefix: %pFX, result: %s",
				   map->name, index->pref, prefix,
				   route_map_cmd_result_str(answer));

		entry = index->next;
		next = rmap_walk_asked(&walk, index->type, answer);
		if (next == RMAP_WALK_END)
			reason = route_map_action_index_deny;

		if (next == RMAP_WALK_RUN) {
			/* whether a set succeeded changes nothing for the walk */
			for (set = index->set_list.head; set; set = set->next)
				(void)(*set->cmd->func_apply)(set->value, prefix, set_object);

			called = RMAP_PERMITMATCH;
			nextrm = index->nextrm ? route_map_lookup_by_name(index->nextrm) : NULL;
			if (nextrm) {
				depth++;
				called = route_map_apply_ext(nextrm, prefix, match_object,
							     set_object, NULL);
				depth--;
			}

			next = rmap_walk_ran(&walk, index->exitpolicy, called);
			if (next == RMAP_WALK_END) {
				reason = called == RMAP_DENYMATCH ? route_map_action_next_deny
								  : route_map_action_exit;
				decider = index;
			}
		}

		if (next == RMAP_WALK_GOTO) {
			decider = index;
			for (; entry && entry->pref < index->nextpref; entry = entry->next)
				decider = entry;
			if (!entry)
				/* nowhere to go to: the walk ends on the last entry */
				reason = route_map_action_goto_null;
			else
				decider = NULL;
		}

		if (start_ns)
			index->time_ns += monotime_ns() - entry_ns;
	}

	if (unlikely(CHECK_FLAG(rmap_debug, DEBUG_ROUTEMAP)))
		zlog_debug("Route-map: %s, prefix: %pFX, result: %s, reason: %s",
			   (map ? map->name : "null"), prefix, route_map_result_str(walk.ret),
			   route_map_action_reason2str(reason));

	if (pref)
		*pref = decider && walk.ret == RMAP_PERMITMATCH ? decider->pref : 65536;

	if (start_ns)
		map->time_ns += monotime_ns() - start_ns;

	return walk.ret;
}

void route_map_add_hook(void (*func)(const char *))
{
	rmap_daemon_hooks.add = func;
}

void route_map_delete_hook(void (*func)(const char *))
{
	rmap_daemon_hooks.delete = func;
}

void route_map_event_hook(void (*func)(const char *name))
{
	rmap_daemon_hooks.event = func;
}

/* Routines for route map dependency lists and dependency processing */
static bool route_map_rmap_hash_cmp(const void *p1, const void *p2)
{
	return strcmp(((const struct route_map_dep_data *)p1)->rname,
		      ((const struct route_map_dep_data *)p2)->rname)
	       == 0;
}

static bool route_map_dep_hash_cmp(const void *p1, const void *p2)
{

	return (strcmp(((const struct route_map_dep *)p1)->dep_name,
		       (const char *)p2)
		== 0);
}

static unsigned int route_map_dep_data_hash_make_key(const void *p)
{
	const struct route_map_dep_data *dep_data = p;

	return string_hash_make(dep_data->rname);
}

static void *route_map_dep_hash_alloc(void *p)
{
	char *dep_name = (char *)p;
	struct route_map_dep *dep_entry;

	dep_entry = XCALLOC(MTYPE_ROUTE_MAP_DEP, sizeof(struct route_map_dep));
	dep_entry->dep_name = XSTRDUP(MTYPE_ROUTE_MAP_NAME, dep_name);
	dep_entry->dep_rmap_hash =
		hash_create_size(8, route_map_dep_data_hash_make_key,
				 route_map_rmap_hash_cmp, "Route Map Dep Hash");
	dep_entry->this_hash = NULL;

	return dep_entry;
}

static void *route_map_name_hash_alloc(void *p)
{
	struct route_map_dep_data *dep_data = NULL, *tmp_dep_data = NULL;

	dep_data = XCALLOC(MTYPE_ROUTE_MAP_DEP_DATA,
			   sizeof(struct route_map_dep_data));
	tmp_dep_data = p;
	dep_data->rname = XSTRDUP(MTYPE_ROUTE_MAP_NAME, tmp_dep_data->rname);
	return dep_data;
}

static unsigned int route_map_dep_hash_make_key(const void *p)
{
	return (string_hash_make((char *)p));
}

static void route_map_print_dependency(struct hash_bucket *bucket, void *data)
{
	struct route_map_dep_data *dep_data = bucket->data;
	char *rmap_name = dep_data->rname;
	char *dep_name = data;

	zlog_debug("%s: Dependency for %s: %s", __func__, dep_name, rmap_name);
}

static int route_map_dep_update(struct hash *dephash, const char *dep_name,
				const char *rmap_name, route_map_event_t type)
{
	struct route_map_dep *dep = NULL;
	char *dname, *rname;
	int ret = 0;
	struct route_map_dep_data *dep_data = NULL, *ret_dep_data = NULL;
	struct route_map_dep_data tmp_dep_data;

	dname = XSTRDUP(MTYPE_ROUTE_MAP_NAME, dep_name);
	rname = XSTRDUP(MTYPE_ROUTE_MAP_NAME, rmap_name);

	switch (type) {
	case RMAP_EVENT_PLIST_ADDED:
	case RMAP_EVENT_CLIST_ADDED:
	case RMAP_EVENT_ECLIST_ADDED:
	case RMAP_EVENT_ASLIST_ADDED:
	case RMAP_EVENT_LLIST_ADDED:
	case RMAP_EVENT_CALL_ADDED:
	case RMAP_EVENT_FILTER_ADDED:
	case RMAP_EVENT_ALIAS_ADDED:
		if (unlikely(CHECK_FLAG(rmap_debug, DEBUG_ROUTEMAP)))
			zlog_debug("Adding dependency for filter %s in route-map %s",
				   dep_name, rmap_name);
		dep = (struct route_map_dep *)hash_get(
			dephash, dname, route_map_dep_hash_alloc);
		if (!dep) {
			ret = -1;
			goto out;
		}

		if (!dep->this_hash)
			dep->this_hash = dephash;

		memset(&tmp_dep_data, 0, sizeof(tmp_dep_data));
		tmp_dep_data.rname = rname;
		dep_data = hash_lookup(dep->dep_rmap_hash, &tmp_dep_data);
		if (!dep_data)
			dep_data = hash_get(dep->dep_rmap_hash, &tmp_dep_data,
					    route_map_name_hash_alloc);

		dep_data->refcnt++;
		break;
	case RMAP_EVENT_PLIST_DELETED:
	case RMAP_EVENT_CLIST_DELETED:
	case RMAP_EVENT_ECLIST_DELETED:
	case RMAP_EVENT_ASLIST_DELETED:
	case RMAP_EVENT_LLIST_DELETED:
	case RMAP_EVENT_CALL_DELETED:
	case RMAP_EVENT_FILTER_DELETED:
	case RMAP_EVENT_ALIAS_DELETED:
		if (unlikely(CHECK_FLAG(rmap_debug, DEBUG_ROUTEMAP)))
			zlog_debug("Deleting dependency for filter %s in route-map %s",
				   dep_name, rmap_name);
		dep = (struct route_map_dep *)hash_get(dephash, dname, NULL);
		if (!dep) {
			goto out;
		}

		memset(&tmp_dep_data, 0, sizeof(tmp_dep_data));
		tmp_dep_data.rname = rname;
		dep_data = hash_lookup(dep->dep_rmap_hash, &tmp_dep_data);
		/*
		 * If dep_data is NULL then something has gone seriously
		 * wrong in route-map handling.  Note it and prevent
		 * the crash.
		 */
		if (!dep_data) {
			zlog_warn(
				"route-map dependency for route-map %s: %s is not correct",
				rmap_name, dep_name);
			goto out;
		}

		dep_data->refcnt--;

		if (!dep_data->refcnt) {
			ret_dep_data = hash_release(dep->dep_rmap_hash,
						    &tmp_dep_data);
			if (ret_dep_data) {
				XFREE(MTYPE_ROUTE_MAP_NAME,
				      ret_dep_data->rname);
				XFREE(MTYPE_ROUTE_MAP_DEP_DATA, ret_dep_data);
			}
		}

		if (!dep->dep_rmap_hash->count) {
			dep = hash_release(dephash, dname);
			hash_clean_and_free(&dep->dep_rmap_hash, NULL);
			XFREE(MTYPE_ROUTE_MAP_NAME, dep->dep_name);
			XFREE(MTYPE_ROUTE_MAP_DEP, dep);
		}
		break;
	case RMAP_EVENT_SET_ADDED:
	case RMAP_EVENT_SET_DELETED:
	case RMAP_EVENT_SET_REPLACED:
	case RMAP_EVENT_MATCH_ADDED:
	case RMAP_EVENT_MATCH_DELETED:
	case RMAP_EVENT_MATCH_REPLACED:
	case RMAP_EVENT_INDEX_ADDED:
	case RMAP_EVENT_INDEX_DELETED:
		break;
	}

	if (dep) {
		if (CHECK_FLAG(rmap_debug, DEBUG_ROUTEMAP))
			hash_iterate(dep->dep_rmap_hash,
				     route_map_print_dependency, dname);
	}

out:
	XFREE(MTYPE_ROUTE_MAP_NAME, rname);
	XFREE(MTYPE_ROUTE_MAP_NAME, dname);
	return ret;
}

static struct hash *route_map_get_dep_hash(route_map_event_t event)
{
	struct hash *upd8_hash = NULL;

	switch (event) {
	case RMAP_EVENT_PLIST_ADDED:
	case RMAP_EVENT_PLIST_DELETED:
		upd8_hash = route_map_dep_hash[ROUTE_MAP_DEP_PLIST];
		break;
	case RMAP_EVENT_CLIST_ADDED:
	case RMAP_EVENT_CLIST_DELETED:
		upd8_hash = route_map_dep_hash[ROUTE_MAP_DEP_CLIST];
		break;
	case RMAP_EVENT_ECLIST_ADDED:
	case RMAP_EVENT_ECLIST_DELETED:
		upd8_hash = route_map_dep_hash[ROUTE_MAP_DEP_ECLIST];
		break;
	case RMAP_EVENT_ASLIST_ADDED:
	case RMAP_EVENT_ASLIST_DELETED:
		upd8_hash = route_map_dep_hash[ROUTE_MAP_DEP_ASPATH];
		break;
	case RMAP_EVENT_LLIST_ADDED:
	case RMAP_EVENT_LLIST_DELETED:
		upd8_hash = route_map_dep_hash[ROUTE_MAP_DEP_LCLIST];
		break;
	case RMAP_EVENT_CALL_ADDED:
	case RMAP_EVENT_CALL_DELETED:
	case RMAP_EVENT_MATCH_ADDED:
	case RMAP_EVENT_MATCH_DELETED:
		upd8_hash = route_map_dep_hash[ROUTE_MAP_DEP_RMAP];
		break;
	case RMAP_EVENT_FILTER_ADDED:
	case RMAP_EVENT_FILTER_DELETED:
		upd8_hash = route_map_dep_hash[ROUTE_MAP_DEP_FILTER];
		break;
	case RMAP_EVENT_ALIAS_ADDED:
	case RMAP_EVENT_ALIAS_DELETED:
		upd8_hash = route_map_dep_hash[ROUTE_MAP_DEP_ALIAS];
		break;
	/*
	 * Should we actually be ignoring these?
	 * I am not sure but at this point in time, let
	 * us get them into this switch and we can peel
	 * them into the appropriate place in the future
	 */
	case RMAP_EVENT_SET_ADDED:
	case RMAP_EVENT_SET_DELETED:
	case RMAP_EVENT_SET_REPLACED:
	case RMAP_EVENT_MATCH_REPLACED:
	case RMAP_EVENT_INDEX_ADDED:
	case RMAP_EVENT_INDEX_DELETED:
		upd8_hash = NULL;
		break;
	}
	return (upd8_hash);
}

static void route_map_process_dependency(struct hash_bucket *bucket, void *data)
{
	struct route_map_dep_data *dep_data = NULL;
	char *rmap_name = NULL;

	dep_data = bucket->data;
	rmap_name = dep_data->rname;

	if (unlikely(CHECK_FLAG(rmap_debug, DEBUG_ROUTEMAP)))
		zlog_debug("Notifying %s of dependency", rmap_name);
	if (rmap_daemon_hooks.event)
		rmap_hook_event(rmap_name);
}

void route_map_upd8_dependency(route_map_event_t type, const char *arg,
			       const char *rmap_name)
{
	struct hash *upd8_hash = NULL;

	if ((upd8_hash = route_map_get_dep_hash(type))) {
		route_map_dep_update(upd8_hash, arg, rmap_name, type);

		if (type == RMAP_EVENT_CALL_ADDED) {
			/* Execute hook. */
			if (rmap_daemon_hooks.add)
				rmap_hook_add(rmap_name);
		} else if (type == RMAP_EVENT_CALL_DELETED) {
			/* Execute hook. */
			if (rmap_daemon_hooks.delete)
				rmap_hook_delete(rmap_name);
		}
	}
}

/*
 * Answers whether `rmap_name' depends on `dep_name', using the same lookup
 * route_map_notify_dependencies() does.
 */
bool route_map_depends_on(route_map_event_t event, const char *dep_name, const char *rmap_name)
{
	struct route_map_dep_data tmp_dep_data = { .rname = (char *)rmap_name };
	struct route_map_dep *dep;
	struct hash *upd8_hash;

	if (!dep_name || !rmap_name)
		return false;

	upd8_hash = route_map_get_dep_hash(event);
	if (!upd8_hash)
		return false;

	dep = hash_lookup(upd8_hash, (void *)dep_name);
	if (!dep)
		return false;

	return hash_lookup(dep->dep_rmap_hash, &tmp_dep_data) != NULL;
}

void route_map_notify_dependencies(const char *affected_name,
				   route_map_event_t event)
{
	struct route_map_dep *dep;
	struct hash *upd8_hash;
	char *name;

	if (!affected_name)
		return;

	name = XSTRDUP(MTYPE_ROUTE_MAP_NAME, affected_name);

	if ((upd8_hash = route_map_get_dep_hash(event)) == NULL) {
		XFREE(MTYPE_ROUTE_MAP_NAME, name);
		return;
	}

	dep = hash_lookup(upd8_hash, name);
	if (dep) {
		if (!dep->this_hash)
			dep->this_hash = upd8_hash;

		if (unlikely(CHECK_FLAG(rmap_debug, DEBUG_ROUTEMAP)))
			zlog_debug("Filter %s updated", dep->dep_name);
		hash_iterate(dep->dep_rmap_hash, route_map_process_dependency,
			     (void *)event);
	}

	XFREE(MTYPE_ROUTE_MAP_NAME, name);
}

struct rmap_hold_walk {
	void (*fn)(const char *map, void *arg);
	void *arg;
};

static void rmap_hold_walk_one(struct hash_bucket *bucket, void *data)
{
	struct route_map_dep_data *dep_data = bucket->data;
	struct rmap_hold_walk *walk = data;

	walk->fn(dep_data->rname, walk->arg);
}

static void rmap_hold_walk(route_map_event_t event, const char *name,
			   void (*fn)(const char *map, void *arg), void *arg)
{
	struct rmap_hold_walk walk = { .fn = fn, .arg = arg };
	struct route_map_dep *dep;
	struct hash *upd8_hash = route_map_get_dep_hash(event);

	if (!upd8_hash)
		return;
	dep = hash_lookup(upd8_hash, (void *)name);
	if (dep)
		hash_iterate(dep->dep_rmap_hash, rmap_hold_walk_one, &walk);
}

void route_map_hold_dependents(enum policy_kind kind, const char *name,
			       void (*fn)(const char *map, void *arg), void *arg)
{
	switch (kind) {
	case POLICY_ACCESS_LIST:
		rmap_hold_walk(RMAP_EVENT_FILTER_ADDED, name, fn, arg);
		break;
	case POLICY_PREFIX_LIST:
		rmap_hold_walk(RMAP_EVENT_PLIST_ADDED, name, fn, arg);
		break;
	case POLICY_ROUTE_MAP:
		break;
	}
}

void route_map_hold_callers(const char *name, void (*fn)(const char *map, void *arg), void *arg)
{
	rmap_hold_walk(RMAP_EVENT_CALL_ADDED, name, fn, arg);
}

void route_map_hold_release(const char *name, bool existed_before)
{
	struct policy_object *obj;

	if (route_map_lookup_by_name(name)) {
		if (existed_before) {
			if (rmap_daemon_hooks.event)
				rmap_daemon_hooks.event(name);
		} else if (rmap_daemon_hooks.add)
			rmap_daemon_hooks.add(name);
		return;
	}

	if (rmap_daemon_hooks.delete)
		rmap_daemon_hooks.delete(name);
	/* the hook unbound the map where it was used */
	obj = policy_object_find(POLICY_ROUTE_MAP, 0, POLICY_SPACE_CONFIG, name);
	if (obj)
		route_map_of(obj)->use_count = 0;
}

/* VTY related functions. */
static void clear_route_map_helper(struct route_map *map)
{
	struct route_map_index *index;

	map->applied_clear = map->applied;
	map->time_ns = 0;
	for (index = map->head; index; index = index->next) {
		index->applied_clear = index->applied;
		index->time_ns = 0;
	}
}

DEFPY (rmap_clear_counters,
       rmap_clear_counters_cmd,
       "clear route-map counters [RMAP_NAME$rmapname]",
       CLEAR_STR
       "route-map information\n"
       "counters associated with the specified route-map\n"
       "route-map name\n")
{
	struct route_map *map;

	if (rmapname) {
		map = route_map_lookup_by_name(rmapname);

		if (map)
			clear_route_map_helper(map);
		else {
			vty_out(vty, "%s: 'route-map %s' not found\n",
				frr_protonameinst, rmapname);
			return CMD_SUCCESS;
		}
	} else {
		for (map = route_map_next(NULL); map; map = route_map_next(map))
			clear_route_map_helper(map);
	}

	return CMD_SUCCESS;

}

DEFUN_NOSH (rmap_show_name,
            rmap_show_name_cmd,
            "show route-map [WORD] [json]",
            SHOW_STR
            "route-map information\n"
            "route-map name\n"
            JSON_STR)
{
	bool uj = use_json(argc, argv);
	int idx = 0;
	const char *name = NULL;

	if (argv_find(argv, argc, "WORD", &idx))
		name = argv[idx]->arg;

	return vty_show_route_map(vty, name, uj);
}

DEFPY_NOSH (rmap_show_unused,
       rmap_show_unused_cmd,
       "show route-map-unused [json$json]",
       SHOW_STR
       "unused route-map information\n"
       JSON_STR)
{
	bool uj = use_json(argc, argv);

	return vty_show_unused_route_map(vty, uj);
}

DEFPY (debug_rmap_timing,
       debug_rmap_timing_cmd,
       "[no] debug route-map timing",
       NO_STR
       DEBUG_STR
       "DEBUG option set for route-maps\n"
       "Grab timings associated with the route-maps\n")
{
	if (no)
		UNSET_FLAG(rmap_debug, DEBUG_ROUTEMAP_TIMING);
	else
		SET_FLAG(rmap_debug, DEBUG_ROUTEMAP_TIMING);

	return CMD_SUCCESS;
}

DEFPY (debug_rmap,
       debug_rmap_cmd,
       "debug route-map [detail]$detail",
       DEBUG_STR
       "Debug option set for route-maps\n"
       "Detailed output\n")
{
	if (!detail)
		SET_FLAG(rmap_debug, DEBUG_ROUTEMAP);
	else
		SET_FLAG(rmap_debug, DEBUG_ROUTEMAP | DEBUG_ROUTEMAP_DETAIL);

	return CMD_SUCCESS;
}

DEFPY (no_debug_rmap,
       no_debug_rmap_cmd,
       "no debug route-map [detail]$detail",
       NO_STR
       DEBUG_STR
       "Debug option set for route-maps\n"
       "Detailed output\n")
{
	if (!detail)
		UNSET_FLAG(rmap_debug, DEBUG_ROUTEMAP);
	else
		UNSET_FLAG(rmap_debug, DEBUG_ROUTEMAP | DEBUG_ROUTEMAP_DETAIL);

	return CMD_SUCCESS;
}

/* Debug node. */
static int rmap_config_write_debug(struct vty *vty);
static struct cmd_node rmap_debug_node = {
	.name = "route-map debug",
	.node = RMAP_DEBUG_NODE,
	.prompt = "",
	.config_write = rmap_config_write_debug,
};

void route_map_show_debug(struct vty *vty)
{
	if (CHECK_FLAG(rmap_debug, DEBUG_ROUTEMAP_DETAIL))
		vty_out(vty, "debug route-map detail\n");
	else if (CHECK_FLAG(rmap_debug, DEBUG_ROUTEMAP))
		vty_out(vty, "debug route-map\n");

	if (CHECK_FLAG(rmap_debug, DEBUG_ROUTEMAP_TIMING))
		vty_out(vty, "debug route-map timing\n");
}

/* Configuration write function. */
static int rmap_config_write_debug(struct vty *vty)
{
	int write = 0;

	if (CHECK_FLAG(rmap_debug, DEBUG_ROUTEMAP)) {
		vty_out(vty, "debug route-map\n");
		write++;
	}

	return write;
}

/* Common route map rules */

void *route_map_rule_tag_compile(const char *arg)
{
	unsigned long int tmp;
	char *endptr;
	route_tag_t *tag;

	errno = 0;
	tmp = strtoul(arg, &endptr, 0);
	if (arg[0] == '\0' || *endptr != '\0' || errno || tmp > ROUTE_TAG_MAX)
		return NULL;

	tag = XMALLOC(MTYPE_ROUTE_MAP_COMPILED, sizeof(*tag));
	*tag = tmp;

	return tag;
}

void route_map_rule_tag_free(void *rule)
{
	XFREE(MTYPE_ROUTE_MAP_COMPILED, rule);
}

void route_map_finish(void)
{
	int i;
	struct route_map *map, *next;
	struct route_map_rule_cmd_proxy *proxy;

	/* these 2 hash tables have INIT_HASH initializers, so the "default"
	 * state is "initialized & empty" => fini() followed by init() to
	 * return to that same state
	 */
	while ((proxy = rmap_cmd_name_pop(rmap_match_cmds)))
		(void)proxy;
	rmap_cmd_name_fini(rmap_match_cmds);
	rmap_cmd_name_init(rmap_match_cmds);

	while ((proxy = rmap_cmd_name_pop(rmap_set_cmds)))
		(void)proxy;
	rmap_cmd_name_fini(rmap_set_cmds);
	rmap_cmd_name_init(rmap_set_cmds);

	/*
	 * All protocols are setting these to NULL
	 * by default on shutdown( route_map_finish )
	 * Why are we making them do this work?
	 */
	rmap_daemon_hooks.add = NULL;
	rmap_daemon_hooks.delete = NULL;
	rmap_daemon_hooks.event = NULL;

	/* cleanup route_map */
	for (map = route_map_object_next(NULL); map; map = next) {
		next = route_map_object_next(map);
		policy_object_hold(&map->obj);
		if (map->obj.present)
			route_map_delete(map);
		route_map_clear_updated(map);
		policy_object_release(&map->obj);
	}

	for (i = 1; i < ROUTE_MAP_DEP_MAX; i++)
		hash_clean_and_free(&route_map_dep_hash[i], NULL);

	policy_hold_engine_set(POLICY_ROUTE_MAP, false);
}

/* Increment the use_count counter while attaching the route map */
void route_map_counter_increment(struct route_map *map)
{
	if (map)
		map->use_count++;
}

/* Decrement the use_count counter while detaching the route map. */
void route_map_counter_decrement(struct route_map *map)
{
	if (map) {
		if (map->use_count <= 0)
			return;
		map->use_count--;
	}
}

void route_map_binding_resolve(struct route_map **binding, struct route_map *map)
{
	if (*binding == map)
		return;
	route_map_counter_increment(map);
	*binding = map;
}

void route_map_binding_set(struct route_map **binding, struct route_map *map)
{
	if (*binding == map)
		return;
	route_map_counter_decrement(*binding);
	route_map_counter_increment(map);
	*binding = map;
}

void route_map_binding_release(struct route_map **binding)
{
	route_map_counter_decrement(*binding);
	*binding = NULL;
}

static void show_index_prefix(const struct prefix *prefix, struct route_map_index *const *entry,
			      unsigned int count, void *arg)
{
	struct vty *vty = arg;
	unsigned int i;

	if (prefix)
		vty_out(vty, "  %pFX:", prefix);
	else
		vty_out(vty, "  no prefix list:");
	for (i = 0; i < count; i++)
		vty_out(vty, " %d", entry[i]->pref);
	vty_out(vty, "\n");
}

DEFUN_HIDDEN(show_route_map_pfx_tbl, show_route_map_pfx_tbl_cmd,
	     "show route-map RMAP_NAME prefix-table",
	     SHOW_STR
	     "route-map\n"
	     "route-map name\n"
	     "internal prefix-table\n")
{
	struct route_map *rmap = route_map_lookup_by_name(argv[2]->arg);

	vty_out(vty, "%s:\n", frr_protonameinst);
	if (!rmap)
		return CMD_SUCCESS;
	vty_out(vty, "IPv4 prefix: sequences that name it\n");
	rmap_index_iterate(rmap, AFI_IP, show_index_prefix, vty);
	vty_out(vty, "IPv6 prefix: sequences that name it\n");
	rmap_index_iterate(rmap, AFI_IP6, show_index_prefix, vty);
	return CMD_SUCCESS;
}

/* Initialization of route map vector. */
void route_map_init_new(bool in_backend)
{
	int i;

	for (i = 1; i < ROUTE_MAP_DEP_MAX; i++)
		route_map_dep_hash[i] = hash_create_size(
			8, route_map_dep_hash_make_key, route_map_dep_hash_cmp,
			"Route Map Dep Hash");

	UNSET_FLAG(rmap_debug, DEBUG_ROUTEMAP);
	policy_hold_engine_set(POLICY_ROUTE_MAP, true);

	/* Install route map top node. */
	install_node(&rmap_debug_node);

	/* Install route map commands. */
	install_element(CONFIG_NODE, &debug_rmap_cmd);
	install_element(CONFIG_NODE, &no_debug_rmap_cmd);
	install_element(CONFIG_NODE, &debug_rmap_timing_cmd);

	/* Install show command */
	install_element(ENABLE_NODE, &rmap_clear_counters_cmd);

	install_element(ENABLE_NODE, &rmap_show_name_cmd);
	install_element(ENABLE_NODE, &rmap_show_unused_cmd);

	install_element(ENABLE_NODE, &debug_rmap_cmd);
	install_element(ENABLE_NODE, &no_debug_rmap_cmd);
	install_element(ENABLE_NODE, &debug_rmap_timing_cmd);

	install_element(ENABLE_NODE, &show_route_map_pfx_tbl_cmd);
}

void route_map_init(void)
{
	route_map_init_new(false);
}
