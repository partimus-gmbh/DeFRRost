// SPDX-License-Identifier: GPL-2.0-or-later
/* Route map function.
 * Copyright (C) 1998 Kunihiro Ishiguro
 */

#ifndef _ZEBRA_ROUTEMAP_H
#define _ZEBRA_ROUTEMAP_H

#include "typesafe.h"
#include "prefix.h"
#include "memory.h"
#include "qobj.h"
#include "vty.h"
#include "policy_object.h"
#include "lib/plist.h"
#include "lib/plist_int.h"

#ifdef __cplusplus
extern "C" {
#endif

DECLARE_MTYPE(ROUTE_MAP_NAME);
DECLARE_MTYPE(ROUTE_MAP_RULE);
DECLARE_MTYPE(ROUTE_MAP_COMPILED);

#define DEBUG_ROUTEMAP 0x01
#define DEBUG_ROUTEMAP_DETAIL 0x02
#define DEBUG_ROUTEMAP_TIMING 0x04
extern uint32_t rmap_debug;

/* Route map's type. */
enum route_map_type { RMAP_PERMIT, RMAP_DENY, RMAP_ANY };

/* Route-map's action reason */
enum route_map_action_reason {
	route_map_action_none,
	route_map_action_map_null,
	route_map_action_no_index,
	route_map_action_next_deny,
	route_map_action_exit,
	route_map_action_goto_null,
	route_map_action_index_deny,
};

typedef enum {
	RMAP_DENYMATCH,
	RMAP_PERMITMATCH
} route_map_result_t;

/*
 * Route-map match or set result "Eg: match evpn vni xx"
 * route-map match cmd always returns match/nomatch/noop
 *    match--> found a match
 *    nomatch--> didn't find a match
 *    noop--> not applicable
 * route-map set returns okay/error
 *    okay --> set was successful
 *    error --> set was not successful
 */
enum route_map_cmd_result_t {
	/*
	 * route-map match cmd results
	 */
	RMAP_MATCH,
	RMAP_NOMATCH,
	RMAP_NOOP,
	/*
	 * route-map set cmd results
	 */
	RMAP_OKAY,
	RMAP_ERROR
};

typedef enum { RMAP_EXIT, RMAP_GOTO, RMAP_NEXT } route_map_end_t;

typedef enum {
	RMAP_EVENT_SET_ADDED,
	RMAP_EVENT_SET_DELETED,
	RMAP_EVENT_SET_REPLACED,
	RMAP_EVENT_MATCH_ADDED,
	RMAP_EVENT_MATCH_DELETED,
	RMAP_EVENT_MATCH_REPLACED,
	RMAP_EVENT_INDEX_ADDED,
	RMAP_EVENT_INDEX_DELETED,
	RMAP_EVENT_CALL_ADDED, /* call to another routemap added */
	RMAP_EVENT_CALL_DELETED,
	RMAP_EVENT_PLIST_ADDED,
	RMAP_EVENT_PLIST_DELETED,
	RMAP_EVENT_CLIST_ADDED,
	RMAP_EVENT_CLIST_DELETED,
	RMAP_EVENT_ECLIST_ADDED,
	RMAP_EVENT_ECLIST_DELETED,
	RMAP_EVENT_LLIST_ADDED,
	RMAP_EVENT_LLIST_DELETED,
	RMAP_EVENT_ASLIST_ADDED,
	RMAP_EVENT_ASLIST_DELETED,
	RMAP_EVENT_FILTER_ADDED,
	RMAP_EVENT_FILTER_DELETED,
	/* an alias of a community or large community (bgpd `match alias`) */
	RMAP_EVENT_ALIAS_ADDED,
	RMAP_EVENT_ALIAS_DELETED,
} route_map_event_t;

/* Depth limit in RMAP recursion using RMAP_CALL. */
#define RMAP_RECURSION_LIMIT      10

/* Route map rule structure for matching and setting. */
struct route_map_rule_cmd {
	/* Route map rule name (e.g. as-path, metric) */
	const char *str;

	/* Function for value set or match. */
	enum route_map_cmd_result_t (*func_apply)(void *rule,
						  const struct prefix *prefix,
						  void *object);

	/* Compile argument and return result as void *. */
	void *(*func_compile)(const char *);

	/* Free allocated value by func_compile (). */
	void (*func_free)(void *);

	/** To get the rule key after Compilation **/
	void *(*func_get_rmap_rule_key)(void *val);

	/*
	 * For a set command whose argument can name a list: where in arg the
	 * name of the list starts (the return value, a pointer into arg) and
	 * its length (into len), and the ADDED event of the list's kind (into
	 * event); NULL where arg names none. The name is a span of arg, so no
	 * length of a name can be too long for it. The library copies the
	 * name, registers the dependency with the rule (as a match registers
	 * the event its caller passes) and takes it back when the rule goes.
	 */
	const char *(*func_get_dependency)(const char *arg, size_t *len, route_map_event_t *event);

	/*
	 * What func_compile does not say of an argument: false with the reason
	 * in errmsg for one that a configuration must not have. NULL for a rule
	 * that takes whatever compiles.
	 */
	bool (*func_check)(const char *arg, char *errmsg, size_t errmsg_len);
};

/* Route map apply error. */
enum rmap_compile_rets {
	RMAP_COMPILE_SUCCESS,

	/* Route map rule is missing. */
	RMAP_RULE_MISSING,

	/* Route map rule can't compile */
	RMAP_COMPILE_ERROR,

};

struct routemap_clause;

/* Route map rule. This rule has both `match' rule and `set' rule. */
struct route_map_rule {
	/* Rule type. */
	const struct route_map_rule_cmd *cmd;

	/* For pretty printing. */
	char *rule_str;

	/* Pre-compiled match rule. */
	void *value;

	/*
	 * The named entity (a list) this rule depends on, NULL for none, and
	 * the ADDED event it is registered under. The rule owns that one
	 * registration in the dependency tables: whatever removes the rule (its
	 * own delete, a replacement, the delete of its sequence or of its map)
	 * takes it back in route_map_rule_delete().
	 */
	char *dep_name;
	route_map_event_t dep_event;

	/*
	 * A set rule's row in the inventory (lib/routemap_clauses.h), which
	 * decides its place among the sets of the entry; NULL for a match rule
	 * and for a command that is no clause.
	 */
	const struct routemap_clause *clause;

	/* Linked list. */
	struct route_map_rule *next;
	struct route_map_rule *prev;
};

/* Route map rule list. */
struct route_map_rule_list {
	struct route_map_rule *head;
	struct route_map_rule *tail;
};

/* Why a clause makes its entry inactive in this process. */
enum route_map_inactive_reason {
	/* another daemon's clause */
	ROUTE_MAP_INACTIVE_FOREIGN,
	/* its rule is not installed in this run */
	ROUTE_MAP_INACTIVE_NO_RULE,
	/* its rule does not take the value */
	ROUTE_MAP_INACTIVE_VALUE,
};

struct route_map_inactive {
	/* "module:identity" */
	char *clause;
	enum route_map_inactive_reason reason;
};

/* Route map index structure. */
struct route_map_index {
	struct route_map *map;
	/* one of the entries of map now (policy_object_edit()) */
	bool linked;
	char *description;

	/* Preference of this route map rule. */
	int pref;

	/* Route map type permit or deny. */
	enum route_map_type type;

	/* Do we follow old rules, or hop forward? */
	route_map_end_t exitpolicy;

	/* If we're using "GOTO", to where do we go? */
	int nextpref;

	/* If we're using "CALL", to which route-map do ew go? */
	char *nextrm;

	/*
	 * The clauses of the entry this process does not apply or cannot, as a
	 * dynamic array (lib/darr.h), NULL for none. An entry with one never
	 * matches here, its sets never run, and the evaluation goes on with the
	 * next entry, whether it is reached in order, by the prefix index, by
	 * on-match goto or by call.
	 */
	struct route_map_inactive *inactive;

	/* Matching rule list. */
	struct route_map_rule_list match_list;
	/* in the order of routemap_clause_set_cmp(), kept by route_map_add_set() */
	struct route_map_rule_list set_list;

	/* Make linked list. */
	struct route_map_index *next;
	struct route_map_index *prev;

	/* Keep track how many times we've try to apply */
	uint64_t applied;
	uint64_t applied_clear;
	uint64_t time_ns;

	QOBJ_FIELDS;
};
DECLARE_QOBJ_TYPE(route_map_index);

/* route map maximum length. Not strictly the maximum xpath length but cannot be
 * greater
 */
#define RMAP_NAME_MAXLEN XPATH_MAXLEN

/* The clauses the prefix index of a map is built from (lib/routemap_walk.c). */
#define RMAP_MATCH_IPV4_PREFIX_LIST "ip address prefix-list"
#define RMAP_MATCH_IPV6_PREFIX_LIST "ipv6 address prefix-list"

struct rmap_index;

/*
 * The route-map of a name (lib/policy_object.h): one object, whatever its
 * entries are, also while nothing defines the name.
 */
struct route_map {
	struct policy_object obj;
	/* Name of route map. */
	char *name;

	/* Route map's rule. */
	struct route_map_index *head;
	struct route_map_index *tail;

	/* A change the daemon has not acted on yet. It holds the map. */
	bool to_be_processed;
	bool optimization_disabled;

	/* How many times have we applied this route-map */
	uint64_t applied;
	uint64_t applied_clear;
	uint64_t time_ns;

	/*
	 * Its users: those that hold it (route_map_hold()), and those that
	 * look it up by its name again and count themselves.
	 */
	unsigned int holders;
	uint16_t use_count;

	/*
	 * Which entries can match a prefix, for IPv4 and for IPv6
	 * (lib/routemap_walk.c). NULL until a walk needs it.
	 */
	struct rmap_index *prefix_index[2];

	QOBJ_FIELDS;
};
DECLARE_QOBJ_TYPE(route_map);

/* Route-map match conditions */
/* Prototypes. */
extern void route_map_init(void);
extern void route_map_init_new(bool in_backend);

/*
 * This should only be called on shutdown
 * Additionally this function sets the hooks to NULL
 * before any processing is done.
 */
extern void route_map_finish(void);

/* Add match statement to route map. */
extern enum rmap_compile_rets route_map_add_match(struct route_map_index *index,
						  const char *match_name,
						  const char *match_arg,
						  route_map_event_t type);

/* Delete specified route match rule. */
extern enum rmap_compile_rets
route_map_delete_match(struct route_map_index *index,
		       const char *match_name, const char *match_arg,
		       route_map_event_t type);

extern const char *route_map_get_match_arg(struct route_map_index *index,
					   const char *match_name);

/* Add route-map set statement to the route map. */
extern enum rmap_compile_rets route_map_add_set(struct route_map_index *index,
						const char *set_name,
						const char *set_arg);

/* Delete route map set rule. */
extern enum rmap_compile_rets
route_map_delete_set(struct route_map_index *index,
		     const char *set_name, const char *set_arg);

/* struct route_map_rule_cmd is kept const in order to not have writable
 * function pointers (which is a security benefit.)  Hence, below struct is
 * used as proxy for hashing these for by-name lookup.
 */

PREDECL_HASH(rmap_cmd_name);

struct route_map_rule_cmd_proxy {
	struct rmap_cmd_name_item itm;
	const struct route_map_rule_cmd *cmd;
};

/* ... and just automatically create a proxy struct for each call location
 * to route_map_install_{match,set} to avoid unnecessarily added boilerplate
 * for each route-map user
 */

#define route_map_install_match(c)                                             \
	do {                                                                   \
		static struct route_map_rule_cmd_proxy proxy = {.cmd = c};     \
		_route_map_install_match(&proxy);                              \
	} while (0)

#define route_map_install_set(c)                                               \
	do {                                                                   \
		static struct route_map_rule_cmd_proxy proxy = {.cmd = c};     \
		_route_map_install_set(&proxy);                                \
	} while (0)

/* Install rule command to the match list. */
extern void _route_map_install_match(struct route_map_rule_cmd_proxy *proxy);

/*
 * Install rule command to the set list.
 *
 * When installing a particular item, Allow a difference of handling
 * of bad cli inputted(return NULL) -vs- this particular daemon cannot use
 * this form of the command(return a pointer and handle it appropriately
 * in the apply command).  See 'set metric' command
 * as it is handled in ospfd.
 */
extern void _route_map_install_set(struct route_map_rule_cmd_proxy *proxy);

/*
 * The rule command the process installed under name, of the set list when
 * set is true, else of the match list; NULL where it installed none. For
 * the inventory of the clauses (lib/routemap_clauses.c), which compares it
 * with what each daemon registers.
 */
extern const struct route_map_rule_cmd *route_map_rule_cmd_find(bool set, const char *name);
/* fn for every rule command the process installed in the set or the match list. */
extern void route_map_rule_cmd_walk(bool set,
				    void (*fn)(const struct route_map_rule_cmd *cmd, void *arg),
				    void *arg);

/*
 * Whether the rule command name (of the set list when set is true) takes
 * arg: it has nothing against it (func_check), and its compile function, run
 * and freed at once, gives a result as route_map_add_match() or
 * route_map_add_set() needs it. True where the process installed no such
 * rule. A reason that the rule gives is written to errmsg.
 */
extern bool route_map_rule_takes(bool set, const char *name, const char *arg, char *errmsg,
				 size_t errmsg_len);

/* Lookup route map by name. */
extern struct route_map *route_map_lookup_by_name(const char *name);

/*
 * Hold the map of the name, for a user that is bound to it: the map is the
 * same one until route_map_release(), also while nothing defines the name.
 * Never NULL.
 */
extern struct route_map *route_map_hold(const char *name);
/* End the hold of map (NULL: nothing). */
extern void route_map_release(struct route_map *map);
/* The binding *held is to the name from now on, NULL or "" for none. */
extern void route_map_bind(struct route_map **held, const char *name);
/* The map a user holds, NULL while nothing defines it, or when he holds none. */
static inline struct route_map *route_map_live(struct route_map *map)
{
	return map && map->obj.present ? map : NULL;
}

/* Simple helper to warn if route-map does not exist. */
struct route_map *route_map_lookup_warn_noexist(struct vty *vty, const char *name);

/* Apply route map to the object. */
extern route_map_result_t route_map_apply_ext(struct route_map *map,
					      const struct prefix *prefix,
					      void *match_object,
					      void *set_object, int *pref);
#define route_map_apply(map, prefix, object)                                   \
	route_map_apply_ext(map, prefix, object, object, NULL)

extern void route_map_add_hook(void (*func)(const char *));
extern void route_map_delete_hook(void (*func)(const char *));

/*
 * This is the callback for when something has changed about a
 * route-map.  The interested parties can register to receive
 * this data.
 *
 * name - Is the name of the changed route-map
 */
extern void route_map_event_hook(void (*func)(const char *name));
extern int route_map_mark_updated(const char *name);
extern void route_map_walk_update_list(void (*update_fn)(char *name));
extern void route_map_upd8_dependency(route_map_event_t type, const char *arg,
				      const char *rmap_name);
extern void route_map_notify_dependencies(const char *affected_name,
					  route_map_event_t event);
/*
 * name changed: tell the daemon's event hook (held during a transaction)
 * and the maps that call name.
 */
extern void route_map_notify_event(const char *name);
/*
 * An entry with prefix came into the prefix list name or went out of it, the
 * list is as it is now: for the prefix index of the maps that use it.
 */
extern void route_map_prefix_list_changed(const char *name, const struct prefix *prefix);
/*
 * The answer of a clause that names a list of afi, about prefix. False where
 * prefix is of another family, where there is no such list and where a
 * prefix list has no entry. address_mode: prefix is an address, the lengths
 * of the entries do not count.
 */
extern enum route_map_cmd_result_t route_map_match_prefix_list(afi_t afi, const char *name,
							       const struct prefix *prefix,
							       bool address_mode);
extern enum route_map_cmd_result_t route_map_match_access_list(afi_t afi, const char *name,
							       const struct prefix *prefix);
extern bool route_map_depends_on(route_map_event_t event, const char *dep_name,
				 const char *rmap_name);
extern void *route_map_rule_tag_compile(const char *arg);
extern void route_map_rule_tag_free(void *rule);

/* Increment the route-map used counter */
extern void route_map_counter_increment(struct route_map *map);

/* Decrement the route-map used counter */
extern void route_map_counter_decrement(struct route_map *map);

/*
 * A binding that names a route-map and counts the map it holds (the
 * counter above) takes map, the map of that name now (NULL: there is
 * none): a map it did not hold is counted. A binding resolves its name
 * here whenever the maps change, so a map that comes after the binding is
 * counted like one that was there before it. The map held before is this
 * one or one that is being deleted, whose count no longer matters.
 */
extern void route_map_binding_resolve(struct route_map **binding, struct route_map *map);
/*
 * A binding that counts its map takes map (NULL: none) in place of the one
 * it holds: the one it held is released, map counted. A binding releases
 * the map it holds, and only that one, on every path that ends it: never
 * a map found by its name, which another binding may have counted.
 */
extern void route_map_binding_set(struct route_map **binding, struct route_map *map);
/* The binding ends: the map it holds is released, it holds none. */
extern void route_map_binding_release(struct route_map **binding);

/* The defined map behind map in the order of the names, the first one for NULL. */
extern struct route_map *route_map_next(struct route_map *map);
extern struct route_map *route_map_get(const char *name);
extern void route_map_delete(struct route_map *map);
extern struct route_map_index *route_map_index_get(struct route_map *map,
						   enum route_map_type type,
						   int pref);
extern void route_map_index_delete(struct route_map_index *index, int notify);
/*
 * An entry for map that is none of it yet: it gets its clauses and then its
 * place, or the place of the entry it is made from, with policy_object_edit().
 */
extern struct route_map_index *route_map_index_make(struct route_map *map, int pref);
/* clause ("module:identity") makes entry inactive. */
extern void route_map_index_inactive(struct route_map_index *index, const char *clause,
				     enum route_map_inactive_reason reason);

/* routemap_northbound.c */
extern const struct frr_yang_module_info frr_route_map_info;
extern const struct frr_yang_module_info frr_route_map_cli_info;

extern void route_map_show_debug(struct vty *vty);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_ROUTEMAP_H */
