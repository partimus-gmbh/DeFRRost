// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The inventory of the route-map clauses: ONE row per match and set
 * identity of frr-route-map and of every module that augments it
 * (frr-bgp-route-map, frr-ospf-route-map, frr-ospf6-route-map,
 * frr-pim-route-map, frr-zebra-route-map). A row says the rule command the
 * clause installs in the library's engine, the daemons that apply it, the
 * kind and address family of the named object its value names, its
 * operands, the rank of a set clause, and through the daemons and the
 * flags the binding contexts that honour it.
 * Beside the rows: the binding contexts, the library readers of named
 * objects with what each does while the name names nothing, and the
 * processes as backends of the policy modules.
 *
 * "A daemon applies a clause" means: the daemon installs the row's rule
 * command and, for a clause of frr-route-map, registers the hook through
 * which the library hands the clause to it (rmap_match_set_hook). A
 * daemon that loads the module and does neither takes the clause and
 * applies nothing; such a daemon is not in the row.
 *
 * The rows are checked against the schema and the lookups
 * (tests/lib/test_routemap_clauses.c), against what a daemon registers in
 * its own process (routemap_clauses_check_*() below, called by
 * tests/bgpd/test_bgp_routemap_clauses.c after bgpd's init) and against
 * the registrations in the sources of every daemon
 * (tests/lib/test_routemap_clauses.py). The shared policy rules (the
 * operands of a clause, clauses that share a rule or a field in one entry,
 * the bindings mgmtd sees) and the log of a foreign clause read this table and
 * keep no list of their own.
 */

#ifndef _FRR_ROUTEMAP_CLAUSES_H
#define _FRR_ROUTEMAP_CLAUSES_H

#include "routemap.h"

#ifdef __cplusplus
extern "C" {
#endif

/* The daemons that apply route-map clauses, as bits. */
#define ROUTEMAP_DAEMON_BGPD	0x0001
#define ROUTEMAP_DAEMON_ZEBRA	0x0002
#define ROUTEMAP_DAEMON_OSPFD	0x0004
#define ROUTEMAP_DAEMON_OSPF6D	0x0008
#define ROUTEMAP_DAEMON_ISISD	0x0010
#define ROUTEMAP_DAEMON_FABRICD 0x0020
#define ROUTEMAP_DAEMON_PIMD	0x0040
#define ROUTEMAP_DAEMON_PIM6D	0x0080
/* 0x0100 belonged to ripd, 0x0200 to ripngd: retired, never reuse them */
/* every bit above: the first bit that is not a daemon */
#define ROUTEMAP_DAEMON_END 0x0400
/* the bits below ROUTEMAP_DAEMON_END that no daemon has */
#define ROUTEMAP_DAEMON_RETIRED 0x0300

enum routemap_clause_kind {
	ROUTEMAP_CLAUSE_MATCH,
	ROUTEMAP_CLAUSE_SET,
};

/* The kind of the named object the value of a clause names. */
enum routemap_list_kind {
	ROUTEMAP_LIST_NONE = 0,
	/* frr-filter access-list, of the row's list type */
	ROUTEMAP_LIST_ACCESS,
	/* frr-filter prefix-list, of the row's list type */
	ROUTEMAP_LIST_PREFIX,
	/* the lists and the alias of frr-bgp-policy */
	ROUTEMAP_LIST_AS_PATH,
	ROUTEMAP_LIST_COMMUNITY,
	ROUTEMAP_LIST_LARGE_COMMUNITY,
	ROUTEMAP_LIST_EXTCOMMUNITY,
	ROUTEMAP_LIST_COMMUNITY_ALIAS,
};

/* The address family of a named access- or prefix-list (its key type in frr-filter). */
enum routemap_list_type {
	ROUTEMAP_LIST_TYPE_NONE = 0,
	ROUTEMAP_LIST_TYPE_IPV4,
	ROUTEMAP_LIST_TYPE_IPV6,
	ROUTEMAP_LIST_TYPE_MAC,
};

/*
 * The hook of rmap_match_set_hook through which lib/routemap_northbound.c
 * hands a clause of frr-route-map to the daemon; NONE for the clauses of
 * an augment, whose callbacks are the daemon's own.
 */
enum routemap_clause_hook {
	ROUTEMAP_HOOK_NONE = 0,
	ROUTEMAP_HOOK_MATCH_INTERFACE,
	ROUTEMAP_HOOK_MATCH_IP_ADDRESS,
	ROUTEMAP_HOOK_MATCH_IP_ADDRESS_PREFIX_LIST,
	ROUTEMAP_HOOK_MATCH_IP_NEXT_HOP,
	ROUTEMAP_HOOK_MATCH_IP_NEXT_HOP_PREFIX_LIST,
	ROUTEMAP_HOOK_MATCH_IP_NEXT_HOP_TYPE,
	ROUTEMAP_HOOK_MATCH_IPV6_ADDRESS,
	ROUTEMAP_HOOK_MATCH_IPV6_ADDRESS_PREFIX_LIST,
	ROUTEMAP_HOOK_MATCH_IPV6_NEXT_HOP,
	ROUTEMAP_HOOK_MATCH_IPV6_NEXT_HOP_PREFIX_LIST,
	ROUTEMAP_HOOK_MATCH_IPV6_NEXT_HOP_TYPE,
	ROUTEMAP_HOOK_MATCH_METRIC,
	ROUTEMAP_HOOK_MATCH_TAG,
	ROUTEMAP_HOOK_SET_IP_NEXTHOP,
	ROUTEMAP_HOOK_SET_IPV6_NEXTHOP_LOCAL,
	ROUTEMAP_HOOK_SET_METRIC,
	ROUTEMAP_HOOK_SET_MIN_METRIC,
	ROUTEMAP_HOOK_SET_MAX_METRIC,
	ROUTEMAP_HOOK_SET_TAG,
	ROUTEMAP_HOOK_SET_SRTE_COLOR,
	/* the first value that is not a hook */
	ROUTEMAP_HOOK_END,
};

/* The daemon installs the rule only with a loadable module (bgpd -M rpki). */
#define ROUTEMAP_CLAUSE_F_MODULE 0x01
/* The daemon installs the rule only when built with --enable-scripting. */
#define ROUTEMAP_CLAUSE_F_SCRIPTING 0x02
/* The value names the object in one of its forms only ("as-path-access-list NAME"). */
#define ROUTEMAP_CLAUSE_F_LIST_FORM 0x04
/*
 * A set clause whose effect bgpd's RIB table map keeps: the metric, the
 * tag and the next hop of the copy bgp_zebra_announce() installs
 * (bgpd/bgp_zebra.c, the table_map branch); every other set of that map
 * is dropped with the copy.
 */
#define ROUTEMAP_CLAUSE_F_RIB_SET 0x08

/*
 * The order in which the set clauses of one entry run: the clauses that
 * clear an attribute, then the bounds, then those that replace an
 * attribute, then those that add to one, whatever the order of the edits,
 * and within a rank by the name of the identity (routemap_clause_set_cmp()).
 * A match clause has no rank.
 */
enum routemap_set_rank {
	ROUTEMAP_RANK_NONE = 0,
	/* none, delete, exclude */
	ROUTEMAP_RANK_CLEAR,
	/* a bound that the clause which writes the attribute reads */
	ROUTEMAP_RANK_BOUND,
	/* a value that takes the attribute's place */
	ROUTEMAP_RANK_REPLACE,
	/* additive, add, prepend: a value merged into the attribute */
	ROUTEMAP_RANK_ADD,
};

/*
 * The label fields of an EVPN route, each the field of one route type, as
 * bits. Two set clauses with a field in common both write it on one route
 * and are refused in one entry (routemap_clauses_shared_field()).
 */
#define ROUTEMAP_FIELD_EVPN_RT2_LABEL1 0x01
#define ROUTEMAP_FIELD_EVPN_RT2_LABEL2 0x02
#define ROUTEMAP_FIELD_EVPN_RT5_LABEL  0x04

struct routemap_clause {
	/* the module of the identity and the identity: "frr-route-map", "ipv4-prefix-list" */
	const char *module;
	const char *identity;
	/* a condition of match-condition or an action of set-action */
	enum routemap_clause_kind kind;
	/* the str of the route_map_rule_cmd the clause installs */
	const char *rule;
	/* ROUTEMAP_DAEMON_*: the daemons that apply it */
	unsigned int daemons;
	/* the named object its value names, and that object's type */
	enum routemap_list_kind list;
	enum routemap_list_type list_type;
	/* the hook of a clause of frr-route-map */
	enum routemap_clause_hook hook;
	/* ROUTEMAP_CLAUSE_F_* */
	unsigned int flags;
	/*
	 * The operands of the clause: the leaves below rmap-match-condition
	 * or rmap-set-action that carry its value, as paths relative to that
	 * container ("comm-list/comm-list-name").
	 * Groups apart by a blank, every group is required; the
	 * alternatives of a group apart by '|', one of them is enough; a
	 * group that starts with '?' is optional. Every clause has at least
	 * one required group: a clause without a value installs nothing
	 * (lib/routemap_northbound.c, the create callbacks). A boolean
	 * operand is a value only when true: false means nothing to any
	 * daemon, and a permit entry whose only clause is a false match
	 * would match every route.
	 */
	const char *operands;
	/* a set clause: its rank and the attribute it changes ("community") */
	enum routemap_set_rank rank;
	const char *attribute;
	/* a set clause of an EVPN label: ROUTEMAP_FIELD_*, the fields it writes */
	unsigned int fields;
};

/* The rows, in the order of the modules and of the identities in each. */
extern const struct routemap_clause routemap_clauses[];
extern const size_t routemap_clauses_count;

/* The row of module:identity, NULL for none (also for NULL arguments). */
extern const struct routemap_clause *routemap_clause_find(const char *module, const char *identity);
/*
 * The row of a key value as libyang gives it ("frr-bgp-route-map:as-path-list"),
 * NULL for none. A value without a module is not a key of match-condition
 * or set-action and has no row.
 */
extern const struct routemap_clause *routemap_clause_by_value(const char *value);
/*
 * The ADDED event under which the library registers a dependency on an
 * object of kind; RMAP_EVENT_MATCH_ADDED (no dependency) for
 * ROUTEMAP_LIST_NONE and for every value that is not a kind.
 */
extern route_map_event_t routemap_list_event(enum routemap_list_kind kind);
/* The name of one daemon bit ("bgpd"), NULL for anything else. */
extern const char *routemap_daemon_name(unsigned int daemon);

/*
 * The operands (the column operands): whether has(path, arg) holds for
 * one alternative of every required group. When it does not and missing
 * is not NULL, the first group that lacks one is written to missing (its
 * alternatives apart by '|'). A row without operands lacks the group "".
 */
extern bool routemap_clause_operands_present(const struct routemap_clause *row,
					     bool (*has)(const char *path, void *arg), void *arg,
					     char *missing, size_t missing_len);
/* Whether path is one of the operands of row, required or optional. */
extern bool routemap_clause_operand_known(const struct routemap_clause *row, const char *path);
/*
 * Whether path (relative to rmap-match-condition or rmap-set-action, as
 * in the column) exists below node, the match-condition or set-action
 * entry or its container, and is not a boolean set to false. For
 * routemap_clause_operands_present().
 */
extern bool routemap_clause_dnode_has(const char *path, void *node);
/* Whether path exists below node, as above, as a boolean set to false. */
extern bool routemap_clause_dnode_false(const char *path, void *node);
/* The node of path below node, as routemap_clause_dnode_has() finds it, NULL for none. */
extern const struct lyd_node *routemap_clause_dnode_find(const struct lyd_node *node,
							 const char *path);

/*
 * The row whose place a set rule of the library's engine takes: the first
 * that installs the rule command named rule. NULL for a command that no
 * set clause installs. Rows that share a rule never stand in one entry
 * (routemap_clauses_share_rule()), so one place is enough for them.
 */
extern const struct routemap_clause *routemap_clause_by_set_rule(const char *rule);
/*
 * The order in which two set clauses of one entry run: negative when a
 * runs before b, positive after, 0 only for a row and itself. The rank
 * decides, then the name of the identity, then its module. The name is
 * what libyang sorts the list set-action by: within a rank the clauses run
 * as they stand in the configuration. NULL, a rule without a row, runs
 * after every row, 0 against NULL.
 *
 * Clauses of one rank that write one attribute, or of which one reads what
 * the other writes, are settled by their names, unless an entry cannot hold
 * both (routemap_clauses_share_rule(), routemap_clauses_shared_field()). A
 * new clause has to be right at the place its name gives it;
 * tests/lib/test_routemap_set_order.c lists these groups.
 */
extern int routemap_clause_set_cmp(const struct routemap_clause *a,
				   const struct routemap_clause *b);
/*
 * Whether a and b install the same rule of one kind in a daemon that
 * applies both: in one entry the second would replace the first in the
 * library's engine while the tree holds both (the library keeps one rule
 * per rule command in an entry), so such clauses are refused in one entry.
 */
extern bool routemap_clauses_share_rule(const struct routemap_clause *a,
					const struct routemap_clause *b);
/*
 * The first field that a and b both write, as a text for a message, NULL
 * for none and for a row and itself. One entry would write the field twice
 * and lose the first value, so such clauses are refused in one entry.
 */
extern const char *routemap_clauses_shared_field(const struct routemap_clause *a,
						 const struct routemap_clause *b);

/*
 * The bindings that apply a route-map and that mgmtd sees: the consumer
 * kinds of bgpd, and the maps of zebra.
 */
enum routemap_context {
	/* a neighbor's import and export map */
	ROUTEMAP_CTX_BGP_IMPORT = 0,
	ROUTEMAP_CTX_BGP_EXPORT,
	/* in place of the export map for a suppressed path */
	ROUTEMAP_CTX_BGP_UNSUPPRESS,
	/* decides whether a path with the own AS is taken, sets are flushed */
	ROUTEMAP_CTX_BGP_ALLOW_OWN_AS,
	/* the sets make the attributes of a route a met condition sends */
	ROUTEMAP_CTX_BGP_ADVERTISE,
	/* decides only (bgp_conditional_adv.c) */
	ROUTEMAP_CTX_BGP_CONDITION,
	/* the sets make the attributes of the default */
	ROUTEMAP_CTX_BGP_DEFAULT_ORIGINATE,
	/* network, aggregate, suppress map, redistribute */
	ROUTEMAP_CTX_BGP_NETWORK,
	ROUTEMAP_CTX_BGP_AGGREGATE,
	ROUTEMAP_CTX_BGP_SUPPRESS,
	ROUTEMAP_CTX_BGP_REDISTRIBUTE,
	/* the copy installed in zebra keeps metric, tag and next hop only */
	ROUTEMAP_CTX_BGP_RIB,
	/*
	 * VPN leak maps, the EVPN type-5 export map (the export-route-map of
	 * ip-prefix-routes in frr-services). The export map's sets shape the
	 * IP prefix route, but its next hop and Router's MAC are the VTEP's:
	 * a set next hop is only the gateway IP under gateway-ip.
	 */
	ROUTEMAP_CTX_BGP_LEAK,
	ROUTEMAP_CTX_BGP_EVPN_EXPORT,
	/* zebra: the install filter, the kernel table import, the nht filter (decides only) */
	ROUTEMAP_CTX_ZEBRA_PROTOCOL,
	ROUTEMAP_CTX_ZEBRA_IMPORT_TABLE,
	ROUTEMAP_CTX_ZEBRA_NHT,
	/* ROUTEMAP_CTX_ZEBRA_NHT + 1 and + 2 belonged to ripd and ripngd: retired, never reuse them */
	/* the first value that is not a context */
	ROUTEMAP_CTX_END = ROUTEMAP_CTX_ZEBRA_NHT + 3,
};

/* Which set clauses a context keeps. */
enum routemap_context_sets {
	/* every set the daemon applies */
	ROUTEMAP_SETS_ALL,
	/* none: the map decides, its sets are dropped */
	ROUTEMAP_SETS_NONE,
	/* the rows with ROUTEMAP_CLAUSE_F_RIB_SET */
	ROUTEMAP_SETS_RIB,
};

struct routemap_context_info {
	/* "bgp-import" */
	const char *name;
	/* the daemon that applies the map, one ROUTEMAP_DAEMON_* bit */
	unsigned int daemon;
	enum routemap_context_sets sets;
	/* the reader that applies the map: "file:function" */
	const char *reader;
};

/* The contexts, indexed by enum routemap_context. */
extern const struct routemap_context_info routemap_contexts[ROUTEMAP_CTX_END];
/*
 * The contexts that honour row, as bits (1 << enum routemap_context): its
 * daemon applies the row and, for a set clause, the context keeps it.
 */
extern unsigned int routemap_clause_contexts(const struct routemap_clause *row);
/* Whether context honours row; false for a context out of range. */
extern bool routemap_clause_honoured(const struct routemap_clause *row,
				     enum routemap_context context);

/*
 * The library readers of the named policy objects: who reads an object by
 * name and what it does while the name names nothing.
 */
enum routemap_object {
	ROUTEMAP_OBJECT_ACCESS_LIST,
	ROUTEMAP_OBJECT_PREFIX_LIST,
	ROUTEMAP_OBJECT_ROUTE_MAP,
};

enum routemap_missing {
	/* everything the reader decides on is denied or filtered */
	ROUTEMAP_MISSING_DENY,
	/* the reader acts as if no object were named */
	ROUTEMAP_MISSING_NO_POLICY,
	/* everything is permitted (not the same as no policy where a default denies) */
	ROUTEMAP_MISSING_PERMIT,
};

struct routemap_reader {
	/* the processes that read: "pimd pim6d", "every process with a vty" */
	const char *processes;
	enum routemap_object object;
	/* what reads it, in the words of the command */
	const char *consumer;
	/* the function that decides with the object, and its file */
	const char *file;
	const char *function;
	enum routemap_missing missing;
};

extern const struct routemap_reader routemap_readers[];
extern const size_t routemap_readers_count;

/*
 * The processes of FRR as backends of the policy modules: who applies
 * lists and maps, and what each reads today.
 */
/* a backend of /frr-filter:lib: the process has a vty, its access-class reads lists */
#define ROUTEMAP_PROC_FILTER_BACKEND 0x01
/* a backend of /frr-route-map:lib: the process applies maps */
#define ROUTEMAP_PROC_RMAP_BACKEND 0x02
/* today: the process calls access_list_init() or access_list_init_new() */
#define ROUTEMAP_PROC_LISTS_TODAY 0x04
/* today: the process loads frr_filter_info (with callbacks) */
#define ROUTEMAP_PROC_FILTER_INFO_TODAY 0x08
/* today: the process loads frr_route_map_info (with callbacks) */
#define ROUTEMAP_PROC_RMAP_INFO_TODAY 0x10
/* several instances run at once, told apart by -n (its client is "ospfd-2") */
#define ROUTEMAP_PROC_INSTANCES 0x20

struct routemap_process {
	/* the daemon's name, the client name for mgmtd without the instance */
	const char *name;
	/* its ROUTEMAP_DAEMON_* bit, 0 for a process that applies no clause */
	unsigned int daemon;
	/* ROUTEMAP_PROC_* */
	unsigned int flags;
	/* the files that hold its module list and its init, apart by a blank */
	const char *sources;
	/* which process of the binary is the backend, where not all are */
	const char *role;
};

extern const struct routemap_process routemap_processes[];
extern const size_t routemap_processes_count;
/* The process name, NULL for none. */
extern const struct routemap_process *routemap_process_find(const char *name);

/*
 * The runtime check of a clause in the process (the checks that need a
 * daemon's runtime), for the VALIDATE event of the library's callbacks:
 * - the process applies row: a required operand of the row's identity has
 *   a configuration callback in this process (its module is loaded with
 *   callbacks), and for a clause of frr-route-map, whose callbacks are
 *   the library's, the process registered the row's hook. The name of the
 *   row's rule decides nothing here: another module's identity can install
 *   a rule of the same name (frr-ospf-route-map and frr-ospf6-route-map,
 *   "metric-type");
 * - and then the rule of row must be installed (rpki and aspa without
 *   bgpd -M rpki, script without scripting, a hook without its rule).
 * False with the reason in errmsg when the process applies row and has
 * not installed its rule. A clause the process does not apply passes:
 * it is accepted and ignored there.
 */
extern bool routemap_clause_runtime_ok(const struct routemap_clause *row, char *errmsg,
				       size_t errmsg_len);
/* Whether the process applies row (the first condition above). */
extern bool routemap_clause_applied_here(const struct routemap_clause *row);

/* A finding of a check: the row it is about (NULL: none) and what does not hold. */
typedef void (*routemap_clause_report_fn)(const struct routemap_clause *row, const char *finding,
					  void *arg);

/*
 * In a process in which daemon (one ROUTEMAP_DAEMON_* bit) has run its
 * route-map init: every row of the daemon has its rule command installed
 * (a row with ROUTEMAP_CLAUSE_F_MODULE or _F_SCRIPTING may lack it) and,
 * for a clause of frr-route-map, its hook registered; a hook of a row
 * that is not the daemon's is not registered (the library would hand the
 * clause to a rule the daemon may not have). The number of findings.
 */
extern unsigned int routemap_clauses_check_rows(unsigned int daemon,
						routemap_clause_report_fn report, void *arg);
/*
 * In the same process: every rule command installed is the rule of a row
 * of the daemon of the same kind. The number of findings.
 */
extern unsigned int routemap_clauses_check_rules(unsigned int daemon,
						 routemap_clause_report_fn report, void *arg);
/*
 * In the same process: every set clause of the daemon whose value names
 * an object declares the dependency in its rule command
 * (func_get_dependency), so that a change of the object makes the daemon
 * evaluate the map anew. A match clause registers the dependency through
 * the event its caller passes, which is not the rule command's: it is not
 * checked here. The number of findings.
 */
extern unsigned int routemap_clauses_check_dependencies(unsigned int daemon,
							routemap_clause_report_fn report,
							void *arg);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_ROUTEMAP_CLAUSES_H */
