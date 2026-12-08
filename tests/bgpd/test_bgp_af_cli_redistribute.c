// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Cases of the call probe of the address-family commands (test_bgp_af_cli.c,
 * whose frame test_bgp_af_cli.h describes) for redistribution,
 * maximum-paths, prefer-global and upa of an address family.
 * The case names are in test_bgp_af_cli_redistribute.py in the order the program
 * prints them.
 *
 * The redistribute commands. A case gives the lines of its setup,
 * then its command, in the node of IPv4 or IPv6 unicast or in the router
 * node (the hidden aliases of the IPv4 commands) of the default instance or
 * of RED, each line in a session of its own. It compares, for the command:
 * - the result code and the bytes it printed (a session of a terminal: the
 *   note of a route-map that does not exist goes to a shell session only
 *   and is not seen here);
 * - every call of the stand-ins of test_bgp_af_cli_redistribute.h, in order, with its
 *   instance (the default instance or RED), its arguments and its answer,
 *   and that no other stand-in of the program was called. An entry handed
 *   to the route-map or metric steps is compared with the one
 *   bgp_redist_add() answered in the same command ("added");
 * - the entry of the command's type and instance of the protocol in its
 *   instance and afi (bgp_redist_lookup()): absent, or its route-map name,
 *   whether a route-map was found by it and its metric; and whether the
 *   type (and instance) is registered in the process's zclient for the VRF
 *   of the instance (the bitmap of the VRF for an instance 0, the list of
 *   instances of the protocol else, the table and the VRF for
 *   table-direct). Where a case is about two instances, the same for the
 *   other one.
 * Behind each case the entries of both instances are removed with
 * bgp_redistribute_unset() (RED first), and the case checks that neither
 * instance has an entry of the five types the cases use (connected,
 * static, ospf, table, table-direct) in either afi and that none of them
 * is registered for either VRF.
 *
 * The program has no connection to zebra: no message to zebra is sent and
 * none is seen. No instance has a path, so the walks over the table of
 * IPv4 or IPv6 unicast (the metric steps, bgp_redistribute_withdraw()) find
 * nothing. VRF RED has no ID here (VRF_UNKNOWN, checked before the cases):
 * the bitmap of VRFs neither takes nor finds that ID, so a type of instance
 * 0 is never registered for RED. The lists of instances and of tables do
 * take it.
 *
 * Maximum-paths, nexthop prefer-global and upa. A case gives the
 * lines of its setup and then its command, each in a session of its own,
 * in an address-family node or the router node of the default instance or
 * of RED. It compares the result code and the bytes the command printed,
 * the number of calls of all stand-ins of the program, and:
 * - maximum-paths: the calls of the stand-in of the recalculation with its
 *   instance and the values of the command's family AT the call (maxpaths
 *   of eBGP and iBGP, equal-cluster-length), and afterwards these three
 *   values of every family of both instances (the command's family as
 *   due, every other as before the command). The process's multipath_num
 *   is lowered for the cases of the limit only, behind the setup.
 * - nexthop prefer-global: the soft clears (the frame's stand-in of
 *   peer_clear_soft()), each with its peer, afi, safi, its kind, and the
 *   value of the command's family AT the call; due is, for each wire
 *   family that reads the command's slot (bgp_cfg_safi(), labeled unicast
 *   reads unicast's, its own slot has no reader) in the order of the
 *   SAFIs, one clear per neighbor of the instance's list of peers that is
 *   active in that family, in the order of that list, read before the
 *   command (the walk of
 *   bgp_clear() in bgp_vty.c; this reads the same list and so does not show
 *   a walk that takes another list, only one that skips, repeats or
 *   reorders). No message to zebra: before the command, the case checks
 *   that zebra was told "disabled" and that no neighbor of the instance
 *   restarts gracefully. One case lets every clear fail (the walk goes
 *   on, the failure is logged, not printed). Afterwards the value of every
 *   family of both instances.
 * - upa: the calls of the two stand-ins in order, with the instance, the
 *   family and upa_enabled, upa_drop and upa_max_routes of the family AT
 *   the call, and afterwards these three values of every family of both
 *   instances.
 * A case puts back what it compared (and multipath_num) and the answer of
 * the clears. The nodes are the ones each command is installed in: the
 * router node (maximum-paths), IPv4 and IPv6 unicast and labeled-unicast
 * (maximum-paths), IPv6 unicast, multicast and labeled-unicast (prefer-
 * global), IPv4 and IPv6 unicast (upa); RED where it has the node.
 */

#include <zebra.h>

#include "command.h"
#include "linklist.h"
#include "printfrr.h"
#include "routemap.h"
#include "vrf.h"
#include "zclient.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_ls.h"
#include "bgpd/bgp_memory.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_srv6.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_zebra.h"

#include "tests/bgpd/test_bgp_af_cli.h"
#include "tests/bgpd/test_bgp_af_cli_redistribute.h"

/* The two instances of the fixture, for the names in the log. */
static struct bgp *redistribute_def;
static struct bgp *redistribute_red;

/* The log of the stand-ins of this file during the last command. */
#define REDISTRIBUTE_CALLS 16
static char redistribute_log[REDISTRIBUTE_CALLS][128];
static int redistribute_calls;
/* What bgp_redist_add() answered last during the command. */
static struct bgp_redist *redistribute_added;

static const char *redistribute_instance_name(const struct bgp *bgp)
{
	if (bgp == redistribute_def)
		return "default";
	if (bgp == redistribute_red)
		return "RED";
	return "another";
}

static const char *redistribute_entry_name(const struct bgp_redist *red)
{
	return red == redistribute_added ? "added" : "another";
}

/* A call begins: its place in the log (-1 beyond REDISTRIBUTE_CALLS), and the frame is told. */
static int redistribute_call(const char *callee, struct bgp *bgp, uintptr_t a0, uintptr_t a1,
			     uintptr_t a2, uintptr_t a3)
{
	probe_note_call_args(callee, bgp, a0, a1, a2, a3, 0);
	if (redistribute_calls >= REDISTRIBUTE_CALLS) {
		redistribute_calls++;
		return -1;
	}
	redistribute_log[redistribute_calls][0] = '\0';
	return redistribute_calls++;
}

static void redistribute_write(int i, const char *fmt, ...) PRINTFRR(2, 3);
static void redistribute_write(int i, const char *fmt, ...)
{
	va_list ap;
	size_t len;

	if (i < 0)
		return;
	len = strlen(redistribute_log[i]);
	va_start(ap, fmt);
	vsnprintfrr(redistribute_log[i] + len, sizeof(redistribute_log[i]) - len, fmt, ap);
	va_end(ap);
}

struct bgp_redist *__wrap_bgp_redist_add(struct bgp *bgp, afi_t afi, uint8_t type,
					 unsigned short instance)
{
	struct bgp_redist *red;
	int i;

	if (!probe_running())
		return __real_bgp_redist_add(bgp, afi, type, instance);

	i = redistribute_call("bgp_redist_add", bgp, afi, type, instance, 0);
	redistribute_write(i, "add %s %s %s %u", redistribute_instance_name(bgp), afi2str(afi),
			   zebra_route_string(type), instance);
	red = __real_bgp_redist_add(bgp, afi, type, instance);
	redistribute_added = red;
	return red;
}

bool __wrap_bgp_redistribute_rmap_set(struct bgp_redist *red, const char *name,
				      struct route_map *route_map)
{
	bool changed;
	int i;

	if (!probe_running())
		return __real_bgp_redistribute_rmap_set(red, name, route_map);

	i = redistribute_call("bgp_redistribute_rmap_set", NULL, (uintptr_t)red, (uintptr_t)name,
			      (uintptr_t)route_map, 0);
	redistribute_write(i, "rmap_set %s %s %s", redistribute_entry_name(red), name,
			   route_map ? route_map->name : "none");
	changed = __real_bgp_redistribute_rmap_set(red, name, route_map);
	redistribute_write(i, " -> %d", changed);
	return changed;
}

bool __wrap_bgp_redistribute_rmap_unset(struct bgp_redist *red)
{
	bool changed;
	int i;

	if (!probe_running())
		return __real_bgp_redistribute_rmap_unset(red);

	i = redistribute_call("bgp_redistribute_rmap_unset", NULL, (uintptr_t)red, 0, 0, 0);
	redistribute_write(i, "rmap_unset %s", redistribute_entry_name(red));
	changed = __real_bgp_redistribute_rmap_unset(red);
	redistribute_write(i, " -> %d", changed);
	return changed;
}

bool __wrap_bgp_redistribute_metric_set(struct bgp *bgp, struct bgp_redist *red, afi_t afi,
					int type, uint32_t metric)
{
	bool changed;
	int i;

	if (!probe_running())
		return __real_bgp_redistribute_metric_set(bgp, red, afi, type, metric);

	i = redistribute_call("bgp_redistribute_metric_set", bgp, (uintptr_t)red, afi, type,
			      metric);
	redistribute_write(i, "metric_set %s %s %s %s %u", redistribute_instance_name(bgp),
			   redistribute_entry_name(red), afi2str(afi), zebra_route_string(type),
			   metric);
	changed = __real_bgp_redistribute_metric_set(bgp, red, afi, type, metric);
	redistribute_write(i, " -> %d", changed);
	return changed;
}

bool __wrap_bgp_redistribute_metric_unset(struct bgp *bgp, struct bgp_redist *red, afi_t afi,
					  int type)
{
	bool changed;
	int i;

	if (!probe_running())
		return __real_bgp_redistribute_metric_unset(bgp, red, afi, type);

	i = redistribute_call("bgp_redistribute_metric_unset", bgp, (uintptr_t)red, afi, type, 0);
	redistribute_write(i, "metric_unset %s %s %s %s", redistribute_instance_name(bgp),
			   redistribute_entry_name(red), afi2str(afi), zebra_route_string(type));
	changed = __real_bgp_redistribute_metric_unset(bgp, red, afi, type);
	redistribute_write(i, " -> %d", changed);
	return changed;
}

int __wrap_bgp_redistribute_set(struct bgp *bgp, afi_t afi, int type, unsigned short instance,
				bool changed)
{
	int ret;
	int i;

	if (!probe_running())
		return __real_bgp_redistribute_set(bgp, afi, type, instance, changed);

	i = redistribute_call("bgp_redistribute_set", bgp, afi, type, instance, changed);
	redistribute_write(i, "set %s %s %s %u changed %d", redistribute_instance_name(bgp),
			   afi2str(afi), zebra_route_string(type), instance, changed);
	ret = __real_bgp_redistribute_set(bgp, afi, type, instance, changed);
	redistribute_write(i, " -> %d", ret);
	return ret;
}

void __wrap_bgp_redistribute_unset(struct bgp *bgp, afi_t afi, int type, unsigned short instance)
{
	int i;

	if (!probe_running()) {
		__real_bgp_redistribute_unset(bgp, afi, type, instance);
		return;
	}

	i = redistribute_call("bgp_redistribute_unset", bgp, afi, type, instance, 0);
	redistribute_write(i, "unset %s %s %s %u", redistribute_instance_name(bgp), afi2str(afi),
			   zebra_route_string(type), instance);
	__real_bgp_redistribute_unset(bgp, afi, type, instance);
}

void __wrap_bgp_redistribute_withdraw(struct bgp *bgp, afi_t afi, int type, unsigned short instance)
{
	int i;

	if (!probe_running()) {
		__real_bgp_redistribute_withdraw(bgp, afi, type, instance);
		return;
	}

	i = redistribute_call("bgp_redistribute_withdraw", bgp, afi, type, instance, 0);
	redistribute_write(i, "withdraw %s %s %s %u", redistribute_instance_name(bgp),
			   afi2str(afi), zebra_route_string(type), instance);
	__real_bgp_redistribute_withdraw(bgp, afi, type, instance);
}

/* The node of a line: an address-family node of the frame, or the router node. */
#define REDISTRIBUTE_ROUTER AF_PROBE_FAMILIES

struct redistribute_line {
	/* AF_PROBE_DEF or AF_PROBE_RED, NULL: no line */
	const char *instance;
	int family;
	const char *line;
	/* for a line of the setup: its result */
	int code;
};

/* An entry: its instance (true: RED), afi, type and instance of the protocol. */
struct redistribute_key {
	bool in_red;
	afi_t afi;
	int type;
	unsigned short instance;
};

struct redistribute_case {
	const char *name;
	struct redistribute_line setup[3];
	struct redistribute_line command;
	int code;
	const char *answer;
	/* the calls due, in their order, NULL behind the last */
	const char *calls[8];
	struct redistribute_key key;
	const char *state;
	/* a second entry where the case is about two instances (state NULL: none) */
	struct redistribute_key other;
	const char *other_state;
};

/* The texts of the refusals, the bytes of the classic CLI. */
#define REDISTRIBUTE_TABLE_254 "% 'table-direct', can not use 254 routing table\n"
#define REDISTRIBUTE_TABLE_255 "% 'table-direct', can not use 255 routing table\n"
#define REDISTRIBUTE_VRF_ONLY  "% Only default BGP instance can use 'table-direct'\n"

/* The states of an entry. */
#define REDISTRIBUTE_NONE	  "no entry, not registered"
#define REDISTRIBUTE_PLAIN	  "entry rmap=- map=- metric=-, registered"
#define REDISTRIBUTE_PLAIN_UNREG  "entry rmap=- map=- metric=-, not registered"
#define REDISTRIBUTE_RM		  "entry rmap=RM map=- metric=-, registered"
#define REDISTRIBUTE_METRIC_10	  "entry rmap=- map=- metric=10, registered"
#define REDISTRIBUTE_RM_METRIC_10 "entry rmap=RM map=- metric=10, registered"
#define REDISTRIBUTE_RM_METRIC_20 "entry rmap=RM map=- metric=20, registered"

#define REDISTRIBUTE_DEF4(line) { AF_PROBE_DEF, AF_PROBE_4U, line }
#define REDISTRIBUTE_DEF6(line) { AF_PROBE_DEF, AF_PROBE_6U, line }
#define REDISTRIBUTE_DEFR(line) { AF_PROBE_DEF, REDISTRIBUTE_ROUTER, line }
#define REDISTRIBUTE_RED4(line) { AF_PROBE_RED, AF_PROBE_4U, line }
#define REDISTRIBUTE_RED6(line) { AF_PROBE_RED, AF_PROBE_6U, line }
#define REDISTRIBUTE_REDR(line) { AF_PROBE_RED, REDISTRIBUTE_ROUTER, line }

#define REDISTRIBUTE_D4(type, instance) { false, AFI_IP, type, instance }
#define REDISTRIBUTE_D6(type, instance) { false, AFI_IP6, type, instance }
#define REDISTRIBUTE_R4(type, instance) { true, AFI_IP, type, instance }
#define REDISTRIBUTE_R6(type, instance) { true, AFI_IP6, type, instance }

#define REDISTRIBUTE_CONNECTED	  ZEBRA_ROUTE_CONNECT
#define REDISTRIBUTE_STATIC	  ZEBRA_ROUTE_STATIC
#define REDISTRIBUTE_OSPF	  ZEBRA_ROUTE_OSPF
#define REDISTRIBUTE_TABLE	  ZEBRA_ROUTE_TABLE
#define REDISTRIBUTE_TABLE_DIRECT ZEBRA_ROUTE_TABLE_DIRECT

/* The calls of a set form that writes nothing new, for one entry. */
#define REDISTRIBUTE_PLAIN_CALLS(inst, afi, type, n, set_answer)                                  \
	"add " inst " " afi " " type " " n, "rmap_unset added -> 0",                              \
		"metric_unset " inst " added " afi " " type " -> 0",                              \
		"set " inst " " afi " " type " " n " changed 0 -> " set_answer

static const struct redistribute_case redistribute_cases[] = {
	/* redistribute FRR_IP_REDIST_STR_BGPD */
	{ .name = "redistribute connected",
	  .command = REDISTRIBUTE_DEF4("redistribute connected"),
	  .code = CMD_SUCCESS,
	  .answer = "",
	  .calls = { REDISTRIBUTE_PLAIN_CALLS("default", "IPv4", "connected", "0", "0") },
	  .key = REDISTRIBUTE_D4(REDISTRIBUTE_CONNECTED, 0),
	  .state = REDISTRIBUTE_PLAIN },
	{ .name = "redistribute connected given twice",
	  .setup = { REDISTRIBUTE_DEF4("redistribute connected") },
	  .command = REDISTRIBUTE_DEF4("redistribute connected"),
	  .code = CMD_WARNING,
	  .answer = "",
	  .calls = { REDISTRIBUTE_PLAIN_CALLS("default", "IPv4", "connected", "0", "1") },
	  .key = REDISTRIBUTE_D4(REDISTRIBUTE_CONNECTED, 0),
	  .state = REDISTRIBUTE_PLAIN },
	{ .name = "redistribute connected with a route-map in place",
	  .setup = { REDISTRIBUTE_DEF4("redistribute connected route-map RM") },
	  .command = REDISTRIBUTE_DEF4("redistribute connected"),
	  .code = CMD_SUCCESS,
	  .answer = "",
	  .calls = { "add default IPv4 connected 0", "rmap_unset added -> 1",
		     "metric_unset default added IPv4 connected -> 0",
		     "set default IPv4 connected 0 changed 1 -> 0",
		     "withdraw default IPv4 connected 0" },
	  .key = REDISTRIBUTE_D4(REDISTRIBUTE_CONNECTED, 0),
	  .state = REDISTRIBUTE_PLAIN },
	{ .name = "redistribute connected in the router node",
	  .command = REDISTRIBUTE_DEFR("redistribute connected"),
	  .code = CMD_SUCCESS,
	  .answer = "",
	  .calls = { REDISTRIBUTE_PLAIN_CALLS("default", "IPv4", "connected", "0", "0") },
	  .key = REDISTRIBUTE_D4(REDISTRIBUTE_CONNECTED, 0),
	  .state = REDISTRIBUTE_PLAIN },
	{ .name = "redistribute connected in the router node, given in IPv4 unicast first",
	  .setup = { REDISTRIBUTE_DEF4("redistribute connected") },
	  .command = REDISTRIBUTE_DEFR("redistribute connected"),
	  .code = CMD_WARNING,
	  .answer = "",
	  .calls = { REDISTRIBUTE_PLAIN_CALLS("default", "IPv4", "connected", "0", "1") },
	  .key = REDISTRIBUTE_D4(REDISTRIBUTE_CONNECTED, 0),
	  .state = REDISTRIBUTE_PLAIN },
	/*
	 * RED's VRF has no ID: the bitmap of VRFs neither takes nor finds
	 * VRF_UNKNOWN (vrf_bitmap_set(), vrf_bitmap_check()), so a type of
	 * instance 0 is never registered for RED. The command
	 * given twice answers the warning as in the default instance, by the
	 * configuration. A removal withdraws what the instance
	 * holds of the type whether a registration is there or not (a removal
	 * while zebra is away must not leave the routes zebra sent), so RED's
	 * removal runs the walk too; a change of an entry without a
	 * registration does not (bgp_redistribute_set(): nothing to end).
	 */
	{ .name = "redistribute connected in RED",
	  .command = REDISTRIBUTE_RED4("redistribute connected"),
	  .code = CMD_SUCCESS,
	  .answer = "",
	  .calls = { REDISTRIBUTE_PLAIN_CALLS("RED", "IPv4", "connected", "0", "0") },
	  .key = REDISTRIBUTE_R4(REDISTRIBUTE_CONNECTED, 0),
	  .state = REDISTRIBUTE_PLAIN_UNREG },
	{ .name = "redistribute connected in RED given twice",
	  .setup = { REDISTRIBUTE_RED4("redistribute connected") },
	  .command = REDISTRIBUTE_RED4("redistribute connected"),
	  .code = CMD_WARNING,
	  .answer = "",
	  .calls = { REDISTRIBUTE_PLAIN_CALLS("RED", "IPv4", "connected", "0", "0") },
	  .key = REDISTRIBUTE_R4(REDISTRIBUTE_CONNECTED, 0),
	  .state = REDISTRIBUTE_PLAIN_UNREG },
	{ .name = "no redistribute connected in RED",
	  .setup = { REDISTRIBUTE_RED4("redistribute connected") },
	  .command = REDISTRIBUTE_RED4("no redistribute connected"),
	  .code = CMD_SUCCESS,
	  .answer = "",
	  /* the removal withdraws without a registration */
	  .calls = { "unset RED IPv4 connected 0", "withdraw RED IPv4 connected 0" },
	  .key = REDISTRIBUTE_R4(REDISTRIBUTE_CONNECTED, 0),
	  .state = REDISTRIBUTE_NONE },
	{ .name = "redistribute connected in RED, given in the default instance first",
	  .setup = { REDISTRIBUTE_DEF4("redistribute connected") },
	  .command = REDISTRIBUTE_RED4("redistribute connected"),
	  .code = CMD_SUCCESS,
	  .answer = "",
	  .calls = { REDISTRIBUTE_PLAIN_CALLS("RED", "IPv4", "connected", "0", "0") },
	  .key = REDISTRIBUTE_R4(REDISTRIBUTE_CONNECTED, 0),
	  .state = REDISTRIBUTE_PLAIN_UNREG,
	  .other = REDISTRIBUTE_D4(REDISTRIBUTE_CONNECTED, 0),
	  .other_state = REDISTRIBUTE_PLAIN },
	{ .name = "redistribute connected in the router node of RED",
	  .command = REDISTRIBUTE_REDR("redistribute connected"),
	  .code = CMD_SUCCESS,
	  .answer = "",
	  .calls = { REDISTRIBUTE_PLAIN_CALLS("RED", "IPv4", "connected", "0", "0") },
	  .key = REDISTRIBUTE_R4(REDISTRIBUTE_CONNECTED, 0),
	  .state = REDISTRIBUTE_PLAIN_UNREG },
	/* ... route-map RMAP_NAME */
	{ .name = "redistribute connected route-map RM",
	  .command = REDISTRIBUTE_DEF4("redistribute connected route-map RM"),
	  .code = CMD_SUCCESS,
	  .answer = "",
	  .calls = { "add default IPv4 connected 0",
		     "metric_unset default added IPv4 connected -> 0",
		     "rmap_set added RM none -> 1", "set default IPv4 connected 0 changed 1 -> 0" },
	  .key = REDISTRIBUTE_D4(REDISTRIBUTE_CONNECTED, 0),
	  .state = REDISTRIBUTE_RM },
	{ .name = "redistribute connected route-map RM given twice",
	  .setup = { REDISTRIBUTE_DEF4("redistribute connected route-map RM") },
	  .command = REDISTRIBUTE_DEF4("redistribute connected route-map RM"),
	  .code = CMD_WARNING,
	  .answer = "",
	  .calls = { "add default IPv4 connected 0",
		     "metric_unset default added IPv4 connected -> 0",
		     "rmap_set added RM none -> 0", "set default IPv4 connected 0 changed 0 -> 1" },
	  .key = REDISTRIBUTE_D4(REDISTRIBUTE_CONNECTED, 0),
	  .state = REDISTRIBUTE_RM },
	{ .name = "redistribute connected route-map RM with a metric in place",
	  .setup = { REDISTRIBUTE_DEF4("redistribute connected metric 10") },
	  .command = REDISTRIBUTE_DEF4("redistribute connected route-map RM"),
	  .code = CMD_SUCCESS,
	  .answer = "",
	  .calls = { "add default IPv4 connected 0",
		     "metric_unset default added IPv4 connected -> 1",
		     "rmap_set added RM none -> 1", "set default IPv4 connected 0 changed 1 -> 0",
		     "withdraw default IPv4 connected 0" },
	  .key = REDISTRIBUTE_D4(REDISTRIBUTE_CONNECTED, 0),
	  .state = REDISTRIBUTE_RM },
	{ .name = "redistribute connected route-map RM with another route-map in place",
	  .setup = { REDISTRIBUTE_DEF4("redistribute connected route-map OTHER") },
	  .command = REDISTRIBUTE_DEF4("redistribute connected route-map RM"),
	  .code = CMD_SUCCESS,
	  .answer = "",
	  .calls = { "add default IPv4 connected 0",
		     "metric_unset default added IPv4 connected -> 0",
		     "rmap_set added RM none -> 1", "set default IPv4 connected 0 changed 1 -> 0",
		     "withdraw default IPv4 connected 0" },
	  .key = REDISTRIBUTE_D4(REDISTRIBUTE_CONNECTED, 0),
	  .state = REDISTRIBUTE_RM },
	{ .name = "redistribute connected route-map RM in the router node of RED",
	  .command = REDISTRIBUTE_REDR("redistribute connected route-map RM"),
	  .code = CMD_SUCCESS,
	  .answer = "",
	  .calls = { "add RED IPv4 connected 0", "metric_unset RED added IPv4 connected -> 0",
		     "rmap_set added RM none -> 1", "set RED IPv4 connected 0 changed 1 -> 0" },
	  .key = REDISTRIBUTE_R4(REDISTRIBUTE_CONNECTED, 0),
	  .state = "entry rmap=RM map=- metric=-, not registered" },
	/*
	 * A change of an entry without a registration (as with
	 * zebra away) withdraws nothing: there is no registration to end, and
	 * the routes held take the new route-map from zebra's replay at the
	 * reconnection (bgp_redistribute_set()). The default instance's
	 * change above, registered, withdraws.
	 */
	{ .name = "redistribute connected route-map RM in RED with another route-map in place",
	  .setup = { REDISTRIBUTE_RED4("redistribute connected route-map OTHER") },
	  .command = REDISTRIBUTE_RED4("redistribute connected route-map RM"),
	  .code = CMD_SUCCESS,
	  .answer = "",
	  .calls = { "add RED IPv4 connected 0", "metric_unset RED added IPv4 connected -> 0",
		     "rmap_set added RM none -> 1", "set RED IPv4 connected 0 changed 1 -> 0" },
	  .key = REDISTRIBUTE_R4(REDISTRIBUTE_CONNECTED, 0),
	  .state = "entry rmap=RM map=- metric=-, not registered" },
	/* ... metric (0-4294967295) */
	{ .name = "redistribute connected metric 10",
	  .command = REDISTRIBUTE_DEF4("redistribute connected metric 10"),
	  .code = CMD_SUCCESS,
	  .answer = "",
	  .calls = { "add default IPv4 connected 0", "rmap_unset added -> 0",
		     "metric_set default added IPv4 connected 10 -> 1",
		     "set default IPv4 connected 0 changed 1 -> 0" },
	  .key = REDISTRIBUTE_D4(REDISTRIBUTE_CONNECTED, 0),
	  .state = REDISTRIBUTE_METRIC_10 },
	{ .name = "redistribute connected metric 10 given twice",
	  .setup = { REDISTRIBUTE_DEF4("redistribute connected metric 10") },
	  .command = REDISTRIBUTE_DEF4("redistribute connected metric 10"),
	  .code = CMD_WARNING,
	  .answer = "",
	  .calls = { "add default IPv4 connected 0", "rmap_unset added -> 0",
		     "metric_set default added IPv4 connected 10 -> 0",
		     "set default IPv4 connected 0 changed 0 -> 1" },
	  .key = REDISTRIBUTE_D4(REDISTRIBUTE_CONNECTED, 0),
	  .state = REDISTRIBUTE_METRIC_10 },
	{ .name = "redistribute connected metric 0 with the metric 10 in place",
	  .setup = { REDISTRIBUTE_DEF4("redistribute connected metric 10") },
	  .command = REDISTRIBUTE_DEF4("redistribute connected metric 0"),
	  .code = CMD_SUCCESS,
	  .answer = "",
	  .calls = { "add default IPv4 connected 0", "rmap_unset added -> 0",
		     "metric_set default added IPv4 connected 0 -> 1",
		     "set default IPv4 connected 0 changed 1 -> 0",
		     "withdraw default IPv4 connected 0" },
	  .key = REDISTRIBUTE_D4(REDISTRIBUTE_CONNECTED, 0),
	  .state = "entry rmap=- map=- metric=0, registered" },
	/* ... route-map RMAP_NAME metric (0-4294967295) */
	{ .name = "redistribute connected route-map RM metric 10",
	  .command = REDISTRIBUTE_DEF4("redistribute connected route-map RM metric 10"),
	  .code = CMD_SUCCESS,
	  .answer = "",
	  .calls = { "add default IPv4 connected 0", "rmap_set added RM none -> 1",
		     "metric_set default added IPv4 connected 10 -> 1",
		     "set default IPv4 connected 0 changed 1 -> 0" },
	  .key = REDISTRIBUTE_D4(REDISTRIBUTE_CONNECTED, 0),
	  .state = REDISTRIBUTE_RM_METRIC_10 },
	{ .name = "redistribute connected route-map RM metric 10 after the other order",
	  .setup = { REDISTRIBUTE_DEF4("redistribute connected metric 10 route-map RM") },
	  .command = REDISTRIBUTE_DEF4("redistribute connected route-map RM metric 10"),
	  .code = CMD_WARNING,
	  .answer = "",
	  .calls = { "add default IPv4 connected 0", "rmap_set added RM none -> 0",
		     "metric_set default added IPv4 connected 10 -> 0",
		     "set default IPv4 connected 0 changed 0 -> 1" },
	  .key = REDISTRIBUTE_D4(REDISTRIBUTE_CONNECTED, 0),
	  .state = REDISTRIBUTE_RM_METRIC_10 },
	/* ... metric (0-4294967295) route-map RMAP_NAME */
	{ .name = "redistribute connected metric 10 route-map RM",
	  .command = REDISTRIBUTE_DEF4("redistribute connected metric 10 route-map RM"),
	  .code = CMD_SUCCESS,
	  .answer = "",
	  .calls = { "add default IPv4 connected 0",
		     "metric_set default added IPv4 connected 10 -> 1",
		     "rmap_set added RM none -> 1", "set default IPv4 connected 0 changed 1 -> 0" },
	  .key = REDISTRIBUTE_D4(REDISTRIBUTE_CONNECTED, 0),
	  .state = REDISTRIBUTE_RM_METRIC_10 },
	{ .name = "redistribute connected metric 10 route-map RM given twice",
	  .setup = { REDISTRIBUTE_DEF4("redistribute connected metric 10 route-map RM") },
	  .command = REDISTRIBUTE_DEF4("redistribute connected metric 10 route-map RM"),
	  .code = CMD_WARNING,
	  .answer = "",
	  .calls = { "add default IPv4 connected 0",
		     "metric_set default added IPv4 connected 10 -> 0",
		     "rmap_set added RM none -> 0", "set default IPv4 connected 0 changed 0 -> 1" },
	  .key = REDISTRIBUTE_D4(REDISTRIBUTE_CONNECTED, 0),
	  .state = REDISTRIBUTE_RM_METRIC_10 },
	/* redistribute <ospf|table|table-direct> (1-65535) */
	{ .name = "redistribute ospf 1",
	  .command = REDISTRIBUTE_DEF4("redistribute ospf 1"),
	  .code = CMD_SUCCESS,
	  .answer = "",
	  .calls = { REDISTRIBUTE_PLAIN_CALLS("default", "IPv4", "ospf", "1", "0") },
	  .key = REDISTRIBUTE_D4(REDISTRIBUTE_OSPF, 1),
	  .state = REDISTRIBUTE_PLAIN },
	{ .name = "redistribute ospf 1 given twice",
	  .setup = { REDISTRIBUTE_DEF4("redistribute ospf 1") },
	  .command = REDISTRIBUTE_DEF4("redistribute ospf 1"),
	  .code = CMD_WARNING,
	  .answer = "",
	  .calls = { REDISTRIBUTE_PLAIN_CALLS("default", "IPv4", "ospf", "1", "1") },
	  .key = REDISTRIBUTE_D4(REDISTRIBUTE_OSPF, 1),
	  .state = REDISTRIBUTE_PLAIN },
	{ .name = "redistribute ospf 1 in the router node",
	  .command = REDISTRIBUTE_DEFR("redistribute ospf 1"),
	  .code = CMD_SUCCESS,
	  .answer = "",
	  .calls = { REDISTRIBUTE_PLAIN_CALLS("default", "IPv4", "ospf", "1", "0") },
	  .key = REDISTRIBUTE_D4(REDISTRIBUTE_OSPF, 1),
	  .state = REDISTRIBUTE_PLAIN },
	{ .name = "redistribute table 100",
	  .command = REDISTRIBUTE_DEF4("redistribute table 100"),
	  .code = CMD_SUCCESS,
	  .answer = "",
	  .calls = { REDISTRIBUTE_PLAIN_CALLS("default", "IPv4", "table", "100", "0") },
	  .key = REDISTRIBUTE_D4(REDISTRIBUTE_TABLE, 100),
	  .state = REDISTRIBUTE_PLAIN },
	{ .name = "redistribute table-direct 100",
	  .command = REDISTRIBUTE_DEF4("redistribute table-direct 100"),
	  .code = CMD_SUCCESS,
	  .answer = "",
	  .calls = { REDISTRIBUTE_PLAIN_CALLS("default", "IPv4", "table-direct", "100", "0") },
	  .key = REDISTRIBUTE_D4(REDISTRIBUTE_TABLE_DIRECT, 100),
	  .state = REDISTRIBUTE_PLAIN },
	{ .name = "redistribute table-direct 100 given twice",
	  .setup = { REDISTRIBUTE_DEF4("redistribute table-direct 100") },
	  .command = REDISTRIBUTE_DEF4("redistribute table-direct 100"),
	  .code = CMD_WARNING,
	  .answer = "",
	  .calls = { REDISTRIBUTE_PLAIN_CALLS("default", "IPv4", "table-direct", "100", "1") },
	  .key = REDISTRIBUTE_D4(REDISTRIBUTE_TABLE_DIRECT, 100),
	  .state = REDISTRIBUTE_PLAIN },
	{ .name = "redistribute table-direct 254",
	  .command = REDISTRIBUTE_DEF4("redistribute table-direct 254"),
	  .code = CMD_WARNING_CONFIG_FAILED,
	  .answer = REDISTRIBUTE_TABLE_254,
	  .key = REDISTRIBUTE_D4(REDISTRIBUTE_TABLE_DIRECT, 254),
	  .state = REDISTRIBUTE_NONE },
	{ .name = "redistribute table-direct 255 in the router node",
	  .command = REDISTRIBUTE_DEFR("redistribute table-direct 255"),
	  .code = CMD_WARNING_CONFIG_FAILED,
	  .answer = REDISTRIBUTE_TABLE_255,
	  .key = REDISTRIBUTE_D4(REDISTRIBUTE_TABLE_DIRECT, 255),
	  .state = REDISTRIBUTE_NONE },
	/*
	 * A registration is kept per VRF, for every kind: RED's VRF has no ID
	 * here, so none of RED's entries is registered (as for the types
	 * without an instance above), and the default instance's registration
	 * of the same number is neither found nor taken away by RED's.
	 */
	{ .name = "redistribute table-direct 100 in RED",
	  .command = REDISTRIBUTE_RED4("redistribute table-direct 100"),
	  .code = CMD_SUCCESS,
	  .answer = "",
	  .calls = { REDISTRIBUTE_PLAIN_CALLS("RED", "IPv4", "table-direct", "100", "0") },
	  .key = REDISTRIBUTE_R4(REDISTRIBUTE_TABLE_DIRECT, 100),
	  .state = REDISTRIBUTE_PLAIN_UNREG },
	{ .name = "redistribute table-direct 100 in RED given twice",
	  .setup = { REDISTRIBUTE_RED4("redistribute table-direct 100") },
	  .command = REDISTRIBUTE_RED4("redistribute table-direct 100"),
	  .code = CMD_WARNING, /* by the configuration */
	  .answer = "",
	  .calls = { REDISTRIBUTE_PLAIN_CALLS("RED", "IPv4", "table-direct", "100", "0") },
	  .key = REDISTRIBUTE_R4(REDISTRIBUTE_TABLE_DIRECT, 100),
	  .state = REDISTRIBUTE_PLAIN_UNREG },
	{ .name = "redistribute ospf 1 in RED, given in the default instance first",
	  .setup = { REDISTRIBUTE_DEF4("redistribute ospf 1") },
	  .command = REDISTRIBUTE_RED4("redistribute ospf 1"),
	  .code = CMD_SUCCESS,
	  .answer = "",
	  .calls = { REDISTRIBUTE_PLAIN_CALLS("RED", "IPv4", "ospf", "1", "0") },
	  .key = REDISTRIBUTE_R4(REDISTRIBUTE_OSPF, 1),
	  .state = REDISTRIBUTE_PLAIN_UNREG,
	  .other = REDISTRIBUTE_D4(REDISTRIBUTE_OSPF, 1),
	  .other_state = REDISTRIBUTE_PLAIN },
	/*
	 * RED's removal takes no registration back (it had none) and the
	 * default instance's stays; it withdraws RED's routes of
	 * the type all the same, in RED only
	 */
	{ .name = "no redistribute ospf 1 in RED, given in both instances",
	  .setup = { REDISTRIBUTE_DEF4("redistribute ospf 1"),
		     REDISTRIBUTE_RED4("redistribute ospf 1") },
	  .command = REDISTRIBUTE_RED4("no redistribute ospf 1"),
	  .code = CMD_SUCCESS,
	  .answer = "",
	  .calls = { "unset RED IPv4 ospf 1", "withdraw RED IPv4 ospf 1" },
	  .key = REDISTRIBUTE_R4(REDISTRIBUTE_OSPF, 1),
	  .state = REDISTRIBUTE_NONE,
	  .other = REDISTRIBUTE_D4(REDISTRIBUTE_OSPF, 1),
	  .other_state = REDISTRIBUTE_PLAIN },
	{ .name = "redistribute ospf 1 after its removal in RED",
	  .setup = { REDISTRIBUTE_DEF4("redistribute ospf 1"),
		     REDISTRIBUTE_RED4("redistribute ospf 1"),
		     REDISTRIBUTE_RED4("no redistribute ospf 1") },
	  .command = REDISTRIBUTE_DEF4("redistribute ospf 1"),
	  .code = CMD_WARNING,
	  .answer = "",
	  .calls = { REDISTRIBUTE_PLAIN_CALLS("default", "IPv4", "ospf", "1", "1") },
	  .key = REDISTRIBUTE_D4(REDISTRIBUTE_OSPF, 1),
	  .state = REDISTRIBUTE_PLAIN },
	{ .name = "redistribute ospf 1 route-map RM in RED, given in the default instance first",
	  .setup = { REDISTRIBUTE_DEF4("redistribute ospf 1") },
	  .command = REDISTRIBUTE_RED4("redistribute ospf 1 route-map RM"),
	  .code = CMD_SUCCESS,
	  .answer = "",
	  .calls = { "add RED IPv4 ospf 1", "metric_unset RED added IPv4 ospf -> 0",
		     "rmap_set added RM none -> 1", "set RED IPv4 ospf 1 changed 1 -> 0" },
	  .key = REDISTRIBUTE_R4(REDISTRIBUTE_OSPF, 1),
	  .state = "entry rmap=RM map=- metric=-, not registered",
	  .other = REDISTRIBUTE_D4(REDISTRIBUTE_OSPF, 1),
	  .other_state = REDISTRIBUTE_PLAIN },
	/* ... route-map RMAP_NAME, metric, and both */
	{ .name = "redistribute ospf 1 route-map RM",
	  .command = REDISTRIBUTE_DEF4("redistribute ospf 1 route-map RM"),
	  .code = CMD_SUCCESS,
	  .answer = "",
	  .calls = { "add default IPv4 ospf 1", "metric_unset default added IPv4 ospf -> 0",
		     "rmap_set added RM none -> 1", "set default IPv4 ospf 1 changed 1 -> 0" },
	  .key = REDISTRIBUTE_D4(REDISTRIBUTE_OSPF, 1),
	  .state = REDISTRIBUTE_RM },
	{ .name = "redistribute table 100 route-map RM in the router node",
	  .command = REDISTRIBUTE_DEFR("redistribute table 100 route-map RM"),
	  .code = CMD_SUCCESS,
	  .answer = "",
	  .calls = { "add default IPv4 table 100", "metric_unset default added IPv4 table -> 0",
		     "rmap_set added RM none -> 1", "set default IPv4 table 100 changed 1 -> 0" },
	  .key = REDISTRIBUTE_D4(REDISTRIBUTE_TABLE, 100),
	  .state = REDISTRIBUTE_RM },
	{ .name = "redistribute ospf 1 metric 10",
	  .command = REDISTRIBUTE_DEF4("redistribute ospf 1 metric 10"),
	  .code = CMD_SUCCESS,
	  .answer = "",
	  .calls = { "add default IPv4 ospf 1", "rmap_unset added -> 0",
		     "metric_set default added IPv4 ospf 10 -> 1",
		     "set default IPv4 ospf 1 changed 1 -> 0" },
	  .key = REDISTRIBUTE_D4(REDISTRIBUTE_OSPF, 1),
	  .state = REDISTRIBUTE_METRIC_10 },
	{ .name = "redistribute ospf 1 route-map RM metric 10",
	  .command = REDISTRIBUTE_DEF4("redistribute ospf 1 route-map RM metric 10"),
	  .code = CMD_SUCCESS,
	  .answer = "",
	  .calls = { "add default IPv4 ospf 1", "rmap_set added RM none -> 1",
		     "metric_set default added IPv4 ospf 10 -> 1",
		     "set default IPv4 ospf 1 changed 1 -> 0" },
	  .key = REDISTRIBUTE_D4(REDISTRIBUTE_OSPF, 1),
	  .state = REDISTRIBUTE_RM_METRIC_10 },
	{ .name = "redistribute ospf 1 metric 10 route-map RM",
	  .command = REDISTRIBUTE_DEF4("redistribute ospf 1 metric 10 route-map RM"),
	  .code = CMD_SUCCESS,
	  .answer = "",
	  .calls = { "add default IPv4 ospf 1", "metric_set default added IPv4 ospf 10 -> 1",
		     "rmap_set added RM none -> 1", "set default IPv4 ospf 1 changed 1 -> 0" },
	  .key = REDISTRIBUTE_D4(REDISTRIBUTE_OSPF, 1),
	  .state = REDISTRIBUTE_RM_METRIC_10 },
	{ .name = "redistribute table-direct 100 metric 10 route-map RM given twice",
	  .setup = { REDISTRIBUTE_DEF4("redistribute table-direct 100 metric 10 route-map RM") },
	  .command = REDISTRIBUTE_DEF4("redistribute table-direct 100 metric 10 route-map RM"),
	  .code = CMD_WARNING,
	  .answer = "",
	  .calls = { "add default IPv4 table-direct 100",
		     "metric_set default added IPv4 table-direct 10 -> 0",
		     "rmap_set added RM none -> 0",
		     "set default IPv4 table-direct 100 changed 0 -> 1" },
	  .key = REDISTRIBUTE_D4(REDISTRIBUTE_TABLE_DIRECT, 100),
	  .state = REDISTRIBUTE_RM_METRIC_10 },
	{ .name = "redistribute table-direct 254 route-map RM",
	  .command = REDISTRIBUTE_DEF4("redistribute table-direct 254 route-map RM"),
	  .code = CMD_WARNING_CONFIG_FAILED,
	  .answer = REDISTRIBUTE_TABLE_254,
	  .key = REDISTRIBUTE_D4(REDISTRIBUTE_TABLE_DIRECT, 254),
	  .state = REDISTRIBUTE_NONE },
	{ .name = "redistribute table-direct 254 metric 10",
	  .command = REDISTRIBUTE_DEF4("redistribute table-direct 254 metric 10"),
	  .code = CMD_WARNING_CONFIG_FAILED,
	  .answer = REDISTRIBUTE_TABLE_254,
	  .key = REDISTRIBUTE_D4(REDISTRIBUTE_TABLE_DIRECT, 254),
	  .state = REDISTRIBUTE_NONE },
	{ .name = "redistribute table-direct 255 route-map RM metric 10",
	  .command = REDISTRIBUTE_DEF4("redistribute table-direct 255 route-map RM metric 10"),
	  .code = CMD_WARNING_CONFIG_FAILED,
	  .answer = REDISTRIBUTE_TABLE_255,
	  .key = REDISTRIBUTE_D4(REDISTRIBUTE_TABLE_DIRECT, 255),
	  .state = REDISTRIBUTE_NONE },
	{ .name = "redistribute table-direct 255 metric 10 route-map RM",
	  .command = REDISTRIBUTE_DEF4("redistribute table-direct 255 metric 10 route-map RM"),
	  .code = CMD_WARNING_CONFIG_FAILED,
	  .answer = REDISTRIBUTE_TABLE_255,
	  .key = REDISTRIBUTE_D4(REDISTRIBUTE_TABLE_DIRECT, 255),
	  .state = REDISTRIBUTE_NONE },
	/* the removals of IPv4: what they name besides the type is not looked at */
	{ .name = "no redistribute connected route-map OTHER with RM in place",
	  .setup = { REDISTRIBUTE_DEF4("redistribute connected route-map RM") },
	  .command = REDISTRIBUTE_DEF4("no redistribute connected route-map OTHER"),
	  .code = CMD_SUCCESS,
	  .answer = "",
	  .calls = { "unset default IPv4 connected 0", "withdraw default IPv4 connected 0" },
	  .key = REDISTRIBUTE_D4(REDISTRIBUTE_CONNECTED, 0),
	  .state = REDISTRIBUTE_NONE },
	{ .name = "no redistribute static without an entry",
	  .command = REDISTRIBUTE_DEF4("no redistribute static"),
	  .code = CMD_SUCCESS,
	  .answer = "",
	  .calls = { "unset default IPv4 static 0" },
	  .key = REDISTRIBUTE_D4(REDISTRIBUTE_STATIC, 0),
	  .state = REDISTRIBUTE_NONE },
	{ .name = "no redistribute connected in the router node",
	  .setup = { REDISTRIBUTE_DEF4("redistribute connected") },
	  .command = REDISTRIBUTE_DEFR("no redistribute connected"),
	  .code = CMD_SUCCESS,
	  .answer = "",
	  .calls = { "unset default IPv4 connected 0", "withdraw default IPv4 connected 0" },
	  .key = REDISTRIBUTE_D4(REDISTRIBUTE_CONNECTED, 0),
	  .state = REDISTRIBUTE_NONE },
	{ .name = "no redistribute ospf 1 metric 5",
	  .setup = { REDISTRIBUTE_DEF4("redistribute ospf 1") },
	  .command = REDISTRIBUTE_DEF4("no redistribute ospf 1 metric 5"),
	  .code = CMD_SUCCESS,
	  .answer = "",
	  .calls = { "unset default IPv4 ospf 1", "withdraw default IPv4 ospf 1" },
	  .key = REDISTRIBUTE_D4(REDISTRIBUTE_OSPF, 1),
	  .state = REDISTRIBUTE_NONE },
	{ .name = "no redistribute table 100 without an entry",
	  .command = REDISTRIBUTE_DEF4("no redistribute table 100"),
	  .code = CMD_SUCCESS,
	  .answer = "",
	  .calls = { "unset default IPv4 table 100" },
	  .key = REDISTRIBUTE_D4(REDISTRIBUTE_TABLE, 100),
	  .state = REDISTRIBUTE_NONE },
	{ .name = "no redistribute table-direct 254",
	  .command = REDISTRIBUTE_DEF4("no redistribute table-direct 254"),
	  .code = CMD_WARNING_CONFIG_FAILED,
	  .answer = REDISTRIBUTE_TABLE_254,
	  .key = REDISTRIBUTE_D4(REDISTRIBUTE_TABLE_DIRECT, 254),
	  .state = REDISTRIBUTE_NONE },
	/*
	 * RED had no registration: its removal withdraws all the same
	 */
	{ .name = "no redistribute table-direct 100 in RED",
	  .setup = { REDISTRIBUTE_RED4("redistribute table-direct 100") },
	  .command = REDISTRIBUTE_RED4("no redistribute table-direct 100"),
	  .code = CMD_SUCCESS,
	  .answer = "",
	  .calls = { "unset RED IPv4 table-direct 100", "withdraw RED IPv4 table-direct 100" },
	  .key = REDISTRIBUTE_R4(REDISTRIBUTE_TABLE_DIRECT, 100),
	  .state = REDISTRIBUTE_NONE },
	/* redistribute FRR_IP6_REDIST_STR_BGPD */
	{ .name = "ipv6 redistribute connected",
	  .command = REDISTRIBUTE_DEF6("redistribute connected"),
	  .code = CMD_SUCCESS,
	  .answer = "",
	  .calls = { REDISTRIBUTE_PLAIN_CALLS("default", "IPv6", "connected", "0", "0") },
	  .key = REDISTRIBUTE_D6(REDISTRIBUTE_CONNECTED, 0),
	  .state = REDISTRIBUTE_PLAIN },
	{ .name = "ipv6 redistribute connected given twice",
	  .setup = { REDISTRIBUTE_DEF6("redistribute connected") },
	  .command = REDISTRIBUTE_DEF6("redistribute connected"),
	  .code = CMD_WARNING,
	  .answer = "",
	  .calls = { REDISTRIBUTE_PLAIN_CALLS("default", "IPv6", "connected", "0", "1") },
	  .key = REDISTRIBUTE_D6(REDISTRIBUTE_CONNECTED, 0),
	  .state = REDISTRIBUTE_PLAIN },
	{ .name = "ipv6 redistribute connected, given in IPv4 first",
	  .setup = { REDISTRIBUTE_DEF4("redistribute connected") },
	  .command = REDISTRIBUTE_DEF6("redistribute connected"),
	  .code = CMD_SUCCESS,
	  .answer = "",
	  .calls = { REDISTRIBUTE_PLAIN_CALLS("default", "IPv6", "connected", "0", "0") },
	  .key = REDISTRIBUTE_D6(REDISTRIBUTE_CONNECTED, 0),
	  .state = REDISTRIBUTE_PLAIN,
	  .other = REDISTRIBUTE_D4(REDISTRIBUTE_CONNECTED, 0),
	  .other_state = REDISTRIBUTE_PLAIN },
	{ .name = "ipv6 redistribute connected in RED",
	  .command = REDISTRIBUTE_RED6("redistribute connected"),
	  .code = CMD_SUCCESS,
	  .answer = "",
	  .calls = { REDISTRIBUTE_PLAIN_CALLS("RED", "IPv6", "connected", "0", "0") },
	  .key = REDISTRIBUTE_R6(REDISTRIBUTE_CONNECTED, 0),
	  .state = REDISTRIBUTE_PLAIN_UNREG },
	{ .name = "ipv6 redistribute connected route-map RM with a metric in place",
	  .setup = { REDISTRIBUTE_DEF6("redistribute connected metric 10") },
	  .command = REDISTRIBUTE_DEF6("redistribute connected route-map RM"),
	  .code = CMD_SUCCESS,
	  .answer = "",
	  .calls = { "add default IPv6 connected 0",
		     "metric_unset default added IPv6 connected -> 1",
		     "rmap_set added RM none -> 1", "set default IPv6 connected 0 changed 1 -> 0",
		     "withdraw default IPv6 connected 0" },
	  .key = REDISTRIBUTE_D6(REDISTRIBUTE_CONNECTED, 0),
	  .state = REDISTRIBUTE_RM },
	{ .name = "ipv6 redistribute connected metric 10 with a route-map in place",
	  .setup = { REDISTRIBUTE_DEF6("redistribute connected route-map RM") },
	  .command = REDISTRIBUTE_DEF6("redistribute connected metric 10"),
	  .code = CMD_SUCCESS,
	  .answer = "",
	  .calls = { "add default IPv6 connected 0", "rmap_unset added -> 1",
		     "metric_set default added IPv6 connected 10 -> 1",
		     "set default IPv6 connected 0 changed 1 -> 0",
		     "withdraw default IPv6 connected 0" },
	  .key = REDISTRIBUTE_D6(REDISTRIBUTE_CONNECTED, 0),
	  .state = REDISTRIBUTE_METRIC_10 },
	{ .name = "ipv6 redistribute connected route-map RM metric 10",
	  .command = REDISTRIBUTE_DEF6("redistribute connected route-map RM metric 10"),
	  .code = CMD_SUCCESS,
	  .answer = "",
	  .calls = { "add default IPv6 connected 0", "rmap_set added RM none -> 1",
		     "metric_set default added IPv6 connected 10 -> 1",
		     "set default IPv6 connected 0 changed 1 -> 0" },
	  .key = REDISTRIBUTE_D6(REDISTRIBUTE_CONNECTED, 0),
	  .state = REDISTRIBUTE_RM_METRIC_10 },
	{ .name = "ipv6 redistribute connected metric 10 route-map RM",
	  .command = REDISTRIBUTE_DEF6("redistribute connected metric 10 route-map RM"),
	  .code = CMD_SUCCESS,
	  .answer = "",
	  .calls = { "add default IPv6 connected 0",
		     "metric_set default added IPv6 connected 10 -> 1",
		     "rmap_set added RM none -> 1", "set default IPv6 connected 0 changed 1 -> 0" },
	  .key = REDISTRIBUTE_D6(REDISTRIBUTE_CONNECTED, 0),
	  .state = REDISTRIBUTE_RM_METRIC_10 },
	{ .name = "ipv6 no redistribute connected metric 5",
	  .setup = { REDISTRIBUTE_DEF6("redistribute connected") },
	  .command = REDISTRIBUTE_DEF6("no redistribute connected metric 5"),
	  .code = CMD_SUCCESS,
	  .answer = "",
	  .calls = { "unset default IPv6 connected 0", "withdraw default IPv6 connected 0" },
	  .key = REDISTRIBUTE_D6(REDISTRIBUTE_CONNECTED, 0),
	  .state = REDISTRIBUTE_NONE },
	/* redistribute table-direct of IPv6: what it does not name stays */
	{ .name = "ipv6 redistribute table-direct 100",
	  .command = REDISTRIBUTE_DEF6("redistribute table-direct 100"),
	  .code = CMD_SUCCESS,
	  .answer = "",
	  .calls = { "add default IPv6 table-direct 100",
		     "set default IPv6 table-direct 100 changed 0 -> 0" },
	  .key = REDISTRIBUTE_D6(REDISTRIBUTE_TABLE_DIRECT, 100),
	  .state = REDISTRIBUTE_PLAIN },
	{ .name = "ipv6 redistribute table-direct 100 with a route-map and a metric in place",
	  .setup = { REDISTRIBUTE_DEF6("redistribute table-direct 100 route-map RM metric 10") },
	  .command = REDISTRIBUTE_DEF6("redistribute table-direct 100"),
	  .code = CMD_WARNING,
	  .answer = "",
	  .calls = { "add default IPv6 table-direct 100",
		     "set default IPv6 table-direct 100 changed 0 -> 1" },
	  .key = REDISTRIBUTE_D6(REDISTRIBUTE_TABLE_DIRECT, 100),
	  .state = REDISTRIBUTE_RM_METRIC_10 },
	{ .name = "ipv6 redistribute table-direct 100 metric 10 route-map RM",
	  .command = REDISTRIBUTE_DEF6("redistribute table-direct 100 metric 10 route-map RM"),
	  .code = CMD_SUCCESS,
	  .answer = "",
	  .calls = { "add default IPv6 table-direct 100", "rmap_set added RM none -> 1",
		     "metric_set default added IPv6 table-direct 10 -> 1",
		     "set default IPv6 table-direct 100 changed 1 -> 0" },
	  .key = REDISTRIBUTE_D6(REDISTRIBUTE_TABLE_DIRECT, 100),
	  .state = REDISTRIBUTE_RM_METRIC_10 },
	{ .name = "ipv6 redistribute table-direct 100 metric 20 with a route-map in place",
	  .setup = { REDISTRIBUTE_DEF6("redistribute table-direct 100 route-map RM") },
	  .command = REDISTRIBUTE_DEF6("redistribute table-direct 100 metric 20"),
	  .code = CMD_SUCCESS,
	  .answer = "",
	  .calls = { "add default IPv6 table-direct 100",
		     "metric_set default added IPv6 table-direct 20 -> 1",
		     "set default IPv6 table-direct 100 changed 1 -> 0",
		     "withdraw default IPv6 table-direct 100" },
	  .key = REDISTRIBUTE_D6(REDISTRIBUTE_TABLE_DIRECT, 100),
	  .state = REDISTRIBUTE_RM_METRIC_20 },
	{ .name = "ipv6 redistribute table-direct 255",
	  .command = REDISTRIBUTE_DEF6("redistribute table-direct 255"),
	  .code = CMD_WARNING_CONFIG_FAILED,
	  .answer = REDISTRIBUTE_TABLE_255,
	  .key = REDISTRIBUTE_D6(REDISTRIBUTE_TABLE_DIRECT, 255),
	  .state = REDISTRIBUTE_NONE },
	{ .name = "ipv6 redistribute table-direct 100 in RED",
	  .command = REDISTRIBUTE_RED6("redistribute table-direct 100"),
	  .code = CMD_WARNING_CONFIG_FAILED,
	  .answer = REDISTRIBUTE_VRF_ONLY,
	  .key = REDISTRIBUTE_R6(REDISTRIBUTE_TABLE_DIRECT, 100),
	  .state = REDISTRIBUTE_NONE },
	{ .name = "ipv6 redistribute table-direct 254 route-map RM in RED",
	  .command = REDISTRIBUTE_RED6("redistribute table-direct 254 route-map RM"),
	  .code = CMD_WARNING_CONFIG_FAILED,
	  .answer = REDISTRIBUTE_VRF_ONLY,
	  .key = REDISTRIBUTE_R6(REDISTRIBUTE_TABLE_DIRECT, 254),
	  .state = REDISTRIBUTE_NONE },
	{ .name = "ipv6 no redistribute table-direct 100 route-map OTHER",
	  .setup = { REDISTRIBUTE_DEF6("redistribute table-direct 100 route-map RM") },
	  .command = REDISTRIBUTE_DEF6("no redistribute table-direct 100 route-map OTHER"),
	  .code = CMD_SUCCESS,
	  .answer = "",
	  .calls = { "unset default IPv6 table-direct 100",
		     "withdraw default IPv6 table-direct 100" },
	  .key = REDISTRIBUTE_D6(REDISTRIBUTE_TABLE_DIRECT, 100),
	  .state = REDISTRIBUTE_NONE },
	{ .name = "ipv6 no redistribute table-direct 254",
	  .command = REDISTRIBUTE_DEF6("no redistribute table-direct 254"),
	  .code = CMD_WARNING_CONFIG_FAILED,
	  .answer = REDISTRIBUTE_TABLE_254,
	  .key = REDISTRIBUTE_D6(REDISTRIBUTE_TABLE_DIRECT, 254),
	  .state = REDISTRIBUTE_NONE },
	{ .name = "ipv6 no redistribute table-direct 254 in RED",
	  .command = REDISTRIBUTE_RED6("no redistribute table-direct 254"),
	  .code = CMD_WARNING_CONFIG_FAILED,
	  .answer = REDISTRIBUTE_VRF_ONLY,
	  .key = REDISTRIBUTE_R6(REDISTRIBUTE_TABLE_DIRECT, 254),
	  .state = REDISTRIBUTE_NONE },
};

/* Give one line in its node, in a session of its own: its result. */
static int redistribute_give(const struct redistribute_line *line)
{
	redistribute_calls = 0;
	redistribute_added = NULL;
	if (line->family == REDISTRIBUTE_ROUTER)
		return probe_command(line->instance, line->line);
	return af_probe_command(line->instance, line->family, line->line);
}

/* Whether the entry of key is registered in the process's zclient for its VRF. */
static bool redistribute_registered(struct bgp *bgp, const struct redistribute_key *key)
{
	struct redist_proto *proto = &bgp_zclient->mi_redist[key->afi][key->type];
	struct redist_table_direct table = { .vrf_id = bgp->vrf_id, .table_id = key->instance };

	if (!key->instance)
		return vrf_bitmap_check(&bgp_zclient->redist[key->afi][key->type], bgp->vrf_id);
	if (key->type == ZEBRA_ROUTE_TABLE_DIRECT)
		return redist_lookup_table_direct(proto, &table) != NULL;
	/* a numbered instance is registered per VRF */
	return redist_check_instance(proto, bgp->vrf_id, key->instance) != NULL;
}

/* The state of the entry of key, in the words of the cases. */
static void redistribute_state_due(const char *what, const struct redistribute_key *key,
				   const char *due)
{
	struct bgp *bgp = key->in_red ? redistribute_red : redistribute_def;
	struct bgp_redist *red;
	char state[128];
	char line[256];

	red = bgp_redist_lookup(bgp, key->afi, key->type, key->instance);
	if (!red)
		snprintfrr(state, sizeof(state), "no entry");
	else if (red->redist_metric_flag)
		snprintfrr(state, sizeof(state), "entry rmap=%s map=%s metric=%u",
			   red->rmap.name ? red->rmap.name : "-", red->rmap.map ? "found" : "-",
			   red->redist_metric);
	else
		snprintfrr(state, sizeof(state), "entry rmap=%s map=%s metric=-",
			   red->rmap.name ? red->rmap.name : "-", red->rmap.map ? "found" : "-");
	strlcat(state, redistribute_registered(bgp, key) ? ", registered" : ", not registered",
		sizeof(state));
	if (strcmp(state, due) == 0)
		return;
	snprintfrr(line, sizeof(line), "%s \"%s\", not \"%s\"", what, state, due);
	probe_due("after it", line, 1, 0);
}

/* The five types of the cases. */
static const int redistribute_types[] = { ZEBRA_ROUTE_CONNECT, ZEBRA_ROUTE_STATIC, ZEBRA_ROUTE_OSPF,
					  ZEBRA_ROUTE_TABLE, ZEBRA_ROUTE_TABLE_DIRECT };

/*
 * Behind a case: every entry of the five types goes, RED first, and
 * neither instance has one or a registration afterwards.
 */
static void redistribute_clean(void)
{
	struct bgp *bgps[2] = { redistribute_red, redistribute_def };
	struct listnode *node, *nnode;
	struct bgp_redist *red;
	struct bgp *bgp;
	char what[128];
	afi_t afi;
	size_t i, t;

	for (i = 0; i < array_size(bgps); i++)
		for (afi = AFI_IP; afi <= AFI_IP6; afi++)
			for (t = 0; t < array_size(redistribute_types); t++) {
				bgp = bgps[i];
				if (!bgp->redist[afi][redistribute_types[t]])
					continue;
				for (ALL_LIST_ELEMENTS(bgp->redist[afi][redistribute_types[t]],
						       node, nnode, red))
					bgp_redistribute_unset(bgp, afi, redistribute_types[t],
							       red->instance);
			}

	for (afi = AFI_IP; afi <= AFI_IP6; afi++)
		for (t = 0; t < array_size(redistribute_types); t++) {
			snprintfrr(what, sizeof(what), "%s %s: an entry of the default instance",
				   afi2str(afi), zebra_route_string(redistribute_types[t]));
			probe_due("behind it", what,
				  redistribute_def->redist[afi][redistribute_types[t]] != NULL,
				  false);
			snprintfrr(what, sizeof(what), "%s %s: an entry of RED", afi2str(afi),
				   zebra_route_string(redistribute_types[t]));
			probe_due("behind it", what,
				  redistribute_red->redist[afi][redistribute_types[t]] != NULL,
				  false);
			snprintfrr(what, sizeof(what), "%s %s: the default VRF registered",
				   afi2str(afi), zebra_route_string(redistribute_types[t]));
			probe_due("behind it", what,
				  vrf_bitmap_check(&bgp_zclient->redist[afi][redistribute_types[t]],
						   redistribute_def->vrf_id),
				  false);
			snprintfrr(what, sizeof(what), "%s %s: the VRF of RED registered",
				   afi2str(afi), zebra_route_string(redistribute_types[t]));
			probe_due("behind it", what,
				  vrf_bitmap_check(&bgp_zclient->redist[afi][redistribute_types[t]],
						   redistribute_red->vrf_id),
				  false);
			snprintfrr(what, sizeof(what), "%s %s: instances registered", afi2str(afi),
				   zebra_route_string(redistribute_types[t]));
			probe_due("behind it", what,
				  bgp_zclient->mi_redist[afi][redistribute_types[t]].instances !=
					  NULL,
				  false);
		}
}

static void redistribute_run(const struct redistribute_case *c)
{
	char what[192];
	int calls_due = 0;
	size_t i;

	for (i = 0; i < array_size(c->setup) && c->setup[i].instance; i++) {
		probe_call(c->setup[i].line);
		probe_due("in the setup", "its result", redistribute_give(&c->setup[i]),
			  c->setup[i].code);
	}

	probe_call(c->command.line);
	probe_due("after it", "the result", redistribute_give(&c->command), c->code);
	if (strcmp(probe_answer(), c->answer) != 0) {
		snprintfrr(what, sizeof(what), "what it printed \"%s\"", probe_answer());
		probe_due("after it", what, 1, 0);
	}

	while (calls_due < (int)array_size(c->calls) && c->calls[calls_due])
		calls_due++;
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(),
		  calls_due);
	probe_due("after it", "the number of calls of the stand-ins of the redistribution",
		  redistribute_calls, calls_due);
	for (i = 0; i < (size_t)calls_due && (int)i < redistribute_calls && i < REDISTRIBUTE_CALLS;
	     i++) {
		if (strcmp(redistribute_log[i], c->calls[i]) == 0)
			continue;
		snprintfrr(what, sizeof(what), "call %zu \"%s\"", i, redistribute_log[i]);
		probe_due("after it", what, 1, 0);
	}

	redistribute_state_due("the entry", &c->key, c->state);
	if (c->other_state)
		redistribute_state_due("the other entry", &c->other, c->other_state);

	redistribute_clean();
	probe_end_case("redistribute", c->name);
}

/* ---- maximum-paths, nexthop prefer-global, upa ---- */

/* The family of the case, for what the stand-in of the recalculation reads. */
static afi_t fd2_afi = AFI_IP;
static safi_t fd2_safi = SAFI_UNICAST;

void __wrap_bgp_recalculate_all_bestpaths(struct bgp *bgp)
{
	int i;

	if (!probe_running()) {
		__real_bgp_recalculate_all_bestpaths(bgp);
		return;
	}

	i = redistribute_call("bgp_recalculate_all_bestpaths", bgp, 0, 0, 0, 0);
	redistribute_write(i, "recalculate %s ebgp %u ibgp %u cluster %d",
			   redistribute_instance_name(bgp),
			   bgp->maxpaths[fd2_afi][fd2_safi].maxpaths_ebgp,
			   bgp->maxpaths[fd2_afi][fd2_safi].maxpaths_ibgp,
			   bgp->maxpaths[fd2_afi][fd2_safi].same_clusterlen);
	__real_bgp_recalculate_all_bestpaths(bgp);
}

/* A call of a UPA stand-in: its line with what the family holds at the call. */
static void fd2_upa_call(const char *callee, const char *what, struct bgp *bgp, afi_t afi,
			 safi_t safi)
{
	int i;

	i = redistribute_call(callee, bgp, afi, safi, 0, 0);
	redistribute_write(i, "%s %s %s %s enabled %d drop %d max %u", what,
			   redistribute_instance_name(bgp), afi2str(afi), safi2str(safi),
			   bgp->upa_enabled[afi][safi], bgp->upa_drop[afi][safi],
			   bgp->upa_max_routes[afi][safi]);
}

void __wrap_bgp_upa_originate_global(struct bgp *bgp, afi_t afi, safi_t safi)
{
	if (probe_running())
		fd2_upa_call("bgp_upa_originate_global", "originate", bgp, afi, safi);
	__real_bgp_upa_originate_global(bgp, afi, safi);
}

void __wrap_bgp_upa_withdraw_global(struct bgp *bgp, afi_t afi, safi_t safi)
{
	if (probe_running())
		fd2_upa_call("bgp_upa_withdraw_global", "withdraw", bgp, afi, safi);
	__real_bgp_upa_withdraw_global(bgp, afi, safi);
}

/* The instance of a line. */
static struct bgp *fd2_instance(const struct redistribute_line *line)
{
	return strcmp(line->instance, AF_PROBE_RED) == 0 ? redistribute_red : redistribute_def;
}

/* The family of a line: the router node is IPv4 unicast. */
static void fd2_family(const struct redistribute_line *line, afi_t *afi, safi_t *safi)
{
	const struct af_probe_family *family;

	if (line->family == REDISTRIBUTE_ROUTER) {
		*afi = AFI_IP;
		*safi = SAFI_UNICAST;
		return;
	}
	family = af_probe_family_of(line->family);
	*afi = family->afi;
	*safi = family->safi;
}

/* The setup of a case, each line due to succeed. */
static void fd2_setup(const struct redistribute_line *setup, size_t n)
{
	size_t i;

	for (i = 0; i < n && setup[i].instance; i++) {
		probe_call(setup[i].line);
		probe_due("in the setup", "its result", redistribute_give(&setup[i]),
			  setup[i].code);
	}
}

/* The command of a case: its result, its answer and the calls of the stand-ins of the redistribution. */
static void fd2_command(const struct redistribute_line *command, int code, const char *answer,
			const char *const *calls, size_t max_calls, int other_calls)
{
	char what[192];
	int calls_due = 0;
	size_t i;

	probe_call(command->line);
	probe_due("after it", "the result", redistribute_give(command), code);
	if (strcmp(probe_answer(), answer) != 0) {
		snprintfrr(what, sizeof(what), "what it printed \"%s\"", probe_answer());
		probe_due("after it", what, 1, 0);
	}

	while (calls_due < (int)max_calls && calls[calls_due])
		calls_due++;
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(),
		  calls_due + other_calls);
	probe_due("after it", "the number of calls of the stand-ins of the redistribution",
		  redistribute_calls, calls_due);
	for (i = 0; i < (size_t)calls_due && (int)i < redistribute_calls && i < REDISTRIBUTE_CALLS;
	     i++) {
		if (strcmp(redistribute_log[i], calls[i]) == 0)
			continue;
		snprintfrr(what, sizeof(what), "call %zu \"%s\"", i, redistribute_log[i]);
		probe_due("after it", what, 1, 0);
	}
}

/* maximum-paths: its due values are FD2_N for the program's multipath_num. */
#define FD2_N 0

struct fd2_maxpaths_case {
	const char *name;
	struct redistribute_line setup[2];
	struct redistribute_line command;
	/* multipath_num behind the setup, 0: as it is */
	unsigned int limit;
	/*
	 * the node does not have the command: the CLI walks up to the router
	 * node, whose hidden alias writes IPv4 unicast
	 */
	bool walks_up;
	int code;
	const char *answer;
	/* the call of the recalculation, NULL: none */
	const char *calls[2];
	/* the command's family afterwards */
	unsigned int ebgp;
	unsigned int ibgp;
	bool cluster;
};

/* The texts of the refusals. */
#define FD2_LIMIT_2                                                                               \
	"% Maxpaths Specified: 2 is > than multipath num specified on bgp command line 1"
#define FD2_NOT_CONFIGURED "% Global UPA origination is not configured\n"

#define REDISTRIBUTE_DEF4L(line) { AF_PROBE_DEF, AF_PROBE_4L, line }
#define REDISTRIBUTE_DEF6L(line) { AF_PROBE_DEF, AF_PROBE_6L, line }
#define REDISTRIBUTE_DEF6M(line) { AF_PROBE_DEF, AF_PROBE_6M, line }
#define REDISTRIBUTE_RED6M(line) { AF_PROBE_RED, AF_PROBE_6M, line }

static const struct fd2_maxpaths_case fd2_maxpaths_cases[] = {
	{ .name = "maximum-paths 2",
	  .command = REDISTRIBUTE_DEF4("maximum-paths 2"),
	  .calls = { "recalculate default ebgp 2 ibgp %N cluster 0" },
	  .ebgp = 2,
	  .ibgp = FD2_N },
	{ .name = "maximum-paths 2 given twice",
	  .setup = { REDISTRIBUTE_DEF4("maximum-paths 2") },
	  .command = REDISTRIBUTE_DEF4("maximum-paths 2"),
	  .calls = { "recalculate default ebgp 2 ibgp %N cluster 0" },
	  .ebgp = 2,
	  .ibgp = FD2_N },
	{ .name = "maximum-paths 2 in the router node",
	  .command = REDISTRIBUTE_DEFR("maximum-paths 2"),
	  .calls = { "recalculate default ebgp 2 ibgp %N cluster 0" },
	  .ebgp = 2,
	  .ibgp = FD2_N },
	{ .name = "maximum-paths 2 in the router node of RED",
	  .command = REDISTRIBUTE_REDR("maximum-paths 2"),
	  .calls = { "recalculate RED ebgp 2 ibgp %N cluster 0" },
	  .ebgp = 2,
	  .ibgp = FD2_N },
	{ .name = "maximum-paths 3 in IPv6 unicast of RED",
	  .command = REDISTRIBUTE_RED6("maximum-paths 3"),
	  .calls = { "recalculate RED ebgp 3 ibgp %N cluster 0" },
	  .ebgp = 3,
	  .ibgp = FD2_N },
	{ .name = "maximum-paths 2 in IPv4 labeled-unicast",
	  .command = REDISTRIBUTE_DEF4L("maximum-paths 2"),
	  .calls = { "recalculate default ebgp 2 ibgp %N cluster 0" },
	  .ebgp = 2,
	  .ibgp = FD2_N },
	{ .name = "maximum-paths ibgp 3 in IPv6 labeled-unicast",
	  .command = REDISTRIBUTE_DEF6L("maximum-paths ibgp 3"),
	  .calls = { "recalculate default ebgp %N ibgp 3 cluster 0" },
	  .ebgp = FD2_N,
	  .ibgp = 3 },
	{ .name = "maximum-paths ibgp 3",
	  .command = REDISTRIBUTE_DEF4("maximum-paths ibgp 3"),
	  .calls = { "recalculate default ebgp %N ibgp 3 cluster 0" },
	  .ebgp = FD2_N,
	  .ibgp = 3 },
	{ .name = "maximum-paths ibgp 3 equal-cluster-length",
	  .command = REDISTRIBUTE_DEF4("maximum-paths ibgp 3 equal-cluster-length"),
	  .calls = { "recalculate default ebgp %N ibgp 3 cluster 1" },
	  .ebgp = FD2_N,
	  .ibgp = 3,
	  .cluster = true },
	{ .name = "maximum-paths ibgp 3 with equal-cluster-length in place",
	  .setup = { REDISTRIBUTE_DEF4("maximum-paths ibgp 3 equal-cluster-length") },
	  .command = REDISTRIBUTE_DEF4("maximum-paths ibgp 3"),
	  .calls = { "recalculate default ebgp %N ibgp 3 cluster 0" },
	  .ebgp = FD2_N,
	  .ibgp = 3 },
	{ .name = "maximum-paths ibgp 4 equal-cluster-length in the router node of RED",
	  .command = REDISTRIBUTE_REDR("maximum-paths ibgp 4 equal-cluster-length"),
	  .calls = { "recalculate RED ebgp %N ibgp 4 cluster 1" },
	  .ebgp = FD2_N,
	  .ibgp = 4,
	  .cluster = true },
	{ .name = "no maximum-paths 5 with 2 in place",
	  .setup = { REDISTRIBUTE_DEF4("maximum-paths 2") },
	  .command = REDISTRIBUTE_DEF4("no maximum-paths 5"),
	  .calls = { "recalculate default ebgp %N ibgp %N cluster 0" },
	  .ebgp = FD2_N,
	  .ibgp = FD2_N },
	{ .name = "no maximum-paths with nothing in place",
	  .command = REDISTRIBUTE_DEF6("no maximum-paths"),
	  .calls = { "recalculate default ebgp %N ibgp %N cluster 0" },
	  .ebgp = FD2_N,
	  .ibgp = FD2_N },
	{ .name = "no maximum-paths with ibgp 3 in place",
	  .setup = { REDISTRIBUTE_DEF4("maximum-paths 2"),
		     REDISTRIBUTE_DEF4("maximum-paths ibgp 3") },
	  .command = REDISTRIBUTE_DEF4("no maximum-paths"),
	  .calls = { "recalculate default ebgp %N ibgp 3 cluster 0" },
	  .ebgp = FD2_N,
	  .ibgp = 3 },
	{ .name = "no maximum-paths ibgp with equal-cluster-length in place",
	  .setup = { REDISTRIBUTE_DEF4("maximum-paths ibgp 3 equal-cluster-length") },
	  .command = REDISTRIBUTE_DEF4("no maximum-paths ibgp"),
	  .calls = { "recalculate default ebgp %N ibgp %N cluster 0" },
	  .ebgp = FD2_N,
	  .ibgp = FD2_N },
	{ .name = "no maximum-paths ibgp 4 equal-cluster-length in the router node",
	  .setup = { REDISTRIBUTE_DEF4("maximum-paths ibgp 3") },
	  .command = REDISTRIBUTE_DEFR("no maximum-paths ibgp 4 equal-cluster-length"),
	  .calls = { "recalculate default ebgp %N ibgp %N cluster 0" },
	  .ebgp = FD2_N,
	  .ibgp = FD2_N },
	{ .name = "maximum-paths 2 in IPv4 multicast, given in the router node",
	  .command = { AF_PROBE_DEF, AF_PROBE_4M, "maximum-paths 2" },
	  .walks_up = true,
	  .calls = { "recalculate default ebgp 2 ibgp %N cluster 0" },
	  .ebgp = 2,
	  .ibgp = FD2_N },
	{ .name = "maximum-paths 2 in IPv4 unreachability, given in the router node",
	  .command = { AF_PROBE_DEF, AF_PROBE_4X, "maximum-paths 2" },
	  .walks_up = true,
	  .calls = { "recalculate default ebgp 2 ibgp %N cluster 0" },
	  .ebgp = 2,
	  .ibgp = FD2_N },
	{ .name = "maximum-paths ibgp 3 in IPv6 unreachability, given in the router node",
	  .command = { AF_PROBE_DEF, AF_PROBE_6X, "maximum-paths ibgp 3" },
	  .walks_up = true,
	  .calls = { "recalculate default ebgp %N ibgp 3 cluster 0" },
	  .ebgp = FD2_N,
	  .ibgp = 3 },
	{ .name = "no maximum-paths in IPv6 multicast of RED, given in the router node",
	  .setup = { REDISTRIBUTE_REDR("maximum-paths 2") },
	  .command = { AF_PROBE_RED, AF_PROBE_6M, "no maximum-paths" },
	  .walks_up = true,
	  .calls = { "recalculate RED ebgp %N ibgp %N cluster 0" },
	  .ebgp = FD2_N,
	  .ibgp = FD2_N },
	{ .name = "maximum-paths 2 above a limit of 1",
	  .command = REDISTRIBUTE_DEF4("maximum-paths 2"),
	  .limit = 1,
	  .code = CMD_WARNING_CONFIG_FAILED,
	  .answer = FD2_LIMIT_2,
	  .ebgp = FD2_N,
	  .ibgp = FD2_N },
	{ .name = "maximum-paths ibgp 2 equal-cluster-length above a limit of 1",
	  .command = REDISTRIBUTE_RED4("maximum-paths ibgp 2 equal-cluster-length"),
	  .limit = 1,
	  .code = CMD_WARNING_CONFIG_FAILED,
	  .answer = FD2_LIMIT_2,
	  .ebgp = FD2_N,
	  .ibgp = FD2_N },
	{ .name = "maximum-paths 1 at a limit of 1",
	  .command = REDISTRIBUTE_DEF4("maximum-paths 1"),
	  .limit = 1,
	  .calls = { "recalculate default ebgp 1 ibgp %N cluster 0" },
	  .ebgp = 1,
	  .ibgp = FD2_N },
	{ .name = "no maximum-paths with 2 in place and a limit of 1",
	  .setup = { REDISTRIBUTE_DEF4("maximum-paths 2") },
	  .command = REDISTRIBUTE_DEF4("no maximum-paths"),
	  .limit = 1,
	  .calls = { "recalculate default ebgp 1 ibgp %N cluster 0" },
	  .ebgp = 1,
	  .ibgp = FD2_N },
};

/* A due value of a maximum-paths case: n for FD2_N. */
static unsigned int fd2_value(unsigned int due, unsigned int n)
{
	return due == FD2_N ? n : due;
}

/* A due line with each %N replaced by n. */
static void fd2_line(char *buf, size_t size, const char *due, unsigned int n)
{
	const char *at;
	size_t len;

	buf[0] = '\0';
	while ((at = strstr(due, "%N")) != NULL) {
		len = strlen(buf);
		snprintfrr(buf + len, size - len, "%.*s%u", (int)(at - due), due, n);
		due = at + 2;
	}
	strlcat(buf, due, size);
}

/* The maxpaths of every family of an instance against want. */
static void fd2_maxpaths_due(const char *what, struct bgp *bgp,
			     struct bgp_maxpaths_cfg want[AFI_MAX][SAFI_MAX])
{
	char line[128];
	afi_t afi;
	safi_t safi;

	FOREACH_AFI_SAFI (afi, safi) {
		const struct bgp_maxpaths_cfg *got = &bgp->maxpaths[afi][safi];
		const struct bgp_maxpaths_cfg *due = &want[afi][safi];

		if (got->maxpaths_ebgp == due->maxpaths_ebgp &&
		    got->maxpaths_ibgp == due->maxpaths_ibgp &&
		    got->same_clusterlen == due->same_clusterlen)
			continue;
		snprintfrr(line, sizeof(line), "%s %s %s: ebgp %u ibgp %u cluster %d", what,
			   afi2str(afi), safi2str(safi), got->maxpaths_ebgp, got->maxpaths_ibgp,
			   got->same_clusterlen);
		probe_due("after it", line, 1, 0);
	}
}

static void fd2_maxpaths_run(const struct fd2_maxpaths_case *c)
{
	static struct bgp_maxpaths_cfg kept_def[AFI_MAX][SAFI_MAX], kept_red[AFI_MAX][SAFI_MAX];
	static struct bgp_maxpaths_cfg want_def[AFI_MAX][SAFI_MAX], want_red[AFI_MAX][SAFI_MAX];
	unsigned int n = multipath_num;
	struct bgp *bgp = fd2_instance(&c->command);
	struct bgp_maxpaths_cfg *target;
	const char *calls[2] = { NULL, NULL };
	char call[128];
	afi_t afi;
	safi_t safi;

	if (c->walks_up) {
		afi = AFI_IP;
		safi = SAFI_UNICAST;
	} else
		fd2_family(&c->command, &afi, &safi);
	memcpy(kept_def, redistribute_def->maxpaths, sizeof(kept_def));
	memcpy(kept_red, redistribute_red->maxpaths, sizeof(kept_red));

	/* the family holds what the fixture made: the program's multipath_num */
	probe_call("no command");
	probe_due("before it", "ebgp", bgp->maxpaths[afi][safi].maxpaths_ebgp, n);
	probe_due("before it", "ibgp", bgp->maxpaths[afi][safi].maxpaths_ibgp, n);
	probe_due("before it", "cluster", bgp->maxpaths[afi][safi].same_clusterlen, false);

	fd2_setup(c->setup, array_size(c->setup));
	memcpy(want_def, redistribute_def->maxpaths, sizeof(want_def));
	memcpy(want_red, redistribute_red->maxpaths, sizeof(want_red));
	target = bgp == redistribute_def ? &want_def[afi][safi] : &want_red[afi][safi];
	target->maxpaths_ebgp = fd2_value(c->ebgp, n);
	target->maxpaths_ibgp = fd2_value(c->ibgp, n);
	target->same_clusterlen = c->cluster;

	if (c->limit)
		multipath_num = c->limit;
	if (c->calls[0]) {
		fd2_line(call, sizeof(call), c->calls[0], n);
		calls[0] = call;
	}
	fd2_afi = afi;
	fd2_safi = safi;
	fd2_command(&c->command, c->code, c->answer ? c->answer : "", calls, array_size(calls), 0);
	fd2_afi = AFI_IP;
	fd2_safi = SAFI_UNICAST;
	multipath_num = n;

	fd2_maxpaths_due("the default instance", redistribute_def, want_def);
	fd2_maxpaths_due("RED", redistribute_red, want_red);

	memcpy(redistribute_def->maxpaths, kept_def, sizeof(kept_def));
	memcpy(redistribute_red->maxpaths, kept_red, sizeof(kept_red));
	probe_end_case("redistribute", c->name);
}

/* nexthop prefer-global */
struct fd2_prefer_case {
	const char *name;
	struct redistribute_line setup[1];
	struct redistribute_line command;
	/* the value of the command's family afterwards */
	bool value;
	/* whether the command clears the neighbors of the family */
	bool clears;
	/* what each clear answers */
	int clear_answer;
};

static const struct fd2_prefer_case fd2_prefer_cases[] = {
	{ .name = "nexthop prefer-global",
	  .command = REDISTRIBUTE_DEF6("nexthop prefer-global"),
	  .value = true,
	  .clears = true },
	{ .name = "nexthop prefer-global given twice",
	  .setup = { REDISTRIBUTE_DEF6("nexthop prefer-global") },
	  .command = REDISTRIBUTE_DEF6("nexthop prefer-global"),
	  .value = true },
	{ .name = "nexthop prefer-global, every clear failing",
	  .command = REDISTRIBUTE_DEF6("nexthop prefer-global"),
	  .value = true,
	  .clears = true,
	  .clear_answer = BGP_ERR_AF_UNCONFIGURED },
	{ .name = "no nexthop prefer-global with it in place",
	  .setup = { REDISTRIBUTE_DEF6("nexthop prefer-global") },
	  .command = REDISTRIBUTE_DEF6("no nexthop prefer-global"),
	  .clears = true },
	{ .name = "no nexthop prefer-global with nothing in place",
	  .command = REDISTRIBUTE_DEF6("no nexthop prefer-global") },
	{ .name = "nexthop prefer-global in IPv6 multicast",
	  .command = REDISTRIBUTE_DEF6M("nexthop prefer-global"),
	  .value = true,
	  .clears = true },
	/* nothing reads the slot of labeled unicast: no family takes its routes again */
	{ .name = "nexthop prefer-global in IPv6 labeled-unicast",
	  .command = REDISTRIBUTE_DEF6L("nexthop prefer-global"),
	  .value = true },
	{ .name = "nexthop prefer-global in IPv6 unicast of RED",
	  .command = REDISTRIBUTE_RED6("nexthop prefer-global"),
	  .value = true,
	  .clears = true },
	{ .name = "no nexthop prefer-global in IPv6 multicast of RED with it in place",
	  .setup = { REDISTRIBUTE_RED6M("nexthop prefer-global") },
	  .command = REDISTRIBUTE_RED6M("no nexthop prefer-global"),
	  .clears = true },
};

/* The value of the command's family at each clear, in the order of the clears. */
#define FD2_PEERS 16
static bool fd2_seen[FD2_PEERS];
static int fd2_seen_n;

static void fd2_at_clear(const char *callee, struct bgp *bgp)
{
	if (strcmp(callee, "peer_clear_soft") != 0 || !bgp)
		return;
	if (fd2_seen_n < FD2_PEERS)
		fd2_seen[fd2_seen_n] = bgp->nexthop_prefer_global[fd2_afi][fd2_safi];
	fd2_seen_n++;
}

/* The values of every family of an instance against want. */
static void fd2_prefer_due(const char *what, struct bgp *bgp, bool want[AFI_MAX][SAFI_MAX])
{
	char line[128];
	afi_t afi;
	safi_t safi;

	FOREACH_AFI_SAFI (afi, safi) {
		if (bgp->nexthop_prefer_global[afi][safi] == want[afi][safi])
			continue;
		snprintfrr(line, sizeof(line), "%s %s %s: prefer-global %d", what, afi2str(afi),
			   safi2str(safi), bgp->nexthop_prefer_global[afi][safi]);
		probe_due("after it", line, 1, 0);
	}
}

static void fd2_prefer_run(const struct fd2_prefer_case *c)
{
	static bool kept_def[AFI_MAX][SAFI_MAX], kept_red[AFI_MAX][SAFI_MAX];
	static bool want_def[AFI_MAX][SAFI_MAX], want_red[AFI_MAX][SAFI_MAX];
	struct bgp *bgp = fd2_instance(&c->command);
	struct peer *due[FD2_PEERS];
	safi_t due_safi[FD2_PEERS];
	const char *no_calls[1] = { NULL };
	struct listnode *node;
	struct peer *peer;
	bool restarts = false;
	int n_due = 0;
	char what[128];
	afi_t afi;
	safi_t safi, rx_safi;
	int i;

	fd2_family(&c->command, &afi, &safi);
	memcpy(kept_def, redistribute_def->nexthop_prefer_global, sizeof(kept_def));
	memcpy(kept_red, redistribute_red->nexthop_prefer_global, sizeof(kept_red));

	probe_call("no command");
	probe_due("before it", "the value", bgp->nexthop_prefer_global[afi][safi], false);
	fd2_setup(c->setup, array_size(c->setup));
	memcpy(want_def, redistribute_def->nexthop_prefer_global, sizeof(want_def));
	memcpy(want_red, redistribute_red->nexthop_prefer_global, sizeof(want_red));
	if (bgp == redistribute_def)
		want_def[afi][safi] = c->value;
	else
		want_red[afi][safi] = c->value;

	for (ALL_LIST_ELEMENTS_RO(bgp->peer, node, peer))
		if (CHECK_FLAG(peer->peer_gr_new_status_flag,
			       PEER_GRACEFUL_RESTART_NEW_STATE_RESTART))
			restarts = true;
	/*
	 * the clears due: per wire family that reads the command's slot, the
	 * neighbors of the instance's list active in it
	 */
	FOREACH_SAFI (rx_safi) {
		if (!c->clears || bgp_cfg_safi(BGP_CFG_RX_PATH, rx_safi) != safi)
			continue;
		for (ALL_LIST_ELEMENTS_RO(bgp->peer, node, peer)) {
			if (!peer->afc[afi][rx_safi])
				continue;
			if (n_due < FD2_PEERS) {
				due[n_due] = peer;
				due_safi[n_due] = rx_safi;
			}
			n_due++;
		}
	}
	probe_due("before it", "a neighbor restarting gracefully", restarts, false);
	probe_due("before it", "what zebra was told", bgp->present_zebra_gr_state,
		  ZEBRA_GR_DISABLE);
	probe_due("before it", "more neighbors than kept", n_due > FD2_PEERS, false);
	probe_due("before it", "no neighbor to clear", c->clears && n_due == 0, false);
	if (n_due > FD2_PEERS)
		n_due = FD2_PEERS;

	fd2_seen_n = 0;
	fd2_afi = afi;
	fd2_safi = safi;
	probe_at_call = fd2_at_clear;
	probe_clear_answers(c->clear_answer);
	fd2_command(&c->command, CMD_SUCCESS, "", no_calls, array_size(no_calls), n_due);
	probe_clear_answers(0);
	probe_at_call = NULL;
	fd2_afi = AFI_IP;
	fd2_safi = SAFI_UNICAST;

	probe_due("after it", "the clears", probe_clears(), n_due);
	probe_due("after it", "the messages to zebra", probe_gr_messages(), 0);
	for (i = 0; i < n_due && i < probe_clears() && i < fd2_seen_n; i++) {
		const struct probe_clear *clear = probe_clear(i);

		probe_due("after it", "a clear missing", clear == NULL, false);
		if (!clear)
			break;
		snprintfrr(what, sizeof(what), "clear %d of another neighbor", i);
		probe_due("after it", what, clear->peer != due[i], false);
		snprintfrr(what, sizeof(what), "clear %d: afi", i);
		probe_due("after it", what, clear->afi, afi);
		snprintfrr(what, sizeof(what), "clear %d: safi", i);
		probe_due("after it", what, clear->safi, due_safi[i]);
		snprintfrr(what, sizeof(what), "clear %d: its kind", i);
		probe_due("after it", what, clear->stype, BGP_CLEAR_SOFT_IN);
		snprintfrr(what, sizeof(what), "clear %d: the value at it", i);
		probe_due("after it", what, fd2_seen[i], c->value);
	}

	fd2_prefer_due("the default instance", redistribute_def, want_def);
	fd2_prefer_due("RED", redistribute_red, want_red);

	memcpy(redistribute_def->nexthop_prefer_global, kept_def, sizeof(kept_def));
	memcpy(redistribute_red->nexthop_prefer_global, kept_red, sizeof(kept_red));
	probe_end_case("redistribute", c->name);
}

/* upa */
struct fd2_upa_case {
	const char *name;
	struct redistribute_line setup[3];
	struct redistribute_line command;
	int code;
	const char *answer;
	/* the calls due, in their order, NULL behind the last */
	const char *calls[3];
	/* the command's family afterwards */
	bool enabled;
	bool drop;
	uint32_t max;
};

static const struct fd2_upa_case fd2_upa_cases[] = {
	{ .name = "upa originate-all",
	  .command = REDISTRIBUTE_DEF4("upa originate-all"),
	  .calls = { "originate default IPv4 unicast enabled 1 drop 0 max 0" },
	  .enabled = true },
	{ .name = "upa originate-all given twice",
	  .setup = { REDISTRIBUTE_DEF4("upa originate-all") },
	  .command = REDISTRIBUTE_DEF4("upa originate-all"),
	  .calls = { "originate default IPv4 unicast enabled 1 drop 0 max 0" },
	  .enabled = true },
	{ .name = "upa originate-all in IPv6 unicast of RED",
	  .command = REDISTRIBUTE_RED6("upa originate-all"),
	  .calls = { "originate RED IPv6 unicast enabled 1 drop 0 max 0" },
	  .enabled = true },
	{ .name = "upa originate-all with drop and max-routes in place",
	  .setup = { REDISTRIBUTE_DEF6("upa drop"), REDISTRIBUTE_DEF6("upa max-routes 5") },
	  .command = REDISTRIBUTE_DEF6("upa originate-all"),
	  .calls = { "originate default IPv6 unicast enabled 1 drop 1 max 5" },
	  .enabled = true,
	  .drop = true,
	  .max = 5 },
	{ .name = "no upa originate-all",
	  .setup = { REDISTRIBUTE_DEF4("upa originate-all") },
	  .command = REDISTRIBUTE_DEF4("no upa originate-all"),
	  .calls = { "withdraw default IPv4 unicast enabled 1 drop 0 max 0" } },
	{ .name = "no upa originate-all with nothing in place",
	  .command = REDISTRIBUTE_DEF4("no upa originate-all"),
	  .code = CMD_WARNING_CONFIG_FAILED,
	  .answer = FD2_NOT_CONFIGURED },
	{ .name = "no upa originate-all in RED, the default instance's in place",
	  .setup = { REDISTRIBUTE_DEF4("upa originate-all") },
	  .command = REDISTRIBUTE_RED4("no upa originate-all"),
	  .code = CMD_WARNING_CONFIG_FAILED,
	  .answer = FD2_NOT_CONFIGURED },
	{ .name = "no upa originate-all in IPv6 unicast of RED",
	  .setup = { REDISTRIBUTE_RED6("upa originate-all"), REDISTRIBUTE_RED6("upa drop") },
	  .command = REDISTRIBUTE_RED6("no upa originate-all"),
	  .calls = { "withdraw RED IPv6 unicast enabled 1 drop 1 max 0" },
	  .drop = true },
	{ .name = "upa drop with nothing in place",
	  .command = REDISTRIBUTE_DEF4("upa drop"),
	  .drop = true },
	{ .name = "upa drop with originate-all in place",
	  .setup = { REDISTRIBUTE_DEF4("upa originate-all") },
	  .command = REDISTRIBUTE_DEF4("upa drop"),
	  .calls = { "withdraw default IPv4 unicast enabled 1 drop 1 max 0",
		     "originate default IPv4 unicast enabled 1 drop 1 max 0" },
	  .enabled = true,
	  .drop = true },
	{ .name = "upa drop given twice with originate-all in place",
	  .setup = { REDISTRIBUTE_RED4("upa originate-all"), REDISTRIBUTE_RED4("upa drop") },
	  .command = REDISTRIBUTE_RED4("upa drop"),
	  .calls = { "withdraw RED IPv4 unicast enabled 1 drop 1 max 0",
		     "originate RED IPv4 unicast enabled 1 drop 1 max 0" },
	  .enabled = true,
	  .drop = true },
	{ .name = "no upa drop with originate-all and drop in place",
	  .setup = { REDISTRIBUTE_DEF6("upa originate-all"), REDISTRIBUTE_DEF6("upa drop") },
	  .command = REDISTRIBUTE_DEF6("no upa drop"),
	  .calls = { "withdraw default IPv6 unicast enabled 1 drop 0 max 0",
		     "originate default IPv6 unicast enabled 1 drop 0 max 0" },
	  .enabled = true },
	{ .name = "no upa drop with originate-all in place",
	  .setup = { REDISTRIBUTE_DEF4("upa originate-all") },
	  .command = REDISTRIBUTE_DEF4("no upa drop"),
	  .calls = { "withdraw default IPv4 unicast enabled 1 drop 0 max 0",
		     "originate default IPv4 unicast enabled 1 drop 0 max 0" },
	  .enabled = true },
	{ .name = "no upa drop with nothing in place",
	  .command = REDISTRIBUTE_DEF4("no upa drop") },
	{ .name = "upa max-routes 5 with originate-all in place",
	  .setup = { REDISTRIBUTE_DEF4("upa originate-all") },
	  .command = REDISTRIBUTE_DEF4("upa max-routes 5"),
	  .enabled = true,
	  .max = 5 },
	{ .name = "no upa max-routes 7 with originate-all and 5 in place",
	  .setup = { REDISTRIBUTE_DEF4("upa originate-all"), REDISTRIBUTE_DEF4("upa max-routes 5") },
	  .command = REDISTRIBUTE_DEF4("no upa max-routes 7"),
	  .enabled = true },
};

/* What the UPA of an instance holds in every family. */
struct fd2_upa {
	bool enabled[AFI_MAX][SAFI_MAX];
	bool drop[AFI_MAX][SAFI_MAX];
	uint32_t max[AFI_MAX][SAFI_MAX];
};

static void fd2_upa_take(struct fd2_upa *upa, const struct bgp *bgp)
{
	memcpy(upa->enabled, bgp->upa_enabled, sizeof(upa->enabled));
	memcpy(upa->drop, bgp->upa_drop, sizeof(upa->drop));
	memcpy(upa->max, bgp->upa_max_routes, sizeof(upa->max));
}

static void fd2_upa_put(const struct fd2_upa *upa, struct bgp *bgp)
{
	memcpy(bgp->upa_enabled, upa->enabled, sizeof(upa->enabled));
	memcpy(bgp->upa_drop, upa->drop, sizeof(upa->drop));
	memcpy(bgp->upa_max_routes, upa->max, sizeof(upa->max));
}

static void fd2_upa_due(const char *what, struct bgp *bgp, const struct fd2_upa *want)
{
	char line[160];
	afi_t afi;
	safi_t safi;

	FOREACH_AFI_SAFI (afi, safi) {
		if (bgp->upa_enabled[afi][safi] == want->enabled[afi][safi] &&
		    bgp->upa_drop[afi][safi] == want->drop[afi][safi] &&
		    bgp->upa_max_routes[afi][safi] == want->max[afi][safi])
			continue;
		snprintfrr(line, sizeof(line), "%s %s %s: enabled %d drop %d max %u", what,
			   afi2str(afi), safi2str(safi), bgp->upa_enabled[afi][safi],
			   bgp->upa_drop[afi][safi], bgp->upa_max_routes[afi][safi]);
		probe_due("after it", line, 1, 0);
	}
}

static void fd2_upa_run(const struct fd2_upa_case *c)
{
	static struct fd2_upa kept_def, kept_red, want_def, want_red;
	struct bgp *bgp = fd2_instance(&c->command);
	struct fd2_upa *want;
	afi_t afi;
	safi_t safi;

	fd2_family(&c->command, &afi, &safi);
	fd2_upa_take(&kept_def, redistribute_def);
	fd2_upa_take(&kept_red, redistribute_red);

	probe_call("no command");
	probe_due("before it", "enabled", bgp->upa_enabled[afi][safi], false);
	probe_due("before it", "drop", bgp->upa_drop[afi][safi], false);
	probe_due("before it", "max-routes", bgp->upa_max_routes[afi][safi], 0);

	fd2_setup(c->setup, array_size(c->setup));
	fd2_upa_take(&want_def, redistribute_def);
	fd2_upa_take(&want_red, redistribute_red);
	want = bgp == redistribute_def ? &want_def : &want_red;
	want->enabled[afi][safi] = c->enabled;
	want->drop[afi][safi] = c->drop;
	want->max[afi][safi] = c->max;

	fd2_command(&c->command, c->code, c->answer ? c->answer : "", c->calls,
		    array_size(c->calls), 0);

	fd2_upa_due("the default instance", redistribute_def, &want_def);
	fd2_upa_due("RED", redistribute_red, &want_red);

	fd2_upa_put(&kept_def, redistribute_def);
	fd2_upa_put(&kept_red, redistribute_red);
	probe_end_case("redistribute", c->name);
}

/*
 * The withdrawal of a redistribution touches the prefixes of its own
 * paths: a prefix of the table with an SRv6 service and no path of the
 * type keeps its service.
 */
static void redistribute_srv6_kept_case(struct bgp *bgp)
{
	struct bgp_dest *dest;
	struct prefix p;

	probe_call("the withdrawal of static, a prefix with an SRv6 service and no static path");
	assert(str2prefix("10.99.0.0/24", &p));
	dest = bgp_node_get(bgp->rib[AFI_IP][SAFI_UNICAST], &p);
	dest->srv6_unicast = XCALLOC(MTYPE_BGP_SRV6_SERVICE, sizeof(*dest->srv6_unicast));
	bgp_redistribute_withdraw(bgp, AFI_IP, ZEBRA_ROUTE_STATIC, 0);
	probe_due("after it", "the SRv6 service of the prefix kept", dest->srv6_unicast != NULL,
		  true);
	if (dest->srv6_unicast)
		bgp_srv6_unicast_unregister_route(dest);
	bgp_dest_unlock_node(dest);
	probe_end_case("redistribute", "a withdrawal, the SRv6 service of another prefix");
}

/* The live path of the table-direct source table of prefix str in bgp, NULL where none. */
static struct bgp_path_info *redistribute_table_path(struct bgp *bgp, const char *str,
						     unsigned short table)
{
	struct bgp_path_info *pi = NULL;
	struct bgp_dest *dest;
	struct prefix p;

	assert(str2prefix(str, &p));
	dest = bgp_node_lookup(bgp->rib[family2afi(p.family)][SAFI_UNICAST], &p);
	if (!dest)
		return NULL;
	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
		if (pi->peer == bgp->peer_self && pi->sub_type == BGP_ROUTE_REDISTRIBUTE &&
		    pi->type == ZEBRA_ROUTE_TABLE_DIRECT && pi->instance == table &&
		    !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
			break;
	bgp_dest_unlock_node(dest);
	return pi;
}

/* zebra sends the route of prefix str of the table-direct source table. */
static void redistribute_table_route(struct bgp *bgp, const char *str, unsigned short table,
				     uint32_t metric)
{
	union g_addr nexthop = {};
	struct prefix p;

	assert(str2prefix(str, &p));
	bgp_redistribute_add(bgp, &p, &nexthop, IFINDEX_INTERNAL, NEXTHOP_TYPE_BLACKHOLE, 0,
			     BLACKHOLE_NULL, metric, ZEBRA_ROUTE_TABLE_DIRECT, table, 0,
			     ZEBRA_SEG6_LOCAL_ACTION_UNSPEC, NULL);
}

/*
 * Three table-direct sources across a session of zebra. In the first one
 * 10.60.0.0/24 is in 3001 and 3002, 10.61.0.0/24 and 2001:db8:60::/64 in
 * 3001 alone, 10.62.0.0/24 and 2001:db8:62::/64 in 3003. The next zebra
 * has nothing in 3001 and the rest as before: at the end of each source's
 * snapshot the paths it did not send again go, those of other sources and
 * families wait for their own end, and a path sent again is the same path.
 */
static void redistribute_sweep_case(struct bgp *bgp)
{
	static const unsigned short sources[] = { 3001, 3002, 3003 };
	struct bgp_path_info *kept, *kept6;
	afi_t afi;
	size_t i;

	probe_call("table-direct 3001, 3002 and 3003 across a session of zebra");
	for (afi = AFI_IP; afi <= AFI_IP6; afi++)
		for (i = 0; i < array_size(sources); i++)
			bgp_redist_add(bgp, afi, ZEBRA_ROUTE_TABLE_DIRECT, sources[i]);
	redistribute_table_route(bgp, "10.60.0.0/24", 3001, 1);
	redistribute_table_route(bgp, "10.60.0.0/24", 3002, 2);
	redistribute_table_route(bgp, "10.61.0.0/24", 3001, 1);
	redistribute_table_route(bgp, "2001:db8:60::/64", 3001, 1);
	redistribute_table_route(bgp, "10.62.0.0/24", 3003, 3);
	redistribute_table_route(bgp, "2001:db8:62::/64", 3003, 3);
	kept = redistribute_table_path(bgp, "10.62.0.0/24", 3003);
	kept6 = redistribute_table_path(bgp, "2001:db8:62::/64", 3003);
	probe_due("in the first session", "10.60.0.0/24 of 3001",
		  redistribute_table_path(bgp, "10.60.0.0/24", 3001) != NULL, true);
	probe_due("in the first session", "10.60.0.0/24 of 3002",
		  redistribute_table_path(bgp, "10.60.0.0/24", 3002) != NULL, true);
	probe_due("in the first session", "10.62.0.0/24 of 3003", kept != NULL, true);
	probe_due("in the first session", "2001:db8:62::/64 of 3003", kept6 != NULL, true);

	/* zebra goes, the next one sends 3002 and ends it */
	bgp_redistribute_unconfirm(bgp);
	redistribute_table_route(bgp, "10.60.0.0/24", 3002, 2);
	bgp_redistribute_sweep(bgp, AFI_IP, ZEBRA_ROUTE_TABLE_DIRECT, 3002);
	probe_due("at the end of 3002", "10.60.0.0/24 of 3002",
		  redistribute_table_path(bgp, "10.60.0.0/24", 3002) != NULL, true);
	probe_due("at the end of 3002", "10.60.0.0/24 of 3001, before its own end",
		  redistribute_table_path(bgp, "10.60.0.0/24", 3001) != NULL, true);

	/* 3003 in both families, then 3001 of IPv4 with nothing */
	redistribute_table_route(bgp, "10.62.0.0/24", 3003, 3);
	redistribute_table_route(bgp, "2001:db8:62::/64", 3003, 3);
	bgp_redistribute_sweep(bgp, AFI_IP, ZEBRA_ROUTE_TABLE_DIRECT, 3003);
	bgp_redistribute_sweep(bgp, AFI_IP6, ZEBRA_ROUTE_TABLE_DIRECT, 3003);
	bgp_redistribute_sweep(bgp, AFI_IP, ZEBRA_ROUTE_TABLE_DIRECT, 3001);
	probe_due("at the end of 3001", "10.60.0.0/24 of 3001",
		  redistribute_table_path(bgp, "10.60.0.0/24", 3001) != NULL, false);
	probe_due("at the end of 3001", "10.61.0.0/24 of 3001",
		  redistribute_table_path(bgp, "10.61.0.0/24", 3001) != NULL, false);
	probe_due("at the end of 3001", "10.60.0.0/24 of 3002",
		  redistribute_table_path(bgp, "10.60.0.0/24", 3002) != NULL, true);
	probe_due("at the end of 3001", "2001:db8:60::/64 of 3001, before the end of IPv6",
		  redistribute_table_path(bgp, "2001:db8:60::/64", 3001) != NULL, true);
	probe_due("at the end of 3003", "10.62.0.0/24 of 3003, the same path",
		  (uintptr_t)redistribute_table_path(bgp, "10.62.0.0/24", 3003), (uintptr_t)kept);
	probe_due("at the end of 3003", "2001:db8:62::/64 of 3003, the same path",
		  (uintptr_t)redistribute_table_path(bgp, "2001:db8:62::/64", 3003),
		  (uintptr_t)kept6);

	bgp_redistribute_sweep(bgp, AFI_IP6, ZEBRA_ROUTE_TABLE_DIRECT, 3001);
	probe_due("at the end of 3001 in IPv6", "2001:db8:60::/64 of 3001",
		  redistribute_table_path(bgp, "2001:db8:60::/64", 3001) != NULL, false);

	/* an end of a source with nothing left marked takes nothing */
	bgp_redistribute_sweep(bgp, AFI_IP, ZEBRA_ROUTE_TABLE_DIRECT, 3002);
	probe_due("at a second end of 3002", "10.60.0.0/24 of 3002",
		  redistribute_table_path(bgp, "10.60.0.0/24", 3002) != NULL, true);

	for (afi = AFI_IP; afi <= AFI_IP6; afi++)
		for (i = 0; i < array_size(sources); i++)
			bgp_redistribute_unset(bgp, afi, ZEBRA_ROUTE_TABLE_DIRECT, sources[i]);
	probe_due("behind it", "10.60.0.0/24 of 3002",
		  redistribute_table_path(bgp, "10.60.0.0/24", 3002) != NULL, false);
	probe_end_case("redistribute", "table-direct sources across a session of zebra");
}

/* bgp originates a live BGP-LS prefix route of p redistributed. */
static bool redistribute_ls_route(struct bgp *bgp, const struct prefix *p)
{
	const struct bgp_ls_prefix_nlri *nlri;
	struct bgp_path_info *pi;
	struct bgp_dest *dest;

	for (dest = bgp_table_top(bgp->rib[AFI_BGP_LS][SAFI_BGP_LS]); dest;
	     dest = bgp_route_next(dest)) {
		if (!dest->ls_nlri || dest->ls_nlri->nlri_type != BGP_LS_NLRI_TYPE_IPV4_PREFIX)
			continue;
		nlri = &dest->ls_nlri->nlri_data.prefix;
		if (nlri->prefix_desc.bgp_route_type != BGP_LS_BGP_RT_REDISTRIBUTED ||
		    !prefix_same(&nlri->prefix_desc.prefix, p))
			continue;
		for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
			if (pi->peer == bgp->peer_self && !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED)) {
				bgp_dest_unlock_node(dest);
				return true;
			}
	}
	return false;
}

/*
 * Two table-direct sources of 10.63.0.0/24 with BGP-LS distribution on:
 * their two paths are one BGP-LS prefix route, which goes with the last
 * of them, whether zebra deletes the route or the redistribution ends.
 */
static void redistribute_ls_case(struct bgp *bgp)
{
	static const unsigned short sources[] = { 3011, 3012 };
	const char *str = "10.63.0.0/24";
	struct prefix p;
	size_t i;

	probe_call("table-direct 3011 and 3012 of one prefix with BGP-LS distribution");
	assert(str2prefix(str, &p));
	probe_due("before it", "BGP-LS of the default instance", bgp->ls_info != NULL, true);
	if (!bgp->ls_info) {
		probe_end_case("redistribute", "table-direct sources of one prefix with BGP-LS");
		return;
	}
	bgp->ls_info->enable_distribution = true;
	for (i = 0; i < array_size(sources); i++)
		bgp_redist_add(bgp, AFI_IP, ZEBRA_ROUTE_TABLE_DIRECT, sources[i]);

	redistribute_table_route(bgp, str, 3011, 1);
	redistribute_table_route(bgp, str, 3012, 2);
	probe_due("with both paths", "the BGP-LS route", redistribute_ls_route(bgp, &p), true);
	bgp_redistribute_delete(bgp, &p, ZEBRA_ROUTE_TABLE_DIRECT, 3011);
	probe_due("3011 deleted", "the BGP-LS route of the path of 3012",
		  redistribute_ls_route(bgp, &p), true);
	bgp_redistribute_delete(bgp, &p, ZEBRA_ROUTE_TABLE_DIRECT, 3012);
	probe_due("3012 deleted too", "the BGP-LS route", redistribute_ls_route(bgp, &p), false);

	redistribute_table_route(bgp, str, 3011, 1);
	redistribute_table_route(bgp, str, 3012, 2);
	probe_due("both paths again", "the BGP-LS route", redistribute_ls_route(bgp, &p), true);
	bgp_redistribute_unset(bgp, AFI_IP, ZEBRA_ROUTE_TABLE_DIRECT, 3012);
	probe_due("3012 unset", "the BGP-LS route of the path of 3011",
		  redistribute_ls_route(bgp, &p), true);
	bgp_redistribute_unset(bgp, AFI_IP, ZEBRA_ROUTE_TABLE_DIRECT, 3011);
	probe_due("3011 unset too", "the BGP-LS route", redistribute_ls_route(bgp, &p), false);

	bgp->ls_info->enable_distribution = false;
	probe_end_case("redistribute", "table-direct sources of one prefix with BGP-LS");
}

void af_cli_cases_redistribute(struct bgp *bgp, struct bgp *red)
{
	size_t i;

	redistribute_def = bgp;
	redistribute_red = red;

	/* the fixture has no redistribution of the five types, RED's VRF no ID */
	probe_call("no command");
	probe_due("before the cases", "the VRF ID of RED", red->vrf_id, VRF_UNKNOWN);
	redistribute_clean();
	probe_end_case("redistribute", "the fixture without a redistribution");

	redistribute_srv6_kept_case(bgp);
	redistribute_sweep_case(bgp);
	redistribute_ls_case(bgp);

	for (i = 0; i < array_size(redistribute_cases); i++)
		redistribute_run(&redistribute_cases[i]);

	for (i = 0; i < array_size(fd2_maxpaths_cases); i++)
		fd2_maxpaths_run(&fd2_maxpaths_cases[i]);
	for (i = 0; i < array_size(fd2_prefer_cases); i++)
		fd2_prefer_run(&fd2_prefer_cases[i]);
	for (i = 0; i < array_size(fd2_upa_cases); i++)
		fd2_upa_run(&fd2_upa_cases[i]);
}
