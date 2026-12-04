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
 */

#include <zebra.h>

#include "command.h"
#include "linklist.h"
#include "printfrr.h"
#include "routemap.h"
#include "vrf.h"
#include "zclient.h"

#include "bgpd/bgpd.h"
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
/* a line of the setup that answers CMD_WARNING */
#define REDISTRIBUTE_RED4_WARNED(line) { AF_PROBE_RED, AF_PROBE_4U, line, CMD_WARNING }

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
	 * instance 0 is never registered for RED, the command given twice
	 * answers success and the removal withdraws nothing (kept).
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
	  .code = CMD_SUCCESS,
	  .answer = "",
	  .calls = { REDISTRIBUTE_PLAIN_CALLS("RED", "IPv4", "connected", "0", "0") },
	  .key = REDISTRIBUTE_R4(REDISTRIBUTE_CONNECTED, 0),
	  .state = REDISTRIBUTE_PLAIN_UNREG },
	{ .name = "no redistribute connected in RED",
	  .setup = { REDISTRIBUTE_RED4("redistribute connected") },
	  .command = REDISTRIBUTE_RED4("no redistribute connected"),
	  .code = CMD_SUCCESS,
	  .answer = "",
	  .calls = { "unset RED IPv4 connected 0" },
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
	{ .name = "redistribute table-direct 100 in RED",
	  .command = REDISTRIBUTE_RED4("redistribute table-direct 100"),
	  .code = CMD_SUCCESS,
	  .answer = "",
	  .calls = { REDISTRIBUTE_PLAIN_CALLS("RED", "IPv4", "table-direct", "100", "0") },
	  .key = REDISTRIBUTE_R4(REDISTRIBUTE_TABLE_DIRECT, 100),
	  .state = REDISTRIBUTE_PLAIN },
	/*
	 * The registration of an instance of a protocol is one per process
	 * and afi: the entry of RED is written, then the warning.
	 */
	{ .name = "redistribute ospf 1 in RED, given in the default instance first",
	  .setup = { REDISTRIBUTE_DEF4("redistribute ospf 1") },
	  .command = REDISTRIBUTE_RED4("redistribute ospf 1"),
	  .code = CMD_WARNING,
	  .answer = "",
	  .calls = { REDISTRIBUTE_PLAIN_CALLS("RED", "IPv4", "ospf", "1", "1") },
	  .key = REDISTRIBUTE_R4(REDISTRIBUTE_OSPF, 1),
	  .state = REDISTRIBUTE_PLAIN,
	  .other = REDISTRIBUTE_D4(REDISTRIBUTE_OSPF, 1),
	  .other_state = REDISTRIBUTE_PLAIN },
	{ .name = "no redistribute ospf 1 in RED, given in both instances",
	  .setup = { REDISTRIBUTE_DEF4("redistribute ospf 1"),
		     REDISTRIBUTE_RED4_WARNED("redistribute ospf 1") },
	  .command = REDISTRIBUTE_RED4("no redistribute ospf 1"),
	  .code = CMD_SUCCESS,
	  .answer = "",
	  .calls = { "unset RED IPv4 ospf 1", "withdraw RED IPv4 ospf 1" },
	  .key = REDISTRIBUTE_R4(REDISTRIBUTE_OSPF, 1),
	  .state = REDISTRIBUTE_NONE,
	  .other = REDISTRIBUTE_D4(REDISTRIBUTE_OSPF, 1),
	  .other_state = REDISTRIBUTE_PLAIN_UNREG },
	{ .name = "redistribute ospf 1 after its removal in RED",
	  .setup = { REDISTRIBUTE_DEF4("redistribute ospf 1"),
		     REDISTRIBUTE_RED4_WARNED("redistribute ospf 1"),
		     REDISTRIBUTE_RED4("no redistribute ospf 1") },
	  .command = REDISTRIBUTE_DEF4("redistribute ospf 1"),
	  .code = CMD_SUCCESS,
	  .answer = "",
	  .calls = { REDISTRIBUTE_PLAIN_CALLS("default", "IPv4", "ospf", "1", "0") },
	  .key = REDISTRIBUTE_D4(REDISTRIBUTE_OSPF, 1),
	  .state = REDISTRIBUTE_PLAIN },
	{ .name = "redistribute ospf 1 route-map RM in RED, given in the default instance first",
	  .setup = { REDISTRIBUTE_DEF4("redistribute ospf 1") },
	  .command = REDISTRIBUTE_RED4("redistribute ospf 1 route-map RM"),
	  .code = CMD_SUCCESS,
	  .answer = "",
	  .calls = { "add RED IPv4 ospf 1", "metric_unset RED added IPv4 ospf -> 0",
		     "rmap_set added RM none -> 1", "set RED IPv4 ospf 1 changed 1 -> 0",
		     "withdraw RED IPv4 ospf 1" },
	  .key = REDISTRIBUTE_R4(REDISTRIBUTE_OSPF, 1),
	  .state = REDISTRIBUTE_RM,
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
	return redist_check_instance(proto, key->instance) != NULL;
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

	for (i = 0; i < array_size(redistribute_cases); i++)
		redistribute_run(&redistribute_cases[i]);
}
