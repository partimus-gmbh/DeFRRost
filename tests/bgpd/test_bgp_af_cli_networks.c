// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Cases of the call probe of the address-family commands (test_bgp_af_cli.c,
 * whose frame test_bgp_af_cli.h describes) for networks, aggregates,
 * table-map, distance and dampening of an address family.
 * A case gives its command with af_probe_command() (or probe_session() for
 * several lines), compares what the frame and its own stand-ins recorded,
 * and leaves the fixture as it found it, with its names in
 * test_bgp_af_cli_networks.py in the order the program prints them.
 *
 * Network and aggregate-address. Their calls out
 * (bgp_static_update(), bgp_static_withdraw(), bgp_aggregate_route(),
 * bgp_aggregate_delete(), bgp_aggregate_install()) are functions of
 * bgp_route.c, called from bgp_route.c before the move and from
 * bgp_af_cfg.c after it: a stand-in would see none before and one after,
 * so this file has no stand-in. It observes the effect instead, read
 * from the structures right behind the command (nothing runs the queue of
 * the best path selection here): the network in the table of static
 * routes with its fields, the path of the network in the routing table
 * (bgp_static_update() adds a path of peer_self of the sub-type
 * BGP_ROUTE_STATIC, bgp_static_withdraw() marks it BGP_PATH_REMOVED), the
 * aggregate in the table of aggregates. Each case uses prefixes of its
 * own (10.50.x.0/24, 10.51.0.0/16): a path that a removal marked stays in
 * the routing table of the program.
 *
 * The number of calls of the frame's stand-ins is 0 in every case of network
 * and aggregate-address (from reading: for the default instance and RED in IPv4 unicast without a
 * leak to vpn, an export to evpn or link-state, bgp_static_update(),
 * bgp_static_withdraw() and the aggregate functions reach none of them;
 * the registration of the next hop with the import check, which is on in
 * every profile of this version, adds no event for a next hop without a
 * link-local interface).
 *
 * Table-map, distance bgp and dampening, through the stand-ins
 * of test_bgp_af_cli_networks.h, whose callees are in other files than both the
 * classic code (bgp_route.c) and the moved one (bgp_af_cfg.c):
 * bgp_zebra_announce_table() (bgp_zebra.c, called by the table-map
 * commands and, through bgp_announce_routes_distance_update(), which
 * stays in bgp_route.c, by the distance commands), bgp_damp_enable() and
 * bgp_damp_disable() (bgp_damp.c). Observed per command: the result, the
 * answer, every call of every stand-in in its order with its instance,
 * afi and safi, and the state AT each call: for bgp_zebra_announce_table()
 * the table-map and the three distances of the family the case watches
 * (networks_watch), for the dampening calls the values they get; the timer that
 * bgp_damp_disable() cancels (event_cancel(), the frame's). Inputs: the
 * default instance in IPv4 unicast and in its own node, RED in IPv6
 * unicast and multicast and in its own node; each value absent, set,
 * given again and changed. The distances of an IP source prefix: the
 * entry in the instance's own table (the other instance has none) and one
 * announcement of the changed family per change. Each case puts back what
 * it set, with commands of its own that are compared too.
 */

#include <zebra.h>

#include "command.h"
#include "prefix.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_damp.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"

#include "tests/bgpd/test_bgp_af_cli.h"
#include "tests/bgpd/test_bgp_af_cli_networks.h"

#define NETWORKS_LABEL_MISMATCH "% label-index doesn't match static route\n"
#define NETWORKS_REPLACED	"There is already same aggregate network.\n"
#define NETWORKS_SUPPRESS	"Suppress value cannot be less than reuse value \n"

/* The family whose table-map and distances a call of the announcement records. */
static afi_t networks_watch_afi = AFI_IP;
static safi_t networks_watch_safi = SAFI_UNICAST;

/* The typed record of a call of bgp_zebra_announce_table(), by log index. */
struct networks_announce_call {
	/* the table-map name of the watched family at the call, "" for none */
	bool has_table_map;
	char table_map[16];
	/* the three distances of the watched family at the call */
	uint8_t distance_ebgp;
	uint8_t distance_ibgp;
	uint8_t distance_local;
};
static struct networks_announce_call announce_calls[PROBE_CALLS_KEPT];

/* The typed record of a call of bgp_damp_enable() or _disable(), by log index. */
struct networks_damp_call {
	time_t half;
	unsigned int reuse;
	unsigned int suppress;
	time_t max;
};
static struct networks_damp_call damp_calls[PROBE_CALLS_KEPT];

void __wrap_bgp_zebra_announce_table(struct bgp *bgp, afi_t afi, safi_t safi)
{
	int at;
	const char *name;

	if (!probe_running()) {
		__real_bgp_zebra_announce_table(bgp, afi, safi);
		return;
	}
	at = probe_calls_total();
	if (at >= 0 && at < PROBE_CALLS_KEPT) {
		name = bgp->table_map[networks_watch_afi][networks_watch_safi].name;
		announce_calls[at].has_table_map = name != NULL;
		strlcpy(announce_calls[at].table_map, name ? name : "",
			sizeof(announce_calls[at].table_map));
		announce_calls[at].distance_ebgp =
			bgp->distance_ebgp[networks_watch_afi][networks_watch_safi];
		announce_calls[at].distance_ibgp =
			bgp->distance_ibgp[networks_watch_afi][networks_watch_safi];
		announce_calls[at].distance_local =
			bgp->distance_local[networks_watch_afi][networks_watch_safi];
	}
	probe_note_call_args("bgp_zebra_announce_table", bgp, afi, safi, 0, 0, 0);
}

static void networks_damp_record(const char *callee, struct bgp *bgp, afi_t afi, safi_t safi,
				 time_t half, unsigned int reuse, unsigned int suppress, time_t max)
{
	int at = probe_calls_total();

	if (at >= 0 && at < PROBE_CALLS_KEPT) {
		damp_calls[at].half = half;
		damp_calls[at].reuse = reuse;
		damp_calls[at].suppress = suppress;
		damp_calls[at].max = max;
	}
	probe_note_call_args(callee, bgp, afi, safi, 0, 0, 0);
}

int __wrap_bgp_damp_enable(struct bgp *bgp, afi_t afi, safi_t safi, time_t half,
			   unsigned int reuse, unsigned int suppress, time_t max)
{
	if (probe_running())
		networks_damp_record("bgp_damp_enable", bgp, afi, safi, half, reuse, suppress, max);
	return __real_bgp_damp_enable(bgp, afi, safi, half, reuse, suppress, max);
}

int __wrap_bgp_damp_disable(struct bgp *bgp, afi_t afi, safi_t safi)
{
	if (probe_running())
		networks_damp_record("bgp_damp_disable", bgp, afi, safi, 0, 0, 0, 0);
	return __real_bgp_damp_disable(bgp, afi, safi);
}

static struct prefix networks_prefix(const char *text)
{
	struct prefix p;

	str2prefix(text, &p);
	apply_mask(&p);
	return p;
}

/* The network of text in IPv4 unicast of bgp, NULL: none. */
static struct bgp_static *networks_network(struct bgp *bgp, const char *text)
{
	struct prefix p = networks_prefix(text);
	struct bgp_dest *dest = bgp_node_lookup(bgp->static_routes[AFI_IP][SAFI_UNICAST], &p);
	struct bgp_static *bgp_static = bgp_dest_get_bgp_static_info(dest);

	if (dest)
		bgp_dest_unlock_node(dest);
	return bgp_static;
}

/* The aggregate of text in IPv4 unicast of bgp, NULL: none. */
static struct bgp_aggregate *networks_aggregate(struct bgp *bgp, const char *text)
{
	struct prefix p = networks_prefix(text);
	struct bgp_dest *dest = bgp_node_lookup(bgp->aggregate[AFI_IP][SAFI_UNICAST], &p);
	struct bgp_aggregate *aggregate = bgp_dest_get_bgp_aggregate_info(dest);

	if (dest)
		bgp_dest_unlock_node(dest);
	return aggregate;
}

/*
 * The path of the network of text in the routing table of IPv4 unicast of
 * bgp (peer_self, BGP_ROUTE_STATIC), NULL: none.
 */
static struct bgp_path_info *networks_network_path(struct bgp *bgp, const char *text)
{
	struct prefix p = networks_prefix(text);
	struct bgp_dest *dest = bgp_node_lookup(bgp->rib[AFI_IP][SAFI_UNICAST], &p);
	struct bgp_path_info *pi;

	if (!dest)
		return NULL;
	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
		if (pi->peer == bgp->peer_self && pi->type == ZEBRA_ROUTE_BGP &&
		    pi->sub_type == BGP_ROUTE_STATIC)
			break;
	bgp_dest_unlock_node(dest);
	return pi;
}

static void networks_answer_due(const char *want)
{
	probe_due("after it", "the answer being another", strcmp(probe_answer(), want) != 0, false);
}

/* What the network of text is after the command: in place or not. */
static void networks_network_due(struct bgp *bgp, const char *text, bool configured, bool backdoor,
				 uint32_t label_index)
{
	struct bgp_static *bgp_static = networks_network(bgp, text);

	probe_due("after it", "a network in place", bgp_static != NULL, configured);
	if (!bgp_static)
		return;
	probe_due("after it", "its validity", bgp_static->valid, 1);
	probe_due("after it", "its backdoor", bgp_static->backdoor, backdoor);
	probe_due("after it", "its label index", bgp_static->label_index, label_index);
}

/* The path of the network of text: there, and marked removed or not. */
static void networks_path_due(struct bgp *bgp, const char *text, bool there, bool removed)
{
	struct bgp_path_info *pi = networks_network_path(bgp, text);

	probe_due("after it", "a path of the network", pi != NULL, there);
	if (pi)
		probe_due("after it", "the path marked removed",
			  CHECK_FLAG(pi->flags, BGP_PATH_REMOVED) != 0, removed);
}

static void networks_setup(const char *instance, const char *line)
{
	probe_due("around it", "the result of a setup line", probe_setup(instance, line),
		  CMD_SUCCESS);
}

/* A new network: stored and announced. */
static void networks_network_new_case(struct bgp *bgp)
{
	probe_call("network 10.50.1.0/24");
	probe_due("after it", "the result",
		  af_probe_command(AF_PROBE_DEF, AF_PROBE_4U, "network 10.50.1.0/24"), CMD_SUCCESS);
	networks_answer_due("");
	networks_network_due(bgp, "10.50.1.0/24", true, false, BGP_INVALID_LABEL_INDEX);
	networks_path_due(bgp, "10.50.1.0/24", true, false);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 0);
	networks_setup(AF_PROBE_DEF, "no network 10.50.1.0/24");
	probe_end_case("networks", "network, a new one");
}

/*
 * A network in place that becomes a backdoor: withdrawn (the network was
 * valid and its backdoor changes), not announced again.
 */
static void networks_network_backdoor_case(struct bgp *bgp)
{
	probe_call("network 10.50.2.0/24 backdoor");
	networks_setup(AF_PROBE_DEF, "network 10.50.2.0/24");
	networks_path_due(bgp, "10.50.2.0/24", true, false);
	probe_due("after it", "the result",
		  af_probe_command(AF_PROBE_DEF, AF_PROBE_4U, "network 10.50.2.0/24 backdoor"),
		  CMD_SUCCESS);
	networks_answer_due("");
	networks_network_due(bgp, "10.50.2.0/24", true, true, BGP_INVALID_LABEL_INDEX);
	networks_path_due(bgp, "10.50.2.0/24", true, true);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 0);
	networks_setup(AF_PROBE_DEF, "no network 10.50.2.0/24");
	probe_end_case("networks", "network, a backdoor of a network in place");
}

/* A removal with another label index: refused, nothing withdrawn. */
static void networks_network_mismatch_case(struct bgp *bgp)
{
	probe_call("no network 10.50.3.0/24 label-index 6");
	networks_setup(AF_PROBE_DEF, "network 10.50.3.0/24 label-index 5");
	probe_due("after it", "the result",
		  af_probe_command(AF_PROBE_DEF, AF_PROBE_4U,
				   "no network 10.50.3.0/24 label-index 6"),
		  CMD_WARNING_CONFIG_FAILED);
	networks_answer_due(NETWORKS_LABEL_MISMATCH);
	networks_network_due(bgp, "10.50.3.0/24", true, false, 5);
	networks_path_due(bgp, "10.50.3.0/24", true, false);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 0);
	networks_setup(AF_PROBE_DEF, "no network 10.50.3.0/24");
	probe_end_case("networks", "no network, another label index");
}

/* A removal: withdrawn, then the network is gone. */
static void networks_network_removal_case(struct bgp *bgp)
{
	probe_call("no network 10.50.4.0/24");
	networks_setup(AF_PROBE_DEF, "network 10.50.4.0/24");
	probe_due("after it", "the result",
		  af_probe_command(AF_PROBE_DEF, AF_PROBE_4U, "no network 10.50.4.0/24"),
		  CMD_SUCCESS);
	networks_answer_due("");
	networks_network_due(bgp, "10.50.4.0/24", false, false, 0);
	networks_path_due(bgp, "10.50.4.0/24", true, true);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 0);
	probe_end_case("networks", "no network");
}

/* A network of RED: in RED's tables, not in the default instance's. */
static void networks_network_red_case(struct bgp *bgp, struct bgp *red)
{
	probe_call("network 10.50.5.0/24");
	probe_due("after it", "the result",
		  af_probe_command(AF_PROBE_RED, AF_PROBE_4U, "network 10.50.5.0/24"), CMD_SUCCESS);
	networks_answer_due("");
	networks_network_due(red, "10.50.5.0/24", true, false, BGP_INVALID_LABEL_INDEX);
	networks_path_due(red, "10.50.5.0/24", true, false);
	probe_due("after it", "a network in the default instance",
		  networks_network(bgp, "10.50.5.0/24") != NULL, false);
	probe_due("after it", "a path in the default instance",
		  networks_network_path(bgp, "10.50.5.0/24") != NULL, false);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 0);
	networks_setup(AF_PROBE_RED, "no network 10.50.5.0/24");
	probe_end_case("networks", "network in RED");
}

/*
 * An aggregate, then the same with other values (the old one removed, a
 * new one made), then its removal.
 */
static void networks_aggregate_case(struct bgp *bgp)
{
	struct bgp_aggregate *first;
	struct bgp_aggregate *second;

	probe_call("aggregate-address 10.51.0.0/16 summary-only");
	probe_due("after it", "the result",
		  af_probe_command(AF_PROBE_DEF, AF_PROBE_4U,
				   "aggregate-address 10.51.0.0/16 summary-only"),
		  CMD_SUCCESS);
	networks_answer_due("");
	first = networks_aggregate(bgp, "10.51.0.0/16");
	probe_due("after it", "an aggregate in place", first != NULL, true);
	if (first)
		probe_due("after it", "its summary-only", first->summary_only, 1);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 0);

	probe_call("aggregate-address 10.51.0.0/16");
	probe_due("after it", "the result",
		  af_probe_command(AF_PROBE_DEF, AF_PROBE_4U, "aggregate-address 10.51.0.0/16"),
		  CMD_SUCCESS);
	networks_answer_due(NETWORKS_REPLACED);
	second = networks_aggregate(bgp, "10.51.0.0/16");
	probe_due("after it", "an aggregate in place", second != NULL, true);
	if (second)
		probe_due("after it", "its summary-only", second->summary_only, 0);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 0);

	probe_call("no aggregate-address 10.51.0.0/16");
	probe_due("after it", "the result",
		  af_probe_command(AF_PROBE_DEF, AF_PROBE_4U, "no aggregate-address 10.51.0.0/16"),
		  CMD_SUCCESS);
	networks_answer_due("");
	probe_due("after it", "an aggregate in place",
		  networks_aggregate(bgp, "10.51.0.0/16") != NULL, false);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 0);
	probe_end_case("networks", "aggregate-address, replaced, removed");
}

/*
 * The number of calls of all stand-ins is want. When it is not, the text
 * of the failure names the functions that were called, in their order.
 */
static void networks_calls_due(const char *when, int want)
{
	char what[512] = "the number of calls of all stand-ins";
	const struct probe_logged *record;
	int calls = probe_calls_total();
	int i;

	if (calls != want) {
		strlcat(what, " (called:", sizeof(what));
		for (i = 0; i < calls && i < PROBE_CALLS_KEPT; i++) {
			record = probe_logged(i);
			strlcat(what, " ", sizeof(what));
			strlcat(what, record ? record->callee : "?", sizeof(what));
		}
		strlcat(what, ")", sizeof(what));
	}
	probe_due(when, what, calls, want);
}

/* Record i of the log is of callee, for the instance bgp, with a0 and a1 first. */
static const struct probe_logged *networks_logged_due(const char *when, int i, const char *callee,
						      struct bgp *bgp, uintptr_t a0, uintptr_t a1)
{
	const struct probe_logged *record = probe_logged(i);

	probe_due(when, "the record missing", record == NULL, false);
	if (!record)
		return NULL;
	probe_due(when, "another function", strcmp(record->callee, callee) != 0, false);
	if (strcmp(record->callee, callee) != 0)
		return NULL;
	probe_due(when, "another instance", record->bgp != bgp, false);
	probe_due(when, "another first argument", record->arg[0] != a0, false);
	probe_due(when, "another second argument", record->arg[1] != a1, false);
	return record;
}

/*
 * Record i is bgp_zebra_announce_table(bgp, afi, safi), and the watched
 * family had the table-map table_map (NULL: none) and these distances at
 * the call.
 */
static void networks_announce_due(const char *when, int i, struct bgp *bgp, afi_t afi, safi_t safi,
				  const char *table_map, uint8_t ebgp, uint8_t ibgp, uint8_t local)
{
	const struct networks_announce_call *call;

	if (!networks_logged_due(when, i, "bgp_zebra_announce_table", bgp, afi, safi))
		return;
	call = &announce_calls[i];
	probe_due(when, "a table-map at the call", call->has_table_map, table_map != NULL);
	if (table_map && call->has_table_map)
		probe_due(when, "another table-map at the call",
			  strcmp(call->table_map, table_map) != 0, false);
	probe_due(when, "another ebgp distance at the call", call->distance_ebgp, ebgp);
	probe_due(when, "another ibgp distance at the call", call->distance_ibgp, ibgp);
	probe_due(when, "another local distance at the call", call->distance_local, local);
}

/* Record i is the dampening call due, with these values. */
static void networks_damp_due(const char *when, int i, const char *callee, struct bgp *bgp,
			      afi_t afi, safi_t safi, time_t half, unsigned int reuse,
			      unsigned int suppress, time_t max)
{
	const struct networks_damp_call *call;

	if (!networks_logged_due(when, i, callee, bgp, afi, safi))
		return;
	call = &damp_calls[i];
	probe_due(when, "another half-life", call->half, half);
	probe_due(when, "another reuse value", call->reuse, reuse);
	probe_due(when, "another suppress value", call->suppress, suppress);
	probe_due(when, "another maximum", call->max, max);
}

/* Record i is the cancellation of the timer at t. */
static void networks_cancel_due(const char *when, int i, struct event **t)
{
	networks_logged_due(when, i, "event_cancel", NULL, (uintptr_t)t, 0);
}

static void networks_answer_is(const char *when, const char *want)
{
	probe_due(when, "the answer being another", strcmp(probe_answer(), want) != 0, false);
}

/* What the table-map of a family of bgp is after a command. */
static void networks_table_map_due(const char *when, struct bgp *bgp, afi_t afi, safi_t safi,
				   const char *name)
{
	const char *got = bgp->table_map[afi][safi].name;

	probe_due(when, "a table-map in place", got != NULL, name != NULL);
	if (got && name)
		probe_due(when, "another table-map", strcmp(got, name) != 0, false);
	probe_due(when, "a route-map behind it", bgp->table_map[afi][safi].map != NULL, false);
}

/*
 * The table-map of IPv4 unicast of the default instance: set, replaced,
 * removed by another name (kept: the name is not compared), removed when
 * none is there (kept: announced all the same). Each command announces the
 * table once, with the table-map in place at the call.
 */
static void networks_table_map_case(struct bgp *bgp)
{
	networks_watch_afi = AFI_IP;
	networks_watch_safi = SAFI_UNICAST;

	probe_call("table-map TM1");
	probe_due("set", "the result",
		  af_probe_command(AF_PROBE_DEF, AF_PROBE_4U, "table-map TM1"), CMD_SUCCESS);
	networks_answer_is("set", "");
	networks_table_map_due("set", bgp, AFI_IP, SAFI_UNICAST, "TM1");
	networks_calls_due("set", 1);
	networks_announce_due("set", 0, bgp, AFI_IP, SAFI_UNICAST, "TM1", 0, 0, 0);

	probe_call("table-map TM2");
	probe_due("replaced", "the result",
		  af_probe_command(AF_PROBE_DEF, AF_PROBE_4U, "table-map TM2"), CMD_SUCCESS);
	networks_answer_is("replaced", "");
	networks_table_map_due("replaced", bgp, AFI_IP, SAFI_UNICAST, "TM2");
	networks_calls_due("replaced", 1);
	networks_announce_due("replaced", 0, bgp, AFI_IP, SAFI_UNICAST, "TM2", 0, 0, 0);

	probe_call("no table-map OTHER");
	probe_due("removed", "the result",
		  af_probe_command(AF_PROBE_DEF, AF_PROBE_4U, "no table-map OTHER"), CMD_SUCCESS);
	networks_answer_is("removed", "");
	networks_table_map_due("removed", bgp, AFI_IP, SAFI_UNICAST, NULL);
	networks_calls_due("removed", 1);
	networks_announce_due("removed", 0, bgp, AFI_IP, SAFI_UNICAST, NULL, 0, 0, 0);

	probe_due("removed again", "the result",
		  af_probe_command(AF_PROBE_DEF, AF_PROBE_4U, "no table-map OTHER"), CMD_SUCCESS);
	networks_answer_is("removed again", "");
	networks_table_map_due("removed again", bgp, AFI_IP, SAFI_UNICAST, NULL);
	networks_calls_due("removed again", 1);
	networks_announce_due("removed again", 0, bgp, AFI_IP, SAFI_UNICAST, NULL, 0, 0, 0);
	probe_end_case("networks", "table-map in IPv4 unicast");
}

/* The table-map in the node of the instance: IPv4 unicast. */
static void networks_table_map_instance_case(struct bgp *bgp)
{
	networks_watch_afi = AFI_IP;
	networks_watch_safi = SAFI_UNICAST;

	probe_call("table-map TM1");
	probe_due("set", "the result", probe_command(AF_PROBE_DEF, "table-map TM1"), CMD_SUCCESS);
	networks_answer_is("set", "");
	networks_table_map_due("set", bgp, AFI_IP, SAFI_UNICAST, "TM1");
	networks_calls_due("set", 1);
	networks_announce_due("set", 0, bgp, AFI_IP, SAFI_UNICAST, "TM1", 0, 0, 0);

	probe_call("no table-map TM1");
	probe_due("removed", "the result", probe_command(AF_PROBE_DEF, "no table-map TM1"),
		  CMD_SUCCESS);
	networks_answer_is("removed", "");
	networks_table_map_due("removed", bgp, AFI_IP, SAFI_UNICAST, NULL);
	networks_calls_due("removed", 1);
	networks_announce_due("removed", 0, bgp, AFI_IP, SAFI_UNICAST, NULL, 0, 0, 0);
	probe_end_case("networks", "table-map in the node of the instance");
}

/* The table-map of IPv6 unicast of RED: RED's, announced with RED. */
static void networks_table_map_red_case(struct bgp *bgp, struct bgp *red)
{
	networks_watch_afi = AFI_IP6;
	networks_watch_safi = SAFI_UNICAST;

	probe_call("table-map TM1");
	probe_due("set", "the result",
		  af_probe_command(AF_PROBE_RED, AF_PROBE_6U, "table-map TM1"), CMD_SUCCESS);
	networks_answer_is("set", "");
	networks_table_map_due("set", red, AFI_IP6, SAFI_UNICAST, "TM1");
	networks_table_map_due("set, the default instance", bgp, AFI_IP6, SAFI_UNICAST, NULL);
	networks_calls_due("set", 1);
	networks_announce_due("set", 0, red, AFI_IP6, SAFI_UNICAST, "TM1", 0, 0, 0);

	probe_call("no table-map TM1");
	probe_due("removed", "the result",
		  af_probe_command(AF_PROBE_RED, AF_PROBE_6U, "no table-map TM1"), CMD_SUCCESS);
	networks_answer_is("removed", "");
	networks_table_map_due("removed", red, AFI_IP6, SAFI_UNICAST, NULL);
	networks_calls_due("removed", 1);
	networks_announce_due("removed", 0, red, AFI_IP6, SAFI_UNICAST, NULL, 0, 0, 0);
	networks_watch_afi = AFI_IP;
	networks_watch_safi = SAFI_UNICAST;
	probe_end_case("networks", "table-map in IPv6 unicast of RED");
}

/*
 * The walk of the last command: bgp_announce_routes_distance_update()
 * announces the one family that changed (afi AND safi), once, with the
 * distances given at the call.
 */
static void networks_walk_due(const char *when, struct bgp *bgp, afi_t afi, safi_t safi,
			      uint8_t ebgp, uint8_t ibgp, uint8_t local)
{
	networks_calls_due(when, 1);
	if (probe_calls_total() > 0)
		networks_announce_due(when, 0, bgp, afi, safi, NULL, ebgp, ibgp, local);
}

static void networks_distances_due(const char *when, struct bgp *bgp, afi_t afi, safi_t safi,
				   uint8_t ebgp, uint8_t ibgp, uint8_t local)
{
	probe_due(when, "the ebgp distance", bgp->distance_ebgp[afi][safi], ebgp);
	probe_due(when, "the ibgp distance", bgp->distance_ibgp[afi][safi], ibgp);
	probe_due(when, "the local distance", bgp->distance_local[afi][safi], local);
}

/*
 * distance bgp in IPv4 unicast of the default instance: set (the walk,
 * the new distances at each call), given again (nothing), changed in one
 * value (the walk), removed with numbers that are not looked at (the walk
 * with zeros), removed again (nothing).
 */
static void networks_distance_case(struct bgp *bgp)
{
	networks_watch_afi = AFI_IP;
	networks_watch_safi = SAFI_UNICAST;

	probe_call("distance bgp 30 40 50");
	probe_due("set", "the result",
		  af_probe_command(AF_PROBE_DEF, AF_PROBE_4U, "distance bgp 30 40 50"),
		  CMD_SUCCESS);
	networks_answer_is("set", "");
	networks_distances_due("set", bgp, AFI_IP, SAFI_UNICAST, 30, 40, 50);
	networks_walk_due("set", bgp, AFI_IP, SAFI_UNICAST, 30, 40, 50);

	probe_due("given again", "the result",
		  af_probe_command(AF_PROBE_DEF, AF_PROBE_4U, "distance bgp 30 40 50"),
		  CMD_SUCCESS);
	networks_answer_is("given again", "");
	networks_distances_due("given again", bgp, AFI_IP, SAFI_UNICAST, 30, 40, 50);
	networks_calls_due("given again", 0);

	probe_call("distance bgp 30 40 51");
	probe_due("changed", "the result",
		  af_probe_command(AF_PROBE_DEF, AF_PROBE_4U, "distance bgp 30 40 51"),
		  CMD_SUCCESS);
	networks_answer_is("changed", "");
	networks_distances_due("changed", bgp, AFI_IP, SAFI_UNICAST, 30, 40, 51);
	networks_walk_due("changed", bgp, AFI_IP, SAFI_UNICAST, 30, 40, 51);

	probe_call("no distance bgp 1 2 3");
	probe_due("removed", "the result",
		  af_probe_command(AF_PROBE_DEF, AF_PROBE_4U, "no distance bgp 1 2 3"),
		  CMD_SUCCESS);
	networks_answer_is("removed", "");
	networks_distances_due("removed", bgp, AFI_IP, SAFI_UNICAST, 0, 0, 0);
	networks_walk_due("removed", bgp, AFI_IP, SAFI_UNICAST, 0, 0, 0);

	probe_call("no distance bgp");
	probe_due("removed again", "the result",
		  af_probe_command(AF_PROBE_DEF, AF_PROBE_4U, "no distance bgp"), CMD_SUCCESS);
	networks_answer_is("removed again", "");
	networks_calls_due("removed again", 0);
	probe_end_case("networks", "distance bgp in IPv4 unicast");
}

/* distance bgp in IPv6 multicast of RED: RED's, its walk with RED. */
static void networks_distance_red_case(struct bgp *bgp, struct bgp *red)
{
	networks_watch_afi = AFI_IP6;
	networks_watch_safi = SAFI_MULTICAST;

	probe_call("distance bgp 30 40 50");
	probe_due("set", "the result",
		  af_probe_command(AF_PROBE_RED, AF_PROBE_6M, "distance bgp 30 40 50"),
		  CMD_SUCCESS);
	networks_answer_is("set", "");
	networks_distances_due("set", red, AFI_IP6, SAFI_MULTICAST, 30, 40, 50);
	networks_distances_due("set, the default instance", bgp, AFI_IP6, SAFI_MULTICAST, 0, 0, 0);
	networks_walk_due("set", red, AFI_IP6, SAFI_MULTICAST, 30, 40, 50);

	probe_call("no distance bgp");
	probe_due("removed", "the result",
		  af_probe_command(AF_PROBE_RED, AF_PROBE_6M, "no distance bgp"), CMD_SUCCESS);
	networks_answer_is("removed", "");
	networks_distances_due("removed", red, AFI_IP6, SAFI_MULTICAST, 0, 0, 0);
	networks_walk_due("removed", red, AFI_IP6, SAFI_MULTICAST, 0, 0, 0);
	networks_watch_afi = AFI_IP;
	networks_watch_safi = SAFI_UNICAST;
	probe_end_case("networks", "distance bgp in IPv6 multicast of RED");
}

/*
 * The distance of the IP source prefix text in afi and safi of bgp: want 0
 * means no entry.
 */
static void networks_distance_source_due(const char *when, struct bgp *bgp, afi_t afi, safi_t safi,
					 const char *text, uint8_t want)
{
	struct prefix p;
	struct bgp_dest *dest;
	struct bgp_distance *bdistance = NULL;

	probe_due(when, "a prefix that does not parse", str2prefix(text, &p) == 0, false);
	dest = bgp_node_lookup(bgp->distance_table[afi][safi], &p);
	if (dest) {
		bdistance = bgp_dest_get_bgp_distance_info(dest);
		bgp_dest_unlock_node(dest);
	}
	probe_due(when, "an entry of the source prefix", bdistance != NULL, want != 0);
	if (bdistance && want)
		probe_due(when, "the distance of the source prefix", bdistance->distance, want);
}

/*
 * The distance of an IP source prefix in IPv4 unicast of the default
 * instance: the entry is the default instance's only (RED has none), each
 * change tells zebra IPv4 unicast once, a refused removal tells nothing.
 */
static void networks_distance_source_case(struct bgp *bgp, struct bgp *red)
{
	networks_watch_afi = AFI_IP;
	networks_watch_safi = SAFI_UNICAST;

	probe_call("distance 50 10.0.0.0/8");
	probe_due("set", "the result",
		  af_probe_command(AF_PROBE_DEF, AF_PROBE_4U, "distance 50 10.0.0.0/8"),
		  CMD_SUCCESS);
	networks_answer_is("set", "");
	networks_distance_source_due("set", bgp, AFI_IP, SAFI_UNICAST, "10.0.0.0/8", 50);
	networks_distance_source_due("set, RED", red, AFI_IP, SAFI_UNICAST, "10.0.0.0/8", 0);
	networks_walk_due("set", bgp, AFI_IP, SAFI_UNICAST, 0, 0, 0);

	probe_call("no distance 70 10.0.0.0/8");
	probe_due("refused", "the result",
		  af_probe_command(AF_PROBE_DEF, AF_PROBE_4U, "no distance 70 10.0.0.0/8"),
		  CMD_SUCCESS);
	networks_answer_is("refused", "Distance does not match configured\n");
	networks_distance_source_due("refused", bgp, AFI_IP, SAFI_UNICAST, "10.0.0.0/8", 50);
	networks_calls_due("refused", 0);

	probe_call("no distance 50 10.0.0.0/8");
	probe_due("removed", "the result",
		  af_probe_command(AF_PROBE_DEF, AF_PROBE_4U, "no distance 50 10.0.0.0/8"),
		  CMD_SUCCESS);
	networks_answer_is("removed", "");
	networks_distance_source_due("removed", bgp, AFI_IP, SAFI_UNICAST, "10.0.0.0/8", 0);
	networks_walk_due("removed", bgp, AFI_IP, SAFI_UNICAST, 0, 0, 0);
	probe_end_case("networks", "distance of a source prefix in IPv4 unicast");
}

/*
 * The same in IPv6 multicast of RED: RED's entry, the default instance has
 * none, RED's IPv6 multicast told once per change.
 */
static void networks_distance_source_red_case(struct bgp *bgp, struct bgp *red)
{
	networks_watch_afi = AFI_IP6;
	networks_watch_safi = SAFI_MULTICAST;

	probe_call("distance 60 2001:db8::/32");
	probe_due("set", "the result",
		  af_probe_command(AF_PROBE_RED, AF_PROBE_6M, "distance 60 2001:db8::/32"),
		  CMD_SUCCESS);
	networks_answer_is("set", "");
	networks_distance_source_due("set", red, AFI_IP6, SAFI_MULTICAST, "2001:db8::/32", 60);
	networks_distance_source_due("set, the default instance", bgp, AFI_IP6, SAFI_MULTICAST,
				     "2001:db8::/32", 0);
	networks_walk_due("set", red, AFI_IP6, SAFI_MULTICAST, 0, 0, 0);

	probe_call("no distance 60 2001:db8::/32");
	probe_due("removed", "the result",
		  af_probe_command(AF_PROBE_RED, AF_PROBE_6M, "no distance 60 2001:db8::/32"),
		  CMD_SUCCESS);
	networks_answer_is("removed", "");
	networks_distance_source_due("removed", red, AFI_IP6, SAFI_MULTICAST, "2001:db8::/32", 0);
	networks_walk_due("removed", red, AFI_IP6, SAFI_MULTICAST, 0, 0, 0);
	networks_watch_afi = AFI_IP;
	networks_watch_safi = SAFI_UNICAST;
	probe_end_case("networks", "distance of a source prefix in IPv6 multicast of RED");
}

/* What the dampening of a family of bgp is after a command. */
static void networks_dampening_due(const char *when, struct bgp *bgp, afi_t afi, safi_t safi,
				   bool on, time_t half, unsigned int reuse, unsigned int suppress,
				   time_t max)
{
	const struct bgp_damp_config *bdc = &bgp->damp[afi][safi];

	probe_due(when, "dampening on",
		  CHECK_FLAG(bgp->af_flags[afi][safi], BGP_CONFIG_DAMPENING) != 0, on);
	if (!on)
		return;
	probe_due(when, "the half-life", bdc->half_life, half);
	probe_due(when, "the reuse value", bdc->reuse_limit, reuse);
	probe_due(when, "the suppress value", bdc->suppress_value, suppress);
	probe_due(when, "the maximum", bdc->max_suppress_time, max);
}

/*
 * bgp dampening in IPv4 unicast of the default instance: the defaults, the
 * same again (called, nothing cancelled), the half-life (the old values'
 * timer cancelled inside bgp_damp_enable()), a suppress value below reuse
 * (its text, success, nothing called or changed: kept), equal values, the
 * removal with numbers (not looked at), the removal again (called, nothing
 * cancelled).
 */
static void networks_dampening_case(struct bgp *bgp)
{
	struct event **timer = &bgp->damp[AFI_IP][SAFI_UNICAST].t_reuse;

	probe_call("bgp dampening");
	probe_due("defaults", "the result",
		  af_probe_command(AF_PROBE_DEF, AF_PROBE_4U, "bgp dampening"), CMD_SUCCESS);
	networks_answer_is("defaults", "");
	networks_dampening_due("defaults", bgp, AFI_IP, SAFI_UNICAST, true, 900, 750, 2000, 3600);
	networks_calls_due("defaults", 1);
	networks_damp_due("defaults", 0, "bgp_damp_enable", bgp, AFI_IP, SAFI_UNICAST, 900, 750,
			  2000, 3600);

	probe_due("again", "the result",
		  af_probe_command(AF_PROBE_DEF, AF_PROBE_4U, "bgp dampening"), CMD_SUCCESS);
	networks_answer_is("again", "");
	networks_dampening_due("again", bgp, AFI_IP, SAFI_UNICAST, true, 900, 750, 2000, 3600);
	networks_calls_due("again", 1);
	networks_damp_due("again", 0, "bgp_damp_enable", bgp, AFI_IP, SAFI_UNICAST, 900, 750, 2000,
			  3600);

	probe_call("bgp dampening 10");
	probe_due("half-life", "the result",
		  af_probe_command(AF_PROBE_DEF, AF_PROBE_4U, "bgp dampening 10"), CMD_SUCCESS);
	networks_answer_is("half-life", "");
	networks_dampening_due("half-life", bgp, AFI_IP, SAFI_UNICAST, true, 600, 750, 2000, 2400);
	networks_calls_due("half-life", 3);
	networks_damp_due("half-life", 0, "bgp_damp_enable", bgp, AFI_IP, SAFI_UNICAST, 600, 750,
			  2000, 2400);
	/* bgp_damp_disable() inside bgp_damp_enable(), then bgp_damp_info_clean() */
	networks_cancel_due("half-life", 1, timer);
	networks_cancel_due("half-life", 2, timer);

	probe_call("bgp dampening 10 1000 500 20");
	probe_due("suppress below reuse", "the result",
		  af_probe_command(AF_PROBE_DEF, AF_PROBE_4U, "bgp dampening 10 1000 500 20"),
		  CMD_SUCCESS);
	networks_answer_is("suppress below reuse", NETWORKS_SUPPRESS);
	networks_dampening_due("suppress below reuse", bgp, AFI_IP, SAFI_UNICAST, true, 600, 750,
			       2000, 2400);
	networks_calls_due("suppress below reuse", 0);

	probe_call("bgp dampening 10 500 500 20");
	probe_due("equal values", "the result",
		  af_probe_command(AF_PROBE_DEF, AF_PROBE_4U, "bgp dampening 10 500 500 20"),
		  CMD_SUCCESS);
	networks_answer_is("equal values", "");
	networks_dampening_due("equal values", bgp, AFI_IP, SAFI_UNICAST, true, 600, 500, 500,
			       1200);
	networks_calls_due("equal values", 3);
	networks_damp_due("equal values", 0, "bgp_damp_enable", bgp, AFI_IP, SAFI_UNICAST, 600,
			  500, 500, 1200);
	/* bgp_damp_disable() inside bgp_damp_enable(), then bgp_damp_info_clean() */
	networks_cancel_due("equal values", 1, timer);
	networks_cancel_due("equal values", 2, timer);

	probe_call("no bgp dampening 1 2 3 4");
	probe_due("removed", "the result",
		  af_probe_command(AF_PROBE_DEF, AF_PROBE_4U, "no bgp dampening 1 2 3 4"),
		  CMD_SUCCESS);
	networks_answer_is("removed", "");
	networks_dampening_due("removed", bgp, AFI_IP, SAFI_UNICAST, false, 0, 0, 0, 0);
	networks_calls_due("removed", 3);
	networks_damp_due("removed", 0, "bgp_damp_disable", bgp, AFI_IP, SAFI_UNICAST, 0, 0, 0, 0);
	/* bgp_damp_disable() (bgp_damp.c:540), then bgp_damp_info_clean() (:519) */
	networks_cancel_due("removed", 1, timer);
	networks_cancel_due("removed", 2, timer);

	probe_call("no bgp dampening");
	probe_due("removed again", "the result",
		  af_probe_command(AF_PROBE_DEF, AF_PROBE_4U, "no bgp dampening"), CMD_SUCCESS);
	networks_answer_is("removed again", "");
	networks_dampening_due("removed again", bgp, AFI_IP, SAFI_UNICAST, false, 0, 0, 0, 0);
	networks_calls_due("removed again", 1);
	networks_damp_due("removed again", 0, "bgp_damp_disable", bgp, AFI_IP, SAFI_UNICAST, 0, 0,
			  0, 0);
	probe_end_case("networks", "bgp dampening in IPv4 unicast");
}

/* bgp dampening in the node of RED: RED's IPv4 unicast. */
static void networks_dampening_red_case(struct bgp *bgp, struct bgp *red)
{
	probe_call("bgp dampening 5");
	probe_due("set", "the result", probe_command(AF_PROBE_RED, "bgp dampening 5"), CMD_SUCCESS);
	networks_answer_is("set", "");
	networks_dampening_due("set", red, AFI_IP, SAFI_UNICAST, true, 300, 750, 2000, 1200);
	networks_dampening_due("set, the default instance", bgp, AFI_IP, SAFI_UNICAST, false, 0, 0,
			       0, 0);
	networks_calls_due("set", 1);
	networks_damp_due("set", 0, "bgp_damp_enable", red, AFI_IP, SAFI_UNICAST, 300, 750, 2000,
			  1200);

	probe_call("no bgp dampening");
	probe_due("removed", "the result", probe_command(AF_PROBE_RED, "no bgp dampening"),
		  CMD_SUCCESS);
	networks_answer_is("removed", "");
	networks_dampening_due("removed", red, AFI_IP, SAFI_UNICAST, false, 0, 0, 0, 0);
	networks_calls_due("removed", 3);
	networks_damp_due("removed", 0, "bgp_damp_disable", red, AFI_IP, SAFI_UNICAST, 0, 0, 0, 0);
	/* bgp_damp_disable() (bgp_damp.c:540), then bgp_damp_info_clean() (:519) */
	networks_cancel_due("removed", 1, &red->damp[AFI_IP][SAFI_UNICAST].t_reuse);
	networks_cancel_due("removed", 2, &red->damp[AFI_IP][SAFI_UNICAST].t_reuse);
	probe_end_case("networks", "bgp dampening in the node of RED");
}

void af_cli_cases_networks(struct bgp *bgp, struct bgp *red)
{
	networks_network_new_case(bgp);
	networks_network_backdoor_case(bgp);
	networks_network_mismatch_case(bgp);
	networks_network_removal_case(bgp);
	networks_network_red_case(bgp, red);
	networks_aggregate_case(bgp);
	networks_table_map_case(bgp);
	networks_table_map_instance_case(bgp);
	networks_table_map_red_case(bgp, red);
	networks_distance_case(bgp);
	networks_distance_red_case(bgp, red);
	networks_distance_source_case(bgp, red);
	networks_distance_source_red_case(bgp, red);
	networks_dampening_case(bgp);
	networks_dampening_red_case(bgp, red);
}
