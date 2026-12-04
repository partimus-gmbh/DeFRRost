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
 * The number of calls of the frame's stand-ins is 0 in every case (from
 * reading: for the default instance and RED in IPv4 unicast without a
 * leak to vpn, an export to evpn or link-state, bgp_static_update(),
 * bgp_static_withdraw() and the aggregate functions reach none of them;
 * the registration of the next hop with the import check, which is on in
 * every profile of this version, adds no event for a next hop without a
 * link-local interface).
 */

#include <zebra.h>

#include "prefix.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"

#include "tests/bgpd/test_bgp_af_cli.h"
#include "tests/bgpd/test_bgp_af_cli_networks.h"

#define NETWORKS_LABEL_MISMATCH "% label-index doesn't match static route\n"
#define NETWORKS_REPLACED	  "There is already same aggregate network.\n"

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

void af_cli_cases_networks(struct bgp *bgp, struct bgp *red)
{
	networks_network_new_case(bgp);
	networks_network_backdoor_case(bgp);
	networks_network_mismatch_case(bgp);
	networks_network_removal_case(bgp);
	networks_network_red_case(bgp, red);
	networks_aggregate_case(bgp);
}
