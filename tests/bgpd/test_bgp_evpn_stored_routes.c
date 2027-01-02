// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */
/*
 * What a replay of the routes a neighbor's soft-reconfiguration inbound
 * holds makes of IP prefix routes with a gateway IP: a model bgpd
 * (test_bgp_model_process.h) with vrf default 65001 and its neighbor
 * 192.0.2.2, whose routes are stored. The path a replay makes is the stored
 * route under the policy of now, nothing of the path it replaces:
 * - two paths of one prefix, told apart by their path identifier, keep each
 *   its own gateway;
 * - a gateway a route-map set goes with the route-map;
 * - a replay an inbound filter refuses withdraws the path and leaves the
 *   stored route as it came, for the replay without the filter.
 * The routes of one UPDATE share its attributes, but no gateway: each has
 * its own or none, stored and installed. A route the maximum of the neighbor
 * refuses is gone with its gateway, also where the refusal is logged.
 */

#include <zebra.h>

#include "routemap.h"
#include "sockunion.h"
#include "workqueue.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_advertise.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_debug.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_memory.h"
#include "bgpd/bgp_nht.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"

#include "tests/bgpd/test_bgp_evpn_rt2_receive.h"
#include "tests/bgpd/test_bgp_model_process.h"

static struct bgp *base;
static struct peer *from;
static struct prefix_evpn prefix;
static struct prefix_rd rd;
static int failed;

/* The stand-in: every next hop is reachable. */
int __wrap_bgp_find_or_add_nexthop(struct bgp *bgp_route, struct bgp *bgp_nexthop, afi_t a,
				   safi_t safi, struct bgp_path_info *p, struct peer *peer,
				   int connected, const struct prefix *orig_prefix,
				   struct bgp_path_info *source_bpi)
{
	return 1;
}

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* What a case stands on, not under test: without it the case says nothing. */
static void given(const char *what, bool holds)
{
	if (holds)
		return;
	printf("setup failed: %s\n", what);
	exit(2);
}

/* The best paths, and the removed paths reaped. */
static void drain(void)
{
	struct event ev = { .arg = base->process_queue, .master = bm->master };

	while (base->process_queue && !work_queue_empty(base->process_queue)) {
		event_cancel(&base->process_queue->event);
		work_queue_run(&ev);
	}
}

struct sent {
	uint32_t path_id;
	const char *gateway; /* NULL: a route without one */
};

/* The neighbor sends one UPDATE with the prefix for each of the routes. */
static void receive_update(const struct sent *routes, size_t count)
{
	mpls_label_t label = MPLS_INVALID_LABEL;
	struct attr attr;

	bgp_attr_default_set(&attr, base, BGP_ORIGIN_IGP);
	inet_pton(AF_INET, "192.0.2.2", &attr.nexthop);
	attr.mp_nexthop_global_in = attr.nexthop;
	attr.mp_nexthop_len = BGP_ATTR_NHLEN_IPV4;
	vni2label(4000, &label);
	/* as bgp_nlri_parse_evpn() marks the attributes of an UPDATE */
	memset(&attr.attr_intern_reuse, 0, sizeof(attr.attr_intern_reuse));
	attr.attr_intern_reuse.parsed_attr = &attr;
	for (size_t i = 0; i < count; i++) {
		struct bgp_route_evpn *evpn = NULL;

		if (routes[i].gateway) {
			evpn = XCALLOC(MTYPE_BGP_EVPN_OVERLAY, sizeof(*evpn));
			evpn->type = OVERLAY_INDEX_GATEWAY_IP;
			given("a gateway", str2ipaddr(routes[i].gateway, &evpn->gw_ip) == 0);
		}
		bgp_update(from, (struct prefix *)&prefix, routes[i].path_id, &attr, AFI_L2VPN,
			   SAFI_EVPN, ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL, &rd, &label, 1, 0, evpn,
			   NULL);
	}
	memset(&attr.attr_intern_reuse, 0, sizeof(attr.attr_intern_reuse));
	bgp_attr_unintern_sub(&attr);
	drain();
}

/* The neighbor sends the prefix with a path identifier and a gateway. */
static void receive(uint32_t path_id, const char *gateway)
{
	const struct sent route = { .path_id = path_id, .gateway = gateway };

	receive_update(&route, 1);
}

static void withdraw(uint32_t path_id)
{
	bgp_withdraw(from, (struct prefix *)&prefix, path_id, AFI_L2VPN, SAFI_EVPN,
		     ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL, &rd, NULL, 0);
	drain();
}

static void stored_replay(void)
{
	given("the replay", bgp_soft_reconfig_in(from, AFI_L2VPN, SAFI_EVPN));
	drain();
}

/* the gateway of a path that is not there, NULL is a path without a gateway */
static const char no_path[] = "no path";

static bool gateway_is(const struct attr *attr, const char *gateway)
{
	const struct bgp_route_evpn *evpn = bgp_attr_get_evpn_overlay(attr);
	struct ipaddr want;

	if (!gateway)
		return !evpn;
	str2ipaddr(gateway, &want);
	return evpn && evpn->type == OVERLAY_INDEX_GATEWAY_IP &&
	       ipaddr_is_same(&evpn->gw_ip, &want);
}

/* The path of path_id has the gateway installed, and its stored route the gateway stored. */
static bool holds(uint32_t path_id, const char *installed, const char *stored)
{
	struct bgp_path_info *pi;
	struct bgp_adj_in *ain;
	struct bgp_dest *dest;
	bool ok = false;

	dest = bgp_safi_node_lookup(base->rib[AFI_L2VPN][SAFI_EVPN], SAFI_EVPN,
				    (struct prefix *)&prefix, &rd);
	given("the prefix", !!dest);
	for (ain = dest->adj_in; ain; ain = ain->next)
		if (ain->addpath_rx_id == path_id)
			ok = gateway_is(ain->attr, stored);
	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
		if (pi->addpath_rx_id == path_id && !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
			break;
	if (installed != no_path)
		ok = ok && pi && gateway_is(pi->attr, installed);
	else
		ok = ok && !pi;
	bgp_dest_unlock_node(dest);
	return ok;
}

/* What every case leaves: the prefix gone, and with it each gateway. */
static void none_left(const char *name, size_t overlays, uint32_t last_id)
{
	for (uint32_t id = 1; id <= last_id; id++)
		withdraw(id);
	check(name, mtype_stats_alloc(MTYPE_BGP_EVPN_OVERLAY) == overlays);
}

static void one_update(void)
{
	static const struct sent routes[] = {
		{ 1, NULL }, { 2, "10.0.0.1" }, { 3, "10.0.0.2" }, { 4, NULL }, { 5, "10.0.0.1" },
	};
	static const struct sent twice[] = {
		{ 1, NULL }, { 1, "10.0.0.1" }, { 1, NULL }, { 2, "10.0.0.2" }, { 2, NULL },
	};
	static const struct sent behind[] = { { 1, "10.0.0.1" }, { 2, NULL } };
	size_t overlays = mtype_stats_alloc(MTYPE_BGP_EVPN_OVERLAY);

	receive_update(behind, array_size(behind));
	check("a route does not take over the gateway before it",
	      holds(1, "10.0.0.1", "10.0.0.1") && holds(2, NULL, NULL));
	none_left("the only gateway of an UPDATE ends with its route", overlays, 2);

	receive_update(routes, array_size(routes));
	check("the first route of an UPDATE has no gateway", holds(1, NULL, NULL));
	check("the second one has its gateway", holds(2, "10.0.0.1", "10.0.0.1"));
	check("the third one has its own", holds(3, "10.0.0.2", "10.0.0.2"));
	check("a route without a gateway between them has none", holds(4, NULL, NULL));
	check("a gateway comes again", holds(5, "10.0.0.1", "10.0.0.1"));
	stored_replay();
	check("a replay leaves each its gateway",
	      holds(1, NULL, NULL) && holds(2, "10.0.0.1", "10.0.0.1") &&
		      holds(3, "10.0.0.2", "10.0.0.2") && holds(4, NULL, NULL) &&
		      holds(5, "10.0.0.1", "10.0.0.1"));
	none_left("the gateways of an UPDATE end with its routes", overlays, 5);

	receive_update(twice, array_size(twice));
	check("the last word of an UPDATE on a route counts",
	      holds(1, NULL, NULL) && holds(2, NULL, NULL));
	none_left("a gateway the UPDATE takes back is gone", overlays, 2);
}

static void two_paths(void)
{
	receive(1, "10.0.0.1");
	receive(2, "10.0.0.2");
	given("two paths received",
	      holds(1, "10.0.0.1", "10.0.0.1") && holds(2, "10.0.0.2", "10.0.0.2"));
	stored_replay();
	check("two paths of a prefix keep each its gateway",
	      holds(1, "10.0.0.1", "10.0.0.1") && holds(2, "10.0.0.2", "10.0.0.2"));
	withdraw(1);
	withdraw(2);
}

static void route_map(void)
{
	char name[] = "GATEWAY";
	struct bgp_filter *filter = &from->filter[AFI_L2VPN][SAFI_EVPN];
	struct route_map *map = route_map_get(name);
	struct route_map_index *index = route_map_index_get(map, RMAP_PERMIT, 10);

	given("the route-map", route_map_add_set(index, "evpn gateway-ip ipv4", "10.0.0.9") ==
				       RMAP_COMPILE_SUCCESS);
	receive(0, "10.0.0.1");
	ROUTE_MAP_IN_NAME(filter) = name;
	ROUTE_MAP_IN(filter) = map;
	stored_replay();
	check("a route-map sets the gateway of the path", holds(0, "10.0.0.9", "10.0.0.1"));
	ROUTE_MAP_IN_NAME(filter) = NULL;
	ROUTE_MAP_IN(filter) = NULL;
	stored_replay();
	check("without it the path has the gateway received", holds(0, "10.0.0.1", "10.0.0.1"));
	withdraw(0);
	route_map_delete(map);
}

static void refused_replay(void)
{
	char name[] = "no such filter list";
	struct bgp_filter *filter = &from->filter[AFI_L2VPN][SAFI_EVPN];

	receive(0, "10.0.0.1");
	FILTER_LIST_IN_NAME(filter) = name;
	stored_replay();
	check("a refused replay leaves the stored route", holds(0, no_path, "10.0.0.1"));
	FILTER_LIST_IN_NAME(filter) = NULL;
	stored_replay();
	check("the replay without the filter brings the path back",
	      holds(0, "10.0.0.1", "10.0.0.1"));
	withdraw(0);
}

/* The routes are not stored: the path that is refused is the last to hold its gateway. */
static void over_the_maximum(void)
{
	size_t overlays = mtype_stats_alloc(MTYPE_BGP_EVPN_OVERLAY);
	unsigned long debugged = term_bgp_debug_update;
	struct bgp_path_info *pi;
	struct bgp_dest *dest;
	unsigned int paths = 0;

	UNSET_FLAG(from->af_flags[AFI_L2VPN][SAFI_EVPN], PEER_FLAG_SOFT_RECONFIG);
	receive(1, "10.0.0.1");
	SET_FLAG(from->af_flags[AFI_L2VPN][SAFI_EVPN], PEER_FLAG_MAX_PREFIX);
	SET_FLAG(term_bgp_debug_update, BGP_DEBUG_UPDATE_IN);
	receive(2, "10.0.0.2");
	term_bgp_debug_update = debugged;
	UNSET_FLAG(from->af_flags[AFI_L2VPN][SAFI_EVPN], PEER_FLAG_MAX_PREFIX);
	given("the refusal",
	      !!CHECK_FLAG(from->af_sflags[AFI_L2VPN][SAFI_EVPN], PEER_STATUS_PREFIX_LIMIT));

	dest = bgp_safi_node_lookup(base->rib[AFI_L2VPN][SAFI_EVPN], SAFI_EVPN,
				    (struct prefix *)&prefix, &rd);
	given("the prefix", !!dest);
	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
		paths++;
	bgp_dest_unlock_node(dest);
	check("a route over the maximum is refused with its gateway",
	      paths == 1 && mtype_stats_alloc(MTYPE_BGP_EVPN_OVERLAY) == overlays + 1);
	withdraw(1);
	UNSET_FLAG(from->af_sflags[AFI_L2VPN][SAFI_EVPN], PEER_STATUS_PREFIX_LIMIT);
	SET_FLAG(from->af_flags[AFI_L2VPN][SAFI_EVPN], PEER_FLAG_SOFT_RECONFIG);
}

static void start(void)
{
	static const char tree[] =
		"{\"frr-vrf:vrf\":[{\"name\":\"default\",\"type\":\"underlay\",\"frr-bgp:bgp\":{"
		"\"autonomous-system\":65001,\"router-id\":\"192.0.2.1\",\"neighbor\":[{"
		"\"address\":\"192.0.2.2\",\"remote-as\":65001,\"address-family\":{\"l2vpn-evpn\":{"
		"\"admin-state\":\"enable\"}}}]}}]}";
	static const uint8_t rd_octets[] = { 0, 0, 0xfd, 0xe9, 0, 0, 0x0f, 0xa0 };
	union sockunion su;

	given("the commit", model_committed(tree));
	base = bgp_get_default();
	given("the instance", !!base);
	str2sockunion("192.0.2.2", &su);
	from = peer_lookup(base, &su);
	given("the neighbor", !!from);
	/* what its session and its soft-reconfiguration would have brought */
	from->connection->status = Established;
	from->afc_nego[AFI_L2VPN][SAFI_EVPN] = 1;
	SET_FLAG(from->af_flags[AFI_L2VPN][SAFI_EVPN], PEER_FLAG_SOFT_RECONFIG);

	prefix.family = AF_EVPN;
	prefix.prefixlen = EVPN_ROUTE_PREFIXLEN;
	prefix.prefix.route_type = BGP_EVPN_IP_PREFIX_ROUTE;
	prefix.prefix.prefix_addr.ip_prefix_length = 16;
	given("the address", str2ipaddr("10.2.0.0", &prefix.prefix.prefix_addr.ip) == 0);
	rd.family = AF_UNSPEC;
	rd.prefixlen = 64;
	memcpy(rd.val, rd_octets, sizeof(rd_octets));
}

int main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	model_process_startup();
	start();

	one_update();
	two_paths();
	route_map();
	refused_replay();
	over_the_maximum();

	from->connection->status = Idle;
	from->afc_nego[AFI_L2VPN][SAFI_EVPN] = 0;
	UNSET_FLAG(from->af_flags[AFI_L2VPN][SAFI_EVPN], PEER_FLAG_SOFT_RECONFIG);
	model_committed(NULL);
	printf("end.\n");
	model_process_shutdown();
	return failed;
}
