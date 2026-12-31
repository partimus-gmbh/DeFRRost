// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What the places of bgpd that ask a policy about a route keep of the walk.
 *
 * A place gives the policy an object that was made for the question: a path,
 * its extra part and the attribute. What the policy set is taken over when it
 * accepts, and all of it goes when it denies or when the question is over. So
 * the same question asked again leaves nothing more in memory, whatever the
 * policy sets, the route the question was about is as it was, and a show of
 * the routes that a policy refused prints what the neighbor sent.
 *
 * The clause that shows most of it is the color of SR-TE: it is no part of the
 * attribute but of the path's extra part, and a path of an EVPN table has one
 * more part there.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "buffer.h"
#include "command.h"
#include "frr_pthread.h"
#include "json.h"
#include "prefix.h"
#include "printfrr.h"
#include "privs.h"
#include "qobj.h"
#include "sockunion.h"
#include "vty.h"
#include "zclient.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_advertise.h"
#include "bgpd/bgp_af_cfg.h"
#include "bgpd/bgp_aspath.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_attr_evpn.h"
#include "bgpd/bgp_community.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_label.h"
#include "bgpd/bgp_memory.h"
#include "bgpd/bgp_mplsvpn.h"
#include "bgpd/bgp_network.h"
#include "bgpd/bgp_rd.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_updgrp.h"
#include "bgpd/bgp_zebra.h"

#include "tests/bgpd/test_bgp_policies.h"
#include "tests/bgpd/test_bgp_policy_walks.h"
#include "tests/bgpd/test_bgp_schema.h"
#include "tests/bgpd/test_bgp_walks.h"

/* need these to link in libbgp */
struct zebra_privs_t bgpd_privs = {};
struct event_loop *master;

#define COLOR 100

static struct bgp *bgp;
static struct peer *peer;
/* it sends routes in some cases and gets none */
static struct peer *second;
static bool case_failed;
static int failed;

/* what zebra was told last */
static struct {
	unsigned int routes;
	uint32_t metric;
	struct in_addr gate;
} told;

enum zclient_send_status __wrap_zclient_route_send(uint8_t cmd, struct zclient *zclient,
						   struct zapi_route *api)
{
	if (cmd == ZEBRA_ROUTE_ADD) {
		told.routes++;
		told.metric = api->metric;
		told.gate = api->nexthops[0].gate.ipv4;
	}
	return ZCLIENT_SEND_SUCCESS;
}

static void due(const char *what, long got, long want)
{
	if (got == want)
		return;
	printf("  %s: %ld, not %ld\n", what, got, want);
	case_failed = true;
}

static void check(const char *name)
{
	bool ok = !case_failed;

	printf("%s: %s\n", name, ok ? "OK" : "failed");
	failed += case_failed;
	case_failed = false;
}

/* All that a walk can leave: the extra part of a path, an attribute and its parts. */
static long memory_held(void)
{
	struct memtype *types[] = {
		MTYPE_BGP_ROUTE_EXTRA,
		MTYPE_BGP_ROUTE_EXTRA_EVPN,
		MTYPE_ATTR,
		MTYPE_ATTR_EXTRA,
		MTYPE_AS_PATH,
		MTYPE_COMMUNITY,
		MTYPE_ECOMMUNITY,
		MTYPE_BGP_EVPN_OVERLAY,
		MTYPE_ENCAP_TLV,
	};
	long held = 0;
	unsigned int i;

	for (i = 0; i < array_size(types); i++)
		held += types[i]->n_alloc;
	return held;
}

static const char color_sets[] = "set-color 100 set-metric 77 add-community 65001:77";

/* what the policy of the installed routes may set, and the color that it may not */
static const char install_sets[] = "set-color 100 set-metric 77 set-next-hop 192.0.2.99";

#define ASKED "SETS"

/* how the walk goes on behind the entry with the actions */
enum end {
	ACCEPTS,
	/* the next entry rejects */
	LATER_REJECT,
	/* the policy that the entry calls rejects */
	CALL_REJECT,
};

/* The policy ASKED: one entry with the actions of sets, and its end. */
static void policy_made(const char *sets, enum end end)
{
	char text[120];

	policy_put("REJECTS", "reject");
	snprintfrr(text, sizeof(text), "%s %s%s",
		   end == LATER_REJECT	? "next-entry"
		   : end == CALL_REJECT ? "accept call REJECTS"
					: "accept",
		   sets, end == LATER_REJECT ? " reject" : "");
	policy_put(ASKED, text);
}

static uint32_t color_of(const struct bgp_path_info *pi)
{
	return pi && pi->extra ? pi->extra->srte_color : 0;
}

static struct update_subgroup *subgroup(void)
{
	return PAF_SUBGRP(peer_af_find(peer, AFI_IP, SAFI_UNICAST));
}

/* The path of p in the table of the family, NULL for none and for one that goes. */
static struct bgp_path_info *path_of(afi_t afi, safi_t safi, const struct prefix *p,
				     const struct prefix_rd *prd)
{
	struct bgp_dest *dest = bgp_safi_node_lookup(bgp->rib[afi][safi], safi, p, prd);
	struct bgp_path_info *pi;

	if (!dest)
		return NULL;
	pi = bgp_dest_get_bgp_path_info(dest);
	bgp_dest_unlock_node(dest);
	return pi && !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED) ? pi : NULL;
}

/* The question of receipt about a route of the family, which comes again and again. */
static void receive_case(afi_t afi, safi_t safi, enum end end, const char *name)
{
	struct bgp_filter *filter = &peer->filter[afi][safi];
	struct prefix_rd prd = { .family = AF_UNSPEC, .prefixlen = 64 };
	mpls_label_t label = 0;
	struct bgp_path_info *pi;
	struct prefix_evpn *evp;
	struct attr attr = {};
	struct attr *stored;
	struct prefix p = {};
	long held = 0;
	int i;

	policy_made(color_sets, end);
	bgp_rmap_bind(&filter->map[RMAP_IN], ASKED);
	if (safi == SAFI_EVPN) {
		evp = (struct prefix_evpn *)&p;
		evp->family = AF_EVPN;
		evp->prefixlen = EVPN_ROUTE_PREFIXLEN;
		evp->prefix.route_type = BGP_EVPN_IP_PREFIX_ROUTE;
		evp->prefix.prefix_addr.ip_prefix_length = 24;
		assert(str2ipaddr("10.1.0.0", &evp->prefix.prefix_addr.ip) == 0);
		assert(str2prefix_rd("192.0.2.2:1", &prd));
		vni2label(5000, &label);
	} else {
		assert(str2prefix("10.1.0.0/24", &p));
	}

	/* as the parser leaves it: its parts are interned, the attribute is not */
	bgp_attr_default_set(&attr, bgp, BGP_ORIGIN_IGP);
	assert(inet_pton(AF_INET, "192.0.2.2", &attr.nexthop) == 1);
	attr.mp_nexthop_global_in = attr.nexthop;
	attr.mp_nexthop_len = BGP_ATTR_NHLEN_IPV4;
	bgp_attr_set(&attr, BGP_ATTR_NEXT_HOP);
	bgp_attr_set_med(&attr, 5);
	stored = bgp_attr_intern(&attr);
	aspath_unintern(&attr.aspath);
	bgp_attr_dup_into(&attr, stored);

	for (i = 0; i < 4; i++) {
		if (i == 1)
			held = memory_held();
		bgp_update(peer, &p, 0, &attr, afi, safi, ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL,
			   safi == SAFI_EVPN ? &prd : NULL, safi == SAFI_EVPN ? &label : NULL,
			   safi == SAFI_EVPN, 0, NULL, NULL);
	}
	due("pieces of memory left by three routes more", memory_held() - held, 0);
	pi = path_of(afi, safi, &p, &prd);
	due("the route is stored", !!pi, end == ACCEPTS);
	due("the color of the path", color_of(pi), end == ACCEPTS ? COLOR : 0);
	due("the metric received", attr.med, 5);
	check(name);

	bgp_withdraw(peer, &p, 0, afi, safi, ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL,
		     safi == SAFI_EVPN ? &prd : NULL, safi == SAFI_EVPN ? &label : NULL,
		     safi == SAFI_EVPN);
	bgp_rmap_bind(&filter->map[RMAP_IN], NULL);
	bgp_attr_unintern(&stored);
}

/* The network of the cases about an originated and an announced route. */
static struct bgp_dest *network(const char *text, const char *map)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	struct bgp_dest *dest;
	struct prefix p;

	assert(str2prefix(text, &p));
	assert(bgp_af_network_set(bgp, AFI_IP, SAFI_UNICAST, &p, NULL, NULL, MPLS_INVALID_LABEL,
				  map, 0, BGP_INVALID_LABEL_INDEX, NULL, NULL, NULL,
				  &out) == BGP_CFG_OK);
	bgp_cfg_out_fini(&out);
	bgp_static_add(bgp);
	dest = bgp_node_lookup(bgp->rib[AFI_IP][SAFI_UNICAST], &p);
	assert(dest && bgp_dest_get_bgp_path_info(dest));
	bgp_dest_unlock_node(dest);
	bgp_dest_select(dest, bgp_dest_get_bgp_path_info(dest));
	return dest;
}

static void network_case(void)
{
	struct bgp_dest *dest;
	long held;

	policy_made(color_sets, ACCEPTS);
	dest = network("10.2.0.0/24", ASKED);
	due("the color of the network", color_of(bgp_dest_get_bgp_path_info(dest)), COLOR);
	held = memory_held();
	bgp_static_add(bgp);
	bgp_static_add(bgp);
	due("pieces of memory left by two updates more", memory_held() - held, 0);
	check("a network whose policy sets a color");
}

/* An EVPN network has a gateway in the extra part of its attribute. */
static void network_evpn_case(void)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	struct prefix_rd prd = { .family = AF_UNSPEC, .prefixlen = 64 };
	struct bgp_static *bgp_static;
	struct prefix gateway, p = {};
	struct prefix_evpn *evp = (struct prefix_evpn *)&p;
	struct bgp_dest *dest;
	long held;

	evp->family = AF_EVPN;
	evp->prefixlen = EVPN_ROUTE_PREFIXLEN;
	evp->prefix.route_type = BGP_EVPN_IP_PREFIX_ROUTE;
	evp->prefix.prefix_addr.ip_prefix_length = 24;
	assert(str2ipaddr("10.3.0.0", &evp->prefix.prefix_addr.ip) == 0);
	assert(str2prefix_rd("192.0.2.1:3", &prd));
	assert(str2prefix("192.0.2.33/32", &gateway));
	policy_made(color_sets, ACCEPTS);
	assert(bgp_af_network_set(bgp, AFI_L2VPN, SAFI_EVPN, &p, &prd, "192.0.2.1:3", 100, ASKED,
				  0, BGP_INVALID_LABEL_INDEX, NULL, NULL, &gateway,
				  &out) == BGP_CFG_OK);
	bgp_cfg_out_fini(&out);
	dest = bgp_safi_node_lookup(bgp->static_routes[AFI_L2VPN][SAFI_EVPN], SAFI_EVPN, &p, &prd);
	assert(dest);
	bgp_static = bgp_dest_get_bgp_static_info(dest);
	bgp_dest_unlock_node(dest);

	bgp_static_update(bgp, &p, bgp_static, AFI_L2VPN, SAFI_EVPN);
	held = memory_held();
	bgp_static_update(bgp, &p, bgp_static, AFI_L2VPN, SAFI_EVPN);
	bgp_static_update(bgp, &p, bgp_static, AFI_L2VPN, SAFI_EVPN);
	due("pieces of memory left by two updates more", memory_held() - held, 0);
	check("an EVPN network with a gateway and a policy");
}

static void redistribute_case(enum end end, const char *name)
{
	union g_addr nexthop = {};
	struct bgp_redist *red;
	struct prefix p;
	long held = 0;
	int i;

	policy_made(color_sets, end);
	assert(str2prefix("10.4.0.0/24", &p));
	assert(inet_pton(AF_INET, "192.0.2.44", &nexthop.ipv4) == 1);
	red = bgp_redist_add(bgp, AFI_IP, ZEBRA_ROUTE_STATIC, 0);
	bgp_rmap_bind(&red->rmap, ASKED);
	for (i = 0; i < 4; i++) {
		if (i == 1)
			held = memory_held();
		bgp_redistribute_add(bgp, &p, &nexthop, 0, NEXTHOP_TYPE_IPV4, 1, 0, 5,
				     ZEBRA_ROUTE_STATIC, 0, 0, 0, NULL);
	}
	due("pieces of memory left by three routes more", memory_held() - held, 0);
	due("the color of the route", color_of(path_of(AFI_IP, SAFI_UNICAST, &p, NULL)),
	    end == ACCEPTS ? COLOR : 0);
	check(name);
	bgp_redistribute_delete(bgp, &p, ZEBRA_ROUTE_STATIC, 0);
	bgp_rmap_bind(&red->rmap, NULL);
}

static void aggregate_case(void)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	struct bgp_aggregate *aggregate;
	struct bgp_path_info *pi;
	struct bgp_dest *dest;
	struct prefix p;
	long held;

	policy_made(color_sets, ACCEPTS);
	network("10.5.1.0/24", NULL);
	assert(str2prefix("10.5.0.0/16", &p));
	assert(bgp_af_aggregate_set(bgp, AFI_IP, SAFI_UNICAST, &p, ASKED, 0, 0, BGP_ORIGIN_IGP,
				    false, NULL, false, false, 0, &out) == BGP_CFG_OK);
	bgp_cfg_out_fini(&out);
	dest = bgp_node_lookup(bgp->aggregate[AFI_IP][SAFI_UNICAST], &p);
	assert(dest);
	aggregate = bgp_dest_get_bgp_aggregate_info(dest);
	bgp_dest_unlock_node(dest);

	assert(bgp_aggregate_route(bgp, &p, AFI_IP, SAFI_UNICAST, aggregate));
	pi = path_of(AFI_IP, SAFI_UNICAST, &p, NULL);
	due("the metric of the aggregate", pi ? pi->attr->med : 0, 77);
	held = memory_held();
	bgp_aggregate_route(bgp, &p, AFI_IP, SAFI_UNICAST, aggregate);
	bgp_aggregate_route(bgp, &p, AFI_IP, SAFI_UNICAST, aggregate);
	due("pieces of memory left by two evaluations more", memory_held() - held, 0);
	check("an aggregate whose policy sets a color");
}

/* Both ways to ask the policy of a default route: about each route, and once. */
static void default_case(bool once, enum end end, const char *name)
{
	long held;

	policy_made(color_sets, end);
	if (once)
		SET_FLAG(bgp->flags, BGP_FLAG_DEFAULT_ORIGINATE_SETONLY_UNCONDITIONAL);
	else
		UNSET_FLAG(bgp->flags, BGP_FLAG_DEFAULT_ORIGINATE_SETONLY_UNCONDITIONAL);
	assert(peer_default_originate_set(peer, AFI_IP, SAFI_UNICAST, ASKED) == 0);
	subgroup_default_originate(subgroup());
	due("the default route goes out", !!subgroup()->default_originate_attr, end == ACCEPTS);
	if (subgroup()->default_originate_attr)
		due("its metric", subgroup()->default_originate_attr->med, 77);
	held = memory_held();
	subgroup_default_originate(subgroup());
	subgroup_default_originate(subgroup());
	due("pieces of memory left by two evaluations more", memory_held() - held, 0);
	check(name);
	assert(peer_default_originate_unset(peer, AFI_IP, SAFI_UNICAST) == 0);
}

/* What a show command prints, freed by the caller. */
static char *shown(const char *command)
{
	struct vty *vty = vty_new();
	bool refused = false;
	char *text;

	vty->type = VTY_TERM;
	vty->node = ENABLE_NODE;
	if (cmd_execute(vty, command, NULL, 0) != CMD_SUCCESS)
		refused = true;
	text = buffer_getstr(vty->obuf);
	if (refused)
		printf("  %s: refused: %s\n", command, text);
	vty_close(vty);
	return text;
}

static bool shows(const char *command, const char *what)
{
	char *text = shown(command);
	bool has = !!strstr(text, what);

	XFREE(MTYPE_TMP, text);
	return has;
}

/* The routes announced, as a policy of the command would change them. */
static void show_advertised_case(void)
{
	static const char command[] =
		"show bgp ipv4 unicast neighbors 192.0.2.2 advertised-routes route-map " ASKED
		" json";
	long held;

	policy_made(color_sets, ACCEPTS);
	due("the policy's metric is shown", shows(command, "77"), true);
	held = memory_held();
	shows(command, "77");
	shows(command, "77");
	due("pieces of memory left by two more", memory_held() - held, 0);
	check("a show of the advertised routes with a policy that sets a color");
}

/* A route that the import policy rejects is shown as it came, in each form of the show. */
static void show_filtered_case(const char *form, const char *name)
{
	struct bgp_filter *filter = &peer->filter[AFI_IP][SAFI_UNICAST];
	struct attr attr = {};
	struct attr *stored;
	char command[160];
	struct prefix p;
	char *text;

	policy_made(color_sets, LATER_REJECT);
	bgp_rmap_bind(&filter->map[RMAP_IN], ASKED);
	SET_FLAG(peer->af_flags[AFI_IP][SAFI_UNICAST], PEER_FLAG_SOFT_RECONFIG);
	assert(str2prefix("10.6.0.0/24", &p));
	bgp_attr_default_set(&attr, bgp, BGP_ORIGIN_IGP);
	assert(inet_pton(AF_INET, "192.0.2.2", &attr.nexthop) == 1);
	bgp_attr_set(&attr, BGP_ATTR_NEXT_HOP);
	bgp_attr_set_med(&attr, 5);
	stored = bgp_attr_intern(&attr);
	aspath_unintern(&attr.aspath);
	bgp_attr_dup_into(&attr, stored);
	bgp_update(peer, &p, 0, &attr, AFI_IP, SAFI_UNICAST, ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL,
		   NULL, NULL, 0, 0, NULL, NULL);
	due("the route is refused", !!path_of(AFI_IP, SAFI_UNICAST, &p, NULL), false);

	snprintfrr(command, sizeof(command),
		   "show bgp ipv4 unicast neighbors 192.0.2.2 filtered-routes %s", form);
	text = shown(command);
	due("the route is shown", !!strstr(text, "10.6.0.0/24"), true);
	due("the metric it came with is shown", !!strstr(text, "\"metric\":5,"), true);
	due("the metric of the policy is shown", !!strstr(text, "\"metric\":77,"), false);
	due("the community of the policy is shown", !!strstr(text, "65001:77"), false);
	due("one refused route is counted", !!strstr(text, "\"filteredPrefixCounter\":1,"), true);
	XFREE(MTYPE_TMP, text);
	check(name);

	bgp_withdraw(peer, &p, 0, AFI_IP, SAFI_UNICAST, ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL, NULL,
		     NULL, 0);
	UNSET_FLAG(peer->af_flags[AFI_IP][SAFI_UNICAST], PEER_FLAG_SOFT_RECONFIG);
	bgp_rmap_bind(&filter->map[RMAP_IN], NULL);
	bgp_attr_unintern(&stored);
}

/* What a neighbor sends in the cases about the received routes. */
static void sends(struct peer *from, const char *prefix, uint32_t path_id, uint32_t metric)
{
	struct attr attr = {};
	struct attr *stored;
	struct prefix p;

	assert(str2prefix(prefix, &p));
	bgp_attr_default_set(&attr, bgp, BGP_ORIGIN_IGP);
	attr.nexthop = from->connection->su.sin.sin_addr;
	attr.mp_nexthop_global_in = attr.nexthop;
	attr.mp_nexthop_len = BGP_ATTR_NHLEN_IPV4;
	bgp_attr_set(&attr, BGP_ATTR_NEXT_HOP);
	bgp_attr_set_med(&attr, metric);
	stored = bgp_attr_intern(&attr);
	aspath_unintern(&attr.aspath);
	bgp_attr_dup_into(&attr, stored);
	bgp_update(from, &p, path_id, &attr, AFI_IP, SAFI_UNICAST, ZEBRA_ROUTE_BGP,
		   BGP_ROUTE_NORMAL, NULL, NULL, 0, 0, NULL, NULL);
	bgp_attr_unintern(&stored);
}

static void takes_back(struct peer *from, const char *prefix, uint32_t path_id)
{
	struct prefix p;

	assert(str2prefix(prefix, &p));
	bgp_withdraw(from, &p, path_id, AFI_IP, SAFI_UNICAST, ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL,
		     NULL, NULL, 0);
}

/* each case has a prefix of its own: nobody takes the last case's paths away */
static char received[] = "10.171.0.0/24";

/*
 * The paths that a show in detail prints for that prefix: their number, and the sum
 * of the metrics as a mark for which ones. Each has to be of the neighbor. refused
 * is what the show counts as refused.
 */
static void received_paths(const char *kind, const char *prefix, long *count, long *metrics,
			   long refused)
{
	json_object *json, *routes, *route = NULL, *paths = NULL, *path, *value;
	char command[160];
	char *text;

	*count = *metrics = 0;
	snprintfrr(command, sizeof(command), "show bgp ipv4 unicast neighbors 192.0.2.2 %s %s json",
		   kind, prefix ? prefix : "detail");
	text = shown(command);
	json = json_tokener_parse(text);
	due("the show is JSON", !!json, true);
	XFREE(MTYPE_TMP, text);
	if (json && json_object_object_get_ex(json, "receivedRoutes", &routes) &&
	    json_object_object_get_ex(routes, received, &route) &&
	    json_object_object_get_ex(route, "paths", &paths))
		*count = json_object_array_length(paths);
	due("the routes counted as refused",
	    json && json_object_object_get_ex(json, "filteredPrefixCounter", &value)
		    ? json_object_get_int(value)
		    : -1,
	    refused);
	for (long i = 0; i < *count; i++) {
		path = json_object_array_get_idx(paths, i);
		if (json_object_object_get_ex(path, "metric", &value))
			*metrics += json_object_get_int(value);
		due("the path is one of the neighbor",
		    json_object_object_get_ex(path, "peer", &value) &&
			    json_object_object_get_ex(value, "peerId", &value) &&
			    !strcmp(json_object_get_string(value), "192.0.2.2"),
		    true);
	}
	json_object_free(json);
}

static long paths_in_table(const struct bgp_path_info *first)
{
	long count = 0;

	for (; first; first = first->next)
		count += !CHECK_FLAG(first->flags, BGP_PATH_REMOVED);
	return count;
}

/*
 * received-routes and filtered-routes in detail, of all prefixes and of one: the
 * routes that the neighbor sent, each once and as it came, whether the policy
 * takes them or not and whoever else has a route for the prefix.
 */
static void show_received_case(enum end end, bool beside, bool twice, const char *name)
{
	struct bgp_filter *filter = &peer->filter[AFI_IP][SAFI_UNICAST];
	const long routes = twice ? 2 : 1, metrics = twice ? 5 + 6 : 5;
	const bool refused = end != ACCEPTS;
	/* the show of one prefix has all details by itself */
	const char *const prefixes[] = { NULL, received };
	long count, sum, held = 0;
	struct prefix p;

	policy_made(color_sets, end);
	bgp_rmap_bind(&filter->map[RMAP_IN], ASKED);
	SET_FLAG(peer->af_flags[AFI_IP][SAFI_UNICAST], PEER_FLAG_SOFT_RECONFIG);
	sends(peer, received, 0, 5);
	if (twice)
		sends(peer, received, 1, 6);
	if (beside)
		sends(second, received, 0, 1000);
	assert(str2prefix(received, &p));
	due("the table has the routes that count",
	    paths_in_table(path_of(AFI_IP, SAFI_UNICAST, &p, NULL)),
	    (refused ? 0 : routes) + beside);

	for (int round = 0; round < 2; round++) {
		if (round == 1)
			held = memory_held();
		for (unsigned int i = 0; i < array_size(prefixes); i++) {
			received_paths("received-routes", prefixes[i], &count, &sum,
				       refused ? routes : 0);
			due(i ? "routes received, of the prefix" : "routes received", count,
			    routes);
			due("their metrics", sum, metrics);
			received_paths("filtered-routes", prefixes[i], &count, &sum,
				       refused ? routes : 0);
			due(i ? "routes refused, of the prefix" : "routes refused", count,
			    refused ? routes : 0);
			due("their metrics", sum, refused ? metrics : 0);
		}
	}
	due("pieces of memory left by the shows", memory_held() - held, 0);
	check(name);

	takes_back(peer, received, 0);
	if (twice)
		takes_back(peer, received, 1);
	if (beside)
		takes_back(second, received, 0);
	received[5]++;
	UNSET_FLAG(peer->af_flags[AFI_IP][SAFI_UNICAST], PEER_FLAG_SOFT_RECONFIG);
	bgp_rmap_bind(&filter->map[RMAP_IN], NULL);
}

#define RECEIVED_VNI "5000"

/*
 * The policy gives an EVPN route another VNI. The received routes in detail have
 * the one that the neighbor sent, and so have the refused ones.
 */
static void show_labels_case(enum end end, const char *name)
{
	struct bgp_filter *filter = &peer->filter[AFI_L2VPN][SAFI_EVPN];
	const char *const kinds[] = { "received-routes", "filtered-routes" };
	struct prefix_rd prd = { .family = AF_UNSPEC, .prefixlen = 64 };
	struct prefix_evpn evp = { .family = AF_EVPN, .prefixlen = EVPN_ROUTE_PREFIXLEN };
	struct bgp_path_info *pi;
	struct attr attr = {};
	struct attr *stored;
	mpls_label_t label = 0;
	char command[160];
	long held = 0;
	char *text;

	policy_made("set-l3vni 6000", end);
	bgp_rmap_bind(&filter->map[RMAP_IN], ASKED);
	SET_FLAG(peer->af_flags[AFI_L2VPN][SAFI_EVPN], PEER_FLAG_SOFT_RECONFIG);
	evp.prefix.route_type = BGP_EVPN_IP_PREFIX_ROUTE;
	evp.prefix.prefix_addr.ip_prefix_length = 24;
	assert(str2ipaddr("10.18.0.0", &evp.prefix.prefix_addr.ip) == 0);
	assert(str2prefix_rd("192.0.2.2:18", &prd));
	vni2label(atoi(RECEIVED_VNI), &label);

	bgp_attr_default_set(&attr, bgp, BGP_ORIGIN_IGP);
	attr.nexthop = peer->connection->su.sin.sin_addr;
	attr.mp_nexthop_global_in = attr.nexthop;
	attr.mp_nexthop_len = BGP_ATTR_NHLEN_IPV4;
	attr.encap_tunneltype = BGP_ENCAP_TYPE_VXLAN;
	stored = bgp_attr_intern(&attr);
	aspath_unintern(&attr.aspath);
	bgp_attr_dup_into(&attr, stored);
	bgp_update(peer, (struct prefix *)&evp, 0, &attr, AFI_L2VPN, SAFI_EVPN, ZEBRA_ROUTE_BGP,
		   BGP_ROUTE_NORMAL, &prd, &label, 1, 0, NULL, NULL);
	pi = path_of(AFI_L2VPN, SAFI_EVPN, (struct prefix *)&evp, &prd);
	due("the route is stored", !!pi, end == ACCEPTS);
	if (pi)
		due("the VNI of the path", label2vni(&pi->extra->labels->label[0]), 6000);

	for (int round = 0; round < 2; round++) {
		if (round == 1)
			held = memory_held();
		for (unsigned int i = 0; i < array_size(kinds); i++) {
			snprintfrr(command, sizeof(command),
				   "show bgp all neighbors 192.0.2.2 %s detail json", kinds[i]);
			text = shown(command);
			due(kinds[i], !!strstr(text, "\"vni\":\"" RECEIVED_VNI "\""),
			    i == 0 || end != ACCEPTS);
			due("the VNI of the policy is shown", !!strstr(text, "\"6000\""), false);
			XFREE(MTYPE_TMP, text);
		}
	}
	due("pieces of memory left by the shows", memory_held() - held, 0);
	check(name);

	bgp_withdraw(peer, (struct prefix *)&evp, 0, AFI_L2VPN, SAFI_EVPN, ZEBRA_ROUTE_BGP,
		     BGP_ROUTE_NORMAL, &prd, &label, 1);
	UNSET_FLAG(peer->af_flags[AFI_L2VPN][SAFI_EVPN], PEER_FLAG_SOFT_RECONFIG);
	bgp_rmap_bind(&filter->map[RMAP_IN], NULL);
	bgp_attr_unintern(&stored);
}

/*
 * A VPN route that is taken for its community ACCEPT_OWN, which the policy then
 * takes off. The received routes in detail say what the table says of it.
 */
static void show_accept_own_case(const char *name)
{
	struct bgp_filter *filter = &peer->filter[AFI_IP][SAFI_MPLS_VPN];
	struct prefix_rd prd = { .family = AF_UNSPEC, .prefixlen = 64 };
	struct community *own = community_str2com("accept-own");
	struct bgp_path_info *pi;
	struct attr attr = {};
	struct attr *stored;
	mpls_label_t label = 0;
	struct ecommunity *rt;
	as_t asn = 65000;
	struct bgp *vrf;
	struct prefix p;
	char *text;

	assert(bgp_get(&vrf, &asn, "RED", BGP_INSTANCE_TYPE_VRF, NULL, ASNOTATION_PLAIN) >= 0);
	rt = ecommunity_str2com("65000:19", ECOMMUNITY_ROUTE_TARGET, 0);
	assert(rt && own);
	vrf->vpn_policy[AFI_IP].rtlist[BGP_VPN_POLICY_DIR_TOVPN] = ecommunity_dup(rt);
	policy_made("set-community 65001:77", ACCEPTS);
	peer_activate(peer, AFI_IP, SAFI_MPLS_VPN);
	bgp_rmap_bind(&filter->map[RMAP_IN], ASKED);
	SET_FLAG(peer->af_flags[AFI_IP][SAFI_MPLS_VPN],
		 PEER_FLAG_SOFT_RECONFIG | PEER_FLAG_ACCEPT_OWN);
	assert(str2prefix("10.19.0.0/24", &p));
	assert(str2prefix_rd("192.0.2.2:19", &prd));
	encode_label(1019, &label);
	bgp_set_valid_label(&label);

	bgp_attr_default_set(&attr, bgp, BGP_ORIGIN_IGP);
	attr.nexthop = peer->connection->su.sin.sin_addr;
	attr.mp_nexthop_global_in = attr.nexthop;
	attr.mp_nexthop_len = BGP_ATTR_NHLEN_IPV4;
	/* a reflector sends it back */
	attr.originator_id = bgp->router_id;
	bgp_attr_set(&attr, BGP_ATTR_ORIGINATOR_ID);
	bgp_attr_set_community(&attr, community_intern(own));
	bgp_attr_set_ecommunity(&attr, ecommunity_intern(rt));
	stored = bgp_attr_intern(&attr);
	aspath_unintern(&attr.aspath);
	bgp_attr_dup_into(&attr, stored);
	bgp_update(peer, &p, 0, &attr, AFI_IP, SAFI_MPLS_VPN, ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL,
		   &prd, &label, 1, 0, NULL, NULL);
	pi = path_of(AFI_IP, SAFI_MPLS_VPN, &p, &prd);
	due("the route is stored as imported", pi ? pi->sub_type : -1, BGP_ROUTE_IMPORTED);
	if (pi) {
		due("the community is gone",
		    community_include(bgp_attr_get_community(pi->attr), COMMUNITY_ACCEPT_OWN),
		    false);
		due("it is known as one that came back, whatever its next hop is",
		    vpn_path_is_accept_own_admission(pi), true);
		/* what the answer for its next hop brings, which nobody gives here */
		bgp_path_info_set_flag(pi->net, pi, BGP_PATH_VALID);
	}
	text = shown("show bgp ipv4 vpn neighbors 192.0.2.2 received-routes detail json");
	due("the route is shown", !!strstr(text, "10.19.0.0/24"), true);
	due("the community it came with is shown", !!strstr(text, "accept-own"), true);
	due("it is valid as in the table", !!strstr(text, "\"valid\":true"), true);
	XFREE(MTYPE_TMP, text);
	check(name);

	bgp_withdraw(peer, &p, 0, AFI_IP, SAFI_MPLS_VPN, ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL, &prd,
		     &label, 1);
	UNSET_FLAG(peer->af_flags[AFI_IP][SAFI_MPLS_VPN],
		   PEER_FLAG_SOFT_RECONFIG | PEER_FLAG_ACCEPT_OWN);
	bgp_rmap_bind(&filter->map[RMAP_IN], NULL);
	bgp_attr_unintern(&stored);
}

/*
 * The policy of the installed routes. The commit refuses a color there: the walk
 * is asked behind that check, so that it stands without it.
 */
static void table_map_case(enum end end, const char *name)
{
	struct bgp_dest *dest = network("10.7.0.0/24", NULL);
	struct bgp_path_info *pi = bgp_dest_get_bgp_path_info(dest);
	struct attr *attr = pi->attr_w;
	struct attr before = *attr;
	long held;

	bgp_path_info_extra_get(pi)->srte_color = 7;
	policy_made(install_sets, end);
	bgp_rmap_bind(&bgp->table_map[AFI_IP][SAFI_UNICAST], ASKED);
	memset(&told, 0, sizeof(told));
	held = memory_held();
	bgp_zebra_announce_actual(dest, pi, bgp);
	due("the route is installed", told.routes, end == ACCEPTS);
	if (told.routes) {
		due("the metric it is installed with", told.metric, 77);
		due("the last octet of its next hop", ntohl(told.gate.s_addr) & 0xff, 99);
	}
	due("the color of the path", color_of(pi), 7);
	due("the attribute of the path is as it was", !memcmp(&before, attr, sizeof(before)), true);
	due("pieces of memory left", memory_held() - held, 0);
	check(name);
	bgp_rmap_bind(&bgp->table_map[AFI_IP][SAFI_UNICAST], NULL);
}

/* A neighbor in session, with an update group for IPv4 unicast. */
static void neighbor(void)
{
	struct peer_af *paf;
	union sockunion su;

	assert(str2sockunion("192.0.2.2", &su) == 0);
	peer = peer_create(&su, NULL, bgp, 65000, AS_SPECIFIED, NULL, true, NULL,
			   CONNECTION_OUTGOING);
	assert(peer);
	peer_activate(peer, AFI_IP, SAFI_UNICAST);
	peer_activate(peer, AFI_L2VPN, SAFI_EVPN);
	peer->afc_nego[AFI_IP][SAFI_UNICAST] = 1;
	peer->afc_nego[AFI_L2VPN][SAFI_EVPN] = 1;
	peer->connection->status = Established;
	paf = peer_af_find(peer, AFI_IP, SAFI_UNICAST);
	update_group_adjust_peer(paf);
	assert(subgroup());
	subgroup_walk_stop(subgroup());

	assert(str2sockunion("192.0.2.3", &su) == 0);
	second = peer_create(&su, NULL, bgp, 65000, AS_SPECIFIED, NULL, true, NULL,
			     CONNECTION_OUTGOING);
	assert(second);
	peer_activate(second, AFI_IP, SAFI_UNICAST);
	second->connection->status = Established;
}

int main(void)
{
	as_t asn = 65000;

	setvbuf(stdout, NULL, _IOLBF, 0);
	qobj_init();
	cmd_init(1);
	zlog_aux_init("NONE: ", LOG_ERR);
	master = event_master_create("test bgp policy walks");
	bgp_test_schema_load();
	bgp_master_init(master, BGP_SOCKET_SNDBUF_SIZE, list_new());
	bgp_option_set(BGP_OPT_NO_LISTEN);
	vrf_init(NULL, NULL, NULL, NULL);
	frr_pthread_init();
	bgp_init();
	bgp_pthreads_run();
	assert(bgp_get(&bgp, &asn, NULL, BGP_INSTANCE_TYPE_DEFAULT, NULL, ASNOTATION_PLAIN) >= 0);
	neighbor();

	receive_case(AFI_IP, SAFI_UNICAST, ACCEPTS,
		     "an IPv4 route received, the policy sets a color and accepts");
	receive_case(AFI_IP, SAFI_UNICAST, LATER_REJECT,
		     "an IPv4 route received, the policy sets a color and rejects");
	receive_case(AFI_L2VPN, SAFI_EVPN, ACCEPTS,
		     "an EVPN route received, the policy sets a color and accepts");
	receive_case(AFI_L2VPN, SAFI_EVPN, LATER_REJECT,
		     "an EVPN route received, the policy sets a color and rejects");

	network_case();
	network_evpn_case();
	redistribute_case(ACCEPTS, "a route redistributed, the policy sets a color and accepts");
	redistribute_case(CALL_REJECT,
			  "a route redistributed, the policy sets a color and rejects");
	aggregate_case();

	subgroup_announce_route(subgroup(), false);
	walks_end();
	default_case(false, ACCEPTS, "a default route by the table, the policy accepts");
	default_case(false, LATER_REJECT, "a default route by the table, the policy rejects");
	default_case(true, ACCEPTS, "a default route without a condition, the policy accepts");
	default_case(true, LATER_REJECT, "a default route without a condition, the policy rejects");

	subgroup_announce_route(subgroup(), false);
	walks_end();
	show_advertised_case();
	show_filtered_case("json", "a refused route is shown as it came, in short");
	table_map_case(ACCEPTS, "a route installed through a policy that accepts");
	table_map_case(LATER_REJECT, "a route installed through a policy that rejects");
	show_filtered_case("detail json", "a refused route is shown as it came, in detail");
	show_received_case(LATER_REJECT, false, false, "the routes received, a refused one");
	show_received_case(LATER_REJECT, true, false,
			   "the routes received, a refused one beside that of another neighbor");
	show_received_case(LATER_REJECT, true, true, "the routes received, two refused ones");
	show_received_case(ACCEPTS, false, false, "the routes received, an accepted one");
	show_received_case(ACCEPTS, true, false,
			   "the routes received, an accepted one beside that of another neighbor");
	show_received_case(ACCEPTS, true, true, "the routes received, two accepted ones");
	show_labels_case(ACCEPTS, "the routes received, one whose label the policy replaced");
	show_labels_case(LATER_REJECT, "the routes received, a refused one with a label");
	show_accept_own_case("the routes received, one of this router whose mark the policy took");

	printf("failures: %d\n", failed);
	return failed;
}
