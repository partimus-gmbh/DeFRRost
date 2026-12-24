// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Which routes of its own a BGP instance has while the device of its VRF is
 * there and while it is not: a model bgpd (test_bgp_model_process.h) with vrf
 * default, the tenant RED and a view, a network in each. RED has a network
 * and an aggregate in both families, redistributes connected routes and
 * exports IPv4 to the VPN.
 *
 * The device comes, goes, and comes back under another number, in the order of
 * bgp_vrf_enable() and bgp_vrf_disable(), and commits change RED in between.
 * After every event of every order of three:
 * - without the device RED has no route of its own, and none in the VPN;
 * - with it RED has the routes that its configuration of now asks for, and the
 *   redistributed one if zebra told it since the device came;
 * - vrf default and the view have what they had, the same paths.
 *
 * Then an aggregate over a route of a peer that is still there behind the end
 * of the device, and a network under an RD in a VRF that is the underlay.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "frrevent.h"
#include "linklist.h"
#include "nexthop.h"
#include "printfrr.h"
#include "sockunion.h"
#include "vrf.h"
#include "workqueue.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_aspath.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_mplsvpn.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_vpn_label.h"

#include "tests/bgpd/test_bgp_model_process.h"
#include "tests/bgpd/test_bgp_vpn_label.h"

#define RED_ID	    20
#define RED_ID_NEXT 21

static int failed;

static void check(const char *name, bool ok)
{
	printfrr("%s: %s\n", name, ok ? "OK" : "failed");
	fflush(stdout);
	if (!ok)
		failed = 1;
}

static void given(const char *what, bool holds)
{
	if (holds)
		return;
	printf("setup failed: %s\n", what);
	exit(2);
}

/* zebra's label manager gives what it is asked for */
bool __wrap_bgp_zebra_request_label_range(uint32_t base, uint32_t chunk_size, bool label_auto)
{
	return !label_auto;
}

void __wrap_bgp_zebra_release_label_range(uint32_t start, uint32_t end)
{
}

/* What is configured of RED, and which device its VRF has (0: none). */
static struct world {
	bool networks;
	bool aggregates;
	bool import_check;
	vrf_id_t device;
	/* zebra told a connected route since the device came */
	bool told;
} now;

#define VPN_EXPORT                                                                                \
	",\"vpn-leaking\":{\"export-to-vpn\":true,\"export-route-distinguisher\":{\"as2\":"       \
	"{\"administrator\":65001,\"assigned-number\":1}},\"export-route-target\":{\"as2\":"      \
	"[{\"global-admin\":65001,\"local-admin\":1}]},\"export-label\":100}"

static void commit(void)
{
	static char text[4096];

	snprintfrr(text, sizeof(text),
		   "{\"frr-bgp:bgp\":{\"view\":[{\"name\":\"V\",\"autonomous-system\":65001,\n"
		   "\"network-requires-rib-route\":false,\"address-family\":{\"ipv4-unicast\":{"
		   "\"network\":[{\"prefix\":\"10.3.0.0/16\"}]}}}]},\n"
		   "\"frr-vrf:vrf\":[{\"name\":\"default\",\"type\":\"shared\",\"frr-bgp:bgp\":{"
		   "\"autonomous-system\":65001,\"network-requires-rib-route\":false,\n"
		   "\"address-family\":{\"ipv4-unicast\":{"
		   "\"network\":[{\"prefix\":\"10.2.0.0/16\"}]}}}},\n"
		   "{\"name\":\"RED\",\"type\":\"tenant\",\"linux-vrf\":\"RED\",\"frr-bgp:bgp\":{"
		   "\"autonomous-system\":65001,\"network-requires-rib-route\":%s,\n"
		   "\"ebgp-requires-policy\":false,\n"
		   "\"neighbor\":[{\"address\":\"192.0.2.2\",\"remote-as\":65002}],\n"
		   "\"address-family\":{\"ipv4-unicast\":{%s%s\n"
		   "\"redistribute\":[{\"protocol\":\"connected\"}]" VPN_EXPORT "},\n"
		   "\"ipv6-unicast\":{%s%s\"redistribute\":[{\"protocol\":\"connected\"}]}}}}]}",
		   now.import_check ? "true" : "false",
		   now.networks ? "\"network\":[{\"prefix\":\"10.1.0.0/16\"}]," : "",
		   now.aggregates ? "\"aggregate\":[{\"prefix\":\"10.0.0.0/8\"}]," : "",
		   now.networks ? "\"network\":[{\"prefix\":\"2001:db8:1::/48\"}]," : "",
		   now.aggregates ? "\"aggregate\":[{\"prefix\":\"2001:db8::/32\"}]," : "");
	if (!model_committed(text)) {
		printf("setup failed: refused: %s\n", model_refusal());
		exit(2);
	}
}

static struct bgp *red(void)
{
	struct bgp *bgp = bgp_lookup_by_name("RED");

	given("the instance of RED", !!bgp);
	return bgp;
}

/* The device of the VRF name is there under id, in bgp_vrf_enable()'s order. */
static void device_comes(struct bgp *bgp, const char *name, vrf_id_t id)
{
	struct vrf *vrf = vrf_get(id, name);

	vrf_enable(vrf);
	bgp_vrf_link(bgp, vrf);
	bgp_instance_up(bgp);
	bgp_vpn_label_zebra_reconcile(bgp, AFI_IP);
	vpn_leak_postchange(BGP_VPN_POLICY_DIR_TOVPN, AFI_IP, bgp_get_default(), bgp);
}

/* And it goes, in bgp_vrf_disable()'s order. */
static void device_goes(struct bgp *bgp, vrf_id_t id)
{
	struct vrf *vrf = vrf_lookup_by_id(id);

	bgp_vpn_label_zebra_withdraw(bgp, AFI_IP);
	vpn_leak_prechange(BGP_VPN_POLICY_DIR_TOVPN, AFI_IP, bgp_get_default(), bgp);
	bgp_instance_down(bgp);
	bgp_vrf_unlink(bgp, vrf);
	vrf_delete(vrf);
}

/* zebra's word of a connected route, however late */
static void connected_told(struct bgp *bgp)
{
	union g_addr none = {};
	struct prefix p;

	str2prefix("10.4.0.0/16", &p);
	bgp_redistribute_add(bgp, &p, &none, 0, NEXTHOP_TYPE_IFINDEX, 0, BLACKHOLE_UNSPEC, 0,
			     ZEBRA_ROUTE_CONNECT, 0, 0, 0, NULL);
	str2prefix("2001:db8:4::/48", &p);
	bgp_redistribute_add(bgp, &p, &none, 0, NEXTHOP_TYPE_IFINDEX, 0, BLACKHOLE_UNSPEC, 0,
			     ZEBRA_ROUTE_CONNECT, 0, 0, 0, NULL);
}

/* How many paths of this kind the table of bgp has. */
static unsigned int paths(struct bgp *bgp, afi_t afi, safi_t safi, uint8_t sub_type)
{
	struct bgp_path_info *pi;
	struct bgp_rib_iter it;
	struct bgp_dest *dest;
	unsigned int n = 0;

	for (dest = bgp_rib_first(&it, bgp->rib[afi][safi]); dest; dest = bgp_rib_next(&it))
		for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
			n += pi->sub_type == sub_type && !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED);
	return n;
}

/* How many routes the VPN has of RED. */
static unsigned int in_vpn(void)
{
	struct bgp_table *table = bgp_get_default()->rib[AFI_IP][SAFI_MPLS_VPN];
	struct bgp_path_info *pi;
	struct bgp_rib_iter it;
	struct bgp_dest *dest;
	unsigned int n = 0;

	for (dest = bgp_rib_first(&it, table); dest; dest = bgp_rib_next(&it)) {
		for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
			if (!CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
				break;
		n += !!pi;
	}
	return n;
}

/* RED has what is due, and the VPN has it with the network usable. */
static bool red_is_right(void)
{
	unsigned int networks = now.device && now.networks;
	unsigned int told = now.device && now.told;
	unsigned int aggregates = now.device && now.aggregates && (now.networks || now.told);
	unsigned int vpn = in_vpn();
	afi_t afi;

	for (afi = AFI_IP; afi <= AFI_IP6; afi++)
		if (paths(red(), afi, SAFI_UNICAST, BGP_ROUTE_STATIC) != networks ||
		    paths(red(), afi, SAFI_UNICAST, BGP_ROUTE_REDISTRIBUTE) != told ||
		    paths(red(), afi, SAFI_UNICAST, BGP_ROUTE_AGGREGATE) != aggregates)
			return false;
	if (!now.device)
		return !vpn;
	/* a network that waits for zebra's word of its route is no route yet */
	return now.import_check || vpn == networks + told + aggregates;
}

static struct bgp_path_info *path_of(struct bgp *bgp, const char *prefix)
{
	struct bgp_path_info *pi;
	struct bgp_dest *dest;
	struct prefix p;

	str2prefix(prefix, &p);
	dest = bgp_node_lookup(bgp->rib[AFI_IP][SAFI_UNICAST], &p);
	if (!dest)
		return NULL;
	pi = bgp_dest_get_bgp_path_info(dest);
	bgp_dest_unlock_node(dest);
	return pi && !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED) ? pi : NULL;
}

static struct bgp_path_info *of_default, *of_view;

static bool others_are_the_same(void)
{
	return path_of(bgp_get_default(), "10.2.0.0/16") == of_default &&
	       path_of(bgp_lookup_by_name("V"), "10.3.0.0/16") == of_view;
}

enum happens {
	DEVICE_COMES,
	DEVICE_COMES_NEXT,
	DEVICE_GOES,
	TOLD,
	NETWORKS,
	AGGREGATES,
	IMPORT_CHECK,
	HAPPENS
};

static bool can(enum happens what)
{
	switch (what) {
	case DEVICE_COMES:
	case DEVICE_COMES_NEXT:
		return !now.device;
	case DEVICE_GOES:
		return !!now.device;
	case TOLD:
	case NETWORKS:
	case AGGREGATES:
	case IMPORT_CHECK:
	case HAPPENS:
		break;
	}
	return true;
}

/* The selections that wait, in every instance: what was replaced or withdrawn ends. */
static void drain(void)
{
	struct listnode *node, *next;
	struct bgp *bgp;

	for (ALL_LIST_ELEMENTS(bm->bgp, node, next, bgp)) {
		struct event ev = { .arg = bgp->process_queue, .master = bm->master };

		while (bgp->process_queue && !work_queue_empty(bgp->process_queue)) {
			event_cancel(&bgp->process_queue->event);
			work_queue_run(&ev);
		}
	}
}

static void happens(enum happens what)
{
	switch (what) {
	case DEVICE_COMES:
	case DEVICE_COMES_NEXT:
		now.device = what == DEVICE_COMES ? RED_ID : RED_ID_NEXT;
		now.told = false;
		device_comes(red(), "RED", now.device);
		break;
	case DEVICE_GOES:
		device_goes(red(), now.device);
		now.device = 0;
		break;
	case TOLD:
		connected_told(red());
		now.told = !!now.device;
		break;
	case NETWORKS:
		now.networks = !now.networks;
		commit();
		break;
	case AGGREGATES:
		now.aggregates = !now.aggregates;
		commit();
		break;
	case IMPORT_CHECK:
		now.import_check = !now.import_check;
		commit();
		break;
	case HAPPENS:
		break;
	}
	drain();
}

/* Everything of RED ends, and it is configured as at the start of the program. */
static void afresh(bool device)
{
	if (now.device)
		happens(DEVICE_GOES);
	now = (struct world){ .networks = true, .aggregates = true };
	commit();
	if (device)
		happens(DEVICE_COMES);
}

#define EVENTS 3

static void wrong_said(unsigned int number, size_t event)
{
	printf("  first wrong: order %u, event %zu:", number, event + 1);
	for (afi_t afi = AFI_IP; afi <= AFI_IP6; afi++)
		printf(" %s networks %u redistributed %u aggregates %u,", afi2str(afi),
		       paths(red(), afi, SAFI_UNICAST, BGP_ROUTE_STATIC),
		       paths(red(), afi, SAFI_UNICAST, BGP_ROUTE_REDISTRIBUTE),
		       paths(red(), afi, SAFI_UNICAST, BGP_ROUTE_AGGREGATE));
	printf(" in the VPN %u\n", in_vpn());
}

/* Every order of EVENTS events from a start with the device or without it. */
static bool every_order(bool device, unsigned int *orders)
{
	unsigned int number, last = 1;
	bool ok = true;

	for (size_t i = 0; i < EVENTS; i++)
		last *= HAPPENS;
	for (number = 0; number < last; number++) {
		unsigned int rest = number;
		size_t i;

		afresh(device);
		if (ok && (!red_is_right() || !others_are_the_same())) {
			ok = false;
			wrong_said(number, 0);
		}
		for (i = 0; i < EVENTS; i++, rest /= HAPPENS) {
			if (!can(rest % HAPPENS))
				break;
			happens(rest % HAPPENS);
			if (!red_is_right() || !others_are_the_same()) {
				if (ok)
					wrong_said(number, i);
				ok = false;
				break;
			}
		}
		*orders += i == EVENTS;
	}
	return ok;
}

/* The commit is there before the device, as at a start of bgpd. */
static void device_late_cases(void)
{
	afresh(false);
	check("a commit without the device: RED has no route of its own", red_is_right());
	happens(IMPORT_CHECK);
	check("that waits for the RIB: none either", red_is_right());
	happens(IMPORT_CHECK);
	happens(TOLD);
	check("a connected route of zebra without the device: none either", red_is_right());
	happens(DEVICE_COMES);
	check("the device comes: RED has its networks and aggregates", red_is_right());
	happens(TOLD);
	happens(DEVICE_GOES);
	check("the device goes: they are gone", red_is_right());
	happens(DEVICE_COMES_NEXT);
	check("it is back under another number: they are back", red_is_right());
	check("vrf default and the view have their networks all the while", others_are_the_same());
}

/*
 * A route of RED's neighbor under the aggregate, put into the table by hand.
 * There is no session whose end would take it back: it is still there without
 * the device, as those of a neighbor that restarts gracefully.
 */
static void aggregate_over_a_peer_case(void)
{
	struct bgp_path_info *pi;
	struct bgp_dest *dest;
	struct peer *peer;
	union sockunion su;
	struct attr attr;
	struct prefix p;

	afresh(true);
	happens(NETWORKS);
	str2sockunion("192.0.2.2", &su);
	peer = peer_lookup(red(), &su);
	given("the neighbor of RED", !!peer);
	str2prefix("10.9.0.0/16", &p);
	bgp_attr_default_set(&attr, red(), BGP_ORIGIN_IGP);
	attr.nexthop.s_addr = htonl(0xc0000202);
	bgp_attr_set(&attr, BGP_ATTR_NEXT_HOP);
	dest = bgp_afi_node_get(red()->rib[AFI_IP][SAFI_UNICAST], AFI_IP, SAFI_UNICAST, &p, NULL);
	pi = info_make(ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL, 0, peer, bgp_attr_intern(&attr), dest);
	aspath_unintern(&attr.aspath);
	bgp_path_info_flags_init(pi, BGP_PATH_VALID);
	bgp_path_info_add(dest, pi);
	bgp_process(red(), dest, pi, AFI_IP, SAFI_UNICAST);
	drain();
	check("a route of a peer: RED has the aggregate over it",
	      !!path_of(red(), "10.9.0.0/16") && !!path_of(red(), "10.0.0.0/8"));
	happens(DEVICE_GOES);
	given("the peer's route is still there", !!path_of(red(), "10.9.0.0/16"));
	check("the device goes, the route stays a while: no aggregate",
	      !path_of(red(), "10.0.0.0/8"));
	happens(AGGREGATES);
	happens(AGGREGATES);
	check("the aggregate configured again without the device: none",
	      !path_of(red(), "10.0.0.0/8"));
	happens(DEVICE_COMES);
	check("the device is back and the route still there: the aggregate is back",
	      !!path_of(red(), "10.0.0.0/8"));
	bgp_path_info_mark_for_delete(dest, pi);
	bgp_process(red(), dest, pi, AFI_IP, SAFI_UNICAST);
	drain();
	bgp_dest_unlock_node(dest);
	check("the route goes too: no aggregate", !path_of(red(), "10.0.0.0/8"));
}

/* The networks under an RD of a domain's underlay that is no vrf default. */
static void rd_network_case(void)
{
	struct bgp *bgp;

	if (now.device)
		happens(DEVICE_GOES);
	if (!model_committed("{\"frr-services:services\":{\"domain\":[{\"name\":\"dc\",\n"
			     "\"underlay-vrf\":\"ul\",\"transport\":{\"vxlan\":{}}}]},\n"
			     "\"frr-vrf:vrf\":[{\"name\":\"ul\",\"type\":\"underlay\",\n"
			     "\"linux-vrf\":\"ul\",\"frr-bgp:bgp\":{\"autonomous-system\":65001,\n"
			     "\"address-family\":{\"l2vpn-evpn\":{\"network\":{\"rd-as2\":[{"
			     "\"administrator\":65001,\"assigned-number\":7,\"ethernet-tag\":0,\n"
			     "\"prefix\":\"192.0.2.0/24\",\"label\":10}]}}}}}]}")) {
		printf("setup failed: refused: %s\n", model_refusal());
		exit(2);
	}
	bgp = bgp_lookup_by_name("ul");
	given("the instance of ul", !!bgp);
	check("a network under an RD without the device: no route",
	      !paths(bgp, AFI_L2VPN, SAFI_EVPN, BGP_ROUTE_STATIC));
	device_comes(bgp, "ul", RED_ID);
	check("the device comes: its route is there",
	      paths(bgp, AFI_L2VPN, SAFI_EVPN, BGP_ROUTE_STATIC) == 1);
	device_goes(bgp, RED_ID);
	check("the device goes: no route", !paths(bgp, AFI_L2VPN, SAFI_EVPN, BGP_ROUTE_STATIC));
	device_comes(bgp, "ul", RED_ID_NEXT);
	check("it is back under another number: the route is back",
	      paths(bgp, AFI_L2VPN, SAFI_EVPN, BGP_ROUTE_STATIC) == 1);
	device_goes(bgp, RED_ID_NEXT);
}

int main(int argc, char **argv)
{
	unsigned int orders = 0;

	model_process_startup();
	afresh(false);
	of_default = path_of(bgp_get_default(), "10.2.0.0/16");
	of_view = path_of(bgp_lookup_by_name("V"), "10.3.0.0/16");
	given("the networks of vrf default and the view", of_default && of_view);

	device_late_cases();
	check("every order of three events, the device there at first", every_order(true, &orders));
	check("every order of three events, no device at first", every_order(false, &orders));
	given("orders ran", orders > 100);
	aggregate_over_a_peer_case();
	rd_network_case();

	given("the empty configuration", model_committed(NULL));
	printf("end.\n");
	model_process_shutdown();
	return failed;
}
