// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The networks of a two-level family (IPv4 VPN, whose RDs are in a trie,
 * and EVPN, whose RDs are in a unique-mode table) are kept per RD in the
 * instance's static networks as the routes are in its RIB: the table of an
 * RD goes in the release event once it has no network and nobody holds
 * it, as the table of an RD of the RIB does. The networks are set and
 * unset with bgp_af_network_set() and bgp_af_network_unset() on a default
 * instance made by hand. bgp_static_update() is a stand-in that does
 * nothing (-Wl,--wrap), so that no route is made: the cases look at the
 * static networks only. The end of the instance withdraws each network of
 * an IPv6 VPN and an EVPN network from the RIB of its own family: there
 * the route of the network is a path made by hand. The counts of the
 * memory types "BGP table" and "BGP node" show what is freed.
 */

#include <zebra.h>

#include "frrevent.h"
#include "linklist.h"
#include "memory.h"
#include "prefix.h"
#include "printfrr.h"
#include "privs.h"
#include "qobj.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_af_cfg.h"
#include "bgpd/bgp_aspath.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_cfg.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_label.h"
#include "bgpd/bgp_memory.h"
#include "bgpd/bgp_network.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"

#include "tests/bgpd/test_bgp_static_networks.h"

/* the batches of clearing of an instance, as bgpd.c declares their list */
DECLARE_DLIST(bgp_clearing_info, struct bgp_clearing_info, link);

/* bgpd's privileges are defined in bgp_main.c, which a test program does not link */
struct zebra_privs_t bgpd_privs = {};
struct event_loop *master;

static struct bgp bgp;
static size_t tables_before, nodes_before;

static char case_bad[2048];
static int failed;

static const char *mode = "";

/* the stand-in, see the header comment */
void __wrap_bgp_static_update(struct bgp *instance, const struct prefix *p,
			      struct bgp_static *bgp_static, afi_t family, safi_t sub)
{
}

static void due(const char *what, long got, long want)
{
	size_t len = strlen(case_bad);

	if (got == want)
		return;
	snprintfrr(case_bad + len, sizeof(case_bad) - len, "  %s: %ld, wanted %ld\n", what, got,
		   want);
}

static void begin(void)
{
	case_bad[0] = '\0';
}

static void end(const char *name)
{
	if (!case_bad[0]) {
		printf("static networks, %s%s: OK\n", mode, name);
		return;
	}
	printf("static networks, %s%s: failed\n%s", mode, name, case_bad);
	failed = 1;
}

/* The family the cases run on: IPv4 VPN, then EVPN (whose cases print the mode first). */
static afi_t afi = AFI_IP;
static safi_t safi = SAFI_MPLS_VPN;

static struct bgp_table *statics(void)
{
	return bgp.static_routes[afi][safi];
}

static struct prefix_rd rd_of(uint16_t number)
{
	struct prefix_rd prd = { .family = AF_UNSPEC, .prefixlen = 64 };

	/* type 0: 65000:number */
	prd.val[2] = 65000 >> 8;
	prd.val[3] = 65000 & 0xff;
	prd.val[6] = number >> 8;
	prd.val[7] = number & 0xff;
	return prd;
}

static struct prefix prefix_of(const char *text)
{
	struct prefix p;

	if (str2prefix(text, &p) != 1)
		abort();
	return p;
}

static void network_set(uint16_t number, const char *text)
{
	struct prefix_rd prd = rd_of(number);
	struct prefix p = prefix_of(text);
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;

	due("the result of the set",
	    bgp_af_network_set(&bgp, afi, safi, &p, &prd, NULL, 100, NULL, 0,
			       BGP_INVALID_LABEL_INDEX, NULL, NULL, NULL, &out),
	    BGP_CFG_OK);
}

static void network_unset(uint16_t number, const char *text)
{
	struct prefix_rd prd = rd_of(number);
	struct prefix p = prefix_of(text);
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;

	due("the result of the unset",
	    bgp_af_network_unset(&bgp, afi, safi, &p, &prd, BGP_INVALID_LABEL_INDEX, NULL, &out),
	    BGP_CFG_OK);
}

/* The RD's node in the static networks, with a lock the caller gives back; NULL if none. */
static struct bgp_dest *rd_lookup(uint16_t number)
{
	struct prefix_rd prd = rd_of(number);

	return bgp_node_lookup(statics(), (struct prefix *)&prd);
}

static long rd_present(uint16_t number)
{
	struct bgp_dest *pdest = rd_lookup(number);

	if (!pdest)
		return 0;
	bgp_dest_unlock_node(pdest);
	return 1;
}

/* The node of the network under the RD number, with a lock the caller gives back. */
static struct bgp_dest *network_lookup(uint16_t number, const char *text)
{
	struct prefix_rd prd = rd_of(number);
	struct prefix p = prefix_of(text);

	return bgp_safi_node_lookup(statics(), safi, &p, &prd);
}

static long listed(void)
{
	return bgp_emptied_rd_tables_count(&bgp.emptied_rd_tables);
}

/* Run the release event if it is scheduled; 1 if it ran. */
static long run_release(void)
{
	struct event ev;
	bool ours;

	if (!event_is_scheduled(bgp.t_emptied_rd_tables))
		return 0;
	while (event_fetch(master, &ev)) {
		ours = ev.arg == &bgp;
		event_call(&ev);
		if (ours)
			return 1;
	}
	return 0;
}

/* What a case leaves: no RD, nothing listed, the tables and nodes of the start. */
static void nothing_left(void)
{
	due("the RDs of the static networks", bgp_table_count(statics()), 0);
	due("the tables on the list", listed(), 0);
	due("the release scheduled", event_is_scheduled(bgp.t_emptied_rd_tables), 0);
	due("the tables allocated", MTYPE_BGP_TABLE->n_alloc, tables_before);
	due("the nodes allocated", MTYPE_BGP_NODE->n_alloc, nodes_before);
}

static void frame_init(void)
{
	afi_t a;
	safi_t s;

	memset(&bgp, 0, sizeof(bgp));
	FOREACH_AFI_SAFI (a, s) {
		if (bgp_safi_two_level(s)) {
			bgp.rib[a][s] = bgp_rd_root_init(&bgp, a, s);
			bgp.static_routes[a][s] = bgp_rd_root_init(&bgp, a, s);
		} else {
			bgp.rib[a][s] = bgp_table_init(&bgp, a, s);
			bgp.static_routes[a][s] = bgp_table_init(&bgp, a, s);
		}
		bgp.aggregate[a][s] = bgp_table_init(&bgp, a, s);
	}
	bgp_emptied_rd_tables_init(&bgp.emptied_rd_tables);
	bgp_clearing_info_init(&bgp.clearing_list);
	bgp_process_queue_init(&bgp);
	tables_before = MTYPE_BGP_TABLE->n_alloc;
	nodes_before = MTYPE_BGP_NODE->n_alloc;
}

static void frame_fini(void)
{
	afi_t a;
	safi_t s;

	SET_FLAG(bgp.flags, BGP_FLAG_DELETE_IN_PROGRESS);
	bgp_rd_tables_release_stop(&bgp);
	bgp_process_queue_cancel(&bgp);
	bgp_cleanup_routes(&bgp);
	FOREACH_AFI_SAFI (a, s) {
		bgp_table_finish(&bgp.rib[a][s]);
		bgp_table_finish(&bgp.static_routes[a][s]);
		bgp_table_finish(&bgp.aggregate[a][s]);
	}
	bgp_rd_tables_release_fini(&bgp);
	bgp_clearing_info_fini(&bgp.clearing_list);
}

static void case_last_network_goes(void)
{
	begin();
	network_set(1, "10.1.1.0/24");
	due("the RD with its network", rd_present(1), 1);
	network_unset(1, "10.1.1.0/24");
	due("the RD after its last network, before the event", rd_present(1), 1);
	due("the tables on the list", listed(), 1);
	due("the events run", run_release(), 1);
	due("the RD after the event", rd_present(1), 0);
	nothing_left();
	end("an RD's table goes in the event after its last network");
}

static void case_held_network(void)
{
	struct bgp_dest *held;

	begin();
	network_set(2, "10.2.1.0/24");
	/* a walker holds the network's node across the unset */
	held = network_lookup(2, "10.2.1.0/24");
	due("the network found", !!held, 1);
	network_unset(2, "10.2.1.0/24");
	due("the events run while it is held", run_release(), 0);
	due("the RD while the walker holds its network", rd_present(2), 1);
	if (held)
		bgp_dest_unlock_node(held);
	due("the events run after the walker let go", run_release(), 1);
	due("the RD after the walker let go", rd_present(2), 0);
	nothing_left();
	end("an RD's table whose network a walker holds goes when it lets go");
}

static void case_set_again(void)
{
	begin();
	network_set(3, "10.3.1.0/24");
	network_unset(3, "10.3.1.0/24");
	network_set(3, "10.3.2.0/24");
	due("the RDs after a network under the RD again", bgp_table_count(statics()), 1);
	due("the events run", run_release(), 1);
	due("the RD with its new network after the event", rd_present(3), 1);
	network_unset(3, "10.3.2.0/24");
	due("the events run after the last network", run_release(), 1);
	nothing_left();
	end("an RD's table that gets a network again before the event stays");
}

/*
 * The network of p under the RD number in the static networks of
 * family a/s, and its route in the RIB of the family: a path of the
 * instance's own peer, as bgp_static_update() makes it.
 */
static struct bgp_path_info *network_with_route(afi_t a, safi_t s, uint16_t number,
						const struct prefix *p)
{
	struct prefix_rd prd = rd_of(number);
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	struct bgp_path_info *pi;
	struct bgp_dest *dest;
	struct attr attr;

	due("the result of the set",
	    bgp_af_network_set(&bgp, a, s, p, &prd, NULL, 100, NULL, 0, BGP_INVALID_LABEL_INDEX,
			       NULL, NULL, NULL, &out),
	    BGP_CFG_OK);
	bgp_attr_default_set(&attr, &bgp, BGP_ORIGIN_IGP);
	dest = bgp_afi_node_get(bgp.rib[a][s], a, s, p, &prd);
	pi = info_make(ZEBRA_ROUTE_BGP, BGP_ROUTE_STATIC, 0, bgp.peer_self, bgp_attr_intern(&attr),
		       dest);
	bgp_attr_flush(&attr);
	bgp_path_info_add(dest, pi);
	bgp_dest_unlock_node(dest);
	return pi;
}

static void case_deletion_withdraws_each_family(void)
{
	static struct peer self = { .lock = 1 };
	struct prefix vpn6 = prefix_of("2001:db8:1::/48");
	struct prefix_evpn evpn = {};
	struct bgp_path_info *pi6, *pie;

	begin();
	self.bgp = &bgp;
	bgp.peer_self = &self;
	evpn.family = AF_EVPN;
	evpn.prefixlen = EVPN_ROUTE_PREFIXLEN;
	evpn.prefix.route_type = BGP_EVPN_IP_PREFIX_ROUTE;
	evpn.prefix.prefix_addr.ip_prefix_length = 24;
	evpn.prefix.prefix_addr.ip.ipa_type = IPADDR_V4;
	inet_pton(AF_INET, "10.4.1.0", &evpn.prefix.prefix_addr.ip.ipaddr_v4);
	pi6 = network_with_route(AFI_IP6, SAFI_MPLS_VPN, 4, &vpn6);
	pie = network_with_route(AFI_L2VPN, SAFI_EVPN, 4, (struct prefix *)&evpn);
	/* the end of the instance, as bgp_delete() runs it up to the networks */
	SET_FLAG(bgp.flags, BGP_FLAG_DELETE_IN_PROGRESS);
	bgp_rd_tables_release_stop(&bgp);
	bgp_static_delete(&bgp);
	due("the IPv6 VPN route withdrawn", CHECK_FLAG(pi6->flags, BGP_PATH_REMOVED) ? 1 : 0, 1);
	due("the EVPN route withdrawn", CHECK_FLAG(pie->flags, BGP_PATH_REMOVED) ? 1 : 0, 1);
	due("the RDs of the IPv6 VPN networks",
	    bgp_table_count(bgp.static_routes[AFI_IP6][SAFI_MPLS_VPN]), 0);
	due("the RDs of the EVPN networks",
	    bgp_table_count(bgp.static_routes[AFI_L2VPN][SAFI_EVPN]), 0);
	end("the end of the instance withdraws an IPv6 VPN and an EVPN network in their RIBs");
}

int main(void)
{
	qobj_init();
	aspath_init();
	bgp_attr_init();
	master = event_master_create(NULL);
	bgp_master_init(master, BGP_SOCKET_SNDBUF_SIZE, list_new());

	frame_init();
	for (int round = 0; round < 2; round++) {
		afi = round ? AFI_L2VPN : AFI_IP;
		safi = round ? SAFI_EVPN : SAFI_MPLS_VPN;
		mode = round ? "in unique mode, " : "";
		case_last_network_goes();
		case_held_network();
		case_set_again();
	}
	mode = "";
	case_deletion_withdraws_each_family();
	bgp.peer_self = NULL;
	frame_fini();

	return failed;
}
