// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2027 Robin Christ for partimus GmbH
 */

/*
 * When the sessions of an instance derive their next hops again, while zebra
 * tells of the addresses of its VRF's interface (bgp_peers_nexthop_refresh()):
 * once behind all that it told in one turn of the event loop, from what the
 * interface has by then, and not for an instance that is deleted. The interface
 * can end in that turn, be there again, or be in another VRF: no session holds
 * an interface that is freed or of another VRF.
 *
 * The instance, its neighbors, the VRF and the interface are bgpd's and lib's
 * own. Zebra's messages are not there: the program changes lib's interface and
 * calls bgpd as the handlers of the messages do.
 */

#include <zebra.h>

#include "command.h"
#include "frrevent.h"
#include "frr_pthread.h"
#include "if.h"
#include "printfrr.h"
#include "privs.h"
#include "qobj.h"
#include "sockunion.h"
#include "vrf.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_memory.h"
#include "bgpd/bgp_network.h"
#include "bgpd/bgp_nexthop.h"
#include "bgpd/bgp_packet.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_updgrp.h"
#include "bgpd/bgp_zebra.h"

#include "tests/bgpd/test_bgp_schema.h"

/* need these to link in libbgp */
struct zebra_privs_t bgpd_privs = {};
struct event_loop *master;

#define BLUE_ID	  10
#define RED_ID	  11
#define NEIGHBORS 3
#define LOCAL	  "192.0.2.1"
#define GLOBAL	  "2001:db8:1::1"
#define OTHER	  "2001:db8:2::1"

static int failed;
static bool case_bad;

static void begin(void)
{
	case_bad = false;
}

static void check(const char *what, bool holds)
{
	if (holds)
		return;
	printf("  not as due: %s\n", what);
	case_bad = true;
}

static void end(const char *name)
{
	if (!case_bad) {
		printf("%s: OK\n", name);
		return;
	}
	printf("%s: failed\n", name);
	failed = 1;
}

/*
 * The VRF blue with one interface, the instance of it and its neighbors. The
 * first neighbor names the interface as its update source.
 */
struct world {
	struct bgp *bgp;
	struct vrf *vrf;
	struct interface *ifp;
	struct peer *peer[NEIGHBORS];
};

static void probe(struct event *event)
{
}

/* What is due now runs. The number of events that did. */
static unsigned int turn(void)
{
	struct event *t_probe = NULL;
	struct event ev;
	unsigned int n = 0;

	event_add_event(master, probe, NULL, 0, &t_probe);
	while (event_fetch(master, &ev)) {
		event_call(&ev);
		if (ev.func == probe)
			break;
		n++;
	}
	return n;
}

static void address_add(struct world *w, const char *address)
{
	struct connected *ifc;
	struct prefix p;

	assert(str2prefix(address, &p));
	ifc = connected_add_by_prefix(w->ifp, &p, NULL);
	bgp_connected_add(w->bgp, ifc);
	bgp_peers_nexthop_refresh(w->bgp);
}

static void address_delete(struct world *w, const char *address)
{
	struct connected *ifc;
	struct prefix p;

	assert(str2prefix(address, &p));
	ifc = connected_delete_by_prefix(w->ifp, &p);
	assert(ifc);
	bgp_connected_delete(w->bgp, ifc);
	bgp_peers_nexthop_refresh(w->bgp);
	connected_free(&ifc);
}

/* Every session is over ifp, NULL: over none. */
static bool all_over(const struct world *w, const struct interface *ifp)
{
	for (size_t i = 0; i < NEIGHBORS; i++)
		if (w->peer[i]->nexthop.ifp != ifp ||
		    (w->peer[i]->nexthop.link_ifp && w->peer[i]->nexthop.link_ifp != ifp))
			return false;
	return true;
}

/* zebra takes the interface: its addresses first, lib frees one without configuration */
static void interface_taken(struct world *w)
{
	struct interface *ifp = w->ifp;

	address_delete(w, GLOBAL "/64");
	address_delete(w, LOCAL "/24");
	if (!ifp->configured)
		w->ifp = NULL;
	if_destroy_via_zapi(ifp);
}

static void interface_there(struct world *w, vrf_id_t vrf_id, const char *vrf_name)
{
	w->ifp = if_get_by_name("eth0", vrf_id, vrf_name);
}

/* Every session sends this IPv6 next hop, NULL: none. */
static bool all_send(const struct world *w, const char *global)
{
	struct in6_addr due = {};

	if (global)
		assert(inet_pton(AF_INET6, global, &due) == 1);
	for (size_t i = 0; i < NEIGHBORS; i++)
		if (!IPV6_ADDR_SAME(&w->peer[i]->nexthop.v6_global, &due))
			return false;
	return true;
}

static void world_make(struct world *w)
{
	as_t asn = 65001;

	memset(w, 0, sizeof(*w));
	w->vrf = vrf_get(BLUE_ID, "blue");
	w->ifp = if_get_by_name("eth0", BLUE_ID, "blue");
	assert(bgp_get(&w->bgp, &asn, "blue", BGP_INSTANCE_TYPE_VRF, NULL, ASNOTATION_PLAIN) >= 0);
	if (w->vrf->info != w->bgp)
		bgp_vrf_link(w->bgp, w->vrf);

	for (size_t i = 0; i < NEIGHBORS; i++) {
		union sockunion local, remote;
		char address[INET_ADDRSTRLEN];

		snprintfrr(address, sizeof(address), "192.0.2.%zu", 10 + i);
		assert(!str2sockunion(address, &remote));
		assert(!str2sockunion(LOCAL, &local));
		w->peer[i] = peer_create(&remote, NULL, w->bgp, 65002 + i, AS_SPECIFIED, true,
					 NULL, CONNECTION_OUTGOING);
		assert(w->peer[i]);
		if (i == 0)
			peer_update_source_if_set(w->peer[i], "eth0");
		w->peer[i]->connection->su_local = sockunion_dup(&local);
		w->peer[i]->connection->su_remote = sockunion_dup(&remote);
	}
	address_add(w, LOCAL "/24");
	turn();
	assert(all_send(w, NULL));
}

static void world_end(struct world *w)
{
	struct connected *ifc;

	if (w->bgp)
		bgp_delete(w->bgp);
	turn();
	if (!w->ifp)
		return;
	while ((ifc = if_connected_pop(w->ifp->connected)))
		connected_free(&ifc);
	if_delete(&w->ifp);
}

static void one_address_case(void)
{
	struct world w;

	begin();
	world_make(&w);
	address_add(&w, GLOBAL "/64");
	check("the message alone derives nothing", all_send(&w, NULL));
	turn();
	check("the sessions have the address behind the turn", all_send(&w, GLOBAL));
	turn();
	check("and keep it", all_send(&w, GLOBAL));
	address_delete(&w, GLOBAL "/64");
	turn();
	check("they lose it with the interface", all_send(&w, NULL));
	end("an address comes and goes");
	world_end(&w);
}

static void many_addresses_case(void)
{
	struct world w;
	unsigned int one, many;
	char address[PREFIX_STRLEN];

	begin();
	world_make(&w);
	address_add(&w, "2001:db8:f::1/64");
	one = turn();
	for (unsigned int i = 0; i < 100; i++) {
		snprintfrr(address, sizeof(address), "198.51.100.%u/32", i + 1);
		address_add(&w, address);
	}
	many = turn();
	check("one address asks for something", one > 0);
	check("a hundred ask for no more than one", many == one);
	end("many addresses in one turn");
	world_end(&w);
}

static void back_case(void)
{
	struct world w;

	begin();
	world_make(&w);
	address_add(&w, GLOBAL "/64");
	turn();
	/* a link that went down and came up again */
	address_delete(&w, GLOBAL "/64");
	address_delete(&w, LOCAL "/24");
	address_add(&w, LOCAL "/24");
	address_add(&w, GLOBAL "/64");
	check("the sessions send the address all the time", all_send(&w, GLOBAL));
	turn();
	check("and behind the turn", all_send(&w, GLOBAL));
	end("addresses that go and come back in one turn");

	begin();
	address_delete(&w, GLOBAL "/64");
	address_add(&w, OTHER "/64");
	turn();
	check("the sessions send the new one", all_send(&w, OTHER));
	end("an address takes the place of another in one turn");
	world_end(&w);
}

static void deleted_case(void)
{
	struct world w;

	begin();
	world_make(&w);
	address_add(&w, GLOBAL "/64");
	bgp_lock(w.bgp);
	bgp_delete(w.bgp);
	/* an address that comes while others still hold the instance */
	bgp_peers_nexthop_refresh(w.bgp);
	bgp_unlock(w.bgp);
	w.bgp = NULL;
	turn();
	end("the instance is deleted before its sessions looked");
	world_end(&w);
}

/* there is no socket: what is queued for a neighbor stays there until it is read here */
void __wrap_bgp_writes_on(struct peer_connection *connection);
void __wrap_bgp_writes_on(struct peer_connection *connection)
{
}

static struct bgp_path_info *path_make(struct world *w, struct bgp_dest *dest, uint32_t metric)
{
	struct attr attr = {};
	struct bgp_path_info *pi;

	bgp_attr_default_set(&attr, w->bgp, BGP_ORIGIN_IGP);
	attr.mp_nexthop_len = BGP_ATTR_NHLEN_IPV6_GLOBAL;
	bgp_attr_set_med(&attr, metric);
	pi = info_make(ZEBRA_ROUTE_BGP, BGP_ROUTE_STATIC, 0, w->bgp->peer_self,
		       bgp_attr_intern(&attr), dest);
	bgp_path_info_flags_init(pi, BGP_PATH_VALID);
	bgp_path_info_add(dest, pi);
	return pi;
}

/* What was written to the neighbor: the updates with each of the next hops. */
static void updates_read(struct peer_connection *connection, const char *const nexthop[2],
			 unsigned int n[2])
{
	struct in6_addr address[2];
	struct stream *s;

	for (size_t i = 0; i < 2; i++) {
		assert(inet_pton(AF_INET6, nexthop[i], &address[i]) == 1);
		n[i] = 0;
	}
	while (true) {
		frr_with_mutex (&connection->io_mtx) {
			s = stream_fifo_pop(connection->obuf);
		}
		if (!s)
			return;
		for (size_t i = 0; i < 2; i++)
			if (memmem(STREAM_DATA(s), stream_get_endp(s), &address[i],
				   sizeof(address[i])))
				n[i]++;
		stream_free(s);
	}
}

static void ready_writer_case(void)
{
	const char *const nexthop[2] = { GLOBAL, OTHER };
	struct peer_connection *connection;
	struct bgp_path_info *pi;
	struct bgp_dest *dest;
	unsigned int n[2];
	struct peer *peer;
	struct prefix p;
	struct world w;

	begin();
	world_make(&w);
	address_add(&w, GLOBAL "/64");
	turn();

	/* a neighbor that is up and has the table */
	UNSET_FLAG(w.bgp->flags, BGP_FLAG_EBGP_REQUIRES_POLICY);
	w.bgp->coalesce_time = 0;
	peer = w.peer[1];
	connection = peer->connection;
	peer_activate(peer, AFI_IP6, SAFI_UNICAST);
	event_cancel(&connection->t_start);
	peer->afc_nego[AFI_IP6][SAFI_UNICAST] = 1;
	connection->status = Established;
	assert(str2prefix("2001:db8:99::/48", &p));
	dest = bgp_node_get(w.bgp->rib[AFI_IP6][SAFI_UNICAST], &p);
	bgp_dest_select(dest, path_make(&w, dest, 1));
	update_group_adjust_peer(peer_af_find(peer, AFI_IP6, SAFI_UNICAST));
	bgp_announce_peer(peer);
	for (size_t i = 0; i < 10; i++)
		turn();
	event_cancel(&connection->t_generate_updgrp_packets);
	event_execute(master, bgp_generate_updgrp_packets, connection, 0, NULL);
	updates_read(connection, nexthop, n);
	check("the neighbor has the route with the address", n[0] == 1 && n[1] == 0);

	/* another update waits, and its event is ready in front of the messages */
	pi = path_make(&w, dest, 2);
	bgp_dest_select(dest, pi);
	group_announce_route(w.bgp, AFI_IP6, SAFI_UNICAST, dest, pi);
	event_cancel(&connection->t_generate_updgrp_packets);
	event_add_event(master, bgp_generate_updgrp_packets, connection, 0,
			&connection->t_generate_updgrp_packets);
	address_delete(&w, GLOBAL "/64");
	address_add(&w, OTHER "/64");
	turn();
	updates_read(connection, nexthop, n);
	check("no update has the address that is gone", n[0] == 0);
	check("the update has the new one", n[1] > 0);
	check("all sessions send the new one", all_send(&w, OTHER));

	update_group_remove_peer_afs(peer);
	connection->status = Idle;
	peer->afc_nego[AFI_IP6][SAFI_UNICAST] = 0;
	bgp_dest_unlock_node(dest);
	end("an update that was ready before the address changed");
	world_end(&w);
}

static void interface_end_case(void)
{
	struct world w;

	begin();
	world_make(&w);
	address_add(&w, GLOBAL "/64");
	turn();
	check("the sessions are over the interface", all_over(&w, w.ifp));
	interface_taken(&w);
	check("no session holds it behind its end", all_over(&w, NULL));
	turn();
	check("nor behind the turn", all_over(&w, NULL));
	end("an interface is freed in the turn its addresses go");

	begin();
	interface_there(&w, BLUE_ID, "blue");
	address_add(&w, LOCAL "/24");
	address_add(&w, GLOBAL "/64");
	turn();
	check("the sessions are over the new one", all_over(&w, w.ifp) && all_send(&w, GLOBAL));
	interface_taken(&w);
	interface_there(&w, BLUE_ID, "blue");
	address_add(&w, LOCAL "/24");
	address_add(&w, GLOBAL "/64");
	check("no session holds the old one", all_over(&w, NULL));
	turn();
	check("they are over the next one", all_over(&w, w.ifp) && all_send(&w, GLOBAL));
	end("an interface is freed and another takes its name in one turn");
	world_end(&w);
}

static void configured_interface_case(void)
{
	struct interface *ifp;
	struct world w;

	begin();
	world_make(&w);
	address_add(&w, GLOBAL "/64");
	turn();
	w.ifp->configured = true;
	interface_taken(&w);
	/* the address of another interface */
	bgp_peers_nexthop_refresh(w.bgp);
	turn();
	/* its configuration goes, lib frees it */
	ifp = w.ifp;
	w.ifp = NULL;
	if_delete(&ifp);
	check("no session holds it behind its end", all_over(&w, NULL));
	bgp_peers_nexthop_refresh(w.bgp);
	turn();
	check("nor behind the next turn", all_over(&w, NULL));
	end("an interface outlives its device and ends with its configuration");
	world_end(&w);
}

static void other_vrf_case(bool configured, const char *name)
{
	struct world w;

	begin();
	world_make(&w);
	address_add(&w, GLOBAL "/64");
	turn();
	w.ifp->configured = configured;
	interface_taken(&w);
	interface_there(&w, RED_ID, "red");
	check("no session of the one VRF holds it in the other", all_over(&w, NULL));
	turn();
	check("nor behind the turn", all_over(&w, NULL));
	end(name);
	world_end(&w);
}

int main(void)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	qobj_init();
	cmd_init(1);
	zlog_aux_init("NONE: ", LOG_ERR);
	master = event_master_create(NULL);
	bgp_test_schema_load();
	bgp_master_init(master, BGP_SOCKET_SNDBUF_SIZE, list_new());
	bgp_option_set(BGP_OPT_NO_LISTEN);
	bgp_if_init();
	vrf_init(NULL, NULL, NULL, NULL);
	frr_pthread_init();
	bgp_init();
	bgp_pthreads_run();

	one_address_case();
	many_addresses_case();
	back_case();
	deleted_case();
	ready_writer_case();
	interface_end_case();
	configured_interface_case();
	other_vrf_case(false, "an interface moves to another VRF in the turn");
	other_vrf_case(true, "a configured interface moves to another VRF in the turn");

	bgp_pthreads_finish();
	return failed;
}
