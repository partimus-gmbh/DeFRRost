// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * End-of-RIB and a full table that is still to be announced: a change of the
 * outbound policy, or of the update group, announces all routes again a moment
 * later. Until then the queue of the subgroup is empty and the neighbor does not
 * have them.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "frr_pthread.h"
#include "frrevent.h"
#include "privs.h"
#include "sockunion.h"
#include "vrf.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_network.h"
#include "bgpd/bgp_packet.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_updgrp.h"
#include "tests/bgpd/test_bgp_eor_refresh.h"
#include "tests/bgpd/test_bgp_schema.h"

/* bgpd's privileges are defined in bgp_main.c, which a test program does not link */
struct zebra_privs_t bgpd_privs = {};
struct event_loop *master;

static as_t asn = 65000;
static struct bgp *bgp;
static struct peer *peer;
static struct peer_af *paf;

/* there is no socket: what is queued for the neighbor stays queued */
void __wrap_bgp_writes_on(struct peer_connection *connection)
{
}

static bool told(void)
{
	return CHECK_FLAG(peer->af_sflags[AFI_IP][SAFI_UNICAST], PEER_STATUS_EOR_SEND);
}

static bool stop;

static void stop_now(struct event *e)
{
	stop = true;
}

/* What is asked for runs, for so many milliseconds. */
static void run_for(long ms)
{
	struct event event;

	stop = false;
	event_add_timer_msec(master, stop_now, NULL, ms, NULL);
	while (!stop && event_fetch(master, &event))
		event_call(&event);
}

/* A new subgroup without a route, its neighbor has no End-of-RIB. */
static void begin(void)
{
	update_group_remove_peer_afs(peer);
	UNSET_FLAG(peer->af_sflags[AFI_IP][SAFI_UNICAST], PEER_STATUS_EOR_SEND);
	update_group_adjust_peer(paf);
	assert(PAF_SUBGRP(paf));
	event_cancel(&PAF_SUBGRP(paf)->t_coalesce);
	bgp_stop_announce_route_timer(paf);
	event_cancel(&peer->connection->t_generate_updgrp_packets);
}

static int result(const char *name, bool ok)
{
	printf("eor refresh, %s: %s\n", name, ok ? "OK" : "failed");
	return ok ? 0 : 1;
}

static void start(void)
{
	union sockunion su;

	if (bgp_get(&bgp, &asn, NULL, BGP_INSTANCE_TYPE_DEFAULT, NULL, ASNOTATION_PLAIN) < 0)
		exit(2);
	str2sockunion("192.0.2.2", &su);
	peer = peer_create(&su, NULL, bgp, asn, AS_SPECIFIED, NULL, true, NULL,
			   CONNECTION_OUTGOING);
	assert(peer);
	peer_activate(peer, AFI_IP, SAFI_UNICAST);
	peer->afc_nego[AFI_IP][SAFI_UNICAST] = 1;
	peer->connection->status = Established;
	peer->synctime = monotime(NULL);
	/* the work of bgp_init() for the neighbor is done */
	bgp->main_peers_update_hold = 0;
	paf = peer_af_find(peer, AFI_IP, SAFI_UNICAST);
	assert(paf);
}

int main(int argc, char **argv)
{
	int failed = 0;

	setvbuf(stdout, NULL, _IOLBF, 0);
	qobj_init();
	cmd_init(1);
	zlog_aux_init("NONE: ", LOG_ERR);
	master = event_master_create(NULL);
	bgp_test_schema_load();
	bgp_master_init(master, BGP_SOCKET_SNDBUF_SIZE, list_new());
	bgp_option_set(BGP_OPT_NO_LISTEN);
	vrf_init(NULL, NULL, NULL, NULL);
	frr_pthread_init();
	bgp_init();
	bgp_pthreads_run();
	start();

	begin();
	subgroup_trigger_write(PAF_SUBGRP(paf));
	run_for(10);
	failed |= result("a table without a route has End-of-RIB at once", told());

	begin();
	bgp_announce_route(peer, AFI_IP, SAFI_UNICAST, false);
	subgroup_trigger_write(PAF_SUBGRP(paf));
	run_for(10);
	failed |= result("not while the table is still to be announced",
			 event_is_scheduled(paf->t_announce_route) && !told());
	run_for(BGP_ANNOUNCE_ROUTE_DELAY_MS + 100);
	failed |= result("behind it, also when it has no route",
			 !event_is_scheduled(paf->t_announce_route) && told());

	bgp_stop_announce_route_timer(paf);
	update_group_remove_peer_afs(peer);
	peer->connection->status = Idle;
	bgp_delete(bgp);
	bgp_pthreads_finish();
	return failed;
}
