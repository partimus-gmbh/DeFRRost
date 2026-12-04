// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The accessors of the configured timers of a peer (bgpd.h):
 * peer_cfg_holdtime() and peer_cfg_keepalive() answer the peer's own
 * values while PEER_FLAG_TIMER is set and the instance's otherwise,
 * peer_cfg_connect_retry() the same by PEER_FLAG_TIMER_CONNECT. Each flag
 * decides alone, and a value of 0 the peer holds as its own stays 0 where
 * the instance has another (the case bgp_bfd.c reads: a hold time of 0
 * means no hold timer).
 */

#include <zebra.h>

#include "privs.h"

#include "bgpd/bgpd.h"

/* Satisfy link requirements from including bgpd.h */
struct zebra_privs_t bgpd_privs = {};

static int failed;

static void result(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

static struct bgp bgp;
static struct peer peer;

/* The three accessors answer holdtime, keepalive and connect. */
static bool answers(uint32_t holdtime, uint32_t keepalive, uint32_t connect)
{
	uint32_t got_holdtime = peer_cfg_holdtime(&peer);
	uint32_t got_keepalive = peer_cfg_keepalive(&peer);
	uint32_t got_connect = peer_cfg_connect_retry(&peer);
	bool ok = got_holdtime == holdtime && got_keepalive == keepalive && got_connect == connect;

	if (!ok)
		printf("holdtime %u, keepalive %u, connect %u where %u, %u, %u were due\n",
		       got_holdtime, got_keepalive, got_connect, holdtime, keepalive, connect);
	return ok;
}

int main(int argc, char **argv)
{
	peer.bgp = &bgp;
	bgp.default_holdtime = 180;
	bgp.default_keepalive = 60;
	bgp.default_connect_retry = 120;
	peer.holdtime = 9;
	peer.keepalive = 3;
	peer.connect = 5;

	result("no flag: the instance's timers", answers(180, 60, 120));

	SET_FLAG(peer.flags, PEER_FLAG_TIMER);
	result("timers: the peer's hold time and keepalive", answers(9, 3, 120));

	UNSET_FLAG(peer.flags, PEER_FLAG_TIMER);
	SET_FLAG(peer.flags, PEER_FLAG_TIMER_CONNECT);
	result("timers connect: the peer's connect retry alone", answers(180, 60, 5));

	SET_FLAG(peer.flags, PEER_FLAG_TIMER);
	result("both flags: the peer's three", answers(9, 3, 5));

	peer.holdtime = 0;
	peer.keepalive = 0;
	result("own hold time 0 under the instance's 180", answers(0, 0, 5));

	bgp.default_holdtime = 0;
	bgp.default_keepalive = 0;
	peer.holdtime = 180;
	peer.keepalive = 60;
	result("own hold time 180 under the instance's 0", answers(180, 60, 5));

	UNSET_FLAG(peer.flags, PEER_FLAG_TIMER | PEER_FLAG_TIMER_CONNECT);
	result("flags gone: the instance's again, its 0 included", answers(0, 0, 120));

	bgp.default_holdtime = 90;
	bgp.default_keepalive = 30;
	bgp.default_connect_retry = 10;
	result("the instance's values read when asked, not kept", answers(90, 30, 10));

	return failed;
}
