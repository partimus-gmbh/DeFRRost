// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The session of a neighbor of an instance in a confederation: the AS it is
 * sent (peer->local_as), its sort, and which neighbors a change of the
 * confederation (its identifier set, changed or removed, a member added or
 * removed) resets. A neighbor is reset where its OPEN would differ now: the
 * AS it is sent or its sort after the change is another, or the AS it
 * opened with is outside the confederation while it is sent the member
 * AS. The others keep their session. The sort before the OPEN follows the
 * configuration: internal is internal, so its route-reflector-client is
 * taken and its TTL is the one of an internal session, external is
 * external until a member opens it, auto is external until its OPEN. A
 * change of the confederation that changes the sort of a neighbor gives it
 * the TTL of its new sort and keeps the new sort for it.
 *
 * The instance is AS 65001. The neighbors are made by the setter of
 * remote-as. An Established session is set by hand (the state of its
 * connection, and the AS an OPEN taught a neighbor given without a number,
 * through peer_remote_as_learn()). bgp_session_record() has a stand-in
 * (linker option --wrap, see tests/bgpd/subdir.am) that notes each reset
 * asked for and answers that it is held, so nothing goes to a socket: both
 * the notification of a session and the reset of one that is down ask it
 * first.
 */

#include <zebra.h>

#include "printfrr.h"
#include "sockunion.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_cfg.h"
#include "bgpd/bgp_global_cfg.h"
#include "bgpd/bgp_neighbor_cfg.h"
#include "bgpd/bgp_session_hold.h"

#include "tests/bgpd/test_bgp_cli_process.h"

#define RESETS_KEPT 16

static struct peer *resets[RESETS_KEPT];
static int nresets;

bool __wrap_bgp_session_record(struct peer *peer, enum bgp_session_action action, uint8_t reason);

bool __wrap_bgp_session_record(struct peer *peer, enum bgp_session_action action, uint8_t reason)
{
	if (action == BGP_SESSION_RESET && nresets < RESETS_KEPT)
		resets[nresets++] = peer;
	return true;
}

static int failed;
static bool case_ok;
static struct bgp *bgp;

static void due(const char *what, long got, long want)
{
	if (got == want)
		return;
	printf("  %s: %ld, not %ld\n", what, got, want);
	case_ok = false;
}

static void begin(void)
{
	case_ok = true;
	nresets = 0;
}

static void end(const char *name)
{
	if (case_ok) {
		printf("%s: OK\n", name);
		return;
	}
	printf("%s: failed\n", name);
	failed = 1;
}

static bool reset(const struct peer *peer)
{
	int i;

	for (i = 0; i < nresets; i++)
		if (resets[i] == peer)
			return true;
	return false;
}

static struct peer *neighbor_make(const char *address, as_t as, enum peer_asn_type as_type)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	union sockunion su;
	char text[16];

	str2sockunion(address, &su);
	snprintfrr(text, sizeof(text), "%u", as);
	if (bgp_neighbor_remote_as_set(bgp, su, as, as_type, as_type == AS_SPECIFIED ? text : NULL,
				       &out) != BGP_CFG_OK)
		printf("the neighbor %s was refused\n", address);
	bgp_cfg_out_fini(&out);
	return peer_lookup(bgp, &su);
}

/* An Established session of peer, to a neighbor that opened with as. */
static void up(struct peer *peer, as_t as)
{
	peer->connection->status = Established;
	peer_remote_as_learn(peer, as);
}

static void down(struct peer *peer)
{
	peer->connection->status = Idle;
}

/* The state the case left, removed: the confederation of the instance. */
static void confederation_clear(void)
{
	while (bgp->confed_peers_cnt)
		bgp_confederation_peers_remove(bgp, bgp->confed_peers[0].as);
	bgp_confederation_id_unset(bgp);
}

static void peer_remove(struct peer *peer)
{
	down(peer);
	peer_delete(peer);
}

static void identifier_cases(void)
{
	struct peer *at_id, *at_new, *member, *outside, *internal, *external;

	bgp_confederation_id_set(bgp, 64500, "64500");
	bgp_confederation_peers_add(bgp, 65003, "65003");
	at_id = neighbor_make("192.0.2.60", 64500, AS_SPECIFIED);
	at_new = neighbor_make("192.0.2.65", 64510, AS_SPECIFIED);
	member = neighbor_make("192.0.2.61", 65003, AS_SPECIFIED);
	outside = neighbor_make("192.0.2.62", 65002, AS_SPECIFIED);
	internal = neighbor_make("192.0.2.63", 0, AS_INTERNAL);
	external = neighbor_make("192.0.2.64", 0, AS_EXTERNAL);
	up(at_id, 64500);
	up(at_new, 64510);
	up(member, 65003);
	up(outside, 65002);
	up(internal, 65001);
	up(external, 65003);

	begin();
	due("the AS a neighbor at the identifier is sent", at_id->local_as, 64500);
	due("its sort", peer_sort(at_id), BGP_PEER_IBGP);
	due("its TTL", at_id->ttl, MAXTTL);
	due("the sort of a neighbor at the new identifier", peer_sort(at_new), BGP_PEER_EBGP);
	due("its TTL", at_new->ttl, BGP_DEFAULT_TTL);
	bgp_confederation_id_set(bgp, 64510, "64510");
	due("the AS it is sent now", at_id->local_as, 64510);
	due("its sort kept now", at_id->sort, BGP_PEER_EBGP);
	due("its TTL now", at_id->ttl, BGP_DEFAULT_TTL);
	due("its sort now", peer_sort(at_id), BGP_PEER_EBGP);
	due("the sort kept of the neighbor at the new identifier", at_new->sort, BGP_PEER_IBGP);
	due("its TTL now", at_new->ttl, MAXTTL);
	due("the neighbor at the new identifier reset", reset(at_new), true);
	due("the neighbor at the old identifier reset", reset(at_id), true);
	due("the neighbor outside reset", reset(outside), true);
	due("the AS the neighbor outside is sent", outside->local_as, 64510);
	due("the member reset", reset(member), false);
	due("the internal neighbor reset", reset(internal), false);
	due("the external member reset", reset(external), false);
	end("identifier changed: the neighbors whose OPEN differs are reset");

	begin();
	bgp_confederation_peers_add(bgp, 65002, "65002");
	due("the AS the neighbor of the new member is sent", outside->local_as, 65001);
	due("its sort", peer_sort(outside), BGP_PEER_CONFED);
	due("the neighbor of the new member reset", reset(outside), true);
	due("the member reset", reset(member), false);
	due("the neighbor at the old identifier reset", reset(at_id), false);
	end("member added: its neighbor is reset, the others are not");

	begin();
	bgp_confederation_peers_remove(bgp, 65003);
	due("the AS the neighbor of the removed member is sent", member->local_as, 64510);
	due("its sort", peer_sort(member), BGP_PEER_EBGP);
	due("the neighbor of the removed member reset", reset(member), true);
	due("the external neighbor that opened with the removed member reset", reset(external),
	    true);
	due("the neighbor of the other member reset", reset(outside), false);
	due("the internal neighbor reset", reset(internal), false);
	end("member removed: its neighbors by number and by external are reset");

	begin();
	bgp_confederation_id_unset(bgp);
	due("the AS the neighbor at the old identifier is sent", at_id->local_as, 65001);
	due("the neighbor at the old identifier reset", reset(at_id), true);
	due("the AS the removed member is sent", member->local_as, 65001);
	due("the removed member reset", reset(member), true);
	due("the internal neighbor reset", reset(internal), false);
	end("identifier removed: the neighbors whose OPEN differs are reset");

	begin();
	bgp_confederation_id_set(bgp, 64500, "64500");
	due("the AS the external neighbor is sent", external->local_as, 65001);
	due("the external neighbor that opened with an AS outside reset", reset(external), true);
	due("the internal neighbor reset", reset(internal), false);
	end("identifier set: an external neighbor outside the confederation is reset");

	peer_remove(at_id);
	peer_remove(at_new);
	peer_remove(member);
	peer_remove(outside);
	peer_remove(internal);
	peer_remove(external);
	confederation_clear();
}

static void sort_cases(void)
{
	struct peer *internal, *external, *automatic;

	bgp_confederation_id_set(bgp, 64500, "64500");
	bgp_confederation_peers_add(bgp, 65003, "65003");
	internal = neighbor_make("192.0.2.70", 0, AS_INTERNAL);
	external = neighbor_make("192.0.2.71", 0, AS_EXTERNAL);
	automatic = neighbor_make("192.0.2.72", 0, AS_AUTO);

	begin();
	due("the sort", peer_sort(internal), BGP_PEER_IBGP);
	due("the TTL", internal->ttl, MAXTTL);
	due("route-reflector-client",
	    peer_af_flag_set(internal, AFI_IP, SAFI_UNICAST, PEER_FLAG_REFLECTOR_CLIENT), 0);
	due("the flag held",
	    CHECK_FLAG(internal->af_flags[AFI_IP][SAFI_UNICAST], PEER_FLAG_REFLECTOR_CLIENT) != 0,
	    true);
	up(internal, 65001);
	due("the sort after the OPEN", peer_sort(internal), BGP_PEER_IBGP);
	end("internal in a confederation is internal before its OPEN");

	begin();
	due("the sort", peer_sort(external), BGP_PEER_EBGP);
	due("the TTL", external->ttl, BGP_DEFAULT_TTL);
	up(external, 65003);
	due("the sort after an OPEN of a member", peer_sort(external), BGP_PEER_CONFED);
	end("external in a confederation is external until a member opens it");

	begin();
	due("the sort", peer_sort(automatic), BGP_PEER_EBGP);
	up(automatic, 65001);
	due("the sort after an OPEN of the member AS", peer_sort(automatic), BGP_PEER_IBGP);
	end("auto in a confederation takes its sort from the OPEN");

	peer_remove(internal);
	peer_remove(external);
	peer_remove(automatic);
	confederation_clear();
}

int main(int argc, char **argv)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;

	cli_process_startup();
	if (bgp_global_instance_set(65001, "65001", NULL, BGP_INSTANCE_TYPE_DEFAULT,
				    ASNOTATION_PLAIN, &bgp, &out) != BGP_CFG_OK ||
	    !bgp) {
		printf("no instance\n");
		return 1;
	}
	bgp_cfg_out_fini(&out);

	identifier_cases();
	sort_cases();

	cli_process_shutdown();
	return failed;
}
