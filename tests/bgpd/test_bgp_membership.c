// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The logical peer-group of a model neighbor (bgpd/bgp_membership.h): a
 * peer with a membership and no bgpd peer-group is found by the name of
 * its group where a member of a bgpd peer-group is found by that name, and
 * a change of the membership moves the peer between update groups without
 * touching its session.
 *
 * The fixture, made by its commands: the default instance, AS 65001, with
 * the neighbors 192.0.2.2, 192.0.2.3 and 192.0.2.4 (all AS 65002, nothing
 * else configured, so their outbound settings are equal), and the bgpd
 * peer-group PG (AS 65003) with its member 192.0.2.5. The memberships MA
 * and MB of the instance are made by the program. No neighbor ever had a
 * session; a case that needs one sets the state Established and puts Idle
 * back.
 *
 * The stand-ins, while a case records (probe_set_running(true) or a
 * command given by probe_command()):
 * - bgp_notify_send() and bgp_notify_send_with_data(), bgp_packet.c:
 *   counted, nothing sent;
 * - _event_add_event(), lib/event.c, for bgp_event(): counted, not queued;
 * - update_group_adjust_peer(paf), bgp_updgrp.c: recorded with the peer,
 *   then the function itself runs;
 * - peer_on_policy_change(peer, afi, safi, outbound), bgpd.c: recorded,
 *   nothing runs (no peer of the fixture has routes);
 * - the generic frame's peer_clear_soft() (test_bgp_cli_probe.h).
 */

#include <zebra.h>

#include "frrevent.h"
#include "linklist.h"
#include "prefix.h"
#include "routemap.h"
#include "sockunion.h"
#include "vty.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_fsm.h"
#include "bgpd/bgp_membership.h"
#include "bgpd/bgp_packet.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_updgrp.h"

#include "tests/bgpd/test_bgp_cli_probe.h"
#include "tests/bgpd/test_bgp_cli_process.h"

extern void __wrap_bgp_notify_send(struct peer_connection *connection, uint8_t code,
				   uint8_t sub_code);
extern void __real_bgp_notify_send(struct peer_connection *connection, uint8_t code,
				   uint8_t sub_code);
extern void __wrap_bgp_notify_send_with_data(struct peer_connection *connection, uint8_t code,
					     uint8_t sub_code, uint8_t *data, size_t datalen);
extern void __real_bgp_notify_send_with_data(struct peer_connection *connection, uint8_t code,
					     uint8_t sub_code, uint8_t *data, size_t datalen);
extern void __wrap__event_add_event(const struct xref_eventsched *xref, struct event_loop *m,
				    void (*func)(struct event *), void *arg, int val,
				    struct event **t_ptr);
extern void __real__event_add_event(const struct xref_eventsched *xref, struct event_loop *m,
				    void (*func)(struct event *), void *arg, int val,
				    struct event **t_ptr);
extern void __wrap_update_group_adjust_peer(struct peer_af *paf);
extern void __real_update_group_adjust_peer(struct peer_af *paf);
extern void __wrap_peer_on_policy_change(struct peer *peer, afi_t afi, safi_t safi, int outbound);
extern void __real_peer_on_policy_change(struct peer *peer, afi_t afi, safi_t safi, int outbound);

#define KEPT 8

static struct {
	int sends;
	int stops;
	int adjusts;
	struct peer *adjusted[KEPT];
	int policy_changes;
	struct {
		struct peer *peer;
		int outbound;
	} policy_change[KEPT];
} seen;

static void seen_reset(void)
{
	memset(&seen, 0, sizeof(seen));
}

void __wrap_bgp_notify_send(struct peer_connection *connection, uint8_t code, uint8_t sub_code)
{
	if (!probe_running()) {
		__real_bgp_notify_send(connection, code, sub_code);
		return;
	}
	probe_note_call_args("bgp_notify_send", connection->peer->bgp, (uintptr_t)connection, code,
			     sub_code, 0, 0);
	seen.sends++;
}

void __wrap_bgp_notify_send_with_data(struct peer_connection *connection, uint8_t code,
				      uint8_t sub_code, uint8_t *data, size_t datalen)
{
	if (!probe_running()) {
		__real_bgp_notify_send_with_data(connection, code, sub_code, data, datalen);
		return;
	}
	probe_note_call_args("bgp_notify_send_with_data", connection->peer->bgp,
			     (uintptr_t)connection, code, sub_code, (uintptr_t)data, datalen);
	seen.sends++;
}

void __wrap__event_add_event(const struct xref_eventsched *xref, struct event_loop *m,
			     void (*func)(struct event *), void *arg, int val, struct event **t_ptr)
{
	struct peer_connection *connection = arg;

	if (!probe_running() || func != bgp_event) {
		__real__event_add_event(xref, m, func, arg, val, t_ptr);
		return;
	}
	probe_note_call_args("_event_add_event", connection->peer->bgp, (uintptr_t)func,
			     (uintptr_t)arg, val, 0, 0);
	seen.stops++;
}

void __wrap_update_group_adjust_peer(struct peer_af *paf)
{
	if (probe_running()) {
		probe_note_call_args("update_group_adjust_peer", paf ? paf->peer->bgp : NULL,
				     (uintptr_t)paf, 0, 0, 0, 0);
		if (seen.adjusts < KEPT)
			seen.adjusted[seen.adjusts] = paf ? paf->peer : NULL;
		seen.adjusts++;
	}
	__real_update_group_adjust_peer(paf);
}

void __wrap_peer_on_policy_change(struct peer *peer, afi_t afi, safi_t safi, int outbound)
{
	if (!probe_running()) {
		__real_peer_on_policy_change(peer, afi, safi, outbound);
		return;
	}
	probe_note_call_args("peer_on_policy_change", peer->bgp, (uintptr_t)peer, afi, safi,
			     outbound, 0);
	if (seen.policy_changes < KEPT) {
		seen.policy_change[seen.policy_changes].peer = peer;
		seen.policy_change[seen.policy_changes].outbound = outbound;
	}
	seen.policy_changes++;
}

static struct bgp *bgp;
/* 192.0.2.2, .3 and .4, then the member of PG */
static struct peer *p2, *p3, *p4, *p5;
static struct bgp_membership *ma, *mb;

static void case_start(const char *call)
{
	probe_call(call);
	seen_reset();
	probe_set_running(true);
}

static void case_end(const char *name)
{
	probe_set_running(false);
	probe_end_case("membership", name);
}

/* Due: no NOTIFICATION and no stop of a session. */
static void no_session_action_due(const char *when)
{
	probe_due(when, "the number of NOTIFICATIONs", seen.sends, 0);
	probe_due(when, "the number of stops", seen.stops, 0);
}

/* The active address families of peer: one update group call and one policy run each. */
static int families(struct peer *peer)
{
	afi_t afi;
	safi_t safi;
	int n = 0;

	FOREACH_AFI_SAFI (afi, safi)
		if (peer->afc[afi][safi] && peer_af_find(peer, afi, safi))
			n++;
	return n;
}

static bool name_is(const struct peer *peer, const char *name)
{
	const char *got = peer_group_name(peer);

	if (!got || !name)
		return got == name;
	return strcmp(got, name) == 0;
}

/*
 * A classic peer has no membership, and the name of a bgpd group is answered
 * as classic bgpd does.
 */
static void classic_case(void)
{
	case_start("peer_group_name() of classic peers");
	probe_due("a member of PG", "the name being another", name_is(p5, "PG"), true);
	probe_due("the group PG itself", "the name being another", name_is(p5->group->conf, "PG"),
		  true);
	probe_due("a neighbor in no group", "a name", name_is(p2, NULL), true);
	probe_due("a classic member", "a membership", p5->membership != NULL, false);
	case_end("a classic peer answers by its bgpd group");
}

/* Set and clear: the name, the members, per active family one adjust and one inbound re-run. */
static void set_case(void)
{
	case_start("peer_membership_set() of an idle peer");
	peer_membership_set(p2, ma);
	probe_due("after the set", "the name being another", name_is(p2, "MA"), true);
	probe_due("after the set", "the number of members", listcount(ma->members), 1);
	probe_due("after the set", "the number of update group calls", seen.adjusts, families(p2));
	probe_due("after the set", "the peer of the update group call being another",
		  seen.adjusted[0] != p2, false);
	probe_due("after the set", "the number of policy runs", seen.policy_changes, families(p2));
	probe_due("after the set", "the direction of the policy run",
		  seen.policy_change[0].outbound, 0);
	no_session_action_due("after the set");

	seen_reset();
	peer_membership_set(p2, ma);
	probe_due("the same again", "the number of update group calls", seen.adjusts, 0);

	peer_membership_set(p2, NULL);
	probe_due("after the clear", "a name", name_is(p2, NULL), true);
	probe_due("after the clear", "the number of members", listcount(ma->members), 0);
	probe_due("after the clear", "the number of update group calls", seen.adjusts,
		  families(p2));
	no_session_action_due("after the clear");
	case_end("a membership is set and cleared without a session action");
}

/* `match peer NAME` and `match src-peer NAME` in a route-map evaluation. */
static route_map_result_t evaluated(const char *map_name, struct peer *peer, bool src)
{
	struct bgp_path_info path = {};
	struct prefix p;

	assert(str2prefix("198.51.100.0/24", &p));
	if (src)
		path.from = peer;
	else
		path.peer = peer;
	return route_map_apply(route_map_lookup_by_name(map_name), &p, &path);
}

static void match_case(void)
{
	case_start("route-maps that match by the name of a group");
	peer_membership_set(p2, ma);
	probe_due("match peer MA", "the result for a member of MA", evaluated("RM-MA", p2, false),
		  RMAP_PERMITMATCH);
	probe_due("match peer MA", "the result for a neighbor in no group",
		  evaluated("RM-MA", p3, false), RMAP_DENYMATCH);
	probe_due("match peer MA", "the result for a member of PG", evaluated("RM-MA", p5, false),
		  RMAP_DENYMATCH);
	probe_due("match src-peer MA", "the result for a member of MA",
		  evaluated("RS-MA", p2, true), RMAP_PERMITMATCH);
	probe_due("match src-peer MA", "the result for a neighbor in no group",
		  evaluated("RS-MA", p3, true), RMAP_DENYMATCH);
	probe_due("match peer PG", "the result for a member of PG", evaluated("RM-PG", p5, false),
		  RMAP_PERMITMATCH);
	probe_due("match peer PG", "the result for a member of MA", evaluated("RM-PG", p2, false),
		  RMAP_DENYMATCH);
	peer_membership_set(p2, NULL);
	probe_due("after the clear", "the result for the former member",
		  evaluated("RM-MA", p2, false), RMAP_DENYMATCH);
	case_end("match peer and match src-peer find a member by its group's name");
}

/* `show bgp peer-group`, the neighbor lookup by name and `clear bgp peer-group`. */
static void show_clear_case(void)
{
	struct vty *vty;
	const struct probe_clear *clear;

	probe_call("show bgp peer-group MA");
	seen_reset();
	peer_membership_set(p2, ma);
	probe_due("the show", "the result", probe_command(NULL, "do show bgp peer-group MA"),
		  CMD_SUCCESS);
	probe_due("the show", "the answer being another",
		  strcmp(probe_answer(),
			 "\nBGP peer-group MA\n  Peer-group members:\n    192.0.2.2  Idle \n") != 0,
		  false);
	probe_due("the show of PG", "the result", probe_command(NULL, "do show bgp peer-group PG"),
		  CMD_SUCCESS);
	probe_due("the show of PG", "its members missing",
		  strstr(probe_answer(), "  Peer-group members:\n    192.0.2.5  Idle \n") == NULL,
		  false);

	vty = vty_new();
	probe_due("the lookup by name", "the peer being another",
		  peer_lookup_in_view(vty, bgp, "MA", false) != p2, false);
	probe_due("the lookup by name of PG", "the peer being another",
		  peer_lookup_in_view(vty, bgp, "PG", false) != p5, false);
	vty_close(vty);

	probe_due("the clear", "the result",
		  probe_command(NULL, "do clear bgp peer-group MA soft in"), CMD_SUCCESS);
	probe_due("the clear", "the number of soft clears", probe_clears(), families(p2));
	clear = probe_clear(0);
	probe_due("the clear", "the soft clear missing", clear == NULL, false);
	if (clear)
		probe_due("the clear", "the peer of the soft clear being another",
			  clear->peer != p2, false);
	probe_due("the clear", "the answer being another", strcmp(probe_answer(), "") != 0, false);
	probe_due("the clear", "the number of stops", seen.stops, 0);
	peer_membership_set(p2, NULL);
	case_end("show, lookup and clear find a member by its group's name");
}

/* Bring peer into an update group, as an established session is. */
static struct peer_af *established(struct peer *peer)
{
	struct peer_af *paf = peer_af_find(peer, AFI_IP, SAFI_UNICAST);

	assert(paf);
	peer->afc_nego[AFI_IP][SAFI_UNICAST] = 1;
	peer->connection->status = Established;
	update_group_adjust_peer(paf);
	assert(paf->subgroup);
	return paf;
}

static void idle_again(struct peer *peer)
{
	update_group_remove_peer_afs(peer);
	peer->afc_nego[AFI_IP][SAFI_UNICAST] = 0;
	peer->connection->status = Idle;
}

static struct update_group *update_group_of(struct peer_af *paf)
{
	return paf->subgroup ? PAF_UPDGRP(paf) : NULL;
}

static void update_group_case(void)
{
	struct peer_af *a2, *a3, *a4;
	struct peer *kept3 = p3;
	union sockunion su;

	probe_call("update groups of members of two groups");
	a2 = established(p2);
	a3 = established(p3);
	a4 = established(p4);
	probe_due("without memberships", "the three in more than one update group",
		  update_group_of(a2) != update_group_of(a3) ||
			  update_group_of(a2) != update_group_of(a4),
		  false);

	seen_reset();
	probe_set_running(true);
	peer_membership_set(p2, ma);
	peer_membership_set(p3, mb);
	peer_membership_set(p4, ma);
	probe_due("MA, MB, MA", "the update group calls", seen.adjusts,
		  families(p2) + families(p3) + families(p4));
	probe_due("MA, MB, MA", "the members of MA in two update groups",
		  update_group_of(a2) != update_group_of(a4), false);
	probe_due("MA, MB, MA", "the member of MB with a member of MA",
		  update_group_of(a3) == update_group_of(a2), false);
	probe_due("MA, MB, MA", "a member without an update group",
		  !update_group_of(a2) || !update_group_of(a3) || !update_group_of(a4), false);
	no_session_action_due("MA, MB, MA");

	/* the move: the peer stays, its session stays, it joins the others of MA */
	seen_reset();
	peer_membership_set(p3, ma);
	probe_due("the move to MA", "the update group calls", seen.adjusts, families(p3));
	probe_due("the move to MA", "the peer of the update group call being another",
		  seen.adjusted[0] != p3, false);
	probe_due("the move to MA", "the policy runs", seen.policy_changes, families(p3));
	probe_due("the move to MA", "the direction of the policy run",
		  seen.policy_change[0].outbound, 0);
	probe_due("the move to MA", "the moved peer in another update group than MA's",
		  update_group_of(a3) != update_group_of(a2), false);
	probe_due("the move to MA", "the state of the session", p3->connection->status,
		  Established);
	assert(str2sockunion("192.0.2.3", &su) == 0);
	probe_due("the move to MA", "another peer", peer_lookup(bgp, &su) != kept3, false);
	probe_due("the move to MA", "the members of MB", listcount(mb->members), 0);
	probe_due("the move to MA", "the members of MA", listcount(ma->members), 3);
	no_session_action_due("the move to MA");
	probe_set_running(false);

	peer_membership_set(p2, NULL);
	peer_membership_set(p3, NULL);
	peer_membership_set(p4, NULL);
	idle_again(p2);
	idle_again(p3);
	idle_again(p4);
	probe_end_case("membership",
		       "different groups, different update groups, a move keeps the session");
}

/* A membership deleted: its members leave. A peer deleted: it leaves its membership. */
static void delete_case(void)
{
	struct bgp_membership *mc;
	union sockunion su;
	struct peer *peer;

	case_start("deletions");
	mc = bgp_membership_new(bgp, "MC");
	peer_membership_set(p2, mc);
	peer_membership_set(p3, mc);
	bgp_membership_delete(mc);
	probe_due("after the delete of MC", "a name of a former member",
		  name_is(p2, NULL) && name_is(p3, NULL), true);
	probe_due("after the delete of MC", "MC still found",
		  bgp_membership_lookup(bgp, "MC") != NULL, false);
	no_session_action_due("after the delete of MC");
	probe_set_running(false);

	assert(probe_setup("router bgp 65001", "neighbor 192.0.2.9 remote-as 65009") ==
	       CMD_SUCCESS);
	assert(str2sockunion("192.0.2.9", &su) == 0);
	peer = peer_lookup(bgp, &su);
	assert(peer);
	peer_membership_set(peer, mb);
	probe_due("before the delete of the peer", "the members of MB", listcount(mb->members), 1);
	assert(probe_setup("router bgp 65001", "no neighbor 192.0.2.9") == CMD_SUCCESS);
	probe_due("after the delete of the peer", "the members of MB", listcount(mb->members), 0);
	probe_end_case("membership",
		       "a deleted membership and a deleted peer leave nothing behind");
}

static struct peer *lookup(const char *address)
{
	union sockunion su;

	assert(str2sockunion(address, &su) == 0);
	return peer_lookup(bgp, &su);
}

/* The route-map name permit 10 with one match. */
static void route_map_make(const char *name, const char *match, const char *arg)
{
	struct route_map_index *index = route_map_index_get(route_map_get(name), RMAP_PERMIT, 10);

	assert(route_map_add_match(index, match, arg, RMAP_EVENT_MATCH_ADDED) ==
	       RMAP_COMPILE_SUCCESS);
}

int main(void)
{
	static const char *const lines[] = {
		"neighbor 192.0.2.2 remote-as 65002", "neighbor 192.0.2.3 remote-as 65002",
		"neighbor 192.0.2.4 remote-as 65002", "neighbor PG peer-group",
		"neighbor PG remote-as 65003",	      "neighbor 192.0.2.5 peer-group PG",
	};
	size_t i;

	cli_process_startup();
	assert(probe_setup(NULL, "router bgp 65001") == CMD_SUCCESS);
	for (i = 0; i < array_size(lines); i++)
		assert(probe_setup("router bgp 65001", lines[i]) == CMD_SUCCESS);
	bgp = bgp_get_default();
	assert(bgp);
	p2 = lookup("192.0.2.2");
	p3 = lookup("192.0.2.3");
	p4 = lookup("192.0.2.4");
	p5 = lookup("192.0.2.5");
	assert(p2 && p3 && p4 && p5);
	assert(p5->group && !p2->group && !p3->group && !p4->group);
	/* each has IPv4 unicast, the one family the cases count on */
	assert(p2->afc[AFI_IP][SAFI_UNICAST] && p3->afc[AFI_IP][SAFI_UNICAST] &&
	       p4->afc[AFI_IP][SAFI_UNICAST]);

	ma = bgp_membership_new(bgp, "MA");
	mb = bgp_membership_new(bgp, "MB");
	assert(bgp_membership_lookup(bgp, "MA") == ma);
	route_map_make("RM-MA", "peer", "MA");
	route_map_make("RS-MA", "src-peer", "MA");
	route_map_make("RM-PG", "peer", "PG");

	classic_case();
	set_case();
	match_case();
	show_clear_case();
	update_group_case();
	delete_case();

	cli_process_shutdown();
	return probe_failed();
}
