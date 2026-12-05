// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * What the commands of the address-family nodes call out to, observed
 * through the classic CLI: every command line is parsed and run by
 * cmd_execute_command() in a session that entered the instance and the
 * node, as a vty session does it. Nothing here names a handler or a
 * function behind one, so the program is the same before and after the
 * code behind a command moves.
 *
 * test_bgp_af_cli.h says what the fixture is, what each stand-in records
 * and answers, and what the stand-ins can and cannot see. The frame's own
 * cases here show the fixture and the stand-ins: each stand-in asked
 * directly, the activations of the fixture, and a flag of a neighbor in an
 * address family whose calls leave bgpd.c only where the session is
 * Established (an outbound reset seen as update_group_adjust_peer() and
 * bgp_announce_route(), a reset seen as bgp_notify_send(), and nothing for
 * an Idle session). The case files of the other groups of commands add theirs
 * (test_bgp_af_cli_<group>.c).
 */

#include <zebra.h>

#include "command.h"
#include "frrevent.h"
#include "linklist.h"
#include "printfrr.h"
#include "sockunion.h"
#include "vty.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_fsm.h"
#include "bgpd/bgp_open.h"
#include "bgpd/bgp_packet.h"
#include "bgpd/bgp_route.h"

#include "tests/bgpd/test_bgp_cli_process.h"
#include "tests/bgpd/test_bgp_af_cli.h"

static struct peer *neighbors[AF_PROBE_NEIGHBORS];
static struct peer_group *group;
static struct peer_group *labeled_group;

struct peer *af_probe_neighbor(enum af_probe_neighbor which)
{
	return neighbors[which];
}

struct peer_group *af_probe_group(void)
{
	return group;
}

struct peer_group *af_probe_labeled_group(void)
{
	return labeled_group;
}

void af_probe_session_up(struct peer *peer)
{
	peer->connection->status = Established;
	memcpy(peer->afc_nego, peer->afc, sizeof(peer->afc_nego));
}

void af_probe_session_down(struct peer *peer, enum bgp_fsm_status status)
{
	peer->connection->status = status;
	memset(peer->afc_nego, 0, sizeof(peer->afc_nego));
}

static const struct af_probe_family families[AF_PROBE_FAMILIES] = {
	[AF_PROBE_4U] = { AFI_IP, SAFI_UNICAST, "address-family ipv4 unicast" },
	[AF_PROBE_4M] = { AFI_IP, SAFI_MULTICAST, "address-family ipv4 multicast" },
	[AF_PROBE_4L] = { AFI_IP, SAFI_LABELED_UNICAST, "address-family ipv4 labeled-unicast" },
	[AF_PROBE_4V] = { AFI_IP, SAFI_MPLS_VPN, "address-family ipv4 vpn" },
	[AF_PROBE_4F] = { AFI_IP, SAFI_FLOWSPEC, "address-family ipv4 flowspec" },
	[AF_PROBE_4X] = { AFI_IP, SAFI_UNREACH, "address-family ipv4 unreachability" },
	[AF_PROBE_6U] = { AFI_IP6, SAFI_UNICAST, "address-family ipv6 unicast" },
	[AF_PROBE_6M] = { AFI_IP6, SAFI_MULTICAST, "address-family ipv6 multicast" },
	[AF_PROBE_6L] = { AFI_IP6, SAFI_LABELED_UNICAST, "address-family ipv6 labeled-unicast" },
	[AF_PROBE_6V] = { AFI_IP6, SAFI_MPLS_VPN, "address-family ipv6 vpn" },
	[AF_PROBE_6F] = { AFI_IP6, SAFI_FLOWSPEC, "address-family ipv6 flowspec" },
	[AF_PROBE_6X] = { AFI_IP6, SAFI_UNREACH, "address-family ipv6 unreachability" },
	[AF_PROBE_EVPN] = { AFI_L2VPN, SAFI_EVPN, "address-family l2vpn evpn" },
	[AF_PROBE_LS] = { AFI_BGP_LS, SAFI_BGP_LS, "address-family link-state" },
};

const struct af_probe_family *af_probe_family_of(enum af_probe_family_id family)
{
	return &families[family];
}

int af_probe_command(const char *instance, enum af_probe_family_id family, const char *line)
{
	const char *lines[2] = { families[family].enter, line };
	int results[2] = { CMD_SUCCESS, CMD_SUCCESS };

	probe_session(instance, lines, 2, results);
	probe_due(families[family].enter, "the result of the entry", results[0], CMD_SUCCESS);
	return results[1];
}

/* The counts of the stand-ins of this file during the last command. */
static struct {
	int capability_sends;
	int group_adjusts;
	int announces;
	int notify_sends;
	int route_refreshes;
	int event_adds;
} calls;

/* The records of two stand-ins whose calls do not fit the log. */
static struct af_probe_route_refresh route_refreshes[PROBE_CALLS_KEPT];
static struct af_probe_event_add event_adds[PROBE_CALLS_KEPT];

static void counts_reset(void)
{
	memset(&calls, 0, sizeof(calls));
}

void __wrap_bgp_capability_send(struct peer_connection *connection, afi_t afi, safi_t safi,
				int capability_code, int action)
{
	if (!probe_running()) {
		__real_bgp_capability_send(connection, afi, safi, capability_code, action);
		return;
	}
	calls.capability_sends++;
	probe_note_call_args("bgp_capability_send", connection->peer->bgp, (uintptr_t)connection,
			     afi, safi, capability_code, action);
}

void __wrap_update_group_adjust_peer(struct peer_af *paf)
{
	if (!probe_running()) {
		__real_update_group_adjust_peer(paf);
		return;
	}
	calls.group_adjusts++;
	probe_note_call_args("update_group_adjust_peer", paf ? paf->peer->bgp : NULL,
			     (uintptr_t)paf, 0, 0, 0, 0);
}

void __wrap_bgp_announce_route(struct peer *peer, afi_t afi, safi_t safi, bool force)
{
	if (!probe_running()) {
		__real_bgp_announce_route(peer, afi, safi, force);
		return;
	}
	calls.announces++;
	probe_note_call_args("bgp_announce_route", peer->bgp, (uintptr_t)peer, afi, safi, force, 0);
}

void __wrap_bgp_notify_send(struct peer_connection *connection, uint8_t code, uint8_t sub_code)
{
	if (!probe_running()) {
		__real_bgp_notify_send(connection, code, sub_code);
		return;
	}
	calls.notify_sends++;
	probe_note_call_args("bgp_notify_send", connection->peer->bgp, (uintptr_t)connection, code,
			     sub_code, 0, 0);
}

void __wrap_bgp_route_refresh_send(struct peer_connection *connection, afi_t afi, safi_t safi,
				   uint8_t orf_type, uint8_t when_to_refresh, int remove,
				   uint8_t subtype)
{
	if (!probe_running()) {
		__real_bgp_route_refresh_send(connection, afi, safi, orf_type, when_to_refresh,
					      remove, subtype);
		return;
	}
	if (calls.route_refreshes < PROBE_CALLS_KEPT)
		route_refreshes[calls.route_refreshes] = (struct af_probe_route_refresh){
			connection, afi, safi, orf_type, when_to_refresh, remove, subtype
		};
	calls.route_refreshes++;
	probe_note_call_args("bgp_route_refresh_send", connection->peer->bgp,
			     (uintptr_t)connection, afi, safi, orf_type, when_to_refresh);
}

void __wrap__event_add_event(const struct xref_eventsched *xref, struct event_loop *m,
			     void (*func)(struct event *), void *arg, int val, struct event **t_ptr)
{
	struct bgp *bgp = NULL;

	if (probe_running()) {
		if (func == bgp_event)
			bgp = ((struct peer_connection *)arg)->peer->bgp;
		if (calls.event_adds < PROBE_CALLS_KEPT)
			event_adds[calls.event_adds] = (struct af_probe_event_add){ func, arg,
										    val };
		calls.event_adds++;
		probe_note_call_args("_event_add_event", bgp, (uintptr_t)xref, (uintptr_t)m,
				     (uintptr_t)func, (uintptr_t)arg, val);
	}
	__real__event_add_event(xref, m, func, arg, val, t_ptr);
}

int af_probe_capability_sends(void)
{
	return calls.capability_sends;
}

int af_probe_group_adjusts(void)
{
	return calls.group_adjusts;
}

int af_probe_announces(void)
{
	return calls.announces;
}

int af_probe_notify_sends(void)
{
	return calls.notify_sends;
}

int af_probe_route_refreshes(void)
{
	return calls.route_refreshes;
}

int af_probe_event_adds(void)
{
	return calls.event_adds;
}

const struct af_probe_route_refresh *af_probe_route_refresh(int i)
{
	return i >= 0 && i < calls.route_refreshes && i < PROBE_CALLS_KEPT ? &route_refreshes[i]
									   : NULL;
}

const struct af_probe_event_add *af_probe_event_add(int i)
{
	return i >= 0 && i < calls.event_adds && i < PROBE_CALLS_KEPT ? &event_adds[i] : NULL;
}

/* Record i of the log is of callee, for the instance bgp, with a0 first. */
static const struct probe_logged *logged_due(const char *when, int i, const char *callee,
					     struct bgp *bgp, uintptr_t a0)
{
	const struct probe_logged *record = probe_logged(i);

	probe_due(when, "the record missing", record == NULL, false);
	if (!record)
		return NULL;
	probe_due(when, "another function", strcmp(record->callee, callee) != 0, false);
	/* the arguments of a record are those of its own function */
	if (strcmp(record->callee, callee) != 0)
		return NULL;
	probe_due(when, "another instance", record->bgp != bgp, false);
	probe_due(when, "another first argument", record->arg[0] != a0, false);
	return record;
}

/*
 * Each stand-in of this file asked directly: its count and its record in
 * the log. The calls of the log are counted on from the last command, so
 * each record is read at the count taken before the call.
 */
static void frame_asked_case(struct bgp *bgp)
{
	struct peer *peer = neighbors[AF_PROBE_EBGP];
	struct peer_connection *connection = peer->connection;
	struct peer_af *paf = peer_af_find(peer, AFI_IP, SAFI_MULTICAST);
	const struct af_probe_route_refresh *refresh;
	const struct af_probe_event_add *event;
	const struct probe_logged *record;
	int at;

	probe_call("the stand-ins asked directly");
	probe_due("before them", "the family of 192.0.2.2 missing", paf == NULL, false);
	counts_reset();
	probe_set_running(true);

	at = probe_calls_total();
	__wrap_bgp_capability_send(connection, AFI_IP, SAFI_MULTICAST, CAPABILITY_CODE_MP,
				   CAPABILITY_ACTION_SET);
	record = logged_due("a capability", at, "bgp_capability_send", bgp, (uintptr_t)connection);
	if (record) {
		probe_due("a capability", "another afi", record->arg[1], AFI_IP);
		probe_due("a capability", "another safi", record->arg[2], SAFI_MULTICAST);
		probe_due("a capability", "another code", record->arg[3], CAPABILITY_CODE_MP);
		probe_due("a capability", "another action", record->arg[4], CAPABILITY_ACTION_SET);
	}
	probe_due("a capability", "the number of capabilities", af_probe_capability_sends(), 1);

	at = probe_calls_total();
	__wrap_update_group_adjust_peer(paf);
	logged_due("an adjustment of the update group", at, "update_group_adjust_peer", bgp,
		   (uintptr_t)paf);
	at = probe_calls_total();
	__wrap_update_group_adjust_peer(NULL);
	logged_due("an adjustment without a family", at, "update_group_adjust_peer", NULL, 0);
	probe_due("adjustments", "the number of adjustments", af_probe_group_adjusts(), 2);

	at = probe_calls_total();
	__wrap_bgp_announce_route(peer, AFI_IP, SAFI_MULTICAST, true);
	record = logged_due("an announcement", at, "bgp_announce_route", bgp, (uintptr_t)peer);
	if (record) {
		probe_due("an announcement", "another afi", record->arg[1], AFI_IP);
		probe_due("an announcement", "another safi", record->arg[2], SAFI_MULTICAST);
		probe_due("an announcement", "another force", record->arg[3], true);
	}
	probe_due("an announcement", "the number of announcements", af_probe_announces(), 1);

	at = probe_calls_total();
	__wrap_bgp_notify_send(connection, BGP_NOTIFY_CEASE, BGP_NOTIFY_CEASE_CONFIG_CHANGE);
	record = logged_due("a notification sent", at, "bgp_notify_send", bgp,
			    (uintptr_t)connection);
	if (record) {
		probe_due("a notification sent", "another code", record->arg[1], BGP_NOTIFY_CEASE);
		probe_due("a notification sent", "another subcode", record->arg[2],
			  BGP_NOTIFY_CEASE_CONFIG_CHANGE);
	}
	probe_due("a notification sent", "the number of notifications", af_probe_notify_sends(), 1);

	/* seven arguments: the typed record keeps all of them */
	at = probe_calls_total();
	__wrap_bgp_route_refresh_send(connection, AFI_IP6, SAFI_UNICAST, 64, 1, 1, 2);
	logged_due("a route refresh", at, "bgp_route_refresh_send", bgp, (uintptr_t)connection);
	probe_due("a route refresh", "the number of route refreshes", af_probe_route_refreshes(),
		  1);
	refresh = af_probe_route_refresh(0);
	probe_due("a route refresh", "the record missing", refresh == NULL, false);
	if (refresh) {
		probe_due("a route refresh", "another session", refresh->connection != connection,
			  false);
		probe_due("a route refresh", "another afi", refresh->afi, AFI_IP6);
		probe_due("a route refresh", "another safi", refresh->safi, SAFI_UNICAST);
		probe_due("a route refresh", "another orf type", refresh->orf_type, 64);
		probe_due("a route refresh", "another time", refresh->when_to_refresh, 1);
		probe_due("a route refresh", "another removal", refresh->remove, 1);
		probe_due("a route refresh", "another subtype", refresh->subtype, 2);
	}
	probe_due("a route refresh", "a record beyond the refreshes",
		  af_probe_route_refresh(1) != NULL, false);

	/* the event is queued for real: nothing runs the queue */
	at = probe_calls_total();
	event_add_event(bm->master, bgp_event, connection, BGP_Stop, NULL);
	probe_due("an event", "the number of events", af_probe_event_adds(), 1);
	event = af_probe_event_add(0);
	probe_due("an event", "the record missing", event == NULL, false);
	if (event) {
		probe_due("an event", "another function", event->func != bgp_event, false);
		probe_due("an event", "another argument", event->arg != connection, false);
		probe_due("an event", "another value", event->val, BGP_Stop);
	}
	probe_due("an event", "a record beyond the events", af_probe_event_add(1) != NULL, false);
	/* the log keeps xref and the loop first: the function and the session follow */
	record = probe_logged(at);
	probe_due("an event in the log", "the record missing", record == NULL, false);
	if (record) {
		probe_due("an event in the log", "another function",
			  strcmp(record->callee, "_event_add_event") != 0, false);
		if (!strcmp(record->callee, "_event_add_event")) {
			probe_due("an event in the log", "another instance", record->bgp != bgp,
				  false);
			probe_due("an event in the log", "another function",
				  record->arg[2] != (uintptr_t)bgp_event, false);
			probe_due("an event in the log", "another session",
				  record->arg[3] != (uintptr_t)connection, false);
			probe_due("an event in the log", "another value", record->arg[4], BGP_Stop);
		}
	}

	probe_due("after them", "the number of calls of all stand-ins", probe_calls_total(), 7);
	/* no session of the fixture went anywhere */
	probe_due("after them", "the state of the session", connection->status, Idle);

	probe_set_running(false);
	counts_reset();
	probe_end_case("the frame", "the stand-ins asked directly");
}

/* The families a peer of the fixture is active in. */
static const enum af_probe_family_id in_core[] = {
	AF_PROBE_4U, AF_PROBE_4M, AF_PROBE_4V, AF_PROBE_4F, AF_PROBE_4X,   AF_PROBE_6U,
	AF_PROBE_6M, AF_PROBE_6V, AF_PROBE_6F, AF_PROBE_6X, AF_PROBE_EVPN,
};
static const enum af_probe_family_id in_labeled[] = { AF_PROBE_4L, AF_PROBE_6L };
static const enum af_probe_family_id in_red[] = { AF_PROBE_4U, AF_PROBE_4M, AF_PROBE_6U,
						  AF_PROBE_6M };

/* peer is active in the n families of want and in no other. */
static void activations_due(const char *name, const struct peer *peer,
			    const enum af_probe_family_id *want, size_t n)
{
	char when[128];
	bool due;
	size_t i;
	int f;

	for (f = 0; f < AF_PROBE_FAMILIES; f++) {
		due = false;
		for (i = 0; i < n; i++)
			due = due || want[i] == (enum af_probe_family_id)f;
		snprintfrr(when, sizeof(when), "%s in %s", name, families[f].enter);
		probe_due(when, "being active", peer->afc[families[f].afi][families[f].safi], due);
	}
}

/* What the commands of the fixture activated, read from the peers. */
static void frame_fixture_case(void)
{
	static const struct {
		const char *name;
		enum af_probe_neighbor which;
	} core[] = {
		{ "192.0.2.2", AF_PROBE_EBGP },	     { "192.0.2.4", AF_PROBE_IBGP },
		{ "192.0.2.3", AF_PROBE_MEMBER },    { "r1-eth0", AF_PROBE_INTERFACE },
		{ "192.0.2.130", AF_PROBE_DYNAMIC },
	};
	size_t i;

	probe_call("no command");
	for (i = 0; i < array_size(core); i++)
		activations_due(core[i].name, neighbors[core[i].which], in_core,
				array_size(in_core));
	activations_due("PG", group->conf, in_core, array_size(in_core));
	activations_due("192.0.2.5", neighbors[AF_PROBE_LABELED], in_labeled,
			array_size(in_labeled));
	activations_due("PGL", labeled_group->conf, in_labeled, array_size(in_labeled));
	activations_due("192.0.2.6", neighbors[AF_PROBE_RED_NEIGHBOR], in_red, array_size(in_red));
	probe_due("the groups", "the members of PG", listcount(group->peer), 2);
	probe_due("the groups", "the members of PGL", listcount(labeled_group->peer), 0);
	probe_end_case("the frame", "the activations of the fixture");
}

/* What a case changes of a peer in one address family and puts back. */
struct kept_af {
	uint64_t af_flags;
	uint64_t af_flags_override;
	uint8_t last_reset;
	uint32_t reset_established;
	enum bgp_fsm_status status;
};

static struct kept_af kept_of(const struct peer *peer, afi_t afi, safi_t safi)
{
	struct kept_af kept = {
		.af_flags = peer->af_flags[afi][safi],
		.af_flags_override = peer->af_flags_override[afi][safi],
		.last_reset = peer->last_reset,
		.reset_established = peer->reset_established,
		.status = peer->connection->status,
	};

	return kept;
}

static void kept_to(struct peer *peer, afi_t afi, safi_t safi, const struct kept_af *kept)
{
	peer->af_flags[afi][safi] = kept->af_flags;
	peer->af_flags_override[afi][safi] = kept->af_flags_override;
	peer->last_reset = kept->last_reset;
	peer->reset_established = kept->reset_established;
	af_probe_session_down(peer, kept->status);
}

/*
 * An outbound reset of an Established session, on the external neighbor
 * in IPv4 multicast: peer_change_action() inside bgpd.c, seen as
 * update_group_adjust_peer() of the neighbor's family and
 * bgp_announce_route() with force.
 */
static void frame_reset_out_case(struct bgp *bgp)
{
	struct peer *peer = neighbors[AF_PROBE_EBGP];
	struct kept_af kept = kept_of(peer, AFI_IP, SAFI_MULTICAST);
	struct peer_af *paf = peer_af_find(peer, AFI_IP, SAFI_MULTICAST);
	const struct probe_logged *record;

	probe_call("neighbor 192.0.2.2 next-hop-self");
	probe_due("before it", "the flag", CHECK_FLAG(kept.af_flags, PEER_FLAG_NEXTHOP_SELF), 0);
	probe_due("before it", "the family missing", paf == NULL, false);
	af_probe_session_up(peer);
	probe_due("after it", "the result",
		  af_probe_command(AF_PROBE_DEF, AF_PROBE_4M, "neighbor 192.0.2.2 next-hop-self"),
		  CMD_SUCCESS);
	probe_due("after it", "the node", probe_node(), BGP_IPV4M_NODE);
	probe_due("after it", "the flag",
		  CHECK_FLAG(peer->af_flags[AFI_IP][SAFI_MULTICAST], PEER_FLAG_NEXTHOP_SELF),
		  PEER_FLAG_NEXTHOP_SELF);
	probe_due("after it", "what the command printed being another",
		  strcmp(probe_answer(), "") != 0, false);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 2);
	logged_due("call 0", 0, "update_group_adjust_peer", bgp, (uintptr_t)paf);
	record = logged_due("call 1", 1, "bgp_announce_route", bgp, (uintptr_t)peer);
	if (record) {
		probe_due("call 1", "another afi", record->arg[1], AFI_IP);
		probe_due("call 1", "another safi", record->arg[2], SAFI_MULTICAST);
		probe_due("call 1", "another force", record->arg[3], true);
	}
	kept_to(peer, AFI_IP, SAFI_MULTICAST, &kept);
	probe_end_case("the frame", "an outbound reset of an established neighbor");
}

/*
 * A reset of an Established session, on the internal neighbor in IPv4
 * unicast: peer_change_action() and peer_notify_config_change() inside
 * bgpd.c, seen as bgp_notify_send(). The neighbor never had a session, so
 * the reset cause is written (peer_set_last_reset()).
 */
static void frame_reset_case(struct bgp *bgp)
{
	struct peer *peer = neighbors[AF_PROBE_IBGP];
	struct kept_af kept = kept_of(peer, AFI_IP, SAFI_UNICAST);
	const struct probe_logged *record;

	probe_call("neighbor 192.0.2.4 route-reflector-client");
	probe_due("before it", "the flag", CHECK_FLAG(kept.af_flags, PEER_FLAG_REFLECTOR_CLIENT),
		  0);
	probe_due("before it", "the sessions it had", peer->established, 0);
	af_probe_session_up(peer);
	probe_due("after it", "the result",
		  af_probe_command(AF_PROBE_DEF, AF_PROBE_4U,
				   "neighbor 192.0.2.4 route-reflector-client"),
		  CMD_SUCCESS);
	probe_due("after it", "the flag",
		  CHECK_FLAG(peer->af_flags[AFI_IP][SAFI_UNICAST], PEER_FLAG_REFLECTOR_CLIENT),
		  PEER_FLAG_REFLECTOR_CLIENT);
	probe_due("after it", "the reset cause", peer->last_reset, PEER_DOWN_RR_CLIENT_CHANGE);
	probe_due("after it", "what the command printed being another",
		  strcmp(probe_answer(), "") != 0, false);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 1);
	record = logged_due("call 0", 0, "bgp_notify_send", bgp, (uintptr_t)peer->connection);
	if (record) {
		probe_due("call 0", "another code", record->arg[1], BGP_NOTIFY_CEASE);
		probe_due("call 0", "another subcode", record->arg[2],
			  BGP_NOTIFY_CEASE_CONFIG_CHANGE);
	}
	kept_to(peer, AFI_IP, SAFI_UNICAST, &kept);
	probe_end_case("the frame", "a reset of an established neighbor");
}

/* The same flag on the Idle session: the flag and no call. */
static void frame_idle_case(void)
{
	struct peer *peer = neighbors[AF_PROBE_IBGP];
	struct kept_af kept = kept_of(peer, AFI_IP, SAFI_UNICAST);

	probe_call("neighbor 192.0.2.4 route-reflector-client");
	probe_due("before it", "the state of the session", kept.status, Idle);
	probe_due("after it", "the result",
		  af_probe_command(AF_PROBE_DEF, AF_PROBE_4U,
				   "neighbor 192.0.2.4 route-reflector-client"),
		  CMD_SUCCESS);
	probe_due("after it", "the flag",
		  CHECK_FLAG(peer->af_flags[AFI_IP][SAFI_UNICAST], PEER_FLAG_REFLECTOR_CLIENT),
		  PEER_FLAG_REFLECTOR_CLIENT);
	probe_due("after it", "the reset cause", peer->last_reset, kept.last_reset);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 0);
	kept_to(peer, AFI_IP, SAFI_UNICAST, &kept);
	probe_end_case("the frame", "a flag of an idle neighbor");
}

/* Lines in the session of the fixture: each has to succeed. */
static void configure_lines(struct vty *vty, const char *const *lines, size_t n)
{
	size_t i;

	for (i = 0; i < n; i++) {
		if (probe_execute(vty, lines[i]) == CMD_SUCCESS)
			continue;
		printf("%s: no success\n", lines[i]);
		exit(2);
	}
}

/*
 * The instances, the groups and the neighbors, made and activated by their
 * commands in one session that walks the nodes. Link-state is left out
 * (test_bgp_af_cli.h says why).
 */
static void configure(void)
{
	static const char *const head[] = {
		"router bgp 65001",
		"neighbor 192.0.2.2 remote-as 65002",
		"neighbor 192.0.2.4 remote-as 65001",
		"neighbor PG peer-group",
		"neighbor PG remote-as 65003",
		"neighbor 192.0.2.3 peer-group PG",
		"neighbor r1-eth0 interface remote-as external",
		"bgp listen range 192.0.2.128/25 peer-group PG",
		"neighbor 192.0.2.5 remote-as 65005",
		"neighbor PGL peer-group",
		"neighbor PGL remote-as 65005",
		"address-family ipv4 unicast",
		"no neighbor 192.0.2.5 activate",
		"no neighbor PGL activate",
		"exit-address-family",
		"address-family ipv4 labeled-unicast",
		"neighbor 192.0.2.5 activate",
		"neighbor PGL activate",
		"exit-address-family",
		"address-family ipv6 labeled-unicast",
		"neighbor 192.0.2.5 activate",
		"neighbor PGL activate",
		"exit-address-family",
	};
	/* in each of these: the four lines below, then exit-address-family */
	static const enum af_probe_family_id core[] = {
		AF_PROBE_4M, AF_PROBE_4V, AF_PROBE_4F, AF_PROBE_4X, AF_PROBE_6U,
		AF_PROBE_6M, AF_PROBE_6V, AF_PROBE_6F, AF_PROBE_6X, AF_PROBE_EVPN,
	};
	static const char *const core_lines[] = {
		"neighbor 192.0.2.2 activate", "neighbor 192.0.2.4 activate",
		"neighbor PG activate",	       "neighbor r1-eth0 activate",
		"exit-address-family",
	};
	static const char *const red[] = {
		"exit",
		"router bgp 65001 vrf RED",
		"neighbor 192.0.2.6 remote-as 65002",
		"address-family ipv4 multicast",
		"neighbor 192.0.2.6 activate",
		"exit-address-family",
		"address-family ipv6 unicast",
		"neighbor 192.0.2.6 activate",
		"exit-address-family",
		"address-family ipv6 multicast",
		"neighbor 192.0.2.6 activate",
		"exit-address-family",
	};
	struct vty *vty = vty_new();
	size_t i;

	vty->type = VTY_TERM;
	vty->node = CONFIG_NODE;
	configure_lines(vty, head, array_size(head));
	for (i = 0; i < array_size(core); i++) {
		configure_lines(vty, &families[core[i]].enter, 1);
		configure_lines(vty, core_lines, array_size(core_lines));
	}
	configure_lines(vty, red, array_size(red));
	vty_close(vty);
}

static struct peer *lookup(struct bgp *bgp, const char *address)
{
	union sockunion su;

	assert(str2sockunion(address, &su) == 0);
	return peer_lookup(bgp, &su);
}

int main(void)
{
	struct bgp *bgp, *red;
	union sockunion su;
	size_t i;

	cli_process_startup();
	probe_on_command = counts_reset;
	configure();

	bgp = bgp_get_default();
	red = bgp_lookup_by_name("RED");
	assert(bgp && red && bgp != red);
	group = peer_group_lookup(bgp, "PG");
	labeled_group = peer_group_lookup(bgp, "PGL");
	assert(group && labeled_group);

	/* the dynamic neighbor, as the acceptance of a connection makes it */
	assert(str2sockunion("192.0.2.130", &su) == 0);
	neighbors[AF_PROBE_DYNAMIC] = peer_lookup_dynamic_neighbor(bgp, &su);

	neighbors[AF_PROBE_EBGP] = lookup(bgp, "192.0.2.2");
	neighbors[AF_PROBE_IBGP] = lookup(bgp, "192.0.2.4");
	neighbors[AF_PROBE_MEMBER] = lookup(bgp, "192.0.2.3");
	neighbors[AF_PROBE_INTERFACE] = peer_lookup_by_conf_if(bgp, "r1-eth0");
	neighbors[AF_PROBE_LABELED] = lookup(bgp, "192.0.2.5");
	neighbors[AF_PROBE_RED_NEIGHBOR] = lookup(red, "192.0.2.6");
	for (i = 0; i < AF_PROBE_NEIGHBORS; i++)
		assert(neighbors[i]);
	assert(peer_dynamic_neighbor(neighbors[AF_PROBE_DYNAMIC]));
	assert(lookup(bgp, "192.0.2.130") == neighbors[AF_PROBE_DYNAMIC]);
	assert(neighbors[AF_PROBE_EBGP]->sort == BGP_PEER_EBGP);
	assert(neighbors[AF_PROBE_IBGP]->sort == BGP_PEER_IBGP);
	assert(neighbors[AF_PROBE_INTERFACE]->conf_if && !neighbors[AF_PROBE_INTERFACE]->ifp);
	assert(listcount(bgp->peer) == 6 && listcount(red->peer) == 1);
	/* the members of PG in the order of its list */
	assert(listcount(group->peer) == 2);
	assert(listgetdata(listhead(group->peer)) == neighbors[AF_PROBE_MEMBER]);
	assert(listgetdata(listtail(group->peer)) == neighbors[AF_PROBE_DYNAMIC]);
	for (i = 0; i < AF_PROBE_NEIGHBORS; i++)
		assert(neighbors[i]->connection->status == Idle);

	frame_asked_case(bgp);
	frame_fixture_case();
	frame_reset_out_case(bgp);
	frame_reset_case(bgp);
	frame_idle_case();

	/* the cases of the groups of commands, each in a file of its own */
	af_cli_cases_flags(bgp, red);
	af_cli_cases_filters(bgp, red);
	af_cli_cases_activation(bgp, red);
	af_cli_cases_networks(bgp, red);
	af_cli_cases_redistribute(bgp, red);

	cli_process_shutdown();
	return probe_failed();
}
