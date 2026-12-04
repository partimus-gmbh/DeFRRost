// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Cases of the call probe of the address-family commands (test_bgp_af_cli.c,
 * whose frame test_bgp_af_cli.h describes) for lane ff: flags of a neighbor
 * in an address family (part ff1: the helper of the flag commands, upa and
 * accept-own). The frame's own cases already give next-hop-self (an
 * outbound reset) and route-reflector-client (a reset, and an Idle
 * session) through the helper.
 *
 * What a case compares: the result, the bytes the command printed, the
 * number of calls of all stand-ins, each call in its order with its
 * function, its instance and the arguments named at the case, and of the
 * peers it names the flags and the override of the family, the reset
 * cause and the cached sort (peer->sort). A case sets the start it needs
 * by hand (flags, the state of the session, the capability of a route
 * refresh, a cached sort that is not the computed one) and puts back what
 * it compares and what the command writes.
 *
 * The refused cases run on an Established session: a flag written before
 * the refusal would show as a call. Their cached sort is set to the other
 * one before the command: peer_af_flag_modify() computes the sort before
 * it refuses (peer_sort(), bgpd.c), so the sort after the command is the
 * computed one, taken from the fixture (192.0.2.2 and PG are external,
 * 192.0.2.4 internal), and the answer is the one of the computed sort.
 *
 * Not seen: a call inside bgpd.c of a function of bgpd.c
 * (peer_change_action(), peer_notify_config_change()), seen by what they
 * call in other files.
 */

#include <zebra.h>

#include "bgpd/bgpd.h"

#include "tests/bgpd/test_bgp_af_cli.h"
#include "tests/bgpd/test_bgp_af_cli_flags.h"

#define FLAGS_NOT_INTERNAL "% Invalid command. Not an internal neighbor\n"
#define FLAGS_NO_RPAS	   "% remove-private-AS cannot be configured for IBGP peers\n"
#define FLAGS_NO_OVERRIDE  "% as-override cannot be configured for IBGP peers\n"

void __wrap_bgp_clear_adj_in(struct peer *peer, afi_t afi, safi_t safi)
{
	if (!probe_running()) {
		__real_bgp_clear_adj_in(peer, afi, safi);
		return;
	}
	probe_note_call_args("bgp_clear_adj_in", peer->bgp, (uintptr_t)peer, afi, safi, 0, 0);
}

/* What a case changes of a peer in one address family and puts back. */
struct flags_kept {
	struct peer *peer;
	afi_t afi;
	safi_t safi;
	uint64_t af_flags;
	uint64_t af_flags_override;
	uint8_t last_reset;
	uint32_t reset_established;
	enum bgp_fsm_status status;
	uint64_t cap;
	enum bgp_peer_sort sort;
};

static struct flags_kept flags_kept_of(struct peer *peer, afi_t afi, safi_t safi)
{
	struct flags_kept kept = {
		.peer = peer,
		.afi = afi,
		.safi = safi,
		.af_flags = peer->af_flags[afi][safi],
		.af_flags_override = peer->af_flags_override[afi][safi],
		.last_reset = peer->last_reset,
		.reset_established = peer->reset_established,
		.status = peer->connection->status,
		.cap = peer->cap,
		.sort = peer->sort,
	};

	return kept;
}

static void flags_kept_to(const struct flags_kept *kept)
{
	struct peer *peer = kept->peer;

	peer->af_flags[kept->afi][kept->safi] = kept->af_flags;
	peer->af_flags_override[kept->afi][kept->safi] = kept->af_flags_override;
	peer->last_reset = kept->last_reset;
	peer->reset_established = kept->reset_established;
	peer->connection->status = kept->status;
	peer->cap = kept->cap;
	peer->sort = kept->sort;
}

/* Record i of the log is a call of callee in bgp with a0 first. */
static const struct probe_logged *flags_logged_due(const char *when, int i, const char *callee,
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

static void flags_answer_due(const char *want)
{
	probe_due("after it", "what the command printed being another",
		  strcmp(probe_answer(), want) != 0, false);
}

/* Records i and i + 1: the outbound reset of peer in afi and safi. */
static void flags_reset_out_due(int i, struct peer *peer, afi_t afi, safi_t safi)
{
	const struct probe_logged *record;

	flags_logged_due("the adjustment", i, "update_group_adjust_peer", peer->bgp,
			 (uintptr_t)peer_af_find(peer, afi, safi));
	record = flags_logged_due("the announcement", i + 1, "bgp_announce_route", peer->bgp,
				  (uintptr_t)peer);
	if (record) {
		probe_due("the announcement", "another afi", record->arg[1], afi);
		probe_due("the announcement", "another safi", record->arg[2], safi);
		probe_due("the announcement", "another force", record->arg[3], true);
	}
}

/* Record i: the notification of a change of the configuration to peer. */
static void flags_notify_due(int i, struct peer *peer)
{
	const struct probe_logged *record;

	record = flags_logged_due("the notification", i, "bgp_notify_send", peer->bgp,
				  (uintptr_t)peer->connection);
	if (record) {
		probe_due("the notification", "another code", record->arg[1], BGP_NOTIFY_CEASE);
		probe_due("the notification", "another subcode", record->arg[2],
			  BGP_NOTIFY_CEASE_CONFIG_CHANGE);
	}
}

/*
 * A refusal by the sort: the cached sort set to stale first, the session
 * Established. Due: the result, the text, no call, the flags and the
 * override of the family as they were, the computed sort cached.
 */
static void flags_refused_case(const char *start, struct peer *peer, enum af_probe_family_id family,
			       const char *line, enum bgp_peer_sort stale,
			       enum bgp_peer_sort computed, const char *text)
{
	const struct af_probe_family *fam = af_probe_family_of(family);
	struct flags_kept kept = flags_kept_of(peer, fam->afi, fam->safi);

	probe_call(line);
	probe_due("before it", "the stale sort being the computed one", stale == computed, false);
	peer->sort = stale;
	peer->connection->status = Established;
	probe_due("after it", "the result", af_probe_command(AF_PROBE_DEF, family, line),
		  CMD_WARNING_CONFIG_FAILED);
	flags_answer_due(text);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 0);
	probe_due("after it", "the flags", peer->af_flags[fam->afi][fam->safi], kept.af_flags);
	probe_due("after it", "the override", peer->af_flags_override[fam->afi][fam->safi],
		  kept.af_flags_override);
	probe_due("after it", "the reset cause", peer->last_reset, kept.last_reset);
	probe_due("after it", "the cached sort", peer->sort, computed);
	flags_kept_to(&kept);
	probe_end_case("flags", start);
}

static void flags_refused_cases(void)
{
	struct peer *ebgp = af_probe_neighbor(AF_PROBE_EBGP);
	struct peer *ibgp = af_probe_neighbor(AF_PROBE_IBGP);
	struct peer *pg = af_probe_group()->conf;

	flags_refused_case("route-reflector-client of an external neighbor cached as internal",
			   ebgp, AF_PROBE_4U, "neighbor 192.0.2.2 route-reflector-client",
			   BGP_PEER_IBGP, BGP_PEER_EBGP, FLAGS_NOT_INTERNAL);
	flags_refused_case("route-reflector-client removed from an external neighbor", ebgp,
			   AF_PROBE_4U, "no neighbor 192.0.2.2 route-reflector-client",
			   BGP_PEER_IBGP, BGP_PEER_EBGP, FLAGS_NOT_INTERNAL);
	flags_refused_case("route-reflector-client of the group cached as internal", pg,
			   AF_PROBE_4U, "neighbor PG route-reflector-client", BGP_PEER_IBGP,
			   BGP_PEER_EBGP, FLAGS_NOT_INTERNAL);
	flags_refused_case("remove-private-AS of an internal neighbor cached as external", ibgp,
			   AF_PROBE_4U, "neighbor 192.0.2.4 remove-private-AS", BGP_PEER_EBGP,
			   BGP_PEER_IBGP, FLAGS_NO_RPAS);
	flags_refused_case("remove-private-AS removed from an internal neighbor", ibgp,
			   AF_PROBE_4U, "no neighbor 192.0.2.4 remove-private-AS", BGP_PEER_EBGP,
			   BGP_PEER_IBGP, FLAGS_NO_RPAS);
	flags_refused_case("as-override of an internal neighbor cached as external", ibgp,
			   AF_PROBE_4M, "neighbor 192.0.2.4 as-override", BGP_PEER_EBGP,
			   BGP_PEER_IBGP, FLAGS_NO_OVERRIDE);
	flags_refused_case("as-override removed from an internal neighbor", ibgp, AF_PROBE_4M,
			   "no neighbor 192.0.2.4 as-override", BGP_PEER_EBGP, BGP_PEER_IBGP,
			   FLAGS_NO_OVERRIDE);
}

/*
 * Accepted by the computed sort where the cached one would refuse: the
 * flag set, the computed sort cached. The session is Idle: no call.
 */
static void flags_accepted_case(const char *start, struct peer *peer, const char *line,
				uint64_t flag, enum bgp_peer_sort stale,
				enum bgp_peer_sort computed)
{
	struct flags_kept kept = flags_kept_of(peer, AFI_IP, SAFI_UNICAST);

	probe_call(line);
	probe_due("before it", "the flag", CHECK_FLAG(kept.af_flags, flag), 0);
	probe_due("before it", "the state of the session", kept.status, Idle);
	peer->sort = stale;
	probe_due("after it", "the result", af_probe_command(AF_PROBE_DEF, AF_PROBE_4U, line),
		  CMD_SUCCESS);
	flags_answer_due("");
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 0);
	probe_due("after it", "the flag", CHECK_FLAG(peer->af_flags[AFI_IP][SAFI_UNICAST], flag),
		  flag);
	probe_due("after it", "the cached sort", peer->sort, computed);
	flags_kept_to(&kept);
	probe_end_case("flags", start);
}

static void flags_accepted_cases(void)
{
	flags_accepted_case("route-reflector-client of an internal neighbor cached as external",
			    af_probe_neighbor(AF_PROBE_IBGP),
			    "neighbor 192.0.2.4 route-reflector-client",
			    PEER_FLAG_REFLECTOR_CLIENT, BGP_PEER_EBGP, BGP_PEER_IBGP);
	flags_accepted_case("as-override of an external neighbor cached as internal",
			    af_probe_neighbor(AF_PROBE_EBGP), "neighbor 192.0.2.2 as-override",
			    PEER_FLAG_AS_OVERRIDE, BGP_PEER_IBGP, BGP_PEER_EBGP);
}

/*
 * upa, a moved handler, on an Established session: an outbound reset of
 * the neighbor in its family. In the default instance a set, in RED a
 * removal of the flag that was set.
 */
static void flags_upa_case(const char *start, const char *instance, struct peer *peer,
			   const char *line, bool set)
{
	struct flags_kept kept = flags_kept_of(peer, AFI_IP, SAFI_UNICAST);

	probe_call(line);
	probe_due("before it", "the family missing",
		  peer_af_find(peer, AFI_IP, SAFI_UNICAST) == NULL, false);
	if (set)
		UNSET_FLAG(peer->af_flags[AFI_IP][SAFI_UNICAST], PEER_FLAG_UPA);
	else
		SET_FLAG(peer->af_flags[AFI_IP][SAFI_UNICAST], PEER_FLAG_UPA);
	peer->connection->status = Established;
	probe_due("after it", "the result", af_probe_command(instance, AF_PROBE_4U, line),
		  CMD_SUCCESS);
	flags_answer_due("");
	probe_due("after it", "the flag",
		  CHECK_FLAG(peer->af_flags[AFI_IP][SAFI_UNICAST], PEER_FLAG_UPA),
		  set ? PEER_FLAG_UPA : 0);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 2);
	probe_due("after it", "the number of adjustments", af_probe_group_adjusts(), 1);
	probe_due("after it", "the number of announcements", af_probe_announces(), 1);
	flags_reset_out_due(0, peer, AFI_IP, SAFI_UNICAST);
	flags_kept_to(&kept);
	probe_end_case("flags", start);
}

/*
 * accept-own, a moved handler, on an Established session in IPv4 vpn: a
 * reset of the session, seen as the notification. No reset cause is
 * written for this flag.
 */
static void flags_accept_own_case(void)
{
	struct peer *peer = af_probe_neighbor(AF_PROBE_IBGP);
	struct flags_kept kept = flags_kept_of(peer, AFI_IP, SAFI_MPLS_VPN);

	probe_call("neighbor 192.0.2.4 accept-own");
	probe_due("before it", "the flag", CHECK_FLAG(kept.af_flags, PEER_FLAG_ACCEPT_OWN), 0);
	peer->connection->status = Established;
	probe_due("after it", "the result",
		  af_probe_command(AF_PROBE_DEF, AF_PROBE_4V, "neighbor 192.0.2.4 accept-own"),
		  CMD_SUCCESS);
	flags_answer_due("");
	probe_due("after it", "the flag",
		  CHECK_FLAG(peer->af_flags[AFI_IP][SAFI_MPLS_VPN], PEER_FLAG_ACCEPT_OWN),
		  PEER_FLAG_ACCEPT_OWN);
	probe_due("after it", "the reset cause", peer->last_reset, kept.last_reset);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 1);
	probe_due("after it", "the number of notifications sent", af_probe_notify_sends(), 1);
	flags_notify_due(0, peer);
	flags_kept_to(&kept);
	probe_end_case("flags", "accept-own on a session");
}

/*
 * soft-reconfiguration on an Established session: the removal clears the
 * Adj-RIB-In (bgp_clear_adj_in(), nothing else needs it in the program),
 * the set asks for a route refresh when the peer can refresh.
 */
static void flags_soft_reconfiguration_cases(void)
{
	struct peer *peer = af_probe_neighbor(AF_PROBE_EBGP);
	struct flags_kept kept = flags_kept_of(peer, AFI_IP, SAFI_UNICAST);
	const struct af_probe_route_refresh *refresh;
	const struct probe_logged *record;

	probe_call("no neighbor 192.0.2.2 soft-reconfiguration inbound");
	SET_FLAG(peer->af_flags[AFI_IP][SAFI_UNICAST], PEER_FLAG_SOFT_RECONFIG);
	peer->connection->status = Established;
	probe_due("after it", "the result",
		  af_probe_command(AF_PROBE_DEF, AF_PROBE_4U,
				   "no neighbor 192.0.2.2 soft-reconfiguration inbound"),
		  CMD_SUCCESS);
	flags_answer_due("");
	probe_due("after it", "the flag",
		  CHECK_FLAG(peer->af_flags[AFI_IP][SAFI_UNICAST], PEER_FLAG_SOFT_RECONFIG), 0);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 1);
	record = flags_logged_due("the clear", 0, "bgp_clear_adj_in", peer->bgp, (uintptr_t)peer);
	if (record) {
		probe_due("the clear", "another afi", record->arg[1], AFI_IP);
		probe_due("the clear", "another safi", record->arg[2], SAFI_UNICAST);
	}
	flags_kept_to(&kept);
	probe_end_case("flags", "soft-reconfiguration removed on a session");

	probe_call("neighbor 192.0.2.2 soft-reconfiguration inbound");
	probe_due("before it", "the flag", CHECK_FLAG(kept.af_flags, PEER_FLAG_SOFT_RECONFIG), 0);
	peer->connection->status = Established;
	SET_FLAG(peer->cap, PEER_CAP_REFRESH_RCV);
	probe_due("after it", "the result",
		  af_probe_command(AF_PROBE_DEF, AF_PROBE_4U,
				   "neighbor 192.0.2.2 soft-reconfiguration inbound"),
		  CMD_SUCCESS);
	flags_answer_due("");
	probe_due("after it", "the flag",
		  CHECK_FLAG(peer->af_flags[AFI_IP][SAFI_UNICAST], PEER_FLAG_SOFT_RECONFIG),
		  PEER_FLAG_SOFT_RECONFIG);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 1);
	probe_due("after it", "the number of route refreshes", af_probe_route_refreshes(), 1);
	refresh = af_probe_route_refresh(0);
	probe_due("the refresh", "the record missing", refresh == NULL, false);
	if (refresh) {
		probe_due("the refresh", "another session",
			  refresh->connection != peer->connection, false);
		probe_due("the refresh", "another afi", refresh->afi, AFI_IP);
		probe_due("the refresh", "another safi", refresh->safi, SAFI_UNICAST);
		probe_due("the refresh", "another orf type", refresh->orf_type, 0);
		probe_due("the refresh", "another when", refresh->when_to_refresh, 0);
		probe_due("the refresh", "another remove", refresh->remove, 0);
		probe_due("the refresh", "another subtype", refresh->subtype,
			  BGP_ROUTE_REFRESH_NORMAL);
	}
	flags_kept_to(&kept);
	probe_end_case("flags", "soft-reconfiguration set on a session that can refresh");
}

/*
 * route-server-client on an Established session, set and removed: the
 * flag with PEER_FLAG_NEXTHOP_UNCHANGED, the reset cause of the flag and a
 * reset of the session.
 */
static void flags_route_server_client_case(const char *line, bool set)
{
	struct peer *peer = af_probe_neighbor(AF_PROBE_EBGP);
	struct flags_kept kept = flags_kept_of(peer, AFI_IP, SAFI_UNICAST);
	uint64_t both = PEER_FLAG_RSERVER_CLIENT | PEER_FLAG_NEXTHOP_UNCHANGED;

	probe_call(line);
	probe_due("before it", "the flags", CHECK_FLAG(kept.af_flags, both), 0);
	if (!set)
		SET_FLAG(peer->af_flags[AFI_IP][SAFI_UNICAST], both);
	peer->connection->status = Established;
	probe_due("after it", "the result", af_probe_command(AF_PROBE_DEF, AF_PROBE_4U, line),
		  CMD_SUCCESS);
	flags_answer_due("");
	probe_due("after it", "the flags", CHECK_FLAG(peer->af_flags[AFI_IP][SAFI_UNICAST], both),
		  set ? both : 0);
	probe_due("after it", "the reset cause", peer->last_reset, PEER_DOWN_RS_CLIENT_CHANGE);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 1);
	flags_notify_due(0, peer);
	flags_kept_to(&kept);
	probe_end_case("flags", set ? "route-server-client set on a session"
				    : "route-server-client removed on a session");
}

/*
 * A flag of the group PG in IPv4 multicast: the conf and both members take
 * it, the Established member 192.0.2.3 gets an outbound reset, the Idle
 * dynamic member 192.0.2.130 none.
 */
static void flags_group_case(void)
{
	struct peer *conf = af_probe_group()->conf;
	struct peer *member = af_probe_neighbor(AF_PROBE_MEMBER);
	struct peer *dynamic = af_probe_neighbor(AF_PROBE_DYNAMIC);
	struct flags_kept kept_conf = flags_kept_of(conf, AFI_IP, SAFI_MULTICAST);
	struct flags_kept kept_member = flags_kept_of(member, AFI_IP, SAFI_MULTICAST);
	struct flags_kept kept_dynamic = flags_kept_of(dynamic, AFI_IP, SAFI_MULTICAST);
	uint64_t flag = PEER_FLAG_NEXTHOP_SELF;

	probe_call("neighbor PG next-hop-self");
	probe_due("before it", "the flag of the group", CHECK_FLAG(kept_conf.af_flags, flag), 0);
	probe_due("before it", "the flag of the member", CHECK_FLAG(kept_member.af_flags, flag), 0);
	probe_due("before it", "the flag of the dynamic member",
		  CHECK_FLAG(kept_dynamic.af_flags, flag), 0);
	probe_due("before it", "the state of the dynamic member", kept_dynamic.status, Idle);
	member->connection->status = Established;
	probe_due("after it", "the result",
		  af_probe_command(AF_PROBE_DEF, AF_PROBE_4M, "neighbor PG next-hop-self"),
		  CMD_SUCCESS);
	flags_answer_due("");
	probe_due("after it", "the flag of the group",
		  CHECK_FLAG(conf->af_flags[AFI_IP][SAFI_MULTICAST], flag), flag);
	probe_due("after it", "the flag of the member",
		  CHECK_FLAG(member->af_flags[AFI_IP][SAFI_MULTICAST], flag), flag);
	probe_due("after it", "the flag of the dynamic member",
		  CHECK_FLAG(dynamic->af_flags[AFI_IP][SAFI_MULTICAST], flag), flag);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 2);
	flags_reset_out_due(0, member, AFI_IP, SAFI_MULTICAST);
	flags_kept_to(&kept_dynamic);
	flags_kept_to(&kept_member);
	flags_kept_to(&kept_conf);
	probe_end_case("flags", "next-hop-self of the group with a member on a session");
}

void af_cli_cases_flags(struct bgp *bgp, struct bgp *red)
{
	flags_refused_cases();
	flags_accepted_cases();
	flags_upa_case("upa set on a session", AF_PROBE_DEF, af_probe_neighbor(AF_PROBE_EBGP),
		       "neighbor 192.0.2.2 upa", true);
	flags_upa_case("upa removed on a session in RED", AF_PROBE_RED,
		       af_probe_neighbor(AF_PROBE_RED_NEIGHBOR), "no neighbor 192.0.2.6 upa",
		       false);
	flags_accept_own_case();
	flags_soft_reconfiguration_cases();
	flags_route_server_client_case("neighbor 192.0.2.2 route-server-client", true);
	flags_route_server_client_case("no neighbor 192.0.2.2 route-server-client", false);
	flags_group_case();
}
