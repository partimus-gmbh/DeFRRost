// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Cases of the call probe of the address-family commands (test_bgp_af_cli.c,
 * whose frame test_bgp_af_cli.h describes) for flags of a neighbor
 * in an address family (the helper of the flag commands, upa and
 * accept-own; capability orf prefix-list, attribute-unchanged,
 * encapsulation-srv6 in the unicast nodes and addpath-rx-paths-limit, with
 * the flags and the limit of paths a peer holds AT each call of a stand-in,
 * and the limit after the command). The frame's own cases already give
 * next-hop-self (an outbound reset) and route-reflector-client (a reset,
 * and an Idle session) through the helper.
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

#include "printfrr.h"

#include "bgpd/bgp_open.h"
#include "bgpd/bgpd.h"

#include "tests/bgpd/test_bgp_af_cli.h"
#include "tests/bgpd/test_bgp_af_cli_flags.h"
#include "tests/bgpd/test_bgp_cli_probe.h"

#define FLAGS_NOT_INTERNAL   "% Invalid command. Not an internal neighbor\n"
#define FLAGS_NO_RPAS	     "% remove-private-AS cannot be configured for IBGP peers\n"
#define FLAGS_NO_OVERRIDE    "% as-override cannot be configured for IBGP peers\n"
#define FLAGS_UNKNOWN	     "% Specify remote-as or peer-group commands first\n"
#define FLAGS_DYNAMIC	     "% Operation not allowed on a dynamic neighbor\n"
#define FLAGS_NOT_CONFIGURED "% Peer is not configured.\n"
#define FLAGS_CONFIGURED     "% Peer is already configured, unset it first.\n"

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
	struct addpath_paths_limit limit;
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
		.limit = peer->addpath_paths_limit[afi][safi],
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
	peer->addpath_paths_limit[kept->afi][kept->safi] = kept->limit;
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

/*
 * What a peer holds AT each call of a stand-in during the
 * command (probe_at_call): its flags and its limit of paths in one
 * family, so that a case sees which flag call came first and what was
 * written before a capability was sent.
 */
#define FLAGS_AT_CALLS 8
static struct {
	struct peer *peer;
	afi_t afi;
	safi_t safi;
	int n;
	uint64_t flags[FLAGS_AT_CALLS];
	uint16_t limit[FLAGS_AT_CALLS];
} flags_at;

static void flags_at_call(const char *callee, struct bgp *bgp)
{
	if (flags_at.n < FLAGS_AT_CALLS) {
		flags_at.flags[flags_at.n] = flags_at.peer->af_flags[flags_at.afi][flags_at.safi];
		flags_at.limit[flags_at.n] =
			flags_at.peer->addpath_paths_limit[flags_at.afi][flags_at.safi].send;
	}
	flags_at.n++;
}

static void flags_watch(struct peer *peer, afi_t afi, safi_t safi)
{
	memset(&flags_at, 0, sizeof(flags_at));
	flags_at.peer = peer;
	flags_at.afi = afi;
	flags_at.safi = safi;
	probe_at_call = flags_at_call;
}

static void flags_unwatch(void)
{
	probe_at_call = NULL;
}

/* At call i the watched peer held want of the flags in mask. */
static void flags_at_flags_due(int i, uint64_t mask, uint64_t want)
{
	probe_due("at a call", "the call not seen", i < flags_at.n && i < FLAGS_AT_CALLS, true);
	if (i < flags_at.n && i < FLAGS_AT_CALLS)
		probe_due("at a call", "the flags", flags_at.flags[i] & mask, want);
}

/* At call i the watched peer held the limit want. */
static void flags_at_limit_due(int i, uint16_t want)
{
	probe_due("at a call", "the call not seen", i < flags_at.n && i < FLAGS_AT_CALLS, true);
	if (i < flags_at.n && i < FLAGS_AT_CALLS)
		probe_due("at a call", "the limit", flags_at.limit[i], want);
}

/* Record i: bgp_capability_send() for peer's session with these values. */
static void flags_capability_due(int i, struct peer *peer, afi_t afi, safi_t safi, int code,
				 int action)
{
	const struct probe_logged *record;

	record = flags_logged_due("the capability", i, "bgp_capability_send", peer->bgp,
				  (uintptr_t)peer->connection);
	if (record) {
		probe_due("the capability", "another afi", record->arg[1], afi);
		probe_due("the capability", "another safi", record->arg[2], safi);
		probe_due("the capability", "another code", record->arg[3], code);
		probe_due("the capability", "another action", record->arg[4], action);
	}
}

/*
 * A command that the lookup of the neighbor refuses: the text, the code,
 * no call. The flags and the limit of 192.0.2.2 in the family stay (the
 * lookup is by the text, a setter that wrote anyway would write there only
 * if it used another neighbor, which the counts show).
 */
static void flags_lookup_refused_case(const char *start, enum af_probe_family_id family,
				      const char *line, const char *text)
{
	const struct af_probe_family *fam = af_probe_family_of(family);
	struct peer *peer = af_probe_neighbor(AF_PROBE_EBGP);
	struct flags_kept kept = flags_kept_of(peer, fam->afi, fam->safi);

	probe_call(line);
	probe_due("after it", "the result", af_probe_command(AF_PROBE_DEF, family, line),
		  CMD_WARNING_CONFIG_FAILED);
	flags_answer_due(text);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 0);
	probe_due("after it", "the flags of 192.0.2.2", peer->af_flags[fam->afi][fam->safi],
		  kept.af_flags);
	flags_kept_to(&kept);
	probe_end_case("flags", start);
}

#define FLAGS_ORF (PEER_FLAG_ORF_PREFIX_SM | PEER_FLAG_ORF_PREFIX_RM)

/*
 * capability orf prefix-list on 192.0.2.2 in IPv4 unicast, Established.
 * Due: a notification for each flag call that changes its flag (a reset,
 * none with the dynamic capability both ways), with the flags of the
 * steps before it at the call, then the capability, with the flags of
 * every step at the call. notified[] are the ORF flags at each
 * notification. The reset cause is written by each flag call that changes
 * its flag, also with the dynamic capability.
 *
 * `both` is two flag calls joined by `|` in the classic handler, whose
 * order C leaves to the compiler: due here is the send flag first, as
 * written. The run on the classic code says which order the build has.
 */
static void flags_orf_case(const char *start, const char *line, uint64_t before, bool dynamic,
			   const uint64_t *notified, int n, uint64_t after, int action, bool cause)
{
	struct peer *peer = af_probe_neighbor(AF_PROBE_EBGP);
	struct flags_kept kept = flags_kept_of(peer, AFI_IP, SAFI_UNICAST);
	int i;

	probe_call(line);
	probe_due("before it", "the reset cause", kept.last_reset == PEER_DOWN_CAPABILITY_CHANGE,
		  false);
	UNSET_FLAG(peer->af_flags[AFI_IP][SAFI_UNICAST], FLAGS_ORF);
	SET_FLAG(peer->af_flags[AFI_IP][SAFI_UNICAST], before);
	peer->connection->status = Established;
	if (dynamic)
		SET_FLAG(peer->cap, PEER_CAP_DYNAMIC_RCV | PEER_CAP_DYNAMIC_ADV);
	flags_watch(peer, AFI_IP, SAFI_UNICAST);
	probe_due("after it", "the result", af_probe_command(AF_PROBE_DEF, AF_PROBE_4U, line),
		  CMD_SUCCESS);
	flags_unwatch();
	flags_answer_due("");
	probe_due("after it", "the flags", peer->af_flags[AFI_IP][SAFI_UNICAST] & FLAGS_ORF, after);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), n + 1);
	for (i = 0; i < n; i++) {
		flags_notify_due(i, peer);
		flags_at_flags_due(i, FLAGS_ORF, notified[i]);
	}
	flags_capability_due(n, peer, AFI_IP, SAFI_UNICAST, CAPABILITY_CODE_ORF, action);
	flags_at_flags_due(n, FLAGS_ORF, after);
	probe_due("after it", "the reset cause", peer->last_reset,
		  cause ? PEER_DOWN_CAPABILITY_CHANGE : kept.last_reset);
	flags_kept_to(&kept);
	probe_end_case("flags", start);
}

static void flags_orf_cases(void)
{
	static const uint64_t sent[] = { PEER_FLAG_ORF_PREFIX_SM };
	static const uint64_t both[] = { PEER_FLAG_ORF_PREFIX_SM, FLAGS_ORF };
	static const uint64_t none[] = { PEER_FLAG_ORF_PREFIX_RM, 0 };

	flags_orf_case("orf send set on a session",
		       "neighbor 192.0.2.2 capability orf prefix-list send", 0, false, sent, 1,
		       PEER_FLAG_ORF_PREFIX_SM, CAPABILITY_ACTION_SET, true);
	flags_orf_case("orf both set on a session",
		       "neighbor 192.0.2.2 capability orf prefix-list both", 0, false, both, 2,
		       FLAGS_ORF, CAPABILITY_ACTION_SET, true);
	flags_orf_case("orf both removed on a session",
		       "no neighbor 192.0.2.2 capability orf prefix-list both", FLAGS_ORF, false,
		       none, 2, 0, CAPABILITY_ACTION_UNSET, true);
	flags_orf_case("orf both set again on a session",
		       "neighbor 192.0.2.2 capability orf prefix-list both", FLAGS_ORF, false,
		       NULL, 0, FLAGS_ORF, CAPABILITY_ACTION_SET, false);
	flags_orf_case("orf receive removed on a session with the dynamic capability",
		       "no neighbor 192.0.2.2 capability orf prefix-list receive", FLAGS_ORF, true,
		       NULL, 0, PEER_FLAG_ORF_PREFIX_SM, CAPABILITY_ACTION_UNSET, true);
	flags_lookup_refused_case("orf of an unknown neighbor", AF_PROBE_4U,
				  "neighbor 192.0.2.9 capability orf prefix-list send",
				  FLAGS_UNKNOWN);
	flags_lookup_refused_case("orf of the dynamic neighbor", AF_PROBE_4U,
				  "no neighbor 192.0.2.130 capability orf prefix-list both",
				  FLAGS_DYNAMIC);
}

/*
 * capability orf prefix-list both of the group PG in IPv4 multicast, its
 * members Idle: the conf and both members take the flags, no reset, and
 * the capability is sent for the session of the group's conf (not for the
 * members).
 */
static void flags_orf_group_case(void)
{
	struct peer *conf = af_probe_group()->conf;
	struct peer *member = af_probe_neighbor(AF_PROBE_MEMBER);
	struct peer *dynamic = af_probe_neighbor(AF_PROBE_DYNAMIC);
	struct flags_kept kept_conf = flags_kept_of(conf, AFI_IP, SAFI_MULTICAST);
	struct flags_kept kept_member = flags_kept_of(member, AFI_IP, SAFI_MULTICAST);
	struct flags_kept kept_dynamic = flags_kept_of(dynamic, AFI_IP, SAFI_MULTICAST);
	const char *line = "neighbor PG capability orf prefix-list both";

	probe_call(line);
	probe_due("before it", "the flags of the group", CHECK_FLAG(kept_conf.af_flags, FLAGS_ORF),
		  0);
	probe_due("before it", "the flags of the member",
		  CHECK_FLAG(kept_member.af_flags, FLAGS_ORF), 0);
	probe_due("before it", "the state of the member", kept_member.status, Idle);
	probe_due("before it", "the state of the dynamic member", kept_dynamic.status, Idle);
	flags_watch(conf, AFI_IP, SAFI_MULTICAST);
	probe_due("after it", "the result", af_probe_command(AF_PROBE_DEF, AF_PROBE_4M, line),
		  CMD_SUCCESS);
	flags_unwatch();
	flags_answer_due("");
	probe_due("after it", "the flags of the group",
		  conf->af_flags[AFI_IP][SAFI_MULTICAST] & FLAGS_ORF, FLAGS_ORF);
	probe_due("after it", "the flags of the member",
		  member->af_flags[AFI_IP][SAFI_MULTICAST] & FLAGS_ORF, FLAGS_ORF);
	probe_due("after it", "the flags of the dynamic member",
		  dynamic->af_flags[AFI_IP][SAFI_MULTICAST] & FLAGS_ORF, FLAGS_ORF);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 1);
	flags_capability_due(0, conf, AFI_IP, SAFI_MULTICAST, CAPABILITY_CODE_ORF,
			     CAPABILITY_ACTION_SET);
	flags_at_flags_due(0, FLAGS_ORF, FLAGS_ORF);
	flags_kept_to(&kept_dynamic);
	flags_kept_to(&kept_member);
	flags_kept_to(&kept_conf);
	probe_end_case("flags", "orf both of the group");
}

/*
 * addpath-rx-paths-limit on 192.0.2.2 in IPv4 unicast, Established. The
 * flag's change type is none: no reset. The set writes the limit and sends
 * the capability once, with the limit written at the call; given again
 * with another limit (the flag in place) it does the same. The removal,
 * with any limit typed, writes 0 and sends the capability withdrawn and
 * then sent, 0 at both calls.
 */
static void flags_paths_limit_cases(void)
{
	struct peer *peer = af_probe_neighbor(AF_PROBE_EBGP);
	struct flags_kept kept = flags_kept_of(peer, AFI_IP, SAFI_UNICAST);
	uint64_t flag = PEER_FLAG_ADDPATH_RX_PATHS_LIMIT;
	static const uint16_t limits[] = { 5, 7 };
	char line[64];
	int i;

	probe_call("neighbor 192.0.2.2 addpath-rx-paths-limit 5, then 7");
	probe_due("before it", "the flag", CHECK_FLAG(kept.af_flags, flag), 0);
	probe_due("before it", "the limit", kept.limit.send, 0);
	peer->connection->status = Established;
	for (i = 0; i < 2; i++) {
		snprintfrr(line, sizeof(line), "neighbor 192.0.2.2 addpath-rx-paths-limit %u",
			   (unsigned int)limits[i]);
		flags_watch(peer, AFI_IP, SAFI_UNICAST);
		probe_due("after it", "the result",
			  af_probe_command(AF_PROBE_DEF, AF_PROBE_4U, line), CMD_SUCCESS);
		flags_unwatch();
		flags_answer_due("");
		probe_due("after it", "the flag",
			  CHECK_FLAG(peer->af_flags[AFI_IP][SAFI_UNICAST], flag), flag);
		probe_due("after it", "the limit",
			  peer->addpath_paths_limit[AFI_IP][SAFI_UNICAST].send, limits[i]);
		probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(),
			  1);
		flags_capability_due(0, peer, AFI_IP, SAFI_UNICAST, CAPABILITY_CODE_PATHS_LIMIT,
				     CAPABILITY_ACTION_SET);
		flags_at_flags_due(0, flag, flag);
		flags_at_limit_due(0, limits[i]);
	}
	probe_due("after it", "the reset cause", peer->last_reset, kept.last_reset);
	flags_kept_to(&kept);
	probe_end_case("flags", "paths-limit set on a session, and again");

	probe_call("no neighbor 192.0.2.2 addpath-rx-paths-limit 9");
	SET_FLAG(peer->af_flags[AFI_IP][SAFI_UNICAST], flag);
	peer->addpath_paths_limit[AFI_IP][SAFI_UNICAST].send = 5;
	peer->connection->status = Established;
	flags_watch(peer, AFI_IP, SAFI_UNICAST);
	probe_due("after it", "the result",
		  af_probe_command(AF_PROBE_DEF, AF_PROBE_4U,
				   "no neighbor 192.0.2.2 addpath-rx-paths-limit 9"),
		  CMD_SUCCESS);
	flags_unwatch();
	flags_answer_due("");
	probe_due("after it", "the flag", CHECK_FLAG(peer->af_flags[AFI_IP][SAFI_UNICAST], flag),
		  0);
	probe_due("after it", "the limit", peer->addpath_paths_limit[AFI_IP][SAFI_UNICAST].send, 0);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 2);
	flags_capability_due(0, peer, AFI_IP, SAFI_UNICAST, CAPABILITY_CODE_PATHS_LIMIT,
			     CAPABILITY_ACTION_UNSET);
	flags_capability_due(1, peer, AFI_IP, SAFI_UNICAST, CAPABILITY_CODE_PATHS_LIMIT,
			     CAPABILITY_ACTION_SET);
	flags_at_flags_due(0, flag, 0);
	flags_at_limit_due(0, 0);
	flags_at_flags_due(1, flag, 0);
	flags_at_limit_due(1, 0);
	flags_kept_to(&kept);
	probe_end_case("flags", "paths-limit removed on a session with another limit typed");

	flags_lookup_refused_case("paths-limit of an unknown neighbor", AF_PROBE_4U,
				  "neighbor 192.0.2.9 addpath-rx-paths-limit 5", FLAGS_UNKNOWN);
}

/*
 * addpath-rx-paths-limit in the node of the instance (installed there, not
 * hidden): it works on IPv4 unicast. 192.0.2.2 is Idle.
 */
static void flags_paths_limit_instance_case(void)
{
	struct peer *peer = af_probe_neighbor(AF_PROBE_EBGP);
	struct flags_kept kept = flags_kept_of(peer, AFI_IP, SAFI_UNICAST);
	const char *line = "neighbor 192.0.2.2 addpath-rx-paths-limit 6";

	probe_call(line);
	probe_due("before it", "the state of the session", kept.status, Idle);
	flags_watch(peer, AFI_IP, SAFI_UNICAST);
	probe_due("after it", "the result", probe_command(AF_PROBE_DEF, line), CMD_SUCCESS);
	flags_unwatch();
	flags_answer_due("");
	probe_due("after it", "the limit", peer->addpath_paths_limit[AFI_IP][SAFI_UNICAST].send, 6);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 1);
	flags_capability_due(0, peer, AFI_IP, SAFI_UNICAST, CAPABILITY_CODE_PATHS_LIMIT,
			     CAPABILITY_ACTION_SET);
	flags_at_limit_due(0, 6);
	flags_kept_to(&kept);
	probe_end_case("flags", "paths-limit in the node of the instance");
}

#define FLAGS_AS   PEER_FLAG_AS_PATH_UNCHANGED
#define FLAGS_NH   PEER_FLAG_NEXTHOP_UNCHANGED
#define FLAGS_MED  PEER_FLAG_MED_UNCHANGED
#define FLAGS_ATTR (FLAGS_AS | FLAGS_NH | FLAGS_MED)

/*
 * attribute-unchanged on 192.0.2.2 in IPv4 unicast, Established: each flag
 * call that changes its flag is an outbound reset (an adjustment and an
 * announcement); a call that finds its flag in place calls nothing. steps[]
 * are the three flags at the adjustment of each reset, in order. The
 * override of the flags in keep is set before the command and due as set
 * after it: a removal call for a flag that is not set would clear it
 * (peer_af_flag_modify()), the classic set form makes no such call.
 *
 * The removal without a keyword is three calls joined by `|`: due is the
 * order as written (as-path, next-hop, med), see flags_orf_case().
 */
static void flags_attr_case(const char *start, const char *line, uint64_t before, uint64_t keep,
			    const uint64_t *steps, int n, uint64_t after)
{
	struct peer *peer = af_probe_neighbor(AF_PROBE_EBGP);
	struct flags_kept kept = flags_kept_of(peer, AFI_IP, SAFI_UNICAST);
	int i;

	probe_call(line);
	UNSET_FLAG(peer->af_flags[AFI_IP][SAFI_UNICAST], FLAGS_ATTR);
	SET_FLAG(peer->af_flags[AFI_IP][SAFI_UNICAST], before);
	SET_FLAG(peer->af_flags_override[AFI_IP][SAFI_UNICAST], keep);
	peer->connection->status = Established;
	flags_watch(peer, AFI_IP, SAFI_UNICAST);
	probe_due("after it", "the result", af_probe_command(AF_PROBE_DEF, AF_PROBE_4U, line),
		  CMD_SUCCESS);
	flags_unwatch();
	flags_answer_due("");
	probe_due("after it", "the flags", peer->af_flags[AFI_IP][SAFI_UNICAST] & FLAGS_ATTR,
		  after);
	probe_due("after it", "the override kept",
		  peer->af_flags_override[AFI_IP][SAFI_UNICAST] & keep, keep);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 2 * n);
	for (i = 0; i < n; i++) {
		flags_reset_out_due(2 * i, peer, AFI_IP, SAFI_UNICAST);
		flags_at_flags_due(2 * i, FLAGS_ATTR, steps[i]);
	}
	flags_kept_to(&kept);
	probe_end_case("flags", start);
}

static void flags_attr_cases(void)
{
	static const uint64_t as_path[] = { FLAGS_AS | FLAGS_MED, FLAGS_AS };
	static const uint64_t med[] = { FLAGS_MED };
	static const uint64_t removed[] = { FLAGS_NH | FLAGS_MED, FLAGS_MED, 0 };
	static const uint64_t set[] = { FLAGS_AS, FLAGS_AS | FLAGS_NH, FLAGS_ATTR };

	flags_attr_case("attribute-unchanged as-path on a session with all three",
			"neighbor 192.0.2.2 attribute-unchanged as-path", FLAGS_ATTR, 0, as_path,
			2, FLAGS_AS);
	flags_attr_case("attribute-unchanged med on a session with none",
			"neighbor 192.0.2.2 attribute-unchanged med", 0, FLAGS_AS | FLAGS_NH, med,
			1, FLAGS_MED);
	flags_attr_case("attribute-unchanged removed on a session",
			"no neighbor 192.0.2.2 attribute-unchanged", FLAGS_ATTR, 0, removed, 3, 0);
	flags_attr_case("attribute-unchanged set on a session",
			"neighbor 192.0.2.2 attribute-unchanged", 0, 0, set, 3, FLAGS_ATTR);
	flags_lookup_refused_case("attribute-unchanged of an unknown neighbor", AF_PROBE_4U,
				  "neighbor 192.0.2.9 attribute-unchanged as-path", FLAGS_UNKNOWN);
}

#define FLAGS_SRV6  PEER_FLAG_CONFIG_ENCAPSULATION_SRV6
#define FLAGS_RELAX PEER_FLAG_CONFIG_ENCAPSULATION_SRV6_RELAX
#define FLAGS_ENCAP (FLAGS_SRV6 | FLAGS_RELAX)

/*
 * encapsulation-srv6 and -relax in IPv4 unicast (neighbor_encap_srv6) on
 * peer, Established, with the flags before and the override before set by
 * hand. Due: the result, the text, the calls (an outbound reset for a
 * flag call that changes its flag: the change type of the flags is a new
 * best path, which outside vpn is an adjustment and an announcement), and
 * the flags and override after.
 */
static void flags_encap_case(const char *start, enum af_probe_neighbor which, const char *line,
			     uint64_t before, uint64_t override, int result, const char *text,
			     int resets, uint64_t after, uint64_t override_after)
{
	struct peer *peer = af_probe_neighbor(which);
	struct flags_kept kept = flags_kept_of(peer, AFI_IP, SAFI_UNICAST);

	probe_call(line);
	UNSET_FLAG(peer->af_flags[AFI_IP][SAFI_UNICAST], FLAGS_ENCAP);
	SET_FLAG(peer->af_flags[AFI_IP][SAFI_UNICAST], before);
	UNSET_FLAG(peer->af_flags_override[AFI_IP][SAFI_UNICAST], FLAGS_ENCAP);
	SET_FLAG(peer->af_flags_override[AFI_IP][SAFI_UNICAST], override);
	peer->connection->status = Established;
	probe_due("after it", "the result", af_probe_command(AF_PROBE_DEF, AF_PROBE_4U, line),
		  result);
	flags_answer_due(text);
	probe_due("after it", "the flags", peer->af_flags[AFI_IP][SAFI_UNICAST] & FLAGS_ENCAP,
		  after);
	probe_due("after it", "the override",
		  peer->af_flags_override[AFI_IP][SAFI_UNICAST] & FLAGS_ENCAP, override_after);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(),
		  2 * resets);
	if (resets)
		flags_reset_out_due(0, peer, AFI_IP, SAFI_UNICAST);
	flags_kept_to(&kept);
	probe_end_case("flags", start);
}

/*
 * The member 192.0.2.3 holds encapsulation-srv6 from PG, without its own
 * mark: its removal is refused before any call, nothing changes.
 */
static void flags_encap_member_case(void)
{
	struct peer *conf = af_probe_group()->conf;
	struct flags_kept kept_conf = flags_kept_of(conf, AFI_IP, SAFI_UNICAST);

	SET_FLAG(conf->af_flags[AFI_IP][SAFI_UNICAST], FLAGS_SRV6);
	flags_encap_case("encapsulation-srv6 removed on a member that holds the group's",
			 AF_PROBE_MEMBER, "no neighbor 192.0.2.3 encapsulation-srv6", FLAGS_SRV6,
			 0, CMD_WARNING_CONFIG_FAILED, FLAGS_NOT_CONFIGURED, 0, FLAGS_SRV6, 0);
	flags_kept_to(&kept_conf);
}

static void flags_encap_cases(void)
{
	flags_encap_case("encapsulation-srv6 while relax is set", AF_PROBE_EBGP,
			 "neighbor 192.0.2.2 encapsulation-srv6", FLAGS_RELAX, FLAGS_RELAX,
			 CMD_WARNING_CONFIG_FAILED, FLAGS_CONFIGURED, 0, FLAGS_RELAX, FLAGS_RELAX);
	flags_encap_case("encapsulation-srv6-relax removed when not set", AF_PROBE_EBGP,
			 "no neighbor 192.0.2.2 encapsulation-srv6-relax", 0, FLAGS_RELAX,
			 CMD_WARNING_CONFIG_FAILED, FLAGS_NOT_CONFIGURED, 0, 0, FLAGS_RELAX);
	flags_encap_case("encapsulation-srv6 set again", AF_PROBE_EBGP,
			 "neighbor 192.0.2.2 encapsulation-srv6", FLAGS_SRV6, 0, CMD_SUCCESS, "",
			 0, FLAGS_SRV6, 0);
	flags_encap_case("encapsulation-srv6-relax set on a session", AF_PROBE_EBGP,
			 "neighbor 192.0.2.2 encapsulation-srv6-relax", 0, 0, CMD_SUCCESS, "", 1,
			 FLAGS_RELAX, FLAGS_RELAX);
	flags_encap_case("encapsulation-srv6 removed on a session", AF_PROBE_EBGP,
			 "no neighbor 192.0.2.2 encapsulation-srv6", FLAGS_SRV6, FLAGS_SRV6,
			 CMD_SUCCESS, "", 1, 0, 0);
	flags_encap_member_case();
	flags_lookup_refused_case("encapsulation-srv6 of an unknown neighbor", AF_PROBE_4U,
				  "neighbor 192.0.2.9 encapsulation-srv6", FLAGS_UNKNOWN);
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
	flags_orf_cases();
	flags_orf_group_case();
	flags_paths_limit_cases();
	flags_paths_limit_instance_case();
	flags_attr_cases();
	flags_encap_cases();
}
