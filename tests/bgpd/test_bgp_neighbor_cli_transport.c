// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Cases of the call probe of the neighbor commands (test_bgp_neighbor_cli.c,
 * whose frame test_bgp_neighbor_cli.h describes) for the transport and the
 * timers of a neighbor: the commands whose path has a refusal, a text or a
 * call out. The commands that only write fields (interface, tcp-mss, timers
 * delayopen, a timers command that is accepted) have no case here, their
 * evidence is the recorded tables. advertisement-interval calls
 * update_group_adjust_peer_afs(), which has no stand-in: not seen here.
 *
 * What a case compares: the result, the bytes the command printed, the
 * number of calls of all stand-ins, each call in its order with its
 * function and the arguments named at the case, and the fields of the peer
 * that it names. At a call it takes (probe_at_call) the fields of the
 * watched peer that the command writes. The neighbors: the external
 * neighbor 192.0.2.2, the neighbor on the interface r1-eth0, the group PG
 * with its member 192.0.2.3 and the dynamic 192.0.2.130, from the default
 * instance only. A case sets the start it needs by hand and puts back what
 * it compares and what the command writes.
 *
 * Not seen: the calls inside bgpd.c of functions of bgpd.c (the
 * notification of a configuration change and the session reset show as the
 * BGP_Stop event), the refusals that only a callee of bgpd.c gives behind
 * the checks (test_bgp_cfg_stored_neighbor_transport.c takes their raw results).
 *
 * Read from the live state before the command, not from the command: the
 * port of the service "bgp" (getservbyname(), the value that the removal
 * of a port stores) and whether 192.0.2.2 is active (peer_active(), which
 * decides whether a change of the connect timer adds BGP_Stop before
 * BGP_Start). A case that uses them does not show a change of those two.
 */

#include <zebra.h>

#include "sockunion.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_fsm.h"

#include "tests/bgpd/test_bgp_neighbor_cli.h"
#include "tests/bgpd/test_bgp_neighbor_cli_transport.h"

#define DEF	  "router bgp 65001"
#define TRANSPORT_AT_MAX 8
#define TTLHACK	  "% ebgp-multihop and ttl-security cannot be configured together\n"
#define DIRECT	  "% Operation not allowed on a directly connected neighbor\n"

/* What a case puts back. */
struct transport_kept {
	struct peer *peer;
	uint64_t flags;
	uint64_t flags_override;
	uint16_t sflags;
	uint8_t last_reset;
	uint32_t reset_established;
	int ttl;
	int cfg_ttl;
	int gtsm_hops;
	uint16_t port;
	uint32_t holdtime;
	uint32_t keepalive;
	uint32_t connect;
	uint32_t v_connect;
	enum bgp_fsm_status status;
};

static struct transport_kept transport_kept_of(struct peer *peer)
{
	struct transport_kept kept = {
		.peer = peer,
		.flags = peer->flags,
		.flags_override = peer->flags_override,
		.sflags = peer->sflags,
		.last_reset = peer->last_reset,
		.reset_established = peer->reset_established,
		.ttl = peer->ttl,
		.cfg_ttl = peer->cfg_ttl,
		.gtsm_hops = peer->gtsm_hops,
		.port = peer->port,
		.holdtime = peer->holdtime,
		.keepalive = peer->keepalive,
		.connect = peer->connect,
		.v_connect = peer->v_connect,
		.status = peer->connection->status,
	};

	/* no peer of the fixture has an update-source */
	probe_due("before it", "an update-source",
		  peer->update_source != NULL || peer->update_if != NULL, false);
	return kept;
}

static void transport_kept_to(const struct transport_kept *kept)
{
	struct peer *peer = kept->peer;

	peer->flags = kept->flags;
	peer->flags_override = kept->flags_override;
	peer->sflags = kept->sflags;
	peer->last_reset = kept->last_reset;
	peer->reset_established = kept->reset_established;
	peer->ttl = kept->ttl;
	peer->cfg_ttl = kept->cfg_ttl;
	peer->gtsm_hops = kept->gtsm_hops;
	peer->port = kept->port;
	peer->holdtime = kept->holdtime;
	peer->keepalive = kept->keepalive;
	peer->connect = kept->connect;
	peer->v_connect = kept->v_connect;
	peer->connection->status = kept->status;
	sockunion_free(peer->update_source);
	peer->update_source = NULL;
	XFREE(MTYPE_PEER_UPDATE_SOURCE, peer->update_if);
}

/* What the case takes at each call (index of the call in the command). */
struct transport_fields {
	int ttl;
	int cfg_ttl;
	int gtsm_hops;
	uint16_t port;
	uint64_t flags;
	bool update_source;
	uint32_t connect;
	uint32_t v_connect;
};

static struct {
	struct peer *peer;
	struct transport_fields at[TRANSPORT_AT_MAX];
} watched;

static void transport_at_call(const char *callee, struct bgp *bgp)
{
	struct peer *peer = watched.peer;
	int i = probe_calls_total() - 1;

	if (!peer || i < 0 || i >= TRANSPORT_AT_MAX)
		return;
	watched.at[i].ttl = peer->ttl;
	watched.at[i].cfg_ttl = peer->cfg_ttl;
	watched.at[i].gtsm_hops = peer->gtsm_hops;
	watched.at[i].port = peer->port;
	watched.at[i].flags = peer->flags;
	watched.at[i].update_source = peer->update_source != NULL;
	watched.at[i].connect = peer->connect;
	watched.at[i].v_connect = peer->v_connect;
}

static void transport_watch(struct peer *peer)
{
	memset(&watched, 0, sizeof(watched));
	watched.peer = peer;
	probe_at_call = transport_at_call;
}

static void transport_unwatch(void)
{
	probe_at_call = NULL;
	memset(&watched, 0, sizeof(watched));
}

/* Record i is event k of the command: event val of the session of peer. */
static bool transport_event_due(const char *when, int i, int k, struct peer *peer, int val)
{
	const struct probe_event_add *event = probe_event_add(k);
	const struct probe_logged *record = probe_logged(i);

	probe_due(when, "the record missing", record == NULL, false);
	if (record)
		probe_due(when, "another function than an event",
			  strcmp(record->callee, "_event_add_event") != 0, false);
	probe_due(when, "the event missing", event == NULL, false);
	if (!event)
		return false;
	probe_due(when, "another function", event->func != bgp_event, false);
	probe_due(when, "another session", event->arg != peer->connection, false);
	probe_due(when, "another event", event->val, val);
	return i < TRANSPORT_AT_MAX;
}

static void transport_answer_due(const char *want)
{
	probe_due("after it", "what the command printed being another",
		  strcmp(probe_answer(), want) != 0, false);
}

/*
 * A refusal or a warning without a call: the result, the text, no call,
 * the fields of peer that the commands of this file write as they were.
 * The start of the case is set by the caller, after transport_kept_of().
 */
static void transport_refused_end(const char *start, const struct transport_kept *kept,
				  const char *line, int result, const char *text)
{
	struct peer *peer = kept->peer;
	uint64_t flags = peer->flags;
	uint64_t flags_override = peer->flags_override;
	int cfg_ttl = peer->cfg_ttl;
	int gtsm_hops = peer->gtsm_hops;
	uint32_t holdtime = peer->holdtime;
	uint32_t keepalive = peer->keepalive;

	probe_due("after it", "the result", probe_command(DEF, line), result);
	transport_answer_due(text);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 0);
	probe_due("after it", "the flags", peer->flags, flags);
	probe_due("after it", "the override", peer->flags_override, flags_override);
	probe_due("after it", "the configured TTL", peer->cfg_ttl, cfg_ttl);
	probe_due("after it", "the hop count", peer->gtsm_hops, gtsm_hops);
	probe_due("after it", "the holdtime", peer->holdtime, holdtime);
	probe_due("after it", "the keepalive", peer->keepalive, keepalive);
	probe_due("after it", "an update-source",
		  peer->update_source != NULL || peer->update_if != NULL, false);
	transport_kept_to(kept);
	probe_end_case("transport", start);
}

static void transport_refused_case(const char *start, struct peer *peer, const char *line,
				   int result, const char *text)
{
	struct transport_kept kept = transport_kept_of(peer);

	probe_call(line);
	transport_refused_end(start, &kept, line, result, text);
}

/* The refusals of ebgp-multihop, in the order of the check. */
static void transport_ebgp_multihop_refusals(void)
{
	struct peer *ebgp = probe_neighbor(PROBE_EBGP);
	struct peer *member = probe_neighbor(PROBE_MEMBER);
	struct peer *conf = probe_group()->conf;
	struct transport_kept kept, kept_member;

	transport_refused_case("ebgp-multihop on the interface neighbor",
			       probe_neighbor(PROBE_INTERFACE), "neighbor r1-eth0 ebgp-multihop",
			       CMD_WARNING_CONFIG_FAILED, DIRECT);

	kept = transport_kept_of(ebgp);
	probe_call("neighbor 192.0.2.2 ebgp-multihop 2");
	ebgp->gtsm_hops = 1;
	transport_refused_end("ebgp-multihop beside ttl-security", &kept,
			      "neighbor 192.0.2.2 ebgp-multihop 2", CMD_WARNING_CONFIG_FAILED,
			      TTLHACK);

	/* the bare form too, which peer_ebgp_multihop_set() would let through */
	kept = transport_kept_of(conf);
	kept_member = transport_kept_of(member);
	probe_call("neighbor PG ebgp-multihop");
	member->gtsm_hops = 1;
	transport_refused_end("ebgp-multihop on the group beside a member's ttl-security", &kept,
			      "neighbor PG ebgp-multihop", CMD_WARNING_CONFIG_FAILED, TTLHACK);
	transport_kept_to(&kept_member);
}

/*
 * ebgp-multihop of one neighbor, set and removed: the configured TTL and
 * the TTL are written before the session reset (its BGP_Stop event).
 */
static void transport_ebgp_multihop_cases(void)
{
	struct peer *peer = probe_neighbor(PROBE_EBGP);
	struct transport_kept kept = transport_kept_of(peer);

	probe_call("neighbor 192.0.2.2 ebgp-multihop 5");
	peer->cfg_ttl = 0;
	peer->ttl = BGP_DEFAULT_TTL;
	transport_watch(peer);
	probe_due("after it", "the result",
		  probe_command(DEF, "neighbor 192.0.2.2 ebgp-multihop 5"), CMD_SUCCESS);
	transport_answer_due("");
	probe_due("after it", "the configured TTL", peer->cfg_ttl, 5);
	probe_due("after it", "the TTL", peer->ttl, 5);
	probe_due("after it", "the flag", CHECK_FLAG(peer->flags, PEER_FLAG_EBGP_MULTIHOP),
		  PEER_FLAG_EBGP_MULTIHOP);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 1);
	if (transport_event_due("at the event", 0, 0, peer, BGP_Stop)) {
		probe_due("at the event", "the configured TTL", watched.at[0].cfg_ttl, 5);
		probe_due("at the event", "the TTL", watched.at[0].ttl, 5);
	}
	transport_unwatch();
	transport_kept_to(&kept);
	probe_end_case("transport", "ebgp-multihop set");

	kept = transport_kept_of(peer);
	probe_call("no neighbor 192.0.2.2 ebgp-multihop 5");
	peer->cfg_ttl = 5;
	peer->ttl = 5;
	SET_FLAG(peer->flags, PEER_FLAG_EBGP_MULTIHOP);
	SET_FLAG(peer->flags_override, PEER_FLAG_EBGP_MULTIHOP);
	transport_watch(peer);
	probe_due("after it", "the result",
		  probe_command(DEF, "no neighbor 192.0.2.2 ebgp-multihop 5"), CMD_SUCCESS);
	transport_answer_due("");
	probe_due("after it", "the configured TTL", peer->cfg_ttl, 0);
	probe_due("after it", "the TTL", peer->ttl, BGP_DEFAULT_TTL);
	probe_due("after it", "the flag", CHECK_FLAG(peer->flags, PEER_FLAG_EBGP_MULTIHOP), 0);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 1);
	if (transport_event_due("at the event", 0, 0, peer, BGP_Stop)) {
		probe_due("at the event", "the configured TTL", watched.at[0].cfg_ttl, 0);
		probe_due("at the event", "the TTL", watched.at[0].ttl, BGP_DEFAULT_TTL);
	}
	transport_unwatch();
	transport_kept_to(&kept);
	probe_end_case("transport", "ebgp-multihop removed");
}

/*
 * update-source: a warning without a text on the interface neighbor (both
 * forms), a refusal of a prefix while the helper parses, and an address,
 * which is stored before the session reset.
 */
static void transport_update_source_cases(void)
{
	struct peer *ifp = probe_neighbor(PROBE_INTERFACE);
	struct peer *peer = probe_neighbor(PROBE_EBGP);
	struct transport_kept kept;

	transport_refused_case("update-source on the interface neighbor", ifp,
			       "neighbor r1-eth0 update-source 192.0.2.1", CMD_WARNING, "");
	transport_refused_case("update-source removed on the interface neighbor", ifp,
			       "no neighbor r1-eth0 update-source", CMD_WARNING, "");
	transport_refused_case("update-source of a prefix", peer,
			       "neighbor 192.0.2.2 update-source 192.0.2.1/32",
			       CMD_WARNING_CONFIG_FAILED,
			       "% Invalid update-source, remove prefix length \n");

	kept = transport_kept_of(peer);
	probe_call("neighbor 192.0.2.2 update-source 192.0.2.1");
	transport_watch(peer);
	probe_due("after it", "the result",
		  probe_command(DEF, "neighbor 192.0.2.2 update-source 192.0.2.1"), CMD_SUCCESS);
	transport_answer_due("");
	probe_due("after it", "the update-source", peer->update_source != NULL, true);
	probe_due("after it", "the flag", CHECK_FLAG(peer->flags, PEER_FLAG_UPDATE_SOURCE),
		  PEER_FLAG_UPDATE_SOURCE);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 1);
	if (transport_event_due("at the event", 0, 0, peer, BGP_Stop))
		probe_due("at the event", "the update-source", watched.at[0].update_source, true);
	transport_unwatch();
	transport_kept_to(&kept);
	probe_end_case("transport", "update-source of an address");
}

/*
 * port: the first one resets the session (the flag's action) with the port
 * in place. Kept: a new port while the flag is set resets nothing, and the
 * removal stores the port of the service and keeps the flag set.
 */
static void transport_port_cases(void)
{
	struct peer *peer = probe_neighbor(PROBE_EBGP);
	struct servent *sp = getservbyname("bgp", "tcp");
	uint16_t service = sp ? ntohs(sp->s_port) : BGP_PORT_DEFAULT;
	struct transport_kept kept = transport_kept_of(peer);

	probe_call("neighbor 192.0.2.2 port 1179");
	UNSET_FLAG(peer->flags, PEER_FLAG_PORT);
	UNSET_FLAG(peer->flags_override, PEER_FLAG_PORT);
	transport_watch(peer);
	probe_due("after it", "the result", probe_command(DEF, "neighbor 192.0.2.2 port 1179"),
		  CMD_SUCCESS);
	transport_answer_due("");
	probe_due("after it", "the port", peer->port, 1179);
	probe_due("after it", "the flag", CHECK_FLAG(peer->flags, PEER_FLAG_PORT), PEER_FLAG_PORT);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 1);
	if (transport_event_due("at the event", 0, 0, peer, BGP_Stop))
		probe_due("at the event", "the port", watched.at[0].port, 1179);
	transport_unwatch();
	transport_kept_to(&kept);
	probe_end_case("transport", "port set");

	kept = transport_kept_of(peer);
	probe_call("neighbor 192.0.2.2 port 2179");
	SET_FLAG(peer->flags, PEER_FLAG_PORT);
	SET_FLAG(peer->flags_override, PEER_FLAG_PORT);
	peer->port = 1179;
	probe_due("after it", "the result", probe_command(DEF, "neighbor 192.0.2.2 port 2179"),
		  CMD_SUCCESS);
	transport_answer_due("");
	probe_due("after it", "the port", peer->port, 2179);
	probe_due("after it", "the flag", CHECK_FLAG(peer->flags, PEER_FLAG_PORT), PEER_FLAG_PORT);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 0);
	transport_kept_to(&kept);
	probe_end_case("transport", "port changed while set resets nothing");

	kept = transport_kept_of(peer);
	probe_call("no neighbor 192.0.2.2 port 1179");
	SET_FLAG(peer->flags, PEER_FLAG_PORT);
	SET_FLAG(peer->flags_override, PEER_FLAG_PORT);
	peer->port = 1179;
	probe_due("after it", "the result", probe_command(DEF, "no neighbor 192.0.2.2 port 1179"),
		  CMD_SUCCESS);
	transport_answer_due("");
	probe_due("after it", "the port", peer->port, service);
	probe_due("after it", "the flag", CHECK_FLAG(peer->flags, PEER_FLAG_PORT), PEER_FLAG_PORT);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 0);
	transport_kept_to(&kept);
	probe_end_case("transport", "port removed keeps the flag");
}

/*
 * interface: the lookup's own text, then the helper's, for an unknown and
 * for a dynamic neighbor.
 */
static void transport_interface_cases(void)
{
	transport_refused_case("interface of an unknown neighbor", probe_neighbor(PROBE_EBGP),
			       "neighbor 192.0.2.9 interface eth1", CMD_WARNING_CONFIG_FAILED,
			       "% Specify remote-as or peer-group commands first\n"
			       "% BGP invalid peer 192.0.2.9\n");
	transport_refused_case("interface of the dynamic neighbor", probe_neighbor(PROBE_DYNAMIC),
			       "no neighbor 192.0.2.130 interface eth1", CMD_WARNING_CONFIG_FAILED,
			       "% Operation not allowed on a dynamic neighbor\n"
			       "% BGP invalid peer 192.0.2.130\n");
}

/* timers: a holdtime of 2 is refused before anything is written. */
static void transport_timers_cases(void)
{
	transport_refused_case("timers with a holdtime of 2", probe_neighbor(PROBE_EBGP),
			       "neighbor 192.0.2.2 timers 10 2", CMD_WARNING_CONFIG_FAILED,
			       "% Invalid value\n");
}

/*
 * timers connect of one neighbor without a session: the timer is written,
 * then BGP_Stop when the neighbor is active, then BGP_Start.
 */
static void transport_connect_case(const char *start, const char *line, bool set)
{
	struct peer *peer = probe_neighbor(PROBE_EBGP);
	struct transport_kept kept = transport_kept_of(peer);
	uint32_t connect = set ? 30 : 0;
	uint32_t v_connect;
	int events;
	int i;

	probe_call(line);
	peer->connect = set ? 0 : 30;
	peer->v_connect = peer->connect;
	COND_FLAG(peer->flags, PEER_FLAG_TIMER_CONNECT, !set);
	COND_FLAG(peer->flags_override, PEER_FLAG_TIMER_CONNECT, !set);
	v_connect = set ? 30 : peer->bgp->default_connect_retry;
	events = peer_active(peer->connection) == BGP_PEER_ACTIVE ? 2 : 1;
	transport_watch(peer);
	probe_due("after it", "the result", probe_command(DEF, line), CMD_SUCCESS);
	transport_answer_due("");
	probe_due("after it", "the timer", peer->connect, connect);
	probe_due("after it", "the timer in use", peer->v_connect, v_connect);
	probe_due("after it", "the flag", CHECK_FLAG(peer->flags, PEER_FLAG_TIMER_CONNECT),
		  set ? PEER_FLAG_TIMER_CONNECT : 0);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), events);
	for (i = 0; i < events && i < probe_calls_total(); i++) {
		if (!transport_event_due("at an event", i, i, peer,
					 i < events - 1 ? BGP_Stop : BGP_Start))
			continue;
		probe_due("at an event", "the timer", watched.at[i].connect, connect);
		probe_due("at an event", "the timer in use", watched.at[i].v_connect, v_connect);
	}
	transport_unwatch();
	transport_kept_to(&kept);
	probe_end_case("transport", start);
}

/*
 * ttl-security: the refusal of the interface neighbor (the check), one hop
 * there, the refusal beside ebgp-multihop (bgpd.c, before its write), and
 * on 192.0.2.2 set and removed: the hop count and the TTL written before
 * the session reset.
 */
static void transport_ttl_security_cases(void)
{
	struct peer *ifp = probe_neighbor(PROBE_INTERFACE);
	struct peer *peer = probe_neighbor(PROBE_EBGP);
	struct transport_kept kept;

	transport_refused_case("ttl-security of 2 hops on the interface neighbor", ifp,
			       "neighbor r1-eth0 ttl-security hops 2", CMD_WARNING_CONFIG_FAILED,
			       "r1-eth0 is directly connected peer, hops cannot exceed 1\n");

	kept = transport_kept_of(ifp);
	probe_call("neighbor r1-eth0 ttl-security hops 1");
	ifp->gtsm_hops = BGP_GTSM_HOPS_DISABLED;
	ifp->cfg_ttl = 0;
	probe_due("after it", "the result",
		  probe_command(DEF, "neighbor r1-eth0 ttl-security hops 1"), CMD_SUCCESS);
	transport_answer_due("");
	probe_due("after it", "the hop count", ifp->gtsm_hops, 1);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 0);
	transport_kept_to(&kept);
	probe_end_case("transport", "ttl-security of 1 hop on the interface neighbor");

	kept = transport_kept_of(peer);
	probe_call("neighbor 192.0.2.2 ttl-security hops 3");
	peer->gtsm_hops = BGP_GTSM_HOPS_DISABLED;
	peer->cfg_ttl = 2;
	transport_refused_end("ttl-security beside ebgp-multihop", &kept,
			      "neighbor 192.0.2.2 ttl-security hops 3", CMD_WARNING_CONFIG_FAILED,
			      TTLHACK);

	kept = transport_kept_of(peer);
	probe_call("neighbor 192.0.2.2 ttl-security hops 3");
	peer->gtsm_hops = BGP_GTSM_HOPS_DISABLED;
	peer->cfg_ttl = 0;
	peer->ttl = BGP_DEFAULT_TTL;
	transport_watch(peer);
	probe_due("after it", "the result",
		  probe_command(DEF, "neighbor 192.0.2.2 ttl-security hops 3"), CMD_SUCCESS);
	transport_answer_due("");
	probe_due("after it", "the hop count", peer->gtsm_hops, 3);
	probe_due("after it", "the TTL", peer->ttl, MAXTTL);
	probe_due("after it", "the configured TTL", peer->cfg_ttl, 0);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 1);
	if (transport_event_due("at the event", 0, 0, peer, BGP_Stop)) {
		probe_due("at the event", "the hop count", watched.at[0].gtsm_hops, 3);
		probe_due("at the event", "the TTL", watched.at[0].ttl, MAXTTL);
	}
	transport_unwatch();
	transport_kept_to(&kept);
	probe_end_case("transport", "ttl-security set");

	kept = transport_kept_of(peer);
	probe_call("no neighbor 192.0.2.2 ttl-security hops 3");
	peer->gtsm_hops = 3;
	peer->cfg_ttl = 0;
	peer->ttl = MAXTTL;
	transport_watch(peer);
	probe_due("after it", "the result",
		  probe_command(DEF, "no neighbor 192.0.2.2 ttl-security hops 3"), CMD_SUCCESS);
	transport_answer_due("");
	probe_due("after it", "the hop count", peer->gtsm_hops, BGP_GTSM_HOPS_DISABLED);
	probe_due("after it", "the TTL", peer->ttl, BGP_DEFAULT_TTL);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 1);
	if (transport_event_due("at the event", 0, 0, peer, BGP_Stop)) {
		probe_due("at the event", "the hop count", watched.at[0].gtsm_hops,
			  BGP_GTSM_HOPS_DISABLED);
		probe_due("at the event", "the TTL", watched.at[0].ttl, BGP_DEFAULT_TTL);
	}
	transport_unwatch();
	transport_kept_to(&kept);
	probe_end_case("transport", "ttl-security removed");
}

void neighbor_cli_cases_transport(struct bgp *bgp, struct bgp *red)
{
	/* the helpers whose handlers stay */
	transport_ebgp_multihop_refusals();
	transport_ebgp_multihop_cases();
	transport_update_source_cases();
	transport_port_cases();
	transport_interface_cases();
	transport_timers_cases();
	transport_connect_case("timers connect set", "neighbor 192.0.2.2 timers connect 30", true);
	transport_connect_case("timers connect removed", "no neighbor 192.0.2.2 timers connect",
			       false);
	/* the handlers that move */
	transport_ttl_security_cases();
}
