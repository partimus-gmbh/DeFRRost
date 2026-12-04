// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Cases of the call probe of the neighbor commands (test_bgp_neighbor_cli.c,
 * whose frame test_bgp_neighbor_cli.h describes) for making neighbors and
 * groups: remote-as of an address and of a name and its removal by name,
 * the interface forms, the group itself and the binding of a member.
 *
 * What a case compares: the result, the bytes the command printed, the
 * number of calls of all stand-ins and the function of each call in its
 * order, the state of the objects the case names afterwards, and at each
 * call (probe_at_call) one fact the case chooses and how much the command
 * had printed by then. The order of bgp_need_listening() against the
 * making of a neighbor or a group and against a text is seen this way:
 * bgp_need_listening() shows as the call of bgp_handle_socket()
 * (test_bgp_neighbor_cli_lifecycle.h).
 *
 * The neighbors and groups a case makes are its own (192.0.2.50 to
 * 192.0.2.54, nl-eth1 to nl-eth6, the groups NLG and NLT) and are removed
 * by the classic removal commands when the case is over. A case on an
 * object of the fixture puts back what the command writes there.
 *
 * The expected calls of a command that makes a neighbor are read from
 * bgpd.c and bgp_fsm.c, they were not observed before they were written:
 * peer_create() and peer_defaults_apply() of a neighbor with an address in
 * the default instance: it becomes active by its IPv4 unicast
 * (peer_activate()) and calls bgp_timer_set() for the state Idle, which
 * cancels four timers (event_cancel()). A new member
 * made by peer_group_bind() gets bgp_timer_set() a second time. A neighbor
 * on an interface that the program does not have has no address and is
 * not active: no timer. A session reset inside bgpd.c (a changed AS, a
 * flag whose action is a reset, a bind of a neighbor that is there) shows
 * as its BGP_Stop event, a notification or a reset from bgp_vty.c or
 * bgp_neighbor_cfg.c as the call of its stand-in.
 *
 * Not seen: bgp_zebra_initiate_radv() for a neighbor on an interface (no
 * interface of the program exists), the self check (no interface has an
 * address and no socket listens: the recorded tables pin it), and the
 * calls inside bgpd.c of functions of bgpd.c.
 */

#include <zebra.h>

#include "sockunion.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_fsm.h"
#include "bgpd/bgp_neighbor_cfg.h"

#include "tests/bgpd/test_bgp_neighbor_cli.h"
#include "tests/bgpd/test_bgp_neighbor_cli_lifecycle.h"

#define DEF		 "router bgp 65001"
#define LIFECYCLE_AT_MAX 16

#define SOCKET "bgp_handle_socket"
#define CANCEL "event_cancel"
#define EVENT  "_event_add_event"
#define NOTIFY "peer_notify_config_change"
#define RESET  "bgp_session_reset"
#define MD5    "bgp_md5_set"

#define NOT_BOTH    "% Create the peer-group or interface first\n"
#define NO_GROUP    "% Configure the peer-group first\n"
#define DYNAMIC	    "% Operation not allowed on a dynamic neighbor\n"
#define CANT_CHANGE "% Cannot change the peer-group. Deconfigure first\n"
#define TTL_HACK    "% ebgp-multihop and ttl-security cannot be configured together\n"

static struct bgp *lifecycle_bgp;

int __wrap_bgp_handle_socket(struct bgp *bgp, struct vrf *vrf, vrf_id_t old_vrf_id, bool create)
{
	if (probe_running())
		probe_note_call_args(SOCKET, bgp, (uintptr_t)vrf, (uintptr_t)old_vrf_id,
				     (uintptr_t)create, 0, 0);
	return __real_bgp_handle_socket(bgp, vrf, old_vrf_id, create);
}

/* What bgp_md5_set() answers in a command (0: the function itself runs). */
static int lifecycle_md5_answer;

int __wrap_bgp_md5_set(struct peer_connection *connection)
{
	if (!probe_running())
		return __real_bgp_md5_set(connection);
	probe_note_call_args(MD5, connection->peer->bgp, (uintptr_t)connection, 0, 0, 0, 0);
	if (lifecycle_md5_answer)
		return lifecycle_md5_answer;
	return __real_bgp_md5_set(connection);
}

/* The neighbor of the default instance by its address or its interface. */
static struct peer *lifecycle_peer(const char *name)
{
	union sockunion su;

	if (str2sockunion(name, &su) < 0)
		return peer_lookup_by_conf_if(lifecycle_bgp, name);
	return peer_lookup(lifecycle_bgp, &su);
}

static struct peer_group *lifecycle_group(const char *name)
{
	return peer_group_lookup(lifecycle_bgp, name);
}

/* What the case takes at each call (index of the call in the command). */
static struct {
	uint64_t (*fact)(void);
	uint64_t fact_at[LIFECYCLE_AT_MAX];
	size_t answer_at[LIFECYCLE_AT_MAX];
} at;

static void lifecycle_at_call(const char *callee, struct bgp *bgp)
{
	int i = probe_calls_total() - 1;

	if (i < 0 || i >= LIFECYCLE_AT_MAX)
		return;
	at.fact_at[i] = at.fact ? at.fact() : 0;
	at.answer_at[i] = strlen(probe_answer());
}

/* A line the case needs before or after its command, in the default instance. */
static void lifecycle_setup(const char *when, const char *line)
{
	char what[128];

	snprintfrr(what, sizeof(what), "the result of '%s'", line);
	probe_due(when, what, probe_setup(DEF, line), CMD_SUCCESS);
}

/*
 * Give line in the default instance (the case named it with probe_call())
 * and compare the result, what it printed, the number of calls of all
 * stand-ins and the function of each call (calls, NULL at its end). fact
 * is taken at each call (NULL: none).
 */
static void lifecycle_run(const char *line, int result, const char *text, const char *const *calls,
			  uint64_t (*fact)(void))
{
	const struct probe_logged *record;
	char when[64];
	int n = 0;
	int i;

	while (calls[n])
		n++;
	memset(&at, 0, sizeof(at));
	at.fact = fact;
	probe_at_call = lifecycle_at_call;
	probe_due("after it", "the result", probe_command(DEF, line), result);
	probe_at_call = NULL;
	at.fact = NULL;
	probe_due("after it", "what the command printed being another",
		  strcmp(probe_answer(), text) != 0, false);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), n);
	for (i = 0; i < n && i < probe_calls_total() && i < PROBE_CALLS_KEPT; i++) {
		snprintfrr(when, sizeof(when), "at call %d", i);
		record = probe_logged(i);
		probe_due(when, "the record missing", record == NULL, false);
		if (!record)
			return;
		probe_due(when, "another function", strcmp(record->callee, calls[i]) != 0, false);
	}
}

/* Call i is the one of bgp_need_listening() for the default instance. */
static void lifecycle_socket_due(int i)
{
	const struct probe_logged *record = probe_logged(i);

	if (i >= probe_calls_total() || !record || strcmp(record->callee, SOCKET) != 0)
		return;
	probe_due("at the listening", "another instance", record->bgp != lifecycle_bgp, false);
	probe_due("at the listening", "another old VRF", record->arg[1], (uintptr_t)VRF_UNKNOWN);
	probe_due("at the listening", "create", record->arg[2], true);
}

/* Call i of the last command is a call of callee with a0 first. */
static void lifecycle_first_argument_due(int i, const char *callee, uintptr_t a0)
{
	const struct probe_logged *record = probe_logged(i);

	if (i >= probe_calls_total() || !record || strcmp(record->callee, callee) != 0)
		return;
	probe_due("after it", "another first argument", record->arg[0], a0);
}

/* Event k of the last command is BGP_Stop of the session of peer. */
static void lifecycle_stop_due(int k, struct peer *peer)
{
	const struct probe_event_add *event = probe_event_add(k);

	probe_due("after it", "the event missing", event == NULL, false);
	if (!event)
		return;
	probe_due("after it", "another function of the event", event->func != bgp_event, false);
	probe_due("after it", "another session", event->arg != peer->connection, false);
	probe_due("after it", "another event", event->val, BGP_Stop);
}

/* The facts at a call. */
static uint64_t lifecycle_fact_50(void)
{
	return lifecycle_peer("192.0.2.50") != NULL;
}

static uint64_t lifecycle_fact_group_as(void)
{
	struct peer_group *group = lifecycle_group("NLG");

	return group ? group->conf->as : 0;
}

static uint64_t lifecycle_fact_eth1_enhe(void)
{
	struct peer *peer = lifecycle_peer("nl-eth1");

	return peer && CHECK_FLAG(peer->flags, PEER_FLAG_CAPABILITY_ENHE);
}

static uint64_t lifecycle_fact_eth4_member(void)
{
	struct peer *peer = lifecycle_peer("nl-eth4");

	return peer && peer->group && peer->group == lifecycle_group("NLG");
}

static uint64_t lifecycle_fact_52_member(void)
{
	struct peer *peer = lifecycle_peer("192.0.2.52");

	return peer && peer->group && peer->group == lifecycle_group("NLG");
}

/* remote-as of an address, of a group, of an interface neighbor, of nothing. */
static void lifecycle_remote_as_cases(void)
{
	static const char *const making[] = { SOCKET, CANCEL, CANCEL, CANCEL, CANCEL, NULL };
	static const char *const listening[] = { SOCKET, NULL };
	static const char *const none[] = { NULL };
	struct peer *peer;
	uint64_t override;

	probe_call("neighbor 192.0.2.50 remote-as 65050");
	lifecycle_run("neighbor 192.0.2.50 remote-as 65050", CMD_SUCCESS, "", making,
		      lifecycle_fact_50);
	lifecycle_socket_due(0);
	probe_due("at the listening", "the neighbor being there", at.fact_at[0], false);
	peer = lifecycle_peer("192.0.2.50");
	probe_due("after it", "the neighbor missing", peer == NULL, false);
	if (peer) {
		probe_due("after it", "the AS", peer->as, 65050);
		probe_due("after it", "the kind of AS", peer->as_type, AS_SPECIFIED);
	}
	lifecycle_setup("after it", "no neighbor 192.0.2.50");
	probe_end_case("lifecycle", "remote-as makes a neighbor behind the listening");

	/* kept: the listening comes before the refusal of bgpd.c */
	peer = probe_neighbor(PROBE_DYNAMIC);
	probe_call("neighbor 192.0.2.130 remote-as 65005");
	lifecycle_run("neighbor 192.0.2.130 remote-as 65005", CMD_WARNING_CONFIG_FAILED, DYNAMIC,
		      listening, NULL);
	lifecycle_socket_due(0);
	probe_due("at the listening", "the bytes printed", at.answer_at[0], 0);
	probe_due("after it", "the AS", peer->as, 65003);
	probe_end_case("lifecycle", "remote-as of the dynamic neighbor listens, then refuses");

	probe_call("neighbor NLG remote-as 65060");
	lifecycle_setup("before it", "neighbor NLG peer-group");
	lifecycle_run("neighbor NLG remote-as 65060", CMD_SUCCESS, "", listening,
		      lifecycle_fact_group_as);
	lifecycle_socket_due(0);
	probe_due("at the listening", "the AS of the group", at.fact_at[0], 65060);
	lifecycle_setup("after it", "no neighbor NLG peer-group");
	probe_end_case("lifecycle", "remote-as of a group, then the listening");

	/* kept: no listening for the AS of a neighbor on an interface */
	peer = probe_neighbor(PROBE_INTERFACE);
	override = peer->flags_override;
	probe_call("neighbor r1-eth0 remote-as external");
	lifecycle_run("neighbor r1-eth0 remote-as external", CMD_SUCCESS, "", none, NULL);
	probe_due("after it", "the AS marked as its own",
		  CHECK_FLAG(peer->flags_override, PEER_FLAG_REMOTE_AS), PEER_FLAG_REMOTE_AS);
	probe_due("after it", "the kind of AS", peer->as_type, AS_EXTERNAL);
	peer->flags_override = override;
	probe_end_case("lifecycle", "remote-as of the interface neighbor does not listen");

	probe_call("neighbor NLX remote-as 65070");
	lifecycle_run("neighbor NLX remote-as 65070", CMD_WARNING_CONFIG_FAILED, NOT_BOTH, none,
		      NULL);
	probe_due("after it", "a group NLX", lifecycle_group("NLX") != NULL, false);
	probe_due("after it", "a neighbor NLX", lifecycle_peer("NLX") != NULL, false);
	probe_end_case("lifecycle", "remote-as of a name that is neither");
}

/* The removal of the AS by name (kept: the AS given is not looked at). */
static void lifecycle_remote_as_removal_cases(void)
{
	static const char *const none[] = { NULL };
	static const char *const reset[] = { EVENT, NULL };
	struct peer_group *group;
	struct peer *peer;

	probe_call("no neighbor NLG remote-as 1");
	lifecycle_setup("before it", "neighbor NLG peer-group");
	lifecycle_setup("before it", "neighbor NLG remote-as 65060");
	lifecycle_run("no neighbor NLG remote-as 1", CMD_SUCCESS, "", none, NULL);
	group = lifecycle_group("NLG");
	probe_due("after it", "the group missing", group == NULL, false);
	if (group) {
		probe_due("after it", "the AS of the group", group->conf->as, 0);
		probe_due("after it", "the kind of AS", group->conf->as_type, AS_UNSPECIFIED);
	}
	lifecycle_setup("after it", "no neighbor NLG peer-group");
	probe_end_case("lifecycle", "removal of a group's AS");

	probe_call("no neighbor NLX remote-as 1");
	lifecycle_run("no neighbor NLX remote-as 1", CMD_WARNING_CONFIG_FAILED, NOT_BOTH, none,
		      NULL);
	probe_end_case("lifecycle", "removal of the AS of a name that is neither");

	probe_call("no neighbor nl-eth5 remote-as 65000");
	lifecycle_setup("before it", "neighbor nl-eth5 interface remote-as external");
	lifecycle_run("no neighbor nl-eth5 remote-as 65000", CMD_SUCCESS, "", reset, NULL);
	peer = lifecycle_peer("nl-eth5");
	probe_due("after it", "the neighbor missing", peer == NULL, false);
	if (peer) {
		probe_due("after it", "the kind of AS", peer->as_type, AS_UNSPECIFIED);
		lifecycle_stop_due(0, peer);
	}
	lifecycle_setup("after it", "no neighbor nl-eth5 interface");
	probe_end_case("lifecycle", "removal of an interface neighbor's AS resets its session");
}

/* The interface forms (peer_conf_interface_get()). */
static void lifecycle_interface_cases(void)
{
	static const char *const listening[] = { SOCKET, NULL };
	static const char *const v6only[] = { EVENT, SOCKET, NULL };
	static const char *const changed[] = { EVENT, NOTIFY, RESET, SOCKET, NULL };
	static const char *const none[] = { NULL };
	struct peer *peer;

	probe_call("neighbor nl-eth1 interface");
	lifecycle_run("neighbor nl-eth1 interface", CMD_SUCCESS, "", listening,
		      lifecycle_fact_eth1_enhe);
	lifecycle_socket_due(0);
	probe_due("at the listening", "extended next-hop of the neighbor", at.fact_at[0], true);
	peer = lifecycle_peer("nl-eth1");
	probe_due("after it", "the neighbor missing", peer == NULL, false);
	if (peer)
		probe_due("after it", "v6only", CHECK_FLAG(peer->flags, PEER_FLAG_IFPEER_V6ONLY),
			  0);
	probe_end_case("lifecycle", "interface neighbor made, then the listening");

	/* nl-eth1 is there without v6only */
	probe_call("neighbor nl-eth1 interface v6only");
	lifecycle_run("neighbor nl-eth1 interface v6only", CMD_SUCCESS, "", changed, NULL);
	peer = lifecycle_peer("nl-eth1");
	probe_due("after it", "the neighbor missing", peer == NULL, false);
	if (peer) {
		probe_due("after it", "v6only", CHECK_FLAG(peer->flags, PEER_FLAG_IFPEER_V6ONLY),
			  PEER_FLAG_IFPEER_V6ONLY);
		probe_due("after it", "the reset cause", peer->last_reset, PEER_DOWN_V6ONLY_CHANGE);
		lifecycle_stop_due(0, peer);
		lifecycle_first_argument_due(1, NOTIFY, (uintptr_t)peer->connection);
		lifecycle_first_argument_due(2, RESET, (uintptr_t)peer);
	}
	lifecycle_socket_due(3);
	lifecycle_setup("after it", "no neighbor nl-eth1 interface");
	probe_end_case("lifecycle", "v6only turned on for an interface neighbor that is there");

	probe_call("neighbor nl-eth2 interface v6only");
	lifecycle_run("neighbor nl-eth2 interface v6only", CMD_SUCCESS, "", v6only, NULL);
	peer = lifecycle_peer("nl-eth2");
	probe_due("after it", "the neighbor missing", peer == NULL, false);
	if (peer) {
		probe_due("after it", "v6only", CHECK_FLAG(peer->flags, PEER_FLAG_IFPEER_V6ONLY),
			  PEER_FLAG_IFPEER_V6ONLY);
		lifecycle_stop_due(0, peer);
	}
	lifecycle_socket_due(1);
	lifecycle_setup("after it", "no neighbor nl-eth2 interface");
	probe_end_case("lifecycle", "interface neighbor made with v6only");

	/* kept: the neighbor is made before the group is looked up */
	probe_call("neighbor nl-eth3 interface peer-group NLX");
	lifecycle_run("neighbor nl-eth3 interface peer-group NLX", CMD_WARNING_CONFIG_FAILED,
		      NO_GROUP, none, NULL);
	probe_due("after it", "the neighbor missing", lifecycle_peer("nl-eth3") == NULL, false);
	lifecycle_setup("after it", "no neighbor nl-eth3 interface");
	probe_end_case("lifecycle", "interface neighbor made, then refused for the group");

	probe_call("neighbor nl-eth4 interface peer-group NLG");
	lifecycle_setup("before it", "neighbor NLG peer-group");
	lifecycle_setup("before it", "neighbor NLG remote-as 65060");
	lifecycle_run("neighbor nl-eth4 interface peer-group NLG", CMD_SUCCESS, "", v6only,
		      lifecycle_fact_eth4_member);
	lifecycle_socket_due(1);
	probe_due("at the listening", "the neighbor being a member", at.fact_at[1], true);
	if (lifecycle_peer("nl-eth4"))
		lifecycle_stop_due(0, lifecycle_peer("nl-eth4"));
	probe_end_case("lifecycle", "interface neighbor bound to a group, then the listening");

	/* kept: the refusal of the bind comes behind the listening */
	probe_call("neighbor nl-eth4 interface peer-group PG");
	lifecycle_run("neighbor nl-eth4 interface peer-group PG", CMD_WARNING_CONFIG_FAILED,
		      CANT_CHANGE, listening, NULL);
	lifecycle_socket_due(0);
	probe_due("at the listening", "the bytes printed", at.answer_at[0], 0);
	probe_due("after it", "the neighbor in its group", lifecycle_fact_eth4_member(), true);
	lifecycle_setup("after it", "no neighbor nl-eth4 interface");
	lifecycle_setup("after it", "no neighbor NLG peer-group");
	probe_end_case("lifecycle", "interface neighbor in another group listens, then refuses");

	probe_call("neighbor PG interface");
	lifecycle_run("neighbor PG interface", CMD_WARNING_CONFIG_FAILED,
		      "% Name conflict with peer-group \n", none, NULL);
	probe_due("after it", "a neighbor PG", lifecycle_peer("PG") != NULL, false);
	probe_end_case("lifecycle", "interface named like a group");
}

/* The group itself. */
static void lifecycle_group_cases(void)
{
	static const char *const none[] = { NULL };

	probe_call("neighbor r1-eth0 peer-group");
	lifecycle_run("neighbor r1-eth0 peer-group", CMD_WARNING_CONFIG_FAILED,
		      "% Name conflict with interface: \n", none, NULL);
	probe_due("after it", "a group r1-eth0", lifecycle_group("r1-eth0") != NULL, false);
	probe_end_case("lifecycle", "group named like the interface neighbor");

	probe_call("neighbor NLG peer-group");
	lifecycle_run("neighbor NLG peer-group", CMD_SUCCESS, "", none, NULL);
	probe_due("after it", "the group missing", lifecycle_group("NLG") == NULL, false);
	lifecycle_setup("after it", "no neighbor NLG peer-group");
	probe_end_case("lifecycle", "group made");
}

/* Binding a member. */
static void lifecycle_member_cases(void)
{
	static const char *const listening[] = { SOCKET, NULL };
	/* the copy of the group's settings calls bgp_md5_set() for an address */
	static const char *const made[] = { CANCEL, CANCEL, CANCEL, CANCEL, MD5,
					    CANCEL, CANCEL, CANCEL, CANCEL, NULL };
	static const char *const made_listening[] = { CANCEL, CANCEL, CANCEL, CANCEL, MD5, CANCEL,
						      CANCEL, CANCEL, CANCEL, SOCKET, NULL };
	static const char *const none[] = { NULL };
	struct peer *member = probe_neighbor(PROBE_MEMBER);

	probe_call("neighbor 192.0.2.130 peer-group PG");
	lifecycle_run("neighbor 192.0.2.130 peer-group PG", CMD_WARNING_CONFIG_FAILED, DYNAMIC,
		      none, NULL);
	probe_end_case("lifecycle", "member: the dynamic neighbor");

	probe_call("neighbor nl-eth9 peer-group PG");
	lifecycle_run("neighbor nl-eth9 peer-group PG", CMD_WARNING_CONFIG_FAILED,
		      "% Malformed address or name: nl-eth9\n", none, NULL);
	probe_end_case("lifecycle", "member: a name that is no neighbor");

	probe_call("neighbor 192.0.2.51 peer-group NLX");
	lifecycle_run("neighbor 192.0.2.51 peer-group NLX", CMD_WARNING_CONFIG_FAILED, NO_GROUP,
		      none, NULL);
	probe_due("after it", "a neighbor 192.0.2.51", lifecycle_peer("192.0.2.51") != NULL, false);
	probe_end_case("lifecycle", "member: a group that is not there");

	probe_call("neighbor 192.0.2.3 peer-group NLG");
	lifecycle_setup("before it", "neighbor NLG peer-group");
	lifecycle_run("neighbor 192.0.2.3 peer-group NLG", CMD_WARNING_CONFIG_FAILED, CANT_CHANGE,
		      none, NULL);
	probe_due("after it", "the group of the member", member->group != probe_group(), false);
	probe_end_case("lifecycle", "member of another group");

	/* kept: the early accept of bgpd.c still listens */
	probe_call("neighbor 192.0.2.3 peer-group PG");
	lifecycle_run("neighbor 192.0.2.3 peer-group PG", CMD_SUCCESS, "", listening, NULL);
	lifecycle_socket_due(0);
	probe_due("after it", "the group of the member", member->group != probe_group(), false);
	probe_end_case("lifecycle", "member of its own group again listens");

	/* NLG is there without an AS */
	probe_call("neighbor 192.0.2.53 peer-group NLG");
	lifecycle_run("neighbor 192.0.2.53 peer-group NLG", CMD_SUCCESS, "", made, NULL);
	probe_due("after it", "the neighbor missing", lifecycle_peer("192.0.2.53") == NULL, false);
	lifecycle_setup("after it", "no neighbor 192.0.2.53");
	probe_end_case("lifecycle", "new member of a group without an AS does not listen");

	probe_call("neighbor 192.0.2.52 peer-group NLG");
	lifecycle_setup("before it", "neighbor NLG remote-as 65060");
	lifecycle_run("neighbor 192.0.2.52 peer-group NLG", CMD_SUCCESS, "", made_listening,
		      lifecycle_fact_52_member);
	lifecycle_socket_due(9);
	probe_due("at the listening", "the neighbor being a member", at.fact_at[9], true);
	lifecycle_setup("after it", "no neighbor 192.0.2.52");
	lifecycle_setup("after it", "no neighbor NLG peer-group");
	probe_end_case("lifecycle", "new member of a group with an AS, then the listening");

	probe_call("neighbor 192.0.2.54 peer-group NLT");
	lifecycle_setup("before it", "neighbor NLT peer-group");
	lifecycle_setup("before it", "neighbor NLT remote-as 65014");
	lifecycle_setup("before it", "neighbor NLT ttl-security hops 2");
	lifecycle_setup("before it", "neighbor 192.0.2.54 remote-as 65014");
	lifecycle_setup("before it", "neighbor 192.0.2.54 ebgp-multihop 3");
	lifecycle_run("neighbor 192.0.2.54 peer-group NLT", CMD_WARNING_CONFIG_FAILED, TTL_HACK,
		      none, NULL);
	probe_due("after it", "the neighbor being a member",
		  lifecycle_peer("192.0.2.54") && lifecycle_peer("192.0.2.54")->group, false);
	lifecycle_setup("after it", "no neighbor 192.0.2.54");
	lifecycle_setup("after it", "no neighbor NLT peer-group");
	probe_end_case("lifecycle", "member with ebgp-multihop of a group with ttl-security");
}

/*
 * Part 2: removing a neighbor, a group or a member, listening, the
 * password. The objects of these cases are their own: 192.0.2.60 to
 * 192.0.2.69, nl2-eth1 and nl2-eth2, the groups NL2G and NL2H (NL2X is
 * never made), the listen ranges 198.51.100.0/24, 203.0.113.0/24,
 * 2001:db8:5::/48, 2001:db8:6::/48 and ::/0, the dynamic neighbor
 * 198.51.100.5 of NL2G, and 192.0.2.62 in RED.
 *
 * A command that deletes a neighbor is compared without its calls of
 * event_cancel(): peer_delete() stops the timers of the connection
 * (bgp_stop(), bgp_timer_set() for the state Deleted) many times, a number
 * that was not established for this program. Every other call is compared
 * in its order and counted. Not seen: the stop of the listening that
 * reaches bgp_handle_socket() (it needs an instance of a VRF without a
 * neighbor: the fixture's RED keeps 192.0.2.6, and no case makes an
 * instance), the doppelganger of a neighbor (it needs a connection), and
 * peer_notify_unconfig() inside bgpd.c (the removal of a group).
 */
#define RED_BGP	  "router bgp 65001 vrf RED"
#define UNCONFIG  "peer_notify_unconfig"
#define TERMINATE "bgp_zebra_terminate_radv"

#define NO_GROUP_RM "% Create the peer-group first\n"
#define NO_IF_RM    "% Create the bgp interface first\n"
#define NO_GROUP_LR "% Peer-group does not exist\n"
#define NOT_FOUND_LR                                                                              \
	"% Range specified cannot be deleted because it is not part of current config.\n"
#define NO_AS	 "% Specify remote-as or peer-group remote AS first\n"
#define NO_PEER	 "% Specify remote-as or peer-group commands first\n"
#define TCPSIG	 "% Error while applying TCP-Sig to session(s)\n"
#define INVALID	 "% Invalid value\n"
#define ATTACHED "% Same listen range is attached to peer-group NL2G\n"
#define OVERLAPS "% Listen range overlaps with existing listen range\n"
#define OPEN_V6                                                                                   \
	"% Listen range ::/0 of peer-group NL2G accepts connections from any address without "    \
	"a password\n"

/* The calls due in the log, other than event_cancel(): where each one is. */
static int nl2_at[LIFECYCLE_AT_MAX];

/* A line the case needs before or after its command, in the instance enter. */
static void nl2_setup(const char *enter, const char *when, const char *line)
{
	char what[128];

	snprintfrr(what, sizeof(what), "the result of '%s'", line);
	probe_due(when, what, probe_setup(enter, line), CMD_SUCCESS);
}

/*
 * As lifecycle_run(), in the instance enter, without the calls of event_cancel():
 * every other call is due in the order of calls (NULL at its end), and
 * nl2_at[k] is where the k-th of them is in the log.
 */
static void nl2_run(const char *enter, const char *line, int result, const char *text,
		    const char *const *calls, uint64_t (*fact)(void))
{
	const struct probe_logged *record;
	char when[64];
	int seen = 0;
	int n = 0;
	int i;

	while (calls[n])
		n++;
	memset(&at, 0, sizeof(at));
	memset(nl2_at, 0, sizeof(nl2_at));
	at.fact = fact;
	probe_at_call = lifecycle_at_call;
	probe_due("after it", "the result", probe_command(enter, line), result);
	probe_at_call = NULL;
	at.fact = NULL;
	probe_due("after it", "what the command printed being another",
		  strcmp(probe_answer(), text) != 0, false);
	probe_due("after it", "more calls than the log keeps",
		  probe_calls_total() > PROBE_CALLS_KEPT, false);
	for (i = 0; i < probe_calls_total() && i < PROBE_CALLS_KEPT; i++) {
		snprintfrr(when, sizeof(when), "at call %d", i);
		record = probe_logged(i);
		probe_due(when, "the record missing", record == NULL, false);
		if (!record)
			return;
		if (strcmp(record->callee, CANCEL) == 0)
			continue;
		probe_due(when, "a call beyond the ones due", seen >= n, false);
		if (seen >= n)
			return;
		probe_due(when, "another function", strcmp(record->callee, calls[seen]) != 0,
			  false);
		if (seen < LIFECYCLE_AT_MAX)
			nl2_at[seen] = i;
		seen++;
	}
	probe_due("after it", "the number of calls other than event_cancel()", seen, n);
}

/* The k-th call due (nl2_run()) is of callee, for the instance bgp, with a0 first. */
static void nl2_call_due(int k, const char *callee, struct bgp *bgp, uintptr_t a0)
{
	const struct probe_logged *record;

	if (k >= LIFECYCLE_AT_MAX || nl2_at[k] >= probe_calls_total())
		return;
	record = probe_logged(nl2_at[k]);
	if (!record || strcmp(record->callee, callee) != 0)
		return;
	probe_due("after it", "another instance of a call", record->bgp != bgp, false);
	probe_due("after it", "another first argument of a call", record->arg[0], a0);
}

/* The facts at a call. */
static uint64_t nl2_fact_61(void)
{
	return lifecycle_peer("192.0.2.61") != NULL;
}

static uint64_t nl2_fact_68(void)
{
	return lifecycle_peer("192.0.2.68") != NULL;
}

static uint64_t nl2_fact_ranges(void)
{
	struct peer_group *group = lifecycle_group("NL2G");

	return group ? listcount(group->listen_range[AFI_IP]) : 0;
}

static uint64_t nl2_fact_password(void)
{
	struct peer *peer = lifecycle_peer("192.0.2.60");

	return peer && peer->password && strcmp(peer->password, "s1") == 0;
}

static struct peer *nl2_red_peer(const char *address)
{
	union sockunion su;

	if (str2sockunion(address, &su) < 0)
		return NULL;
	return peer_lookup(probe_neighbor(PROBE_RED)->bgp, &su);
}

/* no neighbor with an address (kept: the AS given is not looked at). */
static void nl2_address_removal_cases(void)
{
	static const char *const none[] = { NULL };
	static const char *const unconfig[] = { UNCONFIG, NULL };
	static const char *const terminate[] = { TERMINATE, UNCONFIG, NULL };
	struct peer *dynamic = probe_neighbor(PROBE_DYNAMIC);
	struct bgp *red = probe_neighbor(PROBE_RED)->bgp;
	struct peer *peer;
	uintptr_t connection;

	/* kept: no neighbor, success */
	probe_call("no neighbor 192.0.2.60");
	lifecycle_run("no neighbor 192.0.2.60", CMD_SUCCESS, "", none, NULL);
	probe_end_case("lifecycle", "removal of an address without a neighbor");

	probe_call("no neighbor 192.0.2.60 remote-as 65099");
	lifecycle_setup("before it", "neighbor 192.0.2.60 remote-as 65060");
	connection = (uintptr_t)lifecycle_peer("192.0.2.60")->connection;
	nl2_run(DEF, "no neighbor 192.0.2.60 remote-as 65099", CMD_SUCCESS, "", unconfig, NULL);
	nl2_call_due(0, UNCONFIG, lifecycle_bgp, connection);
	probe_due("after it", "the neighbor being there", lifecycle_peer("192.0.2.60") != NULL,
		  false);
	probe_end_case("lifecycle", "removal of a neighbor with another AS given");

	probe_call("no neighbor 192.0.2.61");
	lifecycle_setup("before it", "neighbor 192.0.2.61 remote-as 65061");
	lifecycle_setup("before it", "neighbor 192.0.2.61 capability extended-nexthop");
	peer = lifecycle_peer("192.0.2.61");
	connection = (uintptr_t)peer->connection;
	nl2_run(DEF, "no neighbor 192.0.2.61", CMD_SUCCESS, "", terminate, nl2_fact_61);
	nl2_call_due(0, TERMINATE, lifecycle_bgp, (uintptr_t)peer);
	nl2_call_due(1, UNCONFIG, lifecycle_bgp, connection);
	probe_due("at the end of router advertisements", "the neighbor being there",
		  at.fact_at[nl2_at[0]], true);
	probe_due("after it", "the neighbor being there", lifecycle_peer("192.0.2.61") != NULL,
		  false);
	probe_end_case("lifecycle", "removal of a neighbor with extended next-hop");

	probe_call("no neighbor 192.0.2.130");
	lifecycle_run("no neighbor 192.0.2.130", CMD_WARNING_CONFIG_FAILED, DYNAMIC, none, NULL);
	probe_due("after it", "the dynamic neighbor missing",
		  lifecycle_peer("192.0.2.130") != dynamic, false);
	probe_end_case("lifecycle", "removal of the dynamic neighbor");

	/* RED keeps 192.0.2.6: the stop of the listening calls nothing */
	probe_call("no neighbor 192.0.2.62 in RED");
	nl2_setup(RED_BGP, "before it", "neighbor 192.0.2.62 remote-as 65062");
	connection = (uintptr_t)nl2_red_peer("192.0.2.62")->connection;
	nl2_run(RED_BGP, "no neighbor 192.0.2.62", CMD_SUCCESS, "", unconfig, NULL);
	nl2_call_due(0, UNCONFIG, red, connection);
	probe_due("after it", "the neighbor being there", nl2_red_peer("192.0.2.62") != NULL,
		  false);
	probe_end_case("lifecycle", "removal of a neighbor in RED");

	probe_call("no neighbor 192.0.2.63 in RED");
	nl2_run(RED_BGP, "no neighbor 192.0.2.63", CMD_SUCCESS, "", none, NULL);
	probe_end_case("lifecycle", "removal of an address without a neighbor in RED");
}

/* no neighbor with a name: a neighbor on an interface or a group. */
static void nl2_name_removal_cases(void)
{
	static const char *const none[] = { NULL };
	static const char *const unconfig[] = { UNCONFIG, NULL };
	static const char *const terminate[] = { TERMINATE, NULL };
	struct peer *peer;
	uintptr_t connection;

	/* kept: no stop of the listening (none due in the default instance) */
	probe_call("no neighbor nl2-eth1");
	lifecycle_setup("before it", "neighbor nl2-eth1 interface");
	connection = (uintptr_t)lifecycle_peer("nl2-eth1")->connection;
	nl2_run(DEF, "no neighbor nl2-eth1", CMD_SUCCESS, "", unconfig, NULL);
	nl2_call_due(0, UNCONFIG, lifecycle_bgp, connection);
	probe_due("after it", "the neighbor being there", lifecycle_peer("nl2-eth1") != NULL,
		  false);
	probe_end_case("lifecycle", "removal of an interface neighbor by its name");

	/* inside bgpd.c: peer_notify_unconfig() not seen, the end of RAs seen */
	probe_call("no neighbor NL2G");
	lifecycle_setup("before it", "neighbor NL2G peer-group");
	lifecycle_setup("before it", "neighbor NL2G remote-as 65070");
	lifecycle_setup("before it", "neighbor 192.0.2.64 peer-group NL2G");
	lifecycle_setup("before it", "neighbor 192.0.2.64 capability extended-nexthop");
	lifecycle_setup("before it", "neighbor 192.0.2.65 peer-group NL2G");
	peer = lifecycle_peer("192.0.2.64");
	nl2_run(DEF, "no neighbor NL2G", CMD_SUCCESS, "", terminate, NULL);
	nl2_call_due(0, TERMINATE, lifecycle_bgp, (uintptr_t)peer);
	probe_due("after it", "the group being there", lifecycle_group("NL2G") != NULL, false);
	probe_due("after it", "a member being there",
		  lifecycle_peer("192.0.2.64") != NULL || lifecycle_peer("192.0.2.65") != NULL,
		  false);
	probe_end_case("lifecycle", "removal of a group by its name, with its members");

	/* kept: "%Peer" without a space */
	probe_call("no neighbor NL2G with an IPv4 range");
	lifecycle_setup("before it", "neighbor NL2G peer-group");
	lifecycle_setup("before it", "neighbor NL2G remote-as 65070");
	lifecycle_setup("before it", "bgp listen range 198.51.100.0/24 peer-group NL2G");
	lifecycle_run("no neighbor NL2G", CMD_WARNING_CONFIG_FAILED,
		      "%Peer-group NL2G is attached to 1 listen-range(s), delete them first\n",
		      none, NULL);
	probe_due("after it", "the group missing", lifecycle_group("NL2G") == NULL, false);
	probe_end_case("lifecycle", "removal of a group with a listen range");

	/* the count is the one of the first family with a range */
	probe_call("no neighbor NL2G with two IPv6 ranges");
	lifecycle_setup("before it", "bgp listen range 2001:db8:5::/48 peer-group NL2G");
	lifecycle_setup("before it", "bgp listen range 2001:db8:6::/48 peer-group NL2G");
	lifecycle_setup("before it", "no bgp listen range 198.51.100.0/24 peer-group NL2G");
	lifecycle_run("no neighbor NL2G", CMD_WARNING_CONFIG_FAILED,
		      "%Peer-group NL2G is attached to 2 listen-range(s), delete them first\n",
		      none, NULL);
	probe_due("after it", "the group missing", lifecycle_group("NL2G") == NULL, false);
	lifecycle_setup("after it", "no bgp listen range 2001:db8:5::/48 peer-group NL2G");
	lifecycle_setup("after it", "no bgp listen range 2001:db8:6::/48 peer-group NL2G");
	lifecycle_setup("after it", "no neighbor NL2G peer-group");
	probe_end_case("lifecycle", "removal of a group with two IPv6 ranges");

	probe_call("no neighbor NL2X");
	lifecycle_run("no neighbor NL2X", CMD_WARNING_CONFIG_FAILED, NO_GROUP_RM, none, NULL);
	probe_end_case("lifecycle", "removal of a name that is neither");
}

/* no neighbor WORD interface (kept: the rest of the line is not looked at). */
static void nl2_interface_removal_cases(void)
{
	static const char *const none[] = { NULL };
	static const char *const unconfig[] = { UNCONFIG, NULL };
	uintptr_t connection;

	probe_call("no neighbor nl2-eth2 interface");
	lifecycle_run("no neighbor nl2-eth2 interface", CMD_WARNING_CONFIG_FAILED, NO_IF_RM, none,
		      NULL);
	probe_end_case("lifecycle", "interface removal without the neighbor");

	probe_call("no neighbor nl2-eth2 interface peer-group NL2X remote-as 65000");
	lifecycle_setup("before it", "neighbor nl2-eth2 interface v6only");
	connection = (uintptr_t)lifecycle_peer("nl2-eth2")->connection;
	nl2_run(DEF, "no neighbor nl2-eth2 interface peer-group NL2X remote-as 65000", CMD_SUCCESS,
		"", unconfig, NULL);
	nl2_call_due(0, UNCONFIG, lifecycle_bgp, connection);
	probe_due("after it", "the neighbor being there", lifecycle_peer("nl2-eth2") != NULL,
		  false);
	probe_end_case("lifecycle", "interface removal with a group and an AS not looked at");

	probe_call("no neighbor PG interface");
	lifecycle_run("no neighbor PG interface", CMD_WARNING_CONFIG_FAILED, NO_IF_RM, none, NULL);
	probe_due("after it", "the group missing", lifecycle_group("PG") != probe_group(), false);
	probe_end_case("lifecycle", "interface removal of a group's name");
}

/* no neighbor WORD peer-group. */
static void nl2_group_removal_cases(void)
{
	static const char *const none[] = { NULL };
	struct peer_group *group = probe_group();
	unsigned int members = listcount(group->peer);

	/* peer_group_notify_unconfig() and peer_group_delete() are bgpd.c's */
	probe_call("no neighbor NL2G peer-group");
	lifecycle_setup("before it", "neighbor NL2G peer-group");
	lifecycle_setup("before it", "neighbor 192.0.2.66 peer-group NL2G");
	nl2_run(DEF, "no neighbor NL2G peer-group", CMD_SUCCESS, "", none, NULL);
	probe_due("after it", "the group being there", lifecycle_group("NL2G") != NULL, false);
	probe_due("after it", "the member being there", lifecycle_peer("192.0.2.66") != NULL,
		  false);
	probe_end_case("lifecycle", "group removed with its member");

	probe_call("no neighbor PG peer-group");
	lifecycle_run("no neighbor PG peer-group", CMD_WARNING_CONFIG_FAILED,
		      "%Peer-group PG is attached to 1 listen-range(s), delete them first\n", none,
		      NULL);
	probe_due("after it", "the group missing", lifecycle_group("PG") != group, false);
	probe_due("after it", "the number of its members", listcount(group->peer), members);
	probe_due("after it", "the number of its ranges", listcount(group->listen_range[AFI_IP]),
		  1);
	probe_end_case("lifecycle", "group removal refused for its listen range");

	probe_call("no neighbor NL2X peer-group");
	lifecycle_run("no neighbor NL2X peer-group", CMD_WARNING_CONFIG_FAILED, NO_GROUP_RM, none,
		      NULL);
	probe_end_case("lifecycle", "group removal of a group that is not there");

	probe_call("no neighbor r1-eth0 peer-group");
	lifecycle_run("no neighbor r1-eth0 peer-group", CMD_WARNING_CONFIG_FAILED, NO_GROUP_RM,
		      none, NULL);
	probe_due("after it", "the interface neighbor missing",
		  lifecycle_peer("r1-eth0") != probe_neighbor(PROBE_INTERFACE), false);
	probe_end_case("lifecycle", "group removal of an interface neighbor's name");
}

/* no neighbor X peer-group G (kept: X is deleted, member of G or not). */
static void nl2_member_removal_cases(void)
{
	static const char *const none[] = { NULL };
	static const char *const unconfig[] = { UNCONFIG, NULL };
	static const char *const terminate[] = { TERMINATE, UNCONFIG, NULL };
	struct peer *peer;
	uintptr_t connection;

	probe_call("no neighbor 192.0.2.66 peer-group NL2H");
	lifecycle_setup("before it", "neighbor NL2G peer-group");
	lifecycle_setup("before it", "neighbor NL2G remote-as 65070");
	lifecycle_setup("before it", "neighbor NL2H peer-group");
	lifecycle_setup("before it", "neighbor 192.0.2.66 peer-group NL2G");
	lifecycle_setup("before it", "neighbor 192.0.2.66 description own");
	lifecycle_setup("before it", "neighbor 192.0.2.66 timers 10 30");
	connection = (uintptr_t)lifecycle_peer("192.0.2.66")->connection;
	nl2_run(DEF, "no neighbor 192.0.2.66 peer-group NL2H", CMD_SUCCESS, "", unconfig, NULL);
	nl2_call_due(0, UNCONFIG, lifecycle_bgp, connection);
	probe_due("after it", "the neighbor being there", lifecycle_peer("192.0.2.66") != NULL,
		  false);
	probe_due("after it", "the members of NL2G", listcount(lifecycle_group("NL2G")->peer), 0);
	probe_end_case("lifecycle", "a member of another group with its own settings is deleted");

	probe_call("no neighbor 192.0.2.67 peer-group NL2X");
	lifecycle_setup("before it", "neighbor 192.0.2.67 remote-as 65067");
	lifecycle_run("no neighbor 192.0.2.67 peer-group NL2X", CMD_WARNING_CONFIG_FAILED,
		      NO_GROUP, none, NULL);
	probe_due("after it", "the neighbor missing", lifecycle_peer("192.0.2.67") == NULL, false);
	probe_end_case("lifecycle", "member removal with a group that is not there");

	probe_call("no neighbor 192.0.2.67 peer-group NL2G");
	connection = (uintptr_t)lifecycle_peer("192.0.2.67")->connection;
	nl2_run(DEF, "no neighbor 192.0.2.67 peer-group NL2G", CMD_SUCCESS, "", unconfig, NULL);
	nl2_call_due(0, UNCONFIG, lifecycle_bgp, connection);
	probe_due("after it", "the neighbor being there", lifecycle_peer("192.0.2.67") != NULL,
		  false);
	probe_end_case("lifecycle", "a neighbor in no group is deleted");

	probe_call("no neighbor 192.0.2.68 peer-group PG");
	lifecycle_setup("before it", "neighbor 192.0.2.68 remote-as 65068");
	lifecycle_setup("before it", "neighbor 192.0.2.68 capability extended-nexthop");
	peer = lifecycle_peer("192.0.2.68");
	connection = (uintptr_t)peer->connection;
	nl2_run(DEF, "no neighbor 192.0.2.68 peer-group PG", CMD_SUCCESS, "", terminate,
		nl2_fact_68);
	nl2_call_due(0, TERMINATE, lifecycle_bgp, (uintptr_t)peer);
	nl2_call_due(1, UNCONFIG, lifecycle_bgp, connection);
	probe_due("at the end of router advertisements", "the neighbor being there",
		  at.fact_at[nl2_at[0]], true);
	probe_due("after it", "the neighbor being there", lifecycle_peer("192.0.2.68") != NULL,
		  false);
	probe_end_case("lifecycle", "member removal of a neighbor with extended next-hop");

	probe_call("no neighbor 192.0.2.130 peer-group PG");
	lifecycle_run("no neighbor 192.0.2.130 peer-group PG", CMD_WARNING_CONFIG_FAILED, DYNAMIC,
		      none, NULL);
	probe_due("after it", "the dynamic neighbor missing",
		  lifecycle_peer("192.0.2.130") != probe_neighbor(PROBE_DYNAMIC), false);
	probe_end_case("lifecycle", "member removal of the dynamic neighbor");

	probe_call("no neighbor 192.0.2.69 peer-group PG");
	lifecycle_run("no neighbor 192.0.2.69 peer-group PG", CMD_WARNING_CONFIG_FAILED, NO_PEER,
		      none, NULL);
	probe_end_case("lifecycle", "member removal of an address without a neighbor");

	probe_call("no neighbor nl2-eth3 peer-group PG");
	lifecycle_run("no neighbor nl2-eth3 peer-group PG", CMD_WARNING_CONFIG_FAILED,
		      "% Malformed address or name: nl2-eth3\n", none, NULL);
	probe_end_case("lifecycle", "member removal of a name without a neighbor");

	lifecycle_setup("after it", "no neighbor NL2G peer-group");
	lifecycle_setup("after it", "no neighbor NL2H peer-group");
}

/* bgp listen range. */
static void nl2_listen_range_cases(void)
{
	static const char *const none[] = { NULL };
	static const char *const listening[] = { SOCKET, NULL };
	struct peer_group *group;

	probe_call("bgp listen range 198.51.100.0/24 peer-group NL2G");
	lifecycle_setup("before it", "neighbor NL2G peer-group");
	lifecycle_setup("before it", "neighbor NL2G remote-as 65070");
	lifecycle_run("bgp listen range 198.51.100.0/24 peer-group NL2G", CMD_SUCCESS, "",
		      listening, nl2_fact_ranges);
	lifecycle_socket_due(0);
	probe_due("at the listening", "the ranges of the group", at.fact_at[0], 0);
	probe_due("after it", "the ranges of the group", nl2_fact_ranges(), 1);
	probe_end_case("lifecycle", "listen range added behind the listening");

	/* kept: the range in place calls nothing, not even the listening */
	probe_call("bgp listen range 198.51.100.0/24 peer-group NL2G again");
	lifecycle_run("bgp listen range 198.51.100.0/24 peer-group NL2G", CMD_SUCCESS, "", none,
		      NULL);
	probe_due("after it", "the ranges of the group", nl2_fact_ranges(), 1);
	probe_end_case("lifecycle", "listen range in place");

	probe_call("bgp listen range 198.51.100.7/24 peer-group NL2G");
	lifecycle_run("bgp listen range 198.51.100.7/24 peer-group NL2G", CMD_SUCCESS, "", none,
		      NULL);
	probe_due("after it", "the ranges of the group", nl2_fact_ranges(), 1);
	probe_end_case("lifecycle", "listen range in place after the mask");

	/* kept: the listening comes before the refusal of bgpd.c */
	probe_call("bgp listen range 203.0.113.0/24 peer-group NL2H");
	lifecycle_setup("before it", "neighbor NL2H peer-group");
	lifecycle_run("bgp listen range 203.0.113.0/24 peer-group NL2H", CMD_WARNING_CONFIG_FAILED,
		      NO_AS, listening, NULL);
	lifecycle_socket_due(0);
	probe_due("at the listening", "the bytes printed", at.answer_at[0], 0);
	group = lifecycle_group("NL2H");
	probe_due("after it", "the ranges of NL2H",
		  group ? listcount(group->listen_range[AFI_IP]) : 1, 0);
	probe_end_case("lifecycle", "listen range of a group without an AS listens, then refuses");

	probe_call("bgp listen range 198.51.100.0/24 peer-group NL2H");
	lifecycle_run("bgp listen range 198.51.100.0/24 peer-group NL2H",
		      CMD_WARNING_CONFIG_FAILED, ATTACHED, none, NULL);
	probe_end_case("lifecycle", "listen range attached to another group");

	/* the attached range is refused before the group is looked up */
	probe_call("bgp listen range 198.51.100.0/24 peer-group NL2X");
	lifecycle_run("bgp listen range 198.51.100.0/24 peer-group NL2X",
		      CMD_WARNING_CONFIG_FAILED, ATTACHED, none, NULL);
	probe_end_case("lifecycle", "listen range attached, a group that is not there");

	probe_call("bgp listen range 198.51.100.0/25 peer-group NL2G");
	lifecycle_run("bgp listen range 198.51.100.0/25 peer-group NL2G",
		      CMD_WARNING_CONFIG_FAILED, OVERLAPS, none, NULL);
	probe_due("after it", "the ranges of the group", nl2_fact_ranges(), 1);
	probe_end_case("lifecycle", "listen range inside one of its own group");

	probe_call("bgp listen range 198.51.0.0/16 peer-group NL2X");
	lifecycle_run("bgp listen range 198.51.0.0/16 peer-group NL2X", CMD_WARNING_CONFIG_FAILED,
		      OVERLAPS, none, NULL);
	probe_end_case("lifecycle", "listen range around another, a group that is not there");

	probe_call("bgp listen range 203.0.113.0/24 peer-group NL2X");
	lifecycle_run("bgp listen range 203.0.113.0/24 peer-group NL2X", CMD_WARNING_CONFIG_FAILED,
		      NO_GROUP, none, NULL);
	probe_end_case("lifecycle", "listen range of a group that is not there");

	probe_call("bgp listen range fe80::/64 peer-group NL2G");
	lifecycle_run("bgp listen range fe80::/64 peer-group NL2G", CMD_WARNING_CONFIG_FAILED,
		      "% Malformed listen range (link-local address)\n", none, NULL);
	probe_end_case("lifecycle", "listen range of link-local addresses");

	/* the warning comes behind the listening */
	probe_call("bgp listen range ::/0 peer-group NL2G");
	lifecycle_run("bgp listen range ::/0 peer-group NL2G", CMD_SUCCESS, OPEN_V6, listening,
		      NULL);
	lifecycle_socket_due(0);
	probe_due("at the listening", "the bytes printed", at.answer_at[0], 0);
	lifecycle_setup("after it", "no bgp listen range ::/0 peer-group NL2G");
	probe_end_case("lifecycle", "listen range of every address without a password");

	probe_call("bgp listen range ::/0 peer-group NL2G with a password");
	lifecycle_setup("before it", "neighbor NL2G password s1");
	lifecycle_run("bgp listen range ::/0 peer-group NL2G", CMD_SUCCESS, "", listening, NULL);
	lifecycle_setup("after it", "no bgp listen range ::/0 peer-group NL2G");
	probe_end_case("lifecycle", "listen range of every address with a password");

	lifecycle_setup("after it", "no bgp listen range 198.51.100.0/24 peer-group NL2G");
	lifecycle_setup("after it", "no neighbor NL2G peer-group");
	lifecycle_setup("after it", "no neighbor NL2H peer-group");
}

/* no bgp listen range. */
static void nl2_listen_range_removal_cases(void)
{
	static const char *const none[] = { NULL };
	struct peer_group *pg = probe_group();
	struct peer *dynamic;
	union sockunion su;
	int count;

	probe_call("no bgp listen range 198.51.100.0/24 peer-group NL2X");
	lifecycle_run("no bgp listen range 198.51.100.0/24 peer-group NL2X",
		      CMD_WARNING_CONFIG_FAILED, NO_GROUP_LR, none, NULL);
	probe_end_case("lifecycle", "listen range removal of a group that is not there");

	probe_call("no bgp listen range 198.51.100.0/24 peer-group NL2G");
	lifecycle_setup("before it", "neighbor NL2G peer-group");
	lifecycle_setup("before it", "neighbor NL2G remote-as 65070");
	lifecycle_run("no bgp listen range 198.51.100.0/24 peer-group NL2G",
		      CMD_WARNING_CONFIG_FAILED, NOT_FOUND_LR, none, NULL);
	probe_end_case("lifecycle", "listen range removal of a range that is not there");

	probe_call("no bgp listen range 192.0.2.128/25 peer-group NL2G");
	lifecycle_run("no bgp listen range 192.0.2.128/25 peer-group NL2G",
		      CMD_WARNING_CONFIG_FAILED, NOT_FOUND_LR, none, NULL);
	probe_due("after it", "the ranges of PG", listcount(pg->listen_range[AFI_IP]), 1);
	probe_end_case("lifecycle", "listen range removal of another group's range");

	/* a dynamic neighbor of the range, made as the acceptance makes one */
	probe_call("no bgp listen range 198.51.100.9/24 peer-group NL2G");
	lifecycle_setup("before it", "bgp listen range 198.51.100.0/24 peer-group NL2G");
	count = lifecycle_bgp->dynamic_neighbors_count;
	memset(&su, 0, sizeof(su));
	probe_due("before it", "an address that does not parse",
		  str2sockunion("198.51.100.5", &su) < 0, false);
	dynamic = peer_lookup_dynamic_neighbor(lifecycle_bgp, &su);
	probe_due("before it", "the dynamic neighbor missing", dynamic == NULL, false);
	if (!dynamic) {
		lifecycle_setup("after it", "no bgp listen range 198.51.100.0/24 peer-group NL2G");
		lifecycle_setup("after it", "no neighbor NL2G peer-group");
		probe_end_case("lifecycle", "listen range removal deletes its dynamic neighbor");
		return;
	}
	lifecycle_run("no neighbor 198.51.100.5", CMD_WARNING_CONFIG_FAILED, DYNAMIC, none, NULL);
	lifecycle_run("no neighbor 198.51.100.5 peer-group NL2G", CMD_WARNING_CONFIG_FAILED,
		      DYNAMIC, none, NULL);
	probe_due("after the refusals", "the dynamic neighbor missing",
		  lifecycle_peer("198.51.100.5") != dynamic, false);
	nl2_run(DEF, "no bgp listen range 198.51.100.9/24 peer-group NL2G", CMD_SUCCESS, "", none,
		NULL);
	probe_due("after it", "the dynamic neighbor being there",
		  lifecycle_peer("198.51.100.5") != NULL, false);
	probe_due("after it", "the number of dynamic neighbors",
		  lifecycle_bgp->dynamic_neighbors_count, count);
	probe_due("after it", "the ranges of the group", nl2_fact_ranges(), 0);
	lifecycle_setup("after it", "no neighbor NL2G peer-group");
	probe_end_case("lifecycle", "listen range removal deletes its dynamic neighbor");
}

/* neighbor X password and its removal. */
static void nl2_password_cases(void)
{
	static const char *const none[] = { NULL };
	static const char *const set[] = { EVENT, MD5, NULL };
	static const char *const unset[] = { EVENT, NULL };
	static const char *const members[] = { EVENT, MD5, EVENT, MD5, NULL };
	static const char *const unset_members[] = { EVENT, EVENT, NULL };
	struct peer *peer, *own, *other, *third;
	char password[PEER_PASSWORD_MAXLEN + 2];
	char line[160];

	probe_call("neighbor 192.0.2.60 password s1");
	lifecycle_setup("before it", "neighbor 192.0.2.60 remote-as 65060");
	peer = lifecycle_peer("192.0.2.60");
	lifecycle_run("neighbor 192.0.2.60 password s1", CMD_SUCCESS, "", set, nl2_fact_password);
	lifecycle_stop_due(0, peer);
	lifecycle_first_argument_due(1, MD5, (uintptr_t)peer->connection);
	probe_due("at the password on the socket", "the password in place", at.fact_at[1], true);
	probe_due("after it", "the reset cause", peer->last_reset, PEER_DOWN_PASSWORD_CHANGE);
	probe_end_case("lifecycle", "password set, then on the socket");

	probe_call("neighbor 192.0.2.60 password s1 again");
	lifecycle_run("neighbor 192.0.2.60 password s1", CMD_SUCCESS, "", none, NULL);
	probe_due("after it", "the password", nl2_fact_password(), true);
	probe_end_case("lifecycle", "password in place");

	/* kept: the password is in place when the socket refuses it */
	probe_call("neighbor 192.0.2.60 password s2, the socket refuses");
	lifecycle_md5_answer = -1;
	lifecycle_run("neighbor 192.0.2.60 password s2", CMD_WARNING_CONFIG_FAILED, TCPSIG, set,
		      NULL);
	lifecycle_md5_answer = 0;
	lifecycle_stop_due(0, peer);
	probe_due("after it", "the password", peer->password && strcmp(peer->password, "s2") == 0,
		  true);
	probe_end_case("lifecycle", "password stored, then refused by the socket");

	memset(password, 'a', sizeof(password));
	password[PEER_PASSWORD_MAXLEN + 1] = '\0';
	snprintfrr(line, sizeof(line), "neighbor 192.0.2.60 password %s", password);
	probe_call("neighbor 192.0.2.60 password of 81 characters");
	lifecycle_run(line, CMD_WARNING_CONFIG_FAILED, INVALID, none, NULL);
	probe_due("after it", "the password", peer->password && strcmp(peer->password, "s2") == 0,
		  true);
	probe_end_case("lifecycle", "password too long");

	password[PEER_PASSWORD_MAXLEN] = '\0';
	snprintfrr(line, sizeof(line), "neighbor 192.0.2.60 password %s", password);
	probe_call("neighbor 192.0.2.60 password of 80 characters");
	lifecycle_run(line, CMD_SUCCESS, "", set, NULL);
	probe_due("after it", "the password",
		  peer->password && strcmp(peer->password, password) == 0, true);
	probe_end_case("lifecycle", "password of the longest length");

	probe_call("no neighbor 192.0.2.60 password");
	lifecycle_run("no neighbor 192.0.2.60 password", CMD_SUCCESS, "", unset, NULL);
	lifecycle_stop_due(0, peer);
	probe_due("after it", "the flag", CHECK_FLAG(peer->flags, PEER_FLAG_PASSWORD), 0);
	probe_due("after it", "a password", peer->password != NULL, false);
	probe_end_case("lifecycle", "password removed");

	probe_call("no neighbor 192.0.2.60 password again");
	lifecycle_run("no neighbor 192.0.2.60 password x", CMD_SUCCESS, "", none, NULL);
	lifecycle_setup("after it", "no neighbor 192.0.2.60");
	probe_end_case("lifecycle", "password removal without a password");

	probe_call("neighbor 192.0.2.130 password x");
	lifecycle_run("neighbor 192.0.2.130 password x", CMD_WARNING_CONFIG_FAILED, DYNAMIC, none,
		      NULL);
	probe_due("after it", "a password of the dynamic neighbor",
		  probe_neighbor(PROBE_DYNAMIC)->password != NULL, false);
	probe_end_case("lifecycle", "password of the dynamic neighbor");

	probe_call("neighbor 192.0.2.69 password x");
	lifecycle_run("neighbor 192.0.2.69 password x", CMD_WARNING_CONFIG_FAILED, NO_PEER, none,
		      NULL);
	probe_end_case("lifecycle", "password of an address without a neighbor");

	/* a group: the walk goes on after a refusal of the socket */
	probe_call("neighbor NL2G password g1, the socket refuses");
	lifecycle_setup("before it", "neighbor NL2G peer-group");
	lifecycle_setup("before it", "neighbor NL2G remote-as 65070");
	lifecycle_setup("before it", "neighbor 192.0.2.64 peer-group NL2G");
	lifecycle_setup("before it", "neighbor 192.0.2.65 peer-group NL2G");
	lifecycle_setup("before it", "neighbor 192.0.2.66 peer-group NL2G");
	lifecycle_setup("before it", "neighbor 192.0.2.65 password own");
	lifecycle_setup("before it", "bgp listen range ::/0 peer-group NL2G");
	other = lifecycle_peer("192.0.2.64");
	own = lifecycle_peer("192.0.2.65");
	third = lifecycle_peer("192.0.2.66");
	lifecycle_md5_answer = -1;
	lifecycle_run("neighbor NL2G password g1", CMD_WARNING_CONFIG_FAILED, TCPSIG, members,
		      NULL);
	lifecycle_md5_answer = 0;
	lifecycle_stop_due(0, other);
	lifecycle_first_argument_due(1, MD5, (uintptr_t)other->connection);
	lifecycle_stop_due(1, third);
	lifecycle_first_argument_due(3, MD5, (uintptr_t)third->connection);
	probe_due("after it", "the password of 192.0.2.66",
		  third->password && strcmp(third->password, "g1") == 0, true);
	probe_due("after it", "the password of 192.0.2.65",
		  own->password && strcmp(own->password, "own") == 0, true);
	probe_end_case("lifecycle", "group password stored, refused by the socket for each member");

	probe_call("neighbor NL2G password g1 again");
	lifecycle_run("neighbor NL2G password g1", CMD_SUCCESS, "", none, NULL);
	probe_end_case("lifecycle", "group password in place");

	/* the warning comes behind the walk of the members */
	probe_call("no neighbor NL2G password");
	lifecycle_run("no neighbor NL2G password", CMD_SUCCESS, OPEN_V6, unset_members, NULL);
	probe_due("at the first member", "the bytes printed", at.answer_at[0], 0);
	probe_due("at the second member", "the bytes printed", at.answer_at[1], 0);
	lifecycle_stop_due(0, other);
	lifecycle_stop_due(1, third);
	probe_due("after it", "a password of 192.0.2.64", other->password != NULL, false);
	probe_due("after it", "the password of 192.0.2.65",
		  own->password && strcmp(own->password, "own") == 0, true);
	lifecycle_setup("after it", "no bgp listen range ::/0 peer-group NL2G");
	lifecycle_setup("after it", "no neighbor NL2G peer-group");
	probe_end_case("lifecycle", "group password removed, then the warning of its range");
}

/* The stand-in of bgp_md5_set() asked directly. */
static void nl2_md5_asked_case(void)
{
	struct peer_connection *connection = probe_neighbor(PROBE_EBGP)->connection;
	const struct probe_logged *record;
	int i;

	probe_call("the stand-in of bgp_md5_set() asked directly");
	probe_set_running(true);
	lifecycle_md5_answer = -1;
	i = probe_calls_total();
	probe_due("told to answer -1", "the answer", __wrap_bgp_md5_set(connection), -1);
	record = probe_logged(i);
	probe_due("told to answer -1", "the record missing", record == NULL, false);
	if (record) {
		probe_due("told to answer -1", "another function",
			  strcmp(record->callee, MD5) != 0, false);
		probe_due("told to answer -1", "another instance", record->bgp != lifecycle_bgp,
			  false);
		probe_due("told to answer -1", "another first argument", record->arg[0],
			  (uintptr_t)connection);
	}
	lifecycle_md5_answer = 0;
	probe_due("told nothing", "the answer", __wrap_bgp_md5_set(connection), 0);
	probe_due("told nothing", "the number of calls", probe_calls_total(), i + 2);
	probe_set_running(false);
	probe_end_case("lifecycle", "the stand-in of bgp_md5_set()");
}

/*
 * The checks and setters of bgp_neighbor_cfg.h for the
 * lifecycle of a neighbor asked directly, outside a command (the stand-ins do not
 * record, the functions behind them run). A check on the fixture: its
 * result, its text, and the lists it walks (the neighbors and the groups
 * of the instance, by count and by member in order) as they were. A
 * setter on a path that the classic CLI maps to the same code as another:
 * its raw result, its text and the state of the objects it names.
 */
#define LIFECYCLE_LIST_MAX 16

struct lifecycle_lists {
	unsigned int peers;
	unsigned int groups;
	const void *peer[LIFECYCLE_LIST_MAX];
	const void *group[LIFECYCLE_LIST_MAX];
};

static void lifecycle_lists_of(struct lifecycle_lists *lists)
{
	struct listnode *node;
	struct peer_group *group;
	struct peer *peer;
	unsigned int i = 0;

	memset(lists, 0, sizeof(*lists));
	lists->peers = listcount(lifecycle_bgp->peer);
	lists->groups = listcount(lifecycle_bgp->group);
	for (ALL_LIST_ELEMENTS_RO(lifecycle_bgp->peer, node, peer))
		if (i < LIFECYCLE_LIST_MAX)
			lists->peer[i++] = peer;
	i = 0;
	for (ALL_LIST_ELEMENTS_RO(lifecycle_bgp->group, node, group))
		if (i < LIFECYCLE_LIST_MAX)
			lists->group[i++] = group;
}

/* The one text of out (NULL: none), then out is ended. */
static void lifecycle_text_due(struct bgp_cfg_out *out, const char *want)
{
	probe_due("after it", "the presence of a text", out->first != NULL, want != NULL);
	if (want && out->first) {
		probe_due("after it", "the text being another",
			  strcmp(out->first->text, want) != 0, false);
		probe_due("after it", "the presence of a second text", out->first->next != NULL,
			  false);
	}
	bgp_cfg_out_fini(out);
}

static void lifecycle_check_end(const char *start, const struct lifecycle_lists *before,
				enum bgp_cfg_result got, enum bgp_cfg_result want,
				struct bgp_cfg_out *out, const char *text)
{
	struct lifecycle_lists after;

	lifecycle_lists_of(&after);
	probe_due("after it", "the result", got, want);
	lifecycle_text_due(out, text);
	probe_due("after it", "the lists of the instance being changed",
		  memcmp(before, &after, sizeof(after)) != 0, false);
	probe_end_case("lifecycle", start);
}

static union sockunion lifecycle_su(const char *address)
{
	union sockunion su;

	memset(&su, 0, sizeof(su));
	if (str2sockunion(address, &su) < 0)
		probe_due("before it", "an address that does not parse", true, false);
	return su;
}

static void lifecycle_direct_check_cases(void)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	struct lifecycle_lists before;
	enum bgp_cfg_result ret;

	probe_call("the check of remote-as of an address");
	lifecycle_lists_of(&before);
	ret = bgp_neighbor_remote_as_set_check(lifecycle_bgp, lifecycle_su("192.0.2.50"), &out);
	lifecycle_check_end("direct: remote-as check of an address", &before, ret, BGP_CFG_OK,
			    &out, NULL);

	probe_call("the check of remote-as of a name");
	lifecycle_lists_of(&before);
	ret = bgp_neighbor_remote_as_name_set_check(lifecycle_bgp, "NLX", &out);
	lifecycle_check_end("direct: remote-as check of a name that is neither", &before, ret,
			    BGP_CFG_REFUSED, &out, NOT_BOTH);
	lifecycle_lists_of(&before);
	ret = bgp_neighbor_remote_as_name_set_check(lifecycle_bgp, "PG", &out);
	lifecycle_check_end("direct: remote-as check of a group", &before, ret, BGP_CFG_OK, &out,
			    NULL);
	lifecycle_lists_of(&before);
	ret = bgp_neighbor_remote_as_name_set_check(lifecycle_bgp, "r1-eth0", &out);
	lifecycle_check_end("direct: remote-as check of an interface neighbor", &before, ret,
			    BGP_CFG_OK, &out, NULL);

	probe_call("the check of the removal of remote-as of a name");
	lifecycle_lists_of(&before);
	ret = bgp_neighbor_remote_as_name_unset_check(lifecycle_bgp, "NLX", &out);
	lifecycle_check_end("direct: remote-as removal check of a name that is neither", &before,
			    ret, BGP_CFG_REFUSED, &out, NOT_BOTH);

	probe_call("the check of the interface forms");
	lifecycle_lists_of(&before);
	ret = bgp_neighbor_interface_set_check(lifecycle_bgp, "PG", &out);
	lifecycle_check_end("direct: interface check of a group's name", &before, ret,
			    BGP_CFG_REFUSED, &out, "% Name conflict with peer-group \n");
	lifecycle_lists_of(&before);
	ret = bgp_neighbor_interface_set_check(lifecycle_bgp, "nl-eth6", &out);
	lifecycle_check_end("direct: interface check of a new name", &before, ret, BGP_CFG_OK,
			    &out, NULL);

	probe_call("the check of a group");
	lifecycle_lists_of(&before);
	ret = bgp_neighbor_group_set_check(lifecycle_bgp, "r1-eth0", &out);
	lifecycle_check_end("direct: group check of an interface neighbor's name", &before, ret,
			    BGP_CFG_REFUSED, &out, "% Name conflict with interface: \n");
	lifecycle_lists_of(&before);
	ret = bgp_neighbor_group_set_check(lifecycle_bgp, "NLX", &out);
	lifecycle_check_end("direct: group check of a new name", &before, ret, BGP_CFG_OK, &out,
			    NULL);

	probe_call("the check of a member by its address");
	lifecycle_lists_of(&before);
	ret = bgp_neighbor_member_set_check(lifecycle_bgp, lifecycle_su("192.0.2.130"), "PG", &out);
	lifecycle_check_end("direct: member check of the dynamic neighbor", &before, ret,
			    BGP_CFG_REFUSED, &out, DYNAMIC);
	lifecycle_lists_of(&before);
	ret = bgp_neighbor_member_set_check(lifecycle_bgp, lifecycle_su("192.0.2.51"), "NLX", &out);
	lifecycle_check_end("direct: member check with a group that is not there", &before, ret,
			    BGP_CFG_REFUSED, &out, NO_GROUP);
	lifecycle_lists_of(&before);
	ret = bgp_neighbor_member_set_check(lifecycle_bgp, lifecycle_su("192.0.2.3"), "PG", &out);
	lifecycle_check_end("direct: member check of a member of the group", &before, ret,
			    BGP_CFG_OK, &out, NULL);
	lifecycle_lists_of(&before);
	ret = bgp_neighbor_member_set_check(lifecycle_bgp, lifecycle_su("192.0.2.51"), "PG", &out);
	lifecycle_check_end("direct: member check of a new neighbor", &before, ret, BGP_CFG_OK,
			    &out, NULL);
	lifecycle_setup("before it", "neighbor NLG peer-group");
	lifecycle_lists_of(&before);
	ret = bgp_neighbor_member_set_check(lifecycle_bgp, lifecycle_su("192.0.2.3"), "NLG", &out);
	lifecycle_check_end("direct: member check of a member of another group", &before, ret,
			    BGP_CFG_REFUSED, &out, CANT_CHANGE);

	probe_call("the check of a member by its interface");
	lifecycle_lists_of(&before);
	ret = bgp_neighbor_interface_member_set_check(lifecycle_bgp, "nl-eth9", "PG", &out);
	lifecycle_check_end("direct: member check of a name that is no neighbor", &before, ret,
			    BGP_CFG_REFUSED, &out, "% Malformed address or name: nl-eth9\n");
	lifecycle_lists_of(&before);
	ret = bgp_neighbor_interface_member_set_check(lifecycle_bgp, "r1-eth0", "NLX", &out);
	lifecycle_check_end("direct: member check of the interface neighbor, no group", &before,
			    ret, BGP_CFG_REFUSED, &out, NO_GROUP);
	lifecycle_lists_of(&before);
	ret = bgp_neighbor_interface_member_set_check(lifecycle_bgp, "r1-eth0", "NLG", &out);
	lifecycle_check_end("direct: member check of the interface neighbor", &before, ret,
			    BGP_CFG_OK, &out, NULL);
	lifecycle_setup("after it", "no neighbor NLG peer-group");
}

static void lifecycle_direct_setter_end(const char *start, enum bgp_cfg_result got,
					enum bgp_cfg_result want, struct bgp_cfg_out *out,
					const char *text)
{
	probe_due("after it", "the result", got, want);
	lifecycle_text_due(out, text);
	probe_end_case("lifecycle", start);
}

static void lifecycle_direct_setter_cases(void)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	struct peer *dynamic = probe_neighbor(PROBE_DYNAMIC);
	struct peer *member = probe_neighbor(PROBE_MEMBER);
	enum bgp_cfg_result ret;
	bool may_listen;

	probe_call("the interface setter, a group that is not there");
	ret = bgp_neighbor_interface_set(lifecycle_bgp, "nl-eth6", false, "NLX", 0, AS_UNSPECIFIED,
					 NULL, &out);
	probe_due("after it", "the neighbor missing", lifecycle_peer("nl-eth6") == NULL, false);
	lifecycle_direct_setter_end("direct: interface setter makes, then refuses for the group",
				    ret, BGP_CFG_STORED_REFUSED, &out, NO_GROUP);

	/* nl-eth6 is there as the call before left it */
	probe_call("the interface setter, a neighbor in place, a group that is not there");
	ret = bgp_neighbor_interface_set(lifecycle_bgp, "nl-eth6", false, "NLX", 0, AS_UNSPECIFIED,
					 NULL, &out);
	lifecycle_direct_setter_end("direct: interface setter of a neighbor in place refuses for the group",
				    ret, BGP_CFG_STORED_REFUSED, &out, NO_GROUP);
	lifecycle_setup("after it", "no neighbor nl-eth6 interface");

	probe_call("the interface setter, another group");
	lifecycle_setup("before it", "neighbor NLG peer-group");
	lifecycle_setup("before it", "neighbor nl-eth6 interface peer-group NLG");
	ret = bgp_neighbor_interface_set(lifecycle_bgp, "nl-eth6", false, "PG", 0, AS_UNSPECIFIED,
					 NULL, &out);
	probe_due("after it", "the neighbor in its group",
		  lifecycle_peer("nl-eth6") &&
			  lifecycle_peer("nl-eth6")->group == lifecycle_group("NLG"),
		  true);
	lifecycle_direct_setter_end("direct: interface setter refused by the bind", ret,
				    BGP_CFG_STORED_REFUSED, &out, CANT_CHANGE);
	lifecycle_setup("after it", "no neighbor nl-eth6 interface");

	probe_call("the member setter without its check, another group");
	ret = bgp_neighbor_member_set(lifecycle_bgp, lifecycle_su("192.0.2.3"), "NLG", &out);
	probe_due("after it", "the group of the member", member->group != probe_group(), false);
	lifecycle_direct_setter_end("direct: member setter refused by bgpd.c", ret,
				    BGP_CFG_REFUSED, &out, CANT_CHANGE);
	lifecycle_setup("after it", "no neighbor NLG peer-group");

	/*
	 * the refusal comes behind bgp_need_listening(): the mark it sets is
	 * taken away first, so that its write shows, and put back
	 */
	probe_call("the remote-as setter without its check, the dynamic neighbor");
	may_listen = CHECK_FLAG(lifecycle_bgp->flags, BGP_FLAG_VRF_MAY_LISTEN);
	UNSET_FLAG(lifecycle_bgp->flags, BGP_FLAG_VRF_MAY_LISTEN);
	ret = bgp_neighbor_remote_as_set(lifecycle_bgp, lifecycle_su("192.0.2.130"), 65005,
					 AS_SPECIFIED, "65005", &out);
	probe_due("after it", "the AS", dynamic->as, 65003);
	probe_due("after it", "the mark that the instance may listen",
		  CHECK_FLAG(lifecycle_bgp->flags, BGP_FLAG_VRF_MAY_LISTEN),
		  BGP_FLAG_VRF_MAY_LISTEN);
	COND_FLAG(lifecycle_bgp->flags, BGP_FLAG_VRF_MAY_LISTEN, may_listen);
	lifecycle_direct_setter_end("direct: remote-as setter refused by bgpd.c", ret,
				    BGP_CFG_STORED_REFUSED, &out, DYNAMIC);

	probe_call("the remote-as setter of a name without its check");
	ret = bgp_neighbor_remote_as_name_set(lifecycle_bgp, "NLX", 65070, AS_SPECIFIED, "65070",
					      &out);
	lifecycle_direct_setter_end("direct: remote-as setter of a name that is neither", ret,
				    BGP_CFG_REFUSED, &out, NOT_BOTH);

	probe_call("the member setter of a name without its check");
	ret = bgp_neighbor_interface_member_set(lifecycle_bgp, "nl-eth9", "PG", &out);
	lifecycle_direct_setter_end("direct: member setter of a name that is no neighbor", ret,
				    BGP_CFG_REFUSED, &out,
				    "% Malformed address or name: nl-eth9\n");
}

/* The checks and setters of the removals and of listening. */
static struct prefix nl2_prefix(const char *text)
{
	struct prefix range;

	memset(&range, 0, sizeof(range));
	if (!str2prefix(text, &range))
		probe_due("before it", "a range that does not parse", true, false);
	apply_mask(&range);
	return range;
}

static void nl2_direct_check_cases(void)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	struct peer_group *pg = probe_group();
	char password[PEER_PASSWORD_MAXLEN + 2];
	struct lifecycle_lists before;
	enum bgp_cfg_result ret;

	probe_call("the check of the removal of an address");
	lifecycle_lists_of(&before);
	ret = bgp_neighbor_address_unset_check(lifecycle_bgp, lifecycle_su("192.0.2.130"), &out);
	lifecycle_check_end("direct: address removal check of the dynamic neighbor", &before, ret,
			    BGP_CFG_REFUSED, &out, DYNAMIC);
	lifecycle_lists_of(&before);
	ret = bgp_neighbor_address_unset_check(lifecycle_bgp, lifecycle_su("192.0.2.2"), &out);
	lifecycle_check_end("direct: address removal check of a neighbor", &before, ret,
			    BGP_CFG_OK, &out, NULL);
	lifecycle_lists_of(&before);
	ret = bgp_neighbor_address_unset_check(lifecycle_bgp, lifecycle_su("192.0.2.60"), &out);
	lifecycle_check_end("direct: address removal check without a neighbor", &before, ret,
			    BGP_CFG_OK, &out, NULL);

	probe_call("the check of the removal of a name");
	lifecycle_lists_of(&before);
	ret = bgp_neighbor_name_unset_check(lifecycle_bgp, "r1-eth0", &out);
	lifecycle_check_end("direct: name removal check of the interface neighbor", &before, ret,
			    BGP_CFG_OK, &out, NULL);
	lifecycle_lists_of(&before);
	ret = bgp_neighbor_name_unset_check(lifecycle_bgp, "PG", &out);
	lifecycle_check_end("direct: name removal check of a group with a range", &before, ret,
			    BGP_CFG_REFUSED, &out,
			    "%Peer-group PG is attached to 1 listen-range(s), delete them first\n");
	lifecycle_lists_of(&before);
	ret = bgp_neighbor_name_unset_check(lifecycle_bgp, "NL2X", &out);
	lifecycle_check_end("direct: name removal check of a name that is neither", &before, ret,
			    BGP_CFG_REFUSED, &out, NO_GROUP_RM);

	probe_call("the check of the removal of an interface neighbor");
	lifecycle_lists_of(&before);
	ret = bgp_neighbor_interface_unset_check(lifecycle_bgp, "r1-eth0", &out);
	lifecycle_check_end("direct: interface removal check of the interface neighbor", &before,
			    ret, BGP_CFG_OK, &out, NULL);
	lifecycle_lists_of(&before);
	ret = bgp_neighbor_interface_unset_check(lifecycle_bgp, "PG", &out);
	lifecycle_check_end("direct: interface removal check of a group's name", &before, ret,
			    BGP_CFG_REFUSED, &out, NO_IF_RM);

	probe_call("the check of the removal of a group");
	lifecycle_lists_of(&before);
	ret = bgp_neighbor_group_unset_check(lifecycle_bgp, "PG", &out);
	lifecycle_check_end("direct: group removal check of a group with a range", &before, ret,
			    BGP_CFG_REFUSED, &out,
			    "%Peer-group PG is attached to 1 listen-range(s), delete them first\n");
	lifecycle_lists_of(&before);
	ret = bgp_neighbor_group_unset_check(lifecycle_bgp, "NL2X", &out);
	lifecycle_check_end("direct: group removal check of a group that is not there", &before,
			    ret, BGP_CFG_REFUSED, &out, NO_GROUP_RM);
	lifecycle_setup("before it", "neighbor NL2G peer-group");
	lifecycle_lists_of(&before);
	ret = bgp_neighbor_group_unset_check(lifecycle_bgp, "NL2G", &out);
	lifecycle_check_end("direct: group removal check of a group without a range", &before, ret,
			    BGP_CFG_OK, &out, NULL);

	probe_call("the check of the removal of a member");
	lifecycle_lists_of(&before);
	ret = bgp_neighbor_member_unset_check(lifecycle_bgp, "NL2G", &out);
	lifecycle_check_end("direct: member removal check with a group", &before, ret, BGP_CFG_OK,
			    &out, NULL);
	lifecycle_lists_of(&before);
	ret = bgp_neighbor_member_unset_check(lifecycle_bgp, "NL2X", &out);
	lifecycle_check_end("direct: member removal check with a group that is not there", &before,
			    ret, BGP_CFG_REFUSED, &out, NO_GROUP);
	lifecycle_setup("after it", "no neighbor NL2G peer-group");

	/* the ranges of PG are compared too */
	probe_call("the check of a listen range");
	lifecycle_lists_of(&before);
	ret = bgp_listen_range_set_check(lifecycle_bgp, nl2_prefix("192.0.2.128/25"), "PG", &out);
	probe_due("after it", "the ranges of PG", listcount(pg->listen_range[AFI_IP]), 1);
	lifecycle_check_end("direct: listen range check of the range in place", &before, ret,
			    BGP_CFG_OK, &out, NULL);
	lifecycle_lists_of(&before);
	ret = bgp_listen_range_set_check(lifecycle_bgp, nl2_prefix("192.0.2.128/25"), "NL2X", &out);
	lifecycle_check_end("direct: listen range check of a range of another group", &before, ret,
			    BGP_CFG_REFUSED, &out,
			    "% Same listen range is attached to peer-group PG\n");
	lifecycle_lists_of(&before);
	ret = bgp_listen_range_set_check(lifecycle_bgp, nl2_prefix("192.0.2.192/26"), "PG", &out);
	probe_due("after it", "the ranges of PG", listcount(pg->listen_range[AFI_IP]), 1);
	lifecycle_check_end("direct: listen range check of an overlap", &before, ret,
			    BGP_CFG_REFUSED, &out, OVERLAPS);
	lifecycle_lists_of(&before);
	ret = bgp_listen_range_set_check(lifecycle_bgp, nl2_prefix("203.0.113.0/24"), "NL2X", &out);
	lifecycle_check_end("direct: listen range check of a group that is not there", &before,
			    ret, BGP_CFG_REFUSED, &out, NO_GROUP);
	lifecycle_lists_of(&before);
	ret = bgp_listen_range_set_check(lifecycle_bgp, nl2_prefix("203.0.113.0/24"), "PG", &out);
	probe_due("after it", "the ranges of PG", listcount(pg->listen_range[AFI_IP]), 1);
	lifecycle_check_end("direct: listen range check of a new range", &before, ret, BGP_CFG_OK,
			    &out, NULL);

	probe_call("the check of the removal of a listen range");
	lifecycle_lists_of(&before);
	ret = bgp_listen_range_unset_check(lifecycle_bgp, "PG", &out);
	lifecycle_check_end("direct: listen range removal check with a group", &before, ret,
			    BGP_CFG_OK, &out, NULL);
	lifecycle_lists_of(&before);
	ret = bgp_listen_range_unset_check(lifecycle_bgp, "NL2X", &out);
	lifecycle_check_end("direct: listen range removal check with a group that is not there",
			    &before, ret, BGP_CFG_REFUSED, &out, NO_GROUP_LR);

	probe_call("the check of a password");
	memset(password, 'a', sizeof(password));
	password[PEER_PASSWORD_MAXLEN + 1] = '\0';
	lifecycle_lists_of(&before);
	ret = bgp_neighbor_password_set_check(password, &out);
	lifecycle_check_end("direct: password check of 81 characters", &before, ret,
			    BGP_CFG_REFUSED, &out, INVALID);
	password[PEER_PASSWORD_MAXLEN] = '\0';
	lifecycle_lists_of(&before);
	ret = bgp_neighbor_password_set_check(password, &out);
	lifecycle_check_end("direct: password check of 80 characters", &before, ret, BGP_CFG_OK,
			    &out, NULL);
	lifecycle_lists_of(&before);
	ret = bgp_neighbor_password_set_check("", &out);
	lifecycle_check_end("direct: password check of none", &before, ret, BGP_CFG_REFUSED, &out,
			    INVALID);
}

static void nl2_direct_setter_cases(void)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	struct peer *dynamic = probe_neighbor(PROBE_DYNAMIC);
	struct peer_group *group;
	enum bgp_cfg_result ret;
	struct peer *peer;
	bool may_listen;

	/* the stand-ins answer as in a command: bgp_md5_set() refuses */
	probe_call("the password setter, the socket refuses");
	lifecycle_setup("before it", "neighbor 192.0.2.60 remote-as 65060");
	peer = lifecycle_peer("192.0.2.60");
	lifecycle_md5_answer = -1;
	probe_set_running(true);
	ret = bgp_neighbor_password_set(peer, "s1", &out);
	probe_set_running(false);
	lifecycle_md5_answer = 0;
	probe_due("after it", "the password", peer->password && strcmp(peer->password, "s1") == 0,
		  true);
	lifecycle_direct_setter_end("direct: password setter stores, then the socket refuses", ret,
				    BGP_CFG_STORED_REFUSED, &out, TCPSIG);

	probe_call("the password setter without its check, an empty password");
	ret = bgp_neighbor_password_set(peer, "", &out);
	probe_due("after it", "the password", peer->password && strcmp(peer->password, "s1") == 0,
		  true);
	lifecycle_direct_setter_end("direct: password setter refused by bgpd.c", ret,
				    BGP_CFG_REFUSED, &out, INVALID);

	probe_call("the member removal setter");
	ret = bgp_neighbor_member_unset(lifecycle_bgp, peer, &out);
	probe_due("after it", "the neighbor being there", lifecycle_peer("192.0.2.60") != NULL,
		  false);
	lifecycle_direct_setter_end("direct: member removal setter", ret, BGP_CFG_OK, &out, NULL);

	probe_call("the address removal setter without its check, the dynamic neighbor");
	ret = bgp_neighbor_address_unset(lifecycle_bgp, lifecycle_su("192.0.2.130"), &out);
	probe_due("after it", "the dynamic neighbor missing",
		  lifecycle_peer("192.0.2.130") != dynamic, false);
	lifecycle_direct_setter_end("direct: address removal setter of the dynamic neighbor", ret,
				    BGP_CFG_REFUSED, &out, DYNAMIC);

	probe_call("the removal setters of names without their checks");
	ret = bgp_neighbor_name_unset(lifecycle_bgp, "NL2X", &out);
	lifecycle_direct_setter_end("direct: name removal setter of a name that is neither", ret,
				    BGP_CFG_REFUSED, &out, NO_GROUP_RM);
	ret = bgp_neighbor_interface_unset(lifecycle_bgp, "NL2X", &out);
	lifecycle_direct_setter_end("direct: interface removal setter without the neighbor", ret,
				    BGP_CFG_REFUSED, &out, NO_IF_RM);
	ret = bgp_neighbor_group_unset(lifecycle_bgp, "NL2X", &out);
	lifecycle_direct_setter_end("direct: group removal setter without the group", ret,
				    BGP_CFG_REFUSED, &out, NO_GROUP_RM);

	/*
	 * the refusal comes behind bgp_need_listening(): the mark it sets is
	 * taken away first, so that its write shows, and put back
	 */
	probe_call("the listen range setter without its check, a group without an AS");
	lifecycle_setup("before it", "neighbor NL2H peer-group");
	may_listen = CHECK_FLAG(lifecycle_bgp->flags, BGP_FLAG_VRF_MAY_LISTEN);
	UNSET_FLAG(lifecycle_bgp->flags, BGP_FLAG_VRF_MAY_LISTEN);
	ret = bgp_listen_range_set(lifecycle_bgp, nl2_prefix("203.0.113.0/24"), "NL2H", &out);
	group = lifecycle_group("NL2H");
	probe_due("after it", "the ranges of NL2H",
		  group ? listcount(group->listen_range[AFI_IP]) : 1, 0);
	probe_due("after it", "the mark that the instance may listen",
		  CHECK_FLAG(lifecycle_bgp->flags, BGP_FLAG_VRF_MAY_LISTEN),
		  BGP_FLAG_VRF_MAY_LISTEN);
	COND_FLAG(lifecycle_bgp->flags, BGP_FLAG_VRF_MAY_LISTEN, may_listen);
	lifecycle_direct_setter_end("direct: listen range setter refused by bgpd.c", ret,
				    BGP_CFG_STORED_REFUSED, &out, NO_AS);
	lifecycle_setup("after it", "no neighbor NL2H peer-group");

	probe_call("the listen range setter, the range in place");
	ret = bgp_listen_range_set(lifecycle_bgp, nl2_prefix("192.0.2.128/25"), "PG", &out);
	probe_due("after it", "the ranges of PG", listcount(probe_group()->listen_range[AFI_IP]),
		  1);
	lifecycle_direct_setter_end("direct: listen range setter of the range in place", ret,
				    BGP_CFG_OK, &out, NULL);

	/*
	 * the refusal comes behind the stop of the listening, which the
	 * default instance passes over: its mark stays
	 */
	probe_call("the listen range removal setter, a range that is not there");
	may_listen = CHECK_FLAG(lifecycle_bgp->flags, BGP_FLAG_VRF_MAY_LISTEN);
	ret = bgp_listen_range_unset(lifecycle_bgp, nl2_prefix("203.0.113.0/24"), "PG", &out);
	probe_due("after it", "the ranges of PG", listcount(probe_group()->listen_range[AFI_IP]),
		  1);
	probe_due("after it", "the mark that the instance may listen",
		  CHECK_FLAG(lifecycle_bgp->flags, BGP_FLAG_VRF_MAY_LISTEN) != 0, may_listen);
	lifecycle_direct_setter_end("direct: listen range removal setter refused by bgpd.c", ret,
				    BGP_CFG_STORED_REFUSED, &out, NOT_FOUND_LR);

	probe_call("the password removal setter of a group with a range of every address");
	lifecycle_setup("before it", "neighbor NL2G peer-group");
	lifecycle_setup("before it", "neighbor NL2G remote-as 65070");
	lifecycle_setup("before it", "neighbor NL2G password g1");
	lifecycle_setup("before it", "bgp listen range ::/0 peer-group NL2G");
	ret = bgp_neighbor_password_unset(lifecycle_group("NL2G")->conf, &out);
	probe_due("after it", "a password of the group",
		  lifecycle_group("NL2G")->conf->password != NULL, false);
	lifecycle_direct_setter_end("direct: password removal setter warns for the range", ret,
				    BGP_CFG_OK, &out, OPEN_V6);
	lifecycle_setup("after it", "no bgp listen range ::/0 peer-group NL2G");
	lifecycle_setup("after it", "no neighbor NL2G peer-group");
}

void neighbor_cli_cases_lifecycle(struct bgp *bgp, struct bgp *red)
{
	lifecycle_bgp = bgp;
	lifecycle_remote_as_cases();
	lifecycle_remote_as_removal_cases();
	lifecycle_interface_cases();
	lifecycle_group_cases();
	lifecycle_member_cases();
	/* removal and listening */
	nl2_md5_asked_case();
	nl2_address_removal_cases();
	nl2_name_removal_cases();
	nl2_interface_removal_cases();
	nl2_group_removal_cases();
	nl2_member_removal_cases();
	nl2_listen_range_cases();
	nl2_listen_range_removal_cases();
	nl2_password_cases();
	/* the checks and setters asked directly */
	lifecycle_direct_check_cases();
	lifecycle_direct_setter_cases();
	/* the checks and setters of the removals and of listening, asked directly */
	nl2_direct_check_cases();
	nl2_direct_setter_cases();
}
