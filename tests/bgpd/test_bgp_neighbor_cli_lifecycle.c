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
 * peer_create() of a neighbor with an address in the default instance
 * becomes active by its IPv4 unicast and calls bgp_timer_set() for the
 * state Idle, which cancels four timers (event_cancel()). A new member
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
	static const char *const made[] = { CANCEL, CANCEL, CANCEL, CANCEL, CANCEL,
					    CANCEL, CANCEL, CANCEL, NULL };
	static const char *const made_listening[] = { CANCEL, CANCEL, CANCEL, CANCEL, CANCEL,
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
	lifecycle_socket_due(8);
	probe_due("at the listening", "the neighbor being a member", at.fact_at[8], true);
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

	probe_call("the remote-as setter without its check, the dynamic neighbor");
	ret = bgp_neighbor_remote_as_set(lifecycle_bgp, lifecycle_su("192.0.2.130"), 65005,
					 AS_SPECIFIED, "65005", &out);
	probe_due("after it", "the AS", dynamic->as, 65003);
	lifecycle_direct_setter_end("direct: remote-as setter refused by bgpd.c", ret,
				    BGP_CFG_REFUSED, &out, DYNAMIC);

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

void neighbor_cli_cases_lifecycle(struct bgp *bgp, struct bgp *red)
{
	lifecycle_bgp = bgp;
	lifecycle_remote_as_cases();
	lifecycle_remote_as_removal_cases();
	lifecycle_interface_cases();
	lifecycle_group_cases();
	lifecycle_member_cases();
	/* the checks and setters asked directly */
	lifecycle_direct_check_cases();
	lifecycle_direct_setter_cases();
}
