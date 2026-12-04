// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Cases of the call probe of the address-family commands (test_bgp_af_cli.c,
 * whose frame test_bgp_af_cli.h describes) for policies of a
 * neighbor in an address family: filters, route-maps, default-originate,
 * weight, soo, allowas-in. The names of the cases are in
 * test_bgp_af_cli_filters.py in the order the program prints them. A case gives
 * its command with af_probe_command() (or probe_session() for several
 * lines), compares what the frame and its own stand-ins recorded, and leaves
 * the fixture as it found it.
 *
 * The filters (distribute-list, prefix-list, filter-list,
 * route-map, unsuppress-map, advertise-map), each in IPv4 unicast of the
 * default instance. What a case compares, its named observations:
 * - the result code and the answer (a session of a terminal: the note of
 *   route_map_lookup_warn_noexist() goes to a shell session only and is
 *   never seen here, the recorded tables have it);
 * - the name each filter holds afterwards, on the neighbor, or on the
 *   group's conf and each member of PG (192.0.2.3 and 192.0.2.130);
 * - the calls of every stand-in, by their total: the adjustments of the
 *   update group (update_group_adjust_peer(), behind peer_on_policy_change()
 *   of bgpd.c), each compared with the family of the peer that is due,
 *   taken before the command, in the order due; for the advertise-map also
 *   the cancellation of the timer of the conditional advertisement
 *   (event_cancel() of &bgp->t_condition_check, by
 *   bgp_conditional_adv_disable()) at its place among them.
 * Inputs: the neighbors of the fixture in their state of the fixture, Idle,
 * without any filter, and the instance without an advertise-map
 * (condition_filter_count 0). An inbound command of an Idle neighbor calls
 * nothing (peer_on_policy_change() returns): the inbound path with a
 * session (bgp_soft_reconfig_in(), peer_clear_soft()) is not probed, the
 * setters hand the direction to the same functions of bgpd.c and the reader
 * sees that. The timer that bgp_conditional_adv_enable() adds is added by
 * event_add_timer() and is not seen.
 */

#include <zebra.h>

#include "filter.h"
#include "linklist.h"
#include "printfrr.h"

#include "bgpd/bgpd.h"

#include "tests/bgpd/test_bgp_af_cli.h"
#include "tests/bgpd/test_bgp_af_cli_filters.h"

#define FILTERS_CONFLICT "% Prefix/distribute list can not co-exist\n"

/* At most the conf of PG and its two members. */
#define FILTERS_PEERS 3

/* The filters that store a name in one direction or none. */
enum filters_filter {
	FILTERS_DISTRIBUTE,
	FILTERS_PREFIX,
	FILTERS_ASLIST,
	FILTERS_ROUTE_MAP,
	FILTERS_UNSUPPRESS,
};

struct filters_command {
	/* the keyword of the command */
	const char *name;
	enum filters_filter which;
	/* the name it is given */
	const char *value;
	/* it takes in or out */
	bool directed;
};

static const struct filters_command filters_commands[] = {
	{ "distribute-list", FILTERS_DISTRIBUTE, "D1", true },
	{ "prefix-list", FILTERS_PREFIX, "P1", true },
	{ "filter-list", FILTERS_ASLIST, "F1", true },
	{ "route-map", FILTERS_ROUTE_MAP, "R1", true },
	{ "unsuppress-map", FILTERS_UNSUPPRESS, "U1", false },
};

/* An adjustment of the update group that is due: of the family of a peer. */
struct filters_due {
	uintptr_t paf;
	struct bgp *bgp;
};

static struct filters_due filters_due_of(struct peer *peer)
{
	struct peer_af *paf = peer_af_find(peer, AFI_IP, SAFI_UNICAST);
	struct filters_due due = { (uintptr_t)paf, paf ? paf->peer->bgp : NULL };

	return due;
}

/* The conf of PG and then its members, in the order of the group's list. */
static int filters_group_peers(struct peer **peers)
{
	struct peer_group *group = af_probe_group();
	struct listnode *node;
	struct peer *member;
	int n = 0;

	peers[n++] = group->conf;
	for (ALL_LIST_ELEMENTS_RO(group->peer, node, member))
		if (n < FILTERS_PEERS)
			peers[n++] = member;
	return n;
}

static const char *filters_stored(struct peer *peer, enum filters_filter which, int direct)
{
	struct bgp_filter *filter = &peer->filter[AFI_IP][SAFI_UNICAST];

	switch (which) {
	case FILTERS_DISTRIBUTE:
		return filter->dlist[direct].name;
	case FILTERS_PREFIX:
		return filter->plist[direct].name;
	case FILTERS_ASLIST:
		return filter->aslist[direct].name;
	case FILTERS_ROUTE_MAP:
		return filter->map[direct].name;
	case FILTERS_UNSUPPRESS:
		return filter->usmap.name;
	}
	return NULL;
}

/* got is want: both NULL, or two equal texts. */
static void filters_name_due(const char *when, const char *what, const char *got, const char *want)
{
	bool same = (!got && !want) || (got && want && strcmp(got, want) == 0);

	probe_due(when, what, !same, false);
}

static void filters_line(char *buf, size_t size, const struct filters_command *cmd, bool no,
			 bool out, const char *who)
{
	snprintfrr(buf, size, "%sneighbor %s %s %s%s", no ? "no " : "", who, cmd->name, cmd->value,
		   cmd->directed ? (out ? " out" : " in") : "");
}

/*
 * A line given without recording, in IPv4 unicast of the default instance
 * (the hidden alias of the command in the node of the instance, which
 * works on IPv4 unicast): for what a case needs before and behind its
 * command.
 */
static void filters_setup(const char *when, const char *line)
{
	probe_due(when, line, probe_setup(AF_PROBE_DEF, line), CMD_SUCCESS);
}

/* The calls of the last command are the adjustments of due, in that order. */
static void filters_adjusts_due(const char *when, const struct filters_due *due, int n)
{
	const struct probe_logged *record;
	int i;

	probe_due(when, "the number of adjustments", af_probe_group_adjusts(), n);
	probe_due(when, "the number of calls of all stand-ins", probe_calls_total(), n);
	for (i = 0; i < n && i < PROBE_CALLS_KEPT; i++) {
		record = probe_logged(i);
		probe_due(when, "a record missing", record == NULL, false);
		if (!record)
			return;
		probe_due(when, "another function",
			  strcmp(record->callee, "update_group_adjust_peer") != 0, false);
		if (strcmp(record->callee, "update_group_adjust_peer") != 0)
			return;
		probe_due(when, "another family", record->arg[0] != due[i].paf, false);
		probe_due(when, "another instance", record->bgp != due[i].bgp, false);
	}
}

/*
 * cmd given (set, or removed when no) on who in the direction out (or in),
 * in IPv4 unicast of the default instance. held: who and, for a group, its
 * members, which hold the value afterwards (none for the removal). The
 * adjustments due are those of the neighbors among held for an outbound
 * command, none for an inbound one (Idle). A removal finds the value in
 * place (given before it without recording), a set is taken back behind
 * the case.
 */
static void filters_command_case(const struct filters_command *cmd, bool no, bool out,
				 const char *who, struct peer **held, int n_held)
{
	char line[96];
	char back[96];
	char start[96];
	struct filters_due due[FILTERS_PEERS];
	int n_due = 0;
	int direct = out ? FILTER_OUT : FILTER_IN;
	int i;

	filters_line(line, sizeof(line), cmd, no, out, who);
	filters_line(back, sizeof(back), cmd, !no, out, who);
	snprintfrr(start, sizeof(start), "%s%s%s on %s", cmd->name,
		   cmd->directed ? (out ? " out" : " in") : "", no ? " removed" : "", who);
	probe_call(line);
	if (no)
		filters_setup("before it", back);
	for (i = 0; i < n_held; i++) {
		if (out && !CHECK_FLAG(held[i]->sflags, PEER_STATUS_GROUP))
			due[n_due++] = filters_due_of(held[i]);
		filters_name_due("before it", "the name of a peer",
				 filters_stored(held[i], cmd->which, direct),
				 no ? cmd->value : NULL);
	}
	probe_due("after it", "the result", af_probe_command(AF_PROBE_DEF, AF_PROBE_4U, line),
		  CMD_SUCCESS);
	probe_due("after it", "the answer", strcmp(probe_answer(), "") != 0, false);
	for (i = 0; i < n_held; i++)
		filters_name_due("after it", "the name of a peer",
				 filters_stored(held[i], cmd->which, direct),
				 no ? NULL : cmd->value);
	filters_adjusts_due("after it", due, n_due);
	if (!no)
		filters_setup("behind it", back);
	probe_end_case("filters", start);
}

/* Each filter set and removed, out and in, on 192.0.2.2 and on PG. */
static void filters_filter_cases(void)
{
	struct peer *ebgp = af_probe_neighbor(AF_PROBE_EBGP);
	struct peer *group[FILTERS_PEERS];
	int n_group = filters_group_peers(group);
	size_t c;

	for (c = 0; c < array_size(filters_commands); c++) {
		const struct filters_command *cmd = &filters_commands[c];

		filters_command_case(cmd, false, true, "192.0.2.2", &ebgp, 1);
		filters_command_case(cmd, true, true, "192.0.2.2", &ebgp, 1);
		if (cmd->directed) {
			filters_command_case(cmd, false, false, "192.0.2.2", &ebgp, 1);
			filters_command_case(cmd, true, false, "192.0.2.2", &ebgp, 1);
		}
		filters_command_case(cmd, false, true, "PG", group, n_group);
		filters_command_case(cmd, true, true, "PG", group, n_group);
	}
}

/*
 * A refused command: the text, CMD_WARNING_CONFIG_FAILED, nothing stored,
 * no call. before is given first and taken back behind the case (after,
 * NULL: nothing more).
 */
static void filters_refused_case(const char *start, const char *before, const char *line,
				 const char *after_line, struct peer *peer,
				 enum filters_filter which, int direct, const char *other_name,
				 enum filters_filter other)
{
	probe_call(line);
	filters_setup("before it", before);
	filters_name_due("before it", "the refused list", filters_stored(peer, which, direct),
			 NULL);
	probe_due("after it", "the result", af_probe_command(AF_PROBE_DEF, AF_PROBE_4U, line),
		  CMD_WARNING_CONFIG_FAILED);
	probe_due("after it", "the answer", strcmp(probe_answer(), FILTERS_CONFLICT) != 0, false);
	filters_name_due("after it", "the refused list", filters_stored(peer, which, direct), NULL);
	filters_name_due("after it", "the other list", filters_stored(peer, other, direct),
			 other_name);
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 0);
	filters_setup("behind it", after_line);
	probe_end_case("filters", start);
}

/*
 * The refusal of a distribute-list beside a prefix-list and the other way
 * round, also through the group, and the group's list that a member with
 * the other list of its own takes beside it (kept).
 */
static void filters_conflict_cases(void)
{
	struct peer *ebgp = af_probe_neighbor(AF_PROBE_EBGP);
	struct peer *member = af_probe_neighbor(AF_PROBE_MEMBER);
	struct peer *group[FILTERS_PEERS];
	struct filters_due due[FILTERS_PEERS];
	int n_group = filters_group_peers(group);
	int i;

	filters_refused_case("distribute-list beside a prefix-list",
			     "neighbor 192.0.2.2 prefix-list P1 in",
			     "neighbor 192.0.2.2 distribute-list D1 in",
			     "no neighbor 192.0.2.2 prefix-list P1 in", ebgp, FILTERS_DISTRIBUTE,
			     FILTER_IN, "P1", FILTERS_PREFIX);
	filters_refused_case("prefix-list beside a distribute-list",
			     "neighbor 192.0.2.2 distribute-list D1 out",
			     "neighbor 192.0.2.2 prefix-list P1 out",
			     "no neighbor 192.0.2.2 distribute-list D1 out", ebgp, FILTERS_PREFIX,
			     FILTER_OUT, "D1", FILTERS_DISTRIBUTE);
	filters_refused_case("distribute-list on a member beside its group's prefix-list",
			     "neighbor PG prefix-list P1 out",
			     "neighbor 192.0.2.3 distribute-list D1 out",
			     "no neighbor PG prefix-list P1 out", member, FILTERS_DISTRIBUTE,
			     FILTER_OUT, "P1", FILTERS_PREFIX);
	filters_refused_case("prefix-list on PG beside its distribute-list",
			     "neighbor PG distribute-list D1 in", "neighbor PG prefix-list P1 in",
			     "no neighbor PG distribute-list D1 in", group[0], FILTERS_PREFIX,
			     FILTER_IN, "D1", FILTERS_DISTRIBUTE);

	/* kept: the group's prefix-list goes to a member beside its own list */
	probe_call("neighbor PG prefix-list P1 out");
	filters_setup("before it", "neighbor 192.0.2.3 distribute-list D1 out");
	for (i = 1; i < n_group; i++)
		due[i - 1] = filters_due_of(group[i]);
	probe_due("after it", "the result",
		  af_probe_command(AF_PROBE_DEF, AF_PROBE_4U, "neighbor PG prefix-list P1 out"),
		  CMD_SUCCESS);
	probe_due("after it", "the answer", strcmp(probe_answer(), "") != 0, false);
	filters_name_due("after it", "the member's prefix-list",
			 filters_stored(member, FILTERS_PREFIX, FILTER_OUT), "P1");
	filters_name_due("after it", "the member's distribute-list",
			 filters_stored(member, FILTERS_DISTRIBUTE, FILTER_OUT), "D1");
	filters_adjusts_due("after it", due, n_group - 1);
	filters_setup("behind it", "no neighbor PG prefix-list P1 out");
	filters_setup("behind it", "no neighbor 192.0.2.3 distribute-list D1 out");
	probe_end_case("filters", "prefix-list on PG beside a member's own distribute-list");
}

/* Kept: a route-map of the name in place does nothing, no adjustment. */
static void filters_route_map_again_case(void)
{
	struct peer *ebgp = af_probe_neighbor(AF_PROBE_EBGP);

	probe_call("neighbor 192.0.2.2 route-map R1 out");
	filters_setup("before it", "neighbor 192.0.2.2 route-map R1 out");
	probe_due("after it", "the result",
		  af_probe_command(AF_PROBE_DEF, AF_PROBE_4U,
				   "neighbor 192.0.2.2 route-map R1 out"),
		  CMD_SUCCESS);
	probe_due("after it", "the answer", strcmp(probe_answer(), "") != 0, false);
	filters_name_due("after it", "the route-map",
			 filters_stored(ebgp, FILTERS_ROUTE_MAP, RMAP_OUT), "R1");
	probe_due("after it", "the number of calls of all stand-ins", probe_calls_total(), 0);
	filters_setup("behind it", "no neighbor 192.0.2.2 route-map R1 out");
	probe_end_case("filters", "route-map of the name in place again");
}

/* What peer holds of an advertise-map: the two names and the condition. */
static void filters_advertise_due(const char *when, struct peer *peer, const char *aname,
				  const char *cname, bool condition)
{
	struct bgp_filter *filter = &peer->filter[AFI_IP][SAFI_UNICAST];

	filters_name_due(when, "the advertise-map", filter->advmap.aname, aname);
	filters_name_due(when, "the condition map", filter->advmap.cname, cname);
	if (aname)
		probe_due(when, "the condition", filter->advmap.condition, condition);
}

/*
 * The calls of the last command: the adjustments of due in their order and,
 * when cancel_at is not negative, the cancellation of the timer of bgp at
 * that place among them.
 */
static void filters_advertise_calls_due(const char *when, struct bgp *bgp,
					const struct filters_due *due, int n, int cancel_at)
{
	const struct probe_logged *record;
	int total = n + (cancel_at >= 0);
	int i, j = 0;

	probe_due(when, "the number of adjustments", af_probe_group_adjusts(), n);
	probe_due(when, "the number of cancellations", probe_event_cancels(), cancel_at >= 0);
	probe_due(when, "the number of calls of all stand-ins", probe_calls_total(), total);
	for (i = 0; i < total && i < PROBE_CALLS_KEPT; i++) {
		record = probe_logged(i);
		probe_due(when, "a record missing", record == NULL, false);
		if (!record)
			return;
		if (i == cancel_at) {
			probe_due(when, "another function than the cancellation",
				  strcmp(record->callee, "event_cancel") != 0, false);
			if (strcmp(record->callee, "event_cancel") != 0)
				return;
			probe_due(when, "another timer",
				  record->arg[0] != (uintptr_t)&bgp->t_condition_check, false);
			continue;
		}
		probe_due(when, "another function than the adjustment",
			  strcmp(record->callee, "update_group_adjust_peer") != 0, false);
		if (strcmp(record->callee, "update_group_adjust_peer") != 0 || j >= n)
			return;
		probe_due(when, "another family", record->arg[0] != due[j].paf, false);
		probe_due(when, "another instance", record->bgp != due[j].bgp, false);
		j++;
	}
}

/*
 * The advertise-map on 192.0.2.2 and on PG: set, removed (the last one
 * cancels the timer), removed again (nothing), removed with other names
 * (kept: removes what is in place).
 */
static void filters_advertise_cases(struct bgp *bgp)
{
	struct peer *ebgp = af_probe_neighbor(AF_PROBE_EBGP);
	struct peer *group[FILTERS_PEERS];
	struct filters_due due[FILTERS_PEERS];
	int n_group = filters_group_peers(group);
	int i;

	probe_call("neighbor 192.0.2.2 advertise-map AM exist-map CM");
	probe_due("before it", "the advertise-maps of the instance", bgp->condition_filter_count,
		  0);
	due[0] = filters_due_of(ebgp);
	probe_due("after it", "the result",
		  af_probe_command(AF_PROBE_DEF, AF_PROBE_4U,
				   "neighbor 192.0.2.2 advertise-map AM exist-map CM"),
		  CMD_SUCCESS);
	probe_due("after it", "the answer", strcmp(probe_answer(), "") != 0, false);
	filters_advertise_due("after it", ebgp, "AM", "CM", CONDITION_EXIST);
	probe_due("after it", "the advertise-maps of the instance", bgp->condition_filter_count, 1);
	filters_advertise_calls_due("after it", bgp, due, 1, -1);
	filters_setup("behind it", "no neighbor 192.0.2.2 advertise-map AM exist-map CM");
	probe_end_case("filters", "advertise-map on 192.0.2.2");

	probe_call("no neighbor 192.0.2.2 advertise-map XA non-exist-map XC");
	filters_setup("before it", "neighbor 192.0.2.2 advertise-map AM exist-map CM");
	due[0] = filters_due_of(ebgp);
	probe_due("after it", "the result",
		  af_probe_command(AF_PROBE_DEF, AF_PROBE_4U,
				   "no neighbor 192.0.2.2 advertise-map XA non-exist-map XC"),
		  CMD_SUCCESS);
	probe_due("after it", "the answer", strcmp(probe_answer(), "") != 0, false);
	filters_advertise_due("after it", ebgp, NULL, NULL, false);
	probe_due("after it", "the advertise-maps of the instance", bgp->condition_filter_count, 0);
	filters_advertise_calls_due("after it", bgp, due, 1, 0);
	probe_end_case("filters", "advertise-map removed on 192.0.2.2 by other names");

	probe_call("no neighbor 192.0.2.2 advertise-map AM exist-map CM");
	probe_due("after it", "the result",
		  af_probe_command(AF_PROBE_DEF, AF_PROBE_4U,
				   "no neighbor 192.0.2.2 advertise-map AM exist-map CM"),
		  CMD_SUCCESS);
	probe_due("after it", "the answer", strcmp(probe_answer(), "") != 0, false);
	probe_due("after it", "the advertise-maps of the instance", bgp->condition_filter_count, 0);
	filters_advertise_calls_due("after it", bgp, due, 0, -1);
	probe_end_case("filters", "advertise-map removed on 192.0.2.2 without one");

	/* the group's conf first, then each member */
	probe_call("neighbor PG advertise-map AM non-exist-map CM");
	for (i = 0; i < n_group; i++)
		due[i] = filters_due_of(group[i]);
	probe_due("after it", "the result",
		  af_probe_command(AF_PROBE_DEF, AF_PROBE_4U,
				   "neighbor PG advertise-map AM non-exist-map CM"),
		  CMD_SUCCESS);
	probe_due("after it", "the answer", strcmp(probe_answer(), "") != 0, false);
	for (i = 0; i < n_group; i++)
		filters_advertise_due("after it", group[i], "AM", "CM", CONDITION_NON_EXIST);
	probe_due("after it", "the advertise-maps of the instance", bgp->condition_filter_count,
		  n_group);
	filters_advertise_calls_due("after it", bgp, due, n_group, -1);
	filters_setup("behind it", "no neighbor PG advertise-map AM non-exist-map CM");
	probe_end_case("filters", "advertise-map on PG");

	/* the last member's removal makes the count 0 and cancels */
	probe_call("no neighbor PG advertise-map AM non-exist-map CM");
	filters_setup("before it", "neighbor PG advertise-map AM non-exist-map CM");
	for (i = 0; i < n_group; i++)
		due[i] = filters_due_of(group[i]);
	probe_due("after it", "the result",
		  af_probe_command(AF_PROBE_DEF, AF_PROBE_4U,
				   "no neighbor PG advertise-map AM non-exist-map CM"),
		  CMD_SUCCESS);
	probe_due("after it", "the answer", strcmp(probe_answer(), "") != 0, false);
	for (i = 0; i < n_group; i++)
		filters_advertise_due("after it", group[i], NULL, NULL, false);
	probe_due("after it", "the advertise-maps of the instance", bgp->condition_filter_count, 0);
	filters_advertise_calls_due("after it", bgp, due, n_group, n_group - 1);
	probe_end_case("filters", "advertise-map removed on PG");
}

void af_cli_cases_filters(struct bgp *bgp, struct bgp *red)
{
	filters_filter_cases();
	filters_conflict_cases();
	filters_route_map_again_case();
	filters_advertise_cases(bgp);
}
