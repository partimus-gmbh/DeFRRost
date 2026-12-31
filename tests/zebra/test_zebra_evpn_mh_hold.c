// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What holds the ports of a node's segments, without I/O: a node with two segments, every
 * state that the events below can lead to, and every event in each of them. The other node
 * of a segment comes and goes at any time, a stop is asked for and comes or does not, zebra
 * ends or is killed after any write, the machine boots, a neighbor never sends its routes, and
 * the kernel refuses a write.
 *
 * What is right is told by a second account of the same events: it knows what happened, and
 * not what the step remembers.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "jhash.h"

#include "zebra/zebra_evpn_mh_hold.h"

#include "tests/helpers/c/fork_alone.h"

/* one tick of the clock, the longest wait for the first routes, and that of a restart */
#define TICK	      1000
#define LIMIT	      2
#define RESTART_LIMIT 1

enum fault {
	FAULT_NONE,
	/* a stop */
	FAULT_LONE_PORT_HELD,
	FAULT_SHARED_PORT_KEPT,
	FAULT_TAKEN_BACK,
	FAULT_LATE_NODE_NOT_SEEN,
	FAULT_NODE_BEHIND_THE_WAIT_SEEN,
	FAULT_NOT_GIVEN_BACK,
	FAULT_HELD_WITHOUT_A_REQUEST,
	FAULT_LEFT_BEFORE_THE_HOST,
	FAULT_LEFT_WHEN_REFUSED,
	FAULT_NEVER_LEFT,
	FAULT_ECHO,
	FAULT_SAYS_UP_WHILE_HELD,
	FAULT_STAYS_ANNOUNCED,
	FAULT_OPEN_NOT_SEEN,
	FAULT_LEFT_WHILE_OPEN,
	FAULT_MODE_CLOSES,
	FAULT_GIVEN_UP_UNTOLD,
	FAULT_ONE_NODE_KEPT,
	FAULT_UNKNOWN_IS_LEFT,
	/* how */
	FAULT_DOWN_WITHOUT_LACP,
	FAULT_DOWN_IN_PLACE_OF_LACP,
	FAULT_NONE_HOLDS,
	FAULT_DOWN_NOT_ASKED,
	FAULT_LINKS_DO_NOT_TELL,
	FAULT_UP_BEFORE_THE_ROWS,
	FAULT_ROWS_GO_BEFORE_THE_LINKS,
	FAULT_NO_SHORT_TIMEOUT,
	/* the start */
	FAULT_RESTART_WAITS_AS_A_BOOT,
	FAULT_BOOT_WAITS_AS_A_RESTART,
	FAULT_ONE_MARK_FREES_ALL,
	FAULT_HOLD_IS_NOT_FOUND,
	FAULT_ROWS_ARE_NOT_FOUND,
	FAULT_NO_MARK,
	FAULT_MARK_IN_THE_HOLD,
	FAULT_JUDGED_BEFORE_ALL_IS_READ,
	FAULT_JUDGED_BEFORE_THE_ROWS,
	FAULT_NEW_PORT_SAID_BEFORE,
	FAULT_SERVED_PORT_WITHDRAWN,
	FAULT_WORD_NOT_HEARD,
	FAULT_WORD_BEGINS_A_WAIT,
	FAULT_NO_LIMIT,
	FAULT_LIMIT_BEGINS_ANEW,
	FAULT_NOBODY_LOOKS,
	FAULT_NEW_PORT_WAITS_ANEW,
	FAULT_SETTING_TAKES_A_PORT_AWAY,
	FAULT_OWN_WRITES_ARE_OLD,
	FAULT_OWN_MARK_LETS_SERVE,
	/* the uplinks */
	FAULT_UPLINKS_NOT_SEEN,
	FAULT_UPLINKS_BEGIN_NO_WAIT,
	FAULT_LIMIT_FROM_THE_OUTAGE,
	FAULT_UPLINKS_TAKEN_AWAY_BEGIN_A_WAIT,
	/* what the operator is told of a link that was there before */
	FAULT_LINK_BEFORE_UNTOLD,
	FAULT_LINK_TOLD_AT_A_RESTART,
	FAULT_LINK_TOLD_OF_A_LATE_PORT,
	FAULT_LINK_IS_NOT_ASKED,
	FAULT_LINK_COUNTS_FOR_THE_HOLD,
	FAULT_MAX,
};

static const char *const fault_names[FAULT_MAX] = {
	[FAULT_LONE_PORT_HELD] = "fault: a stop holds a port that no other node serves",
	[FAULT_SHARED_PORT_KEPT] = "fault: a stop leaves a port that another node serves",
	[FAULT_TAKEN_BACK] = "fault: a port is taken back when the other node goes",
	[FAULT_LATE_NODE_NOT_SEEN] = "fault: a node that comes behind the request is not seen",
	[FAULT_NODE_BEHIND_THE_WAIT_SEEN] = "fault: a node that comes behind the wait is seen",
	[FAULT_NOT_GIVEN_BACK] = "fault: a port stays held when no stop comes",
	[FAULT_HELD_WITHOUT_A_REQUEST] = "fault: zebra that ends alone holds the ports",
	[FAULT_LEFT_BEFORE_THE_HOST] = "fault: the script goes on while the host sends here",
	[FAULT_LEFT_WHEN_REFUSED] = "fault: a hold that was refused counts as done",
	[FAULT_NEVER_LEFT] = "fault: the script waits for a host that is gone",
	[FAULT_ECHO] = "fault: the others forget the port while the host sends here",
	[FAULT_SAYS_UP_WHILE_HELD] = "fault: the others send to a port that is held",
	[FAULT_STAYS_ANNOUNCED] = "fault: a port that is given up stays announced",
	[FAULT_OPEN_NOT_SEEN] = "fault: another node opens its port beside one that is open",
	[FAULT_LEFT_WHILE_OPEN] = "fault: the script goes on while a port is open",
	[FAULT_MODE_CLOSES] = "fault: a port counts as closed as its segment gets another mode",
	[FAULT_GIVEN_UP_UNTOLD] = "fault: a port is given up, and its host is not told",
	[FAULT_ONE_NODE_KEPT] =
		"fault: a port that one node serves is kept, as its host is not told",
	[FAULT_UNKNOWN_IS_LEFT] = "fault: the script goes on beside a port that is not read yet",
	[FAULT_DOWN_WITHOUT_LACP] = "fault: a link without LACP goes down, and nobody asked",
	[FAULT_DOWN_IN_PLACE_OF_LACP] = "fault: a link with LACP goes down, and nobody asked",
	[FAULT_NONE_HOLDS] = "fault: a port is held that is never to be",
	[FAULT_DOWN_NOT_ASKED] = "fault: admin-down does not take the link down",
	[FAULT_LINKS_DO_NOT_TELL] =
		"fault: nothing tells a host without LACP at a port-active port",
	[FAULT_UP_BEFORE_THE_ROWS] = "fault: a link comes up before it is out of sync",
	[FAULT_ROWS_GO_BEFORE_THE_LINKS] = "fault: a link is in sync before it is down",
	[FAULT_NO_SHORT_TIMEOUT] = "fault: a slow host hears of the hold 30 s later",
	[FAULT_RESTART_WAITS_AS_A_BOOT] = "fault: a restart waits for a dead neighbor as a boot",
	[FAULT_BOOT_WAITS_AS_A_RESTART] = "fault: a boot does not wait for a late neighbor",
	[FAULT_ONE_MARK_FREES_ALL] = "fault: a port that served frees one that was held",
	[FAULT_HOLD_IS_NOT_FOUND] = "fault: a link that was held down is released at once",
	[FAULT_ROWS_ARE_NOT_FOUND] = "fault: a link that is out of sync is released at once",
	[FAULT_NO_MARK] = "fault: a port that serves has no mark",
	[FAULT_MARK_IN_THE_HOLD] = "fault: a port that never served has the mark",
	[FAULT_JUDGED_BEFORE_ALL_IS_READ] = "fault: a verdict before all is read",
	[FAULT_JUDGED_BEFORE_THE_ROWS] = "fault: a verdict before the rows are read",
	[FAULT_NEW_PORT_SAID_BEFORE] = "fault: a new port is announced before the verdict",
	[FAULT_SERVED_PORT_WITHDRAWN] = "fault: a port that goes on is withdrawn until the verdict",
	[FAULT_WORD_NOT_HEARD] = "fault: the word of bgpd ends no wait",
	[FAULT_WORD_BEGINS_A_WAIT] = "fault: a word that is taken back begins a wait",
	[FAULT_NO_LIMIT] = "fault: a wait without a word never ends",
	[FAULT_LIMIT_BEGINS_ANEW] = "fault: each question begins the time anew",
	[FAULT_NOBODY_LOOKS] = "fault: nobody comes back at the limit",
	[FAULT_NEW_PORT_WAITS_ANEW] = "fault: a port that comes later begins the wait anew",
	[FAULT_SETTING_TAKES_A_PORT_AWAY] = "fault: a new setting holds a port that serves",
	[FAULT_UPLINKS_NOT_SEEN] = "fault: a node without an uplink keeps its hosts",
	[FAULT_OWN_WRITES_ARE_OLD] = "fault: what this zebra has written is of an earlier one",
	[FAULT_OWN_MARK_LETS_SERVE] = "fault: the mark of this zebra lets another segment serve",
	[FAULT_UPLINKS_BEGIN_NO_WAIT] = "fault: the ports open with the uplinks",
	[FAULT_LIMIT_FROM_THE_OUTAGE] = "fault: the time runs while no uplink is there",
	[FAULT_UPLINKS_TAKEN_AWAY_BEGIN_A_WAIT] =
		"fault: an uplink that is none any more begins a wait",
	[FAULT_LINK_BEFORE_UNTOLD] = "fault: a link that was there before is not told",
	[FAULT_LINK_TOLD_AT_A_RESTART] = "fault: a restart tells of a link as a boot does",
	[FAULT_LINK_TOLD_OF_A_LATE_PORT] = "fault: a port that comes later is told of",
	[FAULT_LINK_IS_NOT_ASKED] = "fault: a port without a link is told of",
	[FAULT_LINK_COUNTS_FOR_THE_HOLD] = "fault: a link that was there before moves the hold",
};

static enum fault fault;
static bool failed;
static const char *failed_why;

static void check(bool ok, const char *why)
{
	if (ok || failed)
		return;
	failed = true;
	failed_why = why;
}

/* ---- a node and its ports, all in bytes, so two states can be compared as they are ---- */

#define PORTS 2
/* what was said last of a port, no part of a state: it follows from it */
static enum zapi_evpn_es_link said[PORTS];

enum kind {
	KIND_LACP,	  /* all-active */
	KIND_PLAIN,	  /* all-active, a bond without LACP */
	KIND_LACP_SINGLE, /* one node for each VLAN */
	KIND_PLAIN_WHOLE, /* one node for the whole port, without LACP */
	KIND_MAX,
};

struct port {
	/* what the operator and the host have */
	uint8_t kind, method;
	/* what the kernel has. held: the mark of a link that zebra has set down */
	uint8_t mark, held, down, rows;
	/* what is around it */
	uint8_t host_sends, other;
	/* what the step remembers. served: in the wait that runs */
	uint8_t found, served, given_up, kept_open, early, link_before;
	/*
	 * THEIRS of what is there: an earlier zebra put it, and this one saw it first. All but the
	 * mark is kept until the step has heard of it
	 */
	uint8_t theirs;

	/* the second account: the routes are to be awaited in front of the first frame */
	uint8_t owes;
	/* the stop is on its way, and another node had the segment */
	uint8_t gave;
	/*
	 * The others have it for served here, and it was not seen closed since. Where all nodes
	 * serve it that is what they heard last
	 */
	uint8_t open;
	/* a write was refused, and is tried again with the next tick */
	uint8_t refused;
	/* it is always the same node that serves the segment, or never one */
	uint8_t other_stays;
	/* zebra had it before it had read its configuration, and it had a link when that was read */
	uint8_t came_early, was_linked;
};

struct node {
	struct port ports[PORTS];
	/* looked: the running zebra has read which rows the links have */
	uint8_t runs, ready, looked, uplinks, word;
	uint8_t asked, late;
	/* a port says that the script has to wait, so it does not go on */
	uint8_t waits;
	/* what the step remembers, since as an age in ticks */
	uint8_t since_set, since, old, cut_off, returned, over;
	/* in ticks from now, the time that the step has named */
	uint8_t look;

	/* the second account: ticks since the wait began, whether it is over */
	uint8_t waited, wait_over, was_returned;
	/* a zebra has written to a device since the boot, and one before the one that runs */
	uint8_t touched, was_touched;
};

#define NO_LOOK 15

/* what is refused at the first port, and after how many writes zebra is killed */
struct way {
	bool no_mark, no_rows, no_down;
	unsigned int dies;
};

#define NEVER 99

/* how many writes the last event led to, and whether one was refused */
static unsigned int writes;
static bool any_refused;

/* always the same: the times in a state are from here on */
static const int64_t now = 100 * TICK;

static bool kind_lacp(const struct port *p)
{
	return p->kind == KIND_LACP || p->kind == KIND_LACP_SINGLE;
}

/* The way that is right, written down once more. */
static enum zevpn_hold_method port_method(const struct port *p)
{
	if (p->method == ZEVPN_HOLD_ADMIN_DOWN || p->method == ZEVPN_HOLD_NONE)
		return p->method;
	if (kind_lacp(p))
		return ZEVPN_HOLD_LACP_OUT_OF_SYNC;
	return p->kind == KIND_PLAIN_WHOLE ? ZEVPN_HOLD_ADMIN_DOWN : ZEVPN_HOLD_NONE;
}

static uint8_t kind_other_mode(uint8_t kind)
{
	switch ((enum kind)kind) {
	case KIND_LACP:
		return KIND_LACP_SINGLE;
	case KIND_LACP_SINGLE:
		return KIND_LACP;
	case KIND_PLAIN:
		return KIND_PLAIN_WHOLE;
	case KIND_PLAIN_WHOLE:
	case KIND_MAX:
		break;
	}
	return KIND_PLAIN;
}

static bool kind_shared(const struct port *p)
{
	return p->kind == KIND_LACP || p->kind == KIND_PLAIN;
}

/*
 * Whether a stop has something to give up here. Where all nodes serve the host has to hear of
 * it, where one does the others take over whatever it hears.
 */
static bool port_gives(const struct port *p)
{
	return !kind_shared(p) || port_method(p) != ZEVPN_HOLD_NONE;
}

static bool port_shut(const struct port *p)
{
	return p->down || p->rows;
}

static bool node_cut(const struct node *n)
{
	return n->uplinks == ZEVPN_HOLD_UPLINKS_DOWN;
}

static bool port_is_held(const struct node *n, const struct port *p)
{
	return port_method(p) != ZEVPN_HOLD_NONE &&
	       (p->gave || node_cut(n) || (p->owes && !n->wait_over));
}

enum { THEIRS_MARK = 1, THEIRS_HELD = 2, THEIRS_ROWS = 4 };

/* What is still there of an earlier zebra */
static uint8_t port_theirs(const struct port *p)
{
	return p->theirs & ((p->mark ? THEIRS_MARK : 0) | (p->held ? THEIRS_HELD : 0) |
			    (p->rows ? THEIRS_ROWS : 0));
}

/* An earlier zebra let it serve. A mark of the one that runs says that of no segment to come. */
static bool port_served_before(const struct port *p)
{
	return port_theirs(p) & THEIRS_MARK;
}

/* What serves can have the rows, and what has something else can not serve. */
static bool port_is_judged(const struct node *n, const struct port *p)
{
	return n->ready && (n->looked || p->found || !port_served_before(p) || p->held);
}

/* ---- what the caller asks and does, with a fault in between ---- */

/*
 * The first port has a link while it is not set down. The system leaves that of the second one down
 * until zebra sets it up, and in most pairs that of the first one too: what follows from a link
 * is a word for the operator and no more, which link_moves_nothing() sees in all of them.
 */
static bool first_has_link = true;

static bool port_has_link(const struct node *n, const struct port *p)
{
	return first_has_link && p == &n->ports[0] && !p->down;
}

static struct zevpn_hold_facts port_facts(const struct node *n, const struct port *p, bool ends)
{
	struct zevpn_hold_facts facts = {
		.method = p->method,
		.lacp = kind_lacp(p),
		.links_tell = p->kind == KIND_PLAIN_WHOLE,
		.all_active = kind_shared(p),
		.asked = n->asked,
		.asked_late = n->late,
		.other = p->other,
		.mark = p->mark,
		.served_before = port_served_before(p),
		.held_down = p->held,
		.looked = n->looked,
		.rows = n->looked && p->rows,
		.earlier = port_theirs(p) & (n->looked ? ~0u : THEIRS_MARK | THEIRS_HELD),
		.down = p->down,
		.host_sends = p->host_sends,
		/* the node counts as one that serves until the port is held */
		.announced = p->open && !p->given_up,
		.shut = p->gave && !p->open && !kind_shared(p),
		.carrier = port_has_link(n, p),
	};

	if (fault == FAULT_OWN_MARK_LETS_SERVE)
		facts.served_before = facts.mark;
	if (fault == FAULT_OWN_WRITES_ARE_OLD)
		facts.earlier = facts.mark || facts.held_down || facts.rows;
	if (fault == FAULT_LONE_PORT_HELD)
		facts.other = true;
	if (fault == FAULT_OPEN_NOT_SEEN)
		facts.shut = true;
	if (fault == FAULT_ONE_NODE_KEPT && port_method(p) == ZEVPN_HOLD_NONE)
		facts.asked = false;
	if (fault == FAULT_SHARED_PORT_KEPT)
		facts.other = false;
	if (fault == FAULT_LATE_NODE_NOT_SEEN) {
		facts.asked_late = true;
		if (!n->late && p->other && n->ports[0].gave + n->ports[1].gave == 0)
			facts.asked_late = false;
	}
	if (fault == FAULT_NODE_BEHIND_THE_WAIT_SEEN)
		facts.asked_late = false;
	if (fault == FAULT_HELD_WITHOUT_A_REQUEST) {
		facts.asked |= ends;
		facts.other |= ends;
	}
	if (fault == FAULT_DOWN_WITHOUT_LACP)
		facts.links_tell = true;
	if (fault == FAULT_DOWN_IN_PLACE_OF_LACP && facts.lacp &&
	    facts.method == ZEVPN_HOLD_LACP_OUT_OF_SYNC)
		facts.method = ZEVPN_HOLD_ADMIN_DOWN;
	if (fault == FAULT_NONE_HOLDS && facts.method == ZEVPN_HOLD_NONE)
		facts.method = ZEVPN_HOLD_LACP_OUT_OF_SYNC;
	if (fault == FAULT_DOWN_NOT_ASKED && facts.method == ZEVPN_HOLD_ADMIN_DOWN)
		facts.method = ZEVPN_HOLD_LACP_OUT_OF_SYNC;
	if (fault == FAULT_LINKS_DO_NOT_TELL)
		facts.links_tell = false;
	if (fault == FAULT_ONE_MARK_FREES_ALL && (n->ports[0].mark || n->ports[1].mark)) {
		facts.mark = facts.served_before = true;
		facts.held_down = facts.rows = false;
	}
	if (fault == FAULT_HOLD_IS_NOT_FOUND)
		facts.held_down = false;
	if (fault == FAULT_JUDGED_BEFORE_THE_ROWS)
		facts.looked = true;
	if (fault == FAULT_ROWS_ARE_NOT_FOUND)
		facts.rows &= p->found;
	if (fault == FAULT_LINK_IS_NOT_ASKED)
		facts.carrier = true;
	return facts;
}

/* Whether there was a link goes into the word for the operator, and nowhere else. */
static void link_moves_nothing(struct zevpn_hold hold, const struct zevpn_hold_node *node,
			       const struct zevpn_hold_facts *facts)
{
	struct zevpn_hold other = hold;
	struct zevpn_hold_facts turned = *facts;
	struct zevpn_hold_wish wish, same;

	turned.carrier = !facts->carrier;
	other.link_before = !hold.link_before;
	wish = zevpn_hold_step(&hold, node, facts);
	same = zevpn_hold_step(&other, node, &turned);
	if (fault == FAULT_LINK_COUNTS_FOR_THE_HOLD)
		same.out_of_sync &= !same.open_before;
	other.link_before = hold.link_before;
	same.open_before = wish.open_before;
	check(wish.known == same.known && wish.why == same.why && wish.way == same.way &&
		      wish.mark == same.mark && wish.out_of_sync == same.out_of_sync &&
		      wish.down == same.down && wish.short_timeout == same.short_timeout &&
		      wish.says == same.says && wish.left == same.left && wish.gives == same.gives,
	      "a link that was there before changes what is done with the port");
	check(hold.found == other.found && hold.old == other.old && hold.served == other.served &&
		      hold.given_up == other.given_up && hold.open == other.open &&
		      hold.early == other.early,
	      "a link that was there before changes what is kept of the port");
}

static struct zevpn_hold_wish port_step(struct zevpn_hold *hold, const struct zevpn_hold_node *node,
					const struct zevpn_hold_facts *facts)
{
	const struct zevpn_hold before = *hold;
	struct zevpn_hold_wish wish;

	link_moves_nothing(*hold, node, facts);
	if (fault == FAULT_LINK_TOLD_OF_A_LATE_PORT)
		hold->early = true;
	if (fault == FAULT_MODE_CLOSES && !facts->all_active)
		hold->open &= facts->announced;
	wish = zevpn_hold_step(hold, node, facts);

	if (fault == FAULT_TAKEN_BACK) {
		if (before.given_up && !facts->other) {
			struct zevpn_hold_facts none = *facts;

			none.asked = false;
			wish = zevpn_hold_step(hold, node, &none);
		}
	}
	if (fault == FAULT_NOT_GIVEN_BACK) {
		if (before.given_up && !facts->asked) {
			struct zevpn_hold_facts still = *facts;

			*hold = before;
			still.asked = true;
			wish = zevpn_hold_step(hold, node, &still);
		}
	}
	if (fault == FAULT_LEFT_BEFORE_THE_HOST)
		wish.left |= facts->rows;
	if (fault == FAULT_LEFT_WHEN_REFUSED)
		wish.left |= wish.down || (wish.out_of_sync && !facts->host_sends);
	if (fault == FAULT_GIVEN_UP_UNTOLD && wish.known && !wish.gives && facts->asked &&
	    facts->other && !facts->asked_late) {
		hold->given_up = true;
		wish.why = ZEVPN_HOLD_STOP;
		wish.says = ZAPI_EVPN_ES_WAITS;
	}
	if (fault == FAULT_LEFT_WHILE_OPEN)
		wish.left |= hold->open;
	if (fault == FAULT_UNKNOWN_IS_LEFT)
		wish.left |= !wish.known;
	if (fault == FAULT_NEVER_LEFT)
		wish.left &= !hold->given_up;
	if (fault == FAULT_ECHO && wish.says == ZAPI_EVPN_ES_WAITS)
		wish.says = ZAPI_EVPN_ES_DOWN;
	if (fault == FAULT_SAYS_UP_WHILE_HELD && wish.why == ZEVPN_HOLD_START)
		wish.says = ZAPI_EVPN_ES_UP;
	if (fault == FAULT_STAYS_ANNOUNCED && wish.why == ZEVPN_HOLD_STOP)
		wish.says = ZAPI_EVPN_ES_UP;
	if (fault == FAULT_UP_BEFORE_THE_ROWS && wish.out_of_sync)
		wish.down = false;
	if (fault == FAULT_ROWS_GO_BEFORE_THE_LINKS && wish.down)
		wish.out_of_sync = false;
	if (fault == FAULT_NO_SHORT_TIMEOUT)
		wish.short_timeout = wish.out_of_sync;
	if (fault == FAULT_NO_MARK)
		wish.mark = facts->mark;
	if (fault == FAULT_MARK_IN_THE_HOLD)
		wish.mark = wish.known;
	if (fault == FAULT_NEW_PORT_SAID_BEFORE && !wish.known)
		wish.says = ZAPI_EVPN_ES_UP;
	if (fault == FAULT_SERVED_PORT_WITHDRAWN && !wish.known)
		wish.says = ZAPI_EVPN_ES_DOWN;
	if (fault == FAULT_NEW_PORT_WAITS_ANEW) {
		if (!before.found && node->over && !facts->mark) {
			struct zevpn_hold_node anew = *node;

			anew.over = false;
			*hold = before;
			wish = zevpn_hold_step(hold, &anew, facts);
		}
	}
	if (fault == FAULT_SETTING_TAKES_A_PORT_AWAY && !node->over)
		hold->served = 0;
	if (fault == FAULT_LINK_BEFORE_UNTOLD)
		wish.open_before = false;
	if (fault == FAULT_LINK_TOLD_AT_A_RESTART)
		wish.open_before |= hold->link_before && wish.why == ZEVPN_HOLD_START &&
				    facts->looked;
	return wish;
}

static int64_t node_step(struct zevpn_hold_node *node, struct zevpn_hold_node_facts facts)
{
	const struct zevpn_hold_node before = *node;
	int64_t look_at;

	if (fault == FAULT_JUDGED_BEFORE_ALL_IS_READ)
		facts.ready = true;
	if (fault == FAULT_RESTART_WAITS_AS_A_BOOT)
		facts.old = false;
	if (fault == FAULT_BOOT_WAITS_AS_A_RESTART)
		facts.old = true;
	if (fault == FAULT_WORD_NOT_HEARD)
		facts.routes_in = false;
	if (fault == FAULT_NO_LIMIT)
		facts.limit = facts.restart_limit = 1000 * TICK;
	if (fault == FAULT_UPLINKS_NOT_SEEN)
		facts.uplinks = ZEVPN_HOLD_UPLINKS_NONE;
	if (fault == FAULT_UPLINKS_TAKEN_AWAY_BEGIN_A_WAIT &&
	    facts.uplinks == ZEVPN_HOLD_UPLINKS_NONE)
		facts.uplinks = ZEVPN_HOLD_UPLINKS_GOOD;
	if (fault == FAULT_UPLINKS_BEGIN_NO_WAIT && facts.uplinks == ZEVPN_HOLD_UPLINKS_GOOD)
		facts.uplinks = ZEVPN_HOLD_UPLINKS_NONE;
	if (fault == FAULT_WORD_BEGINS_A_WAIT && !facts.routes_in && before.over) {
		node->over = false;
		node->wait++;
	}
	if (fault == FAULT_LIMIT_BEGINS_ANEW && !before.over && before.since)
		node->since = now;

	look_at = zevpn_hold_node_step(node, &facts, now);

	if (fault == FAULT_LIMIT_FROM_THE_OUTAGE && before.since && before.cut_off &&
	    !node->cut_off && !node->over)
		node->since = before.since;
	if (fault == FAULT_NOBODY_LOOKS)
		look_at = 0;
	return look_at;
}

/* ---- the kernel, zebra and the host ---- */

static void port_forgets(struct port *p)
{
	p->found = p->served = p->given_up = p->kept_open = false;
	p->early = p->link_before = false;
	p->gave = p->open = p->refused = false;
	p->came_early = p->was_linked = false;
}

/* What zebra had written stays, and nobody knows any more what the port was found in. */
static void port_leaves(struct port *p)
{
	port_forgets(p);
	p->owes = port_shut(p) || !port_served_before(p) || p->held;
}

/* zebra is gone. What it had written stays, and what the ports have tells what they owe. */
static void node_dies(struct node *n)
{
	for (unsigned int i = 0; i < PORTS; i++) {
		struct port *p = &n->ports[i];

		/* the next one finds it, whoever has written it */
		p->theirs = THEIRS_MARK | THEIRS_HELD | THEIRS_ROWS;
		p->theirs = port_theirs(p);
		port_leaves(p);
	}
	n->runs = n->ready = n->looked = n->word = n->asked = n->late = n->waits = false;
	n->since_set = n->since = n->old = n->cut_off = n->returned = n->over = false;
	n->waited = n->wait_over = n->was_returned = false;
	n->look = NO_LOOK;
}

/* The kernel is written to, once. False: it has that already, or refuses it. */
static bool kernel_takes(struct node *n, uint8_t *what, bool value, bool refuses, bool *refused)
{
	if (*what == value)
		return false;
	if (refuses) {
		*refused = true;
		return false;
	}
	*what = value;
	n->touched = true;
	return true;
}

/* One write for the port. False: there was nothing left to do. */
static bool port_write(struct node *n, struct port *p, const struct zevpn_hold_wish *wish,
		       const struct way *way, bool *refused)
{
	if (wish->mark && kernel_takes(n, &p->mark, true, way->no_mark, refused))
		return true;
	/* the pass that writes a row has read those that are there */
	if (wish->out_of_sync && n->looked &&
	    kernel_takes(n, &p->rows, true, way->no_rows, refused))
		return true;
	if (wish->down && (kernel_takes(n, &p->held, true, false, refused) ||
			   kernel_takes(n, &p->down, true, way->no_down, refused)))
		return true;
	if (!wish->out_of_sync && n->looked &&
	    kernel_takes(n, &p->rows, false, way->no_rows, refused))
		return true;
	if (!wish->down && kernel_takes(n, &p->down, false, way->no_down, refused))
		return true;
	return !wish->down && !p->down && kernel_takes(n, &p->held, false, false, refused);
}

/* Never, at no moment in between. */
static void port_check_always(const struct node *n, const struct port *p, bool was_down,
			      bool was_shut)
{
	check(!p->down || was_down || port_method(p) == ZEVPN_HOLD_ADMIN_DOWN,
	      "a link is set down, and no setting asks for it");
	check(!was_shut || port_shut(p) || !port_is_held(n, p),
	      "a port is open for a moment between two ways to hold it");
}

static void port_check(const struct node *n, const struct port *p,
		       const struct zevpn_hold_wish *wish)
{
	const enum zevpn_hold_method method = port_method(p);
	const bool held = port_is_held(n, p);
	/* a link that is down lets nothing out either */
	const bool open = !kind_shared(p) && p->open && !p->down;
	/* the stop gives it up as soon as it is known */
	const bool to_give = n->asked && !n->late && p->other && port_gives(p);

	if (!wish->known) {
		check(wish->left == !to_give,
		      to_give ? "the script does not wait for a port that nobody knows yet"
			      : "the script waits for a port that is not given up");
		check(wish->says == ZAPI_EVPN_ES_DOWN || (port_served_before(p) && !p->held),
		      "a port is announced that nobody knows to serve");
		check(wish->says == ZAPI_EVPN_ES_UP || !port_served_before(p) || p->held ||
			      port_shut(p),
		      "a port that never stopped is withdrawn");
		return;
	}
	check(wish->gives == port_gives(p), "whether a stop has to ask is said wrong");
	check(wish->mark || !p->mark, "the mark of a port that was served is taken off");
	check(wish->short_timeout == (kind_lacp(p) && p->method == ZEVPN_HOLD_LACP_OUT_OF_SYNC),
	      "the host is not asked as often as the sign needs");
	/* a link that was held stays down until it is seen whether it has the rows */
	if (!p->refused && n->looked) {
		check(held || !p->rows, "a port is out of sync for nothing");
		check(held || !p->down, "a link is down for nothing");
		check(!held || p->rows == (method == ZEVPN_HOLD_LACP_OUT_OF_SYNC),
		      "a port that is to be out of sync is not, or the other way round");
		check(!held || p->down == (method == ZEVPN_HOLD_ADMIN_DOWN),
		      "a link that is to be down is not, or the other way round");
		check(p->held == p->down, "a link is down without the mark for it");
		check(held || p->mark, "a port that serves has no mark");
	}
	check(p->gave == (wish->why == ZEVPN_HOLD_STOP), "a port is given up at the wrong time");
	if (p->gave) {
		check((wish->says == ZAPI_EVPN_ES_UP) == open,
		      open ? "another node opens its port beside this one"
			   : "a port that is given up is announced");
		check(wish->says != ZAPI_EVPN_ES_DOWN || !kind_shared(p) ||
			      (port_shut(p) && !p->host_sends),
		      "the others give the host back what it sends here");
		check(wish->says == ZAPI_EVPN_ES_DOWN || method == ZEVPN_HOLD_NONE || open ||
			      p->host_sends || p->refused || !n->looked,
		      "the host is gone, and the port is still announced");
		check(wish->left == (!open && (method == ZEVPN_HOLD_NONE || p->down ||
					       (n->looked && p->rows && !p->host_sends))),
		      "the script goes on too early, or waits for nothing");
	} else {
		check(wish->left, "the script waits, and nobody asked");
		check(wish->says == (held ? ZAPI_EVPN_ES_DOWN : ZAPI_EVPN_ES_UP),
		      "the port is announced at the wrong time");
	}
}

static uint8_t age(int64_t since)
{
	return MIN((now - since) / TICK, LIMIT + 1);
}

/* The second account of what is awaited, behind each event. */
static void node_accounts(struct node *n)
{
	if (!n->ready)
		return;
	if (!node_cut(n) &&
	    (n->word || n->waited >= (n->was_touched && !n->was_returned ? RESTART_LIMIT : LIMIT)))
		n->wait_over = true;
	for (unsigned int i = 0; i < PORTS; i++) {
		struct port *p = &n->ports[i];

		if (!n->asked || !port_gives(p))
			p->gave = false;
		else if (p->other && !n->late && port_is_judged(n, p))
			p->gave = true;
		if (!port_is_held(n, p) && port_is_judged(n, p))
			p->owes = false;
		/* its filters close with the request, and the second one is seen closed at once */
		if (kind_shared(p))
			continue;
		if (!p->gave)
			p->open = port_is_judged(n, p) && !port_is_held(n, p);
		else if (i)
			p->open = false;
	}
}

static void node_acts(struct node *n, const struct way *way, bool ends)
{
	struct zevpn_hold_node node = {
		.since = n->since_set ? now - n->since * TICK : 0,
		.wait = !n->since_set ? 0
			: n->returned ? 2
				      : 1,
		.old = n->old,
		.cut_off = n->cut_off,
		.returned = n->returned,
		.over = n->over,
	};
	const struct zevpn_hold_node_facts facts = {
		.ready = n->ready,
		.old = n->ready && n->was_touched,
		.uplinks = n->uplinks,
		.routes_in = n->word,
		.limit = LIMIT * TICK,
		.restart_limit = RESTART_LIMIT * TICK,
	};
	const uint32_t was_wait = node.wait;
	static const struct way all_taken = { .dies = NEVER };
	int64_t look_at;

	node_accounts(n);
	for (unsigned int i = 0; i < PORTS; i++) {
		struct port *p = &n->ports[i];

		p->came_early |= !n->ready && first_has_link;
		if (!p->found)
			p->was_linked |= p->came_early && port_has_link(n, p);
	}
	look_at = node_step(&node, facts);
	n->waits = false;

	for (unsigned int i = 0; i < PORTS; i++) {
		struct port *p = &n->ports[i];
		struct zevpn_hold hold = {
			.found = p->found,
			.served = p->served ? was_wait : 0,
			.given_up = p->given_up,
			.open = p->kept_open,
			.early = p->early,
			.link_before = p->link_before,
		};
		struct zevpn_hold_wish wish, again;
		struct zevpn_hold_facts asked;
		struct zevpn_hold same;
		bool refused = false, was_down = p->down || p->held;
		const bool judged = port_is_judged(n, p);

		p->refused = false;
		for (unsigned int turn = 0;; turn++) {
			const bool was_shut = port_shut(p);

			asked = port_facts(n, p, ends);
			wish = port_step(&hold, &node, &asked);
			if (!wish.known || !port_write(n, p, &wish, i ? &all_taken : way, &refused))
				break;
			any_refused |= refused;
			p->refused = refused;
			port_check_always(n, p, was_down, was_shut);
			was_down &= p->down;
			if (++writes == way->dies) {
				node_dies(n);
				return;
			}
			if (turn > 8) {
				check(false, "the writes come to no end");
				return;
			}
		}
		any_refused |= refused;
		p->refused = refused;
		/* the host of the second one hears at once */
		if (p->down || (i && p->rows))
			p->host_sends = false;
		else if (i)
			p->host_sends = true;
		asked = port_facts(n, p, ends);
		wish = port_step(&hold, &node, &asked);
		check(wish.open_before == (p->was_linked && n->looked && !n->was_touched &&
					   !n->was_returned && wish.why == ZEVPN_HOLD_START),
		      "the operator is told of a link at the wrong time, or not at all");
		if (!ends)
			port_check(n, p, &wish);
		else
			check(port_is_held(n, p) == port_shut(p) || p->refused || !wish.known ||
				      !n->looked,
			      "zebra ends, and a port is not as it was");
		same = hold;
		again = port_step(&same, &node, &asked);
		check(!memcmp(&same, &hold, sizeof(hold)) && again.says == wish.says &&
			      again.out_of_sync == wish.out_of_sync && again.down == wish.down &&
			      again.why == wish.why && again.left == wish.left,
		      "the same question has another answer");
		check(wish.known == judged, "a verdict before all is read, or none behind it");
		check(!hold.old || n->was_touched,
		      "what this zebra has written counts as of an earlier one");

		p->found = hold.found;
		p->served = hold.served && hold.served == node.wait;
		p->given_up = hold.given_up;
		p->kept_open = hold.open;
		if (hold.old)
			p->theirs &= THEIRS_MARK;
		/* what nothing can come of any more makes no state of its own */
		p->early = hold.early && !hold.found && first_has_link;
		p->came_early &= !hold.found;
		p->link_before = hold.link_before &&
				 (!hold.found || (!node.over && node.wait == 1));
		p->was_linked &= !hold.found || (!node.over && node.wait == 1);
		if (kind_shared(p))
			p->open = wish.says != ZAPI_EVPN_ES_DOWN;
		said[i] = wish.says;
		n->waits |= !wish.left;
		/*
		 * The wait does not come again but with the uplinks, and then all are held. And the
		 * segment of the second port never leaves it
		 */
		if (hold.found && (i || n->wait_over || n->was_returned))
			p->theirs &= ~THEIRS_MARK;
	}
	check(node.over == n->wait_over || node_cut(n), "the wait is over at the wrong time");
	check(!look_at || look_at > now, "a time that is over");
	n->since_set = !!node.since;
	n->since = node.since ? age(node.since) : 0;
	n->old = node.old;
	n->cut_off = node.cut_off;
	n->returned = node.returned;
	n->over = node.over;
	n->look = look_at ? MIN((look_at - now) / TICK, NO_LOOK - 1) : NO_LOOK;
}

/* ---- what happens ---- */

enum happens {
	EV_STARTS,
	EV_READ,
	EV_LOOKED,
	EV_ENDS,
	EV_KILLED,
	EV_BOOT,
	EV_UPLINKS_NONE,
	EV_UPLINKS_GOOD,
	EV_UPLINKS_DOWN,
	EV_WORD_IN,
	EV_WORD_GONE,
	EV_TICK,
	EV_ASKED,
	EV_LATE,
	EV_NO_STOP,
	/* of the first port */
	EV_METHOD,
	EV_NEW_DEVICE,
	EV_COMES_AGAIN,
	EV_SHUT,
	EV_MODE,
	/* of each port */
	EV_OTHER,
	EV_HOST_HEARS = EV_OTHER + PORTS,
	EV_MAX,
};

static void port_is_new(struct port *p)
{
	port_forgets(p);
	p->mark = p->held = p->down = p->rows = false;
	p->theirs = 0;
	p->host_sends = true;
	p->owes = true;
}

/* False: it can not happen here, or nothing comes of it */
static bool node_event(struct node *n, unsigned int ev, const struct way *way)
{
	const bool was_cut = node_cut(n);
	bool ends = false, owed;

	writes = 0;
	any_refused = false;
	switch (ev) {
	case EV_STARTS:
		if (n->runs)
			return false;
		n->runs = true;
		n->was_touched = n->touched;
		return true;
	case EV_READ:
		if (!n->runs || n->ready)
			return false;
		n->ready = true;
		break;
	case EV_LOOKED:
		if (!n->runs || n->looked)
			return false;
		n->looked = true;
		break;
	case EV_ENDS:
		if (!n->runs)
			return false;
		ends = true;
		break;
	case EV_KILLED:
		if (!n->runs)
			return false;
		node_dies(n);
		return true;
	case EV_BOOT:
		node_dies(n);
		n->touched = n->was_touched = false;
		for (unsigned int i = 0; i < PORTS; i++)
			port_is_new(&n->ports[i]);
		return true;
	case EV_UPLINKS_NONE:
	case EV_UPLINKS_GOOD:
	case EV_UPLINKS_DOWN:
		n->uplinks = ev - EV_UPLINKS_NONE;
		if (was_cut && ev == EV_UPLINKS_GOOD && n->ready) {
			n->waited = n->wait_over = false;
			n->was_returned = true;
			for (unsigned int i = 0; i < PORTS; i++)
				n->ports[i].owes = true;
		}
		break;
	case EV_WORD_IN:
	case EV_WORD_GONE:
		if (!n->runs || n->word == (ev == EV_WORD_IN))
			return false;
		n->word = ev == EV_WORD_IN;
		break;
	case EV_TICK:
		if (n->since_set && n->since <= LIMIT)
			n->since++;
		if (n->ready && n->waited <= LIMIT)
			n->waited++;
		if (n->look != NO_LOOK && n->look)
			n->look--;
		if (n->look && !n->ports[0].refused && !n->ports[1].refused) {
			/* nobody comes back, so nothing can be due */
			struct node due = *n;

			node_accounts(&due);
			for (unsigned int i = 0; i < PORTS && n->ready; i++)
				check(port_is_held(&due, &due.ports[i]) ==
					      port_is_held(n, &n->ports[i]),
				      "a wait is over, and nobody comes back");
			return true;
		}
		break;
	case EV_ASKED:
		if (!n->runs || (n->asked && !n->late))
			return false;
		n->asked = true;
		n->late = false;
		break;
	case EV_LATE:
		if (!n->asked || n->late || n->waits)
			return false;
		for (unsigned int i = 0; i < PORTS; i++) {
			const struct port *p = &n->ports[i];

			check(p->gave || !p->other || !port_gives(p),
			      "the script goes on, and a port stays that another node serves");
		}
		n->late = true;
		break;
	case EV_NO_STOP:
		if (!n->asked)
			return false;
		n->asked = n->late = false;
		break;
	case EV_METHOD:
		n->ports[0].method = (n->ports[0].method + 1) % (ZEVPN_HOLD_NONE + 1);
		break;
	case EV_NEW_DEVICE:
		if (!n->ready)
			return false;
		port_is_new(&n->ports[0]);
		break;
	case EV_COMES_AGAIN:
		/* the segment has left its port and is back, as with another ESI. The port is as it was */
		if (!n->ready || !n->ports[0].found || n->asked)
			return false;
		/*
		 * What it owed the hosts in the wait that runs it still owes. Behind an outage of the
		 * uplinks it is held as a new one: that it had served meanwhile is not kept
		 */
		owed = n->ports[0].owes || n->was_returned;
		port_leaves(&n->ports[0]);
		n->ports[0].owes |= owed;
		break;
	case EV_SHUT:
		if (!n->ports[0].gave || !n->ports[0].open || kind_shared(&n->ports[0]))
			return false;
		n->ports[0].open = false;
		break;
	case EV_MODE:
		/* with the same host. One that is given up alone: else it is a port as any other */
		if (!n->ports[0].gave)
			return false;
		n->ports[0].kind = kind_other_mode(n->ports[0].kind);
		break;
	default:
		if (ev < EV_HOST_HEARS) {
			if (n->ports[ev - EV_OTHER].other_stays)
				return false;
			n->ports[ev - EV_OTHER].other ^= 1;
		} else {
			struct port *p = &n->ports[ev - EV_HOST_HEARS];
			const bool sends = !p->down && !p->rows;

			if (p->host_sends == sends)
				return false;
			p->host_sends = sends;
		}
	}
	if (n->runs)
		node_acts(n, way, ends);
	if (ends && n->runs)
		node_dies(n);
	return true;
}

/* ---- the search ---- */

/* the states that were seen: a slot has the number of one in the queue, from 1 */
#define SLOTS  (1u << 22)
#define STATES (SLOTS / 2)
static uint32_t seen[SLOTS];
static struct node queue[STATES];
static unsigned int tail, states, steps;

static bool is_new_state(const struct node *n)
{
	uint32_t slot = jhash(n, sizeof(*n), 0) % SLOTS;

	for (; seen[slot]; slot = (slot + 1) % SLOTS)
		if (!memcmp(&queue[seen[slot] - 1], n, sizeof(*n)))
			return false;
	seen[slot] = tail + 1;
	return true;
}

/* From here on all is read, no stop comes, the uplinks are good and time passes: each port serves. */
static void check_ends(struct node n)
{
	const struct way way = { .dies = NEVER };

	if (!n.ready)
		return;
	(void)node_event(&n, EV_LOOKED, &way);
	(void)node_event(&n, EV_NO_STOP, &way);
	(void)node_event(&n, EV_UPLINKS_GOOD, &way);
	for (unsigned int i = 0; i <= LIMIT; i++)
		(void)node_event(&n, EV_TICK, &way);
	for (unsigned int i = 0; i < PORTS; i++) {
		check(!port_shut(&n.ports[i]), "a port is held for good");
		check(said[i] == ZAPI_EVPN_ES_UP, "a port is never announced again");
	}
}

/* nothing is refused, or one of three */
#define REFUSED 4
/* never killed, or after one of so many writes */
#define KILLED 16
#define WAYS   (REFUSED * KILLED)

static struct way way_of(unsigned int refused, unsigned int killed)
{
	return (struct way){
		.no_mark = refused == 1,
		.no_rows = refused == 2,
		.no_down = refused == 3,
		.dies = killed ? killed : NEVER,
	};
}

/* How a state was reached first, for the message of a failure. */
static struct {
	unsigned int from, by;
} via[STATES];

static void print_way(unsigned int at, unsigned int last)
{
	if (via[at].from != at)
		print_way(via[at].from, via[at].by);
	printf("  event %u, refused %u, killed after write %u\n", last / WAYS,
	       last % WAYS % REFUSED, last % WAYS / REFUSED);
}

static void print_node(const struct node *n)
{
	for (unsigned int i = 0; i < PORTS; i++) {
		const struct port *p = &n->ports[i];

		printf("  port %u: kind %u method %u mark %u held %u down %u rows %u sends %u other %u owes %u gave %u open %u\n",
		       i, p->kind, p->method, p->mark, p->held, p->down, p->rows, p->host_sends,
		       p->other, p->owes, p->gave, p->open);
	}
	printf("  runs %u ready %u uplinks %u word %u asked %u late %u waited %u over %u/%u\n",
	       n->runs, n->ready, n->uplinks, n->word, n->asked, n->late, n->waited, n->wait_over,
	       n->over);
}

/* One event in one state. False: enough was seen */
static bool search_event(unsigned int head, unsigned int ev, unsigned int refused,
			 unsigned int killed)
{
	const struct way way = way_of(refused, killed);
	const unsigned int by = ev * WAYS + killed * REFUSED + refused;
	struct node n = queue[head];

	if (!node_event(&n, ev, &way))
		return false;
	steps++;
	if (failed) {
		if (fault == FAULT_NONE) {
			print_node(&n);
			print_way(head, by);
		}
		return false;
	}
	if (!is_new_state(&n))
		return true;
	if (tail == STATES) {
		check(false, "too many states");
		return false;
	}
	queue[tail] = n;
	via[tail].from = head;
	via[tail].by = by;
	tail++;
	return true;
}

/*
 * The kinds of the two ports, whether the second one has another node, and whether the first one
 * can have a link before it is held. All have to be right without a fault.
 */
static const struct pair {
	enum kind first, second;
	bool other, link;
} pairs[] = {
	{ KIND_LACP, KIND_LACP, false, false },
	{ KIND_PLAIN, KIND_LACP, false, false },
	{ KIND_LACP_SINGLE, KIND_LACP, false, true },
	{ KIND_PLAIN_WHOLE, KIND_LACP, false, false },
	{ KIND_LACP, KIND_PLAIN_WHOLE, true, false },
};

/* The pair that is searched first with a fault: that of a kind that has the fault. */
static const unsigned int pair_of_fault[FAULT_MAX] = {
	[FAULT_DOWN_WITHOUT_LACP] = 1,	      [FAULT_LINKS_DO_NOT_TELL] = 3,
	[FAULT_LINK_BEFORE_UNTOLD] = 2,	      [FAULT_LINK_TOLD_AT_A_RESTART] = 2,
	[FAULT_LINK_TOLD_OF_A_LATE_PORT] = 2, [FAULT_LINK_IS_NOT_ASKED] = 2,
	[FAULT_LINK_COUNTS_FOR_THE_HOLD] = 2,
};

/* Two ports. Of the first one all changes, the second one has another node or has none. */
static bool search_pair(const struct pair *pair)
{
	struct node n = { .look = NO_LOOK };

	memset(seen, 0, sizeof(seen));
	tail = 0;
	first_has_link = pair->link;
	n.ports[0].kind = pair->first;
	n.ports[1].kind = pair->second;
	n.ports[1].other = pair->other;
	n.ports[1].other_stays = true;
	(void)node_event(&n, EV_BOOT, &(struct way){ .dies = NEVER });
	(void)is_new_state(&n);
	queue[tail] = n;
	via[tail].from = tail;
	tail++;
	for (unsigned int head = 0; head < tail && !failed; head++) {
		check_ends(queue[head]);
		if (failed && fault == FAULT_NONE) {
			print_node(&queue[head]);
			print_way(via[head].from, via[head].by);
		}
		for (unsigned int ev = 0; ev < EV_MAX && !failed; ev++) {
			for (unsigned int refused = 0; refused < REFUSED; refused++) {
				unsigned int last;

				if (!search_event(head, ev, refused, 0))
					break;
				if (refused && !any_refused)
					continue;
				last = writes;
				check(last < KILLED, "more writes than are tried");
				for (unsigned int killed = 1; killed <= last; killed++)
					(void)search_event(head, ev, refused, killed);
			}
		}
	}
	states += tail;
	return !failed;
}

/* The search with a fault. It is over with the first thing that is wrong. */
static bool search(void)
{
	failed = false;
	for (unsigned int i = 0; i < array_size(pairs) && !failed; i++)
		search_pair(&pairs[(pair_of_fault[fault] + i) % array_size(pairs)]);
	return !failed;
}

static bool pair_right(unsigned int i)
{
	failed = false;
	states = steps = 0;
	search_pair(&pairs[i]);
	if (failed)
		printf("  %s\n", failed_why);
	printf("  pair %u: %u states, %u steps\n", i, states, steps);
	return !failed;
}

/* Each pair in a process of its own: a minute for each. */
static bool search_all(void)
{
	bool right[array_size(pairs)], all = true;

	each_in_a_child(array_size(pairs), array_size(pairs), pair_right, right);
	for (unsigned int i = 0; i < array_size(pairs); i++)
		all &= right[i];
	return all;
}

/* ---- by hand ---- */

/* The caller's part: the kernel has what is wished. */
static struct zevpn_hold_wish settle(struct zevpn_hold *hold, const struct zevpn_hold_node *node,
				     struct zevpn_hold_facts *facts)
{
	struct zevpn_hold_wish wish = {};

	for (unsigned int i = 0; i < 4; i++) {
		wish = zevpn_hold_step(hold, node, facts);
		if (!wish.known)
			break;
		facts->mark = wish.mark;
		facts->rows = wish.out_of_sync;
		facts->held_down = facts->down = wish.down;
	}
	return wish;
}

/* What a port says of an earlier zebra: not what this one has written to it. */
static bool what_is_old(void)
{
	const struct zevpn_hold_node node = { .since = 1000, .wait = 1 };
	const struct zevpn_hold_node late = { .since = 1000, .wait = 1, .over = true };
	struct zevpn_hold_facts facts = { .lacp = true, .all_active = true };
	struct zevpn_hold hold = {};

	failed = false;
	(void)zevpn_hold_step(&hold, &node, &facts);
	check(hold.found && !hold.old, "a new port");
	facts.looked = facts.rows = facts.mark = facts.held_down = true;
	(void)zevpn_hold_step(&hold, &node, &facts);
	check(!hold.old, "what this zebra has written");
	/* the segment has left the port and is back */
	hold = (struct zevpn_hold){};
	(void)zevpn_hold_step(&hold, &node, &facts);
	check(!hold.old, "what this zebra has written for another segment");
	facts.earlier = true;
	(void)zevpn_hold_step(&hold, &node, &facts);
	facts.earlier = facts.rows = facts.mark = facts.held_down = false;
	(void)zevpn_hold_step(&hold, &node, &facts);
	check(hold.old, "what an earlier zebra has written, and it is gone");

	/* a mark alone, in the wait and behind it. Its own setting holds the port, or nothing does */
	facts.mark = true;
	hold = (struct zevpn_hold){};
	check(zevpn_hold_step(&hold, &node, &facts).why == ZEVPN_HOLD_START,
	      "the mark of this one");
	facts.served_before = true;
	hold = (struct zevpn_hold){};
	check(zevpn_hold_step(&hold, &node, &facts).why == ZEVPN_HOLD_NOT, "of an earlier one");
	hold = (struct zevpn_hold){};
	check(zevpn_hold_step(&hold, &late, &facts).why == ZEVPN_HOLD_NOT, "behind the wait");
	return !failed;
}

/* What the operator is told of a link that was there before the port of a new node was held. */
static bool what_is_told(void)
{
	const struct zevpn_hold_node unread = {}, node = { .since = 1000, .wait = 1 };
	struct zevpn_hold_facts facts = { .lacp = true, .all_active = true, .carrier = true };
	struct zevpn_hold hold = {};

	failed = false;
	(void)zevpn_hold_step(&hold, &unread, &facts);
	facts.carrier = false;
	(void)zevpn_hold_step(&hold, &unread, &facts);
	check(!zevpn_hold_step(&hold, &node, &facts).open_before,
	      "a verdict before the rows are read");
	/* the first look at the rows shows the one that the step has asked for */
	facts.looked = facts.rows = true;
	check(zevpn_hold_step(&hold, &node, &facts).open_before, "a link that is gone again");
	facts.earlier = true;
	check(!zevpn_hold_step(&hold, &node, &facts).open_before, "a node that was restarted");

	hold = (struct zevpn_hold){};
	facts.earlier = false;
	(void)zevpn_hold_step(&hold, &unread, &facts);
	(void)zevpn_hold_step(&hold, &node, &facts);
	facts.carrier = true;
	check(!zevpn_hold_step(&hold, &node, &facts).open_before, "a link that came in the hold");

	/* the port came behind the configuration, and nothing holds it before the rows were read */
	hold = (struct zevpn_hold){};
	facts.looked = facts.rows = false;
	(void)zevpn_hold_step(&hold, &node, &facts);
	facts.looked = true;
	facts.carrier = false;
	check(zevpn_hold_step(&hold, &node, &facts).open_before, "a port that came late");
	hold = (struct zevpn_hold){};
	facts.looked = false;
	(void)zevpn_hold_step(&hold, &node, &facts);
	facts.looked = facts.carrier = true;
	check(zevpn_hold_step(&hold, &node, &facts).open_before,
	      "a link that came before the look");
	return !failed;
}

/* What bgpd hears of a port, by the hold and by what the link would be without it. */
static bool what_is_said(void)
{
	struct zevpn_hold_wish wish = {};

	failed = false;
	for (enum zapi_evpn_es_link link = ZAPI_EVPN_ES_DOWN; link <= ZAPI_EVPN_ES_WAITS; link++) {
		wish.says = ZAPI_EVPN_ES_UP;
		check(zevpn_hold_caps(&wish, link) == link, "nothing keeps the host off");
		wish.says = ZAPI_EVPN_ES_DOWN;
		check(zevpn_hold_caps(&wish, link) == ZAPI_EVPN_ES_DOWN, "the port is held");
		wish.says = ZAPI_EVPN_ES_WAITS;
		check(zevpn_hold_caps(&wish, link) == ZAPI_EVPN_ES_WAITS,
		      "the port is held, and the host still sends");
	}
	return !failed;
}

/* A port that one node serves: the others hear when it is closed, and not before. */
static bool one_node_by_hand(void)
{
	const struct zevpn_hold_node node = { .since = 1000, .wait = 1, .over = true };
	struct zevpn_hold_facts facts = {
		.lacp = true,
		.looked = true,
		.host_sends = true,
		.other = true,
		.asked = true,
		.announced = true,
	};
	struct zevpn_hold hold = {};
	struct zevpn_hold_wish wish;

	failed = false;
	wish = settle(&hold, &node, &facts);
	check(wish.out_of_sync && !wish.left && wish.says == ZAPI_EVPN_ES_UP,
	      "it is open, and the host hears");
	facts.host_sends = false;
	wish = settle(&hold, &node, &facts);
	check(!wish.left && wish.says == ZAPI_EVPN_ES_UP, "the host is gone, and it is open");
	facts.shut = true;
	wish = settle(&hold, &node, &facts);
	check(wish.left && wish.says == ZAPI_EVPN_ES_DOWN, "it is closed");
	facts.host_sends = true;
	wish = settle(&hold, &node, &facts);
	check(!wish.left && wish.says == ZAPI_EVPN_ES_DOWN,
	      "it is closed first, and the others need not wait for the host");

	hold = (struct zevpn_hold){};
	facts = (struct zevpn_hold_facts){ .other = true, .asked = true, .announced = true };
	wish = settle(&hold, &node, &facts);
	check(wish.way == ZEVPN_HOLD_NONE && !wish.left && wish.says == ZAPI_EVPN_ES_UP,
	      "nothing tells the host, and it is open");
	facts.shut = true;
	wish = settle(&hold, &node, &facts);
	check(wish.left && wish.says == ZAPI_EVPN_ES_DOWN, "nothing tells the host");

	/* all nodes serve this one, and nothing tells the host either */
	hold = (struct zevpn_hold){};
	facts = (struct zevpn_hold_facts){ .all_active = true, .other = true, .asked = true };
	wish = settle(&hold, &node, &facts);
	check(!wish.gives && !hold.given_up && wish.left && wish.says == ZAPI_EVPN_ES_UP,
	      "it goes on until zebra ends");
	facts.method = ZEVPN_HOLD_ADMIN_DOWN;
	wish = settle(&hold, &node, &facts);
	check(wish.gives && wish.down && wish.says == ZAPI_EVPN_ES_DOWN,
	      "but for a link that goes down");
	return !failed;
}

/* A stop and a start, with one port that another node serves and one that nobody else has. */
static bool by_hand(void)
{
	struct zevpn_hold_node node = {};
	struct zevpn_hold_node_facts all = { .ready = true,
					     .limit = 180000,
					     .restart_limit = 10000 };
	struct zevpn_hold both = {}, alone = {};
	struct zevpn_hold_facts shared = {
		.lacp = true,
		.all_active = true,
		.looked = true,
		.host_sends = true,
	};
	struct zevpn_hold_facts lone = shared;
	struct zevpn_hold_wish wish;

	failed = false;
	check(zevpn_hold_node_step(&node, &all, 1000) == 181000, "a boot waits long");
	wish = settle(&both, &node, &shared);
	check(wish.out_of_sync && !wish.down && !wish.mark && wish.why == ZEVPN_HOLD_START &&
		      wish.says == ZAPI_EVPN_ES_DOWN,
	      "a new port is held out of sync");
	(void)settle(&alone, &node, &lone);
	all.routes_in = true;
	check(!zevpn_hold_node_step(&node, &all, 2000), "the routes are in");
	wish = settle(&both, &node, &shared);
	check(!wish.out_of_sync && wish.mark && wish.short_timeout && wish.says == ZAPI_EVPN_ES_UP,
	      "it serves");
	(void)settle(&alone, &node, &lone);

	shared.other = true;
	shared.asked = lone.asked = true;
	wish = settle(&both, &node, &shared);
	check(wish.out_of_sync && !wish.left && wish.says == ZAPI_EVPN_ES_WAITS,
	      "the host still sends here, the others do not");
	shared.host_sends = false;
	wish = settle(&both, &node, &shared);
	check(wish.left && wish.says == ZAPI_EVPN_ES_DOWN, "the host is gone");
	wish = settle(&alone, &node, &lone);
	check(!wish.out_of_sync && wish.left && wish.says == ZAPI_EVPN_ES_UP,
	      "a host that has this node alone keeps it");

	/* the next zebra, and the other node died meanwhile */
	node = (struct zevpn_hold_node){};
	both = alone = (struct zevpn_hold){};
	shared.asked = lone.asked = shared.other = false;
	shared.served_before = lone.served_before = true;
	all.routes_in = false;
	all.old = true;
	check(zevpn_hold_node_step(&node, &all, 500000) == 510000, "a restart waits 10 s");
	wish = settle(&both, &node, &shared);
	check(wish.why == ZEVPN_HOLD_START && wish.out_of_sync,
	      "a port that was given up waits for the routes");
	wish = settle(&alone, &node, &lone);
	check(wish.why == ZEVPN_HOLD_NOT && !wish.out_of_sync, "the other one never stopped");
	check(!zevpn_hold_node_step(&node, &all, 510000), "nobody is waited for any longer");
	wish = settle(&both, &node, &shared);
	check(wish.why == ZEVPN_HOLD_NOT && !wish.out_of_sync, "and it serves again");

	/* the operator changes how it is held, while the uplinks are away */
	all.uplinks = ZEVPN_HOLD_UPLINKS_DOWN;
	(void)zevpn_hold_node_step(&node, &all, 520000);
	wish = settle(&both, &node, &shared);
	check(wish.why == ZEVPN_HOLD_NO_UPLINK && wish.out_of_sync, "no uplink");
	shared.method = ZEVPN_HOLD_ADMIN_DOWN;
	wish = zevpn_hold_step(&both, &node, &shared);
	check(wish.out_of_sync && wish.down, "both, until the link is down");
	wish = settle(&both, &node, &shared);
	check(!wish.out_of_sync && wish.down && !wish.short_timeout, "then the link alone");
	lone.method = ZEVPN_HOLD_NONE;
	all.uplinks = ZEVPN_HOLD_UPLINKS_GOOD;
	check(zevpn_hold_node_step(&node, &all, 600000) == 780000,
	      "the wait behind an outage is the long one");
	wish = settle(&both, &node, &shared);
	check(wish.why == ZEVPN_HOLD_START && wish.down, "the routes are awaited anew");
	wish = zevpn_hold_step(&alone, &node, &lone);
	check(wish.why == ZEVPN_HOLD_NOT && !wish.out_of_sync && wish.says == ZAPI_EVPN_ES_UP,
	      "and not where nothing is to be held");
	return !failed;
}

static int report(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	return ok ? 0 : 1;
}

int main(int argc, char **argv)
{
	int failures = report("by hand", by_hand());

	if (failed)
		printf("  %s\n", failed_why);
	failures += report("by hand, a port that one node serves", one_node_by_hand());
	if (failed)
		printf("  %s\n", failed_why);
	failures += report("what is of an earlier zebra", what_is_old());
	if (failed)
		printf("  %s\n", failed_why);
	failures += report("what is told of a link that was there before", what_is_told());
	if (failed)
		printf("  %s\n", failed_why);
	failures += report("what bgpd hears", what_is_said());
	if (failed)
		printf("  %s\n", failed_why);
	failures += report("every event in every state", search_all());

	for (fault = FAULT_NONE + 1; fault < FAULT_MAX; fault++) {
		const bool found = !search();

		failures += report(fault_names[fault], found);
		if (found)
			printf("  %s\n", failed_why);
	}
	return failures;
}
