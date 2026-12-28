// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The bridge's row of a MAC, without I/O: the wish, the operation, what a
 * message says, what a remote FIB is told, and all of them together against
 * a bridge that learns, moves and ages by itself.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <errno.h>

#include "lib/memory.h"

#include "zebra/zebra_evpn_fdb_br.h"

/* the memory group of the rows, zebra/main.c has it in zebra */
DEFINE_MGROUP(ZEBRA, "zebra");

#define PORT_A 1
#define PORT_B 2
#define PORT_C 3
#define NET    8
#define NET2   9
#define BRIDGE 10

/* the VNI of the L3 instance, that of the L2 one is 100 */
#define VNI_L3 200

static int failures;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	failures += !ok;
}

static const struct zfdb_dev_wish vtep = { .to = ZFDB_DEV_TO_ADDRESS,
					   .vtep = { .ipa_type = IPADDR_V4, .ip.addr = 5 } };

static struct zfdb_br_row row_make(ifindex_t port, enum zfdb_br_row_state state, bool sticky,
				   bool ext, bool watched, bool inactive)
{
	return (struct zfdb_br_row){ .port = port,
				     .state = state,
				     .sticky = sticky,
				     .extern_learn = ext,
				     .watched = watched,
				     .inactive = inactive,
				     .on_bridge = port == BRIDGE };
}

#define DYN ZFDB_BR_ROW_DYNAMIC
#define STA ZFDB_BR_ROW_STATIC
#define LOC ZFDB_BR_ROW_LOCAL

/* ---- planted faults ---- */

enum fault {
	FAULT_NONE,
	/* the wish */
	FAULT_ONE_INSTANCE_ALONE,
	FAULT_ROUTER_FIRST,
	FAULT_FROZEN_HAS_ACCESS,
	FAULT_WHAT_IS_LACKED_IS_GONE,
	FAULT_NOTHING_IS_GONE,
	FAULT_READ_IS_NOT_WAITED_FOR,
	FAULT_SECOND_READ_IS_NOT_WAITED_FOR,
	FAULT_LET_GO_IS_NOT_READ,
	FAULT_HELD_IS_KNOWN,
	FAULT_PEER_SPEAKS_FOR_THE_HOST,
	FAULT_READ_THAT_IS_ASKED_IS_ENDED,
	/* the operation */
	FAULT_ACCESS_FOLLOWS_THE_HOST,
	FAULT_ACTIVE_STANDS,
	FAULT_NOT_ON_OWN_PORT_IS_NOT_KNOWN,
	FAULT_NO_PLACE_IS_TRIED_AGAIN,
	FAULT_NO_MEMORY_ENDS_THE_HOST,
	FAULT_UNLEARN_IS_LOST,
	FAULT_UNLEARN_HITS_ANY_PORT,
	FAULT_NO_BIT,
	FAULT_INACTIVE_IS_KEPT,
	/* what a message says */
	FAULT_ACTIVE_IS_AN_ECHO,
	FAULT_BARE_ROW_IS_A_HOST,
	FAULT_INACTIVE_MOVES,
	FAULT_READ_MOVES_A_REMOTE_MAC,
	FAULT_READ_COUNTS,
	FAULT_DELETE_COUNTS_ON_ANY_PORT,
	FAULT_DELETE_COUNTS_WHILE_OUT,
	/* what a remote FIB is told */
	FAULT_STICKY_IS_KEPT,
	FAULT_AGAIN_IS_TOLD,
	FAULT_OLD_PLACE_NAMES_THE_NEW,
	FAULT_SHARED_ROW_DELETED,
	FAULT_NOT_TOLD_AGAIN,
	FAULT_MARK_OF_ANOTHER,
	FAULT_SWITCH_SAYS_NOTHING,
	FAULT_UNLEARNED_IS_ADDED,
	/* the object, and who calls all of this */
	FAULT_KICK_DROPS_THE_REQUEST,
	FAULT_PLACE_IS_THE_PORT,
	FAULT_NET_ENDS,
	FAULT_ROUTER_KEEPS_NOTHING,
	FAULT_NOT_READ_AGAIN,
	FAULT_ANSWER_FIRST,
	FAULT_VLAN0_OPENS_ITSELF_ALONE,
	FAULT_VLAN0_IS_SENT,
	FAULT_OLD_PLACE_ASKS_THE_NEW,
	FAULT_OVERLAP_GOES_TOGETHER,
	FAULT_PLAIN_HOST_NOT_KICKED,
	FAULT_LONE_ROW_KICKS_NOBODY,
	FAULT_BGPD_AWAY,
	FAULT_UNMAPPED_HAS_A_KEY,
	FAULT_STOP_WANTS_NONE,
	FAULT_STOP_COMES_LATE,
	FAULT_STOP_SENDS_VLAN0,
	FAULT_PLACE_ASKS_THE_LINK_ALONE,
	FAULT_PLACE_NEEDS_A_SWITCH,
	FAULT_ACTIVE_WITHOUT_A_GROUP,
	FAULT_ACTIVE_OUTSIDE_THE_BRIDGE,
	FAULT_ACTIVE_BY_A_ROUTE,
	FAULT_DEVICES_ROW_STAYS,
	FAULT_DEVICES_ROW_GOES_FIRST,
	FAULT_BRIDGES_ROW_GOES_FIRST,
	FAULT_BRIDGES_ROW_IS_NOT_PASSED,
	FAULT_ROWS_WITHOUT_A_GROUP,
	FAULT_MAX,
};
static enum fault fault;

/* ---- one bridge ---- */

struct knl_msg {
	bool gone;
	/* the write of an operation made it */
	bool own;
	uint8_t vlan;
	struct zfdb_br_row row;
};

#define MSGS 8

struct knl {
	bool there[2];
	struct zfdb_br_row row[2];
	bool down[4];
	/* the port is not in the bridge */
	bool left[4];
	bool filtering;
	/* a write without a VLAN writes the row in the other one too */
	bool copies;
	/* the next put fails with this */
	int refuse;
	/* the instance serves anew, and has not heard of the host whose row this is since */
	bool unread;
	/* such a row was deleted for nobody */
	bool lost;
	/* or its host was active, and zebra wrote that it is not */
	bool hushed;
	/* told and not read yet */
	uint8_t n_msg;
	bool overrun;
	struct knl_msg msg[MSGS];
};

static void knl_tell(struct knl *k, int vlan, bool gone, bool own)
{
	if (k->n_msg == MSGS) {
		k->overrun = true;
		return;
	}
	k->msg[k->n_msg++] = (struct knl_msg){
		.gone = gone,
		.own = own,
		.vlan = vlan,
		.row = k->row[vlan],
	};
}

static void knl_remove(struct knl *k, int vlan, bool own)
{
	knl_tell(k, vlan, true, own);
	if (vlan == k->filtering)
		k->unread = false;
	k->there[vlan] = false;
	memset(&k->row[vlan], 0, sizeof(k->row[vlan]));
}

static void knl_put_one(struct knl *k, int vlan, const struct zfdb_br_row *put)
{
	struct zfdb_br_row now = *put, *old = &k->row[vlan];

	/* what a put leaves of the row that is there: one without the watch ends that too */
	if (k->there[vlan]) {
		now.sticky |= old->sticky;
		now.extern_learn |= old->extern_learn;
		now.inactive |= old->inactive && put->watched;
		if (put->state == DYN && (old->state == LOC || put->extern_learn))
			now.state = old->state;
		if (!memcmp(&now, old, sizeof(now)) && now.state != STA)
			return;
	}
	if (k->there[vlan] && vlan == k->filtering && k->unread && old->port <= PORT_C &&
	    old->port == now.port && now.inactive && !(old->watched && old->inactive))
		k->hushed = true;
	if (now.port > PORT_C && vlan == k->filtering)
		k->unread = false;
	k->there[vlan] = true;
	*old = now;
	knl_tell(k, vlan, false, true);
}

/* vlan 0: without a VLAN, for the copy in the other one too */
static struct zfdb_br_answer knl_do(struct knl *k, int vlan, enum zfdb_br_msg msg,
				    const struct zfdb_br_operation *op)
{
	struct zfdb_br_answer answer = { .kind = ZFDB_DEV_ANSWER_ERROR, .err = ENOENT };

	ifindex_t port = op->port;

	if (fault == FAULT_UNLEARN_HITS_ANY_PORT && op->phase == ZFDB_BR_PHASE_UNLEARN &&
	    k->there[vlan] && k->row[vlan].port <= PORT_C)
		port = k->row[vlan].port;
	switch (msg) {
	case ZFDB_BR_MSG_END:
		break;
	case ZFDB_BR_MSG_LOOK:
		if (!k->there[vlan])
			break;
		answer.kind = ZFDB_DEV_ANSWER_ROW;
		answer.row = k->row[vlan];
		break;
	case ZFDB_BR_MSG_KIND:
		answer.kind = ZFDB_DEV_ANSWER_ROW;
		answer.vxlan = op->port == NET || op->port == NET2;
		break;
	case ZFDB_BR_MSG_PUT:
		answer.err = k->refuse;
		k->refuse = 0;
		if (op->port <= PORT_C && k->left[op->port])
			answer.err = EOPNOTSUPP;
		else if (!answer.err && op->port <= PORT_C && k->down[op->port] &&
			 op->put.state != STA)
			answer.err = EPERM;
		if (answer.err)
			break;
		answer.kind = ZFDB_DEV_ANSWER_TAKEN;
		knl_put_one(k, vlan, &op->put);
		if (!vlan && k->copies)
			knl_put_one(k, 1, &op->put);
		break;
	case ZFDB_BR_MSG_DELETE:
		if (op->port <= PORT_C && k->left[op->port])
			answer.err = EOPNOTSUPP;
		for (int v = vlan; v < (vlan ? vlan + 1 : 2); v++) {
			if (!k->there[v] || k->row[v].port != port)
				continue;
			k->lost |= k->unread && v == k->filtering && op->wish.want == ZFDB_BR_NONE;
			knl_remove(k, v, true);
			answer.kind = ZFDB_DEV_ANSWER_TAKEN;
		}
		break;
	}
	return answer;
}

static void knl_host(struct knl *k, ifindex_t port)
{
	int v = k->filtering;
	struct zfdb_br_row *row = &k->row[v];

	if (k->down[port] || k->left[port] || (k->there[v] && (row->state == LOC || row->sticky)))
		return;
	if (!k->there[v])
		*row = row_make(port, DYN, false, false, false, false);
	else if (row->port == port && !row->inactive)
		return;
	else if (row->port != port)
		row->extern_learn = false;
	k->there[v] = true;
	row->port = port;
	row->inactive = false;
	knl_tell(k, v, false, false);
}

static void knl_age(struct knl *k, ifindex_t port)
{
	for (int v = 0; v < 2; v++)
		if (k->there[v] && k->row[v].state == DYN && !k->row[v].extern_learn &&
		    (!port || k->row[v].port == port))
			knl_remove(k, v, false);
}

/* The kernel ages no static row. It says once that nobody has spoken there for so long */
static void knl_silent(struct knl *k)
{
	for (int v = 0; v < 2; v++) {
		struct zfdb_br_row *row = &k->row[v];

		if (!k->there[v] || row->state != STA || !row->watched || row->inactive)
			continue;
		row->inactive = true;
		knl_tell(k, v, false, false);
	}
}

/* ---- the functions, each with its planted faults ---- */

static struct zfdb_br_wish the_wish(const struct zfdb_br_facts *facts, bool *asleep)
{
	struct zfdb_br_facts f = *facts;

	if (fault == FAULT_ONE_INSTANCE_ALONE && f.l2.there)
		f.l3.there = false;
	if (fault == FAULT_ROUTER_FIRST && f.l3.there && f.l3.place == ZFDB_DEV_PLACE_REMOTE)
		f.l2 = f.l3;
	if (fault == FAULT_FROZEN_HAS_ACCESS)
		f.l2.frozen = false;
	return zfdb_br_wish(&f, asleep);
}

static enum zfdb_br_msg next_msg(struct zfdb_br_operation *op, const struct zfdb_br_answer *answer)
{
	enum zfdb_br_phase phase = op->phase;
	struct zfdb_br_answer got = {};
	enum zfdb_br_msg msg;

	if (answer)
		got = *answer;
	if (phase == ZFDB_BR_PHASE_LOOK && got.kind == ZFDB_DEV_ANSWER_ROW &&
	    op->wish.want == ZFDB_BR_ACCESS && got.row.state == STA && got.row.watched) {
		if (fault == FAULT_ACCESS_FOLLOWS_THE_HOST)
			got.row.port = op->wish.port;
		if (fault == FAULT_ACTIVE_STANDS)
			got.row.inactive = true;
		if (fault == FAULT_INACTIVE_IS_KEPT && !op->wish.inactive)
			got.row.inactive = false;
	}
	if (phase == ZFDB_BR_PHASE_DELETE_OWN && got.err == ENOENT &&
	    fault == FAULT_NOT_ON_OWN_PORT_IS_NOT_KNOWN)
		got.err = EIO;
	msg = zfdb_br_next(op, answer ? &got : NULL);
	if (fault == FAULT_NO_BIT && msg == ZFDB_BR_MSG_PUT)
		op->put.watched = op->put.state == STA && op->put.watched;
	if (msg != ZFDB_BR_MSG_END)
		return msg;
	if (fault == FAULT_UNLEARN_IS_LOST)
		op->result.unlearn_again = false;
	if (fault == FAULT_NO_PLACE_IS_TRIED_AGAIN &&
	    (op->result.outcome == ZFDB_BR_NO_PLACE || op->wish.host_gone))
		op->result.outcome = ZFDB_BR_REFUSED;
	if (fault == FAULT_NO_MEMORY_ENDS_THE_HOST && op->wish.want == ZFDB_BR_HOST &&
	    op->result.outcome == ZFDB_BR_REFUSED)
		op->result.outcome = ZFDB_BR_NO_PLACE;
	return msg;
}

static enum zfdb_br_heard the_heard(const struct zfdb_br_word *word,
				    const struct zfdb_br_known *known,
				    const struct zfdb_br_has *has)
{
	const struct zfdb_br_wish *out = known->out;
	bool open = out || known->out_vlan0;

	if (word->read && open && fault == FAULT_READ_COUNTS)
		return ZFDB_BR_HEARD_HOST;
	if (!word->read && !word->watched && fault == FAULT_BARE_ROW_IS_A_HOST)
		return ZFDB_BR_HEARD_HOST;
	if (word->read && word->watched && !open && !known->unsettled &&
	    fault == FAULT_READ_MOVES_A_REMOTE_MAC)
		return ZFDB_BR_HEARD_HOST;
	if (!word->read && word->watched && fault == FAULT_ACTIVE_IS_AN_ECHO && out &&
	    out->want == ZFDB_BR_ACCESS && word->port == out->port && word->is_static)
		return ZFDB_BR_HEARD_ECHO;
	if (!word->read && word->watched && word->inactive && !open &&
	    fault == FAULT_INACTIVE_MOVES)
		return ZFDB_BR_HEARD_HOST;
	return zfdb_br_heard(word, known, has);
}

static bool heard_end(ifindex_t port, const struct zfdb_br_known *known,
		      const struct zfdb_br_has *has)
{
	const struct zfdb_br_known nothing = {};
	struct zfdb_br_has any = *has;

	if (fault == FAULT_DELETE_COUNTS_WHILE_OUT)
		known = &nothing;
	if (fault == FAULT_DELETE_COUNTS_ON_ANY_PORT)
		any.port = port;
	return zfdb_br_heard_end(port, known, &any);
}

/* ---- the operation alone ---- */

enum { F_WORKS, F_NO_PLACE, F_NOT_NOW, F_LOST, F_MAX };

static const struct zfdb_br_row rows[] = {
	{},
	{ .port = PORT_A },
	{ .port = PORT_B },
	{ .port = PORT_A, .state = STA, .watched = true },
	{ .port = PORT_B, .state = STA, .watched = true },
	{ .port = PORT_A, .state = STA, .watched = true, .inactive = true },
	{ .port = PORT_A, .watched = true },
	{ .port = PORT_B, .watched = true, .inactive = true },
	{ .port = PORT_A, .state = STA, .watched = true, .extern_learn = true },
	{ .port = PORT_A, .watched = true, .extern_learn = true },
	{ .port = PORT_A, .state = STA },
	{ .port = PORT_B, .state = STA, .sticky = true },
	{ .port = NET, .extern_learn = true },
	{ .port = NET, .state = STA, .sticky = true },
	{ .port = NET, .state = STA, .sticky = true, .extern_learn = true },
	{ .port = NET, .extern_learn = true, .watched = true },
	{ .port = NET, .state = LOC, .extern_learn = true },
	{ .port = NET2, .extern_learn = true },
	{ .port = NET2, .state = STA, .sticky = true },
	{ .port = NET2, .state = STA, .watched = true, .extern_learn = true },
	{ .port = BRIDGE, .state = LOC, .on_bridge = true },
	{ .port = BRIDGE, .state = LOC, .extern_learn = true, .on_bridge = true },
	{ .port = PORT_B, .state = LOC },
	{ .port = NET, .state = LOC },
};

static const struct zfdb_br_wish wishes[] = {
	{ .want = ZFDB_BR_NONE },
	{ .want = ZFDB_BR_RELEASE },
	{ .want = ZFDB_BR_NET, .port = NET },
	{ .want = ZFDB_BR_NET, .port = NET, .sticky = true },
	{ .want = ZFDB_BR_ACCESS, .port = PORT_A },
	{ .want = ZFDB_BR_ACCESS, .port = PORT_A, .inactive = true },
	{ .want = ZFDB_BR_HOST, .port = PORT_A },
	{ .want = ZFDB_BR_HOST, .port = PORT_A, .inactive = true },
	{ .want = ZFDB_BR_HOST, .port = PORT_B },
	{ .want = ZFDB_BR_ACCESS, .port = PORT_A, .inactive = true, .unread = true },
	{ .want = ZFDB_BR_HOST, .port = PORT_A, .inactive = true, .unread = true },
};

struct op_run {
	struct knl k;
	struct zfdb_br_operation op;
	struct zfdb_br_row start;
	bool was_there;
	/* a message met with something else than the kernel's own answer */
	bool lost;
	bool failed;
	/* a delete was refused, and the row stays where it is */
	bool kept;
	/* a learned row went, and with which message */
	bool learned_put_over;
	bool learned_deleted;
	/* something may still happen between two messages, it did behind the look */
	bool acts;
	bool looked;
	bool blind;
};

/* one act of the bridge or of another program is between two messages */
static bool op_acts;
static unsigned long op_starts, op_ends;

/* Whether the row is zebra's by its marks */
static bool row_ours(const struct zfdb_br_row *row)
{
	if (row->port == NET || row->port == NET2)
		return row->extern_learn || (row->sticky && row->state != LOC);
	return row->watched && row->state != LOC;
}

/* The row at the end of an operation against what the operation says of it */
static const char *op_result_wrong(const struct op_run *r)
{
	const struct zfdb_br_operation *op = &r->op;
	const struct zfdb_br_row *row = &r->k.row[1];
	enum zfdb_br_want want = op->wish.want;
	bool there = r->k.there[1];
	bool ages = want == ZFDB_BR_HOST || want == ZFDB_BR_RELEASE;
	bool active = !op->wish.inactive || op->wish.unread;
	bool silent = op->wish.inactive || op->wish.unread;
	bool right = false;

	switch (op->result.outcome) {
	case ZFDB_BR_STANDS:
		right = there && row->port == op->wish.port;
		if (want == ZFDB_BR_NET)
			right &= row->state == (op->wish.sticky ? STA : DYN) &&
				 row->sticky == op->wish.sticky &&
				 row->extern_learn == !op->wish.sticky;
		else if (want == ZFDB_BR_ACCESS)
			right &= row->state == STA && row->watched &&
				 (row->inactive ? silent : active) &&
				 op->result.inactive == row->inactive;
		else
			right &= want == ZFDB_BR_HOST && row->state == DYN && row->watched &&
				 (row->inactive || active);
		return right ? NULL : "a row is said to stand that does not";
	case ZFDB_BR_REFUSED:
	case ZFDB_BR_NO_PLACE:
		if (r->kept && op->result.err)
			return NULL;
		fallthrough;
	case ZFDB_BR_NO_ROW:
		return !there || !row_ours(row) ? NULL : "a row of zebra is left and not told of";
	case ZFDB_BR_LEFT:
		right = there && (!row_ours(row) || (ages && row->port <= PORT_C &&
						     row->state == DYN && !row->extern_learn));
		return right ? NULL : "the row that is left is zebra's";
	case ZFDB_BR_NOT_KNOWN:
		return r->lost || r->failed ? NULL : "not known though each answer came";
	case ZFDB_BR_OWN_ENTRY:
		return "an entry that no set asks for";
	case ZFDB_BR_OUTCOME_NONE:
	case ZFDB_BR_NO_KERNEL:
		break;
	}
	return "no result";
}

static const char *op_wrong(const struct op_run *r)
{
	const struct zfdb_br_operation *op = &r->op;
	const struct zfdb_br_row *row = &r->k.row[1], *was = &r->start;
	enum zfdb_br_want want = op->wish.want;

	/* a local row of somebody else, but for one on the bridge that may go */
	if (r->was_there && was->state == LOC && !row_ours(was) &&
	    !(was->on_bridge && op->local_goes)) {
		/* one that came behind the look is not seen */
		if (r->blind)
			return NULL;
		if (!r->k.there[1] || memcmp(row, was, sizeof(*row)))
			return "a local row of somebody else is not left";
		return op->result.outcome != ZFDB_BR_STANDS ? NULL : "a local row is said to stand";
	}
	/* a learned row makes room for a destination and a peer's row alone */
	if (r->learned_deleted && was->port != op->unlearn)
		return "the row of a host was deleted";
	if (r->learned_put_over && want != ZFDB_BR_NET && want != ZFDB_BR_ACCESS && !r->blind)
		return "a row was written over that of a host";
	/* a host is active behind it only if it was in front of it, and its row was not unlearned */
	if (!op_acts && !(r->was_there && was->port == op->unlearn) && op->wish.unread &&
	    op->result.outcome == ZFDB_BR_STANDS &&
	    row->inactive == (r->was_there && was->port == op->wish.port && was->state != LOC &&
			      !(was->watched && was->inactive)))
		return "a peer's word about the host is written over its own";
	return r->blind ? NULL : op_result_wrong(r);
}

/* What the bridge or another program does between two messages of an operation */
enum act {
	ACT_HOST_A,
	ACT_HOST_B,
	ACT_AGE,
	ACT_PORT_DOWN,
	ACT_PORT_LEAVES,
	ACT_GONE,
	ACT_STATIC,
	ACT_LOCAL,
	ACT_MAX,
};

static bool op_act(struct op_run *r, enum act act)
{
	struct knl *k = &r->k;
	struct knl before = *k;

	switch (act) {
	case ACT_HOST_A:
	case ACT_HOST_B:
		knl_host(k, act == ACT_HOST_A ? PORT_A : PORT_B);
		break;
	case ACT_AGE:
		knl_age(k, 0);
		knl_silent(k);
		break;
	case ACT_PORT_DOWN:
		k->down[PORT_A] = true;
		knl_age(k, PORT_A);
		break;
	case ACT_PORT_LEAVES:
		k->left[PORT_A] = true;
		if (k->there[1] && k->row[1].port == PORT_A)
			knl_remove(k, 1, false);
		break;
	case ACT_GONE:
		if (k->there[1])
			knl_remove(k, 1, false);
		break;
	case ACT_STATIC:
	case ACT_LOCAL:
		k->there[1] = true;
		k->row[1] = act == ACT_STATIC ? row_make(PORT_A, STA, false, false, false, false)
					      : row_make(BRIDGE, LOC, false, false, false, false);
		break;
	case ACT_MAX:
		break;
	}
	k->n_msg = 0;
	memset(k->msg, 0, sizeof(k->msg));
	if (!memcmp(k, &before, sizeof(before)))
		return false;
	r->start = k->row[1];
	r->was_there = k->there[1];
	r->learned_deleted = r->learned_put_over = false;
	r->acts = false;
	/* what was looked at, or "own", is another row now, until it is looked at again */
	r->blind = r->looked || r->op.own;
	return true;
}

static const char *op_walk(struct op_run r, const struct zfdb_br_answer *answer, int n)
{
	enum zfdb_br_msg msg = next_msg(&r.op, answer);
	const char *why = NULL;

	if (msg == ZFDB_BR_MSG_END) {
		op_ends++;
		return op_wrong(&r);
	}
	if (n == ZFDB_BR_MSG_MAX)
		return "more messages than the most";
	for (int act = r.acts ? ACT_HOST_A : ACT_MAX; !why && act <= ACT_MAX; act++) {
		struct op_run met = r;
		bool learned;

		if (act < ACT_MAX && !op_act(&met, act))
			continue;
		learned = met.k.there[1] && met.k.row[1].state == DYN && !met.k.row[1].watched &&
			  !met.k.row[1].extern_learn;
		for (int fate = 0; !why && fate < F_MAX; fate++) {
			struct zfdb_br_answer got = { .kind = ZFDB_DEV_ANSWER_ERROR };
			struct op_run next = met;

			/* with an act between, the kernel's own answers are enough */
			if (fate && op_acts)
				break;
			next.k.n_msg = 0;
			next.looked |= msg == ZFDB_BR_MSG_LOOK || msg == ZFDB_BR_MSG_DELETE;
			next.blind &= msg != ZFDB_BR_MSG_LOOK;
			if (fate == F_WORKS) {
				got = knl_do(&next.k, 1, msg, &r.op);
				next.learned_deleted |= learned && !next.k.there[1];
				next.learned_put_over |= learned && msg == ZFDB_BR_MSG_PUT &&
							 got.kind == ZFDB_DEV_ANSWER_TAKEN;
			} else if (fate == F_LOST) {
				got.kind = ZFDB_DEV_ANSWER_LOST;
				next.lost = true;
			} else {
				got.err = fate == F_NO_PLACE ? EPERM : ENOMEM;
				if (fate == F_NO_PLACE && msg == ZFDB_BR_MSG_DELETE) {
					/* the port has lost the VLAN, and a row that does not age stays */
					got.err = EINVAL;
					next.kept |= r.op.phase != ZFDB_BR_PHASE_UNLEARN;
				} else if (fate == F_NO_PLACE && msg != ZFDB_BR_MSG_PUT) {
					continue;
				} else {
					next.failed |= msg != ZFDB_BR_MSG_PUT;
				}
			}
			why = op_walk(next, &got, n + 1);
		}
	}
	return why;
}

/*
 * Every row that can be found, wish, hint and port to unlearn. A VXLAN port
 * that has a row may be known from what was written before, or nothing is known
 * of it, also while an instance names another one.
 */
static const char *check_operations(void)
{
	static const ifindex_t owns[] = { 0, NET, NET2 }, unlearns[] = { 0, PORT_A, PORT_B };

	op_starts = op_ends = 0;
	for (unsigned int at = 0; at < array_size(rows) * array_size(wishes) * 54; at++) {
		struct op_run r = { .acts = op_acts };
		unsigned int n = at;
		const char *why;

		r.start = rows[n % array_size(rows)];
		n /= array_size(rows);
		r.op.wish = wishes[n % array_size(wishes)];
		n /= array_size(wishes);
		r.op.own = owns[n % 3];
		n /= 3;
		r.op.unlearn = unlearns[n % 3];
		n /= 3;
		r.op.local_goes = n % 2;
		n /= 2;
		r.was_there = r.k.there[1] = r.start.port;
		r.k.row[1] = r.start;
		if (n == 0 && (r.start.port == NET || r.start.port == NET2))
			r.op.before[0] = r.start.port;
		if (n == 2)
			r.op.vxlan[0] = r.start.port == NET ? NET2 : NET;
		/* "own" is what the last answer said: only a host moves such a row */
		if (r.op.own && r.start.port != r.op.own &&
		    (!r.was_there || r.start.port > PORT_C || r.start.state != DYN))
			continue;
		/* nobody writes a local row over one of zebra */
		if (r.op.own && r.start.port == r.op.own && !row_ours(&r.start))
			continue;
		/* zebra has had a host on the port it unlearns */
		if (r.op.unlearn && r.start.port == r.op.unlearn && r.start.state == LOC)
			continue;
		op_starts++;
		why = op_walk(r, NULL, 0);
		if (why)
			return why;
	}
	return NULL;
}

static const char *check_acts(void)
{
	const char *why;

	op_acts = true;
	why = check_operations();
	op_acts = false;
	return why;
}

/* ---- the wish ---- */

static struct zfdb_br_claim claim_make(enum zfdb_dev_place place)
{
	return (struct zfdb_br_claim){
		.there = true,
		.place = place,
		.vxlan = { .port = NET },
		.vni = 100,
		.to = vtep,
		.goes = { .at = ZFDB_PLACE_PORT },
		.port = PORT_A,
	};
}

/* The rows of the table of wishes in their order, the first that applies */
static struct zfdb_br_wish wish_ref(const struct zfdb_br_facts *f, bool *asleep)
{
	const struct zfdb_br_claim *l2 = &f->l2, *l3 = &f->l3, *net = NULL;
	struct zfdb_br_wish wish = { .want = ZFDB_BR_NONE };
	bool local = l2->there && l2->place == ZFDB_DEV_PLACE_LOCAL;
	bool lacks = !l2->there || l2->place == ZFDB_DEV_PLACE_NONE;
	bool shared = local && l2->peer_static && !l2->gateway;
	/* zebra has read the row since the instance serves */
	bool read = l2->known && !l2->reads;

	*asleep = f->no_vlan;
	if (*asleep || f->stopping || (!l2->there && !l3->there) || (local && l2->gateway) ||
	    (shared && (l2->frozen || l2->goes.at == ZFDB_PLACE_NOWHERE))) {
		wish.want = ZFDB_BR_RELEASE;
		return wish;
	}
	/* a port that is not in the bridge: the host is gone, but for what its peers have */
	if (local && !l2->port && !(shared && l2->goes.at == ZFDB_PLACE_NETWORK))
		return (struct zfdb_br_wish){ .want = ZFDB_BR_RELEASE, .host_gone = !shared };
	if (local && !(shared && l2->goes.at == ZFDB_PLACE_NETWORK))
		return (struct zfdb_br_wish){ .want = shared ? ZFDB_BR_ACCESS : ZFDB_BR_HOST,
					      .port = l2->port,
					      .inactive = l2->inactive,
					      .unread = l2->inactive && !read };
	if ((shared || (l2->there && l2->place == ZFDB_DEV_PLACE_REMOTE && !l2->frozen)) &&
	    l2->to.to != ZFDB_DEV_TO_NONE && !l2->to_refused)
		net = l2;
	else if (l3->there && l3->place == ZFDB_DEV_PLACE_REMOTE &&
		 l3->to.to != ZFDB_DEV_TO_NONE && !l3->to_refused)
		net = l3;
	if (net) {
		wish.want = ZFDB_BR_NET;
		wish.at = net->vxlan;
		wish.sticky = net->is_static;
		wish.vni = net->vni;
	} else if (lacks && !(l2->there && read) &&
		   !(l3->there && l3->place == ZFDB_DEV_PLACE_REMOTE)) {
		/* nobody has the MAC, and nobody knows that its host is gone */
		wish.want = ZFDB_BR_RELEASE;
		wish.unread = l2->there && !l2->reads;
	}
	return wish;
}

static unsigned long wish_starts;

/* Every value of the inputs */
static const char *check_wishes(void)
{
	static const enum zfdb_dev_place places[] = { ZFDB_DEV_PLACE_NONE, ZFDB_DEV_PLACE_REMOTE,
						      ZFDB_DEV_PLACE_LOCAL };

	wish_starts = 0;
	for (unsigned int at = 0; at < 3 * 1024 * 5 * 4 * 2 * 2 * 2; at++) {
		unsigned int bits = at % 1024, n = at / 1024;
		struct zfdb_br_facts f = {};
		struct zfdb_br_wish wish, ref;
		bool asleep, ref_asleep;

		f.l2 = claim_make(places[n % 3]);
		n /= 3;
		f.l2.there = !(bits & 1);
		f.l2.frozen = bits & 2;
		f.l2.gateway = bits & 4;
		f.l2.peer_static = bits & 8;
		f.l2.goes.at = (bits >> 4 & 3) % 3;
		f.l2.to_refused = bits & 64;
		if (bits & 128)
			f.l2.to.to = ZFDB_DEV_TO_NONE;
		f.l2.is_static = bits & 256;
		f.l2.inactive = bits & 512;
		/* no L3 instance, one without the MAC, one without a target, refused, with one */
		f.l3 = claim_make(n % 5 > 1 ? ZFDB_DEV_PLACE_REMOTE : ZFDB_DEV_PLACE_NONE);
		f.l3.there = n % 5;
		f.l3.vni = VNI_L3;
		f.l3.vxlan.port = NET2;
		if (n % 5 == 2)
			f.l3.to.to = ZFDB_DEV_TO_NONE;
		f.l3.to_refused = n % 5 == 3;
		n /= 5;
		f.stopping = n & 1;
		f.no_vlan = n & 2;
		if (n & 4)
			f.l2.port = 0;
		f.l2.known = n & 8;
		f.l2.reads = n & 16;

		wish_starts++;
		wish = the_wish(&f, &asleep);
		ref = wish_ref(&f, &ref_asleep);
		if (asleep != ref_asleep)
			return "a key sleeps or does not";
		if (!asleep && (!zfdb_br_wish_same(&wish, &ref) || wish.vni != ref.vni ||
				wish.host_gone != ref.host_gone || wish.unread != ref.unread))
			return "another wish";
	}
	return NULL;
}

/* ---- what a message says ---- */

/* The row that the operation of a wish can have written on the port */
static bool wish_writes(const struct zfdb_br_wish *wish, const struct zfdb_br_word *word)
{
	if (!wish || !word->watched)
		return false;
	if (wish->want == ZFDB_BR_RELEASE)
		return !word->is_static;
	if ((wish->want != ZFDB_BR_ACCESS && wish->want != ZFDB_BR_HOST) ||
	    word->port != wish->port || word->is_static != (wish->want == ZFDB_BR_ACCESS))
		return false;
	/* a put of a row that ages takes "inactive" from none */
	return wish->unread ||
	       (word->inactive ? wish->inactive || wish->want == ZFDB_BR_HOST : !wish->inactive);
}

/* The write that takes "inactive" from a static row takes the watch with it */
static bool wish_writes_bare(const struct zfdb_br_wish *wish, const struct zfdb_br_word *word)
{
	return wish && wish->want == ZFDB_BR_ACCESS && !wish->inactive && !word->watched &&
	       word->is_static && word->port == wish->port;
}

static bool writes_either(const struct zfdb_br_wish *wish)
{
	return wish->want == ZFDB_BR_RELEASE || wish->unread;
}

static const char *word_wrong(const struct zfdb_br_word *word, const struct zfdb_br_known *known,
			      const struct zfdb_br_has *has)
{
	enum zfdb_br_heard heard = the_heard(word, known, has);
	bool open = known->out || known->out_vlan0;
	bool at_home = has->local && word->port == has->port;
	bool may_be_own = wish_writes(known->out, word) || wish_writes(known->out_vlan0, word);
	/* it leaves the row active or not, as it finds it */
	bool either = (known->out && writes_either(known->out)) ||
		      (known->out_vlan0 && writes_either(known->out_vlan0));
	bool bare = wish_writes_bare(known->out, word) || wish_writes_bare(known->out_vlan0, word);

	if (word->read) {
		if (open || known->unsettled)
			return heard == ZFDB_BR_HEARD_AGAIN ? NULL : "a read of an open key counts";
		if (word->watched && has->other && known->object)
			return heard == ZFDB_BR_HEARD_KICK ? NULL : "a read moves a remote MAC";
		return heard == ZFDB_BR_HEARD_HOST ? NULL : "a read finds no host";
	}
	/* or somebody else has written it */
	if (bare)
		return heard == ZFDB_BR_HEARD_AGAIN ? NULL : "a row without the watch is a host's";
	/* the operation does not say what it writes: the row tells once it is over */
	if (heard == ZFDB_BR_HEARD_AGAIN)
		return either && may_be_own && !at_home && !word->inactive
			       ? NULL
			       : "a message is read again";
	if (!word->watched)
		return heard == ZFDB_BR_HEARD_HOST ? NULL : "the word of a host is dropped";
	if (heard == ZFDB_BR_HEARD_ECHO && !may_be_own)
		return "the word of a host is an echo";
	if (heard == ZFDB_BR_HEARD_HOST && !at_home && may_be_own)
		return "an echo is a host";
	if (heard == ZFDB_BR_HEARD_HOST && !at_home && word->inactive)
		return "a host where nobody has spoken";
	if (heard == ZFDB_BR_HEARD_KICK && (at_home || (!word->inactive && !may_be_own)))
		return "the word of a host is a kick alone";
	if (heard == ZFDB_BR_HEARD_KICK && !word->inactive && either && may_be_own)
		return "what may be a host's word while a row is released is not read again";
	return NULL;
}

static unsigned long word_starts;

static const char *check_heard(void)
{
	const unsigned int outs = array_size(wishes) + 1;

	word_starts = 0;
	/* and the end of a row on the port of the word */
	for (unsigned int at = 0; at < 48 * outs * outs * 6 * 3; at++) {
		unsigned int n = at, out, out_vlan0, mac;
		struct zfdb_br_word word;
		struct zfdb_br_known known = {};
		struct zfdb_br_has has = {};
		const char *why;
		bool ends;

		word.read = n & 1;
		word.watched = n & 2;
		word.is_static = n & 4;
		word.inactive = n & 8;
		n /= 16;
		word.port = PORT_A + n % 3;
		n /= 3;
		out = n % outs;
		n /= outs;
		out_vlan0 = n % outs;
		n /= outs;
		mac = n % 6;
		n /= 6;
		if (out)
			known.out = &wishes[out - 1];
		if (out_vlan0)
			known.out_vlan0 = &wishes[out_vlan0 - 1];
		known.object = n || out;
		known.unsettled = n == 2 && !out;
		has.local = mac >= 3;
		has.other = mac == 1 || mac == 2;
		has.port = has.local ? mac - 2 : 0;

		word_starts++;
		why = word_wrong(&word, &known, &has);
		if (why)
			return why;
		ends = heard_end(word.port, &known, &has);
		if (ends && (out || out_vlan0))
			return "the end of a row counts for an open key";
		if (ends != (has.local && has.port == word.port && !out && !out_vlan0))
			return "the end of a row counts on another port";
	}
	return NULL;
}

/* ---- what a remote FIB is told ---- */

/* The FIB as a kernel would have it */
struct fib {
	/* of the L2 and of the L3 instance: its key has the VNI and no VLAN */
	bool dev[2];
	bool dev_sticky[2];
	enum zfdb_dev_to dev_to[2];
	/* 0: none, NET, or the access port */
	ifindex_t row[2];
	bool is_static[2];
};

static void fib_apply(struct fib *fib, int vlan, const struct zfdb_br_say *say, unsigned int n)
{
	for (unsigned int i = 0; i < n; i++) {
		int vni = say[i].row.vni == VNI_L3;

		if (say[i].bridge) {
			if (say[i].install)
				fib->row[vlan] = say[i].row.port;
			else if (fib->row[vlan] == say[i].row.port)
				fib->row[vlan] = 0;
			fib->is_static[vlan] = say[i].install && say[i].is_static;
		}
		if (!say[i].device)
			continue;
		/* the bridge's row is that of a host from here on */
		if (!say[i].bridge && !say[i].install)
			fib->row[vlan] = 0;
		/* what a kernel keeps under an add */
		if (say[i].install && fib->dev[vni] && fib->dev_to[vni] != say[i].row.to.to)
			continue;
		fib->dev_sticky[vni] = say[i].install &&
				       (say[i].row.sticky || fib->dev_sticky[vni]);
		fib->dev[vni] = say[i].install;
		fib->dev_to[vni] = say[i].row.to.to;
	}
}

static unsigned long words_starts;

static const char *check_words(void)
{
	static const struct zfdb_dev_wish tos[] = {
		{ .to = ZFDB_DEV_TO_ADDRESS, .vtep = { .ipa_type = IPADDR_V4 } },
		{ .to = ZFDB_DEV_TO_GROUP, .group = 7 },
	};
	struct zfdb_br_wish list[12];
	unsigned int n = 0;
	bool ok = true;

	for (int i = 0; i < 4; i++)
		list[n++] = (struct zfdb_br_wish){ .want = ZFDB_BR_NET,
						   .port = NET,
						   .vni = 100,
						   .sticky = i & 1,
						   .to = tos[i >> 1] };
	for (int i = 0; i < 2; i++) {
		list[n++] = (struct zfdb_br_wish){ .want = ZFDB_BR_ACCESS, .port = PORT_A + i };
		list[n++] = (struct zfdb_br_wish){ .want = ZFDB_BR_HOST, .port = PORT_A + i };
	}
	list[n++] = (struct zfdb_br_wish){ .want = ZFDB_BR_RELEASE };
	list[n++] = (struct zfdb_br_wish){ .want = ZFDB_BR_NONE };

	words_starts = n * n * n * 3 * 2;
	/* every row of three wishes, the last one with each port to unlearn */
	for (unsigned int at = 0; at < n * n * n * 3 * 2; at++) {
		const struct zfdb_br_wish *seq[] = { &list[at % n], &list[at / n % n],
						     &list[at / n / n % n] };
		ifindex_t unlearn = at / (n * n * n) % 3;
		bool lives = at / (n * n * n * 3);
		struct zfdb_br_told told = {};
		struct zfdb_br_say say[ZFDB_BR_SAY_MAX];
		struct fib fib = {};
		const struct zfdb_br_wish *last = seq[2];
		unsigned int said;

		for (int i = 0; i < 3; i++) {
			said = zfdb_br_words(&told, seq[i], i == 2 ? unlearn : 0, NULL, lives, say);
			fib_apply(&fib, 0, say, said);
		}
		if (last->want == ZFDB_BR_NET)
			ok &= fib.dev[0] && fib.dev_sticky[0] == last->sticky &&
			      fib.dev_to[0] == last->to.to && fib.row[0] == NET;
		else
			ok &= !fib.dev[0];
		if (last->want == ZFDB_BR_ACCESS)
			ok &= fib.row[0] == last->port && fib.is_static[0];
		/* behind a host its row is the FIB's own matter */
		if (seq[0]->want != ZFDB_BR_HOST && seq[1]->want != ZFDB_BR_HOST) {
			if (last->want == ZFDB_BR_NONE && seq[1]->want != ZFDB_BR_RELEASE)
				ok &= !fib.row[0];
			/* an unlearned port does not come back */
			if (last->want == ZFDB_BR_RELEASE && seq[1]->want == ZFDB_BR_ACCESS)
				ok &= !unlearn || fib.row[0] != unlearn;
			if (last->want == ZFDB_BR_RELEASE)
				ok &= fib.row[0] != NET;
		}
		ok &= last->want == ZFDB_BR_ACCESS || !fib.is_static[0];
		/* the same wish again says nothing */
		if (last->want == ZFDB_BR_NET || last->want == ZFDB_BR_ACCESS)
			ok &= !zfdb_br_words(&told, last, 0, NULL, lives, say);
	}
	return ok ? NULL : "a FIB has not the last wish";
}

/* ---- all together ---- */

enum route {
	ROUTE_NONE,
	ROUTE_REMOTE,
	ROUTE_STICKY,
	/* a segment, + its port - 1 */
	ROUTE_A,
};

enum item_kind { I_MSG, I_READ, I_READ_END, I_ANSWER, I_FILTER, I_PORT };

/* What zebra's main thread has not read yet, in order */
struct item {
	enum item_kind kind;
	/* I_READ: the host has spoken since the last route */
	bool fresh;
	/* I_FILTER: the bridge filters now. I_READ: of a read of the VLAN */
	bool on;
	/* I_PORT: msg.row.port is not in the bridge, is down */
	bool left;
	bool down;
	int key;
	struct knl_msg msg;
	struct zfdb_br_result result;
	/* I_ANSWER: nobody waits for it */
	bool forgotten;
};

enum work_kind { W_OPERATION, W_READ, W_DEVICE };

/* What the dataplane thread has not carried out yet, in order */
struct work {
	enum work_kind kind;
	/* W_DEVICE: the row of which instance */
	int key;
	/* W_READ: that of the VLAN for an instance that serves anew */
	bool vlan;
	/* W_DEVICE: the row comes. W_OPERATION: the instance was withdrawn while it was out */
	bool on;
	/* sent since zebra stops */
	bool stop;
	/* W_OPERATION: nobody waits for its answer */
	bool forgotten;
	/* planted: the first message went together with the operation in front */
	bool begun;
	struct zfdb_br_answer first;
	struct zfdb_br_operation op;
};

#define ITEMS 20
#define WORKS 16

struct world {
	struct knl k;
	/* the next message of an operation has no answer: 1 it is not carried out, 2 it is */
	int lose;
	bool host_fresh;
	/* the next read of the VLAN is refused */
	bool read_fails;
	struct fib fib;

	/* zebra's main thread: the route, the MAC, and the bridge as it knows it */
	enum route route;
	bool local;
	bool inactive;
	ifindex_t port;
	bool filtering;
	/* the number of the instance's service, and its reads that have not ended */
	uint32_t service;
	unsigned int reads;
	bool read_due;
	bool left[4];
	bool down[4];
	/* how often the port has entered the bridge */
	uint32_t entered[4];
	/* the MAC is a router's in the L3 instance of the VLAN */
	bool router;
	/* the kernel refuses the device's row */
	bool refused;
	/* the node announces the MAC for a gateway of its own */
	bool gateway;
	/* the device's rows of the L2 and of the L3 instance: due, sent, in the kernel */
	bool dev_due[2];
	bool dev[2];
	bool k_dev[2];
	/*
	 * The bridge's row may lead to a device without one: its operation came
	 * to nothing, or was out when the VNI lost its VLAN
	 */
	bool gap;
	bool stopping;
	bool stopped;
	/*
	 * Nobody had the MAC in the bridge's VLAN when zebra stopped: a copy may
	 * be there. Or zebra did not know of the last switch.
	 */
	bool nobody;
	/* the segments have no group */
	bool no_group;
	/* only in orders: bgpd is away, the VNI has no VLAN */
	bool bgpd_away;
	bool unmapped;

	struct zfdb_br_obj obj[2];
	/* the service in which an operation with a row in its wish was sent last */
	uint32_t wrote_in[2];
	int n_item;
	struct item item[ITEMS];
	int n_work;
	struct work work[WORKS];
	/* operations that this event has sent */
	int sent[2];
	const char *wrong;
	bool overrun;
	/* a remote FIB was told of each row of the device by this key last, + 1 */
	int speaker[2];
};

static void wrong(struct world *w, const char *why)
{
	if (!w->wrong)
		w->wrong = why;
}

static void push(struct world *w, struct item item)
{
	/* a zebra that stops reads nothing any more */
	if (w->stopping)
		return;
	if (w->n_item == ITEMS)
		w->overrun = true;
	else
		w->item[w->n_item++] = item;
}

static void work_push(struct world *w, struct work work)
{
	if (w->n_work == WORKS)
		w->overrun = true;
	else
		w->work[w->n_work++] = work;
}

/* The messages of what the kernel has just done. Those of a VXLAN port are heard by nobody */
static void collect(struct world *w)
{
	w->overrun |= w->k.overrun;
	for (int i = 0; i < w->k.n_msg; i++)
		if (w->k.msg[i].row.port <= PORT_C)
			push(w, (struct item){ .kind = I_MSG, .msg = w->k.msg[i] });
	w->k.n_msg = 0;
	memset(w->k.msg, 0, sizeof(w->k.msg));
}

static bool remote(const struct world *w)
{
	return !w->local && (w->route == ROUTE_REMOTE || w->route == ROUTE_STICKY);
}

static bool synced(const struct world *w)
{
	return w->local && w->route >= ROUTE_A &&
	       w->port == (ifindex_t)(w->route - ROUTE_A + PORT_A);
}

/* A peer has the MAC on this segment too, and it cannot be on the port: the others have it */
static bool away(const struct world *w)
{
	return synced(w) && (w->down[w->port] || w->left[w->port]);
}

/* What zebra says of that. Each MAC that a peer has too is one of a segment */
static struct zfdb_place place_now(const struct world *w)
{
	struct zfdb_place_facts facts = {
		.has_segment = true,
		.port_up = !w->down[w->port],
		.port_in_bridge = !w->left[w->port] || fault == FAULT_PLACE_ASKS_THE_LINK_ALONE,
		.group_active = !w->no_group || fault == FAULT_ROWS_WITHOUT_A_GROUP,
		.group = 7,
	};

	if (fault == FAULT_PLACE_NEEDS_A_SWITCH)
		facts.port_up = true;
	return zfdb_place(&facts);
}

static bool by_network(const struct world *w)
{
	return synced(w) && place_now(w).at == ZFDB_PLACE_NETWORK;
}

/* The MAC has no port here: it is not active */
static void not_here(struct world *w)
{
	if (by_network(w) && (!w->no_group || fault != FAULT_ACTIVE_WITHOUT_A_GROUP))
		w->inactive = true;
}

static struct zfdb_br_place place_of(const struct world *w, ifindex_t port)
{
	if (w->left[port])
		return (struct zfdb_br_place){};
	return (struct zfdb_br_place){ .port = port, .entered = w->entered[port] };
}

static bool place_holds(void *arg, const struct zfdb_br_place *place)
{
	const struct world *w = arg;

	return place->port > PORT_C || fault == FAULT_PLACE_IS_THE_PORT ||
	       (!w->left[place->port] && w->entered[place->port] == place->entered);
}

static bool known_here(const struct world *w, int key)
{
	struct zfdb_br_obj obj = w->obj[key];

	if (fault == FAULT_WHAT_IS_LACKED_IS_GONE)
		return true;
	if (fault == FAULT_NOTHING_IS_GONE)
		return false;
	if (fault == FAULT_SECOND_READ_IS_NOT_WAITED_FOR)
		obj.read_again = false;
	return zfdb_br_known_here(&obj, w->service);
}

static struct zfdb_br_wish wish_now(const struct world *w, int key, bool *asleep)
{
	struct zfdb_br_facts f = {
		.no_vlan = !key && w->filtering && fault != FAULT_VLAN0_IS_SENT,
		.stopping = w->stopping,
	};
	struct zfdb_br_wish wish;

	if (fault == FAULT_STOP_COMES_LATE)
		f.stopping = w->stopped;
	if (fault == FAULT_STOP_SENDS_VLAN0 && w->stopped)
		f.no_vlan = false;
	if ((key == w->filtering || fault == FAULT_OLD_PLACE_ASKS_THE_NEW) &&
	    (!w->unmapped || fault == FAULT_UNMAPPED_HAS_A_KEY) &&
	    (!w->bgpd_away || fault != FAULT_BGPD_AWAY)) {
		f.l2 = claim_make(w->local || w->gateway ? ZFDB_DEV_PLACE_LOCAL
				  : remote(w)		 ? ZFDB_DEV_PLACE_REMOTE
							 : ZFDB_DEV_PLACE_NONE);
		f.l2.at = place_of(w, w->port);
		f.l2.gateway = w->gateway;
		f.l2.peer_static = synced(w);
		if (synced(w))
			f.l2.goes = place_now(w);
		if (by_network(w) && !f.l2.goes.group)
			f.l2.to.to = ZFDB_DEV_TO_NONE;
		f.l2.is_static = remote(w) && w->route == ROUTE_STICKY;
		f.l2.inactive = w->inactive;
		f.l2.to_refused = w->refused;
		f.l2.known = known_here(w, key);
		f.l2.reads = w->reads && fault != FAULT_READ_IS_NOT_WAITED_FOR;
		f.l3 = claim_make(w->router ? ZFDB_DEV_PLACE_REMOTE : ZFDB_DEV_PLACE_NONE);
		f.l3.vxlan.port = NET2;
		f.l3.vni = VNI_L3;
	}
	wish = the_wish(&f, asleep);
	if (fault == FAULT_LET_GO_IS_NOT_READ)
		wish.unread = false;
	if (fault == FAULT_PEER_SPEAKS_FOR_THE_HOST && wish.inactive)
		wish.unread = false;
	if (fault == FAULT_STOP_WANTS_NONE && w->stopping)
		wish.want = ZFDB_BR_NONE;
	return wish;
}

static bool key_is_out(const struct world *w, int key)
{
	for (int i = 0; i < w->n_work; i++)
		if (w->work[i].kind == W_OPERATION && w->work[i].key == key &&
		    !w->work[i].forgotten)
			return true;
	for (int i = 0; i < w->n_item; i++)
		if (w->item[i].kind == I_ANSWER && w->item[i].key == key && !w->item[i].forgotten)
			return true;
	return false;
}

static bool one_is_forgotten(const struct world *w)
{
	for (int i = 0; i < w->n_work; i++)
		if (w->work[i].forgotten)
			return true;
	for (int i = 0; i < w->n_item; i++)
		if (w->item[i].forgotten)
			return true;
	return false;
}

static void forget(struct world *w, int key)
{
	for (int i = 0; i < w->n_work; i++)
		w->work[i].forgotten |= w->work[i].kind == W_OPERATION && w->work[i].key == key;
	for (int i = 0; i < w->n_item; i++)
		w->item[i].forgotten |= w->item[i].kind == I_ANSWER && w->item[i].key == key;
}

/* The words for a remote FIB go with the operation, so in the order of sending */
static void say(struct world *w, int key, const struct zfdb_br_do *todo,
		const struct zfdb_br_told *before, bool shared)
{
	const struct zfdb_br_say *words = todo->say;
	unsigned int n = todo->n_say;
	ifindex_t unlearn = todo->op.unlearn;

	if (n && !unlearn && !shared && !memcmp(before, &todo->tells, sizeof(*before)))
		wrong(w, "a remote FIB is told what it was told");
	if (fault == FAULT_STICKY_IS_KEPT && n == 2 && words[0].row.what == ZFDB_BR_NET &&
	    words[1].install && words[1].row.what == ZFDB_BR_NET) {
		words++;
		n--;
	}
	fib_apply(&w->fib, fault == FAULT_OLD_PLACE_NAMES_THE_NEW ? w->filtering : key, words, n);
	if (fault == FAULT_UNLEARNED_IS_ADDED && unlearn && n && !words[0].install)
		w->fib.row[key] = unlearn;
	if (unlearn && before->what == ZFDB_BR_ACCESS && before->port == unlearn &&
	    w->fib.row[key] == unlearn && todo->op.wish.port != unlearn)
		wrong(w, "a remote FIB has the port that was unlearned");
}

static bool speaks(const struct world *w, int key)
{
	const struct zfdb_br_told *told = &w->obj[key].told;

	return told->what == ZFDB_BR_NET && w->speaker[told->vni == VNI_L3] == key + 1;
}

/* What other keys have told of the rows of the device, as the table knows it */
static struct zfdb_br_others others_told(const struct world *w, int key,
					 const struct zfdb_br_wish *wish)
{
	const int last = w->speaker[wish->vni == VNI_L3];
	struct zfdb_br_others others = {};

	if (w->obj[key].told.what == ZFDB_BR_NET && !speaks(w, key))
		others.shared = fault != (key == w->filtering ? FAULT_NOT_TOLD_AGAIN
							      : FAULT_SHARED_ROW_DELETED);
	if (wish->want == ZFDB_BR_NET && last && last != key + 1 && fault != FAULT_MARK_OF_ANOTHER)
		others.last = w->obj[last - 1].told;
	return others;
}

/* As the table notes it: who told of a row of the device last */
static void told_now(struct world *w, int key, const struct zfdb_br_told *told)
{
	const struct zfdb_br_told was = w->obj[key].told;

	if (speaks(w, key))
		w->speaker[was.vni == VNI_L3] = 0;
	w->obj[key].told = *told;
	if (told->what == ZFDB_BR_NET)
		w->speaker[told->vni == VNI_L3] = key + 1;
}

/* The bridge is about to filter: what the key without a VLAN has told is taken back */
static void filtering_begins(struct world *w)
{
	const struct zfdb_br_told none = {};
	struct zfdb_br_say words[ZFDB_BR_SAY_MAX];
	unsigned int n = zfdb_br_last_words(&w->obj[0].told, !speaks(w, 0), words);

	if (fault != FAULT_SWITCH_SAYS_NOTHING)
		fib_apply(&w->fib, 0, words, n);
	told_now(w, 0, &none);
}

static void step(struct world *w, int key, struct zfdb_br_event *ev)
{
	struct zfdb_br_obj *obj = &w->obj[key];
	struct zfdb_br_told told = obj->told;
	struct zfdb_br_do todo;
	bool row = ev->wish.want == ZFDB_BR_ACCESS || ev->wish.want == ZFDB_BR_HOST ||
		   ev->wish.want == ZFDB_BR_NET;
	uint32_t service;

	if (ev->kind == ZFDB_EV_KICK && fault == FAULT_KICK_DROPS_THE_REQUEST &&
	    obj->state == ZFDB_OUT) {
		obj->state = ZFDB_DUE;
		obj->request = 0;
	}
	if (ev->kind == ZFDB_EV_SEND && fault == FAULT_AGAIN_IS_TOLD && obj->pause)
		memset(&obj->told, 0, sizeof(obj->told));
	ev->keep = w->router && !w->stopping && fault != FAULT_ROUTER_KEEPS_NOTHING;
	service = row ? ev->service : obj->service;
	todo = zfdb_br_step(obj, ev);
	if (row && todo.send)
		w->wrote_in[key] = service;
	if (row && fault == FAULT_HELD_IS_KNOWN && ev->kind == ZFDB_EV_SEND)
		obj->service = service;
	if (todo.read && fault == FAULT_READ_THAT_IS_ASKED_IS_ENDED)
		obj->service = service;
	if (todo.forget)
		forget(w, key);

	if (todo.send) {
		struct work work = { .kind = W_OPERATION, .key = key, .op = todo.op };
		struct zfdb_br_event queued = { .kind = ZFDB_EV_QUEUED, .request = 1 };

		if (!w->stopped && key_is_out(w, key))
			wrong(w, "two operations of a key are out");
		if (!key && w->filtering)
			wrong(w, "an operation without a VLAN while the bridge filters");
		/* the index alone: the port can be in another bridge now, or be another one */
		if (((todo.op.wish.want == ZFDB_BR_HOST || todo.op.wish.want == ZFDB_BR_ACCESS) &&
		     w->left[todo.op.wish.port]) ||
		    w->left[todo.op.unlearn])
			wrong(w, "an operation names a port that is not in the bridge");
		say(w, key, &todo, &told, ev->others.shared);
		work.stop = w->stopping;
		work.op.local_goes = !w->gateway;
		work.op.all_vlans = !key;
		work_push(w, work);
		w->sent[key]++;
		told_now(w, key, &todo.tells);
		zfdb_br_step(obj, &queued);
	}
	if (todo.read && fault != FAULT_NOT_READ_AGAIN && !w->stopping)
		work_push(w, (struct work){ .kind = W_READ, .key = key });
	if (todo.host_ends && key == w->filtering && w->local && !synced(w) &&
	    place_of(w, w->port).port == obj->sent.port) {
		struct zfdb_br_event kick = { .kind = ZFDB_EV_KICK, .device_lives = true };

		if (ev->result.err == ENOMEM)
			wrong(w, "a host ended for want of memory");
		w->local = false;
		w->dev_due[0] = w->dev_due[1] = true;
		zfdb_br_step(obj, &kick);
	}
	if (fault == FAULT_NET_ENDS && ev->kind == ZFDB_EV_ANSWER && obj->state == ZFDB_SETTLED &&
	    obj->sent.want == ZFDB_BR_NET)
		obj->state = ZFDB_NONE;
	if (obj->state == ZFDB_NONE)
		memset(obj, 0, sizeof(*obj));
}

static void send_key(struct world *w, int key, enum zfdb_event_kind kind);

/* The device's row and the bridge's hear of the same changes */
static void kick(struct world *w, int key, ifindex_t unlearn, bool again)
{
	struct zfdb_br_event ev = {
		.kind = ZFDB_EV_KICK,
		.device_lives = true,
		.unlearn = place_of(w, unlearn),
		.read_again = again,
	};

	w->dev_due[0] = w->dev_due[1] = true;
	step(w, key, &ev);
}

static bool dev_wished(const struct world *w, int instance)
{
	if (instance)
		return w->router;
	return !w->gateway && !w->refused && (remote(w) || (by_network(w) && place_now(w).group));
}

static bool dev_is_due(const struct world *w, int instance)
{
	return w->dev_due[instance] && dev_wished(w, instance) != w->dev[instance];
}

/*
 * A row of the device is sent, one message for a change: its way there has a
 * program of its own
 */
static void send_dev(struct world *w, int instance)
{
	bool on = dev_wished(w, instance);

	if (!w->dev_due[instance])
		return;
	w->dev_due[instance] = false;
	if (on == w->dev[instance] || (!on && synced(w) && fault == FAULT_DEVICES_ROW_STAYS))
		return;
	/* where the VNI is now, what of the bridge still leads there goes in front */
	if (!on && !w->unmapped && w->obj[w->filtering].state == ZFDB_OUT &&
	    fault != FAULT_BRIDGES_ROW_IS_NOT_PASSED)
		send_key(w, w->filtering, ZFDB_EV_PASS);
	for (int key = 0; key < 2; key++)
		w->gap |= !on && !w->k.copies &&
			  (w->obj[key].state == ZFDB_HOLD ||
			   (w->unmapped && w->obj[key].state == ZFDB_OUT && !w->sent[key]));
	w->dev[instance] = on;
	work_push(w, (struct work){ .kind = W_DEVICE, .key = instance, .on = on });
}

static void name_ports(const struct world *w, int key, struct zfdb_br_event *ev)
{
	if (key != w->filtering || w->unmapped)
		return;
	ev->vxlan[0] = NET;
	ev->vxlan[1] = NET2;
}

static void send_key(struct world *w, int key, enum zfdb_event_kind kind)
{
	struct zfdb_br_event ev = { .kind = kind };

	ev.port_lives = zfdb_br_places_hold(&w->obj[key], place_holds, w);
	ev.wish = wish_now(w, key, &ev.asleep);
	name_ports(w, key, &ev);
	ev.no_vlan = !key && w->filtering;
	ev.service = key == w->filtering ? w->service : 0;
	ev.others = others_told(w, key, &ev.wish);
	/* the row it leads to stands in front of it */
	if (ev.wish.want == ZFDB_BR_NET && fault != FAULT_BRIDGES_ROW_GOES_FIRST)
		send_dev(w, ev.wish.port == NET2);
	step(w, key, &ev);
}

static void send_due(struct world *w)
{
	for (int i = 0; i < 2 && fault == FAULT_DEVICES_ROW_GOES_FIRST; i++)
		send_dev(w, i);
	for (int key = 0; key < 2; key++)
		if (w->obj[key].state == ZFDB_DUE)
			send_key(w, key, ZFDB_EV_SEND);
	/* what is left goes behind the bridge's rows */
	for (int i = 0; i < 2; i++)
		send_dev(w, i);
}

/* zebra stops. The tables go first, and what is due may be sent meanwhile */
static void stop_begins(struct world *w)
{
	w->stopping = true;
	w->nobody = w->obj[1].state == ZFDB_NONE || w->filtering != w->k.filtering;
	w->local = false;
	w->inactive = false;
	w->port = 0;
	w->route = ROUTE_NONE;
	w->router = false;
	w->lose = 0;
	/* nothing is read any more */
	w->n_item = 0;
	memset(w->item, 0, sizeof(w->item));
	for (int key = 0; key < 2; key++)
		if (w->obj[key].state != ZFDB_NONE)
			kick(w, key, 0, false);
}

static void stop_ends(struct world *w)
{
	w->stopped = true;
	for (int key = 0; key < 2; key++) {
		struct zfdb_br_event ev = { .kind = ZFDB_EV_STOP };

		if (w->obj[key].state == ZFDB_NONE)
			continue;
		ev.port_lives = zfdb_br_places_hold(&w->obj[key], place_holds, w);
		ev.wish = wish_now(w, key, &ev.asleep);
		name_ports(w, key, &ev);
		ev.no_vlan = !key && w->filtering;
		ev.others = others_told(w, key, &ev.wish);
		step(w, key, &ev);
		memset(&w->obj[key], 0, sizeof(w->obj[key]));
	}
}

static void operate(struct world *w, struct work *work)
{
	struct item answer = { .kind = I_ANSWER, .key = work->key, .forgotten = work->forgotten };
	struct zfdb_br_row *row = &w->k.row[work->key], was = *row;
	bool there = w->k.there[work->key], put_failed = false, hushed = w->k.hushed;
	int behind = w->n_item;
	enum zfdb_br_msg msg = next_msg(&work->op, work->begun ? &work->first : NULL);

	while (msg != ZFDB_BR_MSG_END) {
		struct zfdb_br_answer got = { .kind = ZFDB_DEV_ANSWER_LOST };

		if (w->lose != 1)
			got = knl_do(&w->k, work->key, msg, &work->op);
		if (w->lose)
			got = (struct zfdb_br_answer){ .kind = ZFDB_DEV_ANSWER_LOST };
		w->lose = 0;
		put_failed |= msg == ZFDB_BR_MSG_PUT && got.kind != ZFDB_DEV_ANSWER_TAKEN;
		msg = next_msg(&work->op, &got);
	}
	if (work->stop && there && work->key == w->k.filtering && work->key == w->filtering &&
	    was.port <= PORT_C && !put_failed && !work->op.unlearn &&
	    (!w->k.there[work->key] || row->port != was.port))
		wrong(w, "the stop took a host's row");
	/* the limit: a host speaks and its instance is withdrawn while an operation is out */
	if (work->on)
		w->k.hushed = hushed;
	answer.result = work->op.result;
	w->gap |= zfdb_br_failed(answer.result.outcome) && !w->k.copies;
	collect(w);
	push(w, answer);
	/* planted: the answer is read in front of its messages */
	if (fault == FAULT_ANSWER_FIRST && !w->overrun && !w->stopping) {
		memmove(&w->item[behind + 1], &w->item[behind],
			sizeof(answer) * (w->n_item - behind - 1));
		w->item[behind] = answer;
	}
}

/*
 * One work of the dataplane thread. The messages of an operation are in front
 * of its answer. The row of a read is handed on at once, so it passes those
 * messages that still wait on the socket: any number behind the last answer.
 */
static bool work_one(struct world *w, int passes)
{
	struct work work = w->work[0];
	const struct zfdb_br_row *row = &w->k.row[work.key];
	struct item read = {
		.kind = I_READ, .fresh = w->host_fresh, .on = work.vlan, .key = work.key
	};
	int at = w->n_item - passes;

	if (passes) {
		if (!w->n_work || work.kind != W_READ || at < 0 || !w->k.there[work.key] ||
		    row->port > PORT_C)
			return false;
		for (int i = at; i < w->n_item; i++)
			if (w->item[i].kind == I_ANSWER || w->item[i].kind == I_READ ||
			    w->item[i].kind == I_READ_END)
				return false;
	}
	if (!w->n_work)
		return false;
	memmove(&w->work[0], &w->work[1], sizeof(w->work[0]) * (WORKS - 1));
	memset(&w->work[WORKS - 1], 0, sizeof(w->work[0]));
	w->n_work--;

	switch (work.kind) {
	case W_READ:
		if (work.vlan && w->read_fails) {
			/* everything is read behind it. The limit of set_route() */
			w->k.unread &= w->obj[work.key].service != w->service ||
				       w->wrote_in[work.key] != w->service;
			w->read_fails = false;
			push(w, (struct item){ .kind = I_READ_END });
			work_push(w, (struct work){ .kind = W_READ, .key = work.key });
			break;
		}
		if (w->k.there[work.key] && row->port <= PORT_C) {
			read.msg = (struct knl_msg){ .vlan = work.key, .row = *row };
			push(w, read);
			if (w->overrun)
				break;
			memmove(&w->item[at + 1], &w->item[at], sizeof(read) * passes);
			w->item[at] = read;
		}
		if (work.vlan)
			push(w, (struct item){ .kind = I_READ_END });
		break;
	case W_DEVICE:
		w->k_dev[work.key] = work.on;
		break;
	case W_OPERATION:
		for (int i = 0; i < w->n_work && fault == FAULT_OVERLAP_GOES_TOGETHER; i++) {
			struct work *next = &w->work[i];

			if (next->kind != W_OPERATION || next->begun)
				continue;
			next->first = knl_do(&w->k, next->key, next_msg(&next->op, NULL),
					     &next->op);
			next->begun = true;
		}
		operate(w, &work);
		break;
	}
	return true;
}

static void take_host(struct world *w, const struct item *item)
{
	const struct zfdb_br_row *row = &item->msg.row;
	bool moves = !w->local || w->port != row->port;

	/* a host that uses the MAC of a gateway is none, and a sticky MAC does not move */
	if (w->gateway || (!w->local && w->route == ROUTE_STICKY))
		return;
	/* an inactive row that a read finds is a host's too, one of which nothing is told */
	if (moves && item->kind == I_MSG && item->msg.own)
		wrong(w, "zebra took its own write for a host");
	if (moves && item->kind == I_MSG && row->inactive)
		wrong(w, "a MAC moved to where nobody has spoken");
	/* a MAC of a peer that the device refuses leaves a host's row where it is */
	if (moves && item->kind == I_READ && remote(w) && !item->fresh && !w->refused)
		wrong(w, "an old row of a read claims the peer's MAC");
	/* from here on zebra's word about the MAC is newer than the route */
	if (item->kind == I_MSG)
		w->host_fresh = true;
	w->local = true;
	w->port = row->port;
	w->inactive = row->inactive;
	w->k.unread = false;
}

static void hear(struct world *w, const struct item *item)
{
	const struct knl_msg *msg = &item->msg;
	int key = w->filtering;
	struct zfdb_br_obj *obj = &w->obj[key];
	struct zfdb_br_has has = { .local = w->local,
				   .other = !w->local && w->route != ROUTE_NONE,
				   .port = w->port };
	struct zfdb_br_known known = { .object = obj->state != ZFDB_NONE,
				       .unsettled = obj->state == ZFDB_DUE ||
						    obj->state == ZFDB_HOLD };
	struct zfdb_br_word word = { .read = item->kind == I_READ,
				     .port = msg->row.port,
				     .is_static = msg->row.state == STA,
				     .watched = msg->row.watched,
				     .inactive = msg->row.inactive };
	enum zfdb_br_heard heard;
	bool lone;

	/* a copy, a row that no frame finds, or one of a port that has left */
	if (msg->vlan != key || w->left[msg->row.port] || w->unmapped)
		return;
	if (obj->state == ZFDB_OUT)
		known.out = &obj->sent;
	if (key && w->obj[0].state == ZFDB_OUT && fault != FAULT_VLAN0_OPENS_ITSELF_ALONE)
		known.out_vlan0 = &w->obj[0].sent;

	if (msg->gone) {
		bool ends = heard_end(msg->row.port, &known, &has);

		if (ends && msg->own)
			wrong(w, "zebra's own delete ended a MAC");
		if (ends && msg->row.port != w->port)
			wrong(w, "the end of a row on another port ended a MAC");
		if (ends && synced(w))
			w->inactive = true;
		else if (ends)
			w->local = false;
		if (known.object || known.out || known.out_vlan0 || (ends && remote(w)))
			kick(w, key, 0, false);
		return;
	}
	heard = the_heard(&word, &known, &has);
	if (heard == ZFDB_BR_HEARD_ECHO)
		return;
	if (heard == ZFDB_BR_HEARD_HOST)
		take_host(w, item);
	lone = msg->row.state == STA && msg->row.watched && !synced(w) &&
	       fault != FAULT_LONE_ROW_KICKS_NOBODY;
	if (heard != ZFDB_BR_HEARD_HOST || known.object || known.out || known.out_vlan0 || lone ||
	    synced(w))
		kick(w, key, 0, heard == ZFDB_BR_HEARD_AGAIN);
}

static void read_begins(struct world *w)
{
	w->read_due = false;
	work_push(w, (struct work){ .kind = W_READ, .key = w->filtering, .vlan = true });
}

/* What it knew of the hosts is of the service before, and the VLAN is read */
static void serve_anew(struct world *w, bool at_once)
{
	w->service++;
	/* those that ask before it begins are in one read */
	w->reads += !w->read_due;
	w->read_due = true;
	if (at_once)
		read_begins(w);
}

static void read_one(struct world *w)
{
	struct item item = w->item[0];
	struct zfdb_br_event ev = { .kind = ZFDB_EV_ANSWER, .request = 1, .result = item.result };
	ifindex_t port = item.msg.row.port;

	memmove(&w->item[0], &w->item[1], sizeof(w->item[0]) * (ITEMS - 1));
	memset(&w->item[ITEMS - 1], 0, sizeof(w->item[0]));
	w->n_item--;

	switch (item.kind) {
	case I_MSG:
	case I_READ:
		hear(w, &item);
		break;
	case I_READ_END:
		w->reads--;
		break;
	case I_ANSWER:
		if (!item.forgotten)
			step(w, item.key, &ev);
		break;
	case I_FILTER:
		if (item.on && !w->filtering)
			filtering_begins(w);
		w->filtering = item.on;
		for (int key = 0; key < 2; key++)
			if (w->obj[key].state != ZFDB_NONE)
				kick(w, key, 0, false);
		if ((w->local && (synced(w) || fault != FAULT_PLAIN_HOST_NOT_KICKED)) ||
		    remote(w) || w->router)
			kick(w, w->filtering, 0, false);
		/* copies of rows stand at the new key that nobody has told of */
		serve_anew(w, true);
		break;
	case I_PORT:
		w->entered[port] += w->left[port] && !item.left;
		w->left[port] = item.left;
		w->down[port] = item.down;
		if (w->port == port && (!item.left || fault != FAULT_ACTIVE_OUTSIDE_THE_BRIDGE))
			not_here(w);
		if (w->local && w->port == port)
			kick(w, w->filtering, 0, false);
		break;
	}
}

static bool second_read_runs(const struct world *w)
{
	for (int i = 0; i < w->n_work; i++)
		if (w->work[i].kind == W_READ && !w->work[i].vlan)
			return true;
	for (int i = 0; i < w->n_item; i++)
		if (w->item[i].kind == I_READ && !w->item[i].on)
			return true;
	return false;
}

static void set_route(struct world *w, enum route route)
{
	enum route was = w->route;

	/*
	 * The limit: a peer gets the MAC while a second read of the row is under
	 * way, that of this one MAC or of all behind a read that was refused. If
	 * it gives it back zebra takes the row for the peer's alone.
	 */
	if (route >= ROUTE_A && second_read_runs(w))
		w->k.unread = false;
	w->route = route;
	w->host_fresh = false;
	for (int i = 0; i < w->n_item; i++)
		w->item[i].fresh = false;
	/* a peer's route for the MAC of a gateway is not taken */
	if (w->gateway)
		return;
	if (route >= ROUTE_A) {
		ifindex_t port = route - ROUTE_A + PORT_A;

		w->inactive = !w->local || w->port != port || w->inactive;
		w->local = true;
		w->port = port;
	} else if (route != ROUTE_NONE || (was >= ROUTE_A && w->inactive)) {
		w->local = false;
	}
	if (!w->local) {
		w->inactive = false;
		w->port = 0;
	}
	if (fault != FAULT_ACTIVE_BY_A_ROUTE)
		not_here(w);
	kick(w, w->filtering, 0, false);
	/* the kernel may have a host that the route has hidden */
	if (route == ROUTE_NONE && !w->local)
		work_push(w, (struct work){ .kind = W_READ, .key = w->filtering });
}

/* The node announces the MAC for a gateway of its own, or no more */
static void set_gateway(struct world *w, bool on)
{
	int key = w->filtering;
	ifindex_t unlearn = w->local ? w->port : 0;

	w->gateway = on;
	w->local = false;
	w->inactive = false;
	w->port = 0;
	if (on)
		kick(w, key, unlearn, false);
	else
		set_route(w, w->route);
}

/* zebra starts anew and finds what is in the kernel */
static void restart(struct world *w)
{
	struct world now = { .k = w->k, .filtering = w->k.filtering, .service = 1 };
	int key = now.filtering;

	/* the start takes such rows away, that has a program of its own */
	if (now.k.there[key] && now.k.row[key].port > PORT_C)
		knl_remove(&now.k, key, false);
	now.k.n_msg = 0;
	memset(now.k.msg, 0, sizeof(now.k.msg));

	*w = now;
	work_push(w, (struct work){ .kind = W_READ, .key = w->filtering });
}

enum event_name {
	/* from inside: a pause is over, zebra sends, stops to the end, reads one thing */
	E_PAUSE,
	E_SEND,
	E_LAST,
	E_READ_ONE,
	/* the read of the VLAN begins */
	E_BEGIN,
	/* the dataplane thread, a row of a read passes that many messages */
	E_WORK,
	E_PASS_1,
	E_PASS_2,
	E_PASS_3,
	E_PASS_4,
	/* from here on from outside */
	E_ROUTE_NONE,
	E_ROUTE_REMOTE,
	E_ROUTE_STICKY,
	E_ROUTE_A,
	E_ROUTE_B,
	E_ROUTE_C,
	E_HOST_A,
	E_HOST_B,
	E_HOST_C,
	E_AGE,
	/* a port goes down or up, leaves the bridge or comes back */
	E_LINK_A,
	E_LINK_B,
	E_LINK_C,
	E_LEAVE_A,
	E_LEAVE_B,
	E_LEAVE_C,
	/* the port of the host is flushed */
	E_FLUSH,
	/* the device's row is refused, or no more */
	E_REFUSED,
	E_ROUTER,
	/* the MAC becomes a gateway's, or is no more */
	E_GATEWAY,
	E_FILTER,
	/* the hosts of the VLAN are forgotten and read again */
	E_REFRESH,
	/* the instance ends all that it has and serves again, the next such read is refused */
	E_SERVE,
	E_READ_FAILS,
	E_NO_MEMORY,
	E_LOST,
	E_LOST_DONE,
	E_STOP,
	/* the last peer leaves the segments, or one is back */
	E_GROUP,
	/* in orders alone */
	E_BGPD,
	E_UNMAP,
	E_RESTART,
	E_MAX,
};

static const char *const event_names[] = {
	"pause",	 "send",    "last",	   "read",	 "begin",      "work",
	"pass 1",	 "pass 2",  "pass 3",	   "pass 4",	 "route none", "route remote",
	"route sticky",	 "route A", "route B",	   "route C",	 "host A",     "host B",
	"host C",	 "age",	    "link A",	   "link B",	 "link C",     "leave A",
	"leave B",	 "leave C", "flush",	   "refused",	 "router",     "gateway",
	"filter",	 "refresh", "serve again", "read fails", "no memory",  "lost",
	"lost but done", "stop",    "group",	   "bgpd",	 "unmap",      "restart",
};

static bool event_inside(struct world *w, int event)
{
	bool any = false;

	switch (event) {
	case E_PAUSE:
		for (int key = 0; key < 2; key++) {
			struct zfdb_br_event ev = { .kind = ZFDB_EV_PAUSE_OVER, .now = INT64_MAX };

			if (w->obj[key].state != ZFDB_HOLD || w->stopping)
				continue;
			step(w, key, &ev);
			w->obj[key].next_try = 0;
			any = true;
		}
		return any;
	case E_SEND:
		/* there is no room while one is out that nobody waits for */
		if (one_is_forgotten(w))
			return false;
		if (w->stopped || (w->obj[0].state != ZFDB_DUE && w->obj[1].state != ZFDB_DUE &&
				   !dev_is_due(w, 0) && !dev_is_due(w, 1)))
			return false;
		send_due(w);
		return true;
	case E_LAST:
		if (!w->stopping || w->stopped)
			return false;
		stop_ends(w);
		return true;
	case E_READ_ONE:
		if (!w->n_item || w->stopping)
			return false;
		read_one(w);
		return true;
	case E_BEGIN:
		if (!w->read_due || w->stopping)
			return false;
		read_begins(w);
		return true;
	default:
		return work_one(w, event - E_WORK);
	}
}

static void link_event(struct world *w, ifindex_t port, bool link, bool leave)
{
	bool *down = &w->k.down[port], *left = &w->k.left[port];

	*down ^= link;
	*left ^= leave;
	/* the messages of rows without a mark are in front, those of the others behind */
	if (*down || *left)
		knl_age(&w->k, port);
	collect(w);
	push(w,
	     (struct item){
		     .kind = I_PORT, .left = *left, .down = *down, .msg = { .row.port = port } });
	for (int v = 0; *left && v < 2; v++)
		if (w->k.there[v] && w->k.row[v].port == port)
			knl_remove(&w->k, v, false);
	collect(w);
}

static bool event_outside(struct world *w, int event)
{
	if (w->stopping)
		return false;
	switch (event) {
	case E_ROUTE_NONE:
	case E_ROUTE_REMOTE:
	case E_ROUTE_STICKY:
	case E_ROUTE_A:
	case E_ROUTE_B:
	case E_ROUTE_C:
		if (w->route == (enum route)(event - E_ROUTE_NONE))
			return false;
		set_route(w, (enum route)(event - E_ROUTE_NONE));
		break;
	case E_HOST_A:
	case E_HOST_B:
	case E_HOST_C:
		w->host_fresh = true;
		knl_host(&w->k, event - E_HOST_A + PORT_A);
		break;
	case E_AGE:
		knl_age(&w->k, 0);
		knl_silent(&w->k);
		break;
	case E_LINK_A:
	case E_LINK_B:
	case E_LINK_C:
		link_event(w, event - E_LINK_A + PORT_A, true, false);
		break;
	case E_LEAVE_A:
	case E_LEAVE_B:
	case E_LEAVE_C:
		link_event(w, event - E_LEAVE_A + PORT_A, false, true);
		break;
	case E_FLUSH: {
		ifindex_t port = w->port;

		if (!w->local)
			return false;
		w->local = w->inactive = synced(w);
		if (!w->local)
			w->port = 0;
		kick(w, w->filtering, port, false);
		break;
	}
	case E_REFUSED:
		w->refused = !w->refused;
		/* the object is kicked, if there is one, and a MAC that wants the row */
		if (w->obj[w->filtering].state == ZFDB_NONE && !remote(w) && !by_network(w))
			break;
		kick(w, w->filtering, 0, false);
		break;
	case E_ROUTER:
		w->router = !w->router;
		kick(w, w->filtering, 0, false);
		break;
	case E_GATEWAY:
		set_gateway(w, !w->gateway);
		break;
	case E_FILTER:
		w->k.filtering = !w->k.filtering;
		push(w, (struct item){ .kind = I_FILTER, .on = w->k.filtering });
		break;
	case E_REFRESH:
		w->local = w->inactive = synced(w);
		if (!w->local)
			w->port = 0;
		/* what the peers have is installed anew */
		if (w->obj[w->filtering].state != ZFDB_NONE || remote(w))
			kick(w, w->filtering, 0, false);
		serve_anew(w, true);
		break;
	case E_SERVE: {
		const struct zfdb_br_row *row = &w->k.row[w->k.filtering];
		bool had = remote(w) || synced(w) || w->obj[w->filtering].state != ZFDB_NONE;
		bool goes = false;

		/* a host that ended before goes with the operation that is out */
		for (int i = 0; i < w->n_work; i++) {
			if (w->work[i].kind != W_OPERATION)
				continue;
			goes |= w->work[i].op.wish.want == ZFDB_BR_NONE;
			w->work[i].on = true;
		}

		w->route = ROUTE_NONE;
		w->local = w->inactive = false;
		w->port = 0;
		w->k.unread = w->k.there[w->k.filtering] && row->port <= PORT_C && !goes;
		if (had)
			kick(w, w->filtering, 0, false);
		serve_anew(w, false);
		break;
	}
	case E_READ_FAILS:
		w->read_fails = true;
		break;
	case E_NO_MEMORY:
		w->k.refuse = ENOMEM;
		break;
	case E_LOST:
	case E_LOST_DONE:
		w->lose = event - E_LOST + 1;
		break;
	case E_STOP:
		stop_begins(w);
		break;
	case E_GROUP:
		w->no_group = !w->no_group;
		if (by_network(w))
			kick(w, w->filtering, 0, false);
		break;
	case E_BGPD:
		w->bgpd_away = !w->bgpd_away;
		kick(w, w->filtering, 0, false);
		break;
	case E_UNMAP:
		w->unmapped = !w->unmapped;
		w->local = false;
		w->port = 0;
		w->inactive = false;
		kick(w, w->filtering, 0, false);
		break;
	case E_RESTART:
		restart(w);
		break;
	}
	collect(w);
	return true;
}

static bool world_event(struct world *w, int event)
{
	w->sent[0] = w->sent[1] = 0;
	return event < E_ROUTE_NONE ? event_inside(w, event) : event_outside(w, event);
}

/* What has to be at any time */
static void world_always(struct world *w)
{
	int key = w->filtering;
	const struct zfdb_br_row *row = &w->k.row[key];
	const struct zfdb_br_row *there = &w->k.row[w->k.filtering];
	bool leads = w->k.there[w->k.filtering] && (there->port == NET || there->port == NET2);

	if (w->k.lost)
		wrong(w, "the row of a host that nobody has read was deleted");
	if (w->k.hushed)
		wrong(w, "a host that nobody has read was written as not active");

	if (leads && !w->k_dev[there->port == NET2]) {
		if (!w->gap && !w->refused && !w->stopping && !w->k.copies)
			wrong(w, "the bridge's row leads to a device that has none");
	} else if (!w->n_work && !key_is_out(w, 0) && !key_is_out(w, 1)) {
		w->gap = false;
	}

	if (w->obj[key].state != ZFDB_SETTLED || !w->k.there[key] || !row->extern_learn ||
	    key_is_out(w, key) || w->k.filtering != w->filtering || w->stopping)
		return;
	if ((row->port == NET && !w->dev[0]) || (row->port == NET2 && !w->dev[1]))
		wrong(w, "the bridge sends frames to a device that has no row");
}

/* What the row has to be, from the tables alone */
static void check_row(struct world *w, const struct zfdb_br_row *row)
{
	bool learned = row && row->port <= PORT_C;
	bool at_net = row && (row->port == NET || row->port == NET2);

	if (w->gateway || w->unmapped) {
		if (at_net || (learned && row->state != DYN))
			wrong(w, "a row of zebra that nobody wants");
		return;
	}
	if (w->local && !synced(w)) {
		if (!learned || row->port != w->port)
			wrong(w, "a host is known and has no row on its port");
		else if (row->state != DYN)
			wrong(w, "a host's row does not age");
	} else if (synced(w) && !away(w)) {
		if (!learned || row->port != w->port || row->state != STA || !row->watched)
			wrong(w, "a peer's host has no static row on the port");
	} else if ((remote(w) || (synced(w) && !w->no_group)) && !w->refused) {
		bool sticky = remote(w) && w->route == ROUTE_STICKY;

		if (!row || row->port != NET || row->state != (sticky ? STA : DYN) ||
		    row->sticky != sticky || (!sticky && !row->extern_learn))
			wrong(w, "a remote MAC has no such row on the VXLAN port");
	} else if (w->router) {
		if (!row || row->port != NET2 || row->state != DYN || !row->extern_learn)
			wrong(w, "the MAC of a router has no row");
	} else if (at_net || (learned && row_ours(row) && row->state == STA)) {
		wrong(w, "a row of zebra that nobody wants");
	} else if (learned && !row_ours(row) && !remote(w)) {
		/* a remote MAC without a row on the device takes no host's row away */
		wrong(w, "a host that the kernel has is not known");
	}
	if (w->local && w->inactive && learned && row->port == w->port && !row->inactive)
		wrong(w, "a host has spoken and zebra does not know");
	/* the kernel says it once: behind that the end of the host would not be told */
	if (synced(w) && !away(w) && !w->inactive && learned && row->port == w->port &&
	    row->inactive)
		wrong(w, "a host is active and the kernel has it as silent");
}

static void check_rows(struct world *w)
{
	int key = w->k.filtering;
	const struct zfdb_br_row *row = w->k.there[key] ? &w->k.row[key] : NULL;
	bool net = remote(w) || (away(w) && !w->no_group), port;

	if (w->stopped) {
		if (w->nobody && w->k.copies)
			return;
		if (row && (row->port == NET || row->port == NET2))
			wrong(w, "the stop left a row on a VXLAN port");
		if (row && row->port <= PORT_C && row->state != DYN)
			wrong(w, "the stop left a static row");
		return;
	}
	if (w->filtering != w->k.filtering)
		wrong(w, "the switch was not heard");
	/* a copy in a VLAN in which nobody had the MAC when the filtering went on */
	if (key && w->obj[key].state == ZFDB_NONE && row && row_ours(row) && !w->local && !net &&
	    !w->router)
		return;
	check_row(w, row);
	if (away(w) && !w->inactive)
		wrong(w, "a MAC is active and has no port here");

	net = net && !w->gateway && !w->refused && !w->unmapped;
	port = synced(w) && !away(w) && !w->unmapped;
	if (w->fib.dev[0] != net || (net && w->fib.dev_sticky[0] != (w->route == ROUTE_STICKY)))
		wrong(w, "a remote FIB has another destination");
	if (w->fib.dev[1] !=
	    (w->router && !net && !w->gateway && !w->unmapped && (!w->local || away(w))))
		wrong(w, "a remote FIB has another router's destination");
	if (!key && (w->fib.row[1] == NET || w->fib.is_static[1]))
		wrong(w, "a remote FIB has a row at the old place");
	if (w->fib.is_static[key] != port || (port && w->fib.row[key] != w->port))
		wrong(w, "a remote FIB has another port");
}

/* What has to be once nothing is left to do */
static void world_check(struct world *w)
{
	bool net = remote(w) || (away(w) && !w->no_group);

	check_rows(w);
	if (w->k.unread && !w->stopped && !w->gateway && !remote(w))
		wrong(w, "a host was there all the time and is not known");
	if (!w->stopped &&
	    (w->k_dev[0] != (net && !w->gateway && !w->refused) || w->k_dev[1] != w->router))
		wrong(w, "the device has another row than the one that is wanted");
}

/* Everything is sent, carried out and read until nothing is left */
static void settle(struct world *w)
{
	static const int turn[] = { E_READ_ONE, E_SEND, E_BEGIN, E_WORK, E_LAST, E_PAUSE };
	int n = 0;

	for (unsigned int i = 0; i < array_size(turn) && !w->wrong; i++) {
		if (!world_event(w, turn[i]))
			continue;
		if (++n > 200)
			wrong(w, "it does not become quiet");
		world_always(w);
		i = -1;
	}
	if (!w->wrong)
		world_check(w);
}

/* A host that speaks now is heard */
static const char *world_hears(const struct world *start, ifindex_t port)
{
	struct world w = *start;
	bool deaf = w.gateway || w.unmapped || w.route == ROUTE_STICKY || w.stopping;

	/* its row is there and nothing changes, the MAC of a peer has none on the device */
	/* a sticky copy in a VLAN in which nobody has the MAC does not move */
	deaf |= w.k.filtering && w.k.there[1] && w.k.row[1].sticky && w.obj[1].state == ZFDB_NONE;
	deaf |= w.refused && remote(&w);

	if (w.k.left[port])
		world_event(&w, E_LEAVE_A + port - PORT_A);
	if (w.k.down[port])
		world_event(&w, E_LINK_A + port - PORT_A);
	world_event(&w, E_HOST_A + port - PORT_A);
	settle(&w);
	if (!w.wrong && !deaf && (!w.local || w.port != port))
		wrong(&w, "a host spoke and was not heard");
	return w.overrun ? "the lists are too short" : w.wrong;
}

/*
 * What of a world counts for what comes, in few bytes. The ports are alike:
 * each gets its number where it is named first, so worlds that differ only
 * in the names of ports are one.
 */
struct packed {
	uint8_t byte[400];
	unsigned int n;
	uint8_t label[4];
	uint8_t labels;
};

static void pack(struct packed *p, unsigned int value)
{
	assert(p->n < sizeof(p->byte));
	p->byte[p->n++] = value;
}

static void pack_port(struct packed *p, ifindex_t port)
{
	if (port && port <= PORT_C) {
		if (!p->label[port])
			p->label[port] = ++p->labels;
		port = p->label[port];
	}
	pack(p, port);
}

#define BITS(a, b, c, d) ((a) | (b) << 1 | (c) << 2 | (d) << 3)

static void pack_row(struct packed *p, const struct zfdb_br_row *row)
{
	pack_port(p, row->port);
	pack(p, row->state | BITS(row->sticky, row->extern_learn, row->watched, row->inactive)
				     << 4);
}

static void pack_wish(struct packed *p, const struct zfdb_br_wish *wish)
{
	pack(p, wish->want | BITS(wish->sticky, wish->inactive, wish->host_gone, wish->unread)
				     << 4);
	pack_port(p, wish->port);
}

/* A place that does not hold is as good as none: how often a port entered does not count */
static void pack_place(struct packed *p, const struct world *w, const struct zfdb_br_place *place)
{
	pack_port(p, place->port && place_holds((void *)w, place) ? place->port : 0);
}

static void pack_obj(struct packed *p, const struct world *w, const struct zfdb_br_obj *obj)
{
	pack(p, obj->state | BITS(obj->changed, obj->asleep, obj->read_again, obj->pause > 0) << 4);
	if (obj->state == ZFDB_NONE)
		return;
	if (obj->state == ZFDB_OUT || obj->pause)
		pack_wish(p, &obj->sent);
	pack(p, BITS(obj->next_try > 0, obj->service == w->service, obj->sent.unread,
		     w->wrote_in[obj - w->obj] == w->service));
	pack(p, obj->own.port);
	pack(p, obj->before[0].port | obj->before[1].port << 4);
	pack_place(p, w, &obj->unlearn);
	pack_place(p, w, &obj->unlearn_out);
	pack(p, obj->told.what | BITS(obj->told.sticky, obj->told.inactive, false, false) << 4);
	pack_port(p, obj->told.port);
	pack_place(p, w, &obj->told.at);
	if (obj->pause)
		pack_place(p, w, &obj->sent.at);
}

static void pack_world(struct packed *p, const struct world *w)
{
	uint8_t rest[4] = {};
	unsigned int n_rest = 0;

	pack(p, BITS(w->local, w->inactive, w->filtering, w->router) |
			BITS(w->refused, w->gateway, w->stopping, w->stopped) << 4);
	pack(p, BITS(w->read_fails, w->k.unread, w->k.lost, w->k.hushed) | w->gap << 6 |
			w->no_group << 7);
	pack(p, w->reads << 1 | w->read_due);
	pack(p, BITS(dev_is_due(w, 0), dev_is_due(w, 1), w->k_dev[0], w->k_dev[1]));
	pack(p, BITS(w->nobody, w->dev[0], w->dev[1], false) |
			BITS(w->host_fresh, w->k.refuse > 0, w->k.filtering, false) << 4);
	pack(p, w->speaker[0] | w->speaker[1] << 4);
	pack(p, w->lose | (w->route < ROUTE_A ? w->route : ROUTE_A) << 4);
	pack_port(p, w->route < ROUTE_A ? 0 : w->route - ROUTE_A + PORT_A);
	pack_port(p, w->port);
	for (int key = 0; key < 2; key++) {
		pack(p, BITS(w->k.there[key], w->fib.is_static[key], w->fib.dev[key],
			     w->fib.dev_sticky[key]));
		pack_port(p, w->fib.row[key]);
		if (w->k.there[key])
			pack_row(p, &w->k.row[key]);
		pack_obj(p, w, &w->obj[key]);
	}
	pack(p, w->n_work << 4 | w->n_item);
	for (int i = 0; i < w->n_work; i++) {
		const struct work *work = &w->work[i];

		pack(p, work->kind | work->vlan << 2 | work->forgotten << 3 |
				BITS(work->key, work->stop, work->op.local_goes, work->on) << 4);
		if (work->kind != W_OPERATION)
			continue;
		pack_wish(p, &work->op.wish);
		pack(p, work->op.own);
		pack(p, work->op.before[0] | work->op.before[1] << 4);
		pack(p, work->op.vxlan[0]);
		pack_port(p, work->op.unlearn);
		pack_port(p, work->op.access);
	}
	for (int i = 0; i < w->n_item; i++) {
		const struct item *item = &w->item[i];

		pack(p, item->kind | BITS(item->fresh, item->on, item->left, item->down) << 4);
		if (item->kind == I_ANSWER) {
			pack(p, item->result.outcome | BITS(item->key, item->result.unlearn_again,
							    item->result.err == ENOMEM,
							    item->forgotten)
							       << 4);
			pack(p, item->result.inactive);
			continue;
		}
		pack(p, BITS(item->msg.vlan, item->msg.gone, item->msg.own, item->key));
		pack_row(p, &item->msg.row);
	}
	/* how each port is, the ones that are named nowhere in the order of that */
	for (int port = PORT_A; port <= PORT_C; port++) {
		uint8_t how = BITS(w->k.down[port], w->k.left[port], w->down[port], w->left[port]);
		unsigned int at = n_rest;

		if (p->label[port]) {
			p->byte[p->n + p->label[port] - 1] = how;
			continue;
		}
		for (; at && rest[at - 1] > how; at--)
			rest[at] = rest[at - 1];
		rest[at] = how;
		n_rest++;
	}
	memcpy(&p->byte[p->n + p->labels], rest, n_rest);
	p->n += 3;
}

/*
 * The worlds that were seen: a hash, and with how many events from outside
 * left. Behind the last of its events from inside: how many operations of
 * each key they can send at most.
 */
#define SEEN_BITS 23
struct seen {
	uint64_t hash : 50;
	/* + 1, 0: the place is free */
	uint64_t left : 4;
	uint64_t open : 1;
	uint64_t after_quiet : 1;
	uint64_t sends0 : 4;
	uint64_t sends1 : 4;
};
static struct seen *seen;
static unsigned long n_seen;

/*
 * Each bit of x changes about half of the bits of the result. With less, two
 * worlds that differ in two places can have one hash, and the walk ends at the
 * second. The counts of the walks are the same with any seed.
 */
static uint64_t seen_mix(uint64_t x)
{
	x ^= x >> 33;
	x *= 0xff51afd7ed558ccdULL;
	x ^= x >> 33;
	x *= 0xc4ceb9fe1a85ec53ULL;
	return x ^ x >> 33;
}

static uint64_t seen_seed = 0x9e3779b97f4a7c15ULL;

static struct seen *seen_find(const struct world *w)
{
	struct packed p = {};
	uint64_t hash = seen_seed, part;
	unsigned long slot;

	pack_world(&p, w);
	for (unsigned int i = 0; i < p.n; i += 8) {
		memcpy(&part, &p.byte[i], 8);
		hash = seen_mix(hash ^ part);
	}
	hash = seen_mix(hash ^ p.n);
	slot = hash >> (64 - SEEN_BITS);
	hash &= (1ULL << 50) - 1;
	for (;; slot = (slot + 1) % (1UL << SEEN_BITS)) {
		if (!seen[slot].left)
			break;
		if (seen[slot].hash == hash)
			return &seen[slot];
	}
	assert(++n_seen < (1UL << SEEN_BITS) / 4 * 3);
	seen[slot].hash = hash;
	return &seen[slot];
}

#define PATH 160
static int path[PATH];
static uint64_t walk_events;
static const char *walk_wrong;
static unsigned int walk_sends;
static int path_len;

static struct seen walk(const struct world *w, int depth, int outside, bool after_quiet)
{
	struct seen *at = seen_find(w);
	struct world next;
	bool is_quiet = true;

	if (at->left > outside) {
		/* the same with nothing from outside between */
		if (at->open && at->left == outside + 1)
			walk_wrong = "it does not become quiet";
		at->after_quiet |= after_quiet;
		if (after_quiet && !at->open && MAX(at->sends0, at->sends1) > walk_sends)
			walk_sends = MAX(at->sends0, at->sends1);
		return *at;
	}
	at->left = outside + 1;
	at->open = 1;
	at->after_quiet |= after_quiet;
	if (depth == PATH)
		walk_wrong = "the path is too long";

	for (int event = 0; event < E_ROUTE_NONE && !walk_wrong; event++) {
		struct seen got;

		next = *w;
		if (!world_event(&next, event))
			continue;
		is_quiet = false;
		path[depth] = event;
		world_always(&next);
		walk_wrong = next.overrun ? "the lists are too short" : next.wrong;
		if (walk_wrong)
			break;
		got = walk(&next, depth + 1, outside, false);
		at->sends0 = MAX(at->sends0, MIN(15, got.sends0 + next.sent[0]));
		at->sends1 = MAX(at->sends1, MIN(15, got.sends1 + next.sent[1]));
	}
	if (is_quiet && !walk_wrong) {
		next = *w;
		world_check(&next);
		walk_wrong = next.wrong;
		for (int port = PORT_A; port <= PORT_C && !walk_wrong; port++)
			if (walk_events & 1ULL << (E_HOST_A + port - PORT_A))
				walk_wrong = world_hears(w, port);
		path[depth] = E_MAX;
	}
	for (int event = E_ROUTE_NONE; event < E_MAX && outside && !walk_wrong; event++) {
		if (!(walk_events & 1ULL << event))
			continue;
		next = *w;
		if (!world_event(&next, event))
			continue;
		path[depth] = event;
		walk_wrong = next.overrun ? "the lists are too short" : next.wrong;
		if (!walk_wrong)
			walk(&next, depth + 1, outside - 1, is_quiet);
	}
	if (walk_wrong && !path_len)
		path_len = depth + 1;
	at->open = 0;
	if (at->after_quiet && MAX(at->sends0, at->sends1) > walk_sends)
		walk_sends = MAX(at->sends0, at->sends1);
	return *at;
}

#define EVENT(e) (1ULL << (e))
#define PORTS(e) (EVENT(e) | EVENT((e) + 1) | EVENT((e) + 2))
/* in each walk */
#define EVENTS (EVENT(E_ROUTE_NONE) | EVENT(E_ROUTE_REMOTE) | EVENT(E_ROUTE_A) | EVENT(E_HOST_A))

static const struct walk_of {
	const char *name;
	uint64_t events;
	/* so many events from outside, in every order with those from inside */
	int outside;
	bool copies;
	unsigned long states;
	/* and what was before: one more than the event, 0 ends it */
	int first[16];
} walks[] = {
	{ "all: three segments, a host and a flush",
	  EVENTS | PORTS(E_ROUTE_A) | PORTS(E_HOST_A) | EVENT(E_AGE) | EVENT(E_FLUSH), 6, false,
	  1247523 },
	{ "all: a port that goes down or leaves the bridge",
	  EVENTS | PORTS(E_HOST_A) | EVENT(E_LINK_A) | EVENT(E_LEAVE_A) | EVENT(E_FLUSH) |
		  EVENT(E_AGE),
	  6, false, 3681788 },
	{ "all: a segment without its port, and without a group",
	  EVENTS | EVENT(E_LINK_A) | EVENT(E_LEAVE_A) | EVENT(E_GROUP) | EVENT(E_REFUSED), 6,
	  false, 1025022 },
	{ "all: a gateway and the stop",
	  EVENTS | EVENT(E_GATEWAY) | EVENT(E_NO_MEMORY) | EVENT(E_REFUSED) | EVENT(E_STOP), 6,
	  false, 507008 },
	{ "all: the MAC of a router, a sticky one and the stop",
	  EVENTS | EVENT(E_ROUTE_STICKY) | EVENT(E_AGE) | EVENT(E_ROUTER) | EVENT(E_NO_MEMORY) |
		  EVENT(E_REFUSED) | EVENT(E_STOP),
	  6, false, 1749038 },
	{ "all: answers that do not come",
	  EVENTS | EVENT(E_ROUTE_STICKY) | EVENT(E_HOST_B) | EVENT(E_FLUSH) | EVENT(E_ROUTER) |
		  EVENT(E_LOST) | EVENT(E_LOST_DONE),
	  6, false, 3164062 },
	{ "all: bgpd is away, a VNI without a VLAN, a restart",
	  EVENTS | EVENT(E_AGE) | EVENT(E_BGPD) | EVENT(E_UNMAP) | EVENT(E_RESTART), 5, false,
	  71369 },
	{ "all: an instance that serves again, and a read that is refused",
	  EVENTS | EVENT(E_AGE) | EVENT(E_SERVE) | EVENT(E_READ_FAILS) | EVENT(E_NO_MEMORY) |
		  EVENT(E_BGPD),
	  5, false, 680599 },
	/* an answer was lost, and the next try is behind the pause when all of that comes */
	{ "all: the same while an operation waits for its next try",
	  EVENTS | EVENT(E_SERVE) | EVENT(E_READ_FAILS) | EVENT(E_NO_MEMORY),
	  5,
	  false,
	  1972114,
	  { E_ROUTE_B + 1, E_SEND + 1, E_WORK + 1, E_READ_ONE + 1, E_READ_ONE + 1, E_ROUTE_A + 1,
	    E_LOST + 1, E_SEND + 1, E_WORK + 1, E_READ_ONE + 1, E_HOST_A + 1, E_READ_ONE + 1 } },
	/* two keys of the MAC, and copies */
	{ "all: filtering, a refresh and the stop",
	  EVENTS | EVENT(E_ROUTE_STICKY) | EVENT(E_AGE) | EVENT(E_FLUSH) | EVENT(E_FILTER) |
		  EVENT(E_REFRESH) | EVENT(E_NO_MEMORY) | EVENT(E_STOP),
	  5, true, 2816741 },
};

static bool walk_all(const struct walk_of *of)
{
	struct world w = { .k.copies = of->copies, .service = 1 };

	seen = calloc(1UL << SEEN_BITS, sizeof(*seen));
	assert(seen);
	n_seen = 0;
	walk_events = of->events;
	walk_wrong = NULL;
	walk_sends = 0;
	path_len = 0;
	for (int i = 0; of->first[i]; i++)
		assert(world_event(&w, of->first[i] - 1));
	walk(&w, 0, of->outside, false);
	free(seen);
	return !walk_wrong;
}

/* ---- the orders that are written down ---- */

/* the event, and then all is read and sent */
#define DONE(e) (E_MAX + (e))

static const char *run_events_in(struct world *end, const int *events, int n)
{
	struct world w = { .service = 1 };
	uint64_t used = 0;

	for (int i = 0; i < n; i++)
		used |= 1ULL << (events[i] % E_MAX);
	w.k.copies = used & 1ULL << E_FILTER;
	for (int i = 0; i < n && !w.wrong; i++) {
		if (!world_event(&w, events[i] % E_MAX))
			return "an event of the list cannot be";
		world_always(&w);
		if (events[i] >= E_MAX)
			settle(&w);
	}
	if (!w.wrong)
		settle(&w);
	*end = w;
	if (w.overrun)
		return "the lists are too short";
	for (int port = PORT_A; port <= PORT_C && !w.wrong; port++)
		w.wrong = world_hears(&w, port);
	return w.wrong;
}

static const char *run_events(const int *events, int n)
{
	struct world end;

	return run_events_in(&end, events, n);
}

/* The row of a host that ended goes at once, one that zebra has not read yet is let go */
static const char *check_ends(void)
{
	static const int gone[] = { DONE(E_ROUTE_A), DONE(E_ROUTE_NONE) };
	static const int gone_later[] = {
		DONE(E_ROUTE_A),      DONE(E_SERVE),   DONE(E_ROUTE_A),
		DONE(E_ROUTE_REMOTE), DONE(E_ROUTE_A), DONE(E_ROUTE_NONE)
	};
	static const int silent[] = { DONE(E_ROUTE_A), DONE(E_SERVE) };
	/* and no answer comes */
	static const int flushed[] = { DONE(E_HOST_A), E_FLUSH, DONE(E_LOST) };
	struct world w;
	const char *why = run_events_in(&w, gone, array_size(gone));

	if (!why && w.k.there[0])
		why = "a host that ended has a row";
	if (!why)
		why = run_events_in(&w, gone_later, array_size(gone_later));
	if (!why && w.k.there[0])
		why = "a host that ended has a row";
	if (!why)
		why = run_events_in(&w, silent, array_size(silent));
	if (!why && (!w.k.there[0] || w.k.row[0].state != DYN || !w.local))
		why = "a silent host was not found again";
	if (!why)
		why = run_events_in(&w, flushed, array_size(flushed));
	if (!why && w.k.there[0])
		why = "a flushed host has a row";
	return why;
}

static const struct {
	const char *name;
	enum fault fault;
	/* what the check says of the fault */
	const char *why;
	int events[40];
	int n;
} orders[] = {
#define ORDER(name_, fault_, why_, ...)                                                           \
	{ .name = name_,                                                                          \
	  .fault = fault_,                                                                        \
	  .why = why_,                                                                            \
	  .events = { __VA_ARGS__ },                                                              \
	  .n = array_size(((int[]){ __VA_ARGS__ })) }
	ORDER("the MAC of a router alone", FAULT_ONE_INSTANCE_ALONE,
	      "the MAC of a router has no row", DONE(E_ROUTER)),
	ORDER("a host with the MAC of a router", FAULT_ROUTER_FIRST,
	      "a host is known and has no row on its port", DONE(E_ROUTER)),
	ORDER("a route to one segment and then to another", FAULT_ACCESS_FOLLOWS_THE_HOST,
	      "a peer's host has no static row on the port", DONE(E_ROUTE_A), DONE(E_ROUTE_B)),
	ORDER("the row of a host that a port does not take any more",
	      FAULT_NO_PLACE_IS_TRIED_AGAIN, "it does not become quiet", DONE(E_ROUTE_REMOTE),
	      E_HOST_A, E_READ_ONE, E_SEND, DONE(E_LINK_A)),
	ORDER("a host has its row back and there is no memory", FAULT_NO_MEMORY_ENDS_THE_HOST,
	      "a host ended for want of memory", E_ROUTE_REMOTE, E_SEND, E_HOST_A, E_WORK, E_WORK,
	      DONE(E_NO_MEMORY)),
	ORDER("a flushed port leaves", FAULT_PLACE_IS_THE_PORT,
	      "an operation names a port that is not in the bridge", DONE(E_HOST_A), E_FLUSH,
	      E_LEAVE_A),
	ORDER("a host's row that was put back, and a peer's route", FAULT_NO_BIT,
	      "zebra took its own write for a host", E_ROUTE_REMOTE, E_SEND, E_HOST_A, E_READ_ONE,
	      E_WORK, E_WORK, E_READ_ONE, E_SEND, DONE(E_ROUTE_B)),
	ORDER("a host speaks in front of the write that has it as silent", FAULT_INACTIVE_IS_KEPT,
	      "a host is active and the kernel has it as silent", E_ROUTE_REMOTE, E_SEND, E_WORK,
	      E_WORK, E_READ_ONE, E_ROUTE_NONE, E_SEND, E_WORK, E_WORK, E_READ_ONE, E_ROUTE_REMOTE,
	      E_SEND, E_ROUTE_A, E_SEND, E_WORK, E_WORK, E_WORK, E_READ_ONE, E_HOST_A, E_READ_ONE,
	      E_WORK, E_READ_ONE, E_READ_ONE, E_SEND, E_WORK, E_WORK, DONE(E_READ_ONE)),
	ORDER("a read is older than the peer's route", FAULT_READ_COUNTS,
	      "an old row of a read claims the peer's MAC", DONE(E_ROUTE_A), E_ROUTE_NONE,
	      DONE(E_ROUTE_REMOTE)),
	ORDER("a host moves and its old row ends", FAULT_DELETE_COUNTS_ON_ANY_PORT,
	      "the end of a row on another port ended a MAC", DONE(E_HOST_A), E_ROUTE_B,
	      DONE(E_AGE)),
	ORDER("a delete arrives while a write is out", FAULT_DELETE_COUNTS_WHILE_OUT,
	      "zebra's own delete ended a MAC", DONE(E_ROUTE_A), DONE(E_FLUSH)),
	ORDER("a sticky route becomes one that is not", FAULT_STICKY_IS_KEPT,
	      "a remote FIB has another destination", DONE(E_ROUTE_STICKY), DONE(E_ROUTE_REMOTE)),
	ORDER("a row that is refused and tried again", FAULT_AGAIN_IS_TOLD,
	      "a remote FIB is told what it was told", E_ROUTE_REMOTE, DONE(E_NO_MEMORY)),
	ORDER("the row of the old VLAN goes", FAULT_OLD_PLACE_NAMES_THE_NEW,
	      "a remote FIB has a row at the old place", DONE(E_ROUTE_REMOTE), DONE(E_FILTER),
	      DONE(E_FILTER)),
	ORDER("the late end of the old VLAN and the destination of the new one",
	      FAULT_SHARED_ROW_DELETED, "a remote FIB has another destination",
	      DONE(E_ROUTE_REMOTE), DONE(E_FILTER), DONE(E_FILTER)),
	ORDER("back in the VLAN while its row is on its way", FAULT_NOT_TOLD_AGAIN,
	      "a remote FIB has another destination", DONE(E_FILTER), DONE(E_ROUTE_REMOTE),
	      E_ROUTE_STICKY, E_SEND, E_FILTER, E_READ_ONE, E_SEND, DONE(E_FILTER)),
	ORDER("another mark, and another key that tells of it", FAULT_MARK_OF_ANOTHER,
	      "a remote FIB has another destination", DONE(E_FILTER), DONE(E_ROUTE_STICKY),
	      E_FILTER, E_READ_ONE, DONE(E_ROUTE_REMOTE)),
	ORDER("a destination, and the bridge begins to filter", FAULT_SWITCH_SAYS_NOTHING,
	      "a remote FIB has another destination", DONE(E_ROUTE_REMOTE), E_ROUTE_NONE,
	      DONE(E_FILTER)),
	ORDER("the segment of a flushed port", FAULT_UNLEARNED_IS_ADDED,
	      "a remote FIB has the port that was unlearned", DONE(E_ROUTE_A), DONE(E_GATEWAY)),
	ORDER("a route while an operation is out", FAULT_KICK_DROPS_THE_REQUEST,
	      "two operations of a key are out", E_ROUTE_REMOTE, E_SEND, DONE(E_ROUTE_NONE)),
	ORDER("a route that is withdrawn", FAULT_NET_ENDS, "a remote FIB has another destination",
	      DONE(E_ROUTE_REMOTE)),
	ORDER("a host with the MAC of a router goes", FAULT_ROUTER_KEEPS_NOTHING,
	      "the MAC of a router has no row", DONE(E_HOST_A), DONE(E_ROUTER), DONE(E_AGE)),
	ORDER("a host behind a route that comes and goes", FAULT_NOT_READ_AGAIN,
	      "a host that the kernel has is not known", DONE(E_HOST_A), E_ROUTE_REMOTE,
	      DONE(E_ROUTE_NONE)),
	ORDER("a message in front of an answer", FAULT_ANSWER_FIRST,
	      "zebra's own delete ended a MAC", DONE(E_HOST_A), E_FLUSH, E_ROUTE_A, E_SEND, E_WORK),
	ORDER("a write without a VLAN takes the row of a host in one",
	      FAULT_VLAN0_OPENS_ITSELF_ALONE, "zebra's own delete ended a MAC", DONE(E_ROUTE_A),
	      E_FLUSH, E_SEND, E_FILTER, E_WORK),
	ORDER("a key without a VLAN sleeps", FAULT_VLAN0_IS_SENT,
	      "an operation without a VLAN while the bridge filters", DONE(E_ROUTE_REMOTE),
	      DONE(E_FILTER)),
	ORDER("the old VLAN of a remote MAC", FAULT_OLD_PLACE_ASKS_THE_NEW,
	      "a remote FIB has a row at the old place", DONE(E_ROUTE_REMOTE), DONE(E_FILTER),
	      DONE(E_FILTER)),
	ORDER("a late delete without a VLAN and the look in one", FAULT_OVERLAP_GOES_TOGETHER,
	      "a remote MAC has no such row on the VXLAN port", DONE(E_ROUTE_REMOTE), E_ROUTE_NONE,
	      E_SEND, E_FILTER, E_ROUTE_REMOTE, E_READ_ONE),
	ORDER("a silent host and a switch of the filtering", FAULT_PLAIN_HOST_NOT_KICKED,
	      "a host is known and has no row on its port", DONE(E_HOST_A), DONE(E_FILTER)),
	ORDER("a static row behind a restart", FAULT_LONE_ROW_KICKS_NOBODY,
	      "a host's row does not age", DONE(E_ROUTE_A), DONE(E_RESTART)),
	ORDER("bgpd is away", FAULT_BGPD_AWAY, "a remote MAC has no such row on the VXLAN port",
	      DONE(E_ROUTE_REMOTE), DONE(E_BGPD)),
	ORDER("a VNI without a VLAN", FAULT_UNMAPPED_HAS_A_KEY, "a row of zebra that nobody wants",
	      DONE(E_ROUTE_REMOTE), DONE(E_UNMAP)),
	ORDER("the stop with the host of a segment", FAULT_STOP_WANTS_NONE,
	      "the stop took a host's row", DONE(E_ROUTE_A), DONE(E_STOP)),
	ORDER("the tables go in front of the last sending", FAULT_STOP_COMES_LATE,
	      "the stop took a host's row", DONE(E_ROUTE_A), DONE(E_STOP)),
	ORDER("the stop with a key without a VLAN", FAULT_STOP_SENDS_VLAN0,
	      "an operation without a VLAN while the bridge filters", DONE(E_ROUTE_REMOTE),
	      DONE(E_FILTER), DONE(E_STOP)),
	ORDER("the port of a segment leaves the bridge", FAULT_PLACE_ASKS_THE_LINK_ALONE,
	      "a remote MAC has no such row on the VXLAN port", DONE(E_ROUTE_A), DONE(E_LEAVE_A)),
	ORDER("the port of a segment has no link", FAULT_PLACE_NEEDS_A_SWITCH,
	      "a remote MAC has no such row on the VXLAN port", DONE(E_ROUTE_A), DONE(E_LINK_A)),
	ORDER("a host here, and no port and no group", FAULT_ACTIVE_WITHOUT_A_GROUP,
	      "a MAC is active and has no port here", DONE(E_ROUTE_A), DONE(E_HOST_A),
	      DONE(E_GROUP), DONE(E_LINK_A)),
	ORDER("a host here, and the port leaves the bridge", FAULT_ACTIVE_OUTSIDE_THE_BRIDGE,
	      "a MAC is active and has no port here", DONE(E_ROUTE_A), DONE(E_HOST_A),
	      DONE(E_LEAVE_A)),
	ORDER("a host here, no port, and then a peer has it too", FAULT_ACTIVE_BY_A_ROUTE,
	      "a MAC is active and has no port here", E_ROUTE_REMOTE, E_SEND, E_HOST_A, E_READ_ONE,
	      E_WORK, E_WORK, E_LINK_A, E_READ_ONE, E_READ_ONE, E_ROUTE_A),
	ORDER("the port of a segment is back", FAULT_DEVICES_ROW_STAYS,
	      "the device has another row than the one that is wanted", DONE(E_ROUTE_A),
	      DONE(E_LINK_A), DONE(E_LINK_A)),
	ORDER("the way back to the port", FAULT_DEVICES_ROW_GOES_FIRST,
	      "the bridge's row leads to a device that has none", DONE(E_ROUTE_A), DONE(E_LINK_A),
	      E_LINK_A, E_READ_ONE, E_SEND, E_WORK),
	ORDER("the way to the network", FAULT_BRIDGES_ROW_GOES_FIRST,
	      "the bridge's row leads to a device that has none", DONE(E_ROUTE_A), E_LINK_A,
	      E_READ_ONE, E_SEND, E_WORK),
	ORDER("a route goes while its row is on its way", FAULT_BRIDGES_ROW_IS_NOT_PASSED,
	      "the bridge's row leads to a device that has none", E_ROUTE_REMOTE, E_SEND,
	      E_ROUTE_NONE, E_SEND, E_WORK, E_WORK, E_WORK),
	ORDER("an instance serves again before its rows have their turn",
	      FAULT_WHAT_IS_LACKED_IS_GONE, "the row of a host that nobody has read was deleted",
	      DONE(E_ROUTE_A), DONE(E_SERVE)),
	ORDER("a peer's host comes and goes while the VLAN is read", FAULT_READ_IS_NOT_WAITED_FOR,
	      "the row of a host that nobody has read was deleted", DONE(E_ROUTE_A), E_SERVE,
	      E_ROUTE_A, E_SEND, E_WORK, E_READ_ONE, DONE(E_ROUTE_NONE)),
	ORDER("a peer's route comes before the VLAN is read", FAULT_PEER_SPEAKS_FOR_THE_HOST,
	      "a host that nobody has read was written as not active", DONE(E_ROUTE_A),
	      DONE(E_HOST_A), E_SERVE, DONE(E_ROUTE_A)),
	ORDER("the same behind the read, whose row came too early",
	      FAULT_SECOND_READ_IS_NOT_WAITED_FOR,
	      "the row of a host that nobody has read was deleted", DONE(E_ROUTE_A), E_SERVE,
	      E_ROUTE_A, E_BEGIN, E_WORK, E_READ_ONE, E_READ_ONE, E_SEND, DONE(E_ROUTE_NONE)),
	ORDER("the peer goes while the row is read once more", FAULT_READ_THAT_IS_ASKED_IS_ENDED,
	      "the row of a host that nobody has read was deleted", E_ROUTE_REMOTE, E_SEND, E_WORK,
	      E_WORK, E_READ_ONE, E_ROUTE_A, E_SEND, E_WORK, E_READ_ONE, E_READ_ONE, E_WORK,
	      E_SERVE, E_SEND, E_BEGIN, E_WORK, E_READ_ONE, E_READ_ONE, E_SEND, E_WORK, E_READ_ONE,
	      E_READ_ONE, E_WORK, E_READ_ONE, E_SEND, E_WORK, E_ROUTE_A, E_READ_ONE, E_SEND,
	      E_WORK, E_READ_ONE, E_READ_ONE, E_WORK, E_ROUTE_NONE, E_SEND, E_READ_ONE, E_WORK,
	      E_READ_ONE, E_WORK),
	ORDER("a wish is held by the pause of a service before", FAULT_HELD_IS_KNOWN,
	      "the row of a host that nobody has read was deleted", E_ROUTE_B, E_SEND, E_WORK,
	      E_READ_ONE, E_READ_ONE, E_ROUTE_A, E_LOST, E_SEND, E_WORK, E_READ_ONE, E_HOST_A,
	      E_READ_ONE, E_READ_FAILS, E_SERVE, E_ROUTE_A, E_SEND, E_BEGIN, E_WORK, E_READ_ONE,
	      E_ROUTE_NONE, E_SEND, E_WORK),
	ORDER("a row that is let go, and nothing is read any more", FAULT_LET_GO_IS_NOT_READ,
	      "a host spoke and was not heard", E_ROUTE_REMOTE, E_SEND, E_WORK, E_WORK, E_READ_ONE,
	      E_ROUTE_NONE, E_SEND, E_WORK, E_HOST_A, E_READ_ONE, E_WORK, E_READ_ONE, E_SEND,
	      E_WORK, E_HOST_B, E_READ_ONE, E_WORK, E_READ_ONE, E_HOST_A, E_LEAVE_A, E_SEND,
	      E_READ_ONE, E_READ_ONE, E_READ_ONE, E_WORK, E_READ_ONE, E_READ_ONE, E_SEND, E_WORK,
	      E_READ_ONE, E_SEND, E_WORK, E_READ_ONE),
	ORDER("the last peer of a segment goes", FAULT_ROWS_WITHOUT_A_GROUP,
	      "a row of zebra that nobody wants", DONE(E_ROUTE_A), DONE(E_LINK_A), DONE(E_GROUP)),
};

static const struct {
	enum fault fault;
	const char *(*all)(void);
	const char *why;
} planted[] = {
	{ FAULT_ONE_INSTANCE_ALONE, check_wishes, "another wish" },
	{ FAULT_ROUTER_FIRST, check_wishes, "another wish" },
	{ FAULT_FROZEN_HAS_ACCESS, check_wishes, "another wish" },
	{ FAULT_UNLEARN_IS_LOST, check_ends, "a flushed host has a row" },
	{ FAULT_NOTHING_IS_GONE, check_ends, "a host that ended has a row" },
	{ FAULT_WHAT_IS_LACKED_IS_GONE, check_ends,
	  "the row of a host that nobody has read was deleted" },
	{ FAULT_ACCESS_FOLLOWS_THE_HOST, check_operations, "a row is said to stand that does not" },
	{ FAULT_ACTIVE_STANDS, check_operations, "a row is said to stand that does not" },
	{ FAULT_INACTIVE_IS_KEPT, check_operations, "a row is said to stand that does not" },
	{ FAULT_BARE_ROW_IS_A_HOST, check_heard, "a row without the watch is a host's" },
	{ FAULT_NOT_ON_OWN_PORT_IS_NOT_KNOWN, check_operations,
	  "not known though each answer came" },
	{ FAULT_UNLEARN_HITS_ANY_PORT, check_operations, "the row of a host was deleted" },
	{ FAULT_ACTIVE_IS_AN_ECHO, check_heard, "the word of a host is an echo" },
	{ FAULT_INACTIVE_MOVES, check_heard, "a host where nobody has spoken" },
	{ FAULT_READ_MOVES_A_REMOTE_MAC, check_heard, "a read moves a remote MAC" },
	{ FAULT_READ_COUNTS, check_heard, "a read of an open key counts" },
	{ FAULT_DELETE_COUNTS_ON_ANY_PORT, check_heard, "the end of a row counts on another port" },
	{ FAULT_DELETE_COUNTS_WHILE_OUT, check_heard, "the end of a row counts for an open key" },
};

static bool found_as(const char *name, const char *why, const char *found)
{
	if (found && !strcmp(why, found))
		return true;
	printf("%s: its fault is found as: %s\n", name, found ? found : "nothing");
	return false;
}

static void test_faults(void)
{
	bool found[FAULT_MAX] = { [FAULT_NONE] = true };
	bool right = true, ok = true, all = true;

	for (unsigned int i = 0; i < array_size(orders); i++) {
		const char *why = run_events(orders[i].events, orders[i].n);

		if (why)
			printf("%s: %s\n", orders[i].name, why);
		right &= !why;
		fault = orders[i].fault;
		found[fault] = true;
		ok &= found_as(orders[i].name, orders[i].why,
			       run_events(orders[i].events, orders[i].n));
		fault = FAULT_NONE;
	}
	for (unsigned int i = 0; i < array_size(planted); i++) {
		fault = planted[i].fault;
		found[fault] = true;
		ok &= found_as("a function alone", planted[i].why, planted[i].all());
		fault = FAULT_NONE;
	}
	for (int i = 0; i < FAULT_MAX; i++)
		all &= found[i];
	check("orders: each that is written down", right);
	check("faults: each is found, by the check it is meant for", ok && all);
}

/*
 * The limit of a remote FIB: the mark changes while the operation of the old
 * key is out and the filtering goes off. An add takes no mark away, and only
 * the key that told of the sticky one would delete it first. Two switches
 * more change nothing about it.
 */
static void test_limit(void)
{
	/*
	 * A write at VLAN 0 moves the static row of the old VLAN to the VXLAN
	 * port. The key of that VLAN lets it go behind that: no row that ages
	 * may stay there
	 */
	static const int moved[] = {
		E_ROUTE_A,  E_FILTER,	E_READ_ONE,   E_SEND,	      E_WORK,
		E_WORK,	    E_READ_ONE, E_READ_ONE,   E_ROUTE_REMOTE, E_FILTER,
		E_READ_ONE, E_SEND,	E_ROUTE_NONE, E_FILTER,
	};
	static const int events[] = {
		DONE(E_ROUTE_STICKY), E_FILTER, E_READ_ONE, E_SEND,	E_ROUTE_REMOTE, E_FILTER,
		E_READ_ONE,	      E_SEND,	E_FILTER,   E_READ_ONE, E_FILTER,
	};
	const char *why = run_events(events, array_size(events));

	if (why)
		printf("%s\n", why);
	check("a mark that changes in the moment of a switch, and two switches more", !why);
	why = run_events(moved, array_size(moved));
	if (why)
		printf("%s\n", why);
	check("a static row that a write without a VLAN moved to the VXLAN port", !why);
}

static void test_overlap(void)
{
	struct zfdb_key a = { .ifindex = 7, .incarnation = 1, .vlan = 10 }, b = a;
	bool ok = zfdb_br_keys_overlap(&a, &b);

	b.vlan = 20;
	ok &= !zfdb_br_keys_overlap(&a, &b);
	b.vlan = 0;
	ok &= zfdb_br_keys_overlap(&a, &b) && zfdb_br_keys_overlap(&b, &a);
	b.mac.octet[5] = 1;
	ok &= !zfdb_br_keys_overlap(&a, &b);
	/* the kernel knows an index alone: a bridge can have that of the one before */
	b = a;
	b.incarnation = 2;
	ok &= zfdb_br_keys_overlap(&a, &b);
	check("operation: one without a VLAN meets those of its MAC in every VLAN", ok);
}

/* ---- the table of the rows ---- */

/* What the table asks for, in words, and what it is told */
static char asked[256];
static struct zfdb_br_event tab_send;
static uint32_t tab_request;
static bool tab_keep;
static unsigned int tab_keep_asked;
static int64_t tab_now;

static void ask(const char *what, const struct zfdb_key *key, int more)
{
	size_t len = strlen(asked);

	snprintfrr(asked + len, sizeof(asked) - len, "%s %u/%u %d, ", what, key->vlan,
		   key->mac.octet[5], more);
}

static bool asked_is(const char *what)
{
	bool same = !strcmp(asked, what);

	if (!same)
		printf("\"%s\", wanted \"%s\"\n", asked, what);
	asked[0] = '\0';
	return same;
}

static int64_t tab_call_now(void *arg)
{
	return tab_now;
}

static bool tab_call_lives(void *arg, ifindex_t ifindex, int64_t incarnation)
{
	return incarnation == 1;
}

static void tab_call_forget(void *arg, uint32_t request)
{
}

/* the table has asked to be sent */
static bool tab_woken;

static void tab_call_wake(void *arg)
{
	tab_woken = true;
}

static void tab_call_wake_at(void *arg, int64_t when)
{
}

static void tab_call_wish(void *arg, const struct zfdb_key *key, const struct zfdb_br_obj *obj,
			  struct zfdb_br_event *ev)
{
	ev->wish = tab_send.wish;
	ev->asleep = tab_send.asleep;
}

/* the stay of each port in the bridge */
static uint32_t tab_entered;

static bool tab_call_holds(void *arg, const struct zfdb_key *key, const struct zfdb_br_place *place)
{
	return place->entered == tab_entered;
}

static void tab_call_last_words(void *arg, const struct zfdb_key *key,
				const struct zfdb_br_told *told, bool shared)
{
	ask(shared ? "ended, shared" : "ended", key, told->port);
}

/* the words that went with the last operation about the row of the device: +1 told, -1 taken back */
static int tab_device_words;
/* how many entries hold group 7, and whether there was none while one took over */
static int tab_held;
static bool tab_let_go;

static void tab_call_names(void *arg, uint32_t now, uint32_t was)
{
	tab_held += (now == 7) - (was == 7);
	tab_let_go |= !tab_held;
}

static uint32_t tab_call_send(void *arg, const struct zfdb_key *key, struct zfdb_br_do *todo)
{
	tab_device_words = 0;
	for (unsigned int i = 0; i < todo->n_say; i++)
		if (todo->say[i].device)
			tab_device_words += todo->say[i].install ? 1 : -1;
	ask("send", key, todo->op.unlearn);
	return ++tab_request;
}

static bool tab_call_keep(void *arg, const struct zfdb_key *key)
{
	tab_keep_asked++;
	return tab_keep;
}

static void tab_call_read(void *arg, const struct zfdb_key *key)
{
	ask("read", key, 0);
}

static void tab_call_host_ends(void *arg, const struct zfdb_key *key, ifindex_t port)
{
	ask("ends", key, port);
	/* as zebra's tables do it */
	zfdb_br_table_kick(arg, key, 0, false);
}

static void tab_call_refused(void *arg, const struct zfdb_key *key,
			     const struct zfdb_br_wish *wish, int err)
{
	ask("refused", key, err);
}

/* somebody waits for the rows that have to go */
static bool tab_unlearned;

static void tab_call_unlearned(void *arg, const struct zfdb_br_place *place, vlanid_t vlan)
{
	const struct zfdb_key key = { .vlan = vlan };

	if (tab_unlearned)
		ask("unlearned", &key, place->port);
}

static const struct zfdb_br_calls tab_calls = {
	.now = tab_call_now,
	.device_lives = tab_call_lives,
	.forget = tab_call_forget,
	.wake = tab_call_wake,
	.wake_at = tab_call_wake_at,
	.holds = tab_call_holds,
	.wish = tab_call_wish,
	.send = tab_call_send,
	.keep = tab_call_keep,
	.read = tab_call_read,
	.host_ends = tab_call_host_ends,
	.refused = tab_call_refused,
	.last_words = tab_call_last_words,
	.names = tab_call_names,
	.unlearned = tab_call_unlearned,
};

/* How many rows of a VLAN have to go from a port: whoever waits for the last one is told */
static void test_table_owed(void)
{
	const struct zfdb_br_result no_row = { .outcome = ZFDB_BR_NO_ROW },
				    lost = { .outcome = ZFDB_BR_NOT_KNOWN, .unlearn_again = true };
	const struct zfdb_br_place port_a = { .port = PORT_A, .entered = 1 },
				   later = { .port = PORT_A, .entered = 2 },
				   port_b = { .port = PORT_B, .entered = 1 };
	struct zfdb_key a = { .ifindex = BRIDGE, .incarnation = 1, .vlan = 10 }, b, c;
	struct zfdb_table table;
	uint32_t first;
	bool ok;

	a.mac.octet[5] = 1;
	b = a;
	b.mac.octet[5] = 2;
	c = a;
	c.vlan = 11;
	tab_send = (struct zfdb_br_event){};
	tab_entered = 1;
	tab_unlearned = true;
	asked[0] = '\0';
	zfdb_br_table_init(&table, &tab_calls, &table);
	first = tab_request;
	zfdb_br_table_kick(&table, &a, &port_a, false);
	zfdb_br_table_kick(&table, &a, &port_a, false);
	zfdb_br_table_kick(&table, &b, &port_a, false);
	zfdb_br_table_kick(&table, &c, &port_a, false);
	ok = zfdb_br_table_owed(&table, &port_a, 10) == 2 &&
	     zfdb_br_table_owed(&table, &port_a, 11) == 1 &&
	     !zfdb_br_table_owed(&table, &later, 10) && !zfdb_br_table_owed(&table, &port_b, 10);
	/* one that is out counts, also beside a second one of its key */
	zfdb_table_send_due(&table);
	ok &= asked_is("send 10/1 1, send 10/2 1, send 11/1 1, ");
	zfdb_br_table_kick(&table, &a, &port_a, false);
	ok &= zfdb_br_table_owed(&table, &port_a, 10) == 3;
	zfdb_br_table_answer(&table, &b, first + 2, &no_row);
	ok &= zfdb_br_table_owed(&table, &port_a, 10) == 2 && asked_is("");
	/* the answer to the first is not the end of the second, and a lost one is no answer */
	zfdb_br_table_answer(&table, &a, first + 1, &no_row);
	ok &= zfdb_br_table_owed(&table, &port_a, 10) == 1 && asked_is("");
	zfdb_table_send_due(&table);
	zfdb_br_table_answer(&table, &a, first + 4, &lost);
	ok &= zfdb_br_table_owed(&table, &port_a, 10) == 1 && asked_is("send 10/1 1, ");
	tab_now += ZFDB_PAUSE_MAX;
	zfdb_table_turn(&table);
	ok &= asked_is("send 10/1 1, ");
	zfdb_br_table_answer(&table, &a, first + 5, &no_row);
	ok &= !zfdb_br_table_owed(&table, &port_a, 10) && asked_is("unlearned 10/0 1, ");
	check("table: the rows that have to go from a port are counted", ok);

	/* the port has left the bridge, or the bridge ends: its rows went with it */
	zfdb_br_table_kick(&table, &a, &port_b, false);
	tab_entered = 2;
	zfdb_table_send_due(&table);
	ok = asked_is("unlearned 10/0 2, send 10/1 0, ") &&
	     !zfdb_br_table_owed(&table, &port_b, 10) && zfdb_br_table_owed(&table, &port_a, 11);
	zfdb_table_device_ended(&table, BRIDGE, 1);
	ok &= asked_is("unlearned 11/0 1, ") && !zfdb_br_table_owed(&table, &port_a, 11);
	/* and at zebra's end nobody is told */
	b.incarnation = 1;
	zfdb_br_table_kick(&table, &b, &later, false);
	zfdb_table_fini(&table);
	ok &= asked_is("");
	check("table: and they end with the port's stay and with the bridge", ok);
	tab_entered = 0;
	tab_unlearned = false;
}

static void test_table(void)
{
	const struct zfdb_br_result stands = { .outcome = ZFDB_BR_STANDS },
				    no_row = { .outcome = ZFDB_BR_NO_ROW },
				    refused = { .outcome = ZFDB_BR_REFUSED, .err = ENOSPC },
				    no_place = { .outcome = ZFDB_BR_NO_PLACE, .err = EPERM };
	const struct zfdb_br_place port_a = { .port = PORT_A };
	struct zfdb_key a = { .ifindex = BRIDGE, .incarnation = 1, .vlan = 10 }, b, zero;
	struct zfdb_br_known known;
	struct zfdb_table table;
	bool ok = true;

	a.mac.octet[5] = 1;
	b = a;
	b.mac.octet[5] = 2;
	zero = a;
	zero.vlan = 0;
	zfdb_br_table_init(&table, &tab_calls, &table);

	/* one at a time: what comes meanwhile waits, and the read for the end of it */
	tab_send.wish = (struct zfdb_br_wish){ .want = ZFDB_BR_NET, .port = NET, .to = vtep };
	zfdb_table_kick(&table, &a);
	zfdb_table_kick(&table, &zero);
	zfdb_table_kick(&table, &b);
	zfdb_table_send_due(&table);
	ok &= asked_is("send 10/1 0, send 0/1 0, send 10/2 0, ");
	known = zfdb_br_table_known(&table, &a);
	ok &= known.out && known.out_vlan0 && known.object && known.unsettled;
	tab_woken = false;
	zfdb_br_table_kick(&table, &a, &port_a, true);
	ok &= tab_woken;
	zfdb_table_send_due(&table);
	ok &= asked_is("");
	zfdb_br_table_answer(&table, &a, 1, &stands);
	zfdb_table_send_due(&table);
	ok &= asked_is("send 10/1 1, ");
	/* a late answer is none */
	zfdb_br_table_answer(&table, &a, 1, &no_row);
	ok &= asked_is("");
	zfdb_br_table_answer(&table, &a, 4, &stands);
	ok &= asked_is("read 10/1 0, ");
	known = zfdb_br_table_known(&table, &a);
	ok &= !known.out && known.out_vlan0 && known.object && !known.unsettled;
	zfdb_br_table_answer(&table, &zero, 2, &stands);
	ok &= !zfdb_br_table_known(&table, &a).out_vlan0;
	check("table: one operation of a key, a port to unlearn and a read behind it", ok);

	/* the first refusal of a kind is told, and tried again behind a pause */
	zfdb_br_table_answer(&table, &b, 3, &refused);
	ok = asked_is("refused 10/2 28, ");
	zfdb_table_kick(&table, &a);
	zfdb_table_send_due(&table);
	zfdb_br_table_answer(&table, &a, 5, &refused);
	ok &= asked_is("send 10/1 0, ");
	tab_now += ZFDB_PAUSE_MAX;
	zfdb_table_turn(&table);
	ok &= asked_is("send 10/2 0, send 10/1 0, ");
	zfdb_br_table_answer(&table, &b, 6, &stands);
	zfdb_br_table_answer(&table, &a, 7, &stands);
	check("table: a refusal is told once and tried again", ok && asked_is(""));
	check("table: a wished row keeps its object, nobody is asked for a router MAC",
	      !tab_keep_asked);

	/* a port that takes no row of a host ends it, but not behind a change */
	tab_send.wish = (struct zfdb_br_wish){ .want = ZFDB_BR_HOST, .port = PORT_B };
	zfdb_table_kick(&table, &a);
	zfdb_table_send_due(&table);
	zfdb_table_kick(&table, &a);
	zfdb_br_table_answer(&table, &a, 8, &no_place);
	zfdb_table_send_due(&table);
	ok = asked_is("send 10/1 0, send 10/1 0, ");
	zfdb_br_table_answer(&table, &a, 9, &no_place);
	ok &= asked_is("ends 10/1 2, ");
	tab_send.wish = (struct zfdb_br_wish){ .want = ZFDB_BR_NONE };
	zfdb_table_send_due(&table);
	ok &= asked_is("send 10/1 0, ");
	/* a router MAC keeps the object */
	tab_keep = true;
	zfdb_br_table_answer(&table, &a, 10, &no_row);
	ok &= !!zfdb_br_table_find(&table, &a);
	zfdb_table_kick(&table, &a);
	zfdb_table_send_due(&table);
	tab_keep = false;
	zfdb_br_table_kick(&table, &a, 0, false);
	zfdb_br_table_answer(&table, &a, 11, &no_row);
	zfdb_table_send_due(&table);
	zfdb_br_table_kick(&table, &a, 0, true);
	zfdb_br_table_answer(&table, &a, 12, &no_row);
	zfdb_table_send_due(&table);
	ok &= asked_is("send 10/1 0, send 10/1 0, send 10/1 0, ");
	/* the object ends, and the read is asked for */
	zfdb_br_table_answer(&table, &a, 13, &no_row);
	ok &= asked_is("read 10/1 0, ") && !zfdb_br_table_find(&table, &a);
	known = zfdb_br_table_known(&table, &a);
	ok &= !known.object && !known.unsettled;
	check("table: the end of a host and of an object", ok);

	/* a key that falls asleep reads, and the stop sends what is not settled */
	tab_send.asleep = true;
	zfdb_br_table_kick(&table, &b, 0, true);
	zfdb_table_send_due(&table);
	ok = asked_is("read 10/2 0, ") && zfdb_br_table_find(&table, &b)->asleep;
	tab_send.asleep = false;
	zfdb_table_kick(&table, &zero);
	zfdb_table_send_due(&table);
	ok &= asked_is("send 0/1 0, ");
	zfdb_table_stop(&table);
	ok &= asked_is("send 0/1 0, send 10/2 0, ");
	zfdb_br_table_kick(&table, &a, &port_a, true);
	ok &= !zfdb_br_table_find(&table, &a) && asked_is("");
	zfdb_table_fini(&table);
	check("table: asleep, and the stop", ok);
}

/* What is out, on hold, asleep or settled when the bridge ends: each is taken back once */
static void test_table_ends(void)
{
	const struct zfdb_br_result stands = { .outcome = ZFDB_BR_STANDS },
				    refused = { .outcome = ZFDB_BR_REFUSED, .err = ENOSPC },
				    skipped = { .outcome = ZFDB_BR_NO_KERNEL,
						.unlearn_again = true };
	const struct zfdb_br_place port_a = { .port = PORT_A, .entered = 1 };
	struct zfdb_key key = { .ifindex = BRIDGE, .incarnation = 1, .vlan = 10 }, other;
	struct zfdb_table table;
	uint32_t first;
	bool ok;

	tab_send = (struct zfdb_br_event){
		.wish = { .want = ZFDB_BR_NET, .port = NET, .to = vtep },
	};
	tab_entered = 0;
	zfdb_br_table_init(&table, &tab_calls, &table);
	first = tab_request;
	for (key.mac.octet[5] = 1; key.mac.octet[5] < 5; key.mac.octet[5]++)
		zfdb_table_kick(&table, &key);
	other = key;
	other.ifindex++;
	zfdb_table_kick(&table, &other);
	zfdb_table_send_due(&table);
	key.mac.octet[5] = 2;
	zfdb_br_table_answer(&table, &key, first + 2, &stands);
	key.mac.octet[5] = 3;
	zfdb_br_table_answer(&table, &key, first + 3, &refused);
	key.mac.octet[5] = 4;
	zfdb_br_table_answer(&table, &key, first + 4, &stands);
	tab_send.asleep = true;
	zfdb_table_kick(&table, &key);
	zfdb_table_send_due(&table);
	tab_send.asleep = false;
	/* one that nothing was told of, and the row of another bridge, are left alone */
	key.mac.octet[5] = 5;
	zfdb_table_kick(&table, &key);
	zfdb_table_kick(&table, &other);
	asked[0] = '\0';
	zfdb_table_device_ended(&table, BRIDGE, 1);
	ok = asked_is("ended 10/1 8, ended 10/2 8, ended 10/3 8, ended 10/4 8, ");
	ok &= zfdb_table_count(&table) == 1;
	check("table: the bridge ends, and what was told is taken back", ok);

	/* the port to unlearn has left the bridge, and its index is there again */
	zfdb_br_table_answer(&table, &other, first + 5, &stands);
	zfdb_table_send_due(&table);
	zfdb_br_table_answer(&table, &other, first + 6, &stands);
	asked[0] = '\0';
	zfdb_br_table_kick(&table, &other, &port_a, false);
	zfdb_table_send_due(&table);
	ok = asked_is("send 10/5 0, ");
	tab_entered = 1;
	zfdb_br_table_answer(&table, &other, first + 7, &stands);
	zfdb_br_table_kick(&table, &other, &port_a, false);
	zfdb_table_send_due(&table);
	ok &= asked_is("send 10/5 1, ");
	/* and where the kernel is not asked nobody waits for the row */
	zfdb_br_table_answer(&table, &other, first + 8, &skipped);
	tab_now += ZFDB_PAUSE_MAX;
	zfdb_table_turn(&table);
	ok &= asked_is("");
	zfdb_table_kick(&table, &other);
	zfdb_table_send_due(&table);
	ok &= asked_is("send 10/5 0, ");
	zfdb_table_fini(&table);
	check("table: a port to unlearn goes with its stay, and with a skipped message", ok);
}

static int tab_send_with(struct zfdb_table *table, const struct zfdb_key *key,
			 enum zfdb_br_want want)
{
	tab_send.wish = (struct zfdb_br_wish){ .want = want };
	if (want == ZFDB_BR_NET) {
		tab_send.wish.port = NET;
		tab_send.wish.to = (struct zfdb_dev_wish){ .to = ZFDB_DEV_TO_GROUP, .group = 7 };
	}
	tab_device_words = 0;
	zfdb_table_kick(table, key);
	zfdb_table_send_due(table);
	return tab_device_words;
}

/*
 * A remote FIB has one row of the device for all keys of a MAC. The key that told
 * of it last takes it back, and no other one, and it alone holds the row's group.
 */
static void test_table_speaks(void)
{
	const struct zfdb_br_result stands = { .outcome = ZFDB_BR_STANDS };
	struct zfdb_key plain = { .ifindex = BRIDGE, .incarnation = 1 }, vlan;
	struct zfdb_table table;
	bool ok;

	tab_entered = 0;
	tab_send = (struct zfdb_br_event){};
	plain.mac.octet[5] = 1;
	vlan = plain;
	vlan.vlan = 10;
	zfdb_br_table_init(&table, &tab_calls, &table);
	asked[0] = '\0';
	ok = tab_send_with(&table, &plain, ZFDB_BR_NET) == 1 && tab_held == 1;
	tab_let_go = false;
	ok &= tab_send_with(&table, &vlan, ZFDB_BR_NET) == 1 && tab_held == 1 && !tab_let_go;
	check("table: the group goes over to the key that tells of the device's row", ok);

	ok = true;
	asked[0] = '\0';
	zfdb_br_table_filters(&table, BRIDGE, 1);
	ok &= asked_is("ended, shared 0/1 8, ") && tab_held == 1;
	/* the answer of what was out then brings nothing back */
	zfdb_br_table_answer(&table, &plain, tab_request - 1, &stands);
	ok &= !zfdb_br_table_find(&table, &plain) ||
	      zfdb_br_table_find(&table, &plain)->told.what == ZFDB_BR_NONE;
	zfdb_br_table_filters(&table, BRIDGE, 1);
	ok &= asked_is("");
	check("table: what a key without a VLAN has told is taken back once", ok);

	/* back without the filtering: the key without a VLAN speaks last */
	ok = tab_send_with(&table, &plain, ZFDB_BR_NET) == 1 && tab_held == 1;
	zfdb_br_table_answer(&table, &vlan, tab_request - 1, &stands);
	asked[0] = '\0';
	ok &= tab_send_with(&table, &vlan, ZFDB_BR_NONE) == 0 && tab_held == 1;
	ok &= asked_is("send 10/1 0, ");
	check("table: a key that did not tell last leaves the device's row", ok);

	/* the same destination is told again by the one that did not tell last */
	zfdb_br_table_answer(&table, &vlan, tab_request, &stands);
	zfdb_br_table_answer(&table, &plain, tab_request - 1, &stands);
	ok = tab_send_with(&table, &vlan, ZFDB_BR_NET) == 1;
	ok &= tab_send_with(&table, &plain, ZFDB_BR_NET) == 1;
	zfdb_br_table_answer(&table, &plain, tab_request, &stands);
	ok &= tab_send_with(&table, &plain, ZFDB_BR_NET) == 0;
	zfdb_br_table_answer(&table, &plain, tab_request, &stands);
	asked[0] = '\0';
	ok &= tab_send_with(&table, &plain, ZFDB_BR_NONE) == -1;
	ok &= asked_is("send 0/1 0, ") && !tab_held;
	check("table: who told last takes the device's row back", ok);

	asked[0] = '\0';
	zfdb_table_device_ended(&table, BRIDGE, 1);
	ok = asked_is("ended, shared 10/1 8, ") && !tab_held && !zfdb_table_count(&table);
	zfdb_table_fini(&table);
	check("table: the bridge ends, and nobody speaks or holds any more", ok);
}

/* The answer is older than the change: the row may be gone, or another's */
static void test_table_changed(void)
{
	const struct zfdb_br_result stands = { .outcome = ZFDB_BR_STANDS };
	const struct zfdb_key key = {
		.ifindex = BRIDGE, .incarnation = 1, .vlan = 10, .mac = { { 0, 0, 0, 0, 0, 1 } }
	};
	const struct zfdb_br_obj *obj;
	struct zfdb_table table;
	uint32_t first;
	bool ok;

	tab_entered = 0;
	zfdb_br_table_init(&table, &tab_calls, &table);
	tab_send.wish = (struct zfdb_br_wish){ .want = ZFDB_BR_NET, .port = NET, .to = vtep };
	first = tab_request + 1;
	zfdb_table_kick(&table, &key);
	zfdb_table_send_due(&table);
	zfdb_table_kick(&table, &key);
	zfdb_br_table_answer(&table, &key, first, &stands);
	obj = zfdb_br_table_find(&table, &key);
	/* it may have been written there all the same, so the port is known */
	check("table: an answer behind a change does not say whose row stands",
	      obj && obj->state == ZFDB_DUE && !obj->own.port && obj->before[0].port == NET);

	/* the same for what the kernel says, in front of the next operation and behind it */
	zfdb_table_send_due(&table);
	zfdb_br_table_answer(&table, &key, first + 1, &stands);
	ok = obj->state == ZFDB_SETTLED && obj->own.port == NET;
	zfdb_table_heard(&table, &key);
	ok &= obj->state == ZFDB_DUE && !obj->own.port && obj->before[0].port == NET;
	zfdb_table_send_due(&table);
	zfdb_table_heard(&table, &key);
	ok &= obj->state == ZFDB_OUT && obj->changed;
	zfdb_br_table_answer(&table, &key, first + 2, &stands);
	ok &= obj->state == ZFDB_DUE && !obj->own.port;
	check("table: what the kernel says of a key, in each state", ok);
	zfdb_table_fini(&table);
	asked[0] = '\0';
}

static void check_alone(const char *name, const char *(*all)(void), const unsigned long *size,
			unsigned long expected)
{
	const char *why = all();

	if (why)
		printf("%s\n", why);
	if (*size != expected)
		printf("%lu starts and not %lu\n", *size, expected);
	check(name, !why && *size == expected);
}

static void walk_print(void)
{
	printf("%s:", walk_wrong);
	for (int i = 0; i < path_len && path[i] < E_MAX; i++)
		printf(" %s,", event_names[path[i]]);
	printf("\n");
}

int main(int argc, char **argv)
{
	check_alone("operation: every found row, wish, hint and fate of each message",
		    check_operations, &op_starts, 8250);
	check_alone("operation: something happens between two of its messages", check_acts,
		    &op_starts, 8250);
	test_limit();
	test_overlap();
	test_table();
	test_table_ends();
	test_table_owed();
	test_table_speaks();
	test_table_changed();
	check_alone("wish: every value of what it is made of", check_wishes, &wish_starts, 491520);
	check_alone("message: every one, operation that is out and place of the MAC", check_heard,
		    &word_starts, 124416);
	check_alone("words: three wishes in any order, a FIB has the last one", check_words,
		    &words_starts, 6000);
	check("ends: a host that is gone and one that is silent", !check_ends());
	test_faults();
	for (unsigned int i = 0; i < array_size(walks); i++) {
		bool ok = walk_all(&walks[i]);

		if (!ok)
			walk_print();
		/* fewer: something is not walked any more. The operations of a key behind one event */
		if (n_seen != walks[i].states || walk_sends > 3)
			printf("%lu states and not %lu, %u operations\n", n_seen, walks[i].states,
			       walk_sends);
		check(walks[i].name, ok && n_seen == walks[i].states && walk_sends <= 3);
	}
	return failures ? 1 : 0;
}
