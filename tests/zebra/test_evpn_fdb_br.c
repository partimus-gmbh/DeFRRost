// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The bridge's row of a MAC, without I/O: the wish and the operation.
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
	/* the operation */
	FAULT_ACCESS_FOLLOWS_THE_HOST,
	FAULT_ACTIVE_STANDS,
	FAULT_NOT_ON_OWN_PORT_IS_NOT_KNOWN,
	FAULT_UNLEARN_HITS_ANY_PORT,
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
	k->there[vlan] = false;
	memset(&k->row[vlan], 0, sizeof(k->row[vlan]));
}

static void knl_put_one(struct knl *k, int vlan, const struct zfdb_br_row *put)
{
	struct zfdb_br_row now = *put, *old = &k->row[vlan];

	/* what a put leaves of the row that is there */
	if (k->there[vlan]) {
		now.sticky |= old->sticky;
		now.extern_learn |= old->extern_learn;
		now.watched |= old->watched;
		now.inactive |= old->inactive && old->watched;
		if (put->state == DYN && (old->state == LOC || put->extern_learn))
			now.state = old->state;
		if (!memcmp(&now, old, sizeof(now)) && now.state != STA)
			return;
	}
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

	if (answer)
		got = *answer;
	if (phase == ZFDB_BR_PHASE_LOOK && got.kind == ZFDB_DEV_ANSWER_ROW &&
	    op->wish.want == ZFDB_BR_ACCESS && got.row.state == STA && got.row.watched) {
		if (fault == FAULT_ACCESS_FOLLOWS_THE_HOST)
			got.row.port = op->wish.port;
		if (fault == FAULT_ACTIVE_STANDS)
			got.row.inactive = true;
	}
	if (phase == ZFDB_BR_PHASE_DELETE_OWN && got.err == ENOENT &&
	    fault == FAULT_NOT_ON_OWN_PORT_IS_NOT_KNOWN)
		got.err = EIO;
	return zfdb_br_next(op, answer ? &got : NULL);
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
	{ .port = PORT_A, .state = STA },
	{ .port = NET, .extern_learn = true },
	{ .port = NET, .state = STA, .sticky = true },
	{ .port = NET, .state = STA, .sticky = true, .extern_learn = true },
	{ .port = NET, .extern_learn = true, .watched = true },
	{ .port = NET, .state = LOC, .extern_learn = true },
	{ .port = NET2, .extern_learn = true },
	{ .port = NET2, .state = STA, .sticky = true },
	{ .port = BRIDGE, .state = LOC, .on_bridge = true },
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
};

struct op_run {
	struct knl k;
	struct zfdb_br_operation op;
	struct zfdb_br_row start;
	bool was_there;
	/* a message met with something else than the kernel's own answer */
	bool lost;
	bool failed;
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
				 (row->inactive || !op->wish.inactive) &&
				 op->result.inactive == row->inactive;
		else
			right &= want == ZFDB_BR_HOST && (row->state == DYN || !row->watched) &&
				 (!row->watched || row->inactive || !op->wish.inactive);
		return right ? NULL : "a row is said to stand that does not";
	case ZFDB_BR_NO_ROW:
		/* a host has moved it from the VXLAN port, it ages */
		if (there && op->own && row->port <= PORT_C && row->state == DYN)
			return NULL;
		fallthrough;
	case ZFDB_BR_REFUSED:
	case ZFDB_BR_NO_PLACE:
		return !there || !row_ours(row) ? NULL : "a row of zebra is left and not told of";
	case ZFDB_BR_LEFT:
		right = there && (!row_ours(row) || (ages && row->state == DYN));
		return right ? NULL : "the row that is left is zebra's";
	case ZFDB_BR_NOT_KNOWN:
		return r->lost || r->failed ? NULL : "not known though each answer came";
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
				/* a delete says so only behind the end of the port, with its rows */
				if (msg != ZFDB_BR_MSG_PUT && fate == F_NO_PLACE)
					continue;
				next.failed |= msg != ZFDB_BR_MSG_PUT;
			}
			why = op_walk(next, &got, n + 1);
		}
	}
	return why;
}

/* Every row that can be found, wish, hint and port to unlearn */
static const char *check_operations(void)
{
	static const ifindex_t owns[] = { 0, NET, NET2 }, unlearns[] = { 0, PORT_A, PORT_B };

	op_starts = op_ends = 0;
	for (unsigned int at = 0; at < array_size(rows) * array_size(wishes) * 18; at++) {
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
		r.op.local_goes = n / 3;
		r.was_there = r.k.there[1] = r.start.port;
		r.k.row[1] = r.start;
		/* the port of a sticky row is known from what was written before */
		r.op.before[0] = r.start.port == NET || r.start.port == NET2 ? r.start.port : 0;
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
		.vxlan = NET,
		.vni = 100,
		.to = vtep,
		.place_known = true,
		.port = PORT_A,
	};
}

/* The rows of the table of wishes in their order, the first that applies */
static struct zfdb_br_wish wish_ref(const struct zfdb_br_facts *f, bool *asleep)
{
	const struct zfdb_br_claim *l2 = &f->l2, *l3 = &f->l3, *net = NULL;
	struct zfdb_br_wish wish = { .want = ZFDB_BR_NONE };
	bool local = l2->there && l2->place == ZFDB_DEV_PLACE_LOCAL;
	bool shared = local && l2->peer_static && !l2->gateway;

	*asleep = f->no_vlan || (!f->stopping && f->gateway == ZFDB_BR_GATEWAY_COMES);
	if (*asleep || f->stopping || f->gateway == ZFDB_BR_GATEWAY_IN ||
	    (!l2->there && !l3->there) || (local && l2->gateway) ||
	    (shared && (l2->frozen || !l2->place_known))) {
		wish.want = ZFDB_BR_RELEASE;
		return wish;
	}
	if (local && !(shared && l2->segment_by_network))
		return (struct zfdb_br_wish){ .want = shared ? ZFDB_BR_ACCESS : ZFDB_BR_HOST,
					      .port = l2->port,
					      .inactive = l2->inactive };
	if ((shared || (l2->there && l2->place == ZFDB_DEV_PLACE_REMOTE && !l2->frozen)) &&
	    l2->to.to != ZFDB_DEV_TO_NONE && !l2->to_refused)
		net = l2;
	else if (l3->there && l3->place == ZFDB_DEV_PLACE_REMOTE &&
		 l3->to.to != ZFDB_DEV_TO_NONE && !l3->to_refused)
		net = l3;
	if (net) {
		wish.want = ZFDB_BR_NET;
		wish.port = net->vxlan;
		wish.sticky = net->is_static;
		wish.vni = net->vni;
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
	for (unsigned int at = 0; at < 3 * 1024 * 5 * 3 * 4; at++) {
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
		f.l2.place_known = bits & 16;
		f.l2.segment_by_network = bits & 32;
		f.l2.to_refused = bits & 64;
		if (bits & 128)
			f.l2.to.to = ZFDB_DEV_TO_NONE;
		f.l2.is_static = bits & 256;
		f.l2.inactive = bits & 512;
		/* no L3 instance, one without the MAC, one without a target, refused, with one */
		f.l3 = claim_make(n % 5 > 1 ? ZFDB_DEV_PLACE_REMOTE : ZFDB_DEV_PLACE_NONE);
		f.l3.there = n % 5;
		f.l3.vni = VNI_L3;
		f.l3.vxlan = NET2;
		if (n % 5 == 2)
			f.l3.to.to = ZFDB_DEV_TO_NONE;
		f.l3.to_refused = n % 5 == 3;
		n /= 5;
		f.gateway = n % 3;
		n /= 3;
		f.stopping = n & 1;
		f.no_vlan = n & 2;

		wish_starts++;
		wish = the_wish(&f, &asleep);
		ref = wish_ref(&f, &ref_asleep);
		if (asleep != ref_asleep)
			return "a key sleeps or does not";
		if (!asleep && (!zfdb_br_wish_same(&wish, &ref) || wish.vni != ref.vni))
			return "another wish";
	}
	return NULL;
}

/* ---- all together ---- */

static const struct {
	enum fault fault;
	const char *(*all)(void);
	const char *why;
} planted[] = {
	{ FAULT_ONE_INSTANCE_ALONE, check_wishes, "another wish" },
	{ FAULT_ROUTER_FIRST, check_wishes, "another wish" },
	{ FAULT_FROZEN_HAS_ACCESS, check_wishes, "another wish" },
	{ FAULT_ACCESS_FOLLOWS_THE_HOST, check_operations, "a row is said to stand that does not" },
	{ FAULT_ACTIVE_STANDS, check_operations, "a row is said to stand that does not" },
	{ FAULT_NOT_ON_OWN_PORT_IS_NOT_KNOWN, check_operations,
	  "not known though each answer came" },
	{ FAULT_UNLEARN_HITS_ANY_PORT, check_operations, "the row of a host was deleted" },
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
	bool ok = true;

	for (unsigned int i = 0; i < array_size(planted); i++) {
		fault = planted[i].fault;
		found[fault] = true;
		ok &= found_as("a function alone", planted[i].why, planted[i].all());
		fault = FAULT_NONE;
	}
	for (int i = 0; i < FAULT_MAX; i++)
		ok &= found[i];
	check("faults: each is found, by the check it is meant for", ok);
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

int main(int argc, char **argv)
{
	check_alone("operation: every found row, wish, hint and fate of each message",
		    check_operations, &op_starts, 1872);
	check_alone("operation: something happens between two of its messages", check_acts,
		    &op_starts, 1872);
	check_alone("wish: every value of what it is made of", check_wishes, &wish_starts, 184320);
	test_faults();
	return failures ? 1 : 0;
}
