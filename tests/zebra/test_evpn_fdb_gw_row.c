// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The row of a gateway's MAC: the record of the set, the object of the
 * bridge's row and its table together, over a model of the kernel's bridge.
 *
 * test_evpn_fdb_gw.c has the record alone, test_evpn_fdb_br.c the row without
 * a gateway.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <errno.h>

#include "lib/memory.h"

#include "zebra/zebra_evpn_fdb_br.h"

DEFINE_MGROUP(ZEBRA, "zebra");

#define PORT   1
#define NET    8
#define BRIDGE 10
#define VLAN   100

static int failures;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	failures += !ok;
}

/* ---- planted faults ---- */

enum fault {
	NO_FAULT,
	/* the operation */
	NOT_KNOWN_WRITES,
	WAIT_REMOVES,
	WAIT_WRITES,
	OFF_WITHOUT_A_LOOK,
	DYNAMIC_OVER_THE_ENTRY,
	STICKY_OVER_A_MARK,
	STICKY_IN_EVERY_VLAN,
	/* the object and the table */
	PUT_GOES_IN_THE_PAUSE,
	ROW_WAITS_FOR_THE_PAUSE,
	ROW_ENDS_THE_PAUSE,
	ROW_DOUBLES_THE_PAUSE,
	PASS_ENDS_THE_PAUSE,
	WORD_WAITS_FOR_THE_PAUSE,
	WORD_GOES_IN_TURN,
	ENTRY_LEAVES_THE_PORT,
	ENTRY_IS_NOT_TOLD,
	STOP_READS_THE_WORD,
	RECORD_LOSES_ITS_OBJECT,
	FAULT_MAX,
};

static const char *const fault_names[] = {
	"none",
	"a lost put writes the row beneath",
	"wait takes the entry out",
	"wait writes the entry",
	"off ends without a look",
	"a row that ages goes over the entry",
	"a sticky row goes over an entry with a mark",
	"a sticky row goes over the entry of every VLAN",
	"the refused put is tried with the row beneath",
	"the row beneath waits for the pause of the put",
	"the row beneath ends the pause",
	"the row beneath doubles the pause",
	"an operation that passes ends the pause",
	"a new word waits for the pause of the old one",
	"a word that changes goes in turn",
	"the entry leaves the row on the VXLAN port",
	"a remote FIB does not hear of the entry",
	"the stop asks for the entry",
	"the object ends in front of the record",
};

static enum fault fault;

/* ---- the kernel's row of the MAC ---- */

struct knl {
	bool has;
	struct zfdb_br_row row;
};

static const struct zfdb_br_row entry_row = {
	.port = BRIDGE,
	.state = ZFDB_BR_ROW_LOCAL,
	.on_bridge = true,
};

static bool entry_stands(const struct knl *k)
{
	return k->has && k->row.on_bridge;
}

static void knl_put(struct knl *k, const struct zfdb_br_row *put)
{
	/* the mark of a dynamic row stays under every put */
	bool marked = k->has && k->row.extern_learn;

	if (put->on_bridge) {
		k->row = entry_row;
	} else {
		/* one that ages leaves "local", frames go up the bridge */
		bool local = entry_stands(k) && put->state == ZFDB_BR_ROW_DYNAMIC;

		k->row = *put;
		if (local)
			k->row.state = ZFDB_BR_ROW_LOCAL;
	}
	k->row.extern_learn |= marked;
	k->has = true;
}

/* What becomes of a message */
enum how { WORKS, REFUSED, NOT_NOW, LOST, LOST_DONE, HOW_MAX };

static bool how_can_be(enum zfdb_br_msg msg, enum how how)
{
	/* a delete too: the bridge or the port has lost the VLAN, and the row stays */
	if (how == REFUSED)
		return msg == ZFDB_BR_MSG_PUT || msg == ZFDB_BR_MSG_DELETE;
	return how != LOST_DONE || msg == ZFDB_BR_MSG_PUT || msg == ZFDB_BR_MSG_DELETE;
}

static struct zfdb_br_answer knl_do(struct knl *k, enum zfdb_br_msg msg,
				    const struct zfdb_br_operation *op, enum how how)
{
	struct zfdb_br_answer answer = { .kind = ZFDB_DEV_ANSWER_TAKEN };

	if (how == LOST)
		return (struct zfdb_br_answer){ .kind = ZFDB_DEV_ANSWER_LOST };
	if (how == REFUSED || how == NOT_NOW)
		return (struct zfdb_br_answer){ .kind = ZFDB_DEV_ANSWER_ERROR,
						.err = how == REFUSED ? EINVAL : ENOMEM };
	switch (msg) {
	case ZFDB_BR_MSG_LOOK:
		if (k->has)
			return (struct zfdb_br_answer){ .kind = ZFDB_DEV_ANSWER_ROW,
							.row = k->row };
		answer = (struct zfdb_br_answer){ .kind = ZFDB_DEV_ANSWER_ERROR, .err = ENOENT };
		break;
	case ZFDB_BR_MSG_PUT:
		knl_put(k, &op->put);
		break;
	case ZFDB_BR_MSG_DELETE:
		if (k->has && k->row.port == op->port)
			k->has = false;
		else
			answer = (struct zfdb_br_answer){ .kind = ZFDB_DEV_ANSWER_ERROR,
							  .err = ENOENT };
		break;
	case ZFDB_BR_MSG_KIND:
		answer = (struct zfdb_br_answer){ .kind = ZFDB_DEV_ANSWER_ROW,
						  .vxlan = op->port == NET };
		break;
	case ZFDB_BR_MSG_END:
		break;
	}
	return how == LOST_DONE ? (struct zfdb_br_answer){ .kind = ZFDB_DEV_ANSWER_LOST } : answer;
}

/* The next message, with the planted faults of the operation */
static enum zfdb_br_msg next_msg(struct zfdb_br_operation *op, const struct zfdb_br_answer *answer)
{
	const struct zfdb_br_answer no = { .kind = ZFDB_DEV_ANSWER_ERROR, .err = EINVAL };
	enum zfdb_gw_ask asked = op->gateway;
	enum zfdb_br_msg msg;

	if (fault == NOT_KNOWN_WRITES && op->phase == ZFDB_BR_PHASE_PUT_ENTRY &&
	    answer->kind == ZFDB_DEV_ANSWER_LOST)
		answer = &no;
	if (fault == WAIT_REMOVES && asked == ZFDB_GW_ASK_LEAVE)
		op->gateway = ZFDB_GW_ASK_OFF;
	if (fault == WAIT_WRITES && asked == ZFDB_GW_ASK_LEAVE && op->phase == ZFDB_BR_PHASE_START)
		op->gateway = ZFDB_GW_ASK_ON;
	if (fault == OFF_WITHOUT_A_LOOK && op->phase == ZFDB_BR_PHASE_DELETE_OWN &&
	    op->wish.want == ZFDB_BR_NONE && answer->kind != ZFDB_DEV_ANSWER_LOST) {
		op->result.outcome = ZFDB_BR_NO_ROW;
		return ZFDB_BR_MSG_END;
	}
	if (op->phase == ZFDB_BR_PHASE_LOOK && answer->kind == ZFDB_DEV_ANSWER_ROW &&
	    answer->row.on_bridge && asked == ZFDB_GW_ASK_OFF && op->wish.want == ZFDB_BR_NET &&
	    ((fault == DYNAMIC_OVER_THE_ENTRY && !op->wish.sticky && !op->all_vlans) ||
	     (fault == STICKY_OVER_A_MARK && op->wish.sticky && answer->row.extern_learn) ||
	     (fault == STICKY_IN_EVERY_VLAN && op->wish.sticky && op->all_vlans))) {
		op->row = answer->row;
		op->port = op->wish.port;
		op->put = (struct zfdb_br_row){
			.port = op->wish.port,
			.state = op->wish.sticky ? ZFDB_BR_ROW_STATIC : ZFDB_BR_ROW_DYNAMIC,
			.sticky = op->wish.sticky,
			.extern_learn = !op->wish.sticky,
		};
		op->phase = ZFDB_BR_PHASE_PUT_OVER_ENTRY;
		return ZFDB_BR_MSG_PUT;
	}
	msg = zfdb_br_next(op, answer);
	op->gateway = asked;
	return msg;
}

/* ---- the operation alone ---- */

static const struct zfdb_br_row rows[] = {
	{},
	{ .port = PORT },
	{ .port = PORT, .state = ZFDB_BR_ROW_STATIC, .watched = true },
	{ .port = PORT, .state = ZFDB_BR_ROW_LOCAL },
	{ .port = NET, .state = ZFDB_BR_ROW_STATIC, .sticky = true },
	{ .port = NET, .extern_learn = true },
	{ .port = NET, .state = ZFDB_BR_ROW_LOCAL, .extern_learn = true },
	{ .port = BRIDGE, .state = ZFDB_BR_ROW_LOCAL, .on_bridge = true },
	{ .port = BRIDGE, .state = ZFDB_BR_ROW_LOCAL, .on_bridge = true, .extern_learn = true },
};

static const struct zfdb_br_wish wishes[] = {
	{ .want = ZFDB_BR_NONE },
	{ .want = ZFDB_BR_RELEASE },
	{ .want = ZFDB_BR_NET, .port = NET, .sticky = true },
	{ .want = ZFDB_BR_NET, .port = NET },
	{ .want = ZFDB_BR_ACCESS, .port = PORT },
	{ .want = ZFDB_BR_HOST, .port = PORT },
};

struct op_run {
	struct knl k;
	struct zfdb_br_operation op;
	/* the put of the entry had no clear answer */
	bool lost;
	/* a delete was refused */
	bool kept;
};

static unsigned long op_starts, op_ends;

static bool row_as_wished(const struct knl *k, const struct zfdb_br_wish *wish)
{
	if (!k->has || k->row.port != wish->port || k->row.state == ZFDB_BR_ROW_LOCAL)
		return false;
	return wish->want != ZFDB_BR_NET ||
	       (k->row.sticky == wish->sticky && k->row.extern_learn == !wish->sticky);
}

static const char *op_result_wrong(const struct op_run *r)
{
	const struct zfdb_br_result *result = &r->op.result;
	bool stands = entry_stands(&r->k);

	if (r->lost && result->outcome != ZFDB_BR_NOT_KNOWN)
		return "a put without an answer has a result";
	switch (result->outcome) {
	case ZFDB_BR_NOT_KNOWN:
		return NULL;
	case ZFDB_BR_OWN_ENTRY:
		if (r->op.gateway == ZFDB_GW_ASK_OFF) {
			if (!r->kept)
				return "the entry is left where it is to go";
			return stands && result->own_err ? NULL : "a refused delete is not said";
		}
		return stands && !result->own_err ? NULL : "the entry is said to stand";
	case ZFDB_BR_OUTCOME_NONE:
	case ZFDB_BR_NO_KERNEL:
		return "no result";
	case ZFDB_BR_STANDS:
		if (!row_as_wished(&r->k, &r->op.wish))
			return "a row is said to stand that does not";
		break;
	case ZFDB_BR_REFUSED:
	case ZFDB_BR_NO_PLACE:
		if (r->kept && result->err)
			break;
		fallthrough;
	case ZFDB_BR_NO_ROW:
	case ZFDB_BR_LEFT:
		if (r->k.has && r->k.row.port == NET)
			return "a row of zebra is left on the VXLAN port";
		break;
	}
	if (stands)
		return "the entry stands and is not said to";
	return (r->op.gateway == ZFDB_GW_ASK_ON) == !!result->own_err
		       ? NULL
		       : "a refused entry is not said, or one that was not asked for";
}

static const char *op_walk(struct op_run r, const struct zfdb_br_answer *answer, int n)
{
	enum zfdb_br_msg msg = next_msg(&r.op, answer);
	bool before = entry_stands(&r.k), off = r.op.gateway == ZFDB_GW_ASK_OFF;
	const char *why;

	if (msg == ZFDB_BR_MSG_END) {
		op_ends++;
		return op_result_wrong(&r);
	}
	if (n == ZFDB_BR_MSG_MAX)
		return "an operation has too many messages";
	if (r.lost)
		return "a put without an answer, and something is sent behind it";
	if (msg == ZFDB_BR_MSG_PUT && r.op.put.on_bridge && r.op.gateway != ZFDB_GW_ASK_ON)
		return "the entry is written, and no set asks for it";
	if (msg == ZFDB_BR_MSG_PUT && !r.op.put.on_bridge && before &&
	    (r.op.all_vlans || r.k.row.extern_learn || !r.op.put.sticky))
		return "a destination over the entry in place";
	for (enum how how = 0; how < HOW_MAX; how++) {
		struct op_run next = r;
		struct zfdb_br_answer got;

		if (!how_can_be(msg, how))
			continue;
		got = knl_do(&next.k, msg, &next.op, how);
		next.lost = msg == ZFDB_BR_MSG_PUT && r.op.put.on_bridge && how >= LOST;
		next.kept |= msg == ZFDB_BR_MSG_DELETE && how == REFUSED;
		if (before && !entry_stands(&next.k) && !off)
			return "the entry goes, and no set gave it up";
		why = op_walk(next, &got, n + 1);
		if (why)
			return why;
	}
	return NULL;
}

static const char *check_operations(void)
{
	op_starts = op_ends = 0;
	for (unsigned int i = 0; i < array_size(rows) * array_size(wishes) * 3 * 2 * 2 * 2; i++) {
		unsigned int n = i;
		struct op_run r = {};
		const char *why;

		r.k.row = rows[n % array_size(rows)];
		r.k.has = n % array_size(rows);
		n /= array_size(rows);
		r.op.wish = wishes[n % array_size(wishes)];
		n /= array_size(wishes);
		r.op.gateway = ZFDB_GW_ASK_LEAVE + n % 3;
		n /= 3;
		r.op.own = r.op.before[0] = n % 2 ? NET : 0;
		r.op.vxlan[0] = NET;
		r.op.unlearn = n / 2 % 2 ? PORT : 0;
		r.op.all_vlans = n / 4 % 2;
		op_starts++;
		why = op_walk(r, NULL, 0);
		if (why)
			return why;
	}
	return NULL;
}

/* ---- the table, the record and the kernel ---- */

#define QUEUE 24

enum item_kind { ITEM_THERE, ITEM_GONE, ITEM_ANSWER };

struct item {
	enum item_kind kind;
	uint32_t request;
	struct zfdb_br_result result;
};

struct work {
	uint32_t request;
	bool all_vlans;
	struct zfdb_br_operation op;
};

static struct world {
	struct zfdb_table table;
	/* the bridge filters by VLAN, and the MAC is its own address */
	bool filters;
	bool own_address;
	struct zfdb_key key;

	struct knl k;
	/* it takes no put and no delete of the own entry */
	bool refuses;
	/* what the other owners wish */
	int beneath;

	struct work works[QUEUE];
	int n_works;
	struct item items[QUEUE];
	int n_items;

	int64_t now;
	uint32_t requests;
	unsigned int sends;
	bool in_answer;

	/* what this word asks was refused: its next try, and the pause up to it */
	int64_t next_try;
	int64_t pause;
	/* somebody else wrote the entry, or no record looked after it */
	bool other;
	/* the same, and no operation was done since */
	bool stranger;
	/* the row that a remote FIB has by the words, NONE if it has none */
	struct zfdb_br_told fib;
	const char *wrong;
} w;

static void wrong(const char *why)
{
	if (!w.wrong)
		w.wrong = why;
}

static struct zfdb_br_wish beneath_wish(int beneath)
{
	const struct zfdb_br_wish choices[] = {
		{ .want = ZFDB_BR_NONE },
		{ .want = ZFDB_BR_NET, .port = NET, .sticky = true, .vni = VLAN },
		{ .want = ZFDB_BR_NET, .port = NET, .vni = VLAN },
	};

	return choices[beneath];
}

static const struct zfdb_br_obj *obj_now(void)
{
	return zfdb_br_table_find(&w.table, &w.key);
}

static const struct zfdb_gw *gw_now(void)
{
	const struct zfdb_br_obj *obj = obj_now();

	return obj ? obj->gw : NULL;
}

static int64_t call_now(void *arg)
{
	return w.now;
}

static bool call_lives(void *arg, ifindex_t ifindex, int64_t incarnation)
{
	return true;
}

static void call_forget(void *arg, uint32_t request)
{
}

static void call_wake(void *arg)
{
}

static void call_wake_at(void *arg, int64_t when)
{
}

static bool call_holds(void *arg, const struct zfdb_key *key, const struct zfdb_br_place *place)
{
	return true;
}

static bool call_no_vlan(void *arg, const struct zfdb_key *key)
{
	return w.filters && !key->vlan;
}

static bool call_own_address(void *arg, const struct zfdb_key *key)
{
	return w.own_address;
}

static void call_wish(void *arg, const struct zfdb_key *key, const struct zfdb_br_obj *obj,
		      struct zfdb_br_event *send)
{
	send->wish = beneath_wish(w.beneath);
	if (w.table.stopped)
		send->wish = (struct zfdb_br_wish){ .want = ZFDB_BR_RELEASE };
	send->asleep = send->no_vlan = call_no_vlan(arg, key);
	send->vxlan[0] = NET;
	if (fault == ROW_WAITS_FOR_THE_PAUSE && obj->gw && obj->gw->err && w.now < obj->next_try)
		send->wish = obj->sent;
}

static void words_take(const struct zfdb_br_say *words, unsigned int n)
{
	for (unsigned int i = 0; i < n; i++) {
		const struct zfdb_br_say *say = &words[i];

		if (fault == ENTRY_IS_NOT_TOLD && say->row.what == ZFDB_BR_OWN)
			continue;
		if (say->install && say->row.what == ZFDB_BR_OWN && w.fib.what == ZFDB_BR_NET)
			wrong("a remote FIB has the entry beside another row");
		if (!say->install && say->row.what != w.fib.what)
			wrong("a remote FIB is told to delete what it has not");
		w.fib = say->install ? say->row : (struct zfdb_br_told){};
	}
}

static uint32_t call_send(void *arg, const struct zfdb_key *key, struct zfdb_br_do *todo)
{
	struct work *work = &w.works[w.n_works++];

	assert(w.n_works < QUEUE);
	w.sends++;
	*work = (struct work){ .request = ++w.requests, .op = todo->op };
	if (fault == PUT_GOES_IN_THE_PAUSE && !w.table.stopped && gw_now() &&
	    gw_now()->word == ZFDB_GW_ON && !gw_now()->wait)
		work->op.gateway = ZFDB_GW_ASK_ON;
	if (fault == STOP_READS_THE_WORD && w.table.stopped && gw_now())
		work->op.gateway = zfdb_gw_asks(gw_now(), false);
	if (work->op.gateway >= ZFDB_GW_ASK_ON && w.now < w.next_try && gw_now()->err)
		wrong("what was refused is tried in its pause");
	/* a try, whatever comes of it */
	if (work->op.gateway >= ZFDB_GW_ASK_ON)
		w.next_try = 0;
	if (key->vlan == 0 && w.filters && !w.table.stopped)
		wrong("an operation for a key that sleeps");
	words_take(todo->say, todo->n_say);
	return work->request;
}

static bool call_keep(void *arg, const struct zfdb_key *key)
{
	return false;
}

static void call_read(void *arg, const struct zfdb_key *key)
{
}

static void call_host_ends(void *arg, const struct zfdb_key *key, ifindex_t port)
{
}

static void call_refused(void *arg, const struct zfdb_key *key, const struct zfdb_br_wish *wish,
			 int err)
{
}

static void call_last_words(void *arg, const struct zfdb_key *key, const struct zfdb_br_told *told,
			    bool shared)
{
	struct zfdb_br_say words[ZFDB_BR_SAY_MAX];

	if (shared)
		wrong("a lone key shares a row of the device");
	words_take(words, zfdb_br_last_words(told, shared, words));
}

static const struct zfdb_br_calls calls = {
	.now = call_now,
	.device_lives = call_lives,
	.holds = call_holds,
	.forget = call_forget,
	.wake = call_wake,
	.wake_at = call_wake_at,
	.wish = call_wish,
	.no_vlan = call_no_vlan,
	.own_address = call_own_address,
	.send = call_send,
	.keep = call_keep,
	.read = call_read,
	.host_ends = call_host_ends,
	.refused = call_refused,
	.last_words = call_last_words,
};

/* The kind of the table, with the planted faults of the object around it */
static const struct zfdb_kind *real_kind;

static void kind_step(struct zfdb_entry *entry, const struct zfdb_event *ev, struct zfdb_do *todo)
{
	struct zfdb_br_obj *obj = container_of(entry->obj, struct zfdb_br_obj, base);
	struct zfdb_br_place own = obj->sent.at;
	bool in_pause = obj->in_pause;

	if (fault == WORD_WAITS_FOR_THE_PAUSE && ev->kind == ZFDB_EV_SEND && !obj->pause &&
	    obj->gw && w.now < obj->next_try) {
		obj->pause = obj->next_try - w.now;
		obj->sent = container_of(ev, struct zfdb_br_event, base)->wish;
		obj->sent.gateway = zfdb_gw_asks(obj->gw, false);
	}
	real_kind->step(entry, ev, todo);
	if (fault == ROW_ENDS_THE_PAUSE && ev->kind == ZFDB_EV_ANSWER && in_pause && obj->pause)
		obj->next_try = w.now;
	if (fault == ROW_DOUBLES_THE_PAUSE && ev->kind == ZFDB_EV_ANSWER && in_pause && obj->pause)
		obj->next_try += obj->pause;
	if (fault == PASS_ENDS_THE_PAUSE && ev->kind == ZFDB_EV_PASS)
		obj->pause = 0;
	if (fault == ENTRY_LEAVES_THE_PORT && ev->kind == ZFDB_EV_ANSWER && todo->answered &&
	    obj->last.outcome == ZFDB_BR_OWN_ENTRY)
		obj->own = own;
	if (fault == RECORD_LOSES_ITS_OBJECT && ev->kind == ZFDB_EV_ANSWER &&
	    obj->state == ZFDB_SETTLED && obj->sent.want == ZFDB_BR_NONE)
		obj->state = ZFDB_NONE;
}

static void kind_send(struct zfdb_table *table, struct zfdb_entry *entry, enum zfdb_event_kind kind)
{
	if (fault == WORD_GOES_IN_TURN && w.in_answer)
		return;
	real_kind->send(table, entry, kind);
}

static struct zfdb_kind kind;

/* ---- what can happen ---- */

enum act {
	A_ON,
	A_OFF,
	A_WAIT,
	A_PASS_ENDS,
	/* the route of a peer comes, changes, goes */
	A_ROUTE,
	/* it goes, and the device's row with it: the bridge's goes in front */
	A_ROUTE_ENDS,
	/* the kernel does the oldest operation, or its answer is lost */
	A_DO,
	A_LOST,
	A_READ,
	A_PAUSE_OVER,
	A_REFUSES,
	A_OTHER_PUTS,
	A_OTHER_DELETES,
	A_FILTERING,
	ACT_MAX,
};

static const char *const act_names[] = {
	"on",
	"off",
	"wait",
	"the pass ends",
	"the route changes",
	"the route ends",
	"done",
	"lost",
	"read",
	"the pause ends",
	"refusing or not",
	"another puts",
	"another deletes",
	"filtering or not",
};

static void tell(struct item item)
{
	assert(w.n_items < QUEUE);
	w.items[w.n_items++] = item;
}

static void tell_entry(bool before)
{
	if (entry_stands(&w.k) != before)
		tell((struct item){ .kind = before ? ITEM_GONE : ITEM_THERE });
}

static void operate(bool lost)
{
	struct work work = w.works[0];
	bool stood = entry_stands(&w.k), written = false;
	struct zfdb_br_answer answer = {};
	enum zfdb_br_msg msg;

	memmove(w.works, w.works + 1, --w.n_works * sizeof(w.works[0]));
	msg = next_msg(&work.op, NULL);
	while (msg != ZFDB_BR_MSG_END) {
		bool own_put = msg == ZFDB_BR_MSG_PUT && work.op.put.on_bridge;
		bool own_delete = msg == ZFDB_BR_MSG_DELETE && work.op.port == BRIDGE;

		written |= own_put;
		answer = knl_do(&w.k, msg, &work.op,
				lost				       ? LOST_DONE
				: (own_put || own_delete) && w.refuses ? REFUSED
								       : WORKS);
		msg = next_msg(&work.op, &answer);
	}
	w.stranger = false;
	tell_entry(stood);
	if (stood && !entry_stands(&w.k) && work.op.gateway != ZFDB_GW_ASK_OFF && !w.other)
		wrong("the entry goes, and no set gave it up");
	if (written && work.op.gateway != ZFDB_GW_ASK_ON)
		wrong("the entry is written, and no set asks for it");
	tell((struct item){
		.kind = ITEM_ANSWER, .request = work.request, .result = work.op.result });
}

static void take_answer(const struct item *item)
{
	const struct zfdb_br_obj *obj = obj_now();
	bool counts = obj && obj->state == ZFDB_OUT && obj->request == item->request;
	bool asks = obj && obj->gw && !obj->gw->unasked;
	bool asked = obj && obj->gw, in_pause = obj && obj->in_pause;
	int64_t pause;

	w.in_answer = true;
	zfdb_br_table_answer(&w.table, &w.key, item->request, &item->result);
	w.in_answer = false;
	obj = obj_now();
	if (asks && !gw_now())
		wrong("a record ends that a set asks for");
	if (!counts || !asked || !obj)
		return;
	if (obj->state == ZFDB_DUE)
		wrong("what changed while an operation was out waits for its turn");
	if (!obj->gw || !obj->gw->err || obj->gw->wait || in_pause ||
	    item->result.outcome == ZFDB_BR_NOT_KNOWN || !item->result.own_err)
		return;
	/* it was refused, for the word that holds */
	pause = obj->pause;
	if (w.pause && pause < MIN(2 * w.pause, ZFDB_PAUSE_MAX))
		wrong("a pause does not grow with the next refusal");
	w.pause = pause;
	w.next_try = obj->next_try;
}

static void read_one(void)
{
	struct item item = w.items[0];

	memmove(w.items, w.items + 1, --w.n_items * sizeof(w.items[0]));
	if (item.kind == ITEM_ANSWER)
		take_answer(&item);
	else
		zfdb_br_table_entry_heard(&w.table, &w.key, item.kind == ITEM_THERE);
}

static void ask(enum zfdb_gw_event_kind say)
{
	bool there = gw_now(), confirmed;

	if (!there && !w.n_items && !w.n_works && !w.filters)
		w.other = false;
	confirmed = zfdb_br_table_ask(&w.table, &w.key, say);
	if (!gw_now())
		wrong("a set asks and there is no record");
	else if (confirmed !=
		 (zfdb_gw_confirmed(gw_now()) &&
		  say == (gw_now()->word == ZFDB_GW_ON ? ZFDB_GW_EV_ON : ZFDB_GW_EV_OFF)))
		wrong("a step is confirmed, or not, and the record says otherwise");
}

static void row_changes(int beneath, bool device_goes)
{
	w.beneath = beneath;
	if (device_goes) {
		zfdb_br_table_kick(&w.table, &w.key, NULL, false);
		zfdb_br_table_send_first(&w.table, &w.key);
	} else {
		zfdb_table_write(&w.table, &w.key);
	}
}

static bool act(enum act a)
{
	bool stood = entry_stands(&w.k);
	const struct zfdb_br_obj *obj = obj_now();

	switch (a) {
	case A_ON:
	case A_OFF:
	case A_WAIT:
		ask(ZFDB_GW_EV_ON + a);
		break;
	case A_PASS_ENDS:
		if (!gw_now())
			return false;
		zfdb_br_table_pass_ends(&w.table);
		break;
	case A_ROUTE:
		row_changes(w.beneath == 1 ? 2 : 1, false);
		break;
	case A_ROUTE_ENDS:
		if (!w.beneath)
			return false;
		row_changes(0, true);
		break;
	case A_DO:
	case A_LOST:
		if (!w.n_works)
			return false;
		operate(a == A_LOST);
		break;
	case A_READ:
		if (!w.n_items)
			return false;
		read_one();
		break;
	case A_PAUSE_OVER:
		if (!obj || obj->state != ZFDB_HOLD)
			return false;
		w.now = MAX(w.now, MAX(obj->next_try, w.table.turn_from));
		zfdb_table_turn(&w.table);
		break;
	case A_REFUSES:
		w.refuses = !w.refuses;
		break;
	case A_OTHER_PUTS:
	case A_OTHER_DELETES:
		if (stood == (a == A_OTHER_PUTS))
			return false;
		if (stood)
			w.k.has = false;
		else
			knl_put(&w.k, &entry_row);
		tell_entry(stood);
		w.other = w.stranger = true;
		break;
	case A_FILTERING:
		if (w.key.vlan)
			return false;
		if (!w.filters)
			zfdb_br_table_filters(&w.table, BRIDGE, 1);
		w.filters = !w.filters;
		w.other = true;
		zfdb_table_write(&w.table, &w.key);
		break;
	case ACT_MAX:
		return false;
	}
	return true;
}

static bool wish_beneath_is_sent(const struct zfdb_br_obj *obj)
{
	const struct zfdb_br_wish now = beneath_wish(w.beneath);

	return obj->sent.want == now.want && obj->sent.sticky == now.sticky;
}

static void world_check(void)
{
	const struct zfdb_br_obj *obj = obj_now();
	const struct zfdb_gw *gw = obj ? obj->gw : NULL;

	/* another word, or none: the pause is not that of a refusal any more */
	if (!gw || gw->wait || !gw->err)
		w.next_try = w.pause = 0;
	if (gw && !gw->there)
		wrong("a record that has ended is kept");
	if (!w.n_works && !w.n_items && !w.filters && (!obj || obj->state == ZFDB_SETTLED))
		w.other = false;
	/* the one with the VLAN tells of the MAC */
	if (w.filters && !w.key.vlan && w.fib.what != ZFDB_BR_NONE)
		wrong("a remote FIB has something of a key that sleeps");
	if (!gw)
		return;
	if (zfdb_gw_confirmed(gw) && !w.other && entry_stands(&w.k) != (gw->word == ZFDB_GW_ON))
		wrong("a step is confirmed and the kernel has something else");
	if (obj->state == ZFDB_HOLD && gw->err && !wish_beneath_is_sent(obj))
		wrong("the row beneath waits for the pause of the refused entry");
	if (obj->state == ZFDB_HOLD && !gw->wait && gw->word != ZFDB_GW_NONE && !gw->err &&
	    gw->known != ZFDB_GW_UNKNOWN && !zfdb_gw_confirmed(gw))
		wrong("a new word waits for the pause of the old one");
	if (w.next_try && obj->state == ZFDB_HOLD && obj->next_try != w.next_try)
		wrong("the row beneath changes the time of the next try");
	if (gw->err && gw->word == ZFDB_GW_OFF && !gw->wait && !w.other &&
	    obj->state == ZFDB_OUT && entry_stands(&w.k) && w.fib.what != ZFDB_BR_OWN)
		wrong("a remote FIB is told that an entry goes whose delete is refused");
	if (obj->last.outcome == ZFDB_BR_OWN_ENTRY && obj->state == ZFDB_SETTLED && obj->own.port)
		wrong("a row is known on the VXLAN port, and the entry has its place");
}

/* Nothing new happens and all is done: at most three operations, and all is as asked */
static void settle(void)
{
	const struct zfdb_br_obj *obj;
	const struct zfdb_br_wish wish = beneath_wish(w.beneath);
	const struct zfdb_gw *gw;
	int tries = 0;

	if (gw_now() && gw_now()->asked)
		act(A_PASS_ENDS);
	w.sends = 0;
	for (int i = 0; i < 200 && !w.wrong; i++) {
		obj = obj_now();
		if (w.n_items)
			read_one();
		else if (w.n_works)
			operate(false);
		else if (obj && obj->state == ZFDB_DUE)
			zfdb_table_send_due(&w.table);
		else if (obj && obj->state == ZFDB_HOLD && tries++ < 3)
			act(A_PAUSE_OVER);
		else
			break;
		world_check();
	}
	if (w.wrong)
		return;
	obj = obj_now();
	gw = obj ? obj->gw : NULL;
	if (w.n_items || w.n_works || w.sends > 3 + (unsigned int)tries)
		return wrong("it does not become quiet");
	if (w.filters && !w.key.vlan)
		return;
	if (gw && gw->unasked && !(w.refuses && gw->word == ZFDB_GW_OFF))
		return wrong("a record that nobody asks for stays");
	if (gw && !gw->wait && !w.refuses && entry_stands(&w.k) != (gw->word == ZFDB_GW_ON))
		return wrong("the entry is not as the last word wants it");
	if (gw && !w.stranger && !entry_stands(&w.k) &&
	    (w.beneath ? !row_as_wished(&w.k, &wish) : w.k.has))
		return wrong("the row beneath is not as the other owners wish it");
	if (gw && gw->known != ZFDB_GW_UNKNOWN &&
	    w.fib.what != (entry_stands(&w.k) ? ZFDB_BR_OWN : wish.want))
		return wrong("a remote FIB has another row");
	if (!gw && obj && obj->sent.want == ZFDB_BR_NONE && obj->told.what != ZFDB_BR_OWN)
		return wrong("an object is kept that nobody needs");
}

static void world_begin(int start)
{
	w = (struct world){
		.now = 1000000,
		.key = { .ifindex = BRIDGE, .incarnation = 1, .vlan = start & 1 ? 0 : VLAN },
		.own_address = start & 2,
		.beneath = 0,
	};
	w.key.mac.octet[5] = 1;
	zfdb_br_table_init(&w.table, &calls, NULL);
	real_kind = w.table.kind;
	kind = *real_kind;
	kind.step = kind_step;
	kind.send = kind_send;
	w.table.kind = &kind;
	/* a node that has a peer's row, as most that stand by */
	if (start & 4) {
		row_changes(1, false);
		operate(false);
		while (w.n_items)
			read_one();
	}
}

#define STARTS 8

/* The stop: an operation of its own for what is not settled, and the entry stays */
static void stop(void)
{
	bool stood;

	while (w.n_works)
		operate(false);
	stood = entry_stands(&w.k);
	w.other = false;
	zfdb_table_stop(&w.table);
	while (w.n_works)
		operate(false);
	if (!w.filters && stood != entry_stands(&w.k))
		wrong("the stop changes the entry");
}

static unsigned long walked;

/* The events of one order, then what they lead to: false if one of them cannot be */
static bool order_run(int start, const uint8_t *acts, int n, bool stops)
{
	bool ran = true;

	world_begin(start);
	for (int i = 0; i < n && ran && !w.wrong; i++) {
		ran = act(acts[i]);
		world_check();
	}
	if (ran && !w.wrong) {
		walked++;
		if (stops)
			stop();
		else
			settle();
	}
	zfdb_table_fini(&w.table);
	return ran || w.wrong;
}

static void order_print(int start, const uint8_t *acts, int n)
{
	printf("  %s, from %d:", w.wrong, start);
	for (int i = 0; i < n; i++)
		printf(" %s%s", act_names[acts[i]], i + 1 < n ? "," : "\n");
}

#define DEPTH 5
#define LONG  40

/* Every order of so many events, from every start */
static const char *check_orders(int depth, bool print)
{
	uint8_t acts[DEPTH] = {};

	for (int start = 0; start < STARTS; start++) {
		for (int n = 1; n <= depth; n++) {
			int i = 0;

			memset(acts, 0, sizeof(acts));
			while (i >= 0) {
				if (!order_run(start, acts, n, false) && !w.wrong) {
					/* no order that begins like this one can be */
				} else if (!w.wrong) {
					order_run(start, acts, n, true);
				}
				if (w.wrong) {
					if (print)
						order_print(start, acts, n);
					return w.wrong;
				}
				for (i = n - 1; i >= 0 && ++acts[i] == ACT_MAX; i--)
					acts[i] = 0;
			}
		}
	}
	return NULL;
}

/* Long ones, drawn: what cannot be is left out */
static const char *check_long(int orders, bool print)
{
	uint32_t seed = 1;

	for (int o = 0; o < orders; o++) {
		uint8_t acts[LONG];
		int n = 0;

		world_begin(o % STARTS);
		while (n < LONG && !w.wrong) {
			seed = seed * 1103515245 + 12345;
			acts[n] = (seed >> 16) % ACT_MAX;
			/* an answer is as likely as all the rest */
			if (seed >> 30 == 1)
				acts[n] = seed >> 29 & 1 ? A_DO : A_READ;
			if (w.n_works > QUEUE / 4 || w.n_items > QUEUE / 4)
				acts[n] = w.n_items > QUEUE / 4 ? A_READ : A_DO;
			if (!act(acts[n]))
				continue;
			n++;
			world_check();
		}
		if (!w.wrong) {
			walked++;
			if (o % 4)
				settle();
			else
				stop();
		}
		if (w.wrong && print)
			order_print(o % STARTS, acts, n);
		zfdb_table_fini(&w.table);
		if (w.wrong)
			return w.wrong;
	}
	return NULL;
}

/* ---- the queue ---- */

#define MANY 100000

static unsigned int turns_out(void *arg)
{
	return ZFDB_OUT_MAX;
}

static void turns_plan(void *arg)
{
}

static const struct zfdb_turns_calls turns_calls = { .out = turns_out, .plan = turns_plan };

/* A word that changes while its operation is out, with many keys due and no room for a turn */
static bool changed_word_is_next(void)
{
	struct zfdb_table device = {};
	struct zfdb_turns turns = { .calls = &turns_calls,
				    .bridge = &w.table,
				    .device = &device,
				    .out_max = ZFDB_OUT_MAX };
	unsigned int sends;
	bool ok;

	world_begin(4);
	zfdb_br_table_init(&device, &calls, NULL);
	act(A_ON);
	for (uint32_t i = 0; i < MANY; i++) {
		struct zfdb_key key = w.key;

		key.mac.octet[0] = 2;
		memcpy(&key.mac.octet[1], &i, sizeof(i));
		zfdb_table_kick(&w.table, &key);
	}
	act(A_PASS_ENDS);
	act(A_OFF);
	ok = w.n_works == 1 && w.works[0].op.gateway == ZFDB_GW_ASK_ON;
	sends = w.sends;
	if (ok)
		operate(false);
	while (w.n_items)
		read_one();
	zfdb_turns_look(&turns);
	ok &= !turns.planned && w.sends == sends + 1 && w.n_works == 1 &&
	      w.works[0].op.gateway == ZFDB_GW_ASK_OFF;
	/* the row beneath, while that one is out */
	act(A_ROUTE);
	ok &= w.sends == sends + 1;
	if (ok)
		operate(false);
	while (w.n_items)
		read_one();
	ok &= w.sends == sends + 2 && w.n_works == 1 && !w.works[0].op.wish.sticky && !w.wrong;
	zfdb_table_fini(&w.table);
	return ok;
}

static bool check_faults(void)
{
	bool all = true;

	for (fault = NO_FAULT + 1; fault < FAULT_MAX; fault++) {
		const char *why = check_operations();

		if (!why)
			why = check_orders(4, false);
		if (!why)
			why = check_long(20000, false);
		printf("  %s: %s\n", fault_names[fault], why ?: "NOT FOUND");
		all &= !!why;
	}
	fault = NO_FAULT;
	return all;
}

static bool nothing_wrong(const char *why)
{
	if (why)
		printf("  %s\n", why);
	return !why;
}

/* One order, by its start and the numbers of its events, with the state behind each */
static void order_show(int argc, char **argv)
{
	world_begin(atoi(argv[1]));
	for (int i = 2; i < argc; i++) {
		const struct zfdb_br_obj *obj;
		const struct zfdb_gw *gw;

		act(atoi(argv[i]));
		world_check();
		if (i + 1 == argc)
			settle();
		obj = obj_now();
		gw = gw_now();
		printf("%s: state %d, last %s, word %d%s known %d err %d, entry %d, out %d, to read %d%s%s\n",
		       act_names[atoi(argv[i])], obj ? obj->state : 0,
		       obj ? zfdb_br_outcome_name(obj->last.outcome) : "-", gw ? gw->word : 0,
		       gw && gw->wait ? " waits" : "", gw ? gw->known : 0, gw ? gw->err : 0,
		       entry_stands(&w.k), w.n_works, w.n_items, w.wrong ? ", " : "",
		       w.wrong ?: "");
	}
	zfdb_table_fini(&w.table);
}

int main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	if (argc > 2) {
		order_show(argc, argv);
		return 0;
	}
	check("operation: every row, word, wish and answer", nothing_wrong(check_operations()));
	printf("  %lu starts, %lu ends\n", op_starts, op_ends);
	check("row: every order of words, routes, answers and messages",
	      nothing_wrong(check_orders(DEPTH, true)));
	printf("  %lu orders\n", walked);
	walked = 0;
	check("row: long orders", nothing_wrong(check_long(200000, true)));
	printf("  %lu orders\n", walked);
	check("row: a word that changes is next, with 100,000 rows due", changed_word_is_next());
	check("faults: each is found", check_faults());
	return !!failures;
}
