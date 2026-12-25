// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The FDB next hops and groups of segments (zebra/zebra_evpn_nhg.c), without a
 * kernel:
 * - each operation, with every answer to each of its messages and with another
 *   writer in front of each,
 * - each event of an object in every state that four events bring it to,
 * - the tables with a model of the kernel, of the dataplane's queue and of a
 *   remote FIB. Peers, a MAC, refusals, lost and skipped operations, other
 *   writers, a read of the FDB, a restart and the stop come in random order,
 *   and between them the turns, answers and messages. At rest the kernel has
 *   what the peers alone say.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/memory.h"
#include "lib/printfrr.h"

#include "zebra/zebra_router.h"
#include "zebra/zebra_l2.h"
#include "zebra/zebra_vxlan.h"
#include "zebra/zebra_evpn_mh.h"
#include "zebra/zebra_evpn_nhg.h"

DEFINE_MGROUP(ZEBRA, "zebra");

#define HOP(i)	 (EVPN_NH_ID_TYPE_BIT | (i))
#define GROUP(i) (EVPN_NHG_ID_TYPE_BIT | (i))
#define INDEX(n) ((n) & (EVPN_NH_ID_MAX - 1))

static int failed;

static void result(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	failed |= !ok;
}

static struct ipaddr vtep(unsigned int last)
{
	struct ipaddr ip = { .ipa_type = IPADDR_V4 };

	ip.ipaddr_v4.s_addr = htonl(0xc0000200 + last);
	return ip;
}

/* ---- the kernel, of both parts ---- */

#define N 24

struct thing {
	enum znh_what what;
	/* not zebra's */
	bool foreign;
	bool weights;
	unsigned int gateway;
	/* of a group, by their index */
	uint32_t members;
};

static struct thing kernel[N];

static bool same_thing(const struct thing *a, const struct thing *b)
{
	return a->what == b->what && a->gateway == b->gateway && a->members == b->members &&
	       a->foreign == b->foreign && a->weights == b->weights;
}

static struct znh_found found_of(const struct thing *t)
{
	struct znh_found found = { .what = t->what, .weights = t->weights };

	found.gateway = vtep(t->gateway);
	for (unsigned int i = 1; i < N; i++) {
		if (!(t->members >> i & 1))
			continue;
		if (found.members.n == ZNH_FOUND_MAX)
			found.members.more = true;
		else
			found.members.ids[found.members.n++] = HOP(i);
	}
	return found;
}

static struct thing thing_of(const struct znh_wish *wish)
{
	struct thing t = { .what = wish->what };

	if (wish->what == ZNH_HOP)
		t.gateway = ntohl(wish->gateway.ipaddr_v4.s_addr) & 0xff;
	for (unsigned int i = 0; i < wish->n; i++)
		t.members |= 1U << INDEX(wish->members[i]);
	return t;
}

/* gateway 2 is of another family in this walk, or the kernel never takes it */
static bool mixed, takes_no_2;

static bool kernel_takes(const struct thing *t)
{
	unsigned int gateways = 0;

	if (t->what == ZNH_HOP)
		return !(takes_no_2 && t->gateway == 2);
	for (unsigned int i = 1; i < N; i++) {
		if (!(t->members >> i & 1))
			continue;
		if (kernel[i].what != ZNH_HOP)
			return false;
		gateways |= 1U << kernel[i].gateway;
	}
	return !(mixed && gateways >> 2 & 1 && gateways >> 1 & 1);
}

/* ---- one operation ---- */

#define AT 3

/* What happens in front of a message: nothing, a refusal, a lost answer or another writer */
static const struct thing writers[] = {
	{ .what = ZNH_NONE },
	{ .what = ZNH_OTHER, .foreign = true },
	{ .what = ZNH_HOP, .gateway = 1 },
	{ .what = ZNH_GROUP, .members = 1 << 4 },
	{ .what = ZNH_GROUP, .members = 1 << 5 | 1 << 6 },
};
#define CHOICES (array_size(writers) + 3)

struct op_run {
	unsigned int choices[ZNH_MSG_MAX];
	unsigned int messages;
	unsigned int deleted;
	/* another writer behind the last look and the last write that was taken */
	bool late;
	struct znh_operation op;
};

static struct znh_answer kernel_answers(enum zfdb_dev_msg msg, const struct znh_wish *put,
					struct op_run *run)
{
	struct znh_answer answer = { .kind = ZFDB_DEV_ANSWER_TAKEN };
	struct thing *t = &kernel[AT], now = thing_of(put);
	int err = 0;

	switch (msg) {
	case ZFDB_DEV_MSG_LOOK:
		run->late = false;
		if (t->what == ZNH_NONE) {
			err = ENOENT;
			break;
		}
		answer.kind = ZFDB_DEV_ANSWER_ROW;
		answer.found = found_of(t);
		break;
	case ZFDB_DEV_MSG_CREATE:
		if (!kernel_takes(&now))
			err = EINVAL;
		else if (t->what != ZNH_NONE)
			err = EEXIST;
		else
			*t = now;
		break;
	case ZFDB_DEV_MSG_PUT:
		if (!kernel_takes(&now))
			err = EINVAL;
		else if (t->what == ZNH_NONE)
			err = ENOENT;
		else if (t->what != now.what)
			err = EINVAL;
		else
			*t = now;
		break;
	case ZFDB_DEV_MSG_DELETE:
		if (t->what == ZNH_NONE)
			err = ENOENT;
		run->deleted += !err;
		*t = (struct thing){};
		break;
	case ZFDB_DEV_MSG_END:
		break;
	}
	if (err)
		answer = (struct znh_answer){ .kind = ZFDB_DEV_ANSWER_ERROR, .err = err };
	/* a write that finds nothing says what is there as a look does */
	if (!err || err == ENOENT)
		run->late = false;
	return answer;
}

static void op_run(struct op_run *run, const struct thing *start)
{
	struct znh_answer answer = {};
	enum zfdb_dev_msg msg;

	memset(kernel, 0, sizeof(kernel));
	kernel[AT] = *start;
	kernel[4] = (struct thing){ .what = ZNH_HOP, .gateway = 1 };
	kernel[5] = (struct thing){ .what = ZNH_HOP, .gateway = 2 };
	kernel[6] = (struct thing){ .what = ZNH_HOP, .gateway = 3 };
	run->messages = run->deleted = 0;
	run->late = false;
	for (msg = znh_next(&run->op, NULL); msg != ZFDB_DEV_MSG_END;
	     msg = znh_next(&run->op, &answer)) {
		unsigned int choice = run->messages < ZNH_MSG_MAX ? run->choices[run->messages] : 0;

		if (++run->messages > ZNH_MSG_MAX)
			return;
		if (choice >= 3) {
			kernel[AT] = writers[choice - 3];
			run->late = true;
		}
		if (choice == 1 && msg != ZFDB_DEV_MSG_LOOK) {
			answer = (struct znh_answer){ .kind = ZFDB_DEV_ANSWER_ERROR,
						      .err = ENOMEM };
			continue;
		}
		answer = kernel_answers(msg, &run->op.put, run);
		if (choice == 1 || choice == 2)
			answer = (struct znh_answer){ .kind = ZFDB_DEV_ANSWER_LOST };
	}
}

static const char *op_wrong(const struct op_run *run, const struct znh_wish *wish)
{
	const struct znh_result *res = &run->op.result;
	const struct thing *t = &kernel[AT], want = thing_of(wish);
	uint32_t members = 0;

	for (unsigned int i = 0; i < res->members.n; i++)
		members |= 1U << INDEX(res->members.ids[i]);
	/* more than were read: these are part of it */
	if (res->members.more && !(members & ~t->members))
		members = t->members;
	if (run->messages > ZNH_MSG_MAX)
		return "more messages than an operation has";
	if (run->deleted && !znh_may_delete(&run->op))
		return "it deletes, and it did not wait for a read";
	if (wish->what == ZNH_NONE && res->outcome != ZNH_ENDED && res->outcome != ZNH_NOT_KNOWN)
		return "an end with another outcome";
	switch (res->outcome) {
	case ZNH_ENDED:
		return t->what == ZNH_NONE ? NULL : "none, and something is there";
	case ZNH_STANDS:
	case ZNH_MADE:
	case ZNH_CHANGED:
		if (!same_thing(t, &want))
			return "it is not there as wished";
		if (res->err)
			return "it is there as wished, with an error";
		return members == want.members ? NULL : "it is there, and the result has others";
	case ZNH_KEPT:
		if (wish->what != ZNH_GROUP || !members || members & ~want.members)
			return "kept, with a member that is not wished";
		if (same_thing(t, &want) || !res->err)
			return "kept, and it is all that is wished";
		return t->members == members ? NULL : "kept, and it has others";
	case ZNH_REFUSED:
		if (!res->err)
			return "refused without an error";
		if (wish->what != ZNH_GROUP)
			return NULL;
		return run->late || t->members == members ? NULL : "refused, and it has others";
	case ZNH_IN_THE_WAY:
		if (run->op.leave)
			return "in the way, and it might delete";
		return run->late || t->what != wish->what ? NULL : "in the way of its own kind";
	case ZNH_NOT_KNOWN:
		return NULL;
	case ZNH_OUTCOME_NONE:
	case ZNH_NO_KERNEL:
		break;
	}
	return "no outcome";
}

/* The next row of choices that differs in a message that was sent. False behind the last one */
static bool choices_next(struct op_run *run)
{
	for (unsigned int i = run->messages; i-- > 0;) {
		if (++run->choices[i] < CHOICES)
			return true;
		run->choices[i] = 0;
	}
	return false;
}

static void operations(const char *name)
{
	struct thing starts[16], wishes[16];
	unsigned int n_starts = 0, n_wishes = 0, runs = 0, by[ZNH_NO_KERNEL + 1] = {};
	const char *wrong = NULL;

	starts[n_starts++] = (struct thing){ .what = ZNH_NONE };
	for (unsigned int i = 1; i < 3; i++)
		starts[n_starts++] = (struct thing){ .what = ZNH_HOP, .gateway = i };
	for (unsigned int i = 1; i < 8; i++)
		starts[n_starts++] = (struct thing){ .what = ZNH_GROUP, .members = i << 4 };
	memcpy(wishes, starts, sizeof(starts));
	n_wishes = n_starts;
	starts[n_starts++] = (struct thing){ .what = ZNH_OTHER, .foreign = true };
	starts[n_starts++] =
		(struct thing){ .what = ZNH_GROUP, .members = 3 << 4, .weights = true };
	/* more members than are read */
	starts[n_starts++] = (struct thing){ .what = ZNH_GROUP,
					     .members = 0xfffff0 | 1 << 1 | 1 << 2 };

	for (unsigned int s = 0; s < n_starts * n_wishes * 4 && !wrong; s++) {
		const struct thing *want = &wishes[s / 4 % n_wishes];
		struct znh_wish wish = { .what = want->what };
		struct op_run run = {};

		if (want->what == ZNH_HOP)
			wish.gateway = vtep(want->gateway);
		for (unsigned int i = 1; i < N; i++)
			if (want->members >> i & 1)
				znh_wish_member(&wish, HOP(i));
		if (s & 2 && want->what == ZNH_NONE)
			continue;
		do {
			run.op = (struct znh_operation){
				.kind = want->what == ZNH_HOP ? ZNH_HOP : ZNH_GROUP,
				.wish = wish,
				.ours = s & 1,
				.leave = s & 2,
			};
			op_run(&run, &starts[s / 4 / n_wishes]);
			runs++;
			by[run.op.result.outcome]++;
			wrong = op_wrong(&run, &wish);
		} while (!wrong && choices_next(&run));
		if (wrong)
			printf("  %s: start %u, wish %u, ours %u, leave %u, choices %u %u %u %u %u\n",
			       wrong, s / 4 / n_wishes, s / 4 % n_wishes, s & 1, s >> 1 & 1,
			       run.choices[0], run.choices[1], run.choices[2], run.choices[3],
			       run.choices[4]);
	}
	for (unsigned int i = ZNH_ENDED; i <= ZNH_NOT_KNOWN; i++)
		if (!by[i])
			wrong = "an outcome that no walk has";
	printf("  %u runs\n", runs);
	result(name, !wrong);
}

/* ---- one object ---- */

/* What the object may do, followed beside it */
struct shadow {
	bool out, asked, in_kernel, may_leave, unsure, refused, first;
	enum znh_what sent;
};

enum step_event {
	SE_KICK,
	SE_SEND_NONE,
	SE_SEND_HOP,
	SE_SEND_OTHER,
	SE_SLEEP,
	SE_NOT_QUEUED,
	SE_PAUSE_OVER,
	SE_LATE,
	/* and the answers, by their outcome */
	SE_ANSWER,
	SE_N = SE_ANSWER + ZNH_NO_KERNEL + 1,
};

static const char *object_event(struct znh_obj *obj, struct shadow *sh, unsigned int e,
				int64_t *now)
{
	struct znh_event ev = { .now = *now }, queued = { .kind = ZFDB_EV_QUEUED, .now = *now };
	static uint32_t requests;
	bool changed = obj->changed;
	enum zfdb_state was = obj->state;
	struct znh_do todo;

	switch (e) {
	case SE_KICK:
		ev.kind = ZFDB_EV_KICK;
		ev.waits = ev.device_lives = true;
		znh_step(obj, &ev);
		if (was == ZFDB_OUT ? obj->state != ZFDB_OUT || !obj->changed
				    : obj->state != ZFDB_DUE)
			return "a kick is lost";
		return NULL;
	case SE_SEND_NONE:
	case SE_SEND_HOP:
	case SE_SEND_OTHER:
	case SE_SLEEP:
	case SE_NOT_QUEUED:
		if (obj->state != ZFDB_DUE)
			return NULL;
		ev.kind = ZFDB_EV_SEND;
		ev.asleep = e == SE_SLEEP;
		if (e == SE_SEND_HOP || e == SE_SEND_OTHER || e == SE_NOT_QUEUED)
			ev.wish = (struct znh_wish){ .what = ZNH_HOP,
						     .gateway = vtep(e == SE_SEND_OTHER ? 2 : 1) };
		todo = znh_step(obj, &ev);
		if (!todo.send)
			return obj->state == ZFDB_HOLD || e == SE_SLEEP ? NULL : "it is not sent";
		if (todo.leave != (sh->may_leave && ev.wish.what != ZNH_NONE))
			return "leave to delete without a thing in the way, or used twice";
		queued.request = e == SE_NOT_QUEUED ? 0 : ++requests;
		znh_step(obj, &queued);
		if (e == SE_NOT_QUEUED) {
			sh->sent = ev.wish.what;
			return obj->state == ZFDB_HOLD ? NULL : "one that was not queued is out";
		}
		sh->out = true;
		sh->may_leave = false;
		sh->first = !sh->asked;
		sh->sent = ev.wish.what;
		sh->asked = ev.wish.what != ZNH_NONE;
		return obj->state == ZFDB_OUT ? NULL : "it was queued and is not out";
	case SE_PAUSE_OVER:
		*now += ZFDB_PAUSE_MAX;
		ev.now = *now;
		ev.kind = ZFDB_EV_PAUSE_OVER;
		znh_step(obj, &ev);
		return obj->state == ZFDB_HOLD ? "a pause without an end" : NULL;
	case SE_LATE:
		ev.kind = ZFDB_EV_ANSWER;
		ev.request = obj->request + 1;
		ev.outcome = ZNH_ENDED;
		todo = znh_step(obj, &ev);
		return obj->state == was && !todo.answered ? NULL : "a late answer counts";
	}

	/* an answer, of the outcomes that the operation can have */
	ev.outcome = e - SE_ANSWER;
	if (obj->state != ZFDB_OUT || ev.outcome == ZNH_OUTCOME_NONE || ev.outcome == ZNH_KEPT ||
	    (sh->sent == ZNH_NONE && ev.outcome != ZNH_ENDED && ev.outcome != ZNH_NOT_KNOWN &&
	     ev.outcome != ZNH_NO_KERNEL) ||
	    (sh->sent != ZNH_NONE && ev.outcome == ZNH_ENDED))
		return NULL;
	ev.kind = ZFDB_EV_ANSWER;
	ev.request = obj->request;
	todo = znh_step(obj, &ev);
	sh->out = false;
	{
		bool there = ev.outcome == ZNH_STANDS || ev.outcome == ZNH_MADE ||
			     ev.outcome == ZNH_CHANGED;
		bool ends = ev.outcome == ZNH_ENDED ||
			    (sh->sent == ZNH_NONE && ev.outcome == ZNH_NO_KERNEL && !sh->in_kernel);
		bool lost = (ev.outcome == ZNH_MADE && !sh->first) || (there && sh->unsure);

		if (todo.lost != lost)
			return "what named it is written again, or not, against the answer";
		if (changed ? obj->state != ZFDB_DUE : (obj->state == ZFDB_NONE) != ends)
			return "the number is free too early or never";
		if (ends) {
			sh->in_kernel = false;
			return NULL;
		}
		if (there && !changed && obj->state != ZFDB_SETTLED)
			return "a good answer leaves work";
		if (ev.outcome == ZNH_IN_THE_WAY && obj->state != ZFDB_DUE)
			return "what is in the way waits for a pause";
		if ((ev.outcome == ZNH_REFUSED || ev.outcome == ZNH_NOT_KNOWN) && !changed &&
		    obj->state != ZFDB_HOLD)
			return "a failure is not tried again";
		if (there || ev.outcome == ZNH_NOT_KNOWN)
			sh->unsure = !there;
		if (there || ev.outcome == ZNH_REFUSED || ev.outcome == ZNH_IN_THE_WAY)
			sh->refused = !there;
		sh->in_kernel |= ev.outcome != ZNH_NO_KERNEL;
		sh->may_leave = ev.outcome == ZNH_IN_THE_WAY;
	}
	return NULL;
}

/* Each sequence of n events behind those of the start */
static void objects(const char *name, const unsigned int *start, unsigned int n_start,
		    unsigned int n)
{
	const struct znh_wish hop = { .what = ZNH_HOP, .gateway = vtep(1) }, none = {};
	unsigned int events[8], sequences = 0;
	const char *wrong = NULL;

	assert(n_start + n <= array_size(events));
	for (unsigned int i = 0; i < n_start; i++)
		events[i] = start[i];
	for (unsigned int x = 0; !wrong; x++) {
		struct shadow sh = {};
		struct znh_obj obj = {};
		unsigned int y = x;
		int64_t now = 1;

		for (unsigned int i = 0; i < n; i++, y /= SE_N)
			events[n_start + i] = y % SE_N;
		if (y)
			break;
		object_event(&obj, &sh, SE_KICK, &now);
		obj.kind = ZNH_HOP;
		for (unsigned int i = 0; i < n_start + n && !wrong; i++) {
			wrong = object_event(&obj, &sh, events[i], &now);
			if (obj.state == ZFDB_NONE)
				break;
			if (!wrong && znh_usable(&obj, &hop) != (sh.asked && !sh.refused))
				wrong = "it may be named, or not, against the last request and answer";
			if (!wrong && znh_usable(&obj, &none))
				wrong = "nobody wants it and it may be named";
		}
		sequences++;
	}
	if (wrong) {
		printf("  %s: events", wrong);
		for (unsigned int i = 0; i < n_start + n; i++)
			printf(" %u", events[i]);
		printf("\n");
	}
	printf("  %u sequences\n", sequences);
	result(name, !wrong);
}

static void all_objects(void)
{
	static const unsigned int in_the_way[] = { SE_SEND_HOP, SE_ANSWER + ZNH_IN_THE_WAY,
						   SE_SEND_HOP };

	objects("each event of an object behind every four others", NULL, 0, 5);
	objects("each event behind the operation that may delete, and three others", in_the_way,
		array_size(in_the_way), 4);
}

/* ---- the tables ---- */

/* With a number as its argument the program walks so many times as much */
static unsigned int times = 1;

enum owner { OWNER_A = 0, OWNER_B, OWNER_SEG1, OWNER_SEG2, OWNERS };
enum op_type { OP_THING, OP_DEVICE, OP_BRIDGE, OP_PORT };

/* a row of zebra: that of the device, or one of the two keys of the bridge */
struct row {
	bool there, due, out, changed, held_back, asleep;
	unsigned int sent;
	/* the bridge's: what the remote FIB was told last */
	unsigned int told;
	uint32_t request;
};

struct queued {
	enum op_type type;
	/* a thing's number, or which key of the bridge */
	uint32_t number;
	uint32_t request;
	/* a row's or port's group by its index, 0 for none */
	unsigned int to;
	/* the words are of the device's row too, and no kernel hears them */
	bool device, words_alone;
	struct znh_operation op;
};

struct answered {
	enum op_type type;
	uint32_t number;
	uint32_t request;
	bool refused, none;
	struct znh_result result;
};

#define QUEUE 64

static struct world {
	struct znh_tables tables;
	/* the facts: peers[segment][1 or 2], the segment of the MAC */
	bool peers[3][3];
	unsigned int mac;
	bool filters, ending;
	uint32_t numbers[OWNERS];
	bool used[N];
	struct row device, bridge[2];
	/* the key of the bridge that spoke last of the device's row, and 1 */
	unsigned int speaker;
	unsigned int port;

	struct queued queue[QUEUE], waits[QUEUE];
	unsigned int n_queue, n_waits;
	struct answered answers[QUEUE];
	unsigned int n_answers;
	struct {
		uint32_t number;
		bool deleted;
	} bells[QUEUE];
	unsigned int n_bells;
	uint32_t requests;
	int64_t now;

	unsigned int row;
	/* of an earlier zebra */
	bool row_old;
	struct {
		unsigned int device, bridge[2], port;
	} listener;

	/* what the outside does */
	bool refuses, row_refuses, loses, skips, deaf, reads, unswept, stopped;
	/* it has been done: some promises hold only without it */
	bool caused, foreign, row_refused, skipped, again;
	bool full;
	const char *wrong;
} w;

static bool one_way;

static void wrong(const char *what)
{
	if (!w.wrong)
		w.wrong = what;
}

static uint32_t number_of(unsigned int index)
{
	/* one row of indexes for both kinds, so a text names each thing once */
	return znh_find(&w.tables, GROUP(index)) ? GROUP(index) : HOP(index);
}

static void queue(struct queued q)
{
	if (w.n_queue == QUEUE)
		w.full = true;
	else
		w.queue[w.n_queue++] = q;
}

static void bell(unsigned int index, enum znh_what what, bool deleted)
{
	if (w.deaf || w.stopped)
		return;
	if (w.n_bells == QUEUE) {
		w.full = true;
		return;
	}
	w.bells[w.n_bells].number = what == ZNH_HOP ? HOP(index) : GROUP(index);
	w.bells[w.n_bells++].deleted = deleted;
}

/* ---- zebra's side ---- */

static bool peer_wanted(enum owner owner)
{
	unsigned int peer = owner == OWNER_A ? 1 : 2;

	return !w.ending && (w.peers[1][peer] || w.peers[2][peer]);
}

static void owner_wish(enum owner owner, struct znh_wish *wish)
{
	unsigned int first = 1, last = 2, segment = owner == OWNER_SEG1 ? 1 : 2;

	if (w.ending)
		return;
	if (owner <= OWNER_B) {
		if (!peer_wanted(owner))
			return;
		wish->what = ZNH_HOP;
		wish->gateway = vtep(owner + 1);
		return;
	}
	/* the way of segment 1's MACs: the first peer, or the other one without it */
	if (one_way && segment == 2) {
		segment = 1;
		first = last = w.peers[1][1] ? 1 : 2;
	}
	for (unsigned int peer = first; peer <= last; peer++) {
		uint32_t hop = w.numbers[peer - 1];

		if (w.peers[segment][peer] && hop && znh_named(&w.tables, hop))
			znh_wish_member(wish, hop);
	}
}

static enum owner owners[OWNERS] = { OWNER_A, OWNER_B, OWNER_SEG1, OWNER_SEG2 };

static void call_wish(void *arg, uint32_t number, void *owner, struct znh_wish *wish)
{
	owner_wish(*(enum owner *)owner, wish);
}

static uint32_t call_send(void *arg, uint32_t number, const struct znh_operation *op)
{
	queue((struct queued){
		.type = OP_THING, .number = number, .request = ++w.requests, .op = *op });
	return w.requests;
}

/* A thing is wanted, not any more, or otherwise */
static void owner_changed(enum owner owner, bool kick)
{
	struct znh_wish wish = {};
	uint32_t number = w.numbers[owner];

	if (number && owner <= OWNER_B && !peer_wanted(owner)) {
		w.numbers[owner] = 0;
		znh_disown(&w.tables, number);
		number = 0;
	}
	if (number) {
		if (kick)
			znh_kick(&w.tables, number);
		else
			znh_changed(&w.tables, number);
		return;
	}
	owner_wish(owner, &wish);
	if (wish.what == ZNH_NONE)
		return;
	for (unsigned int i = 1; i < N; i++) {
		if (w.used[i])
			continue;
		w.used[i] = true;
		w.numbers[owner] = owner <= OWNER_B ? HOP(i) : GROUP(i);
		znh_want(&w.tables, wish.what, w.numbers[owner], &owners[owner]);
		return;
	}
	wrong("no number is left");
}

/* The group for the MAC's rows, by its index */
static unsigned int row_wish(void)
{
	uint32_t number = w.mac ? w.numbers[w.mac == 1 ? OWNER_SEG1 : OWNER_SEG2] : 0;

	return number && znh_named(&w.tables, number) ? INDEX(number) : 0;
}

static void rows_due(void)
{
	unsigned int to = row_wish();

	if (w.device.there || to) {
		w.device.there = w.device.due = true;
		w.device.held_back = false;
		w.device.request = 0;
	}
	for (unsigned int k = 0; k < 2; k++) {
		struct row *row = &w.bridge[k];

		if (row->asleep || !(row->there || (to && k == w.filters)))
			continue;
		row->there = true;
		if (row->out)
			row->changed = true;
		else
			row->due = true;
	}
}

static void port_told(void)
{
	uint32_t number = w.numbers[OWNER_SEG1];
	unsigned int to = number && znh_named(&w.tables, number) ? INDEX(number) : 0;

	if (to == w.port)
		return;
	w.port = to;
	queue((struct queued){ .type = OP_PORT, .to = to });
}

static void call_turned(void *arg, uint32_t number, void *owner)
{
	unsigned int index = INDEX(number);

	if (!CHECK_FLAG(number, EVPN_NHG_ID_TYPE_BIT)) {
		owner_changed(OWNER_SEG1, true);
		owner_changed(OWNER_SEG2, true);
		return;
	}
	port_told();
	if ((w.mac && w.numbers[w.mac == 1 ? OWNER_SEG1 : OWNER_SEG2] == number) ||
	    w.device.sent == index || w.bridge[0].told == index || w.bridge[1].told == index)
		rows_due();
}

static void call_let_go(void *arg, uint32_t number, void *owner)
{
	w.numbers[*(enum owner *)owner] = 0;
}

static void call_is_free(void *arg, uint32_t number)
{
	const struct thing *t = &kernel[INDEX(number)];

	if (t->what != ZNH_NONE && !t->foreign)
		wrong("a number is free and the kernel has zebra's thing there");
	w.used[INDEX(number)] = false;
}

static void call_refusal(void *arg, uint32_t number, const struct znh_wish *wish, int err)
{
}

static int64_t call_now(void *arg)
{
	return w.now;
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

static const struct znh_calls calls = {
	.now = call_now,
	.forget = call_forget,
	.wake = call_wake,
	.wake_at = call_wake_at,
	.wish = call_wish,
	.send = call_send,
	.turned = call_turned,
	.let_go = call_let_go,
	.is_free = call_is_free,
	.refusal = call_refusal,
};

/* The MAC has a segment with a peer, and nothing was refused: its rows change in place */
static void row_goes_away(unsigned int from)
{
	unsigned int segment = one_way ? 1 : w.mac;

	if (from && w.mac && !w.caused && !w.ending && !mixed && !takes_no_2 &&
	    (w.peers[segment][1] || w.peers[segment][2]))
		wrong("the row of a MAC goes away that has another way");
}

static void row_names(unsigned int to, unsigned int before)
{
	if (to)
		znh_hold(&w.tables, GROUP(to));
	if (before)
		znh_release(&w.tables, GROUP(before));
}

/* The key takes back what it has told, and the device's row with it if it spoke of it last */
static bool device_too(unsigned int k)
{
	if (w.speaker != k + 1)
		return false;
	w.speaker = 0;
	return true;
}

static void device_send(void);

static void bridge_send(unsigned int k, bool pass)
{
	struct row *row = &w.bridge[k];
	unsigned int to = k == w.filters ? row_wish() : 0, before = row->told;
	struct queued q = { .type = OP_BRIDGE, .number = k };

	if (!k && w.filters) {
		if (row->due) {
			row->due = false;
			row->asleep = true;
		}
		return;
	}
	if (pass ? !row->out || to == row->sent : !row->due)
		return;
	if (to && w.device.due)
		device_send();
	if (!to) {
		if (k == w.filters)
			row_goes_away(before);
		q.device = before && device_too(k);
	} else if (before != to || w.speaker != k + 1) {
		q.device = true;
		w.speaker = k + 1;
	}
	row->due = row->changed = false;
	row->out = true;
	row->sent = row->told = q.to = to;
	row->request = q.request = ++w.requests;
	queue(q);
	row_names(to, before);
}

static void device_send(void)
{
	struct row *row = &w.device;
	unsigned int to = row_wish(), before = row->sent;

	if (!row->due)
		return;
	if (!to)
		for (unsigned int k = 0; k < 2; k++)
			bridge_send(k, !w.bridge[k].due);
	if (!to)
		row_goes_away(before);
	row->due = false;
	row->out = true;
	row->sent = to;
	row->request = ++w.requests;
	queue((struct queued){ .type = OP_DEVICE, .request = row->request, .to = to });
	row_names(to, before);
}

static bool things_due(void)
{
	return zfdb_table_has_due(&w.tables.hops) || zfdb_table_has_due(&w.tables.groups);
}

/* What a route does at once: the things go in front */
static void rows_send(void)
{
	znh_send_due(&w.tables);
	bridge_send(w.filters, false);
	device_send();
}

static void turn(void)
{
	for (unsigned int i = 0; i < 100; i++) {
		if (things_due())
			znh_send_due(&w.tables);
		else if (w.bridge[0].due)
			bridge_send(0, false);
		else if (w.bridge[1].due)
			bridge_send(1, false);
		else if (w.device.due)
			device_send();
		else
			return;
	}
	wrong("there is always something due");
}

static void filter(void)
{
	struct row *row = &w.bridge[0];

	w.filters = !w.filters;
	if (w.filters && row->told) {
		queue((struct queued){
			.type = OP_BRIDGE, .device = device_too(0), .words_alone = true });
		row_names(0, row->told);
		row->told = 0;
	}
	if (!w.filters)
		row->asleep = false;
	rows_due();
}

/* Also a next hop that another program has put there, unless its end is out */
static void what_was_seen_is_held(const struct answered *a)
{
	const uint32_t *hops;
	unsigned int n = znh_held_by(&w.tables, a->number, &hops);

	for (unsigned int i = 0; i < a->result.members.n; i++) {
		const struct znh_obj *hop = znh_find(&w.tables, a->result.members.ids[i]);
		bool held = false;

		for (unsigned int j = 0; j < n; j++)
			held |= hops[j] == a->result.members.ids[i];
		if (!held && hop && (hop->state != ZFDB_OUT || hop->sent.what != ZNH_NONE))
			wrong("a group was seen with a next hop that it does not hold");
	}
}

static void take_answer(const struct answered *a)
{
	struct row *row = a->type == OP_DEVICE ? &w.device : &w.bridge[a->number];

	if (a->type == OP_THING) {
		znh_answered(&w.tables, a->number, a->request, &a->result);
		if (a->result.outcome == ZNH_REFUSED || a->result.outcome == ZNH_KEPT)
			what_was_seen_is_held(a);
		return;
	}
	if (!row->out || row->request != a->request)
		return;
	row->out = false;
	/* a row that is refused has its group looked at */
	if (a->refused && row->sent)
		znh_kick(&w.tables, GROUP(row->sent));
	if (a->refused)
		row->held_back = true;
	else if (a->none)
		row->there = false;
	if (row->changed) {
		row->changed = false;
		row->there = row->due = true;
	}
}

/* ---- the kernel's side ---- */

static void row_ends(unsigned int group, bool own)
{
	if (w.row != group)
		return;
	if (own && w.reads)
		wrong("a row ends under a read of the FDB");
	if (own && !w.foreign && !w.row_refused && !w.row_old)
		wrong("a group ends under a row that names it");
	w.row = 0;
	w.row_old = false;
}

static void kernel_deletes(unsigned int index, bool own)
{
	enum znh_what what = kernel[index].what;

	if (what == ZNH_NONE)
		return;
	if (own && w.reads && kernel[index].foreign && what == ZNH_OTHER)
		wrong("the row of somebody else ends under a read of the FDB");
	kernel[index] = (struct thing){};
	if (!own)
		bell(index, what, true);
	if (what == ZNH_GROUP)
		row_ends(index, own);
	if (what != ZNH_HOP)
		return;
	for (unsigned int g = 1; g < N; g++) {
		if (!(kernel[g].members >> index & 1))
			continue;
		if (own && !w.foreign && !w.stopped)
			wrong("a next hop ends that a group of the kernel has");
		kernel[g].members &= ~(1U << index);
		if (!own)
			bell(g, ZNH_GROUP, !kernel[g].members);
		if (kernel[g].members)
			continue;
		kernel[g] = (struct thing){};
		row_ends(g, own);
	}
}

static struct znh_answer thing_answer(enum zfdb_dev_msg msg, unsigned int index,
				      const struct znh_wish *put)
{
	struct znh_answer answer = { .kind = ZFDB_DEV_ANSWER_TAKEN };
	struct thing *t = &kernel[index], now = thing_of(put);
	int err = 0;

	if (msg == ZFDB_DEV_MSG_LOOK) {
		if (t->what == ZNH_NONE)
			return (struct znh_answer){ .kind = ZFDB_DEV_ANSWER_ERROR, .err = ENOENT };
		answer.kind = ZFDB_DEV_ANSWER_ROW;
		answer.found = found_of(t);
		return answer;
	}
	if (w.refuses) {
		w.refuses = false;
		err = ENOMEM;
	} else if (msg == ZFDB_DEV_MSG_DELETE) {
		if (t->what == ZNH_NONE)
			err = ENOENT;
		kernel_deletes(index, true);
	} else if (!kernel_takes(&now)) {
		err = EINVAL;
	} else if (msg == ZFDB_DEV_MSG_CREATE) {
		if (t->what != ZNH_NONE)
			err = EEXIST;
		else
			*t = now;
	} else {
		if (t->what == ZNH_NONE)
			err = ENOENT;
		else if (t->what != now.what)
			err = EINVAL;
		else
			*t = now;
	}
	if (err)
		answer = (struct znh_answer){ .kind = ZFDB_DEV_ANSWER_ERROR, .err = err };
	return answer;
}

static struct znh_result thing_done(struct queued *q)
{
	struct znh_operation *op = &q->op;
	struct znh_answer answer = {};
	unsigned int index = INDEX(q->number);
	enum zfdb_dev_msg msg;

	if (w.skips) {
		w.skips = false;
		return (struct znh_result){ .outcome = ZNH_NO_KERNEL };
	}
	for (msg = znh_next(op, NULL); msg != ZFDB_DEV_MSG_END; msg = znh_next(op, &answer))
		answer = thing_answer(msg, index, &op->put);
	if (op->result.outcome == ZNH_REFUSED && !w.caused && !mixed)
		wrong("a thing is refused without a cause");
	if (op->result.outcome == ZNH_KEPT && kernel[index].members & ~thing_of(&op->wish).members)
		wrong("a refused change keeps a node that has gone");
	if (op->result.outcome == ZNH_ENDED && op->kind == ZNH_GROUP &&
	    (w.listener.device == index || w.listener.bridge[0] == index ||
	     w.listener.bridge[1] == index || w.listener.port == index))
		wrong("a group ends that a remote FIB or a port names");
	if (w.loses) {
		w.loses = false;
		return (struct znh_result){ .outcome = ZNH_NOT_KNOWN };
	}
	return op->result;
}

static void operation_runs(struct queued *q)
{
	struct answered a = { .type = q->type, .number = q->number, .request = q->request };

	switch (q->type) {
	case OP_PORT:
		w.listener.port = q->to;
		return;
	case OP_BRIDGE:
		w.listener.bridge[q->number] = q->to;
		if (q->device)
			w.listener.device = q->to;
		if (q->words_alone)
			return;
		a.none = !q->to;
		break;
	case OP_DEVICE:
		a.none = !q->to;
		if (w.row_refuses) {
			w.row_refuses = false;
			a.refused = true;
			break;
		}
		a.refused = q->to && kernel[q->to].what != ZNH_GROUP;
		if (a.refused && !w.caused)
			wrong("a row names a group that is not there");
		w.row = a.refused ? 0 : q->to;
		w.row_old = false;
		break;
	case OP_THING:
		a.result = thing_done(q);
		break;
	}
	if (w.stopped)
		return;
	if (w.n_answers == QUEUE)
		w.full = true;
	else
		w.answers[w.n_answers++] = a;
}

/* It can take a row away, so it waits for a read of the FDB */
static bool of_the_fdb(const struct queued *q)
{
	return q->type == OP_DEVICE || q->type == OP_BRIDGE ||
	       (q->type == OP_THING && znh_may_delete(&q->op));
}

/* The lists of one batch: next hops, groups, rows, the bridge's, rows that end, ends */
#define LISTS 6

static unsigned int list_of(const struct queued *q)
{
	switch (q->type) {
	case OP_THING:
		if (q->op.wish.what == ZNH_NONE)
			return 5;
		return q->op.kind == ZNH_HOP ? 0 : 1;
	case OP_DEVICE:
		return q->to ? 2 : 4;
	case OP_BRIDGE:
	case OP_PORT:
		break;
	}
	return 3;
}

/* The dataplane takes so many in one batch */
static void kernel_runs(unsigned int most)
{
	static struct queued lists[LISTS][QUEUE], batch[QUEUE];
	unsigned int n[LISTS] = {}, n_batch = MIN(most, w.n_queue), taken = 0;

	memcpy(batch, w.queue, n_batch * sizeof(batch[0]));
	w.n_queue -= n_batch;
	memmove(w.queue, &w.queue[n_batch], w.n_queue * sizeof(w.queue[0]));
	for (unsigned int i = 0; i <= n_batch; i++) {
		struct queued *q = &batch[i];
		bool ends = i == n_batch || q->type == OP_PORT;

		if (!ends && w.reads && of_the_fdb(q)) {
			if (w.n_waits == QUEUE)
				w.full = true;
			else
				w.waits[w.n_waits++] = *q;
			continue;
		}
		/* a second operation on one number is behind the first */
		for (unsigned int l = 0; !ends && l < LISTS; l++)
			for (unsigned int j = 0; j < n[l]; j++)
				ends |= lists[l][j].type == q->type &&
					lists[l][j].number == q->number;
		for (unsigned int l = 0; ends && l < LISTS; l++) {
			for (unsigned int j = 0; j < n[l]; j++, taken++)
				operation_runs(&lists[l][j]);
			n[l] = 0;
		}
		if (i == n_batch)
			break;
		if (q->type == OP_PORT)
			operation_runs(q);
		else
			lists[list_of(q)][n[list_of(q)]++] = *q;
	}
}

static void read_ends(void)
{
	w.reads = false;
	if (w.n_waits + w.n_queue > QUEUE) {
		w.full = true;
		return;
	}
	memmove(&w.queue[w.n_waits], w.queue, w.n_queue * sizeof(w.queue[0]));
	memcpy(w.queue, w.waits, w.n_waits * sizeof(w.queue[0]));
	w.n_queue += w.n_waits;
	w.n_waits = 0;
}

/* ---- the outside ---- */

enum outside {
	PEER_A1,
	PEER_B1,
	PEER_A2,
	PEER_B2,
	MAC_GOES,
	MAC_AT_1,
	MAC_AT_2,
	FILTERING,
	REFUSES,
	LOSES,
	SKIPS,
	ROW_REFUSES,
	READS,
	DELETES_HOP,
	DELETES_GROUP,
	DELETES_ALL,
	PUTS_OTHER,
	CUTS_GROUP,
	PUTS_MEMBER,
	MAKES_AGAIN,
	DEAF,
	RESTARTS,
	STOPS,
	OUTSIDE,
};

static const char *const outside_text[] = {
	"A at 1",    "B at 1",	      "A at 2",	    "B at 2",
	"MAC goes",  "MAC at 1",      "MAC at 2",   "filtering",
	"a refusal", "a lost answer", "a skip",	    "the row is refused",
	"a read",    "del hop",	      "del group",  "flush",
	"blackhole", "cut group",     "member put", "group again",
	"deaf",	     "restart",	      "stop",
};

static void peers_changed(unsigned int peer, unsigned int segment)
{
	owner_changed(peer == 1 ? OWNER_A : OWNER_B, false);
	if (one_way || segment == 1)
		owner_changed(OWNER_SEG1, false);
	if (one_way || segment == 2)
		owner_changed(OWNER_SEG2, false);
	/* one that has let go of its last peer is asked for its port */
	port_told();
}

static unsigned int kernel_first(enum znh_what what)
{
	for (unsigned int i = 1; i < N; i++)
		if (kernel[i].what == what)
			return i;
	return 0;
}

static void restart(void)
{
	bool filters = w.filters, foreign = w.foreign, caused = w.caused;
	bool row_refused = w.row_refused, skipped = w.skipped;
	unsigned int row = w.row;

	znh_fini(&w.tables);
	memset(&w, 0, sizeof(w));
	w.now = 1;
	znh_init(&w.tables, &calls, NULL);
	w.filters = filters;
	w.foreign = foreign;
	w.caused = caused;
	w.row_refused = row_refused;
	w.skipped = skipped;
	w.row = row;
	w.row_old = row;
	w.unswept = true;
	/* the read has no order: groups first here */
	for (unsigned int i = N - 1; i > 0; i--) {
		struct znh_found found = found_of(&kernel[i]);

		if (kernel[i].what == ZNH_NONE)
			continue;
		w.used[i] = true;
		if (!kernel[i].foreign)
			znh_take_in(&w.tables, found.what == ZNH_HOP ? HOP(i) : GROUP(i), &found);
	}
	znh_read_ends(&w.tables);
}

static void stop(void)
{
	w.ending = true;
	for (unsigned int s = 1; s < 3; s++)
		for (unsigned int p = 1; p < 3; p++)
			if (w.peers[s][p]) {
				w.peers[s][p] = false;
				peers_changed(p, s);
			}
	w.mac = 0;
	rows_due();
	port_told();
	for (unsigned int k = 0; k < 2; k++) {
		w.bridge[k].due |= w.bridge[k].out;
		w.bridge[k].out = false;
		bridge_send(k, false);
	}
	device_send();
	znh_stop(&w.tables);
	w.stopped = true;
	w.n_answers = w.n_bells = 0;
}

/* Another program writes. False: there is nothing for it */
static bool foreign_write(int e)
{
	unsigned int hop = kernel_first(ZNH_HOP), group = kernel_first(ZNH_GROUP), i;
	struct thing was;

	switch (e) {
	case DELETES_HOP:
		if (!hop)
			return false;
		kernel_deletes(hop, false);
		break;
	case DELETES_GROUP:
		if (!group)
			return false;
		kernel_deletes(group, false);
		break;
	case DELETES_ALL:
		if (!hop && !group)
			return false;
		for (i = 1; i < N; i++)
			kernel_deletes(i, false);
		break;
	case PUTS_OTHER:
		if (!group)
			return false;
		kernel_deletes(group, false);
		kernel[group] = (struct thing){ .what = ZNH_OTHER, .foreign = true };
		bell(group, ZNH_GROUP, false);
		break;
	case CUTS_GROUP:
		if (!group || !(kernel[group].members & (kernel[group].members - 1)))
			return false;
		kernel[group].members &= kernel[group].members - 1;
		bell(group, ZNH_GROUP, false);
		break;
	case PUTS_MEMBER:
		for (i = 1; group && i < N; i++)
			if (kernel[i].what == ZNH_HOP && !(kernel[group].members >> i & 1))
				break;
		if (!group || i == N)
			return false;
		kernel[group].members = 1U << i;
		bell(group, ZNH_GROUP, false);
		break;
	case MAKES_AGAIN:
		if (!group || w.deaf)
			return false;
		was = kernel[group];
		kernel_deletes(group, false);
		kernel[group] = was;
		bell(group, ZNH_GROUP, false);
		w.again = true;
		break;
	default:
		return false;
	}
	return true;
}

static bool outside(enum outside e)
{
	switch (e) {
	case PEER_A1:
	case PEER_B1:
	case PEER_A2:
	case PEER_B2: {
		unsigned int segment = e >= PEER_A2 ? 2 : 1, peer = 1 + (e - PEER_A1) % 2;

		if (one_way && segment == 2)
			return false;
		w.peers[segment][peer] = !w.peers[segment][peer];
		peers_changed(peer, segment);
		return true;
	}
	case MAC_GOES:
	case MAC_AT_1:
	case MAC_AT_2:
		if (w.mac == e - MAC_GOES)
			return false;
		w.mac = e - MAC_GOES;
		rows_due();
		if (w.mac)
			rows_send();
		return true;
	case FILTERING:
		filter();
		return true;
	case REFUSES:
		w.refuses = w.caused = true;
		return true;
	case LOSES:
		w.loses = w.caused = true;
		return true;
	case SKIPS:
		w.skips = w.caused = w.skipped = true;
		return true;
	case ROW_REFUSES:
		w.row_refuses = w.caused = w.row_refused = true;
		return true;
	case READS:
		w.reads = true;
		return true;
	case DELETES_HOP:
	case DELETES_GROUP:
	case DELETES_ALL:
	case PUTS_OTHER:
	case CUTS_GROUP:
	case PUTS_MEMBER:
	case MAKES_AGAIN:
		if (!foreign_write(e))
			return false;
		w.caused = w.foreign = true;
		return true;
	case DEAF:
		if (w.again)
			return false;
		w.deaf = w.caused = w.foreign = true;
		w.n_bells = 0;
		return true;
	case RESTARTS:
		restart();
		return true;
	case STOPS:
		stop();
		return true;
	case OUTSIDE:
		break;
	}
	return false;
}

/* ---- the inside, in any order ---- */

enum inside { ONE_RUNS, ALL_RUN, ANSWER, BELL, TURN, PAUSES_END, SWEEP, READ_ENDS, INSIDE };

static const char *const inside_text[] = {
	"one runs", "all run", "answer", "bell", "turn", "pauses end", "sweep", "read ends",
};

static bool on_hold(void)
{
	return zfdb_table_on_hold(&w.tables.hops) || zfdb_table_on_hold(&w.tables.groups) ||
	       w.device.held_back;
}

static bool any_due(void)
{
	return things_due() || w.device.due || w.bridge[0].due || w.bridge[1].due;
}

static bool inside(enum inside e)
{
	struct answered a;
	uint32_t number;
	bool deleted;

	switch (e) {
	case ONE_RUNS:
	case ALL_RUN:
		if (!w.n_queue)
			return false;
		kernel_runs(e == ONE_RUNS ? 1 : QUEUE);
		return true;
	case ANSWER:
		if (!w.n_answers)
			return false;
		a = w.answers[0];
		memmove(w.answers, &w.answers[1], --w.n_answers * sizeof(a));
		take_answer(&a);
		return true;
	case BELL:
		if (!w.n_bells)
			return false;
		number = w.bells[0].number;
		deleted = w.bells[0].deleted;
		memmove(w.bells, &w.bells[1], --w.n_bells * sizeof(w.bells[0]));
		znh_heard(&w.tables, number, deleted);
		return true;
	case TURN:
		if (w.stopped || !any_due())
			return false;
		turn();
		return true;
	case PAUSES_END:
		if (w.stopped || !on_hold())
			return false;
		w.now += ZFDB_PAUSE_MAX;
		zfdb_table_turn(&w.tables.hops);
		zfdb_table_turn(&w.tables.groups);
		if (w.device.held_back) {
			w.device.held_back = false;
			w.device.due = true;
		}
		return true;
	case SWEEP:
		if (!w.unswept || w.stopped)
			return false;
		w.unswept = false;
		znh_sweep(&w.tables);
		return true;
	case READ_ENDS:
		if (!w.reads)
			return false;
		read_ends();
		return true;
	case INSIDE:
		break;
	}
	return false;
}

/* ---- what has to hold ---- */

static void always(void)
{
	unsigned int held[N] = {};

	if (w.stopped)
		return;
	for (unsigned int i = 1; i < N; i++) {
		const uint32_t *hops;
		unsigned int n = znh_held_by(&w.tables, GROUP(i), &hops);
		uint32_t members = 0;

		for (unsigned int m = 0; m < n; m++) {
			held[INDEX(hops[m])]++;
			members |= 1U << INDEX(hops[m]);
		}
		if (!w.foreign && znh_find(&w.tables, GROUP(i)) && kernel[i].members & ~members)
			wrong("the kernel's group has a next hop that is not held");
	}
	held[w.device.sent]++;
	held[w.bridge[0].told]++;
	held[w.bridge[1].told]++;
	for (unsigned int i = 1; i < N; i++) {
		const struct znh_obj *obj = znh_find(&w.tables, number_of(i));
		struct znh_wish wish = {};

		if (!obj)
			continue;
		if (obj->owner)
			owner_wish(*(enum owner *)obj->owner, &wish);
		if (obj->held != held[i])
			wrong("the holds are not those that name it");
		if (obj->usable != znh_usable(obj, &wish))
			wrong("nobody was told that it may be named, or no more");
		if (obj->state == ZFDB_SETTLED && !obj->asleep && !znh_wish_same(&obj->sent, &wish))
			wrong("a thing is not as wished, and nothing is due");
		if (obj->asleep && !obj->held && !obj->old)
			wrong("a thing sleeps, and nobody names it");
	}
	if (w.speaker && !w.bridge[w.speaker - 1].told)
		wrong("the device's row was told of by a key that says nothing");
}

/*
 * The kernel never takes the change of a group with two families. It stays
 * with a node that has gone, as long as no row, port or remote FIB names it.
 */
static bool left_by_refusal(unsigned int index)
{
	for (unsigned int i = 1; i < N; i++) {
		const struct znh_obj *group = znh_find(&w.tables, GROUP(i));

		if (mixed && group && group->refused && !group->held &&
		    (kernel[i].members >> index & 1))
			return w.row != i && w.listener.device != i && w.listener.port != i;
	}
	return false;
}

static void segment_at_rest(unsigned int s)
{
	uint32_t number = w.numbers[s == 1 ? OWNER_SEG1 : OWNER_SEG2];
	const struct znh_obj *obj = znh_find(&w.tables, number);
	unsigned int want = 0, has = 0, group = INDEX(number);

	for (unsigned int p = 1; p < 3; p++)
		if (w.peers[one_way ? 1 : s][p] && !(takes_no_2 && p == 2))
			want |= 1U << p;
	if (one_way && s == 2 && w.peers[1][1])
		want = 1U << 1;
	for (unsigned int i = 1; number && i < N; i++)
		if (kernel[group].members >> i & 1)
			has |= 1U << kernel[i].gateway;
	if (mixed && want == 6) {
		if (has & ~want)
			wrong("at rest a refused group has a node that has gone");
	} else if (has != want) {
		wrong("at rest a group has not the peers of its segment");
	}
	if (w.mac == s && w.row != (has && !(obj && obj->refused) ? group : 0))
		wrong("at rest the row does not go to the group of its segment");
}

static void at_rest(void)
{
	if (w.stopped) {
		for (unsigned int i = 1; i < N && !w.caused && !w.unswept; i++)
			if (kernel[i].what != ZNH_NONE && !kernel[i].foreign)
				wrong("zebra has stopped and left a thing");
		if (w.row && !w.row_old && !w.caused)
			wrong("zebra has stopped and left a row");
		return;
	}
	/* what zebra did not hear of, or what the kernel was not asked */
	if (w.deaf || w.skipped)
		return;
	segment_at_rest(1);
	segment_at_rest(2);
	if (!w.mac && w.row)
		wrong("at rest a row without a MAC");
	if (w.listener.device != w.row || w.listener.bridge[w.filters] != w.row ||
	    w.listener.bridge[!w.filters])
		wrong("at rest a remote FIB has another row than the kernel");
	for (unsigned int i = 1; i < N; i++) {
		const struct znh_obj *obj = znh_find(&w.tables, number_of(i));

		if (left_by_refusal(i))
			continue;
		if (kernel[i].what != ZNH_NONE && !kernel[i].foreign && !obj)
			wrong("at rest a thing that nobody has");
		if (obj && !obj->owner)
			wrong("at rest an object that nobody wants");
	}
}

/* Nothing comes from the outside any more */
static void to_rest(void)
{
	static const enum inside each[] = { READ_ENDS, SWEEP, TURN, ALL_RUN, ANSWER, BELL };
	bool never = mixed || takes_no_2;

	w.refuses = w.loses = w.skips = w.row_refuses = false;
	for (unsigned int i = 0; i < 100 && !w.wrong && !w.full; i++) {
		bool any = false;

		for (unsigned int e = 0; e < array_size(each); e++)
			while (inside(each[e]) && !w.wrong) {
				any = true;
				always();
			}
		if (any)
			continue;
		/* the group is written again at its next change */
		if (w.deaf) {
			w.deaf = false;
			owner_changed(OWNER_SEG1, true);
			owner_changed(OWNER_SEG2, true);
			rows_due();
			continue;
		}
		if (!on_hold() || (never && i > 20)) {
			at_rest();
			return;
		}
		inside(PAUSES_END);
	}
	if (!never)
		wrong("it does not come to rest");
}

static void begin(void)
{
	znh_fini(&w.tables);
	memset(&w, 0, sizeof(w));
	memset(kernel, 0, sizeof(kernel));
	w.now = 1;
	znh_init(&w.tables, &calls, NULL);
	w.caused = mixed || takes_no_2;
}

static uint64_t dice;

static unsigned int roll(unsigned int sides)
{
	dice ^= dice << 13;
	dice ^= dice >> 7;
	dice ^= dice << 17;
	return (dice >> 24) % sides;
}

#define WALK 160

static void walks(const char *name, unsigned int n, unsigned int events, uint32_t which)
{
	unsigned int given_up = 0, path[WALK], n_path = 0, walk;
	const char *found = NULL;

	dice = 0x9e3779b97f4a7c15 ^ which;
	n *= times;
	for (walk = 0; walk < n && !found; walk++) {
		unsigned int left = events;

		begin();
		n_path = 0;
		if (walk % 4) {
			outside(MAC_AT_1);
			outside(PEER_A1);
			outside(PEER_B1);
			outside(PEER_A2);
			to_rest();
		}
		for (unsigned int i = 0; i < 4 * WALK && n_path < WALK && !w.wrong && !w.full;
		     i++) {
			unsigned int e = roll(4) ? OUTSIDE + roll(INSIDE) : roll(OUTSIDE);

			if (e < OUTSIDE && (!left || !(which >> e & 1) || !outside(e)))
				continue;
			if (e >= OUTSIDE && !inside(e - OUTSIDE))
				continue;
			if (e < OUTSIDE)
				left--;
			path[n_path++] = e;
			always();
		}
		if (!w.wrong && !w.full)
			to_rest();
		given_up += w.full;
		if (!w.full)
			found = w.wrong;
	}
	if (found) {
		printf("  walk %u: %s\n ", walk, found);
		for (unsigned int i = 0; i < n_path; i++)
			printf(" %s,", path[i] < OUTSIDE ? outside_text[path[i]]
							 : inside_text[path[i] - OUTSIDE]);
		printf("\n");
	}
	printf("  %u in all, %u given up\n", walk, given_up);
	result(name, !found && given_up < n / 20);
}

#define ALL	 ((1U << OUTSIDE) - 1)
#define PEERS	 (0xffU & ~(1U << FILTERING))
#define EVENT(e) (1U << (e))

static void walk_all(const char *form, bool refused_for_good)
{
	const uint32_t refusals = EVENT(REFUSES) | EVENT(LOSES) | EVENT(ROW_REFUSES);
	const uint32_t writers_too = EVENT(DELETES_HOP) | EVENT(DELETES_GROUP) |
				     EVENT(DELETES_ALL) | EVENT(PUTS_OTHER) | EVENT(CUTS_GROUP) |
				     EVENT(PUTS_MEMBER);
	char name[128];

	snprintfrr(name, sizeof(name), "%s: all that can happen", form);
	walks(name, 3000, 8, ALL);
	snprintfrr(name, sizeof(name), "%s: with refusals and lost answers", form);
	walks(name, 3000, 8, PEERS | refusals | EVENT(READS));
	snprintfrr(name, sizeof(name), "%s: with another writer", form);
	walks(name, 3000, 6, PEERS | writers_too | EVENT(REFUSES) | EVENT(READS));
	if (refused_for_good)
		return;
	snprintfrr(name, sizeof(name), "%s: peers, the MAC and the bridge's filtering", form);
	walks(name, 2000, 10, PEERS | EVENT(FILTERING) | EVENT(READS));
	snprintfrr(name, sizeof(name), "%s: with skipped operations", form);
	walks(name, 1000, 6, PEERS | EVENT(SKIPS) | EVENT(READS) | EVENT(REFUSES));
	snprintfrr(name, sizeof(name), "%s: with a restart and the stop", form);
	walks(name, 2000, 6, PEERS | EVENT(RESTARTS) | EVENT(STOPS) | EVENT(READS));
}

/* ---- the order, case by case ---- */

static char text[1024];

static void say(const char *fmt, ...) PRINTFRR(1, 2);

static void say(const char *fmt, ...)
{
	size_t used = strlen(text);
	va_list ap;

	va_start(ap, fmt);
	vsnprintfrr(text + used, sizeof(text) - used, fmt, ap);
	va_end(ap);
}

static void queue_text(void)
{
	for (unsigned int i = 0; i < w.n_queue; i++) {
		const struct queued *q = &w.queue[i];
		const struct znh_wish *wish = &q->op.wish;

		if (i)
			say(", ");
		else if (text[0])
			say(" | ");
		if (q->type == OP_PORT)
			say("port %u", q->to);
		else if (q->type == OP_DEVICE)
			say("row %u", q->to);
		else if (q->type == OP_BRIDGE)
			say("%s %u",
			    q->words_alone ? "words" : (q->number ? "bridge/vlan" : "bridge"),
			    q->to);
		else
			say("%s%u", q->op.kind == ZNH_HOP ? "H" : "G", INDEX(q->number));
		if (q->type != OP_THING)
			continue;
		if (wish->what == ZNH_NONE)
			say(" none");
		else if (wish->what == ZNH_HOP)
			say(" to %u", ntohl(wish->gateway.ipaddr_v4.s_addr) & 0xff);
		for (unsigned int m = 0; m < wish->n; m++)
			say(" %u", INDEX(wish->members[m]));
	}
}

/* What is queued for the events until all is at rest. A bar: the kernel has answered */
static void ordered(const char *name, const char *want, int first, int second)
{
	unsigned int rounds = 0;
	bool ok, any = true;

	text[0] = '\0';
	outside(first);
	if (second >= 0)
		outside(second);
	while (any && rounds++ < 20) {
		any = inside(SWEEP);
		any |= inside(TURN);
		queue_text();
		while (inside(ALL_RUN) || inside(ANSWER) || inside(BELL))
			any = true;
		if (!any)
			any = inside(PAUSES_END);
	}
	always();
	at_rest();
	ok = strmatch(text, want) && !w.wrong;
	if (!ok)
		printf("  got:  %s\n  want: %s\n  %s\n", text, want, w.wrong ? w.wrong : "");
	result(name, ok);
	w.wrong = NULL;
}

static void in_order(void)
{
	bool ok;

	mixed = takes_no_2 = one_way = false;
	begin();
	w.mac = 1;
	ordered("a first peer", "H1 to 1, G2 1, port 2, row 2, bridge 2", PEER_A1, -1);
	ordered("one more peer", "H3 to 2, G2 1 3", PEER_B1, -1);
	ordered("a peer goes, another one stays", "G2 3 | H1 none", PEER_A1, -1);
	ordered("the last peer goes", "port 0, bridge 0, row 0, G2 none | H3 none", PEER_B1, -1);
	ordered("a peer comes", "H1 to 1, G2 1, port 2, row 2, bridge 2", PEER_A1, -1);
	ordered("the only peer goes and comes back at once",
		"port 0, H3 to 1, port 2, G2 3, row 2, bridge 2 | H1 none", PEER_A1, PEER_A1);
	ordered("the MAC moves to a segment that is new", "G1 3, row 1, bridge 1", PEER_A2,
		MAC_AT_2);
	ordered("its old segment ends", "port 0, G2 none", PEER_A1, -1);
	ordered("another program deletes the group", "G1 3, row 1, bridge 1 | row 1, bridge 1",
		DELETES_GROUP, -1);
	ordered("another program deletes the next hop",
		"H3 to 1, G1 3, row 1, bridge 1 | G1 3, row 1, bridge 1", DELETES_HOP, -1);
	ordered("one more peer, and a refusal",
		"H2 to 2, G1 3 2 | H3 to 1, G1 3 | H2 to 2 | G1 3 2", REFUSES, PEER_B2);
	ordered("the bridge begins to filter", "words 0, row 1, bridge/vlan 1", FILTERING, -1);
	ordered("zebra stops", "bridge/vlan 0, row 0, G1 none, H2 none, H3 none", STOPS, -1);

	begin();
	outside(PEER_A1);
	to_rest();
	w.ending = true;
	znh_stop(&w.tables);
	text[0] = '\0';
	queue_text();
	ok = strmatch(text, "G2 none, H1 none");
	if (!ok)
		printf("  got:  %s\n", text);
	result("zebra stops, and nothing was due", ok);
}

int main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	if (argc > 1)
		times = atoi(argv[1]);
	mixed = false;
	operations("an operation, each answer and each other writer");
	mixed = true;
	operations("the same with next hops of two families");
	all_objects();
	in_order();

	walk_all("two segments", false);
	one_way = true;
	walk_all("a segment and one way", false);
	one_way = false;
	mixed = true;
	walk_all("two families", true);
	mixed = false;
	takes_no_2 = true;
	walk_all("a next hop that the kernel never takes", true);
	znh_fini(&w.tables);
	return failed;
}
