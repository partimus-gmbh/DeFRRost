// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What the kernel says of the two rows of a remote MAC and what zebra makes of
 * it, without I/O: a kernel with both rows, the objects, the operations and the
 * look behind the start as they are, and the orders of what can happen. Each
 * planted fault has to break the check that is there for it.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/jhash.h"
#include "lib/memory.h"

#include "zebra/zebra_evpn_fdb_br.h"
#include "zebra/zebra_evpn_fdb_look.h"

/* the memory group of the rows, zebra/main.c has it in zebra */
DEFINE_MGROUP(ZEBRA, "zebra");

#define NET  8
#define NET2 9

static int failures;

static void check(const char *what, bool ok)
{
	printf("%s: %s\n", what, ok ? "OK" : "failed");
	if (!ok)
		failures++;
}

enum fault {
	FAULT_NONE,
	FAULT_RING_ENDS_A_PAUSE,
	FAULT_DUE_KEEPS_OURS,
	FAULT_ANSWER_GIVES_OURS_BACK,
	FAULT_RING_FORGETS_THE_ANSWER,
	FAULT_ANOTHER_PORT_IS_THE_SAME,
	FAULT_NO_OWN_PATH,
	FAULT_DELETE_IS_DROPPED,
	FAULT_ECHO_RINGS,
	FAULT_LEFTOVER_RINGS_IN_START,
	FAULT_ONE_HALF_ALONE,
	FAULT_UNMARKED_RINGS,
	FAULT_MAX
};

static enum fault fault;

/* ---- the world ---- */

enum route { ROUTE_NONE, ROUTE_A, ROUTE_B, ROUTE_STATIC };

/* The dataplane has it: an operation */
struct work {
	bool bridge;
	uint32_t number;
	union {
		struct zfdb_dev_operation dev;
		struct zfdb_br_operation br;
	};
};

/* On its way to the main thread, the oldest first */
struct item {
	enum item_kind {
		ITEM_DEV_ROW,
		ITEM_BR_ROW,
		ITEM_DEV_ANSWER,
		ITEM_BR_ANSWER,
		ITEM_READ_ENDS,
	} kind;
	/* a row: it is there, or has gone */
	bool there;
	uint32_t number;
	union {
		struct zfdb_dev_row dev_row;
		struct zfdb_br_row br_row;
		struct zfdb_dev_result dev;
		struct zfdb_br_result br;
	};
};

#define WORKS 10
#define ITEMS 24

struct world {
	/* the kernel */
	bool dev_there, br_there;
	struct zfdb_dev_row dev_row;
	struct zfdb_br_row br_row;
	/* the next put is refused, the next answer is lost */
	bool refuse, lose;

	uint8_t n_work, n_item;
	struct work work[WORKS];
	struct item item[ITEMS];

	/* zebra */
	enum route route;
	bool instance;
	bool stopped;
	struct zfdb_dev_obj dev;
	struct zfdb_br_obj br;
	struct zfdb_look look;
	bool read_is_out;
	int64_t now;
	uint32_t numbers;

	/* for the checks: a route had the MAC once */
	bool named;
	/* a word that does not fit was read since the last answer of the key */
	bool doubt_dev, doubt_br;
	/* the last failure of the key, and the wish waits so long */
	int64_t until_dev, until_br;
	/* operations and rings so far */
	uint8_t ops_dev, ops_br, rings;
	bool full;
	const char *wrong;
};

static void wrong(struct world *w, const char *why)
{
	if (!w->wrong)
		w->wrong = why;
}

static struct item *push(struct world *w, enum item_kind kind)
{
	struct item *item = &w->item[w->n_item];

	if (w->n_item == ITEMS) {
		w->full = true;
		return NULL;
	}
	w->n_item++;
	memset(item, 0, sizeof(*item));
	item->kind = kind;
	return item;
}

static void tell_dev(struct world *w)
{
	struct item *item = push(w, ITEM_DEV_ROW);

	if (!item)
		return;
	item->there = w->dev_there;
	item->dev_row = w->dev_row;
}

static void tell_br(struct world *w)
{
	struct item *item = push(w, ITEM_BR_ROW);

	if (!item)
		return;
	item->there = w->br_there;
	item->br_row = w->br_row;
}

/* ---- the kernel ---- */

static struct ipaddr address(uint8_t last)
{
	struct ipaddr ip = {};

	SET_IPADDR_V4(&ip);
	ip.ipaddr_v4.s_addr = htonl(0x0a000000 | last);
	return ip;
}

static struct zfdb_dev_row dev_row_to(uint8_t last, bool is_static)
{
	return (struct zfdb_dev_row){
		.extern_learn = !is_static,
		.sticky = is_static,
		.state = is_static ? ZFDB_DEV_ROW_STATIC : ZFDB_DEV_ROW_DYNAMIC,
		.to = ZFDB_DEV_TO_ADDRESS,
		.vtep = address(last),
	};
}

static struct zfdb_br_row br_row_on(ifindex_t port, bool is_static)
{
	return (struct zfdb_br_row){
		.port = port,
		.extern_learn = !is_static,
		.sticky = is_static,
		.state = is_static ? ZFDB_BR_ROW_STATIC : ZFDB_BR_ROW_DYNAMIC,
	};
}

static bool dev_row_same(const struct zfdb_dev_row *a, const struct zfdb_dev_row *b)
{
	return a->extern_learn == b->extern_learn && a->sticky == b->sticky &&
	       a->state == b->state && a->to == b->to && ipaddr_is_same(&a->vtep, &b->vtep) &&
	       a->own_path == b->own_path;
}

static bool br_row_same(const struct zfdb_br_row *a, const struct zfdb_br_row *b)
{
	return a->port == b->port && a->extern_learn == b->extern_learn &&
	       a->sticky == b->sticky && a->state == b->state;
}

static void dev_row_goes(struct world *w)
{
	w->dev_there = false;
	memset(&w->dev_row, 0, sizeof(w->dev_row));
	tell_dev(w);
}

static void br_row_goes(struct world *w)
{
	w->br_there = false;
	memset(&w->br_row, 0, sizeof(w->br_row));
	tell_br(w);
}

/* Nobody has named the MAC and its row went */
static void leftover_went(struct world *w)
{
	if (!zfdb_look_started(&w->look) && !w->named)
		wrong(w, "a row of nobody goes in the start");
}

static bool refused(struct world *w)
{
	bool now = w->refuse;

	w->refuse = false;
	return now;
}

static struct zfdb_dev_answer dev_do(struct world *w, enum zfdb_dev_msg msg,
				     const struct zfdb_dev_wish *wish)
{
	struct zfdb_dev_answer answer = { .kind = ZFDB_DEV_ANSWER_ERROR };
	struct zfdb_dev_row row = dev_row_to(0, wish->is_static);

	switch (msg) {
	case ZFDB_DEV_MSG_END:
		return answer;
	case ZFDB_DEV_MSG_LOOK:
		answer.row = w->dev_row;
		answer.err = ENOENT;
		if (w->dev_there)
			answer.kind = ZFDB_DEV_ANSWER_ROW;
		return answer;
	case ZFDB_DEV_MSG_DELETE:
		answer.err = ENOENT;
		if (!w->dev_there)
			return answer;
		leftover_went(w);
		dev_row_goes(w);
		break;
	case ZFDB_DEV_MSG_CREATE:
		answer.err = EEXIST;
		if (w->dev_there)
			return answer;
		fallthrough;
	case ZFDB_DEV_MSG_PUT:
		answer.err = ENOSPC;
		if (refused(w))
			return answer;
		if (w->dev_there && zfdb_dev_row_as_wished(&w->dev_row, wish))
			wrong(w, "a row that stands as wished is written");
		/* the marks and the state of a row stay */
		if (w->dev_there)
			row = w->dev_row;
		row.vtep = wish->vtep;
		row.own_path = false;
		w->dev_there = true;
		w->dev_row = row;
		tell_dev(w);
		break;
	}
	answer.kind = ZFDB_DEV_ANSWER_TAKEN;
	return answer;
}

static struct zfdb_br_answer br_do(struct world *w, enum zfdb_br_msg msg,
				   const struct zfdb_br_operation *op)
{
	struct zfdb_br_answer answer = { .kind = ZFDB_DEV_ANSWER_ERROR, .err = ENOENT };
	struct zfdb_br_row row = op->put;

	switch (msg) {
	case ZFDB_BR_MSG_END:
		return answer;
	case ZFDB_BR_MSG_LOOK:
		answer.row = w->br_row;
		if (w->br_there)
			answer.kind = ZFDB_DEV_ANSWER_ROW;
		return answer;
	case ZFDB_BR_MSG_KIND:
		answer.kind = ZFDB_DEV_ANSWER_ROW;
		answer.vxlan = op->port == NET || op->port == NET2;
		return answer;
	case ZFDB_BR_MSG_DELETE:
		if (!w->br_there || w->br_row.port != op->port)
			return answer;
		leftover_went(w);
		br_row_goes(w);
		break;
	case ZFDB_BR_MSG_PUT:
		answer.err = ENOSPC;
		if (refused(w))
			return answer;
		if (w->br_there && zfdb_br_row_as_wished(&w->br_row, &op->wish))
			wrong(w, "a row that stands as wished is written");
		if (w->br_there) {
			row.extern_learn |= w->br_row.extern_learn;
			row.sticky |= w->br_row.sticky;
		}
		w->br_there = true;
		if (!br_row_same(&row, &w->br_row)) {
			w->br_row = row;
			tell_br(w);
		}
		break;
	}
	answer.kind = ZFDB_DEV_ANSWER_TAKEN;
	return answer;
}

/* The dataplane carries out one operation. Its messages go in front of the answer */
static void work_one(struct world *w)
{
	struct work work = w->work[0];
	struct zfdb_dev_answer dev;
	struct zfdb_br_answer br;
	struct item *item;
	bool lost = w->lose;

	w->lose = false;
	memmove(&w->work[0], &w->work[1], sizeof(work) * --w->n_work);
	if (work.bridge) {
		enum zfdb_br_msg msg = zfdb_br_next(&work.br, NULL);

		while (msg != ZFDB_BR_MSG_END) {
			br = br_do(w, msg, &work.br);
			msg = zfdb_br_next(&work.br, &br);
		}
		item = push(w, ITEM_BR_ANSWER);
		if (!item)
			return;
		item->br = work.br.result;
		if (lost)
			item->br = (struct zfdb_br_result){ .outcome = ZFDB_BR_NOT_KNOWN };
	} else {
		enum zfdb_dev_msg msg = zfdb_dev_next(&work.dev, NULL);

		while (msg != ZFDB_DEV_MSG_END) {
			dev = dev_do(w, msg, &work.dev.wish);
			msg = zfdb_dev_next(&work.dev, &dev);
		}
		item = push(w, ITEM_DEV_ANSWER);
		if (!item)
			return;
		item->dev = work.dev.result;
		if (lost)
			item->dev = (struct zfdb_dev_result){ .outcome = ZFDB_DEV_NOT_KNOWN };
	}
	item->number = work.number;
}

/* ---- zebra: the objects ---- */

static struct zfdb_dev_wish dev_wish(const struct world *w)
{
	const struct zfdb_dev_claim claim = {
		.bound = w->instance,
		.place = w->route ? ZFDB_DEV_PLACE_REMOTE : ZFDB_DEV_PLACE_NONE,
		.is_static = w->route == ROUTE_STATIC,
		.vtep = address(w->route == ROUTE_B ? 3 : 2),
	};

	return zfdb_dev_wish(&claim, 1);
}

static struct zfdb_br_wish br_wish(const struct world *w)
{
	const struct zfdb_br_facts facts = {
		.stopping = w->stopped,
		.l2 = {
			.there = w->instance,
			.place = w->route ? ZFDB_DEV_PLACE_REMOTE : ZFDB_DEV_PLACE_NONE,
			.vxlan = { .port = NET, .entered = 1 },
			.vni = 100,
			.to = dev_wish(w),
			.to_refused = w->dev.state != ZFDB_NONE &&
				      w->dev.last.outcome == ZFDB_DEV_REFUSED,
			.is_static = w->route == ROUTE_STATIC,
		},
	};
	bool asleep;

	return zfdb_br_wish(&facts, &asleep);
}

static struct work *work_add(struct world *w)
{
	struct work *work = &w->work[w->n_work];

	if (w->n_work == WORKS) {
		w->full = true;
		return NULL;
	}
	w->n_work++;
	memset(work, 0, sizeof(*work));
	work->number = ++w->numbers;
	return work;
}

static void send_dev(struct world *w, enum zfdb_event_kind kind)
{
	const bool waits = w->now < w->until_dev;
	const struct zfdb_dev_wish before = w->dev.sent;
	struct zfdb_dev_event ev = { .kind = kind, .now = w->now, .wish = dev_wish(w) };
	struct zfdb_dev_do todo;
	struct work *work;

	if (kind == ZFDB_EV_STOP)
		ev.wish = (struct zfdb_dev_wish){};
	todo = zfdb_dev_step(&w->dev, &ev);
	if (!todo.send)
		return;
	if (kind == ZFDB_EV_SEND && waits && zfdb_dev_wish_same(&before, &ev.wish))
		wrong(w, "an operation goes in the pause of its wish");
	if (w->doubt_dev && todo.ours && ev.wish.to == ZFDB_DEV_TO_NONE)
		wrong(w, "a row that is in doubt is deleted without a look");
	w->ops_dev++;
	work = work_add(w);
	if (!work)
		return;
	work->dev = (struct zfdb_dev_operation){ .wish = todo.wish, .ours = todo.ours };
	/* this one looks */
	w->doubt_dev = false;
	w->until_dev = 0;
	ev = (struct zfdb_dev_event){ .kind = ZFDB_EV_QUEUED,
				      .now = w->now,
				      .request = work->number };
	zfdb_dev_step(&w->dev, &ev);
}

static void send_br(struct world *w, enum zfdb_event_kind kind)
{
	const bool waits = w->now < w->until_br;
	const struct zfdb_br_wish before = w->br.sent;
	struct zfdb_br_event ev = {
		.kind = kind,
		.now = w->now,
		.wish = br_wish(w),
		.vxlan = { w->instance ? NET : 0 },
	};
	struct zfdb_br_do todo;
	struct work *work;

	/* the device's row goes in front of the one that leads there */
	if (ev.wish.want == ZFDB_BR_NET && w->dev.state == ZFDB_DUE) {
		send_dev(w, ZFDB_EV_SEND);
		ev.wish = br_wish(w);
	}
	todo = zfdb_br_step(&w->br, &ev);
	if (!todo.send)
		return;
	if (kind == ZFDB_EV_SEND && waits && zfdb_br_wish_same(&before, &ev.wish))
		wrong(w, "an operation goes in the pause of its wish");
	if (w->doubt_br && todo.op.own && ev.wish.want != ZFDB_BR_NET)
		wrong(w, "a row that is in doubt is deleted without a look");
	w->ops_br++;
	work = work_add(w);
	if (!work)
		return;
	work->bridge = true;
	work->br = todo.op;
	w->doubt_br = false;
	w->until_br = 0;
	w->br.told = todo.tells;
	ev = (struct zfdb_br_event){ .kind = ZFDB_EV_QUEUED,
				     .now = w->now,
				     .request = work->number };
	zfdb_br_step(&w->br, &ev);
}

/* waits: for the answer that is out. A new wish of the device's row does not */
static void kick_dev(struct world *w, bool waits)
{
	const struct zfdb_dev_event ev = {
		.kind = ZFDB_EV_KICK,
		.now = w->now,
		.device_lives = true,
		.waits = waits,
	};

	if (w->dev.state != ZFDB_DUE)
		zfdb_dev_step(&w->dev, &ev);
}

static void kick_br(struct world *w)
{
	const struct zfdb_br_event ev = {
		.kind = ZFDB_EV_KICK,
		.now = w->now,
		.device_lives = true,
	};

	if (w->br.state != ZFDB_DUE)
		zfdb_br_step(&w->br, &ev);
}

/* ---- zebra: what is heard ---- */

static void look_does(struct world *w, enum zfdb_look_event event)
{
	if (zfdb_look_step(&w->look, event) == ZFDB_LOOK_DO_READ)
		w->read_is_out = true;
}

/* As zfdb_table_heard() has it, see table_heard() below */
static void ring_dev(struct world *w)
{
	const bool due = w->dev.state == ZFDB_DUE, out = w->dev.state == ZFDB_OUT;
	const uint32_t request = w->dev.request;

	kick_dev(w, fault != FAULT_RING_FORGETS_THE_ANSWER);
	if (out && w->dev.request != request)
		wrong(w, "the answer to an operation is not waited for behind a ring");
	if (fault == FAULT_RING_ENDS_A_PAUSE)
		w->dev.pause = 0;
	if (!due || fault != FAULT_DUE_KEEPS_OURS)
		w->dev.ours = false;
	w->rings++;
}

static void ring_br(struct world *w)
{
	const bool due = w->br.state == ZFDB_DUE;

	kick_br(w);
	if (fault == FAULT_RING_ENDS_A_PAUSE)
		w->br.pause = 0;
	if (!due || fault != FAULT_DUE_KEEPS_OURS)
		w->br.own = (struct zfdb_br_place){};
	w->rings++;
}

static void heard(struct world *w, struct zfdb_heard *h, bool bridge)
{
	enum zfdb_heard_ring ring;

	h->of_evpn = w->instance;
	h->known = w->route;
	h->started = zfdb_look_started(&w->look) || fault == FAULT_LEFTOVER_RINGS_IN_START;
	if (fault == FAULT_DELETE_IS_DROPPED && h->row == ZFDB_HEARD_NO_ROW)
		return;
	if (fault == FAULT_ECHO_RINGS && h->row == ZFDB_HEARD_AS_SENT)
		h->row = ZFDB_HEARD_MARKED;
	if (fault == FAULT_UNMARKED_RINGS && h->row == ZFDB_HEARD_UNMARKED)
		h->row = ZFDB_HEARD_MARKED;
	ring = zfdb_heard(h);
	if (ring == ZFDB_HEARD_NOTHING)
		return;
	if (bridge || ring == ZFDB_HEARD_BOTH_KEYS)
		ring_br(w);
	if (!bridge || ring == ZFDB_HEARD_BOTH_KEYS)
		ring_dev(w);
	if (ring == ZFDB_HEARD_BOTH_KEYS)
		look_does(w, ZFDB_LOOK_EV_FOUND);
}

static void hear_dev(struct world *w, bool there, struct zfdb_dev_row row)
{
	const struct zfdb_dev_wish *sent = w->dev.state ? &w->dev.sent : NULL;
	struct zfdb_heard h = { .sent = zfdb_heard_dev_sent(sent) };
	const bool was_none = !w->dev.state;
	const uint8_t rings = w->rings;

	if (w->stopped)
		return;
	if (sent && sent->to != ZFDB_DEV_TO_NONE && !(there && zfdb_dev_row_as_wished(&row, sent)))
		w->doubt_dev = true;
	if (fault == FAULT_NO_OWN_PATH)
		row.own_path = false;
	h.row = zfdb_heard_dev_row(there ? &row : NULL, sent);
	heard(w, &h, false);
	if (w->rings != rings && there && sent && zfdb_dev_row_as_wished(&row, sent))
		wrong(w, "an echo rings");
	if (was_none && w->dev.state && !zfdb_dev_row_marked(&row))
		wrong(w, "a row without a mark rings a key of nobody");
	if (was_none && fault == FAULT_ONE_HALF_ALONE && w->br.state == ZFDB_DUE)
		w->br = (struct zfdb_br_obj){};
}

static void hear_br(struct world *w, bool there, struct zfdb_br_row row)
{
	const struct zfdb_br_obj *obj = w->br.state ? &w->br : NULL;
	struct zfdb_heard h = { .sent = zfdb_heard_br_sent(obj) };
	const bool was_none = !w->br.state;

	if (w->stopped)
		return;
	if (h.sent == ZFDB_HEARD_SENT_NET && !(there && zfdb_br_row_as_wished(&row, &obj->sent)))
		w->doubt_br = true;
	if (fault == FAULT_ANOTHER_PORT_IS_THE_SAME)
		row.port = NET;
	h.row = zfdb_heard_br_row(there ? &row : NULL, obj);
	heard(w, &h, true);
	if (was_none && w->br.state && !row.extern_learn && !row.sticky)
		wrong(w, "a row without a mark rings a key of nobody");
	if (was_none && fault == FAULT_ONE_HALF_ALONE && w->dev.state == ZFDB_DUE)
		w->dev = (struct zfdb_dev_obj){};
}

static void read_one(struct world *w)
{
	const struct item item = w->item[0];
	struct zfdb_dev_event dev = {
		.kind = ZFDB_EV_ANSWER,
		.now = w->now,
		.request = item.number,
		.result = item.dev,
	};
	struct zfdb_br_event br = {
		.kind = ZFDB_EV_ANSWER,
		.now = w->now,
		.request = item.number,
		.result = item.br,
	};
	bool was_refused = w->dev.last.outcome == ZFDB_DEV_REFUSED;
	struct zfdb_dev_do todo;

	memmove(&w->item[0], &w->item[1], sizeof(item) * --w->n_item);
	switch (item.kind) {
	case ITEM_DEV_ROW:
		hear_dev(w, item.there, item.dev_row);
		break;
	case ITEM_BR_ROW:
		hear_br(w, item.there, item.br_row);
		break;
	case ITEM_DEV_ANSWER:
		todo = zfdb_dev_step(&w->dev, &dev);
		if (!todo.answered)
			break;
		w->until_dev = w->dev.pause ? w->dev.next_try : 0;
		if (fault == FAULT_ANSWER_GIVES_OURS_BACK)
			w->dev.ours = item.dev.outcome == ZFDB_DEV_STANDS;
		/* the bridge's row follows */
		if (was_refused != (item.dev.outcome == ZFDB_DEV_REFUSED))
			kick_br(w);
		break;
	case ITEM_BR_ANSWER:
		if (!zfdb_br_step(&w->br, &br).answered)
			break;
		w->until_br = w->br.pause ? w->br.next_try : 0;
		if (fault == FAULT_ANSWER_GIVES_OURS_BACK)
			w->br.own = w->br.before[0];
		break;
	case ITEM_READ_ENDS:
		look_does(w, ZFDB_LOOK_EV_READ);
		break;
	}
}

/* ---- the events ---- */

enum {
	/* zebra and the dataplane go on */
	E_SEND,
	E_WORK,
	E_READ,
	E_PAUSE,
	/* the look: its read in front of what waits, with both rows or one, or behind it */
	E_LOOK_WHOLE,
	E_LOOK_DEV,
	E_LOOK_BR,
	E_LOOK_LATE,
	E_LOOK_FAILS,
	E_LOOK_PAUSE,
	E_INSIDE,
	/* from outside */
	E_ROUTE_NONE = E_INSIDE,
	E_ROUTE_A,
	E_ROUTE_B,
	E_ROUTE_STATIC,
	E_INSTANCE,
	E_STARTED,
	/* another program writes the device's row, or the bridge's */
	E_DEV_MARKED,
	E_DEV_PLAIN,
	E_DEV_PATH,
	E_DEV_DELETE,
	E_BR_OTHER_PORT,
	E_BR_PLAIN,
	E_BR_DELETE,
	E_REFUSED,
	E_LOST,
	E_STOP,
	E_MAX
};

static const char *const event_names[] = {
	"send",	    "work",	    "read",	     "pause",	   "look",	 "look dev",
	"look br",  "look late",    "look fails",    "look pause", "no route",	 "route A",
	"route B",  "route static", "instance",	     "started",	   "dev marked", "dev plain",
	"dev path", "dev delete",   "br other port", "br plain",   "br delete",	 "refused",
	"lost",	    "stop",
};

static void set_route(struct world *w, enum route route)
{
	w->route = route;
	w->named |= route != ROUTE_NONE;
	kick_br(w);
	kick_dev(w, false);
}

static void foreign_dev(struct world *w, bool there, struct zfdb_dev_row row)
{
	if (there == w->dev_there && dev_row_same(&row, &w->dev_row))
		return;
	w->dev_there = there;
	w->dev_row = row;
	tell_dev(w);
}

static void foreign_br(struct world *w, bool there, struct zfdb_br_row row)
{
	if (there == w->br_there && br_row_same(&row, &w->br_row))
		return;
	w->br_there = there;
	w->br_row = row;
	tell_br(w);
}

static bool event_inside(struct world *w, int event)
{
	int64_t next = INT64_MAX;

	switch (event) {
	case E_SEND:
		if (w->stopped || (w->br.state != ZFDB_DUE && w->dev.state != ZFDB_DUE))
			return false;
		if (w->br.state == ZFDB_DUE)
			send_br(w, ZFDB_EV_SEND);
		if (w->dev.state == ZFDB_DUE)
			send_dev(w, ZFDB_EV_SEND);
		return true;
	case E_WORK:
		if (!w->n_work)
			return false;
		work_one(w);
		return true;
	case E_READ:
		if (!w->n_item)
			return false;
		read_one(w);
		return true;
	case E_PAUSE:
		if (w->dev.state == ZFDB_HOLD)
			next = w->dev.next_try;
		if (w->br.state == ZFDB_HOLD)
			next = MIN(next, w->br.next_try);
		if (next == INT64_MAX)
			return false;
		w->now = MAX(w->now, next);
		zfdb_dev_step(&w->dev, &(struct zfdb_dev_event){ .kind = ZFDB_EV_PAUSE_OVER,
								 .now = w->now });
		zfdb_br_step(&w->br,
			     &(struct zfdb_br_event){ .kind = ZFDB_EV_PAUSE_OVER, .now = w->now });
		return true;
	case E_LOOK_PAUSE:
		if (w->look.state != ZFDB_LOOK_PAUSE)
			return false;
		look_does(w, ZFDB_LOOK_EV_PAUSE_ENDS);
		return true;
	}

	if (!w->read_is_out)
		return false;
	w->read_is_out = false;
	if (event == E_LOOK_LATE) {
		if (w->dev_there)
			tell_dev(w);
		if (w->br_there)
			tell_br(w);
		push(w, ITEM_READ_ENDS);
		return true;
	}
	if (w->dev_there && event != E_LOOK_BR)
		hear_dev(w, true, w->dev_row);
	if (w->br_there && (event == E_LOOK_WHOLE || event == E_LOOK_BR))
		hear_br(w, true, w->br_row);
	look_does(w, event == E_LOOK_FAILS ? ZFDB_LOOK_EV_READ_FAILED : ZFDB_LOOK_EV_READ);
	return true;
}

static bool event_outside(struct world *w, int event)
{
	struct zfdb_dev_row dev = dev_row_to(9, false);
	struct zfdb_br_row br = br_row_on(NET, false);

	if (w->stopped)
		return false;
	switch (event) {
	case E_ROUTE_NONE:
	case E_ROUTE_A:
	case E_ROUTE_B:
	case E_ROUTE_STATIC:
		if (!w->instance || w->route == (enum route)(event - E_ROUTE_NONE))
			return false;
		set_route(w, event - E_ROUTE_NONE);
		return true;
	case E_INSTANCE:
		if (w->instance)
			return false;
		w->instance = true;
		look_does(w, ZFDB_LOOK_EV_ASKED);
		return true;
	case E_STARTED:
		if (zfdb_look_started(&w->look))
			return false;
		look_does(w, ZFDB_LOOK_EV_STARTED);
		return true;
	case E_DEV_MARKED:
		foreign_dev(w, true, dev);
		return true;
	case E_DEV_PLAIN:
		dev.extern_learn = false;
		foreign_dev(w, true, dev);
		return true;
	case E_DEV_PATH:
		dev = w->dev_there ? w->dev_row : dev_row_to(2, false);
		dev.own_path = true;
		foreign_dev(w, true, dev);
		return true;
	case E_DEV_DELETE:
		foreign_dev(w, false, (struct zfdb_dev_row){});
		return true;
	case E_BR_OTHER_PORT:
		br.port = NET2;
		foreign_br(w, true, br);
		return true;
	case E_BR_PLAIN:
		br.extern_learn = false;
		foreign_br(w, true, br);
		return true;
	case E_BR_DELETE:
		foreign_br(w, false, (struct zfdb_br_row){});
		return true;
	case E_REFUSED:
		w->refuse = true;
		return true;
	case E_LOST:
		w->lose = true;
		return true;
	case E_STOP:
		w->stopped = true;
		look_does(w, ZFDB_LOOK_EV_STOP);
		w->read_is_out = false;
		send_br(w, ZFDB_EV_STOP);
		send_dev(w, ZFDB_EV_STOP);
		return true;
	}
	return false;
}

static bool world_event(struct world *w, int event)
{
	return event < E_INSIDE ? event_inside(w, event) : event_outside(w, event);
}

/* ---- the end of each order ---- */

/* All that is under way comes to its end. A read of the look shows what "look" says */
static void drain(struct world *w, int look)
{
	static const int events[] = { E_READ, E_WORK, E_SEND, E_PAUSE };
	bool more = true;

	for (int n = 0; more && !w->wrong && !w->full; n++) {
		if (n == 400) {
			wrong(w, "it comes to no end");
			return;
		}
		more = false;
		for (size_t i = 0; i < array_size(events) && !more; i++)
			more = event_inside(w, events[i]);
		if (!more && look)
			more = event_inside(w, look) || event_inside(w, E_LOOK_PAUSE);
	}
}

static void rows_stand(struct world *w)
{
	const struct zfdb_dev_wish dev = dev_wish(w);
	const struct zfdb_br_wish br = br_wish(w);

	if (dev.to != ZFDB_DEV_TO_NONE &&
	    !(w->dev_there && zfdb_dev_row_as_wished(&w->dev_row, &dev)))
		wrong(w, "a wish has not its row");
	if (br.want == ZFDB_BR_NET && !(w->br_there && zfdb_br_row_as_wished(&w->br_row, &br)))
		wrong(w, "a wish has not its row");
}

static void no_leftover(struct world *w)
{
	const struct zfdb_dev_wish dev = dev_wish(w);
	const struct zfdb_br_wish br = br_wish(w);

	if (w->dev_there && zfdb_dev_row_marked(&w->dev_row) &&
	    !zfdb_dev_row_as_wished(&w->dev_row, &dev))
		wrong(w, "a marked row stands that nobody wishes");
	if (w->br_there && (w->br_row.extern_learn || w->br_row.sticky) &&
	    !(br.want == ZFDB_BR_NET && zfdb_br_row_as_wished(&w->br_row, &br)))
		wrong(w, "a marked row stands that nobody wishes");
}

/* What holds once nothing changes any more. The world goes on as it was */
static const char *settles(const struct world *start)
{
	struct world w = *start;
	bool dev_alone;

	drain(&w, 0);
	if (w.wrong || w.full || w.stopped || !w.instance)
		return w.wrong;
	/* each wish of zebra has its row, without a look */
	rows_stand(&w);

	/* a read that shows one row of a leftover takes both */
	if (!w.route && !w.dev.state && !w.br.state && w.dev_there && w.br_there &&
	    zfdb_dev_row_marked(&w.dev_row) && (w.br_row.extern_learn || w.br_row.sticky)) {
		for (dev_alone = false;; dev_alone = true) {
			struct world half = w;

			look_does(&half, zfdb_look_started(&half.look) ? ZFDB_LOOK_EV_ASKED
								       : ZFDB_LOOK_EV_STARTED);
			drain(&half, dev_alone ? E_LOOK_DEV : E_LOOK_BR);
			no_leftover(&half);
			if (half.wrong || dev_alone)
				return half.wrong;
		}
	}

	look_does(&w, zfdb_look_started(&w.look) ? ZFDB_LOOK_EV_ASKED : ZFDB_LOOK_EV_STARTED);
	drain(&w, E_LOOK_WHOLE);
	rows_stand(&w);
	no_leftover(&w);
	if (w.look.state != ZFDB_LOOK_OVER)
		wrong(&w, "the look does not end");
	return w.wrong;
}

/* ---- the walk ---- */

/* All of a world that decides what follows. Numbers and times are told apart no further */
struct packed {
	uint32_t word[96];
	unsigned int n;
};

static void pack(struct packed *p, uint32_t value)
{
	assert(p->n < array_size(p->word));
	p->word[p->n++] = value;
}

static void pack_dev_row(struct packed *p, const struct zfdb_dev_row *row)
{
	pack(p, row->extern_learn | row->sticky << 1 | row->own_path << 2 | row->state << 3 |
			row->to << 5 | ntohl(row->vtep.ipaddr_v4.s_addr) % 256 << 8);
}

static void pack_br_row(struct packed *p, const struct zfdb_br_row *row)
{
	pack(p, row->extern_learn | row->sticky << 1 | row->state << 2 | row->port << 4);
}

static void pack_obj(struct packed *p, const struct world *w, const struct zfdb_obj *obj)
{
	pack(p, obj->state | obj->changed << 4 | obj->stands << 5 | !!obj->pause << 6 |
			(obj->pause && w->now < obj->next_try) << 7);
}

static void pack_dev_wish(struct packed *p, const struct zfdb_dev_wish *wish)
{
	pack(p, wish->to | wish->is_static << 2 | ntohl(wish->vtep.ipaddr_v4.s_addr) % 256 << 3);
}

static uint64_t world_hash(const struct world *w)
{
	struct packed p = {};

	pack(&p, w->dev_there | w->br_there << 1 | w->refuse << 2 | w->lose << 3 |
			 w->instance << 4 | w->stopped << 5 | w->read_is_out << 6 | w->named << 7 |
			 w->doubt_dev << 8 | w->doubt_br << 9 | w->route << 10 | w->n_work << 12 |
			 w->n_item << 16);
	pack(&p, w->look.state | w->look.reads << 2 | w->look.found << 5 | w->look.asked << 6 |
			 w->look.pause << 7);
	pack_dev_row(&p, &w->dev_row);
	pack_br_row(&p, &w->br_row);
	if (w->dev.state) {
		pack_obj(&p, w, &w->dev.base);
		pack(&p, w->dev.ours | w->dev.last.outcome << 1);
		pack_dev_wish(&p, &w->dev.sent);
	}
	if (w->br.state) {
		pack_obj(&p, w, &w->br.base);
		pack(&p, w->br.own.port | w->br.before[0].port << 4 | w->br.before[1].port << 8 |
				 w->br.sent.want << 12 | w->br.sent.sticky << 16 |
				 w->br.told.what << 17 | w->br.told.sticky << 20 |
				 w->br.last.outcome << 21);
	}
	for (int i = 0; i < w->n_work; i++) {
		const struct work *work = &w->work[i];

		pack(&p, work->bridge |
				 (work->number == (work->bridge ? w->br.request : w->dev.request))
					 << 1);
		if (work->bridge)
			pack(&p, work->br.wish.want | work->br.wish.sticky << 4 |
					 work->br.own << 5 | work->br.before[0] << 9 |
					 work->br.before[1] << 13);
		else
			pack(&p, work->dev.ours);
		if (!work->bridge)
			pack_dev_wish(&p, &work->dev.wish);
	}
	for (int i = 0; i < w->n_item; i++) {
		const struct item *item = &w->item[i];

		pack(&p, item->kind | item->there << 3 | 1 << 4);
		switch (item->kind) {
		case ITEM_DEV_ROW:
			pack_dev_row(&p, &item->dev_row);
			break;
		case ITEM_BR_ROW:
			pack_br_row(&p, &item->br_row);
			break;
		case ITEM_DEV_ANSWER:
			pack(&p, item->dev.outcome | (item->number == w->dev.request) << 4);
			break;
		case ITEM_BR_ANSWER:
			pack(&p, item->br.outcome | (item->number == w->br.request) << 4);
			break;
		case ITEM_READ_ENDS:
			break;
		}
	}
	return (uint64_t)jhash2(p.word, p.n, 1) << 32 | jhash2(p.word, p.n, 0x5bd1e995);
}

#define SEEN_BITS 23
#define PATH	  200

static struct seen {
	uint64_t hash;
	uint8_t left;
} *seen;
static unsigned long n_seen, n_full;
static int path[PATH];
static uint32_t walk_events;
static const char *walk_wrong;

static bool seen_before(uint64_t hash, uint8_t left)
{
	struct seen *s = &seen[hash >> (64 - SEEN_BITS)];

	/* 0 is a place that is free */
	hash |= 1;
	while (s->hash && s->hash != hash)
		s = s == &seen[(1UL << SEEN_BITS) - 1] ? seen : s + 1;
	if (s->hash && s->left > left)
		return true;
	if (!s->hash)
		n_seen++;
	assert(n_seen < 1UL << (SEEN_BITS - 1));
	s->hash = hash;
	s->left = left + 1;
	return false;
}

static void walk(const struct world *w, int depth, int left)
{
	const char *why = w->wrong;

	if (w->full) {
		n_full++;
		return;
	}
	if (!why) {
		if (seen_before(world_hash(w), left))
			return;
		why = settles(w);
	}
	if (why) {
		walk_wrong = why;
		if (!fault) {
			printf("%s:", why);
			for (int i = 0; i < depth; i++)
				printf(" %s,", event_names[path[i]]);
			printf("\n");
		}
		return;
	}
	assert(depth < PATH);
	for (int event = 0; event < E_MAX && !walk_wrong; event++) {
		struct world next = *w;

		if (event >= E_INSIDE && (!left || !(walk_events & 1U << event)))
			continue;
		path[depth] = event;
		if (world_event(&next, event))
			walk(&next, depth + 1, event < E_INSIDE ? left : left - 1);
	}
}

/* What an earlier zebra left: nothing, both rows, one of them, or both static */
enum left { LEFT_NONE, LEFT_BOTH, LEFT_DEV, LEFT_BR, LEFT_STATIC, LEFT_MAX };

static struct world world_start(enum left left)
{
	struct world w = { .now = 1000000 };

	w.dev_there = left != LEFT_NONE && left != LEFT_BR;
	w.br_there = left != LEFT_NONE && left != LEFT_DEV;
	if (w.dev_there)
		w.dev_row = dev_row_to(2, left == LEFT_STATIC);
	if (w.br_there)
		w.br_row = br_row_on(NET, left == LEFT_STATIC);
	return w;
}

#define EVENT(e) (1U << (e))
#define ROUTES	 (EVENT(E_ROUTE_NONE) | EVENT(E_ROUTE_A) | EVENT(E_ROUTE_B))

static const struct walk_of {
	const char *name;
	uint32_t events;
	/* so many events from outside, in every order with those from inside */
	int outside;
	/* the start is over, and the MAC is there */
	bool runs;
	unsigned long states;
} walks[] = {
	{ "all: a start with rows of an earlier zebra",
	  ROUTES | EVENT(E_ROUTE_STATIC) | EVENT(E_INSTANCE) | EVENT(E_STARTED) | EVENT(E_STOP), 4,
	  false, 897819 },
	{ "all: a start in which another program writes",
	  EVENT(E_ROUTE_NONE) | EVENT(E_ROUTE_A) | EVENT(E_INSTANCE) | EVENT(E_STARTED) |
		  EVENT(E_DEV_MARKED) | EVENT(E_DEV_DELETE) | EVENT(E_BR_OTHER_PORT) |
		  EVENT(E_BR_DELETE),
	  3, false, 83365 },
	{ "all: another program writes the device's row",
	  ROUTES | EVENT(E_DEV_MARKED) | EVENT(E_DEV_PLAIN) | EVENT(E_DEV_PATH) |
		  EVENT(E_DEV_DELETE) | EVENT(E_STOP),
	  5, true, 488787 },
	{ "all: another program writes the bridge's row",
	  ROUTES | EVENT(E_ROUTE_STATIC) | EVENT(E_BR_OTHER_PORT) | EVENT(E_BR_PLAIN) |
		  EVENT(E_BR_DELETE) | EVENT(E_STOP),
	  5, true, 1076911 },
	{ "all: writes that are refused and answers that are lost",
	  ROUTES | EVENT(E_DEV_MARKED) | EVENT(E_DEV_DELETE) | EVENT(E_BR_DELETE) |
		  EVENT(E_REFUSED) | EVENT(E_LOST),
	  5, true, 554875 },
};

static struct world world_runs(enum left left)
{
	const enum fault planted = fault;
	struct world w = world_start(left);

	fault = FAULT_NONE;
	world_event(&w, E_INSTANCE);
	world_event(&w, E_STARTED);
	drain(&w, E_LOOK_WHOLE);
	world_event(&w, E_ROUTE_A);
	drain(&w, 0);
	assert(!w.wrong && !w.full);
	fault = planted;
	return w;
}

static void walk_all(const struct walk_of *of)
{
	struct world w;

	n_seen = n_full = 0;
	walk_wrong = NULL;
	walk_events = of->events;
	memset(seen, 0, sizeof(*seen) << SEEN_BITS);
	for (int left = 0; left < (of->runs ? 1 : LEFT_MAX) && !walk_wrong; left++) {
		w = of->runs ? world_runs(left) : world_start(left);
		walk(&w, 0, of->outside);
	}
}

static void test_walks(void)
{
	for (size_t i = 0; i < array_size(walks); i++) {
		walk_all(&walks[i]);
		if (!walk_wrong && n_seen != walks[i].states)
			printf("%lu states and not %lu, %lu full\n", n_seen, walks[i].states,
			       n_full);
		check(walks[i].name, !walk_wrong && n_seen == walks[i].states);
	}
}

/* ---- what one event costs ---- */

/* From rest with the route: the event, and all that follows from it */
static bool costs(enum route route, int event, uint8_t ops, uint8_t rings)
{
	struct world w = world_runs(LEFT_NONE);

	world_event(&w, E_ROUTE_NONE + route);
	drain(&w, 0);
	w.ops_dev = w.ops_br = w.rings = 0;
	world_event(&w, event);
	drain(&w, 0);
	if (!w.wrong && !w.full && w.ops_dev <= ops && w.ops_br <= ops && w.rings <= rings)
		return true;
	printf("%s from route %d: %u and %u operations, %u rings, %s\n", event_names[event], route,
	       w.ops_dev, w.ops_br, w.rings, w.wrong ?: "nothing wrong");
	return false;
}

static void test_costs(void)
{
	bool own = true, other = true;

	for (int route = ROUTE_NONE; route <= ROUTE_STATIC; route++) {
		/* zebra's own write says "no row" once if it has to delete first */
		for (int event = E_ROUTE_NONE; event <= E_ROUTE_STATIC; event++)
			own &= costs(route, event, 2, 2);
		/* the ring, the repair, and one more behind "no row" */
		for (int event = E_DEV_MARKED; event <= E_BR_DELETE; event++)
			other &= costs(route, event, 2, 3);
	}
	check("costs: a wish leads to one operation more of each row at most", own);
	check("costs: a row of another program leads to two of each at most", other);
}

/* ---- the bridge's row against what was sent ---- */

static void test_br_rows(void)
{
	static const enum zfdb_heard_sent sents[] = {
		[ZFDB_BR_NONE] = ZFDB_HEARD_SENT_NO_ROW,
		[ZFDB_BR_NET] = ZFDB_HEARD_SENT_NET,
		[ZFDB_BR_ACCESS] = ZFDB_HEARD_SENT_ACCESS,
		[ZFDB_BR_HOST] = ZFDB_HEARD_SENT_NO_ROW,
		[ZFDB_BR_RELEASE] = ZFDB_HEARD_SENT_NO_ROW,
	};
	const struct zfdb_br_row row = br_row_on(NET, false), other = br_row_on(NET2, false),
				 fixed = br_row_on(NET, true), plain = { .port = NET },
				 host = { .port = NET,
					  .state = ZFDB_BR_ROW_STATIC,
					  .watched = true };
	struct zfdb_br_obj obj;
	bool sent = zfdb_heard_br_sent(NULL) == ZFDB_HEARD_SENT_BY_NOBODY;
	bool rows = zfdb_heard_br_row(NULL, NULL) == ZFDB_HEARD_NO_ROW &&
		    zfdb_heard_br_row(&row, NULL) == ZFDB_HEARD_MARKED &&
		    zfdb_heard_br_row(&plain, NULL) == ZFDB_HEARD_UNMARKED;

	for (int own = 0; own <= 1; own++)
		for (size_t want = 0; want < array_size(sents); want++) {
			bool net = !own && want == ZFDB_BR_NET;

			obj = (struct zfdb_br_obj){ .sent = { .want = want, .port = NET } };
			/* the bridge's own entry of a gateway is over it */
			if (own)
				obj.told.what = ZFDB_BR_OWN;
			sent &= zfdb_heard_br_sent(&obj) ==
				(own ? ZFDB_HEARD_SENT_NO_ROW : sents[want]);
			rows &= zfdb_heard_br_row(&row, &obj) ==
				(net ? ZFDB_HEARD_AS_SENT : ZFDB_HEARD_MARKED);
			rows &= zfdb_heard_br_row(&other, &obj) == ZFDB_HEARD_MARKED;
			rows &= zfdb_heard_br_row(&fixed, &obj) == ZFDB_HEARD_MARKED;
			rows &= zfdb_heard_br_row(&plain, &obj) == ZFDB_HEARD_UNMARKED;
			/* that of a host on its access port, as a peer has it too */
			rows &= zfdb_heard_br_row(&host, &obj) == (!own && want == ZFDB_BR_ACCESS
									   ? ZFDB_HEARD_AS_SENT
									   : ZFDB_HEARD_UNMARKED);
			obj.sent.sticky = true;
			rows &= zfdb_heard_br_row(&fixed, &obj) ==
				(net ? ZFDB_HEARD_AS_SENT : ZFDB_HEARD_MARKED);
		}
	check("bridge: what was sent last, for each wish", sent);
	check("bridge: a row on this port, on another one, static and without a mark", rows);
}

static const struct {
	enum fault fault;
	const char *name;
	/* the walk that finds it, the check that fails, and from how many events on */
	unsigned int walk;
	int outside;
	const char *why;
} faults[] = {
	{ FAULT_RING_ENDS_A_PAUSE, "fault: a ring ends a pause", 4, 3,
	  "an operation goes in the pause of its wish" },
	{ FAULT_DUE_KEEPS_OURS, "fault: a ring of a due object leaves the row zebra's", 2, 2,
	  "a row that is in doubt is deleted without a look" },
	{ FAULT_ANSWER_GIVES_OURS_BACK, "fault: an answer behind a ring makes the row zebra's", 2,
	  3, "a row that is in doubt is deleted without a look" },
	{ FAULT_RING_FORGETS_THE_ANSWER, "fault: a ring forgets the answer", 2, 2,
	  "the answer to an operation is not waited for behind a ring" },
	{ FAULT_ANOTHER_PORT_IS_THE_SAME, "fault: another port counts as the same", 3, 1,
	  "a wish has not its row" },
	{ FAULT_NO_OWN_PATH, "fault: the message has no path of its own", 2, 1,
	  "a wish has not its row" },
	{ FAULT_DELETE_IS_DROPPED, "fault: a delete of an own row is dropped", 2, 1,
	  "a wish has not its row" },
	{ FAULT_ECHO_RINGS, "fault: an echo rings", 2, 1, "an echo rings" },
	{ FAULT_LEFTOVER_RINGS_IN_START, "fault: a leftover rings in the start", 1, 3,
	  "a row of nobody goes in the start" },
	{ FAULT_ONE_HALF_ALONE, "fault: one half rings alone", 0, 2,
	  "a marked row stands that nobody wishes" },
	{ FAULT_UNMARKED_RINGS, "fault: a row without a mark rings", 2, 2,
	  "a row without a mark rings a key of nobody" },
};

static void test_faults(void)
{
	struct walk_of of;
	bool ok;

	for (size_t i = 0; i < array_size(faults); i++) {
		of = walks[faults[i].walk];
		of.outside = faults[i].outside;
		walk_all(&of);
		ok = !walk_wrong;
		fault = faults[i].fault;
		walk_all(&of);
		fault = FAULT_NONE;
		if (!ok || !walk_wrong || strcmp(walk_wrong, faults[i].why)) {
			printf("found: %s\n", walk_wrong ? walk_wrong : "nothing");
			ok = false;
		}
		check(faults[i].name, ok);
	}
}

int main(int argc, char **argv)
{
	seen = calloc(1UL << SEEN_BITS, sizeof(*seen));
	assert(seen);
	setvbuf(stdout, NULL, _IOLBF, 0);
	test_br_rows();
	test_costs();
	test_faults();
	test_walks();
	free(seen);
	return failures ? 1 : 0;
}
