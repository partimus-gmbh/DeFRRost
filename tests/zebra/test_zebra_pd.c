// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What zebra does about a device somebody wants protodown
 * (zebra/zebra_pd.c), in a small world beside the record: one queue of
 * requests, a kernel with one device at an ifindex, answers that wait, and
 * a clock. From each state of the record that is found, every event and
 * every two events are played on each kind of kernel, and then all work is
 * drained. What the kernel should hold then comes from a table here, not
 * from the code under test.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <string.h>

#include "lib/jhash.h"
#include "lib/printfrr.h"

#include "zebra/zebra_pd.h"

/* what a kernel does with a request */
enum kernel {
	K_OBEYS,
	K_REFUSES,    /* nothing of it is taken */
	K_CARRIER,    /* flag and reason are taken, the carrier stays */
	K_UNREADABLE, /* does as asked, a look brings no reading */
	K_NO_MACVLAN, /* as K_CARRIER, the device's carrier is not judged */
	KERNELS,
};

static const char *const kernel_names[KERNELS] = { "obeys", "refuses", "keeps the carrier",
						   "unreadable", "no macvlan" };

struct request {
	bool look;
	bool in;	 /* a write's direction */
	uint32_t number; /* a look's */
};

struct answer {
	uint32_t number;
	struct zebra_pd_reading reading;
};

#define QUEUE 8

struct world {
	struct zebra_pd pd;
	enum kernel kernel;
	int64_t now;
	uint32_t numbers; /* the last one a look got */
	int64_t timers[2];
	unsigned int n_timers;

	bool gate, stop, port, evpn, pass_due;

	/* the wishes, in this program's own books */
	enum zebra_pd_set set;
	enum zebra_pd_ask vrrp, sharp;
	uint32_t vrrp_session, newest;
	bool owes_in;	 /* the last client went, nothing has confirmed the hold */
	bool letting_go; /* a release nobody has confirmed */
	/* a counted answer said that the reason is on, or nothing */
	bool evidence;
	/* one said that it is off, then: no write, no message since */
	int64_t shown_out;
	/* the same of one that said that the device is held */
	int64_t shown_in;

	/* the device at the ifindex */
	bool alive, flag, frr, other, carrier;

	struct request q[QUEUE];
	unsigned int nq;
	struct answer a[QUEUE];
	unsigned int na;
	bool link; /* a link message waits */

	unsigned int writes;
};

/* for the message of a failed check */
static struct {
	const char *start;
	int events[4];
	unsigned int n;
} trail;

enum event {
	E_SET_HOLD,
	E_SET_FREE,
	E_SET_KEEP,
	E_SET_NONE,
	E_PASS_DUE,
	E_VRRP_DOWN,
	E_VRRP_UP,
	E_VRRP2_DOWN,
	E_VRRP2_UP,
	E_VRRP_LEAVE,
	E_VRRP_END,
	E_VRRP2_END,
	E_SHARP_DOWN,
	E_SHARP_UP,
	E_SHARP_END,
	E_GATE,
	E_PORT_ON,
	E_PORT_OFF,
	E_SEGMENT_HOLDS,
	E_CARRY_OUT,
	E_ANSWER,
	E_LINK,
	E_FLAP,
	E_HAND_OFF,
	E_HAND_ON,
	E_TIMER,
	E_LATER,
	E_GONE,
	E_NEW,
	E_STOP,
	EVENTS,
};

static const char *const event_names[EVENTS] = {
	[E_SET_HOLD] = "set: hold",
	[E_SET_FREE] = "set: free",
	[E_SET_KEEP] = "set: keep",
	[E_SET_NONE] = "set: none",
	[E_PASS_DUE] = "a pass is due",
	[E_VRRP_DOWN] = "vrrpd: down",
	[E_VRRP_UP] = "vrrpd: up",
	[E_VRRP2_DOWN] = "new vrrpd: down",
	[E_VRRP2_UP] = "new vrrpd: up",
	[E_VRRP_LEAVE] = "vrrpd: leave",
	[E_VRRP_END] = "vrrpd ends",
	[E_VRRP2_END] = "new vrrpd ends",
	[E_SHARP_DOWN] = "sharpd: down",
	[E_SHARP_UP] = "sharpd: up",
	[E_SHARP_END] = "sharpd ends",
	[E_GATE] = "the start is over",
	[E_PORT_ON] = "becomes a segment's port",
	[E_PORT_OFF] = "leaves the segment",
	[E_SEGMENT_HOLDS] = "the segment writes",
	[E_CARRY_OUT] = "carried out",
	[E_ANSWER] = "answer",
	[E_LINK] = "link message",
	[E_FLAP] = "flap",
	[E_HAND_OFF] = "released by hand",
	[E_HAND_ON] = "another reason by hand",
	[E_TIMER] = "timer",
	[E_LATER] = "25 s later",
	[E_GONE] = "gone",
	[E_NEW] = "a new device",
	[E_STOP] = "zebra stops",
};

#define CHECK(w, cond, ...)                                                                       \
	do {                                                                                      \
		if (!(cond))                                                                      \
			failed(w, #cond, __LINE__, __VA_ARGS__);                                  \
	} while (0)

static void failed(const struct world *w, const char *cond, int line, const char *what)
{
	const struct zebra_pd *pd = &w->pd;

	printf("FAILED line %d: %s (%s)\n  kernel %s, start %s, events:", line, what, cond,
	       kernel_names[w->kernel], trail.start);
	for (unsigned int i = 0; i < trail.n; i++)
		printf(" [%s]", event_names[trail.events[i]]);
	printf("\n  set %d vrrpd %d/%u sharpd %d last %d dir %d look %u stale %d counts %d wait %u timer %" PRId64
	       "\n  gate %d stop %d port %d pass due %d, device %d flag %d frr %d other %d carrier %d, writes %u\n",
	       pd->set, pd->client[ZEBRA_PD_VRRP].ask, pd->client[ZEBRA_PD_VRRP].session,
	       pd->client[ZEBRA_PD_SHARP].ask, pd->last, pd->dir, pd->look, pd->look_stale,
	       pd->counts, pd->wait, pd->timer_at ? pd->timer_at - w->now : 0, w->gate, w->stop,
	       w->port, w->pass_due, w->alive, w->flag, w->frr, w->other, w->carrier, w->writes);
	exit(1);
}

#define ANY -1

/* who asks, and what the kernel is to hold for them. The first row that fits */
static const struct {
	int set, pass_due, vrrp, sharp;
	enum zebra_pd_want want;
} wants[] = {
	{ ZEBRA_PD_SET_HOLD, ANY, ANY, ANY, ZEBRA_PD_IN },
	{ ZEBRA_PD_SET_KEEP, ANY, ANY, ANY, ZEBRA_PD_KEEP },
	{ ZEBRA_PD_SET_FREE, true, ANY, ANY, ZEBRA_PD_KEEP },
	{ ZEBRA_PD_SET_FREE, false, ANY, ANY, ZEBRA_PD_OUT },
	{ ZEBRA_PD_SET_NONE, ANY, ZEBRA_PD_ASK_DOWN, ANY, ZEBRA_PD_IN },
	{ ZEBRA_PD_SET_NONE, ANY, ANY, ZEBRA_PD_ASK_DOWN, ZEBRA_PD_IN },
	{ ZEBRA_PD_SET_NONE, ANY, ZEBRA_PD_ASK_UP, ZEBRA_PD_ASK_NONE, ZEBRA_PD_OUT },
	{ ZEBRA_PD_SET_NONE, ANY, ZEBRA_PD_ASK_NONE, ZEBRA_PD_ASK_NONE, ZEBRA_PD_NOBODY },
};

static enum zebra_pd_want wanted(const struct world *w)
{
	for (unsigned int i = 0; i < array_size(wants); i++)
		if (wants[i].set == (int)w->set &&
		    (wants[i].pass_due == ANY || wants[i].pass_due == w->pass_due) &&
		    (wants[i].vrrp == ANY || wants[i].vrrp == (int)w->vrrp) &&
		    (wants[i].sharp == ANY || wants[i].sharp == (int)w->sharp))
			return wants[i].want;
	CHECK(w, false, "no row of the table fits");
	return ZEBRA_PD_NOBODY;
}

static bool asked(const struct world *w)
{
	return w->set != ZEBRA_PD_SET_NONE || w->vrrp != ZEBRA_PD_ASK_NONE ||
	       w->sharp != ZEBRA_PD_ASK_NONE;
}

static bool is_open(const struct world *w)
{
	return w->gate && !w->stop;
}

static bool macvlan(const struct world *w)
{
	return w->kernel != K_NO_MACVLAN;
}

/* ---- the kernel ---- */

static void kernel_write(struct world *w, bool in)
{
	if (!w->alive || w->kernel == K_REFUSES)
		return;
	w->frr = in;
	w->flag = in || w->other;
	if (w->kernel == K_OBEYS || w->kernel == K_UNREADABLE)
		w->carrier = !w->flag;
	w->link = true;
}

static struct zebra_pd_reading kernel_look(const struct world *w)
{
	if (!w->alive || w->kernel == K_UNREADABLE)
		return (struct zebra_pd_reading){};
	return (struct zebra_pd_reading){
		.ok = true,
		.flag = w->flag,
		.frr = w->frr,
		.other = w->other,
		.carrier = w->carrier,
	};
}

/*
 * The dataplane takes what is queued. The writes are collected and go
 * together, a look hands over those collected before it.
 */
static void carry_out(struct world *w)
{
	bool collected[QUEUE];
	unsigned int n = 0;

	for (unsigned int i = 0; i < w->nq; i++) {
		if (!w->q[i].look) {
			collected[n++] = w->q[i].in;
			continue;
		}
		for (unsigned int k = 0; k < n; k++)
			kernel_write(w, collected[k]);
		n = 0;
		assert(w->na < QUEUE);
		w->a[w->na++] = (struct answer){ w->q[i].number, kernel_look(w) };
	}
	for (unsigned int k = 0; k < n; k++)
		kernel_write(w, collected[k]);
	w->nq = 0;
}

static void answer(struct world *w);

static void queue(struct world *w, struct request r)
{
	if (w->nq == QUEUE || w->na == QUEUE) {
		carry_out(w);
		/* only looks nobody waits for any more pile up */
		w->na = 0;
	}
	w->q[w->nq++] = r;
}

/* ---- zebra around the record ---- */

/* one step of the record, what it says carried out and checked */
static void feed(struct world *w, struct zebra_pd_event ev)
{
	struct zebra_pd_env env = {
		.open = is_open(w),
		.port = w->port,
		.macvlan = macvlan(w),
		.pass_due = w->pass_due,
		.next_look = w->numbers + 1,
	};
	const struct zebra_pd before = w->pd;
	enum zebra_pd_want want = wanted(w);
	struct zebra_pd_action act;
	bool counted = ev.type == ZEBRA_PD_EV_READING && before.look && ev.look == before.look;
	/* an old reason goes, from a segment's port whoever else let go of it before */
	bool sweep = ev.type == ZEBRA_PD_EV_START && ev.old_reason &&
		     (w->port ? want == ZEBRA_PD_OUT || want == ZEBRA_PD_NOBODY
			      : !asked(w) && !w->letting_go && !w->owes_in);
	unsigned int looks = 0;

	act = zebra_pd_step(&w->pd, &ev, &env, w->now);

	/* an answer of a look that is void says nothing, also of a new device */
	if (ev.type == ZEBRA_PD_EV_READING && !counted)
		CHECK(w,
		      !memcmp(&before.reading, &w->pd.reading, sizeof(before.reading)) &&
			      before.read_at == w->pd.read_at &&
			      /* a hold that is owed ends with the port, whatever comes */
			      (before.last == w->pd.last ||
			       (w->port && before.last == ZEBRA_PD_LAST_IN)) &&
			      (act.write || act.look ||
			       (before.counts == w->pd.counts && before.look == w->pd.look)),
		      "a void answer was taken");
	if (counted) {
		w->evidence = !ev.reading.ok || ev.reading.frr;
		w->shown_out = w->evidence || before.look_stale ? 0 : w->now;
		w->shown_in = ev.reading.ok && ev.reading.frr &&
					      !(ev.reading.carrier && macvlan(w)) &&
					      !before.look_stale
				      ? w->now
				      : 0;
	}
	if (ev.type == ZEBRA_PD_EV_LINK || ev.type == ZEBRA_PD_EV_WRITTEN) {
		w->evidence = false;
		w->shown_out = w->shown_in = 0;
	}
	if (sweep && !macvlan(w) && !w->port)
		w->letting_go = true;

	if (!env.open)
		CHECK(w, !act.write && !act.look && !w->pd.timer_at,
		      "something to do before the start is over or after the end");
	if (w->port)
		w->owes_in = w->owes_in && !env.open;

	switch (act.write) {
	case ZEBRA_PD_NOBODY:
		CHECK(w, !env.open || !w->port || !sweep || w->evpn,
		      "the old reason stays on a segment's port");
		break;
	case ZEBRA_PD_IN:
		if (want == ZEBRA_PD_NOBODY) {
			CHECK(w, w->owes_in, "a hold nobody asked for");
			CHECK(w, !w->port, "a hold on a segment's port");
		} else
			CHECK(w, want == ZEBRA_PD_IN && !w->port, "a hold against the wishes");
		CHECK(w, act.look, "a write without a look");
		break;
	case ZEBRA_PD_OUT:
		if (w->port) {
			CHECK(w, sweep && !w->evpn && !act.look, "a write on a segment's port");
			break;
		}
		CHECK(w, want == ZEBRA_PD_OUT || (want == ZEBRA_PD_NOBODY && w->letting_go),
		      "a release against the wishes");
		CHECK(w, w->evidence, "a release without a reading that shows the reason");
		CHECK(w, act.look, "a write without a look");
		break;
	case ZEBRA_PD_KEEP:
		CHECK(w, false, "not a direction to write");
		break;
	}
	if ((want == ZEBRA_PD_IN || w->owes_in) && env.open && !w->port &&
	    before.dir != ZEBRA_PD_IN)
		CHECK(w, act.write == ZEBRA_PD_IN, "a hold had to wait");
	if (want == ZEBRA_PD_KEEP || (want == ZEBRA_PD_NOBODY && !w->letting_go && !w->owes_in) ||
	    w->port)
		CHECK(w, !act.look, "a look at a device that is not the loop's");

	/* a release that nobody asks for any more ends with what shows it */
	if (w->letting_go && w->pd.last != ZEBRA_PD_LAST_OUT) {
		CHECK(w, w->shown_out && w->now - w->shown_out < 30000,
		      "a release was given up before it was seen");
		w->letting_go = false;
	}
	CHECK(w, w->letting_go == (w->pd.last == ZEBRA_PD_LAST_OUT), "a release nobody asked for");
	/* and so does a hold */
	if (w->owes_in && w->pd.last != ZEBRA_PD_LAST_IN) {
		CHECK(w, w->shown_in && w->now - w->shown_in < 30000,
		      "a hold was given up before it was seen");
		w->owes_in = false;
	}
	CHECK(w, w->owes_in == (w->pd.last == ZEBRA_PD_LAST_IN), "a hold nobody asked for");

	if (act.write) {
		queue(w, (struct request){ .in = act.write == ZEBRA_PD_IN });
		w->writes++;
		w->evidence = false;
		w->shown_out = w->shown_in = 0;
	}
	if (act.look) {
		CHECK(w, w->pd.look == env.next_look, "a look without its number");
		w->numbers++;
		w->evidence = false;
		queue(w, (struct request){ .look = true, .number = w->pd.look });
	}

	/* the timer runs anew: the old one is cancelled */
	w->n_timers = 0;
	if (w->pd.timer_at) {
		CHECK(w, w->pd.timer_at > w->now, "a timer in the past");
		CHECK(w, w->pd.timer_at - w->now <= 30000, "a timer too far away");
		w->timers[w->n_timers++] = w->pd.timer_at;
	}
	CHECK(w, w->n_timers <= 1, "more than one timer");
	for (unsigned int i = 0; i < w->nq; i++)
		looks += w->q[i].look && w->q[i].number == w->pd.look;
	for (unsigned int i = 0; i < w->na; i++)
		looks += w->a[i].number == w->pd.look;
	CHECK(w, looks == (w->pd.look ? 1 : 0), "a look that is out has not one answer to come");
	/* whatever is wrong with the device, something comes that goes on with it */
	if (env.open &&
	    (want == ZEBRA_PD_IN || want == ZEBRA_PD_OUT || w->letting_go || w->owes_in))
		CHECK(w, w->pd.look || w->n_timers, "the loop stands still");
}

static void answer(struct world *w)
{
	struct answer a;

	if (!w->na)
		return;
	a = w->a[0];
	memmove(w->a, w->a + 1, --w->na * sizeof(w->a[0]));
	feed(w, (struct zebra_pd_event){
			.type = ZEBRA_PD_EV_READING, .look = a.number, .reading = a.reading });
}

static void link_message(struct world *w)
{
	if (!w->link)
		return;
	w->link = false;
	feed(w, (struct zebra_pd_event){ .type = ZEBRA_PD_EV_LINK });
}

static void pass(struct world *w, enum zebra_pd_set set)
{
	bool had = w->set != ZEBRA_PD_SET_NONE;

	w->pass_due = false;
	w->set = set;
	if (had && !asked(w))
		w->letting_go = true;
	if (asked(w))
		w->letting_go = w->owes_in = false;
	feed(w, (struct zebra_pd_event){ .type = ZEBRA_PD_EV_SET, .set = set });
}

static void vrrpd(struct world *w, uint32_t session, enum zebra_pd_ask ask)
{
	/* what an older session says once the new one is known is dropped */
	if (session < w->newest)
		return;
	w->newest = session;
	w->vrrp = ask;
	w->vrrp_session = session;
	w->letting_go = w->owes_in = false;
	feed(w, (struct zebra_pd_event){
			.type = ask == ZEBRA_PD_ASK_DOWN ? ZEBRA_PD_EV_DOWN : ZEBRA_PD_EV_UP,
			.client = ZEBRA_PD_VRRP,
			.session = session,
		});
}

static void client_gone(struct world *w, enum zebra_pd_ask *ask, struct zebra_pd_event ev)
{
	bool had = *ask != ZEBRA_PD_ASK_NONE;

	*ask = ZEBRA_PD_ASK_NONE;
	if (had && !asked(w))
		w->owes_in = true;
	feed(w, ev);
}

static void vrrpd_ends(struct world *w, uint32_t session)
{
	const struct zebra_pd_event ev = {
		.type = ZEBRA_PD_EV_SESSION_END,
		.client = ZEBRA_PD_VRRP,
		.session = session,
	};
	enum zebra_pd_ask none = ZEBRA_PD_ASK_NONE;

	client_gone(w, w->vrrp_session == session ? &w->vrrp : &none, ev);
}

static void timer(struct world *w)
{
	if (!w->n_timers)
		return;
	w->now = w->timers[0];
	w->n_timers = 0;
	feed(w, (struct zebra_pd_event){ .type = ZEBRA_PD_EV_TIMER });
}

/* ms go by, with what the timer does meanwhile */
static void later(struct world *w, int64_t ms)
{
	int64_t end = w->now + ms;

	for (int i = 0; w->n_timers && w->timers[0] <= end; i++) {
		CHECK(w, i < 1000, "the timer runs without an end");
		timer(w);
	}
	w->now = end;
}

static void apply(struct world *w, enum event e)
{
	switch (e) {
	case E_SET_HOLD:
		pass(w, ZEBRA_PD_SET_HOLD);
		break;
	case E_SET_FREE:
		pass(w, ZEBRA_PD_SET_FREE);
		break;
	case E_SET_KEEP:
		pass(w, ZEBRA_PD_SET_KEEP);
		break;
	case E_SET_NONE:
		pass(w, ZEBRA_PD_SET_NONE);
		break;
	case E_PASS_DUE:
		/* nobody tells the record, it is asked for at the next event */
		w->pass_due = true;
		break;
	case E_VRRP_DOWN:
	case E_VRRP2_DOWN:
		vrrpd(w, e == E_VRRP_DOWN ? 1 : 2, ZEBRA_PD_ASK_DOWN);
		break;
	case E_VRRP_UP:
	case E_VRRP2_UP:
		vrrpd(w, e == E_VRRP_UP ? 1 : 2, ZEBRA_PD_ASK_UP);
		break;
	case E_VRRP_LEAVE:
		client_gone(w, &w->vrrp,
			    (struct zebra_pd_event){ .type = ZEBRA_PD_EV_LEAVE,
						     .client = ZEBRA_PD_VRRP });
		break;
	case E_VRRP_END:
	case E_VRRP2_END:
		vrrpd_ends(w, e == E_VRRP_END ? 1 : 2);
		break;
	case E_SHARP_DOWN:
		w->sharp = ZEBRA_PD_ASK_DOWN;
		w->letting_go = w->owes_in = false;
		feed(w, (struct zebra_pd_event){
				.type = ZEBRA_PD_EV_DOWN, .client = ZEBRA_PD_SHARP, .session = 3 });
		break;
	case E_SHARP_UP:
		w->sharp = ZEBRA_PD_ASK_NONE;
		/* the last word counts, also against a hold nothing has confirmed */
		if (!asked(w))
			w->letting_go = true;
		w->owes_in = false;
		feed(w, (struct zebra_pd_event){
				.type = ZEBRA_PD_EV_UP, .client = ZEBRA_PD_SHARP, .session = 3 });
		break;
	case E_SHARP_END:
		client_gone(w, &w->sharp,
			    (struct zebra_pd_event){ .type = ZEBRA_PD_EV_SESSION_END,
						     .client = ZEBRA_PD_SHARP,
						     .session = 3 });
		break;
	case E_GATE:
		if (w->gate)
			break;
		w->gate = true;
		feed(w, (struct zebra_pd_event){ .type = ZEBRA_PD_EV_START,
						 .old_reason = w->alive && w->frr,
						 .evpn = w->evpn });
		break;
	case E_PORT_ON:
		w->port = true;
		break;
	case E_PORT_OFF:
		w->port = w->evpn = false;
		/* what brings the loop back is the link message of the change */
		w->link = true;
		break;
	case E_SEGMENT_HOLDS:
		if (!w->port)
			break;
		w->evpn = true;
		queue(w, (struct request){ .in = true });
		feed(w, (struct zebra_pd_event){ .type = ZEBRA_PD_EV_WRITTEN });
		break;
	case E_CARRY_OUT:
		carry_out(w);
		break;
	case E_ANSWER:
		answer(w);
		break;
	case E_LINK:
		link_message(w);
		break;
	case E_FLAP:
		if (w->alive) {
			w->carrier = true;
			w->link = true;
		}
		break;
	case E_HAND_OFF:
		if (w->alive) {
			w->frr = false;
			w->flag = w->other;
			w->carrier = !w->flag;
			w->link = true;
		}
		break;
	case E_HAND_ON:
		if (w->alive) {
			w->other = w->flag = true;
			w->carrier = false;
			w->link = true;
		}
		break;
	case E_TIMER:
		timer(w);
		break;
	case E_LATER:
		later(w, 25000);
		break;
	case E_GONE:
		w->alive = w->flag = w->frr = w->other = w->carrier = w->link = false;
		w->set = ZEBRA_PD_SET_NONE;
		w->vrrp = w->sharp = ZEBRA_PD_ASK_NONE;
		w->port = w->evpn = w->owes_in = w->letting_go = w->evidence = false;
		w->shown_out = w->shown_in = 0;
		feed(w, (struct zebra_pd_event){ .type = ZEBRA_PD_EV_GONE });
		CHECK(w,
		      !w->pd.set && !w->pd.last && !w->pd.look && !w->pd.read_at &&
			      !w->pd.write_at && !w->n_timers,
		      "something of a device that is gone is left");
		break;
	case E_NEW:
		if (!w->alive)
			w->alive = w->carrier = w->link = true;
		break;
	case E_STOP:
		w->stop = true;
		feed(w, (struct zebra_pd_event){ .type = ZEBRA_PD_EV_CHECK });
		break;
	case EVENTS:
		break;
	}
}

/* ---- all work is done ---- */

static bool holds(const struct world *w, enum zebra_pd_want want)
{
	if (want == ZEBRA_PD_IN)
		return w->frr && (!w->carrier || !macvlan(w));
	return !w->frr;
}

static void drain(struct world *w)
{
	bool obeys = w->kernel != K_REFUSES && w->kernel != K_CARRIER, owed;
	enum zebra_pd_want want;

	if (w->pass_due)
		pass(w, w->set);
	want = wanted(w);
	if (w->letting_go)
		want = ZEBRA_PD_OUT;
	owed = w->owes_in;
	if (owed)
		want = ZEBRA_PD_IN;
	for (int i = 0; i < 40; i++) {
		if (w->nq || w->na || w->link) {
			carry_out(w);
			while (w->na)
				answer(w);
			link_message(w);
			continue;
		}
		/* it was seen held: what happens to the device after that is nobody's */
		if (owed && !w->owes_in)
			want = ZEBRA_PD_NOBODY;
		if (!is_open(w) || !w->alive || w->port ||
		    (want != ZEBRA_PD_IN && want != ZEBRA_PD_OUT) || holds(w, want))
			break;
		/* a kernel that never obeys is asked again and again */
		if (!obeys && i > 12)
			break;
		CHECK(w, w->n_timers == 1, "not as wanted, and nothing comes back to it");
		timer(w);
	}
	CHECK(w, !w->nq && !w->na && !w->link, "the work has no end");
	if (obeys && is_open(w) && w->alive && !w->port &&
	    (want == ZEBRA_PD_IN || want == ZEBRA_PD_OUT))
		CHECK(w, holds(w, want), "the kernel does not hold what is wanted");
	if (want == ZEBRA_PD_NOBODY || want == ZEBRA_PD_KEEP) {
		unsigned int writes = w->writes;

		CHECK(w, !w->n_timers || (w->port && asked(w)),
		      "a timer for a device nobody asks for");
		apply(w, E_FLAP);
		apply(w, E_LINK);
		CHECK(w, w->writes == writes && !w->nq, "a write nobody asked for");
	}
}

/* ---- the states of the record ---- */

struct state {
	uint32_t key;
	struct world w;
	int from;
	enum event by;
};

static struct state *states;
static unsigned int n_states, max_states;
static uint32_t *table;
/* with the argument "full": states the record cannot tell apart count too */
static bool full;
#define TABLE (1u << 23)

/* what tells two states of the record apart, times as far as they decide */
static uint32_t state_key(const struct world *w)
{
	const struct answer *a = NULL;
	const struct zebra_pd *pd = &w->pd;
	bool vrrp = pd->client[ZEBRA_PD_VRRP].ask != ZEBRA_PD_ASK_NONE, counts = pd->counts;
	int64_t since = pd->write_at ? w->now - pd->write_at : 0;
	uint32_t k[3];

	for (unsigned int i = 0; i < w->na; i++)
		if (pd->look && w->a[i].number == pd->look)
			a = &w->a[i];
	k[0] = pd->set | pd->client[ZEBRA_PD_VRRP].ask << 3 |
	       (vrrp ? pd->client[ZEBRA_PD_VRRP].session : 0) << 6 |
	       pd->client[ZEBRA_PD_SHARP].ask << 9 | pd->last << 12 | pd->dir << 15 |
	       (pd->look != 0) << 18 | pd->look_stale << 19 | counts << 20 |
	       (counts && pd->reading.ok) << 21 | (counts && pd->reading.frr) << 22 |
	       (counts && pd->reading.carrier) << 23 | (counts && pd->doubt) << 26 |
	       (counts && w->now - pd->read_at >= 30000) << 24 |
	       (pd->write_at && since < pd->wait) << 25;
	k[1] = w->gate | w->port << 1 | w->pass_due << 2 | (w->port && w->evpn) << 3;
	/* the answer that waits for the record, and what it will be about */
	k[2] = (a != NULL) | (a && a->reading.ok) << 1 | (a && a->reading.frr) << 2 |
	       (a && a->reading.carrier) << 3;
	if (full)
		k[2] |= w->link << 4 | w->frr << 5 | w->carrier << 6 | w->alive << 7 |
			(w->newest == 2) << 8;

	return jhash2(k, array_size(k), 0x5bd1e995) | 1;
}

static void state_add(const struct world *w, int from, enum event by)
{
	/* nothing comes after the end of zebra */
	if (w->stop)
		return;

	uint32_t key = state_key(w), at = key & (TABLE - 1);

	for (; table[at]; at = (at + 1) & (TABLE - 1))
		if (states[table[at] - 1].key == key)
			return;
	if (n_states == max_states) {
		max_states = max_states ? max_states * 2 : 4096;
		states = realloc(states, max_states * sizeof(*states));
		assert(states);
	}
	assert(n_states < TABLE / 2);
	states[n_states] = (struct state){ key, *w, from, by };
	table[at] = ++n_states;
}

static struct world world_new(enum kernel kernel, bool old_reason)
{
	struct world w = {
		.kernel = kernel,
		.now = 1000,
		.alive = true,
		.carrier = !old_reason,
		.flag = old_reason,
		.frr = old_reason,
		.vrrp_session = 1,
		.newest = 1,
	};

	w.pd.client[ZEBRA_PD_VRRP].session = 1;
	return w;
}

/* how a state was reached, for a failed check behind it */
static const char *path_of(int i)
{
	static char buf[4096];
	int up[64], n = 0;
	size_t at = 0;

	for (; i >= 0 && n < 64; i = states[i].from)
		up[n++] = i;
	buf[0] = 0;
	while (n-- > 0 && at < sizeof(buf) - 64)
		at += snprintfrr(buf + at, sizeof(buf) - at, "%s%s", at ? ", " : "",
				 states[up[n]].from < 0 ? "a new record"
							: event_names[states[up[n]].by]);
	return buf;
}

static void every_state(enum kernel kernel)
{
	unsigned long pairs = 0;

	n_states = 0;
	memset(table, 0, TABLE * sizeof(*table));
	for (int old = 0; old < 2; old++) {
		struct world w = world_new(kernel, old);

		state_add(&w, -1, 0);
	}
	for (unsigned int i = 0; i < n_states; i++) {
		trail.start = "";
		for (int e = 0; e < EVENTS; e++) {
			struct world one = states[i].w;

			trail.events[0] = e;
			trail.n = 1;
			trail.start = path_of(i);
			apply(&one, e);
			state_add(&one, i, e);
			for (int f = 0; f < EVENTS && !full; f++) {
				struct world two = one;

				trail.events[1] = f;
				trail.n = 2;
				apply(&two, f);
				drain(&two);
				pairs++;
			}
			trail.n = 1;
			drain(&one);
		}
	}
	printf("kernel %s: %u states, %lu pairs of events\n", kernel_names[kernel], n_states,
	       pairs);
}

/* ---- the pace ---- */

/* what is queued is carried out and answered, until nothing is left */
static void settle(struct world *w)
{
	for (int i = 0; w->nq || w->na; i++) {
		CHECK(w, i < 100, "the work has no end");
		carry_out(w);
		while (w->na)
			answer(w);
	}
}

/* a kernel that never does what is wanted, watched for five minutes */
static void pace(enum kernel kernel, bool in)
{
	struct world w = world_new(kernel, !in);
	int64_t from = w.now, last = 0;
	unsigned int late = 0;

	trail.start = "a kernel that never obeys";
	trail.n = 0;
	apply(&w, E_GATE);
	apply(&w, in ? E_VRRP_DOWN : E_VRRP_UP);
	settle(&w);
	while (w.now < from + 300000) {
		unsigned int writes = w.writes;
		int64_t at;

		/* what others do to the device does not move the timer */
		CHECK(&w, w.n_timers, "nothing comes back to the device");
		at = w.timers[0];
		for (int i = 0; i < 100; i++) {
			w.now++;
			w.link = true;
			link_message(&w);
			settle(&w);
			CHECK(&w, w.n_timers && w.timers[0] == at,
			      "messages about the device moved the timer");
		}
		CHECK(&w, w.writes == writes, "a message about the device made a write");
		timer(&w);
		settle(&w);
		if (w.writes == writes)
			continue;
		if (w.now > from + 60000) {
			CHECK(&w, !last || w.now - last >= 10000, "more than one write in 10 s");
			last = w.now;
			late++;
		}
	}
	CHECK(&w, late >= 20, "the loop gave up");

	/* a change of the direction does not wait, back to the hold in one step */
	apply(&w, E_VRRP_UP);
	settle(&w);
	{
		unsigned int writes = w.writes;

		apply(&w, E_VRRP_DOWN);
		CHECK(&w, w.writes == writes + 1, "a hold waits as long as a release");
	}
}

/* KEEP in between is no change of the direction: the pace goes on */
static void pace_keep(void)
{
	struct world w = world_new(K_CARRIER, false);
	unsigned int writes;

	trail.start = "KEEP between two holds";
	trail.n = 0;
	apply(&w, E_GATE);
	apply(&w, E_SET_HOLD);
	for (int i = 0; i < 12; i++) {
		settle(&w);
		timer(&w);
	}
	settle(&w);
	writes = w.writes;
	apply(&w, E_SET_KEEP);
	apply(&w, E_SET_HOLD);
	settle(&w);
	CHECK(&w, w.writes == writes, "KEEP let a write go before its time");
}

/* ---- sequences with a name ---- */

static void play(struct world *w, const char *name, const enum event *events, unsigned int n)
{
	trail.start = name;
	trail.n = 0;
	for (unsigned int i = 0; i < n; i++)
		apply(w, events[i]);
}

#define PLAY(w, name, ...)                                                                        \
	do {                                                                                      \
		const enum event _e[] = { __VA_ARGS__ };                                          \
		play(w, name, _e, array_size(_e));                                                \
	} while (0)

static void sequences(void)
{
	struct world w;

	/* whoever asked and went before the start was over: one hold, no more */
	for (int i = 0; i < 4; i++) {
		static const enum event asks[] = { E_VRRP_DOWN, E_VRRP_UP, E_VRRP_UP,
						   E_SHARP_DOWN };
		static const enum event ends[] = { E_VRRP_END, E_VRRP_END, E_VRRP_LEAVE,
						   E_SHARP_END };

		w = world_new(K_OBEYS, false);
		PLAY(&w, "an end before the start is over", asks[i], ends[i]);
		CHECK(&w, !w.writes, "a write before the start is over");
		PLAY(&w, "an end before the start is over", E_GATE, E_CARRY_OUT);
		CHECK(&w, w.writes == 1 && w.frr && !w.carrier, "the device is not held");
		drain(&w);
		later(&w, 600000);
		CHECK(&w, w.writes == 1, "more than one write");
	}

	/* a start lets go of nothing that can be a gateway's */
	w = world_new(K_OBEYS, true);
	PLAY(&w, "a macvlan nobody asks for at the start", E_GATE, E_CARRY_OUT);
	later(&w, 600000);
	CHECK(&w, !w.writes && w.frr, "the start let go of a macvlan");
	w = world_new(K_NO_MACVLAN, true);
	PLAY(&w, "another device nobody asks for at the start", E_GATE, E_CARRY_OUT, E_ANSWER,
	     E_CARRY_OUT, E_ANSWER);
	CHECK(&w, w.writes == 1 && !w.frr, "the start left the old reason on");

	/* an old hold on a segment's port: the segment's request comes behind the release */
	w = world_new(K_OBEYS, true);
	PLAY(&w, "a port at the start", E_PORT_ON, E_GATE, E_SEGMENT_HOLDS, E_CARRY_OUT);
	CHECK(&w, w.writes == 1 && w.frr, "the segment's hold did not win");

	/*
	 * A release before the start is over goes the segment's way, once. When
	 * that one was refused, the start's write takes the old hold off, and
	 * the release is still seen through when the port is none any more.
	 */
	for (int i = 0; i < 3; i++) {
		static const enum event lets_go[] = { E_SHARP_UP, E_VRRP_UP, E_SET_FREE };

		w = world_new(K_OBEYS, true);
		PLAY(&w, "a release of a port before the start is over", E_PORT_ON, lets_go[i],
		     E_GATE, E_CARRY_OUT);
		CHECK(&w, w.writes == 1 && !w.frr, "the old hold stays on");
		CHECK(&w, i || w.pd.last == ZEBRA_PD_LAST_OUT, "the release was given up");
		w.frr = w.flag = true;
		w.carrier = false;
		PLAY(&w, "a release of a port before the start is over", E_PORT_OFF, E_LINK);
		drain(&w);
		CHECK(&w, !w.frr && w.carrier, "the device stays down behind the segment");
	}

	/* the release is refused once, the second one goes */
	w = world_new(K_REFUSES, false);
	w.frr = w.flag = true;
	w.carrier = false;
	PLAY(&w, "a refused release", E_GATE, E_SHARP_DOWN, E_CARRY_OUT, E_ANSWER, E_SHARP_UP,
	     E_CARRY_OUT, E_ANSWER, E_CARRY_OUT, E_ANSWER);
	CHECK(&w, w.frr && w.pd.last == ZEBRA_PD_LAST_OUT, "the release was given up");
	w.kernel = K_OBEYS;
	drain(&w);
	CHECK(&w, !w.frr && w.carrier, "the device stays down");

	/* the last hold is refused, and goes until the kernel has it */
	w = world_new(K_REFUSES, false);
	PLAY(&w, "a refused last hold", E_GATE, E_VRRP_UP, E_CARRY_OUT, E_ANSWER, E_VRRP_END,
	     E_CARRY_OUT, E_ANSWER);
	CHECK(&w, !w.frr && w.pd.last == ZEBRA_PD_LAST_IN, "the hold was given up");
	w.kernel = K_OBEYS;
	timer(&w);
	settle(&w);
	CHECK(&w, w.frr && !w.carrier && !w.pd.last, "the device stays up");

	/* a release behind it is the later word */
	w = world_new(K_CARRIER, false);
	PLAY(&w, "a last hold that is let go", E_GATE, E_VRRP_UP, E_CARRY_OUT, E_ANSWER,
	     E_VRRP_END, E_CARRY_OUT, E_ANSWER, E_SHARP_UP);
	drain(&w);
	CHECK(&w, !w.frr && !w.pd.last && !w.n_timers, "the release did not end the hold");

	/* the link comes up again under it before the kernel was looked at */
	w = world_new(K_OBEYS, false);
	PLAY(&w, "a flap during the last hold", E_GATE, E_VRRP_UP, E_CARRY_OUT, E_ANSWER,
	     E_VRRP_END, E_CARRY_OUT, E_FLAP, E_LINK, E_ANSWER);
	settle(&w);
	CHECK(&w, w.pd.last == ZEBRA_PD_LAST_IN && w.n_timers, "up again, and given up");
	timer(&w);
	settle(&w);
	CHECK(&w, w.frr && !w.carrier && !w.pd.last, "the device is up behind a flap");

	/* seen held, it is nobody's: what others do to it then is theirs */
	w = world_new(K_OBEYS, false);
	PLAY(&w, "a last hold that is seen", E_GATE, E_VRRP_DOWN, E_CARRY_OUT, E_LINK, E_CARRY_OUT,
	     E_ANSWER, E_CARRY_OUT, E_ANSWER, E_VRRP_END);
	CHECK(&w, w.writes == 1 && !w.pd.last && !w.n_timers, "held already, and written again");
	PLAY(&w, "a last hold that is seen", E_HAND_OFF, E_LINK);
	later(&w, 600000);
	CHECK(&w, w.writes == 1 && !w.frr, "the device of nobody was held again");

	/* an answer that comes after minutes is as good as any */
	w = world_new(K_OBEYS, false);
	PLAY(&w, "a late answer", E_GATE, E_VRRP_DOWN);
	later(&w, 120000);
	PLAY(&w, "a late answer", E_CARRY_OUT, E_ANSWER, E_LINK, E_CARRY_OUT, E_ANSWER);
	CHECK(&w, w.writes == 1 && w.n_timers == 1 && w.frr, "not held after a late answer");

	/* a new vrrpd without the group: the wish of the one that ended goes */
	w = world_new(K_OBEYS, false);
	PLAY(&w, "a new vrrpd without the group", E_GATE, E_VRRP_UP, E_CARRY_OUT, E_ANSWER);
	w.newest = 2;
	PLAY(&w, "a new vrrpd without the group", E_VRRP_UP, E_VRRP_END, E_CARRY_OUT);
	CHECK(&w, w.frr && !w.carrier, "the word of a vrrpd that ended stands");
}

int main(int argc, char **argv)
{
	full = argc > 1 && !strcmp(argv[1], "full");
	table = calloc(TABLE, sizeof(*table));
	assert(table);
	sequences();
	for (int k = K_REFUSES; k < KERNELS; k++) {
		if (k == K_UNREADABLE || k == K_NO_MACVLAN)
			continue;
		pace(k, true);
	}
	pace(K_REFUSES, false);
	pace_keep();
	for (int k = 0; k < KERNELS; k++)
		every_state(k);
	free(states);
	free(table);
	printf("all checks passed\n");
	return 0;
}
