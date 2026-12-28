// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * zebra_admin.c against a kernel that is late, refuses, loses messages and has
 * other writers: every state that the events below can lead to, and every event
 * in each of them.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "jhash.h"
#include "typesafe.h"

#include "zebra/zebra_admin.h"

/* what the operator has said of the link */
enum word {
	WORD_NONE,
	WORD_SHUT,
	WORD_UP,
};

/*
 * The world. free_up is the link as it would be if nothing had ever held it:
 * the operator's and the others' writes alone.
 */
struct world {
	struct zebra_admin adm;
	bool device;
	bool up, mark;
	bool told; /* a message of the kernel is on its way */

	bool running; /* zebra is there and its start is over */
	bool starting;
	/*
	 * Whether it is a segment's port, and what the verdict is, is known to who
	 * has read the place of the link. A zebra that has not believes nothing open.
	 */
	bool judged;
	bool placed;
	bool fresh;   /* the first message of the device is not all applied */
	bool looked;  /* this zebra has seen the link */
	bool hold[2]; /* what zebra was told to hold the link for: its segment, the uplinks */
	/* the verdict on the node's uplinks, as it is for all of its segments' ports */
	bool uplinks_down;
	bool out; /* the link is no segment's port, the uplinks are nothing to it */
	/* what the bond with LACP that the link is in has seen of it last, and never sees a loss */
	enum zebra_admin_loss loss;
	bool lacp;
	bool plain; /* the link is in no bond */
	enum word word;
	bool due;    /* a shutdown that zebra was told of, and that has not met the link up yet */
	bool missed; /* the message of a link that went up then was lost */

	bool free_up;
	/* nobody can know any more what free_up is: no mark could be put, or it was taken off */
	bool lost_track;
	bool hides_marks; /* and never shows one, by hand only */
	bool no_marks;	  /* the kernel takes none */
	bool no_cable;	  /* no link has a carrier, by hand only */
	bool either;	  /* another writer raced a hold: with either end nothing is wrong */

	/* the first look at the record brought something; it was down with the mark, and is since */
	bool read, theirs;

	uint8_t refuse; /* so many writes from now are refused */
	uint8_t blind;	/* so many looks from now bring nothing */
};

enum act {
	ACT_SHUT,
	ACT_NO_SHUT,
	ACT_UNSET,
	ACT_HOLD,
	ACT_FREE,
	ACT_UPLINKS_DOWN,
	ACT_UPLINKS_GOOD,
	ACT_OTHER_UP,
	ACT_OTHER_DOWN,
	ACT_OTHER_UNMARK,
	ACT_DELIVER,
	ACT_LOSE,
	ACT_TIME,
	ACT_PAUSE,
	ACT_CALM,
	ACT_REFUSE,
	ACT_BLIND,
	ACT_END,
	ACT_START,
	ACT_START_OVER,
	ACT_LEAVE,
	ACT_GONE,
	ACT_COMES,
	ACT_RENAMED,
	ACT_JOINS,
	ACT_PLACE,
	ACT_BOND_LATE,
	ACT_LOSS_DELAYED,
	ACT_LOSS_SEEN,
	ACTS,
};

static const char *const act_names[ACTS] = {
	"shutdown",	  "no shutdown",   "unset",
	"hold",		  "free",	   "uplinks down",
	"uplinks good",	  "other up",	   "other down",
	"other unmark",	  "deliver",	   "lose",
	"time",		  "pause",	   "calm",
	"refuse",	  "blind",	   "zebra ends",
	"zebra starts",	  "start is over", "left the bond",
	"device gone",	  "device comes",  "renamed",
	"joins the bond", "place is read", "its bond is read",
	"loss delayed",	  "loss seen",
};

static int64_t now;
static unsigned long failures;

/* how each of them was reached first */
static struct step {
	uint32_t from;
	enum act act;
} *steps_to;
/* the step that is being looked at, from is 0 outside the search */
static struct step at_step;

static void say_path(struct step s)
{
	if (s.from > 1)
		say_path(steps_to[s.from - 1]);
	if (s.from)
		printf("  %s\n", act_names[s.act]);
}

static void say(const struct world *w, const char *what)
{
	if (failures++ >= 10)
		return;
	printf("FAIL %s (up %d mark %d free_up %d reasons 0x%x held %d word %d judged %d running %d)\n",
	       what, w->up, w->mark, w->free_up, w->adm.reasons, w->adm.held, w->word, w->judged,
	       w->running);
	say_path(at_step);
}

static bool holds(const struct world *w)
{
	return w->hold[0] || w->hold[1];
}

static bool open_question(const struct world *w)
{
	return !w->running || !w->judged;
}

/* what zebra says of it to the step */
static bool believes_open(const struct world *w)
{
	return !w->plain && w->placed && open_question(w);
}

/* The link is up or down now, and was before. Its bond has not looked yet. */
static void link_changed(struct world *w, bool before)
{
	if (before && !w->up && w->lacp)
		w->loss = ZEBRA_ADMIN_LOSS_UNSEEN;
	if (w->up)
		w->loss = ZEBRA_ADMIN_LOSS_SEEN;
}

static int kernel_write(struct world *w, enum zebra_admin_op op)
{
	bool up = w->up;

	if (w->refuse) {
		w->refuse--;
		return EBUSY;
	}
	switch (op) {
	case ZEBRA_ADMIN_MARK:
		if (w->no_marks)
			return EOPNOTSUPP;
		w->mark = true;
		return 0;
	case ZEBRA_ADMIN_UNMARK:
		w->mark = false;
		return 0;
	case ZEBRA_ADMIN_DOWN:
		w->up = false;
		break;
	case ZEBRA_ADMIN_UP:
		w->up = true;
		break;
	case ZEBRA_ADMIN_NOTHING:
	case ZEBRA_ADMIN_LOOK:
		break;
	}
	w->told = w->told || up != w->up;
	link_changed(w, up);
	return 0;
}

/* One event, and all that follows from it at once. */
static void tell(struct world *w, struct zebra_admin_event ev)
{
	struct zebra_admin_env env = { .device = w->device,
				       .open_question = believes_open(w),
				       .starts_or_ends = !w->running };
	enum zebra_admin_op op, last = ZEBRA_ADMIN_NOTHING;
	unsigned int rounds = 0;

	if (!w->running && !w->starting)
		return;
	/* a device that comes back, or has another name, is a new one for the record */
	if (ev.type == ZEBRA_ADMIN_EV_GONE)
		w->read = w->theirs = false;
	/* what held it as a member is over */
	if (ev.type == ZEBRA_ADMIN_EV_LEFT) {
		w->read = true;
		w->theirs = false;
	}
	op = zebra_admin_step(&w->adm, &ev, &env, now);
	while (op != ZEBRA_ADMIN_NOTHING) {
		if (++rounds > 12) {
			say(w, "no end");
			return;
		}
		ev = (struct zebra_admin_event){ .type = ZEBRA_ADMIN_EV_READING };
		if (op == ZEBRA_ADMIN_LOOK) {
			ev.reading.ok = !w->blind;
			if (w->blind)
				w->blind--;
			else {
				w->looked = true;
				w->missed = false;
				ev.reading.up = w->up;
				ev.reading.carrier = w->up && !w->no_cable;
				ev.reading.mark = w->mark && !w->hides_marks;
				ev.reading.placed = w->placed;
				ev.reading.loss = w->loss;
				w->theirs = !ev.reading.up &&
					    (w->read ? w->theirs : ev.reading.mark);
				w->read = true;
			}
		} else {
			if (op == ZEBRA_ADMIN_UP && holds(w))
				say(w, "set up in spite of a hold");
			/* a link in no bond is waited for if it has a mark */
			if (op == ZEBRA_ADMIN_UP && open_question(w) && (!w->plain || w->mark))
				say(w, "set up before anybody knows");
			if (op == ZEBRA_ADMIN_UP && !w->placed)
				say(w, "set up before its place is read");
			if (op == ZEBRA_ADMIN_UP && w->word == WORD_SHUT)
				say(w, "set up in spite of the operator");
			if (op == ZEBRA_ADMIN_UP && w->loss == ZEBRA_ADMIN_LOSS_DELAYED)
				say(w, "set up before the bond is done with the loss");
			if (op == ZEBRA_ADMIN_UP && w->loss == ZEBRA_ADMIN_LOSS_UNSEEN &&
			    !(w->adm.unseen_until && now >= w->adm.unseen_until))
				say(w, "set up before the bond has seen it down");
			if (op == ZEBRA_ADMIN_DOWN && !holds(w) && w->word != WORD_SHUT)
				say(w, "set down for nobody");
			if (op == ZEBRA_ADMIN_DOWN && !holds(w) && w->word == WORD_SHUT && !w->due)
				say(w, "a shutdown is written again");
			if (op == ZEBRA_ADMIN_DOWN && holds(w) && !w->mark && !w->adm.unmarkable &&
			    last != ZEBRA_ADMIN_MARK && !w->lost_track)
				say(w, "held without a mark");
			/* the operator's word can wait for a look or a verdict, and then it counts */
			if (op == ZEBRA_ADMIN_UP && w->adm.pull)
				w->free_up = true;
			if (op == ZEBRA_ADMIN_DOWN && w->adm.push)
				w->free_up = false;
			ev = (struct zebra_admin_event){ .type = ZEBRA_ADMIN_EV_DONE,
							 .error = kernel_write(w, op) };
			if (!ev.error && op != ZEBRA_ADMIN_MARK)
				w->theirs = false;
			/* a shutdown that is configured is what is left when a hold ends */
			if (op == ZEBRA_ADMIN_DOWN && !ev.error && w->word == WORD_SHUT)
				w->free_up = false;
			/* what is wanted by the operator alone is tried once */
			if (ev.error && op == ZEBRA_ADMIN_DOWN && !holds(w))
				w->free_up = w->up;
			if (op == ZEBRA_ADMIN_DOWN && (!ev.error || !holds(w)))
				w->due = false;
			if (ev.error && op == ZEBRA_ADMIN_UP && !w->adm.held)
				w->free_up = w->up;
			last = op;
		}
		/* a mark that is put says again what the hold still knows */
		if (op == ZEBRA_ADMIN_MARK)
			w->lost_track = !!ev.error;
		op = zebra_admin_step(&w->adm, &ev, &env, now);
		/* over, also where the mark could not be taken off */
		w->theirs = w->theirs && w->adm.held;
	}
	if (w->adm.had_link && (!w->adm.held || w->adm.found))
		say(w, "a carrier is remembered that nobody took away");
	if (w->adm.found && !w->theirs)
		say(w, "its own hold is taken for one of an earlier zebra");
	if (w->theirs && w->adm.held && !w->adm.found)
		say(w, "the hold of an earlier zebra is not known as one");
}

static void want(struct world *w, enum zebra_admin_reason reason, bool on)
{
	tell(w,
	     (struct zebra_admin_event){ .type = ZEBRA_ADMIN_EV_WANT, .reason = reason, .on = on });
}

static void simple(struct world *w, enum zebra_admin_event_type type)
{
	tell(w, (struct zebra_admin_event){ .type = type });
}

/* A port of a segment is told of the uplinks when the verdict changes, and when it becomes one. */
static void tell_uplinks(struct world *w)
{
	if (w->out || w->hold[1] == w->uplinks_down)
		return;
	w->hold[1] = w->uplinks_down;
	want(w, ZEBRA_ADMIN_UPLINKS, w->uplinks_down);
}

/* The end of the first message of a device. */
static void found(struct world *w)
{
	if (!w->fresh)
		return;
	w->fresh = false;
	simple(w, ZEBRA_ADMIN_EV_FOUND);
}

static bool act(struct world *w, enum act a)
{
	bool alive = w->running || w->starting;

	switch (a) {
	case ACT_SHUT:
		if (!alive)
			return false;
		w->word = WORD_SHUT;
		w->due = true;
		w->missed = false;
		w->either = false;
		if (w->device)
			w->free_up = false;
		want(w, ZEBRA_ADMIN_OPERATOR, true);
		return true;
	case ACT_NO_SHUT:
	case ACT_UNSET:
		/* only the end of a shutdown is said when the setting goes */
		if (!alive || (a == ACT_UNSET && w->word != WORD_SHUT))
			return false;
		w->word = a == ACT_UNSET ? WORD_NONE : WORD_UP;
		w->due = w->missed = false;
		w->either = false;
		if (w->device)
			w->free_up = true;
		want(w, ZEBRA_ADMIN_OPERATOR, false);
		return true;
	case ACT_HOLD:
	case ACT_FREE:
		if (!w->running || !w->device || !w->placed)
			return false;
		/* the port of a segment, from now on if it was none */
		w->out = false;
		tell_uplinks(w);
		w->judged = true;
		w->hold[0] = a == ACT_HOLD;
		want(w, ZEBRA_ADMIN_UNCOVERED, a == ACT_HOLD);
		return true;
	case ACT_UPLINKS_DOWN:
	case ACT_UPLINKS_GOOD:
		/* also while no zebra runs: a new one makes its verdict when its start is over */
		if (w->uplinks_down == (a == ACT_UPLINKS_DOWN))
			return false;
		w->uplinks_down = a == ACT_UPLINKS_DOWN;
		if (w->running && w->device && w->placed)
			tell_uplinks(w);
		return true;
	case ACT_OTHER_UP:
	case ACT_OTHER_DOWN:
		if (!w->device || w->up == (a == ACT_OTHER_UP))
			return false;
		w->up = a == ACT_OTHER_UP;
		link_changed(w, !w->up);
		/* a link that is held and goes up by another hand was wanted up */
		w->free_up = w->up && !w->due;
		/*
		 * Down beside a hold that comes or goes: nobody can tell whose it
		 * was. The operator's "up" can still wait, and is done behind it.
		 */
		w->either = (holds(w) && (!w->up || w->word == WORD_SHUT)) || w->adm.pull ||
			    (w->adm.held && !w->up) ||
			    /* up and down again while no zebra looked: the mark still counts */
			    (w->mark && !w->up && !w->looked);
		w->told = true;
		return true;
	case ACT_OTHER_UNMARK:
		if (!w->mark)
			return false;
		w->mark = false;
		w->lost_track = true;
		return true;
	case ACT_DELIVER:
		if (!w->told)
			return false;
		w->told = false;
		simple(w, ZEBRA_ADMIN_EV_LINK);
		return true;
	case ACT_LOSE:
		if (!w->told)
			return false;
		w->told = false;
		w->missed = w->due && w->up;
		return true;
	case ACT_TIME:
		if (!w->adm.timer_at)
			return false;
		now = MAX(now, w->adm.timer_at);
		simple(w, ZEBRA_ADMIN_EV_TIMER);
		return true;
	case ACT_PAUSE:
		if (!w->adm.wrote_at || now >= w->adm.wrote_at + w->adm.pause)
			return false;
		now = w->adm.wrote_at + w->adm.pause;
		return true;
	case ACT_CALM:
		if (!w->adm.wrote_at || now >= w->adm.wrote_at + ZEBRA_ADMIN_CALM)
			return false;
		now = w->adm.wrote_at + ZEBRA_ADMIN_CALM;
		return true;
	case ACT_REFUSE:
		if (w->refuse)
			return false;
		w->refuse = 2;
		return true;
	case ACT_BLIND:
		if (w->blind)
			return false;
		w->blind = 1;
		return true;
	case ACT_END:
		if (!alive)
			return false;
		w->running = w->starting = w->looked = false;
		w->told = w->due = w->missed = false;
		/* the end of a shutdown that waited for the verdict is not said again */
		if (w->adm.pull && w->word == WORD_NONE)
			w->either = true;
		if (w->adm.held && !w->mark)
			w->lost_track = true;
		/* the mark of a hold that is over could not be taken off, and nobody knows that now */
		if (w->adm.old_mark && w->mark)
			w->either = true;
		memset(&w->adm, 0, sizeof(w->adm));
		w->read = w->theirs = false;
		w->hold[0] = w->hold[1] = w->judged = false;
		return true;
	case ACT_START:
		if (alive)
			return false;
		w->starting = true;
		/* the configuration says it again */
		if (w->word != WORD_NONE)
			return act(w, w->word == WORD_SHUT ? ACT_SHUT : ACT_NO_SHUT);
		return true;
	case ACT_START_OVER:
		if (!w->starting)
			return false;
		w->starting = false;
		w->running = true;
		/* a device that is not there has nobody to judge it */
		w->placed = true;
		w->fresh = false;
		if (w->device)
			tell_uplinks(w);
		simple(w, ZEBRA_ADMIN_EV_FOUND);
		return true;
	case ACT_LEAVE:
		if (!w->running || !w->device || !w->placed || w->out)
			return false;
		w->hold[0] = w->hold[1] = false;
		w->judged = w->out = true;
		w->either = w->adm.pull;
		if (w->up)
			w->told = true;
		w->up = w->free_up = false;
		w->loss = ZEBRA_ADMIN_LOSS_SEEN;
		simple(w, ZEBRA_ADMIN_EV_LEFT);
		return true;
	case ACT_GONE:
		if (!w->device)
			return false;
		w->device = w->up = w->mark = w->told = w->free_up = w->lost_track = false;
		w->looked = w->missed = false;
		w->due = alive && w->word == WORD_SHUT;
		w->either = false;
		w->loss = ZEBRA_ADMIN_LOSS_SEEN;
		w->hold[0] = w->hold[1] = w->judged = false;
		simple(w, ZEBRA_ADMIN_EV_GONE);
		return true;
	case ACT_COMES:
		if (w->device)
			return false;
		w->device = w->fresh = true;
		w->placed = w->out = false;
		return true;
	case ACT_RENAMED:
		/* another record: what is configured under the new name, before it had a device */
		if (!w->running || !w->device || !w->placed)
			return false;
		if (w->adm.pull || (w->adm.held && !w->mark) || (w->adm.old_mark && w->mark))
			w->either = true;
		memset(&w->adm, 0, sizeof(w->adm));
		w->read = w->theirs = false;
		w->device = false;
		if (w->word == WORD_SHUT)
			want(w, ZEBRA_ADMIN_OPERATOR, true);
		w->device = true;
		w->due = w->word == WORD_SHUT;
		w->missed = false;
		if (w->due)
			w->free_up = false;
		w->hold[0] = w->hold[1] = w->judged = w->placed = w->told = w->looked = false;
		w->fresh = true;
		w->out = false;
		return true;
	case ACT_JOINS:
		/* the link is no segment's port: that one leaves its bond first */
		if (!w->running || !w->device || !w->placed || !w->judged || holds(w))
			return false;
		w->judged = w->placed = w->out = false;
		return true;
	case ACT_PLACE:
		if (!w->running || !w->device || w->placed)
			return false;
		w->placed = true;
		tell_uplinks(w);
		found(w);
		simple(w, ZEBRA_ADMIN_EV_LINK);
		return true;
	case ACT_BOND_LATE:
		/* the member was read before its bond, which has no segment: nobody tells the record */
		if (!w->running || !w->device || w->placed)
			return false;
		found(w);
		w->placed = w->judged = w->out = true;
		return true;
	case ACT_LOSS_DELAYED:
		if (w->loss != ZEBRA_ADMIN_LOSS_UNSEEN)
			return false;
		w->loss = ZEBRA_ADMIN_LOSS_DELAYED;
		w->told = true;
		return true;
	case ACT_LOSS_SEEN:
		if (w->loss == ZEBRA_ADMIN_LOSS_SEEN)
			return false;
		w->loss = ZEBRA_ADMIN_LOSS_SEEN;
		w->told = true;
		return true;
	case ACTS:
		break;
	}
	return false;
}

/* Everything that is out arrives, and time passes. Then the link is as it has to be. */
static void settle(struct world w)
{
	int64_t before = now;

	if (!w.running || !w.device)
		return;
	w.refuse = w.blind = 0;
	/* a downdelay ends, but a bond that is down itself never looks */
	if (w.loss == ZEBRA_ADMIN_LOSS_DELAYED)
		(void)act(&w, ACT_LOSS_SEEN);
	(void)act(&w, ACT_PLACE);
	if (!w.judged)
		act(&w, ACT_FREE);
	for (unsigned int i = 0; i < 20; i++) {
		(void)act(&w, ACT_DELIVER);
		if (w.adm.timer_at && w.adm.timer_at < now + ZEBRA_ADMIN_LOOK_AGAIN)
			(void)act(&w, ACT_TIME);
	}
	/* a message can be lost, a shutdown that waits is written with the next one */
	(void)act(&w, ACT_TIME);
	if (w.missed)
		simple(&w, ZEBRA_ADMIN_EV_LINK);
	for (unsigned int i = 0; i < 3 && w.adm.timer_at && !holds(&w); i++)
		(void)act(&w, ACT_TIME);

	if (holds(&w)) {
		if (w.up)
			say(&w, "up in spite of a hold");
		/* a shutdown on top does not take the mark off, it says what happens then */
		if (!w.lost_track && !w.no_marks && !w.either && w.word != WORD_SHUT &&
		    w.mark != w.free_up)
			say(&w, "the mark does not say what the link would be");
		if (w.adm.timer_at <= now || w.adm.timer_at > now + ZEBRA_ADMIN_LOOK_AGAIN)
			say(&w, "held, and nobody looks again");
	} else {
		if (!w.lost_track && !w.either && w.up != w.free_up)
			say(&w, "not as without a hold");
		if (w.lost_track && !w.either && w.up && !w.free_up)
			say(&w, "set up, and nobody wanted it");
		if (w.mark)
			say(&w, "a mark without a hold");
		if (w.adm.timer_at)
			say(&w, "a timer for nothing");
	}
	now = before;
}

/* -- the search: a table of all states that were seen, and a queue of them -- */

static struct world *states;
static size_t count, room;
static uint32_t *table;
static size_t table_size = 1u << 25;

/*
 * A state without its times: whether the last write is just done, its pause is
 * over or it is long ago, and how long the timer still runs.
 */
static struct world plain(const struct world *w)
{
	struct world p;

	memcpy(&p, w, sizeof(p));
	if (p.adm.wrote_at) {
		int64_t age = now - p.adm.wrote_at;

		p.adm.wrote_at = age >= ZEBRA_ADMIN_CALM ? 1 : 100000 - MIN(age, p.adm.pause);
	}
	if (p.adm.timer_at)
		p.adm.timer_at = 1000000 + MAX(p.adm.timer_at - now, 0);
	if (p.adm.unseen_until)
		p.adm.unseen_until = 1000000 + MAX(p.adm.unseen_until - now, 0);
	return p;
}

static void real(struct world *w)
{
	now = 10000000;
	if (w->adm.wrote_at)
		w->adm.wrote_at = w->adm.wrote_at == 1 ? now - ZEBRA_ADMIN_CALM
						       : now - (100000 - w->adm.wrote_at);
	if (w->adm.timer_at)
		w->adm.timer_at = now + w->adm.timer_at - 1000000;
	if (w->adm.unseen_until)
		w->adm.unseen_until = now + w->adm.unseen_until - 1000000;
}

static bool add(const struct world *w, struct step by)
{
	struct world p = plain(w);
	size_t at = jhash(&p, sizeof(p), 0x5a17) & (table_size - 1);

	for (; table[at]; at = (at + 1) & (table_size - 1))
		if (!memcmp(&states[table[at] - 1], &p, sizeof(p)))
			return false;
	if (count == room) {
		room = room ? room * 2 : 4096;
		states = realloc(states, room * sizeof(*states));
		steps_to = realloc(steps_to, room * sizeof(*steps_to));
		assert(states && steps_to);
	}
	steps_to[count] = by;
	memcpy(&states[count++], &p, sizeof(p));
	table[at] = count;
	return true;
}

/*
 * What a bond sees has nothing to do with the place of the link, with who holds
 * it or with a mark that somebody takes off: without these the states stay few.
 */
static bool beside_the_bond(enum act a)
{
	return a == ACT_UPLINKS_DOWN || a == ACT_UPLINKS_GOOD || a == ACT_OTHER_UNMARK ||
	       a == ACT_GONE || a == ACT_COMES || a == ACT_RENAMED || a == ACT_JOINS;
}

static void search(const char *what, bool no_marks, bool lacp)
{
	struct world w;
	unsigned long steps = 0;

	count = 0;
	memset(table, 0, table_size * sizeof(*table));
	memset(&w, 0, sizeof(w));
	w.no_marks = no_marks;
	w.lacp = lacp;
	w.device = w.placed = w.up = w.free_up = true;
	add(&w, (struct step){});
	for (size_t i = 0; i < count; i++) {
		for (enum act a = 0; a < ACTS; a++) {
			memcpy(&w, &states[i], sizeof(w));
			real(&w);
			at_step = (struct step){ .from = i + 1, .act = a };
			if ((lacp && beside_the_bond(a)) || !act(&w, a))
				continue;
			steps++;
			if (add(&w, at_step))
				settle(w);
		}
		if (count > table_size / 2) {
			say(&w, "too many states");
			break;
		}
	}
	printf("%s: %zu states, %lu steps, %lu failures\n", what, count, steps, failures);
}

/* What the text of the interface asks for, said once by hand. */
static void check(bool ok, const char *what)
{
	if (!ok) {
		failures++;
		printf("FAIL %s\n", what);
	}
}

static struct world start_of(bool up)
{
	struct world w;

	memset(&w, 0, sizeof(w));
	now = 10000000;
	w.device = w.placed = w.running = w.judged = true;
	w.up = w.free_up = up;
	return w;
}

static void up_and_read(struct world *w)
{
	act(w, ACT_OTHER_UP);
	act(w, ACT_DELIVER);
}

/* Whether a link that is held would come up with a carrier. */
static void what_it_had(void)
{
	struct world w = start_of(true);

	act(&w, ACT_HOLD);
	check(!w.up && w.adm.had_link, "the link had a carrier when it was taken down");
	act(&w, ACT_END);
	act(&w, ACT_START);
	act(&w, ACT_START_OVER);
	check(!w.up && !w.adm.had_link, "the next zebra has not seen that");
	w = start_of(true);
	act(&w, ACT_HOLD);
	act(&w, ACT_FREE);
	check(w.up && !w.adm.had_link, "one that is up can be asked");
	w = start_of(true);
	w.no_cable = true;
	act(&w, ACT_HOLD);
	check(!w.up && !w.adm.had_link, "it had none");
}

/* A shutdown is configured, and the link is down or there is none. */
static void shutdown_waits(void)
{
	struct world w = start_of(true);

	act(&w, ACT_GONE);
	act(&w, ACT_SHUT);
	act(&w, ACT_COMES);
	act(&w, ACT_PLACE);
	up_and_read(&w);
	check(!w.up, "a device that is made down is shut when it is set up");
	up_and_read(&w);
	check(w.up, "and who sets it up later is not overruled");

	act(&w, ACT_GONE);
	act(&w, ACT_COMES);
	act(&w, ACT_OTHER_UP);
	act(&w, ACT_PLACE);
	check(!w.up, "the next device is made up, and is shut at once");
	up_and_read(&w);
	check(w.up, "and once");

	act(&w, ACT_RENAMED);
	act(&w, ACT_PLACE);
	check(!w.up, "a device that is up gets the name");

	w = start_of(false);
	act(&w, ACT_SHUT);
	act(&w, ACT_END);
	act(&w, ACT_START);
	act(&w, ACT_START_OVER);
	up_and_read(&w);
	check(!w.up, "a new zebra waits too");
	up_and_read(&w);
	check(w.up, "but writes it once");

	w = start_of(false);
	act(&w, ACT_SHUT);
	act(&w, ACT_UNSET);
	act(&w, ACT_OTHER_DOWN);
	act(&w, ACT_DELIVER);
	up_and_read(&w);
	check(w.up, "a shutdown that has ended waits no more");

	/* a hold that takes the link down has written the shutdown with it */
	w = start_of(false);
	act(&w, ACT_SHUT);
	act(&w, ACT_HOLD);
	up_and_read(&w);
	check(!w.up, "held");
	act(&w, ACT_FREE);
	check(!w.up && !w.mark, "the shutdown is left");
	up_and_read(&w);
	check(w.up, "and was written with the hold");

	w = start_of(false);
	act(&w, ACT_SHUT);
	act(&w, ACT_HOLD);
	act(&w, ACT_FREE);
	up_and_read(&w);
	check(!w.up, "a hold that found the link down has not written it");
}

/* a link that is in no bond, down, and zebra starts */
static struct world plain_at_start(bool mark)
{
	struct world w = start_of(false);

	w.plain = true;
	w.running = false;
	w.starting = true;
	w.mark = mark;
	return w;
}

/* An entry of a segment can name any link. The start is waited for where a mark tells of a hold. */
static void plain_links(void)
{
	struct world w = plain_at_start(false);

	act(&w, ACT_NO_SHUT);
	check(w.up, "no link without a mark waits for the end of the start");

	w = plain_at_start(false);
	act(&w, ACT_SHUT);
	act(&w, ACT_OTHER_UP);
	act(&w, ACT_DELIVER);
	check(!w.up, "nor does a shutdown that was remembered");

	w = plain_at_start(true);
	act(&w, ACT_NO_SHUT);
	check(!w.up && w.mark, "one with a mark waits, whatever the operator says");
	act(&w, ACT_START_OVER);
	check(w.up && !w.mark, "nobody holds it: it goes up with the end of the start");

	w = plain_at_start(true);
	w.hold[0] = true;
	want(&w, ZEBRA_ADMIN_NO_BOND, true);
	act(&w, ACT_NO_SHUT);
	act(&w, ACT_START_OVER);
	check(!w.up && w.mark, "an entry closes it: it was never up");
	/* and zebra ends */
	w.running = false;
	w.starting = true;
	w.hold[0] = false;
	want(&w, ZEBRA_ADMIN_NO_BOND, false);
	check(!w.up && w.mark, "what ends with zebra lets no link go");

	/*
	 * The device has another name now, and with it a new record: the entry that closes
	 * that name is heard before the mark is found. The other way round it goes up.
	 */
	for (int entry_first = 0; entry_first < 2; entry_first++) {
		w = start_of(false);
		w.plain = w.mark = true;
		if (entry_first) {
			w.hold[0] = true;
			want(&w, ZEBRA_ADMIN_NO_BOND, true);
		}
		simple(&w, ZEBRA_ADMIN_EV_FOUND);
		check(w.up != entry_first && w.mark == entry_first,
		      "a renamed link that its new name closes is not set up in between");
	}

	/* let go, but the look failed. Then it is in a bridge again, before the next one */
	for (int entry_first = 0; entry_first < 2; entry_first++) {
		w = start_of(true);
		w.plain = w.hold[0] = true;
		want(&w, ZEBRA_ADMIN_NO_BOND, true);
		w.hold[0] = false;
		w.blind = 1;
		want(&w, ZEBRA_ADMIN_NO_BOND, false);
		check(!w.up, "nobody has looked yet");
		if (entry_first) {
			w.hold[0] = true;
			want(&w, ZEBRA_ADMIN_NO_BOND, true);
		}
		simple(&w, ZEBRA_ADMIN_EV_LINK);
		check(w.up != entry_first, "nor is one that joins a bridge before it went up");
	}
}

static void by_hand(void)
{
	struct world w = start_of(true);
	unsigned int written;

	act(&w, ACT_HOLD);
	check(!w.up && w.mark, "a hold takes the link down and marks it");
	act(&w, ACT_END);
	check(!w.up && w.mark, "zebra's end leaves the link as it is");
	act(&w, ACT_START);
	act(&w, ACT_START_OVER);
	check(!w.up, "a new zebra waits for the verdict");
	act(&w, ACT_FREE);
	check(w.up && !w.mark, "a new zebra knows the hold for its own");

	w = start_of(false);
	act(&w, ACT_HOLD);
	act(&w, ACT_FREE);
	check(!w.up && !w.mark, "what was down before stays down");

	w = start_of(true);
	act(&w, ACT_HOLD);
	act(&w, ACT_SHUT);
	act(&w, ACT_FREE);
	check(!w.up && !w.mark, "the operator's shutdown outlasts the hold");
	act(&w, ACT_NO_SHUT);
	check(w.up, "and ends with his word");

	w = start_of(true);
	act(&w, ACT_SHUT);
	act(&w, ACT_OTHER_UP);
	act(&w, ACT_DELIVER);
	check(w.up, "a shutdown is written once");

	shutdown_waits();

	/* somebody sets the link up every 10 ms, for a second */
	w = start_of(true);
	act(&w, ACT_HOLD);
	written = 0;
	for (int64_t end = now + 1000; now < end; now += 10) {
		if (act(&w, ACT_OTHER_UP)) {
			act(&w, ACT_DELIVER);
			written += !w.up;
		}
		if (w.adm.timer_at && w.adm.timer_at <= now) {
			simple(&w, ZEBRA_ADMIN_EV_TIMER);
			written += !w.up;
		}
	}
	check(written >= 3 && written <= 6, "another writer is not raced");

	/* a kernel that takes no mark, for 10 minutes */
	w = start_of(true);
	w.no_marks = true;
	act(&w, ACT_HOLD);
	check(!w.up, "the lack of a mark keeps no link up");
	written = 0;
	for (int64_t end = now + 600000; now < end && w.adm.timer_at; written++)
		act(&w, ACT_TIME);
	check(written >= 20 && written <= 41, "the mark is not tried all the time");
	w.no_marks = false;
	act(&w, ACT_TIME);
	act(&w, ACT_TIME);
	check(w.mark, "but it is tried again");

	w = start_of(true);
	act(&w, ACT_UPLINKS_DOWN);
	check(!w.up && w.mark, "a node without an uplink holds the port");
	act(&w, ACT_HOLD);
	act(&w, ACT_UPLINKS_GOOD);
	check(!w.up, "the uplinks do not end the hold of the segment");
	act(&w, ACT_FREE);
	check(w.up && !w.mark, "the last hold gives the port back");

	w = start_of(true);
	act(&w, ACT_UPLINKS_DOWN);
	act(&w, ACT_END);
	act(&w, ACT_UPLINKS_GOOD);
	act(&w, ACT_START);
	act(&w, ACT_START_OVER);
	check(!w.up, "good uplinks are no verdict on the segment");
	act(&w, ACT_FREE);
	check(w.up && !w.mark, "a new zebra ends what the old one began");

	/* the bond is waited for, until it has seen the loss */
	w = start_of(true);
	w.lacp = true;
	act(&w, ACT_HOLD);
	act(&w, ACT_DELIVER);
	act(&w, ACT_FREE);
	check(!w.up && w.adm.timer_at == now + ZEBRA_ADMIN_LOSS_WAIT, "no loss is hidden");
	now += 100;
	act(&w, ACT_LOSS_DELAYED);
	act(&w, ACT_DELIVER);
	check(!w.up, "the downdelay is waited for");
	now += ZEBRA_ADMIN_LOSS_WAIT + 1;
	simple(&w, ZEBRA_ADMIN_EV_TIMER);
	check(!w.up, "for as long as it takes");
	act(&w, ACT_LOSS_SEEN);
	act(&w, ACT_DELIVER);
	check(w.up && !w.adm.timer_at, "and the message ends the wait at once");

	/* a bond that is down never looks */
	w = start_of(true);
	w.lacp = true;
	act(&w, ACT_HOLD);
	act(&w, ACT_FREE);
	now += ZEBRA_ADMIN_LOSS_WAIT - 1;
	simple(&w, ZEBRA_ADMIN_EV_TIMER);
	check(!w.up, "3 s are waited");
	now++;
	simple(&w, ZEBRA_ADMIN_EV_TIMER);
	check(w.up, "and not longer");

	/* what is not read is not waited for */
	w = start_of(true);
	w.lacp = true;
	act(&w, ACT_HOLD);
	act(&w, ACT_FREE);
	act(&w, ACT_BLIND);
	now += ZEBRA_ADMIN_LOSS_WAIT - 1000;
	simple(&w, ZEBRA_ADMIN_EV_LINK);
	now += ZEBRA_ADMIN_PAUSE_MAX;
	simple(&w, ZEBRA_ADMIN_EV_TIMER);
	check(!w.up, "a look that failed begins the wait anew");
	now += ZEBRA_ADMIN_LOSS_WAIT;
	simple(&w, ZEBRA_ADMIN_EV_TIMER);
	check(w.up, "and it ends too");

	/* a shutdown and its end are no other than a hold */
	w = start_of(true);
	w.lacp = true;
	act(&w, ACT_SHUT);
	act(&w, ACT_NO_SHUT);
	check(!w.up, "the operator's word waits too");
	act(&w, ACT_LOSS_SEEN);
	act(&w, ACT_DELIVER);
	check(w.up, "and is done");

	w = start_of(true);
	w.hides_marks = true;
	act(&w, ACT_HOLD);
	check(!w.up, "a mark that is not seen keeps no link up either");
}

/* -- the verdict on the uplinks: every order of what names them and tells of them -- */

/*
 * Two uplinks. A commit names or drops them one by one, and nothing else runs
 * halfway through it. A link that zebra has not read yet looks down.
 */
struct node {
	struct zebra_admin_uplinks all;
	struct zebra_admin_uplink one[2];
	bool wanted[2];	    /* by the commit that runs, or ran last */
	bool link[2];	    /* in the kernel */
	bool read[2];	    /* what zebra has read of it */
	uint8_t todo;	    /* bits: named by the commit that runs, still to be applied */
	bool started, soon; /* the event of the verdict is out */
	bool ports_down;
};

enum { NODE_ACTS = 11 };

static bool node_down(const struct node *n, const bool *link)
{
	return (n->wanted[0] || n->wanted[1]) && !(n->wanted[0] && link[0]) &&
	       !(n->wanted[1] && link[1]);
}

static void node_set(struct node *n, int i, bool configured)
{
	struct zebra_admin_uplink to = { .configured = configured, .good = n->read[i] };

	n->soon = zebra_admin_uplink_set(&n->all, &n->one[i], to) || n->soon;
}

static void node_judge(struct node *n)
{
	n->soon = false;
	if (!zebra_admin_uplinks_judge(&n->all, n->started))
		return;
	n->ports_down = n->all.down;
	check(!n->ports_down || node_down(n, n->read),
	      "the ports go down though zebra has read of a good uplink");
	check(!n->ports_down || n->started, "the ports go down before the links are read");
}

static bool node_act(struct node *n, int a)
{
	int i = a & 1;

	switch (a) {
	case 0: /* the link goes, or comes */
	case 1:
		n->link[i] = !n->link[i];
		return true;
	case 2: /* and zebra reads it, if-up and if-down */
	case 3:
		if (n->todo || n->read[i] == n->link[i])
			return false;
		n->read[i] = n->link[i];
		node_set(n, i, n->one[i].configured);
		return true;
	case 4: /* the end of the start: all links are read, and the first commit is over */
		if (n->started || n->todo)
			return false;
		for (i = 0; i < 2; i++) {
			n->read[i] = n->link[i];
			node_set(n, i, n->one[i].configured);
		}
		n->started = true;
		node_judge(n);
		return true;
	case 5: /* the event */
		if (!n->soon || n->todo)
			return false;
		node_judge(n);
		return true;
	case 6: /* a commit begins: other uplinks than now */
	case 7:
	case 8:
		if (n->todo)
			return false;
		n->todo = a - 5;
		for (i = 0; i < 2; i++)
			if (n->todo & (1 << i))
				n->wanted[i] = !n->wanted[i];
		return true;
	case 9: /* the next of its uplinks, in either order */
	case 10:
		if (!(n->todo & (1 << i)))
			return false;
		n->todo &= ~(1 << i);
		node_set(n, i, n->wanted[i]);
		return true;
	}
	return false;
}

static void node_settle(struct node n)
{
	while (n.todo)
		node_act(&n, n.todo & 1 ? 10 : 9);
	node_act(&n, 2);
	node_act(&n, 3);
	node_act(&n, 4);
	node_act(&n, 5);
	check(n.ports_down == node_down(&n, n.link), "the ports are not as the uplinks");
	check(n.all.configured == (uint32_t)n.wanted[0] + n.wanted[1], "a wrong count");
}

static void uplinks(void)
{
	static struct node seen[1 << 16];
	unsigned long steps = 0;
	size_t nodes = 1;
	struct node n;

	memset(seen, 0, sizeof(seen));
	for (size_t at = 0; at < nodes; at++) {
		for (int a = 0; a < NODE_ACTS; a++) {
			size_t i = 0;

			memcpy(&n, &seen[at], sizeof(n));
			if (!node_act(&n, a))
				continue;
			steps++;
			while (i < nodes && memcmp(&seen[i], &n, sizeof(n)))
				i++;
			if (i < nodes)
				continue;
			assert(nodes < array_size(seen));
			memcpy(&seen[nodes++], &n, sizeof(n));
			node_settle(n);
		}
	}
	printf("the verdict: %zu states, %lu steps, %lu failures\n", nodes, steps, failures);
}

int main(void)
{
	table = malloc(table_size * sizeof(*table));
	assert(table);
	by_hand();
	plain_links();
	uplinks();
	search("a link", false, false);
	search("a link without marks", true, false);
	search("a member of a bond with LACP", false, true);
	what_it_had();
	printf("%lu failures\n", failures);
	free(table);
	free(states);
	free(steps_to);
	return failures ? 1 : 0;
}
