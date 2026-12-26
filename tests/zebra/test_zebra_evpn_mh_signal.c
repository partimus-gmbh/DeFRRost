// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The sign to the host of a segment, without I/O: every fact against every other,
 * at any time. Then the sign on two links that others hold too, that an operator
 * shuts, that a bond has to see down, while zebra ends and starts: every state
 * that the events below can lead to, and every event in each of them.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "jhash.h"
#include "printfrr.h"

#include "zebra/zebra_admin.h"
#include "zebra/zebra_evpn_mh_signal.h"

/* ---- planted faults ---- */

enum fault {
	FAULT_NONE,
	FAULT_SIGN_BESIDE_AN_OPEN_VLAN,
	FAULT_SIGN_WHERE_VLANS_ARE_SHARED,
	FAULT_THE_OTHERS_ARE_NOT_ASKED,
	FAULT_NO_SIGN_WITHOUT_LACP,
	FAULT_SHORT_TIMEOUT_WITH_THE_SIGN_ALONE,
	FAULT_SILENCE_IS_NOT_NOTICED,
	FAULT_SILENCE_OF_A_LINK_THAT_IS_DOWN,
	FAULT_SILENCE_IS_ADDED_UP,
	FAULT_UP_AGAIN_WHEN_SILENT,
	FAULT_DOWN_FOR_GOOD,
	FAULT_FOUND_IS_FORGOTTEN,
	FAULT_NOT_KNOWN_IS_NO,
	FAULT_NOT_KNOWN_IS_YES,
	/* on the links */
	FAULT_A_NEW_MEMBER_IS_NOT_TOLD,
	FAULT_JUDGED_BEFORE_THE_SIGN,
	FAULT_MAX,
};

static enum fault fault;

static struct zevpn_signal_wish step(struct zevpn_signal *signal, struct zevpn_signal_facts facts,
				     int64_t at)
{
	const struct zevpn_signal before = *signal;
	struct zevpn_signal_wish wish;

	if (fault == FAULT_SIGN_BESIDE_AN_OPEN_VLAN)
		facts.any_open = false;
	if (fault == FAULT_SIGN_WHERE_VLANS_ARE_SHARED)
		facts.whole_here = true;
	if (fault == FAULT_THE_OTHERS_ARE_NOT_ASKED)
		facts.there = ZEVPN_SIGNAL_THERE_WHOLE;
	if (fault == FAULT_NOT_KNOWN_IS_NO &&
	    (facts.there == ZEVPN_SIGNAL_THERE_UNKNOWN || !facts.all_closed))
		facts.there = ZEVPN_SIGNAL_THERE_SHARED;
	if (fault == FAULT_NOT_KNOWN_IS_YES && facts.there == ZEVPN_SIGNAL_THERE_UNKNOWN)
		facts.there = ZEVPN_SIGNAL_THERE_WHOLE;
	if (fault == FAULT_NOT_KNOWN_IS_YES)
		facts.all_closed = true;
	if (fault == FAULT_SILENCE_IS_NOT_NOTICED)
		facts.partner = true;
	if (fault == FAULT_SILENCE_OF_A_LINK_THAT_IS_DOWN)
		facts.link = true;
	if (fault == FAULT_UP_AGAIN_WHEN_SILENT && facts.partner)
		signal->down = false;
	wish = zevpn_signal_step(signal, &facts, at);
	if (fault == FAULT_NO_SIGN_WITHOUT_LACP && !facts.lacp)
		wish.down = false;
	if (fault == FAULT_SHORT_TIMEOUT_WITH_THE_SIGN_ALONE)
		wish.short_timeout = wish.out_of_sync;
	if (fault == FAULT_SILENCE_IS_ADDED_UP && before.silent_since && !signal->down)
		signal->silent_since = before.silent_since;
	if (fault == FAULT_DOWN_FOR_GOOD && before.down) {
		signal->down = true;
		wish.down = true;
	}
	return wish;
}

static void found(struct zevpn_signal *signal, bool held)
{
	zevpn_signal_found(signal, held && fault != FAULT_FOUND_IS_FORGOTTEN);
}

/* ---- the search: all states that were seen, and a queue of them ---- */

static int64_t now;
static unsigned long failures;

struct step_to {
	uint32_t from;
	int act;
};

static struct {
	char *states;
	struct step_to *steps;
	size_t size, count, room;
	uint32_t *table;
} seen;

#define TABLE_SIZE (1u << 23)

static void seen_begin(size_t size)
{
	if (!seen.table)
		seen.table = malloc(TABLE_SIZE * sizeof(*seen.table));
	assert(seen.table);
	memset(seen.table, 0, TABLE_SIZE * sizeof(*seen.table));
	if (seen.size != size)
		seen.room = 0;
	seen.size = size;
	seen.count = 0;
}

/* state has no holes that are not zero */
static bool seen_add(const void *state, struct step_to by)
{
	size_t at = jhash(state, seen.size, 0x51f) & (TABLE_SIZE - 1);

	for (; seen.table[at]; at = (at + 1) & (TABLE_SIZE - 1))
		if (!memcmp(seen.states + (seen.table[at] - 1) * seen.size, state, seen.size))
			return false;
	if (seen.count == seen.room) {
		seen.room = seen.room ? seen.room * 2 : 4096;
		seen.states = realloc(seen.states, seen.room * seen.size);
		seen.steps = realloc(seen.steps, seen.room * sizeof(*seen.steps));
		assert(seen.states && seen.steps);
	}
	assert(seen.count < TABLE_SIZE / 2);
	seen.steps[seen.count] = by;
	memcpy(seen.states + seen.count++ * seen.size, state, seen.size);
	seen.table[at] = seen.count;
	return true;
}

static struct step_to at_step;
static const char *const *act_names;

static void say_path(struct step_to s)
{
	if (s.from > 1)
		say_path(seen.steps[s.from - 1]);
	if (s.from)
		printf("  %s\n", act_names[s.act]);
}

static void say(const char *what)
{
	if (failures++ || fault != FAULT_NONE)
		return;
	printf("FAIL %s\n", what);
	say_path(at_step);
}

/* ---- walk 1: the sign alone ---- */

/* the facts are toggled in this order */
enum {
	WHOLE_HERE,
	WHOLE_THERE,
	THERE_KNOWN,
	ANY_OPEN,
	VLANS_SEEN,
	LACP,
	LINK,
	PARTNER,
	FACTS,
	/* time: a second, to the time that was named, a second behind it */
	SECOND = FACTS,
	DUE,
	/* a new zebra finds a member that is held, or none */
	FOUND_HELD,
	FOUND_FREE,
	ALONE_ACTS,
};

static const char *const alone_names[ALONE_ACTS] = {
	"whole port here",
	"whole port there",
	"the others are heard",
	"a VLAN is open",
	"the VLANs are seen",
	"LACP",
	"link",
	"partner",
	"a second",
	"the time is due",
	"found held",
	"found free",
};

struct alone {
	struct zevpn_signal signal;
	int64_t look_at;
	/* beside the sign: since when a link is up and nobody answers though he is asked */
	int64_t silent_from;
	bool facts[FACTS];
	/* the links have a reason to be down that outlasts who answers */
	bool given_up;
	/* what the host was told last */
	bool sign;
	/* a hold was found, and nothing was heard yet that ends it */
	bool held;
};

static enum zevpn_signal_there there_of(bool known, bool whole)
{
	if (!known)
		return ZEVPN_SIGNAL_THERE_UNKNOWN;
	return whole ? ZEVPN_SIGNAL_THERE_WHOLE : ZEVPN_SIGNAL_THERE_SHARED;
}

static struct zevpn_signal_facts facts_of(const bool *f)
{
	return (struct zevpn_signal_facts){
		.whole_here = f[WHOLE_HERE],
		.there = there_of(f[THERE_KNOWN], f[WHOLE_THERE]),
		.any_open = f[ANY_OPEN],
		.all_closed = f[VLANS_SEEN] && !f[ANY_OPEN],
		.lacp = f[LACP],
		.link = f[LINK],
		.partner = f[PARTNER],
	};
}

/* What must hold is said here once more, from the facts and a clock of its own */
static void alone_step(struct alone *a)
{
	const bool *f = a->facts;
	/* the nodes share the VLANs, as far as anybody can say */
	const bool shared = !f[WHOLE_HERE] || (f[THERE_KNOWN] && !f[WHOLE_THERE]);
	const bool all_known = f[THERE_KNOWN] && f[VLANS_SEEN];
	const bool sign = !shared && !f[ANY_OPEN] && (all_known || a->sign);
	struct zevpn_signal_wish wish = step(&a->signal, facts_of(f), now);
	bool waits;

	if (shared || f[ANY_OPEN])
		a->held = false;
	if (a->held && !wish.down)
		say("a link that was held is set up before anybody knows why");
	a->sign = sign;

	if (!sign)
		a->given_up = false;
	waits = sign && f[LACP] && !a->given_up && f[LINK] && !f[PARTNER];
	if (!waits)
		a->silent_from = 0;
	else if (!a->silent_from)
		a->silent_from = now;
	if (waits && now - a->silent_from >= ZEVPN_SIGNAL_SILENT) {
		a->given_up = true;
		a->silent_from = 0;
		waits = false;
	}

	if (!sign && (wish.out_of_sync || wish.down))
		say("a sign though the port is in use");
	if (sign && !wish.out_of_sync && !wish.down)
		say("the port is closed and the host is not told");
	if (wish.short_timeout != (!shared && f[LACP]))
		say("the short timeout is wrong");
	if (wish.out_of_sync != (sign && f[LACP]))
		say("out of sync is wrong");
	if (wish.down != (sign && (!f[LACP] || a->given_up)))
		say("down is wrong");
	if (wish.look_at != (waits ? a->silent_from + ZEVPN_SIGNAL_SILENT : 0))
		say("the time is wrong");
	a->look_at = wish.look_at;
}

static bool alone_act(struct alone *a, int act)
{
	if (act < FACTS) {
		a->facts[act] = !a->facts[act];
	} else if (act == SECOND) {
		if (!a->look_at)
			return false;
		now += 1000;
	} else if (act == DUE) {
		if (!a->look_at)
			return false;
		now = MAX(now, a->look_at);
	} else {
		found(&a->signal, act == FOUND_HELD);
		a->silent_from = 0;
		a->given_up = a->sign = act == FOUND_HELD;
		/* without LACP the links follow the sign, one that was given up lasts with it alone */
		a->held = act == FOUND_HELD;
	}
	alone_step(a);
	return true;
}

static void shift(int64_t **times, unsigned int n, int64_t by)
{
	for (unsigned int i = 0; i < n; i++)
		if (*times[i])
			*times[i] += by;
}

static size_t walk_alone(void)
{
	struct alone a;

	seen_begin(sizeof(a));
	act_names = alone_names;
	memset(&a, 0, sizeof(a));
	seen_add(&a, (struct step_to){});
	for (size_t i = 0; i < seen.count; i++)
		for (int act = 0; act < ALONE_ACTS; act++) {
			memcpy(&a, seen.states + i * seen.size, sizeof(a));
			now = 10000000;
			at_step = (struct step_to){ i + 1, act };
			if (!alone_act(&a, act))
				continue;
			/* as if it was the begin of the time again */
			shift((int64_t *[]){ &a.signal.silent_since, &a.look_at, &a.silent_from },
			      3, 10000000 - now);
			seen_add(&a, at_step);
		}
	return seen.count;
}

/* ---- walk 2: on two links ---- */

struct member {
	struct zebra_admin adm;
	bool in; /* it is in the bond */
	bool up, mark;
	enum zebra_admin_loss loss;
	bool shut;    /* by the operator */
	bool free_up; /* the link without any hold */
};

struct world {
	struct member m[2];
	struct zevpn_signal signal;
	int64_t look_at;
	bool running, judged;
	bool whole_here, whole_there, any_open, lacp, host_lacp;
	/* the others are heard, and each VLAN was seen */
	bool there_known, vlans_seen;
	/* what the host is to be told: what is not known changes nothing */
	bool sign;
	/* for each segment's port, and for this one */
	bool uplinks_down, uncovered;
	/* what the members were told */
	bool told_down, told_uplinks, told_uncovered;
};

enum {
	W_OPEN,
	W_WHOLE_HERE,
	W_WHOLE_THERE,
	W_THERE_KNOWN,
	W_VLANS_SEEN,
	W_HOST_LACP,
	W_UPLINKS,
	W_UNCOVERED,
	W_SHUT,
	W_BOND_LOOKS,
	W_TIME,
	W_END,
	W_START,
	W_JUDGED,
	W_LEAVES,
	W_JOINS,
	WORLD_ACTS,
};

static const char *const world_names[WORLD_ACTS] = {
	"a VLAN opens or closes",
	"whole port here",
	"whole port there",
	"the others are heard or not",
	"the VLANs are seen or not",
	"the host speaks LACP or not",
	"uplinks",
	"filters",
	"the operator shuts one or not",
	"the bond looks at its links",
	"time",
	"zebra ends",
	"zebra starts",
	"the segment is judged",
	"one leaves the bond",
	"one joins the bond",
};

static bool other_hold(const struct world *w)
{
	return w->uplinks_down || w->uncovered;
}

static bool sign_wanted(const struct world *w)
{
	return w->sign;
}

static void sign_take(struct world *w)
{
	if (!w->whole_here || (w->there_known && !w->whole_there) || w->any_open)
		w->sign = false;
	else if (w->there_known && w->vlans_seen)
		w->sign = true;
}

/* One event of a member, and all that follows from it at once */
static void tell(struct world *w, struct member *m, struct zebra_admin_event ev)
{
	const struct zebra_admin_env env = { .device = true, .open_question = m->in && !w->judged };
	enum zebra_admin_op op;
	unsigned int rounds = 0;

	while ((op = zebra_admin_step(&m->adm, &ev, &env, now)) != ZEBRA_ADMIN_NOTHING) {
		if (++rounds > 12) {
			say("no end");
			return;
		}
		if (op == ZEBRA_ADMIN_LOOK) {
			ev = (struct zebra_admin_event){
				.type = ZEBRA_ADMIN_EV_READING,
				.reading = { .ok = true,
					     .up = m->up,
					     .mark = m->mark,
					     .placed = true,
					     .loss = m->loss },
			};
			continue;
		}
		if (op == ZEBRA_ADMIN_UP) {
			if (m->shut)
				say("up in spite of the operator");
			if (m->in && (other_hold(w) || (sign_wanted(w) && !w->lacp)))
				say("up in spite of a hold");
			if (m->in && !w->judged)
				say("up before the segment is judged");
			if (m->loss != ZEBRA_ADMIN_LOSS_SEEN &&
			    !(m->adm.unseen_until && now >= m->adm.unseen_until))
				say("up before the bond has seen it down");
			m->up = true;
			m->loss = ZEBRA_ADMIN_LOSS_SEEN;
		} else if (op == ZEBRA_ADMIN_DOWN) {
			if (!m->shut && !other_hold(w) && !sign_wanted(w))
				say("down though a VLAN is open, and nobody else wants it");
			m->up = false;
			m->loss = m->in && w->lacp ? ZEBRA_ADMIN_LOSS_UNSEEN
						   : ZEBRA_ADMIN_LOSS_SEEN;
		} else {
			m->mark = op == ZEBRA_ADMIN_MARK;
		}
		ev = (struct zebra_admin_event){ .type = ZEBRA_ADMIN_EV_DONE };
	}
}

static void want(struct world *w, struct member *m, enum zebra_admin_reason reason, bool on)
{
	tell(w, m,
	     (struct zebra_admin_event){ .type = ZEBRA_ADMIN_EV_WANT, .reason = reason, .on = on });
}

static void simple(struct world *w, struct member *m, enum zebra_admin_event_type type)
{
	tell(w, m, (struct zebra_admin_event){ .type = type });
}

static bool link_there(const struct world *w)
{
	return (w->m[0].in && w->m[0].up) || (w->m[1].in && w->m[1].up);
}

/* All reasons of the segment for one that is new to them */
static void tell_all(struct world *w, struct member *m)
{
	if (w->told_uplinks)
		want(w, m, ZEBRA_ADMIN_UPLINKS, true);
	if (w->told_uncovered)
		want(w, m, ZEBRA_ADMIN_UNCOVERED, true);
	if (w->told_down && fault != FAULT_A_NEW_MEMBER_IS_NOT_TOLD)
		want(w, m, ZEBRA_ADMIN_SIGNAL, true);
}

/* The facts as they are, and what the members have to hear about them */
static void look(struct world *w)
{
	const struct zevpn_signal_facts facts = {
		.whole_here = w->whole_here,
		.there = there_of(w->there_known, w->whole_there),
		.any_open = w->any_open,
		.all_closed = w->vlans_seen && !w->any_open,
		.lacp = w->lacp,
		.link = link_there(w),
		.partner = w->host_lacp && link_there(w),
	};
	struct zevpn_signal_wish wish;

	if (!w->running || !w->judged)
		return;
	sign_take(w);
	wish = step(&w->signal, facts, now);
	w->look_at = wish.look_at;
	if (sign_wanted(w) != (wish.out_of_sync || wish.down))
		say("the sign is not as the port");
	for (int i = 0; i < 2; i++) {
		if (!w->m[i].in)
			continue;
		if (w->told_uplinks != w->uplinks_down)
			want(w, &w->m[i], ZEBRA_ADMIN_UPLINKS, w->uplinks_down);
		if (w->told_uncovered != w->uncovered)
			want(w, &w->m[i], ZEBRA_ADMIN_UNCOVERED, w->uncovered);
		if (w->told_down != wish.down)
			want(w, &w->m[i], ZEBRA_ADMIN_SIGNAL, wish.down);
	}
	w->told_uplinks = w->uplinks_down;
	w->told_uncovered = w->uncovered;
	w->told_down = wish.down;
}

static void judged(struct world *w)
{
	bool held = false;

	for (int i = 0; i < 2; i++)
		held |= w->m[i].in && w->m[i].mark && !w->m[i].up;
	found(&w->signal, held);
	w->sign = held;
	w->judged = true;
	if (fault == FAULT_JUDGED_BEFORE_THE_SIGN)
		for (int i = 0; i < 2; i++)
			simple(w, &w->m[i], ZEBRA_ADMIN_EV_JUDGED);
	look(w);
	for (int i = 0; i < 2; i++)
		simple(w, &w->m[i], ZEBRA_ADMIN_EV_JUDGED);
}

static void starts(struct world *w)
{
	w->running = true;
	for (int i = 0; i < 2; i++) {
		if (w->m[i].shut)
			want(w, &w->m[i], ZEBRA_ADMIN_OPERATOR, true);
		simple(w, &w->m[i], ZEBRA_ADMIN_EV_FOUND);
	}
}

static void ends(struct world *w)
{
	w->running = w->judged = w->sign = false;
	w->told_down = w->told_uplinks = w->told_uncovered = false;
	w->look_at = 0;
	memset(&w->signal, 0, sizeof(w->signal));
	for (int i = 0; i < 2; i++) {
		/* the end of a shutdown that waits for the verdict is not said again */
		if (w->m[i].adm.pull)
			w->m[i].free_up = w->m[i].up;
		memset(&w->m[i].adm, 0, sizeof(w->m[i].adm));
	}
}

/* The one that leaves is none of the segment's any more, and the kernel sets it down */
static void leaves(struct world *w)
{
	struct member *m = &w->m[1];

	m->in = m->up = m->free_up = false;
	m->loss = ZEBRA_ADMIN_LOSS_SEEN;
	simple(w, m, ZEBRA_ADMIN_EV_LEFT);
	look(w);
}

/* The bond sets a link up that joins it */
static void joins(struct world *w)
{
	struct member *m = &w->m[1];

	m->in = m->up = m->free_up = true;
	tell_all(w, m);
	simple(w, m, ZEBRA_ADMIN_EV_LINK);
	look(w);
}

/* The timers in their order, up to the one that is next */
static bool time_goes(struct world *w)
{
	int64_t next = w->look_at;

	for (int i = 0; i < 2; i++)
		if (w->m[i].adm.timer_at && (!next || w->m[i].adm.timer_at < next))
			next = w->m[i].adm.timer_at;
	if (!next)
		return false;
	now = MAX(now, next);
	for (int i = 0; i < 2; i++)
		if (w->m[i].adm.timer_at && w->m[i].adm.timer_at <= now)
			simple(w, &w->m[i], ZEBRA_ADMIN_EV_TIMER);
	look(w);
	return true;
}

static bool bond_looks(struct world *w)
{
	bool any = false;

	for (int i = 0; i < 2; i++) {
		if (w->m[i].loss == ZEBRA_ADMIN_LOSS_SEEN)
			continue;
		any = true;
		w->m[i].loss = ZEBRA_ADMIN_LOSS_SEEN;
		if (w->running)
			simple(w, &w->m[i], ZEBRA_ADMIN_EV_LINK);
	}
	look(w);
	return any;
}

static bool toggle(struct world *w, bool *what)
{
	*what = !*what;
	look(w);
	return true;
}

static bool world_act(struct world *w, int act)
{
	switch (act) {
	case W_OPEN:
		return toggle(w, &w->any_open);
	case W_WHOLE_HERE:
		return toggle(w, &w->whole_here);
	case W_WHOLE_THERE:
		return toggle(w, &w->whole_there);
	case W_THERE_KNOWN:
		return toggle(w, &w->there_known);
	case W_VLANS_SEEN:
		return toggle(w, &w->vlans_seen);
	case W_HOST_LACP:
		return w->lacp && toggle(w, &w->host_lacp);
	case W_UPLINKS:
		return toggle(w, &w->uplinks_down);
	case W_UNCOVERED:
		return toggle(w, &w->uncovered);
	case W_SHUT:
		if (!w->running)
			return false;
		w->m[0].shut = !w->m[0].shut;
		w->m[0].free_up = !w->m[0].shut;
		want(w, &w->m[0], ZEBRA_ADMIN_OPERATOR, w->m[0].shut);
		look(w);
		return true;
	case W_BOND_LOOKS:
		return bond_looks(w);
	case W_TIME:
		return w->running && time_goes(w);
	case W_END:
		if (!w->running)
			return false;
		ends(w);
		return true;
	case W_START:
		if (w->running)
			return false;
		starts(w);
		return true;
	case W_JUDGED:
		if (!w->running || w->judged)
			return false;
		judged(w);
		return true;
	case W_LEAVES:
		if (!w->judged || !w->m[1].in)
			return false;
		leaves(w);
		return true;
	case W_JOINS:
		if (!w->judged || w->m[1].in)
			return false;
		joins(w);
		return true;
	}
	return false;
}

/* The bond has looked and time passes. Then each link is as it has to be */
static void settled(struct world w)
{
	int64_t before = now;
	bool down;

	if (!w.running)
		return;
	if (!w.judged)
		(void)world_act(&w, W_JUDGED);
	for (unsigned int i = 0; i < 6; i++) {
		(void)bond_looks(&w);
		(void)time_goes(&w);
	}
	/* who speaks no LACP is told by the link, and a sign that was given so stays so */
	down = sign_wanted(&w) && (!w.lacp || w.signal.down);
	if (sign_wanted(&w) && w.lacp && !w.host_lacp && link_there(&w))
		say("a host without LACP is not told");
	for (int i = 0; i < 2; i++) {
		const struct member *m = &w.m[i];
		bool hold = m->in && (other_hold(&w) || down);

		if (m->up != (m->free_up && !hold))
			say(m->up ? "a link is up that has to be down"
				  : "a link is down that has to be up");
		/* a shutdown on top does not take it off, it says what happens then */
		if (m->mark != (hold && m->free_up) && !(m->shut && hold))
			say("the mark is wrong");
	}
	/* that a VLAN is open here takes no sign to the host, whatever happened before */
	if (w.any_open && w.told_down)
		say("a sign beside a VLAN that is open");
	now = before;
}

/* A state without its times: how long each still runs, and whether the last write is long ago */
static struct world plain(const struct world *w)
{
	struct world p;

	memcpy(&p, w, sizeof(p));
	shift((int64_t *[]){ &p.signal.silent_since, &p.look_at }, 2, 10000000 - now);
	for (int i = 0; i < 2; i++) {
		struct zebra_admin *adm = &p.m[i].adm;

		if (adm->wrote_at && now - adm->wrote_at >= ZEBRA_ADMIN_CALM) {
			adm->wrote_at = 0;
			adm->pause = 0;
			adm->wrote = ZEBRA_ADMIN_NOTHING;
		} else if (adm->wrote_at) {
			adm->wrote_at = 10000000 - MIN(now - adm->wrote_at, adm->pause);
		}
		shift((int64_t *[]){ &adm->timer_at, &adm->unseen_until }, 2, 10000000 - now);
	}
	return p;
}

static size_t walk_world(bool lacp)
{
	struct world w, p;

	seen_begin(sizeof(w));
	act_names = world_names;
	memset(&w, 0, sizeof(w));
	w.lacp = lacp;
	w.running = w.judged = w.whole_there = w.any_open = true;
	w.there_known = w.vlans_seen = true;
	for (int i = 0; i < 2; i++)
		w.m[i].in = w.m[i].up = w.m[i].free_up = true;
	seen_add(&w, (struct step_to){});
	for (size_t i = 0; i < seen.count && (fault == FAULT_NONE || !failures); i++)
		for (int act = 0; act < WORLD_ACTS; act++) {
			memcpy(&w, seen.states + i * seen.size, sizeof(w));
			now = 10000000;
			at_step = (struct step_to){ i + 1, act };
			if (!world_act(&w, act))
				continue;
			p = plain(&w);
			if (seen_add(&p, at_step))
				settled(w);
		}
	return seen.count;
}

/* ---- by hand: what the text of the interface says ---- */

static bool by_hand(void)
{
	struct zevpn_signal_facts f = {
		.whole_here = true,
		.there = ZEVPN_SIGNAL_THERE_WHOLE,
		.all_closed = true,
		.lacp = true,
		.link = true,
		.partner = true,
	};
	struct zevpn_signal s = {};
	struct zevpn_signal_wish w = step(&s, f, 1);
	bool ok = w.out_of_sync && w.short_timeout && !w.down && !w.look_at;

	f.any_open = true;
	f.all_closed = false;
	w = step(&s, f, 2);
	ok &= !w.out_of_sync && w.short_timeout && !w.down;
	f.any_open = f.partner = false;
	f.all_closed = true;
	w = step(&s, f, 1000);
	ok &= w.out_of_sync && !w.down && w.look_at == 11000;
	w = step(&s, f, 10999);
	ok &= !w.down;
	w = step(&s, f, 11000);
	ok &= w.down && !w.look_at;
	/* on a link that is down nobody answers */
	f.link = false;
	w = step(&s, f, 11001);
	ok &= w.down;
	f.any_open = true;
	w = step(&s, f, 11002);
	ok &= !w.down && !w.out_of_sync;

	/* a new zebra finds a hold. It has heard nobody, then it has seen no VLAN */
	found(&s, true);
	f.any_open = f.all_closed = false;
	f.there = ZEVPN_SIGNAL_THERE_UNKNOWN;
	ok &= step(&s, f, 20000).down;
	f.there = ZEVPN_SIGNAL_THERE_WHOLE;
	ok &= step(&s, f, 20001).down;
	/* the operator does not want one node for the whole port any more */
	f.whole_here = false;
	return ok && !step(&s, f, 20002).down;
}

/* ---- */

static void check(const char *what, bool ok)
{
	printf("%s: %s\n", what, ok ? "OK" : "failed");
	if (!ok)
		failures++;
}

static const struct {
	const char *name;
	/* the walk that has to see it: 1 the sign alone, 2 and 3 the links without and with LACP */
	int walk;
} faults[FAULT_MAX] = {
	[FAULT_SIGN_BESIDE_AN_OPEN_VLAN] = { "a sign beside a VLAN that is open", 2 },
	[FAULT_SIGN_WHERE_VLANS_ARE_SHARED] = { "a sign where the nodes share the VLANs", 2 },
	[FAULT_THE_OTHERS_ARE_NOT_ASKED] = { "the word of the others does not count", 2 },
	[FAULT_NO_SIGN_WITHOUT_LACP] = { "no sign without LACP", 2 },
	[FAULT_SHORT_TIMEOUT_WITH_THE_SIGN_ALONE] = { "the short timeout ends with the sign", 1 },
	[FAULT_SILENCE_IS_NOT_NOTICED] = { "nobody notices that no one answers", 3 },
	[FAULT_SILENCE_OF_A_LINK_THAT_IS_DOWN] = { "a link that is down is silent", 1 },
	[FAULT_SILENCE_IS_ADDED_UP] = { "an answer does not begin the time anew", 1 },
	[FAULT_UP_AGAIN_WHEN_SILENT] = { "a partner sets the links up", 1 },
	[FAULT_DOWN_FOR_GOOD] = { "the links stay down when the node serves", 3 },
	[FAULT_FOUND_IS_FORGOTTEN] = { "a new zebra forgets that the links were held", 1 },
	[FAULT_NOT_KNOWN_IS_NO] = { "what is not known ends the sign", 3 },
	[FAULT_NOT_KNOWN_IS_YES] = { "what is not known gives a sign", 1 },
	[FAULT_A_NEW_MEMBER_IS_NOT_TOLD] = { "a link that joins is not told", 2 },
	[FAULT_JUDGED_BEFORE_THE_SIGN] = { "a new zebra sets a link up before the sign", 2 },
};

static bool walk_finds(int walk)
{
	bool found_one;

	failures = 0;
	if (walk == 1)
		(void)walk_alone();
	else
		(void)walk_world(walk == 3);
	found_one = failures;
	failures = 0;
	return found_one;
}

int main(void)
{
	size_t alone, links[2];
	unsigned long bad;
	char what[128];

	check("by hand", by_hand());
	alone = walk_alone();
	check("the sign: every fact at any time", !failures);
	links[0] = walk_world(false);
	check("two links of a host with active-backup", !failures);
	links[1] = walk_world(true);
	check("two links of a bond with LACP", !failures);
	bad = failures;
	printf("states: %zu, %zu, %zu\n", alone, links[0], links[1]);

	for (int i = FAULT_NONE + 1; i < FAULT_MAX; i++) {
		fault = i;
		snprintfrr(what, sizeof(what), "fault: %s", faults[i].name);
		if (!walk_finds(faults[i].walk)) {
			bad++;
			printf("%s: failed\n", what);
		} else {
			printf("%s: OK\n", what);
		}
	}
	free(seen.table);
	free(seen.states);
	free(seen.steps);
	return bad ? 1 : 0;
}
