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
	FAULT_THE_START_IS_FORGOTTEN,
	FAULT_HAD_LINK_IS_FORGOTTEN,
	FAULT_NOT_KNOWN_IS_NO,
	FAULT_NOT_KNOWN_IS_YES,
	FAULT_NOT_KNOWN_IS_NOT_SAID,
	FAULT_DOWN_WITHOUT_A_LINK,
	FAULT_NOT_ASKED_AGAIN,
	FAULT_SILENCE_TAKES_EACH_LINK,
	FAULT_FOUND_DOWN_STAYS_DOWN,
	FAULT_NO_ANSWER_IS_LACP,
	/* of what bgpd is told */
	FAULT_HELD_CANNOT_SERVE,
	FAULT_NO_TIME_TO_RISE,
	FAULT_RISES_FOR_EVER,
	FAULT_RISES_IN_EACH_MODE,
	FAULT_OTHER_HOLDS_ARE_FORGOTTEN,
	/* on the links */
	FAULT_A_NEW_MEMBER_IS_NOT_TOLD,
	FAULT_JUDGED_BEFORE_THE_SIGN,
	FAULT_SHUT_IS_NO_OTHER_HOLD,
	FAULT_A_WISH_IS_THE_SIGN,
	FAULT_NO_WISH_IS_NO_LINK,
	FAULT_THE_SIGN_STAYS_WITHOUT_A_SEGMENT,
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
	/* a sign on a link that is down hides that it is broken, each time it is given */
	if (fault == FAULT_DOWN_WITHOUT_A_LINK && !facts.lacp)
		facts.link = true;
	if (fault == FAULT_HAD_LINK_IS_FORGOTTEN)
		facts.had_link = false;
	if (fault == FAULT_SILENCE_TAKES_EACH_LINK && !signal->given_up)
		facts.silent_down = true;
	if (fault == FAULT_FOUND_DOWN_STAYS_DOWN && signal->given_up)
		facts.silent_down = true;
	if (fault == FAULT_NO_ANSWER_IS_LACP)
		facts.lacp_known = true;
	wish = zevpn_signal_step(signal, &facts, at);
	if (fault == FAULT_NOT_KNOWN_IS_NOT_SAID)
		wish.known = true;
	if (fault == FAULT_NOT_ASKED_AGAIN && facts.partner)
		wish.look_at = 0;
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

static void found(struct zevpn_signal *signal, enum zevpn_signal_hold hold)
{
	if ((hold == ZEVPN_SIGNAL_HOLD_FOUND && fault == FAULT_FOUND_IS_FORGOTTEN) ||
	    (hold == ZEVPN_SIGNAL_HOLD_START && fault == FAULT_THE_START_IS_FORGOTTEN))
		hold = ZEVPN_SIGNAL_HOLD_NONE;
	zevpn_signal_found(signal, hold);
}

static bool serves(struct zevpn_serves *s, struct zevpn_serves_facts facts, int64_t at,
		   int64_t *look_at)
{
	bool yes;

	if (fault == FAULT_OTHER_HOLDS_ARE_FORGOTTEN)
		facts.other = false;
	if (fault == FAULT_RISES_IN_EACH_MODE)
		facts.whole_here = true;
	if (fault == FAULT_NO_TIME_TO_RISE && !facts.down)
		s->held = false;
	if (fault == FAULT_RISES_FOR_EVER && s->rises_until)
		s->rises_until = at + 1000;
	yes = zevpn_serves_step(s, &facts, at, look_at);
	return fault == FAULT_HELD_CANNOT_SERVE ? facts.link : yes;
}

static bool out(const struct zevpn_signal *signal, struct zevpn_signal_wish wish,
		struct zevpn_signal_seen seen)
{
	if (fault == FAULT_A_WISH_IS_THE_SIGN)
		seen.down = true;
	if (fault == FAULT_NO_WISH_IS_NO_LINK)
		seen.no_link = true;
	return zevpn_signal_out(signal, &wish, &seen);
}

static int64_t sooner(int64_t a, int64_t b)
{
	return !a || (b && b < a) ? b : a;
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
	LACP_KNOWN,
	SILENT_DOWN,
	LINK,
	PARTNER,
	OTHER_HOLD,
	HAD_LINK,
	FACTS,
	/* time: a second, to the time that was named, a second behind it */
	SECOND = FACTS,
	DUE,
	/* a new zebra holds the port for the start, finds a member that is held, or none */
	FOUND_START,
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
	"the kernel said whether there is LACP",
	"links down for silence",
	"link",
	"partner",
	"another hold",
	"a hold took a link",
	"a second",
	"the time is due",
	"held for the start",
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
	/* the same without LACP: the sign found a link */
	bool low;
	/* what bgpd is told, and since when the link may rise */
	struct zevpn_serves serves;
	int64_t rises_from;
	bool alone;
	/* what the host was told last */
	bool sign;
	/* a hold of the links was found, and nothing was heard yet that ends it */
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
		.lacp = f[LACP] || !f[LACP_KNOWN],
		.lacp_known = f[LACP_KNOWN],
		.silent_down = f[SILENT_DOWN],
		.link = f[LINK],
		.had_link = f[HAD_LINK],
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
	/* what is not known is not said to be none */
	const bool lacp = f[LACP] || !f[LACP_KNOWN];
	/* a bond that speaks LACP, and the operator does not want its links down */
	const bool stays_up = f[LACP] && f[LACP_KNOWN] && !f[SILENT_DOWN];
	const bool asks = f[LACP] && f[LACP_KNOWN] && f[SILENT_DOWN];
	struct zevpn_signal_wish wish = step(&a->signal, facts_of(f), now);
	int64_t want_at = 0, serves_at;
	bool waits, alone, can;

	if (shared || f[ANY_OPEN] || stays_up)
		a->held = false;
	if (a->held && !wish.down)
		say("a link that was held is set up before anybody knows why");
	a->sign = sign;

	if (!sign)
		a->given_up = a->low = false;
	if (stays_up)
		a->given_up = false;
	if (f[LACP_KNOWN])
		a->low = !f[LACP] && (a->low || (sign && (f[LINK] || f[HAD_LINK])));
	waits = sign && asks && !a->given_up && f[LINK] && !f[PARTNER];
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
	if (sign && f[LINK] && !wish.out_of_sync && !wish.down)
		say("the port is closed and the host is not told");
	if (sign && stays_up && wish.down)
		say("a link is down that nobody wants down");
	if (wish.short_timeout != (!shared && lacp))
		say("the short timeout is wrong");
	if (wish.out_of_sync != (sign && lacp))
		say("out of sync is wrong");
	if (wish.down != (sign && (a->low || a->given_up)))
		say("down is wrong");
	if (wish.known != (shared || f[ANY_OPEN] || sign))
		say("what is known is wrong");
	if (waits)
		want_at = a->silent_from + ZEVPN_SIGNAL_SILENT;
	else if (sign && asks && !a->given_up && f[LINK])
		want_at = now + ZEVPN_SIGNAL_SILENT;
	if (wish.look_at != want_at)
		say("the time is wrong");

	/* the segment is announced by a link, by the sign alone, or for a while behind it */
	can = serves(&a->serves,
		     (struct zevpn_serves_facts){
			     .whole_here = f[WHOLE_HERE],
			     .link = f[LINK],
			     .down = wish.down,
			     .other = f[OTHER_HOLD],
		     },
		     now, &serves_at);
	alone = wish.down && !f[OTHER_HOLD];
	if (a->alone && !alone)
		a->rises_from = now;
	a->alone = alone;
	if (alone || f[LINK] || f[OTHER_HOLD] || !f[WHOLE_HERE] ||
	    (a->rises_from && now - a->rises_from >= ZEVPN_SIGNAL_RISES))
		a->rises_from = 0;
	if (can != (f[LINK] || (!f[OTHER_HOLD] && (alone || a->rises_from))))
		say("what bgpd is told is wrong");
	if (serves_at != (a->rises_from ? a->rises_from + ZEVPN_SIGNAL_RISES : 0))
		say("the time of what bgpd is told is wrong");
	a->look_at = sooner(wish.look_at, serves_at);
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
		found(&a->signal, act == FOUND_START  ? ZEVPN_SIGNAL_HOLD_START
				  : act == FOUND_HELD ? ZEVPN_SIGNAL_HOLD_FOUND
						      : ZEVPN_SIGNAL_HOLD_NONE);
		a->silent_from = 0;
		a->sign = act != FOUND_FREE;
		a->given_up = act == FOUND_HELD;
		a->low = false;
		a->serves = (struct zevpn_serves){};
		a->rises_from = 0;
		a->alone = false;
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
	for (size_t i = 0; i < seen.count && (fault == FAULT_NONE || !failures); i++)
		for (int act = 0; act < ALONE_ACTS; act++) {
			memcpy(&a, seen.states + i * seen.size, sizeof(a));
			now = 10000000;
			at_step = (struct step_to){ i + 1, act };
			if (!alone_act(&a, act))
				continue;
			/* as if it was the begin of the time again */
			shift((int64_t *[]){ &a.signal.silent_since, &a.look_at, &a.silent_from,
					     &a.serves.rises_until, &a.rises_from },
			      5, 10000000 - now);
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
	struct zevpn_serves serves;
	/* bgpd announces the segment, and what was so at the last look */
	bool can_serve, was_other;
	/* the cable to the host is broken */
	bool cut;
	bool running, judged;
	/* the bond is the port of the segment */
	bool port;
	/* the next write that sets a link down is refused, once in each history */
	bool refuse, refused;
	bool whole_here, whole_there, any_open, lacp, host_lacp;
	/* the operator wants the links down where nobody answers with LACP */
	bool silent_down;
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
	W_SILENT_DOWN,
	W_UPLINKS,
	W_UNCOVERED,
	W_SHUT,
	W_CABLE,
	W_BOND_LOOKS,
	W_TIME,
	W_END,
	W_START,
	W_JUDGED,
	W_LEAVES,
	W_JOINS,
	W_REFUSE,
	W_DETACH,
	W_ATTACH,
	WORLD_ACTS,
};

static const char *const world_names[WORLD_ACTS] = {
	"a VLAN opens or closes",
	"whole port here",
	"whole port there",
	"the others are heard or not",
	"the VLANs are seen or not",
	"the host speaks LACP or not",
	"links down for silence or not",
	"uplinks",
	"filters",
	"the operator shuts one or not",
	"the cable breaks or is whole again",
	"the bond looks at its links",
	"time",
	"zebra ends",
	"zebra starts",
	"the segment is judged",
	"one leaves the bond",
	"one joins the bond",
	"the next link does not go down",
	"the segment leaves the port",
	"the segment comes to the port",
};

static bool other_hold(const struct world *w)
{
	return w->port && (w->uplinks_down || w->uncovered);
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
	int error;

	while ((op = zebra_admin_step(&m->adm, &ev, &env, now)) != ZEBRA_ADMIN_NOTHING) {
		if (++rounds > 12) {
			say("no end");
			return;
		}
		error = 0;
		if (op == ZEBRA_ADMIN_LOOK) {
			ev = (struct zebra_admin_event){
				.type = ZEBRA_ADMIN_EV_READING,
				.reading = { .ok = true,
					     .up = m->up,
					     .carrier = m->up && !w->cut,
					     .mark = m->mark,
					     .placed = true,
					     .loss = m->loss },
			};
			continue;
		}
		if (op == ZEBRA_ADMIN_UP) {
			if (m->shut)
				say("up in spite of the operator");
			if (m->in && (other_hold(w) || (sign_wanted(w) && w->signal.down)))
				say("up in spite of a hold");
			if (m->in && sign_wanted(w) && !w->lacp && m->adm.had_link)
				say("the host sees a link that the sign is to take from him");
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
			if (!m->shut && !other_hold(w) && w->lacp && !w->silent_down)
				say("down though LACP is the sign, and nobody else wants it");
			/* what the operator alone wants is tried once, test_zebra_admin.c */
			if (w->refuse && !m->shut) {
				w->refuse = false;
				w->refused = true;
				error = EBUSY;
			} else {
				m->up = false;
				m->loss = m->in && w->lacp ? ZEBRA_ADMIN_LOSS_UNSEEN
							   : ZEBRA_ADMIN_LOSS_SEEN;
			}
		} else {
			m->mark = op == ZEBRA_ADMIN_MARK;
		}
		ev = (struct zebra_admin_event){ .type = ZEBRA_ADMIN_EV_DONE, .error = error };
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
	return !w->cut && ((w->m[0].in && w->m[0].up) || (w->m[1].in && w->m[1].up));
}

/* A hold took a link that was there */
static bool had_link(const struct world *w)
{
	bool had = false;

	for (int i = 0; i < 2; i++)
		had |= w->m[i].in && !w->m[i].up && w->m[i].adm.had_link;
	return had;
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

/* No link of the bond would be up without the sign */
static bool held_by_others(const struct world *w)
{
	bool other = true;

	for (int i = 0; i < 2; i++)
		if (w->m[i].in && !zebra_admin_holds_beside(&w->m[i].adm, ZEBRA_ADMIN_SIGNAL))
			other = false;
	return other && fault != FAULT_SHUT_IS_NO_OTHER_HOLD;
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
		.lacp_known = true,
		.silent_down = w->silent_down,
		.link = link_there(w),
		.had_link = had_link(w),
		.partner = w->host_lacp && link_there(w),
	};
	struct zevpn_signal_wish wish;
	bool before = w->can_serve, other;
	int64_t serves_at;

	if (!w->running || !w->judged || !w->port)
		return;
	sign_take(w);
	wish = step(&w->signal, facts, now);
	w->look_at = wish.look_at;
	if (sign_wanted(w) != (wish.out_of_sync || wish.down) && (facts.link || !sign_wanted(w)))
		say("the sign is not as the port");
	for (int i = 0; i < 2; i++) {
		if (!w->m[i].in)
			continue;
		/* the sign first: with the last reason that ends the link goes up */
		if (w->told_down != wish.down)
			want(w, &w->m[i], ZEBRA_ADMIN_SIGNAL, wish.down);
		if (w->told_uplinks != w->uplinks_down)
			want(w, &w->m[i], ZEBRA_ADMIN_UPLINKS, w->uplinks_down);
		if (w->told_uncovered != w->uncovered)
			want(w, &w->m[i], ZEBRA_ADMIN_UNCOVERED, w->uncovered);
	}
	w->told_uplinks = w->uplinks_down;
	w->told_uncovered = w->uncovered;
	w->told_down = wish.down;

	/* by the links as they are behind that */
	other = held_by_others(w);
	w->can_serve = serves(&w->serves,
			      (struct zevpn_serves_facts){
				      .whole_here = w->whole_here,
				      .link = link_there(w),
				      .down = wish.down,
				      .other = other,
			      },
			      now, &serves_at);
	w->look_at = sooner(w->look_at, serves_at);
	/* the sign may have taken a link down again that came up a moment ago */
	if (w->can_serve && !before && !facts.link && !link_there(w) &&
	    !(w->was_other && wish.down))
		say("announced again, and nobody has seen a link");
	w->was_other = other;
}

static void judged(struct world *w)
{
	bool held = false;

	for (int i = 0; i < 2; i++)
		held |= w->port && w->m[i].in && w->m[i].adm.held && !w->m[i].up;
	if (w->port)
		found(&w->signal, held ? ZEVPN_SIGNAL_HOLD_FOUND : ZEVPN_SIGNAL_HOLD_NONE);
	w->sign = held;
	w->judged = true;
	/* the word of before was another zebra's */
	w->was_other = true;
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
	memset(&w->serves, 0, sizeof(w->serves));
	w->can_serve = w->was_other = false;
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

static void no_segment(struct world *w)
{
	w->sign = w->can_serve = w->was_other = false;
	w->told_down = w->told_uplinks = w->told_uncovered = false;
	w->look_at = 0;
	memset(&w->signal, 0, sizeof(w->signal));
	memset(&w->serves, 0, sizeof(w->serves));
}

/* The links are none of a segment any more: no hold of one is left */
static void detach(struct world *w)
{
	w->port = false;
	no_segment(w);
	for (int i = 0; i < 2; i++) {
		if (!w->m[i].in)
			continue;
		if (fault != FAULT_THE_SIGN_STAYS_WITHOUT_A_SEGMENT)
			want(w, &w->m[i], ZEBRA_ADMIN_SIGNAL, false);
		want(w, &w->m[i], ZEBRA_ADMIN_UPLINKS, false);
		want(w, &w->m[i], ZEBRA_ADMIN_UNCOVERED, false);
	}
}

/* Its filters are not looked at yet, and nothing is known of the port */
static void attach(struct world *w)
{
	w->port = true;
	w->judged = false;
	no_segment(w);
}

/*
 * zebra would end now, and the port is closed. Whoever does not read LACP goes by the link:
 * nobody sets it down any more.
 */
static bool can_end(const struct world *w)
{
	bool down = true;

	for (int i = 0; i < 2; i++)
		down &= !w->m[i].in || !w->m[i].up;
	return out(&w->signal,
		   (struct zevpn_signal_wish){ .out_of_sync = w->signal.given && w->lacp,
					       .down = w->told_down },
		   (struct zevpn_signal_seen){
			   .down = down, .no_link = !link_there(w), .rows = true });
}

static bool needs_a_sign(const struct world *w)
{
	return w->running && w->judged && w->port && w->whole_here && w->there_known &&
	       w->whole_there && !w->any_open && w->vlans_seen;
}

static void last(const struct world *w)
{
	if (needs_a_sign(w) && can_end(w) && (!w->lacp || w->signal.down) && link_there(w))
		say("zebra can end, and the host sees a link at a port that is closed");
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
	case W_SILENT_DOWN:
		return w->lacp && toggle(w, &w->silent_down);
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
	case W_CABLE:
		return toggle(w, &w->cut);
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
	case W_REFUSE:
		/* where the link is the sign. With LACP the states are too many for both */
		if (w->lacp || w->refuse || w->refused)
			return false;
		w->refuse = true;
		return true;
	case W_DETACH:
		if (!w->judged || !w->port)
			return false;
		detach(w);
		return true;
	case W_ATTACH:
		if (!w->judged || w->port)
			return false;
		attach(w);
		return true;
	}
	return false;
}

/* The bond has looked and time passes. Then each link is as it has to be */
static void settled(struct world w)
{
	int64_t before = now;
	bool down, some = false;

	if (!w.running)
		return;
	if (!w.judged)
		(void)world_act(&w, W_JUDGED);
	for (unsigned int i = 0; i < 16; i++) {
		(void)bond_looks(&w);
		(void)time_goes(&w);
	}
	/* who speaks no LACP is told by the link, and a sign that was given so stays so */
	down = sign_wanted(&w) && w.signal.down;
	if (sign_wanted(&w) && !w.lacp && link_there(&w))
		say("a host without LACP sees a link");
	if (sign_wanted(&w) && w.lacp && w.silent_down && !w.host_lacp && link_there(&w))
		say("a host without LACP is not told");
	if (w.lacp && !w.silent_down && down)
		say("a link is down that nobody wants down");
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
	/* the segment is announced where a link is, or would be without the sign */
	for (int i = 0; i < 2; i++)
		some |= w.m[i].in && w.m[i].free_up;
	if (needs_a_sign(&w) && !can_end(&w))
		say("the sign is given, and zebra waits for it");
	if (w.can_serve != (w.port && some && !other_hold(&w) && (!w.cut || down)))
		say(w.can_serve ? "a port that cannot serve is announced"
				: "a port that can serve is not announced");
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
	shift((int64_t *[]){ &p.signal.silent_since, &p.look_at, &p.serves.rises_until }, 3,
	      10000000 - now);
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
	w.running = w.judged = w.port = w.whole_there = w.any_open = true;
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
			last(&w);
			p = plain(&w);
			if (seen_add(&p, at_step))
				settled(w);
		}
	return seen.count;
}

/* ---- by hand: what the text of the interface says ---- */

/* What else holds a link that the sign holds down */
static bool beside_by_hand(void)
{
	const uint32_t sign = ZEBRA_ADMIN_BIT(ZEBRA_ADMIN_SIGNAL);
	struct zebra_admin adm = { .reasons = sign, .held = true };
	bool ok = !zebra_admin_holds_beside(&adm, ZEBRA_ADMIN_SIGNAL);

	adm.reasons = sign | ZEBRA_ADMIN_BIT(ZEBRA_ADMIN_START_DELAY);
	ok &= zebra_admin_holds_beside(&adm, ZEBRA_ADMIN_SIGNAL);
	adm.reasons = sign | ZEBRA_ADMIN_BIT(ZEBRA_ADMIN_UPLINKS);
	ok &= zebra_admin_holds_beside(&adm, ZEBRA_ADMIN_SIGNAL);
	adm.reasons = sign | ZEBRA_ADMIN_BIT(ZEBRA_ADMIN_OPERATOR);
	ok &= zebra_admin_holds_beside(&adm, ZEBRA_ADMIN_SIGNAL);
	/* somebody had set it down before */
	adm = (struct zebra_admin){ .reasons = sign };
	ok &= zebra_admin_holds_beside(&adm, ZEBRA_ADMIN_SIGNAL);
	adm = (struct zebra_admin){};
	return ok && !zebra_admin_holds_beside(&adm, ZEBRA_ADMIN_SIGNAL);
}

static bool by_hand(void)
{
	struct zevpn_signal_facts f = {
		.whole_here = true,
		.there = ZEVPN_SIGNAL_THERE_WHOLE,
		.all_closed = true,
		.lacp = true,
		.lacp_known = true,
		.silent_down = true,
		.link = true,
		.partner = true,
	};
	struct zevpn_signal s = {};
	struct zevpn_signal_wish w = step(&s, f, 1);
	bool ok = w.out_of_sync && w.short_timeout && !w.down && w.look_at == 10001;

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
	found(&s, ZEVPN_SIGNAL_HOLD_FOUND);
	f.any_open = f.all_closed = false;
	f.there = ZEVPN_SIGNAL_THERE_UNKNOWN;
	ok &= step(&s, f, 20000).down;
	f.there = ZEVPN_SIGNAL_THERE_WHOLE;
	ok &= step(&s, f, 20001).down;
	/* the operator does not want one node for the whole port any more */
	f.whole_here = false;
	ok &= !step(&s, f, 20002).down;

	/* held for the start: with LACP the links come up with the sign, else they stay down */
	f.whole_here = true;
	found(&s, ZEVPN_SIGNAL_HOLD_START);
	w = step(&s, f, 30000);
	ok &= w.known && w.out_of_sync && !w.down;
	f.lacp = false;
	ok &= !step(&s, f, 30001).down;
	f.had_link = true;
	w = step(&s, f, 30002);
	ok &= w.known && !w.out_of_sync && w.down;
	f.any_open = true;
	ok &= !step(&s, f, 30003).down;

	/* the setting does not ask for links that are down: nobody answers for an hour */
	f.any_open = f.had_link = f.silent_down = f.partner = false;
	f.all_closed = f.lacp = f.link = true;
	w = step(&s, f, 40000);
	ok &= w.out_of_sync && !w.down && !w.look_at;
	w = step(&s, f, 40000 + 3600000);
	ok &= w.out_of_sync && !w.down && !w.look_at;
	/* it is changed: the time begins then */
	f.silent_down = true;
	w = step(&s, f, 5000000);
	ok &= !w.down && w.look_at == 5010000;
	ok &= step(&s, f, 5010000).down;
	f.link = false;
	ok &= step(&s, f, 5010001).down;
	f.silent_down = false;
	w = step(&s, f, 5010002);
	ok &= w.out_of_sync && !w.down;

	/* the links of an earlier zebra: down until the kernel says that LACP is there */
	found(&s, ZEVPN_SIGNAL_HOLD_FOUND);
	f.lacp_known = false;
	ok &= step(&s, f, 5020000).down;
	f.lacp_known = true;
	w = step(&s, f, 5020500);
	ok &= w.known && w.out_of_sync && !w.down;
	/* and for good where it says that there is none */
	found(&s, ZEVPN_SIGNAL_HOLD_FOUND);
	f.lacp = false;
	ok &= step(&s, f, 5030000).down;

	/* nobody answers, and no link is to go down: the rows are what the end of zebra waits for */
	found(&s, ZEVPN_SIGNAL_HOLD_NONE);
	f.lacp = f.link = true;
	w = step(&s, f, 5040000);
	ok &= !out(&s, w, (struct zevpn_signal_seen){});
	return ok && out(&s, w, (struct zevpn_signal_seen){ .rows = true });
}

/* What nobody has said is no answer */
static bool hears_by_hand(void)
{
	return zevpn_signal_hears(true, false) == ZEVPN_SIGNAL_HEARS_HOST &&
	       zevpn_signal_hears(true, true) == ZEVPN_SIGNAL_HEARS_HOST &&
	       zevpn_signal_hears(false, true) == ZEVPN_SIGNAL_HEARS_NOT_KNOWN &&
	       zevpn_signal_hears(false, false) == ZEVPN_SIGNAL_HEARS_NOBODY;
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
	[FAULT_THE_START_IS_FORGOTTEN] = { "a port held for the start has no sign", 1 },
	[FAULT_HAD_LINK_IS_FORGOTTEN] = { "a link that was taken down comes up beside the sign",
					  2 },
	[FAULT_NOT_KNOWN_IS_NO] = { "what is not known ends the sign", 3 },
	[FAULT_NOT_KNOWN_IS_YES] = { "what is not known gives a sign", 1 },
	[FAULT_NOT_KNOWN_IS_NOT_SAID] = { "nobody says that something is not known", 1 },
	[FAULT_DOWN_WITHOUT_A_LINK] = { "a broken link goes down for the sign", 2 },
	[FAULT_NOT_ASKED_AGAIN] = { "a host that ends its LACP is not noticed", 1 },
	[FAULT_SILENCE_TAKES_EACH_LINK] = { "a silent host loses a link that nobody wants down",
					    3 },
	[FAULT_FOUND_DOWN_STAYS_DOWN] = { "a new zebra leaves a link down that nobody wants down",
					  3 },
	[FAULT_NO_ANSWER_IS_LACP] = { "a question without an answer sets a link up", 1 },
	[FAULT_HELD_CANNOT_SERVE] = { "a port that the sign holds is not announced", 2 },
	[FAULT_NO_TIME_TO_RISE] = { "the link has no time to come up", 1 },
	[FAULT_RISES_FOR_EVER] = { "a link that does not come up is waited for", 2 },
	[FAULT_RISES_IN_EACH_MODE] = { "a link is waited for in each mode", 1 },
	[FAULT_OTHER_HOLDS_ARE_FORGOTTEN] = { "another hold does not count", 2 },
	[FAULT_A_NEW_MEMBER_IS_NOT_TOLD] = { "a link that joins is not told", 2 },
	[FAULT_JUDGED_BEFORE_THE_SIGN] = { "a new zebra sets a link up before the sign", 2 },
	[FAULT_SHUT_IS_NO_OTHER_HOLD] = { "what others hold is announced", 2 },
	[FAULT_A_WISH_IS_THE_SIGN] = { "zebra ends behind a write that was refused", 2 },
	[FAULT_NO_WISH_IS_NO_LINK] = { "zebra ends behind a link that nobody has seen", 2 },
	[FAULT_THE_SIGN_STAYS_WITHOUT_A_SEGMENT] = { "the sign outlasts the segment", 2 },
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
	check("what else holds the links", beside_by_hand());
	check("what is known of the host", hears_by_hand());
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
