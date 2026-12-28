// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Why an interface is wanted down, and what zebra does to its link about it
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/zebra_admin.h"

#define ADMIN_HOLDS (~(ZEBRA_ADMIN_BIT(ZEBRA_ADMIN_OPERATOR) | ZEBRA_ADMIN_BY_PROTODOWN))

bool zebra_admin_holds(const struct zebra_admin *adm)
{
	return !!(adm->reasons & ADMIN_HOLDS);
}

bool zebra_admin_holds_beside(const struct zebra_admin *adm, enum zebra_admin_reason reason)
{
	const uint32_t bit = ZEBRA_ADMIN_BIT(reason);

	return CHECK_FLAG(adm->reasons, ~(bit | ZEBRA_ADMIN_BY_PROTODOWN)) ||
	       (CHECK_FLAG(adm->reasons, bit) && !adm->held);
}

static bool admin_shut(const struct zebra_admin *adm)
{
	return !!(adm->reasons & ZEBRA_ADMIN_BIT(ZEBRA_ADMIN_OPERATOR));
}

/* there is something to see to at the link */
static bool admin_cares(const struct zebra_admin *adm)
{
	return zebra_admin_holds(adm) || adm->held || adm->old_mark || adm->push || adm->pull;
}

static void admin_want(struct zebra_admin *adm, enum zebra_admin_reason reason, bool on,
		       bool device)
{
	COND_FLAG(adm->reasons, ZEBRA_ADMIN_BIT(reason), on);
	if (reason != ZEBRA_ADMIN_OPERATOR)
		return;
	adm->push = on;
	adm->pull = !on && device;
}

/* A hold is wanted. The mark comes first, but no lack of one keeps the link up. */
static enum zebra_admin_op admin_hold(struct zebra_admin *adm, const struct zebra_admin_reading *r)
{
	if (r->up)
		adm->found = false;
	if (r->up || adm->pull) {
		adm->held = true;
		adm->old_mark = false;
	}
	adm->pull = false;
	if (r->up)
		return r->mark || adm->unmarkable || adm->wrote == ZEBRA_ADMIN_MARK
			       ? ZEBRA_ADMIN_DOWN
			       : ZEBRA_ADMIN_MARK;
	if (adm->held)
		return r->mark || adm->unmarkable ? ZEBRA_ADMIN_NOTHING : ZEBRA_ADMIN_MARK;
	return r->mark ? ZEBRA_ADMIN_UNMARK : ZEBRA_ADMIN_NOTHING;
}

/* No hold has a part in how the link is any more. */
static enum zebra_admin_op admin_over(struct zebra_admin *adm, const struct zebra_admin_reading *r)
{
	adm->held = adm->found = false;
	adm->old_mark = r->mark;
	return r->mark ? ZEBRA_ADMIN_UNMARK : ZEBRA_ADMIN_NOTHING;
}

/* The link can go up: its bond has seen it down, or was waited for long enough. */
static bool admin_loss_known(struct zebra_admin *adm, enum zebra_admin_loss loss, int64_t until,
			     int64_t now)
{
	if (loss == ZEBRA_ADMIN_LOSS_SEEN)
		return true;
	if (loss == ZEBRA_ADMIN_LOSS_DELAYED || !until)
		until = now + ZEBRA_ADMIN_LOSS_WAIT;
	adm->unseen_until = until;
	return now >= until;
}

/* What the link needs, by what was just read of it. */
static enum zebra_admin_op admin_decide(struct zebra_admin *adm,
					const struct zebra_admin_reading *r,
					const struct zebra_admin_env *env, int64_t now)
{
	int64_t until = adm->unseen_until;

	/* the wait goes on only for as long as the link is to go up */
	adm->unseen_until = 0;
	if (!r->mark)
		adm->old_mark = false;
	else if (!adm->old_mark) {
		adm->found = adm->found || (!adm->held && !r->up);
		adm->held = true;
	}

	if (zebra_admin_holds(adm))
		return admin_hold(adm, r);

	if (admin_shut(adm)) {
		/* one that is down is not written yet, the link can be set up at any time */
		return r->up && adm->push ? ZEBRA_ADMIN_DOWN : admin_over(adm, r);
	}

	/* where the link is decides who may have a hold for it */
	if (!r->up && (adm->held || adm->pull)) {
		if (env->open_question || (env->starts_or_ends && adm->held) || !r->placed)
			return ZEBRA_ADMIN_NOTHING;
		return admin_loss_known(adm, r->loss, until, now) ? ZEBRA_ADMIN_UP
								  : ZEBRA_ADMIN_NOTHING;
	}
	adm->pull = false;
	return admin_over(adm, r);
}

/* The write op, or nothing for now if it is the same as just before. */
static enum zebra_admin_op admin_pace(struct zebra_admin *adm, enum zebra_admin_op op, int64_t now)
{
	if (op == ZEBRA_ADMIN_NOTHING) {
		adm->timer_at = zebra_admin_holds(adm) ? now + ZEBRA_ADMIN_LOOK_AGAIN : 0;
		return op;
	}
	if (op != adm->wrote || !adm->wrote_at || now - adm->wrote_at >= ZEBRA_ADMIN_CALM)
		adm->pause = 0;
	else if (now < adm->wrote_at + adm->pause) {
		adm->timer_at = adm->wrote_at + adm->pause;
		return ZEBRA_ADMIN_NOTHING;
	}
	adm->pause = MIN(MAX(adm->pause * 2, ZEBRA_ADMIN_PAUSE_MIN), ZEBRA_ADMIN_PAUSE_MAX);
	adm->wrote = op;
	adm->wrote_at = now;
	return op;
}

static enum zebra_admin_op admin_read(struct zebra_admin *adm, const struct zebra_admin_reading *r,
				      const struct zebra_admin_env *env, int64_t now)
{
	enum zebra_admin_op op;

	if (!r->ok) {
		/* nobody knows what is there, so whatever led to the look is still to be done */
		adm->timer_at = now + ZEBRA_ADMIN_PAUSE_MAX;
		adm->unseen_until = 0;
		return ZEBRA_ADMIN_NOTHING;
	}
	op = admin_pace(adm, admin_decide(adm, r, env, now), now);
	if (op == ZEBRA_ADMIN_NOTHING && !adm->timer_at)
		adm->timer_at = adm->unseen_until;
	/* the message that tells of the place comes, unless it was lost */
	if (!adm->timer_at && !r->placed && (adm->held || adm->pull))
		adm->timer_at = now + ZEBRA_ADMIN_LOOK_AGAIN;
	return op;
}

static void admin_done(struct zebra_admin *adm, int error)
{
	adm->error = error;
	if (adm->wrote == ZEBRA_ADMIN_MARK)
		adm->unmarkable = !!error;
	/* the operator's word is tried once, a hold that tries it for him goes on */
	if (adm->wrote == ZEBRA_ADMIN_DOWN && !(error && zebra_admin_holds(adm)))
		adm->push = false;
	if (adm->wrote == ZEBRA_ADMIN_UP)
		adm->pull = false;
}

enum zebra_admin_op zebra_admin_step(struct zebra_admin *adm, const struct zebra_admin_event *ev,
				     const struct zebra_admin_env *env, int64_t now)
{
	switch (ev->type) {
	case ZEBRA_ADMIN_EV_WANT:
		admin_want(adm, ev->reason, ev->on, env->device);
		if (ZEBRA_ADMIN_BIT(ev->reason) & ZEBRA_ADMIN_BY_PROTODOWN)
			return ZEBRA_ADMIN_NOTHING;
		break;
	case ZEBRA_ADMIN_EV_LINK:
		if (!admin_cares(adm))
			return ZEBRA_ADMIN_NOTHING;
		break;
	case ZEBRA_ADMIN_EV_TIMER:
		/* the mark gets another try with the look that comes anyway */
		if (adm->timer_at - adm->wrote_at >= ZEBRA_ADMIN_LOOK_AGAIN)
			adm->unmarkable = false;
		break;
	case ZEBRA_ADMIN_EV_JUDGED:
	case ZEBRA_ADMIN_EV_FOUND:
		break;
	case ZEBRA_ADMIN_EV_LEFT:
		/* the kernel sets a link down that leaves a bond */
		adm->reasons &= ~ADMIN_HOLDS;
		adm->held = adm->found = false;
		adm->old_mark = true;
		break;
	case ZEBRA_ADMIN_EV_GONE:
		/* the next device of the name has not been set down yet */
		*adm = (struct zebra_admin){ .reasons = adm->reasons & ~ADMIN_HOLDS,
					     .push = admin_shut(adm) };
		return ZEBRA_ADMIN_NOTHING;
	case ZEBRA_ADMIN_EV_READING:
		return admin_read(adm, &ev->reading, env, now);
	case ZEBRA_ADMIN_EV_DONE:
		admin_done(adm, ev->error);
		break;
	}
	return env->device ? ZEBRA_ADMIN_LOOK : ZEBRA_ADMIN_NOTHING;
}

bool zebra_admin_uplink_set(struct zebra_admin_uplinks *all, struct zebra_admin_uplink *one,
			    struct zebra_admin_uplink to)
{
	to.good = to.good && to.configured;
	if (one->configured == to.configured && one->good == to.good)
		return false;
	all->configured += to.configured - one->configured;
	all->good += to.good - one->good;
	*one = to;
	return true;
}

bool zebra_admin_uplinks_judge(struct zebra_admin_uplinks *all, bool started)
{
	bool down = started && all->configured && !all->good;

	if (all->down == down)
		return false;
	all->down = down;
	return true;
}
