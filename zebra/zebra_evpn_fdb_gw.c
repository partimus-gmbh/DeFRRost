// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What a gateway set asks of the bridge's row of its MAC, without I/O.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/zebra_evpn_fdb_gw.h"

/* The own entry is known to be as the last word wants it */
static bool gw_is_so(const struct zfdb_gw *gw)
{
	return (gw->word == ZFDB_GW_ON && gw->known == ZFDB_GW_IN) ||
	       (gw->word == ZFDB_GW_OFF && gw->known == ZFDB_GW_OUT);
}

bool zfdb_gw_confirmed(const struct zfdb_gw *gw)
{
	return gw->there && !gw->wait && gw_is_so(gw);
}

enum zfdb_gw_ask zfdb_gw_asks(const struct zfdb_gw *gw, bool pause_runs)
{
	if (!gw->there)
		return ZFDB_GW_ASK_NOTHING;
	if (gw->wait || gw->word == ZFDB_GW_NONE)
		return ZFDB_GW_ASK_LEAVE;
	if (pause_runs && gw->err)
		return ZFDB_GW_ASK_LEAVE;
	return gw->word == ZFDB_GW_OFF ? ZFDB_GW_ASK_OFF : ZFDB_GW_ASK_ON;
}

static enum zfdb_gw_do gw_send_if_not_so(const struct zfdb_gw *gw)
{
	return gw_is_so(gw) ? ZFDB_GW_DO_NOTHING : ZFDB_GW_DO_SEND;
}

/* A set says on or off, or no set asks and the row is to be left like that */
static enum zfdb_gw_do gw_word(struct zfdb_gw *gw, const struct zfdb_gw_event *ev,
			       enum zfdb_gw_word word)
{
	bool same = gw->word == word && !gw->wait;

	if (!same) {
		gw->since = ev->now;
		gw->had = 0;
	}
	/* what was refused is tried again by its pause, not by a pass */
	if (same && !ev->asleep)
		return ZFDB_GW_DO_NOTHING;
	gw->word = word;
	gw->wait = false;
	gw->err = 0;
	if (ev->asleep) {
		gw->known = ZFDB_GW_OUT;
		return ZFDB_GW_DO_NOTHING;
	}
	return gw_send_if_not_so(gw);
}

static enum zfdb_gw_do gw_end(struct zfdb_gw *gw)
{
	*gw = (struct zfdb_gw){};
	return ZFDB_GW_DO_NOTHING;
}

/* A set asks. Another one that has the MAC too has no say behind it in the same pass */
static enum zfdb_gw_do gw_ask(struct zfdb_gw *gw, const struct zfdb_gw_event *ev)
{
	if (gw->asked)
		return ZFDB_GW_DO_NOTHING;
	gw->asked = true;
	gw->unasked = false;
	if (ev->kind != ZFDB_GW_EV_WAIT)
		return gw_word(gw, ev, ev->kind == ZFDB_GW_EV_ON ? ZFDB_GW_ON : ZFDB_GW_OFF);
	if (!gw->wait)
		gw->since = ev->now;
	gw->wait = true;
	gw->had = 0;
	if (ev->asleep)
		gw->known = ZFDB_GW_OUT;
	return ZFDB_GW_DO_NOTHING;
}

/*
 * No set has asked: the own entry goes, and the record once it is out. The
 * entry of the bridge's own address is the kernel's. The kernel does not make
 * it anew by itself, so it is put back first.
 */
static enum zfdb_gw_do gw_nobody_asks(struct zfdb_gw *gw, const struct zfdb_gw_event *ev)
{
	enum zfdb_gw_do todo;

	if (ev->asleep)
		return gw_end(gw);
	todo = gw_word(gw, ev, ev->own_address ? ZFDB_GW_ON : ZFDB_GW_OFF);
	gw->unasked = true;
	/* the put of the bridge's own address was tried, and refused */
	return gw_is_so(gw) || (gw->word == ZFDB_GW_ON && gw->err) ? gw_end(gw) : todo;
}

static enum zfdb_gw_do gw_answer(struct zfdb_gw *gw, const struct zfdb_gw_event *ev)
{
	bool refused = ev->kind == ZFDB_GW_EV_REFUSED || ev->kind == ZFDB_GW_EV_KEPT;

	/* the operation is from before the key slept, its row is one no frame finds */
	if (ev->asleep)
		return ZFDB_GW_DO_NOTHING;
	if (ev->kind == ZFDB_GW_EV_NOT_KNOWN)
		return ZFDB_GW_DO_TRY_AGAIN;

	gw->had = 0;
	gw->known = ev->kind == ZFDB_GW_EV_IN || ev->kind == ZFDB_GW_EV_KEPT ? ZFDB_GW_IN
									     : ZFDB_GW_OUT;
	if (refused)
		gw->err = ev->err ?: EIO;
	/*
	 * An operation in the pause has not tried again, so it stays refused. But
	 * for another word, which has what it wants
	 */
	if (gw_is_so(gw) || (!refused && (gw->wait || gw->word == ZFDB_GW_NONE)))
		gw->err = 0;
	if (gw->wait || gw->word == ZFDB_GW_NONE)
		return ZFDB_GW_DO_NOTHING;
	if (gw->err) {
		/* that of the bridge's own address was tried. One that is to go is looked after */
		if (gw->unasked && ev->kind == ZFDB_GW_EV_REFUSED)
			return gw_end(gw);
		return ZFDB_GW_DO_TRY_AGAIN;
	}
	if (gw->unasked && gw_is_so(gw))
		return gw_end(gw);
	return gw_send_if_not_so(gw);
}

enum zfdb_gw_do zfdb_gw_step(struct zfdb_gw *gw, const struct zfdb_gw_event *ev)
{
	if (!gw->there) {
		if (ev->kind > ZFDB_GW_EV_FILTER_LEFT)
			return ZFDB_GW_DO_NOTHING;
		*gw = (struct zfdb_gw){ .there = true, .since = ev->now };
	}

	switch (ev->kind) {
	case ZFDB_GW_EV_ON:
	case ZFDB_GW_EV_OFF:
	case ZFDB_GW_EV_WAIT:
		return gw_ask(gw, ev);

	case ZFDB_GW_EV_FILTER_LEFT:
		/* the pass ends without a set that asks, or one asks: both go on from here */
		if (ev->asleep)
			gw->known = ZFDB_GW_OUT;
		return ZFDB_GW_DO_NOTHING;

	case ZFDB_GW_EV_PASS_ENDS:
		if (!gw->asked)
			return gw_nobody_asks(gw, ev);
		gw->asked = false;
		return ZFDB_GW_DO_NOTHING;

	case ZFDB_GW_EV_SENT:
		/* an operation that cannot change the entry leaves what is known */
		switch (zfdb_gw_asks(gw, ev->pause_runs)) {
		case ZFDB_GW_ASK_ON:
			if (gw->known != ZFDB_GW_IN)
				gw->known = ZFDB_GW_UNKNOWN;
			break;
		case ZFDB_GW_ASK_OFF:
			if (gw->known != ZFDB_GW_OUT)
				gw->known = ZFDB_GW_UNKNOWN;
			break;
		case ZFDB_GW_ASK_NOTHING:
		case ZFDB_GW_ASK_LEAVE:
			break;
		}
		return ZFDB_GW_DO_NOTHING;

	case ZFDB_GW_EV_HAD:
		if (!gw->had)
			gw->had = ev->sent;
		return ZFDB_GW_DO_NOTHING;

	case ZFDB_GW_EV_IN:
	case ZFDB_GW_EV_OUT:
	case ZFDB_GW_EV_REFUSED:
	case ZFDB_GW_EV_KEPT:
	case ZFDB_GW_EV_NOT_KNOWN:
		return gw_answer(gw, ev);

	/*
	 * Somebody else wrote. While an operation that changes the entry is out
	 * nothing is known, so what zebra writes itself makes nothing due.
	 */
	case ZFDB_GW_EV_SEEN:
		return !ev->asleep && gw->known == ZFDB_GW_OUT ? ZFDB_GW_DO_SEND
							       : ZFDB_GW_DO_NOTHING;
	case ZFDB_GW_EV_GONE:
		return !ev->asleep && gw->known == ZFDB_GW_IN ? ZFDB_GW_DO_SEND
							      : ZFDB_GW_DO_NOTHING;

	case ZFDB_GW_EV_SLEEPS:
		if (gw->unasked)
			return gw_end(gw);
		gw->known = ZFDB_GW_OUT;
		gw->err = 0;
		gw->had = 0;
		return ZFDB_GW_DO_NOTHING;

	case ZFDB_GW_EV_WAKES:
		gw->known = ZFDB_GW_UNKNOWN;
		return ZFDB_GW_DO_SEND;

	case ZFDB_GW_EV_BRIDGE_ENDED:
		return gw_end(gw);
	}
	return ZFDB_GW_DO_NOTHING;
}
