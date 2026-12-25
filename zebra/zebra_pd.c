// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Who asks for a device's protodown, and what zebra does about it: what
 * follows from an event, without I/O. zebra/interface.c carries it out.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <string.h>

#include "zebra/zebra_pd.h"

/* a reading counts this long, and a device that is as wanted is looked at this often */
#define PD_READING_MS 30000
/* the next write waits this long after one, doubling up to the second */
#define PD_WAIT_MIN_MS 200
#define PD_WAIT_MAX_MS 10000
/* a write this long after the one before is a first one again */
#define PD_CALM_MS 20000

static bool pd_client_asks(const struct zebra_pd *pd)
{
	for (unsigned int i = 0; i < ZEBRA_PD_CLIENTS; i++)
		if (pd->client[i].ask != ZEBRA_PD_ASK_NONE)
			return true;
	return false;
}

static bool pd_asked(const struct zebra_pd *pd)
{
	return pd->set != ZEBRA_PD_SET_NONE || pd_client_asks(pd);
}

enum zebra_pd_want zebra_pd_want(const struct zebra_pd *pd, bool pass_due)
{
	switch (pd->set) {
	case ZEBRA_PD_SET_HOLD:
		return ZEBRA_PD_IN;
	case ZEBRA_PD_SET_FREE:
		/* what the pass is due for can be the end of the release */
		return pass_due ? ZEBRA_PD_KEEP : ZEBRA_PD_OUT;
	case ZEBRA_PD_SET_KEEP:
		return ZEBRA_PD_KEEP;
	case ZEBRA_PD_SET_NONE:
		break;
	}
	for (unsigned int i = 0; i < ZEBRA_PD_CLIENTS; i++)
		if (pd->client[i].ask == ZEBRA_PD_ASK_DOWN)
			return ZEBRA_PD_IN;
	if (pd_client_asks(pd))
		return ZEBRA_PD_OUT;
	switch (pd->last) {
	case ZEBRA_PD_LAST_IN:
		return ZEBRA_PD_IN;
	case ZEBRA_PD_LAST_OUT:
		return ZEBRA_PD_OUT;
	case ZEBRA_PD_LAST_NONE:
		break;
	}
	return ZEBRA_PD_NOBODY;
}

bool zebra_pd_as_wanted(enum zebra_pd_want want, const struct zebra_pd_reading *r, bool macvlan)
{
	if (!r->ok)
		return false;
	if (want == ZEBRA_PD_IN)
		return r->frr && !(macvlan && r->carrier);
	return want == ZEBRA_PD_OUT && !r->frr;
}

/* The answer of the look that is out, if ev is it. */
static void pd_read(struct zebra_pd *pd, const struct zebra_pd_event *ev, int64_t now)
{
	if (!pd->look || ev->look != pd->look)
		return;
	pd->reading = ev->reading;
	pd->read_at = now;
	pd->counts = true;
	pd->doubt = pd->look_stale;
	pd->look = 0;
	pd->look_stale = false;
}

/* What ev changes in the record. */
static void pd_take(struct zebra_pd *pd, const struct zebra_pd_event *ev,
		    const struct zebra_pd_env *env, int64_t now)
{
	bool set = pd->set != ZEBRA_PD_SET_NONE, client = pd_client_asks(pd);

	switch (ev->type) {
	case ZEBRA_PD_EV_CHECK:
		break;
	case ZEBRA_PD_EV_TIMER:
		pd->timer_at = 0;
		break;
	case ZEBRA_PD_EV_SET:
		pd->set = ev->set;
		if (set && !pd_asked(pd))
			pd->last = ZEBRA_PD_LAST_OUT;
		break;
	case ZEBRA_PD_EV_DOWN:
		pd->client[ev->client].ask = ZEBRA_PD_ASK_DOWN;
		pd->client[ev->client].session = ev->session;
		break;
	case ZEBRA_PD_EV_UP:
		if (ev->client == ZEBRA_PD_VRRP) {
			pd->client[ev->client].ask = ZEBRA_PD_ASK_UP;
			pd->client[ev->client].session = ev->session;
			break;
		}
		pd->client[ev->client].ask = ZEBRA_PD_ASK_NONE;
		/* a hold that still has to go is somebody else's last word */
		if (!pd_asked(pd) && pd->last != ZEBRA_PD_LAST_IN)
			pd->last = ZEBRA_PD_LAST_OUT;
		break;
	case ZEBRA_PD_EV_LEAVE:
		pd->client[ev->client].ask = ZEBRA_PD_ASK_NONE;
		if (client && !pd_asked(pd))
			pd->last = ZEBRA_PD_LAST_IN;
		break;
	case ZEBRA_PD_EV_SESSION_END:
		if (pd->client[ev->client].session != ev->session)
			break;
		pd->client[ev->client].ask = ZEBRA_PD_ASK_NONE;
		if (client && !pd_asked(pd))
			pd->last = ZEBRA_PD_LAST_IN;
		break;
	case ZEBRA_PD_EV_START:
		/*
		 * An earlier zebra's hold. Whose it was is not known: a macvlan
		 * can be a gateway's device with the gateway's addresses, it
		 * stays down until somebody asks for it. Another device has no
		 * such peer to disturb. The segment's code decides about its
		 * ports, see zebra_pd_step().
		 */
		if (ev->old_reason && !env->macvlan && !env->port && !pd_asked(pd) &&
		    pd->last == ZEBRA_PD_LAST_NONE)
			pd->last = ZEBRA_PD_LAST_OUT;
		break;
	case ZEBRA_PD_EV_READING:
		pd_read(pd, ev, now);
		break;
	case ZEBRA_PD_EV_LINK:
		pd->counts = false;
		pd->look_stale = pd->look != 0;
		break;
	case ZEBRA_PD_EV_WRITTEN:
		pd->counts = false;
		pd->look = 0;
		pd->look_stale = false;
		break;
	case ZEBRA_PD_EV_GONE:
		memset(pd, 0, sizeof(*pd));
		break;
	}
	if (pd_asked(pd))
		pd->last = ZEBRA_PD_LAST_NONE;
}

/* A write goes: what was read before it, or is being read, says nothing of it. */
static struct zebra_pd_action pd_write(struct zebra_pd *pd, enum zebra_pd_want want, bool look,
				       const struct zebra_pd_env *env, int64_t now)
{
	if (!pd->write_at || !pd->wait || now - pd->write_at >= PD_CALM_MS)
		pd->wait = PD_WAIT_MIN_MS;
	else
		pd->wait = pd->wait * 2 < PD_WAIT_MAX_MS ? pd->wait * 2 : PD_WAIT_MAX_MS;
	pd->write_at = now;
	pd->counts = false;
	pd->look = look ? env->next_look : 0;
	pd->look_stale = false;
	return (struct zebra_pd_action){ .write = want, .look = look };
}

static struct zebra_pd_action pd_look(struct zebra_pd *pd, const struct zebra_pd_env *env)
{
	pd->look = env->next_look;
	pd->look_stale = false;
	return (struct zebra_pd_action){ .look = true };
}

/* The first of these that applies. The timer is set anew each time. */
static struct zebra_pd_action pd_decide(struct zebra_pd *pd, const struct zebra_pd_env *env,
					int64_t now)
{
	const struct zebra_pd_action nothing = {};
	int64_t timer_at = pd->timer_at;
	enum zebra_pd_want want, dir;

	pd->timer_at = 0;
	if (!env->open)
		return nothing;
	/* the end of a wish on a segment's port went the segment's way */
	if (env->port && pd->last == ZEBRA_PD_LAST_IN)
		pd->last = ZEBRA_PD_LAST_NONE;
	want = zebra_pd_want(pd, env->pass_due);
	if (want == ZEBRA_PD_NOBODY) {
		pd->dir = ZEBRA_PD_NOBODY;
		return nothing;
	}
	if (env->port) {
		pd->timer_at = timer_at > now ? timer_at : now + PD_READING_MS;
		return nothing;
	}
	if (pd->last == ZEBRA_PD_LAST_IN) {
		pd->last = ZEBRA_PD_LAST_NONE;
		pd->dir = ZEBRA_PD_NOBODY;
		return pd_write(pd, want, false, env, now);
	}
	if (want == ZEBRA_PD_KEEP)
		return nothing;

	/* what one direction had to wait for is nothing to the other */
	dir = pd->dir;
	pd->dir = want;
	if (dir != want)
		pd->wait = 0;
	if (want == ZEBRA_PD_IN && dir != want)
		return pd_write(pd, want, true, env, now);
	if (pd->look)
		return nothing;
	if (!pd->counts || now - pd->read_at >= PD_READING_MS)
		return pd_look(pd, env);
	if (zebra_pd_as_wanted(want, &pd->reading, env->macvlan)) {
		/* one that is not as wanted is acted on, this one has to be sure */
		if (pd->doubt)
			return pd_look(pd, env);
		if (pd->last == ZEBRA_PD_LAST_OUT) {
			pd->last = ZEBRA_PD_LAST_NONE;
			pd->dir = ZEBRA_PD_NOBODY;
			return nothing;
		}
		pd->timer_at = pd->read_at + PD_READING_MS;
		return nothing;
	}
	if (pd->write_at && now - pd->write_at < pd->wait) {
		pd->timer_at = pd->write_at + pd->wait;
		return nothing;
	}
	return pd_write(pd, want, true, env, now);
}

struct zebra_pd_action zebra_pd_step(struct zebra_pd *pd, const struct zebra_pd_event *ev,
				     const struct zebra_pd_env *env, int64_t now)
{
	struct zebra_pd_action act;
	enum zebra_pd_want want;

	pd_take(pd, ev, env, now);
	act = pd_decide(pd, env, now);
	if (ev->type != ZEBRA_PD_EV_START || !env->open || !env->port || !ev->old_reason ||
	    ev->evpn)
		return act;
	/*
	 * A port with the reason of an earlier zebra and none of the segment's:
	 * nothing else would take it off, also not who let go of the port before
	 * now, that release went once. One write, in front of any request the
	 * segment's code makes from now on.
	 */
	want = zebra_pd_want(pd, env->pass_due);
	if (want == ZEBRA_PD_IN || want == ZEBRA_PD_KEEP)
		return act;
	return pd_write(pd, ZEBRA_PD_OUT, false, env, now);
}
