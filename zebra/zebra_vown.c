// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The one owner of the devices with a virtual router's MAC
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <string.h>

#include "zebra/zebra_vown.h"

/*
 * Each rule that a promise hangs on has a name. A test that builds this file with
 * another VOWN_RULE() leaves one out and shows what comes of it.
 */
#ifndef VOWN_RULE
#define VOWN_RULE(name) true
#endif

enum vown_goal {
	VOWN_CLOSED,  /* it does not serve, and is ready to */
	VOWN_SERVES,  /* this node is the gateway */
	VOWN_STANDBY, /* a backup that routes */
	VOWN_LEAVES,  /* nothing of zebra's stays */
};

/* How far a device is from serving */
enum vown_shut {
	VOWN_IS_OPEN, /* or not known */
	/* one of the two is refused: held with an address, or no frame comes in and it has none */
	VOWN_IS_SHUT,
	VOWN_IS_HELD, /* held and without an address, or gone */
};

struct vown_out {
	struct vown_act *acts;
	unsigned int n;
};

static struct vown_act *vown_say(struct vown_out *out, enum vown_act_type type)
{
	struct vown_act *act = &out->acts[out->n++];

	memset(act, 0, sizeof(*act));
	act->type = type;
	return act;
}

static bool vown_mac_same(const struct ethaddr *a, const struct ethaddr *b)
{
	return !memcmp(a, b, sizeof(*a));
}

/* ---- what is known of a device ---- */

static void vown_unknown(struct vown_known *k)
{
	k->shown = VOWN_NONE;
	k->crossed = k->asked != VOWN_NONE;
}

static struct vown_dev *vown_dev_new(struct vown *u, uint32_t ifindex, const struct ethaddr *mac)
{
	for (unsigned int i = 0; i < u->n_dev; i++) {
		struct vown_dev *d = &u->dev[i];

		if (d->used)
			continue;
		memset(d, 0, sizeof(*d));
		d->used = true;
		d->ifindex = ifindex;
		d->mac = *mac;
		for (unsigned int o = 0; o < VOWN_OBJS; o++)
			d->obj[o] = (struct vown_known){ VOWN_NONE, VOWN_NONE, VOWN_NONE, false };
		return d;
	}
	assert(!"the caller left room for each device");
	return NULL;
}

/* Something is or can be in the kernel for the MAC of a device that is gone */
static bool vown_has_mac(const struct vown_dev *d)
{
	for (unsigned int o = VOWN_ENTRY; o <= VOWN_FILTER; o++)
		if (d->obj[o].shown || d->obj[o].asked != VOWN_NONE)
			return true;
	return d->obj[VOWN_LINK].asked != VOWN_NONE || d->obj[VOWN_LINK].shown == 1;
}

/* The record that has the MAC now: the device that is there, or the last one that was */
static struct vown_dev *vown_dev_of(const struct vown *u, const struct ethaddr *mac)
{
	struct vown_dev *last = NULL;

	for (unsigned int i = 0; i < u->n_dev; i++) {
		struct vown_dev *d = &u->dev[i];

		if (!d->used || d->surplus || !vown_mac_same(&d->mac, mac))
			continue;
		if (d->there)
			return d;
		if (!last || (vown_has_mac(d) && !vown_has_mac(last)))
			last = d;
	}
	return last;
}

/*
 * Of a device that is gone nothing is there, but a request that was out can have come
 * to the next one with its ifindex. That is taken back, or the kernel says that there
 * is no such device.
 */
static bool vown_strays(const struct vown_dev *d)
{
	const struct vown_known *hold = &d->obj[VOWN_HOLD], *addr = &d->obj[VOWN_ADDR];

	return hold->asked != VOWN_NONE || addr->asked != VOWN_NONE || hold->shown || addr->shown;
}

static bool vown_asks(const struct vown_dev *d)
{
	for (unsigned int o = 0; o < VOWN_OBJS; o++)
		if (d->obj[o].asked != VOWN_NONE)
			return true;
	return false;
}

static enum vown_shut vown_shut(const struct vown_dev *d)
{
	const struct vown_known *hold = &d->obj[VOWN_HOLD], *addr = &d->obj[VOWN_ADDR];

	if (!d->there && (!vown_strays(d) || !VOWN_RULE(STRAYS)))
		return VOWN_IS_HELD;
	if (!VOWN_RULE(SHOWN_NOT_ASKED) && hold->asked == 1)
		return VOWN_IS_HELD;
	/* the parent can give it its carrier again at any time: it has no address then */
	if (d->there && hold->shown == 1 && (!addr->shown || !VOWN_RULE(HELD_WITHOUT_ADDRESS)))
		return VOWN_IS_HELD;
	if (d->there && hold->shown == 1 && !addr->no)
		return VOWN_IS_SHUT;
	if (d->there && hold->no == 1 && d->obj[VOWN_FILTER].shown == 1 && !addr->shown &&
	    !d->obj[VOWN_ENTRY].shown)
		return VOWN_IS_SHUT;
	return VOWN_IS_OPEN;
}

/* ---- the elections ---- */

/* Whatever MAC the device has by now: it is the one that the run was given */
static bool vown_has(const struct vown_want *w, const struct vown_dev *d)
{
	for (unsigned int l = 0; l < w->n; l++)
		if (VOWN_RULE(IDENTITY) ? w->leg[l].ifindex == d->ifindex
					: vown_mac_same(&w->leg[l].mac, &d->mac))
			return true;
	return false;
}

/*
 * It is not in the VRF of the parent. The kernel would move it with its addresses and its
 * carrier, so one that zebra made is made anew
 */
static bool vown_astray(const struct vown_want *w, const struct vown_dev *d)
{
	return d->there && d->made && d->vrf != w->vrf && VOWN_RULE(VRF_OF_PARENT);
}

/* The configuration has the MAC, with this device or before there is one */
static bool vown_wanted(const struct vown *u, const struct vown_dev *d)
{
	for (unsigned int e = 0; e < u->n_elect; e++) {
		const struct vown_want *w = &u->elect[e].want;

		for (unsigned int l = 0; u->elect[e].used && w->on && l < w->n; l++)
			if (vown_mac_same(&w->leg[l].mac, &d->mac) && !vown_astray(w, d) &&
			    (w->leg[l].ifindex ? w->leg[l].ifindex == d->ifindex : w->make))
				return true;
	}
	return false;
}

/* The election whose run has the device */
static struct vown_elect *vown_user(const struct vown *u, const struct vown_dev *d)
{
	for (unsigned int e = 0; e < u->n_elect; e++)
		if (u->elect[e].used && u->elect[e].run && vown_has(&u->elect[e].runs, d))
			return &u->elect[e];
	return NULL;
}

/* The run goes on under what is configured now */
static bool vown_goes_on(const struct vown *u, const struct vown_elect *e)
{
	const struct vown_want *a = &e->want, *b = &e->runs;

	/* the last word can not be taken back */
	if (e->end || (e->end_told && VOWN_RULE(LAST_WORD_COUNTS)) || u->ends || u->vrrpd_ends ||
	    !a->on || !a->able || a->vrid != b->vrid || a->ipv6 != b->ipv6 || a->n != b->n ||
	    (a->vrf != b->vrf && VOWN_RULE(VRF_OF_PARENT)))
		return false;
	for (unsigned int l = 0; l < a->n; l++)
		if (!vown_mac_same(&a->leg[l].mac, &b->leg[l].mac) ||
		    a->leg[l].addrs != b->leg[l].addrs ||
		    (VOWN_RULE(IDENTITY) && a->leg[l].ifindex != b->leg[l].ifindex))
			return false;
	return true;
}

/*
 * Whatever vrrpd ran before this zebra is known. Without a session that takes a while, but one
 * that ends waits for none: nobody connects to it any more
 */
static bool vown_vrrpd_known(const struct vown *u)
{
	return u->session || u->absent || (u->ends && VOWN_RULE(THE_END_WAITS_FOR_NO_VRRPD));
}

/* The furthest from held of the devices of a run */
static enum vown_shut vown_run_shut(const struct vown *u, const struct vown_elect *e)
{
	enum vown_shut least = VOWN_IS_HELD;

	for (unsigned int i = 0; i < u->n_dev; i++)
		if (u->dev[i].used && !u->dev[i].surplus && vown_has(&e->runs, &u->dev[i]))
			least = MIN(least, vown_shut(&u->dev[i]));
	return least;
}

static int vown_leg(const struct vown_want *w, const struct vown_dev *d)
{
	for (unsigned int l = 0; l < w->n; l++)
		if (vown_mac_same(&w->leg[l].mac, &d->mac))
			return l;
	return -1;
}

static bool vown_leg_standby(const struct vown_want *w, const struct vown_dev *d)
{
	int l = vown_leg(w, d);

	return l >= 0 && w->leg[l].standby;
}

/* Nobody sends to its MAC: neither the bridge's entry nor the filter is needed */
static bool vown_bare(const struct vown *u, const struct vown_dev *d)
{
	const struct vown_elect *e = vown_user(u, d);
	int l = e ? vown_leg(&e->runs, d) : -1;

	if (e)
		return l >= 0 && e->runs.leg[l].bare;
	for (unsigned int i = 0; i < u->n_elect; i++) {
		const struct vown_want *w = &u->elect[i].want;

		l = u->elect[i].used && w->on ? vown_leg(w, d) : -1;
		if (l >= 0)
			return w->leg[l].bare;
	}
	return false;
}

static enum vown_goal vown_goal(const struct vown *u, const struct vown_dev *d)
{
	const struct vown_elect *e = vown_user(u, d);

	/* the end of zebra lets go of nothing, but one that is to be deleted goes on */
	if (!e)
		return u->config && !vown_wanted(u, d) &&
				       (!u->ends ||
					(d->made && VOWN_RULE(UNWANTED_GOES_AT_THE_END)))
			       ? VOWN_LEAVES
			       : VOWN_CLOSED;
	if (!VOWN_RULE(LEAVES_BEHIND_THE_RUN) && u->config && !vown_wanted(u, d))
		return VOWN_LEAVES;
	if (!vown_goes_on(u, e) || e->broken || (e->back_told && VOWN_RULE(BACK_IS_ANSWERED)))
		return VOWN_CLOSED;
	if (e->role == VOWN_MASTER)
		return VOWN_SERVES;
	return e->role == VOWN_BACKUP && vown_leg_standby(&e->want, d) ? VOWN_STANDBY : VOWN_CLOSED;
}

static uint32_t vown_addrs(const struct vown_elect *e, const struct vown_dev *d)
{
	int l = vown_leg(&e->runs, d);

	return l < 0 ? 0 : e->runs.leg[l].addrs;
}

/* The device serves in full */
static bool vown_open(const struct vown *u, const struct vown_elect *e, const struct vown_dev *d)
{
	return d->there && !d->obj[VOWN_HOLD].shown &&
	       d->obj[VOWN_ADDR].shown == vown_addrs(e, d) &&
	       d->obj[VOWN_ENTRY].shown == !vown_bare(u, d) && !d->obj[VOWN_FILTER].shown;
}

static bool vown_run_open(const struct vown *u, const struct vown_elect *e)
{
	unsigned int n = 0;

	for (unsigned int i = 0; i < u->n_dev; i++) {
		const struct vown_dev *d = &u->dev[i];

		if (!d->used || d->surplus || !vown_has(&e->runs, d))
			continue;
		if (vown_goal(u, d) != VOWN_SERVES || !vown_open(u, e, d))
			return false;
		n++;
	}
	return n == e->runs.n;
}

/*
 * A run begins on devices that no other run has, and once the run that had the group's
 * number on this parent is over.
 */
static bool vown_can_run(const struct vown *u, const struct vown_elect *e)
{
	const struct vown_want *w = &e->want;

	if (!u->session || u->vrrpd_ends || u->ends || !u->config || !w->on || !w->able || !w->n)
		return false;
	/* no number is given twice: what vrrpd says of one would be told to another run */
	if (u->run_last == UINT32_MAX)
		return false;
	for (unsigned int l = 0; l < w->n; l++) {
		const struct vown_dev *d = vown_dev_of(u, &w->leg[l].mac);

		if (!d || !d->there || d->ifindex != w->leg[l].ifindex || d->leaves ||
		    vown_astray(w, d) || (VOWN_RULE(ONE_RUN_PER_DEVICE) && vown_user(u, d)))
			return false;
	}
	for (unsigned int i = 0; VOWN_RULE(ONE_RUN_PER_DEVICE) && i < u->n_elect; i++) {
		const struct vown_elect *o = &u->elect[i];

		if (o->used && o->run && o->runs.vrid == w->vrid && o->runs.ipv6 == w->ipv6)
			return false;
	}
	return true;
}

/* A master that can not have all of it has none of it */
static void vown_check_broken(struct vown *u)
{
	for (unsigned int i = 0; i < u->n_dev; i++) {
		const struct vown_known *o = u->dev[i].obj;
		struct vown_elect *e;

		if (!u->dev[i].used || u->dev[i].surplus || !u->dev[i].there ||
		    vown_goal(u, &u->dev[i]) != VOWN_SERVES)
			continue;
		e = vown_user(u, &u->dev[i]);
		if (o[VOWN_ADDR].no == vown_addrs(e, &u->dev[i]) || o[VOWN_ENTRY].no == 1 ||
		    !o[VOWN_FILTER].no || !o[VOWN_HOLD].no)
			e->broken = true;
	}
}

static void vown_elect_idle(struct vown_elect *e)
{
	e->run = 0;
	memset(&e->runs, 0, sizeof(e->runs));
	e->role = VOWN_INITIALIZE;
	e->open_told = e->back_told = e->end_told = e->end = e->broken = false;
}

/* ---- what is asked of the kernel ---- */

static void vown_ask(struct vown *u, struct vown_dev *d, enum vown_obj obj, uint32_t value,
		     struct vown_out *out)
{
	struct vown_known *k = &d->obj[obj];
	struct vown_act *act;

	if (k->asked != VOWN_NONE || k->shown == value || k->no == value)
		return;
	k->asked = value;
	k->crossed = false;
	/* what was shown is no longer sure */
	if (VOWN_RULE(ASKED_ENDS_SHOWN))
		k->shown = VOWN_NONE;
	act = vown_say(out, VOWN_ACT_ASK);
	act->dev = d - u->dev;
	act->obj = obj;
	act->value = value;
}

/*
 * It begins on a device that is held, and the hold goes off as the last one, over a
 * device that is whole. What an open device loses comes back while it is open.
 */
static void vown_drive_open(struct vown *u, struct vown_dev *d, uint32_t addrs,
			    struct vown_out *out)
{
	const struct vown_known *o = d->obj;
	const uint32_t entry = !vown_bare(u, d);

	if (!VOWN_RULE(REPAIR) && !o[VOWN_HOLD].shown)
		return;
	if (VOWN_RULE(HOLD_BEFORE_ADDRESS) && o[VOWN_HOLD].shown == VOWN_NONE &&
	    o[VOWN_HOLD].no != 1 &&
	    (o[VOWN_ADDR].shown != addrs || o[VOWN_ENTRY].shown != entry || o[VOWN_FILTER].shown)) {
		vown_ask(u, d, VOWN_HOLD, 1, out);
		return;
	}
	vown_ask(u, d, VOWN_ADDR, addrs, out);
	if (o[VOWN_ADDR].shown != addrs && VOWN_RULE(WHOLE_BEFORE_OPEN))
		return;
	vown_ask(u, d, VOWN_ENTRY, entry, out);
	if (o[VOWN_ENTRY].shown != entry && VOWN_RULE(WHOLE_BEFORE_OPEN))
		return;
	vown_ask(u, d, VOWN_FILTER, 0, out);
	if (!o[VOWN_FILTER].shown || !VOWN_RULE(WHOLE_BEFORE_OPEN))
		vown_ask(u, d, VOWN_HOLD, 0, out);
}

/*
 * A backup that may route takes the frames without an address. The bridge hands them over
 * before the filter goes, so that none is lost, but not to a filter that stays.
 */
static void vown_drive_standby(struct vown *u, struct vown_dev *d, struct vown_out *out)
{
	const struct vown_known *o = d->obj;

	vown_ask(u, d, VOWN_ADDR, 0, out);
	if (o[VOWN_ADDR].shown)
		return;
	if (d->stuck) {
		vown_ask(u, d, VOWN_ENTRY, 0, out);
		if (!o[VOWN_ENTRY].shown)
			vown_ask(u, d, VOWN_FILTER, 0, out);
		return;
	}
	vown_ask(u, d, VOWN_ENTRY, 1, out);
	if (o[VOWN_ENTRY].shown == 1)
		vown_ask(u, d, VOWN_FILTER, 0, out);
}

/*
 * The hold and the filter at once: a macvlan takes the frames for its MAC without a
 * carrier too. The rest behind them, and without the hold only behind the filter. A
 * filter that is refused does not keep the entry: what the bridge hands over is lost.
 */
static void vown_drive_closed(struct vown *u, struct vown_dev *d, bool standby,
			      struct vown_out *out)
{
	const struct vown_known *o = d->obj;

	vown_ask(u, d, VOWN_HOLD, 1, out);
	/*
	 * A master that steps back goes on routing without a filter in between. With an
	 * address that stays, or without the hold, it is no backup that could route
	 */
	if (standby && o[VOWN_HOLD].no != 1 && o[VOWN_ADDR].no != 0) {
		if (o[VOWN_HOLD].shown == 1)
			vown_drive_standby(u, d, out);
		return;
	}
	if (vown_bare(u, d)) {
		vown_ask(u, d, VOWN_ENTRY, 0, out);
		if (!o[VOWN_ENTRY].shown)
			vown_ask(u, d, VOWN_FILTER, 0, out);
		if (o[VOWN_HOLD].shown == 1)
			vown_ask(u, d, VOWN_ADDR, 0, out);
		return;
	}
	vown_ask(u, d, VOWN_FILTER, 1, out);
	if (o[VOWN_FILTER].shown == 1 || o[VOWN_FILTER].no == 1)
		vown_ask(u, d, VOWN_ENTRY, 0, out);
	if (o[VOWN_HOLD].shown == 1 || (o[VOWN_HOLD].no == 1 && o[VOWN_FILTER].shown == 1))
		vown_ask(u, d, VOWN_ADDR, 0, out);
}

/* Nothing of zebra's stays, and the hold is the last to go */
static void vown_drive_leaves(struct vown *u, struct vown_dev *d, struct vown_out *out)
{
	const struct vown_known *o = d->obj;

	if (d->there && d->made) {
		if (o[VOWN_LINK].shown)
			vown_ask(u, d, VOWN_LINK, 0, out);
		return;
	}
	vown_ask(u, d, VOWN_ENTRY, 0, out);
	vown_ask(u, d, VOWN_ADDR, 0, out);
	if (o[VOWN_ENTRY].shown || o[VOWN_ADDR].shown)
		return;
	vown_ask(u, d, VOWN_FILTER, 0, out);
	if (!o[VOWN_FILTER].shown)
		vown_ask(u, d, VOWN_HOLD, 0, out);
}

static bool vown_nothing_left(const struct vown_dev *d)
{
	const struct vown_known *o = d->obj;

	return !vown_asks(d) && !o[VOWN_ENTRY].shown && !o[VOWN_FILTER].shown &&
	       !o[VOWN_HOLD].shown && !o[VOWN_ADDR].shown && !(d->there && d->made);
}

/* The MAC has another record: this one waits for its answers alone */
static bool vown_replaced(const struct vown *u, const struct vown_dev *d)
{
	return !d->there && vown_dev_of(u, &d->mac) != d;
}

static void vown_drive(struct vown *u, struct vown_dev *d, struct vown_out *out)
{
	enum vown_goal goal = vown_goal(u, d);
	const struct vown_known *o = d->obj;

	if (d->surplus) {
		if (d->there)
			vown_ask(u, d, VOWN_LINK, 0, out);
		else
			d->used = vown_asks(d);
		return;
	}
	if (vown_replaced(u, d)) {
		vown_drive_leaves(u, d, out);
		d->used = vown_strays(d);
		return;
	}
	/* one that is gone draws nothing and drops nothing */
	if (!d->there) {
		vown_drive_leaves(u, d, out);
		if (vown_wanted(u, d) && u->config && !u->ends && !vown_user(u, d) &&
		    vown_nothing_left(d) && o[VOWN_LINK].shown != 1) {
			vown_ask(u, d, VOWN_LINK, 1, out);
		} else if (vown_nothing_left(d) && !vown_wanted(u, d) && !vown_user(u, d) &&
			   o[VOWN_LINK].shown != 1)
			d->used = false;
		return;
	}
	if (goal != VOWN_LEAVES)
		d->leaves = false;
	else if (vown_shut(d) != VOWN_IS_OPEN && !o[VOWN_ADDR].shown && !o[VOWN_ENTRY].shown &&
		 (vown_vrrpd_known(u) || !VOWN_RULE(LEAVES_WHEN_VRRPD_KNOWS)))
		d->leaves = true;
	if (!VOWN_RULE(LEAVES_BEHIND_THE_RUN) && goal == VOWN_LEAVES)
		d->leaves = true;
	switch (goal) {
	case VOWN_SERVES:
		vown_drive_open(u, d, vown_addrs(vown_user(u, d), d), out);
		return;
	case VOWN_STANDBY:
		vown_drive_closed(u, d, true, out);
		return;
	case VOWN_CLOSED:
		break;
	case VOWN_LEAVES:
		if (!d->leaves)
			break;
		vown_drive_leaves(u, d, out);
		if (vown_nothing_left(d))
			d->used = false;
		return;
	}
	vown_drive_closed(u, d, false, out);
}

/* ---- the events ---- */

static void vown_link(struct vown *u, const struct vown_ev *ev)
{
	struct vown_dev *d = NULL, *had = NULL, *last;
	bool named = false;

	for (unsigned int i = 0; i < u->n_dev; i++) {
		struct vown_dev *o = &u->dev[i];

		if (!o->used || o->surplus || o->ifindex != ev->ifindex)
			continue;
		if (vown_mac_same(&o->mac, &ev->mac))
			d = o;
		else if (o->there || vown_strays(o))
			had = o;
		else if (ev->there)
			o->ifindex = 0;
	}
	/* a run ends with its device, also when the next one is the same by its key */
	for (unsigned int e = 0; e < u->n_elect; e++) {
		struct vown_elect *el = &u->elect[e];

		for (unsigned int l = 0; el->used && l < el->want.n; l++) {
			if (vown_mac_same(&el->want.leg[l].mac, &ev->mac)) {
				named = named || el->want.on;
				if (ev->there)
					el->want.leg[l].ifindex = ev->ifindex;
				else if (el->want.leg[l].ifindex == ev->ifindex)
					el->want.leg[l].ifindex = 0;
			} else if (el->want.leg[l].ifindex == ev->ifindex)
				el->want.leg[l].ifindex = 0;
		}
		for (unsigned int l = 0; el->used && el->run && l < el->runs.n; l++)
			if (el->runs.leg[l].ifindex == ev->ifindex && VOWN_RULE(IDENTITY))
				el->end = true;
	}
	if (!ev->there) {
		if (d) {
			d->there = d->made = d->leaves = false;
			/* an answer that is in can be the next device's already */
			for (unsigned int o = VOWN_HOLD; o <= VOWN_ADDR; o++)
				if (d->obj[o].shown || d->obj[o].asked != VOWN_NONE)
					vown_unknown(&d->obj[o]);
			vown_unknown(&d->obj[VOWN_LINK]);
			d->obj[VOWN_HOLD].no = d->obj[VOWN_ADDR].no = d->obj[VOWN_LINK].no =
				VOWN_NONE;
		}
		return;
	}
	last = vown_dev_of(u, &ev->mac);
	if (!d) {
		/* nobody's, unless what zebra has asked for or put there can be on it */
		if (!named && !had && !last && ev->type != VOWN_EV_FOUND)
			return;
		d = vown_dev_new(u, ev->ifindex, &ev->mac);
	}
	d->there = true;
	d->made = ev->made;
	d->vrf = ev->vrf;
	d->leaves = false;
	vown_unknown(&d->obj[VOWN_HOLD]);
	vown_unknown(&d->obj[VOWN_ADDR]);
	/* the device had another MAC: what it holds and what is asked of it stay with it */
	if (had) {
		for (unsigned int o = VOWN_HOLD; o <= VOWN_ADDR; o++) {
			if (had->obj[o].asked != VOWN_NONE)
				d->obj[o] = had->obj[o];
			vown_unknown(&d->obj[o]);
			had->obj[o] = (struct vown_known){ 0, VOWN_NONE, VOWN_NONE, false };
		}
		had->there = had->leaves = false;
		had->ifindex = 0;
	}
	/* the MAC had another device: entry and filter stay with the MAC */
	if (last && last != d && !last->there) {
		for (unsigned int o = VOWN_ENTRY; o <= VOWN_LINK; o++) {
			d->obj[o] = last->obj[o];
			last->obj[o] = (struct vown_known){ 0, VOWN_NONE, VOWN_NONE, false };
		}
		if (!vown_strays(last))
			last->used = false;
	}
	vown_unknown(&d->obj[VOWN_LINK]);
	d->obj[VOWN_LINK].no = VOWN_NONE;
}

/* What was asked of it before has its own record, as that of a device that is gone */
static void vown_surplus(struct vown *u, const struct vown_ev *ev)
{
	struct vown_dev *d = NULL;

	for (unsigned int i = 0; i < u->n_dev && !d; i++)
		if (u->dev[i].used && u->dev[i].surplus && u->dev[i].ifindex == ev->ifindex)
			d = &u->dev[i];
	if (ev->type == VOWN_EV_SURPLUS && !d && VOWN_RULE(SURPLUS_GOES)) {
		d = vown_dev_new(u, ev->ifindex, &ev->mac);
		d->there = d->made = d->surplus = true;
	} else if (ev->type == VOWN_EV_LINK && d)
		d->there = false;
}

/* A record of the zebra before. One of a device that is gone knows nothing that another has */
static void vown_found(struct vown *u, const struct vown_ev *ev)
{
	bool device = !ev->ifindex, mac = false;
	struct vown_dev *d;

	if (ev->there) {
		vown_link(u, ev);
		return;
	}
	for (unsigned int i = 0; i < u->n_dev; i++) {
		device = device || (u->dev[i].used && u->dev[i].ifindex == ev->ifindex);
		mac = mac || (u->dev[i].used && !u->dev[i].surplus &&
			      vown_mac_same(&u->dev[i].mac, &ev->mac));
	}
	d = vown_dev_new(u, ev->ifindex, &ev->mac);
	if (device)
		d->obj[VOWN_HOLD].shown = d->obj[VOWN_ADDR].shown = 0;
	if (mac)
		d->obj[VOWN_ENTRY].shown = d->obj[VOWN_FILTER].shown = 0;
}

/* The record that obj of the event is about */
static struct vown_dev *vown_ev_dev(const struct vown *u, const struct vown_ev *ev, bool asked)
{
	for (unsigned int i = 0; i < u->n_dev; i++) {
		struct vown_dev *d = &u->dev[i];

		if (!d->used || d->surplus != ev->surplus ||
		    (asked && d->obj[ev->obj].asked == VOWN_NONE))
			continue;
		if (ev->obj <= VOWN_ADDR
			    ? d->ifindex == ev->ifindex &&
				      (asked ? vown_mac_same(&d->mac, &ev->mac) : d->there)
			    : vown_mac_same(&d->mac, &ev->mac) &&
				      (!ev->surplus || d->ifindex == ev->ifindex) &&
				      (asked || !vown_replaced(u, d)))
			return d;
	}
	return NULL;
}

static void vown_answer(struct vown *u, const struct vown_ev *ev)
{
	struct vown_dev *d = vown_ev_dev(u, ev, true);
	struct vown_known *k;
	uint32_t asked;

	if (!d)
		return;
	k = &d->obj[ev->obj];
	asked = k->asked;
	k->asked = VOWN_NONE;
	if (!d->there && ev->obj <= VOWN_ADDR) {
		k->crossed = false;
		k->shown = ev->ok && VOWN_RULE(STRAYS) ? asked : 0;
		return;
	}
	if (k->crossed && VOWN_RULE(CROSSED)) {
		k->crossed = false;
		k->shown = VOWN_NONE;
		return;
	}
	k->crossed = false;
	if (ev->obj == VOWN_FILTER)
		d->stuck = !asked && !ev->ok;
	if (ev->ok) {
		k->shown = asked;
		k->no = VOWN_NONE;
		return;
	}
	k->no = asked;
}

static void vown_news(struct vown *u, const struct vown_ev *ev)
{
	struct vown_dev *d = vown_ev_dev(u, ev, false);

	if (d)
		vown_unknown(&d->obj[ev->obj]);
}

static void vown_want(struct vown *u, const struct vown_ev *ev)
{
	u->config = true;
	for (unsigned int e = 0; e < u->n_elect; e++) {
		if (!u->elect[e].used && !ev->want[e].on)
			continue;
		u->elect[e].used = true;
		u->elect[e].want = ev->want[e];
		for (unsigned int l = 0; ev->want[e].on && l < ev->want[e].n; l++) {
			const struct ethaddr *mac = &ev->want[e].leg[l].mac;
			const struct vown_dev *d = vown_dev_of(u, mac);
			uint32_t ifindex = ev->want[e].leg[l].ifindex;

			if ((!d || (ifindex && !d->there)) && (ifindex || ev->want[e].make)) {
				const struct vown_ev there = {
					.type = VOWN_EV_LINK,
					.ifindex = ifindex,
					.mac = *mac,
					.there = true,
				};

				if (ifindex)
					vown_link(u, &there);
				else {
					struct vown_dev *new = vown_dev_new(u, 0, mac);

					new->obj[VOWN_HOLD].shown = new->obj[VOWN_ADDR].shown = 0;
				}
			}
		}
	}
}

static void vown_runs(struct vown *u, const struct vown_ev *ev)
{
	struct vown_elect *e = &u->elect[ev->elect];

	if (!VOWN_RULE(INVENTORY))
		return;
	e->used = true;
	e->run = ev->run;
	e->runs = *ev->want;
	e->role = ev->role;
	e->open_told = e->back_told = e->end_told = e->broken = false;
	e->end = true;
	u->run_last = MAX(u->run_last, ev->run);
}

static void vown_take(struct vown *u, const struct vown_ev *ev)
{
	struct vown_elect *e = ev->elect < u->n_elect ? &u->elect[ev->elect] : NULL;

	switch (ev->type) {
	case VOWN_EV_LINK:
		if (ev->surplus)
			vown_surplus(u, ev);
		else
			vown_link(u, ev);
		break;
	case VOWN_EV_SURPLUS:
		vown_surplus(u, ev);
		break;
	case VOWN_EV_NEWS:
		vown_news(u, ev);
		break;
	case VOWN_EV_ANSWER:
		vown_answer(u, ev);
		break;
	case VOWN_EV_WANT:
		vown_want(u, ev);
		break;
	case VOWN_EV_FOUND:
		vown_found(u, ev);
		break;
	case VOWN_EV_RETRY:
		for (unsigned int i = 0; i < u->n_dev; i++)
			for (unsigned int o = 0; o < VOWN_OBJS; o++)
				u->dev[i].obj[o].no = VOWN_NONE;
		for (unsigned int i = 0; i < u->n_elect; i++)
			u->elect[i].broken = false;
		break;
	case VOWN_EV_ENDS:
		u->ends = true;
		break;
	case VOWN_EV_LATE:
		break;
	case VOWN_EV_RUNS:
		vown_runs(u, ev);
		break;
	case VOWN_EV_ABSENT:
		u->absent = !u->session;
		break;
	case VOWN_EV_SESSION:
		u->session = true;
		u->absent = false;
		u->vrrpd_ends = false;
		break;
	case VOWN_EV_LOST:
		u->session = u->vrrpd_ends = false;
		for (unsigned int i = 0; i < u->n_elect; i++)
			vown_elect_idle(&u->elect[i]);
		break;
	case VOWN_EV_ROLE:
		if (!e->run || e->run != ev->run)
			break;
		e->open_told = e->back_told = false;
		e->role = ev->role;
		break;
	case VOWN_EV_ENDED:
		if (e->run && e->run == ev->run)
			vown_elect_idle(e);
		break;
	case VOWN_EV_VRRPD_ENDS:
		u->vrrpd_ends = true;
		break;
	case VOWN_EV_SILENT:
		if (e->run)
			e->end = true;
		break;
	}
}

/* ---- the step ---- */

static struct vown_act *vown_word(struct vown *u, struct vown_elect *e, enum vown_act_type type,
				  struct vown_out *out)
{
	struct vown_act *act = vown_say(out, type);

	act->elect = e - u->elect;
	act->run = e->run;
	return act;
}

static void vown_words(struct vown *u, struct vown_elect *e, struct vown_out *out)
{
	bool goes_on = vown_goes_on(u, e);
	enum vown_shut shut;

	if (goes_on && e->role == VOWN_MASTER && !e->broken && !e->back_told) {
		if (!e->open_told && vown_run_open(u, e)) {
			(void)vown_word(u, e, VOWN_ACT_OPEN, out);
			e->open_told = true;
		}
		return;
	}
	if (goes_on ? !e->open_told || e->role != VOWN_MASTER : e->end_told)
		return;
	shut = vown_run_shut(u, e);
	if (shut == VOWN_IS_OPEN)
		return;
	vown_word(u, e,
		  shut == VOWN_IS_HELD || !VOWN_RULE(SHUT_IS_SILENT) ? VOWN_ACT_HELD
								     : VOWN_ACT_SHUT,
		  out)
		->ends = !goes_on;
	e->open_told = false;
	e->back_told = goes_on;
	e->end_told = !goes_on;
}

/* zebra has made it or has just asked for it, and it goes as soon as it can */
static bool vown_to_delete(const struct vown *u, const struct vown_dev *d)
{
	return u->config && !vown_wanted(u, d) &&
	       (d->there ? d->made && vown_vrrpd_known(u) : d->obj[VOWN_LINK].shown == 1);
}

/* Whether zebra may end: vrrpd runs nothing any longer, and each device is closed */
static bool vown_ended(const struct vown *u, bool *closed)
{
	bool rest = true;

	*closed = true;
	for (unsigned int i = 0; i < u->n_dev; i++) {
		const struct vown_dev *d = &u->dev[i];

		if (!d->used)
			continue;
		/* one that is to be deleted is there until the kernel has told of its end */
		if (d->surplus)
			*closed = *closed && (!d->there || !VOWN_RULE(SURPLUS_IS_TOLD));
		else
			*closed = *closed && vown_shut(d) != VOWN_IS_OPEN &&
				  !(vown_to_delete(u, d) && VOWN_RULE(UNWANTED_IS_TOLD));
		rest = rest && !vown_asks(d);
	}
	for (unsigned int e = 0; e < u->n_elect; e++)
		rest = rest && !u->elect[e].run;
	return *closed && rest;
}

unsigned int vown_step(struct vown *u, const struct vown_ev *ev, struct vown_act *acts)
{
	struct vown_out out = { .acts = acts };
	bool closed, ended;

	vown_take(u, ev);
	for (unsigned int i = 0; i < u->n_elect; i++) {
		struct vown_elect *e = &u->elect[i];

		if (!e->used)
			continue;
		if (!e->run && vown_can_run(u, e)) {
			vown_elect_idle(e);
			e->runs = e->want;
			e->run = ++u->run_last;
			(void)vown_word(u, e, VOWN_ACT_RUN, &out);
		} else if (e->run && vown_goes_on(u, e)) {
			bool soft = e->runs.soft != e->want.soft;

			e->runs = e->want;
			if (soft)
				(void)vown_word(u, e, VOWN_ACT_RUN, &out);
		}
	}
	if (VOWN_RULE(ALL_OR_NONE))
		vown_check_broken(u);
	/* before the configuration is in, what an earlier zebra left is closed too */
	for (unsigned int i = 0; i < u->n_dev; i++)
		if (u->dev[i].used && (u->config || VOWN_RULE(START_CLOSES)))
			vown_drive(u, &u->dev[i], &out);
	/* before vrrpd's session a word is lost, and it would count as said */
	for (unsigned int i = 0; i < u->n_elect; i++)
		if (u->elect[i].used && u->elect[i].run &&
		    (u->session || !VOWN_RULE(WORDS_ARE_HEARD)))
			vown_words(u, &u->elect[i], &out);
	if (!u->ends)
		return out.n;
	ended = vown_ended(u, &closed);
	if (ended || ev->type == VOWN_EV_LATE || !VOWN_RULE(END_WAITS))
		vown_say(&out, VOWN_ACT_END)->ok = closed;
	return out.n;
}

enum vown_obj vown_refused(const struct vown_dev *dev)
{
	for (unsigned int o = 0; o < VOWN_OBJS; o++)
		if (dev->used && dev->obj[o].no != VOWN_NONE && VOWN_RULE(REFUSAL_IS_SHOWN))
			return o;
	return VOWN_OBJS;
}

bool vown_waits(const struct vown *u)
{
	for (unsigned int i = 0; i < u->n_elect; i++)
		if (u->elect[i].used && u->elect[i].broken)
			return true;
	for (unsigned int i = 0; i < u->n_dev; i++)
		if (u->dev[i].used && vown_refused(&u->dev[i]) != VOWN_OBJS)
			return true;
	return false;
}
