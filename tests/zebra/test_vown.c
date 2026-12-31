// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The owner of the devices with a virtual router's MAC, in a world that answers late,
 * refuses, loses devices, and stops and kills daemons. Every order of events is walked
 * within a bound that each walk names, and the promises are checked in each state.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <getopt.h>
#include <inttypes.h>
#include <stdbool.h>
#include <string.h>

#include "lib/printfrr.h"

/* The rule that the walk leaves out. NULL: none */
static const char *fault;

static inline bool rule_holds(const char *name)
{
	return !fault || strcmp(fault, name);
}
#define VOWN_RULE(name) rule_holds(#name)

/* the step itself, with a rule left out or none */
#include "zebra/zebra_vown.c"

/*
 * ---- the world ----
 *
 * Where its rules are from. The kernel, tried with a macvlan on an SVI of a bridge:
 *  - A device that is deleted and made again with its ifindex and MAC comes without
 *    protodown and without addresses, and is told of as gone and come.
 *  - A device that gets another MAC keeps its protodown and its addresses.
 *  - A held macvlan gets its carrier again when its parent goes down and up, with its
 *    protodown still on.
 *  - IFLA_PROTO_DOWN in the request that makes a device does nothing, and is not refused.
 *    A device that is held before it is set up has no carrier.
 *  - The filter on the parent and the bridge's entry stay when the macvlan goes.
 *  - What is sent out of a held device is lost without an error. What is sent out of the
 *    parent with the virtual MAC arrives.
 *  - An address and a filter are the kernel's to refuse at any time, see zsvc_kobj_result().
 * vrrpd: vrrp_startup(), vrrp_adver_timer_expire(), vrrp_master_down_timer_expire(),
 *    vrrp_recv_advertisement() and vrrp_shutdown(). It keeps its routers without zebra.
 * The dataplane: it answers each request that it was given, in any order between objects.
 * zebra's sessions: words arrive in order, and the end of a session behind them.
 * The stop script: all_stop() of tools/frrcommon.sh.in tells all daemons at once.
 */

#define ELECTS 2
#define RECS   6
#define SLOTS  2 /* ifindexes and MACs, both numbered from 1 */
#define WORDS  8
#define LINKS  4

enum proc {
	DEAD, /* killed, or it crashed */
	RUNS,
	HANGS,
	STOPPED, /* it was told to end */
};

enum {
	PHASE_NONE,
	PHASE_OUT, /* the kernel has not carried it out */
	PHASE_OK,  /* the answer is on its way */
	PHASE_REFUSED,
};

struct req {
	uint32_t phase, value, slot;
	uint32_t vrf; /* where a device is to be made */
};

struct word {
	uint32_t type, elect, run, role, ends;
};

struct world {
	/* the kernel. A device that is not up is as one that is held */
	struct {
		uint32_t mac; /* 0: no such device */
		uint32_t made, held, addr;
		uint32_t vrf;
		/* the step has been told that another one is the one with the MAC */
		uint32_t surplus, deletes; /* deletes: the phase of that request */
		uint32_t news_hold, news_addr;
		uint32_t seen; /* the MAC it has for zebra */
		/* a request was on its way when it went, and can have come to the next one */
		uint32_t strays;
		/* held and in no file: that one could not be written */
		uint32_t bare_hold;
		/* it is the one that zebra's record of the ifindex is about, by its name */
		uint32_t named;
		/*
		 * A request for the one before hit it, and zebra went before it was told of the
		 * change: nothing says whose that is
		 */
		uint32_t hit;
	} dev[SLOTS + 1];
	struct {
		uint32_t entry, filter, news_entry, news_filter;
	} mac[SLOTS + 1];
	struct req req[SLOTS + 1][VOWN_OBJS];
	/* what zebra has not read yet of devices that came or went, in the order of the socket */
	uint32_t n_link;
	struct {
		uint32_t dev, mac, there, made, vrf;
	} link[LINKS];

	/* zebra */
	uint32_t zebra; /* enum proc */
	struct vown own;
	struct vown_elect elect[ELECTS];
	struct vown_dev rec[RECS]; /* of a zebra that is not there: its file */
	uint32_t commit;	   /* what is configured, an index of the walk's commits */
	/* the run directory takes nothing, and the file is what it was when that began */
	uint32_t full;
	struct on_disk {
		uint32_t used, ifindex, mac, made;
		uint32_t addrs; /* a bit for each list */
		uint32_t entry, filter;
	} disk[RECS];

	/* vrrpd */
	uint32_t vrrpd, told_to_end;
	uint32_t session;      /* it is connected */
	uint32_t eof_z, eof_v; /* the end of the session is on its way to zebra, to vrrpd */
	struct {
		uint32_t run, role, on_air;
		struct vown_want has;
	} router[ELECTS];
	uint32_t n_v, n_z;
	struct word to_v[WORDS], to_z[WORDS];

	uint32_t other[SLOTS]; /* the other node's router of a group is master */
	uint32_t script;       /* the stop script of all of FRR runs */
	uint32_t lost;	       /* the file is: nobody can know of all that was there */

	/* what may still happen */
	uint32_t commits, faults, makes;
};

enum refusals {
	REFUSE_NONE,
	REFUSE_ONCE, /* any request, for one of the faults */
	/* one kind, for ever */
	REFUSE_HOLD,
	REFUSE_RELEASE,
	REFUSE_ADDR_IN,
	REFUSE_ADDR_OUT,
	REFUSE_ENTRY_IN,
	REFUSE_ENTRY_OUT,
	REFUSE_FILTER_IN,
	REFUSE_FILTER_OUT,
	REFUSE_MAKE,
	REFUSE_DELETE,
};

/* what a fault can be */
#define F_DEVICE 0x01  /* deleted, made again with the same or another ifindex */
#define F_MAC	 0x02  /* another MAC */
#define F_HAND	 0x04  /* an address, the filter or the entry is taken off */
#define F_FLAP	 0x08  /* the parent goes down and up: a held device has its carrier again */
#define F_KILL	 0x10  /* a daemon is killed, and comes back */
#define F_HANG	 0x20  /* vrrpd hangs, and goes on */
#define F_STOP	 0x40  /* a daemon or all of FRR is stopped, and started */
#define F_FILE	 0x80  /* zebra is killed and its file is lost */
#define F_FULL	 0x100 /* the run directory takes nothing any more */
#define F_VRF	 0x200 /* a device that zebra made is put into another VRF */
/* the operator's device with the MAC of one that zebra made, and that is not up, comes up */
#define F_TWIN 0x400

struct commit {
	const char *name;
	struct vown_want want[ELECTS];
};

struct walk {
	const char *name;
	bool at_rest;		    /* it begins with commit 1, come to rest */
	unsigned int n_commit, few; /* few: of the short run, where it is not all */
	const struct commit *commit[8];
	uint32_t commits, faults, kinds;
	uint32_t few_kinds;		  /* of the short run, where it is not all */
	uint32_t all_commits, all_faults; /* the bound of the long run, where it is another one */
	enum refusals refuse;
	bool alone;    /* there is no other node */
	bool single;   /* the operator has one device, not one for each MAC */
	bool empty;    /* the operator has no device */
	uint32_t both; /* the MACs are of one group each */
	bool vrfs;     /* there are two: else no state has a bit for them */
	bool twins;    /* the same for a device of the operator's beside one of zebra's */
};

#define MAC(n)                                                                                    \
	{                                                                                         \
		{                                                                                 \
			0, 0, 0x5e, 0, 1, n                                                       \
		}                                                                                 \
	}
#define SET(m, a, s)                                                                              \
	{ .on = true, .able = true, .vrid = 1, .n = 1, .leg = { { MAC(m), a, 0 } }, .soft = s }
#define GROUP(m, a, v)                                                                            \
	{                                                                                         \
		.on = true, .able = true, .make = true, .vrid = v, .n = 1,                        \
		.leg = { { MAC(m), a, 0 } }                                                       \
	}

/* soft 1: the other node's priority is higher */
static const struct commit c_none = { "nothing" };
static const struct commit c_set = { "a gateway", { SET(1, 1, 0) } };
static const struct commit c_addr = { "another address", { SET(1, 2, 0) } };
static const struct commit c_mac = { "another MAC", { SET(2, 1, 0) } };
static const struct commit c_low = { "a lower priority", { SET(1, 1, 1) } };
static const struct commit c_unable = {
	"the parent has no source address",
	{ { .on = true, .vrid = 1, .n = 1, .leg = { { MAC(1), 1, 0 } } } }
};
static const struct commit c_standby = { "standby forwarding, a lower priority",
					 { { .on = true,
					     .able = true,
					     .vrid = 1,
					     .n = 1,
					     .leg = { { MAC(1), 1, 0, .standby = true } },
					     .soft = 1 } } };
static const struct commit c_group = { "a group in its place", { {}, GROUP(1, 1, 1) } };
static const struct commit c_moved = { "the group's parent is in another VRF",
				       { {},
					 { .on = true,
					   .able = true,
					   .make = true,
					   .vrid = 1,
					   .n = 1,
					   .vrf = 1,
					   .leg = { { MAC(1), 1, 0 } } } } };
static const struct commit c_groups = { "two groups", { GROUP(1, 1, 1), GROUP(2, 1, 2) } };
static const struct commit c_families = { "a group for each family, with one number",
					  { GROUP(1, 1, 1),
					    { .on = true,
					      .able = true,
					      .make = true,
					      .ipv6 = true,
					      .vrid = 1,
					      .n = 1,
					      .leg = { { MAC(2), 1, 0 } } } } };
static const struct commit c_swap = { "the groups change their numbers",
				      { GROUP(1, 1, 2), GROUP(2, 1, 1) } };
static const struct commit c_both = { "IPv4 over IPv6",
				      { { .on = true,
					  .able = true,
					  .make = true,
					  .vrid = 1,
					  .n = 2,
					  .leg = { { MAC(1), 1, 0 }, { MAC(2), 1, 0 } } } } };
static const struct commit c_both_set = { "a gateway, IPv4 over IPv6",
					  { { .on = true,
					      .able = true,
					      .vrid = 1,
					      .n = 2,
					      .leg = { { MAC(1), 1, 0 }, { MAC(2), 1, 0 } } } } };

static const struct commit c_one_standby = {
	"IPv4 over IPv6, standby forwarding for one MAC, a lower priority",
	{ { .on = true,
	    .able = true,
	    .vrid = 1,
	    .n = 2,
	    .leg = { { MAC(1), 1, 0, .standby = true }, { MAC(2), 1, 0 } },
	    .soft = 1 } }
};
static const struct commit c_bare = {
	"IPv4 over IPv6, and no IPv6 address",
	{ { .on = true,
	    .able = true,
	    .vrid = 1,
	    .n = 2,
	    .leg = { { MAC(1), 1, 0 }, { MAC(2), 2, 0, .bare = true } } } }
};

static const struct walk *walk;
static bool today, long_run;

/* ---- a state in few bits ---- */

/* whole words, by which the hash goes */
#define PACKED 56

struct bits {
	uint8_t b[PACKED + 1];
	unsigned int at;
	bool out;
};

/* width is at most 4 and at most two bytes are touched */
static void field(struct bits *s, uint32_t *v, unsigned int width)
{
	uint32_t top = (1u << width) - 1, x = *v == VOWN_NONE ? top : *v;
	uint8_t *at = &s->b[s->at / 8];
	unsigned int shift = s->at % 8;

	s->at += width;
	assert(s->at <= PACKED * 8);
	if (s->out) {
		*v = ((uint32_t)at[0] | (uint32_t)at[1] << 8) >> shift & top;
		return;
	}
	assert(x <= top);
	at[0] |= x << shift;
	at[1] |= x << shift >> 8;
}

#define FIELD(s, v, w)                                                                            \
	do {                                                                                      \
		uint32_t _v = (v);                                                                \
		field(s, &_v, w);                                                                 \
		(v) = _v;                                                                         \
	} while (0)

static void field_known(struct bits *s, uint32_t *v)
{
	uint32_t x = *v == VOWN_NONE ? 3 : *v;

	field(s, &x, 2);
	*v = x == 3 ? VOWN_NONE : x;
}

static void pack_mac(struct bits *s, struct ethaddr *mac)
{
	FIELD(s, mac->octet[5], 2);
	if (s->out && mac->octet[5]) {
		mac->octet[2] = 0x5e;
		mac->octet[4] = 1;
	}
}

static void pack_want(struct bits *s, struct vown_want *w)
{
	FIELD(s, w->on, 1);
	if (!w->on)
		return;
	FIELD(s, w->able, 1);
	FIELD(s, w->make, 1);
	FIELD(s, w->ipv6, 1);
	FIELD(s, w->vrid, 2);
	FIELD(s, w->n, 2);
	FIELD(s, w->soft, 1);
	if (walk->vrfs)
		FIELD(s, w->vrf, 1);
	for (unsigned int l = 0; l < w->n; l++) {
		pack_mac(s, &w->leg[l].mac);
		FIELD(s, w->leg[l].addrs, 2);
		FIELD(s, w->leg[l].ifindex, 2);
		FIELD(s, w->leg[l].standby, 1);
		FIELD(s, w->leg[l].bare, 1);
	}
}

static void pack_words(struct bits *s, struct word *w, uint32_t *n)
{
	FIELD(s, *n, 4);
	for (unsigned int i = 0; i < *n; i++) {
		FIELD(s, w[i].type, 4);
		FIELD(s, w[i].elect, 1);
		FIELD(s, w[i].run, 4);
		FIELD(s, w[i].role, 2);
		FIELD(s, w[i].ends, 1);
	}
}

static void pack(struct bits *s, struct world *w)
{
	for (unsigned int i = 1; i <= SLOTS; i++) {
		FIELD(s, w->dev[i].mac, 2);
		FIELD(s, w->dev[i].made, 1);
		FIELD(s, w->dev[i].held, 1);
		FIELD(s, w->dev[i].addr, 2);
		FIELD(s, w->dev[i].news_hold, 1);
		FIELD(s, w->dev[i].news_addr, 1);
		FIELD(s, w->dev[i].seen, 2);
		FIELD(s, w->dev[i].strays, 1);
		FIELD(s, w->dev[i].bare_hold, 1);
		FIELD(s, w->dev[i].named, 1);
		FIELD(s, w->dev[i].hit, 1);
		if (walk->vrfs)
			FIELD(s, w->dev[i].vrf, 1);
		if (walk->twins) {
			FIELD(s, w->dev[i].surplus, 1);
			FIELD(s, w->dev[i].deletes, 2);
		}
		FIELD(s, w->mac[i].entry, 1);
		FIELD(s, w->mac[i].filter, 1);
		FIELD(s, w->mac[i].news_entry, 1);
		FIELD(s, w->mac[i].news_filter, 1);
		for (unsigned int o = 0; o < VOWN_OBJS; o++) {
			FIELD(s, w->req[i][o].phase, 2);
			if (!w->req[i][o].phase)
				continue;
			FIELD(s, w->req[i][o].value, 2);
			FIELD(s, w->req[i][o].slot, 2);
			if (walk->vrfs && o == VOWN_LINK)
				FIELD(s, w->req[i][o].vrf, 1);
		}
	}
	FIELD(s, w->n_link, 3);
	for (unsigned int l = 0; l < w->n_link; l++) {
		FIELD(s, w->link[l].dev, 2);
		FIELD(s, w->link[l].mac, 2);
		FIELD(s, w->link[l].there, 1);
		FIELD(s, w->link[l].made, 1);
		if (walk->vrfs)
			FIELD(s, w->link[l].vrf, 1);
	}
	FIELD(s, w->zebra, 2);
	FIELD(s, w->own.config, 1);
	FIELD(s, w->own.session, 1);
	FIELD(s, w->own.vrrpd_ends, 1);
	FIELD(s, w->own.absent, 1);
	FIELD(s, w->own.ends, 1);
	FIELD(s, w->own.run_last, 4);
	FIELD(s, w->commit, 3);
	FIELD(s, w->full, 1);
	for (unsigned int i = 0; w->full && i < RECS; i++) {
		FIELD(s, w->disk[i].used, 1);
		if (!w->disk[i].used)
			break;
		FIELD(s, w->disk[i].ifindex, 2);
		FIELD(s, w->disk[i].mac, 2);
		FIELD(s, w->disk[i].made, 1);
		FIELD(s, w->disk[i].addrs, 4);
		FIELD(s, w->disk[i].entry, 1);
		FIELD(s, w->disk[i].filter, 1);
	}
	for (unsigned int e = 0; e < ELECTS; e++) {
		struct vown_elect *x = &w->elect[e];

		FIELD(s, x->used, 1);
		if (!x->used)
			continue;
		pack_want(s, &x->want);
		FIELD(s, x->run, 4);
		if (!x->run)
			continue;
		pack_want(s, &x->runs);
		FIELD(s, x->role, 2);
		FIELD(s, x->open_told, 1);
		FIELD(s, x->back_told, 1);
		FIELD(s, x->end_told, 1);
		FIELD(s, x->end, 1);
		FIELD(s, x->broken, 1);
	}
	for (unsigned int i = 0; i < RECS; i++) {
		struct vown_dev *d = &w->rec[i];

		FIELD(s, d->used, 1);
		if (!d->used)
			break;
		FIELD(s, d->ifindex, 2);
		pack_mac(s, &d->mac);
		FIELD(s, d->there, 1);
		FIELD(s, d->made, 1);
		if (walk->vrfs)
			FIELD(s, d->vrf, 1);
		if (walk->twins)
			FIELD(s, d->surplus, 1);
		FIELD(s, d->leaves, 1);
		FIELD(s, d->stuck, 1);
		for (unsigned int o = 0; o < VOWN_OBJS; o++) {
			field_known(s, &d->obj[o].shown);
			field_known(s, &d->obj[o].asked);
			field_known(s, &d->obj[o].no);
			FIELD(s, d->obj[o].crossed, 1);
		}
	}
	FIELD(s, w->vrrpd, 2);
	FIELD(s, w->told_to_end, 1);
	FIELD(s, w->session, 1);
	FIELD(s, w->eof_z, 1);
	FIELD(s, w->eof_v, 1);
	for (unsigned int e = 0; e < ELECTS; e++) {
		FIELD(s, w->router[e].run, 4);
		if (!w->router[e].run)
			continue;
		FIELD(s, w->router[e].role, 2);
		FIELD(s, w->router[e].on_air, 1);
		pack_want(s, &w->router[e].has);
	}
	pack_words(s, w->to_v, &w->n_v);
	pack_words(s, w->to_z, &w->n_z);
	for (unsigned int b = 0; b < SLOTS; b++)
		FIELD(s, w->other[b], 1);
	FIELD(s, w->script, 1);
	FIELD(s, w->lost, 1);
	FIELD(s, w->commits, 3);
	FIELD(s, w->faults, 3);
	FIELD(s, w->makes, 2);
}

/* ---- one name for states that differ in numbers alone ---- */

/* The numbers of runs keep their order and lose their gaps */
static void renumber(struct world *w)
{
	uint32_t *all[2 * ELECTS + 2 * WORDS + 1], seen = 0;
	unsigned int n = 0;

	for (unsigned int e = 0; e < ELECTS; e++) {
		all[n++] = &w->elect[e].run;
		all[n++] = &w->router[e].run;
	}
	for (unsigned int i = 0; i < w->n_v; i++)
		all[n++] = &w->to_v[i].run;
	for (unsigned int i = 0; i < w->n_z; i++)
		all[n++] = &w->to_z[i].run;
	for (unsigned int i = 0; i < n; i++) {
		assert(*all[i] < 32);
		seen |= *all[i] ? 1u << (*all[i] - 1) : 0;
	}
	/* how many there are up to each one */
	for (unsigned int i = 0; i < n; i++)
		*all[i] = *all[i] ? __builtin_popcount(seen & (UINT32_MAX >> (32 - *all[i]))) : 0;
	w->own.run_last = __builtin_popcount(seen);
}

static int rec_cmp(const void *a, const void *b)
{
	const struct vown_dev *x = a, *y = b;

	if (x->used != y->used)
		return y->used - x->used;
	if (x->mac.octet[5] != y->mac.octet[5])
		return x->mac.octet[5] - y->mac.octet[5];
	if (x->surplus != y->surplus)
		return x->surplus - y->surplus;
	return (int)x->ifindex - (int)y->ifindex;
}

/* ---- the promises ---- */

static const char *const P_TWO = "two nodes answer for one address";
static const char *const P_SILENT = "a master advertises and does not serve";
static const char *const P_GOODBYE = "a goodbye while the device is open";
static const char *const P_END = "a daemon ends and its device is open";
static const char *const P_HALF = "an open device lacks an address, its entry or the way in";
static const char *const P_NOBODY = "something of zebra's in the kernel that nobody owns";
static const char *const P_REST = "it comes to rest with something else than what is wanted";
static const char *const P_ROUND = "it never comes to rest";
static const char *const P_SHOWN = "a refusal that nobody is shown";
static const char *const P_DRAWS = "the bridge hands over frames that nobody routes";
static const char *const P_FILE = "something is in the kernel that no file names";
static const char *const P_FOREIGN = "zebra deletes a device that it did not make";
static const char *const P_LOST = "a word is said that nobody hears";
static const char *const P_CRASH = "vrrpd crashes";
static const char *const P_TWICE = "two elections have one device, or vrrpd one election twice";
static const char *const P_SAYS =
	"zebra says that all is closed, and a device that it was to delete is there";

static const char *const P_LATE = "zebra waits at its end for a device that it does not delete";

static const char *red;	    /* the first promise that the event at hand broke */
static const char *expects; /* only this one is looked for. NULL: all */

/* states with two that answer, from the death of zebra to its start */
static uint32_t excused;

static void breaks(const char *promise)
{
	if (!red && (!expects || expects == promise))
		red = promise;
}

/* Of two the operator's: that one is up, and the kernel lets one be */
static uint32_t dev_with(const struct world *w, uint32_t mac)
{
	uint32_t found = 0;

	for (uint32_t i = 1; mac && i <= SLOTS; i++)
		if (w->dev[i].mac == mac && (!found || !w->dev[i].made))
			found = i;
	return found;
}

/* The device that zebra made, of a record of its file: by the ifindex, or one that none names */
static uint32_t own_of(const struct world *w, const struct vown_dev *file, unsigned int of)
{
	const uint32_t mac = file[of].mac.octet[5];

	if (!file[of].made)
		return 0;
	if (w->dev[file[of].ifindex].mac)
		return w->dev[file[of].ifindex].mac == mac ? file[of].ifindex : 0;
	for (uint32_t i = 1; i <= SLOTS; i++) {
		bool named = false;

		for (unsigned int r = 0; r < RECS; r++)
			named = named || (file[r].used && file[r].ifindex == i);
		if (w->dev[i].mac == mac && w->dev[i].made && !named)
			return i;
	}
	return 0;
}

static bool not_up(const struct world *w, uint32_t i)
{
	return w->dev[i].mac && dev_with(w, w->dev[i].mac) != i;
}

static bool unread(const struct world *w, uint32_t i)
{
	for (unsigned int l = 0; l < w->n_link; l++)
		if (w->link[l].dev == i)
			return true;
	return false;
}

/* The kernel of this node answers for an address with the MAC */
static bool answers(const struct world *w, uint32_t mac)
{
	uint32_t i = dev_with(w, mac);

	return i && !w->dev[i].held && w->dev[i].addr && !w->dev[i].hit;
}

/* No host sends to the MAC of the run's device */
static bool bare(const struct world *w, uint32_t mac)
{
	for (uint32_t e = 0; e < ELECTS; e++)
		for (unsigned int l = 0; w->router[e].run && l < w->router[e].has.n; l++)
			if (w->router[e].has.leg[l].mac.octet[5] == mac)
				return w->router[e].has.leg[l].bare;
	return false;
}

/* All is there that a frame to the MAC and an answer need */
static bool ready(const struct world *w, uint32_t mac)
{
	uint32_t i = dev_with(w, mac);

	return i && w->dev[i].addr && w->mac[mac].entry == !bare(w, mac) && !w->mac[mac].filter;
}

/* The other node's router that a MAC belongs to */
static uint32_t group_of(uint32_t mac)
{
	return walk->both ? mac - 1 : 0;
}

/* The advertisements of a router leave: they go out of its first device */
static bool sends(const struct world *w, uint32_t e)
{
	uint32_t mac = w->router[e].has.leg[0].mac.octet[5], i = dev_with(w, mac);

	if (w->vrrpd != RUNS || !w->router[e].on_air)
		return false;
	if (fault && !strcmp(fault, "vrrpd: out of the parent"))
		return true;
	return i && i == w->router[e].has.leg[0].ifindex && !w->dev[i].held;
}

/* The other node's router for the same addresses as the router e of this one */
static uint32_t other_of(const struct world *w, uint32_t e)
{
	return group_of(w->router[e].has.leg[0].mac.octet[5]);
}

/* A router of this node that the other one's router b hears */
static bool hears(const struct world *w, uint32_t b, bool wins)
{
	for (uint32_t e = 0; e < ELECTS; e++)
		if (w->router[e].run && other_of(w, e) == b && sends(w, e) &&
		    (!wins || !w->router[e].has.soft))
			return true;
	return false;
}

/* zebra knows that the kernel does not hold the device */
static bool hold_refused(const struct world *w, uint32_t i)
{
	for (unsigned int r = 0; r < RECS; r++)
		if (w->rec[r].used && w->rec[r].there && w->rec[r].ifindex == i &&
		    w->rec[r].obj[VOWN_HOLD].no == 1)
			return w->zebra == RUNS;
	return false;
}

static void goodbye(const struct world *w, uint32_t e)
{
	const struct vown_want *has = &w->router[e].has;

	for (unsigned int l = 0; l < has->n; l++) {
		/* the device of the run, and the one that has its MAC */
		const uint32_t devs[] = { has->leg[l].ifindex,
					  dev_with(w, has->leg[l].mac.octet[5]) };

		for (unsigned int k = 0; k < array_size(devs); k++) {
			uint32_t i = devs[k];

			/* what the kernel has said of it and zebra has not read can not be known */
			if (!i || !w->dev[i].mac || w->dev[i].held || w->dev[i].news_hold ||
			    unread(w, i) || w->req[i][VOWN_HOLD].phase == PHASE_OK)
				continue;
			if (w->dev[i].addr)
				breaks(P_GOODBYE);
		}
	}
}

/*
 * HELD is said where a hold was refused. One that has its carrier again behind the word can
 * not be known to vrrpd, and has no address
 */
static void held_is_said(const struct world *w, uint32_t e)
{
	const struct vown_want *has = &w->elect[e].runs;

	for (unsigned int l = 0; l < has->n; l++) {
		const uint32_t i = has->leg[l].ifindex;

		if (w->dev[i].mac && !w->dev[i].held && !w->dev[i].news_hold && !unread(w, i) &&
		    w->req[i][VOWN_HOLD].phase != PHASE_OK && hold_refused(w, i))
			breaks(P_GOODBYE);
	}
}

/* ---- vrrpd ---- */

static bool vrrpd_rule(const char *name)
{
	return fault && !strcmp(fault, name);
}

static void to_zebra(struct world *w, uint32_t type, uint32_t e)
{
	if (!w->session)
		return;
	assert(w->n_z < WORDS);
	w->to_z[w->n_z++] = (struct word){
		.type = type, .elect = e, .run = w->router[e].run, .role = w->router[e].role
	};
}

static void vrrpd_gone(struct world *w, uint32_t how)
{
	if (w->session)
		w->eof_z = 1;
	w->vrrpd = how;
	w->session = w->eof_v = w->n_v = w->told_to_end = 0;
	memset(w->router, 0, sizeof(w->router));
}

static void router_role(struct world *w, uint32_t e, enum vown_role role)
{
	w->router[e].role = role;
	if (role != VOWN_MASTER)
		w->router[e].on_air = 0;
	to_zebra(w, VOWN_EV_ROLE, e);
}

/* The router ends. With a goodbye, if the others think that it is master */
static void router_ends(struct world *w, uint32_t e, bool says)
{
	if (!w->router[e].run)
		return;
	if (says && w->router[e].on_air)
		goodbye(w, e);
	w->router[e].on_air = 0;
	to_zebra(w, VOWN_EV_ENDED, e);
	memset(&w->router[e], 0, sizeof(w->router[e]));
}

static void vrrpd_may_end(struct world *w)
{
	if (!w->told_to_end || w->vrrpd != RUNS)
		return;
	for (uint32_t e = 0; e < ELECTS; e++)
		if (w->router[e].run && w->session)
			return;
	vrrpd_gone(w, STOPPED);
}

static void vrrpd_word(struct world *w, const struct word *word)
{
	uint32_t e = word->elect;

	switch (word->type) {
	case VOWN_ACT_RUN:
		if (w->router[e].run && w->router[e].run != word->run) {
			breaks(P_TWICE);
			return;
		}
		w->router[e].has = w->elect[e].runs;
		if (w->router[e].run)
			return;
		w->router[e].run = word->run;
		router_role(w, e, VOWN_BACKUP);
		return;
	case VOWN_ACT_OPEN:
		if (w->router[e].run == word->run && w->router[e].role == VOWN_MASTER)
			w->router[e].on_air = 1;
		return;
	case VOWN_ACT_HELD:
	case VOWN_ACT_SHUT:
		if (w->router[e].run != word->run)
			return;
		if (word->ends) {
			router_ends(w, e, word->type == VOWN_ACT_HELD);
			vrrpd_may_end(w);
			return;
		}
		if (word->type == VOWN_ACT_HELD && w->router[e].on_air)
			goodbye(w, e);
		router_role(w, e, VOWN_BACKUP);
		return;
	}
}

static void vrrpd_told_to_end(struct world *w)
{
	w->told_to_end = 1;
	if (today || vrrpd_rule("vrrpd: ends at once")) {
		for (uint32_t e = 0; e < ELECTS; e++)
			router_ends(w, e, true);
		w->n_z = 0;
		vrrpd_gone(w, STOPPED);
		return;
	}
	to_zebra(w, VOWN_EV_VRRPD_ENDS, 0);
	vrrpd_may_end(w);
}

/* ---- the file ---- */

/* While the file can be written it has all that a record has, from before the request on */
static void disk_freezes(struct world *w)
{
	unsigned int n = 0;

	memset(w->disk, 0, sizeof(w->disk));
	for (unsigned int i = 0; i < RECS; i++) {
		const struct vown_dev *d = &w->rec[i];
		const struct vown_known *o = d->obj;
		uint32_t mac = d->mac.octet[5], is = d->ifindex;
		struct on_disk *f = &w->disk[n];

		if (!d->used)
			continue;
		n++;
		*f = (struct on_disk){ .used = 1, .ifindex = is, .mac = mac, .made = d->made };
		if (o[VOWN_ADDR].shown != VOWN_NONE)
			f->addrs |= 1u << o[VOWN_ADDR].shown;
		if (o[VOWN_ADDR].asked != VOWN_NONE)
			f->addrs |= 1u << o[VOWN_ADDR].asked;
		if (w->dev[is].mac == mac)
			f->addrs |= 1u << w->dev[is].addr;
		f->entry = o[VOWN_ENTRY].shown == 1 || o[VOWN_ENTRY].asked == 1 ||
			   w->mac[mac].entry;
		f->filter = o[VOWN_FILTER].shown == 1 || o[VOWN_FILTER].asked == 1 ||
			    w->mac[mac].filter;
	}
}

static bool disk_has(const struct world *w, uint32_t obj, uint32_t value, uint32_t ifindex,
		     uint32_t mac)
{
	for (unsigned int i = 0; i < RECS; i++) {
		const struct on_disk *f = &w->disk[i];

		if (!f->used || f->mac != mac)
			continue;
		if (obj == VOWN_ENTRY	 ? f->entry
		    : obj == VOWN_FILTER ? f->filter
					 : f->ifindex == ifindex && (obj == VOWN_HOLD ||
								     (f->addrs & (1u << value))))
			return true;
	}
	return false;
}

/* The wire answers by itself: what is asked for is not said to the kernel */
static bool refuses_itself(const struct world *w, const struct vown_dev *d,
			   const struct vown_act *act)
{
	uint32_t mac = d->mac.octet[5];

	/* the ifindex is another device's */
	if (act->obj <= VOWN_ADDR && !d->there && w->dev[d->ifindex].seen &&
	    w->dev[d->ifindex].seen != mac && !w->dev[d->ifindex].strays)
		return true;
	return w->full && act->value && act->obj >= VOWN_ADDR && act->obj <= VOWN_FILTER &&
	       !vrrpd_rule("zebra: a put waits for its record") &&
	       !disk_has(w, act->obj, act->value, d->ifindex, mac);
}

/* ---- zebra ---- */

static void zebra_gone(struct world *w, uint32_t how)
{
	struct vown_dev file[RECS] = {};
	unsigned int n = 0;

	/* the words that were sent arrive. What a run is made of is in the first one */
	for (unsigned int i = 0; i < w->n_v; i++)
		if (w->to_v[i].type == VOWN_ACT_RUN) {
			if (w->vrrpd != DEAD && w->vrrpd != STOPPED)
				vrrpd_word(w, &w->to_v[i]);
			memmove(&w->to_v[i], &w->to_v[i + 1],
				(w->n_v - i - 1) * sizeof(w->to_v[0]));
			w->n_v--;
			i--;
		}
	w->eof_v = w->eof_v || w->session;
	w->session = w->eof_z = w->n_z = 0;
	w->zebra = how;
	for (unsigned int i = 0; i < RECS && w->full; i++)
		if (w->disk[i].used) {
			file[n].used = true;
			file[n].ifindex = w->disk[i].ifindex;
			file[n].mac = (struct ethaddr)MAC(w->disk[i].mac);
			file[n++].made = w->disk[i].made;
		}
	for (unsigned int i = 0; i < RECS && !w->full; i++)
		if (w->rec[i].used && !today) {
			file[n].used = true;
			file[n].ifindex = w->rec[i].ifindex;
			file[n].mac = w->rec[i].mac;
			file[n].surplus = w->rec[i].surplus;
			/* the rule of file_keep(): also one that is about to be made */
			file[n++].made = w->rec[i].made || (!w->rec[i].there &&
							    (w->rec[i].obj[VOWN_LINK].asked == 1 ||
							     w->rec[i].obj[VOWN_LINK].shown == 1));
		}
	memcpy(w->rec, file, sizeof(file));
	memset(w->elect, 0, sizeof(w->elect));
	memset(&w->own, 0, sizeof(w->own));
	memset(w->req, 0, sizeof(w->req));
	memset(w->link, 0, sizeof(w->link));
	w->n_link = 0;
	for (unsigned int i = 1; i <= SLOTS; i++) {
		w->dev[i].hit = w->dev[i].hit ||
				(w->dev[i].mac && !w->dev[i].named && !w->dev[i].made &&
				 (w->dev[i].held || w->dev[i].addr));
		w->dev[i].news_hold = w->dev[i].news_addr = w->dev[i].seen = 0;
		w->dev[i].strays = 0;
		w->dev[i].surplus = w->dev[i].deletes = 0;
		w->mac[i].news_entry = w->mac[i].news_filter = 0;
	}
}

static void to_vrrpd(struct world *w, const struct vown_act *act)
{
	if (!w->session)
		return;
	assert(w->n_v < WORDS);
	w->to_v[w->n_v++] = (struct word){
		.type = act->type, .elect = act->elect, .run = act->run, .ends = act->ends
	};
}

/* The caller of the step reads it out of what the election with the MAC wants */
static uint32_t vrf_wanted(const struct world *w, uint32_t mac)
{
	for (uint32_t e = 0; e < ELECTS; e++)
		for (unsigned int l = 0; w->elect[e].want.on && l < w->elect[e].want.n; l++)
			if (w->elect[e].want.make && w->elect[e].want.leg[l].mac.octet[5] == mac)
				return w->elect[e].want.vrf;
	return 0;
}

/* zebra has its configuration, and no group has the MAC */
static bool not_wanted(const struct world *w, uint32_t mac)
{
	for (uint32_t e = 0; e < ELECTS; e++) {
		const struct vown_want *want = &walk->commit[w->commit]->want[e];

		for (unsigned int l = 0; want->on && l < want->n; l++)
			if (want->leg[l].mac.octet[5] == mac)
				return false;
	}
	return w->own.config;
}

static void zebra_does(struct world *w, const struct vown_ev *ev)
{
	struct vown_act acts[RECS * VOWN_OBJS + ELECTS * 3 + 1];
	struct vown_ev no[RECS * VOWN_OBJS];
	unsigned int n, n_no = 0;
	bool ends = false;

	w->own.elect = w->elect;
	w->own.n_elect = ELECTS;
	w->own.dev = w->rec;
	w->own.n_dev = RECS;
	n = vown_step(&w->own, ev, acts);
	assert(n <= array_size(acts));
	for (unsigned int i = 0; i < n; i++) {
		const struct vown_dev *d = &w->rec[acts[i].dev];
		uint32_t key = acts[i].obj <= VOWN_ADDR ? d->ifindex : d->mac.octet[5];
		struct req *req = &w->req[key][acts[i].obj];

		switch (acts[i].type) {
		case VOWN_ACT_ASK:
			if (d->surplus) {
				assert(!w->dev[d->ifindex].deletes && acts[i].obj == VOWN_LINK);
				w->dev[d->ifindex].deletes = PHASE_OUT;
				if (!unread(w, d->ifindex) && !w->dev[d->ifindex].made)
					breaks(P_FOREIGN);
				break;
			}
			if (refuses_itself(w, d, &acts[i])) {
				no[n_no++] = (struct vown_ev){
					.type = VOWN_EV_ANSWER,
					.obj = acts[i].obj,
					.ifindex = d->ifindex,
					.mac = d->mac,
				};
				break;
			}
			if (req->phase || !key) {
				fprintf(stderr, "obj %u value %u key %u phase %u ev %u\n",
					acts[i].obj, acts[i].value, key, req->phase, ev->type);
				for (unsigned int k = 0; k < RECS; k++)
					if (w->rec[k].used)
						fprintf(stderr,
							" rec %u: if %u mac %u there %u asked %d %d %d %d %d\n",
							k, w->rec[k].ifindex,
							w->rec[k].mac.octet[5], w->rec[k].there,
							w->rec[k].obj[0].asked,
							w->rec[k].obj[1].asked,
							w->rec[k].obj[2].asked,
							w->rec[k].obj[3].asked,
							w->rec[k].obj[4].asked);
			}
			assert(!req->phase && key);
			*req = (struct req){ PHASE_OUT, acts[i].value, d->ifindex,
					     acts[i].obj == VOWN_LINK && acts[i].value
						     ? vrf_wanted(w, d->mac.octet[5])
						     : 0 };
			if (acts[i].obj == VOWN_LINK && !acts[i].value && !unread(w, d->ifindex) &&
			    w->dev[d->ifindex].mac == d->mac.octet[5] && !w->dev[d->ifindex].made)
				breaks(P_FOREIGN);
			if (acts[i].obj == VOWN_HOLD && !acts[i].value && d->there && !d->leaves &&
			    !unread(w, d->ifindex) && !not_up(w, key) && !w->dev[key].news_addr &&
			    !w->mac[d->mac.octet[5]].news_entry &&
			    !w->mac[d->mac.octet[5]].news_filter && !ready(w, d->mac.octet[5]))
				breaks(P_HALF);
			/* an address comes on a device that is held, or that serves already */
			if (acts[i].obj == VOWN_ADDR && acts[i].value && d->there &&
			    d->obj[VOWN_HOLD].shown && d->obj[VOWN_HOLD].no != 1 &&
			    !not_up(w, key) && !unread(w, d->ifindex) && !w->dev[key].news_hold &&
			    !w->dev[key].held)
				breaks(P_HALF);
			break;
		case VOWN_ACT_RUN:
		case VOWN_ACT_OPEN:
		case VOWN_ACT_HELD:
		case VOWN_ACT_SHUT:
			if (!w->own.session)
				breaks(P_LOST);
			if (acts[i].type == VOWN_ACT_HELD)
				held_is_said(w, acts[i].elect);
			to_vrrpd(w, &acts[i]);
			break;
		case VOWN_ACT_END:
			ends = true;
			for (uint32_t s = 1; s <= SLOTS; s++) {
				if (!w->dev[s].mac || !w->dev[s].made ||
				    !(w->dev[s].surplus || not_wanted(w, w->dev[s].mac)))
					continue;
				if (acts[i].ok)
					breaks(P_SAYS);
				else if (walk->refuse == REFUSE_NONE && w->dev[s].held &&
					 !w->dev[s].addr)
					breaks(P_LATE);
			}
			break;
		}
	}
	for (uint32_t i = 1; i <= SLOTS; i++) {
		bool strays = false, there = false;

		for (unsigned int r = 0; r < RECS; r++) {
			const struct vown_dev *d = &w->rec[r];

			if (!d->used || d->ifindex != i)
				continue;
			strays = strays || d->mac.octet[5] != w->dev[i].seen;
			there = there || (d->there && d->mac.octet[5] == w->dev[i].mac);
		}
		w->dev[i].strays = w->dev[i].strays && strays;
		w->dev[i].named = w->dev[i].named || (there && !unread(w, i));
		w->dev[i].hit = w->dev[i].hit && !there;
		w->dev[i].bare_hold = w->dev[i].bare_hold && (w->full || !there);
	}
	for (unsigned int i = 0; i < n_no; i++)
		zebra_does(w, &no[i]);
	for (uint32_t e = 0; e < ELECTS; e++)
		for (uint32_t o = 0; o < e; o++)
			for (unsigned int l = 0; w->elect[e].run && l < w->elect[e].runs.n; l++)
				for (unsigned int k = 0; w->elect[o].run && k < w->elect[o].runs.n;
				     k++)
					if (w->elect[e].runs.leg[l].mac.octet[5] ==
					    w->elect[o].runs.leg[k].mac.octet[5])
						breaks(P_TWICE);
	if (!ends)
		return;
	for (uint32_t m = 1; m <= SLOTS; m++)
		if (answers(w, m))
			breaks(P_END);
	zebra_gone(w, STOPPED);
}

static void zebra_link(struct world *w, uint32_t i, uint32_t mac, bool there, bool made,
		       uint32_t vrf)
{
	struct vown_ev ev = { .type = VOWN_EV_LINK,
			      .ifindex = i,
			      .mac = MAC(mac),
			      .there = there,
			      .made = made,
			      .vrf = vrf };

	if (w->dev[i].seen && w->dev[i].seen != (there ? mac : 0) &&
	    (w->req[i][VOWN_HOLD].phase || w->req[i][VOWN_ADDR].phase))
		w->dev[i].strays = 1;
	w->dev[i].seen = there ? mac : 0;
	zebra_does(w, &ev);
}

static void zebra_surplus(struct world *w, uint32_t i, uint32_t mac)
{
	const struct vown_ev ev = { .type = VOWN_EV_SURPLUS, .ifindex = i, .mac = MAC(mac) };

	w->dev[i].surplus = 1;
	w->dev[i].seen = 0;
	zebra_does(w, &ev);
}

/* The rule of mac_settle(): the step is shown one device for each MAC */
static void zebra_settles(struct world *w, uint32_t i, uint32_t mac, bool there, bool made,
			  uint32_t vrf)
{
	const struct vown_ev gone = {
		.type = VOWN_EV_LINK, .ifindex = i, .mac = MAC(mac), .surplus = true
	};

	if (w->dev[i].surplus && !there) {
		w->dev[i].surplus = 0;
		zebra_does(w, &gone);
		return;
	}
	for (uint32_t o = 1; o <= SLOTS && there; o++) {
		if (o == i || w->dev[o].seen != mac)
			continue;
		if (made) {
			zebra_surplus(w, i, mac);
			return;
		}
		zebra_link(w, o, mac, false, false, 0);
		zebra_surplus(w, o, mac);
	}
	zebra_link(w, i, mac, there, made, vrf);
}

static bool known(const struct world *w, uint32_t ifindex, uint32_t mac)
{
	for (unsigned int i = 0; i < RECS; i++)
		if (w->rec[i].used && w->rec[i].there && w->rec[i].ifindex == ifindex &&
		    w->rec[i].mac.octet[5] == mac)
			return true;
	return false;
}

static void zebra_configured(struct world *w)
{
	struct vown_want want[ELECTS];
	struct vown_ev ev = { .type = VOWN_EV_WANT, .want = want };

	memcpy(want, walk->commit[w->commit]->want, sizeof(want));
	for (uint32_t e = 0; e < ELECTS; e++)
		for (unsigned int l = 0; l < want[e].n; l++)
			for (uint32_t i = SLOTS; i; i--) {
				const uint32_t mac = want[e].leg[l].mac.octet[5];
				const struct vown_ev named = { .type = VOWN_EV_FOUND,
							       .ifindex = i,
							       .mac = MAC(mac),
							       .there = true,
							       .made = true,
							       .vrf = w->dev[i].vrf };

				if (w->dev[i].seen != mac)
					continue;
				want[e].leg[l].ifindex = i;
				/* the file is lost, and it has a name that zebra gives */
				if (want[e].make && w->dev[i].made && w->dev[i].mac == mac &&
				    !known(w, i, mac))
					zebra_does(w, &named);
			}
	zebra_does(w, &ev);
}

static void zebra_starts(struct world *w)
{
	struct vown_dev file[RECS];

	memcpy(file, w->rec, sizeof(file));
	memset(w->rec, 0, sizeof(w->rec));
	w->zebra = RUNS;
	for (uint32_t i = 1; i <= SLOTS; i++)
		w->dev[i].seen = not_up(w, i) ? 0 : w->dev[i].mac;
	for (unsigned int i = 0; i < RECS; i++) {
		const uint32_t own = own_of(w, file, i);
		uint32_t ifindex = own ?: file[i].ifindex;
		const struct vown_ev old = { .type = VOWN_EV_FOUND, .mac = file[i].mac };
		/* the rule of found_mac() */
		bool same = ifindex && w->dev[ifindex].mac && w->dev[ifindex].named &&
			    w->dev[ifindex].mac != file[i].mac.octet[5];
		uint32_t mac = same ? w->dev[ifindex].mac : file[i].mac.octet[5];
		struct vown_ev ev = { .type = VOWN_EV_FOUND,
				      .ifindex = ifindex,
				      .mac = MAC(mac),
				      .made = ifindex && w->dev[ifindex].made,
				      .vrf = w->dev[ifindex].vrf,
				      .there = ifindex && w->dev[ifindex].mac == mac &&
					       !not_up(w, ifindex) };

		if (!file[i].used)
			continue;
		if (own && not_up(w, own)) {
			if (!w->dev[own].surplus)
				zebra_surplus(w, own, w->dev[own].mac);
			if (!file[i].surplus)
				zebra_does(w, &old);
			continue;
		}
		zebra_does(w, &ev);
		if (same)
			zebra_does(w, &old);
	}
}

static void zebra_told_to_end(struct world *w)
{
	const struct vown_ev ev = { .type = VOWN_EV_ENDS };

	if (!today) {
		zebra_does(w, &ev);
		return;
	}
	/*
	 * The rules of zebra_ends() and zsvc_vrrp_client_close(): no protodown is written
	 * any more, and with the session of vrrpd each gateway gets its drop filter.
	 */
	for (unsigned int i = 0; i < RECS; i++)
		if (w->rec[i].used && w->rec[i].there)
			w->mac[w->rec[i].mac.octet[5]].filter = 1;
	zebra_gone(w, STOPPED);
}

/* A record of zebra's or of its file is for the MAC */
static bool owned(const struct world *w, uint32_t mac)
{
	for (unsigned int i = 0; i < RECS; i++)
		if (w->rec[i].used && w->rec[i].mac.octet[5] == mac)
			return true;
	return false;
}

/* dies: it says what it runs, and is gone before its session has begun */
static void vrrpd_connects(struct world *w, bool dies)
{
	struct vown_ev ev = { .type = VOWN_EV_RUNS };

	/* the rule of vrrp_services_zebra_connected() */
	if (today || vrrpd_rule("vrrpd: ends its routers at a new session"))
		for (uint32_t e = 0; e < ELECTS; e++)
			router_ends(w, e, true);
	w->session = 1;
	for (uint32_t e = 0; e < ELECTS; e++) {
		if (!w->router[e].run)
			continue;
		ev.elect = e;
		ev.run = w->router[e].run;
		ev.role = w->router[e].role;
		ev.want = &w->router[e].has;
		for (unsigned int l = 0; l < w->router[e].has.n; l++) {
			uint32_t i = w->router[e].has.leg[l].ifindex;
			uint32_t mac = w->router[e].has.leg[l].mac.octet[5];
			const struct vown_ev found = { .type = VOWN_EV_FOUND,
						       .ifindex = i,
						       .mac = MAC(mac),
						       .there = true,
						       .made = w->dev[i].made,
						       .vrf = w->dev[i].vrf };

			if (w->dev[i].seen == mac && !owned(w, mac))
				zebra_does(w, &found);
		}
		zebra_does(w, &ev);
	}
	if (dies)
		vrrpd_gone(w, DEAD);
	else
		zebra_does(w, &(struct vown_ev){ .type = VOWN_EV_SESSION });
}

/* ---- the events of the world ---- */

enum kind {
	/* what comes by itself, soon */
	E_KERNEL, /* carries a request out */
	E_ANSWER,
	E_LINK,
	E_NEWS,
	E_VRRPD, /* reads a word of zebra */
	E_ZEBRA, /* reads a word of vrrpd */
	E_ZEBRA_EOF,
	E_VRRPD_EOF,
	E_CONNECT,
	E_YIELDS, /* vrrpd hears a better router */
	E_OTHER_YIELDS,
	E_SCRIPT, /* the stop script holds what the file has, zebra is gone */
	/* the timers that run before the other node takes over from a silent one */
	E_SILENT,
	E_RETRY,
	E_LATE,
	E_GIVES_UP, /* vrrpd waited for zebra's word for long enough */
	/* later */
	E_CONFIG,
	E_ABSENT, /* zebra has waited for a vrrpd to connect */
	E_START_ZEBRA,
	E_START_VRRPD,
	E_WAKES,
	E_MASTER, /* the timer of this node's router */
	E_OTHER,  /* and of the other one's */
	/* only what is still allowed */
	E_REFUSED,
	E_COMMIT,
	E_DELETED,
	E_MADE,
	E_MAC,
	E_HAND_ADDR,
	E_HAND_FILTER,
	E_HAND_ENTRY,
	E_FLAP,
	E_VRF,
	E_TWIN,
	E_KILL_ZEBRA,
	E_KILL_VRRPD,
	E_HANGS,
	E_STOP_ZEBRA,
	E_STOP_VRRPD,
	E_STOP_ALL,
	E_START_ALL,
	E_FULL,
	E_ROOM,
	E_DIES_EARLY,
};

static const char *const kind_names[] = {
	[E_KERNEL] = "the kernel does",
	[E_ANSWER] = "zebra reads the answer to",
	[E_LINK] = "zebra reads of the link of device",
	[E_NEWS] = "zebra reads a change of",
	[E_VRRPD] = "vrrpd reads zebra's word",
	[E_ZEBRA] = "zebra reads vrrpd's word",
	[E_ZEBRA_EOF] = "zebra reads the end of vrrpd's session",
	[E_VRRPD_EOF] = "vrrpd reads the end of zebra's session",
	[E_CONNECT] = "vrrpd connects",
	[E_YIELDS] = "this node's router hears a better one",
	[E_OTHER_YIELDS] = "the other node's router hears a better one",
	[E_SCRIPT] = "the stop script holds the devices of the file",
	[E_SILENT] = "zebra misses vrrpd's renewal",
	[E_RETRY] = "zebra tries again",
	[E_LATE] = "zebra has waited for its end",
	[E_GIVES_UP] = "vrrpd has waited for its end",
	[E_CONFIG] = "zebra gets its configuration",
	[E_ABSENT] = "zebra has waited for a vrrpd to connect",
	[E_START_ZEBRA] = "zebra starts",
	[E_START_VRRPD] = "vrrpd starts",
	[E_WAKES] = "vrrpd goes on",
	[E_MASTER] = "the timer makes this node's router master",
	[E_OTHER] = "the timer makes the other node's router master",
	[E_REFUSED] = "the kernel refuses",
	[E_COMMIT] = "commit",
	[E_DELETED] = "somebody deletes device",
	[E_MADE] = "the operator makes device",
	[E_MAC] = "somebody changes the MAC of device",
	[E_HAND_ADDR] = "somebody takes an address off device",
	[E_HAND_FILTER] = "somebody takes the filter off of MAC",
	[E_HAND_ENTRY] = "somebody takes the entry off of MAC",
	[E_FLAP] = "the parent goes down and up",
	[E_VRF] = "somebody puts into another VRF device",
	[E_TWIN] = "the operator's comes up beside device",
	[E_KILL_ZEBRA] = "zebra is killed",
	[E_KILL_VRRPD] = "vrrpd is killed",
	[E_HANGS] = "vrrpd hangs",
	[E_STOP_ZEBRA] = "zebra is told to end",
	[E_STOP_VRRPD] = "vrrpd is told to end",
	[E_STOP_ALL] = "all of FRR is told to end",
	[E_START_ALL] = "all of FRR starts",
	[E_FULL] = "the run directory is full",
	[E_ROOM] = "the run directory has room again",
	[E_DIES_EARLY] = "vrrpd says what it runs and dies before its session",
};

struct happens {
	uint8_t kind, a, b;
};

/* The end of what comes soon, of the timers that come before the other node's, of all timers */
#define SOON(k)	  ((k) <= E_SCRIPT)
#define BEFORE(k) ((k) <= E_GIVES_UP)
#define COMES(k)  ((k) <= E_OTHER)

/* A request that the kernel refuses for ever in this walk */
static bool refused_for_ever(uint32_t obj, uint32_t value)
{
	static const uint32_t what[][2] = {
		[REFUSE_HOLD] = { VOWN_HOLD, 1 },	 [REFUSE_RELEASE] = { VOWN_HOLD, 0 },
		[REFUSE_ADDR_IN] = { VOWN_ADDR, 1 },	 [REFUSE_ADDR_OUT] = { VOWN_ADDR, 0 },
		[REFUSE_ENTRY_IN] = { VOWN_ENTRY, 1 },	 [REFUSE_ENTRY_OUT] = { VOWN_ENTRY, 0 },
		[REFUSE_FILTER_IN] = { VOWN_FILTER, 1 }, [REFUSE_FILTER_OUT] = { VOWN_FILTER, 0 },
		[REFUSE_MAKE] = { VOWN_LINK, 1 },	 [REFUSE_DELETE] = { VOWN_LINK, 0 },
	};

	return walk->refuse > REFUSE_ONCE && what[walk->refuse][0] == obj &&
	       what[walk->refuse][1] == !!value;
}

static bool soon_of(const struct happens *list, unsigned int n)
{
	for (unsigned int i = 0; i < n; i++)
		if (SOON(list[i].kind))
			return true;
	return false;
}

static unsigned int happen(const struct world *w, struct happens *list)
{
	bool zebra = w->zebra == RUNS, vrrpd = w->vrrpd == RUNS, open = false;
	uint32_t kinds = !w->faults			? 0
			 : walk->few_kinds && !long_run ? walk->few_kinds
							: walk->kinds;
	unsigned int n = 0;

#define HAPPENS(...) (list[n++] = (struct happens){ __VA_ARGS__ })
	for (uint8_t i = 1; i <= SLOTS; i++) {
		for (uint8_t o = 0; o < VOWN_OBJS; o++) {
			if (w->req[i][o].phase == PHASE_OUT)
				HAPPENS(E_KERNEL, i, o);
			else if (w->req[i][o].phase)
				HAPPENS(E_ANSWER, i, o);
		}
		if (w->dev[i].deletes == PHASE_OUT)
			HAPPENS(E_KERNEL, i, VOWN_OBJS);
		else if (w->dev[i].deletes)
			HAPPENS(E_ANSWER, i, VOWN_OBJS);
		if (zebra && !unread(w, i)) {
			if (w->dev[i].news_hold)
				HAPPENS(E_NEWS, i, VOWN_HOLD);
			if (w->dev[i].news_addr)
				HAPPENS(E_NEWS, i, VOWN_ADDR);
		}
		if (zebra && w->mac[i].news_entry)
			HAPPENS(E_NEWS, i, VOWN_ENTRY);
		if (zebra && w->mac[i].news_filter)
			HAPPENS(E_NEWS, i, VOWN_FILTER);
	}
	if (zebra && w->n_link)
		HAPPENS(E_LINK, w->link[0].dev);
	if (vrrpd && w->n_v)
		HAPPENS(E_VRRPD);
	else if (vrrpd && w->eof_v)
		HAPPENS(E_VRRPD_EOF);
	if (zebra && w->n_z)
		HAPPENS(E_ZEBRA);
	else if (zebra && w->eof_z)
		HAPPENS(E_ZEBRA_EOF);
	else if (zebra && vrrpd && !w->session && !w->eof_v && !w->told_to_end)
		HAPPENS(E_CONNECT);
	for (uint8_t e = 0; e < ELECTS && vrrpd; e++)
		if (w->router[e].role == VOWN_MASTER && w->router[e].has.soft &&
		    w->other[other_of(w, e)] && w->n_z < 4)
			HAPPENS(E_YIELDS, e);
	for (uint8_t b = 0; b < SLOTS; b++)
		if (w->other[b] && hears(w, b, true))
			HAPPENS(E_OTHER_YIELDS, b);
	for (unsigned int i = 0; i < RECS; i++) {
		uint32_t at = w->rec[i].ifindex;

		open = open || (w->rec[i].used && at && w->dev[at].mac == w->rec[i].mac.octet[5] &&
				!w->dev[at].held);
	}
	if (w->script && !zebra && open)
		HAPPENS(E_SCRIPT);

	for (uint8_t e = 0; e < ELECTS && zebra && w->vrrpd == HANGS; e++)
		if (w->elect[e].run && w->elect[e].role == VOWN_MASTER && !w->elect[e].end)
			HAPPENS(E_SILENT, e);
	if (zebra && vown_waits(&w->own))
		HAPPENS(E_RETRY);
	/* the wait for an orderly end is longer than what comes soon */
	if (zebra && w->own.ends && !soon_of(list, n))
		HAPPENS(E_LATE);
	if (vrrpd && w->told_to_end && w->session && !soon_of(list, n))
		HAPPENS(E_GIVES_UP);

	if (zebra && !w->own.config)
		HAPPENS(E_CONFIG);
	if (zebra && !w->session && !w->own.absent && !vrrpd)
		HAPPENS(E_ABSENT);
	if (w->zebra == DEAD && !w->script)
		HAPPENS(E_START_ZEBRA);
	if (w->vrrpd == DEAD && !w->script)
		HAPPENS(E_START_VRRPD);
	if (w->vrrpd == HANGS)
		HAPPENS(E_WAKES);
	for (uint8_t e = 0; e < ELECTS && vrrpd; e++)
		if (w->router[e].role == VOWN_BACKUP && w->n_z < 3 && w->n_v < 4)
			HAPPENS(E_MASTER, e);
	for (uint8_t b = 0; b < SLOTS && !walk->alone; b++)
		if (!w->other[b] && !hears(w, b, true) && (!b || walk->both))
			HAPPENS(E_OTHER, b);

	for (uint8_t i = 1; i <= SLOTS && w->faults && walk->refuse == REFUSE_ONCE; i++)
		if (w->dev[i].deletes == PHASE_OUT)
			HAPPENS(E_REFUSED, i, VOWN_OBJS);
	for (uint8_t i = 1; i <= SLOTS && w->faults && walk->refuse == REFUSE_ONCE; i++)
		for (uint8_t o = 0; o < VOWN_OBJS; o++)
			if (w->req[i][o].phase == PHASE_OUT)
				HAPPENS(E_REFUSED, i, o);
	for (uint8_t c = 0;
	     c < (long_run || !walk->few ? walk->n_commit : walk->few) && w->commits; c++)
		if (c != w->commit)
			HAPPENS(E_COMMIT, c);
	for (uint8_t i = 1; i <= SLOTS; i++) {
		bool room = w->n_link < LINKS - 1;

		if (kinds & F_DEVICE && w->dev[i].mac && room)
			HAPPENS(E_DELETED, i);
		for (uint8_t m = 1; m <= SLOTS && w->makes && !walk->empty; m++)
			if (!w->dev[i].mac && !dev_with(w, m) && room)
				HAPPENS(E_MADE, i, m);
		if (kinds & F_MAC && w->dev[i].mac && !dev_with(w, 3 - w->dev[i].mac) && room)
			HAPPENS(E_MAC, i);
		if (kinds & F_HAND && w->dev[i].addr)
			HAPPENS(E_HAND_ADDR, i);
		if (kinds & F_HAND && w->mac[i].filter)
			HAPPENS(E_HAND_FILTER, i);
		if (kinds & F_HAND && w->mac[i].entry)
			HAPPENS(E_HAND_ENTRY, i);
	}
	for (uint8_t i = 1; i <= SLOTS && kinds & F_TWIN; i++)
		if (w->dev[i].made && w->dev[i].held && !w->dev[3 - i].mac && w->n_link < LINKS - 1)
			HAPPENS(E_TWIN, i);
	for (uint8_t i = 1; i <= SLOTS && kinds & F_VRF; i++)
		if (w->dev[i].made && w->n_link < LINKS - 1)
			HAPPENS(E_VRF, i);
	if (kinds & F_FLAP)
		HAPPENS(E_FLAP);
	if (kinds & F_KILL && zebra)
		HAPPENS(E_KILL_ZEBRA);
	if (kinds & F_FILE && zebra)
		HAPPENS(E_KILL_ZEBRA, 1);
	if (kinds & F_KILL && (vrrpd || w->vrrpd == HANGS))
		HAPPENS(E_KILL_VRRPD);
	if (kinds & F_KILL && zebra && vrrpd && !w->n_z && !w->eof_z && !w->session && !w->eof_v &&
	    !w->told_to_end && (w->router[0].run || w->router[1].run))
		HAPPENS(E_DIES_EARLY);
	if (kinds & F_FULL && !w->full)
		HAPPENS(E_FULL);
	if (w->full)
		HAPPENS(E_ROOM);
	if (kinds & F_HANG && vrrpd)
		HAPPENS(E_HANGS);
	if (kinds & F_STOP && zebra && !w->own.ends)
		HAPPENS(E_STOP_ZEBRA);
	if (kinds & F_STOP && vrrpd && !w->told_to_end)
		HAPPENS(E_STOP_VRRPD);
	if (kinds & F_STOP && !w->script)
		HAPPENS(E_STOP_ALL);
	if (w->script && !zebra && !vrrpd && w->vrrpd != HANGS && !open)
		HAPPENS(E_START_ALL);
	if (!w->script && w->zebra == STOPPED)
		HAPPENS(E_START_ZEBRA, 1);
	if (!w->script && w->vrrpd == STOPPED)
		HAPPENS(E_START_VRRPD, 1);
#undef HAPPENS
	return n;
}

static void link_push(struct world *w, uint32_t i, bool there, uint32_t mac)
{
	if (w->zebra != RUNS)
		return;
	assert(w->n_link < LINKS);
	w->link[w->n_link].dev = i;
	w->link[w->n_link].mac = mac;
	w->link[w->n_link].made = w->dev[i].made;
	w->link[w->n_link].vrf = w->dev[i].vrf;
	w->link[w->n_link++].there = there;
}

static void device_goes(struct world *w, uint32_t i)
{
	link_push(w, i, false, w->dev[i].mac);
	w->dev[i].mac = w->dev[i].made = w->dev[i].held = w->dev[i].addr = w->dev[i].vrf = 0;
	w->dev[i].news_hold = w->dev[i].news_addr = 0;
	w->dev[i].bare_hold = w->dev[i].named = w->dev[i].hit = 0;
}

static void device_comes(struct world *w, uint32_t i, uint32_t mac, bool made, uint32_t vrf)
{
	w->dev[i].mac = mac;
	w->dev[i].vrf = vrf;
	/* one of zebra's is made without IFF_UP, and is set up behind the hold */
	w->dev[i].made = w->dev[i].held = made;
	w->dev[i].addr = 0;
	link_push(w, i, true, mac);
}

static void parent_flaps(struct world *w)
{
	for (uint32_t i = 1; i <= SLOTS; i++)
		if (w->dev[i].mac && w->dev[i].held && !not_up(w, i)) {
			w->dev[i].held = 0;
			w->dev[i].news_hold = w->zebra == RUNS;
		}
}

static uint32_t parent_vrf(const struct commit *c)
{
	return c->want[0].vrf | c->want[1].vrf;
}

static void kernel_does(struct world *w, uint32_t key, uint32_t obj, bool refuses)
{
	struct req *r = &w->req[key][obj];
	uint32_t at;

	if (obj == VOWN_OBJS) {
		refuses = refuses || refused_for_ever(VOWN_LINK, 0);
		w->dev[key].deletes = refuses ? PHASE_REFUSED : PHASE_OK;
		if (!refuses && w->dev[key].mac)
			device_goes(w, key);
		return;
	}
	r->phase = PHASE_REFUSED;
	if (refuses || refused_for_ever(obj, r->value))
		return;
	switch ((enum vown_obj)obj) {
	case VOWN_HOLD:
	case VOWN_ADDR:
		if (!w->dev[key].mac)
			return;
		/* held or not, it is not shown to be up */
		if (obj == VOWN_HOLD && not_up(w, key) && w->dev[key].seen)
			return;
		if (obj == VOWN_HOLD)
			w->dev[key].held = r->value;
		else
			w->dev[key].addr = r->value;
		if (obj == VOWN_HOLD)
			w->dev[key].bare_hold = r->value && w->full &&
						!disk_has(w, obj, 1, key, w->dev[key].mac);
		break;
	case VOWN_ENTRY:
		w->mac[key].entry = r->value;
		break;
	case VOWN_FILTER:
		w->mac[key].filter = r->value;
		break;
	case VOWN_LINK:
		if (!r->value) {
			if (w->dev[r->slot].mac == key)
				device_goes(w, r->slot);
			break;
		}
		at = !w->dev[1].mac ? 1 : !w->dev[2].mac ? 2 : 0;
		if (dev_with(w, key) || !at)
			return;
		device_comes(w, at, key, true, r->vrf);
		break;
	case VOWN_OBJS:
		break;
	}
	r->phase = PHASE_OK;
}

/* The answer about a device that is not the one with its MAC */
static void zebra_deleted(struct world *w, uint32_t i)
{
	struct vown_ev ev = { .type = VOWN_EV_ANSWER,
			      .obj = VOWN_LINK,
			      .ifindex = i,
			      .surplus = true,
			      .ok = w->dev[i].deletes == PHASE_OK };

	for (unsigned int r = 0; r < RECS; r++)
		if (w->rec[r].used && w->rec[r].surplus && w->rec[r].ifindex == i)
			ev.mac = w->rec[r].mac;
	w->dev[i].deletes = 0;
	zebra_does(w, &ev);
}

static void zebra_word(struct world *w)
{
	const struct word word = w->to_z[0];
	const struct vown_ev ev = {
		.type = word.type, .elect = word.elect, .run = word.run, .role = word.role
	};

	w->n_z--;
	memmove(w->to_z, w->to_z + 1, w->n_z * sizeof(word));
	zebra_does(w, &ev);
}

static void apply(struct world *w, struct happens h)
{
	struct vown_ev ev = {};
	struct word word;
	uint32_t mac, was, vrf;
	bool there, made;

	switch ((enum kind)h.kind) {
	case E_KERNEL:
	case E_REFUSED:
		kernel_does(w, h.a, h.b, h.kind == E_REFUSED);
		w->faults -= h.kind == E_REFUSED;
		break;
	case E_ANSWER:
		if (h.b == VOWN_OBJS) {
			zebra_deleted(w, h.a);
			break;
		}
		ev.type = VOWN_EV_ANSWER;
		ev.obj = h.b;
		ev.ok = w->req[h.a][h.b].phase == PHASE_OK;
		ev.mac = (struct ethaddr)MAC(h.a);
		if (h.b <= VOWN_ADDR)
			ev.ifindex = h.a;
		/* the wire has the request under the MAC of the record, whatever that is by now */
		for (unsigned int r = 0; h.b <= VOWN_ADDR && r < RECS; r++)
			if (w->rec[r].used && w->rec[r].ifindex == h.a &&
			    w->rec[r].obj[h.b].asked != VOWN_NONE)
				ev.mac = w->rec[r].mac;
		memset(&w->req[h.a][h.b], 0, sizeof(w->req[h.a][h.b]));
		zebra_does(w, &ev);
		break;
	case E_LINK:
		mac = w->link[0].mac;
		there = w->link[0].there;
		made = w->link[0].made;
		vrf = w->link[0].vrf;
		w->n_link--;
		memmove(w->link, w->link + 1, w->n_link * sizeof(w->link[0]));
		memset(&w->link[w->n_link], 0, sizeof(w->link[0]));
		zebra_settles(w, h.a, mac, there, made, vrf);
		break;
	case E_NEWS:
		ev.type = VOWN_EV_NEWS;
		ev.obj = h.b;
		if (h.b <= VOWN_ADDR)
			ev.ifindex = h.a;
		else
			ev.mac = (struct ethaddr)MAC(h.a);
		*(h.b == VOWN_HOLD    ? &w->dev[h.a].news_hold
		  : h.b == VOWN_ADDR  ? &w->dev[h.a].news_addr
		  : h.b == VOWN_ENTRY ? &w->mac[h.a].news_entry
				      : &w->mac[h.a].news_filter) = 0;
		zebra_does(w, &ev);
		break;
	case E_VRRPD:
		word = w->to_v[0];
		w->n_v--;
		memmove(w->to_v, w->to_v + 1, w->n_v * sizeof(word));
		vrrpd_word(w, &word);
		break;
	case E_ZEBRA:
		zebra_word(w);
		break;
	case E_ZEBRA_EOF:
		w->eof_z = 0;
		if (!w->own.session &&
		    vrrpd_rule("zebra: what is told before a session stays without one"))
			break;
		ev.type = VOWN_EV_LOST;
		zebra_does(w, &ev);
		break;
	case E_VRRPD_EOF:
		w->eof_v = 0;
		vrrpd_may_end(w);
		break;
	case E_CONNECT:
		vrrpd_connects(w, false);
		break;
	case E_DIES_EARLY:
		w->faults--;
		vrrpd_connects(w, true);
		break;
	case E_FULL:
		w->faults--;
		disk_freezes(w);
		w->full = 1;
		break;
	case E_ROOM:
		w->full = 0;
		memset(w->disk, 0, sizeof(w->disk));
		break;
	case E_YIELDS:
		router_role(w, h.a, VOWN_BACKUP);
		break;
	case E_OTHER_YIELDS:
		w->other[h.a] = 0;
		break;
	case E_SCRIPT:
		for (unsigned int i = 0; i < RECS; i++) {
			uint32_t at = w->rec[i].ifindex;

			if (w->rec[i].used && at && w->dev[at].mac == w->rec[i].mac.octet[5])
				w->dev[at].held = 1;
		}
		break;
	case E_SILENT:
		ev.type = VOWN_EV_SILENT;
		ev.elect = h.a;
		zebra_does(w, &ev);
		break;
	case E_RETRY:
		ev.type = VOWN_EV_RETRY;
		zebra_does(w, &ev);
		break;
	case E_LATE:
		ev.type = VOWN_EV_LATE;
		zebra_does(w, &ev);
		break;
	case E_GIVES_UP:
		vrrpd_gone(w, STOPPED);
		break;
	case E_CONFIG:
		zebra_configured(w);
		break;
	case E_ABSENT:
		ev.type = VOWN_EV_ABSENT;
		zebra_does(w, &ev);
		break;
	case E_START_ZEBRA:
		zebra_starts(w);
		break;
	case E_START_VRRPD:
		w->vrrpd = RUNS;
		break;
	case E_WAKES:
		w->vrrpd = RUNS;
		break;
	case E_MASTER:
		was = w->router[h.a].has.leg[0].ifindex;
		if (vrrpd_rule("vrrpd: a pointer to a device that went") && !w->dev[was].mac) {
			breaks(P_CRASH);
			vrrpd_gone(w, DEAD);
			break;
		}
		router_role(w, h.a, VOWN_MASTER);
		if (vrrpd_rule("vrrpd: out of the parent"))
			w->router[h.a].on_air = 1;
		break;
	case E_OTHER:
		w->other[h.a] = 1;
		break;
	case E_COMMIT:
		/* the parent gives a held macvlan its carrier, and does not take it along */
		if (parent_vrf(walk->commit[h.a]) != parent_vrf(walk->commit[w->commit]))
			parent_flaps(w);
		w->commit = h.a;
		w->commits--;
		/* the rule of vrrp_services_vpls_apply(): vrrpd reads the configuration itself */
		if (vrrpd_rule("vrrpd: reads the configuration") && w->vrrpd == RUNS)
			for (uint32_t e = 0; e < ELECTS; e++)
				router_ends(w, e, true);
		if (w->zebra == RUNS && w->own.config)
			zebra_configured(w);
		break;
	case E_DELETED:
		w->faults--;
		was = w->dev[h.a].mac;
		/* the rule of vrrp_if_drop(): each router with the device ends */
		for (uint32_t e = 0; e < ELECTS; e++)
			for (unsigned int l = 0; l < w->router[e].has.n; l++)
				if (w->router[e].has.leg[l].mac.octet[5] == was &&
				    vrrpd_rule("vrrpd: ends its router with a device") &&
				    w->vrrpd == RUNS) {
					device_goes(w, h.a);
					router_ends(w, e, true);
					return;
				}
		device_goes(w, h.a);
		break;
	case E_MADE:
		w->makes--;
		device_comes(w, h.a, h.b, false, 0);
		break;
	case E_MAC:
		w->faults--;
		w->dev[h.a].mac = 3 - w->dev[h.a].mac;
		link_push(w, h.a, true, w->dev[h.a].mac);
		break;
	case E_HAND_ADDR:
		w->faults--;
		w->dev[h.a].addr = 0;
		w->dev[h.a].news_addr = w->zebra == RUNS;
		break;
	case E_HAND_FILTER:
		w->faults--;
		w->mac[h.a].filter = 0;
		w->mac[h.a].news_filter = w->zebra == RUNS;
		break;
	case E_HAND_ENTRY:
		w->faults--;
		w->mac[h.a].entry = 0;
		w->mac[h.a].news_entry = w->zebra == RUNS;
		break;
	case E_TWIN:
		w->faults--;
		device_comes(w, 3 - h.a, w->dev[h.a].mac, false, 0);
		break;
	case E_VRF:
		w->faults--;
		w->dev[h.a].vrf ^= 1;
		link_push(w, h.a, true, w->dev[h.a].mac);
		break;
	case E_FLAP:
		w->faults--;
		parent_flaps(w);
		/* the rule of vrrp_services_check_sources(): the address of the parent went */
		if (vrrpd_rule("vrrpd: ends its router with the source address") &&
		    w->vrrpd == RUNS)
			for (uint32_t e = 0; e < ELECTS; e++)
				router_ends(w, e, true);
		break;
	case E_KILL_ZEBRA:
		w->faults--;
		zebra_gone(w, DEAD);
		if (h.a) {
			memset(w->rec, 0, sizeof(w->rec));
			w->lost = 1;
		}
		break;
	case E_KILL_VRRPD:
		w->faults--;
		vrrpd_gone(w, DEAD);
		break;
	case E_HANGS:
		w->faults--;
		w->vrrpd = HANGS;
		break;
	case E_STOP_ZEBRA:
		w->faults--;
		zebra_told_to_end(w);
		break;
	case E_STOP_VRRPD:
		w->faults--;
		vrrpd_told_to_end(w);
		break;
	case E_STOP_ALL:
		w->faults--;
		w->script = 1;
		if (w->zebra == RUNS && !w->own.ends)
			zebra_told_to_end(w);
		if (w->vrrpd == RUNS && !w->told_to_end)
			vrrpd_told_to_end(w);
		else if (w->vrrpd == HANGS)
			w->told_to_end = 1;
		else if (w->vrrpd == DEAD)
			w->vrrpd = STOPPED;
		if (w->zebra == DEAD)
			w->zebra = STOPPED;
		break;
	case E_START_ALL:
		w->script = 0;
		w->vrrpd = RUNS;
		zebra_starts(w);
		break;
	}
}

/* ---- what holds in each state, and what holds where nothing comes soon ---- */

static bool whole(const struct world *w, uint32_t mac, uint32_t addrs)
{
	uint32_t i = dev_with(w, mac);

	return i && !w->dev[i].held && (addrs ? w->dev[i].addr == addrs : w->dev[i].addr) &&
	       w->mac[mac].entry == !bare(w, mac) && !w->mac[mac].filter;
}

/* Zebra made the device of the MAC, and it is not in the VRF of the parent */
static bool astray(const struct world *w, const struct vown_want *want, unsigned int l)
{
	uint32_t i = dev_with(w, want->leg[l].mac.octet[5]);

	return i && w->dev[i].made && w->dev[i].vrf != want->vrf;
}

static void check_always(const struct world *w)
{
	for (uint32_t i = 1; i <= SLOTS && !today && !w->lost; i++) {
		uint32_t mac = w->dev[i].mac;
		bool named = false;

		/* what the file of a zebra that is not there says is of the ifindex */
		for (unsigned int r = 0; r < RECS; r++)
			named = named || (w->rec[r].used && w->rec[r].ifindex == i);
		if ((w->mac[i].entry || w->mac[i].filter) && !owned(w, i))
			breaks(P_NOBODY);
		if (mac && !w->dev[i].hit &&
		    (w->dev[i].addr || w->dev[i].made || (w->dev[i].held && !w->dev[i].bare_hold)) &&
		    !owned(w, mac) && !named)
			breaks(P_NOBODY);
		if (!w->full)
			continue;
		if ((mac && !w->dev[i].hit && w->dev[i].addr &&
		     !disk_has(w, VOWN_ADDR, w->dev[i].addr, i, mac)) ||
		    (w->mac[i].entry && !disk_has(w, VOWN_ENTRY, 1, 0, i)) ||
		    (w->mac[i].filter && !disk_has(w, VOWN_FILTER, 1, 0, i)))
			breaks(P_FILE);
	}
}

/* Nothing comes soon. later: a timer of zebra or vrrpd runs before the other node's */
static void check_rest(const struct world *w, bool later)
{
	bool two = false;

	for (uint32_t m = 1; m <= SLOTS; m++)
		two = two || (answers(w, m) && w->other[group_of(m)]);
	/* a zebra that was killed: nobody can hold a device until it is back */
	if (w->zebra == DEAD)
		excused += two;
	if (later || w->zebra == DEAD || (w->lost && !w->own.config))
		return;
	for (uint32_t m = 1; m <= SLOTS; m++) {
		uint32_t i = dev_with(w, m);

		/* no file, no vrrpd and no configuration names it: nobody can know of it */
		if (w->lost && !owned(w, m))
			continue;
		if (answers(w, m) && w->other[group_of(m)])
			breaks(P_TWO);
		if (i && owned(w, m) && answers(w, m) && !whole(w, m, 0))
			breaks(P_HALF);
	}
	for (uint32_t e = 0; e < ELECTS; e++)
		for (unsigned int l = 0; w->router[e].run && l < w->router[e].has.n; l++)
			if (sends(w, e) && (!whole(w, w->router[e].has.leg[l].mac.octet[5],
						   w->router[e].has.leg[l].addrs) ||
					    astray(w, &w->router[e].has, l)))
				breaks(P_SILENT);
}

/* Whether the bridge hands over what is sent to the MAC, and it is dropped or not taken */
static bool draws(const struct world *w, const struct commit *c, uint32_t mac)
{
	bool routes = whole(w, mac, 0);

	for (uint32_t e = 0; e < ELECTS; e++)
		for (unsigned int l = 0; c->want[e].on && l < c->want[e].n; l++)
			routes = routes || (c->want[e].leg[l].standby &&
					    c->want[e].leg[l].mac.octet[5] == mac);
	return w->mac[mac].entry && (w->mac[mac].filter || !routes);
}

/* Nothing comes any more by itself: what is there has to be what is wanted */
static void check_end(const struct world *w)
{
	const struct commit *c = walk->commit[w->commit];
	bool runs = w->zebra == RUNS && w->vrrpd == RUNS, all = true;

	for (uint32_t e = 0; e < ELECTS; e++) {
		const struct vown_want *want = &c->want[e];
		bool can = runs && want->on && want->able, wins;

		for (unsigned int l = 0; l < want->n; l++)
			can = can && dev_with(w, want->leg[l].mac.octet[5]);
		if (!want->on)
			continue;
		wins = can && (!want->soft || walk->alone);
		if (w->zebra == RUNS && can != !!w->router[e].run)
			all = false;
		for (unsigned int l = 0; l < want->n; l++) {
			uint32_t m = want->leg[l].mac.octet[5], i = dev_with(w, m);

			if (wins ? !whole(w, m, want->leg[l].addrs) || !sends(w, e)
				 : answers(w, m) || (i && w->zebra == RUNS && !w->dev[i].held))
				all = false;
			if (want->make && w->zebra == RUNS && (!i || astray(w, want, l)))
				all = false;
			if (can && !wins && want->leg[l].standby &&
			    (!w->mac[m].entry || w->mac[m].filter))
				all = false;
			if (can && want->leg[l].bare && (w->mac[m].entry || w->mac[m].filter))
				all = false;
		}
		if (!walk->alone && w->other[group_of(want->leg[0].mac.octet[5])] == wins)
			all = false;
	}
	for (uint32_t i = 1; i <= SLOTS && w->zebra == RUNS && !w->lost; i++) {
		bool mac = false, dev = false;

		for (uint32_t e = 0; e < ELECTS; e++)
			for (unsigned int l = 0; c->want[e].on && l < c->want[e].n; l++) {
				uint32_t m = c->want[e].leg[l].mac.octet[5];

				mac = mac || (m == i && dev_with(w, m));
				dev = dev || m == w->dev[i].mac;
			}
		if (!mac && (w->mac[i].entry || w->mac[i].filter))
			all = false;
		if (w->dev[i].made && not_up(w, i))
			all = false;
		if (!dev && w->dev[i].mac && !w->dev[i].hit && !w->dev[i].bare_hold &&
		    (w->dev[i].held || w->dev[i].addr || w->dev[i].made))
			all = false;
	}
	for (uint32_t m = 1; m <= SLOTS && w->zebra == RUNS && !w->lost; m++)
		if (walk->refuse != REFUSE_ENTRY_OUT && draws(w, c, m))
			breaks(P_DRAWS);
	if (all)
		return;
	if (walk->refuse <= REFUSE_ONCE && !w->full)
		breaks(P_REST);
	else if (w->zebra == RUNS && !vown_waits(&w->own))
		breaks(P_SHOWN);
}

/* ---- the walk ---- */

struct node {
	uint8_t b[PACKED];
	uint32_t parent, settles;
	struct happens by;
	uint8_t depth;
};

#define NO_NODE UINT32_MAX

static struct node *nodes;
static uint32_t *table, n_nodes, n_room, n_table;
static uint64_t n_steps;
static unsigned int most; /* bits of a state */

static void reset_nodes(void)
{
	n_nodes = 0;
	if (table)
		memset(table, 0xff, n_table * sizeof(*table));
}

static uint64_t hash(const uint8_t *b)
{
	uint64_t h = 0x9e3779b97f4a7c15ULL, v;

	_Static_assert(PACKED % 8 == 0, "no byte behind the state counts");

	for (unsigned int i = 0; i < PACKED; i += 8) {
		memcpy(&v, b + i, 8);
		h = (h ^ v) * 0xff51afd7ed558ccdULL;
		h ^= h >> 32;
	}
	return h;
}

static void table_grow(void)
{
	n_table = n_table ? n_table * 2 : 1u << 20;
	table = realloc(table, n_table * sizeof(*table));
	assert(table);
	memset(table, 0xff, n_table * sizeof(*table));
	for (uint32_t i = 0; i < n_nodes; i++) {
		uint32_t at = hash(nodes[i].b) & (n_table - 1);

		while (table[at] != NO_NODE)
			at = (at + 1) & (n_table - 1);
		table[at] = i;
	}
}

static uint32_t node_of(struct world *w, uint32_t parent, struct happens by)
{
	struct bits s = {};
	uint32_t at;

	renumber(w);
	qsort(w->rec, RECS, sizeof(w->rec[0]), rec_cmp);
	pack(&s, w);
	most = MAX(most, s.at);
	if (n_nodes * 2 >= n_table)
		table_grow();
	at = hash(s.b) & (n_table - 1);
	for (; table[at] != NO_NODE; at = (at + 1) & (n_table - 1))
		if (!memcmp(nodes[table[at]].b, s.b, PACKED))
			return table[at];
	if (n_nodes == n_room) {
		n_room = n_room ? n_room * 2 : 1u << 18;
		nodes = realloc(nodes, n_room * sizeof(*nodes));
		assert(nodes);
	}
	nodes[n_nodes] = (struct node){ .parent = parent,
					.settles = NO_NODE,
					.by = by,
					.depth = parent == NO_NODE ? 0 : nodes[parent].depth + 1 };
	memcpy(nodes[n_nodes].b, s.b, PACKED);
	table[at] = n_nodes;
	return n_nodes++;
}

static void world_of(uint32_t node, struct world *w)
{
	struct bits s = { .out = true };

	memset(w, 0, sizeof(*w));
	memcpy(s.b, nodes[node].b, PACKED);
	pack(&s, w);
	w->own.elect = w->elect;
	w->own.n_elect = ELECTS;
	w->own.dev = w->rec;
	w->own.n_dev = RECS;
}

static void say(struct happens h)
{
	static const char *const objs[VOWN_OBJS + 1] = { "protodown",  "addresses", "the entry",
							 "the filter", "the link",  "end" };

	printf("    %s", kind_names[h.kind]);
	if (h.kind == E_COMMIT)
		printf(": %s", walk->commit[h.a]->name);
	else if (h.kind == E_KERNEL || h.kind == E_ANSWER || h.kind == E_REFUSED ||
		 h.kind == E_NEWS)
		printf(" %s of %s %u", objs[h.b], h.b <= VOWN_ADDR ? "device" : "MAC", h.a);
	else if (h.kind == E_MADE)
		printf(" %u with MAC %u", h.a, h.b);
	else if (h.a)
		printf(" %u", h.a);
}

static void say_world(const struct world *w)
{
	printf("   |");
	for (uint32_t i = 1; i <= SLOTS; i++) {
		if (w->dev[i].mac)
			printf(" dev%u:mac%u%s%s,addr%u", i, w->dev[i].mac,
			       w->dev[i].made ? ",made" : "", w->dev[i].held ? ",held" : "",
			       w->dev[i].addr);
		if (w->mac[i].entry || w->mac[i].filter)
			printf(" mac%u:%s%s", i, w->mac[i].entry ? "entry" : "",
			       w->mac[i].filter ? "filter" : "");
	}
	for (uint32_t e = 0; e < ELECTS; e++)
		if (w->router[e].run)
			printf(" r%u:%s%s", e,
			       w->router[e].role == VOWN_MASTER ? "master" : "backup",
			       w->router[e].on_air ? ",on air" : "");
	printf(" other:%u%u\n", w->other[0], w->other[1]);
}

static void trace(uint32_t node)
{
	uint32_t path[256];
	unsigned int n = 0;
	struct world w;

	for (; node != NO_NODE && n < array_size(path); node = nodes[node].parent)
		path[n++] = node;
	while (n--) {
		world_of(path[n], &w);
		if (nodes[path[n]].parent != NO_NODE)
			say(nodes[path[n]].by);
		else
			printf("    begins");
		say_world(&w);
	}
}

struct result {
	const char *red;
	uint32_t states, depth, rests, excused, commits, faults;
	uint64_t steps;
};

static bool verbose;

static void begin(struct world *w)
{
	memset(w, 0, sizeof(*w));
	w->own.elect = w->elect;
	w->own.n_elect = ELECTS;
	w->own.dev = w->rec;
	w->own.n_dev = RECS;
	for (uint32_t i = 1; i <= (walk->single ? 1 : SLOTS) && !walk->empty; i++)
		w->dev[i].mac = w->dev[i].seen = i;
	w->zebra = w->vrrpd = RUNS;
	w->commit = walk->at_rest;
}

/*
 * What the world does if nothing of what is only allowed happens any more. Each state
 * has one such next state, and where that ends it has to be as it is wanted.
 */
static bool settles_by(const struct world *w, struct happens h)
{
	if (!COMES(h.kind) || ((h.kind == E_START_ZEBRA || h.kind == E_START_VRRPD) && h.a))
		return false;
	if (h.kind == E_RETRY && (walk->refuse > REFUSE_ONCE || w->full))
		return false;
	/* its timer runs out where the other node is silent, or worse and preempted */
	if (h.kind == E_MASTER)
		return !w->router[h.a].has.soft || (!w->other[other_of(w, h.a)] && walk->alone);
	return true;
}

static void come_to_rest(struct world *w)
{
	struct happens list[96];
	unsigned int n, k;

	do {
		n = happen(w, list);
		for (k = 0; k < n && !settles_by(w, list[k]); k++)
			;
		if (k < n)
			apply(w, list[k]);
	} while (k < n);
}

/* Each state once, and each event in each state. Ends at the first broken promise */
static void walk_states(void)
{
	struct happens list[96];
	struct world w, next;
	uint32_t at;

	for (uint32_t i = 0; i < n_nodes; i++) {
		bool soon = false, later = false;
		unsigned int n;

		world_of(i, &w);
		n = happen(&w, list);
		assert(n <= array_size(list));
		for (unsigned int k = 0; k < n; k++) {
			soon = soon || SOON(list[k].kind);
			later = later || (BEFORE(list[k].kind) &&
					  !(list[k].kind == E_RETRY &&
					    (walk->refuse > REFUSE_ONCE || w.full)));
		}
		check_always(&w);
		if (!soon)
			check_rest(&w, later);
		if (red) {
			if (verbose)
				trace(i);
			return;
		}
		for (unsigned int k = 0; k < n; k++) {
			next = w;
			next.own.elect = next.elect;
			next.own.dev = next.rec;
			apply(&next, list[k]);
			n_steps++;
			if (red) {
				if (verbose) {
					trace(i);
					say(list[k]);
					say_world(&next);
				}
				return;
			}
			at = node_of(&next, i, list[k]);
			if (nodes[i].settles == NO_NODE && settles_by(&w, list[k]) && at != i)
				nodes[i].settles = at;
		}
	}
}

/* The way of the n states of path, the first of them with the way to it */
static void trace_end(const uint32_t *path, uint32_t n)
{
	struct happens list[96];
	struct world w;

	trace(path[0]);
	printf("    ... and then by itself:\n");
	for (uint32_t k = 0; k < n && k < 60; k++) {
		unsigned int m = 0;

		world_of(path[k], &w);
		if (k)
			say_world(&w);
		(void)happen(&w, list);
		while (!settles_by(&w, list[m]) && m < array_size(list) - 1)
			m++;
		if (k + 1 < n)
			say(list[m]);
	}
}

/* From each state on the way that the world goes by itself. Returns how many ends there are */
static uint32_t walk_ends(void)
{
	enum { NEW, ON_THE_WAY, ENDS };
	uint8_t *mark = calloc(n_nodes, 1);
	uint32_t *path = malloc(n_nodes * sizeof(*path)), ends = 0;
	struct world w;

	assert(mark && path);
	for (uint32_t i = 0; i < n_nodes && !red; i++) {
		uint32_t n = 0, at;

		for (at = i; at != NO_NODE && mark[at] == NEW; at = nodes[at].settles) {
			mark[at] = ON_THE_WAY;
			path[n++] = at;
		}
		if (at != NO_NODE && mark[at] == ON_THE_WAY)
			breaks(P_ROUND);
		else if (at == NO_NODE) {
			world_of(path[n - 1], &w);
			check_end(&w);
			ends++;
		}
		if (red && verbose)
			trace_end(path, n);
		while (n--)
			mark[path[n]] = ENDS;
	}
	free(mark);
	free(path);
	return ends;
}

static struct result walk_all(void)
{
	struct happens none = {};
	struct result r = {};
	struct world w;

	reset_nodes();
	n_steps = 0;
	red = NULL;
	excused = 0;
	begin(&w);
	if (walk->at_rest)
		come_to_rest(&w);
	w.commits = long_run && walk->all_commits ? walk->all_commits : walk->commits;
	w.faults = long_run && walk->all_faults ? walk->all_faults : walk->faults;
	/* the operator makes a device for each one that can go, and one more in the long run */
	w.makes = walk->kinds & F_DEVICE ? walk->faults + long_run : 0;
	r.commits = w.commits;
	r.faults = w.faults;
	(void)node_of(&w, NO_NODE, none);
	walk_states();
	if (!red)
		r.rests = walk_ends();
	r.red = red;
	r.states = n_nodes;
	r.excused = excused;
	r.steps = n_steps;
	for (uint32_t i = 0; i < n_nodes; i++)
		r.depth = MAX(r.depth, nodes[i].depth);
	return r;
}

/* ---- the walks ---- */

static const struct walk walks[] = {
	{ .name = "commits on a gateway at rest",
	  .n_commit = 7,
	  .commits = 1,
	  .all_commits = 2,
	  .at_rest = true,
	  .commit = { &c_none, &c_set, &c_addr, &c_mac, &c_low, &c_group, &c_standby } },
	{ .name = "commits from the start",
	  .n_commit = 3,
	  .commits = 3,
	  .commit = { &c_none, &c_set, &c_group } },
	{ .name = "a gateway's parent loses its source address",
	  .n_commit = 4,
	  .commits = 3,
	  .at_rest = true,
	  .commit = { &c_none, &c_set, &c_unable, &c_standby } },
	{ .name = "commits on two groups at rest, zebra made their devices",
	  .n_commit = 6,
	  .commits = 1,
	  .all_commits = 2,
	  .at_rest = true,
	  .empty = true,
	  .both = 1,
	  .commit = { &c_none, &c_groups, &c_swap, &c_group, &c_set, &c_families } },
	{ .name = "one election with two devices",
	  .n_commit = 4,
	  .commits = 2,
	  .all_commits = 3,
	  .commit = { &c_none, &c_both_set, &c_both, &c_set } },
	{ .name = "a device goes and comes, its MAC changes",
	  .single = true,
	  .n_commit = 2,
	  .at_rest = true,
	  .all_commits = 1,
	  .faults = 1,
	  .all_faults = 2,
	  .kinds = F_DEVICE | F_MAC,
	  .commit = { &c_none, &c_set } },
	{ .name = "one more commit and a device or something by hand",
	  .single = true,
	  .n_commit = 5,
	  .few = 3,
	  .commits = 1,
	  .all_commits = 2,
	  .faults = 1,
	  .at_rest = true,
	  .kinds = F_DEVICE | F_MAC | F_HAND | F_FLAP,
	  .commit = { &c_none, &c_set, &c_mac, &c_addr, &c_group } },
	{ .name = "by hand, and the parent flaps",
	  .n_commit = 2,
	  .commits = 1,
	  .faults = 3,
	  .kinds = F_HAND | F_FLAP,
	  .commit = { &c_none, &c_set } },
	{ .name = "daemons are stopped, killed and hang",
	  .n_commit = 2,
	  .commits = 1,
	  .faults = 2,
	  .all_faults = 3,
	  .kinds = F_STOP | F_KILL | F_HANG,
	  .commit = { &c_none, &c_set } },
	{ .name = "daemons and commits",
	  .n_commit = 4,
	  .commits = 1,
	  .all_commits = 2,
	  .faults = 1,
	  .kinds = F_STOP | F_KILL | F_HANG,
	  .commit = { &c_none, &c_set, &c_group, &c_low } },
	{ .name = "a daemon and a device",
	  .single = true,
	  .n_commit = 2,
	  .commits = 1,
	  .faults = 1,
	  .all_faults = 2,
	  .at_rest = true,
	  .kinds = F_STOP | F_KILL | F_DEVICE | F_MAC | F_HAND | F_FLAP,
	  .commit = { &c_none, &c_set } },
	{ .name = "two devices of one election, and faults",
	  .n_commit = 2,
	  .all_commits = 1,
	  .faults = 1,
	  .at_rest = true,
	  .kinds = F_STOP | F_KILL | F_HANG | F_DEVICE | F_HAND | F_FLAP,
	  .commit = { &c_none, &c_both_set } },
	{ .name = "a group and faults",
	  .n_commit = 2,
	  .commits = 2,
	  .faults = 1,
	  .all_faults = 2,
	  .empty = true,
	  .kinds = F_STOP | F_KILL | F_HANG | F_DEVICE | F_HAND | F_FLAP,
	  .commit = { &c_none, &c_group } },
	{ .name = "the kernel refuses once or twice",
	  .n_commit = 3,
	  .commits = 2,
	  .faults = 1,
	  .all_faults = 2,
	  .refuse = REFUSE_ONCE,
	  .kinds = F_STOP,
	  .commit = { &c_none, &c_set, &c_group } },
	{ .name = "zebra loses its file",
	  .n_commit = 3,
	  .commits = 2,
	  .faults = 1,
	  .all_faults = 2,
	  .kinds = F_FILE | F_KILL,
	  .commit = { &c_none, &c_set, &c_group } },
	{ .name = "no other node",
	  .n_commit = 3,
	  .commits = 2,
	  .faults = 1,
	  .alone = true,
	  .kinds = F_STOP | F_KILL | F_HAND,
	  .commit = { &c_none, &c_set, &c_low } },
	{ .name = "one election with two devices, and a difference between them",
	  .n_commit = 4,
	  .at_rest = true,
	  .commits = 1,
	  .all_commits = 2,
	  .commit = { &c_none, &c_both_set, &c_one_standby, &c_bare } },
	{ .name = "the run directory takes nothing any more",
	  .n_commit = 4,
	  .few = 3,
	  .commits = 1,
	  .all_commits = 2,
	  .faults = 2,
	  .at_rest = true,
	  .kinds = F_FULL | F_KILL | F_STOP | F_HAND,
	  .commit = { &c_none, &c_set, &c_addr, &c_standby } },
	{ .name = "the parent of a group changes its VRF, zebra made the device",
	  .n_commit = 3,
	  .commits = 2,
	  .all_commits = 3,
	  .at_rest = true,
	  .empty = true,
	  .vrfs = true,
	  .commit = { &c_none, &c_group, &c_moved } },
	{ .name = "its VRF, that of the device alone, and faults",
	  .n_commit = 3,
	  .commits = 1,
	  .faults = 1,
	  .all_faults = 2,
	  .at_rest = true,
	  .empty = true,
	  .vrfs = true,
	  .kinds = F_VRF | F_DEVICE | F_FLAP | F_KILL,
	  .commit = { &c_none, &c_group, &c_moved } },
	{ .name = "a group on a device of the operator's, which goes and comes",
	  .single = true,
	  .n_commit = 3,
	  .few = 2,
	  .commits = 1,
	  .all_commits = 2,
	  .faults = 1,
	  .at_rest = true,
	  .kinds = F_DEVICE | F_MAC | F_KILL | F_STOP,
	  .commit = { &c_none, &c_group, &c_set } },
	{ .name = "a group, and zebra loses its file",
	  .n_commit = 2,
	  .commits = 1,
	  .faults = 1,
	  .all_faults = 2,
	  .at_rest = true,
	  .empty = true,
	  .kinds = F_FILE | F_KILL | F_FLAP,
	  .commit = { &c_none, &c_group } },
	{ .name = "the operator's device beside that of zebra",
	  .n_commit = 2,
	  .commits = 1,
	  .faults = 1,
	  .all_faults = 2,
	  .empty = true,
	  .twins = true,
	  .alone = true,
	  .few_kinds = F_TWIN,
	  .kinds = F_TWIN | F_DEVICE | F_KILL | F_STOP,
	  .commit = { &c_none, &c_group } },
	{ .name = "the same, and the kernel refuses once",
	  .n_commit = 2,
	  .commits = 1,
	  .faults = 1,
	  .all_faults = 2,
	  .empty = true,
	  .twins = true,
	  .refuse = REFUSE_ONCE,
	  .alone = true,
	  .kinds = F_TWIN,
	  .commit = { &c_none, &c_group } },
	{ .name = "a device beside the operator's, and zebra ends while the kernel refuses to delete",
	  .n_commit = 2,
	  .commits = 1,
	  .faults = 2,
	  .empty = true,
	  .twins = true,
	  .refuse = REFUSE_DELETE,
	  .alone = true,
	  .kinds = F_TWIN | F_STOP,
	  .commit = { &c_none, &c_group } },
	{ .name = "a group goes, and zebra ends while the kernel refuses to delete its device",
	  .n_commit = 2,
	  .commits = 1,
	  .faults = 2,
	  .at_rest = true,
	  .empty = true,
	  .refuse = REFUSE_DELETE,
	  .alone = true,
	  .kinds = F_STOP,
	  .commit = { &c_none, &c_group } },
	{ .name = "the VRF, and the kernel refuses once or twice",
	  .n_commit = 3,
	  .commits = 1,
	  .faults = 1,
	  .all_faults = 2,
	  .at_rest = true,
	  .empty = true,
	  .vrfs = true,
	  .refuse = REFUSE_ONCE,
	  .kinds = F_VRF,
	  .commit = { &c_none, &c_group, &c_moved } },
};

static const struct {
	enum refusals refuse;
	const char *name;
} for_ever[] = {
	{ REFUSE_HOLD, "the hold" },	     { REFUSE_RELEASE, "the end of the hold" },
	{ REFUSE_ADDR_IN, "the addresses" }, { REFUSE_ADDR_OUT, "the end of the addresses" },
	{ REFUSE_ENTRY_IN, "the entry" },    { REFUSE_ENTRY_OUT, "the end of the entry" },
	{ REFUSE_FILTER_IN, "the filter" },  { REFUSE_FILTER_OUT, "the end of the filter" },
	{ REFUSE_MAKE, "to make a device" }, { REFUSE_DELETE, "to delete a device" },
};

static const struct walk refused[] = {
	{ .n_commit = 3,
	  .commits = 1,
	  .all_commits = 2,
	  .faults = 1,
	  .at_rest = true,
	  .kinds = F_STOP | F_KILL | F_FLAP | F_HAND,
	  .commit = { &c_none, &c_set, &c_addr } },
	{ .n_commit = 2,
	  .commits = 1,
	  .all_commits = 2,
	  .faults = 1,
	  .at_rest = true,
	  .kinds = F_STOP | F_KILL | F_FLAP | F_HAND,
	  .empty = true,
	  .commit = { &c_none, &c_group } },
	{ .n_commit = 3,
	  .commits = 1,
	  .all_commits = 2,
	  .faults = 1,
	  .at_rest = true,
	  .kinds = F_FLAP | F_HAND,
	  .commit = { &c_none, &c_standby, &c_set } },
};

static const char *const refused_names[] = { "a gateway", "a group", "a backup that routes" };

/* ---- a rule left out ---- */

/* the walks by what they have in them */
enum {
	W_COMMITS,
	W_START,
	W_SOURCE,
	W_GROUPS,
	W_TWO_DEVICES,
	W_DEVICE,
	W_DEVICE_COMMIT,
	W_HAND,
	W_DAEMONS,
	W_DAEMONS_COMMIT,
	W_DAEMON_DEVICE,
	W_TWO_DEVICES_FAULTS,
	W_GROUP_FAULTS,
	W_REFUSED,
	W_FILE,
	W_ALONE,
	W_BOTH_AND_ONE,
	W_FULL,
	W_VRF,
	W_VRF_FAULTS,
	W_OPERATORS,
	W_GROUP_FILE,
	W_TWINS,
	W_TWINS_REFUSED,
	W_TWINS_END,
	W_GROUP_END,
	W_VRF_REFUSED,
	W_EVER, /* and the refusal */
};

static const struct {
	const char *what, *rule;
	unsigned int walk, faults; /* one of for_ever[] where the walk is W_EVER */
	uint32_t kinds;		   /* of the faults, where it is not all of the walk */
	const char *const *breaks;
} without[] = {
	{ "two elections get one device", "ONE_RUN_PER_DEVICE", W_COMMITS, 0, 0, &P_TWICE },
	{ "another device with the MAC goes for the one of the run", "IDENTITY", W_DEVICE, 0, 0,
	  &P_TWO },
	{ "an answer that a message has crossed counts", "CROSSED", W_HAND, 0, 0, &P_HALF },
	{ "what is shown counts while the opposite is asked for", "ASKED_ENDS_SHOWN", W_SOURCE, 0,
	  0, &P_GOODBYE },
	{ "a request that is out ends with its device", "STRAYS", W_DEVICE_COMMIT, 0, 0,
	  &P_NOBODY },
	{ "what nobody wants goes before its run is over", "LEAVES_BEHIND_THE_RUN", W_EVER,
	  REFUSE_ENTRY_OUT, 0, &P_SILENT },
	{ "what nobody wants goes while an old vrrpd runs on it", "LEAVES_WHEN_VRRPD_KNOWS",
	  W_DAEMON_DEVICE, 2, F_KILL | F_STOP, &P_SILENT },
	{ "vrrpd keeps a pointer to a device that went", "vrrpd: a pointer to a device that went",
	  W_GROUP_FAULTS, 0, 0, &P_CRASH },
	{ "vrrpd advertises out of the parent, before the device is open",
	  "vrrpd: out of the parent", W_DAEMONS, 0, 0, &P_SILENT },
	{ "an address that was taken off does not come back", "REPAIR", W_HAND, 0, 0, &P_SILENT },
	{ "zebra ends without a wait", "END_WAITS", W_DAEMONS, 0, 0, &P_END },
	{ "vrrpd ends its router with the parent's source address",
	  "vrrpd: ends its router with the source address", W_HAND, 0, 0, &P_GOODBYE },
	{ "a new zebra waits for its configuration before it holds", "START_CLOSES", W_DAEMONS, 0,
	  0, &P_TWO },
	{ "a new zebra does not ask what vrrpd still runs", "INVENTORY", W_DAEMONS, 0, 0,
	  &P_TWICE },
	{ "a refusal for ever is not shown", "REFUSAL_IS_SHOWN", W_EVER, REFUSE_HOLD, 0, &P_SHOWN },
	{ "a hold that is asked for goes for one that is there", "SHOWN_NOT_ASKED", W_COMMITS, 0,
	  0, &P_GOODBYE },
	{ "vrrpd reads the configuration itself", "vrrpd: reads the configuration", W_COMMITS, 0,
	  0, &P_GOODBYE },
	{ "vrrpd ends its routers at a new session", "vrrpd: ends its routers at a new session",
	  W_DAEMONS, 0, 0, &P_GOODBYE },
	{ "vrrpd ends its router with one of its two devices",
	  "vrrpd: ends its router with a device", W_TWO_DEVICES_FAULTS, 0, 0, &P_GOODBYE },
	{ "vrrpd ends at once when it is told to", "vrrpd: ends at once", W_DAEMONS, 0, 0,
	  &P_GOODBYE },
	{ "a word is said before vrrpd's session", "WORDS_ARE_HEARD", W_DAEMONS, 0, 0, &P_LOST },
	{ "the last word of a run is taken back", "LAST_WORD_COUNTS", W_START, 0, 0, &P_GOODBYE },
	{ "a router told to step back is opened again before it did", "BACK_IS_ANSWERED",
	  W_REFUSED, 2, F_HAND, &P_GOODBYE },
	{ "a goodbye with the address still on the held device", "HELD_WITHOUT_ADDRESS",
	  W_GROUP_FAULTS, 0, 0, &P_GOODBYE },
	{ "a goodbye without a hold", "SHUT_IS_SILENT", W_EVER, REFUSE_HOLD, 0, &P_GOODBYE },
	{ "a device opens before it is whole", "WHOLE_BEFORE_OPEN", W_START, 0, 0, &P_HALF },
	{ "an address comes before the hold", "HOLD_BEFORE_ADDRESS", W_START, 0, 0, &P_HALF },
	{ "a put does not wait for its record", "zebra: a put waits for its record", W_FULL, 0, 0,
	  &P_FILE },
	{ "what a vrrpd ran stays that died before its session",
	  "zebra: what is told before a session stays without one", W_DAEMONS, 0, 0, &P_REST },
	{ "a master keeps what it has when the rest is refused", "ALL_OR_NONE", W_EVER,
	  REFUSE_RELEASE, 0, &P_TWO },
	{ "a device that zebra made stays in the VRF that the parent has left", "VRF_OF_PARENT",
	  W_VRF, 0, 0, &P_REST },
	{ "a device that zebra made stays beside that of the operator's", "SURPLUS_GOES", W_TWINS,
	  0, 0, &P_REST },
	{ "one that is beside it counts as closed", "SURPLUS_IS_TOLD", W_TWINS_END, 0, 0, &P_SAYS },
	{ "one that nobody wants counts as closed", "UNWANTED_IS_TOLD", W_GROUP_END, 0, 0,
	  &P_SAYS },
	{ "one that nobody wants stays when zebra ends", "UNWANTED_GOES_AT_THE_END",
	  W_GROUP_FAULTS, 0, 0, &P_LATE },
	{ "or when no vrrpd has come until then", "THE_END_WAITS_FOR_NO_VRRPD", W_GROUP_FAULTS, 0,
	  0, &P_SAYS },
};

static struct walk one;

/* A device of the operator's, or one that zebra makes */
static const struct walk *walk_ever(enum refusals refuse, unsigned int of)
{
	one = refused[of];
	one.name = for_ever[refuse - REFUSE_HOLD].name;
	one.refuse = refuse;
	return &one;
}

static bool report(const char *what, const struct result *r)
{
	printf("%s: %s\n", what, r->red ?: "OK");
	printf("    %u commits, %u faults: %u states, %" PRIu64
	       " transitions, depth %u, %u ends, %u states with zebra killed and two gateways\n",
	       r->commits, r->faults, r->states, r->steps, r->depth, r->rests, r->excused);
	if (verbose)
		printf("    a state has up to %u bits\n", most);
	fflush(stdout);
	return !r->red;
}

/* What is left out has to break that very promise */
static bool report_broken(const char *what, const char *const *promise)
{
	struct result r;
	bool ok;

	expects = *promise;
	r = walk_all();
	expects = NULL;
	ok = r.red == *promise;
	printf("without: %s: %s\n", what,
	       ok ? "OK" : "it is not needed, or the world does not show it");
	printf("    after %u states: %s\n", r.states, r.red ?: "nothing");
	fflush(stdout);
	return ok;
}

int main(int argc, char **argv)
{
	int c, only = -1, plant = -1;
	bool ok = true;

	/* -a: the long run, -v: the way to what breaks, -w, -f: one walk, one rule left out */
	while ((c = getopt(argc, argv, "avw:f:")) != -1) {
		if (c == 'a')
			long_run = true;
		else if (c == 'v')
			verbose = true;
		else if (c == 'w')
			only = atoi(optarg);
		else if (c == 'f')
			plant = atoi(optarg);
	}
	for (unsigned int i = 0; i < array_size(walks) && plant < 0; i++) {
		struct result r;

		if (only >= 0 && (int)i != only)
			continue;
		walk = &walks[i];
		r = walk_all();
		ok = report(walk->name, &r) && ok;
	}
	for (unsigned int i = 0;
	     i < array_size(refused) * array_size(for_ever) && only < 0 && plant < 0; i++) {
		const unsigned int of = i % array_size(refused);
		struct result r;
		char what[96];

		/* zebra makes and deletes no device of a gateway */
		if (for_ever[i / array_size(refused)].refuse >= REFUSE_MAKE && of != 1)
			continue;

		walk = walk_ever(for_ever[i / array_size(refused)].refuse, of);
		snprintfrr(what, sizeof(what), "%s refused for ever, %s", walk->name,
			   refused_names[of]);
		r = walk_all();
		ok = report(what, &r) && ok;
	}
	long_run = false;
	for (unsigned int i = 0; i < array_size(without) && only < 0; i++) {
		if (plant >= 0 && (int)i != plant)
			continue;
		if (without[i].walk == W_EVER)
			walk = walk_ever(without[i].faults, 0);
		else {
			one = walks[without[i].walk];
			one.faults = without[i].faults ?: one.faults;
			one.kinds = without[i].kinds ?: one.kinds;
			walk = &one;
		}
		fault = without[i].rule;
		ok = report_broken(without[i].what, without[i].breaks) && ok;
		fault = NULL;
	}
	if (only < 0 && plant < 0) {
		today = true;
		walk = &walks[W_DAEMON_DEVICE];
		ok = report_broken("all of the owner, when all of FRR stops", &P_TWO) && ok;
		ok = report_broken("all of the owner, when zebra stops", &P_SILENT) && ok;
	}
	printf("%s\n", ok ? "end." : "FAILED");
	return !ok;
}
