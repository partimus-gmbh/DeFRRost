// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Whose a macvlan is, in a world in which others make, delete and rename macvlans at any
 * time, the kernel says later what it did, and zebra is killed at each point. Every order of
 * events is walked within a bound, and the promises are checked in each state.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <stdbool.h>
#include <string.h>

#include "lib/jhash.h"
#include "lib/printfrr.h"

/* The rule that the walk leaves out. NULL: none */
static const char *fault;

static bool rule_holds(const char *name)
{
	return !fault || strcmp(fault, name);
}
#define VNAME_RULE(name) rule_holds(#name)
/* more than a walk asks for: no name comes round */
#define VNAME_MAX 15

/* the rules themselves, with one left out or none */
#include "zebra/zebra_vown_name.c"

/*
 * ---- the world ----
 *
 * One group wants one device, with MAC 1 on the parent 1. A name is a number, 0 is one that
 * zebra gives to no device. The kernel gives no ifindex twice.
 */

#define DEVS  4
#define MSGS  6
#define LINES 4
/* the names that somebody else gives: the ones that zebra comes to first */
#define NAMES 3

enum req {
	REQ_NONE,
	REQ_MAKE, /* it is on its way to the kernel */
	REQ_MADE, /* the answer is on its way to zebra */
	REQ_REFUSED,
	REQ_DELETE,
	REQ_DELETED,
};

struct dev {
	uint8_t ifindex; /* 0: there is none */
	uint8_t name, mac, parent;
};

/* bytes alone: two states are the same if their bytes are */
struct world {
	/* the kernel */
	struct {
		struct dev d;
		uint8_t zebras; /* zebra made it, and nobody has given it another name */
		uint8_t made;	/* the name with which zebra made it */
		uint8_t twins;	/* the names that somebody gave it with zebra's MAC and parent */
		uint8_t either; /* nobody can know whose it is */
	} dev[DEVS];
	uint8_t last_ifindex;
	uint8_t twins; /* of all devices that there were */
	/* zebra's request, one at a time, and what zebra has not read yet */
	uint8_t req, req_name, req_dev; /* req_dev: the ifindex that is meant */
	uint8_t n_msg;
	struct {
		struct dev d;
		uint8_t there;
	} msg[MSGS];

	/* the file, and whether it was lost or can not be written */
	struct {
		uint8_t used;
		struct dev d;
	} line[LINES];
	uint8_t lost, full;
	uint8_t made;	/* the ifindex of the device that zebra made last */
	uint8_t unseen; /* it was gone again when the answer came, and only had the wrong MAC */

	/* zebra */
	uint8_t runs, configured;
	uint8_t last;	      /* the number of the last name */
	uint8_t picked[2];    /* the numbers in the life of this zebra, a bit for each */
	uint8_t state, asked; /* struct vname: its state and name */
	uint8_t waiting, gone;
	struct {
		struct dev d;
		uint8_t zebras, waits, deleted;
		uint8_t doubt; /* the kernel can have made another one: it is in no line */
	} link[DEVS];

	uint8_t wanted; /* the group is configured */

	/* what may still happen */
	uint8_t hands, kills, commits, faults;
};

struct walk {
	const char *name;
	uint8_t hands, kills, commits, faults;
	bool strict; /* what nobody can know counts, too */
};

static const struct walk *walk;

/* ---- the promises ---- */

static const char *const P_DELETES = "zebra deletes a device that it did not make";
static const char *const P_TAKES = "zebra takes a device for its own that it did not make";
static const char *const P_LEAVES = "a device that zebra made is left behind";
static const char *const P_NONE = "it comes to rest without a device for the group";
static const char *const P_TWO = "it comes to rest with two devices of zebra's";
static const char *const P_FILE = "a device is made that no line names";
static const char *const P_AGAIN = "a name is asked for twice in the life of a zebra";
static const char *const P_HAD = "a name is asked for that another device is known to have";

static const char *red;

static void breaks(const char *promise)
{
	red = red ?: promise;
}

/* ---- a device in numbers, and as the rules have it ---- */

static struct vname_dev as_dev(const struct dev *d)
{
	struct vname_dev v = { .ifindex = d->ifindex, .parent = d->parent };

	v.mac.octet[5] = d->mac;
	if (d->name)
		snprintfrr(v.name, sizeof(v.name), "frr-v%u", d->name);
	else
		strlcpy(v.name, "mine", sizeof(v.name));
	return v;
}

static struct vname vname_out(const struct world *w)
{
	const struct dev d = { w->waiting, w->asked, 1, 1 };

	return (struct vname){ .state = w->state, .dev = as_dev(&d), .gone = w->gone };
}

static void vname_in(struct world *w, const struct vname *n)
{
	w->state = n->state;
	w->waiting = n->dev.ifindex;
	w->gone = n->gone;
	if (n->state == VNAME_IDLE)
		w->asked = w->waiting = w->gone = 0;
}

/* ---- the kernel ---- */

static int dev_named(const struct world *w, uint8_t name)
{
	for (int i = 0; i < DEVS; i++)
		if (w->dev[i].d.ifindex && w->dev[i].d.name == name)
			return i;
	return -1;
}

static int dev_free(const struct world *w)
{
	for (int i = 0; i < DEVS; i++)
		if (!w->dev[i].d.ifindex)
			return i;
	return -1;
}

static void tell(struct world *w, const struct dev *d, bool there)
{
	if (!w->runs)
		return;
	assert(w->n_msg < MSGS);
	w->msg[w->n_msg].d = *d;
	w->msg[w->n_msg++].there = there;
}

static void dev_make(struct world *w, uint8_t name, uint8_t mac, uint8_t parent, bool zebras)
{
	int i = dev_free(w);

	memset(&w->dev[i], 0, sizeof(w->dev[i]));
	w->dev[i].d = (struct dev){ ++w->last_ifindex, name, mac, parent };
	w->dev[i].zebras = zebras;
	w->dev[i].made = zebras ? name : 0;
	tell(w, &w->dev[i].d, true);
}

static void dev_delete(struct world *w, int i)
{
	const struct dev d = w->dev[i].d;

	memset(&w->dev[i], 0, sizeof(w->dev[i]));
	tell(w, &d, false);
}

static bool line_is(const struct world *w, uint8_t ifindex, uint8_t name)
{
	for (int i = 0; i < LINES; i++)
		if (w->line[i].used && w->line[i].d.ifindex == ifindex && w->line[i].d.name == name)
			return true;
	return false;
}

/*
 * The kernel deletes by the name. Where somebody has given it to another device than the one
 * that zebra means, and zebra has not read of it, that one goes
 */
static void kernel_does(struct world *w, bool refuses)
{
	int i = dev_named(w, w->req_name);

	if (w->req == REQ_MAKE) {
		if (i >= 0 || refuses) {
			/* that one is another one for sure */
			if (i >= 0 && !w->dev[i].zebras)
				w->dev[i].either = 0;
			w->req = REQ_REFUSED;
			return;
		}
		if (!line_is(w, 0, w->req_name))
			breaks(P_FILE);
		dev_make(w, w->req_name, 1, 1, true);
		w->made = w->last_ifindex;
		/* which of the two with one name, one parent and one MAC it made is not said */
		for (i = 0; i < DEVS && !walk->strict; i++)
			if (w->twins & 1 << w->req_name && (w->dev[i].twins & 1 << w->req_name ||
							    w->dev[i].d.ifindex == w->last_ifindex))
				w->dev[i].either = 1;
		w->req = REQ_MADE;
		return;
	}
	w->req = REQ_DELETED;
	if (i < 0)
		return;
	if (!w->dev[i].zebras && !w->dev[i].either &&
	    (walk->strict || w->dev[i].d.ifindex == w->req_dev))
		breaks(P_DELETES);
	dev_delete(w, i);
}

/* ---- zebra ---- */

static int link_of(const struct world *w, uint8_t ifindex)
{
	for (int i = 0; ifindex && i < DEVS; i++)
		if (w->link[i].d.ifindex == ifindex)
			return i;
	return -1;
}

static void link_read(struct world *w, const struct dev *d)
{
	int i = link_of(w, d->ifindex);

	for (int k = 0; k < DEVS && i < 0; k++)
		if (!w->link[k].d.ifindex)
			i = k;
	assert(i >= 0);
	w->link[i].d = *d;
}

/* What the file is to have, all of it or nothing of it */
static void file_keep(struct world *w)
{
	unsigned int n = 0;

	if (w->full)
		return;
	memset(w->line, 0, sizeof(w->line));
	if (w->state != VNAME_IDLE) {
		w->line[n].used = 1;
		w->line[n++].d = (struct dev){ 0, w->asked, 1, 1 };
	}
	for (int i = 0; i < DEVS; i++) {
		if (!w->link[i].d.ifindex || !w->link[i].zebras || w->link[i].doubt)
			continue;
		assert(n < LINES);
		w->line[n].used = 1;
		w->line[n++].d = w->link[i].d;
	}
}

static const struct world *looks; /* of name_taken() */

static bool name_taken(const char *name)
{
	for (int i = 0; i < DEVS; i++)
		if (looks->link[i].d.ifindex && !strcmp(as_dev(&looks->link[i].d).name, name))
			return true;
	return false;
}

static void zebra_asks(struct world *w)
{
	struct ethaddr mac = { .octet = { [5] = 1 } };
	char name[IFNAMSIZ];
	uint32_t last = w->last;
	struct vname n = {};
	unsigned int number;

	looks = w;
	assert(vname_pick(&last, name_taken, name, sizeof(name)));
	number = vname_number(name);
	assert(number);
	if (name_taken(name))
		breaks(P_HAD);
	if (w->picked[number / 8] & 1 << number % 8)
		breaks(P_AGAIN);
	w->picked[number / 8] |= 1 << number % 8;
	w->unseen = 0;
	w->last = last;
	vname_ask(&n, 1, &mac, name);
	vname_in(w, &n);
	w->asked = number;
	if (rule_holds("LINE_BEFORE_REQUEST"))
		file_keep(w);
	if (rule_holds("LINE_BEFORE_REQUEST") && !line_is(w, 0, number)) {
		/* it can not be written: nothing is asked for */
		memset(&n, 0, sizeof(n));
		vname_in(w, &n);
		return;
	}
	w->req = REQ_MAKE;
	w->req_name = number;
}

/* What zebra does with what it knows: the wire around the step, for one MAC */
static void zebra_does(struct world *w)
{
	bool others = false;
	int ours = -1;

	if (!w->runs)
		return;
	for (int i = 0; i < DEVS; i++) {
		if (!w->link[i].d.ifindex || w->link[i].waits)
			continue;
		if (w->link[i].zebras && w->link[i].d.mac == 1 && ours < 0)
			ours = i;
		others = others ||
			 (!w->link[i].zebras && w->link[i].d.mac == 1 && w->link[i].d.parent == 1);
	}
	file_keep(w);
	if (!w->configured || w->req)
		return;
	for (int i = 0; i < DEVS; i++) {
		if (!w->link[i].d.ifindex || !w->link[i].zebras || w->link[i].deleted ||
		    (w->wanted && i == ours && !others))
			continue;
		w->link[i].deleted = 1;
		w->req = REQ_DELETE;
		w->req_name = w->link[i].d.name;
		w->req_dev = w->link[i].d.ifindex;
		return;
	}
	if (w->wanted && ours < 0 && !others && w->state == VNAME_IDLE && !w->full)
		zebra_asks(w);
}

static void zebra_reads(struct world *w)
{
	const struct vname_dev is = as_dev(&w->msg[0].d);
	const struct dev d = w->msg[0].d;
	const bool there = w->msg[0].there;
	struct vname n = vname_out(w);
	int i = link_of(w, d.ifindex);

	memmove(&w->msg[0], &w->msg[1], sizeof(w->msg) - sizeof(w->msg[0]));
	memset(&w->msg[MSGS - 1], 0, sizeof(w->msg[0]));
	w->n_msg--;
	/* nobody can tell it from one of somebody else's that was there before it */
	if (i >= 0 && w->state == VNAME_OUT && d.ifindex == w->made && !w->link[i].waits &&
	    w->link[i].d.name == w->asked && (!there || d.name != w->asked))
		w->unseen = 1;
	if (!there) {
		vname_gone(&n, d.ifindex);
		vname_in(w, &n);
		if (i >= 0)
			memset(&w->link[i], 0, sizeof(w->link[i]));
		zebra_does(w);
		return;
	}
	if (i >= 0 && w->link[i].zebras) {
		const struct vname_dev was = as_dev(&w->link[i].d);

		w->link[i].zebras = vname_stays(&was, &is);
		w->link[i].doubt = w->link[i].doubt && w->link[i].zebras;
		w->link[i].d = d;
	} else {
		const enum vname_whose whose = vname_told(&n, &is);

		vname_in(w, &n);
		link_read(w, &d);
		i = link_of(w, d.ifindex);
		w->link[i].zebras = whose == VNAME_ZEBRAS;
		w->link[i].waits = whose == VNAME_WAITS;
		w->link[i].doubt = whose == VNAME_ZEBRAS && n.state == VNAME_DONE;
	}
	zebra_does(w);
}

static void zebra_answered(struct world *w)
{
	struct vname n = vname_out(w);
	const uint8_t req = w->req, name = w->req_name;
	enum vname_whose whose;
	uint32_t ifindex;
	bool again;
	int i;

	w->req = w->req_name = w->req_dev = 0;
	if (req != REQ_DELETED) {
		whose = vname_answer(&n, req == REQ_MADE, &ifindex, &again);
		i = link_of(w, ifindex);
		if (i >= 0) {
			w->link[i].waits = 0;
			w->link[i].zebras = whose == VNAME_ZEBRAS;
		}
		for (i = 0; n.state == VNAME_DONE && i < DEVS; i++) {
			const struct vname_dev is = as_dev(&w->link[i].d);

			if (!w->link[i].d.ifindex || w->link[i].zebras ||
			    vname_told(&n, &is) != VNAME_ZEBRAS)
				continue;
			w->link[i].zebras = 1;
			w->link[i].doubt = n.state == VNAME_DONE;
		}
		vname_in(w, &n);
	} else {
		const struct vname_dev was = as_dev(&(struct dev){ .name = name });

		(void)vname_deleted(&n, was.name);
		vname_in(w, &n);
	}
	zebra_does(w);
}

static void zebra_killed(struct world *w)
{
	w->runs = w->configured = w->last = w->state = w->asked = w->waiting = w->gone = 0;
	w->req = w->req_name = w->req_dev = w->n_msg = w->unseen = 0;
	memset(w->picked, 0, sizeof(w->picked));
	memset(w->msg, 0, sizeof(w->msg));
	memset(w->link, 0, sizeof(w->link));
}

static void dev_either(struct world *w, uint8_t ifindex)
{
	for (int i = 0; i < DEVS; i++)
		if (w->dev[i].d.ifindex == ifindex && !w->dev[i].zebras)
			w->dev[i].either = 1;
}

static void zebra_starts(struct world *w)
{
	w->runs = 1;
	for (int i = 0; i < DEVS; i++) {
		if (!w->dev[i].d.ifindex)
			continue;
		link_read(w, &w->dev[i].d);
		/* it was never heard of, and somebody has given it another MAC: it is let be */
		if (w->dev[i].zebras && w->dev[i].d.mac != 1 &&
		    !line_is(w, w->dev[i].d.ifindex, w->dev[i].d.name))
			w->dev[i].either = 1;
	}
	for (int l = 0; l < LINES; l++) {
		const struct vname_dev line = as_dev(&w->line[l].d);

		if (!w->line[l].used)
			continue;
		w->last = MAX(w->last, w->line[l].d.name);
		for (int i = 0; i < DEVS; i++) {
			const struct vname_dev is = as_dev(&w->link[i].d);

			if (!w->link[i].d.ifindex || !vname_found(&line, &is))
				continue;
			w->link[i].zebras = 1;
			/* somebody has made it with all that a line without an ifindex has */
			if (!walk->strict && !line.ifindex && w->link[i].d.mac == 1 &&
			    w->link[i].d.parent == 1)
				dev_either(w, w->link[i].d.ifindex);
		}
	}
	zebra_does(w);
}

/* ---- the events ---- */

enum kind {
	E_KERNEL, /* it does what it was asked for */
	E_READS,  /* zebra reads what the kernel tells of */
	E_ANSWER, /* zebra has the answer */
	E_CONFIG, /* the zebra that has begun has its configuration */
	E_START,
	/* those come by themselves, the others are few */
	E_REFUSES, /* the kernel does not do it, for a reason of its own */
	E_KILL,
	E_COMMIT, /* the group comes or goes */
	E_LOST,	  /* the file is lost, or cut, which is the same to the next zebra */
	E_FULL,	  /* it can not be written */
	E_ROOM,	  /* it can be again */
	E_MAKES,  /* somebody makes a device: a is its name, b what it has of zebra's */
	E_DELETES,
	E_RENAMES, /* a is the device, b its name */
	/*
	 * b: of the one that zebra made, which has the new one in all that zebra reads of it. The
	 * kernel tells of each change as it was then, so of the others nothing else is walked
	 */
	E_MAC,
};

static const char *const kind_names[] = {
	"the kernel does it",
	"zebra reads a message",
	"zebra reads the answer",
	"zebra is configured",
	"zebra starts",
	"the kernel refuses",
	"zebra is killed",
	"a commit",
	"the file is lost",
	"the file can not be written",
	"the file can be written",
	"somebody makes a device",
	"somebody deletes one",
	"somebody renames one",
	"somebody changes a MAC",
};

struct happens {
	uint8_t kind, a, b;
};

#define MAY 64

/* what a device that somebody makes has of the one that zebra asks for, but the name */
enum has {
	HAS_NAME,   /* the name alone: it has another MAC */
	HAS_MAC,    /* another name */
	HAS_PARENT, /* name and MAC, on another parent */
	HAS_ALL,
};

static bool unread(const struct world *w, uint8_t ifindex)
{
	for (int i = 0; i < w->n_msg; i++)
		if (w->msg[i].d.ifindex == ifindex)
			return true;
	return false;
}

static unsigned int may_happen(const struct world *w, struct happens *list)
{
	unsigned int n = 0;

#define MAY_BE(...) (list[n++] = (struct happens){ __VA_ARGS__ })
	if (w->req == REQ_MAKE || w->req == REQ_DELETE)
		MAY_BE(E_KERNEL);
	if (w->n_msg)
		MAY_BE(E_READS);
	if (w->req == REQ_MADE || w->req == REQ_REFUSED || w->req == REQ_DELETED)
		MAY_BE(E_ANSWER);
	if (w->runs && !w->configured)
		MAY_BE(E_CONFIG);
	if (!w->runs)
		MAY_BE(E_START);
	if (w->faults && w->req == REQ_MAKE)
		MAY_BE(E_REFUSES);
	if (w->kills && w->runs)
		MAY_BE(E_KILL);
	if (w->commits)
		MAY_BE(E_COMMIT);
	if (w->faults && !w->runs && !w->lost)
		MAY_BE(E_LOST);
	if (w->faults && !w->full)
		MAY_BE(E_FULL);
	if (w->full)
		MAY_BE(E_ROOM);
	/* room for the messages of what is on its way */
	if (!w->hands || w->n_msg + 3 > MSGS)
		return n;
	for (uint8_t name = 0; name <= NAMES && dev_free(w) >= 0; name++) {
		if (name && dev_named(w, name) >= 0)
			continue;
		if (!name) {
			if (dev_named(w, 0) < 0)
				MAY_BE(E_MAKES, 0, HAS_MAC);
			continue;
		}
		MAY_BE(E_MAKES, name, HAS_NAME);
		MAY_BE(E_MAKES, name, HAS_PARENT);
		MAY_BE(E_MAKES, name, HAS_ALL);
	}
	for (uint8_t i = 0; i < DEVS; i++) {
		const struct dev *d = &w->dev[i].d;

		if (!d->ifindex)
			continue;
		MAY_BE(E_DELETES, i);
		MAY_BE(E_MAC, i, 0);
		if (d->ifindex == w->made && unread(w, d->ifindex))
			MAY_BE(E_MAC, i, 1);
		for (uint8_t name = 0; name <= NAMES; name++)
			if (name != d->name && dev_named(w, name) < 0)
				MAY_BE(E_RENAMES, i, name);
	}
	assert(n <= MAY);
	return n;
}

/* Somebody has made a device, or changed one */
static void by_hand(struct world *w)
{
	for (int i = 0; i < DEVS; i++) {
		const struct dev *d = &w->dev[i].d;

		if (!d->ifindex || w->dev[i].zebras || !d->name || d->parent != 1)
			continue;
		if (w->unseen && w->state != VNAME_IDLE && w->asked == d->name && !walk->strict)
			w->dev[i].either = 1;
		if (d->mac != 1)
			continue;
		w->twins |= 1 << d->name;
		w->dev[i].twins |= 1 << d->name;
		if (w->state != VNAME_IDLE && w->asked == d->name && !walk->strict)
			w->dev[i].either = 1;
	}
}

static void apply(struct world *w, struct happens h)
{
	switch ((enum kind)h.kind) {
	case E_KERNEL:
		kernel_does(w, false);
		break;
	case E_REFUSES:
		w->faults--;
		kernel_does(w, true);
		break;
	case E_READS:
		zebra_reads(w);
		break;
	case E_ANSWER:
		zebra_answered(w);
		break;
	case E_CONFIG:
		w->configured = 1;
		zebra_does(w);
		break;
	case E_START:
		zebra_starts(w);
		break;
	case E_KILL:
		w->kills--;
		zebra_killed(w);
		break;
	case E_COMMIT:
		w->commits--;
		w->wanted = !w->wanted;
		zebra_does(w);
		break;
	case E_LOST:
		w->faults--;
		w->lost = 1;
		memset(w->line, 0, sizeof(w->line));
		break;
	case E_FULL:
		w->faults--;
		w->full = 1;
		break;
	case E_ROOM:
		w->full = 0;
		zebra_does(w);
		break;
	case E_MAKES:
		w->hands--;
		dev_make(w, h.a, h.b == HAS_NAME ? 2 : 1, h.b == HAS_PARENT ? 2 : 1, false);
		break;
	case E_DELETES:
		w->hands--;
		dev_delete(w, h.a);
		break;
	case E_RENAMES:
		w->hands--;
		w->dev[h.a].d.name = h.b;
		w->dev[h.a].zebras = 0;
		/* and its own one again: a zebra that runs has read of it, to the next it is as it was */
		if (h.b && h.b == w->dev[h.a].made)
			w->dev[h.a].either = 1;
		tell(w, &w->dev[h.a].d, true);
		break;
	case E_MAC:
		w->hands--;
		w->dev[h.a].d.mac = 3 - w->dev[h.a].d.mac;
		for (int i = 0; h.b && i < w->n_msg; i++)
			if (w->msg[i].d.ifindex == w->dev[h.a].d.ifindex)
				w->msg[i].d.mac = w->dev[h.a].d.mac;
		tell(w, &w->dev[h.a].d, true);
		break;
	}
	by_hand(w);
}

/* ---- what holds in each state, and what holds at rest ---- */

static void check(const struct world *w)
{
	unsigned int zebras = 0, usable = 0;

	for (int i = 0; i < DEVS; i++) {
		const int l = link_of(w, w->dev[i].d.ifindex);

		if (!w->dev[i].d.ifindex)
			continue;
		if (l >= 0 && w->link[l].zebras && !w->dev[i].zebras && !w->dev[i].either &&
		    !unread(w, w->dev[i].d.ifindex))
			breaks(P_TAKES);
		zebras += w->dev[i].zebras && !w->dev[i].either;
		usable += w->dev[i].d.mac == 1 && w->dev[i].d.parent == 1;
	}
	if (!w->runs || !w->configured || w->req || w->n_msg)
		return;
	if (!w->lost && !w->wanted && zebras)
		breaks(P_LEAVES);
	if (!w->lost && zebras > 1)
		breaks(P_TWO);
	if (w->wanted && !w->full && !w->unseen && !usable)
		breaks(P_NONE);
}

/* ---- the walk ---- */

struct node {
	struct world w;
	uint32_t parent;
	struct happens by;
};

static struct node *nodes;
static uint32_t *table, n_nodes, n_room, n_table;

static uint32_t *table_at(const struct world *w)
{
	uint32_t at = jhash(w, sizeof(*w), 0x5bd1e995) & (n_table - 1);

	while (table[at] && memcmp(&nodes[table[at] - 1].w, w, sizeof(*w)))
		at = (at + 1) & (n_table - 1);
	return &table[at];
}

static void node_add(const struct world *w, uint32_t parent, struct happens by)
{
	uint32_t *at;

	if (n_nodes * 2 >= n_table) {
		n_table = n_table ? n_table * 2 : 1 << 16;
		free(table);
		table = calloc(n_table, sizeof(*table));
		assert(table);
		for (uint32_t i = 0; i < n_nodes; i++)
			*table_at(&nodes[i].w) = i + 1;
	}
	at = table_at(w);
	if (*at)
		return;
	if (n_nodes == n_room) {
		n_room = n_room ? n_room * 2 : 1 << 16;
		nodes = realloc(nodes, n_room * sizeof(*nodes));
		assert(nodes);
	}
	nodes[n_nodes] = (struct node){ *w, parent, by };
	*at = ++n_nodes;
}

static void trace(uint32_t node)
{
	const struct node *n = &nodes[node];

	if (!node)
		return;
	trace(n->parent);
	printf("    %s %u %u\n", kind_names[n->by.kind], n->by.a, n->by.b);
}

/* The promise that is broken first, NULL: none */
static const char *walk_all(const struct walk *which)
{
	struct happens list[MAY], by = {};
	struct world w;

	walk = which;
	red = NULL;
	n_nodes = 0;
	if (n_table)
		memset(table, 0, n_table * sizeof(*table));
	memset(&w, 0, sizeof(w));
	w.runs = 1;
	w.hands = which->hands;
	w.kills = which->kills;
	w.commits = which->commits;
	w.faults = which->faults;
	w.wanted = 1;
	node_add(&w, 0, by);
	for (uint32_t i = 0; i < n_nodes; i++) {
		unsigned int n = may_happen(&nodes[i].w, list);

		for (unsigned int k = 0; k < n; k++) {
			w = nodes[i].w;
			apply(&w, list[k]);
			check(&w);
			if (red) {
				if (!fault && !which->strict) {
					printf("  %s\n", red);
					trace(i);
					printf("    %s %u %u\n", kind_names[list[k].kind],
					       list[k].a, list[k].b);
				}
				return red;
			}
			node_add(&w, i, list[k]);
		}
	}
	return NULL;
}

/* The last one is walked with the argument "long" alone: it takes 400 MB */
static const struct walk walks[] = {
	{ "two hands, a kill and a fault", .hands = 2, .kills = 1, .commits = 1, .faults = 1 },
	{ "two hands and two kills", .hands = 2, .kills = 2, .commits = 1 },
	{ "a hand, two kills and two faults", .hands = 1, .kills = 2, .commits = 2, .faults = 2 },
	{ "three commits, three kills and a fault", .kills = 3, .commits = 3, .faults = 1 },
	{ "three hands and a kill", .hands = 3, .kills = 1, .commits = 1 },
};

/*
 * Two things nobody can know: that a name was given to another device just before a request
 * that goes by it, and, of two devices with one name, parent and MAC, which one zebra has made,
 * as long as no line has its ifindex. The walks above let these two be, and nothing else
 */
static const struct walk strict[] = {
	{ "a name moves in front of a request", .hands = 2, .commits = 1, .strict = true },
	{ "a device has all that a line has", .hands = 1, .kills = 1, .strict = true },
};

static const struct {
	const char *fault;
	const char *const *promise;
} faults[] = {
	{ "PICKED_ONCE", &P_AGAIN },	    { "PICKED_IS_FREE", &P_HAD },
	{ "ASKED_HAS_THE_MAC", &P_TAKES },  { "THE_ANSWER_SAYS", &P_TAKES },
	{ "MADE_HAS_ANY_MAC", &P_NONE },    { "THE_OTHER_CAN_COME", &P_LEAVES },
	{ "GONE_IS_KEPT", &P_NONE },	    { "NAME_IS_KEPT", &P_TAKES },
	{ "THE_PARENT_COUNTS", &P_TAKES },  { "HEARD_HAS_THE_IFINDEX", &P_TAKES },
	{ "HEARD_HAS_THE_NAME", &P_TAKES }, { "LINE_BEFORE_REQUEST", &P_FILE },
};

static int failed;

static void result(const char *what, bool ok)
{
	printf("%s: %s\n", what, ok ? "OK" : "failed");
	failed = failed || !ok;
}

static void numbers(void)
{
	static const struct {
		const char *name;
		uint32_t number;
	} names[] = {
		{ "frr-v1", 1 },  { "frr-v15", 15 }, { "frr-v16", 0 },	       { "frr-v0", 0 },
		{ "frr-v", 0 },	  { "frr-v01", 0 },  { "frr-v3x", 0 },	       { "frr-v-3", 0 },
		{ "frr-v 3", 0 }, { "mine", 0 },     { "Frr-v3", 0 },	       { "frr-v%d", 0 },
		{ "frr-v+3", 0 }, { "", 0 },	     { "frr-v4294967297", 0 },
	};
	bool ok = true;

	for (unsigned int i = 0; i < array_size(names); i++)
		ok = ok && vname_number(names[i].name) == names[i].number;
	result("a name of zebra's has its number, and no other one has any", ok);
}

static const char *all_but; /* the name that is free */

static bool most_are_taken(const char *name)
{
	return !all_but || strcmp(name, all_but);
}

static void picks(void)
{
	char name[IFNAMSIZ];
	uint32_t last = 13;

	all_but = "frr-v2";
	result("behind the highest number the first ones come",
	       vname_pick(&last, most_are_taken, name, sizeof(name)) && last == 2 &&
		       !strcmp(name, "frr-v2"));
	all_but = NULL;
	result("where each name is taken there is none, and the last one stays",
	       !vname_pick(&last, most_are_taken, name, sizeof(name)) && last == 2);
}

int main(int argc, char **argv)
{
	const unsigned int n = array_size(walks) - !(argc > 1 && !strcmp(argv[1], "long"));
	char what[128];

	numbers();
	picks();
	for (unsigned int i = 0; i < n; i++) {
		const bool ok = !walk_all(&walks[i]);

		snprintfrr(what, sizeof(what), "%s", walks[i].name);
		result(what, ok);
		printf("  %u states\n", n_nodes);
	}
	for (unsigned int i = 0; i < array_size(faults); i++) {
		const char *broken = NULL;
		bool so = false;

		fault = faults[i].fault;
		for (unsigned int k = 0; k < n && !so; k++) {
			broken = walk_all(&walks[k]) ?: broken;
			so = broken == *faults[i].promise;
		}
		snprintfrr(what, sizeof(what), "without %s", faults[i].fault);
		result(what, so);
		printf("  %s\n", broken ?: "nothing breaks");
	}
	fault = NULL;
	result("nobody can know that a name has moved in front of a request",
	       walk_all(&strict[0]) == P_DELETES);
	result("nor who made a device that has all that a line has",
	       walk_all(&strict[1]) == P_TAKES);
	free(nodes);
	free(table);
	printf("end.\n");
	return failed;
}
