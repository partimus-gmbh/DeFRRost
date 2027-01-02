// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What bgpd tells zebra of an EVPN instance, in every order the two daemons
 * can come to: a remote MAC and the peers of an IRB MAC of a bridge domain,
 * the next hop of a segment of an L3VNI, while commits change what the
 * instance is.
 *
 * Both daemons are models, but for the parts that decide: bgpd's bindings
 * step with bgp_evpn_bd_bind_step() and bgp_evpn_link_bind_step(), zebra
 * finds the instance a message names with zevpn_msg_entry(). Four runs have
 * a bridge domain, and in each a commit can change another part of its name.
 * One has the L3VNI of a tenant, that a commit can replace or move to
 * another Linux VRF.
 *
 * From each configuration, with zebra's first announcement still under way,
 * a number of events happens: a commit, of which a daemon applies one more
 * than the other at most, the device goes or comes, the EVPN VRF does, the
 * tenant's Linux VRF does (bgpd reads that before or behind what ends with
 * it), a route or a path of a next hop changes, either daemon starts again.
 * A connection of bgpd that ended stays with zebra until it was read to its
 * end, beside the next one, and that beside a third. Between the events each
 * daemon applies the commits and reads, and zebra's queue runs, as far as
 * they like. Breadth first, every state once.
 *
 * The number of events is the only bound. A stream that is full ends the
 * program with an error. From every state the daemons run on without a
 * further event and have to come to rest, where what zebra has is told by
 * the configuration and the routes alone.
 *
 * Each planted fault breaks one rule of the daemons and has to be found.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "jhash.h"
#include "memory.h"

#include "zapi_evpn.h"

#include "bgpd/bgp_evpn_bd_bind.h"
#include "bgpd/bgp_evpn_link_bind.h"
#include "zebra/zebra_evpn_inst.h"

DEFINE_MTYPE_STATIC(LIB, TOLD_WORLD, "EVPN told test");

/* some faults need one event more than there is room for in the search of all states */
#define EVENTS_L3    2
#define EVENTS_FAULT 3
static unsigned int events;
/* the L3VNI with every event too: eight million states */
static bool wide;
static uint32_t places = 1U << 23;

/* the VRFs of the tenant: X, with another id each time it is made, and Y */
enum { NO_VRF, VRF_Y, VRF_X };

/* the names a run has: nobody's, the one it starts with, the one a commit changes it to */
enum { NOBODY, FIRST, OTHER, NAMES };
static struct zapi_evpn_name names[NAMES];

struct config {
	uint8_t name;
	bool in_y;
};
static const struct config l2_configs[] = { { NOBODY }, { FIRST }, { OTHER } };
static const struct config l3_configs[] = { { NOBODY }, { FIRST }, { OTHER }, { FIRST, true } };
static const struct config *configs;
static unsigned int n_configs;
static bool l3;

enum fault {
	NO_FAULT,
	F_NAME,
	F_QUEUE_VNI,
	F_QUEUE_NAME,
	F_INSTANCE,
	F_SELECTION,
	F_NO_RECALL,
	F_RECALL_FIRST,
	F_HALVES,
	F_OLD_SESSION,
	F_LISTED_SESSION,
	F_ITEM_SESSION,
	L2_FAULTS,
	F_HEADER_VRF = L2_FAULTS,
	F_QUEUE_VRF,
	F_BY_VRF,
	F_LEFT,
	F_UNPUBLISHED,
	F_HELD,
	F_ROUTE_HOLD,
	FAULTS,
};
static const char *const fault_names[FAULTS] = {
	[F_NAME] = "the name is not compared",
	[F_QUEUE_VNI] = "the queue holds the VNI alone",
	[F_QUEUE_NAME] = "the queue compares the name and not the incarnation",
	[F_INSTANCE] = "the incarnation is that of the instance and not of the inventory",
	[F_SELECTION] = "the queue does not ask for the EVPN VRF",
	[F_NO_RECALL] = "no recall at zebra's delete",
	[F_RECALL_FIRST] = "the recall in front of what waits",
	[F_HALVES] = "the two halves of the recall exchanged",
	[F_OLD_SESSION] = "an old session is heard",
	[F_LISTED_SESSION] = "an old session is heard again when the newest closes first",
	[F_ITEM_SESSION] = "what waits has no session",
	[F_HEADER_VRF] = "a next hop's message asks for the VRF of its header",
	[F_QUEUE_VRF] = "the queue loses the next hops of a VRF that goes",
	[F_BY_VRF] = "a next hop is applied through the VRF",
	[F_LEFT] = "the end of a publication leaves a next hop that a path still has",
	[F_UNPUBLISHED] = "an add asks for no publication",
	[F_HELD] = "an L3VNI without a VRF takes a next hop",
	[F_ROUTE_HOLD] = "a delete takes the hold of a route too",
};
static enum fault fault;

enum said {
	/* zebra's */
	ADD = 1,
	DEL,
	SYNC,
	X_COMES,
	X_GOES,
	/* bgpd's: to be applied by the queue, but for the peers */
	ASK,
	TELL,
	WITHDRAW,
	PEERS,
	NO_PEERS,
	RECALL,
	CLOSE,
	/* zebra's own in its queue: the RIB's look at a route's next hop */
	LOOK,
};

/* a message, and an item of zebra's queue */
struct msg {
	uint8_t what;
	uint8_t name;
	uint8_t vrf;
	uint8_t life;
	uint8_t selection;
	uint8_t session;
};

#define STREAM_MAX 24
struct stream_of {
	uint8_t n;
	struct msg msgs[STREAM_MAX];
};
/* CLOSING: bgpd's sessions that ended and are not read to their end */
enum { TO_BGPD, TO_ZEBRA, CLOSING, CLOSING_2, QUEUE, STREAMS };

#define COMMITS_MAX 4

/* All members are octets: two equal states are equal octets. */
struct state {
	uint8_t left; /* the events that can still happen */
	uint8_t commits[COMMITS_MAX];
	uint8_t n_commits, zebra_at, bgpd_at;

	/* zebra: what it finds, the instance it made of that, and what that has */
	bool device, selected;
	uint8_t selection, x, last_x, life;
	struct {
		uint8_t name, life, vrf, selection;
	} made;
	/* told by this session, 0: not there */
	uint8_t remote, peers;
	bool route_hold;
	bool route;
	/* the newest session that connected */
	uint8_t heard;

	/* bgpd: the object of its commit, what it wants to tell, and what it told by which name */
	bool up;
	uint8_t session;
	uint8_t bgpd_x;
	struct {
		uint8_t config, name, bind, more, vrf;
		bool published;
	} object;
	bool wants, hidden;
	uint8_t told;

	struct stream_of s[STREAMS];
};

enum rule {
	R_STEP,
	R_NAME,
	R_LIFE,
	R_SESSION,
	R_CLOSED,
	R_UNPUBLISHED,
	R_HELD,
	R_REST,
	R_ROUTE,
	R_ENDS,
	RULES,
};
static const char *const rules[RULES] = {
	[R_STEP] = "no binding is given an input it refuses",
	[R_NAME] = "what is applied is applied to the instance it names",
	[R_LIFE] = "what is applied is applied to the life of the instance that it was told for",
	[R_SESSION] = "nothing of a session is applied that is read behind the next one's connect",
	[R_CLOSED] = "no add of a session is applied behind its close",
	[R_UNPUBLISHED] = "bgpd tells nothing of what is not published",
	[R_HELD] = "an L3VNI that ends without its VRF has no next hop",
	[R_REST] = "at rest zebra has what bgpd means, and nothing else",
	[R_ROUTE] = "at rest a route holds its next hop exactly if it is there",
	[R_ENDS] = "the daemons come to rest",
};
static bool broken[RULES];
static bool any_broken;

static void hold(enum rule rule, bool holds)
{
	if (holds)
		return;
	broken[rule] = true;
	any_broken = true;
}

static unsigned int longest;

static void put(struct state *st, int stream, struct msg m)
{
	struct stream_of *s = &st->s[stream];

	if (s->n == STREAM_MAX) {
		printf("told: a stream of %u messages is too short\n", STREAM_MAX);
		exit(1);
	}
	s->msgs[s->n++] = m;
	longest = MAX(longest, s->n);
}

static struct msg take(struct stream_of *s)
{
	struct msg m = s->msgs[0];

	s->n--;
	memmove(&s->msgs[0], &s->msgs[1], s->n * sizeof(m));
	s->msgs[s->n] = (struct msg){};
	return m;
}

/* ------------------------------------------------------------------ */
/* zebra                                                              */
/* ------------------------------------------------------------------ */

static const struct config *zebra_config(const struct state *st)
{
	return &configs[st->commits[st->zebra_at]];
}

static uint8_t zebra_vrf(const struct state *st)
{
	return !l3 ? VRF_Y : zebra_config(st)->in_y ? VRF_Y : st->x;
}

static void remote_flush(struct state *st)
{
	st->remote = st->peers = 0;
	st->route_hold = false;
}

/* The instance as zebra finds it: one that is another one now ends and starts. */
static void zebra_settle(struct state *st, bool vrf_first)
{
	uint8_t name = zebra_config(st)->name, vrf = zebra_vrf(st);
	bool due = name && st->device && st->selected && vrf;

	if (st->made.name && (!due || st->made.life != st->life || st->made.vrf != vrf ||
			      st->made.selection != st->selection)) {
		remote_flush(st);
		put(st, TO_BGPD,
		    (struct msg){ .what = DEL, .name = st->made.name, .vrf = st->made.vrf });
		memset(&st->made, 0, sizeof(st->made));
	}
	/* one that was held has nothing to lose */
	if (l3 && !due && !st->device)
		remote_flush(st);
	if (!due || st->made.name)
		return;
	st->made.name = name;
	st->made.life = st->life;
	st->made.vrf = vrf;
	st->made.selection = st->selection;
	put(st, TO_BGPD, (struct msg){ .what = ADD, .name = name, .vrf = vrf });
	if (l3)
		put(st, QUEUE, (struct msg){ .what = LOOK, .vrf = vrf });
}

static void zebra_commit(struct state *st)
{
	uint8_t before = zebra_config(st)->name;

	st->zebra_at++;
	if (zebra_config(st)->name != before) {
		if (l3 && !st->made.name)
			hold(R_HELD, !st->remote && !st->route_hold);
		st->life++;
	}
	zebra_settle(st, false);
}

/* What the name in a message is of: the incarnation the inventory has, 0 for none. */
static uint8_t zebra_entry(const struct state *st, uint8_t named)
{
	uint8_t own = zebra_config(st)->name;
	struct zevpn_inst_entry e = { .incarnation = st->life };

	if (!own)
		return 0;
	if (fault == F_NAME)
		named = own;
	e.key.kind = l3 ? ZEVPN_INST_L3 : ZEVPN_INST_L2;
	strlcpy(e.key.domain, names[own].domain, sizeof(e.key.domain));
	strlcpy(e.key.entry, names[own].entry, sizeof(e.key.entry));
	strlcpy(e.tenant, names[own].tenant, sizeof(e.tenant));
	e.vni = names[own].wire.vni;
	return zevpn_msg_entry(&e, &names[named]);
}

/* The instance of the message's VNI is there: an L3VNI also held, without its VRF. */
static bool zebra_there(const struct state *st)
{
	return l3 ? zebra_config(st)->name != NOBODY : st->made.name != NOBODY;
}

static void remote_set(struct state *st, uint8_t *what, const struct msg *m, bool add)
{
	hold(R_NAME, m->name == zebra_config(st)->name);
	hold(R_LIFE, m->life == st->life && m->selection == st->selection);
	*what = add ? m->session : 0;
}

/* zebra reads one message of a connection of bgpd. */
static void zebra_reads(struct state *st, int from)
{
	struct msg m = take(&st->s[from]);
	uint8_t life;

	if (m.what == CLOSE) {
		struct stream_of *q = &st->s[QUEUE];

		for (int i = 0; i < q->n;) {
			if (q->msgs[i].what != TELL || q->msgs[i].session != m.session ||
			    fault == F_ITEM_SESSION) {
				i++;
				continue;
			}
			q->n--;
			memmove(&q->msgs[i], &q->msgs[i + 1], (q->n - i) * sizeof(m));
			q->msgs[q->n] = (struct msg){};
		}
		if (fault == F_LISTED_SESSION && m.session == st->heard && st->s[CLOSING].n)
			st->heard = st->s[CLOSING].msgs[0].session;
		return;
	}
	if (m.session < st->heard && fault != F_OLD_SESSION)
		return;
	hold(R_SESSION, m.session >= st->session);
	if (fault == F_HEADER_VRF && l3 && m.what != ASK && m.vrf != VRF_Y && m.vrf != st->x)
		return;
	life = zebra_entry(st, m.name);
	if (fault == F_INSTANCE && !st->made.name)
		life = 0;
	if (!life)
		return;
	m.life = life;
	m.selection = st->selection;
	switch ((enum said)m.what) {
	case ASK:
		/* the instance named, if it is there */
		if (st->made.name)
			put(st, TO_BGPD,
			    (struct msg){ .what = ADD, .name = st->made.name, .vrf = st->made.vrf });
		break;
	case PEERS:
	case NO_PEERS:
		if (zebra_there(st))
			remote_set(st, &st->peers, &m, m.what == PEERS);
		break;
	case RECALL:
		hold(R_NAME, m.name == zebra_config(st)->name);
		if (zebra_there(st) && fault != F_HALVES)
			st->peers = 0;
		if (zebra_there(st) && (fault == F_HALVES || fault == F_RECALL_FIRST))
			st->remote = 0;
		if (fault != F_RECALL_FIRST)
			put(st, QUEUE, m);
		break;
	case TELL:
	case WITHDRAW:
		/* without the EVPN VRF the handler of a MAC takes nothing */
		if (l3 || st->selected)
			put(st, QUEUE, m);
		break;
	case ADD:
	case DEL:
	case SYNC:
	case X_COMES:
	case X_GOES:
	case CLOSE:
	case LOOK:
		break;
	}
}

/* Whether what waited is for the instance that is there now */
static bool queue_fits(const struct state *st, const struct msg *m)
{
	uint8_t own = zebra_config(st)->name;

	if (m->selection != st->selection && fault != F_SELECTION)
		return false;
	if (!zebra_there(st))
		return false;
	if (fault == F_QUEUE_VNI)
		return names[own].wire.vni == names[m->name].wire.vni;
	if (fault == F_QUEUE_NAME)
		return own == m->name;
	if (fault == F_BY_VRF)
		return st->made.vrf && m->vrf == st->made.vrf;
	return m->life == st->life;
}

static void queue_runs(struct state *st)
{
	struct msg m = take(&st->s[QUEUE]);

	if (m.what == LOOK) {
		if (st->made.name && st->made.vrf == m.vrf)
			st->route_hold = st->route;
		return;
	}
	if (!queue_fits(st, &m))
		return;
	if (m.what == RECALL) {
		hold(R_NAME, m.name == zebra_config(st)->name);
		st->remote = 0;
		if (fault == F_HALVES)
			st->peers = 0;
		return;
	}
	/* an L3VNI takes a next hop on its device and in its VRF, a delete always */
	if (l3 && m.what == TELL && (!st->device || (!st->made.name && fault != F_HELD)))
		return;
	if (m.what == TELL) {
		bool closed = m.session != st->session;

		for (int s = CLOSING; s <= CLOSING_2; s++)
			closed &= !st->s[s].n || st->s[s].msgs[0].session != m.session;
		hold(R_CLOSED, !closed);
	}
	if (m.what == WITHDRAW && fault == F_ROUTE_HOLD)
		st->route_hold = false;
	remote_set(st, &st->remote, &m, m.what == TELL);
}

/* ------------------------------------------------------------------ */
/* bgpd                                                               */
/* ------------------------------------------------------------------ */

static void bgpd_says(struct state *st, uint8_t what, uint8_t name)
{
	put(st, TO_ZEBRA,
	    (struct msg){ .what = what,
			  .name = name,
			  .session = st->session,
			  .vrf = l3 ? st->object.vrf : VRF_Y });
}

static void bgpd_tells(struct state *st)
{
	if (!st->object.published && fault != F_UNPUBLISHED)
		return;
	hold(R_UNPUBLISHED, st->object.published);
	bgpd_says(st, TELL, st->object.name);
	if (!l3)
		bgpd_says(st, PEERS, st->object.name);
	st->told = st->object.name;
}

/* The next hop, or the MAC, is withdrawn by the name it was told with. */
static void bgpd_withdraws(struct state *st)
{
	if (!st->told)
		return;
	bgpd_says(st, WITHDRAW, st->told);
	if (!l3)
		bgpd_says(st, NO_PEERS, st->told);
	st->told = 0;
}

static void bgpd_publishes(struct state *st)
{
	st->object.published = true;
	if (st->wants)
		bgpd_tells(st);
}

static void bgpd_unpublishes(struct state *st)
{
	st->object.published = false;
	if (l3 && !(st->hidden && fault == F_LEFT))
		bgpd_withdraws(st);
	/* a bridge domain's end is said by the recall */
	if (!l3)
		st->told = 0;
}

static void bd_input(struct state *st, enum bgp_evpn_bd_bind_input input)
{
	struct bgp_evpn_bd_bind_state bind = { .bind = st->object.bind,
					       .dropped = st->object.more };
	struct bgp_evpn_bd_bind_out out = bgp_evpn_bd_bind_step(bind, input);

	hold(R_STEP, !out.refused);
	st->object.bind = out.next.bind;
	st->object.more = out.next.dropped;
	for (int k = 0; k < out.n; k++) {
		switch (out.actions[k]) {
		case BGP_EVPN_BD_DO_PUBLISH:
		case BGP_EVPN_BD_DO_REINSTALL:
			bgpd_publishes(st);
			break;
		case BGP_EVPN_BD_DO_SWEEP_COMPLETE:
		case BGP_EVPN_BD_DO_SWEEP_INCOMPLETE:
			break;
		case BGP_EVPN_BD_DO_UNPUBLISH:
			bgpd_unpublishes(st);
			break;
		case BGP_EVPN_BD_DO_RECALL:
			if (fault != F_NO_RECALL || input != BGP_EVPN_BD_IN_DEL)
				bgpd_says(st, RECALL, st->object.name);
			break;
		case BGP_EVPN_BD_DO_ASK:
		case BGP_EVPN_BD_DO_WANT:
			bgpd_says(st, ASK, st->object.name);
			bind = (struct bgp_evpn_bd_bind_state){ .bind = st->object.bind,
								.dropped = st->object.more };
			st->object.more =
				bgp_evpn_bd_bind_step(bind, BGP_EVPN_BD_IN_SENT).next.dropped;
			break;
		case BGP_EVPN_BD_DO_FREE:
			memset(&st->object, 0, sizeof(st->object));
			return;
		}
	}
}

static void link_step(struct state *st, enum bgp_evpn_link_bind_input input,
		      struct bgp_evpn_link_bind_out *out)
{
	struct bgp_evpn_link_bind_state bind = { .bind = st->object.bind,
						 .missing = st->object.more };

	*out = bgp_evpn_link_bind_step(bind, input);
	hold(R_STEP, !out->refused);
	st->object.bind = out->next.bind;
	st->object.more = out->next.missing;
}

static void link_input(struct state *st, enum bgp_evpn_link_bind_input input)
{
	struct bgp_evpn_link_bind_out out, outcome;

	link_step(st, input, &out);
	for (int k = 0; k < out.n; k++) {
		switch (out.actions[k]) {
		case BGP_EVPN_LINK_DO_PUBLISH:
			bgpd_publishes(st);
			link_step(st, BGP_EVPN_LINK_IN_PUBLISHED, &outcome);
			break;
		case BGP_EVPN_LINK_DO_UNPUBLISH:
			bgpd_unpublishes(st);
			if (input != BGP_EVPN_LINK_IN_RETIRE)
				link_step(st, BGP_EVPN_LINK_IN_WITHDRAWN, &outcome);
			break;
		case BGP_EVPN_LINK_DO_WANT:
			bgpd_says(st, ASK, st->object.name);
			break;
		case BGP_EVPN_LINK_DO_NO_DEVICE:
		case BGP_EVPN_LINK_DO_GONE:
			break;
		case BGP_EVPN_LINK_DO_FREE:
			memset(&st->object, 0, sizeof(st->object));
			return;
		}
	}
}

static bool link_fits(const struct state *st, uint8_t vrf)
{
	uint8_t own = configs[st->object.config].in_y ? VRF_Y : st->bgpd_x;

	return own && own == vrf;
}

static void link_evaluate(struct state *st)
{
	link_input(st, bgp_evpn_link_bind_observed(st->object.bind) && link_fits(st, st->object.vrf)
			       ? BGP_EVPN_LINK_IN_REVALIDATE_FIT
			       : BGP_EVPN_LINK_IN_REVALIDATE_UNFIT);
}

/* The object of bgpd's commit is made. */
static void bgpd_makes(struct state *st)
{
	uint8_t c = st->commits[st->bgpd_at];

	if (!configs[c].name)
		return;
	st->object.config = c;
	st->object.name = configs[c].name;
	if (l3)
		link_input(st, BGP_EVPN_LINK_IN_MADE);
	else
		bd_input(st, BGP_EVPN_BD_IN_MADE);
}

static void bgpd_commit(struct state *st)
{
	st->bgpd_at++;
	if (!st->up || st->commits[st->bgpd_at] == st->object.config)
		return;
	if (st->object.name) {
		if (l3)
			link_input(st, BGP_EVPN_LINK_IN_RETIRE);
		else
			bd_input(st, BGP_EVPN_BD_IN_RETIRE);
	}
	bgpd_makes(st);
}

static void bgpd_reads(struct state *st)
{
	struct msg m = take(&st->s[TO_BGPD]);

	if (m.what == X_COMES || m.what == X_GOES) {
		st->bgpd_x = m.what == X_COMES ? m.vrf : NO_VRF;
		if (l3 && st->object.name)
			link_evaluate(st);
		return;
	}
	if (!st->object.name)
		return;
	if (m.what == SYNC) {
		if (l3)
			link_input(st, BGP_EVPN_LINK_IN_SYNC);
		else
			bd_input(st, BGP_EVPN_BD_IN_SYNC_COMPLETE);
		return;
	}
	if (!zapi_evpn_name_same(&names[st->object.name], &names[m.name]))
		return;
	if (!l3) {
		bd_input(st, m.what == ADD ? BGP_EVPN_BD_IN_ADD_COMPATIBLE : BGP_EVPN_BD_IN_DEL);
		return;
	}
	if (m.what == ADD) {
		st->object.vrf = m.vrf;
		link_input(st, link_fits(st, m.vrf) ? BGP_EVPN_LINK_IN_ADD_FIT
						    : BGP_EVPN_LINK_IN_ADD_UNFIT);
	} else {
		link_input(st, m.vrf == st->object.vrf ? BGP_EVPN_LINK_IN_DEL_FIT
						       : BGP_EVPN_LINK_IN_DEL_UNFIT);
	}
}

/* bgpd ends, with graceful restart: what it said is read to its end by and by. */
static bool bgpd_ends(struct state *st)
{
	int at = st->s[CLOSING].n ? CLOSING_2 : CLOSING;

	if (!st->up || st->s[at].n)
		return false;
	put(st, TO_ZEBRA, (struct msg){ .what = CLOSE, .session = st->session });
	st->s[at] = st->s[TO_ZEBRA];
	memset(&st->s[TO_ZEBRA], 0, sizeof(st->s[TO_ZEBRA]));
	memset(&st->s[TO_BGPD], 0, sizeof(st->s[TO_BGPD]));
	memset(&st->object, 0, sizeof(st->object));
	st->told = 0;
	st->up = false;
	return true;
}

static void bgpd_starts(struct state *st)
{
	st->up = true;
	st->heard = ++st->session;
	/* zebra answers the hello with the VRFs it has */
	st->bgpd_x = st->x;
	/* what zebra said to nobody meanwhile */
	memset(&st->s[TO_BGPD], 0, sizeof(st->s[TO_BGPD]));
	bgpd_makes(st);
}

/* A new zebra: it has nothing of what the one before was told, and announces what it makes. */
static void zebra_starts(struct state *st)
{
	for (int s = 0; s < STREAMS; s++)
		memset(&st->s[s], 0, sizeof(st->s[s]));
	remote_flush(st);
	memset(&st->made, 0, sizeof(st->made));
	st->life++;
	st->bgpd_x = st->x;
	if (st->up && st->object.name) {
		if (l3)
			link_input(st, BGP_EVPN_LINK_IN_ZEBRA_UP);
		else
			bd_input(st, BGP_EVPN_BD_IN_ZEBRA_UP);
	}
	zebra_settle(st, false);
	put(st, TO_BGPD, (struct msg){ .what = SYNC });
}

/* ------------------------------------------------------------------ */
/* what goes on by itself, and the events                             */
/* ------------------------------------------------------------------ */

enum {
	ZEBRA_COMMITS,
	BGPD_COMMITS,
	ZEBRA_READS,
	READS_CLOSING,
	READS_CLOSING_2,
	BGPD_READS,
	QUEUE_RUNS,
	BGPD_STARTS,
	SWEEP,
	GOES_ON,
};

static bool goes_on(struct state *st, int k)
{
	switch (k) {
	case ZEBRA_COMMITS:
		if (st->zebra_at + 1 >= st->n_commits || st->zebra_at > st->bgpd_at)
			return false;
		zebra_commit(st);
		return true;
	case BGPD_COMMITS:
		if (st->bgpd_at + 1 >= st->n_commits || st->bgpd_at > st->zebra_at)
			return false;
		bgpd_commit(st);
		return true;
	case ZEBRA_READS:
	case READS_CLOSING:
	case READS_CLOSING_2:
		k += TO_ZEBRA - ZEBRA_READS;
		if (!st->s[k].n)
			return false;
		zebra_reads(st, k);
		if (k == CLOSING && !st->s[k].n) {
			st->s[CLOSING] = st->s[CLOSING_2];
			memset(&st->s[CLOSING_2], 0, sizeof(st->s[CLOSING_2]));
		}
		return true;
	case BGPD_READS:
		if (!st->up || !st->s[TO_BGPD].n)
			return false;
		bgpd_reads(st);
		return true;
	case QUEUE_RUNS:
		if (!st->s[QUEUE].n)
			return false;
		queue_runs(st);
		return true;
	case BGPD_STARTS:
		if (st->up)
			return false;
		bgpd_starts(st);
		return true;
	case SWEEP:
		/* what an older session told and the one of now did not */
		if (!st->up || ((!st->remote || st->remote == st->session) &&
				(!st->peers || st->peers == st->session)))
			return false;
		if (st->remote != st->session)
			st->remote = 0;
		if (st->peers != st->session)
			st->peers = 0;
		return true;
	default:
		return false;
	}
}

enum {
	E_DEVICE,
	E_UNDERLAY,
	E_X_FIRST,
	E_X_LAST,
	E_WANTS,
	E_HIDDEN,
	E_ROUTE,
	E_BGPD,
	E_ZEBRA,
	E_COMMIT,
	EVENT_KINDS = E_COMMIT + array_size(l3_configs),
};

static void x_changes(struct state *st, bool last)
{
	struct stream_of *q = &st->s[QUEUE];
	struct msg m = { .what = st->x ? X_GOES : X_COMES, .vrf = st->x };

	if (!st->x) {
		st->x = ++st->last_x;
		m.vrf = st->x;
		put(st, TO_BGPD, m);
		zebra_settle(st, false);
		return;
	}
	st->x = NO_VRF;
	if (!last)
		put(st, TO_BGPD, m);
	zebra_settle(st, false);
	if (last)
		put(st, TO_BGPD, m);
	for (int i = 0; i < q->n;) {
		if (q->msgs[i].vrf != m.vrf || (q->msgs[i].what != LOOK && fault != F_QUEUE_VRF)) {
			i++;
			continue;
		}
		q->n--;
		memmove(&q->msgs[i], &q->msgs[i + 1], (q->n - i) * sizeof(m));
		q->msgs[q->n] = (struct msg){};
	}
}

static bool happens(struct state *st, int k)
{
	if (!st->left)
		return false;
	st->left--;
	switch (k) {
	case E_DEVICE:
		st->device = !st->device;
		zebra_settle(st, false);
		return true;
	case E_UNDERLAY:
		st->selected = !st->selected;
		st->selection += st->selected;
		zebra_settle(st, false);
		return true;
	case E_X_FIRST:
	case E_X_LAST:
		if (!l3 || (!st->x && k == E_X_LAST))
			return false;
		x_changes(st, k == E_X_LAST);
		return true;
	case E_WANTS:
		st->wants = !st->wants;
		st->hidden = false;
		if (!st->up)
			return true;
		if (st->wants)
			bgpd_tells(st);
		else
			bgpd_withdraws(st);
		return true;
	case E_HIDDEN:
		if (!l3 || !st->wants)
			return false;
		st->hidden = !st->hidden;
		return true;
	case E_ROUTE:
		if (!l3)
			return false;
		st->route = !st->route;
		if (st->made.name)
			put(st, QUEUE, (struct msg){ .what = LOOK, .vrf = st->made.vrf });
		return true;
	case E_BGPD:
		return bgpd_ends(st);
	case E_ZEBRA:
		if (!st->up)
			return false;
		zebra_starts(st);
		return true;
	default:
		k -= E_COMMIT;
		if ((unsigned int)k >= n_configs || st->n_commits == COMMITS_MAX ||
		    st->commits[st->n_commits - 1] == k)
			return false;
		st->commits[st->n_commits++] = k;
		return true;
	}
}

/* The commits everybody has applied are of no more use. */
static void commits_forget(struct state *st)
{
	uint8_t n = MIN(st->zebra_at, st->bgpd_at);

	if (!n)
		return;
	memmove(&st->commits[0], &st->commits[n], COMMITS_MAX - n);
	memset(&st->commits[COMMITS_MAX - n], 0, n);
	st->n_commits -= n;
	st->zebra_at -= n;
	st->bgpd_at -= n;
}

#define STEPS_TO_REST 500

/* Both daemons go on without an event, each kind of step in turn, and come to rest. */
static void run_to_rest(const struct state *from)
{
	struct state st = *from;
	int steps = 0;
	bool due;

	for (bool moved = true; moved && steps < STEPS_TO_REST && !any_broken;) {
		moved = false;
		for (int k = 0; k < GOES_ON; k++)
			if (goes_on(&st, k)) {
				moved = true;
				steps++;
			}
		commits_forget(&st);
	}
	if (any_broken)
		return;
	hold(R_ENDS, steps < STEPS_TO_REST);
	due = st.wants && st.made.name;
	hold(R_REST, !!st.remote == due && (l3 || !!st.peers == due) &&
			     st.object.published == !!st.made.name);
	hold(R_ROUTE, !l3 || st.route_hold == (st.route && st.made.name));
}

/* ------------------------------------------------------------------ */
/* the search                                                         */
/* ------------------------------------------------------------------ */

/* The states seen, each in as many octets as it has: the state, then each stream */
static uint8_t *room;
static size_t room_used, room_size;
static size_t *states; /* where each is in the room */
static unsigned int n_states;
static uint32_t *table; /* state + 1, 0: free */

#define FIXED offsetof(struct state, s)

static size_t pack(const struct state *st, uint8_t *to)
{
	size_t n = FIXED;

	memcpy(to, st, FIXED);
	for (int s = 0; s < STREAMS; s++) {
		to[n++] = st->s[s].n;
		memcpy(to + n, st->s[s].msgs, st->s[s].n * sizeof(struct msg));
		n += st->s[s].n * sizeof(struct msg);
	}
	return n;
}

static void unpack(const uint8_t *from, struct state *st)
{
	size_t n = FIXED;

	memset(st, 0, sizeof(*st));
	memcpy(st, from, FIXED);
	for (int s = 0; s < STREAMS; s++) {
		st->s[s].n = from[n++];
		memcpy(st->s[s].msgs, from + n, st->s[s].n * sizeof(struct msg));
		n += st->s[s].n * sizeof(struct msg);
	}
}

/* st is kept if it was not seen before. */
static void keep(const struct state *st)
{
	uint8_t octets[sizeof(struct state)];
	size_t n = pack(st, octets);
	uint32_t at = jhash(octets, n, 0x746f6c64);

	for (;; at++) {
		uint32_t *place = &table[at & (places - 1)];

		if (!*place) {
			*place = n_states + 1;
			break;
		}
		if (states[*place] - states[*place - 1] == n &&
		    !memcmp(room + states[*place - 1], octets, n))
			return;
	}
	if (n_states == places / 2) {
		printf("told: more than %u states\n", n_states);
		exit(1);
	}
	if (room_used + n > room_size) {
		room_size = MAX(room_size * 2, (size_t)1 << 20);
		room = XREALLOC(MTYPE_TOLD_WORLD, room, room_size);
	}
	memcpy(room + room_used, octets, n);
	room_used += n;
	states[++n_states] = room_used;
}

/* At a configuration, zebra's first word of it is on its way to bgpd */
static void start(struct state *st, uint8_t config, bool hidden)
{
	memset(st, 0, sizeof(*st));
	st->left = events;
	st->commits[0] = config;
	st->n_commits = 1;
	st->device = st->selected = true;
	st->selection = st->life = st->session = st->heard = 1;
	st->x = st->last_x = st->bgpd_x = VRF_X;
	st->up = true;
	st->wants = true;
	st->hidden = hidden;
	zebra_settle(st, false);
	bgpd_makes(st);
	memset(&st->s[TO_ZEBRA], 0, sizeof(st->s[TO_ZEBRA]));
}

static void state_print(const struct state *st, int step)
{
	static const char *const streams[STREAMS] = { "to bgpd", "to zebra", "closing", "closing",
						      "queue" };

	printf("  commits");
	for (int i = 0; i < st->n_commits; i++)
		printf(" %u", st->commits[i]);
	printf(", zebra at %u, bgpd at %u, step %d, left %u\n", st->zebra_at, st->bgpd_at, step,
	       st->left);
	printf("  zebra: device %d, selected %d/%u, x %u, life %u, made %u/%u/%u, remote %u, peers %u, route %d/%d, heard %u\n",
	       st->device, st->selected, st->selection, st->x, st->life, st->made.name,
	       st->made.life, st->made.vrf, st->remote, st->peers, st->route, st->route_hold,
	       st->heard);
	printf("  bgpd: up %d, session %u, x %u, object %u bind %u vrf %u published %d, wants %d, hidden %d, told %u\n",
	       st->up, st->session, st->bgpd_x, st->object.name, st->object.bind, st->object.vrf,
	       st->object.published, st->wants, st->hidden, st->told);
	for (int s = 0; s < STREAMS; s++) {
		printf("  %s:", streams[s]);
		for (int i = 0; i < st->s[s].n; i++)
			printf(" [%u name %u vrf %u life %u session %u]", st->s[s].msgs[i].what,
			       st->s[s].msgs[i].name, st->s[s].msgs[i].vrf, st->s[s].msgs[i].life,
			       st->s[s].msgs[i].session);
		printf("\n");
	}
}

/* Every state that is reached, up to the first broken rule. */
static void search(bool print)
{
	struct state from = {}, to;
	int k = -1;

	memset(table, 0, places * sizeof(*table));
	memset(broken, 0, sizeof(broken));
	any_broken = false;
	n_states = 0;
	room_used = 0;
	longest = 0;
	for (unsigned int c = 0; c < n_configs; c++)
		for (int hidden = 0; hidden <= l3; hidden++) {
			start(&to, c, hidden);
			keep(&to);
		}
	for (unsigned int s = 0; s < n_states && !any_broken; s++) {
		unpack(room + states[s], &from);
		k = -1;
		run_to_rest(&from);
		for (k = 0; k < GOES_ON + EVENT_KINDS && !any_broken; k++) {
			to = from;
			if (!(k < GOES_ON ? goes_on(&to, k) : happens(&to, k - GOES_ON)))
				continue;
			if (any_broken)
				break;
			commits_forget(&to);
			keep(&to);
		}
	}
	if (any_broken && print)
		state_print(&from, k);
}

static const char *const runs[] = { "the tenant", "the domain", "the bridge domain", "the VNI",
				    "the L3VNI" };

static void run_begin(unsigned int run)
{
	l3 = run == 4;
	events = l3 && !wide ? EVENTS_L3 : EVENTS_FAULT;
	configs = l3 ? l3_configs : l2_configs;
	n_configs = l3 ? array_size(l3_configs) : array_size(l2_configs);
	if (l3) {
		zapi_evpn_name_l3(&names[FIRST], "dc", "RED", 4001);
		zapi_evpn_name_l3(&names[OTHER], "dc", "RED", 4002);
		return;
	}
	zapi_evpn_name_l2(&names[FIRST], "dc", "bd", "RED", 100);
	zapi_evpn_name_l2(&names[OTHER], run == 1 ? "wan" : "dc", run == 2 ? "bd2" : "bd",
			  run == 0 ? "BLUE" : "RED", run == 3 ? 101 : 100);
}

static int plant(unsigned int run, enum fault first, enum fault end)
{
	int failed = 0;

	events = EVENTS_FAULT;
	for (fault = first; fault < end; fault++) {
		const char *by = "";

		/* an L3VNI has no recall */
		if (l3 && fault >= F_NO_RECALL && fault <= F_HALVES)
			continue;
		/* by a VNI that is another one the queue tells the names apart */
		search(false);
		for (int r = RULES - 1; r >= 0; r--)
			if (broken[r])
				by = rules[r];
		printf("  after %u states: %s\n", n_states, by);
		printf("told, %s, planted, %s: %s\n", runs[run], fault_names[fault],
		       any_broken ? "OK" : "failed");
		failed |= !any_broken;
	}
	fault = NO_FAULT;
	return failed;
}

int main(int argc, char **argv)
{
	int failed = 0;

	if (argc > 1) {
		wide = true;
		places = 1U << 27;
	}
	table = XCALLOC(MTYPE_TOLD_WORLD, places * sizeof(*table));
	states = XCALLOC(MTYPE_TOLD_WORLD, (places / 2 + 1) * sizeof(*states));
	for (unsigned int run = 0; run < array_size(runs); run++) {
		run_begin(run);
		search(true);
		printf("told, %s, up to %u events: %u states, the longest stream has %u messages\n",
		       runs[run], events, n_states, longest);
		for (int r = 0; r < RULES; r++) {
			printf("told, %s, %s: %s\n", runs[run], rules[r],
			       broken[r] ? "failed" : "OK");
			failed |= broken[r];
		}
		if (argc == 1 && (run == 0 || l3))
			failed |= plant(run, NO_FAULT + 1, l3 ? FAULTS : L2_FAULTS);
	}
	XFREE(MTYPE_TOLD_WORLD, states);
	XFREE(MTYPE_TOLD_WORLD, table);
	XFREE(MTYPE_TOLD_WORLD, room);
	return failed;
}
