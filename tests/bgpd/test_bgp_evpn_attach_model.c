// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Which BGP instance an EVPN domain is attached to, as a model without I/O.
 * A tree has no domain, one that is disabled, or one that is enabled, under one
 * of two names, over vrf default or over the vrf entry fabric.
 *
 * Around bgp_evpn_attach_decide() stands a small world: bgpd and zebra that take a
 * commit one behind the other in either order, an instance that can not be
 * made and one that is deleted outside of a commit, the Linux VRF of fabric
 * that goes and comes, zebra's messages on their way, a zebra that goes and
 * comes back before it has its configuration, a new bgpd whose tables wait for
 * the End-of-RIB of their neighbors, a tenant that waits for the table of its
 * domain, and the end of bgpd. Every state that is reached is visited, and
 * every event in it. The rules below hold in each, and from each one the world
 * comes to rest where bgpd and zebra agree. What zebra is told at the end of a
 * graceful restart is no part of it.
 *
 * Then the same with one fault planted after the other: each breaks a rule.
 */

#include "test_bgp_evpn_attach_model.h"

enum fault {
	NO_FAULT = 0,
	FAULT_FALLS_TO_DEFAULT,
	FAULT_REFERENCE_KEPT,
	FAULT_NOT_WITHDRAWN,
	FAULT_COPIES_STAY,
	FAULT_NOT_ASKED,
	FAULT_EVERY_COMMIT,
	FAULT_OTHER_DOMAIN_KEPT,
	FAULT_FAILED_TAKEN,
	FAULT_DELETED_KEPT,
	FAULT_TENANT_FORGOTTEN,
	FAULT_TENANT_ASKED_BETWEEN,
	FAULT_COMMIT_WAITS,
	FAULT_ANY_TABLE,
	FAULT_NO_TABLE,
	FAULT_NO_SWEEP,
	FAULT_VRF_END_UNHEARD,
	FAULT_KEPT_IS_AWAITED,
	FAULT_KEPT_IS_EMPTY,
	FAULT_STOP_BEHIND_REGISTRY,
	FAULT_STOP_WITHDRAWS,
	FAULTS
};

static const char *const faults[FAULTS] = {
	[FAULT_FALLS_TO_DEFAULT] = "vrf default taken without a domain",
	[FAULT_REFERENCE_KEPT] = "the reference of an instance that ends kept",
	[FAULT_NOT_WITHDRAWN] = "an instance that goes on left without a withdrawal",
	[FAULT_COPIES_STAY] = "copies left behind",
	[FAULT_NOT_ASKED] = "zebra not asked by the next attachment",
	[FAULT_EVERY_COMMIT] = "left and taken at every commit",
	[FAULT_OTHER_DOMAIN_KEPT] = "another domain over the same instance kept as this one",
	[FAULT_FAILED_TAKEN] = "an instance taken that could not be made",
	[FAULT_DELETED_KEPT] = "an instance deleted outside of a commit kept",
	[FAULT_TENANT_FORGOTTEN] = "a waiting tenant forgotten",
	[FAULT_TENANT_ASKED_BETWEEN] = "a waiting tenant asked in the middle of a move",
	[FAULT_COMMIT_WAITS] = "an import put off by every commit that moves the domain",
	[FAULT_ANY_TABLE] = "a tenant that waits for every EVPN table",
	[FAULT_NO_TABLE] = "a tenant that waits for no EVPN table",
	[FAULT_NO_SWEEP] = "what a new zebra left out kept",
	[FAULT_VRF_END_UNHEARD] = "what an old zebra said kept without the VRF",
	[FAULT_KEPT_IS_AWAITED] = "a request awaited that zebra keeps for a VRF that is gone",
	[FAULT_KEPT_IS_EMPTY] = "a request that zebra keeps taken for an answer without anything",
	[FAULT_STOP_BEHIND_REGISTRY] = "left at the end of bgpd behind the registry",
	[FAULT_STOP_WITHDRAWS] = "withdrawn at the end of bgpd",
};

static unsigned int fault;

enum { DFLT, FABRIC, UNDERLAYS };

enum mode { NO_DOMAIN, DISABLED, ENABLED };

/*
 * zebra's messages, in one stream. An add and a delete name the domain and
 * come from the VRF zebra runs it in: the kind, + 2 for the second name, + 1
 * for fabric. The end of a replay is that of the request bgpd sent last, one
 * of the read zebra makes by itself when it goes to a VRF, or one of an
 * earlier request.
 */
enum message {
	ADD = 0,
	DEL = 4,
	VRF_UP = 8,
	VRF_DOWN,
	DONE,
	DONE_SELF = 12,
	DONE_OLD = 14,
	NOT_READY,
};

#define MESSAGES     3
#define MESSAGE_BITS 4
#define STREAM_BITS  (MESSAGE_BITS * MESSAGES)

enum binding { BOUND_NO, BOUND_STALE, BOUND };

struct world {
	/* the tree: the domain, its underlay and name, the BGP of each VRF */
	uint64_t mode : 2, over : 1, name : 1, runs : 2;
	/* the commit makes fabric again, what it makes anew can not be made */
	uint64_t again : 1, refused : 1;
	/* who has not taken the last commit yet */
	uint64_t bgpd_due : 1, zebra_due : 1;
	/* the Linux VRF of fabric: in the kernel, in zebra's word that bgpd read */
	uint64_t device : 1, linked : 1;
	/* what zebra needs from the kernel for the bridge domain is there */
	uint64_t fits : 1;

	/* bgpd: the instances, the attachment (0: none), its domain, its references */
	uint64_t made : 2, attached : 2, holds : 1, references : 2;
	/* the bridge domain, its routes in the tables, at the neighbors, the copies of theirs */
	uint64_t binding : 2, published : 2, told : 2, copies : 2;
	/* the request of this attachment is not answered, zebra answered it elsewhere */
	uint64_t asked : 1, moved : 1;
	/* the EVPN table of an instance waits for End-of-RIB, a tenant for EVPN */
	uint64_t table_waits : 2, tenant_waits : 1;

	/* zebra: what it runs, a request it keeps */
	uint64_t zebra_up : 1, zmode : 2, zover : 1, zname : 1, kept : 1;
	uint64_t messages : 3;
	uint64_t message : STREAM_BITS;
};

union packed {
	struct world w;
	struct state_key key;
};

static const char *const rules[] = {
	"a domain has one reference, on the instance it is attached to",
	"the domain is attached exactly where the tree wants it and an instance runs",
	"the attachment is that of a domain the registry has",
	"a route of the domain stands in the table of its instance alone",
	"the neighbors of an instance have the routes that stand in its table",
	"copies are made of the routes of its instance alone",
	"nothing of the domain is left in an instance that ends",
	"a commit that leaves the domain and its instance alone withdraws nothing",
	"what an old zebra said ends only where the new one does not have it",
	"bgpd and zebra agree at rest",
	"every request is answered at rest, or waits for a VRF",
	"a tenant waits for EVPN no longer than the table of its domain",
	"a tenant ends its wait behind the table of its domain",
	"a move puts off no import where EVPN is not waited for",
	"a bgpd that ends holds nothing when the registry goes",
	"a bgpd that ends takes nothing back from zebra",
};
enum {
	RULE_REFERENCE,
	RULE_ATTACHED,
	RULE_DOMAIN,
	RULE_PUBLISHED,
	RULE_TOLD,
	RULE_COPIES,
	RULE_ENDS_EMPTY,
	RULE_INTERRUPTED,
	RULE_SWEPT,
	RULE_AGREE,
	RULE_ANSWERED,
	RULE_TENANT_ENDS,
	RULE_TENANT_WAITS,
	RULE_PUT_OFF,
	RULE_STOPPED,
	RULE_SILENT,
};

/* a commit runs in bgpd, or it stops: what waits is asked behind it */
static bool held;
/* zebra was told that a route is gone */
static bool withdrawn;

/*
 * zebra
 */

/* the VRF it selected: that of the domain, enabled or not */
static bool zebra_selects(const struct world *w)
{
	return w->zebra_up && w->zmode != NO_DOMAIN && (w->zover == DFLT || w->device);
}

static bool zebra_serves(const struct world *w)
{
	return zebra_selects(w) && w->zmode == ENABLED && w->fits;
}

/* false: there is no room, the event is not possible now */
static bool room(const struct world *w, unsigned int n)
{
	return w->messages + n <= MESSAGES;
}

static void say(struct world *w, unsigned int message)
{
	assert(room(w, 1));
	w->message |= (uint64_t)message << (MESSAGE_BITS * w->messages);
	w->messages++;
}

/* all it has, or the request is kept until it selects a VRF */
static void zebra_answers(struct world *w)
{
	w->kept = !zebra_selects(w);
	if (w->kept) {
		say(w, NOT_READY);
		return;
	}
	if (zebra_serves(w))
		say(w, ADD + 2 * w->zname + w->zover);
	say(w, DONE + w->zover);
}

/* From before to what is in w: what ends, then what begins. link: said between them, or 0. */
static void zebra_changes(struct world *w, const struct world *before, unsigned int link)
{
	const bool moves = zebra_selects(before) != zebra_selects(w) ||
			   (zebra_selects(w) && before->zover != w->zover);
	const bool other = moves || before->zname != w->zname;

	if (zebra_serves(before) && (!zebra_serves(w) || other))
		say(w, DEL + 2 * before->zname + before->zover);
	if (link)
		say(w, link);
	if (zebra_serves(w) && (!zebra_serves(before) || other))
		say(w, ADD + 2 * w->zname + w->zover);
	if (moves && zebra_selects(w)) {
		say(w, (w->kept ? DONE : DONE_SELF) + w->zover);
		w->kept = 0;
	}
}

/*
 * bgpd
 */

/* the request can be answered: zebra keeps it while the VRF is gone */
static bool answer_comes(const struct world *w)
{
	return w->asked &&
	       (w->attached == 1u << DFLT || w->linked || fault == FAULT_KEPT_IS_AWAITED);
}

static void tenant_look(struct world *w)
{
	const bool waits = (w->table_waits & w->attached) != 0;

	if (!w->tenant_waits ||
	    (fault == FAULT_ANY_TABLE ? w->table_waits != 0 : waits && fault != FAULT_NO_TABLE))
		return;
	rule(RULE_TENANT_WAITS, !waits);
	w->tenant_waits = 0;
}

/*
 * A table steps between the leave and the end of the commit: a tenant that waits
 * asks whether it goes on, one that does not asks whether a new import waits.
 * open: the answer when the domain left. It counts until a domain is taken, or to
 * the end of the commit: vrf default would answer where nothing is attached.
 */
static void asked_between(struct world *w, bool open)
{
	const bool due = w->attached ? (w->table_waits & w->attached) != 0 : open;
	bool waits = due;

	if (fault == FAULT_TENANT_ASKED_BETWEEN && !w->attached)
		waits = (w->table_waits & 1u << DFLT) != 0;
	if (fault == FAULT_COMMIT_WAITS)
		waits = true;
	if (!waits)
		w->tenant_waits = 0;
	rule(RULE_PUT_OFF, !waits || due);
}

static void looks(struct world *w)
{
	if (held)
		return;
	tenant_look(w);
}

static void ask(struct world *w)
{
	unsigned int message;

	/* what is on its way answers the request before */
	for (unsigned int i = 0; i < w->messages; i++) {
		message = w->message >> (MESSAGE_BITS * i) & 15;
		if (message == DONE + DFLT || message == DONE + FABRIC)
			w->message = (w->message & ~((uint64_t)15 << (MESSAGE_BITS * i))) |
				     (uint64_t)DONE_OLD << (MESSAGE_BITS * i);
	}
	w->asked = 1;
	w->moved = 0;
	zebra_answers(w);
}

static void publish(struct world *w, bool on)
{
	withdrawn |= !on && w->published;
	w->binding = on ? BOUND : BOUND_NO;
	w->published = w->told = on ? w->attached : 0;
}

static void leave(struct world *w, enum bgp_evpn_attach_act act)
{
	const unsigned int instance = w->attached;

	withdrawn |= w->published &&
		     (act != BGP_EVPN_ATTACH_LEAVE_SILENT || fault == FAULT_STOP_WITHDRAWS);
	w->published = 0;
	if (act != BGP_EVPN_ATTACH_LEAVE_STAYING || fault != FAULT_NOT_WITHDRAWN)
		w->told = 0;
	if (fault != FAULT_COPIES_STAY)
		w->copies = 0;
	w->binding = BOUND_NO;
	w->asked = w->moved = w->kept = 0;
	w->attached = w->holds = 0;
	if (act != BGP_EVPN_ATTACH_LEAVE_ENDING || fault != FAULT_REFERENCE_KEPT)
		w->references &= ~instance;
}

static void take(struct world *w, unsigned int underlay)
{
	w->attached = 1u << underlay;
	w->holds = w->name;
	w->references |= w->attached;
	w->copies = w->attached;
	if (w->zebra_up && fault != FAULT_NOT_ASKED)
		ask(w);
}

static enum bgp_evpn_attach_act attach_step(struct world *w, struct bgp_evpn_attach_facts facts)
{
	const bool falls = fault == FAULT_FALLS_TO_DEFAULT && w->mode != ENABLED;
	enum bgp_evpn_attach_act act;

	facts.attached = w->attached;
	facts.domain_stays = w->mode == ENABLED &&
			     (w->holds == w->name || fault == FAULT_OTHER_DOMAIN_KEPT);
	facts.underlay_stays = w->attached == 1u << w->over;
	facts.wanted_runs = w->mode == ENABLED &&
			    ((fault == FAULT_FAILED_TAKEN ? w->runs : w->made) & 1u << w->over);
	if (falls)
		facts.wanted_runs = (w->made & 1) != 0;
	if (fault == FAULT_EVERY_COMMIT && !facts.made)
		facts.domain_stays = false;
	act = bgp_evpn_attach_decide(&facts);
	switch (act) {
	case BGP_EVPN_ATTACH_NONE:
	case BGP_EVPN_ATTACH_KEEP:
		break;
	case BGP_EVPN_ATTACH_LEAVE_STAYING:
	case BGP_EVPN_ATTACH_LEAVE_ENDING:
	case BGP_EVPN_ATTACH_LEAVE_SILENT:
		leave(w, act);
		break;
	case BGP_EVPN_ATTACH_TAKE:
		take(w, falls ? DFLT : w->over);
		break;
	}
	return act;
}

static bool attach_leaves(enum bgp_evpn_attach_act act)
{
	return act == BGP_EVPN_ATTACH_LEAVE_STAYING || act == BGP_EVPN_ATTACH_LEAVE_ENDING;
}

/* The instances in the mask end, with their sessions and waits. */
static void instances_end(struct world *w, unsigned int mask)
{
	mask &= w->made;
	rule(RULE_REFERENCE, !(w->references & mask) && !(w->attached & mask));
	rule(RULE_ENDS_EMPTY, !((w->published | w->copies) & mask));
	w->made &= ~mask;
	w->told &= ~mask;
	w->table_waits &= ~mask;
}

/* starts: it is the first commit of a new bgpd, and its tables wait */
static void bgpd_applies(struct world *w, bool starts)
{
	const unsigned int ending = ~w->runs | (w->again ? 1u << FABRIC : 0);
	const bool ends = (w->attached & ending) != 0;
	const bool alone = w->attached && !ends && w->mode == ENABLED && w->holds == w->name &&
			   w->attached == 1u << w->over;
	const unsigned int published = w->published;
	const bool waited = w->tenant_waits, open = (w->table_waits & w->attached) != 0;
	bool left;

	held = true;
	left = attach_leaves(attach_step(w, (struct bgp_evpn_attach_facts){ .holder_ends = ends }));
	if (left)
		asked_between(w, open);
	instances_end(w, ending);
	if (left)
		asked_between(w, open);
	if (!w->refused)
		w->made |= w->runs;
	/* the registry frees each domain that the tree does not have */
	rule(RULE_DOMAIN, !w->attached || (w->mode != NO_DOMAIN && w->holds == w->name));
	attach_step(w, (struct bgp_evpn_attach_facts){ .made = true });
	if (left)
		asked_between(w, open);
	w->bgpd_due = w->again = w->refused = 0;
	/* the waits of a restart open with the configuration */
	if (starts) {
		w->table_waits = w->made;
		w->tenant_waits = w->attached != 0;
	}
	held = false;
	if (fault != FAULT_TENANT_FORGOTTEN)
		looks(w);
	if (waited && !w->tenant_waits)
		rule(RULE_TENANT_WAITS, !(w->table_waits & w->attached));
	if (alone)
		rule(RULE_INTERRUPTED, w->published == published && w->attached);
}

/* Outside of a commit: the tree still wants it, and no other takes its place. */
static bool instance_deleted(struct world *w, unsigned int underlay)
{
	const unsigned int bit = 1u << underlay;

	if (!(w->made & bit))
		return false;
	held = true;
	if (w->attached == bit)
		attach_step(w, (struct bgp_evpn_attach_facts){
				       .holder_ends = fault != FAULT_DELETED_KEPT });
	instances_end(w, bit);
	held = false;
	looks(w);
	return true;
}

/* The echo of a replay: what the old zebra said and the new one did not goes. */
static void sweep(struct world *w, unsigned int message)
{
	bool comes = w->mode == ENABLED && w->fits && (w->over == DFLT || w->device);

	if (w->binding != BOUND_STALE)
		return;
	/* one that zebra did not have at the replay and says behind it is a new one */
	for (unsigned int i = 0; i < w->messages; i++)
		comes &= (w->message >> (MESSAGE_BITS * i) & 15) >= DEL;
	rule(RULE_SWEPT, message == VRF_DOWN || !comes || w->bgpd_due);
	publish(w, false);
}

static void replay_done(struct world *w, unsigned int message)
{
	const bool self = message >= DONE_SELF;
	const unsigned int from = message & 1;

	if (!w->attached || !w->asked)
		return;
	if (w->attached != 1u << from) {
		/* zebra goes behind bgpd: it reads again where it goes */
		if (!self)
			w->moved = 1;
		return;
	}
	if (self && !w->moved)
		return;
	if (fault != FAULT_NO_SWEEP)
		sweep(w, message);
	w->asked = w->moved = 0;
}

static void bgpd_reads(struct world *w)
{
	const unsigned int message = w->message & 15;
	const unsigned int from = message & 1;

	w->message >>= MESSAGE_BITS;
	w->messages--;
	switch (message) {
	case VRF_UP:
		w->linked = 1;
		break;
	case VRF_DOWN:
		/*
		 * The attachment stays, and so does a table that waits: its
		 * neighbors have no session now, a timer gives them up. What
		 * this zebra had it ended itself. What only an earlier one had
		 * ends here.
		 */
		w->linked = 0;
		if (w->attached == 1u << FABRIC && fault != FAULT_VRF_END_UNHEARD)
			sweep(w, message);
		break;
	case NOT_READY:
		if (fault == FAULT_KEPT_IS_EMPTY)
			sweep(w, message);
		break;
	case DONE_OLD:
		/* it ends no request */
		break;
	case DONE + DFLT:
	case DONE + FABRIC:
	case DONE_SELF + DFLT:
	case DONE_SELF + FABRIC:
		replay_done(w, message);
		break;
	default:
		/* one that names no instance bgpd has, or not its domain, says nothing */
		if (w->attached == 1u << from && w->holds == (message >> 1 & 1) &&
		    (from == DFLT || w->linked))
			publish(w, message < DEL);
		break;
	}
	looks(w);
}

/*
 * the events
 */

/* the trees of a commit: no domain, or one of 2 modes, underlays and names, over 4 sets of BGP */
#define TREES 36

enum event_kind {
	/* a commit, then with fabric made again, then with one that can not be made */
	COMMITS = 3 * TREES,
	BGPD_APPLIES = COMMITS,
	ZEBRA_APPLIES,
	BGPD_READS,
	DEVICE,
	FITS,
	ZEBRA_GOES,
	ZEBRA_COMES,
	RESTART,
	EOR_DFLT,
	EOR_FABRIC,
	DELETED_DFLT,
	DELETED_FABRIC,
	EVENTS
};

static bool commits(struct world *w, unsigned int event)
{
	const unsigned int tree = event % TREES / 4, runs = event % 4;
	const bool again = event / TREES == 1, refused = event / TREES == 2;

	if (w->bgpd_due || w->zebra_due)
		return false;
	if (again && !(runs & w->made & 1u << FABRIC))
		return false;
	if (refused && !(runs & ~w->made))
		return false;
	w->mode = tree ? DISABLED + (tree - 1) / 4 : NO_DOMAIN;
	w->over = tree ? (tree - 1) / 2 % 2 : 0;
	w->name = tree ? (tree - 1) % 2 : 0;
	w->runs = runs;
	w->again = again;
	w->refused = refused;
	w->bgpd_due = 1;
	w->zebra_due = w->zebra_up;
	return true;
}

static bool zebra_applies(struct world *w)
{
	const struct world before = *w;

	if (!w->zebra_due || !room(w, 3))
		return false;
	w->zebra_due = 0;
	w->zmode = w->mode;
	w->zover = w->over;
	w->zname = w->name;
	zebra_changes(w, &before, 0);
	return true;
}

static bool device_changes(struct world *w)
{
	const struct world before = *w;

	if (w->zebra_up && !room(w, 3))
		return false;
	w->device = !w->device;
	if (!w->zebra_up)
		return true;
	zebra_changes(w, &before, w->device ? VRF_UP : VRF_DOWN);
	return true;
}

static bool fits_changes(struct world *w)
{
	const struct world before = *w;

	if (w->zebra_up && !room(w, 1))
		return false;
	w->fits = !w->fits;
	if (w->zebra_up)
		zebra_changes(w, &before, 0);
	return true;
}

/* It names its VRFs, then it is asked, then it has its configuration. */
static bool zebra_comes(struct world *w)
{
	if (w->zebra_up)
		return false;
	w->zebra_up = 1;
	w->zebra_due = 1;
	w->zmode = w->zover = w->zname = 0;
	say(w, w->device ? VRF_UP : VRF_DOWN);
	if (w->binding == BOUND)
		w->binding = BOUND_STALE;
	if (w->attached)
		ask(w);
	return true;
}

/* The order of the end: the sessions, the attachment, the registry, the instances. */
static void stops(struct world w)
{
	const struct bgp_evpn_attach_facts facts = { .stops = true };

	held = true;
	withdrawn = false;
	w.told = 0;
	if (fault != FAULT_STOP_BEHIND_REGISTRY)
		attach_step(&w, facts);
	rule(RULE_STOPPED, !w.attached && !w.references && !w.published && !w.copies);
	attach_step(&w, facts);
	instances_end(&w, w.made);
	rule(RULE_SILENT, !withdrawn);
	held = false;
}

/* A new bgpd with the same tree. */
static bool restarts(struct world *w)
{
	if (w->bgpd_due || w->zebra_due)
		return false;
	w->messages = w->message = 0;
	w->made = w->attached = w->holds = w->references = 0;
	w->published = w->told = w->copies = 0;
	w->binding = BOUND_NO;
	w->asked = w->moved = w->kept = 0;
	w->linked = w->zebra_up && w->device;
	bgpd_applies(w, true);
	return true;
}

/* false: the event is not possible in w */
static bool happens(struct world *w, unsigned int event)
{
	if (event < COMMITS)
		return commits(w, event);
	switch (event) {
	case BGPD_APPLIES:
		/* a request takes two messages at most */
		if (!w->bgpd_due || (w->zebra_up && !room(w, 2)))
			return false;
		bgpd_applies(w, false);
		return true;
	case ZEBRA_APPLIES:
		return zebra_applies(w);
	case BGPD_READS:
		if (!w->messages)
			return false;
		bgpd_reads(w);
		return true;
	case DEVICE:
		return device_changes(w);
	case FITS:
		return fits_changes(w);
	case ZEBRA_GOES:
		if (!w->zebra_up)
			return false;
		w->zebra_up = w->zebra_due = w->kept = 0;
		w->zmode = w->zover = w->zname = 0;
		w->messages = w->message = 0;
		return true;
	case ZEBRA_COMES:
		return zebra_comes(w);
	case RESTART:
		return restarts(w);
	case EOR_DFLT:
	case EOR_FABRIC:
		if (!(w->table_waits & 1u << (event - EOR_DFLT)))
			return false;
		w->table_waits &= ~(1u << (event - EOR_DFLT));
		looks(w);
		return true;
	case DELETED_DFLT:
	case DELETED_FABRIC:
		return instance_deleted(w, event - DELETED_DFLT);
	}
	return false;
}

/* In every state. */
static void checked(const struct world *w)
{
	const bool wanted = w->mode == ENABLED && (w->made & 1u << w->over);

	rule(RULE_REFERENCE, w->references == w->attached && !(w->attached & ~w->made));
	rule(RULE_PUBLISHED, !(w->published & ~w->attached));
	rule(RULE_TOLD, w->told == w->published);
	rule(RULE_COPIES, !(w->copies & ~w->attached));
	rule(RULE_TENANT_ENDS, !w->tenant_waits || (w->table_waits & w->attached));
	if (w->bgpd_due)
		return;
	rule(RULE_ATTACHED, w->attached == (wanted ? 1u << w->over : 0));
	rule(RULE_DOMAIN, !w->attached || w->holds == w->name);
}

/* Nothing new happens: what is under way ends, each table hears its End-of-RIB. */
static void rests(struct world w)
{
	static const unsigned int left[] = { BGPD_READS,  BGPD_APPLIES, ZEBRA_APPLIES,
					     ZEBRA_COMES, EOR_DFLT,	EOR_FABRIC };
	bool ran, bound;

	do {
		ran = false;
		for (unsigned int i = 0; i < array_size(left) && !ran; i++)
			ran = happens(&w, left[i]);
	} while (ran);
	bound = w.attached && zebra_serves(&w);
	rule(RULE_AGREE, w.binding == (bound ? BOUND : BOUND_NO));
	rule(RULE_ANSWERED, zebra_selects(&w) || !w.attached
				    ? !w.asked && !w.kept
				    : !answer_comes(&w) && w.asked == (w.kept || w.moved));
	rule(RULE_TENANT_ENDS, !w.tenant_waits);
}

static void reached(struct world w)
{
	union packed packed = { .key = { .bits = { 0, 0 } } };

	packed.w = w;
	if (!state_add(packed.key))
		return;
	checked(&w);
	rests(w);
	stops(w);
}

/* Every state from a node without a domain, zebra and the VRF there. A fault ends it. */
static void explore(void)
{
	union packed packed;

	states_none();
	reached((struct world){ .device = 1, .linked = 1, .fits = 1, .zebra_up = 1 });
	for (size_t at = 0; at < seen_n && !(fault && any_broken); at++)
		for (unsigned int event = 0; event < EVENTS; event++) {
			packed.key = seen[at];
			if (happens(&packed.w, event))
				reached(packed.w);
		}
}

int main(int argc, char **argv)
{
	return attach_model_run(explore, rules, array_size(rules), &fault, faults, FAULTS);
}
