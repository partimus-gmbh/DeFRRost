// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * A local Ethernet segment and the received paths of a host on it, while an
 * EVPN domain is attached to a BGP instance and leaves it again, as a model
 * without I/O.
 *
 * The neighbors are in fabric. Two of them send the host with the same
 * sequence number: one as a proxy, with the lower next hop, one not. Which of
 * the two wins, and whether a tenant takes the route, depends on whether the
 * segment is local. A path that comes is selected with the answer of that
 * moment. When the answer changes, only the paths that are linked to the
 * segment are asked again, and a path is linked only while the domain is
 * attached to its instance. It is linked whether a tenant takes it or not: the
 * paths can be of the domain's own site, which no tenant takes. That setting
 * goes when the domain leaves, and then its paths are looked at once more.
 *
 * The attachment is that of test_bgp_evpn_attach_model.c with one domain. zebra
 * tells the segments of its ports in the VRF it selected, also while the domain
 * is disabled. The links are made at once with the attachment, or by a walk
 * that comes later: both are looked at.
 *
 * Then the same with one fault planted after the other: each breaks a rule.
 */

#include "test_bgp_evpn_attach_model.h"

enum fault {
	NO_FAULT = 0,
	FAULT_NOT_LINKED,
	FAULT_LATE_LINK_NOT_ASKED,
	FAULT_LINKED_DETACHED,
	FAULT_LINKED_LEAVING,
	FAULT_OWN_SITE_NOT_LINKED,
	FAULT_ADD_DETACHED,
	FAULT_SEGMENT_STAYS,
	FAULT_UNLINKED_FIRST,
	FAULT_LINKS_STAY,
	FAULT_REMOVED_LINKED,
	FAULT_NO_SWEEP,
	FAULT_VRF_END_UNHEARD,
	FAULT_LOCAL_ANYWHERE,
	FAULTS
};

static const char *const faults[FAULTS] = {
	[FAULT_NOT_LINKED] = "the paths that came before the domain not linked",
	[FAULT_LATE_LINK_NOT_ASKED] = "a path linked to a segment that is local not asked again",
	[FAULT_LINKED_DETACHED] = "a path linked without the domain",
	[FAULT_LINKED_LEAVING] = "a path linked again while the domain leaves",
	[FAULT_OWN_SITE_NOT_LINKED] = "a path that no tenant takes not linked",
	[FAULT_ADD_DETACHED] = "a segment taken from zebra without the domain",
	[FAULT_SEGMENT_STAYS] = "a local segment left behind",
	[FAULT_UNLINKED_FIRST] = "the paths unlinked before the segment ends",
	[FAULT_LINKS_STAY] = "linked paths left behind",
	[FAULT_REMOVED_LINKED] = "a removed path that waits for its end left linked",
	[FAULT_NO_SWEEP] = "a segment that a new zebra left out kept",
	[FAULT_VRF_END_UNHEARD] = "a segment of an old zebra kept without the VRF",
	[FAULT_LOCAL_ANYWHERE] = "a path selected by a segment of another instance",
};

static unsigned int fault;

enum { DFLT, FABRIC, UNDERLAYS };

/* zebra's messages: a segment comes or goes in a VRF, + 1 for fabric */
enum message {
	ES_ADD = 0,
	ES_DEL = 2,
	/* the end of the replay asked last, of a read that nobody asked for, of an earlier one */
	DONE = 4,
	DONE_SELF = 6,
	VRF_UP = 8,
	VRF_DOWN,
	DONE_OLD,
};

#define MESSAGES     4
#define MESSAGE_BITS 4
#define STREAM_BITS  (MESSAGE_BITS * MESSAGES)

enum { PROXY, PLAIN, PATHS };

enum path { ABSENT, PRESENT, REMOVED };

/* what is selected, and what the tenant has: a path + 1, or nothing */
#define NOTHING 0

struct world {
	/* the links are made by a walk that comes later */
	uint64_t late : 1;
	/* the paths are of the site that the domain has as its own */
	uint64_t own_site : 1;
	/* the tree, and who has not taken the last commit yet */
	uint64_t on : 1, over : 1, bgpd_due : 1, zebra_due : 1;
	/* the port of the segment, the Linux VRF of fabric, in zebra's word that bgpd read */
	uint64_t port : 1, device : 1, linked : 1;

	/* bgpd: the attachment, where the segment is local, by the word of a zebra that went */
	uint64_t attached : 2, local : 2, stale : 1;
	uint64_t asked : 1, moved : 1, walk : 1;
	/* the paths of the host in fabric, which of them are linked, the choice of them */
	uint64_t proxy : 2, plain : 2, links : 2, selected : 2, tenant : 2;

	uint64_t zebra_up : 1, zebra_runs : 1, zebra_over : 1, kept : 1;
	uint64_t messages : 3;
	uint64_t message : STREAM_BITS;
};

union packed {
	struct world w;
	struct state_key key;
};

static const char *const rules[] = {
	"a segment is local in the instance of the domain alone",
	"a path is linked while the domain is in its instance, and only then",
	"the path of a host is selected by whether its segment is local now",
	"a tenant has the route of a host by whether its segment is local now",
	"a commit that leaves the domain alone leaves the segment",
	"a segment is local at rest where zebra has its port",
};
enum {
	RULE_LOCAL,
	RULE_LINKED,
	RULE_SELECTED,
	RULE_TENANT,
	RULE_INTERRUPTED,
	RULE_AGREE,
};

/*
 * zebra
 */

static bool zebra_selects(const struct world *w)
{
	return w->zebra_up && w->zebra_runs && (w->zebra_over == DFLT || w->device);
}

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

static void zebra_answers(struct world *w)
{
	w->kept = !zebra_selects(w);
	if (w->kept)
		return;
	if (w->port)
		say(w, ES_ADD + w->zebra_over);
	say(w, DONE + w->zebra_over);
}

static void zebra_changes(struct world *w, const struct world *before, unsigned int link)
{
	const bool moves = zebra_selects(before) != zebra_selects(w) ||
			   (zebra_selects(w) && before->zebra_over != w->zebra_over);

	if (zebra_selects(before) && before->port && (moves || !w->port))
		say(w, ES_DEL + before->zebra_over);
	if (link)
		say(w, link);
	if (zebra_selects(w) && w->port && (moves || !before->port))
		say(w, ES_ADD + w->zebra_over);
	if (moves && zebra_selects(w)) {
		say(w, (w->kept ? DONE : DONE_SELF) + w->zebra_over);
		w->kept = 0;
	}
}

/*
 * bgpd
 */

static unsigned int path_of(const struct world *w, unsigned int path)
{
	return path == PROXY ? w->proxy : w->plain;
}

/* The answer for a path of fabric: the segment is local in the instance of its table. */
static bool is_local(const struct world *w)
{
	return fault == FAULT_LOCAL_ANYWHERE ? w->local != 0 : w->local == 1u << FABRIC;
}

/* The choice there would be with the answer of now. */
static unsigned int best(const struct world *w)
{
	const bool proxy = w->proxy == PRESENT, plain = w->plain == PRESENT;

	if (proxy && plain)
		return (is_local(w) ? PLAIN : PROXY) + 1;
	return proxy ? PROXY + 1 : plain ? PLAIN + 1 : NOTHING;
}

static unsigned int imported(const struct world *w)
{
	return w->attached == 1u << FABRIC && !w->own_site && !is_local(w) ? best(w) : NOTHING;
}

static void host_select(struct world *w)
{
	w->selected = best(w);
	w->tenant = imported(w);
}

/* The segment is local, or no more: those on its list are asked. */
static void segment_asks(struct world *w)
{
	for (unsigned int i = 0; i < PATHS; i++)
		if ((w->links & 1u << i) && path_of(w, i) == PRESENT)
			host_select(w);
}

static void segment_set(struct world *w, unsigned int local)
{
	const bool was = is_local(w);

	w->local = local;
	w->stale = 0;
	if (was != is_local(w))
		segment_asks(w);
}

/* The path is on its segment while the domain is there and does not leave. */
static bool path_link(struct world *w, unsigned int path, bool leaves)
{
	if (path_of(w, path) != PRESENT || (w->links & 1u << path))
		return false;
	if (w->attached != 1u << FABRIC && fault != FAULT_LINKED_DETACHED)
		return false;
	if (leaves && fault != FAULT_LINKED_LEAVING)
		return false;
	if (w->own_site && fault == FAULT_OWN_SITE_NOT_LINKED)
		return false;
	w->links |= 1u << path;
	return true;
}

static void links_make(struct world *w)
{
	w->walk = 0;
	if (w->attached != 1u << FABRIC || fault == FAULT_NOT_LINKED)
		return;
	for (unsigned int i = 0; i < PATHS; i++)
		if (path_link(w, i, false) && fault != FAULT_LATE_LINK_NOT_ASKED)
			host_select(w);
}

static void links_end(struct world *w)
{
	for (unsigned int i = 0; i < PATHS; i++)
		if (fault != FAULT_LINKS_STAY &&
		    (fault != FAULT_REMOVED_LINKED || path_of(w, i) != REMOVED))
			w->links &= ~(1u << i);
}

static void ask(struct world *w)
{
	unsigned int message;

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

/* The tenants' copies have ended with their links when this comes. */
static void leave(struct world *w)
{
	w->tenant = NOTHING;
	if (fault == FAULT_UNLINKED_FIRST)
		links_end(w);
	/* its lists are whole, so each host is selected again */
	if (fault != FAULT_SEGMENT_STAYS)
		segment_set(w, 0);
	links_end(w);
	/* the settings of the domain go, its own site with them */
	for (unsigned int i = 0; i < PATHS && w->own_site; i++)
		path_link(w, i, true);
	w->tenant = NOTHING;
	w->attached = 0;
	w->asked = w->moved = w->kept = w->walk = 0;
}

static void take(struct world *w)
{
	w->attached = 1u << w->over;
	if (w->late)
		w->walk = w->attached == 1u << FABRIC;
	else
		links_make(w);
	/* the tenants get what the table has, by a walk of their own */
	w->tenant = imported(w);
	/* behind the commit, so behind the links */
	if (w->zebra_up)
		ask(w);
}

static void bgpd_applies(struct world *w)
{
	const unsigned int local = w->local;
	const struct bgp_evpn_attach_facts before = {
		.attached = w->attached,
		.domain_stays = w->on,
		.underlay_stays = w->attached == 1u << w->over,
	};
	struct bgp_evpn_attach_facts behind = before;
	const enum bgp_evpn_attach_act act = bgp_evpn_attach_decide(&before);

	w->bgpd_due = 0;
	if (act == BGP_EVPN_ATTACH_LEAVE_STAYING)
		leave(w);
	behind.attached = w->attached;
	behind.made = true;
	behind.wanted_runs = w->on;
	if (bgp_evpn_attach_decide(&behind) == BGP_EVPN_ATTACH_TAKE)
		take(w);
	if (act == BGP_EVPN_ATTACH_KEEP)
		rule(RULE_INTERRUPTED, w->local == local);
}

static void sweep(struct world *w)
{
	if (w->local && w->stale)
		segment_set(w, 0);
}

static void replay_done(struct world *w, unsigned int message)
{
	const bool self = message >= DONE_SELF;

	if (!w->attached || !w->asked)
		return;
	if (w->attached != 1u << (message & 1)) {
		if (!self)
			w->moved = 1;
		return;
	}
	if (self && !w->moved)
		return;
	w->asked = w->moved = 0;
	if (fault != FAULT_NO_SWEEP)
		sweep(w);
}

static void bgpd_reads(struct world *w)
{
	const unsigned int message = w->message & 15, from = 1u << (message & 1);

	w->message >>= MESSAGE_BITS;
	w->messages--;
	switch (message) {
	case ES_ADD + DFLT:
	case ES_ADD + FABRIC:
		if (w->attached == from || fault == FAULT_ADD_DETACHED)
			segment_set(w, from);
		break;
	case ES_DEL + DFLT:
	case ES_DEL + FABRIC:
		if (w->attached == from)
			segment_set(w, 0);
		break;
	case VRF_UP:
		w->linked = 1;
		break;
	case VRF_DOWN:
		w->linked = 0;
		if (w->attached == 1u << FABRIC && fault != FAULT_VRF_END_UNHEARD)
			sweep(w);
		break;
	case DONE_OLD:
		break;
	default:
		replay_done(w, message);
		break;
	}
}

/* A path of fabric comes, goes, and has its end once nobody holds it. */
static bool path_changes(struct world *w, unsigned int path, enum path to)
{
	const unsigned int bit = 1u << path;
	const enum path from = path_of(w, path);

	if (from == to || (to == REMOVED && from == ABSENT) || (to == ABSENT && from == PRESENT))
		return false;
	if (path == PROXY)
		w->proxy = to;
	else
		w->plain = to;
	if (to == ABSENT) {
		w->links &= ~bit;
		return true;
	}
	if (to == PRESENT)
		path_link(w, path, false);
	host_select(w);
	return true;
}

/*
 * the events
 */

enum event_kind {
	/* 0 to 3: a commit, the domain enabled or not, over fabric or not */
	BGPD_APPLIES = 4,
	ZEBRA_APPLIES,
	BGPD_READS,
	WALK,
	PORT,
	DEVICE,
	ZEBRA_GOES,
	ZEBRA_COMES,
	PROXY_COMES,
	PROXY_GOES,
	PROXY_ENDS,
	PLAIN_COMES,
	PLAIN_GOES,
	PLAIN_ENDS,
	EVENTS
};

static bool commits(struct world *w, unsigned int tree)
{
	if (w->bgpd_due || w->zebra_due)
		return false;
	w->on = tree & 1;
	w->over = tree >> 1;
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
	/* the VRF is that of the domain, enabled or not */
	w->zebra_runs = 1;
	w->zebra_over = w->over;
	zebra_changes(w, &before, 0);
	return true;
}

static bool kernel_changes(struct world *w, unsigned int event)
{
	const struct world before = *w;

	if (w->zebra_up && !room(w, 3))
		return false;
	if (event == PORT)
		w->port = !w->port;
	else
		w->device = !w->device;
	if (!w->zebra_up)
		return true;
	zebra_changes(w, &before, event == PORT ? 0 : w->device ? VRF_UP : VRF_DOWN);
	return true;
}

static bool zebra_goes(struct world *w)
{
	if (!w->zebra_up)
		return false;
	w->zebra_up = w->zebra_due = w->zebra_runs = w->zebra_over = w->kept = 0;
	w->messages = w->message = 0;
	return true;
}

static bool zebra_comes(struct world *w)
{
	if (w->zebra_up)
		return false;
	w->zebra_up = w->zebra_due = 1;
	say(w, w->device ? VRF_UP : VRF_DOWN);
	w->stale = w->local != 0;
	if (w->attached)
		ask(w);
	return true;
}

/* false: the event is not possible in w */
static bool happens(struct world *w, unsigned int event)
{
	switch (event) {
	case BGPD_APPLIES:
		if (!w->bgpd_due || (w->zebra_up && !room(w, 2)))
			return false;
		bgpd_applies(w);
		return true;
	case ZEBRA_APPLIES:
		return zebra_applies(w);
	case BGPD_READS:
		if (!w->messages)
			return false;
		bgpd_reads(w);
		return true;
	case WALK:
		if (!w->walk)
			return false;
		links_make(w);
		return true;
	case PORT:
	case DEVICE:
		return kernel_changes(w, event);
	case ZEBRA_GOES:
		return zebra_goes(w);
	case ZEBRA_COMES:
		return zebra_comes(w);
	case PROXY_COMES:
		return path_changes(w, PROXY, PRESENT);
	case PROXY_GOES:
		return path_changes(w, PROXY, REMOVED);
	case PROXY_ENDS:
		return path_changes(w, PROXY, ABSENT);
	case PLAIN_COMES:
		return path_changes(w, PLAIN, PRESENT);
	case PLAIN_GOES:
		return path_changes(w, PLAIN, REMOVED);
	case PLAIN_ENDS:
		return path_changes(w, PLAIN, ABSENT);
	}
	return commits(w, event);
}

/* In every state, but for the hosts whose walk is still to come. */
static void checked(const struct world *w)
{
	const bool here = w->attached == 1u << FABRIC;

	rule(RULE_LOCAL, !(w->local & ~w->attached));
	for (unsigned int i = 0; i < PATHS; i++) {
		rule(RULE_LINKED, !(w->links & 1u << i) || (here && path_of(w, i) != ABSENT));
		rule(RULE_LINKED,
		     !here || w->walk || path_of(w, i) != PRESENT || (w->links & 1u << i));
	}
	if (w->walk)
		return;
	rule(RULE_SELECTED, w->selected == best(w));
	rule(RULE_TENANT, w->tenant == imported(w));
}

/* Nothing new happens: what is under way ends. */
static void rests(struct world w)
{
	static const unsigned int left[] = { BGPD_READS, BGPD_APPLIES, ZEBRA_APPLIES, ZEBRA_COMES,
					     WALK };
	bool ran, here;

	do {
		ran = false;
		for (unsigned int i = 0; i < array_size(left) && !ran; i++)
			ran = happens(&w, left[i]);
	} while (ran);
	checked(&w);
	here = zebra_selects(&w) && w.port && w.attached == 1u << w.zebra_over;
	rule(RULE_AGREE, w.local == (here ? w.attached : 0) && !w.stale);
}

static void reached(struct world w)
{
	union packed packed = { .key = { .bits = { 0, 0 } } };

	packed.w = w;
	if (!state_add(packed.key))
		return;
	checked(&w);
	rests(w);
}

/* Every state from a node that has not enabled the domain, without a path. */
static void explore(void)
{
	union packed packed;

	states_none();
	for (unsigned int i = 0; i < 4; i++)
		reached((struct world){ .late = i & 1,
					.own_site = i >> 1,
					.device = 1,
					.linked = 1,
					.zebra_up = 1,
					.zebra_runs = 1 });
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
