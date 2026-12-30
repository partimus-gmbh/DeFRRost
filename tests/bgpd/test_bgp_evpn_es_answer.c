// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What a host route asks the Ethernet segment of its host
 * (bgpd/bgp_evpn_es_answer.h).
 *
 * The answers are checked against tables written by hand. Then hosts of one
 * segment are run through every event and every pair of events, from every
 * state of the segment, of the tenant's group and of the hosts: a peer's hosts
 * whose next hop can be lost and whose site of origin can be left out, a host
 * of this node and one that a peer has too. bgpd is a model of the events of
 * bgp_evpn_mh.c: each writes its flags and then asks the hosts if an answer is
 * another one. What was said last about each host has to be what is said by a
 * bgpd that starts in the state the events end in. The same runs with a part
 * of the model left out have to find that.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "printfrr.h"

#include "bgpd/bgp_evpn_es_answer.h"

/* The state of the world, as the events write it. */
struct world {
	/* the segment is one of this node, with its port up, in LACP bypass, in a bridge domain */
	bool local, up, bypass, evi;
	/* and the port is closed: single-active, disabled, or beside a node that is */
	bool closed;
	/* the EAD routes of the one peer */
	bool ead_es, ead_evi;
	/* another node is a member all along, and has its second Router's MAC */
	bool other, mac;
	/* host routes go by groups, zebra has said which numbers are free */
	bool setting, numbers;
	/* the next hop of host 1, the site of origin of host 3 */
	bool reachable, let_in;
	/* a graceful restart defers the selection in the bridge domain */
	bool deferred;
};

/* The hosts of the peer */
enum { HOST_NEXTHOP, HOST_STEADY, HOST_SITE, HOSTS };

/* The hosts of this node: one that no peer has, one that a peer has too */
enum { OWN_ALONE, OWN_SHARED, OWNS };

enum message { SAID_NOTHING, SAID_ROUTE, SAID_SYNC, SAID_GROUP, SAID_LISTED };

struct host {
	/* the global table: its selection waits, the answer it was sorted by */
	bool sort_due, sorted_local;
	/* the bridge domain: a copy, its selection and its message wait, the last message */
	bool in_bd, select_due, bd_due;
	enum message bd;
	/* the tenant: the same, and the entry of the Router's MAC */
	bool in_tenant, tenant_due, router_mac;
	enum message tenant;
	/* with SAID_LISTED: the next hops, members() */
	unsigned int hops;
};

struct own {
	/* its route: with the tenant's communities, with what the peer says of it */
	bool l3, sync;
	bool select_due, bd_due;
	bool said_sync;
};

struct node {
	struct world w;
	struct host hosts[HOSTS];
	struct own owns[OWNS];
	/* UPDATEs to the neighbors of the tenant for host routes that are the same */
	unsigned int again;
};

enum event_kind {
	E_PORT_UP,
	E_PORT_DOWN,
	E_BYPASS_UP,
	E_BYPASS_DOWN,
	E_END,
	E_CLOSED,
	E_FREED,
	E_EVI_ADD,
	E_EVI_DEL,
	E_EAD_ES,
	E_EAD_ES_GOES,
	E_EAD_EVI,
	E_EAD_EVI_GOES,
	E_OTHER,
	E_OTHER_GOES,
	E_MAC,
	E_SETTING_ON,
	E_SETTING_OFF,
	E_NUMBERS,
	E_NEXTHOP_LOST,
	E_NEXTHOP_BACK,
	E_SITE_OUT,
	E_SITE_IN,
	E_DEFER,
	E_DEFER_END,
	E_ZEBRA_BACK,
	E_COUNT
};

static const char *const event_names[E_COUNT] = {
	[E_PORT_UP] = "local, port up",
	[E_PORT_DOWN] = "local, port down",
	[E_BYPASS_UP] = "bypass, port up",
	[E_BYPASS_DOWN] = "bypass, port down",
	[E_END] = "local segment ends",
	[E_CLOSED] = "port closed",
	[E_FREED] = "port freed",
	[E_EVI_ADD] = "in a bridge domain",
	[E_EVI_DEL] = "out of the bridge domain",
	[E_EAD_ES] = "EAD per ES",
	[E_EAD_ES_GOES] = "EAD per ES goes",
	[E_EAD_EVI] = "EAD per EVI",
	[E_EAD_EVI_GOES] = "EAD per EVI goes",
	[E_OTHER] = "another member",
	[E_OTHER_GOES] = "the other member goes",
	[E_MAC] = "the other member has another Router's MAC",
	[E_SETTING_ON] = "groups on",
	[E_SETTING_OFF] = "groups off",
	[E_NUMBERS] = "numbers told",
	[E_NEXTHOP_LOST] = "next hop lost",
	[E_NEXTHOP_BACK] = "next hop back",
	[E_SITE_OUT] = "site left out",
	[E_SITE_IN] = "site let in",
	[E_DEFER] = "selection deferred",
	[E_DEFER_END] = "selection made",
	[E_ZEBRA_BACK] = "zebra back",
};

/* A part of the model that is left out. */
enum fault {
	NO_FAULT,
	F_OWN_LEFT_OUT,
	F_COPY_NOT_MARKED,
	F_ASK_BEFORE_FLAG,
	F_NO_IMPORT,
	F_STOP_AT_INVALID,
	F_NOT_SORTED,
	F_SETTING_NOT_ASKED,
	F_NUMBERS_NOT_ASKED,
	F_TENANT_END_NOT_ASKED,
	F_MEMBERS_NOT_ASKED,
	F_ASK_WITH_GROUPS_ON,
	F_DEFERRED_LOST,
	F_COUNT
};

static const char *const fault_names[F_COUNT] = {
	[F_OWN_LEFT_OUT] = "the hosts of this node are not asked",
	[F_COPY_NOT_MARKED] = "the copies in the bridge domain are not marked",
	[F_ASK_BEFORE_FLAG] = "the hosts are asked before the flags are written",
	[F_NO_IMPORT] = "the hosts are not imported into the tenant",
	[F_STOP_AT_INVALID] = "the ask ends at a host without a next hop",
	[F_NOT_SORTED] = "the paths of a host are not sorted again",
	[F_SETTING_NOT_ASKED] = "the setting changes without an ask",
	[F_NUMBERS_NOT_ASKED] = "the group gets its numbers without an ask",
	[F_TENANT_END_NOT_ASKED] = "the segment leaves the tenant without an ask",
	[F_MEMBERS_NOT_ASKED] = "the hosts that name the members are not asked for others",
	[F_ASK_WITH_GROUPS_ON] = "the hosts that name a group are asked for its members",
	[F_DEFERRED_LOST] = "the selection at the end of a restart skips the hosts asked in it",
};

static enum fault fault;
static bool failed;

static void result(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	failed |= !ok;
}

/* The answers. */

static bool local(const struct node *n)
{
	/* its hosts alone hold the segment, whoever takes them */
	return bgp_evpn_es_answer_local(true, n->w.local, n->w.bypass, n->w.closed);
}

static enum bgp_evpn_es_tenant tenant(const struct node *n)
{
	if ((n->w.ead_es && n->w.ead_evi) || n->w.other)
		return BGP_EVPN_ES_TENANT_ACTIVE;
	if (n->w.ead_es || n->w.ead_evi || (n->w.local && n->w.evi))
		return BGP_EVPN_ES_TENANT_WAITING;
	return BGP_EVPN_ES_TENANT_NONE;
}

static enum bgp_evpn_es_group group(const struct node *n)
{
	return bgp_evpn_es_answer_group(n->w.setting, true, tenant(n), n->w.numbers);
}

/* Who the members are, and with which Router's MAC. */
static unsigned int members(const struct node *n)
{
	return (n->w.ead_es && n->w.ead_evi) | n->w.other << 1 | (n->w.other && n->w.mac) << 2;
}

/* The model of bgpd. */

/* The selection in the bridge domain: a changed path has a message, built when it is sent. */
static void select_in_bd(struct node *n)
{
	if (n->w.deferred)
		return;
	for (int i = 0; i < HOSTS; i++) {
		n->hosts[i].bd_due |= n->hosts[i].select_due;
		n->hosts[i].select_due = false;
	}
	for (int i = 0; i < OWNS; i++) {
		n->owns[i].bd_due |= n->owns[i].select_due;
		n->owns[i].select_due = false;
	}
}

/* The routes of this node's hosts are built again. */
static void own_update(struct node *n)
{
	for (int i = 0; i < OWNS; i++) {
		n->owns[i].l3 = !local(n) || n->w.up;
		n->owns[i].sync = i == OWN_SHARED && local(n);
		n->owns[i].select_due = true;
	}
	select_in_bd(n);
}

static bool host_valid(const struct node *n, int i)
{
	return i != HOST_NEXTHOP || n->w.reachable;
}

static void tenant_copy_set(struct node *n, struct host *host, bool there)
{
	if (host->in_tenant != there)
		host->tenant_due = true;
	host->in_tenant = there;
	host->router_mac = there && group(n) != BGP_EVPN_ES_GROUP_NONE;
}

static void host_import(struct node *n, int i)
{
	struct host *host = &n->hosts[i];
	bool there = host_valid(n, i) && (i != HOST_SITE || n->w.let_in);

	if (host->in_bd != there)
		host->select_due = true;
	host->in_bd = there;
	tenant_copy_set(n, host, there && !local(n));
	select_in_bd(n);
}

/* An answer about the segment is another one. */
static void hosts_ask_local(struct node *n)
{
	struct host *host;

	for (host = n->hosts; host < n->hosts + HOSTS; host++) {
		if (fault != F_NOT_SORTED)
			host->sort_due = true;
		if (host->in_bd && fault != F_COPY_NOT_MARKED)
			host->select_due = true;
	}
	if (fault != F_OWN_LEFT_OUT)
		own_update(n);
	select_in_bd(n);
	for (int i = 0; i < HOSTS && fault != F_NO_IMPORT; i++) {
		if (!host_valid(n, i)) {
			if (fault == F_STOP_AT_INVALID)
				break;
			continue;
		}
		if (n->hosts[i].in_bd)
			tenant_copy_set(n, &n->hosts[i], !local(n));
	}
}

/* An answer about the group is another one. */
static void hosts_ask_group(struct node *n)
{
	struct host *host;

	for (host = n->hosts; host < n->hosts + HOSTS; host++) {
		if (!host->in_tenant)
			continue;
		host->router_mac = group(n) != BGP_EVPN_ES_GROUP_NONE;
		host->tenant_due = true;
		n->again++;
	}
}

static void group_event(struct node *n, const struct world *to, enum fault without)
{
	enum bgp_evpn_es_group before = group(n);
	unsigned int had = members(n);
	bool others;

	n->w = *to;
	if (fault == without)
		return;
	others = members(n) != had;
	if (bgp_evpn_es_ask_group(before, group(n), others && fault != F_MEMBERS_NOT_ASKED) ||
	    (fault == F_ASK_WITH_GROUPS_ON && others))
		hosts_ask_group(n);
}

/* The segment is one of this node in the state to, or stops to be one. */
static void segment_event(struct node *n, const struct world *to)
{
	bool before = local(n), after;
	bool was_active = n->w.up && !n->w.bypass;
	struct world w = n->w;

	/* its reference to the tenant goes first */
	if (!to->local && w.evi) {
		w.evi = false;
		group_event(n, &w, F_TENANT_END_NOT_ASKED);
	}
	n->w = *to;
	after = local(n);
	if (n->w.local && was_active != (n->w.up && !n->w.bypass))
		own_update(n);
	if (!bgp_evpn_es_ask_local(before, after))
		return;
	if (fault == F_ASK_BEFORE_FLAG)
		n->w = w;
	hosts_ask_local(n);
	n->w = *to;
}

/* The queues run: each message says what the answers are now. */
static void serve(struct node *n)
{
	struct host *host;
	struct own *own;

	for (host = n->hosts; host < n->hosts + HOSTS; host++) {
		if (host->sort_due)
			host->sorted_local = local(n);
		host->sort_due = false;
		if (host->bd_due)
			host->bd = !host->in_bd ? SAID_NOTHING : local(n) ? SAID_SYNC : SAID_ROUTE;
		host->bd_due = false;
		if (host->tenant_due) {
			host->tenant = !host->in_tenant			      ? SAID_NOTHING
				       : group(n) == BGP_EVPN_ES_GROUP_USED   ? SAID_GROUP
				       : group(n) == BGP_EVPN_ES_GROUP_LISTED ? SAID_LISTED
				       : group(n) == BGP_EVPN_ES_GROUP_WAIT   ? SAID_NOTHING
									      : SAID_ROUTE;
			host->hops = host->tenant == SAID_LISTED ? members(n) : 0;
		}
		host->tenant_due = false;
	}
	for (own = n->owns; own < n->owns + OWNS; own++) {
		if (own->bd_due)
			own->said_sync = own->sync;
		own->bd_due = false;
	}
}

static void zebra_back(struct node *n)
{
	struct host *host;

	for (host = n->hosts; host < n->hosts + HOSTS; host++) {
		host->bd = host->tenant = SAID_NOTHING;
		host->bd_due |= host->in_bd;
		host->tenant_due |= host->in_tenant;
	}
	for (int i = 0; i < OWNS; i++) {
		n->owns[i].said_sync = false;
		n->owns[i].bd_due = true;
	}
}

static void step(struct node *n, enum event_kind e)
{
	struct world to = n->w;

	switch (e) {
	case E_PORT_UP:
	case E_PORT_DOWN:
	case E_BYPASS_UP:
	case E_BYPASS_DOWN:
		to.local = true;
		to.up = e == E_PORT_UP || e == E_BYPASS_UP;
		to.bypass = e == E_BYPASS_UP || e == E_BYPASS_DOWN;
		segment_event(n, &to);
		return;
	case E_END:
		to.local = to.up = to.bypass = to.evi = to.closed = false;
		segment_event(n, &to);
		return;
	case E_CLOSED:
	case E_FREED:
		to.closed = e == E_CLOSED && to.local;
		segment_event(n, &to);
		return;
	case E_EVI_ADD:
	case E_EVI_DEL:
		to.evi = e == E_EVI_ADD && to.local;
		group_event(n, &to, F_TENANT_END_NOT_ASKED);
		return;
	case E_EAD_ES:
	case E_EAD_ES_GOES:
		to.ead_es = e == E_EAD_ES;
		group_event(n, &to, F_TENANT_END_NOT_ASKED);
		return;
	case E_EAD_EVI:
	case E_EAD_EVI_GOES:
		to.ead_evi = e == E_EAD_EVI;
		group_event(n, &to, F_TENANT_END_NOT_ASKED);
		return;
	case E_OTHER:
	case E_OTHER_GOES:
		to.other = e == E_OTHER;
		to.mac &= to.other;
		group_event(n, &to, F_TENANT_END_NOT_ASKED);
		return;
	case E_MAC:
		to.mac = to.other && !to.mac;
		group_event(n, &to, F_TENANT_END_NOT_ASKED);
		return;
	case E_SETTING_ON:
	case E_SETTING_OFF:
		to.setting = e == E_SETTING_ON;
		group_event(n, &to, F_SETTING_NOT_ASKED);
		return;
	case E_NUMBERS:
		to.numbers = true;
		group_event(n, &to, F_NUMBERS_NOT_ASKED);
		return;
	case E_NEXTHOP_LOST:
	case E_NEXTHOP_BACK:
		n->w.reachable = e == E_NEXTHOP_BACK;
		n->hosts[HOST_NEXTHOP].sort_due = true;
		host_import(n, HOST_NEXTHOP);
		return;
	case E_SITE_OUT:
	case E_SITE_IN:
		n->w.let_in = e == E_SITE_IN;
		host_import(n, HOST_SITE);
		return;
	case E_DEFER:
		n->w.deferred = true;
		return;
	case E_DEFER_END:
		if (n->w.deferred && fault == F_DEFERRED_LOST)
			for (int i = 0; i < HOSTS; i++)
				n->hosts[i].select_due = false;
		n->w.deferred = false;
		select_in_bd(n);
		return;
	case E_ZEBRA_BACK:
		zebra_back(n);
		return;
	case E_COUNT:
		return;
	}
}

/* A bgpd that learns its hosts when everything else is as w says. */
static void start(struct node *n, const struct world *w)
{
	memset(n, 0, sizeof(*n));
	n->w = *w;
	n->w.deferred = false;
	for (int i = 0; i < HOSTS; i++) {
		/* received: sorted into the global table, imported */
		n->hosts[i].sort_due = true;
		host_import(n, i);
	}
	own_update(n);
	serve(n);
	n->w.deferred = w->deferred;
}

/* The runs. */

static bool same(const struct node *is, const struct node *due)
{
	bool ok = true;

	for (int i = 0; i < HOSTS; i++) {
		const struct host *a = &is->hosts[i], *b = &due->hosts[i];

		ok &= a->in_bd == b->in_bd && a->bd == b->bd;
		ok &= a->in_tenant == b->in_tenant && a->tenant == b->tenant;
		ok &= a->hops == b->hops;
		ok &= a->router_mac == b->router_mac;
		ok &= a->sorted_local == b->sorted_local;
	}
	for (int i = 0; i < OWNS; i++)
		ok &= is->owns[i].l3 == due->owns[i].l3 &&
		      is->owns[i].said_sync == due->owns[i].said_sync;
	return ok;
}

/* One event on a host route that did not change: its neighbors hear of it if an answer did */
static bool step_quiet(struct node *n, enum event_kind e)
{
	enum bgp_evpn_es_group before = group(n);
	unsigned int again = n->again, had = members(n);

	step(n, e);
	return n->again == again || group(n) != before || e == E_END ||
	       (before == BGP_EVPN_ES_GROUP_LISTED && members(n) != had);
}

/*
 * From the state w: first, with or without the queues served behind it, then
 * second. The restart ends, the queues are served.
 */
static bool run(const struct world *w, enum event_kind first, bool between, enum event_kind second)
{
	struct node n, due;
	bool ok;

	start(&n, w);
	ok = step_quiet(&n, first);
	if (between)
		serve(&n);
	if (second != E_COUNT)
		ok &= step_quiet(&n, second);
	for (int i = 0; i < HOSTS; i++)
		ok &= n.hosts[i].router_mac ==
		      (n.hosts[i].in_tenant && group(&n) != BGP_EVPN_ES_GROUP_NONE);
	step(&n, E_DEFER_END);
	for (int i = 0; i < HOSTS; i++)
		ok &= !n.hosts[i].select_due;
	serve(&n);
	start(&due, &n.w);
	ok &= same(&n, &due);
	if (ok || fault != NO_FAULT)
		return ok;
	printf("  local %d up %d bypass %d closed %d evi %d, ead %d %d, other %d mac %d, setting %d numbers %d, reachable %d let in %d deferred %d: %s, %s%s\n",
	       w->local, w->up, w->bypass, w->closed, w->evi, w->ead_es, w->ead_evi, w->other,
	       w->mac, w->setting, w->numbers, w->reachable, w->let_in, w->deferred,
	       event_names[first], between ? "served, " : "",
	       second == E_COUNT ? "" : event_names[second]);
	return false;
}

/* The states a run can start in: bit by bit, those that contradict themselves left out. */
#define WORLDS (1U << 14)

static bool world(unsigned int bits, struct world *w)
{
	*w = (struct world){
		.local = bits & 1,
		.up = bits & 1 << 1,
		.bypass = bits & 1 << 2,
		.evi = bits & 1 << 3,
		.ead_es = bits & 1 << 4,
		.ead_evi = bits & 1 << 5,
		.setting = bits & 1 << 6,
		.numbers = bits & 1 << 7,
		.reachable = bits & 1 << 8,
		.let_in = bits & 1 << 9,
		.deferred = bits & 1 << 10,
		.closed = bits & 1 << 11,
		.other = bits & 1 << 12,
		.mac = bits & 1 << 13,
	};
	if (w->mac && !w->other)
		return false;
	return w->local || (!w->up && !w->bypass && !w->evi && !w->closed);
}

/* Every pair of events, or every single one. Ends at the first run that is wrong. */
static bool runs(bool pairs)
{
	struct world w;

	for (unsigned int bits = 0; bits < WORLDS; bits++) {
		if (!world(bits, &w))
			continue;
		for (int first = 0; first < E_COUNT; first++) {
			if (!pairs) {
				if (!run(&w, first, false, E_COUNT))
					return false;
				continue;
			}
			for (int second = 0; second < E_COUNT; second++)
				for (int between = 0; between < 2; between++)
					if (!run(&w, first, between, second))
						return false;
		}
	}
	return true;
}

/* The answers by hand. */

static void local_table(void)
{
	bool ok = true;

	for (int i = 0; i < 16; i++)
		/* known, local, not in bypass, not closed: one of sixteen */
		ok &= bgp_evpn_es_answer_local(i & 1, i & 2, i & 4, i & 8) == (i == 3);
	result("a segment is local", ok);
}

static void group_table(void)
{
	static const struct {
		enum bgp_evpn_es_tenant tenant;
		/* with the setting on and numbers, else */
		enum bgp_evpn_es_group group, list;
	} rows[] = {
		{ BGP_EVPN_ES_TENANT_NONE, BGP_EVPN_ES_GROUP_NONE, BGP_EVPN_ES_GROUP_NONE },
		{ BGP_EVPN_ES_TENANT_WAITING, BGP_EVPN_ES_GROUP_WAIT, BGP_EVPN_ES_GROUP_WAIT },
		{ BGP_EVPN_ES_TENANT_ACTIVE, BGP_EVPN_ES_GROUP_USED, BGP_EVPN_ES_GROUP_LISTED },
	};
	bool on = true, off = true, other = true;

	for (unsigned int i = 0; i < array_size(rows); i++)
		for (int bits = 0; bits < 8; bits++) {
			enum bgp_evpn_es_group got = bgp_evpn_es_answer_group(bits & 1, bits & 2,
									      rows[i].tenant,
									      bits & 4);

			if (bits == 7)
				on &= got == rows[i].group;
			else if (bits & 2)
				off &= got == rows[i].list;
			else
				other &= got == BGP_EVPN_ES_GROUP_NONE;
		}
	result("the group of a host route", on);
	result("the setting off or no numbers: a host route has the members of the group", off);
	result("no MAC/IP route: the segment is not asked", other);
}

static void ask_table(void)
{
	bool ok = bgp_evpn_es_ask_local(false, true) && bgp_evpn_es_ask_local(true, false) &&
		  !bgp_evpn_es_ask_local(false, false) && !bgp_evpn_es_ask_local(true, true);

	for (int before = BGP_EVPN_ES_GROUP_NONE; before <= BGP_EVPN_ES_GROUP_LISTED; before++)
		for (int after = BGP_EVPN_ES_GROUP_NONE; after <= BGP_EVPN_ES_GROUP_LISTED;
		     after++) {
			ok &= bgp_evpn_es_ask_group(before, after, false) == (before != after);
			ok &= bgp_evpn_es_ask_group(before, after, true) ==
			      (before != after || after == BGP_EVPN_ES_GROUP_LISTED);
		}
	result("the hosts are asked when an answer is another one", ok);
}

/* What the model says about a host when the last peer of its segment goes, by hand. */
static void last_peer(void)
{
	static const struct world w = {
		.ead_es = true,
		.ead_evi = true,
		.setting = true,
		.numbers = true,
		.reachable = true,
		.let_in = true,
	};
	static const enum event_kind orders[][2] = {
		{ E_EAD_ES_GOES, E_EAD_EVI_GOES },
		{ E_EAD_EVI_GOES, E_EAD_ES_GOES },
	};
	const struct host *host;
	bool one = true, both = true;
	struct node n;

	for (unsigned int i = 0; i < array_size(orders); i++)
		for (int between = 0; between < 2; between++) {
			start(&n, &w);
			host = &n.hosts[HOST_STEADY];
			one &= host->tenant == SAID_GROUP && host->router_mac;
			step(&n, orders[i][0]);
			if (between) {
				serve(&n);
				one &= host->tenant == SAID_NOTHING;
			}
			one &= host->in_tenant && host->router_mac;
			step(&n, orders[i][1]);
			serve(&n);
			both &= host->tenant == SAID_ROUTE && host->in_tenant && !host->router_mac;
		}
	result("the last EAD route of one kind goes: the host waits", one);
	result("the EAD routes of both kinds go: the host goes by its next hop", both);
}

static void shared_host_bypass(void)
{
	static const struct world w = { .local = true, .up = true, .reachable = true };
	struct node n;
	bool ok;

	start(&n, &w);
	ok = n.owns[OWN_SHARED].said_sync && !n.owns[OWN_ALONE].said_sync;
	step(&n, E_BYPASS_UP);
	serve(&n);
	ok &= !n.owns[OWN_SHARED].said_sync && n.owns[OWN_SHARED].l3;
	step(&n, E_PORT_DOWN);
	serve(&n);
	ok &= n.owns[OWN_SHARED].said_sync && !n.owns[OWN_SHARED].l3;
	result("a host a peer has too: in LACP bypass nothing is said of the peer", ok);
}

int main(int argc, char **argv)
{
	char name[200];

	local_table();
	group_table();
	ask_table();
	last_peer();
	shared_host_bypass();
	result("every event", runs(false));
	result("every pair of events", runs(true));
	for (fault = NO_FAULT + 1; fault < F_COUNT; fault++) {
		snprintfrr(name, sizeof(name), "found: %s", fault_names[fault]);
		result(name, !runs(true));
	}
	return failed ? 1 : 0;
}
