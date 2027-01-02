// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The endpoint of an EVPN instance (zebra/zebra_evpn_endpoint.c).
 *
 * Tables: the endpoint of now over every state of the records, the
 * declaration and the VNI table, and the form of a router MAC's next hop,
 * each with answers written by hand.
 *
 * Walks: a model of what surrounds the functions, driven to every state
 * that its events reach. An event is a link message in one of its three
 * forms (whole, or broken off right behind the record by a VRF or by the
 * promiscuous flag), another call into zebra or a step of bgpd's session.
 * The model runs an event as a list of steps and carries the effects out
 * as the functions answer them. Checks are made in between, at each message
 * and reference, and when the event is through. What has to be is read from
 * the model's records and interfaces by rules of this file.
 *
 * Faults: each is one wrong step, put into the model or around a function.
 * It has to break a check, or the checks see less than they say.
 *
 * Not in the model: the (*,G) entries of PIM, what bgpd makes of a message
 * and a write that fails.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/jhash.h"

#include "zebra/zebra_evpn_endpoint.h"

DEFINE_MGROUP(TEST_ENDPOINT, "endpoint of an EVPN instance");
DEFINE_MTYPE_STATIC(TEST_ENDPOINT, TEST_STATES, "states of a walk");

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* ---- faults ---- */

enum fault {
	FAULT_NONE,
	/* the pair and its looks */
	FAULT_UNKNOWN_IS_NONE,
	FAULT_REPLACE_BEFORE_LEAVE,
	FAULT_PIM_TAKES_IPV6,
	FAULT_BELL_BEFORE_HANDLER,
	FAULT_NO_BELL,
	FAULT_UP_WITHOUT_LOOK,
	FAULT_LOOK_INSTEAD_OF_UP,
	FAULT_BIND_ANNOUNCES,
	FAULT_NO_WAIT,
	FAULT_NUMBER_ALONE,
	FAULT_BIND_TAKES_PAIR,
	FAULT_SENDER_DOES_NOT_ASK,
	FAULT_LATE_BRIDGE_WAKES_NOBODY,
	FAULT_UP_FOR_TOLD,
	/* the segments */
	FAULT_BASE_KEPT,
	FAULT_BASE_WITHOUT_SOURCE,
	FAULT_BASE_LOSES_SOURCE,
	FAULT_NO_ELECTION,
	FAULT_ELECTION_FOR_LOOK_ONLY,
	FAULT_ELECTION_ALWAYS,
	FAULT_SEGMENT_BEFORE_VNIS,
	FAULT_WALKS_END,
	/* router MACs */
	FAULT_LEAVE_BY_FORM = FAULT_WALKS_END,
	FAULT_ADD_SAME_FORM,
	FAULT_SURVIVOR_SAME_FORM,
	FAULT_SURVIVOR_NOT_FIRST,
	FAULT_RESTORED_CONVERTED,
	FAULT_RESTORED_STAYS,
	FAULT_RESTORED_KEPT,
	FAULT_RMACS_END,
	/* the endpoint of now */
	FAULT_MASTER_BY_INDEX = FAULT_RMACS_END,
	FAULT_MASTERS_UNBOUND,
	FAULT_MISMATCH_UNKNOWN,
	FAULTS,
};

static const char *const fault_names[FAULTS] = {
	[FAULT_UNKNOWN_IS_NONE] = "an unknown source is taken as none",
	[FAULT_REPLACE_BEFORE_LEAVE] = "the pair is replaced before PIM's entry is given back",
	[FAULT_PIM_TAKES_IPV6] = "an IPv6 source is a pair for PIM",
	[FAULT_BELL_BEFORE_HANDLER] = "the bell rings before the handler",
	[FAULT_NO_BELL] = "no bell",
	[FAULT_UP_WITHOUT_LOOK] = "an up without a look",
	[FAULT_LOOK_INSTEAD_OF_UP] = "the look before an up takes the place of its message",
	[FAULT_BIND_ANNOUNCES] = "a look at a bind announces",
	[FAULT_NO_WAIT] = "a look does not wait for the bridge",
	[FAULT_NUMBER_ALONE] = "the wait asks the number of the bridge alone",
	[FAULT_BIND_TAKES_PAIR] = "a bind takes the pair before the bridge is settled",
	[FAULT_SENDER_DOES_NOT_ASK] = "a sender does not ask whether a pair is held",
	[FAULT_LATE_BRIDGE_WAKES_NOBODY] = "a bridge that is seen late wakes nobody",
	[FAULT_UP_FOR_TOLD] = "a withdrawal asks whether the instance is up",
	[FAULT_BASE_KEPT] = "the base is kept without a source",
	[FAULT_BASE_WITHOUT_SOURCE] = "an instance without a source becomes the base",
	[FAULT_BASE_LOSES_SOURCE] = "one that loses its source next becomes the base",
	[FAULT_NO_ELECTION] = "the last source goes without an election",
	[FAULT_ELECTION_FOR_LOOK_ONLY] = "the election runs for a look only",
	[FAULT_ELECTION_ALWAYS] = "the election runs for the last instance that goes down",
	[FAULT_SEGMENT_BEFORE_VNIS] = "a segment is deleted before its VNIs",
	[FAULT_LEAVE_BY_FORM] = "the next hop that leaves is compared in the kernel's form",
	[FAULT_ADD_SAME_FORM] = "an add with the same form does not change the choice",
	[FAULT_SURVIVOR_SAME_FORM] = "a survivor with the same form does not change the choice",
	[FAULT_SURVIVOR_NOT_FIRST] = "the survivor is not the first in order",
	[FAULT_RESTORED_CONVERTED] = "a restored row is converted",
	[FAULT_RESTORED_STAYS] = "a restored router MAC stays one after an add",
	[FAULT_RESTORED_KEPT] = "a restored row stays when its next hop leaves",
	[FAULT_MASTER_BY_INDEX] = "a master is followed by its index alone",
	[FAULT_MASTERS_UNBOUND] = "the walk over masters goes on",
	[FAULT_MISMATCH_UNKNOWN] = "a mismatch is told with an unknown VRF",
};

/* The one that is on, and the first check it or the code broke */
static enum fault fault;
static const char *broken;

static bool on(enum fault f)
{
	return fault == f;
}

static void must(const char *what, bool ok)
{
	if (!ok && !broken)
		broken = what;
}

/* ---- values ---- */

enum { SRC_NONE, SRC_A, SRC_B, SRC_V6, SRC_UNREAD };
enum { GRP_NONE, GRP_G, GRP_H, GRP_UNREAD };
/* bridges: X is there from the start, Y is seen when its event comes */
enum { BR_NONE, BR_X, BR_Y };

#define SOURCES 4
#define GROUPS	3

static struct ipaddr v4(const char *text)
{
	struct ipaddr ip = { .ipa_type = IPADDR_V4 };

	assert(inet_pton(AF_INET, text, &ip.ipaddr_v4) == 1);
	return ip;
}

static struct ipaddr v6(const char *text)
{
	struct ipaddr ip = { .ipa_type = IPADDR_V6 };

	assert(inet_pton(AF_INET6, text, &ip.ipaddr_v6) == 1);
	return ip;
}

static struct ipaddr sources[SOURCES];
static struct in_addr groups[GROUPS];

static uint8_t source_of(const struct ipaddr *ip)
{
	for (uint8_t i = 0; i < SOURCES; i++)
		if (ipaddr_is_same(&sources[i], ip))
			return i;
	assert(!"a source of the model");
	return 0;
}

static uint8_t group_of(struct in_addr group)
{
	for (uint8_t i = 0; i < GROUPS; i++)
		if (groups[i].s_addr == group.s_addr)
			return i;
	assert(!"a group of the model");
	return 0;
}

/*
 * Router MACs: the next hops, in the order of ipaddr_cmp(), and the form
 * each has in the kernel for each source. 0 is no next hop.
 */
enum { NH_NONE, NH_A4, NH_B4, NH_MAPPED_B, NH_V6, NHS };

static struct ipaddr nexthops[NHS];

static const uint8_t nh_forms[SOURCES][NHS] = {
	[SRC_NONE] = { NH_NONE, NH_A4, NH_B4, NH_B4, NH_V6 },
	[SRC_A] = { NH_NONE, NH_A4, NH_B4, NH_B4, NH_V6 },
	[SRC_B] = { NH_NONE, NH_A4, NH_B4, NH_B4, NH_V6 },
	[SRC_V6] = { NH_NONE, NH_A4, NH_B4, NH_MAPPED_B, NH_V6 },
};

static uint8_t nexthop_of(const struct ipaddr *ip)
{
	for (uint8_t i = 1; i < NHS; i++)
		if (ipaddr_is_same(&nexthops[i], ip))
			return i;
	return NH_NONE;
}

static void values(void)
{
	sources[SRC_NONE] = (struct ipaddr){ .ipa_type = IPADDR_NONE };
	sources[SRC_A] = v4("192.0.2.1");
	sources[SRC_B] = v4("192.0.2.2");
	sources[SRC_V6] = v6("2001:db8::1");
	groups[GRP_G] = v4("239.1.1.1").ipaddr_v4;
	groups[GRP_H] = v4("239.1.1.2").ipaddr_v4;
	nexthops[NH_A4] = v4("198.51.100.1");
	nexthops[NH_B4] = v4("198.51.100.2");
	nexthops[NH_MAPPED_B] = v6("::ffff:198.51.100.2");
	nexthops[NH_V6] = v6("2001:db8::2");
}

/* ---- the model ---- */

#define DEVICES	  2
#define INSTANCES 2

/* Every field is a byte: a state is compared and hashed as bytes */
struct device {
	/* the record: there, then what its last message said */
	uint8_t record;
	uint8_t source;
	uint8_t group;
	uint8_t master;
	/* the interface: there, with its index, operative */
	uint8_t exists;
	uint8_t indexed;
	uint8_t operative;
	/* the number it has for its bridge, and the bridge it points to */
	uint8_t number;
	uint8_t pointer;
};

struct instance {
	/* it is declared (L2: admitted) */
	uint8_t there;
	/* L3: it has its tenant */
	uint8_t tenant;
	/* bound to: the device (1 up, 0 for none), the bridge, its SVI's bridge */
	uint8_t device;
	uint8_t bridge;
	uint8_t svi;
	/* the pair */
	uint8_t held;
	uint8_t source;
	uint8_t group;
	/* L2: announced, and its VNI in the segment */
	uint8_t ready;
	uint8_t evi_ready;
	/* a single device: the group its table has for the VNI */
	uint8_t table_group;
	/* what the session has: the last add, or nothing */
	uint8_t told;
	uint8_t told_source;
	uint8_t told_group;
	uint8_t told_svi;
	uint8_t told_evi;
	/* a bridge that filters or stops to do so says nothing: bgpd hears it later */
	uint8_t late;
};

enum { SESSION_AWAY, SESSION_NEW, SESSION_LIVE };

struct world {
	struct device dev[DEVICES];
	struct instance inst[INSTANCES];
	uint8_t selected;
	uint8_t session;
	uint8_t y_seen;
	/* bridge X filters VLANs: it is no SVI any more, and a VNI has no VLAN on it */
	uint8_t filters;
	/* the segments' base (1 up, 0 for none), their originator, one local segment */
	uint8_t base;
	uint8_t originator;
	uint8_t es_ready;
	uint8_t told_es;
	/* its peers make it a non-DF, and the flag it has */
	uint8_t peers;
	uint8_t non_df;
	uint8_t pim[SOURCES][GROUPS];
	/* one router MAC: the next hops as sent (a set), the chosen one, the row */
	uint8_t nh_set;
	uint8_t nh_chosen;
	uint8_t restored;
	uint8_t row;
};

struct walk {
	const char *name;
	unsigned int instances;
	enum zevpn_inst_kind kind[INSTANCES];
	unsigned int devices;
	/* the devices are single ones: a VNI's group is in the table */
	bool single;
	/* the device that carries the instance's VNI at the start (1 up) */
	uint8_t carrier[INSTANCES];
	/* sets of the values a message can have */
	uint8_t sources;
	uint8_t groups;
	uint8_t bridges;
	/* the events beside messages */
	bool rebinds;
	bool peers;
	bool lost_index;
	bool filters;
	/* the walk that has to find a fault */
	uint64_t finds;
};

#define SET(v)	(1U << (v))
#define FIND(f) (UINT64_C(1) << (f))

static const struct walk *walk;
static struct world *w;
/* the state when the event started */
static struct world start;

/* What the event did so far */
static struct {
	/* a link message of a VXLAN device */
	bool message;
	/* since the event started, the instance was unbound or bound */
	bool rebound[INSTANCES];
	unsigned int adds[INSTANCES];
	unsigned int new_pairs[INSTANCES];
	struct instance last_add[INSTANCES];
	/* the search for a base was asked by a look */
	bool in_look;
	/* every instance ends: which one is the last is up to the order */
	bool all_end;
	/* an election had an originator */
	bool elected;
	/* an instance without a source was announced for the first time */
	bool without;
} run;

static bool is_l3(unsigned int i)
{
	return walk->kind[i] == ZEVPN_INST_L3;
}

static struct device *device_of(unsigned int i)
{
	return w->inst[i].device ? &w->dev[w->inst[i].device - 1] : NULL;
}

/* ---- the records, as the functions read them ---- */

#define IFINDEX_VXLAN(d)  (10 + (d))
#define IFINDEX_BRIDGE(b) (20 + (b))

static struct zevpn_dev_record vxlan_record;

static const struct zevpn_dev_record *record_get(ifindex_t ifindex, void *arg)
{
	const struct device *d = arg;

	if (ifindex != IFINDEX_VXLAN(0) || !d->record || !d->indexed)
		return NULL;
	return &vxlan_record;
}

static enum zevpn_fact fact(uint8_t value, uint8_t none, uint8_t unread)
{
	if (value == unread)
		return ZEVPN_FACT_UNKNOWN;
	return value == none ? ZEVPN_FACT_NONE : ZEVPN_FACT_VALUE;
}

static void record_make(const struct device *d)
{
	struct zevpn_dev_record *r = &vxlan_record;

	r->ifindex = IFINDEX_VXLAN(0);
	r->kind = ZEBRA_IF_VXLAN;
	r->slave_type = d->master ? ZEBRA_IF_SLAVE_BRIDGE : ZEBRA_IF_SLAVE_NONE;
	r->attachment.master = d->master ? IFINDEX_BRIDGE(d->master) : 0;
	r->attachment.state = d->master ? ZEVPN_MASTER_BOUND : ZEVPN_MASTER_NONE;
	r->link_state = ZEVPN_LINK_NONE;
	r->facts.vxlan_mode = walk->single ? ZEVPN_VXLAN_MODE_SINGLE : ZEVPN_VXLAN_MODE_PER_VNI;
	r->facts.vni_fact = walk->single ? ZEVPN_FACT_NONE : ZEVPN_FACT_VALUE;
	r->facts.vni = walk->single ? 0 : 100;
	r->facts.source_fact = fact(d->source, SRC_NONE, SRC_UNREAD);
	if (r->facts.source_fact == ZEVPN_FACT_VALUE)
		r->facts.source = sources[d->source];
	r->facts.remote_fact = fact(d->group, GRP_NONE, GRP_UNREAD);
	if (r->facts.remote_fact == ZEVPN_FACT_VALUE)
		r->facts.remote = groups[d->group];
}

static struct zevpn_ep endpoint(unsigned int i)
{
	struct device *d = device_of(i);
	struct zevpn_ep_facts f = {
		.kind = walk->kind[i],
		.vni = 100,
		.device = d ? IFINDEX_VXLAN(0) : 0,
		.table = walk->single ? ZEVPN_EP_TABLE_VNI : ZEVPN_EP_TABLE_NONE,
		.table_group = groups[w->inst[i].table_group],
		.record = record_get,
		.arg = d,
	};
	struct zevpn_ep ep;

	if (d)
		record_make(d);
	ep = zevpn_ep_decide(&f);
	if (on(FAULT_UNKNOWN_IS_NONE) && ep.source_fact == ZEVPN_FACT_UNKNOWN)
		ep.source_fact = ZEVPN_FACT_NONE;
	return ep;
}

static bool settled(unsigned int i)
{
	const struct device *d = device_of(i);
	struct zevpn_ep_bridges b = {};

	if (!d)
		return true;
	b.has_record = d->record && d->indexed;
	b.record = d->master;
	b.number = d->number;
	b.pointer = d->pointer;
	b.bound = w->inst[i].bridge;
	if (on(FAULT_NUMBER_ALONE)) {
		b.pointer = b.number;
		b.bound = 0;
	}
	return zevpn_ep_settled(&b);
}

/* The SVI the instance reaches now */
static uint8_t svi_now(unsigned int i)
{
	uint8_t bridge = device_of(i)->pointer;

	return bridge == BR_X && w->filters ? BR_NONE : bridge;
}

/* It may be announced, but for the pair */
static bool is_up(unsigned int i)
{
	const struct instance *in = &w->inst[i];
	const struct device *d = device_of(i);

	if (!w->selected || !in->there || !d || !d->operative)
		return false;
	if (!is_l3(i))
		return svi_now(i) != BR_NONE;
	return in->tenant && in->svi && !(in->svi == BR_X && w->filters);
}

static bool holds(unsigned int i)
{
	return w->inst[i].held || on(FAULT_SENDER_DOES_NOT_ASK);
}

/* ---- rules of this file: what has to be ---- */

/* The record, the interface and the instance name one bridge */
static bool one_bridge(unsigned int i)
{
	const struct instance *in = &w->inst[i];
	const struct device *d = device_of(i);

	if (!d->record || !d->indexed || d->master != d->number)
		return false;
	return d->pointer == d->number && (!in->bridge || in->bridge == d->number);
}

static bool same_pair(const struct instance *a, const struct instance *b)
{
	return a->held == b->held && a->source == b->source && a->group == b->group;
}

static bool any_ready(void)
{
	for (unsigned int i = 0; i < walk->instances; i++)
		if (w->inst[i].ready)
			return true;
	return false;
}

/* ---- messages to bgpd ---- */

static void told_add(unsigned int i)
{
	struct instance *in = &w->inst[i];
	const struct instance *before = &start.inst[i], *last = &run.last_add[i];
	const struct device *d = device_of(i);
	bool had = !run.rebound[i] && before->held;

	must("in between: an instance is announced only up, with its tenant and a pair",
	     is_up(i) && in->held);
	must("in between: while the bridge is not settled only the pair from before goes out",
	     one_bridge(i) || (had && same_pair(in, before)));
	must("in between: an instance is announced through the bridge it is on",
	     in->svi && in->svi == in->bridge);
	if (one_bridge(i) && d->source != SRC_UNREAD)
		must("in between: no address goes out that the record no longer has",
		     in->source == d->source);
	if (is_l3(i))
		must("in between: another address of an L3 instance follows its withdrawal",
		     !in->told || in->told_source == in->source);
	if (run.message) {
		must("in between: a link message sends no announcement twice",
		     !run.adds[i] || last->source != in->source || last->group != in->group ||
			     last->svi != in->svi);
		if (!had || !same_pair(in, before))
			run.new_pairs[i]++;
		must("in between: a link message sends one announcement with a new pair",
		     run.new_pairs[i] <= 1);
	}
	run.adds[i]++;
	run.last_add[i] = *in;
	in->told = 1;
	in->told_source = in->source;
	in->told_group = in->group;
	in->told_svi = in->svi;
	in->late = 0;
}

static void told_del(unsigned int i)
{
	struct instance *in = &w->inst[i];

	if (w->session == SESSION_AWAY)
		return;
	must("in between: a VNI of a segment is deleted before the VNI", !in->told_evi);
	in->told = 0;
	in->told_source = 0;
	in->told_group = 0;
	in->told_svi = 0;
	in->late = 0;
}

static void told_es_add(void)
{
	if (w->session == SESSION_AWAY)
		return;
	must("in between: no segment is announced without an address", w->originator != SRC_NONE);
	w->told_es = w->originator;
}

static void told_es_del(void)
{
	if (w->session == SESSION_AWAY)
		return;
	for (unsigned int i = 0; i < walk->instances; i++)
		must("in between: a segment is deleted after its VNIs", !w->inst[i].told_evi);
	w->told_es = 0;
}

static void told_evi(unsigned int i, bool add)
{
	if (w->session == SESSION_AWAY)
		return;
	if (add)
		must("in between: a VNI of a segment is added after both, but before the end of a replay",
		     w->session == SESSION_NEW || (w->told_es && w->inst[i].told));
	w->inst[i].told_evi = add;
}

/* ---- the segments ---- */

static void evi_re_eval(unsigned int i)
{
	struct instance *in = &w->inst[i];
	uint8_t ready = w->es_ready && in->ready;

	if (is_l3(i) || in->evi_ready == ready)
		return;
	in->evi_ready = ready;
	told_evi(i, ready);
}

static void es_re_eval(void)
{
	uint8_t ready = w->originator != SRC_NONE;

	if (w->es_ready == ready)
		return;
	w->es_ready = ready;
	if (ready || on(FAULT_SEGMENT_BEFORE_VNIS)) {
		if (ready)
			told_es_add();
		else
			told_es_del();
	}
	for (unsigned int i = 0; i < walk->instances; i++)
		evi_re_eval(i);
	if (!ready && !on(FAULT_SEGMENT_BEFORE_VNIS))
		told_es_del();
}

static void election(void)
{
	if (w->originator)
		run.elected = true;
	w->non_df = w->originator ? w->peers : 0;
}

static void base_ask(unsigned int i);

static void base_release(unsigned int i)
{
	const struct device *d = device_of(i);
	struct zevpn_ep_empty_facts f = {
		.operative = d && d->operative,
		.source_fact = endpoint(i).source_fact,
	};
	bool elects;

	w->base = 0;
	for (unsigned int j = 0; j < walk->instances && !w->base; j++)
		if (!is_l3(j))
			base_ask(j);
	if (w->base || !w->originator)
		return;
	w->originator = SRC_NONE;
	es_re_eval();
	for (unsigned int j = 0; j < walk->instances; j++)
		if (w->inst[j].ready && device_of(j) && device_of(j)->operative)
			f.announced = true;
	elects = zevpn_ep_base_elects(&f);
	if (on(FAULT_NO_ELECTION))
		elects = false;
	if (on(FAULT_ELECTION_FOR_LOOK_ONLY))
		elects = run.in_look;
	if (on(FAULT_ELECTION_ALWAYS))
		elects = true;
	if (elects)
		election();
}

static void base_ask(unsigned int i)
{
	struct instance *in = &w->inst[i];
	const struct device *d = device_of(i);
	struct zevpn_ep_pair held = { .held = in->held, .source = sources[in->source] };
	struct zevpn_ep_base_facts f = {
		.is_base = w->base == i + 1,
		.other_base = w->base && w->base != i + 1,
		.announced = in->ready,
		.held = &held,
		.source_fact = endpoint(i).source_fact,
		.settled = settled(i),
	};
	enum zevpn_ep_base_answer answer;

	if (on(FAULT_BASE_WITHOUT_SOURCE) && in->ready && !f.is_base)
		held.source = sources[SRC_A];
	if (on(FAULT_BASE_LOSES_SOURCE))
		f.settled = false;
	answer = zevpn_ep_base(&f);
	if (on(FAULT_BASE_KEPT) && answer == ZEVPN_EP_BASE_RELEASE && in->ready)
		answer = ZEVPN_EP_BASE_IS;

	switch (answer) {
	case ZEVPN_EP_BASE_NONE:
		break;
	case ZEVPN_EP_BASE_RELEASE:
		base_release(i);
		break;
	case ZEVPN_EP_BASE_IS:
		if (w->base != i + 1)
			must("in between: no instance becomes the base whose source goes",
			     !one_bridge(i) || d->source != SRC_NONE);
		w->base = i + 1;
		if (w->originator == in->source)
			break;
		w->originator = in->source;
		election();
		if (w->es_ready)
			told_es_add();
		else
			es_re_eval();
		break;
	}
}

/* ---- announcements ---- */

static void ready_set(unsigned int i, bool ready)
{
	if (w->inst[i].ready == ready)
		return;
	w->inst[i].ready = ready;
	if (ready && !w->inst[i].source)
		run.without = true;
	base_ask(i);
	evi_re_eval(i);
}

static void l2_send_add(unsigned int i)
{
	if (!holds(i) || w->session == SESSION_AWAY)
		return;
	told_add(i);
	ready_set(i, true);
}

static void l2_withdraw(unsigned int i)
{
	ready_set(i, false);
	told_del(i);
}

static void rmac_get(struct zevpn_rmac *rmac)
{
	rmac->chosen = nexthops[w->nh_chosen];
	rmac->restored = w->restored;
}

static bool rmac_there(void)
{
	return w->nh_set || w->restored;
}

static void rmac_write(bool only_changes)
{
	struct zevpn_rmac rmac;
	struct ipaddr row;
	uint8_t now;

	rmac_get(&rmac);
	for (unsigned int i = 0; i < walk->instances; i++) {
		if (!is_l3(i))
			continue;
		row = zevpn_rmac_row(&sources[w->inst[i].source], &rmac);
		now = nexthop_of(&row);
		must("in between: a router MAC is written only for a change",
		     !only_changes || now != w->row);
		w->row = now;
	}
}

static void rmac_flush(void)
{
	w->nh_set = 0;
	w->nh_chosen = NH_NONE;
	w->restored = 0;
	w->row = NH_NONE;
}

static bool l3_up(unsigned int i)
{
	return is_up(i) && holds(i);
}

static void l3_announce(unsigned int i)
{
	if (rmac_there())
		rmac_write(false);
	if (w->session != SESSION_AWAY)
		told_add(i);
}

/* ---- the look ---- */

static bool look(unsigned int i, enum zevpn_ep_announcer announcer, bool bind)
{
	struct instance *in = &w->inst[i];
	struct device *d = device_of(i);
	struct zevpn_ep_pair held = {
		.held = in->held,
		.source = sources[in->source],
		.group = groups[in->group],
	};
	struct zevpn_ep_state state = {
		.kind = walk->kind[i],
		.bound = d,
		.settled = settled(i) || on(FAULT_NO_WAIT) || (bind && on(FAULT_BIND_TAKES_PAIR)),
		.up = is_up(i),
		/* the mark of an L2 instance outlives the session */
		.told = (is_l3(i) ? in->told : in->ready) && (is_up(i) || !on(FAULT_UP_FOR_TOLD)),
		.selected = w->selected,
		.single = walk->single,
		.announcer = announcer,
	};
	struct zevpn_ep ep = endpoint(i);
	struct zevpn_ep_look l = zevpn_ep_effects(&held, &ep, &state);
	uint8_t source = source_of(&l.now.source), group = group_of(l.now.group);
	bool other_source = in->source != source, asked = false;
	struct zevpn_rmac rmac;

	if (on(FAULT_PIM_TAKES_IPV6) && !is_l3(i) && l.changed) {
		if (in->source == SRC_V6 && in->group)
			w->pim[SRC_V6][in->group]--;
		if (source == SRC_V6 && group)
			w->pim[SRC_V6][group]++;
	}
	if (on(FAULT_REPLACE_BEFORE_LEAVE) && l.changed) {
		in->source = source;
		in->group = group;
	}

	for (unsigned int e = 0; e < l.count; e++) {
		switch (l.effects[e]) {
		case ZEVPN_EP_WITHDRAW:
			if (is_l3(i)) {
				told_del(i);
			} else {
				l2_withdraw(i);
				in->svi = BR_NONE;
			}
			break;
		case ZEVPN_EP_PIM_LEAVE:
			must("in between: PIM gets back an entry that was taken",
			     w->pim[in->source][in->group]);
			if (w->pim[in->source][in->group])
				w->pim[in->source][in->group]--;
			break;
		case ZEVPN_EP_PIM_JOIN:
			w->pim[source][group]++;
			break;
		case ZEVPN_EP_REPLACE:
			in->held = l.now.held;
			in->source = source;
			in->group = group;
			break;
		case ZEVPN_EP_RMACS:
			rmac_get(&rmac);
			if (rmac_there() &&
			    zevpn_rmac_source(&l.before.source, &l.now.source, &rmac))
				rmac_write(true);
			break;
		case ZEVPN_EP_BASE:
			run.in_look = true;
			base_ask(i);
			run.in_look = false;
			break;
		case ZEVPN_EP_ANNOUNCE:
			in->svi = svi_now(i);
			if (!is_l3(i))
				l2_send_add(i);
			else if (l3_up(i))
				l3_announce(i);
			break;
		case ZEVPN_EP_NEXTHOPS:
			asked = in->source == source;
			break;
		}
	}
	must("in between: another source of a single device reaches the downstream VNIs once it is held",
	     asked == (is_l3(i) && walk->single && other_source));
	return l.changed;
}

/* ---- zebra around it ---- */

/* The device of a binding is written: a look of its own */
static void device_set(unsigned int i, uint8_t device)
{
	if (w->inst[i].device == device)
		return;
	w->inst[i].device = device;
	run.rebound[i] = true;
	look(i, on(FAULT_BIND_ANNOUNCES) ? ZEVPN_EP_BY_LOOK : ZEVPN_EP_BY_CALLER, true);
}

static void bridge_unbind(unsigned int i)
{
	if (is_l3(i)) {
		told_del(i);
		rmac_flush();
	} else {
		l2_withdraw(i);
	}
	w->inst[i].bridge = BR_NONE;
	w->inst[i].svi = BR_NONE;
}

/* The instance ends, or its device does */
static void unbind(unsigned int i)
{
	bridge_unbind(i);
	device_set(i, 0);
}

/* Without a look of its own: whoever sends for a device or an SVI that is up */
static void announce(unsigned int i)
{
	struct instance *in = &w->inst[i];

	in->svi = svi_now(i);
	if (is_l3(i)) {
		if (l3_up(i))
			l3_announce(i);
	} else if (is_up(i)) {
		l2_send_add(i);
	}
}

static void bind_to(unsigned int i, uint8_t device)
{
	struct instance *in = &w->inst[i];

	if (!w->selected || !in->there || in->device || !w->dev[device - 1].exists)
		return;
	device_set(i, device);
	in->bridge = device_of(i)->pointer;
	announce(i);
}

static bool carries(unsigned int i, uint8_t device)
{
	return walk->rebinds || walk->carrier[i] == device;
}

/* The group, the address or the bridge of the instance's device may be another one */
static void update(unsigned int i, bool master)
{
	struct instance *in = &w->inst[i];
	const struct device *d = device_of(i);
	bool changed, moves;

	if (!w->selected)
		return;
	if (master) {
		/* one zebra has not seen is no new master yet */
		if (d->number && d->pointer != d->number)
			return;
		if (!d->number || (in->bridge && in->bridge != d->pointer))
			bridge_unbind(i);
		if (!d->number)
			return;
	}
	moves = in->bridge != d->pointer;
	changed = look(i, is_l3(i) ? ZEVPN_EP_BY_LOOK : ZEVPN_EP_BY_CALLER, false);
	in->bridge = d->pointer;
	if (moves || (!is_l3(i) && changed))
		announce(i);
}

static void up(unsigned int i)
{
	bool changed = false;

	if (!w->selected)
		return;
	w->inst[i].svi = svi_now(i);
	/* an L2 instance has its look also where its VNI has no VLAN */
	if (!is_up(i) && (is_l3(i) || !device_of(i)->operative || !device_of(i)->pointer))
		return;
	if (!on(FAULT_UP_WITHOUT_LOOK))
		changed = look(i, ZEVPN_EP_BY_UP, false);
	if (!changed || !on(FAULT_LOOK_INSTEAD_OF_UP))
		announce(i);
}

static void down(unsigned int i)
{
	if (is_l3(i))
		told_del(i);
	else
		l2_withdraw(i);
}

static bool bound_to(unsigned int i, uint8_t device)
{
	return i < walk->instances && w->inst[i].device == device;
}

static void bell(uint8_t device)
{
	for (unsigned int i = 0; i < walk->instances; i++)
		if (bound_to(i, device))
			look(i, ZEVPN_EP_BY_LOOK, false);
}

enum form {
	WHOLE,
	/* broken off by a VRF or the promiscuous flag, behind the record */
	BROKEN_OFF,
};

struct step {
	enum {
		EV_MESSAGE,
		EV_DELETE,
		EV_INDEX_LOST,
		EV_TABLE_GROUP,
		EV_Y_SEEN,
		EV_Y_GONE,
		EV_FILTER,
		EV_SVI_UP,
		EV_DECLARE,
		EV_RETIRE,
		EV_TENANT,
		EV_REBIND,
		EV_SELECT,
		EV_SESSION,
		EV_PEERS,
		EV_NEXTHOP,
		EV_NEXTHOP_GONE,
		EV_RESTORED,
	} kind;
	/* a device (1 up), an instance, a bridge or a next hop */
	uint8_t what;
	enum form form;
	uint8_t source;
	uint8_t group;
	uint8_t master;
	uint8_t operative;
};

static void bridge_step(struct device *d, uint8_t device)
{
	if (d->number == d->master)
		return;
	d->number = d->master;
	if (d->number && (d->number != BR_Y || w->y_seen))
		d->pointer = d->number;
	for (unsigned int i = 0; i < walk->instances; i++)
		if (bound_to(i, device))
			update(i, true);
	if (!d->number)
		d->pointer = BR_NONE;
}

static void handler(struct device *d, uint8_t device, const struct step *e)
{
	bool made = !d->exists;

	d->exists = 1;
	d->operative = e->operative;
	if (made) {
		for (unsigned int i = 0; i < walk->instances; i++)
			if (carries(i, device))
				bind_to(i, device);
	} else {
		for (unsigned int i = 0; i < walk->instances; i++)
			if (bound_to(i, device)) {
				if (d->operative)
					up(i);
				else
					down(i);
			}
		for (unsigned int i = 0; i < walk->instances; i++)
			if (bound_to(i, device))
				update(i, false);
	}
	bridge_step(d, device);
}

static void ev_message(const struct step *e)
{
	struct device *d = &w->dev[e->what - 1];

	run.message = true;
	d->record = 1;
	d->indexed = 1;
	d->source = e->source;
	d->group = e->group;
	d->master = e->master;
	if (on(FAULT_BELL_BEFORE_HANDLER))
		bell(e->what);
	if (e->form == WHOLE)
		handler(d, e->what, e);
	if (!on(FAULT_BELL_BEFORE_HANDLER) && !on(FAULT_NO_BELL))
		bell(e->what);
}

static void ev_delete(uint8_t device)
{
	w->dev[device - 1].record = 0;
	for (unsigned int i = 0; i < walk->instances; i++)
		if (bound_to(i, device))
			unbind(i);
	memset(&w->dev[device - 1], 0, sizeof(w->dev[device - 1]));
}

static void ev_y_seen(void)
{
	w->y_seen = 1;
	for (unsigned int k = 0; k < walk->devices; k++) {
		if (w->dev[k].number != BR_Y)
			continue;
		w->dev[k].pointer = BR_Y;
		if (on(FAULT_LATE_BRIDGE_WAKES_NOBODY))
			continue;
		for (unsigned int i = 0; i < walk->instances; i++)
			if (bound_to(i, k + 1) && w->inst[i].bridge != BR_Y)
				update(i, true);
	}
}

/* Bridge X filters VLANs now, or no longer: nobody asks what that means for an instance */
static void ev_filter(void)
{
	struct instance *in;
	bool known;

	w->filters = !w->filters;
	for (unsigned int i = 0; i < walk->instances; i++) {
		in = &w->inst[i];
		known = is_up(i) && in->held;
		in->late = in->told != known || (!is_l3(i) && in->ready != known) ||
			   in->told_svi != in->svi;
	}
}

static void ev_tenant(unsigned int i)
{
	struct instance *in = &w->inst[i];

	if (in->tenant) {
		/* the instance is held, on its device */
		told_del(i);
		rmac_flush();
		in->tenant = 0;
		return;
	}
	/* mapped anew, also on the device it has */
	unbind(i);
	in->tenant = 1;
	bind_to(i, walk->carrier[i]);
}

static void ev_select(void)
{
	if (w->selected) {
		run.all_end = true;
		for (unsigned int i = 0; i < walk->instances; i++) {
			if (is_l3(i) && w->inst[i].tenant)
				ev_tenant(i);
			else if (!is_l3(i) && w->inst[i].device)
				unbind(i);
		}
		w->selected = 0;
		return;
	}
	w->selected = 1;
	for (unsigned int i = 0; i < walk->instances; i++)
		for (unsigned int k = 1; k <= walk->devices; k++)
			if (!is_l3(i) && carries(i, k))
				bind_to(i, k);
}

static void ev_session(void)
{
	struct instance *in;

	switch (w->session) {
	case SESSION_AWAY:
		w->session = SESSION_NEW;
		break;
	case SESSION_NEW:
		/* the replay: what is up, then the segment with its VNIs */
		for (unsigned int i = 0; i < walk->instances; i++)
			if (is_up(i))
				announce(i);
		if (w->es_ready)
			told_es_add();
		for (unsigned int i = 0; i < walk->instances; i++)
			if (w->inst[i].evi_ready)
				told_evi(i, true);
		w->session = SESSION_LIVE;
		break;
	case SESSION_LIVE:
		w->session = SESSION_AWAY;
		w->told_es = 0;
		for (unsigned int i = 0; i < walk->instances; i++) {
			in = &w->inst[i];
			in->told = in->told_source = in->told_group = in->told_svi = 0;
			in->told_evi = 0;
			in->late = in->ready && !is_up(i);
		}
		break;
	}
}

/* bgpd sends a next hop of the router MAC, or takes one back */
static void ev_nexthop(unsigned int i, uint8_t nexthop, bool add)
{
	const struct ipaddr *source = &sources[w->inst[i].source], *first = NULL;
	struct zevpn_rmac rmac;
	bool there = rmac_there(), write;

	rmac_get(&rmac);
	if (add) {
		w->nh_set |= SET(nexthop);
		write = zevpn_rmac_add(source, &rmac, &nexthops[nexthop]) || !there;
	} else {
		w->nh_set &= ~SET(nexthop);
		for (unsigned int n = NHS - 1; n > NH_NONE; n--)
			if (w->nh_set & SET(n))
				first = &nexthops[n];
		if (!first) {
			rmac_flush();
			return;
		}
		write = zevpn_rmac_leave(source, &rmac, &nexthops[nexthop], first);
	}
	w->nh_chosen = nexthop_of(&rmac.chosen);
	w->restored = rmac.restored;
	if (write)
		rmac_write(true);
}

/* ---- when an event is through ---- */

static uint8_t pair_source(unsigned int i)
{
	const struct device *d = device_of(i);

	if (d->record && d->indexed && d->source != SRC_UNREAD)
		return d->source;
	return run.rebound[i] ? SRC_NONE : start.inst[i].source;
}

static uint8_t pair_group(unsigned int i)
{
	const struct device *d = device_of(i);

	if (is_l3(i))
		return GRP_NONE;
	if (d->record && d->indexed && walk->single)
		return w->inst[i].table_group;
	if (d->record && d->indexed && d->group != GRP_UNREAD)
		return d->group;
	return run.rebound[i] ? GRP_NONE : start.inst[i].group;
}

static void completed_pair(unsigned int i)
{
	const struct instance *in = &w->inst[i], *before = &start.inst[i];

	if (!in->device) {
		must("completed: without a device an instance holds nothing",
		     !in->held && !in->source && !in->group);
	} else if (is_l3(i) && !in->tenant) {
		/* it is never up, and mapped anew when it gets its tenant */
	} else if (one_bridge(i)) {
		must("completed: on a settled bridge an instance holds the pair of its device",
		     in->held && in->source == pair_source(i) && in->group == pair_group(i));
	} else {
		must("completed: while the bridge is not settled an instance holds the pair from before, or nothing if it was bound since",
		     run.rebound[i] ? !in->held : same_pair(in, before));
	}
}

static void completed_told(unsigned int i)
{
	const struct instance *in = &w->inst[i];
	bool known = is_up(i) && in->held;

	must("completed: what bgpd has of an instance is the pair that it holds",
	     !in->told ||
		     (in->held && in->told_source == in->source && in->told_group == in->group));
	if (w->session == SESSION_LIVE) {
		must("completed: bgpd has each instance that is up with its bridge, and no other",
		     in->late || (in->told == known && (!known || in->told_svi == in->svi)));
		must("completed: an L2 instance is marked as announced exactly if it is",
		     is_l3(i) || in->ready == in->told || in->late);
		must("completed: bgpd has the segment's VNIs that are announced",
		     is_l3(i) || in->told_evi == (w->originator && in->ready));
	}
	must("completed: no L2 instance that is down is marked as announced",
	     !in->ready || known || in->late);
}

static void completed_pim(void)
{
	uint8_t want[SOURCES][GROUPS] = {};

	for (unsigned int i = 0; i < walk->instances; i++)
		if (!is_l3(i))
			want[w->inst[i].source][w->inst[i].group]++;
	for (unsigned int s = 0; s < SOURCES; s++)
		for (unsigned int g = 0; g < GROUPS; g++)
			if ((s != SRC_A && s != SRC_B) || g == GRP_NONE)
				want[s][g] = 0;
	must("completed: PIM has an entry for each instance with an IPv4 source and a group, and no other",
	     !memcmp(want, w->pim, sizeof(want)));
}

static void completed_base(void)
{
	const struct instance *in;
	const struct device *d;
	bool can = false, source_went = false, without = run.without;

	for (unsigned int i = 0; i < walk->instances; i++) {
		in = &w->inst[i];
		d = device_of(i);
		if (in->ready && in->source && (!one_bridge(i) || d->source != SRC_NONE))
			can = true;
	}
	/* the devices the instances were on when the event started */
	for (unsigned int i = 0; i < walk->instances; i++) {
		if (!start.inst[i].ready || !start.inst[i].device)
			continue;
		/* one without a source that outlives the base by a step runs the election */
		if (!start.inst[i].source)
			without = true;
		d = &w->dev[start.inst[i].device - 1];
		if (d->operative && d->record && d->indexed && d->source == SRC_NONE)
			source_went = true;
	}

	must("completed: there is a base exactly if an announced instance has a source",
	     can == !!w->base);
	if (w->base) {
		in = &w->inst[w->base - 1];
		must("completed: the base is announced, and its source is the originator",
		     in->ready && in->source && in->source == w->originator);
	} else {
		must("completed: without a base there is no originator", !w->originator);
	}
	must("completed: bgpd has the segment with the originator",
	     w->session != SESSION_LIVE || w->told_es == w->originator);

	if (w->originator) {
		must("completed: a segment with an originator is what its peers make it",
		     w->non_df == w->peers);
	} else if (!start.originator && !run.elected) {
		must("completed: without an originator before and after the segment is as it was",
		     w->non_df == start.non_df || !w->non_df);
	} else if (any_ready() || (start.originator && source_went && !run.all_end)) {
		must("completed: no segment stays a non-DF when the last source went", !w->non_df);
	} else if (start.originator && !without && !run.all_end) {
		must("completed: the last instance that goes down leaves the segment as it is",
		     w->non_df == start.non_df);
	}
}

static void completed_rmac(unsigned int i)
{
	const struct instance *in = &w->inst[i];

	if (!is_l3(i))
		return;
	if (!rmac_there()) {
		must("completed: a router MAC that is gone has no row", !w->row);
		return;
	}
	must("completed: the chosen next hop is one of those bgpd sent",
	     w->restored ? !w->nh_set : !!(w->nh_set & SET(w->nh_chosen)));
	must("completed: the row of a router MAC is its next hop in the form for the source",
	     w->row == (w->restored ? w->nh_chosen : nh_forms[in->source][w->nh_chosen]));
}

static void event_through(void)
{
	struct world now = *w;

	for (unsigned int i = 0; i < walk->instances; i++) {
		completed_pair(i);
		completed_told(i);
		completed_rmac(i);
	}
	completed_pim();
	completed_base();
	if (broken)
		return;

	/* a second look finds nothing to do */
	run.message = false;
	for (unsigned int i = 0; i < walk->instances; i++)
		if (!is_l3(i) || w->inst[i].tenant)
			look(i, ZEVPN_EP_BY_LOOK, false);
	must("completed: a second look has no effect", !memcmp(&now, w, sizeof(now)));
	*w = now;
}

/* ---- the walks ---- */

static bool y_in_use(void)
{
	for (unsigned int k = 0; k < walk->devices; k++)
		if (w->dev[k].master == BR_Y || w->dev[k].number == BR_Y ||
		    w->dev[k].pointer == BR_Y)
			return true;
	for (unsigned int i = 0; i < walk->instances; i++)
		if (w->inst[i].bridge == BR_Y || w->inst[i].svi == BR_Y)
			return true;
	return false;
}

/* Whether the event can come in this state */
static bool can_come(const struct step *e)
{
	const struct instance *in = e->what < INSTANCES ? &w->inst[e->what] : NULL;

	switch (e->kind) {
	case EV_MESSAGE:
		return e->form == WHOLE || w->dev[e->what - 1].exists;
	case EV_DELETE:
	case EV_INDEX_LOST:
		return w->dev[e->what - 1].exists;
	case EV_TABLE_GROUP:
		return in->table_group != e->group;
	case EV_Y_SEEN:
		return !w->y_seen;
	case EV_Y_GONE:
		return w->y_seen && !y_in_use();
	case EV_FILTER:
		return true;
	case EV_SVI_UP:
		return w->selected && (e->what == BR_Y ? w->y_seen : !w->filters);
	case EV_DECLARE:
		return !in->there;
	case EV_RETIRE:
		return in->there;
	case EV_TENANT:
		return in->there && w->selected;
	case EV_REBIND:
		return w->dev[e->master - 1].exists && in->device && in->device != e->master;
	case EV_SESSION:
		/*
		 * An L2 instance keeps its mark when bgpd goes. One that may not be
		 * announced then is not told to the next session, its segment is.
		 */
		return !walk->filters || is_l3(0) || w->session != SESSION_LIVE;
	case EV_SELECT:
	case EV_PEERS:
		return true;
	case EV_NEXTHOP:
		for (unsigned int i = 0; i < walk->instances; i++)
			if (is_l3(i))
				return l3_up(i);
		return false;
	case EV_NEXTHOP_GONE:
		return w->nh_set & SET(e->what);
	case EV_RESTORED:
		for (unsigned int i = 0; i < walk->instances; i++)
			if (is_l3(i))
				return w->inst[i].device && !rmac_there();
		return false;
	}
	return false;
}

static void event_run(const struct step *e)
{
	unsigned int l3 = 0;

	while (l3 + 1 < walk->instances && !is_l3(l3))
		l3++;

	switch (e->kind) {
	case EV_MESSAGE:
		ev_message(e);
		break;
	case EV_DELETE:
		ev_delete(e->what);
		/* the device that is left takes the instance */
		for (unsigned int k = 1; walk->rebinds && k <= walk->devices; k++)
			bind_to(0, k);
		break;
	case EV_INDEX_LOST:
		w->dev[e->what - 1].indexed = 0;
		break;
	case EV_TABLE_GROUP:
		w->inst[e->what].table_group = e->group;
		if (w->inst[e->what].device)
			update(e->what, false);
		break;
	case EV_Y_SEEN:
		ev_y_seen();
		break;
	case EV_Y_GONE:
		w->y_seen = 0;
		break;
	case EV_FILTER:
		ev_filter();
		break;
	case EV_SVI_UP:
		for (unsigned int i = 0; i < walk->instances; i++)
			if (w->inst[i].device && device_of(i)->pointer == e->what)
				announce(i);
		break;
	case EV_DECLARE:
		w->inst[e->what].there = 1;
		for (unsigned int k = 1; k <= walk->devices; k++)
			if (!is_l3(e->what) && carries(e->what, k))
				bind_to(e->what, k);
		break;
	case EV_RETIRE:
		unbind(e->what);
		w->inst[e->what].there = 0;
		w->inst[e->what].tenant = 0;
		break;
	case EV_TENANT:
		ev_tenant(e->what);
		break;
	case EV_REBIND:
		unbind(e->what);
		bind_to(e->what, e->master);
		break;
	case EV_SELECT:
		ev_select();
		break;
	case EV_SESSION:
		ev_session();
		break;
	case EV_PEERS:
		w->peers = !w->peers;
		election();
		break;
	case EV_NEXTHOP:
		ev_nexthop(l3, e->what, true);
		break;
	case EV_NEXTHOP_GONE:
		ev_nexthop(l3, e->what, false);
		break;
	case EV_RESTORED:
		w->restored = 1;
		w->nh_chosen = e->what;
		w->row = e->what;
		break;
	}
}

#define EVENTS_MAX 512

static struct step events[EVENTS_MAX];
static unsigned int nevents;

static void event_add(struct step e)
{
	assert(nevents < EVENTS_MAX);
	events[nevents++] = e;
}

static void events_message(uint8_t device)
{
	struct step e = { .kind = EV_MESSAGE, .what = device };

	for (e.source = SRC_NONE; e.source <= SRC_UNREAD; e.source++)
		for (e.group = GRP_NONE; e.group <= GRP_UNREAD; e.group++)
			for (e.master = BR_NONE; e.master <= BR_Y; e.master++) {
				if (!(walk->sources & SET(e.source)) ||
				    !(walk->groups & SET(e.group)) ||
				    !(walk->bridges & SET(e.master)))
					continue;
				e.form = WHOLE;
				for (e.operative = 0; e.operative < 2; e.operative++)
					event_add(e);
				e.form = BROKEN_OFF;
				e.operative = 0;
				event_add(e);
			}
}

static void events_make(void)
{
	bool l3 = false;

	nevents = 0;
	event_add((struct step){ .kind = EV_SELECT });
	event_add((struct step){ .kind = EV_SESSION });
	for (unsigned int k = 1; k <= walk->devices; k++) {
		events_message(k);
		event_add((struct step){ .kind = EV_DELETE, .what = k });
		if (walk->lost_index)
			event_add((struct step){ .kind = EV_INDEX_LOST, .what = k });
	}
	for (unsigned int i = 0; i < walk->instances; i++) {
		event_add((struct step){ .kind = EV_DECLARE, .what = i });
		event_add((struct step){ .kind = EV_RETIRE, .what = i });
		if (is_l3(i)) {
			event_add((struct step){ .kind = EV_TENANT, .what = i });
			l3 = true;
			continue;
		}
		for (uint8_t g = GRP_NONE; walk->single && g < GROUPS; g++)
			if (walk->groups & SET(g))
				event_add((struct step){
					.kind = EV_TABLE_GROUP, .what = i, .group = g });
		for (uint8_t k = 1; walk->rebinds && k <= walk->devices; k++)
			event_add((struct step){ .kind = EV_REBIND, .what = i, .master = k });
	}
	event_add((struct step){ .kind = EV_SVI_UP, .what = BR_X });
	if (walk->bridges & SET(BR_Y)) {
		event_add((struct step){ .kind = EV_SVI_UP, .what = BR_Y });
		event_add((struct step){ .kind = EV_Y_SEEN });
		event_add((struct step){ .kind = EV_Y_GONE });
	}
	if (walk->filters)
		event_add((struct step){ .kind = EV_FILTER });
	if (walk->peers)
		event_add((struct step){ .kind = EV_PEERS });
	for (uint8_t n = NH_B4; l3 && n <= NH_MAPPED_B; n++) {
		event_add((struct step){ .kind = EV_NEXTHOP, .what = n });
		event_add((struct step){ .kind = EV_NEXTHOP_GONE, .what = n });
		event_add((struct step){ .kind = EV_RESTORED, .what = n });
	}
}

/* The states found, in the order they were found, and a hash over them */
struct found {
	struct world world;
	uint32_t from;
	uint16_t by;
};

static struct found *states;
static uint32_t nstates, states_size;
static uint32_t *slots;
static uint32_t nslots;

static void slots_grow(void)
{
	uint32_t at;

	nslots = nslots ? nslots * 2 : 1 << 12;
	slots = XREALLOC(MTYPE_TEST_STATES, slots, nslots * sizeof(*slots));
	memset(slots, 0, nslots * sizeof(*slots));
	for (uint32_t s = 0; s < nstates; s++) {
		at = jhash(&states[s].world, sizeof(struct world), 0) & (nslots - 1);
		while (slots[at])
			at = (at + 1) & (nslots - 1);
		slots[at] = s + 1;
	}
}

static void state_add(const struct world *world, uint32_t from, uint16_t by)
{
	uint32_t at;

	if ((nstates + 1) * 2 > nslots)
		slots_grow();
	at = jhash(world, sizeof(*world), 0) & (nslots - 1);
	for (; slots[at]; at = (at + 1) & (nslots - 1))
		if (!memcmp(&states[slots[at] - 1].world, world, sizeof(*world)))
			return;
	if (nstates == states_size) {
		states_size = states_size ? states_size * 2 : 1 << 11;
		states = XREALLOC(MTYPE_TEST_STATES, states, states_size * sizeof(*states));
	}
	states[nstates].world = *world;
	states[nstates].from = from;
	states[nstates].by = by;
	slots[at] = ++nstates;
}

static void path_print(uint32_t state, uint16_t by)
{
	const struct step *e = &events[by];

	if (state)
		path_print(states[state].from, states[state].by);
	fprintf(stderr, "  event %d what %u form %d source %u group %u master %u operative %u\n",
		e->kind, e->what, e->form, e->source, e->group, e->master, e->operative);
}

#define STATES_MAX 3000000

/* Walks to the end, or to the first check that broke. Returns how many events it ran. */
static uint64_t walk_run(const struct walk *which)
{
	struct world world = {};
	uint64_t ran = 0;

	walk = which;
	w = &world;
	broken = NULL;
	events_make();
	state_add(&world, 0, 0);
	for (uint32_t s = 0; s < nstates && !broken; s++) {
		for (unsigned int e = 0; e < nevents && !broken; e++) {
			world = states[s].world;
			if (!can_come(&events[e]))
				continue;
			start = world;
			memset(&run, 0, sizeof(run));
			event_run(&events[e]);
			event_through();
			ran++;
			if (broken && !fault) {
				fprintf(stderr, "%s: %s\n", which->name, broken);
				path_print(s, e);
			}
			if (!broken)
				state_add(&world, s, e);
			if (nstates > STATES_MAX)
				must("the walk comes to an end", false);
		}
	}
	return ran;
}

static uint32_t walk_end(void)
{
	uint32_t n = nstates;

	XFREE(MTYPE_TEST_STATES, states);
	XFREE(MTYPE_TEST_STATES, slots);
	nstates = states_size = nslots = 0;
	return n;
}

#define ALL_SOURCES (SET(SRC_NONE) | SET(SRC_A) | SET(SRC_B) | SET(SRC_V6) | SET(SRC_UNREAD))
#define ALL_GROUPS  (SET(GRP_NONE) | SET(GRP_G) | SET(GRP_H) | SET(GRP_UNREAD))
#define ALL_BRIDGES (SET(BR_NONE) | SET(BR_X) | SET(BR_Y))

static const struct walk walks[] = {
	{
		.name = "an L2 instance, every source and bridge",
		.instances = 1,
		.kind = { ZEVPN_INST_L2 },
		.devices = 1,
		.carrier = { 1 },
		.sources = ALL_SOURCES,
		.groups = SET(GRP_G),
		.bridges = ALL_BRIDGES,
		.peers = true,
		.lost_index = true,
		.finds = FIND(FAULT_UNKNOWN_IS_NONE) | FIND(FAULT_BELL_BEFORE_HANDLER) |
			 FIND(FAULT_NO_BELL) | FIND(FAULT_UP_WITHOUT_LOOK) |
			 FIND(FAULT_LOOK_INSTEAD_OF_UP) | FIND(FAULT_BIND_ANNOUNCES) |
			 FIND(FAULT_NO_WAIT) | FIND(FAULT_NUMBER_ALONE) |
			 FIND(FAULT_BIND_TAKES_PAIR) | FIND(FAULT_SENDER_DOES_NOT_ASK) |
			 FIND(FAULT_LATE_BRIDGE_WAKES_NOBODY) | FIND(FAULT_BASE_KEPT) |
			 FIND(FAULT_BASE_WITHOUT_SOURCE) | FIND(FAULT_NO_ELECTION) |
			 FIND(FAULT_ELECTION_FOR_LOOK_ONLY) | FIND(FAULT_ELECTION_ALWAYS) |
			 FIND(FAULT_SEGMENT_BEFORE_VNIS),
	},
	{
		.name = "an L2 instance, every source and group",
		.instances = 1,
		.kind = { ZEVPN_INST_L2 },
		.devices = 1,
		.carrier = { 1 },
		.sources = ALL_SOURCES,
		.groups = ALL_GROUPS,
		.bridges = SET(BR_NONE) | SET(BR_X),
		.finds = FIND(FAULT_UNKNOWN_IS_NONE) | FIND(FAULT_REPLACE_BEFORE_LEAVE) |
			 FIND(FAULT_PIM_TAKES_IPV6) | FIND(FAULT_NO_WAIT),
	},
	{
		.name = "two L2 instances on a single device",
		.instances = 2,
		.kind = { ZEVPN_INST_L2, ZEVPN_INST_L2 },
		.devices = 1,
		.single = true,
		.carrier = { 1, 1 },
		.sources = SET(SRC_NONE) | SET(SRC_A) | SET(SRC_UNREAD),
		.groups = SET(GRP_NONE),
		.bridges = ALL_BRIDGES,
		.peers = true,
		.finds = FIND(FAULT_BASE_LOSES_SOURCE) | FIND(FAULT_NO_WAIT),
	},
	{
		.name = "two L2 instances on a single device, with groups",
		.instances = 2,
		.kind = { ZEVPN_INST_L2, ZEVPN_INST_L2 },
		.devices = 1,
		.single = true,
		.carrier = { 1, 1 },
		.sources = SET(SRC_NONE) | SET(SRC_A),
		.groups = SET(GRP_NONE) | SET(GRP_G) | SET(GRP_H),
		.bridges = SET(BR_NONE) | SET(BR_X),
		.finds = FIND(FAULT_REPLACE_BEFORE_LEAVE),
	},
	{
		.name = "two L2 instances on a device each",
		.instances = 2,
		.kind = { ZEVPN_INST_L2, ZEVPN_INST_L2 },
		.devices = 2,
		.carrier = { 1, 2 },
		.sources = SET(SRC_NONE) | SET(SRC_A) | SET(SRC_B),
		.groups = SET(GRP_NONE),
		.bridges = SET(BR_NONE) | SET(BR_X),
		.peers = true,
		.finds = FIND(FAULT_BASE_KEPT) | FIND(FAULT_BASE_WITHOUT_SOURCE) |
			 FIND(FAULT_ELECTION_FOR_LOOK_ONLY),
	},
	{
		.name = "an L2 instance that goes from device to device",
		.instances = 1,
		.kind = { ZEVPN_INST_L2 },
		.devices = 2,
		.sources = SET(SRC_NONE) | SET(SRC_A) | SET(SRC_UNREAD),
		.groups = SET(GRP_G),
		.bridges = SET(BR_NONE) | SET(BR_X),
		.rebinds = true,
		.finds = FIND(FAULT_BIND_TAKES_PAIR) | FIND(FAULT_SENDER_DOES_NOT_ASK),
	},
	{
		.name = "an L3 instance and a router MAC",
		.instances = 1,
		.kind = { ZEVPN_INST_L3 },
		.devices = 1,
		.carrier = { 1 },
		.sources = SET(SRC_NONE) | SET(SRC_A) | SET(SRC_V6) | SET(SRC_UNREAD),
		.groups = SET(GRP_NONE),
		.bridges = ALL_BRIDGES,
		.lost_index = true,
		.finds = FIND(FAULT_UNKNOWN_IS_NONE) | FIND(FAULT_NO_WAIT) |
			 FIND(FAULT_NUMBER_ALONE) | FIND(FAULT_BIND_TAKES_PAIR) |
			 FIND(FAULT_SENDER_DOES_NOT_ASK) | FIND(FAULT_UP_WITHOUT_LOOK) |
			 FIND(FAULT_LOOK_INSTEAD_OF_UP) | FIND(FAULT_NO_BELL) |
			 FIND(FAULT_LATE_BRIDGE_WAKES_NOBODY),
	},
	{
		.name = "an L2 and an L3 instance on a single device",
		.instances = 2,
		.kind = { ZEVPN_INST_L2, ZEVPN_INST_L3 },
		.devices = 1,
		.single = true,
		.carrier = { 1, 1 },
		.sources = SET(SRC_NONE) | SET(SRC_A) | SET(SRC_V6),
		.groups = SET(GRP_NONE),
		.bridges = SET(BR_NONE) | SET(BR_X),
		.finds = FIND(FAULT_NO_WAIT) | FIND(FAULT_BIND_TAKES_PAIR),
	},
	{
		.name = "an L2 instance whose bridge begins to filter VLANs",
		.instances = 1,
		.kind = { ZEVPN_INST_L2 },
		.devices = 1,
		.carrier = { 1 },
		.sources = SET(SRC_NONE) | SET(SRC_A) | SET(SRC_B) | SET(SRC_UNREAD),
		.groups = SET(GRP_G) | SET(GRP_H),
		.bridges = ALL_BRIDGES,
		.filters = true,
		.finds = FIND(FAULT_UP_FOR_TOLD),
	},
	{
		.name = "an L3 instance whose bridge begins to filter VLANs",
		.instances = 1,
		.kind = { ZEVPN_INST_L3 },
		.devices = 1,
		.carrier = { 1 },
		.sources = SET(SRC_NONE) | SET(SRC_A) | SET(SRC_B) | SET(SRC_UNREAD),
		.groups = SET(GRP_NONE),
		.bridges = ALL_BRIDGES,
		.filters = true,
		.finds = FIND(FAULT_UP_FOR_TOLD),
	},
};

static void walk_all(void)
{
	char name[256];
	uint64_t found = 0, ran;
	uint32_t n;

	for (unsigned int k = 0; k < array_size(walks); k++) {
		ran = walk_run(&walks[k]);
		n = walk_end();
		snprintfrr(name, sizeof(name), "walk: %s", walks[k].name);
		check(name, !broken);
		fprintf(stderr, "%s: %u states, %" PRIu64 " events\n", name, n, ran);
	}
	for (unsigned int k = 0; k < array_size(walks); k++) {
		for (fault = FAULT_NONE + 1; fault < FAULT_WALKS_END; fault++) {
			if (!(walks[k].finds & FIND(fault)))
				continue;
			walk_run(&walks[k]);
			walk_end();
			if (broken)
				found |= FIND(fault);
			else
				fprintf(stderr, "%s: not found by: %s\n", fault_names[fault],
					walks[k].name);
			if (!broken)
				failed = 1;
		}
	}
	for (fault = FAULT_NONE + 1; fault < FAULT_WALKS_END; fault++) {
		snprintfrr(name, sizeof(name), "fault: %s", fault_names[fault]);
		check(name, found & FIND(fault));
	}
	fault = FAULT_NONE;
}

/* ---- a router MAC's next hops ---- */

struct rmac_state {
	uint8_t source;
	uint8_t set;
	uint8_t chosen;
	uint8_t restored;
	uint8_t row;
};

enum rmac_event { RMAC_ADD, RMAC_LEAVE, RMAC_SOURCE, RMAC_RESTORE, RMAC_READ, RMAC_EVENTS };

static uint8_t rmac_form(const struct rmac_state *s, uint8_t nexthop)
{
	return nh_forms[s->source][nexthop];
}

/* The row points to the next hop. One from the kernel is a destination, of either form. */
static bool rmac_points_to(const struct rmac_state *s, uint8_t nexthop)
{
	if (s->restored)
		return nh_forms[SRC_NONE][s->chosen] == nh_forms[SRC_NONE][nexthop];
	return s->chosen == nexthop;
}

static bool rmac_step_leave(const struct rmac_state *s, struct zevpn_rmac *rmac, uint8_t nexthop,
			    uint8_t left)
{
	uint8_t leaves = nexthop, first = NH_NONE;
	bool write;

	for (uint8_t n = NHS - 1; n > NH_NONE; n--)
		if ((left & SET(n)) && (!first || !on(FAULT_SURVIVOR_NOT_FIRST)))
			first = n;
	if (on(FAULT_RESTORED_KEPT) && s->restored)
		return false;
	if (on(FAULT_LEAVE_BY_FORM) && rmac_form(s, nexthop) == rmac_form(s, s->chosen))
		leaves = s->chosen;
	write = zevpn_rmac_leave(&sources[s->source], rmac, &nexthops[leaves],
				 first ? &nexthops[first] : NULL);
	if (on(FAULT_SURVIVOR_SAME_FORM) && !write)
		rmac->chosen = nexthops[s->chosen];
	return write;
}

/* One step on a copy of s, false if it cannot come */
static bool rmac_step(struct rmac_state *s, enum rmac_event event, uint8_t what)
{
	struct zevpn_rmac rmac = { .chosen = nexthops[s->chosen], .restored = s->restored };
	bool there = s->set || s->restored, write = false, chosen_leaves = rmac_points_to(s, what);
	const struct rmac_state before = *s;
	struct ipaddr row;
	uint8_t want;

	switch (event) {
	case RMAC_ADD:
		s->set |= SET(what);
		if (!on(FAULT_ADD_SAME_FORM) || !there ||
		    rmac_form(s, what) != rmac_form(s, s->chosen))
			write = zevpn_rmac_add(&sources[s->source], &rmac, &nexthops[what]);
		write = write || !there;
		if (on(FAULT_RESTORED_STAYS) && before.restored)
			rmac.restored = true;
		want = what;
		s->restored = false;
		break;
	case RMAC_LEAVE:
		if (!(s->set & SET(what)))
			return false;
		s->set &= ~SET(what);
		write = rmac_step_leave(s, &rmac, what, s->set);
		if (!s->set) {
			must("the last next hop that leaves asks for no write", !write);
			memset(s, 0, sizeof(*s));
			s->source = before.source;
			return true;
		}
		want = s->chosen;
		for (uint8_t n = NHS - 1; chosen_leaves && n > NH_NONE; n--)
			if (s->set & SET(n))
				want = n;
		if (chosen_leaves)
			s->restored = false;
		break;
	case RMAC_SOURCE:
		if (s->source == what)
			return false;
		write = there && zevpn_rmac_source(&sources[s->source], &sources[what], &rmac);
		s->source = what;
		want = s->chosen;
		break;
	case RMAC_RESTORE:
		if (there)
			return false;
		rmac.chosen = nexthops[what];
		rmac.restored = !on(FAULT_RESTORED_CONVERTED);
		s->restored = true;
		s->row = what;
		want = what;
		break;
	case RMAC_READ:
		/* zebra reads a next hop from the kernel, of a row it has */
		if (!there)
			return false;
		s->set |= SET(what);
		want = s->chosen;
		break;
	case RMAC_EVENTS:
	default:
		return false;
	}

	s->chosen = nexthop_of(&rmac.chosen);
	must("the chosen next hop is the last one added, or the first in order when that left",
	     s->chosen == want);
	if (!s->set && !s->restored)
		return true;
	row = zevpn_rmac_row(&sources[s->source], &rmac);
	if (write) {
		must("a write changes the row", s->row != nexthop_of(&row));
		s->row = nexthop_of(&row);
	}
	must("the row is the destination that the shows and the FPM ask for",
	     s->row == nexthop_of(&row));
	must("the row is the next hop in the form for the source, a restored one as it was",
	     s->row == (s->restored ? want : rmac_form(s, want)));
	return true;
}

static unsigned int rmac_walk(void)
{
	/* a source of none, IPv4 and IPv6 */
	static const uint8_t with[] = { SRC_NONE, SRC_A, SRC_V6 };
	static struct rmac_state seen[2048];
	unsigned int n = 1, k;
	struct rmac_state s;

	memset(seen, 0, sizeof(seen));
	broken = NULL;
	for (unsigned int at = 0; at < n && !broken; at++) {
		for (unsigned int e = 0; e < RMAC_EVENTS * NHS && !broken; e++) {
			enum rmac_event event = e / NHS;
			uint8_t what = e % NHS;

			if (event == RMAC_SOURCE) {
				if (what >= array_size(with))
					continue;
				what = with[what];
			} else if (what == NH_NONE) {
				continue;
			}
			s = seen[at];
			if (!rmac_step(&s, event, what))
				continue;
			for (k = 0; k < n; k++)
				if (!memcmp(&seen[k], &s, sizeof(s)))
					break;
			if (k < n)
				continue;
			must("the walk comes to an end", n < array_size(seen));
			if (n < array_size(seen))
				seen[n++] = s;
		}
	}
	return n;
}

static void router_macs(void)
{
	/* the source "::" beside those of the walks: as none */
	const struct ipaddr zero = v6("::");
	struct ipaddr dst;
	bool ok = true;
	char name[256];

	for (unsigned int s = 0; s <= SOURCES; s++)
		for (unsigned int n = NH_A4; n < NHS; n++) {
			dst = zl3vni_rmac_dst(s < SOURCES ? &sources[s] : &zero, &nexthops[n]);
			ok = ok && nexthop_of(&dst) == nh_forms[s < SOURCES ? s : SRC_NONE][n];
		}
	check("router MAC: the form of each next hop for each source", ok);

	fprintf(stderr, "router MAC: %u states\n", rmac_walk());
	if (broken)
		fprintf(stderr, "router MAC: %s\n", broken);
	check("router MAC: every order of adds, leaves, sources and what the kernel had", !broken);
	for (fault = FAULT_WALKS_END; fault < FAULT_RMACS_END; fault++) {
		rmac_walk();
		snprintfrr(name, sizeof(name), "fault: %s", fault_names[fault]);
		check(name, broken);
	}
	fault = FAULT_NONE;
}

/* ---- the endpoint of now ---- */

#define RECORDS 16
#define DEV	1
#define LINK	2

/* The records by index, none where the index is 0 */
static struct zevpn_dev_record records[RECORDS];

/* how often a record that is neither the device's nor its link's was asked for */
static unsigned int masters_asked;

static const struct zevpn_dev_record *records_get(ifindex_t ifindex, void *arg)
{
	assert(!arg);
	if (ifindex != DEV && ifindex != LINK)
		masters_asked++;
	if (ifindex <= 0 || ifindex >= RECORDS || !records[ifindex].ifindex)
		return NULL;
	return &records[ifindex];
}

static struct zevpn_dev_record *record_new(ifindex_t ifindex, enum zebra_iftype kind)
{
	records[ifindex] = (struct zevpn_dev_record){
		.ifindex = ifindex,
		.incarnation = 100 + ifindex,
		.kind = kind,
	};
	return &records[ifindex];
}

static void attach(ifindex_t port, enum zebra_slave_iftype type, ifindex_t master)
{
	records[port].slave_type = type;
	records[port].attachment = (struct zevpn_dev_attachment){
		.master = master,
		.state = ZEVPN_MASTER_BOUND,
		.incarnation = 100 + master,
	};
}

static struct zevpn_ep decide(const struct zevpn_ep_facts *facts)
{
	struct zevpn_dev_record keep[RECORDS];
	struct zevpn_ep ep;

	memcpy(keep, records, sizeof(keep));
	for (unsigned int i = 1; on(FAULT_MASTER_BY_INDEX) && i < RECORDS; i++)
		if (records[i].attachment.master)
			records[i].attachment.incarnation =
				records[records[i].attachment.master].incarnation;
	if (on(FAULT_MASTERS_UNBOUND) && records[LINK].attachment.master)
		records[DEV].link = records[LINK].attachment.master;
	ep = zevpn_ep_decide(facts);
	memcpy(records, keep, sizeof(keep));
	if (on(FAULT_MISMATCH_UNKNOWN) && !ep.vrf_known && facts->declared == ZEVPN_EP_DECLARED_VRF)
		ep.underlay = ZEVPN_EP_UNDERLAY_MISMATCH;
	return ep;
}

static struct zevpn_ep_facts facts_l2(void)
{
	return (struct zevpn_ep_facts){
		.kind = ZEVPN_INST_L2,
		.vni = 100,
		.device = DEV,
		.record = records_get,
	};
}

static bool group_is(const struct zevpn_ep *ep, enum zevpn_fact is, uint8_t group)
{
	return ep->group_fact == is &&
	       ep->group.s_addr == (is == ZEVPN_FACT_VALUE ? groups[group].s_addr : INADDR_ANY);
}

/* Every answer of a VXLAN device's record, with every state of the table */
static unsigned int decide_facts(void)
{
	static const struct {
		enum zevpn_fact fact;
		const char *address;
		enum zevpn_fact want;
	} says[] = {
		{ ZEVPN_FACT_VALUE, "192.0.2.1", ZEVPN_FACT_VALUE },
		{ ZEVPN_FACT_VALUE, "2001:db8::1", ZEVPN_FACT_VALUE },
		{ ZEVPN_FACT_VALUE, "::", ZEVPN_FACT_NONE },
		{ ZEVPN_FACT_VALUE, "0.0.0.0", ZEVPN_FACT_NONE },
		{ ZEVPN_FACT_NONE, NULL, ZEVPN_FACT_NONE },
		{ ZEVPN_FACT_UNKNOWN, NULL, ZEVPN_FACT_UNKNOWN },
	};
	enum { GROUP, UNICAST, NO_REMOTE, REMOTE_UNREAD, REMOTES };
	enum { VNI_OWN, VNI_OTHER, VNI_NONE, VNI_UNREAD, VNIS };
	struct zevpn_ep_facts f = facts_l2();
	struct zevpn_dev_record *r = record_new(DEV, ZEBRA_IF_VXLAN);
	struct zevpn_ep ep;
	unsigned int cases = 0;
	enum zevpn_fact want;
	uint8_t group;

	for (unsigned int c = 0; c < array_size(says) * 3 * VNIS * REMOTES * 3 * 2 * 2 * 3; c++) {
		unsigned int at = c, s, mode, vni, remote, table, in_table, kind, port;

		s = at % array_size(says), at /= array_size(says);
		mode = at % 3, at /= 3;
		vni = at % VNIS, at /= VNIS;
		remote = at % REMOTES, at /= REMOTES;
		table = at % 3, at /= 3;
		in_table = at % 2, at /= 2;
		kind = at % 2, at /= 2;
		port = at % 3;

		r->facts = (struct zevpn_link_facts){
			.source_fact = says[s].fact,
			.vxlan_mode = mode,
			.vni_fact = vni == VNI_UNREAD ? ZEVPN_FACT_UNKNOWN
				    : vni == VNI_NONE ? ZEVPN_FACT_NONE
						      : ZEVPN_FACT_VALUE,
			.vni = vni == VNI_OWN	  ? 100
			       : vni == VNI_OTHER ? 101
						  : 0,
			.remote_fact = remote == REMOTE_UNREAD ? ZEVPN_FACT_UNKNOWN
				       : remote == NO_REMOTE   ? ZEVPN_FACT_NONE
							       : ZEVPN_FACT_VALUE,
			.udp_port_fact = port,
			.udp_port = port == ZEVPN_FACT_VALUE ? 4789 : 0,
		};
		if (says[s].address)
			assert(!str2ipaddr(says[s].address, &r->facts.source));
		if (remote == GROUP)
			r->facts.remote = groups[GRP_G];
		if (remote == UNICAST)
			r->facts.remote = nexthops[NH_A4].ipaddr_v4;
		f.kind = kind ? ZEVPN_INST_L3 : ZEVPN_INST_L2;
		f.table = table;
		f.table_group = groups[in_table ? GRP_H : GRP_NONE];
		ep = decide(&f);
		cases++;

		/* the first line that fits */
		group = GRP_NONE;
		if (kind)
			want = ZEVPN_FACT_NONE;
		else if (mode == ZEVPN_VXLAN_MODE_UNKNOWN)
			want = ZEVPN_FACT_UNKNOWN;
		else if (mode == ZEVPN_VXLAN_MODE_PER_VNI && vni != VNI_OWN)
			want = ZEVPN_FACT_UNKNOWN;
		else if (mode == ZEVPN_VXLAN_MODE_PER_VNI && remote == GROUP)
			want = ZEVPN_FACT_VALUE, group = GRP_G;
		else if (mode == ZEVPN_VXLAN_MODE_PER_VNI)
			want = remote == REMOTE_UNREAD ? ZEVPN_FACT_UNKNOWN : ZEVPN_FACT_NONE;
		else if (table != ZEVPN_EP_TABLE_VNI)
			want = ZEVPN_FACT_UNKNOWN;
		else if (in_table)
			want = ZEVPN_FACT_VALUE, group = GRP_H;
		else
			want = ZEVPN_FACT_NONE;

		must("the group", group_is(&ep, want, group));
		must("the source",
		     ep.source_fact == says[s].want &&
			     ipaddr_is_same(&ep.source, says[s].want == ZEVPN_FACT_VALUE
								? &r->facts.source
								: &sources[SRC_NONE]));
		must("the port", ep.udp_port_fact == port &&
					 ep.udp_port == (port == ZEVPN_FACT_VALUE ? 4789 : 0));
		must("no link: the default VRF",
		     ep.device == DEV && ep.link_state == ZEVPN_EP_LINK_NONE && ep.vrf_known &&
			     ep.vrf == VRF_DEFAULT &&
			     ep.underlay == ZEVPN_EP_UNDERLAY_NOT_DECLARED);
	}
	return cases;
}

/* What the tunnel's lower link says of the VRF: known (and which), or not */
#define VRF_UNKNOWN_HERE (-1)

static void link_is(const char *what, enum zevpn_ep_link state, int vrf)
{
	static const struct {
		enum zevpn_ep_declared declared;
		vrf_id_t vrf;
	} declared[] = {
		{ ZEVPN_EP_DECLARED_NONE, 0 }, { ZEVPN_EP_DECLARED_UNUSABLE, 0 },
		{ ZEVPN_EP_DECLARED_VRF, 0 },  { ZEVPN_EP_DECLARED_VRF, 9 },
		{ ZEVPN_EP_DECLARED_VRF, 10 },
	};
	enum zevpn_ep_underlay want;
	struct zevpn_ep ep;

	for (unsigned int i = 0; i < array_size(declared); i++) {
		struct zevpn_ep_facts f = facts_l2();

		f.declared = declared[i].declared;
		f.declared_vrf = declared[i].vrf;
		ep = decide(&f);
		if (declared[i].declared == ZEVPN_EP_DECLARED_NONE)
			want = ZEVPN_EP_UNDERLAY_NOT_DECLARED;
		else if (declared[i].declared == ZEVPN_EP_DECLARED_UNUSABLE || vrf < 0)
			want = ZEVPN_EP_UNDERLAY_UNKNOWN;
		else if ((int)declared[i].vrf == vrf)
			want = ZEVPN_EP_UNDERLAY_MATCH;
		else
			want = ZEVPN_EP_UNDERLAY_MISMATCH;
		must(what, ep.link_state == state && ep.vrf_known == (vrf >= 0) &&
				   (vrf < 0 || ep.vrf == (vrf_id_t)vrf) && ep.underlay == want);
	}
}

static void link_new(enum zebra_iftype kind)
{
	memset(records, 0, sizeof(records));
	record_new(DEV, ZEBRA_IF_VXLAN);
	records[DEV].link_state = ZEVPN_LINK_INDEX;
	records[DEV].link = LINK;
	record_new(LINK, kind);
}

/* A chain of bridges over the link, count of them, the last one in VRF 9 */
static void chain(unsigned int count)
{
	link_new(ZEBRA_IF_OTHER);
	for (unsigned int i = 0; i < count; i++) {
		ifindex_t master = i + 1 == count ? 9 : (ifindex_t)(i < 6 ? 3 + i : 4 + i);

		record_new(master, i + 1 == count ? ZEBRA_IF_VRF : ZEBRA_IF_BRIDGE);
		attach(i ? (ifindex_t)(i - 1 < 6 ? 2 + i : 3 + i) : LINK,
		       i + 1 == count ? ZEBRA_IF_SLAVE_VRF : ZEBRA_IF_SLAVE_BRIDGE, master);
	}
}

static void decide_links(void)
{
	static const enum zebra_slave_iftype types[] = { ZEBRA_IF_SLAVE_NONE, ZEBRA_IF_SLAVE_VRF,
							 ZEBRA_IF_SLAVE_BRIDGE, ZEBRA_IF_SLAVE_BOND,
							 ZEBRA_IF_SLAVE_OTHER };
	static const enum zebra_iftype kinds[] = { ZEBRA_IF_OTHER, ZEBRA_IF_VRF, ZEBRA_IF_BRIDGE,
						   ZEBRA_IF_BOND };
	struct zevpn_ep_facts facts;

	link_new(ZEBRA_IF_OTHER);
	link_is("a link without a master: the default VRF", ZEVPN_EP_LINK_FOUND, 0);
	records[DEV].link_state = ZEVPN_LINK_UNKNOWN;
	link_is("a link that is unread", ZEVPN_EP_LINK_UNREAD, VRF_UNKNOWN_HERE);
	records[DEV].link_state = ZEVPN_LINK_OTHER_NS;
	link_is("a link in another namespace", ZEVPN_EP_LINK_OTHER_NS, VRF_UNKNOWN_HERE);
	records[DEV].link_state = ZEVPN_LINK_INDEX;
	records[LINK].ifindex = 0;
	link_is("a link without a record", ZEVPN_EP_LINK_UNSEEN, VRF_UNKNOWN_HERE);

	link_new(ZEBRA_IF_OTHER);
	records[LINK].ifindex = 0;
	record_new(9, ZEBRA_IF_VRF);
	records[DEV].link = 9;
	link_is("a VRF device as the link", ZEVPN_EP_LINK_FOUND, 9);

	/* a master of each kind under each slave type, the master itself in no VRF */
	for (unsigned int t = 0; t < array_size(types); t++)
		for (unsigned int k = 0; k < array_size(kinds); k++) {
			bool fits = types[t] == ZEBRA_IF_SLAVE_VRF && kinds[k] == ZEBRA_IF_VRF;
			bool port = (types[t] == ZEBRA_IF_SLAVE_BRIDGE &&
				     kinds[k] == ZEBRA_IF_BRIDGE) ||
				    (types[t] == ZEBRA_IF_SLAVE_BOND && kinds[k] == ZEBRA_IF_BOND);

			link_new(ZEBRA_IF_OTHER);
			record_new(9, kinds[k]);
			attach(LINK, types[t], 9);
			link_is("a master of the kind the slave type names, and no other",
				ZEVPN_EP_LINK_FOUND,
				fits   ? 9
				: port ? 0
				       : VRF_UNKNOWN_HERE);
		}

	for (enum zevpn_master_state s = ZEVPN_MASTER_UNSEEN; s <= ZEVPN_MASTER_LOST; s++) {
		link_new(ZEBRA_IF_OTHER);
		record_new(9, ZEBRA_IF_VRF);
		attach(LINK, ZEBRA_IF_SLAVE_VRF, 9);
		records[LINK].attachment.state = s;
		link_is("a master that is unseen or lost", ZEVPN_EP_LINK_FOUND, VRF_UNKNOWN_HERE);
	}
	link_new(ZEBRA_IF_OTHER);
	record_new(9, ZEBRA_IF_VRF);
	attach(LINK, ZEBRA_IF_SLAVE_VRF, 9);
	records[9].incarnation++;
	link_is("a master made anew at its index", ZEVPN_EP_LINK_FOUND, VRF_UNKNOWN_HERE);
	records[9].ifindex = 0;
	link_is("a master that ended", ZEVPN_EP_LINK_FOUND, VRF_UNKNOWN_HERE);

	link_new(ZEBRA_IF_BRIDGE);
	record_new(3, ZEBRA_IF_BRIDGE);
	attach(LINK, ZEBRA_IF_SLAVE_BRIDGE, 3);
	attach(3, ZEBRA_IF_SLAVE_BRIDGE, LINK);
	link_is("a circle of two", ZEVPN_EP_LINK_FOUND, VRF_UNKNOWN_HERE);
	record_new(4, ZEBRA_IF_BRIDGE);
	attach(3, ZEBRA_IF_SLAVE_BRIDGE, 4);
	attach(4, ZEBRA_IF_SLAVE_BRIDGE, LINK);
	link_is("a circle of three", ZEVPN_EP_LINK_FOUND, VRF_UNKNOWN_HERE);

	for (unsigned int count = 1; count <= ZEVPN_EP_MASTERS_MAX; count++) {
		chain(count);
		link_is("a VRF up to eight masters above the link", ZEVPN_EP_LINK_FOUND, 9);
	}
	chain(ZEVPN_EP_MASTERS_MAX + 1);
	link_is("a VRF nine masters above the link", ZEVPN_EP_LINK_FOUND, VRF_UNKNOWN_HERE);
	masters_asked = 0;
	facts = facts_l2();
	zevpn_ep_decide(&facts);
	must("no master above the eighth is asked for", masters_asked == ZEVPN_EP_MASTERS_MAX);
}

static void decide_without(void)
{
	struct zevpn_ep_facts f = facts_l2();
	struct zevpn_ep ep;

	memset(records, 0, sizeof(records));
	f.declared = ZEVPN_EP_DECLARED_VRF;
	ep = decide(&f);
	must("a device without a record",
	     ep.device == DEV && !ep.source_fact && !ep.udp_port_fact && !ep.group_fact &&
		     !ep.vrf_known && ep.link_state == ZEVPN_EP_LINK_UNREAD &&
		     ep.underlay == ZEVPN_EP_UNDERLAY_UNKNOWN);
	record_new(DEV, ZEBRA_IF_OTHER)->link_state = ZEVPN_LINK_INDEX;
	records[DEV].link = LINK;
	record_new(LINK, ZEBRA_IF_OTHER);
	ep = decide(&f);
	must("a record of another kind", ep.device == DEV && !ep.source_fact && !ep.group_fact &&
						 !ep.vrf_known && !ep.link &&
						 ep.link_state == ZEVPN_EP_LINK_UNREAD);
	f.kind = ZEVPN_INST_L3;
	ep = decide(&f);
	must("an L3 instance has no group", ep.group_fact == ZEVPN_FACT_NONE);

	f = facts_l2();
	f.device = 0;
	ep = decide(&f);
	must("no device", !ep.device && ep.source_fact == ZEVPN_FACT_NONE &&
				  ep.udp_port_fact == ZEVPN_FACT_NONE &&
				  ep.group_fact == ZEVPN_FACT_NONE && !ep.vrf_known &&
				  ep.link_state == ZEVPN_EP_LINK_NONE &&
				  ep.underlay == ZEVPN_EP_UNDERLAY_NOT_DECLARED);
	f.declared = ZEVPN_EP_DECLARED_VRF;
	ep = decide(&f);
	must("no device under a declaration", ep.underlay == ZEVPN_EP_UNDERLAY_UNKNOWN);
}

/* Every way the four places can name one of two bridges, or none */
static void settled_table(void)
{
	struct zevpn_dev_record *r = record_new(DEV, ZEBRA_IF_VXLAN);
	struct zevpn_ep_bridges b;
	bool want;

	for (unsigned int c = 0; c < 2 * 3 * 3 * 3 * 3; c++) {
		b.has_record = c % 2;
		b.record = c / 2 % 3;
		b.number = c / 6 % 3;
		b.pointer = c / 18 % 3;
		b.bound = c / 54 % 3;
		want = b.has_record && b.record == b.number && b.pointer == b.number;
		if (b.bound && b.bound != b.number)
			want = false;
		must("the bridge is settled when every place names it",
		     zevpn_ep_settled(&b) == want);
	}

	r->attachment.master = LINK;
	for (enum zebra_slave_iftype t = ZEBRA_IF_SLAVE_NONE; t <= ZEBRA_IF_SLAVE_OTHER; t++) {
		r->slave_type = t;
		must("a record names a bridge as a bridge port only",
		     zevpn_ep_record_bridge(r) == (t == ZEBRA_IF_SLAVE_BRIDGE ? LINK : 0));
	}
}

/*
 * Every look at an instance whose bridge is settled: what bgpd has with another
 * pair is withdrawn or told anew, whatever the instance may do, and nothing
 * else is withdrawn. Returns the number of looks.
 */
static unsigned int looks(void)
{
	static const uint8_t nows[] = { SRC_NONE, SRC_A, SRC_B };
	unsigned int cases = 0;

	for (unsigned int bits = 0; bits < SET(6); bits++)
		for (unsigned int n = 0; n < array_size(nows); n++)
			for (enum zevpn_ep_announcer a = ZEVPN_EP_BY_LOOK; a <= ZEVPN_EP_BY_UP;
			     a++) {
				bool l3 = bits & 1, bound = bits & 2, up = bits & 4;
				bool selected = bits & 8, told = bits & 16;
				uint8_t group = bits & 32 && !l3 ? GRP_H : GRP_NONE;
				struct zevpn_ep_pair held = {
					.held = true,
					.source = sources[SRC_A],
					.group = groups[GRP_NONE],
				};
				struct zevpn_ep ep = {
					.source_fact = nows[n] ? ZEVPN_FACT_VALUE : ZEVPN_FACT_NONE,
					.source = sources[nows[n]],
					.group_fact = group ? ZEVPN_FACT_VALUE : ZEVPN_FACT_NONE,
					.group = groups[group],
				};
				struct zevpn_ep_state state = {
					.kind = l3 ? ZEVPN_INST_L3 : ZEVPN_INST_L2,
					.bound = bound,
					.settled = bound,
					.up = up,
					.told = told,
					.selected = selected,
					.announcer = a,
				};
				struct zevpn_ep_look l = zevpn_ep_effects(&held, &ep, &state);
				bool can = bound && up && selected;
				bool differs = !bound || nows[n] != SRC_A || group;
				bool withdraws = l.count && l.effects[0] == ZEVPN_EP_WITHDRAW;
				bool announces = false;

				cases++;
				for (unsigned int e = 0; e < l.count; e++) {
					must("a withdrawal is the first effect",
					     !e || l.effects[e] != ZEVPN_EP_WITHDRAW);
					if (l.effects[e] == ZEVPN_EP_ANNOUNCE)
						announces = true;
				}
				must("a look without a difference has no effect",
				     differs || !l.count);
				must("nothing is withdrawn that bgpd does not have",
				     told || !withdraws);
				must("an L3 instance that bgpd has goes before each other pair",
				     !l3 || withdraws == (told && differs));
				must("an L2 instance that bgpd has goes if it cannot be told anew",
				     l3 || withdraws == (told && differs && !can));
				must("one that may be announced is, by the look alone",
				     !can || announces == (differs && a == ZEVPN_EP_BY_LOOK));
				must("one that cannot be is asked again only if it was withdrawn",
				     can || !announces ||
					     (l3 && withdraws && bound && selected &&
					      a == ZEVPN_EP_BY_LOOK));
			}
	return cases;
}

static void decide_check(const char *name)
{
	if (broken)
		fprintf(stderr, "%s: %s\n", name, broken);
	check(name, !broken);
	broken = NULL;
}

static void endpoint_of_now(void)
{
	char name[256];

	broken = NULL;
	fprintf(stderr, "endpoint: %u cases\n", decide_facts());
	decide_check("endpoint: every answer of the record, the mode and the table");
	decide_links();
	decide_check("endpoint: the VRF of the lower link and the declaration");
	decide_without();
	decide_check("endpoint: no device, no record, another kind");
	settled_table();
	decide_check("bridge: settled when the record, the interface and the instance name one");
	fprintf(stderr, "look: %u cases\n", looks());
	decide_check("look: what bgpd was told decides what is withdrawn");
	for (fault = FAULT_RMACS_END; fault < FAULTS; fault++) {
		broken = NULL;
		decide_links();
		snprintfrr(name, sizeof(name), "fault: %s", fault_names[fault]);
		check(name, broken);
	}
	fault = FAULT_NONE;
}

int main(void)
{
	values();
	endpoint_of_now();
	router_macs();
	walk_all();
	return failed;
}
