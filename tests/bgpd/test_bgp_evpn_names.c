// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * What zebra tells bgpd of its EVPN instances, in every order the two
 * daemons can come to: the hosts and subnets of two bridge domains, and the
 * L3VNIs of two tenants, while commits change what an instance is.
 *
 * Both daemons are models here, with their handlers as short as they can
 * be, but for the parts that decide: bgpd's bindings step with
 * bgp_evpn_bd_bind_step() and bgp_evpn_link_bind_step(), and both find an
 * instance with zapi_evpn_name_same(). The kernel is a model too. A full
 * replay is one step of zebra.
 *
 * From each configuration, at rest, a number of events happens: a commit of
 * any other configuration, zebra's restart, the VXLAN device of a bridge
 * domain goes or comes, a host, an address, the tenant's Linux VRF (bgpd
 * reads its end before or behind what ends with it). Between them each
 * daemon applies the commits and reads its stream as far as it likes, and
 * the SVIs move when they like. Breadth first, every state once.
 *
 * The number of events is the only bound. A stream has room for all that
 * they can bring, one that is full ends the program with an error: no order
 * is left out for want of room. From every state the daemons are run on
 * without a further event, and have to come to rest.
 *
 * A step of bgpd and one of zebra give the same state in either order: each
 * has a state of its own, takes from the head of one stream and puts to the
 * end of the other. Only a restart reaches into both. So where none can come
 * and bgpd has a message, bgpd goes on alone, with each choice it has: every
 * order of the steps of one daemon is still there, and with it every state
 * of each daemon and every state at rest. The commits are chosen at the
 * start for this: when one is made shows only in when each side applies it.
 *
 * What bgpd has to hold at rest is told by the configuration and the
 * kernel alone (check_rest()), what it must never hold by the state
 * itself (check_always()).
 *
 * Each planted fault breaks one rule of the daemons and has to be found.
 */

#include <zebra.h>

#include "jhash.h"
#include "memory.h"

#include "zapi_evpn.h"

#include "bgpd/bgp_evpn_bd_bind.h"
#include "bgpd/bgp_evpn_link_bind.h"

/*
 * Up to two events. With an argument up to three, without the planted
 * faults: some 50 million states, 8 minutes and 10 GB. The places of the
 * table are a power of two, twice the states at which a run is given up.
 */
#define EVENTS_MAX 3

static const struct run {
	uint8_t events;
	uint32_t places;
} usual = { 2, 1U << 21 }, wide = { EVENTS_MAX, 1U << 27 };
static const struct run *run = &usual;

/* the bridge domains: X changes what it is, Y does not. They share a prefix. */
enum { X, Y, BDS };
enum { RED, BLUE, TENANTS };

/* A VRF id: none or the default one, BLUE's, and RED's, another one each time it is made */
#define VRF_NONE 0
#define VRF_BLUE 1
#define VRF_RED	 2

/* ------------------------------------------------------------------ */
/* names and configurations                                           */
/* ------------------------------------------------------------------ */

enum {
	NOBODY,
	X_RED,
	X_BLUE,
	X_DOMAIN,
	X_ENTRY,
	X_VNI,
	Y_RED,
	L3_RED,
	L3_RED_VNI,
	L3_RED_DOMAIN,
	L3_BLUE,
	L3_BLUE_DOMAIN,
	NAMES,
};

static struct zapi_evpn_name names[NAMES];
static uint8_t tenant_of[NAMES];

static void names_make(void)
{
	zapi_evpn_name_l2(&names[X_RED], "dc", "bd-x", "RED", 100);
	zapi_evpn_name_l2(&names[X_BLUE], "dc", "bd-x", "BLUE", 100);
	zapi_evpn_name_l2(&names[X_DOMAIN], "wan", "bd-x", "RED", 100);
	zapi_evpn_name_l2(&names[X_ENTRY], "dc", "bd-z", "RED", 100);
	zapi_evpn_name_l2(&names[X_VNI], "dc", "bd-x", "RED", 101);
	zapi_evpn_name_l2(&names[Y_RED], "dc", "bd-y", "RED", 200);
	zapi_evpn_name_l3(&names[L3_RED], "dc", "RED", 4001);
	zapi_evpn_name_l3(&names[L3_RED_VNI], "dc", "RED", 4002);
	zapi_evpn_name_l3(&names[L3_RED_DOMAIN], "wan", "RED", 4001);
	zapi_evpn_name_l3(&names[L3_BLUE], "dc", "BLUE", 5001);
	zapi_evpn_name_l3(&names[L3_BLUE_DOMAIN], "wan", "BLUE", 5001);
	for (int i = X_RED; i < NAMES; i++)
		tenant_of[i] = i == X_BLUE || i == L3_BLUE || i == L3_BLUE_DOMAIN ? BLUE : RED;
}

struct config {
	uint8_t bd[BDS];
	/* whether the subnet of each is announced */
	bool subnet[BDS];
	uint8_t l3[TENANTS];
};

static const struct config configs[] = {
	{ { NOBODY, NOBODY }, { false, false }, { L3_RED, L3_BLUE } },
	{ { X_RED, NOBODY }, { true, false }, { L3_RED, L3_BLUE } },
	{ { X_BLUE, NOBODY }, { true, false }, { L3_RED, L3_BLUE } },
	{ { X_DOMAIN, NOBODY }, { true, false }, { L3_RED_DOMAIN, L3_BLUE_DOMAIN } },
	{ { X_ENTRY, NOBODY }, { true, false }, { L3_RED, L3_BLUE } },
	{ { X_VNI, NOBODY }, { true, false }, { L3_RED, L3_BLUE } },
	{ { X_RED, NOBODY }, { false, false }, { L3_RED_VNI, L3_BLUE } },
	{ { X_RED, Y_RED }, { true, true }, { L3_RED, L3_BLUE } },
	{ { X_RED, Y_RED }, { true, true }, { L3_RED_VNI, L3_BLUE } },
	{ { NOBODY, Y_RED }, { false, true }, { L3_RED, L3_BLUE } },
};

/* ------------------------------------------------------------------ */
/* the planted faults                                                 */
/* ------------------------------------------------------------------ */

enum fault {
	NO_FAULT,
	F_DOMAIN,
	F_ENTRY,
	F_TENANT,
	F_VNI,
	F_NO_DONE,
	F_NO_ASK,
	F_ON_INSTANCE,
	F_WITH_PUBLICATION,
	F_LAST_IN_ZEBRA,
	F_DEVICE_DOWN,
	F_HEADER_VRF,
	F_WALK,
	F_SWEEP,
	F_ASKED_FIRST,
	F_UNDUE_LATE,
	FAULTS,
};

static const char *const fault_names[FAULTS] = {
	[NO_FAULT] = "none",
	[F_DOMAIN] = "the domain is not compared",
	[F_ENTRY] = "the entry is not compared",
	[F_TENANT] = "the tenant is not compared",
	[F_VNI] = "the VNI is not compared",
	[F_NO_DONE] = "a request for an instance that is not there gets no DONE",
	[F_NO_ASK] = "a new object asks for nothing",
	[F_ON_INSTANCE] = "a subnet hangs on the BGP instance",
	[F_WITH_PUBLICATION] = "a subnet goes with the publication of its bridge domain",
	[F_LAST_IN_ZEBRA] = "zebra tells the delete of the last producer alone",
	[F_DEVICE_DOWN] = "a replay brings no subnet while the device is down",
	[F_HEADER_VRF] = "the VRF of a subnet's header is asked for",
	[F_WALK] = "the walk of a tenant leaves out what is not published",
	[F_SWEEP] = "the sweep of the subnets leaves out what is not published",
	[F_ASKED_FIRST] = "a bridge domain that ends counts as another producer",
	[F_UNDUE_LATE] = "a subnet switched off ends behind the L3VNIs that start",
};

static enum fault fault;

/* ------------------------------------------------------------------ */
/* the state                                                          */
/* ------------------------------------------------------------------ */

enum said {
	/* zebra to bgpd */
	VRF_ADD = 1,
	VRF_DEL,
	VNI_ADD,
	VNI_DEL,
	HOST_ADD,
	HOST_DEL,
	SUBNET_ADD,
	SUBNET_DEL,
	L3_ADD,
	L3_DEL,
	/* of the instance name, NOBODY: of the full replay */
	DONE,
	/* both ways */
	SYNC,
	/* bgpd to zebra */
	ASK_ALL,
	ASK,
};

struct msg {
	uint8_t what;
	uint8_t name;
	uint8_t vrf;
	uint8_t id;
};

#define STREAM_MAX 60

struct stream_of {
	uint8_t n;
	struct msg msgs[STREAM_MAX];
};

/* What an object has of zebra's word: nothing, it, or the word of the zebra before */
enum { HAS_NOT, HAS, HAS_STALE };

/* All members are octets: two equal states are equal octets. */
struct state {
	/* the events left */
	uint8_t left;
	/* the commits not everybody has applied, and where each is: the daemons and the SVI of X */
	uint8_t commits[EVENTS_MAX + 1];
	uint8_t newest;
	uint8_t zebra_at;
	uint8_t bgpd_at;
	uint8_t svi_at;

	/* the kernel: the device of X, a host behind it, the address of its SVI, RED's VRF id */
	uint8_t device;
	uint8_t host;
	uint8_t address;
	uint8_t red;
	uint8_t red_last;
	/* the VRF each SVI is in */
	uint8_t svi[BDS];

	/* zebra: its instances and what it told of them */
	struct {
		uint8_t name;
		uint8_t announced;
		/* the VRF its subnet is told in */
		uint8_t subnet;
		uint8_t subnet_vrf;
	} l2[BDS];
	uint8_t l3[TENANTS];

	/* bgpd: its objects */
	struct bd {
		uint8_t name;
		uint8_t bind;
		uint8_t dropped;
		uint8_t vrf;
		uint8_t host;
		uint8_t subnet;
		uint8_t wanted;
		uint8_t pending;
	} bd[BDS];
	struct link {
		uint8_t name;
		uint8_t bind;
		uint8_t missing;
		uint8_t vrf;
		/* the instance holds the L3VNI, from before the last connect */
		uint8_t published;
		uint8_t resync;
		uint8_t wanted;
		uint8_t pending;
	} link[TENANTS];
	/* RED's VRF id as bgpd knows it */
	uint8_t bgpd_red;
	/* the route of the shared prefix is announced */
	uint8_t route[TENANTS];
	uint8_t all;
	uint8_t sync;

	struct stream_of to_zebra;
	struct stream_of to_bgpd;
};

/* ------------------------------------------------------------------ */
/* the rules                                                          */
/* ------------------------------------------------------------------ */

enum rule {
	R_STEP,
	R_NAME,
	R_ROUTE,
	R_HOST,
	R_UNDUE,
	R_REST,
	R_OBJECTS,
	R_HOSTS,
	R_SUBNETS,
	R_ANNOUNCED,
	R_REQUESTS,
	RULES,
};

static const char *const rules[RULES] = {
	[R_STEP] = "a binding takes every input that comes",
	[R_NAME] = "no message changes an instance or object of another name",
	[R_ROUTE] =
		"a tenant with its L3VNI announces the prefix exactly while an object of it has it",
	[R_HOST] = "an object that is not published has no host",
	[R_UNDUE] = "an L3VNI is told behind the end of each subnet that is not announced any more",
	[R_REST] = "both daemons come to rest from every state",
	[R_OBJECTS] =
		"at rest an object is published exactly if zebra's instance is announced in its tenant",
	[R_HOSTS] = "at rest the hosts are those of zebra's instance",
	[R_SUBNETS] = "at rest the subnets are those of zebra's instance",
	[R_ANNOUNCED] =
		"at rest a tenant announces the prefix exactly if a bridge domain of it does",
	[R_REQUESTS] = "at rest no request is open",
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

static void put(struct stream_of *s, uint8_t what, uint8_t name, uint8_t vrf, uint8_t id)
{
	if (s->n == STREAM_MAX) {
		printf("names: a stream of %u messages is too short\n", STREAM_MAX);
		exit(1);
	}
	s->msgs[s->n++] = (struct msg){ .what = what, .name = name, .vrf = vrf, .id = id };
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

/* The receiver's question: is own the instance the message names? */
static bool found(uint8_t own, uint8_t named)
{
	struct zapi_evpn_name name;

	if (!own || !named)
		return false;
	if (fault < F_DOMAIN || fault > F_VNI)
		return zapi_evpn_name_same(&names[own], &names[named]);
	name = names[named];
	if (fault == F_DOMAIN)
		memcpy(name.domain, names[own].domain, sizeof(name.domain));
	else if (fault == F_ENTRY)
		memcpy(name.entry, names[own].entry, sizeof(name.entry));
	else if (fault == F_TENANT)
		memcpy(name.tenant, names[own].tenant, sizeof(name.tenant));
	else
		name.wire = names[own].wire;
	return zapi_evpn_name_same(&names[own], &name);
}

/* ------------------------------------------------------------------ */
/* zebra                                                              */
/* ------------------------------------------------------------------ */

static const struct config *zebra_config(const struct state *st)
{
	return &configs[st->commits[st->zebra_at]];
}

/* The id of the tenant's Linux VRF, VRF_NONE while there is none */
static uint8_t vrf_of(const struct state *st, uint8_t tenant)
{
	return tenant == BLUE ? VRF_BLUE : st->red;
}

/* The SVI of the instance is in its tenant's VRF */
static bool in_tenant(const struct state *st, int i)
{
	uint8_t vrf = vrf_of(st, tenant_of[st->l2[i].name]);

	return vrf && st->svi[i] == vrf;
}

static bool subnet_due(const struct state *st, int i)
{
	return zebra_config(st)->subnet[i] && in_tenant(st, i) && (i == Y || st->address);
}

static bool told_elsewhere(const struct state *st, int i)
{
	return st->l2[!i].subnet && st->l2[!i].subnet_vrf == st->l2[i].subnet_vrf;
}

static void subnet_end(struct state *st, int i)
{
	if (!st->l2[i].subnet)
		return;
	st->l2[i].subnet = false;
	if (fault != F_LAST_IN_ZEBRA || !told_elsewhere(st, i))
		put(&st->to_bgpd, SUBNET_DEL, st->l2[i].name, st->l2[i].subnet_vrf, 0);
	st->l2[i].subnet_vrf = VRF_NONE;
}

static void subnet_tell(struct state *st, int i)
{
	put(&st->to_bgpd, SUBNET_ADD, st->l2[i].name, st->l2[i].subnet_vrf, 0);
}

static void subnet_sync(struct state *st, int i)
{
	bool due = st->l2[i].name && subnet_due(st, i);

	if (!due || st->l2[i].subnet_vrf != st->svi[i])
		subnet_end(st, i);
	if (!due || st->l2[i].subnet)
		return;
	st->l2[i].subnet = true;
	st->l2[i].subnet_vrf = st->svi[i];
	subnet_tell(st, i);
}

static void subnets_end_undue(struct state *st)
{
	for (int i = 0; i < BDS; i++)
		if (st->l2[i].subnet && !(zebra_config(st)->subnet[i] && in_tenant(st, i)))
			subnet_end(st, i);
}

static bool device_up(const struct state *st, int i)
{
	return i == Y || st->device;
}

static void vni_tell(struct state *st, int i)
{
	st->l2[i].announced = true;
	put(&st->to_bgpd, VNI_ADD, st->l2[i].name, st->svi[i], 0);
}

static void host_tell(struct state *st, int i)
{
	if (i == X && st->host)
		put(&st->to_bgpd, HOST_ADD, st->l2[i].name, 0, 0);
}

static void vni_end(struct state *st, int i)
{
	if (st->l2[i].announced)
		put(&st->to_bgpd, VNI_DEL, st->l2[i].name, 0, 0);
	st->l2[i].announced = false;
}

static void l3_tell(struct state *st, int t)
{
	for (int i = 0; i < BDS; i++)
		hold(R_UNDUE,
		     !st->l2[i].subnet || (zebra_config(st)->subnet[i] && in_tenant(st, i)));
	put(&st->to_bgpd, L3_ADD, st->l3[t], vrf_of(st, t), 0);
}

static void l3_end(struct state *st, int t, uint8_t vrf)
{
	if (st->l3[t])
		put(&st->to_bgpd, L3_DEL, st->l3[t], vrf, 0);
	st->l3[t] = NOBODY;
}

static void l3_starts(struct state *st)
{
	for (int t = 0; t < TENANTS; t++) {
		if (st->l3[t] || !vrf_of(st, t))
			continue;
		st->l3[t] = zebra_config(st)->l3[t];
		l3_tell(st, t);
	}
}

/* zebra applies the next commit: what ends, then what starts. */
static void zebra_commit(struct state *st)
{
	const struct config *c;

	st->zebra_at++;
	c = zebra_config(st);
	for (int i = 0; i < BDS; i++) {
		if (!st->l2[i].name || st->l2[i].name == c->bd[i])
			continue;
		vni_end(st, i);
		subnet_end(st, i);
		st->l2[i].name = NOBODY;
	}
	for (int t = 0; t < TENANTS; t++)
		if (st->l3[t] != c->l3[t])
			l3_end(st, t, vrf_of(st, t));
	if (fault != F_UNDUE_LATE)
		subnets_end_undue(st);
	l3_starts(st);
	for (int i = 0; i < BDS; i++) {
		if (st->l2[i].name || !c->bd[i]) {
			subnet_sync(st, i);
			continue;
		}
		st->l2[i].name = c->bd[i];
		if (device_up(st, i)) {
			vni_tell(st, i);
			host_tell(st, i);
		}
		subnet_sync(st, i);
	}
}

/* The SVI is in the VRF now. */
static void svi_moves(struct state *st, int i, uint8_t vrf)
{
	st->svi[i] = vrf;
	if (!st->l2[i].name)
		return;
	if (device_up(st, i))
		vni_tell(st, i);
	subnet_sync(st, i);
}

static void zebra_replay_l2(struct state *st, int i)
{
	if (st->l2[i].subnet && (fault != F_DEVICE_DOWN || st->l2[i].announced))
		subnet_tell(st, i);
	if (!st->l2[i].announced)
		return;
	vni_tell(st, i);
	host_tell(st, i);
}

static void zebra_reads(struct state *st)
{
	struct msg m = take(&st->to_zebra);
	bool there = false;

	if (m.what == SYNC) {
		put(&st->to_bgpd, SYNC, NOBODY, 0, m.id);
		return;
	}
	for (int t = 0; t < TENANTS; t++) {
		if (!st->l3[t] || (m.what == ASK && !found(st->l3[t], m.name)))
			continue;
		hold(R_NAME, m.what == ASK_ALL || st->l3[t] == m.name);
		there = true;
		l3_tell(st, t);
	}
	for (int i = 0; i < BDS; i++) {
		if (!st->l2[i].name || (m.what == ASK && !found(st->l2[i].name, m.name)))
			continue;
		hold(R_NAME, m.what == ASK_ALL || st->l2[i].name == m.name);
		there = true;
		zebra_replay_l2(st, i);
	}
	if (m.what == ASK_ALL || there || fault != F_NO_DONE)
		put(&st->to_bgpd, DONE, m.name, 0, m.id);
}

/* ------------------------------------------------------------------ */
/* bgpd                                                               */
/* ------------------------------------------------------------------ */

/* An id no request that is under way or waited for has */
static uint8_t new_id(const struct state *st)
{
	uint8_t id = 1;
	bool used;

	do {
		used = st->all == id || st->sync == id;
		for (int i = 0; i < BDS; i++)
			used |= st->bd[i].pending == id;
		for (int t = 0; t < TENANTS; t++)
			used |= st->link[t].pending == id;
		for (int i = 0; i < st->to_zebra.n; i++)
			used |= st->to_zebra.msgs[i].id == id;
		for (int i = 0; i < st->to_bgpd.n; i++)
			used |= st->to_bgpd.msgs[i].id == id;
	} while (used && ++id);
	return id;
}

static bool bd_published(const struct bd *bd)
{
	return bgp_evpn_bd_bind_published(bd->bind);
}

static uint8_t bgpd_vrf_of(const struct state *st, uint8_t tenant)
{
	return tenant == BLUE ? VRF_BLUE : st->bgpd_red;
}

static bool in_vrf(const struct state *st, uint8_t name, uint8_t vrf)
{
	return vrf && vrf == bgpd_vrf_of(st, tenant_of[name]);
}

/* A bridge domain of the tenant has the prefix, as the production's walk finds it */
static bool tenant_has(const struct state *st, int t)
{
	for (int i = 0; i < BDS; i++)
		if (st->bd[i].name && tenant_of[st->bd[i].name] == t && st->bd[i].subnet &&
		    (fault != F_WALK || bd_published(&st->bd[i])))
			return true;
	return false;
}

static void subnet_forget(struct state *st, struct bd *bd)
{
	uint8_t t = tenant_of[bd->name];

	if (!bd->subnet)
		return;
	if (fault == F_ASKED_FIRST && tenant_has(st, t)) {
		bd->subnet = HAS_NOT;
		return;
	}
	bd->subnet = HAS_NOT;
	if (!tenant_has(st, t))
		st->route[t] = false;
}

static void bd_ask(struct state *st, struct bd *bd)
{
	struct bgp_evpn_bd_bind_state bind = { .bind = bd->bind, .dropped = bd->dropped };

	bd->wanted = false;
	bd->dropped = bgp_evpn_bd_bind_step(bind, BGP_EVPN_BD_IN_SENT).next.dropped;
	bd->pending = new_id(st);
	put(&st->to_zebra, ASK, bd->name, 0, bd->pending);
}

static void bd_input(struct state *st, struct bd *bd, enum bgp_evpn_bd_bind_input input)
{
	struct bgp_evpn_bd_bind_state bind = { .bind = bd->bind, .dropped = bd->dropped };
	struct bgp_evpn_bd_bind_out out = bgp_evpn_bd_bind_step(bind, input);

	hold(R_STEP, !out.refused);
	bd->bind = out.next.bind;
	bd->dropped = out.next.dropped;
	for (int k = 0; k < out.n; k++) {
		switch (out.actions[k]) {
		case BGP_EVPN_BD_DO_PUBLISH:
		case BGP_EVPN_BD_DO_REINSTALL:
		case BGP_EVPN_BD_DO_SWEEP_INCOMPLETE:
			break;
		case BGP_EVPN_BD_DO_RECALL:
			/* what bgpd told zebra is not in this model */
			break;
		case BGP_EVPN_BD_DO_UNPUBLISH:
			bd->host = HAS_NOT;
			if (fault == F_WITH_PUBLICATION)
				subnet_forget(st, bd);
			break;
		case BGP_EVPN_BD_DO_ASK:
			bd_ask(st, bd);
			break;
		case BGP_EVPN_BD_DO_WANT:
			bd->wanted = fault != F_NO_ASK || input != BGP_EVPN_BD_IN_MADE;
			break;
		case BGP_EVPN_BD_DO_SWEEP_COMPLETE:
			if (bd->host == HAS_STALE)
				bd->host = HAS_NOT;
			break;
		case BGP_EVPN_BD_DO_FREE:
			*bd = (struct bd){};
			return;
		}
	}
}

static void bd_evaluate(struct state *st, struct bd *bd)
{
	bool fits = (bd->bind != BGP_EVPN_BD_PRESENT && bd->bind != BGP_EVPN_BD_INCOMPATIBLE) ||
		    in_vrf(st, bd->name, bd->vrf);

	bd_input(st, bd,
		 fits ? BGP_EVPN_BD_IN_REVALIDATE_COMPATIBLE
		      : BGP_EVPN_BD_IN_REVALIDATE_INCOMPATIBLE);
}

static void link_step(struct link *link, enum bgp_evpn_link_bind_input input,
		      struct bgp_evpn_link_bind_out *out)
{
	struct bgp_evpn_link_bind_state bind = { .bind = link->bind, .missing = link->missing };

	*out = bgp_evpn_link_bind_step(bind, input);
	hold(R_STEP, !out->refused);
	link->bind = out->next.bind;
	link->missing = out->next.missing;
}

static void link_input(struct state *st, int t, enum bgp_evpn_link_bind_input input)
{
	struct link *link = &st->link[t];
	struct bgp_evpn_link_bind_out out, outcome;

	link_step(link, input, &out);
	for (int k = 0; k < out.n; k++) {
		switch (out.actions[k]) {
		case BGP_EVPN_LINK_DO_PUBLISH:
			link->published = true;
			link->resync = false;
			st->route[t] = tenant_has(st, t);
			link_step(link, BGP_EVPN_LINK_IN_PUBLISHED, &outcome);
			break;
		case BGP_EVPN_LINK_DO_UNPUBLISH:
			link->published = false;
			st->route[t] = false;
			if (input != BGP_EVPN_LINK_IN_RETIRE)
				link_step(link, BGP_EVPN_LINK_IN_WITHDRAWN, &outcome);
			break;
		case BGP_EVPN_LINK_DO_WANT:
			link->wanted = true;
			break;
		case BGP_EVPN_LINK_DO_NO_DEVICE:
		case BGP_EVPN_LINK_DO_GONE:
			break;
		case BGP_EVPN_LINK_DO_FREE:
			*link = (struct link){};
			return;
		}
	}
}

static void link_evaluate(struct state *st, int t)
{
	const struct link *link = &st->link[t];

	link_input(st, t,
		   bgp_evpn_link_bind_observed(link->bind) && in_vrf(st, link->name, link->vrf)
			   ? BGP_EVPN_LINK_IN_REVALIDATE_FIT
			   : BGP_EVPN_LINK_IN_REVALIDATE_UNFIT);
}

static void link_ask(struct state *st, struct link *link)
{
	link->wanted = false;
	link->pending = new_id(st);
	put(&st->to_zebra, ASK, link->name, 0, link->pending);
}

static void bgpd_commit(struct state *st)
{
	const struct config *c = &configs[st->commits[++st->bgpd_at]];

	for (int i = 0; i < BDS; i++) {
		if (!st->bd[i].name || st->bd[i].name == c->bd[i])
			continue;
		if (fault != F_ON_INSTANCE)
			subnet_forget(st, &st->bd[i]);
		bd_input(st, &st->bd[i], BGP_EVPN_BD_IN_RETIRE);
	}
	for (int t = 0; t < TENANTS; t++)
		if (st->link[t].name && st->link[t].name != c->l3[t])
			link_input(st, t, BGP_EVPN_LINK_IN_RETIRE);
	for (int i = 0; i < BDS; i++) {
		if (!st->bd[i].name && c->bd[i]) {
			st->bd[i].name = c->bd[i];
			bd_input(st, &st->bd[i], BGP_EVPN_BD_IN_MADE);
		}
		if (st->bd[i].name)
			bd_evaluate(st, &st->bd[i]);
	}
	for (int t = 0; t < TENANTS; t++) {
		if (!st->link[t].name) {
			st->link[t].name = c->l3[t];
			link_input(st, t, BGP_EVPN_LINK_IN_MADE);
		}
		link_evaluate(st, t);
	}
	for (int t = 0; t < TENANTS; t++)
		if (st->link[t].wanted)
			link_ask(st, &st->link[t]);
	for (int i = 0; i < BDS; i++)
		if (st->bd[i].wanted)
			bd_ask(st, &st->bd[i]);
}

/* A new zebra is there: what bgpd has is the word of the one before. */
static void bgpd_connects(struct state *st)
{
	for (int i = 0; i < BDS; i++) {
		struct bd *bd = &st->bd[i];

		if (!bd->name)
			continue;
		bd->pending = 0;
		bd_input(st, bd, BGP_EVPN_BD_IN_ZEBRA_UP);
		bd_input(st, bd, BGP_EVPN_BD_IN_COVERED);
		bd->wanted = false;
		if (bd->subnet)
			bd->subnet = HAS_STALE;
		if (bd->host)
			bd->host = HAS_STALE;
	}
	for (int t = 0; t < TENANTS; t++) {
		st->link[t].pending = 0;
		link_input(st, t, BGP_EVPN_LINK_IN_ZEBRA_UP);
		st->link[t].wanted = false;
		st->link[t].resync = true;
	}
	st->sync = 0;
	st->all = 0;
	st->all = new_id(st);
	put(&st->to_zebra, ASK_ALL, NOBODY, 0, st->all);
}

/* The echo of the full replay: what the zebra of now did not tell goes. */
static void bgpd_synced(struct state *st)
{
	for (int i = 0; i < BDS; i++)
		if (st->bd[i].name)
			bd_input(st, &st->bd[i], BGP_EVPN_BD_IN_SYNC_COMPLETE);
	for (int i = 0; i < BDS; i++)
		if (st->bd[i].subnet == HAS_STALE && (fault != F_SWEEP || bd_published(&st->bd[i])))
			subnet_forget(st, &st->bd[i]);
	for (int t = 0; t < TENANTS; t++) {
		if (!st->link[t].resync)
			continue;
		st->link[t].resync = false;
		if (!st->link[t].published)
			continue;
		link_input(st, t, BGP_EVPN_LINK_IN_SYNC);
		if (bgpd_vrf_of(st, t))
			link_input(st, t, BGP_EVPN_LINK_IN_DEL_FIT);
	}
}

static void bgpd_done(struct state *st, const struct msg *m)
{
	if (!m->name) {
		if (m->id != st->all)
			return;
		st->all = 0;
		for (int t = 0; t < TENANTS; t++)
			if (!st->link[t].pending && !st->link[t].wanted)
				link_input(st, t, BGP_EVPN_LINK_IN_NONE);
		st->sync = new_id(st);
		put(&st->to_zebra, SYNC, NOBODY, 0, st->sync);
		return;
	}
	for (int i = 0; i < BDS; i++)
		if (found(st->bd[i].name, m->name) && st->bd[i].pending == m->id)
			st->bd[i].pending = 0;
	for (int t = 0; t < TENANTS; t++) {
		if (!found(st->link[t].name, m->name) || st->link[t].pending != m->id)
			continue;
		st->link[t].pending = 0;
		link_input(st, t, BGP_EVPN_LINK_IN_NONE);
	}
}

static void bgpd_vrf(struct state *st, uint8_t vrf)
{
	if (st->bgpd_red == vrf)
		return;
	if (st->bgpd_red)
		link_input(st, RED, BGP_EVPN_LINK_IN_AWAY);
	st->bgpd_red = vrf;
	if (!vrf)
		return;
	link_ask(st, &st->link[RED]);
	for (int i = 0; i < BDS; i++) {
		if (!st->bd[i].name || st->bd[i].bind != BGP_EVPN_BD_INCOMPATIBLE)
			continue;
		bd_evaluate(st, &st->bd[i]);
		if (st->bd[i].wanted)
			bd_ask(st, &st->bd[i]);
	}
}

static void bgpd_l2(struct state *st, const struct msg *m, struct bd *bd)
{
	uint8_t t = tenant_of[bd->name];

	switch ((enum said)m->what) {
	case VNI_ADD:
		bd->vrf = m->vrf;
		bd_input(st, bd,
			 in_vrf(st, bd->name, bd->vrf) ? BGP_EVPN_BD_IN_ADD_COMPATIBLE
						       : BGP_EVPN_BD_IN_ADD_INCOMPATIBLE);
		break;
	case VNI_DEL:
		bd_input(st, bd, BGP_EVPN_BD_IN_DEL);
		break;
	case HOST_ADD:
		if (bd_published(bd))
			bd->host = HAS;
		break;
	case HOST_DEL:
		bd->host = HAS_NOT;
		break;
	case SUBNET_ADD:
	case SUBNET_DEL:
		if (fault == F_HEADER_VRF && m->vrf != VRF_BLUE && m->vrf != st->bgpd_red)
			break;
		if (m->what == SUBNET_DEL) {
			subnet_forget(st, bd);
			break;
		}
		bd->subnet = HAS;
		if (st->link[t].published)
			st->route[t] = true;
		break;
	case VRF_ADD:
	case VRF_DEL:
	case L3_ADD:
	case L3_DEL:
	case DONE:
	case SYNC:
	case ASK_ALL:
	case ASK:
		break;
	}
}

static void bgpd_reads(struct state *st)
{
	struct msg m = take(&st->to_bgpd);

	if (m.what == VRF_ADD || m.what == VRF_DEL) {
		bgpd_vrf(st, m.what == VRF_ADD ? m.vrf : VRF_NONE);
	} else if (m.what == DONE) {
		bgpd_done(st, &m);
	} else if (m.what == SYNC) {
		if (m.id != st->sync)
			return;
		st->sync = 0;
		bgpd_synced(st);
	} else if (m.what == L3_ADD || m.what == L3_DEL) {
		for (int t = 0; t < TENANTS; t++) {
			struct link *link = &st->link[t];
			bool fits = in_vrf(st, link->name, m.vrf);

			if (!found(link->name, m.name))
				continue;
			hold(R_NAME, link->name == m.name);
			if (m.what == L3_ADD) {
				link->vrf = m.vrf;
				link_input(st, t,
					   fits ? BGP_EVPN_LINK_IN_ADD_FIT
						: BGP_EVPN_LINK_IN_ADD_UNFIT);
			} else {
				link_input(st, t,
					   fits ? BGP_EVPN_LINK_IN_DEL_FIT
						: BGP_EVPN_LINK_IN_DEL_UNFIT);
			}
		}
	} else {
		for (int i = 0; i < BDS; i++) {
			if (!found(st->bd[i].name, m.name))
				continue;
			hold(R_NAME, st->bd[i].name == m.name);
			bgpd_l2(st, &m, &st->bd[i]);
		}
	}
}

/* ------------------------------------------------------------------ */
/* what goes on by itself, and the events                             */
/* ------------------------------------------------------------------ */

/*
 * The VRF the SVI belongs in by the commit at: that of X stays while there
 * is no X, that of Y is always RED's.
 */
static uint8_t svi_home(const struct state *st, int i, uint8_t at)
{
	uint8_t name = i == Y ? Y_RED : configs[st->commits[at]].bd[X];

	return name ? vrf_of(st, tenant_of[name]) : st->svi[i];
}

/* A commit that does not move the SVI is no step of its own. */
static void svi_follows(struct state *st)
{
	while (st->svi_at < st->newest && st->svi[X] == svi_home(st, X, st->svi_at) &&
	       st->svi[X] == svi_home(st, X, st->svi_at + 1))
		st->svi_at++;
}

/* The SVI goes where it belongs, then on to the next commit. */
static bool svi_goes_on(struct state *st, int i)
{
	if (st->svi[i] == svi_home(st, i, st->svi_at)) {
		if (i == Y || st->svi_at == st->newest)
			return false;
		st->svi_at++;
	}
	if (st->svi[i] != svi_home(st, i, st->svi_at))
		svi_moves(st, i, svi_home(st, i, st->svi_at));
	return true;
}

/* The steps that need no event: the number of a kind, false: there is nothing for it to do. */
enum { ZEBRA_COMMITS, BGPD_COMMITS, SVI_X, SVI_Y, ZEBRA_READS, BGPD_READS, GOES_ON };

static bool goes_on(struct state *st, int k)
{
	switch (k) {
	case ZEBRA_COMMITS:
		if (st->zebra_at == st->newest)
			return false;
		zebra_commit(st);
		return true;
	case BGPD_COMMITS:
		if (st->bgpd_at == st->newest)
			return false;
		bgpd_commit(st);
		return true;
	case SVI_X:
	case SVI_Y:
		return svi_goes_on(st, k - SVI_X);
	case ZEBRA_READS:
		if (!st->to_zebra.n)
			return false;
		zebra_reads(st);
		return true;
	case BGPD_READS:
		if (!st->to_bgpd.n)
			return false;
		bgpd_reads(st);
		return true;
	}
	return false;
}

/* zebra starts with the commit it is at and tells nobody what it makes. */
static void zebra_starts(struct state *st)
{
	st->to_bgpd = (struct stream_of){};
	st->to_zebra = (struct stream_of){};
	memset(st->l2, 0, sizeof(st->l2));
	memset(st->l3, 0, sizeof(st->l3));
	l3_starts(st);
	for (int i = 0; i < BDS; i++) {
		st->l2[i].name = zebra_config(st)->bd[i];
		if (!st->l2[i].name)
			continue;
		st->l2[i].announced = device_up(st, i);
		subnet_sync(st, i);
	}
	st->to_bgpd = (struct stream_of){};
}

/* RED's Linux VRF goes: bgpd reads its end last or first. */
static void red_goes(struct state *st, bool last)
{
	uint8_t vrf = st->red;

	if (!last)
		put(&st->to_bgpd, VRF_DEL, NOBODY, vrf, 0);
	st->red = VRF_NONE;
	for (int i = 0; i < BDS; i++)
		if (st->svi[i] == vrf)
			svi_moves(st, i, VRF_NONE);
	l3_end(st, RED, vrf);
	if (last)
		put(&st->to_bgpd, VRF_DEL, NOBODY, vrf, 0);
}

/* RED's Linux VRF comes. If bgpd reads that last, the SVIs are in it by then. */
static void red_comes(struct state *st, bool last)
{
	st->red = ++st->red_last;
	if (!last)
		put(&st->to_bgpd, VRF_ADD, NOBODY, st->red, 0);
	l3_starts(st);
	if (!last)
		return;
	for (int i = 0; i < BDS; i++)
		if (st->svi[i] != svi_home(st, i, st->svi_at))
			svi_moves(st, i, svi_home(st, i, st->svi_at));
	put(&st->to_bgpd, VRF_ADD, NOBODY, st->red, 0);
}

enum {
	/* zebra starts again, with the commit it was at or one of the later ones */
	RESTART,
	RESTART_LAST = RESTART + EVENTS_MAX,
	DEVICE,
	HOST,
	ADDRESS,
	RED_FIRST,
	RED_LAST,
	EVENT_KINDS,
};

static bool happens(struct state *st, int k)
{
	if (!st->left)
		return false;
	st->left--;
	if (k <= RESTART_LAST) {
		if (st->zebra_at + k > st->newest)
			return false;
		st->zebra_at += k;
		zebra_starts(st);
		put(&st->to_bgpd, st->red ? VRF_ADD : VRF_DEL, NOBODY, st->red, 0);
		bgpd_connects(st);
		return true;
	}
	switch (k) {
	case DEVICE:
		st->device = !st->device;
		if (!st->l2[X].name)
			return true;
		if (!st->device) {
			vni_end(st, X);
		} else {
			vni_tell(st, X);
			host_tell(st, X);
		}
		return true;
	case HOST:
		st->host = !st->host;
		if (st->l2[X].announced)
			put(&st->to_bgpd, st->host ? HOST_ADD : HOST_DEL, st->l2[X].name, 0, 0);
		return true;
	case ADDRESS:
		st->address = !st->address;
		subnet_sync(st, X);
		return true;
	case RED_FIRST:
	case RED_LAST:
		if (st->red)
			red_goes(st, k == RED_LAST);
		else
			red_comes(st, k == RED_LAST);
		return true;
	}
	return false;
}

/* The commits everybody has applied are of no more use. */
static void commits_forget(struct state *st)
{
	uint8_t n = MIN(MIN(st->zebra_at, st->bgpd_at), st->svi_at);

	if (!n)
		return;
	st->newest -= n;
	st->zebra_at -= n;
	st->bgpd_at -= n;
	st->svi_at -= n;
	memmove(&st->commits[0], &st->commits[n], st->newest + 1);
	memset(&st->commits[st->newest + 1], 0, EVENTS_MAX - st->newest);
}

/* ------------------------------------------------------------------ */
/* the checks                                                         */
/* ------------------------------------------------------------------ */

static void check_always(const struct state *st)
{
	for (int t = 0; t < TENANTS; t++) {
		bool has = false;

		for (int i = 0; i < BDS; i++)
			has |= st->bd[i].name && tenant_of[st->bd[i].name] == t && st->bd[i].subnet;
		hold(R_ROUTE, st->route[t] == (st->link[t].published && has));
	}
	for (int i = 0; i < BDS; i++)
		hold(R_HOST, !st->bd[i].host || bd_published(&st->bd[i]));
}

static bool at_rest(const struct state *st)
{
	for (int i = 0; i < BDS; i++)
		if (st->svi[i] != svi_home(st, i, st->svi_at))
			return false;
	return st->svi_at == st->newest && st->zebra_at == st->newest &&
	       st->bgpd_at == st->newest && !st->to_bgpd.n && !st->to_zebra.n;
}

static void check_rest(const struct state *st)
{
	const struct config *c = &configs[st->commits[st->newest]];
	bool announces[TENANTS] = {};

	for (int i = 0; i < BDS; i++) {
		const struct bd *bd = &st->bd[i];
		bool routed = c->bd[i] && (tenant_of[c->bd[i]] == BLUE || st->red);
		bool live = routed && (i == Y || st->device);
		bool subnet = routed && c->subnet[i] && (i == Y || st->address);

		hold(R_OBJECTS, bd->name == c->bd[i] && bd_published(bd) == live &&
					bd->bind != BGP_EVPN_BD_STALE);
		hold(R_HOSTS, bd->host == (live && i == X && st->host ? HAS : HAS_NOT));
		hold(R_SUBNETS, bd->subnet == (subnet ? HAS : HAS_NOT));
		hold(R_REQUESTS, !bd->wanted && !bd->pending);
		if (subnet)
			announces[tenant_of[c->bd[i]]] = true;
	}
	for (int t = 0; t < TENANTS; t++) {
		const struct link *link = &st->link[t];
		bool there = t == BLUE || st->red;

		hold(R_OBJECTS, link->name == c->l3[t] && link->published == there);
		hold(R_ANNOUNCED, st->route[t] == (there && announces[t]));
		hold(R_REQUESTS, !link->wanted && !link->pending && !link->resync);
	}
	hold(R_REQUESTS, !st->all && !st->sync);
}

/* Both daemons go on without an event, each kind of step in turn, and come to rest. */
#define STEPS_TO_REST 500

static void run_to_rest(const struct state *from)
{
	struct state st = *from;
	int steps = 0;
	bool more;

	do {
		more = false;
		for (int k = 0; k < GOES_ON; k++) {
			if (!goes_on(&st, k))
				continue;
			more = true;
			check_always(&st);
		}
	} while (more && ++steps < STEPS_TO_REST);
	hold(R_REST, !more && at_rest(&st));
	if (!more)
		check_rest(&st);
}

/* ------------------------------------------------------------------ */
/* the search                                                         */
/* ------------------------------------------------------------------ */

DEFINE_MTYPE_STATIC(LIB, NAMES_WORLD, "EVPN names test");

/* The states seen, each in as many octets as it has: its length, the state, the streams */
static uint8_t *room;
static size_t room_used, room_size;
static size_t *states; /* where each is in the room */
static unsigned int n_states;
static uint32_t *table; /* state + 1, 0: free */

#define FIXED offsetof(struct state, to_zebra)

static size_t pack(const struct state *st, uint8_t *to)
{
	size_t n = FIXED;

	memcpy(to, st, FIXED);
	to[n++] = st->to_zebra.n;
	memcpy(to + n, st->to_zebra.msgs, st->to_zebra.n * sizeof(struct msg));
	n += st->to_zebra.n * sizeof(struct msg);
	to[n++] = st->to_bgpd.n;
	memcpy(to + n, st->to_bgpd.msgs, st->to_bgpd.n * sizeof(struct msg));
	return n + st->to_bgpd.n * sizeof(struct msg);
}

static void unpack(const uint8_t *from, struct state *st)
{
	size_t n = FIXED;

	memset(st, 0, sizeof(*st));
	memcpy(st, from, FIXED);
	st->to_zebra.n = from[n++];
	memcpy(st->to_zebra.msgs, from + n, st->to_zebra.n * sizeof(struct msg));
	n += st->to_zebra.n * sizeof(struct msg);
	st->to_bgpd.n = from[n++];
	memcpy(st->to_bgpd.msgs, from + n, st->to_bgpd.n * sizeof(struct msg));
}

/* Whether st is a state not seen before; it is kept then. */
static bool is_new(const struct state *st)
{
	uint8_t octets[sizeof(struct state)];
	size_t n = pack(st, octets);
	uint32_t at = jhash(octets, n, 0x6e616d65);

	for (;; at++) {
		uint32_t *place = &table[at & (run->places - 1)];

		if (!*place) {
			*place = n_states + 1;
			break;
		}
		/* the length is in what is compared: the counts of the streams */
		if (states[*place] - states[*place - 1] == n &&
		    !memcmp(room + states[*place - 1], octets, n))
			return false;
	}
	if (n_states == run->places / 2) {
		printf("names: more than %u states\n", n_states);
		exit(1);
	}
	if (room_used + n > room_size) {
		room_size = MAX(room_size * 2, (size_t)1 << 20);
		room = XREALLOC(MTYPE_NAMES_WORLD, room, room_size);
	}
	memcpy(room + room_used, octets, n);
	room_used += n;
	states[++n_states] = room_used;
	return true;
}

/* bgpd and zebra at rest with the configuration */
static void start(struct state *st, uint8_t config)
{
	*st = (struct state){
		.commits = { config },
		.device = true,
		.host = true,
		.address = true,
		.red = VRF_RED,
		.red_last = VRF_RED,
		.svi = { VRF_RED, VRF_RED },
		.bgpd_red = VRF_RED,
	};
	for (int i = 0; i < BDS; i++)
		st->svi[i] = svi_home(st, i, 0);
	zebra_starts(st);
	for (int i = 0; i < BDS; i++) {
		st->bd[i].name = configs[config].bd[i];
		if (st->bd[i].name)
			bd_input(st, &st->bd[i], BGP_EVPN_BD_IN_MADE);
	}
	for (int t = 0; t < TENANTS; t++) {
		st->link[t].name = configs[config].l3[t];
		link_input(st, t, BGP_EVPN_LINK_IN_MADE);
	}
	bgpd_connects(st);
	while (goes_on(st, ZEBRA_READS) || goes_on(st, BGPD_READS))
		;
	hold(R_REST, at_rest(st));
	check_rest(st);
}

static void message_print(const struct msg *m)
{
	static const char *const what[] = {
		"",	    "VRF_ADD",	"VRF_DEL",    "VNI_ADD",    "VNI_DEL",
		"HOST_ADD", "HOST_DEL", "SUBNET_ADD", "SUBNET_DEL", "L3_ADD",
		"L3_DEL",   "DONE",	"SYNC",	      "ASK_ALL",    "ASK",
	};
	char text[ZAPI_EVPN_NAME_STRLEN];

	printf("    %s %s vrf %u id %u\n", what[m->what],
	       m->name ? zapi_evpn_name_str(&names[m->name], text, sizeof(text)) : "-", m->vrf,
	       m->id);
}

/* The state a broken rule was found from, and the step behind it (-1: on the way to rest) */
static void state_print(const struct state *st, int step)
{
	printf("  step %d, commits", step);
	for (int i = 0; i <= st->newest; i++)
		printf(" %u", st->commits[i]);
	printf(", zebra at %u, bgpd at %u, device %u, host %u, address %u, RED %u (bgpd %u), svis %u %u\n",
	       st->zebra_at, st->bgpd_at, st->device, st->host, st->address, st->red, st->bgpd_red,
	       st->svi[X], st->svi[Y]);
	for (int i = 0; i < BDS; i++)
		printf("  %c: zebra %u%s%s, bgpd %u bind %u%s host %u subnet %u pending %u\n",
		       i == X ? 'X' : 'Y', st->l2[i].name, st->l2[i].announced ? " announced" : "",
		       st->l2[i].subnet ? " subnet" : "", st->bd[i].name, st->bd[i].bind,
		       st->bd[i].dropped ? " dropped" : "", st->bd[i].host, st->bd[i].subnet,
		       st->bd[i].pending);
	for (int t = 0; t < TENANTS; t++)
		printf("  %s: zebra %u, bgpd %u bind %u published %u route %u pending %u\n",
		       t == RED ? "RED" : "BLUE", st->l3[t], st->link[t].name, st->link[t].bind,
		       st->link[t].published, st->route[t], st->link[t].pending);
	printf("  to zebra:\n");
	for (int i = 0; i < st->to_zebra.n; i++)
		message_print(&st->to_zebra.msgs[i]);
	printf("  to bgpd:\n");
	for (int i = 0; i < st->to_bgpd.n; i++)
		message_print(&st->to_bgpd.msgs[i]);
}

/* The states a run starts from: at rest, with every row of commits behind st's to come */
static void start_rows(const struct state *st)
{
	struct state next = *st;

	next.left = run->events - next.newest;
	svi_follows(&next);
	is_new(&next);
	next.svi_at = st->svi_at;
	if (!next.left)
		return;
	next.newest++;
	for (unsigned int c = 0; c < array_size(configs); c++) {
		if (c == st->commits[st->newest])
			continue;
		next.commits[next.newest] = c;
		start_rows(&next);
	}
}

/* The step k may wait for bgpd, which goes on alone. */
static bool waits(const struct state *st, int k)
{
	return st->to_bgpd.n && !st->left && k != BGPD_READS && k != BGPD_COMMITS;
}

/* Every state that is reached, up to the first broken rule. How many were at rest. */
static unsigned int search(bool print)
{
	unsigned int resting = 0;
	struct state from, to;

	memset(table, 0, run->places * sizeof(*table));
	memset(broken, 0, sizeof(broken));
	any_broken = false;
	n_states = 0;
	room_used = 0;
	longest = 0;
	for (unsigned int c = 0; c < array_size(configs) && !any_broken; c++) {
		start(&to, c);
		start_rows(&to);
	}
	if (any_broken) {
		if (print)
			state_print(&to, -1);
		return 0;
	}
	for (unsigned int s = 0; s < n_states; s++) {
		unpack(room + states[s], &from);
		resting += at_rest(&from);
		run_to_rest(&from);
		if (any_broken) {
			if (print)
				state_print(&from, -1);
			return resting;
		}
		for (int k = 0; k < GOES_ON + EVENT_KINDS; k++) {
			if (waits(&from, k))
				continue;
			to = from;
			if (!(k < GOES_ON ? goes_on(&to, k) : happens(&to, k - GOES_ON)))
				continue;
			check_always(&to);
			if (any_broken) {
				if (print)
					state_print(&from, k);
				return resting;
			}
			svi_follows(&to);
			commits_forget(&to);
			is_new(&to);
		}
	}
	return resting;
}

int main(int argc, char **argv)
{
	unsigned int resting;
	int failed = 0;

	if (argc > 1)
		run = &wide;
	names_make();
	table = XCALLOC(MTYPE_NAMES_WORLD, run->places * sizeof(*table));
	states = XCALLOC(MTYPE_NAMES_WORLD, (run->places / 2 + 1) * sizeof(*states));

	resting = search(true);
	printf("names, up to %u events: %u states, %u of them at rest, the longest stream has %u messages\n",
	       run->events, n_states, resting, longest);
	for (int r = 0; r < RULES; r++) {
		printf("names, %s: %s\n", rules[r], broken[r] ? "failed" : "OK");
		failed |= broken[r];
	}
	for (fault = NO_FAULT + 1; run == &usual && fault < FAULTS; fault++) {
		const char *by = "";

		search(false);
		for (int r = RULES - 1; r >= 0; r--)
			if (broken[r])
				by = rules[r];
		printf("  after %u states: %s\n", n_states, by);
		printf("names, planted, %s: %s\n", fault_names[fault],
		       any_broken ? "OK" : "failed");
		failed |= !any_broken;
	}
	XFREE(MTYPE_NAMES_WORLD, states);
	XFREE(MTYPE_NAMES_WORLD, table);
	XFREE(MTYPE_NAMES_WORLD, room);
	return failed;
}
