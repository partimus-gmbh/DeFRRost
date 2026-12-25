// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * zebra's declared EVPN instances (zebra/zebra_evpn_inst.c):
 * - the step of one instance: rows one by one, every cell (state by
 *   event) of an L2 and of an L3 key against the rules written out here,
 *   and every sequence of up to six events from both start states with
 *   the invariants checked after each step;
 * - the plan of a commit and the numbering: every pair of inventories of
 *   two L2 keys and one L3 key, with their Linux VRF changed or not, each
 *   old key live or not.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "darr.h"

#include "zebra/zebra_bd_tenant.h"
#include "zebra/zebra_evpn_inst.h"

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* The first violation of a group, to stderr; the group fails. */
static bool violated;

static void violation(const char *what, const char *detail, unsigned long long at)
{
	if (!violated)
		fprintf(stderr, "broken: %s (%s) at step %llu\n", what, detail, at);
	violated = true;
}

#define V1 100
#define V2 200

/* ------------------------------------------------------------------ */
/* states and events                                                  */
/* ------------------------------------------------------------------ */

static struct zevpn_inst_state st(bool on, bool declared, vni_t vni, const char *tenant,
				  enum zevpn_inst_binding binding)
{
	struct zevpn_inst_state s = { .domain_on = on, .declared = declared };

	if (declared) {
		s.vni = vni;
		strlcpy(s.tenant, tenant, sizeof(s.tenant));
		s.binding = binding;
	}
	return s;
}

static struct zevpn_inst_event ev_declare(vni_t vni, const char *tenant)
{
	struct zevpn_inst_event e = { .kind = ZEVPN_EV_DECLARE, .vni = vni };

	strlcpy(e.tenant, tenant, sizeof(e.tenant));
	return e;
}

static struct zevpn_inst_event ev(enum zevpn_inst_event_kind kind)
{
	return (struct zevpn_inst_event){ .kind = kind };
}

static struct zevpn_inst_event ev_domain(bool on)
{
	return (struct zevpn_inst_event){ .kind = ZEVPN_EV_DOMAIN, .on = on };
}

static struct zevpn_inst_event ev_bind(enum zevpn_inst_binding binding)
{
	return (struct zevpn_inst_event){ .kind = ZEVPN_EV_BIND, .binding = binding };
}

static bool state_eq(const struct zevpn_inst_state *a, const struct zevpn_inst_state *b)
{
	return a->domain_on == b->domain_on && a->declared == b->declared && a->vni == b->vni &&
	       !strcmp(a->tenant, b->tenant) && a->binding == b->binding;
}

static bool is_live(const struct zevpn_inst_state *s)
{
	return s->declared && s->domain_on && s->binding == ZEVPN_BIND_OK;
}

/*
 * The rules of the step, written out case by case: the expected state
 * into to, the expected actions returned.
 */
static unsigned int rules(const struct zevpn_inst_state *s, const struct zevpn_inst_event *e,
			  struct zevpn_inst_state *to)
{
	bool live = is_live(s);
	unsigned int acts = 0;

	*to = *s;
	switch (e->kind) {
	case ZEVPN_EV_DECLARE:
		if (s->declared && s->vni == e->vni && !strcmp(s->tenant, e->tenant))
			return 0;
		if (s->declared)
			acts = (live ? ZEVPN_ACT_WITHDRAW : 0) | ZEVPN_ACT_RETIRE;
		*to = st(s->domain_on, true, e->vni, e->tenant, ZEVPN_BIND_LOST_R1);
		return acts | ZEVPN_ACT_MAKE;
	case ZEVPN_EV_UNDECLARE:
		if (!s->declared)
			return 0;
		*to = st(s->domain_on, false, 0, "", ZEVPN_BIND_LOST_R1);
		return (live ? ZEVPN_ACT_WITHDRAW : 0) | ZEVPN_ACT_RETIRE;
	case ZEVPN_EV_DOMAIN:
		to->domain_on = e->on;
		break;
	case ZEVPN_EV_BIND:
		if (!s->declared)
			return 0;
		to->binding = e->binding;
		break;
	case ZEVPN_EV_REALIZE:
		return s->declared ? ZEVPN_ACT_REBIND : 0;
	case ZEVPN_EV_REPLAY:
		return live ? ZEVPN_ACT_ANNOUNCE : 0;
	}
	if (live && !is_live(to))
		return ZEVPN_ACT_WITHDRAW;
	if (!live && is_live(to))
		return ZEVPN_ACT_ANNOUNCE;
	return 0;
}

/* ------------------------------------------------------------------ */
/* the rows                                                           */
/* ------------------------------------------------------------------ */

static void row(const char *name, struct zevpn_inst_state from, struct zevpn_inst_event e,
		struct zevpn_inst_state to, unsigned int actions)
{
	struct zevpn_inst_step r = zevpn_inst_step(&from, &e);
	bool ok = state_eq(&r.state, &to) && r.actions == actions;

	if (!ok)
		fprintf(stderr, "%s: actions 0x%x, vni %u, tenant '%s', binding %d\n", name,
			r.actions, r.state.vni, r.state.tenant, r.state.binding);
	check(name, ok);
}

static void rows(void)
{
	const enum zevpn_inst_binding r1 = ZEVPN_BIND_LOST_R1, ok = ZEVPN_BIND_OK;
	const struct zevpn_inst_state absent_on = st(true, false, 0, "", r1);
	const struct zevpn_inst_state live_t = st(true, true, V1, "T", ok);

	row("step: a declare on an absent key makes", absent_on, ev_declare(V1, "T"),
	    st(true, true, V1, "T", r1), ZEVPN_ACT_MAKE);
	row("step: the same declare again does nothing", live_t, ev_declare(V1, "T"), live_t, 0);
	row("step: a new tenant withdraws a live key, retires and makes", live_t,
	    ev_declare(V1, "U"), st(true, true, V1, "U", r1),
	    ZEVPN_ACT_WITHDRAW | ZEVPN_ACT_RETIRE | ZEVPN_ACT_MAKE);
	row("step: a new VNI with the same tenant retires and makes", st(false, true, V1, "T", ok),
	    ev_declare(V2, "T"), st(false, true, V2, "T", r1), ZEVPN_ACT_RETIRE | ZEVPN_ACT_MAKE);
	row("step: a new VNI and a new tenant retire and make once", live_t, ev_declare(V2, ""),
	    st(true, true, V2, "", r1), ZEVPN_ACT_WITHDRAW | ZEVPN_ACT_RETIRE | ZEVPN_ACT_MAKE);
	row("step: an undeclare withdraws a live key and retires", live_t, ev(ZEVPN_EV_UNDECLARE),
	    absent_on, ZEVPN_ACT_WITHDRAW | ZEVPN_ACT_RETIRE);
	row("step: a realize rebinds and keeps the binding", live_t, ev(ZEVPN_EV_REALIZE), live_t,
	    ZEVPN_ACT_REBIND);
	row("step: the domain on with the key bound announces", st(false, true, V1, "T", ok),
	    ev_domain(true), live_t, ZEVPN_ACT_ANNOUNCE);
	row("step: a lost binding withdraws", live_t, ev_bind(ZEVPN_BIND_LOST_R2),
	    st(true, true, V1, "T", ZEVPN_BIND_LOST_R2), ZEVPN_ACT_WITHDRAW);
	row("step: a replay announces a live key", live_t, ev(ZEVPN_EV_REPLAY), live_t,
	    ZEVPN_ACT_ANNOUNCE);
	row("step: a replay of a key that is not live does nothing", st(true, true, V1, "T", r1),
	    ev(ZEVPN_EV_REPLAY), st(true, true, V1, "T", r1), 0);
	row("step: on an absent key the domain changes only its bit", absent_on, ev_domain(false),
	    st(false, false, 0, "", r1), 0);
	row("step: on an absent key a bind does nothing", absent_on, ev_bind(ok), absent_on, 0);
	row("step: an L3 key's new L3VNI retires and makes", st(true, true, V1, "", ok),
	    ev_declare(V2, ""), st(true, true, V2, "", r1),
	    ZEVPN_ACT_WITHDRAW | ZEVPN_ACT_RETIRE | ZEVPN_ACT_MAKE);
}

/* ------------------------------------------------------------------ */
/* every cell, every sequence                                         */
/* ------------------------------------------------------------------ */

/* The values of a kind: an L2 key has three tenants, an L3 key none. */
struct kind_values {
	const char *name;
	unsigned int n_tenants;
	unsigned int n_events;
	struct zevpn_inst_state states[64];
	unsigned int n_states;
	struct zevpn_inst_event events[16];
};

static const char *const tenants[] = { "", "T", "U" };
static const vni_t vnis[] = { V1, V2 };
static const enum zevpn_inst_binding bindings[] = { ZEVPN_BIND_LOST_R1, ZEVPN_BIND_LOST_R2,
						    ZEVPN_BIND_OK };

static void kind_values_init(struct kind_values *k, const char *name, unsigned int n_tenants)
{
	unsigned int d, v, t, b;

	memset(k, 0, sizeof(*k));
	k->name = name;
	k->n_tenants = n_tenants;
	for (d = 0; d < 2; d++) {
		k->states[k->n_states++] = st(d, false, 0, "", ZEVPN_BIND_LOST_R1);
		for (v = 0; v < array_size(vnis); v++)
			for (t = 0; t < n_tenants; t++)
				for (b = 0; b < array_size(bindings); b++)
					k->states[k->n_states++] = st(d, true, vnis[v], tenants[t],
								      bindings[b]);
	}
	for (v = 0; v < array_size(vnis); v++)
		for (t = 0; t < n_tenants; t++)
			k->events[k->n_events++] = ev_declare(vnis[v], tenants[t]);
	k->events[k->n_events++] = ev(ZEVPN_EV_UNDECLARE);
	k->events[k->n_events++] = ev_domain(true);
	k->events[k->n_events++] = ev_domain(false);
	for (b = 0; b < array_size(bindings); b++)
		k->events[k->n_events++] = ev_bind(bindings[b]);
	k->events[k->n_events++] = ev(ZEVPN_EV_REALIZE);
	k->events[k->n_events++] = ev(ZEVPN_EV_REPLAY);
}

static void cells(const struct kind_values *k, const char *name, unsigned int want)
{
	struct zevpn_inst_state to;
	struct zevpn_inst_step r;
	unsigned int s, e, acts, n = 0;

	violated = false;
	for (s = 0; s < k->n_states; s++)
		for (e = 0; e < k->n_events; e++) {
			r = zevpn_inst_step(&k->states[s], &k->events[e]);
			acts = rules(&k->states[s], &k->events[e], &to);
			if (r.actions != acts || !state_eq(&r.state, &to))
				violation("the step differs from the rules", k->name, n);
			n++;
		}
	printf("%s: %u states by %u events, %u in all\n", k->name, k->n_states, k->n_events, n);
	check(name, !violated && n == want);
}

/*
 * What the history of a sequence says, apart from the step: the last
 * declare after the last undeclare, the last domain event, the last bind
 * after the last make, the incarnation of a shadow counter, whether an
 * announce is open.
 */
struct shadow {
	bool declared;
	vni_t vni;
	char tenant[ZEVPN_INST_NAMSIZ];
	bool domain_on;
	enum zevpn_inst_binding binding;
	uint64_t counter;
	uint64_t incarnation;
	bool open;
};

static unsigned long long steps;

/* The invariants of one step from s with e to r; sh is updated. */
static void step_invariants(const char *kind, const struct zevpn_inst_state *s,
			    const struct zevpn_inst_event *e, const struct zevpn_inst_step *r,
			    struct shadow *sh)
{
	unsigned int a = r->actions;
	bool other_values = s->declared && (s->vni != e->vni || strcmp(s->tenant, e->tenant));
	bool make = e->kind == ZEVPN_EV_DECLARE &&
		    (!sh->declared || sh->vni != e->vni || strcmp(sh->tenant, e->tenant));
	struct zevpn_inst_state want;
	struct zsvc_bd_state bd = { .kind = ZSVC_BD_ABSENT };
	struct zsvc_bd_event bde;
	struct zsvc_bd_step bds;
	uint64_t before = sh->incarnation;

	/* the history */
	switch (e->kind) {
	case ZEVPN_EV_DECLARE:
		sh->declared = true;
		sh->vni = e->vni;
		strlcpy(sh->tenant, e->tenant, sizeof(sh->tenant));
		break;
	case ZEVPN_EV_UNDECLARE:
		sh->declared = false;
		break;
	case ZEVPN_EV_DOMAIN:
		sh->domain_on = e->on;
		break;
	case ZEVPN_EV_BIND:
		sh->binding = e->binding;
		break;
	case ZEVPN_EV_REALIZE:
	case ZEVPN_EV_REPLAY:
		break;
	}
	if (make) {
		sh->binding = ZEVPN_BIND_LOST_R1;
		sh->incarnation = ++sh->counter;
	}

	/* S1 */
	if (r->state.declared != sh->declared)
		violation("S1 declared exactly after a declare", kind, steps);
	/* S2 */
	if (!!(a & ZEVPN_ACT_MAKE) != make)
		violation("S2 a make exactly for a new key or other fixed values", kind, steps);
	if (e->kind == ZEVPN_EV_DECLARE && other_values &&
	    (a & (ZEVPN_ACT_RETIRE | ZEVPN_ACT_MAKE)) != (ZEVPN_ACT_RETIRE | ZEVPN_ACT_MAKE))
		violation("S2 other fixed values retire and make", kind, steps);
	if (make && sh->incarnation <= before)
		violation("S2 a make has a greater incarnation", kind, steps);
	/* S3 */
	if ((a & ZEVPN_ACT_ANNOUNCE) && e->kind != ZEVPN_EV_REPLAY) {
		if (sh->open)
			violation("S3 an announce while one is open", kind, steps);
		sh->open = true;
	}
	if (a & ZEVPN_ACT_WITHDRAW) {
		if (!sh->open)
			violation("S3 a withdraw without an announce", kind, steps);
		sh->open = false;
	}
	if ((a & ZEVPN_ACT_RETIRE) && sh->open)
		violation("S3 a retire leaves an announce open", kind, steps);
	if (sh->open != is_live(&r->state))
		violation("S3 an announce is open exactly while live", kind, steps);
	/* S4 */
	if ((a & ZEVPN_ACT_ANNOUNCE) && !is_live(&r->state))
		violation("S4 an announce of a key that is not live", kind, steps);
	/* S5 */
	if (e->kind == ZEVPN_EV_REALIZE &&
	    ((a & (ZEVPN_ACT_RETIRE | ZEVPN_ACT_MAKE)) || sh->incarnation != before))
		violation("S5 a realize retires or makes", kind, steps);
	/* S6 */
	want = st(sh->domain_on, sh->declared, sh->vni, sh->tenant, sh->binding);
	if (!state_eq(&r->state, &want))
		violation("S6 the state of the history", kind, steps);
	/* S7 */
	if (e->kind == ZEVPN_EV_REPLAY &&
	    (a != (is_live(s) ? ZEVPN_ACT_ANNOUNCE : 0) || !state_eq(&r->state, s)))
		violation("S7 a replay sends a live key only", kind, steps);
	/* S8 */
	if ((a & ZEVPN_ACT_MAKE) && (r->state.binding != ZEVPN_BIND_LOST_R1 || is_live(&r->state)))
		violation("S8 a make starts unbound", kind, steps);
	/* S9 */
	if (e->kind == ZEVPN_EV_DECLARE) {
		if (s->declared)
			bd = s->tenant[0] ? (struct zsvc_bd_state){ ZSVC_BD_TENANT, s->tenant }
					  : (struct zsvc_bd_state){ ZSVC_BD_L2, NULL };
		bde.kind = ZSVC_BD_EV_APPLY;
		bde.tenant = e->tenant[0] ? e->tenant : NULL;
		bds = zsvc_bd_tenant_step(bd, bde);
		if (!!(a & ZEVPN_ACT_RETIRE) !=
		    ((bds.actions & ZSVC_BD_RETIRE) || (s->declared && s->vni != e->vni)))
			violation("S9 a retire exactly as the tenant step or the VNI asks", kind,
				  steps);
	}
	/* S10 */
	if (((a & ZEVPN_ACT_RETIRE) && !s->declared) ||
	    ((a & ZEVPN_ACT_MAKE) && !(a & ZEVPN_ACT_RETIRE) && s->declared))
		violation("S10 one retire and one make, of the key there is", kind, steps);
	/* S11 */
	if (!s->declared && e->kind != ZEVPN_EV_DECLARE) {
		want = *s;
		if (e->kind == ZEVPN_EV_DOMAIN)
			want.domain_on = e->on;
		if (a || !state_eq(&r->state, &want))
			violation("S11 on an absent key only a declare acts", kind, steps);
	}
}

static void walk(const struct kind_values *k, const struct zevpn_inst_state *s,
		 const struct shadow *sh, unsigned int depth)
{
	struct zevpn_inst_step r;
	struct shadow next;
	unsigned int e;

	if (!depth)
		return;
	for (e = 0; e < k->n_events; e++) {
		next = *sh;
		r = zevpn_inst_step(s, &k->events[e]);
		step_invariants(k->name, s, &k->events[e], &r, &next);
		steps++;
		walk(k, &r.state, &next, depth - 1);
	}
}

static void sequences(const struct kind_values *k, const char *name, unsigned long long want)
{
	struct zevpn_inst_state start;
	struct shadow sh;
	unsigned int d;

	violated = false;
	steps = 0;
	for (d = 0; d < 2; d++) {
		start = st(d, false, 0, "", ZEVPN_BIND_LOST_R1);
		memset(&sh, 0, sizeof(sh));
		sh.domain_on = d;
		walk(k, &start, &sh, 6);
	}
	printf("%s: %llu steps\n", k->name, steps);
	check(name, !violated && steps == want);
}

/* ------------------------------------------------------------------ */
/* the plan and the numbering                                         */
/* ------------------------------------------------------------------ */

/* An L2 key's values: absent, or a VNI and a tenant. */
struct l2_value {
	bool present;
	vni_t vni;
	const char *tenant;
};

static const struct l2_value l2_values[] = {
	{ false, 0, "" }, { true, V1, "" }, { true, V1, "T" }, { true, V2, "" }, { true, V2, "T" },
};

static const vni_t l3_values[] = { 0, V1, V2 };

static struct zevpn_inst_key key_of(enum zevpn_inst_kind kind, const char *entry)
{
	struct zevpn_inst_key k = { .kind = kind };

	strlcpy(k.domain, "dc", sizeof(k.domain));
	strlcpy(k.entry, entry, sizeof(k.entry));
	return k;
}

static struct zevpn_inst_entry entry_of(struct zevpn_inst_key key, vni_t vni, const char *tenant,
					const char *linux_vrf, uint64_t incarnation)
{
	struct zevpn_inst_entry e = { .key = key, .vni = vni, .incarnation = incarnation };

	strlcpy(e.tenant, tenant, sizeof(e.tenant));
	strlcpy(e.linux_vrf, linux_vrf, sizeof(e.linux_vrf));
	return e;
}

/* The Linux VRF of a tenant: T's is T, or T2 after its change, none without a tenant. */
static const char *linux_of(const char *tenant, bool changed)
{
	if (!tenant[0])
		return "";
	return changed ? "T2" : "T";
}

/* The entry of key in inv (n entries), NULL if none. */
static const struct zevpn_inst_entry *find(const struct zevpn_inst_entry *inv, unsigned int n,
					   const struct zevpn_inst_key *key)
{
	unsigned int i;

	for (i = 0; i < n; i++)
		if (!zevpn_inst_key_cmp(&inv[i].key, key))
			return &inv[i];
	return NULL;
}

static bool values_are(const struct zevpn_inst_action *a, const struct zevpn_inst_entry *e)
{
	return e && a->vni == e->vni && !strcmp(a->tenant, e->tenant) &&
	       !strcmp(a->linux_vrf, e->linux_vrf);
}

/* Whether two entries of inv (n) hold one VNI: validation refuses it. */
static bool shares_vni(const struct zevpn_inst_entry *inv, unsigned int n)
{
	unsigned int i, j;

	for (i = 0; i < n; i++)
		for (j = i + 1; j < n; j++)
			if (inv[i].vni == inv[j].vni)
				return true;
	return false;
}

struct plan_result {
	bool q1, q2, q3, q4, q5, q6, q6_empty, q7;
};

/* Q1, Q2: the order of the phases, over all keys and per VNI number. */
static void plan_order(const struct zevpn_inst_action *acts, struct plan_result *res)
{
	unsigned int i, j, n = darr_len(acts);
	bool ends;

	for (i = 0; i < n; i++)
		for (j = i + 1; j < n; j++) {
			ends = acts[j].kind == ZEVPN_ACT_WITHDRAW ||
			       acts[j].kind == ZEVPN_ACT_RETIRE;
			if (!ends)
				continue;
			if (acts[i].kind == ZEVPN_ACT_MAKE || acts[i].kind == ZEVPN_ACT_REBIND)
				res->q1 = false;
			if (acts[i].kind == ZEVPN_ACT_MAKE && acts[i].vni == acts[j].vni)
				res->q2 = false;
		}
}

/* Q3, Q5: each key's actions against the step for the key's events. */
static void plan_per_key(const struct zevpn_inst_entry *before, unsigned int nb,
			 const struct zevpn_inst_realized *realized,
			 const struct zevpn_inst_entry *after, unsigned int na,
			 const struct zevpn_inst_action *acts, const struct zevpn_inst_key *keys,
			 unsigned int nk, struct plan_result *res)
{
	const struct zevpn_inst_entry *o, *n;
	struct zevpn_inst_state s;
	struct zevpn_inst_event e;
	struct zevpn_inst_step r;
	unsigned int k, i, got, want;
	bool has_event;

	for (k = 0; k < nk; k++) {
		o = find(before, nb, &keys[k]);
		n = find(after, na, &keys[k]);
		s = (struct zevpn_inst_state){};
		if (o) {
			s = st(realized[o - before].domain_on, true, o->vni, o->tenant,
			       realized[o - before].binding);
		}
		/* the events of the difference, from the rules of the plan */
		has_event = true;
		if (n && (!o || o->vni != n->vni || strcmp(o->tenant, n->tenant)))
			e = ev_declare(n->vni, n->tenant);
		else if (o && !n)
			e = ev(ZEVPN_EV_UNDECLARE);
		else if (o && n && strcmp(o->linux_vrf, n->linux_vrf))
			e = ev(ZEVPN_EV_REALIZE);
		else
			has_event = false;
		want = 0;
		if (has_event) {
			r = zevpn_inst_step(&s, &e);
			want = r.actions;
		}
		got = 0;
		for (i = 0; i < darr_len(acts); i++) {
			if (zevpn_inst_key_cmp(&acts[i].key, &keys[k]))
				continue;
			if (got & acts[i].kind)
				res->q3 = false;
			got |= acts[i].kind;
			if ((acts[i].kind == ZEVPN_ACT_WITHDRAW || acts[i].kind == ZEVPN_ACT_RETIRE)
				    ? !values_are(&acts[i], o)
				    : !values_are(&acts[i], n))
				res->q3 = false;
		}
		if (got != want)
			res->q3 = false;
		if ((got & ZEVPN_ACT_ANNOUNCE) ||
		    ((got & ZEVPN_ACT_REBIND) && (got & ZEVPN_ACT_MAKE)))
			res->q5 = false;
	}
}

/* Q6: the numbering of after from before with the actions, from counter. */
static void plan_numbering(const struct zevpn_inst_entry *before, unsigned int nb,
			   struct zevpn_inst_entry *after, unsigned int na,
			   const struct zevpn_inst_action *acts, struct plan_result *res)
{
	const uint64_t start = 1000;
	uint64_t counter = start, next = start;
	const struct zevpn_inst_entry *o, *n;
	unsigned int i, j;
	bool made;

	zevpn_inventory_number(before, nb, after, na, acts, darr_len(acts), &counter);
	for (i = 0; i < darr_len(acts); i++) {
		if (acts[i].kind != ZEVPN_ACT_MAKE)
			continue;
		n = find(after, na, &acts[i].key);
		if (!n || n->incarnation != next++)
			res->q6 = false;
	}
	if (counter != next)
		res->q6 = false;
	for (i = 0; i < na; i++) {
		made = false;
		for (j = 0; j < darr_len(acts); j++)
			if (acts[j].kind == ZEVPN_ACT_MAKE &&
			    !zevpn_inst_key_cmp(&acts[j].key, &after[i].key))
				made = true;
		o = find(before, nb, &after[i].key);
		if (!after[i].incarnation ||
		    (!made && (!o || o->incarnation != after[i].incarnation)))
			res->q6 = false;
	}
}

/*
 * Q6 across an empty inventory: before to nothing and back to after. The
 * counter is kept, no value of before comes again.
 */
static void plan_empty_and_back(const struct zevpn_inst_entry *before, unsigned int nb,
				struct zevpn_inst_entry *after, unsigned int na,
				struct plan_result *res)
{
	struct zevpn_inst_action *acts = NULL;
	uint64_t counter = 1000;
	unsigned int i, j;

	zevpn_commit_plan(before, nb, NULL, NULL, 0, &acts);
	zevpn_inventory_number(before, nb, NULL, 0, acts, darr_len(acts), &counter);
	if (counter != 1000)
		res->q6_empty = false;
	darr_reset(acts);
	zevpn_commit_plan(NULL, 0, NULL, after, na, &acts);
	zevpn_inventory_number(NULL, 0, after, na, acts, darr_len(acts), &counter);
	if (counter != 1000 + na)
		res->q6_empty = false;
	for (i = 0; i < na; i++) {
		if (after[i].incarnation < 1000)
			res->q6_empty = false;
		for (j = 0; j < nb; j++)
			if (after[i].incarnation == before[j].incarnation)
				res->q6_empty = false;
	}
	darr_free(acts);
}

/*
 * One old key: absent (0), or value (i + 1) / 2 of its kind, live when i
 * is even. Live is the domain on with the binding ok, not live the form
 * production plans with, the domain off with the binding lost.
 */
static void old_key(unsigned int i, unsigned int *value, struct zevpn_inst_realized *realized)
{
	bool live = i && !(i % 2);

	*value = (i + 1) / 2;
	*realized = (struct zevpn_inst_realized){ live, live ? ZEVPN_BIND_OK : ZEVPN_BIND_LOST_R1 };
}

/*
 * Case c of the plan: per L2 key 9 old by 5 new forms, the L3 key 5 old by
 * 3 new, T's Linux VRF changed or not.
 */
static void plan_case_of(unsigned int c, const struct zevpn_inst_key *keys,
			 struct zevpn_inst_entry *before, struct zevpn_inst_realized *realized,
			 unsigned int *nb, struct zevpn_inst_entry *after, unsigned int *na)
{
	unsigned int ch = c % 2, k, value, olds[3], news[3];
	struct zevpn_inst_realized r;
	const struct l2_value *v;

	c /= 2;
	olds[2] = c % 5;
	c /= 5;
	news[2] = c % 3;
	c /= 3;
	for (k = 0; k < 2; k++) {
		olds[k] = c % 9;
		c /= 9;
		news[k] = c % 5;
		c /= 5;
	}
	*nb = *na = 0;
	for (k = 0; k < 2; k++) {
		old_key(olds[k], &value, &r);
		if (value) {
			v = &l2_values[value];
			realized[*nb] = r;
			before[(*nb)++] = entry_of(keys[k], v->vni, v->tenant,
						   linux_of(v->tenant, false), 1 + k);
		}
		if (news[k]) {
			v = &l2_values[news[k]];
			after[(*na)++] = entry_of(keys[k], v->vni, v->tenant,
						  linux_of(v->tenant, ch), 0);
		}
	}
	old_key(olds[2], &value, &r);
	if (value) {
		realized[*nb] = r;
		before[(*nb)++] = entry_of(keys[2], l3_values[value], "", "T", 3);
	}
	if (news[2])
		after[(*na)++] = entry_of(keys[2], l3_values[news[2]], "", ch ? "T2" : "T", 0);
}

static void plan_cases(void)
{
	const struct zevpn_inst_key keys[] = {
		key_of(ZEVPN_INST_L2, "bdA"),
		key_of(ZEVPN_INST_L2, "bdB"),
		key_of(ZEVPN_INST_L3, "T"),
	};
	const unsigned int n_cases = 45 * 45 * 15 * 2;
	struct zevpn_inst_entry before[3], after[3], saved_b[3], saved_a[3];
	const struct zevpn_inst_entry *e;
	struct zevpn_inst_realized realized[3];
	struct zevpn_inst_action *acts = NULL, *again = NULL;
	struct plan_result res = { true, true, true, true, true, true, true, true };
	unsigned int c, i, nb, na, cases = 0, refused = 0;

	for (c = 0; c < n_cases; c++) {
		plan_case_of(c, keys, before, realized, &nb, after, &na);
		cases++;
		if (shares_vni(before, nb) || shares_vni(after, na))
			refused++;

		darr_reset(acts);
		zevpn_commit_plan(before, nb, realized, after, na, &acts);
		plan_order(acts, &res);
		plan_per_key(before, nb, realized, after, na, acts, keys, 3, &res);

		/* Q4 */
		darr_reset(again);
		zevpn_commit_plan(before, nb, realized, before, nb, &again);
		zevpn_commit_plan(after, na, NULL, after, na, &again);
		if (darr_len(again))
			res.q4 = false;

		/* Q7: the actions against copies, the inventories overwritten */
		memcpy(saved_b, before, sizeof(before));
		memcpy(saved_a, after, sizeof(after));
		memset(before, 0xa5, sizeof(before));
		memset(after, 0x5a, sizeof(after));
		for (i = 0; i < darr_len(acts); i++) {
			if (acts[i].kind == ZEVPN_ACT_WITHDRAW || acts[i].kind == ZEVPN_ACT_RETIRE)
				e = find(saved_b, nb, &acts[i].key);
			else
				e = find(saved_a, na, &acts[i].key);
			if (!values_are(&acts[i], e))
				res.q7 = false;
		}
		memcpy(before, saved_b, sizeof(before));
		memcpy(after, saved_a, sizeof(after));

		plan_numbering(before, nb, after, na, acts, &res);
		plan_empty_and_back(before, nb, after, na, &res);
	}
	darr_free(acts);
	darr_free(again);

	check("plan: every withdraw and retire before every make and rebind", res.q1);
	check("plan: per VNI, every withdraw and retire of it before every make of it", res.q2);
	check("plan: each key's actions are the step's for the key's events", res.q3);
	check("plan: from an inventory to itself, nothing", res.q4);
	check("plan: no announce, and no rebind beside a make", res.q5);
	check("plan: each made key the next counter value, every other key its value", res.q6);
	check("plan: the counter across an empty inventory and back", res.q6_empty);
	check("plan: the actions read the same after both inventories are overwritten", res.q7);
	printf("plan: %u cases, %u of them with two keys of one VNI\n", cases, refused);
	check("plan: every case, those with two keys of one VNI among them", cases == 60750);
}

/* Two named plans, read as a commit does them. */
static void plan_rows(void)
{
	const struct zevpn_inst_key bd = key_of(ZEVPN_INST_L2, "RED");
	const struct zevpn_inst_key red = key_of(ZEVPN_INST_L3, "RED");
	struct zevpn_inst_entry before[2], after[2];
	struct zevpn_inst_action *acts = NULL;
	uint64_t counter = 10;
	bool ok;

	/* VNI 100 moves from the vpls RED to the vrf entry RED */
	before[0] = entry_of(bd, V1, "", "", 4);
	after[0] = entry_of(red, V1, "", "RED", 0);
	zevpn_commit_plan(before, 1, NULL, after, 1, &acts);
	ok = darr_len(acts) == 2 && acts[0].kind == ZEVPN_ACT_RETIRE &&
	     !zevpn_inst_key_cmp(&acts[0].key, &bd) && acts[1].kind == ZEVPN_ACT_MAKE &&
	     !zevpn_inst_key_cmp(&acts[1].key, &red) && acts[1].vni == V1;
	zevpn_inventory_number(before, 1, after, 1, acts, darr_len(acts), &counter);
	check("plan: a VNI moved from a vpls to a vrf entry retires before it makes",
	      ok && after[0].incarnation == 10 && counter == 11);

	/* the tenant's Linux VRF changes under a vpls and the vrf entry */
	darr_reset(acts);
	before[0] = entry_of(bd, V1, "T", "T", 4);
	before[1] = entry_of(red, V2, "", "T", 5);
	after[0] = entry_of(bd, V1, "T", "T2", 0);
	after[1] = entry_of(red, V2, "", "T2", 0);
	zevpn_commit_plan(before, 2, NULL, after, 2, &acts);
	ok = darr_len(acts) == 2 && acts[0].kind == ZEVPN_ACT_REBIND &&
	     acts[1].kind == ZEVPN_ACT_REBIND && !strcmp(acts[0].linux_vrf, "T2");
	zevpn_inventory_number(before, 2, after, 2, acts, darr_len(acts), &counter);
	check("plan: a Linux VRF change rebinds, the incarnations stay",
	      ok && after[0].incarnation == 4 && after[1].incarnation == 5 && counter == 11);
	darr_free(acts);
}

int main(int argc, char **argv)
{
	struct kind_values l2, l3;

	kind_values_init(&l2, "L2", 3);
	kind_values_init(&l3, "L3", 1);

	rows();
	cells(&l2, "step: every cell of an L2 key", 532);
	cells(&l3, "step: every cell of an L3 key", 140);
	sequences(&l2, "step: every sequence of up to six events of an L2 key", 16217460ULL);
	sequences(&l3, "step: every sequence of up to six events of an L3 key", 2222220ULL);
	plan_rows();
	plan_cases();

	printf("end.\n");
	return failed;
}
