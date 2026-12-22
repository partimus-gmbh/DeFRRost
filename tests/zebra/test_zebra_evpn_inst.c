// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * zebra's declared EVPN instances (zebra/zebra_evpn_inst.c):
 * - the step of one instance: rows one by one, every cell (state by
 *   event) of an L2 and of an L3 key against the rules written out here,
 *   and every sequence of up to six events from both start states with
 *   the invariants checked after each step;
 * - the plan of a commit and the numbering: every pair of inventories of
 *   two L2 keys and one L3 key, with their Linux VRF changed or not, each
 *   old key live or not;
 * - the binding of the L3 instances: every world of two vrf entries, two
 *   VRFs and the mode, every event and every sequence of two in it, and
 *   every world to every other in one run, against what the worlds alone
 *   say.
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

/* ------------------------------------------------------------------ */
/* the binding of the L3 instances                                    */
/* ------------------------------------------------------------------ */

/*
 * A world is a declaration, the VRFs A and B and whether the mode is
 * stated:
 * - declaration 0 has no domain; 1 + 13 * k + inv has the inventory inv
 *   over the underlay U (k 0), U with the transport off (1) or A (2);
 * - U is a VRF of its own that is always usable.
 */
#define N_INVS	      13
#define N_DECLS	      (1 + 3 * N_INVS)
#define N_VRF_PAIRS   37
#define N_WORLDS      (N_DECLS * N_VRF_PAIRS * 2)
#define N_VRF_CHANGES 348

/* the two keys of an inventory: absent, or an L3VNI and the VRF named (0: A, 1: B) */
struct inv_key {
	bool there;
	vni_t vni;
	int name;
};

static struct inv_key invs[N_INVS][2];

/* what can be of a VRF's name */
enum vrf_kind {
	NO_VRF,
	NOT_ACTIVE,
	/* active, its id leads to another object */
	NOT_FOUND,
	USABLE,
};

struct vrf_state {
	enum vrf_kind kind;
	/* USABLE: one of two objects under one of two ids */
	int object;
	uint32_t id;
};

static struct vrf_state vrf_pairs[N_VRF_PAIRS][2];

/* objects of the VRFs: only their addresses count */
static const char objects[5];
#define OBJECT_U     (&objects[2])
#define OBJECT_OTHER (&objects[3])
#define ID_U	     9

struct world {
	int decl;
	int vrfs;
	bool mode;
};

static struct world world_of(int i)
{
	return (struct world){ i / (N_VRF_PAIRS * 2), i / 2 % N_VRF_PAIRS, i % 2 };
}

static bool vrf_state_same(const struct vrf_state *a, const struct vrf_state *b)
{
	return a->kind == b->kind &&
	       (a->kind != USABLE || (a->object == b->object && a->id == b->id));
}

static void worlds_init(void)
{
	static const struct vrf_state states[] = {
		{ NO_VRF },	  { NOT_ACTIVE },   { NOT_FOUND },    { USABLE, 0, 0 },
		{ USABLE, 0, 1 }, { USABLE, 1, 0 }, { USABLE, 1, 1 },
	};
	const struct vrf_state *a, *b;
	unsigned int i, j, n = 0;

	for (i = 0; i < 5; i++)
		for (j = 0; j < 5; j++) {
			struct inv_key x = {}, y = {};

			if (i)
				x = (struct inv_key){ true, i > 2 ? V2 : V1, (i - 1) % 2 };
			if (j)
				y = (struct inv_key){ true, j > 2 ? V2 : V1, (j - 1) % 2 };
			/* a commit refuses two entries with one L3VNI or one Linux VRF */
			if (i && j && (x.vni == y.vni || x.name == y.name))
				continue;
			assert(n < N_INVS);
			invs[n][0] = x;
			invs[n++][1] = y;
		}
	assert(n == N_INVS);
	n = 0;
	for (i = 0; i < array_size(states); i++)
		for (j = 0; j < array_size(states); j++) {
			a = &states[i];
			b = &states[j];
			if (a->kind == USABLE && b->kind == USABLE &&
			    (a->object == b->object || a->id == b->id))
				continue;
			assert(n < N_VRF_PAIRS);
			vrf_pairs[n][0] = *a;
			vrf_pairs[n++][1] = *b;
		}
	assert(n == N_VRF_PAIRS);
}

/* what the world says, worked out here from the world alone */

static struct zevpn_vrf_ref ref_of(int name, int vrfs)
{
	const struct vrf_state *s = &vrf_pairs[vrfs][name];

	if (s->kind != USABLE)
		return (struct zevpn_vrf_ref){};
	return (struct zevpn_vrf_ref){ &objects[s->object], s->id };
}

static struct zevpn_vrf_ref asked_in(const struct world *w)
{
	if (!w->mode || !w->decl)
		return (struct zevpn_vrf_ref){};
	if ((w->decl - 1) / N_INVS == 2)
		return ref_of(0, w->vrfs);
	return (struct zevpn_vrf_ref){ OBJECT_U, ID_U };
}

static bool transport_in(const struct world *w)
{
	return w->decl && (w->decl - 1) / N_INVS != 1;
}

/* the key k as declared, and as applied */
static struct inv_key declared_in(const struct world *w, int k)
{
	return w->decl ? invs[(w->decl - 1) % N_INVS][k] : (struct inv_key){};
}

static struct inv_key applied_in(const struct world *w, int k)
{
	return w->mode ? declared_in(w, k) : (struct inv_key){};
}

static struct zevpn_vrf_ref bound_in(const struct world *w, int k)
{
	struct inv_key key = applied_in(w, k);

	if (!key.there || !asked_in(w).object || !transport_in(w))
		return (struct zevpn_vrf_ref){};
	return ref_of(key.name, w->vrfs);
}

static bool ref_eq(struct zevpn_vrf_ref a, struct zevpn_vrf_ref b)
{
	return a.object == b.object && (!a.object || a.id == b.id);
}

/* a commit refuses an underlay beside the default VRF that has an L3VNI of its own */
static bool world_refused(const struct world *w)
{
	int k;

	if (!w->decl || (w->decl - 1) / N_INVS != 2)
		return false;
	for (k = 0; k < 2; k++)
		if (declared_in(w, k).there && !declared_in(w, k).name)
			return true;
	return false;
}

/*
 * zebra as the program drives it: the stored inventory with its
 * incarnations, the set of the last run and the selection it left.
 */
struct zstate {
	/* the incarnation of each key as stored, 0 for none */
	uint64_t stored[2];
	uint64_t counter;
	struct zevpn_l3_elem set[2];
	unsigned int n_set;
	struct zevpn_vrf_ref held;
};

static const struct zevpn_inst_key l3_keys[2] = {
	{ ZEVPN_INST_L3, "dc", "one" },
	{ ZEVPN_INST_L3, "dc", "two" },
};
static const char *const vrf_names[2] = { "A", "B" };

/* the entries of a declaration, in the order that is not the keys' */
static unsigned int entries_of(const struct world *w, const uint64_t incarnations[2],
			       struct zevpn_inst_entry entries[2])
{
	unsigned int n = 0;
	struct inv_key key;
	int k;

	for (k = 1; k >= 0; k--) {
		key = declared_in(w, k);
		if (!key.there)
			continue;
		entries[n] = entry_of(l3_keys[k], key.vni, "", vrf_names[key.name],
				      incarnations ? incarnations[k] : 0);
		n++;
	}
	return n;
}

/* The commit of to's declaration after from's, by the production numbering. */
static void number(const struct world *from, const struct world *to, struct zstate *z)
{
	struct zevpn_inst_entry before[2], after[2];
	struct zevpn_inst_action *acts = NULL;
	unsigned int n_before, n_after, i;

	n_before = entries_of(from, z->stored, before);
	n_after = entries_of(to, NULL, after);
	zevpn_commit_plan(before, n_before, NULL, after, n_after, &acts);
	zevpn_inventory_number(before, n_before, after, n_after, acts, darr_len(acts), &z->counter);
	darr_free(acts);
	z->stored[0] = z->stored[1] = 0;
	for (i = 0; i < n_after; i++)
		z->stored[zevpn_inst_key_cmp(&after[i].key, &l3_keys[0]) ? 1 : 0] =
			after[i].incarnation;
}

/* The numbering depends on the declarations alone: each path of two commits once. */
struct numbered {
	uint64_t stored[2];
	uint64_t counter;
};

static struct numbered numbered1[N_DECLS];
static struct numbered numbered2[N_DECLS][N_DECLS];
static struct numbered numbered3[N_DECLS][N_DECLS][N_DECLS];

static struct numbered number_after(const struct numbered *n, int from, int to)
{
	struct zstate z = { .stored = { n->stored[0], n->stored[1] }, .counter = n->counter };
	struct world a = { .decl = from }, b = { .decl = to };

	number(&a, &b, &z);
	return (struct numbered){ { z.stored[0], z.stored[1] }, z.counter };
}

static void numbered_init(void)
{
	static const struct numbered none = { .counter = 1 };
	int a, b, c;

	for (a = 0; a < N_DECLS; a++) {
		numbered1[a] = number_after(&none, 0, a);
		for (b = 0; b < N_DECLS; b++) {
			numbered2[a][b] = number_after(&numbered1[a], a, b);
			for (c = 0; c < N_DECLS; c++)
				numbered3[a][b][c] = number_after(&numbered2[a][b], b, c);
		}
	}
}

static void facts_of(int vrfs, struct zevpn_vrf_facts facts[2], unsigned int *n)
{
	const struct vrf_state *s;
	int name;

	*n = 0;
	for (name = 0; name < 2; name++) {
		s = &vrf_pairs[vrfs][name];
		if (s->kind == NO_VRF)
			continue;
		memset(&facts[*n], 0, sizeof(facts[*n]));
		strlcpy(facts[*n].name, vrf_names[name], sizeof(facts[*n].name));
		facts[*n].ref.object = s->kind == USABLE ? &objects[s->object] : OBJECT_OTHER;
		facts[*n].ref.id = s->id;
		facts[*n].known = true;
		facts[*n].active = s->kind != NOT_ACTIVE;
		facts[*n].found_by_id = s->kind == USABLE;
		(*n)++;
	}
}

/* one expected action */
struct due {
	enum zevpn_l3_action_kind kind;
	int key;
	vni_t vni;
	struct zevpn_vrf_ref vrf, selection;
};

/* What a run from w0 to w1 must do, by the two worlds alone. */
static unsigned int due_actions(const struct world *w0, const struct world *w1, struct due due[8])
{
	struct zevpn_vrf_ref sel0 = asked_in(w0), sel1 = asked_in(w1), none = {};
	struct zevpn_vrf_ref b0[2], b1[2];
	struct inv_key a0[2], a1[2];
	bool same[2], rebound[2];
	unsigned int n = 0;
	int k;

	for (k = 0; k < 2; k++) {
		a0[k] = applied_in(w0, k);
		a1[k] = applied_in(w1, k);
		b0[k] = bound_in(w0, k);
		b1[k] = bound_in(w1, k);
		same[k] = a0[k].there && a1[k].there && a0[k].vni == a1[k].vni;
		rebound[k] = !same[k] || !ref_eq(b0[k], b1[k]) ||
			     (b0[k].object && !ref_eq(sel0, sel1));
	}
	for (k = 0; k < 2; k++)
		if (b0[k].object && rebound[k])
			due[n++] = (struct due){ ZEVPN_L3_LOSS, k, a0[k].vni, b0[k], sel0 };
	for (k = 0; k < 2; k++)
		if (a0[k].there && !same[k])
			due[n++] = (struct due){ ZEVPN_L3_RETIRE, k, a0[k].vni, none, none };
	for (k = 0; k < 2; k++)
		if (a1[k].there && !same[k])
			due[n++] = (struct due){ ZEVPN_L3_MAKE, k, a1[k].vni, none, none };
	for (k = 0; k < 2; k++)
		if (b1[k].object && rebound[k])
			due[n++] = (struct due){ ZEVPN_L3_GAIN, k, a1[k].vni, b1[k], sel1 };
	return n;
}

/* The set and the selection against the last world, and the elements against the set before. */
static const char *set_wrong(const struct zevpn_l3_plan *plan, const struct zstate *before,
			     const struct world *w0, const struct world *w1,
			     const uint64_t stored[2])
{
	struct zevpn_vrf_ref sel = asked_in(w1), vrf;
	const struct zevpn_l3_elem *e;
	struct inv_key key, old;
	unsigned int n = 0, m = 0;
	int k;

	for (k = 0; k < 2; k++) {
		key = applied_in(w1, k);
		old = applied_in(w0, k);
		if (key.there) {
			if (n >= darr_len(plan->after))
				return "an element is missing";
			e = &plan->after[n++];
			vrf = bound_in(w1, k);
			if (zevpn_inst_key_cmp(&e->entry.key, &l3_keys[k]) ||
			    e->entry.vni != key.vni ||
			    strcmp(e->entry.linux_vrf, vrf_names[key.name]) ||
			    e->entry.incarnation != stored[k] || !stored[k])
				return "an element has not its entry's values";
			if (!ref_eq(e->vrf, vrf) || zevpn_l3_live(e) != !!vrf.object)
				return "an element is bound to another VRF than it should be";
			if (!ref_eq(e->selection, vrf.object ? sel : (struct zevpn_vrf_ref){}))
				return "an element is bound under another selection";
			/* another instance exactly when the key is new or has another L3VNI */
			if (old.there && (before->set[m].entry.incarnation ==
					  e->entry.incarnation) != (old.vni == key.vni))
				return "an incarnation";
		}
		if (old.there)
			m++;
	}
	if (n != darr_len(plan->after))
		return "an element too many";
	if (n == 2 && plan->after[0].vrf.object && plan->after[1].vrf.object &&
	    (plan->after[0].vrf.object == plan->after[1].vrf.object ||
	     plan->after[0].vrf.id == plan->after[1].vrf.id))
		return "two instances are bound to one VRF";
	return NULL;
}

static const char *actions_wrong(const struct zevpn_l3_plan *plan, const struct world *w0,
				 const struct world *w1)
{
	struct zevpn_vrf_ref sel0 = asked_in(w0), sel1 = asked_in(w1);
	unsigned int selection = 0, i, n;
	struct due due[8];

	if (!ref_eq(sel0, sel1))
		selection = (sel0.object ? ZEVPN_SELECTION_OFF : 0) |
			    (sel1.object ? ZEVPN_SELECTION_ON : 0);
	if (plan->selection != selection)
		return "what happens to the selection";
	n = due_actions(w0, w1, due);
	if (n != darr_len(plan->actions))
		return "the number of actions";
	for (i = 0; i < n; i++)
		if (plan->actions[i].kind != due[i].kind ||
		    zevpn_inst_key_cmp(&plan->actions[i].key, &l3_keys[due[i].key]) ||
		    plan->actions[i].vni != due[i].vni ||
		    !ref_eq(plan->actions[i].vrf, due[i].vrf) ||
		    !ref_eq(plan->actions[i].selection, due[i].selection))
			return "an action or its place";
	return NULL;
}

/* One run of z from the world w0 to w1, whose stored inventory is numbered. */
static void run(struct zstate *z, const struct world *w0, const struct world *w1,
		const struct numbered *numbered, unsigned long long at)
{
	struct zevpn_inst_entry entries[2];
	struct zevpn_vrf_facts facts[2];
	struct zevpn_l3_world world = { .entries = entries, .vrfs = facts, .held = z->held };
	struct zevpn_l3_plan plan;
	const char *wrong;
	unsigned int i;

	if (w1->mode)
		world.n_entries = entries_of(w1, numbered->stored, entries);
	facts_of(w1->vrfs, facts, &world.n_vrfs);
	world.asked = asked_in(w1);
	world.transport = transport_in(w1);
	zevpn_l3_plan(z->set, z->n_set, &world, &plan);
	wrong = actions_wrong(&plan, w0, w1);
	if (!wrong)
		wrong = set_wrong(&plan, z, w0, w1, numbered->stored);
	if (wrong)
		violation("binding of the L3 instances", wrong, at);
	z->n_set = MIN(darr_len(plan.after), array_size(z->set));
	for (i = 0; i < z->n_set; i++)
		z->set[i] = plan.after[i];
	z->held = world.asked;
	zevpn_l3_plan_free(&plan);
}

/* the world after event e of w, false for no event of w */
#define N_EVENTS (N_DECLS + N_VRF_PAIRS + 1)

static bool event_of(const struct world *w, int e, struct world *next)
{
	const struct vrf_state *a = vrf_pairs[w->vrfs], *b;

	*next = *w;
	if (e < N_DECLS) {
		next->decl = e;
		return true;
	}
	if (e < N_DECLS + N_VRF_PAIRS) {
		/* one name's VRF is something else */
		next->vrfs = e - N_DECLS;
		b = vrf_pairs[next->vrfs];
		return vrf_state_same(&a[0], &b[0]) != vrf_state_same(&a[1], &b[1]);
	}
	/* the mode is stated, once more too: that does nothing */
	next->mode = true;
	return true;
}

static void from_nothing(struct zstate *z, const struct world *w, unsigned long long at)
{
	static const struct world nothing;

	memset(z, 0, sizeof(*z));
	run(z, &nothing, w, &numbered1[w->decl], at);
}

static void l3_events(void)
{
	unsigned long long cells = 0, sequences = 0, refused = 0;
	struct zstate z0, z1, z2;
	struct world w0, w1, w2;
	bool sequences_ok, ok;
	int i, e1, e2;

	violated = false;
	for (i = 0; i < N_WORLDS; i++) {
		w0 = world_of(i);
		refused += world_refused(&w0);
		from_nothing(&z0, &w0, i);
	}
	printf("%llu of %d worlds have a declaration that a commit refuses\n", refused, N_WORLDS);
	check("binding: every world from nothing", !violated && N_WORLDS == 2960);

	violated = false;
	for (i = 0; i < N_WORLDS; i++) {
		w0 = world_of(i);
		from_nothing(&z0, &w0, i);
		for (e1 = 0; e1 < N_EVENTS; e1++) {
			if (!event_of(&w0, e1, &w1))
				continue;
			z1 = z0;
			run(&z1, &w0, &w1, &numbered2[w0.decl][w1.decl], cells);
			cells++;
		}
	}
	ok = !violated && cells == 149200;
	check("binding: every event in every world", ok);

	violated = false;
	for (i = 0; i < N_WORLDS; i++) {
		w0 = world_of(i);
		from_nothing(&z0, &w0, i);
		for (e1 = 0; e1 < N_EVENTS; e1++) {
			if (!event_of(&w0, e1, &w1))
				continue;
			z1 = z0;
			run(&z1, &w0, &w1, &numbered2[w0.decl][w1.decl], sequences);
			for (e2 = 0; e2 < N_EVENTS; e2++) {
				if (!event_of(&w1, e2, &w2))
					continue;
				z2 = z1;
				run(&z2, &w1, &w2, &numbered3[w0.decl][w1.decl][w2.decl],
				    sequences);
				sequences++;
			}
		}
	}
	sequences_ok = !violated && sequences == 7529360;
	if (!sequences_ok)
		fprintf(stderr, "cells %llu, sequences %llu\n", cells, sequences);
	check("binding: every sequence of two events", sequences_ok);
}

/*
 * Every world to every world in one run: names moved between the VRFs
 * without an event, together with a commit or an event of another VRF.
 */
static void l3_pairs(void)
{
	unsigned long long pairs = 0;
	struct world w0, w1;
	struct zstate z0, z1;
	int i, j;

	violated = false;
	for (i = 0; i < N_WORLDS; i++) {
		w0 = world_of(i);
		from_nothing(&z0, &w0, i);
		for (j = 0; j < N_WORLDS; j++) {
			w1 = world_of(j);
			/* the mode never goes back */
			if (w0.mode && !w1.mode)
				continue;
			z1 = z0;
			run(&z1, &w0, &w1, &numbered2[w0.decl][w1.decl], pairs);
			pairs++;
		}
	}
	check("binding: every world to every world in one run", !violated && pairs == 6571200);
}

/* The domain renamed under each world: every instance ends and another one starts. */
static void l3_domain_renamed(void)
{
	static const enum zevpn_l3_action_kind kinds[] = { ZEVPN_L3_LOSS, ZEVPN_L3_RETIRE,
							   ZEVPN_L3_MAKE, ZEVPN_L3_GAIN };
	struct zevpn_inst_entry before[2], after[2];
	struct zevpn_inst_action *acts = NULL;
	struct zevpn_l3_world world;
	struct zevpn_vrf_facts facts[2];
	struct zevpn_l3_plan plan;
	unsigned int n, k, i, a, renamed = 0;
	uint64_t counter;
	struct zstate z;
	struct world w;
	bool ok = true;

	for (i = 0; i < N_WORLDS; i++) {
		w = world_of(i);
		if (!w.mode || !w.decl)
			continue;
		from_nothing(&z, &w, i);
		counter = numbered1[w.decl].counter;
		n = entries_of(&w, numbered1[w.decl].stored, before);
		entries_of(&w, NULL, after);
		for (k = 0; k < n; k++)
			strlcpy(after[k].key.domain, "dc2", sizeof(after[k].key.domain));
		zevpn_commit_plan(before, n, NULL, after, n, &acts);
		zevpn_inventory_number(before, n, after, n, acts, darr_len(acts), &counter);
		darr_reset(acts);
		world = (struct zevpn_l3_world){ .entries = after,
						 .n_entries = n,
						 .vrfs = facts,
						 .held = z.held,
						 .asked = asked_in(&w),
						 .transport = transport_in(&w) };
		facts_of(w.vrfs, facts, &world.n_vrfs);
		zevpn_l3_plan(z.set, z.n_set, &world, &plan);
		ok = ok && !plan.selection && darr_len(plan.after) == n;
		for (k = 0, a = 0; k < array_size(kinds); k++) {
			unsigned int due = 0, j;

			/* a held instance neither loses nor gains */
			for (j = 0; j < n; j++)
				due += kinds[k] == ZEVPN_L3_RETIRE || kinds[k] == ZEVPN_L3_MAKE ||
				       zevpn_l3_live(&z.set[j]);
			while (a < darr_len(plan.actions) && plan.actions[a].kind == kinds[k]) {
				ok = ok &&
				     !strcmp(plan.actions[a].key.domain, k < 2 ? "dc" : "dc2");
				a++;
				due--;
			}
			ok = ok && !due;
		}
		ok = ok && a == darr_len(plan.actions);
		for (k = 0; k < n; k++)
			ok = ok && after[k].incarnation >= numbered1[w.decl].counter;
		zevpn_l3_plan_free(&plan);
		renamed++;
	}
	darr_free(acts);
	check("binding: the domain renamed ends each instance and starts another",
	      ok && renamed == 39 * N_VRF_PAIRS);
}

static void vrf_usable_table(void)
{
	struct zevpn_vrf_facts f = { .name = "A" };
	bool ok = true;
	int i;

	for (i = 0; i < 16; i++) {
		f.ref.object = i & 1 ? &objects[0] : NULL;
		f.active = i & 2;
		f.known = i & 4;
		f.found_by_id = i & 8;
		ok = ok && zevpn_vrf_facts_usable(&f) == (i == 15);
	}
	check("a VRF is usable with all of its four facts alone", ok);
}

/* The blocked VLAN: every fact with every message, then every sequence of six. */
static void vlan_blocked_cases(void)
{
	/* what a message says alone: it blocks, it ends the block, or it says nothing of it */
	static const int says[] = {
		[ZEVPN_VLAN_TOLD_FORWARDING] = 0, [ZEVPN_VLAN_TOLD_BLOCKING] = 1,
		[ZEVPN_VLAN_TOLD_OTHER] = -1,	  [ZEVPN_VLAN_TOLD_SAME] = -1,
		[ZEVPN_VLAN_TOLD_ANOTHER] = 0,
	};
	const unsigned int n = array_size(says);
	unsigned int before, told, i, at, code, codes = 1;
	bool ok = true, blocked, want;

	for (before = 0; before < 2; before++)
		for (told = 0; told < n; told++)
			if (zevpn_vlan_blocked(before, told) !=
			    (says[told] < 0 ? !!before : !!says[told]))
				ok = false;
	check("VLAN: every message on a VLAN that is blocked and one that is not", ok);

	for (i = 0; i < 6; i++)
		codes *= n;
	for (ok = true, code = 0; code < codes; code++) {
		/* the last message that says anything counts, none is no block */
		blocked = want = false;
		for (i = 0, at = code; i < 6; i++, at /= n) {
			blocked = zevpn_vlan_blocked(blocked, at % n);
			if (says[at % n] >= 0)
				want = says[at % n];
			if (blocked != want)
				ok = false;
		}
	}
	check("VLAN: every sequence of six messages, the last that says it counts", ok);
}

/* The VLAN's record as zebra keeps it: it names one VNI and counts the references of the others. */
struct vlan_record {
	/* another VNI came first, the VNI's own references are counted in extra */
	bool other;
	/* no other VNI: the record names the VNI */
	bool named;
	unsigned int extra;
};

static void vlan_ref_cases(void)
{
	unsigned int code, i, at, n_events = 2, len = 8;
	bool ok = true, broken = false;

	for (i = 0; i < 8; i++) {
		bool given = i & 1, other = i & 2;
		enum zevpn_vlan_ref_event event = i & 4 ? ZEVPN_VLAN_REF_TAKE : ZEVPN_VLAN_REF_GIVE;
		struct zevpn_vlan_ref_answer a = zevpn_vlan_ref_step(given, event, other);

		if (a.given_back != (event == ZEVPN_VLAN_REF_GIVE))
			ok = false;
		if (a.tell != (event == ZEVPN_VLAN_REF_GIVE ? !given : given || !other))
			ok = false;
	}
	check("VLAN reference: every event on every state", ok);

	/* the device's own reference stands at the start of every sequence */
	for (code = 0; code < 2U << len; code++) {
		struct vlan_record vlan = { .other = code & 1 };
		bool given = false;

		vlan.named = !vlan.other;
		vlan.extra = vlan.other;
		for (i = 0, at = code >> 1; i < len; i++, at /= n_events) {
			enum zevpn_vlan_ref_event event = at % n_events;
			struct zevpn_vlan_ref_answer a = zevpn_vlan_ref_step(given, event,
									     vlan.other);

			given = a.given_back;
			if (a.tell && event == ZEVPN_VLAN_REF_TAKE) {
				if (vlan.other)
					vlan.extra++;
				else
					vlan.named = true;
			} else if (a.tell) {
				if (vlan.other && !vlan.extra)
					broken = true;
				else if (vlan.other)
					vlan.extra--;
				else
					vlan.named = false;
			}
			/* the device counts once, or not at all once it gave it back */
			if (vlan.other ? vlan.extra != !given : vlan.named != !given)
				broken = true;
		}
	}
	check("VLAN reference: every sequence of eight events counts the device once at most",
	      !broken);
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
	worlds_init();
	numbered_init();
	vrf_usable_table();
	l3_events();
	l3_pairs();
	l3_domain_renamed();
	vlan_blocked_cases();
	vlan_ref_cases();

	printf("end.\n");
	return failed;
}
