// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * zebra's records of the VRRP instances of the vrrp sets
 * (zebra/zebra_vrrp_inst.c), on a table that finds them by key as zebra's
 * pass does: per pass the sets' bindings, then the sweep. vrrpd's reports
 * arrive before or after a pass. A bridge domain that names another tenant
 * is another bridge domain: its sets' records are other records, no
 * generation and no report of the old tenant's counts for them.
 *
 * Exhaustive part: every start of the old tenant's record (none, bound and
 * not reported, bound and reported master, sent unbound, stale), every
 * commit after it (the same tenant with the same or other devices, with
 * another group-id or MAC on the same devices, or unbound, another tenant
 * with the same or other devices or unbound, no set), every report
 * vrrpd can still send (the old key and generation, the old generation
 * under the new key, the new generation under the old key, the new key and
 * generation), before or after the pass.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "printfrr.h"

#include "zebra/zebra_vrrp_inst.h"

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* ------------------------------------------------------------------ */
/* a table as zebra keeps it                                          */
/* ------------------------------------------------------------------ */

#define MAX_INSTS 4

static struct zsvc_vrrp_inst *insts[MAX_INSTS];
static unsigned int n_insts;
static uint32_t generation;
/* the bindings the table sent to vrrpd, in order */
static struct zapi_svc_vrrp_binding sent[16];
static unsigned int n_sent;

static struct zapi_svc_vrrp_key key_of(const char *tenant)
{
	struct zapi_svc_vrrp_key k = { .family = AF_INET };

	strlcpy(k.vpls, "bd", sizeof(k.vpls));
	strlcpy(k.tenant, tenant, sizeof(k.tenant));
	strlcpy(k.set, "gw", sizeof(k.set));
	return k;
}

static struct zsvc_vrrp_inst *find(const struct zapi_svc_vrrp_key *key)
{
	for (unsigned int i = 0; i < n_insts; i++)
		if (zapi_svc_vrrp_key_same(&insts[i]->key, key))
			return insts[i];
	return NULL;
}

static void to_vrrpd(struct zsvc_vrrp_inst *inst)
{
	assert(n_sent < array_size(sent));
	sent[n_sent++] = inst->bind;
	inst->sent = true;
}

static void reset(void)
{
	for (unsigned int i = 0; i < n_insts; i++)
		free(insts[i]);
	n_insts = 0;
	n_sent = 0;
}

/*
 * What zebra binds a set to: on SVI 10 the device dev and, for an instance
 * that carries the IPv4 addresses too, dev4 (0: none), the group-id and
 * the last octet of each device's MAC. No dev: not bound.
 */
struct on {
	ifindex_t dev;
	ifindex_t dev4;
	uint8_t vrid;
	uint8_t mac;
	uint8_t mac4;
	/* how many devices zebra holds for the set, bound or not */
	uint8_t held;
};

static const struct on nowhere = {};
static const struct on on_11 = { 11, 21, 2, 1, 2 };
static const struct on on_12 = { 12, 21, 2, 1, 2 };

/* A binding of tenant's set to w. */
static struct zapi_svc_vrrp_binding binding(const char *tenant, struct on w)
{
	struct zapi_svc_vrrp_binding b = { .key = key_of(tenant) };

	b.bound = w.dev != 0;
	if (b.bound) {
		b.parent = 10;
		b.device = w.dev;
		b.device4 = w.dev4;
		b.vrid = w.vrid;
		b.mac.octet[5] = w.mac;
		b.mac4.octet[5] = w.mac4;
	} else
		strlcpy(b.reason, "no device", sizeof(b.reason));
	for (b.n_held = 0; b.n_held < w.held; b.n_held++)
		b.held[b.n_held] = 11 + b.n_held;
	return b;
}

/* A pass with the bridge domain in tenant (NULL: it has no vrrp set) on w. */
static void pass(const char *tenant, struct on w)
{
	if (tenant) {
		struct zapi_svc_vrrp_binding b = binding(tenant, w);
		struct zsvc_vrrp_inst *inst = find(&b.key);

		if (!inst) {
			assert(n_insts < MAX_INSTS);
			inst = calloc(1, sizeof(*inst));
			inst->key = b.key;
			inst->bind.key = b.key;
			insts[n_insts++] = inst;
		}
		if (zsvc_vrrp_inst_bind(inst, &b, &generation))
			to_vrrpd(inst);
	}
	for (unsigned int i = 0; i < n_insts;) {
		switch (zsvc_vrrp_inst_sweep(insts[i], &generation)) {
		case ZSVC_VRRP_KEEP:
			i++;
			continue;
		case ZSVC_VRRP_UNBIND:
			to_vrrpd(insts[i]);
			break;
		case ZSVC_VRRP_GO:
			break;
		}
		free(insts[i]);
		insts[i] = insts[--n_insts];
	}
}

/* vrrpd reports master for tenant's set under gen: whether zebra takes it */
static bool report(const char *tenant, uint32_t gen)
{
	struct zapi_svc_vrrp_state st = { .key = key_of(tenant), .generation = gen };

	st.state = ZAPI_SVC_VRRP_MASTER;
	return zsvc_vrrp_inst_report(find(&st.key), &st);
}

/* zebra takes tenant's set as master (zsvc_vrrp_state()) */
static bool master(const char *tenant)
{
	struct zapi_svc_vrrp_key k = key_of(tenant);
	const struct zsvc_vrrp_inst *inst = find(&k);

	if (!inst || (inst->sent && !inst->bind.bound) || !inst->reported)
		return false;
	return inst->state.state == ZAPI_SVC_VRRP_MASTER;
}

/*
 * zebra reads the state of tenant's set while the configuration and the
 * devices ask for a binding to w: whether vrrpd's report counts for it.
 */
static bool counts(const char *tenant, struct on w)
{
	struct zapi_svc_vrrp_binding now = binding(tenant, w);

	return zsvc_vrrp_inst_state(find(&now.key), &now) != NULL;
}

static bool has(const char *tenant)
{
	struct zapi_svc_vrrp_key k = key_of(tenant);

	return find(&k) != NULL;
}

static uint32_t gen_of(const char *tenant)
{
	struct zapi_svc_vrrp_key k = key_of(tenant);
	const struct zsvc_vrrp_inst *inst = find(&k);

	return inst ? inst->bind.generation : 0;
}

/* the last binding sent for tenant's set was a withdrawal */
static bool withdrawn(const char *tenant)
{
	struct zapi_svc_vrrp_key k = key_of(tenant);

	for (unsigned int i = n_sent; i-- > 0;)
		if (zapi_svc_vrrp_key_same(&sent[i].key, &k))
			return !sent[i].bound;
	return false;
}

/* ------------------------------------------------------------------ */
/* the cases                                                          */
/* ------------------------------------------------------------------ */

/* the old tenant A's record before the commit */
enum start {
	START_NONE,
	START_BOUND,
	START_MASTER,
	START_UNBOUND,
	START_STALE,
	START_COUNT,
};

static void start(enum start s)
{
	reset();
	switch (s) {
	case START_NONE:
		return;
	case START_BOUND:
		pass("A", on_11);
		return;
	case START_MASTER:
		pass("A", on_11);
		report("A", gen_of("A"));
		return;
	case START_UNBOUND:
		pass("A", nowhere);
		return;
	case START_STALE:
		pass("A", on_11);
		report("A", gen_of("A"));
		insts[0]->stale = true;
		return;
	case START_COUNT:
		break;
	}
	assert(0);
}

static void named(void)
{
	uint32_t ga;

	start(START_MASTER);
	ga = gen_of("A");
	pass("B", on_11);
	check("tenant A to B on the same devices: B's binding is new",
	      gen_of("B") > ga && !master("B") && withdrawn("A") && !has("A"));
	check("a late master report of A's binding is not taken", !report("A", ga) && !master("B"));
	check("A's generation under B's key is not taken", !report("B", ga) && !master("B"));
	check("B's report of B's binding is taken", report("B", gen_of("B")) && master("B"));

	start(START_MASTER);
	ga = gen_of("A");
	check("A's report before the pass that moves the set to B counts for A only",
	      report("A", ga) && master("A"));
	pass("B", on_11);
	check("after the pass B has no state from A", !master("B"));

	start(START_MASTER);
	ga = gen_of("A");
	pass("A", on_11);
	check("the same tenant and devices keep the generation and the state",
	      gen_of("A") == ga && master("A") && report("A", ga));

	start(START_MASTER);
	ga = gen_of("A");
	pass("A", on_12);
	check("the same tenant on other devices: a new generation, the old report is not taken",
	      gen_of("A") > ga && !master("A") && !report("A", ga));

	/* an interface keeps its index when its MAC changes */
	start(START_MASTER);
	ga = gen_of("A");
	pass("A", (struct on){ 11, 21, 2, 9, 2 });
	check("the device's MAC changes in place: a new generation, the old report is not taken",
	      gen_of("A") > ga && !master("A") && !report("A", ga));

	start(START_MASTER);
	ga = gen_of("A");
	pass("A", (struct on){ 11, 21, 2, 1, 9 });
	check("the IPv4 device's MAC changes in place: a new generation, the old report is not taken",
	      gen_of("A") > ga && !master("A") && !report("A", ga));

	start(START_MASTER);
	ga = gen_of("A");
	pass("A", (struct on){ 11, 21, 3, 1, 2 });
	check("the group-id changes under the same MACs: a new generation",
	      gen_of("A") > ga && !master("A") && !report("A", ga));

	start(START_MASTER);
	pass(NULL, nowhere);
	check("tenant A to none: A's binding is withdrawn", withdrawn("A") && n_insts == 0);

	start(START_NONE);
	pass("A", on_11);
	check("none to A: a new binding", gen_of("A") > 0 && !master("A") && n_sent == 1);

	start(START_MASTER);
	ga = gen_of("A");
	pass(NULL, nowhere);
	pass("A", on_11);
	check("deleted and created again in two passes: a new generation",
	      gen_of("A") > ga && !master("A") && !report("A", ga));

	start(START_MASTER);
	ga = gen_of("A");
	pass("A", on_11);
	check("deleted and created again in one commit: the same bridge domain",
	      gen_of("A") == ga && master("A"));

	start(START_STALE);
	ga = gen_of("A");
	check("a stale binding takes no report", !report("A", ga));
	pass("A", on_11);
	check("a stale binding is bound anew", gen_of("A") > ga && !master("A"));
	reset();
}

/* The devices zebra holds for a set, in every state of its binding. */
static void devices_held(void)
{
	struct on one = on_11, two = on_11;
	uint32_t ga;

	one.held = 1;
	two.held = 2;

	start(START_NONE);
	pass("A", (struct on){ .held = 1 });
	check("a set that is not bound names the device zebra holds",
	      n_sent == 1 && !sent[0].bound && sent[0].n_held == 1 && sent[0].held[0] == 11);
	pass("A", (struct on){ .held = 1 });
	check("the same device held is told once", n_sent == 1);
	pass("A", nowhere);
	check("the device let go is told, the set still not bound",
	      n_sent == 2 && !sent[1].bound && !sent[1].n_held);

	start(START_NONE);
	pass("A", two);
	report("A", gen_of("A"));
	ga = gen_of("A");
	pass("A", one);
	check("another device held under the same binding is told",
	      n_sent == 2 && sent[1].bound && sent[1].n_held == 1);
	check("and leaves the generation and the master as they are",
	      gen_of("A") == ga && sent[n_sent - 1].generation == ga && master("A"));
	pass("A", (struct on){ .held = 1 });
	check("a set that loses its binding names the device it keeps",
	      n_sent == 3 && !sent[2].bound && sent[2].n_held == 1 && gen_of("A") > ga);
	pass(NULL, nowhere);
	check("a set that goes unbound lets its devices go",
	      n_sent == 4 && !sent[3].bound && !sent[3].n_held && !n_insts);

	start(START_NONE);
	pass("A", two);
	pass(NULL, nowhere);
	check("a set that goes bound lets its devices go",
	      n_sent == 2 && !sent[1].bound && !sent[1].n_held && !n_insts);
	reset();
}

/* the commits after the start: the bridge domain's tenant and what zebra binds */
static const struct {
	const char *tenant; /* NULL: no set */
	struct on on;
	bool start; /* the binding of the starts */
} commits[] = {
	{ "A", { 11, 21, 2, 1, 2 }, true },
	{ "A", { 12, 21, 2, 1, 2 } },
	{ "A", { 11, 22, 2, 1, 2 } },
	{ "A", { 11, 21, 3, 1, 2 } }, /* another group-id */
	{ "A", { 11, 21, 2, 9, 2 } }, /* another MAC in place */
	{ "A", { 11, 21, 2, 1, 9 } }, /* another MAC of the IPv4 device in place */
	{ "A", { 11, 21, 3, 9, 9 } },
	{ "A", { 11, 11, 2, 1, 1 } }, /* one device for both */
	{ "A", { 0 } },
	{ "B", { 11, 21, 2, 1, 2 } },
	{ "B", { 11, 21, 2, 9, 9 } },
	{ "B", { 12, 21, 2, 1, 2 } },
	{ "B", { 0 } },
	{ NULL },
};

enum which { OLD_OLD, OLD_GEN_NEW_KEY, NEW_GEN_OLD_KEY, NEW_NEW, WHICH_COUNT };

static bool exhaustive_one(enum start s, unsigned int c, enum which w, bool after)
{
	const char *now = commits[c].tenant;
	struct zapi_svc_vrrp_key ka = key_of("A");
	const struct zsvc_vrrp_inst *a;
	uint32_t ga, gnew;
	bool had_bound_a, taken = false, same;
	const char *rk = (w == OLD_OLD || w == NEW_GEN_OLD_KEY) ? "A" : "B";
	uint32_t rg;

	start(s);
	ga = gen_of("A");
	a = find(&ka);
	had_bound_a = a && a->bind.bound;
	/* before the pass vrrpd knows only A's generation */
	if (!after && (w == OLD_OLD || w == OLD_GEN_NEW_KEY)) {
		rg = ga;
		taken = report(rk, rg);
	}
	pass(now, commits[c].on);
	gnew = now ? gen_of(now) : 0;
	if (after) {
		rg = (w == OLD_OLD || w == OLD_GEN_NEW_KEY) ? ga : gnew;
		taken = report(rk, rg);
	}

	/*
	 * Before the pass vrrpd reports only of A's binding (w OLD_OLD or
	 * OLD_GEN_NEW_KEY): A's bound record takes A's report. After it a
	 * report counts only under the key of the set as configured now and
	 * the generation zebra sent for it, while bound.
	 */
	if (taken != (after ? now && !strcmp(rk, now) && rg == gnew && commits[c].on.dev
			    : w == OLD_OLD && (s == START_BOUND || s == START_MASTER)))
		return false;
	/* the old tenant's record is gone with its set, withdrawn if it was bound */
	if ((!now || strcmp(now, "A")) && (has("A") || (had_bound_a && !withdrawn("A"))))
		return false;
	if (!now)
		return !master("A") && !master("B");
	if (strcmp(now, "A")) {
		/* the new tenant's binding is never one of A's, it has only B's state */
		if (ga && gnew <= ga)
			return false;
		return !master("A") && master(now) == (after && taken);
	}
	/* the same tenant: the generation stays exactly while the binding does */
	same = (s == START_BOUND || s == START_MASTER) && commits[c].start;
	if ((gnew == ga) != (same || (s == START_UNBOUND && !commits[c].on.dev)))
		return false;
	return master("A") ==
	       (commits[c].on.dev && ((same && (s == START_MASTER || taken)) || (after && taken)));
}

/*
 * After a commit EVPN and the router advertisements can ask for the state
 * before the pass binds the set anew: a report of another binding than the
 * one the commit asks for does not count, whatever differs.
 */
static void before_the_pass(void)
{
	unsigned int bad = 0;

	for (enum start s = 0; s < START_COUNT; s++)
		for (unsigned int c = 0; c < array_size(commits); c++) {
			bool want = s == START_MASTER && commits[c].start;

			start(s);
			if (!commits[c].tenant || counts(commits[c].tenant, commits[c].on) == want)
				continue;
			bad++;
			fprintf(stderr, "start %d commit %u: expected %d\n", s, c, want);
		}
	reset();
	check("a commit before its pass: a report counts only for the binding it was of", !bad);
}

static void exhaustive(void)
{
	unsigned int runs = 0, bad = 0;

	for (enum start s = 0; s < START_COUNT; s++)
		for (unsigned int c = 0; c < array_size(commits); c++)
			for (enum which w = 0; w < WHICH_COUNT; w++)
				for (int after = 0; after < 2; after++) {
					runs++;
					if (exhaustive_one(s, c, w, after))
						continue;
					bad++;
					fprintf(stderr, "start %d commit %u report %d %s\n", s, c,
						w, after ? "after" : "before");
				}
	reset();
	printf("%u runs, %u failed\n", runs, bad);
	check("every start, commit, report and arrival keeps the invariants", !bad);
}

int main(int argc, char **argv)
{
	named();
	devices_held();
	before_the_pass();
	exhaustive();
	printf("end.\n");
	return failed;
}
