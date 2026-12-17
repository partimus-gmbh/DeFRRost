// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The plan of a route entry of frr-static (staticd/static_model_plan.c),
 * checked exhaustively over small domains.
 *
 * A route entry is built from four slots, one per kind of next hop: a
 * blackhole, a gateway, a gateway on an interface and an interface. Each
 * slot is absent or present in one of three sets (distance 1 metric 0,
 * distance 2 metric 0, distance 1 metric 5), the gateway with a leak into
 * another VRF or without, the blackhole, the gateway and the gateway on an
 * interface in one of two settings. The route is of the VRF's own table
 * or of a kernel table, beside next hops of the same prefix in the other
 * table, which the plan must not touch.
 *
 * For every entry: the sets hold each next hop once, with the highest tag,
 * and a set with a blackhole beside a forwarding next hop is the one
 * static_plan_mixed() names. Such an entry is refused by the rules and
 * left out below.
 *
 * For every pair of valid entries, as held (old) and as configured (new):
 * the operations are applied to a model of what staticd holds, with its
 * sets as objects that are created when a next hop enters them and
 * deleted when the last one leaves. After each operation: no set without
 * a next hop, no next hop twice, and a route that has next hops before
 * and after has next hops on the way. At the end staticd holds exactly the
 * new entry's next hops in the new sets, and the other table as it was. A
 * next hop whose set changes is one move, never a remove and an add. A
 * next hop with the same set and settings before and after is in no
 * operation at all: the plan does not withdraw and install again what did
 * not change, and a pair of equal entries has no operation. A new entry
 * without next hops removes the route.
 *
 * The BFD monitoring of a gateway: its other setting monitors it. Each
 * operation's BFD part is checked against the monitoring the model holds
 * for the next hop: started only where it was off and is wanted, stopped
 * only where it was on and is not, changed only where both are on and
 * differ, kept otherwise, and at the end every next hop is monitored
 * exactly as configured. A second domain holds a gateway and a gateway on
 * an interface, each absent or in one of the three sets with one of seven
 * monitorings (off, on with no setting, each setting alone, all of them),
 * and checks every pair of its entries the same way.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "printfrr.h"

#include "staticd/static_model_plan.h"

/* at most four next hops of the route, four of the other table */
#define MAX_NH 8

static int failed;
static unsigned long pairs, ops_total, moves, updates, adds, removes;
static unsigned long bfd_starts, bfd_changes, bfd_stops;

/* One case: its name and whether it held. */
static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* The first failure of a group of cases, printed once. */
static bool group_ok;

static void fail(const char *fmt, ...) PRINTFRR(1, 2);
static void fail(const char *fmt, ...)
{
	char text[256];
	va_list ap;

	if (!group_ok)
		return;
	group_ok = false;
	va_start(ap, fmt);
	vsnprintfrr(text, sizeof(text), fmt, ap);
	va_end(ap);
	printf("%s\n", text);
}

/* the three sets of a slot: distance, metric */
static const struct {
	uint8_t distance;
	uint32_t metric;
} sets[] = { { 1, 0 }, { 2, 0 }, { 1, 5 } };

/* the monitorings of a gateway: off, on with no setting, each setting alone, all */
static const struct static_plan_bfd bfds[] = {
	{},
	{ .on = true },
	{ .on = true, .profile = "P" },
	{ .on = true, .profile = "Q" },
	{ .on = true, .multi_hop = true },
	{ .on = true, .has_source = true, .source = { .ipa_type = IPADDR_V4 } },
	{ .on = true,
	  .multi_hop = true,
	  .has_source = true,
	  .source = { .ipa_type = IPADDR_V4 },
	  .profile = "P" },
};

/*
 * One slot: absent (set -1) or in a set, with a leak and one of two
 * settings, and a gateway's monitoring (an index into bfds).
 */
struct slot {
	int set;
	bool leak;
	bool other;
	int bfd;
};

/* a route entry: its four slots, and its table */
struct entry {
	struct slot s[4];
	uint32_t table;
};

/* The configured next hops of e, in want[], their count. */
static size_t next_hops(const struct entry *e, struct static_plan_nh *want)
{
	static const enum static_plan_kind kinds[] = {
		STATIC_PLAN_BLACKHOLE,
		STATIC_PLAN_GATEWAY,
		STATIC_PLAN_GATEWAY_IF,
		STATIC_PLAN_INTERFACE,
	};
	size_t n = 0;

	for (size_t k = 0; k < 4; k++) {
		struct static_plan_nh *nh;

		if (e->s[k].set < 0)
			continue;
		nh = &want[n++];
		memset(nh, 0, sizeof(*nh));
		nh->kind = kinds[k];
		strlcpy(nh->vrf, e->s[k].leak ? "blue" : "red", sizeof(nh->vrf));
		nh->table = e->table;
		nh->distance = sets[e->s[k].set].distance;
		nh->metric = sets[e->s[k].set].metric;
		switch (nh->kind) {
		case STATIC_PLAN_BLACKHOLE:
			nh->drop = e->s[k].other ? STATIC_PLAN_REJECT : STATIC_PLAN_DISCARD;
			break;
		case STATIC_PLAN_GATEWAY:
			str2ipaddr("192.0.2.1", &nh->addr);
			nh->weight = e->s[k].other ? 3 : 0;
			nh->tag = e->s[k].other ? 0 : 20;
			nh->bfd = bfds[e->s[k].bfd];
			break;
		case STATIC_PLAN_GATEWAY_IF:
			nh->bfd = bfds[e->s[k].bfd];
			str2ipaddr("fe80::1", &nh->addr);
			strlcpy(nh->ifname, "eth0", sizeof(nh->ifname));
			nh->num_labels = e->s[k].other ? 2 : 1;
			nh->labels[0] = 16;
			nh->labels[1] = 17;
			nh->tag = 10;
			break;
		case STATIC_PLAN_INTERFACE:
			strlcpy(nh->ifname, "eth1", sizeof(nh->ifname));
			break;
		}
	}
	return n;
}

/* The next hops of the same prefix in the table the entry is not of. */
static size_t other_table(uint32_t table, struct static_plan_nh *nhs)
{
	struct entry e = { .table = table ? 0 : 7 };

	e.s[0].set = -1;
	e.s[1] = (struct slot){ .set = 0 };
	e.s[2] = (struct slot){ .set = 1 };
	e.s[3] = (struct slot){ .set = 0 };
	return next_hops(&e, nhs);
}

/* the model of what staticd holds: next hops, each in a set object */
struct model {
	struct static_plan_nh nh[MAX_NH];
	/* the index into held of the next hop, -1 for one an add made */
	int from[MAX_NH];
	size_t n;
	/* the set objects: table, distance, metric */
	struct static_plan_nh set[MAX_NH];
	size_t nsets;
	/* the monitoring of each next hop, as the operations made it */
	struct static_plan_bfd mon[MAX_NH];
};

/* Whether a and b are one monitoring, field by field. */
static bool mon_same(const struct static_plan_bfd *a, const struct static_plan_bfd *b)
{
	if (!a->on || !b->on)
		return a->on == b->on;
	if (a->multi_hop != b->multi_hop || a->has_source != b->has_source ||
	    strcmp(a->profile, b->profile))
		return false;
	return !a->has_source || !memcmp(&a->source, &b->source, sizeof(a->source));
}

/*
 * The monitoring held becomes want's (off for NULL) by op's BFD part: false
 * where the part is not the one due.
 */
static bool mon_apply(struct static_plan_bfd *held, const struct static_plan_bfd *want,
		      enum static_plan_bfd_op op)
{
	static const struct static_plan_bfd off;
	enum static_plan_bfd_op due;

	if (!want)
		want = &off;
	if (!held->on)
		due = want->on ? STATIC_PLAN_BFD_START : STATIC_PLAN_BFD_KEEP;
	else if (!want->on)
		due = STATIC_PLAN_BFD_STOP;
	else
		due = mon_same(held, want) ? STATIC_PLAN_BFD_KEEP : STATIC_PLAN_BFD_CHANGE;
	if (op != due)
		return false;
	switch (op) {
	case STATIC_PLAN_BFD_KEEP:
		break;
	case STATIC_PLAN_BFD_START:
		bfd_starts++;
		*held = *want;
		break;
	case STATIC_PLAN_BFD_CHANGE:
		bfd_changes++;
		*held = *want;
		break;
	case STATIC_PLAN_BFD_STOP:
		bfd_stops++;
		*held = off;
		break;
	}
	return true;
}

static bool same_set(const struct static_plan_nh *a, const struct static_plan_nh *b)
{
	return a->table == b->table && a->distance == b->distance && a->metric == b->metric;
}

static int model_set(const struct model *m, const struct static_plan_nh *nh)
{
	for (size_t i = 0; i < m->nsets; i++)
		if (same_set(&m->set[i], nh))
			return i;
	return -1;
}

/* The set of nh is an object: created when missing. */
static void model_enter(struct model *m, const struct static_plan_nh *nh)
{
	if (model_set(m, nh) < 0)
		m->set[m->nsets++] = *nh;
}

/* The set of nh loses its object when no next hop is in it. */
static void model_leave(struct model *m, const struct static_plan_nh *nh)
{
	int s = model_set(m, nh);

	for (size_t i = 0; i < m->n; i++)
		if (same_set(&m->nh[i], nh))
			return;
	if (s >= 0)
		m->set[s] = m->set[--m->nsets];
}

static int model_held(const struct model *m, int held)
{
	for (size_t i = 0; i < m->n; i++)
		if (m->from[i] == held)
			return i;
	return -1;
}

/* Apply op; false where it names something the model does not hold. */
static bool model_apply(struct model *m, const struct static_plan_op *op,
			const struct static_plan_nh *want)
{
	int i = op->held >= 0 ? model_held(m, op->held) : -1;
	struct static_plan_nh old;

	if (op->kind != STATIC_PLAN_ADD && i < 0)
		return false;
	switch (op->kind) {
	case STATIC_PLAN_ADD:
		model_enter(m, &want[op->want]);
		m->nh[m->n] = want[op->want];
		m->mon[m->n] = (struct static_plan_bfd){};
		m->from[m->n++] = -1;
		return mon_apply(&m->mon[m->n - 1], &want[op->want].bfd, op->bfd);
	case STATIC_PLAN_MOVE:
		old = m->nh[i];
		model_enter(m, &want[op->want]);
		m->nh[i] = want[op->want];
		model_leave(m, &old);
		return mon_apply(&m->mon[i], &want[op->want].bfd, op->bfd);
	case STATIC_PLAN_UPDATE:
		m->nh[i] = want[op->want];
		return mon_apply(&m->mon[i], &want[op->want].bfd, op->bfd);
	case STATIC_PLAN_REMOVE:
		if (!mon_apply(&m->mon[i], NULL, op->bfd))
			return false;
		old = m->nh[i];
		m->nh[i] = m->nh[m->n - 1];
		m->mon[i] = m->mon[m->n - 1];
		m->from[i] = m->from[m->n - 1];
		m->n--;
		model_leave(m, &old);
		break;
	}
	return true;
}

static size_t count_table(const struct static_plan_nh *nhs, size_t n, uint32_t table)
{
	size_t c = 0;

	for (size_t i = 0; i < n; i++)
		c += nhs[i].table == table;
	return c;
}

/* After an operation: every set object has a next hop, no next hop is there twice. */
static bool model_sound(const struct model *m, const char **why)
{
	for (size_t s = 0; s < m->nsets; s++) {
		bool used = false;

		for (size_t i = 0; i < m->n; i++)
			used |= same_set(&m->nh[i], &m->set[s]);
		if (!used) {
			*why = "a set without next hop";
			return false;
		}
	}
	for (size_t i = 0; i < m->n; i++) {
		if (model_set(m, &m->nh[i]) < 0) {
			*why = "a next hop without its set";
			return false;
		}
		for (size_t j = i + 1; j < m->n; j++)
			if (m->nh[i].table == m->nh[j].table &&
			    static_plan_same_nh(&m->nh[i], &m->nh[j])) {
				*why = "a next hop twice";
				return false;
			}
	}
	return true;
}

/*
 * nhs[0..n) is exactly the model's next hops, with sets and settings, each
 * monitored as configured.
 */
static bool model_is(const struct model *m, const struct static_plan_nh *nhs, size_t n)
{
	if (m->n != n)
		return false;
	for (size_t i = 0; i < n; i++) {
		bool found = false;

		for (size_t j = 0; j < m->n && !found; j++)
			found = m->nh[j].table == nhs[i].table &&
				static_plan_same_nh(&m->nh[j], &nhs[i]) &&
				same_set(&m->nh[j], &nhs[i]) &&
				static_plan_same_settings(&m->nh[j], &nhs[i]) &&
				mon_same(&m->mon[j], &nhs[i].bfd);
		if (!found)
			return false;
	}
	return true;
}

/* The highest tag of the next hops of nhs in the set of nh. */
static uint32_t max_tag(const struct static_plan_nh *nhs, size_t n, const struct static_plan_nh *nh)
{
	uint32_t tag = 0;

	for (size_t i = 0; i < n; i++)
		if (same_set(&nhs[i], nh))
			tag = MAX(tag, nhs[i].tag);
	return tag;
}

/* The sets of e: each next hop once, the highest tag, a mixed set named. Whether e is valid. */
static bool paths_case(const struct entry *e, bool *valid)
{
	struct static_plan_nh want[MAX_NH];
	struct static_plan_path paths[MAX_NH];
	size_t idx[MAX_NH], seen[MAX_NH] = {};
	size_t n = next_hops(e, want), np = static_plan_paths(want, n, paths, idx), total = 0;
	const struct static_plan_path *mixed = static_plan_mixed(paths, np);
	bool brute_mixed = false;

	for (size_t i = 0; i < n; i++)
		for (size_t j = 0; j < n; j++)
			brute_mixed |= same_set(&want[i], &want[j]) &&
				       (want[i].kind == STATIC_PLAN_BLACKHOLE) !=
					       (want[j].kind == STATIC_PLAN_BLACKHOLE);
	*valid = !brute_mixed;
	if (!!mixed != brute_mixed) {
		fail("mixed set %s where %s", mixed ? "named" : "not named",
		     brute_mixed ? "one is" : "none is");
		return false;
	}
	for (size_t p = 0; p < np; p++) {
		for (size_t q = p + 1; q < np; q++)
			if (paths[p].table == paths[q].table &&
			    paths[p].distance == paths[q].distance &&
			    paths[p].metric == paths[q].metric) {
				fail("one set twice");
				return false;
			}
		for (size_t k = paths[p].first; k < paths[p].first + paths[p].count; k++) {
			struct static_plan_nh *nh = &want[idx[k]];

			seen[idx[k]]++;
			total++;
			if (nh->table != paths[p].table || nh->distance != paths[p].distance ||
			    nh->metric != paths[p].metric) {
				fail("a next hop in a set not its own");
				return false;
			}
		}
		if (paths[p].tag != max_tag(want, n, &want[idx[paths[p].first]])) {
			fail("set tag %u, highest %u", paths[p].tag,
			     max_tag(want, n, &want[idx[paths[p].first]]));
			return false;
		}
	}
	for (size_t i = 0; i < n; i++)
		if (seen[i] != 1) {
			fail("a next hop in %zu sets", seen[i]);
			return false;
		}
	return total == n;
}

/* One pair: held is old's next hops and the other table's, want is new's. */
static void pair_case(const struct entry *old, const struct entry *new)
{
	struct static_plan_nh held[MAX_NH], want[MAX_NH], end[MAX_NH];
	struct static_plan_path end_paths[MAX_NH];
	size_t end_idx[MAX_NH];
	struct static_plan_op ops[2 * MAX_NH];
	size_t nold = next_hops(old, held), nheld, nwant = next_hops(new, want), nops, nend;
	int touched_held[MAX_NH] = {}, touched_want[MAX_NH] = {};
	struct model m = {};
	const char *why;

	nheld = nold + other_table(old->table, held + nold);
	nops = static_plan_diff(held, nheld, want, nwant, new->table, ops);
	pairs++;
	ops_total += nops;

	for (size_t i = 0; i < nheld; i++) {
		m.nh[i] = held[i];
		m.mon[i] = held[i].bfd;
		m.from[i] = i;
		model_enter(&m, &held[i]);
	}
	m.n = nheld;

	for (size_t o = 0; o < nops; o++) {
		const struct static_plan_op *op = &ops[o];

		if ((op->held >= 0 && touched_held[op->held]++) ||
		    (op->want >= 0 && touched_want[op->want]++)) {
			fail("a next hop in two operations");
			return;
		}
		if (op->held >= 0 && held[op->held].table != new->table) {
			fail("an operation on the other table");
			return;
		}
		switch (op->kind) {
		case STATIC_PLAN_ADD:
			adds++;
			break;
		case STATIC_PLAN_MOVE:
			moves++;
			break;
		case STATIC_PLAN_UPDATE:
			updates++;
			break;
		case STATIC_PLAN_REMOVE:
			removes++;
			break;
		}
		if (!model_apply(&m, op, want)) {
			fail("operation %zu names no held next hop or has the wrong BFD part", o);
			return;
		}
		if (!model_sound(&m, &why)) {
			fail("after operation %zu: %s", o, why);
			return;
		}
		if (nold && nwant && !count_table(m.nh, m.n, new->table)) {
			fail("after operation %zu the route has no next hop", o);
			return;
		}
	}

	memcpy(end, want, nwant * sizeof(want[0]));
	nend = nwant + other_table(new->table, end + nwant);
	if (!model_is(&m, end, nend)) {
		fail("the end is not the new entry and the other table");
		return;
	}
	if (m.nsets != static_plan_paths(end, nend, end_paths, end_idx)) {
		fail("the set objects are not the new entry's sets");
		return;
	}

	/* a held next hop of the new entry: moved alone, untouched where nothing changed */
	for (size_t i = 0; i < nold; i++)
		for (size_t j = 0; j < nwant; j++) {
			if (!static_plan_same_nh(&held[i], &want[j]))
				continue;
			if (same_set(&held[i], &want[j]) &&
			    static_plan_same_settings(&held[i], &want[j])) {
				if (touched_held[i] || touched_want[j]) {
					fail("an unchanged next hop is touched");
					return;
				}
				continue;
			}
			for (size_t o = 0; o < nops; o++)
				if (ops[o].held == (int)i &&
				    ops[o].kind != (same_set(&held[i], &want[j])
							    ? STATIC_PLAN_UPDATE
							    : STATIC_PLAN_MOVE)) {
					fail("a changed next hop is no %s",
					     same_set(&held[i], &want[j]) ? "update" : "move");
					return;
				}
		}
}

/* Every entry of the domain in the table given, in all[], their count. */
static size_t entries(uint32_t table, struct entry *all)
{
	size_t n = 0;

	/* blackhole: absent or a set, two settings; gateway: also a leak */
	for (int b = -1; b < 6; b++)
		for (int g = -1; g < 12; g++)
			for (int gi = -1; gi < 6; gi++)
				for (int i = -1; i < 3; i++) {
					struct entry *e = &all[n++];

					e->table = table;
					e->s[0] = (struct slot){ b < 0 ? -1 : b % 3, false,
								 b >= 3 };
					e->s[1] = (struct slot){ g < 0 ? -1 : g % 3, (g / 3) % 2,
								 g >= 6, g >= 6 ? 2 : 0 };
					e->s[2] = (struct slot){ gi < 0 ? -1 : gi % 3, false,
								 gi >= 3, gi >= 3 ? 1 : 0 };
					e->s[3] = (struct slot){ i, false, false };
				}
	return n;
}

#define N_ENTRIES (7 * 13 * 7 * 4)

static void domain_cases(uint32_t table, const char *name)
{
	static struct entry all[N_ENTRIES], valid[N_ENTRIES];
	size_t n = entries(table, all), nvalid = 0;
	char text[128];
	bool ok;

	group_ok = true;
	for (size_t i = 0; i < n; i++) {
		bool v;

		if (!paths_case(&all[i], &v))
			break;
		if (v)
			valid[nvalid++] = all[i];
	}
	snprintfrr(text, sizeof(text), "sets: %zu entries of %s, %zu valid", n, name, nvalid);
	check(text, group_ok);

	group_ok = true;
	pairs = ops_total = moves = updates = adds = removes = 0;
	for (size_t i = 0; i < nvalid && group_ok; i++)
		for (size_t j = 0; j < nvalid && group_ok; j++)
			pair_case(&valid[i], &valid[j]);
	printf("%s: %lu pairs, %lu operations: %lu adds, %lu moves, %lu updates, %lu removes\n",
	       name, pairs, ops_total, adds, moves, updates, removes);
	ok = group_ok && pairs == (unsigned long)nvalid * nvalid && moves && updates && adds &&
	     removes;
	snprintfrr(text, sizeof(text), "pairs: every pair of valid entries of %s", name);
	check(text, ok);
}

#define N_BFD_SLOT    (1 + 3 * (int)array_size(bfds))
#define N_BFD_ENTRIES (N_BFD_SLOT * N_BFD_SLOT)

/*
 * Every pair of entries of a gateway and a gateway on an interface, each
 * absent or in one of the three sets with one of the monitorings.
 */
static void bfd_domain_cases(void)
{
	static struct entry all[N_BFD_ENTRIES];
	size_t n = 0;
	char text[160];
	bool ok;

	for (int g = -1; g < N_BFD_SLOT - 1; g++)
		for (int gi = -1; gi < N_BFD_SLOT - 1; gi++) {
			struct entry *e = &all[n++];

			e->s[0].set = e->s[3].set = -1;
			e->s[1] = (struct slot){ g < 0 ? -1 : g % 3, false, false,
						 g < 0 ? 0 : g / 3 };
			e->s[2] = (struct slot){ gi < 0 ? -1 : gi % 3, false, false,
						 gi < 0 ? 0 : gi / 3 };
		}

	group_ok = true;
	pairs = ops_total = moves = updates = adds = removes = 0;
	bfd_starts = bfd_changes = bfd_stops = 0;
	for (size_t i = 0; i < n && group_ok; i++)
		for (size_t j = 0; j < n && group_ok; j++)
			pair_case(&all[i], &all[j]);
	printf("bfd: %lu pairs, %lu operations: %lu adds, %lu moves, %lu updates, %lu removes, %lu starts, %lu changes, %lu stops\n",
	       pairs, ops_total, adds, moves, updates, removes, bfd_starts, bfd_changes, bfd_stops);
	ok = group_ok && pairs == (unsigned long)n * n && bfd_starts && bfd_changes && bfd_stops;
	snprintfrr(text, sizeof(text),
		   "bfd: every pair of %zu entries of two gateways with their monitoring", n);
	check(text, ok);
}

/* A pair of equal entries has no operation, an empty new entry removes every next hop. */
static void edge_cases(void)
{
	struct entry full = { .table = 0 }, none = { .table = 0 };
	struct static_plan_nh held[MAX_NH], want[MAX_NH];
	struct static_plan_op ops[2 * MAX_NH];
	size_t nheld, nops;
	bool ok = true;

	for (int k = 0; k < 4; k++) {
		full.s[k] = (struct slot){ k == 0 ? 1 : 0, k == 1, false };
		none.s[k].set = -1;
	}
	nheld = next_hops(&full, held);
	nops = static_plan_diff(held, nheld, held, nheld, 0, ops);
	check("edges: an unchanged entry has no operation", nops == 0);

	nops = static_plan_diff(held, nheld, want, next_hops(&none, want), 0, ops);
	for (size_t o = 0; o < nops; o++)
		ok &= ops[o].kind == STATIC_PLAN_REMOVE;
	check("edges: a route removed removes each next hop", ok && nops == nheld);

	/* the gateway moves from metric 0 to 7: one move, the others untouched */
	memcpy(want, held, nheld * sizeof(held[0]));
	want[1].metric = 7;
	nops = static_plan_diff(held, nheld, want, nheld, 0, ops);
	check("edges: a metric change is one move", nops == 1 && ops[0].kind == STATIC_PLAN_MOVE &&
							    ops[0].held == 1 && ops[0].want == 1);

	/* a gateway becomes a gateway on an interface: added before the old one goes */
	memcpy(want, held, nheld * sizeof(held[0]));
	want[1].kind = STATIC_PLAN_GATEWAY_IF;
	strlcpy(want[1].ifname, "eth9", sizeof(want[1].ifname));
	nops = static_plan_diff(held, nheld, want, nheld, 0, ops);
	check("edges: a gateway that gets an interface is added, then the old one removed",
	      nops == 2 && ops[0].kind == STATIC_PLAN_ADD && ops[0].want == 1 &&
		      ops[1].kind == STATIC_PLAN_REMOVE && ops[1].held == 1);
}

/* The tag of a set is the highest of its next hops, a next hop without tag included. */
static void tag_cases(void)
{
	struct static_plan_nh nhs[3] = {};
	struct static_plan_path paths[3];
	size_t idx[3], np;

	for (int i = 0; i < 3; i++) {
		nhs[i].kind = STATIC_PLAN_GATEWAY;
		nhs[i].distance = 1;
		nhs[i].addr.ipa_type = IPADDR_V4;
		nhs[i].addr.ipaddr_v4.s_addr = htonl(0xc0000201 + i);
	}
	nhs[0].tag = 5;
	nhs[1].tag = 0;
	nhs[2].tag = 9;
	np = static_plan_paths(nhs, 3, paths, idx);
	check("tag: three next hops with 5, none and 9 are one set with tag 9",
	      np == 1 && paths[0].count == 3 && paths[0].tag == 9);
	nhs[2].distance = 2;
	np = static_plan_paths(nhs, 3, paths, idx);
	check("tag: the set without the next hop of 9 has tag 5, the other 9",
	      np == 2 && paths[0].tag == 5 && paths[1].tag == 9);
}

int main(int argc, char **argv)
{
	tag_cases();
	edge_cases();
	domain_cases(0, "the VRF's table");
	domain_cases(7, "a kernel table");
	bfd_domain_cases();
	printf("end.\n");
	return failed;
}
