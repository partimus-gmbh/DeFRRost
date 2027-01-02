// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Which MAC/IP routes of an address are up to date (bgpd/bgp_evpn_mobility.h).
 *
 * Every set of up to four routes is judged, over two MACs, two segments and
 * none, three numbers, static, immutable and a route that is not judged. The
 * answer is compared with the rule worked out from the set. Sets of up to
 * three, and those of four without the immutable flag, come in every order.
 *
 * Then the routes of a set arrive in every order and go in every order at a
 * selection as bgpd has it: a sorted list that a route is put into before the
 * first one it beats. With the mark the routes in use are those of the set
 * after each step. With the numbers in the comparison of two routes they
 * depend on the order.
 *
 * Last this node has the address itself: its own route is judged with the
 * others and is in no list. It comes, gets another number and goes, between the
 * arrivals of up to three routes. Where it is newer than all of them none is in
 * use, and they are again when it has gone.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "printfrr.h"

#include "bgpd/bgp_evpn_mobility.h"

#define PATHS 4
/* two MACs, no segment or one of two, number 0 to 2, static, immutable */
#define PLAIN (2 * 3 * 3 * 2)
#define KINDS (PLAIN * 2)
/* one more: a route that is not judged, static and with a high number */
#define OTHER KINDS

enum rule {
	RULE_SET,
	RULE_ONE_STAYS,
	RULE_ORDER,
	RULE_OTHER,
	RULE_TWO_MACS,
	RULE_ARRIVAL,
	RULE_PAIRS,
	RULE_OWN,
	RULE_EMPTY,
	RULE_LAST,
	RULE_COUNT,
};

static const char *const rules[] = {
	[RULE_SET] = "static first, else the highest number, and its segment",
	[RULE_ONE_STAYS] = "one route of the address is up to date",
	[RULE_ORDER] = "the order of the routes changes nothing",
	[RULE_OTHER] = "a route that is not judged neither goes nor makes one go",
	[RULE_TWO_MACS] = "number 0 and a binding stay beside another MAC",
	[RULE_ARRIVAL] = "the routes in use are the same in every order of arrival and withdrawal",
	[RULE_PAIRS] = "the numbers compared two by two depend on the order",
	[RULE_OWN] = "the own route counts while it is there, in every order",
	[RULE_EMPTY] = "none is in use only beside an own route that is up to date",
	[RULE_LAST] = "a last choice is out beside an own route that is up to date alone",
};

static bool broken[RULE_COUNT];
static unsigned long cases;

static void fails(enum rule rule, const char *what)
{
	if (!broken[rule])
		printf("%s: %s\n", rules[rule], what);
	broken[rule] = true;
}

/* what is made only where it does not hold */
#define hold(rule, holds, what)                                                                   \
	do {                                                                                      \
		if (!(holds))                                                                     \
			fails(rule, what);                                                        \
	} while (0)

struct kind {
	unsigned int mac;
	unsigned int segment;
	unsigned int rank;
	unsigned int number;
	bool is_static;
	bool immutable;
	bool judged;
};

static struct kind kinds[KINDS + 1];

static void kinds_make(void)
{
	for (unsigned int k = 0; k <= KINDS; k++) {
		struct kind *kind = &kinds[k];

		kind->judged = k != OTHER;
		kind->mac = k % 2;
		kind->segment = k / 2 % 3;
		kind->number = kind->judged ? k / 6 % 3 : 9;
		kind->is_static = !kind->judged || k / 18 % 2;
		kind->immutable = kind->judged && k / PLAIN;
		/* a static address does not move, its number says nothing */
		kind->rank = kind->is_static ? 100 : kind->number;
	}
}

static struct bgp_evpn_mobility_path path_of(unsigned int k)
{
	return (struct bgp_evpn_mobility_path){
		.judged = kinds[k].judged,
		.mac = { .octet = { 2, 0, 0, 0, 0, kinds[k].mac } },
		.esi = { .val = { [9] = kinds[k].segment } },
		.number = kinds[k].number,
		.is_static = kinds[k].is_static,
		.immutable = kinds[k].immutable,
		/* what an earlier look left */
		.outdated = true,
	};
}

/* The rule worked out from the set: by MAC first, then by segment. */
static void rule_of(const unsigned int *set, size_t n, bool *outdated)
{
	unsigned int highest[2] = {}, top = 0;
	bool there[2] = {}, bound[2] = {}, in[2], segment[3] = {};

	for (size_t i = 0; i < n; i++) {
		const struct kind *kind = &kinds[set[i]];

		if (!kind->judged)
			continue;
		there[kind->mac] = true;
		bound[kind->mac] |= kind->immutable;
		highest[kind->mac] = MAX(highest[kind->mac], kind->rank);
		top = MAX(top, kind->rank);
	}
	for (unsigned int mac = 0; mac < 2; mac++)
		in[mac] = there[mac] &&
			  (highest[mac] == top || bound[mac] || (highest[mac] == 0 && top < 100));
	for (size_t i = 0; i < n; i++) {
		const struct kind *kind = &kinds[set[i]];

		outdated[i] = kind->judged && (!in[kind->mac] || kind->rank != highest[kind->mac]);
		if (kind->judged && !outdated[i] && kind->segment)
			segment[kind->segment] = true;
	}
	for (size_t i = 0; i < n; i++)
		if (segment[kinds[set[i]].segment])
			outdated[i] = false;
}

static const char *text(const unsigned int *set, size_t n)
{
	static char buf[256];
	size_t len = 0;

	buf[0] = '\0';
	for (size_t i = 0; i < n; i++) {
		const struct kind *kind = &kinds[set[i]];

		len += snprintfrr(buf + len, sizeof(buf) - len,
				  "%sMAC %u segment %u number %u%s%s%s", i ? ", " : "", kind->mac,
				  kind->segment, kind->number, kind->is_static ? " static" : "",
				  kind->immutable ? " I" : "", kind->judged ? "" : " not judged");
	}
	return buf;
}

static void swap(unsigned int *a, unsigned int *b)
{
	unsigned int was = *a;

	*a = *b;
	*b = was;
}

static bool next_order(unsigned int *order, size_t n)
{
	size_t i = n - 1, j = n - 1;

	if (n < 2)
		return false;
	while (i > 0 && order[i - 1] > order[i])
		i--;
	if (!i)
		return false;
	while (order[j] < order[i - 1])
		j--;
	swap(&order[i - 1], &order[j]);
	for (j = n - 1; i < j; i++, j--)
		swap(&order[i], &order[j]);
	return true;
}

static void judge_set(const unsigned int *set, size_t n, bool every_order)
{
	struct bgp_evpn_mobility_path paths[PATHS];
	unsigned int order[PATHS] = { 0, 1, 2, 3 }, judged = 0, stay = 0;
	bool want[PATHS] = {}, any = false;

	rule_of(set, n, want);
	for (size_t i = 0; i < n; i++) {
		judged += kinds[set[i]].judged;
		stay += kinds[set[i]].judged && !want[i];
		any |= want[i];
	}
	do {
		for (size_t i = 0; i < n; i++)
			paths[i] = path_of(set[order[i]]);
		hold(RULE_SET, bgp_evpn_mobility_judge(paths, n) == any, text(set, n));
		for (size_t i = 0; i < n; i++) {
			hold(order[i] == i ? RULE_SET : RULE_ORDER,
			     paths[i].outdated == want[order[i]], text(set, n));
			hold(RULE_OTHER, paths[i].judged || !paths[i].outdated, text(set, n));
		}
		cases++;
	} while (every_order && next_order(order, n));
	hold(RULE_ONE_STAYS, !judged || stay, text(set, n));
}

static void every_set(void)
{
	unsigned int set[PATHS];

	judge_set(set, 0, false);
	for (set[0] = 0; set[0] <= KINDS; set[0]++) {
		judge_set(set, 1, true);
		for (set[1] = set[0]; set[1] <= KINDS; set[1]++) {
			judge_set(set, 2, true);
			for (set[2] = set[1]; set[2] <= KINDS; set[2]++) {
				judge_set(set, 3, true);
				for (set[3] = set[2]; set[3] <= KINDS; set[3]++)
					judge_set(set, 4, set[3] < PLAIN);
			}
		}
	}
}

/* The cases a reader asks for, by hand: routes and which of them have left. */
static const struct {
	enum rule rule;
	size_t n;
	struct bgp_evpn_mobility_path paths[PATHS];
	bool left[PATHS];
} by_hand[] = {
#define R(m, s, num, ...)                                                                         \
	{ .judged = true,                                                                         \
	  .mac = { .octet = { 2, [5] = m } },                                                     \
	  .esi = { .val = { [9] = s } },                                                          \
	  .number = num,                                                                          \
	  ##__VA_ARGS__ }
	/* the dead leaf */
	{ RULE_SET, 2, { R(1, 0, 32), R(1, 0, 33) }, { true, false } },
	/* it knew the old number of the address */
	{ RULE_SET, 2, { R(1, 0, 32), R(2, 0, 33) }, { true, false } },
	/* equal ones share */
	{ RULE_SET, 2, { R(1, 0, 4), R(1, 0, 4) }, { false, false } },
	/* the leaves of one segment, one of them behind */
	{ RULE_SET, 3, { R(1, 7, 1), R(1, 7, 3), R(1, 0, 2) }, { false, false, true } },
	/* the segment it left */
	{ RULE_SET, 3, { R(1, 7, 1), R(1, 7, 1), R(1, 0, 2) }, { true, true, false } },
	{ RULE_SET, 2, { R(1, 0, 0, .is_static = true), R(1, 0, 5) }, { false, true } },
	/* the gateway address that each leaf has */
	{ RULE_SET,
	  2,
	  { R(1, 0, 0, .is_static = true), R(1, 0, 3, .is_static = true) },
	  { false, false } },
	{ RULE_TWO_MACS,
	  2,
	  { R(1, 0, 1, .is_static = true), R(2, 0, 3, .is_static = true) },
	  { false, false } },
	/* it did not know the old route */
	{ RULE_TWO_MACS, 2, { R(1, 0, 32), R(2, 0, 0) }, { false, false } },
	{ RULE_TWO_MACS, 3, { R(1, 0, 32), R(2, 0, 0), R(2, 0, 1) }, { false, true, true } },
	{ RULE_TWO_MACS, 2, { R(1, 0, 1, .immutable = true), R(2, 0, 5) }, { false, false } },
	/* the binding is the MAC's: where it is, its number says */
	{ RULE_TWO_MACS,
	  3,
	  { R(1, 0, 1, .immutable = true), R(1, 0, 2), R(2, 0, 5) },
	  { true, false, false } },
	{ RULE_TWO_MACS, 2, { R(1, 0, 0), R(2, 0, 0, .is_static = true) }, { true, false } },
	{ RULE_OTHER,
	  3,
	  { R(1, 0, 1), { .number = 9, .is_static = true }, R(1, 0, 2) },
	  { true, false, false } },
#undef R
};

static void cases_by_hand(void)
{
	struct bgp_evpn_mobility_path paths[PATHS];
	char what[32];

	for (size_t c = 0; c < array_size(by_hand); c++) {
		snprintfrr(what, sizeof(what), "case %zu by hand", c);
		memcpy(paths, by_hand[c].paths, sizeof(paths));
		bgp_evpn_mobility_judge(paths, by_hand[c].n);
		for (size_t i = 0; i < by_hand[c].n; i++)
			hold(by_hand[c].rule, paths[i].outdated == by_hand[c].left[i], what);
	}
}

/*
 * The selection of bgpd in small. The list is sorted, the first one is the
 * best, and those equal to it are used with it.
 */
struct table {
	const unsigned int *set;
	/* the numbers are read by the comparison itself, and there are no marks */
	bool by_pairs;
	unsigned int list[PATHS];
	bool outdated[PATHS];
	size_t n;
	/* this node's own route is there, of this kind */
	bool has_own;
	unsigned int own;
};

/* Above 0: a comes first. 0: they are used together, the older one comes first. */
static int table_cmp(const struct table *t, unsigned int a, unsigned int b)
{
	const struct kind *ka = &kinds[t->set[a]], *kb = &kinds[t->set[b]];

	if (!t->by_pairs)
		return (int)t->outdated[b] - (int)t->outdated[a];
	if (ka->segment && ka->segment == kb->segment)
		return 0;
	return numcmp(ka->rank, kb->rank);
}

static void table_put(struct table *t, unsigned int path)
{
	size_t at = 0;

	while (at < t->n && table_cmp(t, path, t->list[at]) <= 0)
		at++;
	memmove(&t->list[at + 1], &t->list[at], (t->n - at) * sizeof(t->list[0]));
	t->list[at] = path;
	t->n++;
}

static void table_take(struct table *t, unsigned int path)
{
	size_t at = 0;

	while (t->list[at] != path)
		at++;
	t->n--;
	memmove(&t->list[at], &t->list[at + 1], (t->n - at) * sizeof(t->list[0]));
}

/* The marks of the paths that are there, and each one that changes finds its place again. */
static void table_mark(struct table *t, unsigned int there)
{
	struct bgp_evpn_mobility_path paths[PATHS + 1];
	unsigned int at[PATHS], changed = 0;
	size_t n = 0;

	if (t->by_pairs)
		return;
	for (unsigned int i = 0; i < PATHS; i++) {
		if (!(there & (1U << i)))
			continue;
		at[n] = i;
		paths[n++] = path_of(t->set[i]);
	}
	if (t->has_own)
		paths[n] = path_of(t->own);
	bgp_evpn_mobility_judge(paths, n + t->has_own);
	for (size_t i = 0; i < n; i++) {
		if (paths[i].outdated == t->outdated[at[i]])
			continue;
		t->outdated[at[i]] = paths[i].outdated;
		table_take(t, at[i]);
		changed |= 1U << at[i];
	}
	for (unsigned int i = 0; i < PATHS; i++)
		if (changed & (1U << i))
			table_put(t, i);
}

/* The paths in use, a bit for each. None, where the best one has the mark: all have it then */
static unsigned int table_used(const struct table *t)
{
	unsigned int used = 0;

	if (t->n && t->outdated[t->list[0]])
		return 0;

	for (size_t i = 0; i < t->n; i++)
		if (table_cmp(t, t->list[i], t->list[0]) == 0)
			used |= 1U << t->list[i];
	return used;
}

/* used[there]: what the set of the paths that are there had in use, told once. */
static bool table_same(const struct table *t, unsigned int there, int *used)
{
	unsigned int now = table_used(t);

	cases++;
	if (used[there] < 0)
		used[there] = now;
	return (unsigned int)used[there] == now;
}

/* False: what is in use depends on the order in which the paths came and went. */
static bool arrivals(const unsigned int *set, bool by_pairs)
{
	unsigned int come[PATHS] = { 0, 1, 2, 3 }, go[PATHS];
	bool same = true, want[PATHS];
	int used[1U << PATHS];

	memset(used, 0xff, sizeof(used));
	/* the marks have one right answer, that of the rule */
	for (unsigned int there = 1; !by_pairs && there < array_size(used); there++) {
		unsigned int part[PATHS], at[PATHS];
		size_t n = 0;

		for (unsigned int i = 0; i < PATHS; i++) {
			if (there & (1U << i)) {
				at[n] = i;
				part[n++] = set[i];
			}
		}
		rule_of(part, n, want);
		used[there] = 0;
		for (size_t i = 0; i < n; i++)
			if (!want[i])
				used[there] |= 1 << at[i];
	}
	do {
		struct table full = { .set = set, .by_pairs = by_pairs };
		unsigned int there = 0;

		for (size_t i = 0; i < PATHS; i++) {
			there |= 1U << come[i];
			table_put(&full, come[i]);
			table_mark(&full, there);
			same &= table_same(&full, there, used);
		}
		for (unsigned int i = 0; i < PATHS; i++)
			go[i] = i;
		do {
			struct table t = full;

			there = (1U << PATHS) - 1;
			for (size_t i = 0; i < PATHS - 1; i++) {
				there &= ~(1U << go[i]);
				table_take(&t, go[i]);
				t.outdated[go[i]] = false;
				table_mark(&t, there);
				same &= table_same(&t, there, used);
			}
		} while (next_order(go, PATHS));
	} while (next_order(come, PATHS));
	return same;
}

static void every_arrival(void)
{
	/* one MAC: segments and numbers, and a static one with number 0 */
	unsigned int few[10], set[PATHS], n = 0;
	unsigned long depend = 0;

	for (unsigned int k = 0; k < PLAIN; k += 2)
		if (!kinds[k].is_static || (!kinds[k].number && !kinds[k].segment))
			few[n++] = k;
	assert(n == array_size(few));
	for (unsigned int a = 0; a < n; a++) {
		for (unsigned int b = a; b < n; b++) {
			for (unsigned int c = b; c < n; c++) {
				for (unsigned int d = c; d < n; d++) {
					set[0] = few[a];
					set[1] = few[b];
					set[2] = few[c];
					set[3] = few[d];
					hold(RULE_ARRIVAL, arrivals(set, false), text(set, PATHS));
					depend += !arrivals(set, true);
				}
			}
		}
	}
	hold(RULE_PAIRS, depend > 0, "no set does");
	printf("%lu sets depend on the order when two routes are compared by their numbers\n",
	       depend);
}

/* What the rule says of the paths that are there, with the own route beside them */
static void own_checked(const struct table *t, unsigned int there)
{
	unsigned int set[PATHS + 1], at[PATHS], want = 0, used = table_used(t);
	bool left[PATHS + 1];
	size_t n = 0;

	for (unsigned int i = 0; i < PATHS; i++) {
		if (there & (1U << i)) {
			at[n] = i;
			set[n++] = t->set[i];
		}
	}
	set[n] = t->own;
	rule_of(set, n + t->has_own, left);
	for (size_t i = 0; i < n; i++)
		if (!left[i])
			want |= 1U << at[i];
	cases++;
	hold(RULE_OWN, used == want, text(set, n + t->has_own));
	hold(RULE_EMPTY, used || !n || (t->has_own && !left[n]), text(set, n + t->has_own));
}

/*
 * The own route comes as the first of owns, gets the second and goes, at each
 * three places among the arrivals of the paths. Then the paths go.
 */
static void own_between(const unsigned int *set, size_t n, const unsigned int *owns)
{
	unsigned int come[PATHS] = { 0, 1, 2, 3 };

	do {
		for (size_t places = 0; places < (n + 1) * (n + 1) * (n + 1); places++) {
			const size_t at[3] = { places % (n + 1), places / (n + 1) % (n + 1),
					       places / (n + 1) / (n + 1) };
			struct table t = { .set = set };
			unsigned int there = 0;

			if (at[0] > at[1] || at[1] > at[2])
				continue;
			for (size_t i = 0; i <= n; i++) {
				for (unsigned int event = 0; event < array_size(at); event++) {
					if (at[event] != i)
						continue;
					t.has_own = event < 2;
					t.own = owns[event == 1];
					table_mark(&t, there);
					own_checked(&t, there);
				}
				if (i == n)
					break;
				there |= 1U << come[i];
				table_put(&t, come[i]);
				table_mark(&t, there);
				own_checked(&t, there);
			}
			/* it is here once more while they go */
			t.has_own = true;
			t.own = owns[0];
			table_mark(&t, there);
			own_checked(&t, there);
			for (size_t i = 0; i < n; i++) {
				there &= ~(1U << come[i]);
				table_take(&t, come[i]);
				t.outdated[come[i]] = false;
				table_mark(&t, there);
				own_checked(&t, there);
			}
		}
	} while (next_order(come, n));
}

static void every_own(void)
{
	/* a segment or none, the numbers 0 to 2, and static, of one MAC. Then another MAC */
	static const unsigned int some[] = { 0, 2, 6, 8, 12, 18, 1, 7, 13, PLAIN + 6, OTHER };
	static const unsigned int own_kinds[] = { 0, 6, 8, 12, 18, 13 };
	unsigned int set[PATHS] = {}, owns[2];

	for (size_t o = 0; o < array_size(own_kinds) * array_size(own_kinds); o++) {
		owns[0] = own_kinds[o % array_size(own_kinds)];
		owns[1] = own_kinds[o / array_size(own_kinds)];
		own_between(set, 0, owns);
		for (size_t a = 0; a < array_size(some); a++) {
			set[0] = some[a];
			own_between(set, 1, owns);
			for (size_t b = a; b < array_size(some); b++) {
				set[1] = some[b];
				own_between(set, 2, owns);
				for (size_t c = b; c < array_size(some); c++) {
					set[2] = some[c];
					own_between(set, 3, owns);
				}
			}
		}
	}
}

/*
 * A last choice at each place among up to two routes, with each own route and with
 * none. It changes nothing for the others, whose answer is that without it.
 */
static void every_last_choice(void)
{
	struct bgp_evpn_mobility_path paths[PATHS], plain[PATHS];
	unsigned int set[PATHS];
	size_t n, k;
	bool here;

	for (unsigned int own = 0; own <= KINDS; own++) {
		for (unsigned int a = 0; a <= KINDS + 1; a++) {
			for (unsigned int b = 0; b <= (a > KINDS ? 0 : KINDS); b++) {
				n = 0;
				if (a <= KINDS) {
					set[n++] = a;
					set[n++] = b;
				}
				/* own as OTHER: this node has no route that is judged */
				set[n++] = own;
				for (size_t i = 0; i < n; i++)
					plain[i] = path_of(set[i]);
				plain[n - 1].own = true;
				for (size_t at = 0; at <= n; at++) {
					for (size_t i = 0; i < n; i++)
						paths[i + (i >= at)] = plain[i];
					paths[at] = (struct bgp_evpn_mobility_path){
						.last_choice = true,
						.outdated = true,
					};
					bgp_evpn_mobility_judge(paths, n + 1);
					bgp_evpn_mobility_judge(plain, n);
					here = plain[n - 1].judged && !plain[n - 1].outdated;
					cases++;
					hold(RULE_LAST, paths[at].outdated == here, text(set, n));
					for (k = 0; k < n; k++)
						hold(RULE_LAST,
						     paths[k + (k >= at)].outdated ==
							     plain[k].outdated,
						     text(set, n));
				}
			}
		}
	}
}

int main(int argc, char **argv)
{
	bool failed = false;

	kinds_make();
	cases_by_hand();
	every_set();
	every_arrival();
	every_own();
	every_last_choice();
	for (size_t rule = 0; rule < array_size(rules); rule++) {
		printf("evpn mobility, %s: %s\n", rules[rule], broken[rule] ? "failed" : "OK");
		failed |= broken[rule];
	}
	printf("%lu cases\n", cases);
	return failed;
}
