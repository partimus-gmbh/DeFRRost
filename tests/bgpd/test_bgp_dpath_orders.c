// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The orders in which the messages of a fabric arrive: see test_bgp_dpath_orders.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "tests/bgpd/test_bgp_dpath_orders.h"

#define STATES	 60000
#define CHANNELS (LEAVES * LEAVES * TENANTS)

/*
 * The proof for every order of arrival. What each tenant of each leaf can ever tell is
 * a set. One step gives each of them the set of what it can tell where the others tell
 * anything of theirs. Where the sets shrink to one route each, every row of deliveries
 * comes to that end, whatever is late, doubled or crossed on the way, as long as the
 * last word of each leaf arrives (Uresin and Dubois, Parallel asynchronous algorithms,
 * J. ACM 37, 1990).
 */

static bool values_add(struct values *values, uint16_t number)
{
	for (unsigned int i = 0; i < values->count; i++)
		if (values->of[i] == number)
			return true;
	if (values->count == VALUES)
		return false;
	values->of[values->count++] = number;
	return true;
}

/* The paths that one source can give a table, one of them at a time, or none */
struct choice {
	unsigned int first, count;
	bool none;
};

struct choices {
	struct model_path path[LEAVES * TENANTS * SLOTS * VALUES];
	unsigned int paths;
	struct choice choice[2 * HOMES + LEAVES * TENANTS * SLOTS * KINDS];
	unsigned int count;
};

struct route_from {
	uint8_t leaf, tenant, slot;
};

/* The paths of one kind that the routes in may give the table, as one more choice */
static void choice_find(const struct ask *ask, uint8_t leaf, uint8_t tenant,
			const struct route_from *from, const struct values *may, uint8_t kind,
			struct choices *all)
{
	struct choice *made = &all->choice[all->count];
	struct model_path got[KINDS];

	*made = (struct choice){ .first = all->paths };
	for (unsigned int i = 0; i < may->count; i++) {
		if (!(kinds_of_route(ask, leaf, tenant, from->leaf, from->tenant, from->slot,
				     may->of[i], got) &
		      BIT(kind))) {
			made->none = true;
			continue;
		}
		assert(all->paths < array_size(all->path));
		all->path[all->paths++] = got[kind];
		made->count++;
	}
	if (made->count)
		all->count++;
}

static void choices_find(const struct ask *ask, uint8_t leaf, uint8_t tenant,
			 const struct box *box, struct choices *all)
{
	for (unsigned int i = 0; i < LEAVES * TENANTS * SLOTS; i++) {
		const struct route_from from = { i / SLOTS / TENANTS, i / SLOTS % TENANTS,
						 i % SLOTS };

		if (!hears(ask->net, leaf, from.leaf))
			continue;
		for (uint8_t kind = 0; kind < KINDS; kind++)
			choice_find(ask, leaf, tenant, &from,
				    &box->may[from.leaf][from.tenant][from.slot], kind, all);
	}
}

/* Whether path can be the best one where each other source gives what suits it */
static bool can_win(const struct net *net, uint8_t leaf, uint8_t tenant, const struct choices *all,
		    unsigned int own, const struct model_path *path)
{
	bool equal;

	for (unsigned int c = 0; c < all->count; c++) {
		const struct choice *choice = &all->choice[c];
		bool room = choice->none || c == own;

		for (unsigned int i = 0; i < choice->count && !room; i++)
			room = model_cmp(net, leaf, tenant, path, &all->path[choice->first + i],
					 &equal) < 0;
		if (!room)
			return false;
	}
	return true;
}

static bool tenant_box(const struct ask *ask, uint8_t leaf, uint8_t tenant, uint8_t sure,
		       uint8_t maybe, const struct box *box, struct values out[SLOTS])
{
	static struct choices all;
	const struct net *net = ask->net;
	const uint8_t slot = net->mode == MODE_GATEWAY_ALL ? 0 : 1;
	struct model_path home, found[2];
	bool has_home = false, sure_home = false, nothing = true, equal;
	uint16_t own = 0;

	all.paths = all.count = 0;
	for (uint8_t h = 0; h < net->homes; h++) {
		bool certain = sure & BIT(h);

		if (!((sure | maybe) & BIT(h)) || !table_of_homes(ask, leaf, tenant, BIT(h), found))
			continue;
		if (!found[0].leaked) {
			has_home = true;
			sure_home = certain;
			home = found[0];
			own = told(ask, leaf, tenant, &home, true);
			if (home.redistributed)
				continue;
		}
		all.choice[all.count++] = (struct choice){ all.paths, 1, !certain };
		all.path[all.paths++] = found[0];
	}
	choices_find(ask, leaf, tenant, box, &all);
	values_add(&out[0], 0);
	if (slot == 0 && has_home) {
		if (sure_home)
			out[0].count = 0;
		values_add(&out[0], own);
	}
	for (unsigned int c = 0; c < all.count; c++) {
		nothing &= all.choice[c].none;
		for (unsigned int i = 0; i < all.choice[c].count; i++) {
			const struct model_path *path = &all.path[all.choice[c].first + i];
			uint16_t tells = 0;

			if (!can_win(net, leaf, tenant, &all, c, path))
				continue;
			if (has_home && home.redistributed) {
				bool home_first = model_cmp(net, leaf, tenant, &home, path,
							    &equal) < 0;

				if (home_first && !values_add(&out[1], slot ? own : 0))
					return false;
				if (home_first && sure_home)
					continue;
			}
			if (net->mode == MODE_BEST || path->leaked)
				tells = told(ask, leaf, tenant, path, true);
			if (net->mode == MODE_GATEWAY && has_home) {
				if (!sure_home && !values_add(&out[1], tells))
					return false;
				tells = told_of_two(own, tells);
			}
			if (!values_add(&out[1], tells))
				return false;
		}
	}
	if (nothing) {
		if (!(has_home && home.redistributed && sure_home) && !values_add(&out[1], 0))
			return false;
		if (has_home && home.redistributed && !values_add(&out[1], slot ? own : 0))
			return false;
	}
	return true;
}

/* One step for every tenant. maybe: homes that can be there or not */
static bool box_step(const struct ask *ask, uint8_t sure, uint8_t maybe, const struct box *from,
		     struct box *to)
{
	memset(to, 0, sizeof(*to));
	for (uint8_t leaf = 0; leaf < ask->net->leaves; leaf++)
		for (uint8_t tenant = 0; tenant < TENANTS; tenant++) {
			if (!(ask->net->has[leaf] & BIT(tenant))) {
				values_add(&to->may[leaf][tenant][0], 0);
				values_add(&to->may[leaf][tenant][1], 0);
				continue;
			}
			if (!tenant_box(ask, leaf, tenant, sure, maybe, from,
					to->may[leaf][tenant]))
				return false;
		}
	return true;
}

static unsigned int box_size(const struct box *box)
{
	unsigned int size = 0;

	for (uint8_t leaf = 0; leaf < LEAVES; leaf++)
		for (uint8_t tenant = 0; tenant < TENANTS; tenant++)
			for (uint8_t slot = 0; slot < SLOTS; slot++)
				size += box->may[leaf][tenant][slot].count;
	return size;
}

/* Everything that can ever be told, whatever home comes and goes and whatever session is up */
static bool box_join(struct box *box, const struct box *more)
{
	for (unsigned int i = 0; i < LEAVES * TENANTS * SLOTS; i++) {
		const struct values *from =
			&more->may[i / SLOTS / TENANTS][i / SLOTS % TENANTS][i % SLOTS];
		struct values *to = &box->may[i / SLOTS / TENANTS][i / SLOTS % TENANTS][i % SLOTS];

		for (unsigned int k = 0; k < from->count; k++)
			if (!values_add(to, from->of[k]))
				return false;
	}
	return true;
}

static bool box_everything(const struct ask *asked, struct box *box)
{
	struct net wide = *asked->net;
	struct ask ask = *asked;
	unsigned int before = 0;
	static struct box next;

	ask.net = &wide;
	ask.any_router = true;
	memset(wide.down, 0, sizeof(wide.down));
	memset(box, 0, sizeof(*box));
	for (unsigned int i = 0; i < LEAVES * TENANTS * SLOTS; i++)
		values_add(&box->may[i / SLOTS / TENANTS][i / SLOTS % TENANTS][i % SLOTS], 0);
	while (box_size(box) != before) {
		before = box_size(box);
		/* a home at every place, one place at a time beside what is there */
		for (unsigned int i = 0; i < asked->net->homes * LEAVES * TENANTS; i++) {
			struct home *home = &wide.home[i / TENANTS / LEAVES];

			home->leaf = i / TENANTS % LEAVES;
			home->tenant = i % TENANTS;
			if (home->leaf < wide.leaves && wide.has[home->leaf] & BIT(home->tenant) &&
			    (!box_step(&ask, 0, BIT(i / TENANTS / LEAVES), box, &next) ||
			     as_runaway || !box_join(box, &next)))
				return false;
			*home = asked->net->home[i / TENANTS / LEAVES];
		}
	}
	return true;
}

/* Whether the sets shrink to one route each, which is the end then */
bool box_shrinks(const struct ask *ask, const struct box *everything, struct heard heard[LEAVES])
{
	static struct box now, next;
	unsigned int size = box_size(everything), after;
	unsigned int single = LEAVES * TENANTS * SLOTS;

	now = *everything;
	for (;;) {
		if (!box_step(ask, ask->homes, 0, &now, &next))
			return false;
		for (uint8_t leaf = ask->net->leaves; leaf < LEAVES; leaf++)
			for (uint8_t tenant = 0; tenant < TENANTS; tenant++)
				for (uint8_t slot = 0; slot < SLOTS; slot++)
					values_add(&next.may[leaf][tenant][slot], 0);
		after = box_size(&next);
		now = next;
		if (after >= size)
			break;
		size = after;
	}
	/* the last step gave the same sets again */
	if (after != single)
		return false;
	memset(heard, 0, sizeof(*heard) * LEAVES);
	for (uint8_t leaf = 0; leaf < ask->net->leaves; leaf++)
		for (uint8_t other = 0; other < ask->net->leaves; other++)
			if (hears(ask->net, leaf, other))
				for (uint8_t tenant = 0; tenant < TENANTS; tenant++)
					for (uint8_t slot = 0; slot < SLOTS; slot++)
						heard[leaf].of[other][tenant][slot] =
							now.may[other][tenant][slot].of[0];
	return true;
}

/*
 * Every order of arrival, one by one: a message of a leaf about a tenant at a time, two
 * leaves whose messages cross, and all at once.
 */

struct edge {
	uint32_t from, to;
	uint64_t delivers;
};

struct orders {
	struct state *state;
	uint64_t *pending;
	uint32_t *hash;
	unsigned int count, first_settled;
	struct edge *edge;
	unsigned int edges, room;
	bool given_up;
};

static struct orders orders;

#define STATE_HASH (1u << 18)

static uint32_t state_add(const struct state *state)
{
	uint32_t at = hash_bytes(state, sizeof(*state)) % STATE_HASH;

	for (; orders.hash[at]; at = (at + 1) % STATE_HASH)
		if (!memcmp(&orders.state[orders.hash[at] - 1], state, sizeof(*state)))
			return orders.hash[at] - 1;
	if (orders.count == STATES) {
		orders.given_up = true;
		return 0;
	}
	orders.state[orders.count] = *state;
	orders.hash[at] = ++orders.count;
	return orders.count - 1;
}

static void edge_add(uint32_t from, uint32_t to, uint64_t delivers)
{
	if (orders.edges == orders.room) {
		orders.room = orders.room ? orders.room * 2 : 4096;
		orders.edge = realloc(orders.edge, orders.room * sizeof(*orders.edge));
		assert(orders.edge);
	}
	orders.edge[orders.edges++] = (struct edge){ from, to, delivers };
}

static uint64_t channel(uint8_t leaf, uint8_t other, uint8_t tenant)
{
	return 1ull << ((leaf * LEAVES + other) * TENANTS + tenant);
}

static void all_tell(const struct ask *ask, const struct state *state, struct heard *tells)
{
	memset(tells, 0, sizeof(*tells));
	for (uint8_t leaf = 0; leaf < ask->net->leaves; leaf++)
		leaf_tells(ask, leaf, &state->heard[leaf], tells->of[leaf]);
}

/* What is told and not heard yet, a bit for each leaf that hears, one that tells, and tenant */
static uint64_t pending_of(const struct net *net, const struct state *state,
			   const struct heard *tells)
{
	uint64_t pending = 0;

	for (uint8_t leaf = 0; leaf < net->leaves; leaf++)
		for (uint8_t other = 0; other < net->leaves; other++)
			for (uint8_t tenant = 0; tenant < TENANTS; tenant++)
				if (hears(net, leaf, other) && wants(net, leaf, tenant) &&
				    memcmp(state->heard[leaf].of[other][tenant],
					   tells->of[other][tenant],
					   sizeof(tells->of[other][tenant])))
					pending |= channel(leaf, other, tenant);
	return pending;
}

static void deliver(struct state *state, const struct heard *tells, uint64_t some)
{
	for (uint8_t leaf = 0; leaf < LEAVES; leaf++)
		for (uint8_t other = 0; other < LEAVES; other++)
			for (uint8_t tenant = 0; tenant < TENANTS; tenant++)
				if (some & channel(leaf, other, tenant))
					memcpy(state->heard[leaf].of[other][tenant],
					       tells->of[other][tenant],
					       sizeof(tells->of[other][tenant]));
}

static uint64_t crossing(uint8_t one, uint8_t two)
{
	uint64_t both = 0;

	for (uint8_t tenant = 0; tenant < TENANTS; tenant++)
		both |= channel(one, two, tenant) | channel(two, one, tenant);
	return both;
}

static void state_go(uint32_t from, const struct heard *tells, uint64_t some)
{
	struct state next = orders.state[from];

	some &= orders.pending[from];
	if (!some || orders.given_up)
		return;
	deliver(&next, tells, some);
	edge_add(from, state_add(&next), some);
}

static void state_next(const struct ask *ask, uint32_t from)
{
	struct heard tells;

	all_tell(ask, &orders.state[from], &tells);
	orders.pending[from] = pending_of(ask->net, &orders.state[from], &tells);
	if (!orders.pending[from])
		return;
	for (unsigned int bit = 0; bit < CHANNELS; bit++)
		state_go(from, &tells, 1ull << bit);
	for (uint8_t one = 0; one < LEAVES; one++)
		for (uint8_t two = one + 1; two < LEAVES; two++)
			state_go(from, &tells, crossing(one, two));
	state_go(from, &tells, ~0ull);
}

/* Whether a group of states leads round without an end while every message is delivered */
static bool orders_restless(void)
{
	unsigned int n = orders.count, top = 0, depth = 0, seen = 0;
	uint32_t *start = calloc(n + 2, sizeof(*start)), *next = malloc(n * sizeof(*next));
	uint32_t *low = malloc(n * sizeof(*low)), *number = calloc(n, sizeof(*number));
	uint32_t *stack = malloc(n * sizeof(*stack)), *call = malloc(n * sizeof(*call));
	uint32_t *group = calloc(n, sizeof(*group));
	uint32_t *to = malloc((orders.edges + 1) * sizeof(*to));
	uint64_t *done, *always;
	unsigned int groups = 0;
	bool restless = false;

	for (unsigned int e = 0; e < orders.edges; e++)
		start[orders.edge[e].from + 1]++;
	for (unsigned int i = 0; i < n; i++)
		start[i + 1] += start[i];
	memcpy(next, start, n * sizeof(*next));
	for (unsigned int e = 0; e < orders.edges; e++)
		to[next[orders.edge[e].from]++] = orders.edge[e].to;
	memcpy(next, start, n * sizeof(*next));
	for (unsigned int root = 0; root < n; root++) {
		if (number[root])
			continue;
		call[depth++] = root;
		number[root] = low[root] = ++seen;
		stack[top++] = root;
		while (depth) {
			uint32_t at = call[depth - 1];

			if (next[at] < start[at + 1]) {
				uint32_t child = to[next[at]++];

				if (!number[child]) {
					number[child] = low[child] = ++seen;
					stack[top++] = child;
					call[depth++] = child;
				} else if (!group[child])
					low[at] = MIN(low[at], number[child]);
				continue;
			}
			depth--;
			if (depth)
				low[call[depth - 1]] = MIN(low[call[depth - 1]], low[at]);
			if (low[at] == number[at]) {
				groups++;
				do
					group[stack[--top]] = groups;
				while (stack[top] != at);
			}
		}
	}
	/* a group with an edge inside, in which no message waits for ever */
	done = calloc(groups + 1, sizeof(*done));
	always = malloc((groups + 1) * sizeof(*always));
	memset(always, 0xff, (groups + 1) * sizeof(*always));
	for (unsigned int e = 0; e < orders.edges; e++)
		if (group[orders.edge[e].from] == group[orders.edge[e].to])
			done[group[orders.edge[e].from]] |= orders.edge[e].delivers;
	for (unsigned int i = 0; i < n; i++)
		always[group[i]] &= orders.pending[i];
	for (unsigned int g = 1; g <= groups; g++)
		if (done[g] && !(always[g] & ~done[g]))
			restless = true;
	free(start);
	free(next);
	free(low);
	free(number);
	free(stack);
	free(call);
	free(group);
	free(to);
	free(done);
	free(always);
	return restless;
}

/* Some rows of deliveries where there are too many: all at once, and drawn ones */
/* One of the messages that wait, by number */
static uint64_t drawn_one(uint64_t pending, uint32_t number)
{
	for (number %= __builtin_popcountll(pending); number; number--)
		pending &= pending - 1;
	return pending & -pending;
}

static unsigned int orders_draw(const struct ask *ask, const struct state *begin,
				unsigned int begins, struct state **end, bool *restless)
{
	const unsigned int rows = 60, longest = 4000;
	unsigned int ends = 0, step;
	uint32_t drawn = 1;

	*end = malloc(rows * sizeof(**end));
	for (unsigned int row = 0; row < rows; row++) {
		struct state state = begin[row % begins];
		struct heard tells;
		uint64_t pending;

		as_runaway = false;
		for (step = 0; step < longest && !as_runaway; step++) {
			all_tell(ask, &state, &tells);
			pending = pending_of(ask->net, &state, &tells);
			if (!pending)
				break;
			drawn = drawn * 1103515245u + 12345u;
			deliver(&state, &tells, row ? drawn_one(pending, drawn >> 16) : pending);
		}
		if (as_runaway || step == longest)
			*restless = true;
		else
			(*end)[ends++] = state;
	}
	return ends;
}

/* All ends from the states in begin, into end */
unsigned int orders_walk(const struct ask *ask, const struct state *begin, unsigned int begins,
			 struct state **end, bool *restless, bool *drawn)
{
	unsigned int ends = 0;

	if (!orders.state) {
		orders.state = malloc(STATES * sizeof(*orders.state));
		orders.pending = malloc(STATES * sizeof(*orders.pending));
		orders.hash = malloc(STATE_HASH * sizeof(*orders.hash));
		assert(orders.state && orders.pending && orders.hash);
	}
	memset(orders.hash, 0, STATE_HASH * sizeof(*orders.hash));
	orders.count = orders.edges = 0;
	orders.given_up = false;
	for (unsigned int i = 0; i < begins; i++)
		state_add(&begin[i]);
	for (unsigned int i = 0; i < orders.count && !orders.given_up && !as_runaway; i++)
		state_next(ask, i);
	if (orders.given_up || as_runaway) {
		*drawn = true;
		return orders_draw(ask, begin, begins, end, restless);
	}
	*restless |= orders_restless();
	for (unsigned int i = 0; i < orders.count; i++)
		ends += !orders.pending[i];
	*end = malloc((ends + 1) * sizeof(**end));
	ends = 0;
	for (unsigned int i = 0; i < orders.count; i++)
		if (!orders.pending[i])
			(*end)[ends++] = orders.state[i];
	return ends;
}

/* The same for every place of the homes and every session, so it is kept for the next one */
bool everything_of(const struct ask *ask, struct box *everything)
{
	static struct net last;
	static bool known, found;
	struct net net;

	memcpy(&net, ask->net, sizeof(net));
	memset(net.down, 0, sizeof(net.down));
	for (uint8_t h = 0; h < HOMES; h++)
		net.home[h].leaf = net.home[h].tenant = 0;
	if (!known || memcmp(&net, &last, sizeof(net))) {
		memcpy(&last, &net, sizeof(net));
		as_runaway = false;
		found = box_everything(ask, everything);
		known = true;
	}
	return found;
}
