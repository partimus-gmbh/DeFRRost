// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Who gives a BFD session its own layer and its profile
 * (bfd_owner_resolve()), then its settings (bfd_settings_resolve()), over
 * every order of events.
 *
 * The space: the configured entry absent, present without a profile, or
 * present naming profile "pe". Three clients, each absent or registered
 * with one of two contents: client 0 with values of its own and profile
 * "slow", or other values and no profile; client 1 with profile "medium"
 * alone, or values alone; client 2 with a value or two and profile
 * "fast", or with nothing (it asks for the defaults). Client 0 asks for
 * the C bit with its first content, client 1 with its second. Four profiles
 * ("fast", "medium", "pe", "slow"), each absent or with one of two sets
 * of values. That is 3 * 3^3 * 3^4 = 6561 fact states. The values lie on
 * both sides of the defaults, and the settings each layer sets differ, so
 * that every source wins some setting somewhere. Every answer is taken
 * for every kind of session.
 *
 * The events: each of the facts above set to each of its values, so a
 * profile appears, changes and goes, and a client registers again with
 * another content or ends, also when that changes nothing. The store keeps
 * what bfdd keeps: the entry, the profiles, and the registrations in the
 * order of each client's first one, a new one of a client replacing its
 * last in place, an end keeping the order of the others.
 *
 * The walk takes every sequence of events, of any length, as the stores
 * they leave: a store is its facts and the order of its registrations,
 * and the answer of the code is a function of the store, so two sequences
 * that leave the same store have the same answer. The walk visits each
 * store reachable from the empty one once (breadth first, so the sequence
 * it prints for a failure is a shortest one). The answer (who, the
 * profile, the C bit, the settings of every kind) must be the same for every store
 * with the same facts, and be the rule's answer for them (the rule written
 * out below, from the facts alone). Every fact state must be reached.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "printfrr.h"

#include "bfdd/bfd_settings.h"

#define CLIENTS	 3
#define PROFILES 4
/* the values of each fact: absent and two others */
#define VALUES 3

#define BIT(s) BFD_SET_BIT(BFD_SET_##s)
#define ALL    ((1u << BFD_SET_COUNT) - 1)

/* in byte order */
static const char *const profile_names[PROFILES] = { "fast", "medium", "pe", "slow" };

/* The key chain "kcN": one pointer per name, as bfdd holds key chain names. */
static const char *chain_name(unsigned int n)
{
	static char names[32][8];

	assert(n < array_size(names));
	snprintfrr(names[n], sizeof(names[n]), "kc%u", n);
	return names[n];
}
/* the profile each client's content A names (content B names none) */
static const char *const client_profiles[CLIENTS] = { "slow", "medium", "fast" };
/* whether each client's content A and B asks for the C bit */
static const bool client_cbits[CLIENTS][2] = { { true, false }, { false, true }, { false, false } };

/* The facts. */
enum entry_fact { NO_ENTRY, ENTRY_WITHOUT, ENTRY_WITH };
enum reg_fact { NO_REG, REG_A, REG_B };
enum profile_fact { NO_PROFILE, VALUES_1, VALUES_2 };

struct facts {
	enum entry_fact entry;
	enum reg_fact reg[CLIENTS];
	enum profile_fact profile[PROFILES];
};

#define FACT_STATES 6561

static unsigned int facts_key(const struct facts *f)
{
	unsigned int key = f->entry;
	int i;

	for (i = 0; i < CLIENTS; i++)
		key = key * VALUES + f->reg[i];
	for (i = 0; i < PROFILES; i++)
		key = key * VALUES + f->profile[i];
	return key;
}

/* An event: what it changes and to what. */
enum target { ENTRY, CLIENT, PROFILE };
struct event {
	enum target target;
	/* the client or the profile */
	int which;
	/* the fact it leaves: an enum entry_fact, reg_fact or profile_fact */
	int fact;
};

#define EVENTS ((1 + CLIENTS + PROFILES) * VALUES)
static struct event events[EVENTS];

/* A layer's value of an ordered setting, or the flag, as a number. */
static uint32_t layer_get(const struct bfd_layer *l, enum bfd_setting s)
{
	switch (s) {
	case BFD_SET_DETECT_MULT:
		return l->detect_mult;
	case BFD_SET_MIN_TX:
		return l->min_tx;
	case BFD_SET_MIN_RX:
		return l->min_rx;
	case BFD_SET_ECHO_TX:
		return l->echo_tx;
	case BFD_SET_ECHO_RX:
		return l->echo_rx;
	case BFD_SET_MIN_TTL:
		return l->min_ttl;
	case BFD_SET_PASSIVE:
		return l->passive;
	case BFD_SET_LOG_CHANGES:
		return l->log_changes;
	case BFD_SET_ADMIN_DOWN:
		return l->admin_down;
	case BFD_SET_DEMAND:
		return l->demand;
	case BFD_SET_ECHO:
		return l->echo;
	case BFD_SET_AUTH:
	case BFD_SET_COUNT:
		break;
	}
	return 0;
}

static void layer_put(struct bfd_layer *l, enum bfd_setting s, uint32_t v)
{
	l->set |= BFD_SET_BIT(s);
	switch (s) {
	case BFD_SET_DETECT_MULT:
		l->detect_mult = v;
		return;
	case BFD_SET_MIN_TX:
		l->min_tx = v;
		return;
	case BFD_SET_MIN_RX:
		l->min_rx = v;
		return;
	case BFD_SET_ECHO_TX:
		l->echo_tx = v;
		return;
	case BFD_SET_ECHO_RX:
		l->echo_rx = v;
		return;
	case BFD_SET_MIN_TTL:
		l->min_ttl = v;
		return;
	case BFD_SET_PASSIVE:
		l->passive = v;
		return;
	case BFD_SET_LOG_CHANGES:
		l->log_changes = v;
		return;
	case BFD_SET_ADMIN_DOWN:
		l->admin_down = v;
		return;
	case BFD_SET_DEMAND:
		l->demand = v;
		return;
	case BFD_SET_ECHO:
		l->echo = v;
		return;
	case BFD_SET_AUTH:
		l->key_chain = chain_name(v);
		return;
	case BFD_SET_COUNT:
		break;
	}
}

static void settings_put(struct bfd_settings *st, enum bfd_setting s, uint32_t v)
{
	switch (s) {
	case BFD_SET_DETECT_MULT:
		st->detect_mult = v;
		return;
	case BFD_SET_MIN_TX:
		st->min_tx = v;
		return;
	case BFD_SET_MIN_RX:
		st->min_rx = v;
		return;
	case BFD_SET_ECHO_TX:
		st->echo_tx = v;
		return;
	case BFD_SET_ECHO_RX:
		st->echo_rx = v;
		return;
	case BFD_SET_MIN_TTL:
		st->min_ttl = v;
		return;
	case BFD_SET_PASSIVE:
		st->passive = v;
		return;
	case BFD_SET_LOG_CHANGES:
		st->log_changes = v;
		return;
	case BFD_SET_ADMIN_DOWN:
	case BFD_SET_DEMAND:
	case BFD_SET_ECHO:
	case BFD_SET_AUTH:
	case BFD_SET_COUNT:
		break;
	}
}

/*
 * The rule for a session several clients share without an entry, written
 * out. The ordered settings and which value of two is the more demanding:
 * the smaller detect multiplier and intervals, the larger minimum TTL,
 * active (passive only where both are), the log where either has it. The
 * others come from one profile.
 */
static const enum bfd_setting ordered[] = {
	BFD_SET_DETECT_MULT, BFD_SET_MIN_TX,  BFD_SET_MIN_RX,  BFD_SET_ECHO_TX,
	BFD_SET_ECHO_RX,     BFD_SET_MIN_TTL, BFD_SET_PASSIVE, BFD_SET_LOG_CHANGES,
};

static uint32_t default_of(enum bfd_setting s)
{
	switch (s) {
	case BFD_SET_DETECT_MULT:
		return 3;
	case BFD_SET_MIN_TX:
	case BFD_SET_MIN_RX:
		return 300000;
	case BFD_SET_ECHO_TX:
	case BFD_SET_ECHO_RX:
		return 50000;
	case BFD_SET_MIN_TTL:
		return 254;
	case BFD_SET_PASSIVE:
	case BFD_SET_LOG_CHANGES:
	case BFD_SET_ADMIN_DOWN:
	case BFD_SET_DEMAND:
	case BFD_SET_ECHO:
	case BFD_SET_AUTH:
	case BFD_SET_COUNT:
		break;
	}
	return 0;
}

static uint32_t more_demanding(enum bfd_setting s, uint32_t a, uint32_t b)
{
	switch (s) {
	case BFD_SET_MIN_TTL:
		return a > b ? a : b;
	case BFD_SET_PASSIVE:
		return a && b;
	case BFD_SET_LOG_CHANGES:
		return a || b;
	case BFD_SET_DETECT_MULT:
	case BFD_SET_MIN_TX:
	case BFD_SET_MIN_RX:
	case BFD_SET_ECHO_TX:
	case BFD_SET_ECHO_RX:
	case BFD_SET_ADMIN_DOWN:
	case BFD_SET_DEMAND:
	case BFD_SET_ECHO:
	case BFD_SET_AUTH:
	case BFD_SET_COUNT:
		break;
	}
	return a < b ? a : b;
}

/* What one client asks for: its own value, else its profile's, else the default. */
static uint32_t asks_for(const struct bfd_layer *own, const struct bfd_layer *profile,
			 enum bfd_setting s)
{
	if (own->set & BFD_SET_BIT(s))
		return layer_get(own, s);
	if (profile && (profile->set & BFD_SET_BIT(s)))
		return layer_get(profile, s);
	return default_of(s);
}

/*
 * The layers of the walk: a value of each setting on either side of the
 * default (vary() runs over -2..2 with the seed), the settings a layer sets
 * from its mask.
 */
static int vary(unsigned int seed, unsigned int k)
{
	return (int)((seed * k + k) % 5) - 2;
}

static void layer_of(struct bfd_layer *l, uint32_t mask, unsigned int seed)
{
	memset(l, 0, sizeof(*l));
	l->set = mask;
	l->detect_mult = 4 + vary(seed, 1);
	l->min_tx = 300000 + 100000 * vary(seed, 2);
	l->min_rx = 300000 + 100000 * vary(seed, 3);
	l->echo_tx = 50000 + 20000 * vary(seed, 4);
	l->echo_rx = 50000 + 20000 * vary(seed, 6);
	l->min_ttl = 253 + vary(seed, 7);
	l->passive = seed % 3 != 0;
	l->log_changes = seed % 4 >= 2;
	l->admin_down = seed % 2;
	l->demand = seed % 5 >= 2;
	l->echo = seed % 3 == 1;
	l->key_chain = chain_name(seed);
	l->meticulous = seed % 4 == 1;
}

static struct bfd_layer entry_layer, client_layers[CLIENTS][2], profile_layers[PROFILES][2];

static void layers_init(void)
{
	static const uint32_t client_masks[CLIENTS][2] = {
		{ BIT(DETECT_MULT) | BIT(MIN_TX) | BIT(PASSIVE) | BIT(ADMIN_DOWN) | BIT(AUTH) |
			  BIT(ECHO_RX),
		  BIT(MIN_RX) | BIT(ECHO_TX) | BIT(MIN_TTL) | BIT(LOG_CHANGES) | BIT(DEMAND) },
		{ 0, BIT(DETECT_MULT) | BIT(MIN_RX) | BIT(ECHO_RX) | BIT(MIN_TTL) | BIT(PASSIVE) |
			     BIT(ECHO) },
		{ BIT(MIN_TX) | BIT(ECHO_TX) | BIT(LOG_CHANGES), 0 },
	};
	static const uint32_t profile_masks[PROFILES][2] = {
		/* fast */
		{ BIT(DETECT_MULT) | BIT(ECHO_RX) | BIT(MIN_TTL) | BIT(LOG_CHANGES) | BIT(AUTH) |
			  BIT(PASSIVE),
		  ALL },
		/* medium */
		{ BIT(DETECT_MULT) | BIT(MIN_TX) | BIT(MIN_RX) | BIT(PASSIVE) | BIT(LOG_CHANGES) |
			  BIT(DEMAND) | BIT(AUTH),
		  BIT(ECHO_TX) | BIT(ECHO_RX) | BIT(MIN_TTL) | BIT(ADMIN_DOWN) | BIT(ECHO) },
		/* pe */
		{ BIT(MIN_TX) | BIT(AUTH), ALL },
		/* slow */
		{ ALL, BIT(MIN_TX) | BIT(PASSIVE) | BIT(MIN_RX) },
	};
	int c, p, v;

	layer_of(&entry_layer, BIT(DETECT_MULT) | BIT(MIN_TX) | BIT(PASSIVE) | BIT(AUTH), 1);
	for (c = 0; c < CLIENTS; c++)
		for (v = 0; v < 2; v++)
			layer_of(&client_layers[c][v], client_masks[c][v], 2 + 2 * c + v);
	for (p = 0; p < PROFILES; p++)
		for (v = 0; v < 2; v++)
			layer_of(&profile_layers[p][v], profile_masks[p][v], 8 + 2 * p + v);
}

/* The profile of that name in the facts, NULL where there is none. */
static const struct bfd_layer *profile_lookup(const struct facts *f, const char *name)
{
	int p;

	if (!name)
		return NULL;
	for (p = 0; p < PROFILES; p++)
		if (!strcmp(profile_names[p], name))
			return f->profile[p] == NO_PROFILE ? NULL
							   : &profile_layers[p][f->profile[p] - 1];
	return NULL;
}

/* The store, as bfdd keeps it: the facts and the order of the registrations. */
struct store {
	struct facts facts;
	int order[CLIENTS];
	int nregs;
};

#define ORDERS	   64 /* (CLIENTS + 1)^CLIENTS */
#define STORE_KEYS (FACT_STATES * ORDERS)

static unsigned int store_key(const struct store *st)
{
	unsigned int order = 0;
	int i;

	for (i = 0; i < CLIENTS; i++)
		order = order * (CLIENTS + 1) + (i < st->nregs ? st->order[i] : CLIENTS);
	return facts_key(&st->facts) * ORDERS + order;
}

static void store_event(struct store *st, const struct event *ev)
{
	int i;

	switch (ev->target) {
	case ENTRY:
		st->facts.entry = ev->fact;
		return;
	case PROFILE:
		st->facts.profile[ev->which] = ev->fact;
		return;
	case CLIENT:
		break;
	}
	for (i = 0; i < st->nregs; i++)
		if (st->order[i] == ev->which)
			break;
	st->facts.reg[ev->which] = ev->fact;
	if (ev->fact == NO_REG) {
		if (i < st->nregs) {
			memmove(&st->order[i], &st->order[i + 1],
				(st->nregs - i - 1) * sizeof(st->order[0]));
			st->nregs--;
		}
		return;
	}
	if (i == st->nregs)
		st->order[st->nregs++] = ev->which;
}

/* The answer: who, the profile's name, the C bit, the settings of every kind. */
struct answer {
	enum bfd_owner_source source;
	char profile[16];
	bool cbit;
	struct bfd_settings settings[BFD_KIND_COUNT];
};

/* The answer of the code bfdd runs, on the store, as bfd_session_apply() asks it. */
static void store_answer(const struct store *st, struct answer *a)
{
	const struct facts *f = &st->facts;
	struct bfd_client_reg regs[CLIENTS] = {};
	struct bfd_owner owner;
	int i, kind;

	for (i = 0; i < st->nregs; i++) {
		int c = st->order[i];
		const struct bfd_layer *profile;

		regs[i].id = c;
		regs[i].layer = client_layers[c][f->reg[c] - 1];
		regs[i].cbit = client_cbits[c][f->reg[c] - 1];
		regs[i].profile = f->reg[c] == REG_A ? client_profiles[c] : "";
		profile = profile_lookup(f, regs[i].profile);
		if (profile)
			regs[i].profile_layer = *profile;
	}
	memset(a, 0, sizeof(*a));
	for (kind = 0; kind < BFD_KIND_COUNT; kind++) {
		bfd_owner_resolve(kind, f->entry == NO_ENTRY ? NULL : &entry_layer,
				  f->entry == ENTRY_WITH ? "pe" : NULL, regs, st->nregs, &owner);
		a->source = owner.source;
		a->cbit = owner.cbit;
		snprintfrr(a->profile, sizeof(a->profile), "%s",
			   owner.profile ? owner.profile : "");
		if (owner.source == BFD_OWNER_NONE)
			continue;
		bfd_settings_resolve(kind, owner.layer, profile_lookup(f, owner.profile),
				     &a->settings[kind]);
	}
}

/* The rule, from the facts alone. */
static void rule_answer(const struct facts *f, struct answer *a)
{
	const char *clients_profile = NULL, *profile = NULL;
	const struct bfd_layer *layer = NULL;
	int c, n = 0, only = -1, kind;
	size_t i;

	memset(a, 0, sizeof(*a));
	for (c = 0; c < CLIENTS; c++) {
		if (f->reg[c] == NO_REG)
			continue;
		n++;
		only = c;
		/* set beats clear, an entry has no say */
		a->cbit = a->cbit || client_cbits[c][f->reg[c] - 1];
		if (f->reg[c] == REG_A &&
		    (!clients_profile || strcmp(client_profiles[c], clients_profile) < 0))
			clients_profile = client_profiles[c];
	}
	if (f->entry != NO_ENTRY) {
		a->source = BFD_OWNER_ENTRY;
		layer = &entry_layer;
		/* the entry's profile, none where it names none */
		profile = f->entry == ENTRY_WITH ? "pe" : NULL;
	} else if (n == 1) {
		a->source = BFD_OWNER_CLIENT;
		layer = &client_layers[only][f->reg[only] - 1];
		profile = f->reg[only] == REG_A ? client_profiles[only] : NULL;
	} else if (n > 1) {
		a->source = BFD_OWNER_CLIENTS;
		profile = clients_profile;
	} else {
		a->source = BFD_OWNER_NONE;
		return;
	}
	snprintfrr(a->profile, sizeof(a->profile), "%s", profile ? profile : "");
	for (kind = 0; kind < BFD_KIND_COUNT; kind++) {
		struct bfd_settings *st = &a->settings[kind];
		uint32_t applies = bfd_settings_applying(kind);

		bfd_settings_resolve(kind, layer, profile_lookup(f, profile), st);
		if (a->source != BFD_OWNER_CLIENTS)
			continue;
		for (i = 0; i < array_size(ordered); i++) {
			enum bfd_setting s = ordered[i];
			bool first = true;
			uint32_t v = 0;

			if (!(applies & BFD_SET_BIT(s)))
				continue;
			for (c = 0; c < CLIENTS; c++) {
				uint32_t asks;

				if (f->reg[c] == NO_REG)
					continue;
				asks = asks_for(&client_layers[c][f->reg[c] - 1],
						f->reg[c] == REG_A
							? profile_lookup(f, client_profiles[c])
							: NULL,
						s);
				v = first ? asks : more_demanding(s, v, asks);
				first = false;
			}
			settings_put(st, s, v);
		}
	}
}

/* The walk: every store reachable from the empty one, breadth first. */
struct node {
	struct store st;
	int parent;
	int event;
};

static struct node *queue;
static bool *visited;
static struct answer first_answer[FACT_STATES];
static bool seen[FACT_STATES];
static unsigned long stores, order_failures, rule_failures;

static void describe(int index)
{
	static const char *const targets[] = { "entry", "client", "profile" };
	int path[64], len = 0;

	for (; index > 0 && len < 64; index = queue[index].parent)
		path[len++] = queue[index].event;
	while (len-- > 0)
		printf(" %s%d=%d", targets[events[path[len]].target], events[path[len]].which,
		       events[path[len]].fact);
	printf("\n");
}

static void first_difference(const struct answer *got, const struct answer *want)
{
	int kind;

	for (kind = 0; kind < BFD_KIND_COUNT; kind++) {
		const struct bfd_settings *g = &got->settings[kind], *w = &want->settings[kind];

		if (!memcmp(g, w, sizeof(*g)))
			continue;
		printf("  kind %d: mult %u/%u tx %u/%u rx %u/%u etx %u/%u erx %u/%u ttl %u/%u passive %d/%d log %d/%d down %d/%d demand %d/%d echo %d/%d kc '%s'/'%s'\n",
		       kind, g->detect_mult, w->detect_mult, g->min_tx, w->min_tx, g->min_rx,
		       w->min_rx, g->echo_tx, w->echo_tx, g->echo_rx, w->echo_rx, g->min_ttl,
		       w->min_ttl, g->passive, w->passive, g->log_changes, w->log_changes,
		       g->admin_down, w->admin_down, g->demand, w->demand, g->echo, w->echo,
		       g->key_chain, w->key_chain);
		return;
	}
}

static void check_store(int index)
{
	const struct store *st = &queue[index].st;
	unsigned int key = facts_key(&st->facts);
	struct answer got, want;

	stores++;
	store_answer(st, &got);
	rule_answer(&st->facts, &want);
	if (memcmp(&got, &want, sizeof(got)) && rule_failures++ < 5) {
		printf("not the rule's answer (source %d '%s' cbit %d where %d '%s' cbit %d, got/want) after:",
		       got.source, got.profile, got.cbit, want.source, want.profile, want.cbit);
		describe(index);
		first_difference(&got, &want);
	}
	if (!seen[key]) {
		seen[key] = true;
		first_answer[key] = got;
	} else if (memcmp(&got, &first_answer[key], sizeof(got)) && order_failures++ < 5) {
		printf("another answer for the same facts (source %d '%s' where %d '%s') after:",
		       got.source, got.profile, first_answer[key].source,
		       first_answer[key].profile);
		describe(index);
	}
}

static void walk(void)
{
	int head = 0, tail = 1, ev;

	memset(&queue[0], 0, sizeof(queue[0]));
	visited[store_key(&queue[0].st)] = true;
	for (; head < tail; head++) {
		check_store(head);
		for (ev = 0; ev < EVENTS; ev++) {
			struct store next = queue[head].st;
			unsigned int key;

			store_event(&next, &events[ev]);
			key = store_key(&next);
			if (visited[key])
				continue;
			visited[key] = true;
			queue[tail].st = next;
			queue[tail].parent = head;
			queue[tail].event = ev;
			tail++;
		}
	}
}

/*
 * The named cases: the settings of a session as bfd_session_apply() takes
 * them, from the clients' registrations without an entry.
 */
static int bad;

static void shared(enum bfd_kind kind, const struct bfd_client_reg *regs, size_t n,
		   struct bfd_settings *out)
{
	const struct bfd_layer *profile = NULL;
	struct bfd_owner o;
	size_t i;

	bfd_owner_resolve(kind, NULL, NULL, regs, n, &o);
	for (i = 0; i < n && o.profile; i++)
		if (!strcmp(o.profile, regs[i].profile))
			profile = &regs[i].profile_layer;
	bfd_settings_resolve(kind, o.layer, profile, out);
}

static void expect(const char *what, uint32_t got, uint32_t want)
{
	if (got == want)
		return;
	printf("  %s: got %u, want %u\n", what, got, want);
	bad++;
}

static void reg_init(struct bfd_client_reg *r, uint64_t id, const char *profile)
{
	memset(r, 0, sizeof(*r));
	r->id = id;
	r->profile = profile;
}

static bool a_slower_client_does_not_degrade_a_stricter_one(void)
{
	struct bfd_client_reg r[2];
	struct bfd_settings st;

	bad = 0;
	reg_init(&r[0], 1, "");
	layer_put(&r[0].layer, BFD_SET_MIN_TX, 100000);
	layer_put(&r[0].layer, BFD_SET_DETECT_MULT, 2);
	reg_init(&r[1], 2, "");
	layer_put(&r[1].layer, BFD_SET_MIN_TX, 1000000);
	layer_put(&r[1].layer, BFD_SET_DETECT_MULT, 5);
	layer_put(&r[1].layer, BFD_SET_MIN_RX, 50000);
	shared(BFD_KIND_SINGLE_HOP, r, 2, &st);
	expect("transmit", st.min_tx, 100000);
	expect("multiplier", st.detect_mult, 2);
	expect("receive", st.min_rx, 50000);
	shared(BFD_KIND_SINGLE_HOP, &r[1], 1, &st);
	expect("the slower one alone: transmit", st.min_tx, 1000000);
	return bad == 0;
}

static bool an_explicit_slower_value_overrides_the_client_s_profile(void)
{
	struct bfd_client_reg r[2];
	struct bfd_settings st;

	bad = 0;
	reg_init(&r[0], 1, "fast");
	layer_put(&r[0].layer, BFD_SET_MIN_TX, 1000000);
	layer_put(&r[0].profile_layer, BFD_SET_MIN_TX, 100000);
	layer_put(&r[0].profile_layer, BFD_SET_MIN_RX, 100000);
	shared(BFD_KIND_SINGLE_HOP, r, 1, &st);
	expect("alone: transmit", st.min_tx, 1000000);
	expect("alone: receive", st.min_rx, 100000);
	reg_init(&r[1], 2, "");
	layer_put(&r[1].layer, BFD_SET_MIN_TX, 1500000);
	layer_put(&r[1].layer, BFD_SET_MIN_RX, 200000);
	shared(BFD_KIND_SINGLE_HOP, r, 2, &st);
	expect("shared: transmit", st.min_tx, 1000000);
	expect("shared: receive", st.min_rx, 100000);
	return bad == 0;
}

static bool a_client_with_a_profile_against_one_with_values(void)
{
	struct bfd_client_reg r[2];
	struct bfd_settings st;

	bad = 0;
	reg_init(&r[0], 1, "p");
	layer_put(&r[0].profile_layer, BFD_SET_MIN_TX, 200000);
	layer_put(&r[0].profile_layer, BFD_SET_DETECT_MULT, 4);
	reg_init(&r[1], 2, "");
	layer_put(&r[1].layer, BFD_SET_MIN_TX, 400000);
	layer_put(&r[1].layer, BFD_SET_MIN_RX, 100000);
	shared(BFD_KIND_SINGLE_HOP, r, 2, &st);
	expect("transmit", st.min_tx, 200000);
	expect("receive", st.min_rx, 100000);
	expect("multiplier", st.detect_mult, 3);
	return bad == 0;
}

static bool a_missing_profile_asks_for_the_defaults_until_it_appears(void)
{
	struct bfd_client_reg r[2];
	struct bfd_settings st;

	bad = 0;
	reg_init(&r[0], 1, "later");
	reg_init(&r[1], 2, "");
	layer_put(&r[1].layer, BFD_SET_MIN_TX, 500000);
	layer_put(&r[1].layer, BFD_SET_DETECT_MULT, 6);
	shared(BFD_KIND_SINGLE_HOP, r, 2, &st);
	expect("missing: transmit", st.min_tx, 300000);
	expect("missing: multiplier", st.detect_mult, 3);
	layer_put(&r[0].profile_layer, BFD_SET_MIN_TX, 400000);
	layer_put(&r[0].profile_layer, BFD_SET_DETECT_MULT, 8);
	shared(BFD_KIND_SINGLE_HOP, r, 2, &st);
	expect("appeared: transmit", st.min_tx, 400000);
	expect("appeared: multiplier", st.detect_mult, 6);
	return bad == 0;
}

static bool the_default_takes_part_in_the_minimum(void)
{
	struct bfd_client_reg r[2];
	struct bfd_settings st;

	bad = 0;
	reg_init(&r[0], 1, "");
	reg_init(&r[1], 2, "");
	layer_put(&r[1].layer, BFD_SET_MIN_TX, 500000);
	layer_put(&r[1].layer, BFD_SET_MIN_RX, 600000);
	layer_put(&r[1].layer, BFD_SET_ECHO_TX, 90000);
	layer_put(&r[1].layer, BFD_SET_ECHO_RX, 20000);
	shared(BFD_KIND_SINGLE_HOP, r, 2, &st);
	expect("transmit", st.min_tx, 300000);
	expect("receive", st.min_rx, 300000);
	expect("echo transmit", st.echo_tx, 50000);
	expect("echo receive", st.echo_rx, 20000);
	return bad == 0;
}

static bool the_largest_minimum_ttl_where_it_applies(void)
{
	struct bfd_client_reg r[2];
	struct bfd_settings st;
	struct bfd_owner o;

	bad = 0;
	reg_init(&r[0], 1, "");
	layer_put(&r[0].layer, BFD_SET_MIN_TTL, 10);
	reg_init(&r[1], 2, "");
	layer_put(&r[1].layer, BFD_SET_MIN_TTL, 200);
	shared(BFD_KIND_MULTI_HOP, r, 2, &st);
	expect("multi-hop, both set", st.min_ttl, 200);
	shared(BFD_KIND_SBFD_INIT_MULTI_HOP, r, 2, &st);
	expect("S-BFD multi-hop, both set", st.min_ttl, 200);
	r[1].layer.set = 0;
	shared(BFD_KIND_MULTI_HOP, r, 2, &st);
	expect("multi-hop, one unset", st.min_ttl, 254);
	layer_put(&r[1].layer, BFD_SET_MIN_TTL, 255);
	layer_put(&r[0].layer, BFD_SET_MIN_TTL, 255);
	layer_put(&r[0].layer, BFD_SET_ECHO_TX, 10000);
	layer_put(&r[1].layer, BFD_SET_ECHO_TX, 10000);
	shared(BFD_KIND_SINGLE_HOP, r, 2, &st);
	expect("single hop: the default", st.min_ttl, 254);
	shared(BFD_KIND_MULTI_HOP, r, 2, &st);
	expect("multi-hop: echo transmit the default", st.echo_tx, 50000);
	bfd_owner_resolve(BFD_KIND_SINGLE_HOP, NULL, NULL, r, 2, &o);
	expect("single hop: minimum TTL not merged",
	       o.layer && (o.layer->set & BFD_SET_BIT(BFD_SET_MIN_TTL)), 0);
	bfd_owner_resolve(BFD_KIND_MULTI_HOP, NULL, NULL, r, 2, &o);
	expect("multi-hop: echo transmit not merged",
	       o.layer && (o.layer->set & BFD_SET_BIT(BFD_SET_ECHO_TX)), 0);
	return bad == 0;
}

static bool active_beats_passive(void)
{
	struct bfd_client_reg r[2];
	struct bfd_settings st;

	bad = 0;
	reg_init(&r[0], 1, "p");
	layer_put(&r[0].profile_layer, BFD_SET_PASSIVE, true);
	reg_init(&r[1], 2, "");
	shared(BFD_KIND_SINGLE_HOP, r, 2, &st);
	expect("one passive", st.passive, false);
	layer_put(&r[1].layer, BFD_SET_PASSIVE, true);
	shared(BFD_KIND_MULTI_HOP, r, 2, &st);
	expect("both passive", st.passive, true);
	return bad == 0;
}

static bool the_log_where_any_client_has_it(void)
{
	struct bfd_client_reg r[2];
	struct bfd_settings st;

	bad = 0;
	reg_init(&r[0], 1, "");
	reg_init(&r[1], 2, "z");
	shared(BFD_KIND_SINGLE_HOP, r, 2, &st);
	expect("none", st.log_changes, false);
	layer_put(&r[1].profile_layer, BFD_SET_LOG_CHANGES, true);
	shared(BFD_KIND_SINGLE_HOP, r, 2, &st);
	expect("one", st.log_changes, true);
	return bad == 0;
}

static bool the_others_from_the_first_profile_in_byte_order(void)
{
	struct bfd_client_reg r[2];
	struct bfd_settings st;
	int i;

	bad = 0;
	for (i = 0; i < 2; i++) {
		struct bfd_client_reg *b = &r[i], *a = &r[1 - i];

		reg_init(b, 1, "b");
		layer_put(&b->profile_layer, BFD_SET_ADMIN_DOWN, true);
		layer_put(&b->profile_layer, BFD_SET_DEMAND, true);
		layer_put(&b->profile_layer, BFD_SET_ECHO, true);
		layer_put(&b->profile_layer, BFD_SET_AUTH, 2);
		b->profile_layer.meticulous = true;
		layer_put(&b->layer, BFD_SET_ECHO, true);
		reg_init(a, 2, "a");
		layer_put(&a->profile_layer, BFD_SET_AUTH, 1);
		layer_put(&a->profile_layer, BFD_SET_MIN_TX, 900000);
		shared(BFD_KIND_SINGLE_HOP, r, 2, &st);
		expect("admin down", st.admin_down, false);
		expect("demand", st.demand, false);
		expect("echo", st.echo, false);
		expect("key chain kc1", strcmp(st.key_chain, "kc1"), 0);
		expect("meticulous", st.meticulous, false);
		expect("transmit", st.min_tx, 300000);
	}
	return bad == 0;
}

static bool an_entry_or_one_client_as_before(void)
{
	struct bfd_client_reg r[2];
	struct bfd_owner o;

	bad = 0;
	reg_init(&r[0], 1, "slow");
	reg_init(&r[1], 2, "medium");
	bfd_owner_resolve(BFD_KIND_SINGLE_HOP, NULL, NULL, &r[1], 1, &o);
	expect("one client: its layer", o.source == BFD_OWNER_CLIENT && o.layer == &r[1].layer,
	       true);
	expect("one client: its profile", strcmp(o.profile, "medium"), 0);
	bfd_owner_resolve(BFD_KIND_SINGLE_HOP, &entry_layer, "", r, 2, &o);
	expect("entry: its layer", o.source == BFD_OWNER_ENTRY && o.layer == &entry_layer, true);
	bfd_owner_resolve(BFD_KIND_SINGLE_HOP, &entry_layer, "fast", r, 2, &o);
	expect("entry: its profile", strcmp(o.profile, "fast"), 0);
	bfd_owner_resolve(BFD_KIND_SINGLE_HOP, NULL, NULL, r, 2, &o);
	expect("clients: the first profile",
	       o.source == BFD_OWNER_CLIENTS && o.profile && !strcmp(o.profile, "medium"), true);
	r[0].profile = "";
	r[1].profile = "";
	bfd_owner_resolve(BFD_KIND_SINGLE_HOP, NULL, NULL, r, 2, &o);
	expect("clients without profiles: none", o.profile == NULL, true);
	bfd_owner_resolve(BFD_KIND_SINGLE_HOP, NULL, NULL, r, 0, &o);
	expect("nobody", o.source == BFD_OWNER_NONE && !o.layer && !o.profile, true);
	return bad == 0;
}

/*
 * A configured entry that names no profile runs with none: the profile a
 * client names does not reach it, while the client comes, stays and goes.
 * Once the entry goes, the client's profile runs the session again.
 */
static bool an_entry_without_a_profile_runs_with_none(void)
{
	struct bfd_client_reg r;
	struct bfd_settings st;
	struct bfd_layer entry = {};
	struct bfd_owner o;

	bad = 0;
	reg_init(&r, 1, "slow");
	layer_put(&r.profile_layer, BFD_SET_MIN_TX, 900000);
	layer_put(&r.profile_layer, BFD_SET_ADMIN_DOWN, true);
	layer_put(&r.profile_layer, BFD_SET_AUTH, 3);

	bfd_owner_resolve(BFD_KIND_SINGLE_HOP, &entry, NULL, NULL, 0, &o);
	expect("entry alone: no profile", o.profile == NULL, true);
	bfd_owner_resolve(BFD_KIND_SINGLE_HOP, &entry, NULL, &r, 1, &o);
	expect("a client with a profile joins: no profile", o.profile == NULL, true);
	bfd_owner_resolve(BFD_KIND_SINGLE_HOP, &entry, "", &r, 1, &o);
	expect("an empty profile name is none", o.profile == NULL, true);
	bfd_settings_resolve(BFD_KIND_SINGLE_HOP, o.layer, NULL, &st);
	expect("the defaults run: transmit", st.min_tx, 300000);
	expect("the defaults run: admin up", st.admin_down, false);
	expect("the defaults run: no key chain", st.key_chain[0], 0);
	bfd_owner_resolve(BFD_KIND_SINGLE_HOP, &entry, NULL, NULL, 0, &o);
	expect("the client leaves: no profile", o.profile == NULL, true);
	bfd_owner_resolve(BFD_KIND_SINGLE_HOP, NULL, NULL, &r, 1, &o);
	expect("the entry goes: the client's profile",
	       o.source == BFD_OWNER_CLIENT && o.profile && !strcmp(o.profile, "slow"), true);
	bfd_settings_resolve(BFD_KIND_SINGLE_HOP, o.layer, &r.profile_layer, &st);
	expect("the entry goes: the profile's transmit", st.min_tx, 900000);
	return bad == 0;
}

/*
 * The C bit of a shared session: set where any client asks for it, in
 * whatever order they registered, an entry has no say. It comes back when
 * a client that does not ask leaves, and goes with the last client that
 * asks.
 */
static bool the_c_bit_where_any_client_asks_for_it(void)
{
	struct bfd_client_reg r[2], ask;
	struct bfd_layer entry = {};
	struct bfd_owner o;
	int i;

	bad = 0;
	for (i = 0; i < 2; i++) {
		reg_init(&r[i], 1, "");
		r[i].cbit = true;
		reg_init(&r[1 - i], 2, "");
		bfd_owner_resolve(BFD_KIND_SINGLE_HOP, NULL, NULL, r, 2, &o);
		expect(i ? "asks second: set" : "asks first: set", o.cbit, true);
		bfd_owner_resolve(BFD_KIND_SINGLE_HOP, &entry, NULL, r, 2, &o);
		expect("an entry has no say: set", o.cbit, true);
	}
	ask = r[1];
	bfd_owner_resolve(BFD_KIND_SINGLE_HOP, NULL, NULL, &r[0], 1, &o);
	expect("the one that asks leaves: clear", o.cbit, false);
	bfd_owner_resolve(BFD_KIND_SINGLE_HOP, &entry, NULL, &r[0], 1, &o);
	expect("an entry and a client that does not ask: clear", o.cbit, false);
	bfd_owner_resolve(BFD_KIND_SINGLE_HOP, NULL, NULL, &ask, 1, &o);
	expect("the other one leaves: set", o.cbit, true);
	bfd_owner_resolve(BFD_KIND_SINGLE_HOP, &entry, NULL, NULL, 0, &o);
	expect("an entry alone: clear", o.cbit, false);
	return bad == 0;
}

static int failures;

static void report(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failures++;
}

int main(int argc, char **argv)
{
	unsigned int states = 0, k;
	int t, w, v, n = 0;

	layers_init();
	for (t = 0; t < 3; t++) {
		int targets = t == ENTRY ? 1 : t == CLIENT ? CLIENTS : PROFILES;

		for (w = 0; w < targets; w++)
			for (v = 0; v < VALUES; v++)
				events[n++] = (struct event){ t, w, v };
	}

	report("a slower client does not degrade a stricter one",
	       a_slower_client_does_not_degrade_a_stricter_one());
	report("an explicit slower value overrides the client's own profile",
	       an_explicit_slower_value_overrides_the_client_s_profile());
	report("a client with only a profile against a client with only values",
	       a_client_with_a_profile_against_one_with_values());
	report("a missing profile asks for the defaults until it appears",
	       a_missing_profile_asks_for_the_defaults_until_it_appears());
	report("the default takes part in the minimum", the_default_takes_part_in_the_minimum());
	report("the largest minimum TTL, where it applies",
	       the_largest_minimum_ttl_where_it_applies());
	report("active beats passive", active_beats_passive());
	report("the log of session changes where any client has it",
	       the_log_where_any_client_has_it());
	report("admin-down, demand, echo and authentication from the first profile",
	       the_others_from_the_first_profile_in_byte_order());
	report("an entry or one client as before", an_entry_or_one_client_as_before());
	report("an entry without a profile runs with none, whatever its clients name",
	       an_entry_without_a_profile_runs_with_none());
	report("the C bit where any client asks for it", the_c_bit_where_any_client_asks_for_it());

	queue = calloc(STORE_KEYS, sizeof(*queue));
	visited = calloc(STORE_KEYS, sizeof(*visited));
	walk();
	for (k = 0; k < FACT_STATES; k++)
		states += seen[k];
	printf("%lu stores, %u fact states reached\n", stores, states);
	report("every sequence of events ends in the rule's answer for its facts",
	       rule_failures == 0);
	report("every order of events that ends in the same facts gives the same answer",
	       order_failures == 0);
	report("every fact state is reached", states == FACT_STATES);
	free(queue);
	free(visited);
	return failures ? 1 : 0;
}
