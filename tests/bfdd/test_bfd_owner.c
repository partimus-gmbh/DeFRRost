// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Who gives a BFD session its own layer and its profile
 * (bfd_owner_resolve()), then its settings (bfd_settings_resolve()), over
 * every order of events.
 *
 * The events (EVENTS of them): the configured entry made without a profile,
 * made or changed to name profile "pe", and destroyed; two clients, each
 * registering with one of two contents (a layer and a profile, a layer and
 * none) or ending; profile "medium" appearing, changing its values and
 * going, "slow" and "pe" appearing and going. An event that changes nothing
 * (an end without a registration) is an event too. The store keeps what
 * bfdd keeps: the entry, and the registrations in the order of each
 * client's first one, a new one of a client replacing its last in place.
 *
 * Every sequence of up to SEQ_LEN events (EVENTS^SEQ_LEN, SEQ_LEN events
 * reach every fact state) ends in facts: the entry, each client's
 * registration, each profile's values. The answer (who, the profile, the
 * settings) must be the same for every sequence that ends in the same
 * facts, and be the rule's answer for them (the rule written out below,
 * from the facts alone). Every fact state must be reached.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "printfrr.h"

#include "bfdd/bfd_settings.h"

#define SEQ_LEN	 6
#define CLIENTS	 2
#define PROFILES 3

/* An event: what it changes and to what. */
enum target { ENTRY, CLIENT, PROFILE };
struct event {
	enum target target;
	/* the client or the profile */
	int which;
	/* the fact it leaves: an enum entry_fact, reg_fact or profile_fact */
	int fact;
};

static const char *const profile_names[PROFILES] = { "pe", "medium", "slow" };
/* the profile of each client's content A (B names none) */
static const char *const client_profiles[CLIENTS] = { "slow", "medium" };

/* The facts. */
enum entry_fact { NO_ENTRY, ENTRY_WITHOUT, ENTRY_WITH };
enum reg_fact { NO_REG, REG_A, REG_B };
enum profile_fact { NO_PROFILE, VALUES_1, VALUES_2 };

static const struct event events[] = {
	{ ENTRY, 0, 1 },   { ENTRY, 0, 2 },   { ENTRY, 0, 0 },	 { CLIENT, 0, 1 },
	{ CLIENT, 0, 2 },  { CLIENT, 0, 0 },  { CLIENT, 1, 1 },	 { CLIENT, 1, 2 },
	{ CLIENT, 1, 0 },  { PROFILE, 1, 1 }, { PROFILE, 1, 2 }, { PROFILE, 1, 0 },
	{ PROFILE, 2, 1 }, { PROFILE, 2, 0 }, { PROFILE, 0, 1 }, { PROFILE, 0, 0 },
};

#define EVENTS (int)(sizeof(events) / sizeof(events[0]))

struct facts {
	enum entry_fact entry;
	enum reg_fact reg[CLIENTS];
	enum profile_fact profile[PROFILES];
};

/* the profile facts each profile can reach: "pe" and "slow" no VALUES_2 */
#define FACT_STATES	      (3 * 9 * 3 * 3 * 3)
#define FACT_STATES_REACHABLE (3 * 9 * 2 * 3 * 2)

static unsigned int facts_key(const struct facts *f)
{
	unsigned int key = f->entry;
	int i;

	for (i = 0; i < CLIENTS; i++)
		key = key * 3 + f->reg[i];
	for (i = 0; i < PROFILES; i++)
		key = key * 3 + f->profile[i];
	return key;
}

/* The layers: each source sets every setting, to values of its own. */
static void layer_of(struct bfd_layer *l, unsigned int seed)
{
	memset(l, 0, sizeof(*l));
	l->set = BFD_SET_BIT(BFD_SET_DETECT_MULT) | BFD_SET_BIT(BFD_SET_MIN_TX) |
		 BFD_SET_BIT(BFD_SET_MIN_RX) | BFD_SET_BIT(BFD_SET_ECHO) |
		 BFD_SET_BIT(BFD_SET_ADMIN_DOWN) | BFD_SET_BIT(BFD_SET_AUTH);
	l->detect_mult = 10 + seed;
	l->min_tx = 100000 + 1000 * seed;
	l->min_rx = 200000 + 1000 * seed;
	l->echo = seed & 1;
	l->admin_down = (seed >> 1) & 1;
	snprintfrr(l->key_chain, sizeof(l->key_chain), "kc%u", seed);
}

/* A profile's layer sets only some settings, so that a client's layer shows through. */
static void profile_layer_of(struct bfd_layer *l, unsigned int seed)
{
	memset(l, 0, sizeof(*l));
	l->set = BFD_SET_BIT(BFD_SET_MIN_TX) | BFD_SET_BIT(BFD_SET_LOG_CHANGES) |
		 BFD_SET_BIT(BFD_SET_ECHO_TX);
	l->min_tx = 500000 + 1000 * seed;
	l->log_changes = true;
	l->echo_tx = 60000 + 1000 * seed;
}

static struct bfd_layer entry_layer, client_layers[CLIENTS][2], profile_layers[PROFILES][2];

/* The store, as bfdd keeps it. */
struct store {
	struct facts facts;
	struct bfd_client_reg regs[CLIENTS];
	size_t nregs;
};

static void store_event(struct store *st, const struct event *ev)
{
	size_t i;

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
		if (st->regs[i].id == (uint64_t)ev->which)
			break;
	st->facts.reg[ev->which] = ev->fact;
	if (ev->fact == NO_REG) {
		/* the end: the others keep their order */
		if (i < st->nregs) {
			memmove(&st->regs[i], &st->regs[i + 1],
				(st->nregs - i - 1) * sizeof(st->regs[0]));
			st->nregs--;
		}
		return;
	}
	if (i == st->nregs)
		st->nregs++;
	st->regs[i].id = ev->which;
	st->regs[i].layer = client_layers[ev->which][ev->fact - 1];
	st->regs[i].profile = ev->fact == REG_A ? client_profiles[ev->which] : "";
}

/* The answer: who, the profile's name, the settings. */
struct answer {
	enum bfd_owner_source source;
	char profile[16];
	struct bfd_settings settings;
};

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

static void settle(struct answer *a, const struct facts *f, enum bfd_owner_source source,
		   const struct bfd_layer *layer, const char *profile)
{
	memset(a, 0, sizeof(*a));
	a->source = source;
	if (source == BFD_OWNER_NONE)
		return;
	snprintfrr(a->profile, sizeof(a->profile), "%s", profile ? profile : "");
	bfd_settings_resolve(BFD_KIND_SINGLE_HOP, layer, profile_lookup(f, profile), &a->settings);
}

/* The answer of the code bfdd runs, on the store. */
static void store_answer(const struct store *st, struct answer *a)
{
	struct bfd_owner owner;

	bfd_owner_resolve(BFD_KIND_SINGLE_HOP, st->facts.entry == NO_ENTRY ? NULL : &entry_layer,
			  st->facts.entry == ENTRY_WITH ? "pe" : NULL, st->regs, st->nregs, &owner);
	settle(a, &st->facts, owner.source, owner.layer, owner.profile);
}

/* The rule, from the facts alone. */
static void rule_answer(const struct facts *f, struct answer *a)
{
	const char *clients_profile = NULL;
	int c, n = 0, only = -1;

	for (c = 0; c < CLIENTS; c++) {
		if (f->reg[c] == NO_REG)
			continue;
		n++;
		only = c;
		if (f->reg[c] == REG_A &&
		    (!clients_profile || strcmp(client_profiles[c], clients_profile) < 0))
			clients_profile = client_profiles[c];
	}
	if (f->entry != NO_ENTRY)
		settle(a, f, BFD_OWNER_ENTRY, &entry_layer,
		       f->entry == ENTRY_WITH ? "pe" : clients_profile);
	else if (n == 1)
		settle(a, f, BFD_OWNER_CLIENT, &client_layers[only][f->reg[only] - 1],
		       f->reg[only] == REG_A ? client_profiles[only] : NULL);
	else if (n > 1)
		settle(a, f, BFD_OWNER_CLIENTS, NULL, clients_profile);
	else
		settle(a, f, BFD_OWNER_NONE, NULL, NULL);
}

static struct answer first_answer[FACT_STATES];
static bool seen[FACT_STATES];
static unsigned long sequences, order_failures, rule_failures;

static void describe(const int *seq, int len)
{
	static const char *const targets[] = { "entry", "client", "profile" };
	int i;

	for (i = 0; i < len; i++)
		printf(" %s%d=%d", targets[events[seq[i]].target], events[seq[i]].which,
		       events[seq[i]].fact);
	printf("\n");
}

static void walk(struct store *st, int *seq, int len)
{
	struct answer got, want;
	unsigned int key = facts_key(&st->facts);
	int ev;

	sequences++;
	store_answer(st, &got);
	rule_answer(&st->facts, &want);
	if (memcmp(&got, &want, sizeof(got))) {
		if (rule_failures++ < 5) {
			printf("not the rule's answer (source %d '%s' where %d '%s') after:",
			       got.source, got.profile, want.source, want.profile);
			describe(seq, len);
		}
	}
	if (!seen[key]) {
		seen[key] = true;
		first_answer[key] = got;
	} else if (memcmp(&got, &first_answer[key], sizeof(got))) {
		if (order_failures++ < 5) {
			printf("another answer for the same facts (source %d '%s' where %d '%s') after:",
			       got.source, got.profile, first_answer[key].source,
			       first_answer[key].profile);
			describe(seq, len);
		}
	}
	if (len == SEQ_LEN)
		return;
	for (ev = 0; ev < EVENTS; ev++) {
		struct store next = *st;

		store_event(&next, &events[ev]);
		seq[len] = ev;
		walk(&next, seq, len + 1);
	}
}

/* Named cases of the rule, the clients' profile in byte order among them. */
static int named_cases(void)
{
	struct bfd_client_reg regs[2] = {};
	struct bfd_owner o;
	int bad = 0;

	regs[0].id = 1;
	regs[0].profile = "slow";
	regs[1].id = 2;
	regs[1].profile = "medium";
	bfd_owner_resolve(BFD_KIND_SINGLE_HOP, NULL, NULL, regs, 2, &o);
	bad += o.source != BFD_OWNER_CLIENTS || o.layer || strcmp(o.profile, "medium");
	bfd_owner_resolve(BFD_KIND_SINGLE_HOP, NULL, NULL, &regs[1], 1, &o);
	bad += o.source != BFD_OWNER_CLIENT || o.layer != &regs[1].layer ||
	       strcmp(o.profile, "medium");
	bfd_owner_resolve(BFD_KIND_SINGLE_HOP, &entry_layer, "", regs, 2, &o);
	bad += o.source != BFD_OWNER_ENTRY || o.layer != &entry_layer ||
	       strcmp(o.profile, "medium");
	bfd_owner_resolve(BFD_KIND_SINGLE_HOP, &entry_layer, "fast", regs, 2, &o);
	bad += o.source != BFD_OWNER_ENTRY || strcmp(o.profile, "fast");
	regs[0].profile = "";
	regs[1].profile = "";
	bfd_owner_resolve(BFD_KIND_SINGLE_HOP, NULL, NULL, regs, 2, &o);
	bad += o.source != BFD_OWNER_CLIENTS || o.layer || o.profile;
	bfd_owner_resolve(BFD_KIND_SINGLE_HOP, NULL, NULL, regs, 0, &o);
	bad += o.source != BFD_OWNER_NONE || o.layer || o.profile;
	return bad;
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
	struct store st = {};
	int seq[SEQ_LEN];
	unsigned int states = 0;
	int c, p;

	layer_of(&entry_layer, 1);
	for (c = 0; c < CLIENTS; c++) {
		layer_of(&client_layers[c][0], 2 + 2 * c);
		layer_of(&client_layers[c][1], 3 + 2 * c);
	}
	for (p = 0; p < PROFILES; p++) {
		profile_layer_of(&profile_layers[p][0], 1 + 2 * p);
		profile_layer_of(&profile_layers[p][1], 2 + 2 * p);
	}

	report("named cases of the rule", named_cases() == 0);
	walk(&st, seq, 0);
	for (unsigned int k = 0; k < FACT_STATES; k++)
		states += seen[k];
	printf("%lu sequences, %u fact states reached\n", sequences, states);
	report("every sequence of events ends in the rule's answer for its facts",
	       rule_failures == 0);
	report("every order of events that ends in the same facts gives the same answer",
	       order_failures == 0);
	report("every fact state is reached", states == FACT_STATES_REACHABLE);
	return failures ? 1 : 0;
}
