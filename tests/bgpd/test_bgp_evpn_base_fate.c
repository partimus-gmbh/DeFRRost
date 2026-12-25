// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * What a commit does to the instance of the EVPN underlay
 * (bgp_evpn_base_fate.h).
 *
 * The decision: all 16 facts against a table written out by hand.
 *
 * The world: two Linux VRFs beside the default one, vrf default and two
 * services that can have BGP on either of the two, EVPN over one of the
 * three, a bridge domain and an IP-VRF that belong to one of two services
 * or are not declared. What bgpd keeps of it: the instances, which of them
 * has the EVPN role, the domain's mark and settings on each, the two
 * objects with the instance they were published in and the references
 * each instance counts for them. A commit runs the release, the pass that
 * ends the instances and the apply, in this order. The new instances can
 * fail to be made. zebra's adds come only while it is connected. Every
 * state is reached breadth first from the empty configuration, every
 * commit and every event in every state, so every sequence is covered.
 * The rules below hold after each.
 *
 * Then the same with one fault at a time in the decision or its callers:
 * each has to break a rule.
 */

#include <zebra.h>

#include "jhash.h"
#include "printfrr.h"
#include "typesafe.h"

#include "bgpd/bgp_evpn_base_fate.h"

/* where an instance runs: the default VRF and two others */
enum slot { DFLT = 0, VRF_A, VRF_B, SLOTS, NOWHERE = SLOTS };

/* whose the BGP of a slot, or an object, is */
enum { NOBODY = 0, FIRST, SECOND, OWNERS };

/* the two objects, in the order they end */
enum { BD = 0, IPVRF, OBJECTS };

/* A configuration that the validation takes. */
struct config {
	/* the service with BGP on each slot, FIRST on the default VRF: vrf default */
	uint8_t service[SLOTS];
	/* EVPN is on, and the slot of its underlay */
	uint8_t on;
	uint8_t underlay;
	/* who declares each object */
	uint8_t owner[OBJECTS];
};

struct object {
	uint8_t owner;
	/* NOWHERE: not published */
	uint8_t published;
};

/* only bytes: compared and hashed as such */
struct world {
	struct config conf;
	/* the service whose instance runs in each slot */
	uint8_t inst[SLOTS];
	/* the domain's mark and its settings on that instance */
	uint8_t mark[SLOTS];
	uint8_t settings[SLOTS];
	/* the references the instance counts for the objects */
	int8_t refs[SLOTS];
	/* the instance with the EVPN role, and the underlay of the last apply */
	uint8_t role;
	uint8_t underlay;
	struct object object[OBJECTS];
	uint8_t connected;
};

enum fault {
	FAULT_NONE = 0,
	/* the decision */
	MOVES_BEFORE_ENDS,
	ENDS_IS_KEPT,
	/* its callers */
	END_NOT_ASKED,
	SETTINGS_TO_ENDING,
	IPVRF_LEFT_OUT,
	KEEP_ENDS_ALL,
	ROLE_NOT_ASKED,
	ROLE_TURNED,
	FAULTS,
};

static const char *const fault_names[FAULTS] = {
	[FAULT_NONE] = "none",
	[MOVES_BEFORE_ENDS] = "a move is asked before the end",
	[ENDS_IS_KEPT] = "an instance that ends is kept",
	[END_NOT_ASKED] = "only the Linux VRF of the underlay is compared",
	[SETTINGS_TO_ENDING] = "settings written to an instance that ends",
	[IPVRF_LEFT_OUT] = "the IP-VRF left out of the end of all",
	[KEEP_ENDS_ALL] = "all ends also where the instance is kept",
	[ROLE_NOT_ASKED] = "an L3VNI holds the default instance without the EVPN role",
	[ROLE_TURNED] = "an L3VNI holds the default instance only without the EVPN role",
};

static enum fault fault;

enum rule {
	NO_BASE_NO_OBJECT = 0,
	ENDS_EMPTY,
	REFS_WHERE_TAKEN,
	SETTINGS_BACK,
	DEFAULT_AS_DECLARED,
	KEPT_UNTOUCHED,
	OBJECTS_AS_DECLARED,
	RULES,
};

static const char *const rule_names[RULES] = {
	[NO_BASE_NO_OBJECT] = "without an instance that runs EVPN there is no object",
	[ENDS_EMPTY] = "an instance ends without an object published in it",
	[REFS_WHERE_TAKEN] = "every reference is given back in the instance it was taken in",
	[SETTINGS_BACK] = "the settings go back exactly where an instance runs on without EVPN",
	[DEFAULT_AS_DECLARED] = "the default instance runs exactly when vrf default has BGP",
	[KEPT_UNTOUCHED] = "an instance that goes on loses only what lost its owner",
	[OBJECTS_AS_DECLARED] = "the objects are those the configuration declares",
};

static bool broken[RULES];
/* the step at hand broke one */
static bool step_broken;
static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

static void rule(enum rule r, bool holds)
{
	if (!holds)
		broken[r] = step_broken = true;
}

static bool any_broken(void)
{
	for (unsigned int r = 0; r < RULES; r++)
		if (broken[r])
			return true;
	return false;
}

static bool decide_table(void)
{
	static const struct {
		struct bgp_evpn_base_facts facts;
		enum bgp_evpn_base_fate fate;
	} rows[] = {
		/* runs, ends, moves, on */
		{ { false, false, false, false }, BGP_EVPN_BASE_NONE },
		{ { false, false, false, true }, BGP_EVPN_BASE_NONE },
		{ { false, false, true, false }, BGP_EVPN_BASE_NONE },
		{ { false, false, true, true }, BGP_EVPN_BASE_NONE },
		{ { false, true, false, false }, BGP_EVPN_BASE_NONE },
		{ { false, true, false, true }, BGP_EVPN_BASE_NONE },
		{ { false, true, true, false }, BGP_EVPN_BASE_NONE },
		{ { false, true, true, true }, BGP_EVPN_BASE_NONE },
		{ { true, false, false, false }, BGP_EVPN_BASE_LEAVE_STAYING },
		{ { true, false, false, true }, BGP_EVPN_BASE_KEEP },
		{ { true, false, true, false }, BGP_EVPN_BASE_LEAVE_STAYING },
		{ { true, false, true, true }, BGP_EVPN_BASE_LEAVE_STAYING },
		{ { true, true, false, false }, BGP_EVPN_BASE_LEAVE_ENDING },
		{ { true, true, false, true }, BGP_EVPN_BASE_LEAVE_ENDING },
		{ { true, true, true, false }, BGP_EVPN_BASE_LEAVE_ENDING },
		{ { true, true, true, true }, BGP_EVPN_BASE_LEAVE_ENDING },
	};
	bool ok = array_size(rows) == 16;

	for (unsigned int i = 0; i < array_size(rows); i++)
		if (bgp_evpn_base_fate_decide(&rows[i].facts) != rows[i].fate) {
			printf("  row %u is wrong\n", i);
			ok = false;
		}
	return ok;
}

static enum bgp_evpn_base_fate decide(const struct bgp_evpn_base_facts *facts)
{
	if (facts->runs && facts->ends) {
		if (fault == ENDS_IS_KEPT)
			return BGP_EVPN_BASE_KEEP;
		if (fault == MOVES_BEFORE_ENDS && facts->moves)
			return BGP_EVPN_BASE_LEAVE_STAYING;
	}
	return bgp_evpn_base_fate_decide(facts);
}

/* the instance of the underlay while it has the EVPN role */
static uint8_t base_of(const struct world *w)
{
	return w->inst[w->underlay] && w->role == w->underlay ? w->underlay : NOWHERE;
}

/* the instance in slot ends in a commit from w->conf to new */
static bool ends(const struct world *w, const struct config *new, uint8_t slot)
{
	return w->inst[slot] && w->inst[slot] != new->service[slot];
}

/* an object ends: it gives its reference back in the instance that runs EVPN now */
static void retire(struct world *w, struct object *o)
{
	uint8_t base = base_of(w);

	if (o->published != NOWHERE && base != NOWHERE)
		w->refs[base]--;
	o->owner = NOBODY;
	o->published = NOWHERE;
}

/* The end of an instance: the role goes to the default instance, or to none. */
static void instance_end(struct world *w, uint8_t slot)
{
	for (unsigned int i = 0; i < OBJECTS; i++)
		rule(ENDS_EMPTY, w->object[i].published != slot);
	rule(REFS_WHERE_TAKEN, w->refs[slot] == 0);
	w->inst[slot] = NOBODY;
	w->mark[slot] = w->settings[slot] = 0;
	w->refs[slot] = 0;
	if (w->role == slot)
		w->role = slot != DFLT && w->inst[DFLT] ? DFLT : NOWHERE;
}

static bool default_held(const struct world *w)
{
	bool evpn = w->role == DFLT;

	if (w->object[IPVRF].published == NOWHERE)
		return false;
	if (fault == ROLE_NOT_ASKED)
		return true;
	return fault == ROLE_TURNED ? !evpn : evpn;
}

static void commit(struct world *w, const struct config *new, bool makes_fail)
{
	const struct world was = *w;
	const uint8_t base = base_of(w);
	const struct bgp_evpn_base_facts facts = {
		.runs = base != NOWHERE,
		.ends = base != NOWHERE && fault != END_NOT_ASKED && ends(w, new, base),
		.moves = new->underlay != w->underlay,
		.on = new->on,
	};
	const enum bgp_evpn_base_fate fate = decide(&facts);
	bool all = fate != BGP_EVPN_BASE_KEEP || fault == KEEP_ENDS_ALL;
	bool given_back = false, goes_on;

	/* the release */
	for (unsigned int i = 0; i < OBJECTS; i++) {
		struct object *o = &w->object[i];

		if (!o->owner)
			continue;
		if (i == IPVRF && all && fault == IPVRF_LEFT_OUT && o->owner == new->owner[i])
			continue;
		if (all || o->owner != new->owner[i])
			retire(w, o);
	}
	if (fate == BGP_EVPN_BASE_LEAVE_STAYING || fate == BGP_EVPN_BASE_LEAVE_ENDING) {
		w->mark[base] = 0;
		if (fate == BGP_EVPN_BASE_LEAVE_STAYING || fault == SETTINGS_TO_ENDING) {
			w->settings[base] = 0;
			given_back = true;
		}
	}

	/* the instances end, the default one last */
	for (uint8_t slot = VRF_A; slot < SLOTS; slot++)
		if (ends(w, new, slot))
			instance_end(w, slot);
	if (ends(w, new, DFLT) && !default_held(w))
		instance_end(w, DFLT);

	goes_on = facts.on && !facts.moves && base != NOWHERE && w->inst[base];
	rule(SETTINGS_BACK, given_back == (base != NOWHERE && w->inst[base] && !goes_on));
	for (unsigned int i = 0; i < OBJECTS; i++)
		if (goes_on && was.object[i].owner && was.object[i].owner == new->owner[i])
			rule(KEPT_UNTOUCHED,
			     !memcmp(&was.object[i], &w->object[i], sizeof(was.object[i])));

	/* the apply */
	for (uint8_t slot = DFLT; slot < SLOTS; slot++)
		if (!w->inst[slot] && (slot == DFLT || !makes_fail))
			w->inst[slot] = new->service[slot];
	w->conf = *new;
	w->underlay = new->underlay;
	if (!w->inst[w->underlay] || !new->on) {
		w->role = w->inst[DFLT] ? DFLT : NOWHERE;
		for (unsigned int i = 0; i < OBJECTS; i++)
			rule(NO_BASE_NO_OBJECT, !w->object[i].owner);
	} else {
		w->role = w->underlay;
		w->mark[w->underlay] = w->settings[w->underlay] = 1;
		for (unsigned int i = 0; i < OBJECTS; i++) {
			if (!w->object[i].owner)
				w->object[i].owner = new->owner[i];
			rule(OBJECTS_AS_DECLARED, w->object[i].owner == new->owner[i]);
		}
	}
	rule(DEFAULT_AS_DECLARED, w->inst[DFLT] == new->service[DFLT]);
}

/* zebra adds what it has: an object that is not published yet is, where EVPN runs */
static void zebra_adds(struct world *w)
{
	uint8_t base = base_of(w);

	for (unsigned int i = 0; i < OBJECTS; i++) {
		struct object *o = &w->object[i];

		if (!o->owner || o->published != NOWHERE || base == NOWHERE)
			continue;
		o->published = base;
		w->refs[base]++;
	}
}

static void rules_of_state(const struct world *w)
{
	uint8_t base = base_of(w);

	for (uint8_t slot = DFLT; slot < SLOTS; slot++) {
		int8_t users = 0;

		for (unsigned int i = 0; i < OBJECTS; i++)
			users += w->object[i].published == slot;
		rule(REFS_WHERE_TAKEN, w->refs[slot] == users);
		if (slot != base || !w->conf.on)
			rule(SETTINGS_BACK, !w->mark[slot] && !w->settings[slot]);
	}
	for (unsigned int i = 0; i < OBJECTS; i++)
		rule(NO_BASE_NO_OBJECT, base != NOWHERE || !w->object[i].owner);
}

/* Every configuration the validation takes. */
static struct config configs[1024];
static unsigned int nconfigs;

static void configs_make(void)
{
	/* a service has one Linux VRF, a Linux VRF one service */
	static const uint8_t services[][2] = {
		{ NOBODY, NOBODY }, { FIRST, NOBODY }, { NOBODY, FIRST }, { SECOND, NOBODY },
		{ NOBODY, SECOND }, { FIRST, SECOND }, { SECOND, FIRST },
	};

	for (unsigned int dflt = 0; dflt < 2; dflt++)
		for (unsigned int s = 0; s < array_size(services); s++)
			for (unsigned int underlay = 0; underlay < SLOTS; underlay++)
				for (unsigned int o = 0; o < 1 + OWNERS * OWNERS; o++) {
					/* memset: the padding is compared too, if there is any */
					struct config c;

					memset(&c, 0, sizeof(c));
					c.service[DFLT] = dflt ? FIRST : NOBODY;
					c.service[VRF_A] = services[s][0];
					c.service[VRF_B] = services[s][1];
					c.underlay = underlay;
					c.on = o != 0;
					if (o) {
						c.owner[BD] = (o - 1) % OWNERS;
						c.owner[IPVRF] = (o - 1) / OWNERS;
					}
					/* the underlay has BGP, vrf default without EVPN need not */
					if (!c.service[underlay] && (c.on || underlay != DFLT))
						continue;
					assert(nconfigs < array_size(configs));
					configs[nconfigs++] = c;
				}
}

PREDECL_HASH(seen);

struct node {
	struct seen_item item;
	struct node *next;
	struct world w;
};

static int node_cmp(const struct node *a, const struct node *b)
{
	return memcmp(&a->w, &b->w, sizeof(a->w));
}

static uint32_t node_hash(const struct node *n)
{
	return jhash(&n->w, sizeof(n->w), 0x5bd1e995);
}

DECLARE_HASH(seen, struct node, item, node_cmp, node_hash);

static struct seen_head seen;
static struct node *last;

/* w is reached by a step, unless a rule broke on the way: the bookkeeping says nothing then */
static void reach(const struct world *w)
{
	struct node *n;

	if (step_broken) {
		step_broken = false;
		return;
	}
	n = calloc(1, sizeof(*n));
	assert(n);
	n->w = *w;
	if (seen_add(&seen, n)) {
		free(n);
		return;
	}
	if (last)
		last->next = n;
	last = n;
}

static void walk(unsigned long *states, unsigned long *steps)
{
	struct world start, w;
	struct node *n, *first;

	memset(broken, 0, sizeof(broken));
	seen_init(&seen);
	last = NULL;
	memset(&start, 0, sizeof(start));
	start.role = NOWHERE;
	for (unsigned int i = 0; i < OBJECTS; i++)
		start.object[i].published = NOWHERE;
	reach(&start);
	first = last;
	*states = *steps = 0;
	for (n = first; n; n = n->next) {
		(*states)++;
		for (unsigned int c = 0; c < nconfigs; c++)
			for (unsigned int makes_fail = 0; makes_fail < 2; makes_fail++) {
				w = n->w;
				commit(&w, &configs[c], makes_fail);
				rules_of_state(&w);
				(*steps)++;
				reach(&w);
			}
		w = n->w;
		w.connected = !w.connected;
		(*steps)++;
		reach(&w);
		if (n->w.connected) {
			w = n->w;
			zebra_adds(&w);
			rules_of_state(&w);
			(*steps)++;
			reach(&w);
		}
	}
	while ((n = seen_pop(&seen)))
		free(n);
	seen_fini(&seen);
}

int main(int argc, char **argv)
{
	unsigned long states, steps;
	char name[128];

	check("the decision is the table's for every input", decide_table());

	configs_make();
	walk(&states, &steps);
	printf("%u configurations, %lu states, %lu events\n", nconfigs, states, steps);
	for (unsigned int r = 0; r < RULES; r++)
		check(rule_names[r], !broken[r]);

	for (fault = FAULT_NONE + 1; fault < FAULTS; fault++) {
		walk(&states, &steps);
		snprintfrr(name, sizeof(name), "fault found: %s", fault_names[fault]);
		check(name, any_broken());
		for (unsigned int r = 0; r < RULES; r++)
			if (broken[r])
				printf("  breaks: %s\n", rule_names[r]);
	}
	return failed;
}
