// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What resolving a BFD session does, in its order, over every fact:
 * - each setting the same or changed (a flag both ways), the key chain
 *   none, the same, another, gone or new, meticulous changed, the keys of
 *   the same key chain changed, the C bit, in every local state, the peer
 *   Up or not, the session new or running. The list holds the rules:
 *   a fixed order, the key chain before anything goes out, one message to
 *   the data plane with every final setting, administrative down the last
 *   effect, nothing while nothing changed, nothing a final administrative
 *   down undoes.
 * - named commits, their final settings from the layers by
 *   bfd_settings_resolve(): what the session runs with after the commit
 *   decides alone.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "bfdd/bfd_plan.h"

static void report(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
}

static int at(const struct bfd_plan *p, enum bfd_effect e)
{
	for (unsigned int i = 0; i < p->count; i++)
		if (p->effects[i] == e)
			return i;
	return -1;
}

static bool has(const struct bfd_plan *p, enum bfd_effect e)
{
	return at(p, e) >= 0;
}

static void plan_print(const struct bfd_plan *p)
{
	printf("  plan:");
	for (unsigned int i = 0; i < p->count; i++)
		printf(" %s", bfd_effect_name(p->effects[i]));
	printf("\n");
}

static const char *const states[] = { "admin-down", "down", "init", "up" };

static void facts_print(const struct bfd_plan_facts *f)
{
	const struct bfd_settings *o = &f->old, *n = &f->now;

	printf("  facts: %s, %s, peer %s, keys %d, cbit %d>%d\n", f->is_new ? "new" : "running",
	       states[f->state], f->remote_up ? "up" : "not up", f->keys, f->old_cbit, f->cbit);
	printf("  flags old>now: echo %d>%d demand %d>%d passive %d>%d admin-down %d>%d log %d>%d\n",
	       o->echo, n->echo, o->demand, n->demand, o->passive, n->passive, o->admin_down,
	       n->admin_down, o->log_changes, n->log_changes);
	printf("  values old>now: mult %u>%u tx %u>%u rx %u>%u echo-tx %u>%u echo-rx %u>%u ttl %u>%u key-chain '%s'>'%s' meticulous %d>%d\n",
	       o->detect_mult, n->detect_mult, o->min_tx, n->min_tx, o->min_rx, n->min_rx,
	       o->echo_tx, n->echo_tx, o->echo_rx, n->echo_rx, o->min_ttl, n->min_ttl,
	       o->key_chain, n->key_chain, o->meticulous, n->meticulous);
}

static unsigned long cases, failures;

static void fail(const struct bfd_plan_facts *f, const struct bfd_plan *p, const char *rule)
{
	if (failures++ < 3) {
		printf("  rule: %s\n", rule);
		facts_print(f);
		plan_print(p);
	}
}

/* Whether cond holds, a failure of rule where it does not. */
static bool rule(const struct bfd_plan_facts *f, const struct bfd_plan *p, bool cond,
		 const char *text)
{
	if (!cond)
		fail(f, p, text);
	return cond;
}

static bool name_differs(const char *a, const char *b)
{
	return strcmp(a ? a : "", b ? b : "") != 0;
}

/* The rules every plan holds, checked against the facts it was made from. */
static void check(const struct bfd_plan_facts *f, const struct bfd_plan *p)
{
	const struct bfd_settings *o = &f->old, *n = &f->now;
	bool existing = !f->is_new, shut = n->admin_down, was_shut = existing && o->admin_down;
	bool up = existing && f->state == BFD_PLAN_UP;
	bool intervals = n->min_tx != o->min_tx || n->min_rx != o->min_rx;
	bool echo_intervals = n->echo_tx != o->echo_tx || n->echo_rx != o->echo_rx;
	bool auth = f->keys || name_differs(o->key_chain, n->key_chain) ||
		    o->meticulous != n->meticulous;
	bool values = intervals || echo_intervals || n->detect_mult != o->detect_mult ||
		      n->min_ttl != o->min_ttl;
	bool flags = n->echo != o->echo || n->demand != o->demand || n->passive != o->passive ||
		     n->admin_down != o->admin_down || f->cbit != f->old_cbit;
	bool logs = n->log_changes != o->log_changes;
	int down = at(p, BFD_EFFECT_ADMIN_DOWN), admin_up = at(p, BFD_EFFECT_ADMIN_UP);
	int publish = at(p, BFD_EFFECT_PUBLISH), start = at(p, BFD_EFFECT_START);
	bool poll;

	cases++;
	for (unsigned int i = 1; i < p->count; i++)
		if (!rule(f, p, p->effects[i - 1] < p->effects[i],
			  "the fixed order, each effect once"))
			return;

	if (existing) {
		if (!rule(f, p, p->count == 0 || auth || values || flags || logs,
			  "nothing while nothing changed"))
			return;
		if (!rule(f, p, !auth || has(p, BFD_EFFECT_KEYS),
			  "a changed key chain or its keys are taken"))
			return;
		if (!rule(f, p, !(values || flags || logs) || has(p, BFD_EFFECT_SETTINGS),
			  "changed settings are taken"))
			return;
		if (!rule(f, p, start < 0, "a running session does not start again"))
			return;
		if (!rule(f, p, (publish >= 0) == (auth || values || flags),
			  "the data plane is told once, where what it runs changed"))
			return;
	} else {
		if (!rule(f, p, start >= 0 && publish < 0,
			  "a new session starts, its start is its message"))
			return;
		if (!rule(f, p, has(p, BFD_EFFECT_SETTINGS), "a new session takes its settings"))
			return;
		if (!rule(f, p, has(p, BFD_EFFECT_KEYS) == (n->key_chain && n->key_chain[0]),
			  "a new session takes its key chain"))
			return;
	}
	if (!rule(f, p, !has(p, BFD_EFFECT_KEYS) || at(p, BFD_EFFECT_KEYS) == 0,
		  "the key chain before anything goes out"))
		return;
	if (publish >= 0 || start >= 0) {
		int out = publish >= 0 ? publish : start;

		if (!rule(f, p, at(p, BFD_EFFECT_SETTINGS) < out && at(p, BFD_EFFECT_KEYS) < out,
			  "the message to the data plane carries the final settings"))
			return;
		if (!rule(f, p, at(p, BFD_EFFECT_SETTINGS) >= 0 || !flags,
			  "the message to the data plane carries the final administrative state"))
			return;
	}

	if (!rule(f, p, (down >= 0) == (shut && (f->is_new || !was_shut)),
		  "administrative down where it begins"))
		return;
	if (!rule(f, p, down < 0 || down == (int)p->count - 1,
		  "administrative down is the last effect"))
		return;
	if (!rule(f, p, (admin_up >= 0) == (was_shut && !shut),
		  "administrative down ends where it ends"))
		return;
	if (!rule(f, p, admin_up < 0 || admin_up == (int)p->count - 1,
		  "its end is the last effect"))
		return;
	if (shut || f->is_new)
		if (!rule(f, p,
			  !has(p, BFD_EFFECT_POLL) && !has(p, BFD_EFFECT_ECHO_ON) &&
				  !has(p, BFD_EFFECT_DETECT) && !has(p, BFD_EFFECT_PASSIVE_ON) &&
				  !has(p, BFD_EFFECT_PASSIVE_OFF),
			  "nothing that a final administrative down or the start undoes"))
			return;

	poll = up && !shut &&
	       (intervals || (n->demand && !o->demand && f->remote_up) ||
		(!n->demand && o->demand));
	if (!rule(f, p, has(p, BFD_EFFECT_POLL) == poll,
		  "a Poll Sequence where Up intervals or demand change"))
		return;
	if (!rule(f, p, has(p, BFD_EFFECT_DETECT) == (up && !shut && o->demand && !n->demand),
		  "detection again where demand ends while Up"))
		return;
	if (!rule(f, p, has(p, BFD_EFFECT_ECHO_OFF) == (existing && o->echo && !n->echo),
		  "echo stops"))
		return;
	if (!rule(f, p,
		  has(p, BFD_EFFECT_ECHO_ON) == (existing && !shut && n->echo &&
						 (!o->echo || echo_intervals || was_shut)),
		  "echo runs with its intervals"))
		return;
	if (!rule(f, p,
		  has(p, BFD_EFFECT_PASSIVE_ON) ==
			  (existing && !shut && !was_shut && f->state == BFD_PLAN_DOWN &&
			   n->passive && !o->passive),
		  "a Down session waits where it becomes passive"))
		return;
	if (!rule(f, p,
		  has(p, BFD_EFFECT_PASSIVE_OFF) ==
			  (existing && !shut && !was_shut && f->state == BFD_PLAN_DOWN &&
			   !n->passive && o->passive),
		  "a Down session starts where it stops being passive"))
		return;
}

/* the key chains: interned names, equal names are equal pointers */
static const char *const KC_NONE = "", *const KC_A = "A", *const KC_B = "B";

static void base(struct bfd_settings *s)
{
	memset(s, 0, sizeof(*s));
	s->detect_mult = 3;
	s->min_tx = 300000;
	s->min_rx = 300000;
	s->echo_tx = 50000;
	s->echo_rx = 50000;
	s->min_ttl = 254;
	s->key_chain = KC_NONE;
}

/* flag pair: bit 0 old, bit 1 now */
static void flag(unsigned int pair, bool *old, bool *now)
{
	*old = pair & 1;
	*now = pair & 2;
}

/* the key chain old>now: none>none, none>A, A>none, A>A, A>B, A>A meticulous */
static const struct {
	const char *old, *now;
	bool met_old, met_now;
} auths[] = {
	{ KC_NONE, KC_NONE }, { KC_NONE, KC_A }, { KC_A, KC_NONE },
	{ KC_A, KC_A },	      { KC_A, KC_B },	 { KC_A, KC_A, false, true },
};

/* the session: new, or running in a state with the peer Up or not */
static const struct {
	bool is_new;
	enum bfd_plan_state state;
	bool remote_up;
} sessions[] = {
	{ true, BFD_PLAN_DOWN, false },	 { false, BFD_PLAN_ADMIN_DOWN, false },
	{ false, BFD_PLAN_DOWN, false }, { false, BFD_PLAN_INIT, false },
	{ false, BFD_PLAN_UP, false },	 { false, BFD_PLAN_UP, true },
};

/*
 * The facts of one case: the session s, the flag pairs in flags (two bits
 * each: echo, demand, passive, administrative down, log, C bit), the key
 * chain a, the values that change in values (a bit each: multiplier,
 * transmit, receive, echo transmit, echo receive, TTL), keys.
 */
static void facts_of(struct bfd_plan_facts *f, unsigned int s, unsigned int flags, unsigned int a,
		     unsigned int values, bool keys)
{
	memset(f, 0, sizeof(*f));
	f->is_new = sessions[s].is_new;
	f->state = sessions[s].state;
	f->remote_up = sessions[s].remote_up;
	f->keys = keys;
	base(&f->old);
	base(&f->now);
	flag(flags, &f->old.echo, &f->now.echo);
	flag(flags >> 2, &f->old.demand, &f->now.demand);
	flag(flags >> 4, &f->old.passive, &f->now.passive);
	flag(flags >> 6, &f->old.admin_down, &f->now.admin_down);
	flag(flags >> 8, &f->old.log_changes, &f->now.log_changes);
	flag(flags >> 10, &f->old_cbit, &f->cbit);
	f->old.key_chain = auths[a].old;
	f->now.key_chain = auths[a].now;
	f->old.meticulous = auths[a].met_old;
	f->now.meticulous = auths[a].met_now;
	if (values & 1)
		f->now.detect_mult = 5;
	if (values & 2)
		f->now.min_tx = 100000;
	if (values & 4)
		f->now.min_rx = 100000;
	if (values & 8)
		f->now.echo_tx = 20000;
	if (values & 16)
		f->now.echo_rx = 20000;
	if (values & 32)
		f->now.min_ttl = 250;
}

static bool every_fact(void)
{
	struct bfd_plan_facts f;
	struct bfd_plan p;
	unsigned int n = array_size(sessions) * (1u << 12) * array_size(auths) * (1u << 6) * 2;

	/* one index over the product of the facts */
	for (unsigned int i = 0; i < n; i++) {
		unsigned int rest = i;
		bool keys = rest % 2;
		unsigned int values, a, flags;

		rest /= 2;
		values = rest % (1u << 6);
		rest /= 1u << 6;
		a = rest % array_size(auths);
		rest /= array_size(auths);
		flags = rest % (1u << 12);
		rest /= 1u << 12;
		facts_of(&f, rest, flags, a, values, keys);
		bfd_plan_make(&f, &p);
		check(&f, &p);
	}
	printf("  %lu cases, %lu failed\n", cases, failures);
	return failures == 0 && cases > 0;
}

/*
 * Named commits. The settings of a single-hop session before and after
 * the commit come from its own layer and its profile's.
 */
static void resolve(const struct bfd_layer *session, const struct bfd_layer *profile,
		    struct bfd_settings *out)
{
	bfd_settings_resolve(BFD_KIND_SINGLE_HOP, session, profile, out);
}

static void running(struct bfd_plan_facts *f, enum bfd_plan_state state)
{
	memset(f, 0, sizeof(*f));
	f->state = state;
	f->remote_up = state == BFD_PLAN_UP;
}

static bool plan_is(const char *name, const struct bfd_plan_facts *f, const enum bfd_effect *want,
		    unsigned int count)
{
	struct bfd_plan p;
	bool ok;

	bfd_plan_make(f, &p);
	ok = p.count == count && !memcmp(p.effects, want, count * sizeof(*want));
	failures = 0;
	check(f, &p);
	ok = ok && failures == 0;
	if (!ok) {
		printf("  %s:\n", name);
		facts_print(f);
		plan_print(&p);
	}
	return ok;
}

static bool commits(void)
{
	struct bfd_layer entry = {}, p1 = {}, p2 = {}, client = {};
	struct bfd_plan_facts f;
	bool ok = true;

	/* a profile disabled and the session enabled in one commit: nothing */
	running(&f, BFD_PLAN_UP);
	resolve(&entry, &p1, &f.old);
	p1.set |= BFD_SET_BIT(BFD_SET_ADMIN_DOWN);
	p1.admin_down = true;
	entry.set |= BFD_SET_BIT(BFD_SET_ADMIN_DOWN);
	entry.admin_down = false;
	resolve(&entry, &p1, &f.now);
	ok = plan_is("profile disabled, session enabled", &f, NULL, 0) && ok;

	/* an entry moved to another profile with the same values while the old one goes */
	memset(&entry, 0, sizeof(entry));
	memset(&p1, 0, sizeof(p1));
	p1.set = BFD_SET_BIT(BFD_SET_MIN_TX);
	p1.min_tx = 100000;
	p2 = p1;
	running(&f, BFD_PLAN_UP);
	resolve(&entry, &p1, &f.old);
	resolve(&entry, &p2, &f.now);
	ok = plan_is("entry moved to an equal profile, old profile deleted", &f, NULL, 0) && ok;

	/* a key chain and administrative down together: the chain first, down last */
	{
		static const enum bfd_effect want[] = { BFD_EFFECT_KEYS, BFD_EFFECT_SETTINGS,
							BFD_EFFECT_PUBLISH, BFD_EFFECT_ADMIN_DOWN };

		memset(&entry, 0, sizeof(entry));
		running(&f, BFD_PLAN_UP);
		resolve(&entry, NULL, &f.old);
		entry.set = BFD_SET_BIT(BFD_SET_AUTH) | BFD_SET_BIT(BFD_SET_ADMIN_DOWN);
		entry.key_chain = KC_A;
		entry.admin_down = true;
		resolve(&entry, NULL, &f.now);
		ok = plan_is("key chain and administrative down", &f, want, array_size(want)) && ok;
	}

	/* other keys under the same key chain name */
	{
		static const enum bfd_effect want[] = { BFD_EFFECT_KEYS, BFD_EFFECT_PUBLISH };

		running(&f, BFD_PLAN_UP);
		entry.set = BFD_SET_BIT(BFD_SET_AUTH);
		resolve(&entry, NULL, &f.old);
		resolve(&entry, NULL, &f.now);
		f.keys = true;
		ok = plan_is("keys changed under the same name", &f, want, array_size(want)) && ok;
	}

	/* given back to its clients and taken again in one commit: nothing */
	memset(&entry, 0, sizeof(entry));
	entry.set = BFD_SET_BIT(BFD_SET_DETECT_MULT);
	entry.detect_mult = 5;
	running(&f, BFD_PLAN_UP);
	resolve(&entry, NULL, &f.old);
	resolve(&entry, NULL, &f.now);
	ok = plan_is("given back and taken again", &f, NULL, 0) && ok;

	/* freed and made again in one commit: a new session with the final settings */
	{
		static const enum bfd_effect want[] = { BFD_EFFECT_KEYS, BFD_EFFECT_SETTINGS,
							BFD_EFFECT_START, BFD_EFFECT_ADMIN_DOWN };

		memset(&f, 0, sizeof(f));
		f.is_new = true;
		f.state = BFD_PLAN_DOWN;
		entry.set = BFD_SET_BIT(BFD_SET_AUTH) | BFD_SET_BIT(BFD_SET_ADMIN_DOWN);
		entry.key_chain = KC_A;
		entry.admin_down = true;
		resolve(&entry, NULL, &f.now);
		ok = plan_is("freed and made again, authenticated and down", &f, want,
			     array_size(want)) &&
		     ok;
	}

	/* a profile deleted while the session that used it is given back to a client */
	{
		static const enum bfd_effect want[] = { BFD_EFFECT_SETTINGS, BFD_EFFECT_PUBLISH,
							BFD_EFFECT_POLL };

		memset(&entry, 0, sizeof(entry));
		memset(&p1, 0, sizeof(p1));
		p1.set = BFD_SET_BIT(BFD_SET_MIN_TX);
		p1.min_tx = 100000;
		client.set = BFD_SET_BIT(BFD_SET_DETECT_MULT);
		client.detect_mult = 4;
		running(&f, BFD_PLAN_UP);
		resolve(&entry, &p1, &f.old);
		resolve(&client, NULL, &f.now);
		ok = plan_is("profile deleted, session given back", &f, want, array_size(want)) &&
		     ok;
	}

	failures = 0;
	return ok;
}

int main(int argc, char **argv)
{
	report("every fact", every_fact());
	report("named commits", commits());
	return 0;
}
