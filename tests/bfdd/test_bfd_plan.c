// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What resolving a BFD session does, in its order, over every fact:
 * - the session as it is: new, or running in every local state, its
 *   diagnostic AdminDown or not, the peer Up or not, asking for demand
 *   or not and taking echo or not, run by bfdd, by a data plane that holds its last message or not,
 *   or by neither, its transmit timer running or not, echo active or not
 *   and its timers running or not; each setting it holds the same as the
 *   wanted one or changed (a flag both ways), the key chain none, new or
 *   the same, meticulous changed, the keys of the same key chain changed,
 *   the C bit. The list holds the rules: a fixed order, the key chain
 *   before anything goes out, one message to the data plane with every
 *   final setting, the end of administrative down before what needs it,
 *   administrative down the last effect. Run on a model of what each
 *   effect does, the plan leaves the session what is wanted, and a second
 *   resolve does nothing.
 * - named commits, their final settings from the layers by
 *   bfd_settings_resolve(): what the session runs with after the commit
 *   decides alone.
 * - named sequences, resolves with what happens between them: a data
 *   plane's late Up report after administrative down, a first answer that
 *   clears the diagnostic, shutdown and enable with echo, shutdown and
 *   enable of each S-BFD kind.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "bfdd/bfd_plan.h"

static bool all_ok = true;

static void report(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	all_ok = all_ok && ok;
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

	printf("  facts: %s, %s, diag admin-down %d, peer %s, peer demand %d, peer echo %d, keys %d, cbit %d>%d\n",
	       f->is_new ? "new" : "running", states[f->state], f->diag_admin_down,
	       f->remote_up ? "up" : "not up", f->remote_demand, f->peer_echo, f->keys,
	       f->old_cbit, f->cbit);
	printf("  runs: in bfdd %d, data plane behind %d, tx timer %d, echo active %d, echo timers %d\n",
	       f->in_bfdd, f->dplane_behind, f->tx_timer, f->echo_active, f->echo_timers);
	printf("  flags held>wanted: echo %d>%d demand %d>%d passive %d>%d admin-down %d>%d log %d>%d\n",
	       o->echo, n->echo, o->demand, n->demand, o->passive, n->passive, o->admin_down,
	       n->admin_down, o->log_changes, n->log_changes);
	printf("  values held>wanted: mult %u>%u tx %u>%u rx %u>%u echo-tx %u>%u echo-rx %u>%u ttl %u>%u key-chain '%s'>'%s' meticulous %d>%d\n",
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

static bool settings_differ(const struct bfd_settings *a, const struct bfd_settings *b)
{
	return a->admin_down != b->admin_down || a->log_changes != b->log_changes ||
	       a->detect_mult != b->detect_mult || a->min_tx != b->min_tx ||
	       a->min_rx != b->min_rx || a->passive != b->passive || a->demand != b->demand ||
	       a->echo != b->echo || a->echo_tx != b->echo_tx || a->echo_rx != b->echo_rx ||
	       a->min_ttl != b->min_ttl || name_differs(a->key_chain, b->key_chain) ||
	       a->meticulous != b->meticulous;
}

/*
 * What each effect does to the session as the facts describe it: the
 * session after the plan ran.
 */
static void run_effect(struct bfd_plan_facts *e, const struct bfd_plan_facts *f,
		       enum bfd_effect effect)
{
	const char *kc;
	bool met;

	switch (effect) {
	case BFD_EFFECT_KEYS:
		e->keys = false;
		e->old.key_chain = f->now.key_chain;
		e->old.meticulous = f->now.meticulous;
		break;
	case BFD_EFFECT_SETTINGS:
		kc = e->old.key_chain;
		met = e->old.meticulous;
		e->old = f->now;
		e->old.key_chain = kc;
		e->old.meticulous = met;
		e->old_cbit = f->cbit;
		break;
	case BFD_EFFECT_START:
		/* the start sends all it holds; a data plane's first answer can clear the diagnostic */
		e->is_new = false;
		e->keys = false;
		e->state = BFD_PLAN_DOWN;
		e->diag_admin_down = false;
		e->in_bfdd = true;
		e->tx_timer = !e->old.passive && !e->old.admin_down;
		break;
	case BFD_EFFECT_PUBLISH:
		e->dplane_behind = false;
		break;
	case BFD_EFFECT_ADMIN_UP:
		e->state = BFD_PLAN_DOWN;
		e->tx_timer = e->in_bfdd && !e->old.passive;
		break;
	case BFD_EFFECT_ECHO_OFF:
		e->echo_active = false;
		e->echo_timers = false;
		break;
	case BFD_EFFECT_ECHO_ON:
		/* echo starts where it may run and is not active or its interval changed */
		if (e->in_bfdd && e->old.echo && e->state == BFD_PLAN_UP && e->peer_echo &&
		    (!e->echo_active || f->old.echo_tx != f->now.echo_tx)) {
			e->echo_active = true;
			e->echo_timers = true;
		}
		break;
	case BFD_EFFECT_PASSIVE_ON:
		e->tx_timer = false;
		break;
	case BFD_EFFECT_PASSIVE_OFF:
		e->tx_timer = e->in_bfdd;
		break;
	case BFD_EFFECT_ADMIN_DOWN:
		e->state = BFD_PLAN_ADMIN_DOWN;
		e->diag_admin_down = true;
		e->echo_active = false;
		e->echo_timers = false;
		break;
	case BFD_EFFECT_POLL:
	case BFD_EFFECT_DETECT:
	case BFD_EFFECT_COUNT:
		break;
	}
}

static void run_plan(const struct bfd_plan_facts *f, const struct bfd_plan *p,
		     struct bfd_plan_facts *e)
{
	*e = *f;
	for (unsigned int i = 0; i < p->count; i++)
		run_effect(e, f, p->effects[i]);
}

/*
 * Whether a running session already is what its wanted settings ask for,
 * the rule broken where it is not.
 */
static const char *unwanted(const struct bfd_plan_facts *e, const struct bfd_plan_facts *f)
{
	bool shut = f->now.admin_down;
	bool echo_runs = e->in_bfdd && !shut && f->now.echo && e->state == BFD_PLAN_UP &&
			 e->peer_echo;

	if (e->is_new)
		return "the session started";
	if (settings_differ(&e->old, &f->now) || e->old_cbit != f->cbit || e->keys)
		return "the session holds its wanted settings and keys";
	if (shut && (e->state != BFD_PLAN_ADMIN_DOWN || !e->diag_admin_down))
		return "a session wanted down is in AdminDown with diagnostic AdminDown";
	if (!shut && e->state == BFD_PLAN_ADMIN_DOWN)
		return "a session wanted up is not in AdminDown";
	if (e->dplane_behind)
		return "the data plane holds the session's last message";
	if (e->echo_active != e->echo_timers)
		return "echo is active exactly while its timers run";
	if (echo_runs != e->echo_active)
		return "echo runs where it may: in bfdd, wanted, Up, the peer takes it";
	if (e->in_bfdd && !shut && e->state == BFD_PLAN_DOWN && e->tx_timer == f->now.passive)
		return "a Down session transmits unless it is passive";
	return NULL;
}

/* The rules every plan holds, checked against the facts it was made from. */
static void check(const struct bfd_plan_facts *f, const struct bfd_plan *p)
{
	const struct bfd_settings *o = &f->old, *n = &f->now;
	bool existing = !f->is_new, shut = n->admin_down;
	bool up = existing && f->state == BFD_PLAN_UP;
	bool down = existing && f->state == BFD_PLAN_DOWN;
	bool admin = existing && f->state == BFD_PLAN_ADMIN_DOWN;
	bool intervals = n->min_tx != o->min_tx || n->min_rx != o->min_rx;
	bool echo_intervals = n->echo_tx != o->echo_tx || n->echo_rx != o->echo_rx;
	bool auth = f->keys || name_differs(o->key_chain, n->key_chain) ||
		    o->meticulous != n->meticulous;
	bool values = intervals || echo_intervals || n->detect_mult != o->detect_mult ||
		      n->min_ttl != o->min_ttl;
	bool flags = n->echo != o->echo || n->demand != o->demand || n->passive != o->passive ||
		     n->admin_down != o->admin_down || f->cbit != f->old_cbit;
	bool logs = n->log_changes != o->log_changes;
	bool echo_runs = existing && f->in_bfdd && !shut && n->echo && up && f->peer_echo;
	/* RFC 5880 section 6.6: in demand mode a changed packet goes in a Poll Sequence */
	bool packet = n->detect_mult != o->detect_mult || n->echo_rx != o->echo_rx ||
		      f->cbit != f->old_cbit;
	bool demand_active = f->remote_up && (o->demand || f->remote_demand);
	int down_at = at(p, BFD_EFFECT_ADMIN_DOWN), admin_up = at(p, BFD_EFFECT_ADMIN_UP);
	int publish = at(p, BFD_EFFECT_PUBLISH), start = at(p, BFD_EFFECT_START);
	struct bfd_plan_facts e;
	struct bfd_plan again;
	const char *broken;
	bool poll;

	cases++;
	for (unsigned int i = 1; i < p->count; i++)
		if (!rule(f, p, p->effects[i - 1] < p->effects[i],
			  "the fixed order, each effect once"))
			return;

	if (existing) {
		if (!rule(f, p, p->count == 0 || auth || values || flags || logs || unwanted(f, f),
			  "nothing where the session already is what is wanted"))
			return;
		if (!rule(f, p, !auth || has(p, BFD_EFFECT_KEYS),
			  "a changed key chain or its keys are taken"))
			return;
		if (!rule(f, p, !(values || flags || logs) || has(p, BFD_EFFECT_SETTINGS),
			  "changed settings are taken"))
			return;
		if (!rule(f, p, start < 0, "a running session does not start again"))
			return;
		if (!rule(f, p, (publish >= 0) == (auth || values || flags || f->dplane_behind),
			  "the data plane is told once, where what it runs or holds differs"))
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

	if (!rule(f, p, (down_at >= 0) == (shut && (f->is_new || !admin || !f->diag_admin_down)),
		  "administrative down where the session is not in it, also with no change"))
		return;
	if (!rule(f, p, down_at < 0 || down_at == (int)p->count - 1,
		  "administrative down is the last effect"))
		return;
	if (!rule(f, p, (admin_up >= 0) == (!shut && admin),
		  "administrative down ends where a session wanted up is in it"))
		return;
	if (admin_up >= 0)
		for (unsigned int i = 0; i < p->count; i++)
			if (!rule(f, p, p->effects[i] < BFD_EFFECT_POLL || (int)i > admin_up,
				  "what needs the session out of AdminDown comes after its end"))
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
		(!n->demand && o->demand) || (packet && demand_active));
	if (!rule(f, p, has(p, BFD_EFFECT_POLL) == poll,
		  "a Poll Sequence for intervals, demand, or any packet change in demand mode"))
		return;
	if (!rule(f, p, has(p, BFD_EFFECT_DETECT) == (up && !shut && o->demand && !n->demand),
		  "detection again where demand ends while Up"))
		return;
	if (!rule(f, p,
		  has(p, BFD_EFFECT_ECHO_OFF) == (existing && (f->echo_active || f->echo_timers) &&
						  (!echo_runs || f->echo_active != f->echo_timers)),
		  "echo stops where it may not run, or runs half"))
		return;
	if (!rule(f, p,
		  has(p, BFD_EFFECT_ECHO_ON) ==
			  (echo_runs && (!f->echo_active || !f->echo_timers || echo_intervals)),
		  "echo runs with its intervals where it may and does not"))
		return;
	if (!rule(f, p,
		  has(p, BFD_EFFECT_PASSIVE_ON) ==
			  (down && f->in_bfdd && !shut && n->passive && f->tx_timer),
		  "a Down session waits where it is passive and transmits"))
		return;
	if (!rule(f, p,
		  has(p, BFD_EFFECT_PASSIVE_OFF) ==
			  (down && f->in_bfdd && !shut && !n->passive && !f->tx_timer),
		  "a Down session transmits where it is not passive and does not"))
		return;

	/* the session the plan leaves is what is wanted, a second resolve does nothing */
	run_plan(f, p, &e);
	broken = unwanted(&e, f);
	if (!rule(f, p, broken == NULL, broken ? broken : ""))
		return;
	e.now = f->now;
	e.cbit = f->cbit;
	bfd_plan_make(&e, &again);
	if (!rule(f, p, again.count == 0, "a second resolve does nothing"))
		return;
}

/* the key chains: interned names, equal names are equal pointers */
static const char *const KC_NONE = "", *const KC_A = "A";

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

/*
 * the key chain held>wanted: none>none, none>A, A>A, A>A meticulous (another
 * name is the same change as none>A)
 */
static const struct {
	const char *old, *now;
	bool met_old, met_now;
} auths[] = {
	{ KC_NONE, KC_NONE },
	{ KC_NONE, KC_A },
	{ KC_A, KC_A },
	{ KC_A, KC_A, false, true },
};

static const enum bfd_plan_state plan_states[] = { BFD_PLAN_ADMIN_DOWN, BFD_PLAN_DOWN,
						   BFD_PLAN_INIT, BFD_PLAN_UP };

/*
 * The session as it is: 0 new, else 1 + its local state (4), the peer (3:
 * not Up, Up, Up asking for demand) and seven bits of what is live.
 */
#define LIVE_COUNT (1u + 4u * 3u * (1u << 7))

static void live_of(struct bfd_plan_facts *f, unsigned int live)
{
	unsigned int where;

	if (live == 0) {
		f->is_new = true;
		f->state = BFD_PLAN_DOWN;
		return;
	}
	live--;
	f->state = plan_states[live % 4];
	live /= 4;
	f->remote_up = live % 3 != 0;
	f->remote_demand = live % 3 == 2;
	live /= 3;
	f->diag_admin_down = live & 1;
	f->peer_echo = live & 2;
	/* where it runs: bfdd, a data plane, a data plane behind, neither (no socket) */
	where = (live >> 2) & 3;
	f->in_bfdd = where == 0;
	f->dplane_behind = where == 2;
	f->tx_timer = live & 16;
	f->echo_active = live & 32;
	f->echo_timers = live & 64;
}

/*
 * The facts of one case: the session as it is (live_of()), the flag pairs
 * in flags (two bits each, held and wanted: echo, demand, passive,
 * administrative down, then a bit each for a change of log and of the C
 * bit), the key chain a, the values that change in values (a bit each:
 * transmit, echo transmit; another value the next packet carries is the
 * same change as the C bit), keys.
 */
static void facts_of(struct bfd_plan_facts *f, unsigned int live, unsigned int flags,
		     unsigned int a, unsigned int values, bool keys)
{
	memset(f, 0, sizeof(*f));
	live_of(f, live);
	f->keys = keys;
	base(&f->old);
	base(&f->now);
	flag(flags, &f->old.echo, &f->now.echo);
	flag(flags >> 2, &f->old.demand, &f->now.demand);
	flag(flags >> 4, &f->old.passive, &f->now.passive);
	flag(flags >> 6, &f->old.admin_down, &f->now.admin_down);
	f->now.log_changes = flags & 256;
	f->cbit = flags & 512;
	f->old.key_chain = auths[a].old;
	f->now.key_chain = auths[a].now;
	f->old.meticulous = auths[a].met_old;
	f->now.meticulous = auths[a].met_now;
	if (values & 1)
		f->now.min_tx = 100000;
	if (values & 2)
		f->now.echo_tx = 20000;
}

static bool every_fact(void)
{
	struct bfd_plan_facts f;
	struct bfd_plan p;
	unsigned long n = (unsigned long)LIVE_COUNT * (1u << 10) * array_size(auths) * (1u << 2) *
			  2;

	/* one index over the product of the facts */
	for (unsigned long i = 0; i < n; i++) {
		unsigned long rest = i;
		bool keys = rest % 2;
		unsigned int values, a, flags;

		rest /= 2;
		values = rest % (1u << 2);
		rest /= 1u << 2;
		a = rest % array_size(auths);
		rest /= array_size(auths);
		flags = rest % (1u << 10);
		rest /= 1u << 10;
		facts_of(&f, rest, flags, a, values, keys);
		bfd_plan_make(&f, &p);
		check(&f, &p);
	}
	printf("  %lu cases, %lu failed\n", cases, failures);
	return failures == 0 && cases == n;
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

/* A session bfdd runs, in state, its live state what its state has. */
static void running(struct bfd_plan_facts *f, enum bfd_plan_state state)
{
	memset(f, 0, sizeof(*f));
	f->state = state;
	f->remote_up = state == BFD_PLAN_UP;
	f->diag_admin_down = state == BFD_PLAN_ADMIN_DOWN;
	f->peer_echo = true;
	f->in_bfdd = true;
	f->tx_timer = state != BFD_PLAN_ADMIN_DOWN;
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

/*
 * Named sequences: resolves with events between them. Each resolve holds
 * the rules, and leaves the session what is wanted.
 */
static bool step(const char *name, struct bfd_plan_facts *s, const struct bfd_settings *want)
{
	struct bfd_plan_facts e;
	struct bfd_plan p;
	bool ok;

	s->now = *want;
	bfd_plan_make(s, &p);
	failures = 0;
	check(s, &p);
	ok = failures == 0;
	if (!ok) {
		printf("  %s:\n", name);
		facts_print(s);
		plan_print(&p);
	}
	run_plan(s, &p, &e);
	*s = e;
	failures = 0;
	return ok;
}

static bool is(const char *name, bool cond)
{
	if (!cond)
		printf("  %s\n", name);
	return cond;
}

/* a session of kind with what its entry sets, down where down */
static void kind_settings(enum bfd_kind kind, bool down, struct bfd_settings *out)
{
	struct bfd_layer entry = {};

	entry.set = BFD_SET_BIT(BFD_SET_ADMIN_DOWN) | BFD_SET_BIT(BFD_SET_ECHO);
	entry.admin_down = down;
	entry.echo = true;
	bfd_settings_resolve(kind, &entry, NULL, out);
}

static bool sequences(void)
{
	struct bfd_settings up, shut;
	struct bfd_plan_facts s;
	bool ok = true;

	kind_settings(BFD_KIND_SINGLE_HOP, false, &up);
	kind_settings(BFD_KIND_SINGLE_HOP, true, &shut);

	/* a data plane's Up report that comes after administrative down, then any resolve */
	running(&s, BFD_PLAN_UP);
	s.in_bfdd = false;
	s.tx_timer = false;
	s.old = up;
	ok = step("offloaded, shut", &s, &shut) && ok;
	s.state = BFD_PLAN_UP;
	s.diag_admin_down = false;
	ok = step("late Up report, then a resolve", &s, &shut) && ok;
	ok = is("a late Up report leaves the session in AdminDown after a resolve",
		s.state == BFD_PLAN_ADMIN_DOWN && s.diag_admin_down) &&
	     ok;

	/* a first add whose answer clears the diagnostic, or reports Up */
	memset(&s, 0, sizeof(s));
	s.is_new = true;
	s.state = BFD_PLAN_DOWN;
	ok = step("made shut", &s, &shut) && ok;
	s.in_bfdd = false;
	s.tx_timer = false;
	s.diag_admin_down = false;
	ok = step("first answer clears the diagnostic, then a resolve", &s, &shut) && ok;
	s.state = BFD_PLAN_UP;
	ok = step("first answer reports Up, then a resolve", &s, &shut) && ok;
	ok = is("the first answer leaves the session in AdminDown after a resolve",
		s.state == BFD_PLAN_ADMIN_DOWN && s.diag_admin_down) &&
	     ok;

	/* shutdown then enable with echo: echo runs again once the peer is back */
	running(&s, BFD_PLAN_UP);
	s.old = up;
	s.echo_active = true;
	s.echo_timers = true;
	ok = step("echo, shut", &s, &shut) && ok;
	ok = is("a shut session holds no echo", !s.echo_active && !s.echo_timers) && ok;
	ok = step("echo, enabled", &s, &up) && ok;
	ok = is("an enabled session is Down and transmits",
		s.state == BFD_PLAN_DOWN && s.tx_timer) &&
	     ok;
	/* the peer comes back: its packets run echo as the effect does */
	s.state = BFD_PLAN_UP;
	s.remote_up = true;
	run_effect(&s, &s, BFD_EFFECT_ECHO_ON);
	ok = is("echo runs again once the peer is Up", s.echo_active && s.echo_timers) && ok;
	ok = step("echo, Up again, a resolve", &s, &up) && ok;

	/* each S-BFD kind: shut while running, and made shut, then enabled */
	for (enum bfd_kind k = BFD_KIND_SBFD_INIT; k <= BFD_KIND_SBFD_ECHO_MULTI_HOP; k++) {
		struct bfd_settings kup, kshut;

		kind_settings(k, false, &kup);
		kind_settings(k, true, &kshut);
		running(&s, BFD_PLAN_UP);
		s.old = kup;
		ok = step("S-BFD running, shut", &s, &kshut) && ok;
		ok = step("S-BFD enabled", &s, &kup) && ok;
		ok = is("an enabled S-BFD session is Down and transmits",
			s.state == BFD_PLAN_DOWN && s.tx_timer) &&
		     ok;

		memset(&s, 0, sizeof(s));
		s.is_new = true;
		s.state = BFD_PLAN_DOWN;
		ok = step("S-BFD made shut", &s, &kshut) && ok;
		ok = step("S-BFD made shut, enabled", &s, &kup) && ok;
		ok = is("an S-BFD session made shut and enabled is Down and transmits",
			s.state == BFD_PLAN_DOWN && s.tx_timer) &&
		     ok;

		/* a value changed under the session is taken again */
		s.old.min_tx = 2000000;
		ok = step("S-BFD value changed under it", &s, &kup) && ok;
		ok = is("the value the session holds is the wanted one",
			s.old.min_tx == kup.min_tx) &&
		     ok;
	}

	failures = 0;
	return ok;
}

int main(int argc, char **argv)
{
	report("every fact", every_fact());
	report("named commits", commits());
	report("named sequences", sequences());
	return all_ok ? 0 : 1;
}
