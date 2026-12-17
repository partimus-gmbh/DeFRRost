// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * When the keys of a key chain sign and verify (lib/keychain_time.c):
 * - a span: no start, a start, no end, an end time, a duration, an end
 *   before its start, at every second around and at each boundary, its
 *   state and its next change against a brute force walk of the seconds;
 * - a chain of three keys with every pair of such spans for send and for
 *   accept, at every second around the boundaries: the key a protocol
 *   signs with, the key that verifies each id (exact and not), and the
 *   next change of either, each against a walk of the keys and seconds.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "keychain.h"
#include "keychain_time.h"
#include "linklist.h"

static int failed;

struct group {
	const char *name;
	unsigned long ran;
	unsigned long bad;
};

static void expect(struct group *group, bool ok, const char *what, long a, long b)
{
	group->ran++;
	if (ok)
		return;
	if (!group->bad)
		printf("%s: first failure: %s (%ld, %ld)\n", group->name, what, a, b);
	group->bad++;
}

static void report(const struct group *group)
{
	printf("%s (%lu checks): %s\n", group->name, group->ran,
	       group->ran && !group->bad ? "OK" : "failed");
	if (!group->ran || group->bad)
		failed = 1;
}

/* the seconds the spans name, small enough to walk every second around them */
#define T_START 100
#define T_END	200
#define T_LAST	320

/* A span by what the configuration says */
struct span_case {
	const char *name;
	struct key_range range;
};

static const struct span_case spans[] = {
	{ "always", { .start = 0, .end = -1 } },
	{ "a start, no end", { .start = T_START, .end = -1 } },
	{ "an end time, no start", { .start = 0, .end = T_END } },
	{ "a start and an end time", { .start = T_START, .end = T_END } },
	/* a duration of 60 s from the start, as the callbacks store it */
	{ "a start and a duration", { .start = T_START, .end = T_START + 60 } },
	{ "a start and an end at the start", { .start = T_START, .end = T_START } },
	{ "an end before its start", { .start = T_END, .end = T_START } },
	{ "a later start and an end time", { .start = T_START + 150, .end = T_END + 100 } },
};

/* What a span means, written from the definition: both ends are seconds of it. */
static bool oracle_holds(const struct key_range *r, time_t now)
{
	bool started = r->start == 0 || now >= r->start;
	bool ended = r->end != -1 && now > r->end;

	return started && !ended;
}

/* The next change by walking the seconds after now, 0 if none up to past the last. */
static time_t oracle_next_change(const struct key_range *r, time_t now)
{
	bool at_now = oracle_holds(r, now);

	for (time_t t = now + 1; t <= T_LAST + 10; t++)
		if (oracle_holds(r, t) != at_now)
			return t;
	return 0;
}

static struct group g_holds = { "a span holds at each second" };
static struct group g_next = { "a span's next change" };
static struct group g_send = { "the key a chain signs with" };
static struct group g_send_usable = { "the key a chain signs with among the usable keys" };
static struct group g_accept_exact = { "the key that verifies an id" };
static struct group g_accept_above = { "the key that verifies an id or one above" };
static struct group g_next_send = { "the next change of the chain's send state" };
static struct group g_next_accept = { "the next change of the chain's accept state" };

static void span_cases(void)
{
	for (size_t i = 0; i < array_size(spans); i++)
		for (time_t now = 1; now <= T_LAST; now++) {
			const struct key_range *r = &spans[i].range;

			expect(&g_holds, key_range_holds(r, now) == oracle_holds(r, now),
			       spans[i].name, i, now);
			expect(&g_next, key_range_next_change(r, now) == oracle_next_change(r, now),
			       spans[i].name, i, now);
		}
}

/* key 2 is not usable: a protocol that cannot run its algorithm skips it */
static bool usable_not_2(const struct key *key)
{
	return key->index != 2;
}

/* The chain's answers by walking its keys with the oracle. */
static struct key *oracle_send(const struct keychain *kc, time_t now,
			       bool (*usable)(const struct key *key))
{
	struct listnode *node;
	struct key *key;

	for (ALL_LIST_ELEMENTS_RO(kc->key, node, key))
		if (oracle_holds(&key->send, now) && (!usable || usable(key)))
			return key;
	return NULL;
}

static struct key *oracle_accept(const struct keychain *kc, uint32_t id, bool exact, time_t now)
{
	struct listnode *node;
	struct key *key;

	for (ALL_LIST_ELEMENTS_RO(kc->key, node, key))
		if ((exact ? key->index == id : key->index >= id) &&
		    oracle_holds(&key->accept, now))
			return key;
	return NULL;
}

static time_t oracle_chain_next(const struct keychain *kc, bool send, time_t now)
{
	struct listnode *node;
	struct key *key;
	time_t next = 0;

	for (ALL_LIST_ELEMENTS_RO(kc->key, node, key)) {
		time_t t = oracle_next_change(send ? &key->send : &key->accept, now);

		if (t && (!next || t < next))
			next = t;
	}
	return next;
}

/*
 * A chain of keys 1, 2 and 3 for every choice of span for keys 1 and 2,
 * key 3 sending always and accepting from the start: the answers at every
 * second.
 */
static void chain_cases(void)
{
	struct keychain *kc = keychain_get("kc1");
	struct key *k1 = key_get(kc, 1), *k2 = key_get(kc, 2), *k3 = key_get(kc, 3);

	k3->send = spans[0].range;
	k3->accept = spans[1].range;
	for (size_t a = 0; a < array_size(spans); a++)
		for (size_t b = 0; b < array_size(spans); b++) {
			k1->send = spans[a].range;
			k1->accept = spans[b].range;
			k2->send = spans[b].range;
			k2->accept = spans[a].range;
			for (time_t now = 1; now <= T_LAST; now++) {
				expect(&g_send,
				       keychain_send_key_at(kc, now, NULL) ==
					       oracle_send(kc, now, NULL),
				       "send", a * 100 + b, now);
				expect(&g_send_usable,
				       keychain_send_key_at(kc, now, usable_not_2) ==
					       oracle_send(kc, now, usable_not_2),
				       "send usable", a * 100 + b, now);
				for (uint32_t id = 0; id <= 4; id++) {
					expect(&g_accept_exact,
					       keychain_accept_key_at(kc, id, true, now) ==
						       oracle_accept(kc, id, true, now),
					       "accept exact", a * 100 + b, now);
					expect(&g_accept_above,
					       keychain_accept_key_at(kc, id, false, now) ==
						       oracle_accept(kc, id, false, now),
					       "accept above", a * 100 + b, now);
				}
				expect(&g_next_send,
				       keychain_next_change(kc, true, now) ==
					       oracle_chain_next(kc, true, now),
				       "next send", a * 100 + b, now);
				expect(&g_next_accept,
				       keychain_next_change(kc, false, now) ==
					       oracle_chain_next(kc, false, now),
				       "next accept", a * 100 + b, now);
			}
		}
	keychain_delete(kc);
}

static struct group g_clock_ended = { "lib's lookups: a key without start that has ended" };
static struct group g_clock = { "lib's lookups: a key to come and a key that holds" };

/*
 * The lookups that read the clock themselves (key_lookup_for_send(),
 * key_lookup_for_accept(), key_match_for_accept(), keychain_key_find()):
 * a key without start whose end has passed neither signs nor verifies, a
 * key whose start is to come neither, one that holds does both.
 */
static void clock_cases(void)
{
	struct keychain *kc = keychain_get("kc2");
	struct key *key = key_get(kc, 1);
	struct timespec now_ts;
	time_t now = time(NULL);
	const struct key_range ended = { .start = 0, .end = now - 100 };
	const struct key_range to_come = { .start = now + 1000, .end = -1 };
	const struct key_range holds = { .start = now - 100, .end = now + 1000 };

	clock_gettime(CLOCK_REALTIME, &now_ts);
	key->string = XSTRDUP(MTYPE_KEY, "secret");
	key->send = ended;
	key->accept = ended;
	expect(&g_clock_ended, !key_lookup_for_send(kc), "send, ended without start", 0, 0);
	expect(&g_clock_ended, !keychain_key_find(kc, &now_ts), "find, ended without start", 0, 0);
	expect(&g_clock_ended, !key_lookup_for_accept(kc, 1, true), "accept, ended without start",
	       0, 0);
	expect(&g_clock_ended, !key_match_for_accept(kc, "secret"), "match, ended without start",
	       0, 0);
	key->send = to_come;
	key->accept = to_come;
	expect(&g_clock, !key_lookup_for_send(kc), "send, to come", 0, 0);
	expect(&g_clock, !key_lookup_for_accept(kc, 1, false), "accept, to come", 0, 0);
	key->send = holds;
	key->accept = holds;
	expect(&g_clock, key_lookup_for_send(kc) == key, "send, holds", 0, 0);
	expect(&g_clock, keychain_key_find(kc, &now_ts) == key, "find, holds", 0, 0);
	expect(&g_clock, key_lookup_for_accept(kc, 1, true) == key, "accept, holds", 0, 0);
	expect(&g_clock, key_match_for_accept(kc, "secret") == key, "match, holds", 0, 0);
	keychain_delete(kc);
}

int main(int argc, char **argv)
{
	keychain_init();

	span_cases();
	chain_cases();
	clock_cases();

	report(&g_holds);
	report(&g_next);
	report(&g_send);
	report(&g_send_usable);
	report(&g_accept_exact);
	report(&g_accept_above);
	report(&g_next_send);
	report(&g_next_accept);
	report(&g_clock_ended);
	report(&g_clock);

	keychain_terminate();
	printf("end.\n");
	return failed;
}
