// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The keys of a chain that the BFD data plane is sent
 * (bfd_dplane_keys_choose()):
 *
 * - One key, for every pair of a send and an accept lifetime (none, a
 *   start, an end, both, an end before the start) at every second around
 *   their boundaries: it is published exactly when one of the two holds
 *   now or will hold later, as a walk over the following seconds tells.
 * - More keys than the message holds: the key that signs now goes first,
 *   then the other keys that hold now, in the chain's order, then those
 *   that will, in the chain's order; truncated says whether one was left
 *   out. A key that cannot go on the wire is never published, also when
 *   software signs with it.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/keychain_time.h"

#include "bfdd/dplane_keys.h"

#define S 100
#define E 200
/* a second after every boundary of the spans below */
#define LATER 1000

static int failed;

static void report(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

static const struct {
	const char *name;
	struct key_range range;
} spans[] = {
	{ "none", { .start = 0, .end = -1 } },
	{ "a start", { .start = S, .end = -1 } },
	{ "an end", { .start = 0, .end = E } },
	{ "a start and an end", { .start = S, .end = E } },
	{ "an end before its start", { .start = E, .end = S } },
};

static const time_t times[] = { S - 1, S, S + 1, E - 1, E, E + 1 };

/* Whether one of the spans holds at now or at a second after it. */
static bool holds_now_or_later(const struct bfd_dplane_key_view *key, time_t now)
{
	for (time_t t = now; t <= LATER; t++)
		if (key_range_holds(&key->send, t) || key_range_holds(&key->accept, t))
			return true;
	return false;
}

static void one_key(void)
{
	bool ok = true;

	for (size_t s = 0; s < array_size(spans); s++)
		for (size_t a = 0; a < array_size(spans); a++)
			for (size_t t = 0; t < array_size(times); t++) {
				struct bfd_dplane_key_view key = {
					.usable = true,
					.send = spans[s].range,
					.accept = spans[a].range,
				};
				size_t chosen[1];
				bool truncated;
				size_t count =
					bfd_dplane_keys_choose(&key, 1, BFD_DPLANE_NO_SIGNING,
							       times[t], 1, chosen, &truncated);
				bool want = holds_now_or_later(&key, times[t]);

				if (count == (want ? 1 : 0) && !truncated)
					continue;
				printf("   send %s, accept %s, at %lld: %s, want %s\n",
				       spans[s].name, spans[a].name, (long long)times[t],
				       count ? "published" : "left out",
				       want ? "published" : "left out");
				ok = false;
			}
	report("one key, every pair of lifetimes at every boundary", ok);
}

/* keys[i] from a letter: L holds now, F will hold, C held, U cannot go on the wire */
static struct bfd_dplane_key_view key_of(char kind)
{
	struct bfd_dplane_key_view key = { .usable = kind != 'U' };

	switch (kind) {
	case 'L':
	case 'U':
		key.send = (struct key_range){ .start = S, .end = E };
		key.accept = (struct key_range){ .start = S, .end = E };
		break;
	case 'F':
		key.send = (struct key_range){ .start = E, .end = -1 };
		key.accept = (struct key_range){ .start = E, .end = -1 };
		break;
	case 'C':
		key.send = (struct key_range){ .start = 0, .end = S - 1 };
		key.accept = (struct key_range){ .start = 0, .end = S - 1 };
		break;
	}
	return key;
}

/*
 * The chain of kinds (one letter a key), signing the index of the key
 * that signs, slots the room: the indexes published must be want, in
 * that order, and truncated must be as said.
 */
static void chain(const char *name, const char *kinds, size_t signing, size_t slots,
		  const char *want, bool want_truncated)
{
	struct bfd_dplane_key_view keys[16];
	size_t nkeys = strlen(kinds), chosen[16], count;
	char have[17] = {};
	bool truncated;

	for (size_t i = 0; i < nkeys; i++)
		keys[i] = key_of(kinds[i]);
	count = bfd_dplane_keys_choose(keys, nkeys, signing, (S + E) / 2, slots, chosen,
				       &truncated);
	for (size_t i = 0; i < count; i++)
		have[i] = '0' + chosen[i];
	if (strcmp(have, want) || truncated != want_truncated)
		printf("   %s: published %s%s, want %s%s\n", kinds, have,
		       truncated ? " (truncated)" : "", want, want_truncated ? " (truncated)" : "");
	report(name, !strcmp(have, want) && truncated == want_truncated);
}

int main(int argc, char **argv)
{
	one_key();
	chain("the key that signs goes first", "LLL", 2, 1, "2", true);
	chain("the key that signs, then the others that hold, then those that will", "FLFL", 3, 4,
	      "3102", false);
	chain("keys that hold before keys that will, in the chain's order", "FLFL",
	      BFD_DPLANE_NO_SIGNING, 2, "13", true);
	chain("keys that will hold fill the room left", "LFF", BFD_DPLANE_NO_SIGNING, 3, "012",
	      false);
	chain("a key that held and holds no more is left out", "CLC", 1, 3, "1", false);
	chain("a key that cannot go on the wire is left out, also when it signs", "ULU", 0, 3, "1",
	      false);
	chain("a message that holds every key is not truncated", "LL", 0, 2, "01", false);
	chain("no key", "", BFD_DPLANE_NO_SIGNING, 16, "", false);
	return failed;
}
