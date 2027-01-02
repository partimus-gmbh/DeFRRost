// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The walk of bfdd's sessions by their local discriminator, as the
 * operational list session runs it, over the real index and its
 * successor: a walk that stops after any entry and goes on later, with
 * any set of sessions made or freed in between, the one it stopped at
 * included, gives every session that exists for the whole walk once,
 * never a session that is gone at its read, in rising order, and ends.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "bfdd/bfd.h"

#define SLOTS 6
#define MASKS (1u << SLOTS)
/* the walk has given nothing yet */
#define START SLOTS

static const uint32_t discrs[SLOTS] = { 1, 2, 5, 9, 10, UINT32_MAX };
static struct bfd_session sessions[SLOTS];
/* the sessions in the index now */
static unsigned int indexed;

static bool all_ok = true;

static void report(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	all_ok = all_ok && ok;
}

/* Makes and frees sessions so that the index holds those of mask. */
static void index_set(unsigned int mask)
{
	for (int i = 0; i < SLOTS; i++) {
		bool want = mask & (1u << i), have = indexed & (1u << i);

		if (want && !have)
			assert(bfd_id_insert(&sessions[i]));
		if (!want && have)
			assert(bfd_id_delete(discrs[i]) == &sessions[i]);
	}
	indexed = mask;
}

/* The slot of a session the walk was given, -1 for one not of the set. */
static int slot_of(const struct bfd_session *bs)
{
	if (bs < sessions || bs >= sessions + SLOTS)
		return -1;
	return bs - sessions;
}

/* As bfd_model_session_get_next(): the entry after the last one given. */
static struct bfd_session *get_next(int last)
{
	return bfd_id_next(last == START ? 0 : discrs[last]);
}

/*
 * As the walk goes on after a yield: lib reads the last entry again by
 * its key (bfd_model_session_lookup_entry()) and goes on from it, or,
 * where it is gone, asks for the entry after its key
 * (bfd_model_session_lookup_next()).
 */
static struct bfd_session *resume(int last)
{
	struct bfd_session *bs;

	if (last == START)
		return bfd_id_next(0);
	bs = bfd_id_lookup(discrs[last]);
	if (bs)
		return bfd_id_next(bs->discrs.my_discr);
	return bfd_id_next(discrs[last]);
}

/* The steps that led to a state, for the report of the first failure. */
struct step {
	bool yield;
	unsigned int mask;
};

static struct step path[SLOTS + 2];
static int depth;
static unsigned int failures;
static unsigned long states;
static uint8_t *seen;

static void fail(const char *why, unsigned int whole, unsigned int given)
{
	if (failures++)
		return;
	printf("  %s: whole %#x given %#x\n", why, whole, given);
	for (int i = 0; i < depth; i++)
		printf("  step %d: %s, sessions %#x\n", i,
		       path[i].yield ? "yield, then go on" : "next in the same part", path[i].mask);
}

static bool visited(unsigned int mask, int last, unsigned int given, unsigned int whole)
{
	unsigned long n = (((unsigned long)mask * (SLOTS + 1) + last) * MASKS + given) * MASKS +
			  whole;

	if (seen[n / 8] & (1u << (n % 8)))
		return true;
	seen[n / 8] |= 1u << (n % 8);
	states++;
	return false;
}

static void walk(unsigned int mask, int last, unsigned int given, unsigned int whole);

/* One read of the walk: bs is what it was given with the index at mask. */
static void read_one(struct bfd_session *bs, unsigned int mask, int last, unsigned int given,
		     unsigned int whole)
{
	int slot = slot_of(bs);

	if (!bs) {
		/* the walk ends: every session that stayed was given */
		if ((whole & given) != whole)
			fail("a session that stayed was not given", whole, given);
		return;
	}
	if (slot < 0) {
		fail("an entry that is not a session", whole, given);
		return;
	}
	if (!(mask & (1u << slot))) {
		fail("a session that is gone", whole, given);
		return;
	}
	if (given & (1u << slot)) {
		fail("a session given twice", whole, given);
		return;
	}
	if (last != START && slot <= last) {
		fail("an entry out of order", whole, given);
		return;
	}
	walk(mask, slot, given | (1u << slot), whole);
}

static void walk(unsigned int mask, int last, unsigned int given, unsigned int whole)
{
	if (visited(mask, last, given, whole) || failures)
		return;
	assert(depth < (int)array_size(path));

	/* the next entry in the same part */
	index_set(mask);
	path[depth++] = (struct step){ .yield = false, .mask = mask };
	read_one(get_next(last), mask, last, given, whole);
	depth--;

	/* a yield, any sessions made and freed, and the walk goes on */
	for (unsigned int next = 0; next < MASKS; next++) {
		index_set(next);
		path[depth++] = (struct step){ .yield = true, .mask = next };
		read_one(resume(last), next, last, given, whole & next);
		depth--;
	}
}

static bool walks(void)
{
	size_t bits = (size_t)MASKS * (SLOTS + 1) * MASKS * MASKS;

	seen = calloc(bits / 8 + 1, 1);
	assert(seen);
	for (int i = 0; i < SLOTS; i++)
		sessions[i].discrs.my_discr = discrs[i];
	bfd_id_init();

	for (unsigned int mask = 0; mask < MASKS; mask++) {
		index_set(mask);
		depth = 0;
		path[depth++] = (struct step){ .yield = false, .mask = mask };
		read_one(get_next(START), mask, START, 0, mask);
	}

	index_set(0);
	bfd_id_fini();
	free(seen);
	printf("  %lu states of the walk\n", states);
	return failures == 0 && states > 0;
}

static bool ends(void)
{
	bool ok;

	bfd_id_init();
	sessions[SLOTS - 1].discrs.my_discr = UINT32_MAX;
	indexed = 0;
	index_set(1u << (SLOTS - 1));
	ok = bfd_id_next(UINT32_MAX) == NULL && bfd_id_next(UINT32_MAX - 1) == &sessions[SLOTS - 1];
	index_set(0);
	ok = bfd_id_next(0) == NULL && ok;
	bfd_id_fini();
	return ok;
}

int main(int argc, char **argv)
{
	report("a walk that yields while sessions come and go", walks());
	report("the walk ends at the highest discriminator", ends());
	return all_ok ? 0 : 1;
}
