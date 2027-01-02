// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The life of hash tables beside each other (lib/hash.c). A table that lives
 * for one pass is made and freed while the process has thousands of others,
 * so its end must cost the same with few and with many of them:
 *
 * - tables freed in a random order: those that are left keep their entries;
 * - the processor time to make and free one table more, with 1,000 and with
 *   64,000 others there.
 */

#include <zebra.h>

#include <sys/resource.h>

#include "hash.h"
#include "jhash.h"

#define FEW    1000
#define MANY   64000
#define ROUNDS 2000
#define RANDOM 500

static struct hash *tables[MANY];
static int numbers[RANDOM];
static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

static unsigned int number_key(const void *data)
{
	return jhash_1word(*(const int *)data, 0);
}

static bool number_same(const void *a, const void *b)
{
	return *(const int *)a == *(const int *)b;
}

static struct hash *table_new(void)
{
	return hash_create_size(2, number_key, number_same, "numbers");
}

static void random_order(void)
{
	unsigned int i, at, left = RANDOM;
	uint32_t seed = 20261225;
	bool ok = true;

	for (i = 0; i < RANDOM; i++) {
		numbers[i] = i;
		tables[i] = table_new();
		(void)hash_get(tables[i], &numbers[i], hash_alloc_intern);
	}
	for (; left; left--) {
		seed ^= seed << 13;
		seed ^= seed >> 17;
		seed ^= seed << 5;
		at = seed % left;
		hash_clean_and_free(&tables[at], NULL);
		ok = ok && !tables[at];
		tables[at] = tables[left - 1];
		tables[left - 1] = NULL;
		for (i = 0; i < left - 1; i++)
			ok = ok && hashcount(tables[i]) == 1;
	}
	check("tables freed in a random order: the others keep their entries", ok);
}

/* the processor time of this process, in us */
static uint64_t cpu(void)
{
	struct rusage usage;

	getrusage(RUSAGE_SELF, &usage);
	return (usage.ru_utime.tv_sec + usage.ru_stime.tv_sec) * 1000000ULL +
	       usage.ru_utime.tv_usec + usage.ru_stime.tv_usec;
}

/* the time to make and free one table ROUNDS times beside others, the best of five */
static uint64_t beside(unsigned int others)
{
	uint64_t best = UINT64_MAX, start, took;
	struct hash *one;
	unsigned int i, n;

	for (i = 0; i < others; i++)
		tables[i] = table_new();
	for (n = 0; n < 5; n++) {
		start = cpu();
		for (i = 0; i < ROUNDS; i++) {
			one = table_new();
			hash_clean_and_free(&one, NULL);
		}
		took = cpu() - start;
		best = MIN(best, took);
	}
	for (i = 0; i < others; i++)
		hash_clean_and_free(&tables[i], NULL);
	return best;
}

int main(int argc, char **argv)
{
	uint64_t few, many;

	setvbuf(stdout, NULL, _IONBF, 0);
	random_order();
	few = beside(FEW);
	many = beside(MANY);
	printf("   %u tables made and freed: %" PRIu64 " us beside %u, %" PRIu64 " us beside %u\n",
	       ROUNDS, few, FEW, many, MANY);
	/* a look at all of them would be 64 times as much */
	check("a table ends at the same cost beside few and beside many", many < 8 * (few + 1000));
	return failed;
}
