// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * What every fuzzing harness shares, see fuzz.h.
 */
#include <zebra.h>

#include "log.h"
#include "memory.h"

#include "tests/fuzz/fuzz.h"

#define FUZZ_MEMTYPES_MAX 4096

struct fuzz_mem {
	const struct memtype *mt;
	size_t count;
	bool ignored;
};

static struct fuzz_mem fuzz_mem[FUZZ_MEMTYPES_MAX];
static size_t fuzz_mem_n;

/* Undefined behavior ends the process like a memory error does. */
const char *__ubsan_default_options(void)
{
	return "halt_on_error=1:abort_on_error=1:print_stacktrace=1";
}

void fuzz_init(void)
{
	zlog_aux_init("NONE: ", ZLOG_DISABLED);
}

static int fuzz_mem_add(void *arg, struct memgroup *mg, struct memtype *mt)
{
	/* the walk names each group once without a type */
	if (!mt)
		return 0;

	assert(fuzz_mem_n < array_size(fuzz_mem));
	fuzz_mem[fuzz_mem_n++].mt = mt;
	return 0;
}

/* The types are fixed once the constructors ran: no harness loads modules. */
static void fuzz_mem_collect(void)
{
	if (!fuzz_mem_n)
		qmem_walk(fuzz_mem_add, NULL);
}

void fuzz_mem_ignore(const char *description)
{
	bool found = false;

	fuzz_mem_collect();
	for (size_t i = 0; i < fuzz_mem_n; i++) {
		if (strcmp(fuzz_mem[i].mt->name, description))
			continue;
		fuzz_mem[i].ignored = true;
		found = true;
	}

	if (!found) {
		fprintf(stderr, "no memory type \"%s\"\n", description);
		abort();
	}
}

void fuzz_mem_mark(void)
{
	fuzz_mem_collect();
	for (size_t i = 0; i < fuzz_mem_n; i++)
		fuzz_mem[i].count = fuzz_mem[i].mt->n_alloc;
}

void fuzz_mem_check(void)
{
	bool changed = false;

	for (size_t i = 0; i < fuzz_mem_n; i++) {
		size_t now = fuzz_mem[i].mt->n_alloc;

		if (now == fuzz_mem[i].count || fuzz_mem[i].ignored)
			continue;
		fprintf(stderr, "memory type \"%s\": %zu before the input, %zu after it\n",
			fuzz_mem[i].mt->name, fuzz_mem[i].count, now);
		changed = true;
	}

	if (changed)
		abort();
}
