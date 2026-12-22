// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _TESTS_FUZZ_FUZZ_H
#define _TESTS_FUZZ_FUZZ_H

#include <stddef.h>
#include <stdint.h>

/*
 * The entry points of a harness. libFuzzer calls them in a build with
 * --enable-fuzzing, replay.c in every other build.
 */
extern int LLVMFuzzerInitialize(int *argc, char ***argv);
extern int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

/* Read by the runtime of UndefinedBehaviorSanitizer, which names it. */
extern const char *__ubsan_default_options(void);

/* Logging off. First call of every LLVMFuzzerInitialize(). */
extern void fuzz_init(void);

/*
 * FRR's own allocation counters (struct memtype), compared around one
 * input. fuzz_mem_mark() takes them, fuzz_mem_check() compares and aborts
 * with the list of the types that hold more or less than at the mark. It
 * finds what the leak check of AddressSanitizer cannot see: objects that
 * are still reachable, for example through an intern table.
 *
 * A type that may keep something between two inputs by design (the bucket
 * array of a hash that grew) is excluded by its description, once, in
 * LLVMFuzzerInitialize(). An unknown description aborts.
 */
extern void fuzz_mem_ignore(const char *description);
extern void fuzz_mem_mark(void);
extern void fuzz_mem_check(void);

#endif /* _TESTS_FUZZ_FUZZ_H */
