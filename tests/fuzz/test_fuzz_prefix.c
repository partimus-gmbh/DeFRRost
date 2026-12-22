// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Fuzzing harness: the text form of a prefix, and the smallest example
 * of a harness.
 */
#include <zebra.h>

#include "prefix.h"

#include "tests/fuzz/fuzz.h"

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
	fuzz_init();
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	char text[128], out[PREFIX_STRLEN];
	struct prefix p = {}, again = {};

	if (size >= sizeof(text))
		return 0;
	memcpy(text, data, size);
	text[size] = '\0';

	fuzz_mem_mark();
	if (str2prefix(text, &p) && (p.family == AF_INET || p.family == AF_INET6)) {
		prefix2str(&p, out, sizeof(out));
		if (!str2prefix(out, &again) || !prefix_same(&p, &again))
			abort();
	}
	fuzz_mem_check();
	return 0;
}
