// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Fuzzing harness: the octets of a D-PATH attribute. The first 7 octets of the input
 * are a domain that is put in front, the others are the attribute.
 */
#include <zebra.h>

#include "bgpd/bgp_dpath_wire.h"

#include "tests/fuzz/fuzz.h"

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
	fuzz_init();
	/* the buckets of the shared values */
	fuzz_mem_ignore("Typed-hash bucket");
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct bgp_dpath_wire *read, *front, *longer;

	if (size < BGP_DPATH_DOMAIN_SIZE)
		return 0;

	fuzz_mem_mark();
	/* a domain in front of none is a segment of one */
	uint8_t segment[BGP_DPATH_MIN_SIZE] = { 1 };

	memcpy(segment + 1, data, BGP_DPATH_DOMAIN_SIZE);
	data += BGP_DPATH_DOMAIN_SIZE;
	size -= BGP_DPATH_DOMAIN_SIZE;
	front = bgp_dpath_wire_read(segment, sizeof(segment));
	if (!front || front->path.length != 1)
		abort();
	read = bgp_dpath_wire_read(data, size);
	if (!read != (bgp_dpath_wire_check(data, size) != BGP_DPATH_SOUND || size > UINT16_MAX))
		abort();
	if (read) {
		if (read->size != size || memcmp(read->octets, data, size))
			abort();
		read = bgp_dpath_wire_intern(read);
		longer = bgp_dpath_wire_prepend(read, front->path.domain);
		if (longer) {
			if (longer->path.length != read->path.length + 1 ||
			    bgp_dpath_wire_check(longer->octets, longer->size) != BGP_DPATH_SOUND ||
			    memcmp(longer->path.domain, front->path.domain,
				   sizeof(*front->path.domain)) ||
			    memcmp(longer->path.domain + 1, read->path.domain,
				   read->path.length * sizeof(*read->path.domain)))
				abort();
			longer = bgp_dpath_wire_intern(longer);
			bgp_dpath_wire_unintern(&longer);
		}
		bgp_dpath_wire_unintern(&read);
	}
	bgp_dpath_wire_unintern(&front);
	if (bgp_dpath_wire_count())
		abort();
	fuzz_mem_check();
	return 0;
}
