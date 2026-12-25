// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * What is read out of the extended communities of an Ethernet A-D per EVI
 * route: each of the 65536 values of the Control Flags, no such community, the
 * same one twice, two that differ, and one that is cut.
 */

#include <zebra.h>

#include "lib/evpn_handover.h"

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* a route target, an encapsulation, a router MAC, and an ESI label whose sub-type is another */
static const uint8_t others[] = {
	0x00, 0x02, 0xfd, 0xe8, 0x00, 0x00, 0x06, 0x04, 0x03, 0x0c, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x08, 0x06, 0x03, 0x02, 0xaa, 0x00, 0x00,
	0x00, 0x01, 0x06, 0x01, 0x03, 0x03, 0x00, 0x00, 0x00, 0x00,
};

/* The attributes with these flags and MTU, behind before octets of others. */
static size_t put(uint8_t *out, uint16_t flags, uint16_t mtu)
{
	const uint8_t one[] = { 0x06, 0x04, flags >> 8, flags & 0xff, mtu >> 8, mtu & 0xff, 0, 0 };

	memcpy(out, one, sizeof(one));
	return sizeof(one);
}

static bool is(struct evpn_ho_said said, enum evpn_ho_l2 l2, bool p, bool b)
{
	return said.l2 == l2 && said.p == p && said.b == b;
}

int main(void)
{
	uint8_t route[sizeof(others) + 2 * 8];
	size_t end = sizeof(others);
	bool ok = true, behind = true;

	memcpy(route, others, sizeof(others));
	check("no attributes",
	      is(evpn_ho_said_decode(route, end), EVPN_HO_L2_NONE, false, false) &&
		      is(evpn_ho_said_decode(NULL, 0), EVPN_HO_L2_NONE, false, false));

	for (uint32_t flags = 0; flags <= UINT16_MAX; flags++) {
		bool p = flags & 2, b = flags & 1;
		uint8_t alone[8];

		put(alone, flags, 0);
		ok &= is(evpn_ho_said_decode(alone, sizeof(alone)), EVPN_HO_L2_ONE, p, b);
		put(route + end, flags, 1500);
		behind &= is(evpn_ho_said_decode(route, end + 8), EVPN_HO_L2_ONE, p, b);
	}
	check("each value of the flags: the lowest bit is the backup's, the next the primary's",
	      ok);
	check("behind other communities, with an MTU", behind);

	/* as a VPWS of SR OS sends them */
	put(route + end, 0x0002, 1514);
	check("what a primary of SR OS sends",
	      is(evpn_ho_said_decode(route, end + 8), EVPN_HO_L2_ONE, true, false));
	put(route + end, 0x0001, 1514);
	check("what a backup of SR OS sends",
	      is(evpn_ho_said_decode(route, end + 8), EVPN_HO_L2_ONE, false, true));

	put(route + end, 0x0002, 0);
	put(route + end + 8, 0x0002, 0);
	check("the same one twice is one",
	      is(evpn_ho_said_decode(route, end + 16), EVPN_HO_L2_ONE, true, false));
	put(route + end + 8, 0x0000, 0);
	check("two with other flags: none of them counts",
	      is(evpn_ho_said_decode(route, end + 16), EVPN_HO_L2_SEVERAL, false, false));
	put(route + end + 8, 0x0002, 1500);
	check("two with another MTU: none of them counts",
	      is(evpn_ho_said_decode(route, end + 16), EVPN_HO_L2_SEVERAL, false, false));

	put(route + end, 0x0002, 0);
	ok = true;
	for (size_t cut = 1; cut < 8; cut++)
		ok &= is(evpn_ho_said_decode(route, end + cut), EVPN_HO_L2_NONE, false, false);
	check("one that is cut is no one", ok);
	return failed;
}
