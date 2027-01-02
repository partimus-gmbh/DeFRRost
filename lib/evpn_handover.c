// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/* See evpn_handover.h. */

#include <zebra.h>

#include "lib/evpn_handover.h"

#define EXT_COMMUNITY_OCTETS 8
/* its type EVPN and the sub-type Layer 2 Attributes (RFC 8214 section 3.1) */
#define TYPE_EVPN	0x06
#define SUBTYPE_L2_ATTR 0x04

struct evpn_ho_said evpn_ho_said_decode(const uint8_t *values, size_t octets)
{
	struct evpn_ho_said said = {};
	const uint8_t *found = NULL;
	uint16_t flags;

	for (; octets >= EXT_COMMUNITY_OCTETS;
	     values += EXT_COMMUNITY_OCTETS, octets -= EXT_COMMUNITY_OCTETS) {
		if (values[0] != TYPE_EVPN || values[1] != SUBTYPE_L2_ATTR)
			continue;
		if (found && memcmp(found, values, EXT_COMMUNITY_OCTETS)) {
			said.l2 = EVPN_HO_L2_SEVERAL;
			return said;
		}
		found = values;
	}
	if (!found)
		return said;

	flags = found[2] << 8 | found[3];
	said.l2 = EVPN_HO_L2_ONE;
	said.p = CHECK_FLAG(flags, EVPN_L2_ATTR_FLAG_PRIMARY);
	said.b = CHECK_FLAG(flags, EVPN_L2_ATTR_FLAG_BACKUP);
	return said;
}
