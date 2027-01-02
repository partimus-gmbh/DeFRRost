// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What zebra's clients are told of an interface in its VRF, see zebra_if_told.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/zebra_if_told.h"

unsigned int zif_tell_steps(enum zif_tell_event event, const struct zif_tell_facts *facts)
{
	bool usable = facts->settled && facts->link_up && !facts->protodown;

	switch (event) {
	case ZIF_TELL_JOINS:
	case ZIF_TELL_VRF_COMES:
		/* in a VRF that is down it waits for the VRF */
		if (facts->told || !facts->vrf_up)
			return 0;
		return ZIF_SAY_ADD | ZIF_GIVE_ADDRESSES |
		       (usable ? ZIF_SAY_UP | ZIF_GIVE_ROUTES : 0);
	case ZIF_TELL_SETTLED:
		if (!facts->told)
			return 0;
		if (usable)
			return ZIF_SAY_UP | ZIF_GIVE_ROUTES;
		return facts->link_up && facts->protodown ? ZIF_SAY_DOWN : 0;
	case ZIF_TELL_LEAVES:
		return ZIF_TAKE_ADDRESSES | (facts->told ? ZIF_SAY_GONE : 0);
	}
	return 0;
}
