// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Who asks for a device's protodown, and what zebra does about it: what
 * follows from an event, without I/O. zebra/interface.c carries it out.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <string.h>

#include "zebra/zebra_pd.h"

enum zebra_pd_want zebra_pd_want(const struct zebra_pd *pd, bool pass_due)
{
	return ZEBRA_PD_NOBODY;
}

bool zebra_pd_as_wanted(enum zebra_pd_want want, const struct zebra_pd_reading *r, bool macvlan)
{
	return false;
}

struct zebra_pd_action zebra_pd_step(struct zebra_pd *pd, const struct zebra_pd_event *ev,
				     const struct zebra_pd_env *env, int64_t now)
{
	return (struct zebra_pd_action){};
}
