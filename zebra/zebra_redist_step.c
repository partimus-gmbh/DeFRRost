// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What the clients that redistribute are to be told of a prefix, without I/O.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/zebra_redist_step.h"

enum zebra_redist_does zebra_redist_step(enum zebra_redist_event event,
					 const struct zebra_redist_facts *facts)
{
	if (event == ZEBRA_REDIST_TAKEN)
		return ZEBRA_REDIST_GIVE;
	if (facts->asked)
		return ZEBRA_REDIST_NOTHING;

	switch (facts->kernel) {
	case ZEBRA_REDIST_KERNEL_NONE:
		return facts->told && !facts->renewed ? ZEBRA_REDIST_TAKE_BACK
						      : ZEBRA_REDIST_NOTHING;
	case ZEBRA_REDIST_KERNEL_TOLD:
		break;
	case ZEBRA_REDIST_KERNEL_OTHER:
		return ZEBRA_REDIST_GIVE;
	}
	return ZEBRA_REDIST_NOTHING;
}
