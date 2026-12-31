// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The steps to the delivery of a gateway's MAC (zebra_services_step.h).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/zebra_services_step.h"

enum zsvc_why zsvc_standby_why(const struct zsvc_standby_facts *facts)
{
	if (!facts->device)
		return ZSVC_WHY_DEVICE;
	if (!facts->alone)
		return ZSVC_WHY_NOT_ALONE;
	if (facts->ipv4 && facts->rpf == ZSVC_RPF_DROPS)
		return ZSVC_WHY_RPF;
	if (facts->ipv4 && facts->rpf == ZSVC_RPF_UNKNOWN)
		return ZSVC_WHY_RPF_UNKNOWN;
	return facts->other_filter ? ZSVC_WHY_OTHER_FILTER : ZSVC_WHY_NOTHING;
}
