// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What an address of the configuration waits for, see zebra_if_addr.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/zebra_if_addr.h"

bool zif_addr_waits(const struct connected *ifc, const struct zif_addr_if *facts)
{
	return CHECK_FLAG(ifc->conf, ZEBRA_IFC_CONFIGURED) &&
	       !CHECK_FLAG(ifc->conf, ZEBRA_IFC_QUEUED) && facts->device && !facts->shutdown;
}

void zif_addr_asked(struct connected *ifc, uint32_t request)
{
	ifc->request = request;
	SET_FLAG(ifc->conf, ZEBRA_IFC_QUEUED);
}

void zif_addr_delete_asked(struct connected *ifc, uint32_t request)
{
	ifc->request = request;
}

enum zif_addr_next zif_addr_answered(struct connected *ifc, uint32_t request, bool present)
{
	if (!request || ifc->request != request)
		return ZIF_ADDR_STAYS;
	ifc->request = 0;

	/*
	 * The kernel's message about the address says the rest: that it is there, or, where
	 * zebra still has it as one that is, that it went.
	 */
	if (present || CHECK_FLAG(ifc->conf, ZEBRA_IFC_REAL))
		return ZIF_ADDR_STAYS;

	UNSET_FLAG(ifc->conf, ZEBRA_IFC_QUEUED);
	return CHECK_FLAG(ifc->conf, ZEBRA_IFC_CONFIGURED) ? ZIF_ADDR_STAYS : ZIF_ADDR_ENDS;
}

enum zif_addr_next zif_addr_unconfigured(struct connected *ifc, const struct zif_addr_if *facts)
{
	/*
	 * A request that is out counts too: the kernel's message about an older delete takes
	 * the flag away.
	 */
	const bool asked = CHECK_FLAG(ifc->conf, ZEBRA_IFC_QUEUED) || ifc->request;

	UNSET_FLAG(ifc->conf, ZEBRA_IFC_CONFIGURED);

	if (!CHECK_FLAG(ifc->conf, ZEBRA_IFC_REAL) && (!asked || !facts->device))
		return ZIF_ADDR_ENDS;

	/* its delete was sent already */
	if (!asked)
		return ZIF_ADDR_STAYS;

	UNSET_FLAG(ifc->conf, ZEBRA_IFC_QUEUED);
	return ZIF_ADDR_DELETE;
}
