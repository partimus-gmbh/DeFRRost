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
	/* behind a delete it is not there any more, whatever older messages say */
	return CHECK_FLAG(ifc->conf, ZEBRA_IFC_CONFIGURED) &&
	       (!CHECK_FLAG(ifc->conf, ZEBRA_IFC_QUEUED) || ifc->request_delete) &&
	       facts->device && !facts->shutdown && !facts->of_set;
}

static enum zif_addr_next zif_addr_due(const struct connected *ifc, const struct zif_addr_if *facts)
{
	if (zif_addr_waits(ifc, facts))
		return ZIF_ADDR_ASK;
	if (ifc->request_delete && !ifc->request && facts->device && !facts->of_set &&
	    !CHECK_FLAG(ifc->conf, ZEBRA_IFC_CONFIGURED))
		return ZIF_ADDR_DELETE;
	return ZIF_ADDR_STAYS;
}

enum zif_addr_next zif_addr_chance(struct connected *ifc, const struct zif_addr_if *facts)
{
	ifc->request_again = !!ifc->request;
	return zif_addr_due(ifc, facts);
}

void zif_addr_asked(struct connected *ifc, uint32_t request)
{
	ifc->request = request;
	ifc->request_again = false;
	ifc->request_delete = false;
	SET_FLAG(ifc->conf, ZEBRA_IFC_QUEUED);
}

void zif_addr_delete_asked(struct connected *ifc, uint32_t request)
{
	ifc->request = request;
	ifc->request_again = false;
	ifc->request_delete = true;
}

enum zif_addr_next zif_addr_answered(struct connected *ifc, uint32_t request, bool present,
				     const struct zif_addr_if *facts)
{
	const bool configured = CHECK_FLAG(ifc->conf, ZEBRA_IFC_CONFIGURED);
	const bool again = ifc->request_again;

	if (!request || ifc->request != request)
		return ZIF_ADDR_STAYS;
	ifc->request = 0;
	ifc->request_again = false;
	/* a delete that was refused is owed, unless the configuration has the address again */
	ifc->request_delete = ifc->request_delete && present && !configured;

	/*
	 * The kernel's message about the address says the rest: that it is there, or, where
	 * zebra still has it as one that is, that it went.
	 */
	if (!present && !CHECK_FLAG(ifc->conf, ZEBRA_IFC_REAL)) {
		UNSET_FLAG(ifc->conf, ZEBRA_IFC_QUEUED);
		if (!configured)
			return ZIF_ADDR_ENDS;
	}
	return again ? zif_addr_due(ifc, facts) : ZIF_ADDR_STAYS;
}

enum zif_addr_next zif_addr_device_gone(struct connected *ifc)
{
	ifc->request = 0;
	ifc->request_again = false;
	ifc->request_delete = false;
	UNSET_FLAG(ifc->conf, ZEBRA_IFC_QUEUED);
	return CHECK_FLAG(ifc->conf, ZEBRA_IFC_CONFIGURED) ? ZIF_ADDR_STAYS : ZIF_ADDR_ENDS;
}

enum zif_addr_next zif_addr_unconfigured(struct connected *ifc, const struct zif_addr_if *facts)
{
	/*
	 * A request that is out counts too: the kernel's message about an older delete takes
	 * the flag away. So does a delete that was refused.
	 */
	const bool asked = CHECK_FLAG(ifc->conf, ZEBRA_IFC_QUEUED) || ifc->request ||
			   ifc->request_delete;

	UNSET_FLAG(ifc->conf, ZEBRA_IFC_CONFIGURED);
	if (!CHECK_FLAG(ifc->conf, ZEBRA_IFC_REAL) && (!asked || !facts->device))
		return ZIF_ADDR_ENDS;

	/* the set keeps it or takes it off, and what is out is answered */
	if (facts->of_set && facts->device) {
		if (ifc->request)
			return ZIF_ADDR_STAYS;
		ifc->request_delete = false;
		if (!CHECK_FLAG(ifc->conf, ZEBRA_IFC_REAL))
			return ZIF_ADDR_ENDS;
		UNSET_FLAG(ifc->conf, ZEBRA_IFC_QUEUED);
		return ZIF_ADDR_STAYS;
	}

	UNSET_FLAG(ifc->conf, ZEBRA_IFC_QUEUED);
	return ZIF_ADDR_DELETE;
}
