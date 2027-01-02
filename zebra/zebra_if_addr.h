// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What an address of the configuration waits for, and what becomes of it with the
 * kernel's answer. An address is asked for once: by its configuration, or, when it waits
 * for that, by whatever may help it, a new device, "no shutdown", a link that comes up or
 * of which there is news while it is up. A delete that was refused waits for the same.
 *
 * The kernel can refuse an address, IPv6 for example on a device whose MTU is too small
 * for it. Such an address waits again. An answer belongs to one request by its number, and
 * the one to the last request counts: the address may have been taken out and asked for
 * anew since.
 *
 * What helps an address can be known before the refusal that it comes too late for: the
 * dataplane hands on what the kernel tells before what it answers. So it is remembered while
 * a request is out, and what is refused behind that is asked for once more.
 *
 * No I/O here: zebra/interface.c asks the dataplane.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_IF_ADDR_H
#define _ZEBRA_IF_ADDR_H

#include <stdbool.h>
#include <stdint.h>

#include "lib/if.h"

#ifdef __cplusplus
extern "C" {
#endif

/* The interface as one of its addresses sees it */
struct zif_addr_if {
	/* there is a device */
	bool device;
	/* the configuration holds it down */
	bool shutdown;
	/*
	 * a gateway set has the address and the device: the set alone decides on which
	 * of its devices the address is, the configuration neither asks for it nor
	 * takes it off
	 */
	bool of_set;
};

enum zif_addr_next {
	/* nothing to do, the address stays in the list */
	ZIF_ADDR_STAYS = 0,
	/* it is in the kernel or on its way there: delete it, the kernel's word ends it */
	ZIF_ADDR_DELETE,
	/* nobody has it any more: out of the list */
	ZIF_ADDR_ENDS,
	/* it waits: ask for it */
	ZIF_ADDR_ASK,
};

/* Whether the kernel is to be asked for the address now */
extern bool zif_addr_waits(const struct connected *ifc, const struct zif_addr_if *facts);
/* Something came that may help the address: ZIF_ADDR_ASK, ZIF_ADDR_DELETE or nothing to do */
extern enum zif_addr_next zif_addr_chance(struct connected *ifc, const struct zif_addr_if *facts);
/*
 * The dataplane took the request of that number for the address, or for its delete. 0: it
 * did not take the delete.
 */
extern void zif_addr_asked(struct connected *ifc, uint32_t request);
extern void zif_addr_delete_asked(struct connected *ifc, uint32_t request);
/* The kernel's answer to a request, whether the address is there behind it */
extern enum zif_addr_next zif_addr_answered(struct connected *ifc, uint32_t request, bool present,
					    const struct zif_addr_if *facts);
/* The device went, and nobody answers what is out: ZIF_ADDR_ENDS, or it waits for a new one */
extern enum zif_addr_next zif_addr_device_gone(struct connected *ifc);
/* The configuration has the address no more */
extern enum zif_addr_next zif_addr_unconfigured(struct connected *ifc,
						const struct zif_addr_if *facts);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_IF_ADDR_H */
