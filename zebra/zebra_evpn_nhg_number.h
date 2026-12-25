// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The kernel's numbers for the FDB next hops and groups of Ethernet segments:
 * who has which, without I/O.
 *
 * Next hops and groups have a range each, and other programs can use numbers of
 * both. Zebra takes a number only if nobody has it, by all that the kernel has
 * told. A number counts as a whole: what is known of a group's says nothing of
 * the next hop's with the same low bits.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_EVPN_NHG_NUMBER_H
#define _ZEBRA_EVPN_NHG_NUMBER_H

#include <stdbool.h>
#include <stdint.h>

#include "zebra/zebra_evpn_mh.h"
#include "zebra/zebra_evpn_nhg.h"

#ifdef __cplusplus
extern "C" {
#endif

enum znh_number_state {
	/* the only one that zebra takes */
	ZNH_NUMBER_FREE = 0,
	/* an object of zebra has it, whatever is there in the kernel */
	ZNH_NUMBER_OURS,
	/* the same, and the end of the thing was asked for last */
	ZNH_NUMBER_ENDING,
	/* the same, and since then another program's thing was told */
	ZNH_NUMBER_ENDING_OTHERS,
	/* another program has a thing there */
	ZNH_NUMBER_OTHERS,
};

enum znh_number_event {
	/* zebra takes it for a new thing. Only a free one */
	ZNH_NUMBER_EV_TAKEN = 0,
	/* the start's read found the thing of an earlier zebra there, which zebra ends */
	ZNH_NUMBER_EV_OLD,
	/* the start's read or a message: another program's thing is there */
	ZNH_NUMBER_EV_OTHERS,
	/* a message: what was there is gone */
	ZNH_NUMBER_EV_GONE,
	/* zebra asks the kernel for the end of its thing */
	ZNH_NUMBER_EV_END_SENT,
	/* the end was answered: nothing was there then, and the object is no more */
	ZNH_NUMBER_EV_ENDED,
};

/*
 * A message can be older or younger than the end that is answered behind it.
 * What was told of another program behind the end's sending counts: it may have
 * come behind the end. If it did not, the end took it, nobody tells of that, and
 * the number stays reserved.
 */
extern enum znh_number_state znh_number_step(enum znh_number_state state,
					     enum znh_number_event event);

struct znh_numbers {
	/* by the number without its kind: of next hops, then of groups */
	uint8_t states[2][EVPN_NH_ID_MAX];
	/* no lower one is free */
	uint32_t lowest[2];
};

/* Whether it is a number of one of the two ranges */
extern bool znh_number_in_range(uint32_t number);
/* Whether zebra may take the number. One outside of both ranges is not free */
extern bool znh_number_is_free(const struct znh_numbers *numbers, uint32_t number);
/* Something has happened to a number. One outside of both ranges is nobody's matter */
extern void znh_number_event(struct znh_numbers *numbers, uint32_t number,
			     enum znh_number_event event);
/* The lowest free number for a next hop or a group. 0 if none is left */
extern uint32_t znh_number_take(struct znh_numbers *numbers, enum znh_what kind);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_NHG_NUMBER_H */
