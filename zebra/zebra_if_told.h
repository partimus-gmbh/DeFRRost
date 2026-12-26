// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What zebra's clients are told when an interface is in its VRF from now on, or is
 * not in it any more. One decision for every way there: a new device, a port that
 * moves, a VRF that gets another name, and a VRF that comes up when its interfaces
 * are in it already.
 *
 * zebra keeps what the clients have: the interface (zebra_if.told), and each address
 * (ZEBRA_IFC_TOLD). Every client in the list has the same, it hears every message,
 * and one that asks for the interfaces gets what the others have.
 *
 * No I/O here: zebra/interface.c has the facts and does the steps.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_IF_TOLD_H
#define _ZEBRA_IF_TOLD_H

#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

enum zif_tell_event {
	/* the interface is in its VRF: a new device, a move, a VRF with a new name */
	ZIF_TELL_JOINS,
	/* the VRF it is in came up, the clients know that from now on */
	ZIF_TELL_VRF_COMES,
	/* a new device: all that its first message says is known now */
	ZIF_TELL_SETTLED,
	/* it leaves the VRF it is in, or ends */
	ZIF_TELL_LEAVES,
};

struct zif_tell_facts {
	/* the clients have the interface */
	bool told;
	/* its VRF is up, so they have that */
	bool vrf_up;
	/* the link state that zebra has is the one of now, and the interface stays */
	bool settled;
	bool link_up;
	bool protodown;
};

/* What to do, in this order. */
enum zif_tell_step {
	/* the routes of its addresses, its neighbors, and each address the clients have */
	ZIF_TAKE_ADDRESSES = 1 << 0,
	/* down and gone */
	ZIF_SAY_GONE = 1 << 1,
	ZIF_SAY_ADD = 1 << 2,
	/* in front of the addresses: a client counts those it has at an up, too */
	ZIF_SAY_UP = 1 << 3,
	/* each address of the kernel's that the clients do not have */
	ZIF_GIVE_ADDRESSES = 1 << 4,
	/* the routes of its addresses */
	ZIF_GIVE_ROUTES = 1 << 5,
	/* the add went out before it was known that the device is held protodown */
	ZIF_SAY_DOWN = 1 << 6,
};

/* The steps of the event, of enum zif_tell_step. */
extern unsigned int zif_tell_steps(enum zif_tell_event event, const struct zif_tell_facts *facts);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_IF_TOLD_H */
