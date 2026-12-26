// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Who has an address of a gateway set, decided without I/O.
 *
 * An address of a vrrp set belongs on one device of its bridge domain, the one
 * with the MAC of the address: its home. Every other device of the bridge
 * domain's vrrp sets is to be without it, and so is one that zebra put it on
 * before. The home gets the address once all of them are known to be without it,
 * so hosts never find it at two MACs. To take it off waits for nothing, so two
 * addresses that change places never wait for each other.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */
#ifndef _ZEBRA_SERVICES_ADDR_H
#define _ZEBRA_SERVICES_ADDR_H

#include <stdbool.h>

#include "zebra/zebra_services_step.h"

#ifdef __cplusplus
extern "C" {
#endif

/* An address on one device, as far as zebra knows */
struct zsvc_addr_on {
	/* it is zebra's: put there in this run, or found and to be taken off */
	bool claimed;
	/* the kernel is known to have it there, or to be without it. Neither: not known */
	bool in, gone;
	/* a request for it is out, add: one that puts it there */
	bool out, add;
	/* an add was out when another owner got the address, so it may have come in since */
	bool late;
	/*
	 * another owner decides it: a set whose devices zebra does not hold has it on
	 * this device
	 */
	bool other;
};

/*
 * Whether zebra has to take the address off a device that is not its home. The
 * device is one of the bridge domain's vrrp sets, and one of them has the
 * address: whoever put it there, it does not stay. An address that no vrrp set
 * has, or on a device that no set has, is not asked about here.
 */
extern bool zsvc_addr_is_stray(const struct zsvc_addr_on *a);

/* Where a device is, seen from the home of an address in a bridge domain */
struct zsvc_addr_place {
	/* it is a macvlan of the same SVI, so the same hosts hear it */
	bool same_svi;
	/* the bridge domain had it on another SVI or bridge, and still has to end there */
	bool left;
	/* a set decides the device now, of whichever bridge domain */
	bool decided;
};

/*
 * Whether an address there is in the way of the home. It is asked of the devices as
 * they are now: a commit can give an SVI with its devices, and what is on them, to
 * another bridge domain.
 */
extern bool zsvc_addr_same_place(const struct zsvc_addr_place *p);

/*
 * What the device's delivery is told to do with an address of its own: word, but an
 * add waits while the address may still be elsewhere, on another device.
 */
extern enum zsvc_word zsvc_addr_word(enum zsvc_word word, const struct zsvc_addr_on *a,
				     bool elsewhere);

enum zsvc_release {
	ZSVC_RELEASE_WAIT, /* for the answer to the request that is out */
	ZSVC_RELEASE_TAKE, /* the address goes from the device */
	ZSVC_RELEASE_DONE, /* it is not zebra's any more, whether it is there or not */
};

/*
 * The next step with an address of zebra's that the device's delivery does not ask
 * for, of whichever change of its owner.
 *
 * The address is zebra's until the kernel has answered. With no other owner it
 * goes then. Another owner keeps what was there when it took over. An add that
 * was out at that time is no part of that, so what it put there goes again
 * (late). A delete that was out is not made up for: the kernel's message tells
 * the owner that the address has gone.
 */
extern enum zsvc_release zsvc_addr_release(struct zsvc_addr_on *a);

/* Whether the kernel may have the address there for zebra: a home elsewhere waits */
extern bool zsvc_addr_may_stay(const struct zsvc_addr_on *a);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_SERVICES_ADDR_H */
