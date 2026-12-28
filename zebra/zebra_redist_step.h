// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What the clients that redistribute are to be told of a prefix, without I/O.
 *
 * They have the route that the kernel forwards by, as long as its protocol has
 * it. A new route is given when the kernel took it. Up to then the one before
 * stays with them, and it goes when no answer is to come that would replace it:
 * no route is there any more, or both went with a device. When the kernel
 * refused the new one it has another route still, if any: the one before, or one
 * that was asked for in between.
 *
 * Which client takes routes of which protocol is not known here
 * (redistribute.c): a client that takes the new one needs no withdrawal of the
 * old one.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_REDIST_STEP_H
#define _ZEBRA_REDIST_STEP_H

#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/* The route that the kernel has, by its answers. One that its protocol let go of is none. */
enum zebra_redist_kernel {
	ZEBRA_REDIST_KERNEL_NONE = 0,
	/* the one that the clients have been told of */
	ZEBRA_REDIST_KERNEL_TOLD,
	ZEBRA_REDIST_KERNEL_OTHER,
};

enum zebra_redist_event {
	/* the routes of the prefix were looked at, and the kernel asked where it had to be */
	ZEBRA_REDIST_DECIDED,
	/* the kernel's answer for the entry that has the place in the FIB */
	ZEBRA_REDIST_TAKEN,
	ZEBRA_REDIST_REFUSED,
};

struct zebra_redist_facts {
	/* the clients have been told of a route */
	bool told;
	/* the entry that has the place in the FIB is one of the same protocol and instance */
	bool same;
	enum zebra_redist_kernel kernel;
	/* an answer for the entry that has the place in the FIB is to come */
	bool asked;
	/* the kernel has the entry that has the place in the FIB */
	bool installed;
};

enum zebra_redist_does {
	ZEBRA_REDIST_NOTHING,
	/* the route that the kernel has is told of, in the place of the one before */
	ZEBRA_REDIST_GIVE,
	/* what was told of is withdrawn */
	ZEBRA_REDIST_TAKE_BACK,
};

extern enum zebra_redist_does zebra_redist_step(enum zebra_redist_event event,
						const struct zebra_redist_facts *facts);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_REDIST_STEP_H */
