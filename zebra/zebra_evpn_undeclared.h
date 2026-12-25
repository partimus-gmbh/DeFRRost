// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The VNIs that the kernel's VXLAN devices carry and that no bridge domain
 * or tenant declares: the difference of two lists, and what one look at it
 * logs. Pure functions without I/O (tests/zebra/test_zebra_evpn_undeclared.c
 * walks them), the caller owns every list.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_EVPN_UNDECLARED_H
#define _ZEBRA_EVPN_UNDECLARED_H

#include <stdbool.h>
#include <stddef.h>

#include "lib/vxlan.h"

#ifdef __cplusplus
extern "C" {
#endif

/* VNIs in rising order, each once. The caller owns the room. */
struct zevpn_vnis {
	vni_t *vni;
	size_t n;
};

/* What a look gives. The caller gives room: as much as the list has for lines
 * and waiting, for logged as much as the list and the old one together.
 */
struct zevpn_undeclared_step {
	/* the VNIs to log now */
	struct zevpn_vnis lines;
	/* the two sets the next look gets */
	struct zevpn_vnis waiting;
	struct zevpn_vnis logged;
	/* there has to be another look */
	bool again;
};

/*
 * The list: what the devices carry (carried) and the applied configuration
 * does not name (declared). list has room for all that is carried.
 */
extern void zevpn_undeclared(const struct zevpn_vnis *carried, const struct zevpn_vnis *declared,
			     struct zevpn_vnis *list);

/*
 * One look at the list. A VNI is logged by the second look in a row that
 * finds it, and again only if a look between saw it declared. ready: mgmtd's
 * first configuration is applied. domain: an EVPN domain is declared. Without
 * either nothing is logged and nothing waits, and what was logged stays so.
 */
extern void zevpn_undeclared_look(const struct zevpn_vnis *list, const struct zevpn_vnis *declared,
				  const struct zevpn_vnis *waiting, const struct zevpn_vnis *logged,
				  bool ready, bool domain, struct zevpn_undeclared_step *step);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_UNDECLARED_H */
