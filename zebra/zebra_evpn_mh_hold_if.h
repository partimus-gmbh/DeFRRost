// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The hold of a segment's port (zebra_evpn_mh_hold.h), with the devices it is for
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */
#ifndef _ZEBRA_EVPN_MH_HOLD_IF_H
#define _ZEBRA_EVPN_MH_HOLD_IF_H

#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

struct zebra_evpn_es;
struct zebra_if;
struct zevpn_dp_dev;

/* Of one segment at its port. Written here alone. */
struct zebra_evpn_es_hold {
	/* the last answer of the kernel: the port is no bond that speaks LACP. None yet: it is */
	bool no_lacp;
};

/* The segment comes to the port, or something at the port or its links has changed. */
extern void zebra_evpn_es_hold_look(struct zebra_evpn_es *es, const struct zebra_if *port);
/* It leaves the port. */
extern void zebra_evpn_es_hold_end(struct zebra_evpn_es *es);
/* The rows for LACP that the device needs for it, if it is a member of the segment's bond */
extern void zebra_evpn_es_hold_rows(const struct zebra_evpn_es *es, struct zevpn_dp_dev *dev);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_MH_HOLD_IF_H */
