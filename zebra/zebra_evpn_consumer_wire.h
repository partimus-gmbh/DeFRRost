// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The tenants without an L3VNI that the configuration names (zebra_evpn_consumer.h),
 * each with its device and its next hops. A round of looks (zevpn_look_due()) is the
 * one place that decides about them: whoever changes something that one can stand on
 * says that they are due, and a round comes behind it.
 */

#ifndef _ZEBRA_EVPN_CONSUMER_WIRE_H
#define _ZEBRA_EVPN_CONSUMER_WIRE_H

#include "lib/typesafe.h"
#include "zebra/zebra_evpn_consumer.h"
#include "zebra/zebra_evpn_neigh.h"

#ifdef __cplusplus
extern "C" {
#endif

PREDECL_RBTREE_UNIQ(zevpn_consumers);
PREDECL_RBTREE_UNIQ(zevpn_consumers_vrf);

struct zevpn_consumer {
	/* by the name of the Linux VRF, and by its number while it is there */
	struct zevpn_consumers_item item;
	struct zevpn_consumers_vrf_item vrf_item;
	char linux_vrf[ZEVPN_INST_NAMSIZ];

	struct zevpn_consumer_stand held;
	/* that of held, NULL without one */
	struct interface *device;
	/*
	 * The next hops that the tenant's routes name, as the RIB has them, also
	 * while there is no device. With one each holds its neighbor there.
	 */
	struct zebra_neigh_db_head hops[1];
	/* the round has found its entry */
	bool declared;
};

/* The one of the VRF with this number, NULL: the VRF is of no tenant without an L3VNI */
extern struct zevpn_consumer *zevpn_consumer_in(vrf_id_t vrf_id);

/* The one of the declared tenant with this Linux VRF, also while that is not there, NULL: none */
extern const struct zevpn_consumer *zevpn_consumer_named(const char *linux_vrf);

/* The next round decides about all of them. The caller has one behind it. */
extern void zevpn_consumers_due(void);
/* The part of the round, nobody else calls it */
extern void zevpn_consumers_look(void);
/*
 * The interface ends: who stands on it leaves it, while its neighbors can be asked
 * for by its index. The caller has a round behind it.
 */
extern void zevpn_consumers_let_go(const struct interface *ifp);
extern void zevpn_consumers_terminate(void);

extern void zevpn_consumers_hops_walk(void (*func)(vrf_id_t tenant,
						   struct zebra_neigh_db_head *hops, void *arg),
				      void *arg);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_CONSUMER_WIRE_H */
