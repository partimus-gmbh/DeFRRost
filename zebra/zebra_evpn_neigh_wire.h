// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The neighbor rows of SVIs and of single VXLAN devices, and zebra's tables:
 * what the wish of a row is made of (zebra_evpn_neigh_row.h), when it is
 * asked anew, and what a message of the kernel about a row on an SVI says.
 *
 * Whoever changes an entry of an L2 instance, a next hop of an L3 instance or
 * which of them an SVI belongs to kicks here, behind the change. A kick names
 * an address and never a wish. That is read from the tables when the
 * operation is sent, so no caller says what the kernel should have.
 *
 * A key names the SVI as a device. Whether that is up is no input: the kernel
 * takes a row on a device that is down, and tells of each row that goes.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_EVPN_NEIGH_WIRE_H
#define _ZEBRA_EVPN_NEIGH_WIRE_H

#include <stdbool.h>

#include "lib/if.h"
#include "lib/ipaddr.h"
#include "lib/prefix.h"
#include "lib/zapi_evpn.h"

#include "zebra/zebra_evpn_neigh_row.h"

#ifdef __cplusplus
extern "C" {
#endif

struct zebra_evpn;
struct zevpn_binding;

/* ---- the kicks ---- */

/*
 * An address of the instance has changed: an entry of an L2 one, a next hop
 * of an L3 one, or its end. ip is not that of an entry that is freed already.
 */
extern void zneigh_kick(const struct zevpn_binding *binding, const struct ipaddr *ip);
/* The same where the SVI is known, or a next hop on a single VXLAN device */
extern void zneigh_kick_on(const struct interface *svi, const struct ipaddr *ip);
/*
 * A host with this MAC is not let have the address, or not any more, since a
 * gateway set takes the MAC. A row with it goes, whoever wrote it, unless a
 * host may have it again when the operation is sent.
 */
extern void zneigh_refused(const struct zevpn_binding *binding, const struct ipaddr *ip,
			   const struct ethaddr *mac);
/*
 * A route has taken the address from a host here with this MAC. The host's row
 * goes also if the route has ended when the operation is sent.
 */
extern void zneigh_given_up(const struct zevpn_binding *binding, const struct ipaddr *ip,
			    const struct ethaddr *mac);
/* All addresses of the instance, at the SVI it has now */
extern void zneigh_kick_instance(const struct zevpn_binding *binding);
/*
 * Who has the bridge's VLAN has changed: every row there is on its SVI. Or on
 * every SVI of the bridge, whether the bridge filters now or did before.
 */
extern void zneigh_kick_vlan(const struct interface *br_if, vlanid_t vlan);
extern void zneigh_kick_bridge(const struct interface *br_if);
/*
 * The L2 instance that serves where the device is an SVI: that of a VLAN on a
 * bridge that filters, or a bridge that does not. NULL: none, or it is no SVI.
 */
extern struct zebra_evpn *zneigh_l2_at(const struct interface *svi);
/*
 * The bridge domain that a subnet on the device is of: the one that serves there and
 * has the device as its SVI, or the device below a MAC-VLAN. Not known: there is none
 * and zebra did not look at all of them since it started.
 */
extern void zneigh_place_of(const struct interface *ifp, struct zapi_nht_place *place);
/* The SVI has come up or is in another VRF: the addresses of both its instances */
extern void zneigh_svi_changed(const struct interface *svi);

/* What became of the row of the address on the instance's SVI, "kernelRow" */
extern void zneigh_show(struct vty *vty, struct json_object *json,
			const struct zevpn_binding *binding, const struct ipaddr *ip);

/* ---- the messages ---- */

/*
 * The kernel has told of the row of an address on the device, row is all zero
 * if there is none any more. The tables hear what is news to them, and the row
 * is brought back to the wish if it differs.
 */
extern void zneigh_row_heard(struct interface *ifp, const struct ipaddr *ip,
			     const struct zneigh_row *row);

/*
 * Whether a local host is active by what the kernel said of it last. Its MAC has got
 * or lost a segment: zneigh_news() asks more of a host there or less, and the kernel
 * says nothing of a row that stays as it is.
 */
extern bool zneigh_host_active(const struct zebra_neigh *n);

/* zneigh_route_takes(), for a route that comes. told: BGP has the entry n */
extern bool zneigh_route_may_take(const struct zebra_neigh *n, bool told,
				  const struct ethaddr *mac, uint32_t seq);

/*
 * The kernel has deleted the device, that still has all it had: the hosts here
 * lose the addresses that zebra has from its rows, as if the end of each row
 * had been told.
 */
extern void zneigh_svi_deleted(struct interface *svi);

/* ---- the turns and the ends, for zebra_evpn_fdb_wire.c ---- */

/* NULL once zebra has ended */
extern struct zfdb_table *zneigh_table(void);
/* How many operations are out */
extern unsigned int zneigh_out(void);
/* Rows of an earlier zebra have waited long enough for a route */
extern void zneigh_start_ends(void);
extern void zneigh_device_ended(ifindex_t ifindex, int64_t incarnation);
extern void zneigh_stop(void);
extern void zneigh_terminate(void);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_NEIGH_WIRE_H */
