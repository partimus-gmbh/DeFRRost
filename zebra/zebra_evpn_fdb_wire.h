// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The VXLAN device's rows of MACs, from zebra's tables to the dataplane.
 *
 * zebra_evpn_fdb.h decides, this side has the I/O. Whoever changes something
 * a row follows from kicks its key: the MAC, its segment, the instance's
 * device, the device's bridge, a router MAC. A kick comes behind the change
 * and names no row. What the row is to be is read from the tables when its
 * operation is sent, behind the work in hand or by one of the functions that
 * send.
 *
 * Nothing else in zebra writes such a row. The rows of the zero address, for
 * flooded frames, are not meant.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_EVPN_FDB_WIRE_H
#define _ZEBRA_EVPN_FDB_WIRE_H

#include "zebra/zebra_evpn_fdb.h"

#ifdef __cplusplus
extern "C" {
#endif

struct json_object;
struct vty;
struct zebra_evpn_es;
struct zebra_l3vni;
struct zevpn_binding;

/* What the row of the MAC on the device follows from has changed */
extern void zfdb_dev_kick(const struct interface *ifp, vni_t vni, const struct ethaddr *mac);
/* The same for each MAC of a segment: its group or its link has changed */
extern void zfdb_dev_kick_es(const struct zebra_evpn_es *es);
/* The same for each MAC of an instance that had or has the device */
extern void zfdb_dev_kick_instance(const struct zevpn_binding *binding,
				   const struct interface *ifp);
/* The same for each instance on the device */
extern void zfdb_dev_kick_device(const struct interface *ifp);

/* A kick, and the operation is sent at once: the bridge's row comes behind it */
extern void zfdb_dev_write(const struct interface *ifp, vni_t vni, const struct ethaddr *mac);
/* Send all that is due: something the rows name goes behind them */
extern void zfdb_dev_send_due(void);

/* The object of the MAC's row on the device, NULL if there is none */
extern const struct zfdb_dev_obj *zfdb_dev_find(const struct interface *ifp, vni_t vni,
						const struct ethaddr *mac);

/*
 * The row for the show of a MAC, as "vxlanRow" of json or as a line of text:
 * whether it stands, else what the kernel said and when it is tried again.
 */
extern void zfdb_dev_show(struct vty *vty, struct json_object *json, const struct interface *ifp,
			  vni_t vni, const struct ethaddr *mac);
/* How many MACs of the VNI have a row of the device in work or refused */
extern unsigned int zfdb_dev_open(const struct interface *ifp, vni_t vni);

/* The kernel's device of this incarnation is gone, its rows with it */
extern void zfdb_dev_device_ended(ifindex_t ifindex, int64_t incarnation);
/* zebra stops: send what is not settled once more, then nothing */
extern void zfdb_dev_stop(void);
extern void zfdb_dev_terminate(void);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_FDB_WIRE_H */
