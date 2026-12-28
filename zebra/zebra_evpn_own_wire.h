// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Whose a MAC is in the bridge domain of an EVPN instance: a set's of
 * frr-services, a device's of this node (zebra_evpn_own.h) or nobody's. It is
 * asked for a peer's route, and for a row of the bridge that is in the way.
 *
 * The devices belong to the bridge and the VLAN they are in, not to an
 * instance: that one asks with its place of now. What an answer changes for is
 * asked again behind the handler that changed it, by one event.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_EVPN_OWN_WIRE_H
#define _ZEBRA_EVPN_OWN_WIRE_H

#include "zebra/zebra_evpn_own.h"

#ifdef __cplusplus
extern "C" {
#endif

struct zebra_evpn;
struct zevpn_facts;

/*
 * Something may have changed that the place or the MAC of the device ifindex
 * follows from, or it is gone. One that is up and one that is down are the same.
 */
extern void zevpn_own_look(ifindex_t ifindex);

/* The place of an instance that has these facts, nowhere if it has no row */
extern struct zown_place zevpn_own_place(const struct zevpn_facts *facts);

/* An L2 instance is at another place: it asks for all routes it keeps, behind the handler */
extern void zevpn_own_ask(void);

/* The mark of the MAC's entry in the instance: that a set has it */
extern enum zown_mark zevpn_own_mark(struct zebra_evpn *zevpn, const struct ethaddr *mac);

/* Whose the MAC is in the instance. device: the one that has it, for ZOWN_DEVICE. */
extern enum zown_owner zevpn_own_mac(struct zebra_evpn *zevpn, const struct ethaddr *mac,
				     ifindex_t *device);

/* The device that has the MAC at the place, 0 for nobody */
extern ifindex_t zevpn_own_device(const struct zown_place *place, const struct ethaddr *mac);

/* Each device whose MAC is this node's in the instance, by MAC, those in every VLAN first */
extern void zevpn_own_walk(const struct zebra_evpn *zevpn,
			   void (*fn)(const struct zown_dev *dev, void *arg), void *arg);

struct json_object;
struct vty;

/* The devices whose MACs are this node's in the instance: into the object json, or as text without one */
extern void zevpn_own_show(const struct zebra_evpn *zevpn, struct vty *vty,
			   struct json_object *json);

/* zebra ends: nothing is asked any more, and a look does nothing */
extern void zevpn_own_terminate(void);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_OWN_WIRE_H */
