// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * zebra's flood entries, from the VTEPs of the L2 instances to the dataplane.
 *
 * zebra_evpn_flood.h decides, this side has the I/O. Whoever changes something
 * that an entry follows from kicks its key: bgpd's word about the VTEP, the
 * instance's device, the flooding setting. A kick comes behind the change and
 * says nothing of the entry. Nothing else in zebra writes one.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_EVPN_FLOOD_WIRE_H
#define _ZEBRA_EVPN_FLOOD_WIRE_H

#include "zebra/zebra_evpn_flood.h"

#ifdef __cplusplus
extern "C" {
#endif

struct json_object;
struct vty;
struct zebra_evpn;

/* What the kernel tells of an entry of the zero MAC to one address */
struct zflood_row {
	bool permanent;
	bool marked;
	/* of a read, not a message */
	bool read;
};

/* What the flood entry of the VTEP follows from has changed */
extern void zflood_kick(const struct zebra_evpn *zevpn, const struct ipaddr *vtep);
/* The same where it is no instance's, of a device that carries the VNI */
extern void zflood_kick_on(const struct interface *vxlan_if, vni_t vni, const struct ipaddr *vtep);
/* The same for each VTEP of which bgpd has a type-3 route */
extern void zflood_kick_instance(const struct zebra_evpn *zevpn);

/* The kernel tells of an entry on the device, or it is read. NULL: it is gone */
extern void zflood_row_heard(const struct interface *vxlan_if, vni_t vni,
			     const struct ipaddr *vtep, const struct zflood_row *row);

/* The time of zebra's start begins, it is over in so many seconds: zflood_start_time_over() */
extern void zflood_start(unsigned int seconds);
extern void zflood_start_time_over(void);
/* zebra has read its configuration */
extern void zflood_configured(void);
/*
 * All entries are read, or it was tried. Those of which zebra cannot know whose they
 * are stay, and are kept for the show until the next whole read or the end of their
 * device. It names so many of them, and counts all.
 */
#define ZFLOOD_UNKNOWN_MAX 100
extern void zflood_look_begins(void);
extern void zflood_look_ends(bool whole);
extern unsigned int zflood_unknown_count(void);
extern void zflood_unknown_show(struct vty *vty, struct json_object *json);

/* There is a device that can have flood entries, with EVPN or without */
extern bool zflood_look_needed(void);

/*
 * The entry of the VTEP for the show, as zfdb_row_show(): as text a line of its
 * own if it is not at rest.
 */
extern void zflood_show(struct vty *vty, struct json_object *json, const struct zebra_evpn *zevpn,
			const struct ipaddr *vtep);

/* The table, for the turns of all kinds. NULL once zebra has ended */
extern struct zfdb_table *zflood_table(void);
/* How many operations have no answer yet */
extern unsigned int zflood_out(void);

/* The record of the device's incarnation ends */
extern void zflood_device_ended(ifindex_t ifindex, int64_t incarnation);
/* The last words of zebra, then nothing */
extern void zflood_stop(void);
extern void zflood_terminate(void);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_FLOOD_WIRE_H */
