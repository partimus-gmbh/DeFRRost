// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The reads of the bridges' forwarding tables for the bridge domains that
 * start: what is asked of the dataplane, and what comes back. Which VLANs share
 * a read is in zebra_evpn_fdb_read.h. Main pthread only.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_EVPN_FDB_READ_WIRE_H
#define _ZEBRA_EVPN_FDB_READ_WIRE_H

#include "if.h"
#include "vlan.h"

#ifdef __cplusplus
extern "C" {
#endif

struct json_object;
struct vty;
struct zebra_dplane_ctx;

/*
 * The hosts that the bridge has in this VLAN already are wanted. The rows come
 * as those of any read, behind what zebra does now: all that ask in one commit
 * are in one read.
 */
extern void zfdb_read_hosts(const struct interface *br_if, vlanid_t vid);

/* Such a read of the bridge is due or under way: zebra can lack a host that it has */
extern bool zfdb_read_open(const struct interface *br_if);

/* A read of the forwarding table ended, behind its rows. One of another kind is passed over */
extern void zfdb_read_ended(const struct zebra_dplane_ctx *ctx);

/* A read of all bridges was given up: each is open until it was read, which is tried again */
extern void zfdb_read_all_failed(void);

/* How many asked and how many reads that took, "hostReads" */
extern void zfdb_read_show(struct vty *vty, struct json_object *json);

extern void zfdb_read_terminate(void);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_FDB_READ_WIRE_H */
