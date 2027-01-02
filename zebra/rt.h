// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * kernel routing table update prototype.
 * Copyright (C) 1998 Kunihiro Ishiguro
 */

#ifndef _ZEBRA_RT_H
#define _ZEBRA_RT_H

#include "prefix.h"
#include "if.h"
#include "vlan.h"
#include "vxlan.h"
#include "zebra/rib.h"
#include "zebra/zebra_ns.h"
#include "zebra/zebra_mpls.h"
#include "zebra/zebra_dplane.h"

#ifdef __cplusplus
extern "C" {
#endif

#define ROUTE_INSTALLATION_METRIC 20

#define RKERNEL_ROUTE(type) ((type) == ZEBRA_ROUTE_KERNEL)

#define RSYSTEM_ROUTE(type)                                                    \
	((RKERNEL_ROUTE(type)) || (type) == ZEBRA_ROUTE_CONNECT ||             \
	 (type) == ZEBRA_ROUTE_LOCAL)

extern int kernel_neigh_update(int cmd, int ifindex, void *addr, char *lla, int llalen,
			       uint8_t family, bool permanent);
extern int kernel_interface_set_master(struct interface *master,
				       struct interface *slave);

extern int mpls_kernel_init(void);

/* Global init and deinit for platform-/OS-specific things */
void kernel_router_init(void);
void kernel_router_terminate(void);

extern int kernel_get_ipmr_sg_stats(struct zebra_vrf *zvrf, void *mroute);

/*
 * Southbound Initialization routines to get initial starting
 * state.
 */
extern void interface_list(struct zebra_ns *zns);
extern void interface_list_tunneldump(struct zebra_ns *zns);
extern void interface_list_second(struct zebra_ns *zns);
extern void kernel_init(struct zebra_ns *zns);
extern void kernel_terminate(struct zebra_ns *zns, bool complete);
extern void kernel_read_macfdb(struct zebra_dplane_ctx *ctx);
/*
 * One turn of the read of a whole table (dplane_ctx_reads_table()): none waits
 * for the kernel, and the thread writes between two of them. True: the read
 * ended, its result is in ctx. One read at a time, the same ctx until it ended.
 */
extern bool kernel_read_table_turn(struct zebra_dplane_ctx *ctx, bool room);
/* The next turn hands on rows, and without room it does nothing */
extern bool kernel_read_table_waits(bool room);
/* A read is under way */
extern bool kernel_read_table_begun(void);
/* The read under way is of this table, and zebra's own writes to it wait */
extern bool kernel_read_table_still(bool neighbors);
/* Drop the read that is under way, if any */
extern void kernel_read_table_stop(void);
extern void kernel_read_neigh(struct zebra_dplane_ctx *ctx);
/*
 * Hand on what the reads of one row have found, behind every message that the
 * kernel has sent before. A row that one of these is about is dropped.
 */
extern void kernel_read_rows_give(void);
/* zebra has written a neighbor. The kernel does not tell of that */
extern void kernel_neighbor_written(ifindex_t ifindex, const struct ipaddr *ip);
extern void kernel_read_port_vlans(struct zebra_dplane_ctx *ctx);
extern void kernel_read_intf_protodown(struct zebra_dplane_ctx *ctx);
extern void kernel_read_tc_qdisc(struct zebra_dplane_ctx *ctx);
extern void kernel_read_tc_filters(struct zebra_dplane_ctx *ctx);
extern void kernel_tc_own(struct zebra_dplane_ctx *ctx);
/*
 * The operations on rows of the contexts, which are all DPLANE_OP_FDB_DEV_SET,
 * all DPLANE_OP_FDB_BR_SET, all DPLANE_OP_NEIGH_SET or all DPLANE_OP_NH_FDB_SET.
 * No two of them may touch one row or one number: they go together.
 */
extern void kernel_fdb_set(struct dplane_ctx_list_head *ctxs);
extern void kernel_read_intf_speed(struct zebra_dplane_ctx *ctx);
extern void nexthop_read(struct zebra_ns *zns);
extern void route_read(struct zebra_ns *zns);

/*
 * Message batching interface.
 */
extern void kernel_update_multi(struct dplane_ctx_list_head *ctx_list);

/*
 * Called by the dplane pthread to read incoming OS messages and dispatch them.
 */
int kernel_dplane_read(struct zebra_dplane_info *info);
/* The same, but every message that waits now is read when it returns */
void kernel_dplane_read_waiting(struct zebra_dplane_info *info);
extern void vlan_read(struct zebra_ns *zns);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_RT_H */
