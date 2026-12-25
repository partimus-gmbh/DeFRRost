// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra NS header
 * Copyright (C) 2016 Cumulus Networks, Inc.
 *                    Donald Sharp
 */
#if !defined(__ZEBRA_NS_H__)
#define __ZEBRA_NS_H__

#include <stddef.h>
#include <stdint.h>

#include "lib/typesafe.h"
#include "lib/if.h"
#include "lib/vrf.h"

#ifdef __cplusplus
extern "C" {
#endif

struct zebra_dplane_ctx;

#include <linux/netlink.h>

/* Socket interface to kernel */
struct nlsock {
	int sock;
	/* the next sequence number, reserved through netlink_seq_reserve() only */
	uint32_t seq;
	struct sockaddr_nl snl;
	char name[64];
	/* NETLINK_ROUTE, NETLINK_GENERIC, ... — set at socket creation */
	int proto;
	/*
	 * The dplane contexts' sequence numbers come from seq: the main
	 * pthread reserves them (dplane_ctx_ns_init()), the dplane pthread
	 * sends with them and never reserves one (netlink_seq_reserve()).
	 */
	bool ctx_seq;

	uint8_t *buf;
	size_t buflen;
};

/* Tree of interfaces: external linkage struct, and rbtree */
PREDECL_RBTREE_UNIQ(ifp_tree);
PREDECL_RBTREE_UNIQ(ifp_names);

struct ifp_tree_link {
	struct ifp_tree_item link;
	struct ifp_names_item name_link;

	ifindex_t ifindex;

	struct interface *ifp;
};

/*
 * The network namespace zebra runs in: its kernel sockets and its
 * interfaces. There is exactly one, see zebra_ns_get().
 */
struct zebra_ns {
	struct nlsock netlink_cmd; /* command channel */

	/* dplane system's channels: one for outgoing programming,
	 * for the FIB e.g., and one for incoming events from the OS.
	 */
	struct nlsock netlink_dplane_out;
	struct nlsock netlink_dplane_in;
	/* and one for its reads of whole tables, which go on beside the writes */
	struct nlsock netlink_dplane_read;

	struct nlsock ge_netlink_cmd; /* command channel for generic netlink */

	/* Tree of interfaces in this ns */
	struct ifp_tree_head ifp_tree;
	/* the same ones by their names, which no interface changes */
	struct ifp_names_head ifp_names;
};

/* The one network namespace */
struct zebra_ns *zebra_ns_get(void);

/* Return values of the zebra_ns_ifp_walk() callbacks */
#define ZNS_WALK_CONTINUE 0
#define ZNS_WALK_STOP	  1

/* Manage collection of ifps per-NS */
void zebra_ns_link_ifp(struct zebra_ns *zns, struct interface *ifp);
void zebra_ns_unlink_ifp(struct interface *ifp);
struct interface *zebra_ns_lookup_ifp(struct zebra_ns *zns, uint32_t ifindex);
struct interface *zebra_ns_lookup_ifp_name(struct zebra_ns *zns, const char *ifname);

/* Iterate collection of ifps, calling application's callback. Callback uses
 * return ZNS_WALK_STOP to stop the iteration.
 * Caller's 'arg' is included in each callback.
 * The iterator returns STOP or CONTINUE also.
 */
int zebra_ns_ifp_walk(struct zebra_ns *zns,
		      int (*func)(struct interface *ifp, void *arg), void *arg);

/* Walk all ifps of the namespace. */
void zebra_ns_ifp_walk_all(int (*func)(struct interface *ifp, void *arg), void *arg);

void zebra_ns_init(void);
/* Shutdown, in this order: before the dplane stops, after it, at the end */
void zebra_ns_early_shutdown(void);
void zebra_ns_kernel_shutdown(void);
void zebra_ns_final_shutdown(void);

void zebra_ns_startup_continue(struct zebra_dplane_ctx *ctx);

#ifdef __cplusplus
}
#endif

#endif
