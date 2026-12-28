// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra Traffic Control (TC) interaction with the kernel using netlink.
 *
 * Copyright (C) 2022 Shichu Yang
 */

#ifndef _ZEBRA_TC_NETLINK_H
#define _ZEBRA_TC_NETLINK_H

#include "zebra/kernel_netlink.h"
#include "zebra/zebra_tc_ident.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Represent a prefixed address in flower filter */

struct inet_prefix {
	uint16_t flags;
	uint16_t bytelen;
	uint16_t bitlen;
	uint16_t family;
	uint32_t data[64];
};

enum {
	PREFIXLEN_SPECIFIED = (1 << 0),
	ADDRTYPE_INET = (1 << 1),
	ADDRTYPE_UNSPEC = (1 << 2),
	ADDRTYPE_MULTI = (1 << 3),

	ADDRTYPE_INET_UNSPEC = ADDRTYPE_INET | ADDRTYPE_UNSPEC,
	ADDRTYPE_INET_MULTI = ADDRTYPE_INET | ADDRTYPE_MULTI
};

extern enum netlink_msg_status
netlink_put_tc_qdisc_update_msg(struct nl_batch *bth,
				struct zebra_dplane_ctx *ctx);
extern enum netlink_msg_status
netlink_put_tc_class_update_msg(struct nl_batch *bth,
				struct zebra_dplane_ctx *ctx);
extern enum netlink_msg_status
netlink_put_tc_filter_update_msg(struct nl_batch *bth,
				 struct zebra_dplane_ctx *ctx);

/**
 * "filter" & "class" in the following become "tfilter" & "tclass" for
 * the sake of consistency with kernel message types (RTM_NEWTFILTER etc.)
 */

extern int netlink_tfilter_change(struct nlmsghdr *h, int startup, void *arg);
extern int netlink_tclass_change(struct nlmsghdr *h, int startup, void *arg);
extern int netlink_qdisc_change(struct nlmsghdr *h, int startup, void *arg);

/*
 * The requests for zebra's own filters at the hooks of the device ifindex,
 * without a sequence number: the length of the message, 0 if it does not
 * fit.
 *
 * put: only where the key is free. delete: by the whole key and the kind,
 * so the kernel refuses it when another kind of filter has the place. Both
 * name the chain, chain 0 too. clsact: only where the device has none.
 * look: what stands at the ingress place, answered by one message.
 */
extern size_t netlink_tc_own_put(const struct zebra_tc_own *own, ifindex_t ifindex, void *data,
				 size_t datalen);
extern size_t netlink_tc_own_delete(const struct zebra_tc_own *own, ifindex_t ifindex, void *data,
				    size_t datalen);
/* the one filter with this key, answered by a message about it */
extern size_t netlink_tc_own_get(const struct zebra_tc_own *own, ifindex_t ifindex, void *data,
				 size_t datalen);
extern size_t netlink_tc_clsact_put(ifindex_t ifindex, void *data, size_t datalen);
extern size_t netlink_tc_place_get(ifindex_t ifindex, void *data, size_t datalen);

/*
 * The answers to a look, for netlink_parse_filter_t with a struct
 * tc_look_read as arg. An entry that cannot be read, or that is no answer to
 * the question, sets the look's error: a reader of a table goes on behind
 * it. netlink_tc_look_hook() begins the filters of a hook and
 * netlink_tc_look_hook_end() ends them.
 */
struct tc_look_read {
	struct zebra_tc_look *look;
	enum tc_filter_parent hook;
	/*
	 * The head of a preference, which the kernel tells before its filters,
	 * until one of them came. filled: filled_by was the last one that came.
	 */
	bool head_held;
	struct zebra_tc_seen head;
	bool filled;
	struct zebra_tc_seen filled_by;
};

extern int netlink_tc_look_place(struct nlmsghdr *h, int startup, void *arg);
extern void netlink_tc_look_hook(struct tc_look_read *r, enum tc_filter_parent hook);
extern int netlink_tc_look_filter(struct nlmsghdr *h, int startup, void *arg);
extern void netlink_tc_look_hook_end(struct tc_look_read *r);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_TC_NETLINK_H */
