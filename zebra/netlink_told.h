// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The rows that the kernel tells of while zebra reads some
 *
 * A row of the forwarding table or of the neighbors comes to zebra in a message
 * of the kernel or in a read. A read goes on beside the messages: one that zebra
 * has not taken off its socket can be older than the row of the read, or newer.
 * The kernel says nothing about that. It need not be known: messages keep the
 * kernel's order, and each has the whole row. So a row of a read is given up
 * when the kernel has told of it since the read began. A message goes to zebra
 * as soon as it comes, and never behind the row of a read that has it already.
 *
 * This is the memory of what was told: a number for each message, and by key the
 * number of the last one, as long as a read needs it. Without I/O, of one pthread.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_NETLINK_TOLD_H
#define _ZEBRA_NETLINK_TOLD_H

#include "ipaddr.h"
#include "prefix.h"
#include "typesafe.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * What makes a row one of its own for the kernel. It says the same in a message
 * and in a read, so the key is made of either. All else is zero.
 */
struct netlink_row_key {
	/* AF_BRIDGE: of a bridge or a device, else of the neighbors */
	uint8_t family;
	/* NTF_SELF: a device's own table, NTF_PROXY: the kernel's other neighbors */
	uint8_t flags;
	/* the bridge, or the device */
	ifindex_t ifindex;
	uint32_t vlan;
	uint32_t vni;
	struct ethaddr mac;
	/* a neighbor's address */
	struct ipaddr ip;
	/* a group or a flood entry of a device has a row for each destination */
	struct {
		struct ipaddr to;
		uint32_t group;
		uint32_t vni;
		uint32_t ifindex;
		uint16_t port;
	} path;
};

PREDECL_HASH(netlink_told_rows);

struct netlink_told {
	struct netlink_told_rows_head rows;
	/* of the last message */
	uint64_t number;
	/* the reads whose rows are not all handed on */
	unsigned int reads;
};

extern void netlink_told_init(struct netlink_told *told);

/* Two rows that the kernel tells apart have not the same by their making */
extern uint32_t netlink_row_key_hash(const struct netlink_row_key *key);

/* The kernel has told of the row, or zebra has written it without being told */
extern void netlink_told_hear(struct netlink_told *told, const struct netlink_row_key *key);

/* A read begins, before it asks the kernel. The number is for netlink_told_since() */
extern uint64_t netlink_told_begin(struct netlink_told *told);

/* Whether the kernel told of the row since then: the read's row is given up */
extern bool netlink_told_since(struct netlink_told *told, const struct netlink_row_key *key,
			       uint64_t began);

/*
 * All rows of a read are handed on. Behind the last read nothing is kept. The
 * steps this took, over rows and buckets: a small number for each row.
 */
extern size_t netlink_told_end(struct netlink_told *told);

/* The rows that are kept */
extern size_t netlink_told_count(const struct netlink_told *told);

static inline bool netlink_told_reads(const struct netlink_told *told)
{
	return told->reads;
}

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_NETLINK_TOLD_H */
