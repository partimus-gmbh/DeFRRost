// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The endpoint of an EVPN instance: from which address and in which
 * underlay VRF its tunnels start and which group it floods to, decided
 * from facts without I/O.
 *
 * - zevpn_ep_decide(): the endpoint of now, from the records of the
 *   kernel's devices.
 * - The pair: the source and the group the users of an instance were
 *   given, or nothing. zevpn_ep_settled() says whether a look may touch
 *   it, zevpn_ep_effects() what a look has to do.
 * - The base of the Ethernet segments: the instance whose source is their
 *   originator.
 * - The remote router MACs of an L3 instance: which next hop one is
 *   behind, and in which form the kernel gets it.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_EVPN_ENDPOINT_H
#define _ZEBRA_EVPN_ENDPOINT_H

#include <stdbool.h>
#include <stdint.h>

#include "lib/if.h"
#include "lib/ipaddr.h"
#include "lib/vrf.h"
#include "lib/vxlan.h"

#include "zebra/zebra_evpn_device.h"
/* enum zevpn_inst_kind */
#include "zebra/zebra_evpn_inst.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ---- the endpoint of now ---- */

/* What the VNI table of a single VXLAN device's interface says of the VNI */
enum zevpn_ep_table {
	/* no VXLAN interface, one without a table or in the form for one VNI */
	ZEVPN_EP_TABLE_NONE = 0,
	/* a table without the VNI */
	ZEVPN_EP_TABLE_NO_VNI,
	/* the VNI's entry, with its group */
	ZEVPN_EP_TABLE_VNI,
};

/* The underlay VRF the configuration declares */
enum zevpn_ep_declared {
	ZEVPN_EP_DECLARED_NONE = 0,
	/* declared, and zebra cannot use the VRF of that name */
	ZEVPN_EP_DECLARED_UNUSABLE,
	ZEVPN_EP_DECLARED_VRF,
};

/* The record of ifindex, NULL for none */
typedef const struct zevpn_dev_record *(*zevpn_ep_record_fn)(ifindex_t ifindex, void *arg);

struct zevpn_ep_facts {
	enum zevpn_inst_kind kind;
	vni_t vni;
	/* the index of the VXLAN device the instance is bound to, 0 for none */
	ifindex_t device;
	enum zevpn_ep_table table;
	/* table VNI: the group of the entry, 0.0.0.0 for none */
	struct in_addr table_group;
	enum zevpn_ep_declared declared;
	/* declared VRF: its id */
	vrf_id_t declared_vrf;
	zevpn_ep_record_fn record;
	void *arg;
};

enum zevpn_ep_link {
	/* no lower link */
	ZEVPN_EP_LINK_NONE = 0,
	/* a lower link with a record */
	ZEVPN_EP_LINK_FOUND,
	/* a lower link in this namespace without a record */
	ZEVPN_EP_LINK_UNSEEN,
	/* it was not read whether there is one */
	ZEVPN_EP_LINK_UNREAD,
	/* in another namespace */
	ZEVPN_EP_LINK_OTHER_NS,
};

enum zevpn_ep_underlay {
	ZEVPN_EP_UNDERLAY_NOT_DECLARED = 0,
	ZEVPN_EP_UNDERLAY_MATCH,
	ZEVPN_EP_UNDERLAY_MISMATCH,
	ZEVPN_EP_UNDERLAY_UNKNOWN,
};

/* A value is 0 where its fact is no value. A source of all zeros is none. */
struct zevpn_ep {
	/* 0 for none */
	ifindex_t device;
	enum zevpn_fact source_fact;
	struct ipaddr source;
	/* in host order */
	enum zevpn_fact udp_port_fact;
	uint16_t udp_port;
	/* an L3 instance has none */
	enum zevpn_fact group_fact;
	struct in_addr group;
	enum zevpn_ep_link link_state;
	/* link found or unseen: its index */
	ifindex_t link;
	/* the VRF a tunnel over the lower link of now starts in */
	bool vrf_known;
	vrf_id_t vrf;
	enum zevpn_ep_underlay underlay;
};

/* How many masters above the lower link are asked for its VRF */
#define ZEVPN_EP_MASTERS_MAX 8

extern struct zevpn_ep zevpn_ep_decide(const struct zevpn_ep_facts *facts);

/* ---- the pair ---- */

/*
 * What the users of an instance were given. held: a pair, of which either
 * half can be none. Not held: nothing, both halves are none. An instance
 * without a device holds nothing, nor does one that was bound while the
 * bridge of its device was not settled: nobody announces it then.
 */
struct zevpn_ep_pair {
	bool held;
	struct ipaddr source;
	struct in_addr group;
};

/* Whether PIM has an entry for the pair: an IPv4 source and a group */
extern bool zevpn_ep_pim(const struct zevpn_ep_pair *pair);

/* The bridge of an instance's device in each place that names one, 0 for none */
struct zevpn_ep_bridges {
	/* the device has a record, and the bridge the record names */
	bool has_record;
	ifindex_t record;
	/* the number the interface has, and the bridge it points to */
	ifindex_t number;
	ifindex_t pointer;
	/* the one the instance is bound to */
	ifindex_t bound;
};

/* The bridge a record names: its master if it is a bridge port, else 0 */
extern ifindex_t zevpn_ep_record_bridge(const struct zevpn_dev_record *record);

/*
 * Whether they are all the same. The messages to bgpd take the SVI, the
 * tenant and the router MAC through the bridge, so a new pair waits until
 * the interface and the instance are on the bridge of its record. An
 * instance bound to no bridge is not asked. Without a record nothing is
 * known of the device, so an instance waits for that too.
 */
extern bool zevpn_ep_settled(const struct zevpn_ep_bridges *bridges);

/* Who announces an instance whose pair a look replaced */
enum zevpn_ep_announcer {
	/* the look itself */
	ZEVPN_EP_BY_LOOK,
	/* the function that looks, afterwards */
	ZEVPN_EP_BY_CALLER,
	/* the up the look is in front of, whether the pair changed or not */
	ZEVPN_EP_BY_UP,
};

struct zevpn_ep_state {
	enum zevpn_inst_kind kind;
	/* the instance has a device */
	bool bound;
	/* zevpn_ep_settled() */
	bool settled;
	/* it may be announced, but for the pair it has to hold */
	bool up;
	/* bgpd has it, with the pair it holds */
	bool told;
	/* EVPN has a VRF */
	bool selected;
	/* the record says that the device is a single one */
	bool single;
	enum zevpn_ep_announcer announcer;
};

/* The effects of a look. A list of them has this order. */
enum zevpn_ep_effect {
	/* the instance is withdrawn, bgpd has it with the pair before */
	ZEVPN_EP_WITHDRAW,
	/* PIM's entry for the pair before is given back */
	ZEVPN_EP_PIM_LEAVE,
	/* PIM's entry for the new pair is taken */
	ZEVPN_EP_PIM_JOIN,
	/* the instance holds the new pair */
	ZEVPN_EP_REPLACE,
	/* each router MAC whose form differs is written: zevpn_rmac_source() */
	ZEVPN_EP_RMACS,
	/* the segments' base is asked for: zevpn_ep_base() */
	ZEVPN_EP_BASE,
	/* the instance is announced, if it may be, with what it holds and the SVI of now */
	ZEVPN_EP_ANNOUNCE,
	/* the next hops of downstream VNIs are made anew */
	ZEVPN_EP_NEXTHOPS,
};

#define ZEVPN_EP_EFFECTS (ZEVPN_EP_NEXTHOPS + 1)

struct zevpn_ep_look {
	/* the pair is replaced */
	bool changed;
	struct zevpn_ep_pair before;
	struct zevpn_ep_pair now;
	uint8_t count;
	enum zevpn_ep_effect effects[ZEVPN_EP_EFFECTS];
};

/*
 * A look: the pair held and the endpoint of now give the new pair and what
 * has to be done for it. An unknown half of the endpoint keeps the held
 * one. A look without a difference, or at an instance whose bridge is not
 * settled, has no effect.
 *
 * bgpd never keeps an instance with a pair that is not held any more. What
 * it was told decides that, not whether the instance is up now: one can be
 * down before bgpd hears of it. An L3 instance is withdrawn before each
 * other source, an L2 instance where no announcement can replace the one
 * before.
 */
extern struct zevpn_ep_look zevpn_ep_effects(const struct zevpn_ep_pair *held,
					     const struct zevpn_ep *ep,
					     const struct zevpn_ep_state *state);

/* ---- the segments' base ---- */

struct zevpn_ep_base_facts {
	/* the instance is the base, or another one is */
	bool is_base;
	bool other_base;
	/* bgpd was told of the instance (ZEVPN_READY_FOR_BGP) */
	bool announced;
	const struct zevpn_ep_pair *held;
	/* the source of its endpoint of now, and whether its bridge is settled */
	enum zevpn_fact source_fact;
	bool settled;
};

enum zevpn_ep_base_answer {
	/* nothing to do with this instance */
	ZEVPN_EP_BASE_NONE,
	/* it becomes the base or stays it: the originator is its source */
	ZEVPN_EP_BASE_IS,
	/* it is the base no more, another one is searched */
	ZEVPN_EP_BASE_RELEASE,
};

/*
 * The base is announced and holds a source. An instance does not become it
 * when its next look takes the source away: a device that serves many
 * instances loses it for all of them, one look after the other.
 */
extern enum zevpn_ep_base_answer zevpn_ep_base(const struct zevpn_ep_base_facts *facts);

/* What is there when the originator has become empty */
struct zevpn_ep_empty_facts {
	/*
	 * An instance is announced whose device is operative, the one that was
	 * the base included. One on a device that goes down goes too.
	 */
	bool announced;
	/* the device of the one that was the base: operative, its source of now */
	bool operative;
	enum zevpn_fact source_fact;
};

/*
 * Whether the election of the designated forwarder runs for each local
 * segment when the originator has become empty. It does, but for the last
 * instance that goes down: no other one stays announced, and it was not its
 * source that went. Then the segments keep the state they have.
 */
extern bool zevpn_ep_base_elects(const struct zevpn_ep_empty_facts *facts);

/* ---- remote router MACs ---- */

/*
 * The next hop a router MAC is behind, as bgpd sent it: an IPv4 address and
 * its mapped form are two. restored: the destination that a row of the
 * kernel had when zebra started, which is no next hop. No next hop is
 * known yet then.
 */
struct zevpn_rmac {
	struct ipaddr chosen;
	bool restored;
};

/* The form in which the kernel gets a next hop, for the held source */
extern struct ipaddr zl3vni_rmac_dst(const struct ipaddr *source, const struct ipaddr *nexthop);

/* The destination of a router MAC's row, for the held source */
extern struct ipaddr zevpn_rmac_row(const struct ipaddr *source, const struct zevpn_rmac *rmac);

/*
 * The changes of a router MAC that has a row. Each answers whether the row
 * has to be written again.
 *
 * zevpn_rmac_add(): a next hop came, or came again: it is chosen.
 * zevpn_rmac_leave(): a next hop left. first is the first of those that
 * are left, in the order of ipaddr_cmp(): it is chosen if the chosen one
 * left. NULL: none is left, and the router MAC stays as it is. Its row is
 * the one to take out. A row from the kernel points to a next hop in either
 * form of its address, and is no such row any more when it moves.
 * zevpn_rmac_source(): the instance holds another source.
 */
extern bool zevpn_rmac_add(const struct ipaddr *source, struct zevpn_rmac *rmac,
			   const struct ipaddr *nexthop);
extern bool zevpn_rmac_leave(const struct ipaddr *source, struct zevpn_rmac *rmac,
			     const struct ipaddr *nexthop, const struct ipaddr *first);
extern bool zevpn_rmac_source(const struct ipaddr *before, const struct ipaddr *now,
			      const struct zevpn_rmac *rmac);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_ENDPOINT_H */
