// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * VRRP global definitions and state machine.
 * Copyright (C) 2018-2019 Cumulus Networks, Inc.
 * Quentin Young
 */
#ifndef __VRRP_H__
#define __VRRP_H__

#include <zebra.h>
#include <netinet/ip.h>

#include "lib/memory.h"
#include "lib/hash.h"
#include "lib/hook.h"
#include "lib/if.h"
#include "lib/linklist.h"
#include "lib/northbound.h"
#include "lib/privs.h"
#include "lib/stream.h"
#include "lib/typesafe.h"
#include "lib/frrevent.h"
#include "lib/vty.h"
#include "lib/zclient.h"

#include "vrrp_run.h"

/* Global definitions */
#define VRRP_PRIO_MASTER 255
#define VRRP_MCASTV4_GROUP_STR "224.0.0.18"
#define VRRP_MCASTV6_GROUP_STR "ff02:0:0:0:0:0:0:12"
#define VRRP_MCASTV4_GROUP 0xe0000012
#define VRRP_MCASTV6_GROUP 0xff020000000000000000000000000012
#define IPPROTO_VRRP 112

#define VRRP_LOGPFX_VRID "[VRID %u] "
#define VRRP_LOGPFX_FAM "[%s] "

/* User compatibility constant */
#define CS2MS 10

DECLARE_MGROUP(VRRPD);

/* threadmaster */
extern struct event_loop *master;

/* privileges */
extern struct zebra_privs_t vrrp_privs;

/* Global hash of all Virtual Routers */
extern struct hash *vrrp_vrouters_hash;

/*
 * VRRP Router.
 *
 * This struct contains all state for a particular VRRP Router operating
 * in a Virtual Router for either IPv4 or IPv6.
 */
struct vrrp_router {
	/* What it runs of an election, by zebra's word (vrrp_words.h). 0: nothing */
	uint32_t number;
	ifindex_t parent;
	struct zapi_vrrp_run what;
	struct vrrp_run_state run;

	/* Whether we are the address owner */
	bool is_owner;

	/* Rx socket: Rx from the parent */
	int sock_rx;
	/* Tx socket; Tx from the device with the virtual MAC */
	int sock_tx;

	/* Source address for advertisements */
	struct ipaddr src;

	/* Socket read buffer */
	uint8_t ibuf[IP_MAXPACKET];

	/*
	 * Address family of this Virtual Router.
	 * Either AF_INET or AF_INET6.
	 */
	int family;

	/* VRRP version this instance speaks, 2 or 3 */
	uint8_t version;

	/*
	 * Virtual Router this VRRP Router is participating in.
	 */
	struct vrrp_vrouter *vr;

	/*
	 * One or more IPvX addresses associated with this Virtual
	 * Router. The first address must be the "primary" address this
	 * Virtual Router is backing up in the case of IPv4. In the case of
	 * IPv6 it must be the link-local address of the parent.
	 *
	 * Type: struct ipaddr *
	 */
	struct list *addrs;

	/*
	 * Of an IPv6 router that elects for IPv4 addresses too, a set with
	 * vrrp/ipv4/advertisement-family ipv6: those, and their virtual MAC. The
	 * IPv4 router has its own, and can still end while this one begins.
	 */
	struct list *addrs4;
	struct ethaddr vmac4;

	/*
	 * Effective priority
	 *    => vr->priority if we are Backup
	 *    => 255 if we are Master
	 */
	uint8_t priority;

	/*
	 * Advertisement interval contained in ADVERTISEMENTS received from the
	 * Master (centiseconds)
	 */
	uint16_t master_adver_interval;

	/*
	 * Time to skew Master_Down_Interval in centiseconds. Calculated as:
	 * (((256 - priority) * Master_Adver_Interval) / 256)
	 */
	uint16_t skew_time;

	/*
	 * Time interval for Backup to declare Master down (centiseconds).
	 * Calculated as:
	 * (3 * Master_Adver_Interval) + Skew_time
	 */
	uint32_t master_down_interval;

	/*
	 * Since when a backup waits for the master, and whether that one has left
	 * (priority 0), which makes it wait for the skew alone
	 */
	struct timeval waits_since;
	bool master_left;
	bool master_heard;

	/* the wrong address count that was told of last, -1: none */
	int naddr_told;

	/*
	 * The MAC address used for the source MAC address in VRRP
	 * advertisements, advertised in ARP requests/responses, and advertised
	 * in ND Neighbor Advertisements. It is the one zebra bound the
	 * device with, all zero without a device.
	 */
	struct ethaddr vmac;

	struct {
		int state;
	} fsm;

	/* why it is in initialize, NULL when it is not */
	const char *idle_reason;

	/* Why zebra lets it run nothing, "" when it runs or is of no gateway */
	char shut[ZAPI_SVC_REASON_SIZE];

	struct {
		/* Total number of advertisements sent and received */
		uint32_t adver_tx_cnt;
		uint32_t adver_rx_cnt;
		/* Total number of gratuitous ARPs sent */
		uint32_t garp_tx_cnt;
		/* Total number of unsolicited Neighbor Advertisements sent */
		uint32_t una_tx_cnt;
		/* Total number of state transitions */
		uint32_t trans_cnt;
	} stats;

	struct event *t_master_down_timer;
	struct event *t_adver_timer;
	struct event *t_read;
	struct event *t_look; /* what it needs is looked for again */
};

PREDECL_RBTREE_UNIQ(vrrp_groups);

/*
 * VRRP Virtual Router.
 *
 * This struct contains all state and configuration for a given Virtual Router
 * Identifier on a given interface, both v4 and v6.
 *
 * RFC5798 s. 1 states:
 *    "Within a VRRP router, the virtual routers in each of the IPv4 and IPv6
 *    address families are a domain unto themselves and do not overlap."
 *
 * This implementation has chosen the tuple (interface, VRID) as the key for a
 * particular VRRP Router, and the rest of the program is designed around this
 * assumption. Additionally, base protocol configuration parameters such as the
 * advertisement interval and (configured) priority are shared between v4 and
 * v6 instances. This corresponds to the choice made by other industrial
 * implementations.
 */
struct vrrp_vrouter {
	/* The gateway that it is for: the strings of the run alone */
	struct zapi_vrrp_run of;
	/* or the group of /frr-vrrp:vrrp: its interface, there or not. "": it is of a gateway */
	char interface[IFNAMSIZ];
	struct vrrp_groups_item group;
	uint64_t made; /* of two of one group the later one counts, the other one ends */
	ifindex_t parent;

	/* Configured version; each instance speaks its own (r->version) */
	uint8_t version;

	/* Virtual Router Identifier */
	uint32_t vrid;

	/* Configured priority */
	uint8_t priority;

	/*
	 * Time interval between ADVERTISEMENTS (centiseconds). Default is 100
	 * centiseconds (1 second).
	 */
	uint16_t advertisement_interval;

	/*
	 * Controls whether a (starting or restarting) higher-priority Backup
	 * router preempts a lower-priority Master router. Values are True to
	 * allow preemption and False to prohibit preemption. Default is True.
	 */
	bool preempt_mode;

	/*
	 * Controls whether a virtual router in Master state will accept
	 * packets addressed to the address owner's IPvX address as its own if
	 * it is not the IPvX address owner. The default is False.
	 */
	bool accept_mode;

	/*
	 * Indicates whether this router computes and accepts VRRPv3 checksums
	 * without pseudoheader, for device interoperability.
	 *
	 * This option should only affect IPv4 virtual routers.
	 */
	bool checksum_with_ipv4_pseudoheader;

	struct vrrp_router *v4;
	struct vrrp_router *v6;
};

/* Of the groups, by interface and number */
const struct vrrp_vrouter *vrrp_group_find(const char *interface, uint32_t vrid);
const struct vrrp_vrouter *vrrp_group_next(const struct vrrp_vrouter *vr);

/* The interface of an election's name when it is a group's, "/INTERFACE/NUMBER/FAMILY" */
bool vrrp_run_group(const struct zapi_vrrp_run *what, char interface[IFNAMSIZ]);
/* That of a group as it is configured, else the one that the gateway is on. "": none */
const char *vrrp_if_name(const struct vrrp_vrouter *vr);

/*
 * Initialize VRRP global datastructures.
 */
void vrrp_init(void);

/*
 * Destroy all VRRP instances and gracefully shutdown.
 *
 * For instances in Master state, VRRP advertisements with 0 priority will be
 * sent if possible to notify Backup routers that we are going away.
 */
void vrrp_fini(void);


/* The runs, by zebra's words ----------------------------------------------- */

struct vrrp_vrouter *vrrp_vrouter_create(ifindex_t parent, const struct zapi_vrrp_run *of);
/* A run begins on r, or what can change in it has */
void vrrp_router_runs(struct vrrp_router *r, const struct zapi_vrrp_run *what);
void vrrp_router_changes(struct vrrp_router *r, const struct zapi_vrrp_run *what);
/* It is configured and runs nothing, for that reason. NULL: it is configured no more */
void vrrp_router_shut(struct vrrp_router *r, const struct zapi_vrrp_run *what, const char *why);
/* It does what vrrp_run_step() says. Behind the last word r can be gone */
void vrrp_router_event(struct vrrp_router *r, enum vrrp_run_event ev);

/* State machine ----------------------------------------------------------- */

#define VRRP_STATE_INITIALIZE 0
#define VRRP_STATE_MASTER 1
#define VRRP_STATE_BACKUP     2

extern const char *const vrrp_state_names[3];


/* Interface Tracking ------------------------------------------------------ */

/*
 * The interfaces are known by their ifindexes and looked for at each use: one can go at any
 * time. NULL: zebra has not told of it in this session, or of its end. The parent, the device
 * with the virtual MAC of what r runs, and the one that has the IPv4 addresses that r elects
 * for, which their gratuitous ARP leaves from.
 */
struct interface *vrrp_if_parent(const struct vrrp_vrouter *vr);
struct interface *vrrp_if_mvl(const struct vrrp_router *r);
struct interface *vrrp_if_ip4(const struct vrrp_router *r);

/* zebra told something of ifp, or lib frees it */
void vrrp_if_change(struct interface *ifp);

/* The router of vr that has the IPv4 addresses, as they are shown */
const struct vrrp_router *vrrp_ip4_router(const struct vrrp_vrouter *vr);

#endif /* __VRRP_H__ */
