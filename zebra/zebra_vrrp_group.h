// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The virtual routers on interfaces, /frr-vrrp:vrrp/group: from the configuration to
 * the elections that vrrpd is to run and the devices that they need
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_VRRP_GROUP_H
#define _ZEBRA_VRRP_GROUP_H

#include <stdbool.h>
#include <stdint.h>

#include "lib/if.h"
#include "lib/prefix.h"
#include "lib/vrf.h"
#include "lib/vrrp_model.h"
#include "lib/yang.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * zvgrp_read() takes the groups out of the configuration. zvgrp_decide() takes those of
 * one interface and what is known of it, and says for each election what it needs, and
 * whether it can run. Neither has a memory nor does any I/O: what is wanted follows from
 * the two each time.
 */

struct zvgrp {
	char interface[IFNAMSIZ];
	struct vrrp_shape shape;
	bool enabled;
	uint8_t version4; /* of the IPv4 instance, IPv6 always speaks 3 */
	uint8_t priority;
	uint16_t interval; /* centiseconds */
	bool preempt;
	bool checksum_pseudo;
	bool advertises_router; /* a master sends IPv6 router advertisements */
	/* darrs, the IPv6 link-local one is the first. Length 0: that of the interface's subnet */
	struct prefix *addrs4, *addrs6;
};

/* A darr, by interface and number. tree: any node of the configuration, or NULL */
extern struct zvgrp *zvgrp_read(const struct lyd_node *tree);
extern void zvgrp_free(struct zvgrp *groups);

/* An address of the interface itself */
struct zvgrp_addr {
	struct prefix p;
	bool usable; /* neither tentative nor a duplicate */
};

/* A macvlan on the interface */
struct zvgrp_dev {
	char name[IFNAMSIZ];
	struct ethaddr mac;
	bool made; /* by zebra, which sees to its VRF and sets it up */
	bool up;
	bool isolated; /* its mode keeps the advertisements of others from the interface */
	vrf_id_t vrf;
};

/* What is known of an interface */
struct zvgrp_if {
	bool there;
	bool up; /* administratively */
	/* the kernel puts a macvlan that is asked for on it beside it, on the interface below */
	bool macvlan;
	vrf_id_t vrf;
	const struct zvgrp_addr *addrs;
	size_t n_addrs;
	const struct zvgrp_dev *devs;
	size_t n_devs;
	/* what the anycast sets on it use: they are the users 0 to n_sets - 1, with a name each */
	const struct vrrp_use *uses;
	size_t n_uses;
	const char *const *sets;
	uint32_t n_sets;
};

#define ZVGRP_LEGS 2

struct zvgrp_elect {
	const struct zvgrp *group;
	char name[64]; /* "/eth0/5/ipv4", no anycast set's election has a name like that */
	bool ipv6;     /* it advertises over IPv6 */
	uint8_t version;
	/* what it decides about: the MACs with the addresses of each. It advertises from the first */
	uint8_t n;
	struct {
		struct ethaddr mac;
		struct prefix *addrs; /* darr, with the lengths that they have on the device */
	} leg[ZVGRP_LEGS];
	bool able;
	char why[256]; /* it is not able to run: the reason, for the operator */
};

/* A darr: the elections of the groups, which are all of one interface, in their order */
extern struct zvgrp_elect *zvgrp_decide(const struct zvgrp *groups, size_t n,
					const struct zvgrp_if *on);
extern void zvgrp_elects_free(struct zvgrp_elect *elects);

/* What the kernel has shown of the device of one MAC, and what it is for now */
struct zvgrp_shown {
	bool there;
	bool up;     /* administratively. One that is down answers for nothing */
	bool held;   /* FRR's protodown is on, and it has no carrier */
	bool whole;  /* it has the addresses, and what arrives for the MAC gets to it */
	bool serves; /* this node is the master, and the device is to be open */
};

/* The value of ipv4/device/state and ipv6/device/state. e: NULL when no group has the MAC */
extern const char *zvgrp_device_state(const struct zvgrp_elect *e, const struct zvgrp_shown *shown);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_VRRP_GROUP_H */
