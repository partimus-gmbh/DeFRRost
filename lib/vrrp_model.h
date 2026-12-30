// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Who has a number, a MAC or an address of VRRP on an interface
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_VRRP_MODEL_H
#define _FRR_VRRP_MODEL_H

#include "ipaddr.h"
#include "northbound.h"
#include "prefix.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * On one interface a virtual MAC, a VRID of a family and a virtual address have
 * one user each. Users are the groups of frr-vrrp and the anycast sets of the
 * bridge domain whose SVI the interface is.
 *
 * The commit check (vrrp_model_validate_candidate()) asks this of the groups
 * alone, and refuses a configuration in which one would have to wait. No
 * configuration says which interface a bridge domain has, so who knows the
 * interfaces of all users asks again with the sets in front of the groups. Both
 * ask vrrp_users_decide().
 */
enum vrrp_use_kind {
	VRRP_USE_NUMBER,
	VRRP_USE_MAC,
	VRRP_USE_ADDRESS,
};

/* One thing that a user has on its interface. */
struct vrrp_use {
	/* its place in the order of the right: the lower one goes first */
	uint32_t user;
	/* not copied. NULL while it is not known: such a use meets no other one */
	const char *interface;
	enum vrrp_use_kind kind;
	union {
		struct {
			uint8_t vrid;
			bool ipv6; /* the family of the advertisements */
		} number;
		struct ethaddr mac;
		struct ipaddr addr;
	};
};

/* The elections and the MACs of a user. */
struct vrrp_shape {
	bool ipv4, ipv6;     /* it has addresses of the family */
	bool ipv4_over_ipv6; /* the IPv6 instance elects for the IPv4 addresses */
	uint8_t vrid;	     /* 0: no VRRP of FRR elects for it */
	struct ethaddr mac4, mac6;
};

#define VRRP_NO_HOLDER UINT32_MAX

/* What a user waits for. */
struct vrrp_wait {
	/* VRRP_NO_HOLDER: it waits for nobody. The user itself: it has the value twice */
	uint32_t holder;
	struct vrrp_use use;
};

/* The shape of an entry of /frr-vrrp:vrrp/group. */
extern void vrrp_group_shape(const struct lyd_node *group, struct vrrp_shape *shape);

/* Append to the darr uses what a user of this shape has beside its addresses. */
extern void vrrp_uses_add_shape(struct vrrp_use **uses, uint32_t user, const char *interface,
				const struct vrrp_shape *shape);
extern void vrrp_uses_add_address(struct vrrp_use **uses, uint32_t user, const char *interface,
				  const struct ipaddr *addr);

/*
 * Who of the users 0 to users - 1 may run. A user has all that it uses, or waits
 * and has nothing of it, so it is in nobody's way. waits[] has an entry for each
 * user. The order of uses does not matter.
 */
extern void vrrp_users_decide(const struct vrrp_use *uses, size_t count, struct vrrp_wait *waits,
			      uint32_t users);

/* "number 10 on vlan100 is that of HOLDER" */
extern void vrrp_wait_text(char *buf, size_t size, const struct vrrp_wait *wait,
			   const char *holder);

/*
 * No host can have the first or the last IPv4 address of a subnet as its gateway: they
 * are the network and the broadcast address. A subnet of length 31 or 32 has neither
 * (RFC 3021), IPv6 has none. addr: with the length that it has on the device. True: buf
 * says "10.0.2.255 is the broadcast address of 10.0.2.0/24".
 */
extern bool vrrp_addr_no_gateway(char *buf, size_t size, const struct prefix *addr);

extern int vrrp_model_validate_candidate(const struct nb_config *candidate,
					 const struct nb_config_cbs *changes, char *errmsg,
					 size_t errmsg_len);

extern const struct frr_yang_module_info frr_vrrp_cli_info;

#ifdef __cplusplus
}
#endif

#endif /* _FRR_VRRP_MODEL_H */
