// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * zebra's EVPN instances as the configuration declares them, as
 * transitions without I/O:
 * - an entry of the inventory: one declared instance, keyed by its kind,
 *   its domain and its entry, with its fixed values (the VNI and the
 *   tenant), its realization value (the Linux VRF) and its incarnation;
 * - the step of one instance: its state, an event, the actions the event
 *   asks for;
 * - the plan of a commit: the actions that take the inventory of the last
 *   commit to the inventory of this one, and the numbering of the new
 *   inventory's incarnations.
 *
 * Every state, event and action holds its values by copy: none points into
 * the tree, an inventory or a result of another step.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_EVPN_INST_H
#define _ZEBRA_EVPN_INST_H

#include <stdbool.h>
#include <stdint.h>

/* vni_t */
#include "vxlan.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * A name of the configuration and its end: the names of domains, vpls
 * entries and vrf entries have 1 to 64 characters, and a Linux VRF is the
 * name of its vrf entry where linux-vrf is unset. No name is cut, so two
 * keys never become one. "" is no name.
 */
#define ZEVPN_INST_NAMSIZ 65

enum zevpn_inst_kind {
	/* an entry of a vpls's list domain with evpn/vni */
	ZEVPN_INST_L2,
	/* an entry of a vrf entry's l3vpn/domain with evpn/l3vni */
	ZEVPN_INST_L3,
};

/*
 * The key of an instance: a vpls and a vrf entry may share a name, their
 * instances are of two kinds.
 */
struct zevpn_inst_key {
	enum zevpn_inst_kind kind;
	/* the domain the instance is in */
	char domain[ZEVPN_INST_NAMSIZ];
	/* the vpls (L2) or the vrf entry (L3) */
	char entry[ZEVPN_INST_NAMSIZ];
};

/* An entry of the inventory, one declared instance. */
struct zevpn_inst_entry {
	struct zevpn_inst_key key;
	/* fixed: the VNI (L2) or the L3VNI (L3) */
	vni_t vni;
	/* fixed: the vrf entry the vpls names, "" for none and always for L3 */
	char tenant[ZEVPN_INST_NAMSIZ];
	/* realization: the tenant's Linux VRF (L2), the vrf entry's (L3) */
	char linux_vrf[ZEVPN_INST_NAMSIZ];
	/* changes exactly when a fixed value changes or the key is new, 0 until numbered */
	uint64_t incarnation;
};

/* The order of keys: by kind, then domain, then entry. */
extern int zevpn_inst_key_cmp(const struct zevpn_inst_key *a, const struct zevpn_inst_key *b);

/*
 * The binding of a declared instance to its devices: bound, or lost for
 * one of two reasons. A change between the two reasons changes nothing
 * else. An instance is made with its binding lost for the first reason.
 */
enum zevpn_inst_binding {
	ZEVPN_BIND_LOST_R1 = 0,
	ZEVPN_BIND_LOST_R2,
	ZEVPN_BIND_OK,
};

/*
 * The state of one key: its domain on or off, and the key absent or
 * declared with its fixed values and its binding. An absent key holds no
 * VNI, no tenant and the binding a make starts with: a zeroed state is
 * absent in a domain that is off.
 */
struct zevpn_inst_state {
	bool domain_on;
	bool declared;
	vni_t vni;
	char tenant[ZEVPN_INST_NAMSIZ];
	enum zevpn_inst_binding binding;
};

/* Whether the key is live: declared and bound in a domain that is on. */
extern bool zevpn_inst_live(const struct zevpn_inst_state *state);

enum zevpn_inst_event_kind {
	/* the commit declares the key with vni and tenant */
	ZEVPN_EV_DECLARE,
	/* the commit no longer declares the key */
	ZEVPN_EV_UNDECLARE,
	/* the domain went on or off */
	ZEVPN_EV_DOMAIN,
	/* the binding is now binding */
	ZEVPN_EV_BIND,
	/* the Linux VRF of the key changed, its fixed values did not */
	ZEVPN_EV_REALIZE,
	/* the client asks for everything again */
	ZEVPN_EV_REPLAY,
};

struct zevpn_inst_event {
	enum zevpn_inst_event_kind kind;
	/* DECLARE */
	vni_t vni;
	char tenant[ZEVPN_INST_NAMSIZ];
	/* DOMAIN */
	bool on;
	/* BIND */
	enum zevpn_inst_binding binding;
};

/* Actions of a step, in the order the caller runs them. */
#define ZEVPN_ACT_WITHDRAW 0x01 /* the client forgets the instance */
#define ZEVPN_ACT_RETIRE   0x02 /* the instance ends */
#define ZEVPN_ACT_MAKE	   0x04 /* an instance of the declared values starts */
#define ZEVPN_ACT_REBIND   0x08 /* the instance looks at its devices again */
#define ZEVPN_ACT_ANNOUNCE 0x10 /* the client learns the instance */

struct zevpn_inst_step {
	struct zevpn_inst_state state;
	unsigned int actions; /* ZEVPN_ACT_* */
};

/*
 * The state after event in state, and the actions it asks for. A declare
 * of other fixed values (the VNI, the tenant or both) ends the instance
 * and makes another, once. Whether the tenant asks for that is the
 * bridge domain's tenant step's answer (zebra_bd_tenant.h), of which only
 * its retire and its make are taken: an L3 key has no tenant. A change of
 * liveness announces or withdraws, a replay announces a live key. On an
 * absent key only a declare acts, a domain event changes only the domain.
 */
extern struct zevpn_inst_step zevpn_inst_step(const struct zevpn_inst_state *state,
					      const struct zevpn_inst_event *event);

/*
 * What a key of the last commit's inventory has beyond its declaration:
 * its domain and its binding.
 */
struct zevpn_inst_realized {
	bool domain_on;
	enum zevpn_inst_binding binding;
};

/* One action of a commit's plan, with the values it is for. */
struct zevpn_inst_action {
	/* one ZEVPN_ACT_* */
	unsigned int kind;
	struct zevpn_inst_key key;
	/* a withdraw and a retire: the old values, a make and a rebind: the new */
	vni_t vni;
	char tenant[ZEVPN_INST_NAMSIZ];
	char linux_vrf[ZEVPN_INST_NAMSIZ];
};

/*
 * The plan from the inventory before (n_before entries) to after (n_after):
 * per key the events of the difference only (a declare for a new key or
 * other fixed values, an undeclare for a key gone, a realize for a key
 * with the same fixed values and another Linux VRF), each run through
 * zevpn_inst_step() from the key's state. realized[i] is what before[i]
 * has beyond its declaration, NULL for every key unbound in a domain that
 * is off. The plan raises no domain, bind or replay event, so it never
 * announces. Appended to *actions (darr): every withdraw and retire, then
 * every make and rebind, each phase in the order of the keys. Keys are
 * unique in each inventory, as the tree's list keys are.
 */
extern void zevpn_commit_plan(const struct zevpn_inst_entry *before, unsigned int n_before,
			      const struct zevpn_inst_realized *realized,
			      const struct zevpn_inst_entry *after, unsigned int n_after,
			      struct zevpn_inst_action **actions);

/*
 * The incarnations of after (n_after entries) from the plan's actions
 * (n_actions) from before: each key a make is for takes the next value of
 * *counter, in the order of the actions, every other key its value in
 * before (a key before does not have is always made). *counter only grows.
 * before and after are two inventories that share no storage. *counter is
 * not 0 (0 marks an entry not numbered yet) and stays below UINT64_MAX at
 * every make: the function is not defined once the counter reaches it.
 */
extern void zevpn_inventory_number(const struct zevpn_inst_entry *before, unsigned int n_before,
				   struct zevpn_inst_entry *after, unsigned int n_after,
				   const struct zevpn_inst_action *actions, unsigned int n_actions,
				   uint64_t *counter);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_INST_H */
