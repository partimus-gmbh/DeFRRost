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
 *   inventory's incarnations;
 * - the plan of the L3 instances' bindings to their tenants' VRFs;
 * - the plan of the L2 instances: which end and which start.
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
#include "zapi_evpn.h"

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
	/* settings (L2): remote VTEPs get no flooded frames, the subnets are announced */
	bool flood_disable;
	bool subnet;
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

/*
 * The binding of the L3 instances to the tenants' VRFs, a comparison of
 * what a set of instances holds with what should be. It takes no event and
 * remembers no action of another run.
 */

/*
 * A VRF by value: its object, which is compared and never read, and its
 * id. No object is no VRF: 0 is the id of the default VRF.
 */
struct zevpn_vrf_ref {
	const void *object;
	uint32_t id;
};

extern bool zevpn_vrf_ref_same(const struct zevpn_vrf_ref *a, const struct zevpn_vrf_ref *b);

/* What zebra knows of the VRF of a name. */
struct zevpn_vrf_facts {
	char name[ZEVPN_INST_NAMSIZ];
	/* no object: there is no VRF of the name */
	struct zevpn_vrf_ref ref;
	bool active;
	/* zebra has its own state of it */
	bool known;
	/* the id index gives this object for its id */
	bool found_by_id;
};

/* Whether an instance may be bound to the VRF: it is there and every fact holds. */
extern bool zevpn_vrf_facts_usable(const struct zevpn_vrf_facts *facts);

/* One L3 instance of the set. */
struct zevpn_l3_elem {
	/* its entry of the applied inventory as of the last run */
	struct zevpn_inst_entry entry;
	/* its binding: the VRF, none for a held instance, and the selection it was made under */
	struct zevpn_vrf_ref vrf;
	struct zevpn_vrf_ref selection;
};

extern bool zevpn_l3_live(const struct zevpn_l3_elem *elem);

/* What a run finds. */
struct zevpn_l3_world {
	/* the applied inventory's L3 entries (n_entries), empty until zebra has started */
	const struct zevpn_inst_entry *entries;
	unsigned int n_entries;
	/* the VRFs of the entries' Linux VRF names (n_vrfs), one per name; a name not there has none */
	const struct zevpn_vrf_facts *vrfs;
	unsigned int n_vrfs;
	/* the EVPN VRF selected and the one the declaration asks for, no object for none */
	struct zevpn_vrf_ref held;
	struct zevpn_vrf_ref asked;
	/* the transport's admin-state is enable */
	bool transport;
};

/* What a run does, in this order, each kind in the order of the keys. */
enum zevpn_l3_action_kind {
	/* the instance lets go of its VRF */
	ZEVPN_L3_LOSS,
	/* the instance, held, ends */
	ZEVPN_L3_RETIRE,
	/* an instance starts, held */
	ZEVPN_L3_MAKE,
	/* the instance is bound to a VRF */
	ZEVPN_L3_GAIN,
};

struct zevpn_l3_action {
	enum zevpn_l3_action_kind kind;
	struct zevpn_inst_key key;
	vni_t vni;
	uint64_t incarnation;
	/* the binding a loss ends and a gain starts, none for the others */
	struct zevpn_vrf_ref vrf;
	struct zevpn_vrf_ref selection;
};

/* What happens to the selection; both: off, then on in the other VRF. */
#define ZEVPN_SELECTION_OFF 0x01
#define ZEVPN_SELECTION_ON  0x02

struct zevpn_l3_plan {
	unsigned int selection; /* ZEVPN_SELECTION_* */
	/* darr */
	struct zevpn_l3_action *actions;
	/* the set after the actions, in the order of the keys (darr) */
	struct zevpn_l3_elem *after;
};

/*
 * The plan from the set (n_set elements, in the order of the keys, as a
 * plan leaves them) to the world. An instance should be bound to the
 * usable VRF of its Linux VRF name under the selection asked for while
 * there is one and the transport is on, else to none.
 * - an element whose incarnation the entries do not have: a loss if it is
 *   bound, a retire;
 * - an entry without an element: a make;
 * - an element bound otherwise than it should be, by the object, the id or
 *   the selection: a loss if it is bound, a gain if it should be bound.
 * Every element after has the values of its entry, with an action or
 * without. The plan's arrays are the caller's: zevpn_l3_plan_free().
 */
extern void zevpn_l3_plan(const struct zevpn_l3_elem *set, unsigned int n_set,
			  const struct zevpn_l3_world *world, struct zevpn_l3_plan *plan);
extern void zevpn_l3_plan_free(struct zevpn_l3_plan *plan);

/*
 * The L2 instances, a comparison of the instances zebra holds with those
 * that should be. It takes no event and remembers no action of another run.
 */

/* What carries a VNI, all VXLAN devices with it counted. */
enum zevpn_l2_carrier_kind {
	ZEVPN_L2_CARRIER_NONE = 0,
	/* one device, which zebra may use */
	ZEVPN_L2_CARRIER_ONE,
	/* one device, which zebra may not use */
	ZEVPN_L2_CARRIER_FOREIGN,
	ZEVPN_L2_CARRIER_SEVERAL,
};

struct zevpn_l2_carrier {
	vni_t vni;
	enum zevpn_l2_carrier_kind kind;
	/* ONE: the device, which the plan compares and never reads */
	const void *device;
};

/* The one with vni of n carriers in the order of their VNIs, NULL if none. */
extern const struct zevpn_l2_carrier *zevpn_l2_carrier_find(const struct zevpn_l2_carrier *carriers,
							    unsigned int n, vni_t vni);

/* One L2 instance of the set. */
struct zevpn_l2_elem {
	struct zevpn_inst_key key;
	vni_t vni;
	/* of its entry, "" for none */
	char tenant[ZEVPN_INST_NAMSIZ];
	/* of its entry when it started */
	uint64_t incarnation;
	/* the number of the selection it started under */
	uint64_t selection;
	const void *device;
};

enum zevpn_l2_run {
	/* the run that takes the selection asked for */
	ZEVPN_L2_RUN_PASS,
	/* the L2 instances alone, all of them or one VNI: the selection held stays */
	ZEVPN_L2_RUN_ALL,
	ZEVPN_L2_RUN_VNI,
};

/* What a run finds. */
struct zevpn_l2_world {
	enum zevpn_l2_run run;
	/* RUN_VNI: no other VNI is looked at */
	vni_t vni;
	/* the applied inventory (n_entries), its L3 entries are passed over */
	const struct zevpn_inst_entry *entries;
	unsigned int n_entries;
	/* in the order of the VNIs, a VNI once (n_carriers); a VNI not there has none */
	const struct zevpn_l2_carrier *carriers;
	unsigned int n_carriers;
	/* the EVPN VRF selected and the one the declaration asks for, no object for none */
	struct zevpn_vrf_ref held;
	struct zevpn_vrf_ref asked;
	/* the number of the selection held, not 0 where there is one */
	uint64_t held_number;
	/* the transport's admin-state is enable */
	bool transport;
	/* zebra ends: no selection counts */
	bool ending;
};

/* The elements that end, then those that start, each in the order of the VNIs (darr). */
struct zevpn_l2_plan {
	struct zevpn_l2_elem *ends;
	/* selection 0: the one asked for, which has no number yet */
	struct zevpn_l2_elem *starts;
};

/*
 * The plan from the set (n_set elements, in the order of the VNIs, a VNI
 * once) to the world. The run says which selection counts, no caller does.
 * An instance should be there for an entry whose VNI has one device zebra
 * may use, while a selection counts and the transport is on.
 * - an element that should not be there ends, and one whose incarnation,
 *   selection or device is another one;
 * - what should be there and is not after the ends starts.
 * Of two entries with one VNI (a commit refuses them) the first in the
 * order of the keys has it. The plan's arrays are the caller's:
 * zevpn_l2_plan_free().
 */
extern void zevpn_l2_plan(const struct zevpn_l2_elem *set, unsigned int n_set,
			  const struct zevpn_l2_world *world, struct zevpn_l2_plan *plan);
extern void zevpn_l2_plan_free(struct zevpn_l2_plan *plan);

/*
 * The VLAN of a VNI on the VXLAN device that carries the VNI. Two facts of
 * it are kept with the VNI of the device, by nothing else: whether the
 * kernel blocks the VLAN, and whether the device's reference on it is given
 * back. A VNI that starts, and one that gets another VLAN, has neither.
 */

/* What the kernel tells of the VLAN */
enum zevpn_vlan_told {
	/* its state on the device's port */
	ZEVPN_VLAN_TOLD_FORWARDING,
	ZEVPN_VLAN_TOLD_BLOCKING,
	/* disabled, listening or learning */
	ZEVPN_VLAN_TOLD_OTHER,
	/* the VLAN of the VNI: the one it has, or another one */
	ZEVPN_VLAN_TOLD_SAME,
	ZEVPN_VLAN_TOLD_ANOTHER,
};

/*
 * Whether the VLAN is blocked after the kernel's message. A VLAN no message
 * told of forwards: that is the kernel's default for a VLAN that joins a
 * port, and zebra reads the states of those that are there when it starts.
 * Only blocking blocks, only forwarding ends it.
 */
extern bool zevpn_vlan_blocked(bool blocked, enum zevpn_vlan_told told);

/*
 * The device counts once for its VLAN, from the VLAN's start to its end.
 * An instance of the VNI may give that reference back meanwhile (GIVE: an
 * L2 instance whose port goes down, an L3 instance on a single VXLAN device
 * that ends), and one that comes takes it again (TAKE).
 */
enum zevpn_vlan_ref_event {
	ZEVPN_VLAN_REF_GIVE,
	ZEVPN_VLAN_REF_TAKE,
};

struct zevpn_vlan_ref_answer {
	/* the reference is given back after the event */
	bool given_back;
	/* the VLAN's record is to be told: of the release at GIVE, of the reference at TAKE */
	bool tell;
};

/*
 * other_holds: the VLAN names another VNI, which counts every reference it
 * is told of. A VLAN that names this VNI or none is told of a reference that
 * was not given back too: it counts none twice, and one that lost its name
 * (the device joined the bridge late) gets it.
 */
extern struct zevpn_vlan_ref_answer
zevpn_vlan_ref_step(bool given_back, enum zevpn_vlan_ref_event event, bool other_holds);

/*
 * The life of an instance that a message of bgpd is for: the incarnation of
 * entry, the inventory's of the VNI in name, if name is the name of entry. 0
 * if it is not in one part, or entry is NULL: the message is for an instance
 * that ended, or for one of a commit that zebra has not applied yet.
 */
extern uint64_t zevpn_msg_entry(const struct zevpn_inst_entry *entry,
				const struct zapi_evpn_name *name);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_INST_H */
