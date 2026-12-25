// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Which instance of EVPN has a VLAN of a bridge: the lists of those that claim
 * it, and the time that goes by while several do.
 *
 * A bridge that filters has a place for each VLAN, in the record of that
 * (struct zebra_evpn_access_bd). One that does not filter is one place, in the
 * bridge's own part of the interface. The rounds of zevpn_look_due() alone
 * decide who has a place (zevpn_vlan_step()). A look only reads it.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_EVPN_CLAIM_H
#define _ZEBRA_EVPN_CLAIM_H

#include <zebra.h>

#include "lib/if.h"
#include "lib/json.h"
#include "lib/typesafe.h"
#include "lib/vlan.h"

#include "zebra/zebra_evpn_inst.h"
#include "zebra/zebra_evpn_vlan.h"

#ifdef __cplusplus
extern "C" {
#endif

struct vty;
struct zevpn_binding;
struct zevpn_vlan;

PREDECL_RBTREE_UNIQ(zevpn_claims);
PREDECL_DLIST(zevpn_vlans);
PREDECL_DLIST(zevpn_vlan_times);

#define ZEVPN_VLAN_KINDS 2

struct zevpn_vlan_kind {
	struct zevpn_vlan *vlan;
	/* the bindings that claim it, by VNI */
	struct zevpn_claims_head claims;
	struct zevpn_vlan_hold state;
	/* two or more claim it and none has it, which the log has */
	bool unserved;
	/* while the holder is not alone, in the order in which that began */
	struct zevpn_vlan_times_item time_item;
};

struct zevpn_vlan {
	/* NULL: it is no place now */
	struct interface *br_if;
	/* 0: the bridge without filtering */
	vlanid_t vid;
	struct zevpn_vlan_kind kinds[ZEVPN_VLAN_KINDS];
	/* a claim came or went, or the time is over: the next round has a step for it */
	struct zevpn_vlans_item changed_item;
};

/*
 * zevpn_vlan_start(): a place with no claims.
 * zevpn_vlan_end(): the storage is about to go, or to be another place. Nobody
 * claims it any more: zevpn_interface_ends() was in front.
 * zevpn_vlan_idle(): nobody claims it and nothing is to come.
 * zevpn_vlan_at(): that of a VLAN, or of a bridge without filtering (0), NULL if
 * there is none.
 */
extern void zevpn_vlan_start(struct zevpn_vlan *vlan, struct interface *br_if, vlanid_t vid);
extern void zevpn_vlan_end(struct zevpn_vlan *vlan);
extern bool zevpn_vlan_idle(const struct zevpn_vlan *vlan);
/* How many claim it, of both kinds */
extern unsigned int zevpn_vlan_count(const struct zevpn_vlan *vlan);
extern struct zevpn_vlan *zevpn_vlan_at(const struct interface *br_if, vlanid_t vid);

/* The instance claims this place and no other one, NULL: none. The one writer of the lists. */
extern void zevpn_vlan_claim(struct zevpn_binding *binding, struct zevpn_vlan *vlan);
/* Who has each place where something changed. The old holder and the new one are marked. */
extern void zevpn_vlans_step(void);
/* zebra ends: no time runs any more */
extern void zevpn_vlans_stop(void);

/* Those of the kind that claim it, by VNI: the first one, and the one behind binding */
extern const struct zevpn_binding *zevpn_vlan_first(const struct zevpn_vlan *vlan,
						    enum zevpn_inst_kind kind);
extern const struct zevpn_binding *zevpn_vlan_next(const struct zevpn_binding *binding);
/* The instance of the kind that has the place, NULL: none */
extern const struct zevpn_binding *zevpn_vlan_holder(const struct zevpn_vlan *vlan,
						     enum zevpn_inst_kind kind);
/* Others claim the place of the instance too, and it does not have it */
extern bool zevpn_vlan_taken(const struct zevpn_binding *binding);

/*
 * zevpn_vlan_claims_show(): the others of its kind that claim the place of an
 * instance, nothing without one. Of the one that has it also for how long.
 * zevpn_vlan_vnis_show(): who claims a place, of a bridge without filtering
 * (0) those whose VLAN is vid. How many, neither vty nor json is needed.
 */
extern void zevpn_vlan_claims_show(const struct zevpn_binding *binding, struct vty *vty,
				   json_object *json);
extern unsigned int zevpn_vlan_vnis_show(const struct zevpn_vlan *vlan, vlanid_t vid,
					 struct vty *vty, json_object *json);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_CLAIM_H */
