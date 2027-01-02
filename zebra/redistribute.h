// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Redistribution Handler
 * Copyright (C) 1999 Kunihiro Ishiguro
 */

#ifndef _ZEBRA_REDISTRIBUTE_H
#define _ZEBRA_REDISTRIBUTE_H

#include "table.h"
#include "vty.h"
#include "vrf.h"

#include "zebra/zserv.h"
#include "zebra/rib.h"
#include "zebra/zebra_redist_step.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ZAPI command handlers */
extern void zebra_redistribute_add(ZAPI_HANDLER_ARGS);
extern void zebra_redistribute_delete(ZAPI_HANDLER_ARGS);
extern void zebra_redistribute_default_add(ZAPI_HANDLER_ARGS);
extern void zebra_redistribute_default_delete(ZAPI_HANDLER_ARGS);
/*
 * Every client's registrations of redistribution made for vrf_id end with
 * the VRF: a client registers again when the VRF is back, under its new ID.
 */
extern void zebra_redistribute_vrf_forget(vrf_id_t vrf_id);
/*
 * A table gets or loses its owner (a VRF whose own table it is): withdraw
 * before the change, announce after it. A route's redistribution is decided
 * by the owner of its table, these two take the routes from the
 * registrations that had them and give them to the ones that take them now.
 */
extern void zebra_redistribute_table_withdraw(struct route_table *table);
extern void zebra_redistribute_table_announce(struct route_table *table);
/* ----------------- */

/*
 * What the clients have been told of a prefix is kept at its rib_dest_t
 * (struct zebra_redist_told) and changed here alone. Each look at the routes of
 * rn and each answer of the kernel comes here. fib is the entry that has the
 * place in the FIB, NULL for none.
 */
extern void zebra_redistribute_route(const struct route_node *rn, enum zebra_redist_event event,
				     const struct route_entry *fib);

/* Whether a route of rn is of the kind that the clients have been told of */
extern bool zebra_redistribute_is_as_told(const struct route_node *rn, int type, uint16_t instance,
					  vrf_id_t vrf_id);

extern void zebra_interface_state_update(struct interface *ifp);
extern void zebra_interface_down_update(struct interface *ifp);

extern void zebra_interface_add_update(struct interface *ifp);
extern void zebra_interface_delete_update(struct interface *ifp);

extern void zebra_interface_address_add_update(struct interface *ifp,
					       struct connected *c);
extern void zebra_interface_address_delete_update(struct interface *ifp,
						  struct connected *c);
extern void zebra_interface_parameters_update(struct interface *ifp);

/* policies is the text of the binding (zebra_policy_bind.h), NULL for none. */
extern int zebra_import_table(afi_t afi, safi_t safi, vrf_id_t vrf_id, uint32_t table_id,
			      uint32_t distance, const char *policies, bool add);

extern int zebra_add_import_table_entry(struct zebra_vrf *zvrf, safi_t safi, struct route_node *rn,
					struct route_entry *re);
extern int zebra_del_import_table_entry(struct zebra_vrf *zvrf, safi_t safi, struct route_node *rn,
					struct route_entry *re);
/* Does the VRF import the table? One of the same number can be another VRF's import. */
extern bool zebra_vrf_imports_table(const struct zebra_vrf *zvrf, afi_t afi, safi_t safi,
				    uint32_t table_id);
/* The VRF goes, and its imports with it. */
extern void zebra_import_table_vrf_delete(struct zebra_vrf *zvrf);

/* The imported routes of the VRF whose policies wait go through them again. */
extern void zebra_import_table_policies_update(struct zebra_vrf *zvrf);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_REDISTRIBUTE_H */
