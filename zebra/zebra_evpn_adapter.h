// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The realization seam of zebra's EVPN instances: one interface between
 * the instances (an L2 instance of a bridge domain, an L3 instance of a
 * VRF) and the adapter that realizes them on devices.
 *
 * Each instance holds one binding from its allocation to its free. The
 * binding holds every device the instance is realized on. It has no key
 * and no lookup: it records its instance, and every live binding sits on
 * one list the adapter walks.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_EVPN_ADAPTER_H
#define _ZEBRA_EVPN_ADAPTER_H

#include <stdbool.h>
#include <stdint.h>

#include "lib/ipaddr.h"
#include "lib/prefix.h"
#include "lib/vlan.h"
#include "lib/vxlan.h"

#include "zebra/zebra_dplane.h"
/* enum zevpn_inst_kind */
#include "zebra/zebra_evpn_inst.h"

#ifdef __cplusplus
extern "C" {
#endif

struct interface;
struct zebra_evpn;
struct zebra_l3vni;
struct zevpn_binding;

/*
 * The binding of an instance being allocated: the instance holds it until
 * zevpn_binding_end() right before its free, nobody else frees it.
 */
extern struct zevpn_binding *zevpn_binding_start_l2(struct zebra_evpn *zevpn);
extern struct zevpn_binding *zevpn_binding_start_l3(struct zebra_l3vni *zl3vni);
extern void zevpn_binding_end(struct zevpn_binding **binding);

/*
 * The last call of zebra's EVPN end: every binding still live ends, the
 * requester classes end with no callback, later requests are refused and
 * later results dropped.
 */
extern void zevpn_adapter_terminate(void);

/*
 * Tagged dataplane requests. A requester class registers once, at start,
 * with the function its results go to: the class number, 0 when the table
 * is full or zebra ends (the requester then has no class). Each request
 * gets an id of its class, never 0, and its one result goes to result
 * with that id, after the result loop's translation and before scripting
 * and today's dispatch. result may publish again. It must not keep the
 * context.
 */
typedef void (*zevpn_req_result_fn)(uint32_t id, struct zebra_dplane_ctx *ctx, void *arg);

extern uint8_t zevpn_req_register(zevpn_req_result_fn result, void *arg);

/*
 * A MAC install or delete of class cls (dplane_tagged_mac_ctx() for the
 * arguments): its id, 0 when it was refused, in which case nothing was
 * published and no result comes.
 */
extern uint32_t zevpn_req_mac(uint8_t cls, enum dplane_op_e op, uint32_t update_flags,
			      const struct interface *ifp, const struct interface *br_ifp,
			      vlanid_t vid, const struct ethaddr *mac, vni_t vni,
			      const struct ipaddr *vtep_ip, bool sticky, uint32_t nhg_id);

/* The requester lost interest in id: its result is counted and dropped */
extern void zevpn_req_forget(uint8_t cls, uint32_t id);

/*
 * The result loop's routing point: true when ctx carries a class, which
 * then went to its registration or was counted and dropped. The context
 * stays the caller's.
 */
extern bool zevpn_req_route(struct zebra_dplane_ctx *ctx);

/* Results of cls counted and dropped (cls 0: of no registered class) */
extern uint64_t zevpn_req_discarded(uint8_t cls);
/* Ids of cls still owed a result */
extern uint32_t zevpn_req_held(uint8_t cls);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_ADAPTER_H */
