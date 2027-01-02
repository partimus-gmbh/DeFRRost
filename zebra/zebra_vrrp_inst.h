// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * zebra's record of a VRRP instance of a redundancy-mode vrrp set: the
 * binding it sent vrrpd last and the state vrrpd reported of it. The
 * decisions which binding is new to vrrpd, which report counts and what
 * becomes of a record no set has are pure functions on the record.
 *
 * A record is of one key (struct zapi_svc_vrrp_key): bridge domain, tenant,
 * set and family. A bridge domain that names another tenant is another
 * bridge domain: its sets find other records, with other generations.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_VRRP_INST_H
#define _ZEBRA_VRRP_INST_H

#include "typesafe.h"
#include "zclient.h"

#ifdef __cplusplus
extern "C" {
#endif

PREDECL_RBTREE_UNIQ(zsvc_vrrp_insts);

struct zsvc_vrrp_inst {
	struct zsvc_vrrp_insts_item item; /* in zebra's records, by key */
	struct zapi_svc_vrrp_key key;
	bool sent;			   /* binding was sent to the vrrpd client */
	struct zapi_svc_vrrp_binding bind; /* the binding as of the last pass */
	bool reported;			   /* vrrpd reported a state */
	struct zapi_svc_vrrp_state state;
	bool seen; /* a vrrp set had it in the pass that runs */
	/* a device of its binding went: bound anew in the next pass, no report counts */
	bool stale;
};

/*
 * A pass computed b for inst (b->generation unused). True when vrrpd has
 * to learn it: inst then holds b with the next generation of *generation,
 * and no report of an earlier binding counts any longer. A binding of
 * another key than inst's is always new. When only the devices held differ
 * the generation and the report stay: the instance runs on what it ran on.
 */
extern bool zsvc_vrrp_inst_bind(struct zsvc_vrrp_inst *inst, const struct zapi_svc_vrrp_binding *b,
				uint32_t *generation);

/*
 * vrrpd reports st, inst is the record of st's key (NULL: none). True when
 * st is of the binding inst holds: inst takes it as the instance's state.
 */
extern bool zsvc_vrrp_inst_report(struct zsvc_vrrp_inst *inst,
				  const struct zapi_svc_vrrp_state *st);

/*
 * The state vrrpd reported of the binding now, which is what zebra binds
 * the instance to by the present configuration and devices (generation and
 * held unused). NULL while no report counts for it: a commit or a device
 * can ask for another binding before a pass makes it, the last report is
 * of the old one then. inst is the record of now's key (NULL: none).
 */
extern const struct zapi_svc_vrrp_state *
zsvc_vrrp_inst_state(const struct zsvc_vrrp_inst *inst, const struct zapi_svc_vrrp_binding *now);

enum zsvc_vrrp_sweep {
	ZSVC_VRRP_KEEP,	  /* a set had it in the pass */
	ZSVC_VRRP_GO,	  /* no set has it, vrrpd knows no binding and no device of it */
	ZSVC_VRRP_UNBIND, /* no set has it: send inst's binding, now unbound, then free it */
};

/*
 * After a pass: what becomes of inst. KEEP clears its mark for the next
 * pass. UNBIND gives its binding the next generation of *generation.
 */
extern enum zsvc_vrrp_sweep zsvc_vrrp_inst_sweep(struct zsvc_vrrp_inst *inst, uint32_t *generation);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_VRRP_INST_H */
