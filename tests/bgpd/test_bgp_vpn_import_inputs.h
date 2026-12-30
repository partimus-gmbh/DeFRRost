// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The stand-ins of test_bgp_vpn_import_inputs.c (--wrap=NAME, the list is in
 * tests/bgpd/subdir.am). Each runs as it is but for this:
 * - vpn_leak_to_vrf_update_all() counts the walks of a whole import and
 *   vrf_import_plan() the questions to a target. The program's own walks go
 *   to the real one.
 * - if_get_vrf_loopback() answers for the VRFs of the tenants, which do not
 *   exist: with one device that is up, for RED with one of its own.
 * - bgp_rd_first(), for the VPN table, and bgp_vpn_label_zebra_reconcile(), for
 *   another instance, count while the device of RED changes: both are the first
 *   step of a walk over all routes of a family.
 * - zclient_send_vrf_label() sends nothing: it counts the messages for the
 *   IPv4 label of the default VRF and keeps the last one.
 * - The others, and the whole import, do nothing or answer wrong while the
 *   fault that names them is planted. vpn_leak_map_input_changed() keeps
 *   which input was asked for, so a fault of a walk is that input's alone.
 */

#ifndef _TEST_BGP_VPN_IMPORT_INPUTS_H
#define _TEST_BGP_VPN_IMPORT_INPUTS_H

#include "zclient.h"

#include "bgpd/bgp_mplsvpn.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_vpn_cfg.h"
#include "bgpd/bgp_vpn_label.h"
#include "bgpd/bgp_vrf_import.h"

extern void __wrap_vpn_leak_to_vrf_update_all(struct bgp *to_bgp, struct bgp *from_bgp, afi_t afi);
extern void __wrap_vpn_leak_from_vrf_update_all(struct bgp *to_bgp, struct bgp *from_bgp,
						afi_t afi);
extern void __wrap_vpn_leak_from_vrf_update(struct bgp *to_bgp, struct bgp *from_bgp,
					    struct bgp_path_info *path_vrf);
extern void __wrap_vpn_leak_path_ask_readers(struct bgp_path_info *path_vpn,
					     enum bgp_vpn_map_input input);
extern void __wrap_vpn_leak_to_vrf_update(struct bgp *from_bgp, struct bgp_path_info *path_vpn,
					  struct prefix_rd *prd, struct peer *peer);
extern void __wrap_vpn_leak_rd_changed(afi_t afi, const struct prefix_rd *before,
				       const struct prefix_rd *after);
extern void __wrap_vpn_leak_map_input_changed(enum bgp_vpn_map_input input);
extern bool __wrap_vpn_leak_import_reads(struct bgp *bgp, afi_t afi, enum bgp_vpn_map_input input);
extern bool __wrap_vpn_leak_copy_forwards(struct bgp_path_info *copy);
extern struct peer *__wrap_vpn_leak_policy_peer(const struct bgp_path_info *path_vpn);
extern unsigned int __wrap_vrf_import_plan(enum vrf_import_gate gate, bool in_scope,
					   enum vrf_import_answer answer,
					   const struct vrf_import_have *have, unsigned int n,
					   struct vrf_import_plan_op *ops);
extern struct interface *__wrap_if_get_vrf_loopback(vrf_id_t vrf_id);
extern void __real_vpn_leak_to_vrf_update_all(struct bgp *to_bgp, struct bgp *from_bgp, afi_t afi);
extern void __real_vpn_leak_from_vrf_update_all(struct bgp *to_bgp, struct bgp *from_bgp,
						afi_t afi);
extern void __real_vpn_leak_from_vrf_update(struct bgp *to_bgp, struct bgp *from_bgp,
					    struct bgp_path_info *path_vrf);
extern void __real_vpn_leak_path_ask_readers(struct bgp_path_info *path_vpn,
					     enum bgp_vpn_map_input input);
extern void __real_vpn_leak_to_vrf_update(struct bgp *from_bgp, struct bgp_path_info *path_vpn,
					  struct prefix_rd *prd, struct peer *peer);
extern void __real_vpn_leak_rd_changed(afi_t afi, const struct prefix_rd *before,
				       const struct prefix_rd *after);
extern void __real_vpn_leak_map_input_changed(enum bgp_vpn_map_input input);
extern bool __real_vpn_leak_import_reads(struct bgp *bgp, afi_t afi, enum bgp_vpn_map_input input);
extern bool __real_vpn_leak_copy_forwards(struct bgp_path_info *copy);
extern struct peer *__real_vpn_leak_policy_peer(const struct bgp_path_info *path_vpn);
extern unsigned int __real_vrf_import_plan(enum vrf_import_gate gate, bool in_scope,
					   enum vrf_import_answer answer,
					   const struct vrf_import_have *have, unsigned int n,
					   struct vrf_import_plan_op *ops);
extern struct interface *__real_if_get_vrf_loopback(vrf_id_t vrf_id);
/*
 * The cases bind route-maps to the leak policy by hand, their trees name none:
 * a commit leaves such a map where it is.
 */
extern unsigned int __wrap_bgp_vpn_policy_apply(struct bgp *bgp, afi_t afi,
						const struct bgp_vpn_policy_want *want,
						bool note_missing, struct bgp_cfg_out *out);
extern unsigned int __real_bgp_vpn_policy_apply(struct bgp *bgp, afi_t afi,
						const struct bgp_vpn_policy_want *want,
						bool note_missing, struct bgp_cfg_out *out);
extern struct bgp_table *__wrap_bgp_rd_first(struct bgp_rd_iter *it, struct bgp_table *root);
extern struct bgp_table *__real_bgp_rd_first(struct bgp_rd_iter *it, struct bgp_table *root);
extern struct bgp_table *__wrap_bgp_rd_table_lookup(struct bgp_table *root,
						    const struct prefix_rd *its);
extern struct bgp_table *__real_bgp_rd_table_lookup(struct bgp_table *root,
						    const struct prefix_rd *its);
extern void __wrap_bgp_vpn_label_zebra_reconcile(struct bgp *bgp, afi_t afi);
extern void __real_bgp_vpn_label_zebra_reconcile(struct bgp *bgp, afi_t afi);
extern enum zclient_send_status __wrap_zclient_send_vrf_label(struct zclient *zclient,
							      vrf_id_t vrf_id, afi_t afi,
							      mpls_label_t label,
							      enum lsp_types_t ltype);

#endif /* _TEST_BGP_VPN_IMPORT_INPUTS_H */
