// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The stand-ins of test_bgp_vpn_leak.c (--wrap=NAME, the list
 * is in tests/bgpd/subdir.am). While a case records (probe_running()):
 * - the leak functions of the whole table (vpn_leak_*_all(),
 *   vpn_leak_no_retain()), the zebra messages of the VRF label and SID and
 *   the SID functions record as in test_bgp_vpn_policy.h and never run;
 * - vpn_leak_from_vrf_update() records (bgp the source instance, a0 the
 *   path) and does not run, unless a leak hold is open: then it runs, so
 *   the hold records what it records;
 * - vpn_leak_to_vrf_update() records (bgp the instance of the VPN table, a0
 *   the path) and vpn_leak_to_vrf_withdraw() records (a0 the path); neither
 *   runs;
 * - bgp_peer_in_replay() records (bgp of the peer, a0 the peer, a1 afi, a2
 *   safi, a3 refill, a4 the sessions held) and answers
 *   BGP_IN_REPLAY_NONE.
 * Outside a case each of the last three runs as it is, and so do the import
 * walks (vpn_leak_to_vrf_withdraw_all(), vpn_leak_to_vrf_update_all()) and
 * the export walks where the program has switched them on.
 * bgp_zebra_request_label_range() grants the range: the model exports to
 * the VPN only with a label. if_get_vrf_loopback() answers for a VRF id
 * of a case with that VRF's device, up, unless the case took the devices
 * away; for any other id it runs as it is. bgp_lp_get() keeps the callback
 * of the last request for RED's IPv4 export label, then runs as it is: a
 * case grants that label by calling it. While a case watches the
 * extended communities, ecommunity_free() keeps what it is given until the
 * watch ends, and bgp_attr_flush() counts an attribute whose extended
 * community it kept, drops that pointer and runs; outside a watch both
 * run as they are. bgp_vpn_export_plan() counts the passes of the export
 * (each pass plans once) and runs, bgp_path_attr_set() counts the writes of
 * an attribute of a path in a table and runs. bgp_path_info_mark_for_delete()
 * and bgp_path_info_restore() count what happens to the imports of a path a case watches, and run. bgp_copy_reap()
 * records the state in which the reap finds the path a case watches, and
 * runs. bgp_vpn_leak_unimport() and vpn_leak_rd_changed() run, then count
 * the imports of the instance whose end a case watches, after the first a
 * policy is written into it. vpn_leak_to_vrf_withdraw() is swallowed and
 * counted where a case says so.
 */

#ifndef _FRR_TEST_BGP_VPN_LEAK_H
#define _FRR_TEST_BGP_VPN_LEAK_H

#include "northbound.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_path.h"
#include "bgpd/bgp_vpn_cfg.h"
#include "bgpd/bgp_vpn_export.h"

extern void __wrap_vpn_leak_to_vrf_withdraw_all(struct bgp *to_bgp, afi_t afi);
extern void __real_vpn_leak_to_vrf_withdraw_all(struct bgp *to_bgp, afi_t afi);
extern void __wrap_vpn_leak_to_vrf_update_all(struct bgp *to_bgp, struct bgp *from_bgp, afi_t afi);
extern void __real_vpn_leak_to_vrf_update_all(struct bgp *to_bgp, struct bgp *from_bgp, afi_t afi);
extern void __wrap_vpn_leak_from_vrf_withdraw_all(struct bgp *to_bgp, struct bgp *from_bgp,
						  afi_t afi);
extern void __wrap_vpn_leak_from_vrf_update_all(struct bgp *to_bgp, struct bgp *from_bgp,
						afi_t afi);
extern void __real_vpn_leak_from_vrf_withdraw_all(struct bgp *to_bgp, struct bgp *from_bgp,
						  afi_t afi);
extern void __real_vpn_leak_from_vrf_update_all(struct bgp *to_bgp, struct bgp *from_bgp,
						afi_t afi);
extern void __wrap_vpn_leak_no_retain(struct bgp *to_bgp, struct bgp *vpn_from, afi_t afi);
extern void __wrap_vpn_leak_zebra_vrf_label_update(struct bgp *bgp, afi_t afi);
extern void __wrap_vpn_leak_zebra_vrf_sid_update(struct bgp *bgp, afi_t afi);
extern void __wrap_vpn_leak_zebra_vrf_sid_withdraw(struct bgp *bgp, afi_t afi);
extern void __wrap_ensure_vrf_tovpn_sid(struct bgp *vpn, struct bgp *vrf, afi_t afi);
extern void __wrap_delete_vrf_tovpn_sid(struct bgp *vpn, struct bgp *vrf, afi_t afi);
extern struct interface *__wrap_if_get_vrf_loopback(vrf_id_t vrf_id);
extern int __wrap_bgp_zebra_num_connects(void);
extern struct interface *__real_if_get_vrf_loopback(vrf_id_t vrf_id);
extern bool __wrap_bgp_zebra_request_label_range(uint32_t base, uint32_t chunk_size,
						 bool label_auto);
extern enum bgp_in_replay __wrap_bgp_peer_in_replay(struct peer *peer, afi_t afi, safi_t safi,
						    bool refill);
extern enum bgp_in_replay __real_bgp_peer_in_replay(struct peer *peer, afi_t afi, safi_t safi,
						    bool refill);
extern void __wrap_vpn_leak_from_vrf_update(struct bgp *to_bgp, struct bgp *from_bgp,
					    struct bgp_path_info *path_vrf);
extern void __real_vpn_leak_from_vrf_update(struct bgp *to_bgp, struct bgp *from_bgp,
					    struct bgp_path_info *path_vrf);
extern void __wrap_vpn_leak_to_vrf_update(struct bgp *from_bgp, struct bgp_path_info *path_vpn,
					  struct prefix_rd *prd, struct peer *peer);
extern void __real_vpn_leak_to_vrf_update(struct bgp *from_bgp, struct bgp_path_info *path_vpn,
					  struct prefix_rd *prd, struct peer *peer);
extern void __wrap_bgp_lp_get(int type, void *labelid,
			      int (*cbfunc)(mpls_label_t label, void *labelid, bool allocated));
extern void __real_bgp_lp_get(int type, void *labelid,
			      int (*cbfunc)(mpls_label_t label, void *labelid, bool allocated));
extern void __wrap_vpn_leak_to_vrf_withdraw(struct bgp_path_info *path_vpn);
extern void __real_vpn_leak_to_vrf_withdraw(struct bgp_path_info *path_vpn);
extern void __wrap_ecommunity_free(struct ecommunity **ecom);
extern void __real_ecommunity_free(struct ecommunity **ecom);
extern void __wrap_bgp_attr_flush(struct attr *attr);
extern void __real_bgp_attr_flush(struct attr *attr);

extern unsigned int __wrap_bgp_vpn_export_plan(const struct bgp_vpn_export_outcome *outcome,
					       const struct bgp_vpn_export_have *have,
					       unsigned int n, struct bgp_vpn_export_op *ops);
extern unsigned int __real_bgp_vpn_export_plan(const struct bgp_vpn_export_outcome *outcome,
					       const struct bgp_vpn_export_have *have,
					       unsigned int n, struct bgp_vpn_export_op *ops);
extern void __wrap_bgp_path_attr_set(struct bgp_dest *dest, struct bgp_path_info *pi,
				     struct attr *attr, unsigned int how);
extern void __real_bgp_path_attr_set(struct bgp_dest *dest, struct bgp_path_info *pi,
				     struct attr *attr, unsigned int how);
extern void __wrap_bgp_path_info_mark_for_delete(struct bgp_dest *dest, struct bgp_path_info *pi);
extern void __real_bgp_path_info_mark_for_delete(struct bgp_dest *dest, struct bgp_path_info *pi);
extern void __wrap_bgp_path_info_restore(struct bgp_dest *dest, struct bgp_path_info *pi);
extern void __real_bgp_path_info_restore(struct bgp_dest *dest, struct bgp_path_info *pi);
extern void __wrap_bgp_copy_reap(struct bgp_dest *dest, struct bgp_path_info *pi);
extern void __real_bgp_copy_reap(struct bgp_dest *dest, struct bgp_path_info *pi);
extern void __wrap_bgp_vpn_leak_unimport(struct bgp *bgp);
extern void __real_bgp_vpn_leak_unimport(struct bgp *bgp);
extern void __wrap_bgp_path_info_unsorted(struct bgp_dest *dest, struct bgp_path_info *pi);
extern void __real_bgp_path_info_unsorted(struct bgp_dest *dest, struct bgp_path_info *pi);
extern void __wrap_bgp_path_info_add_with_caller(const char *name, struct bgp_dest *dest,
						 struct bgp_path_info *pi);
extern void __real_bgp_path_info_add_with_caller(const char *name, struct bgp_dest *dest,
						 struct bgp_path_info *pi);
extern struct bgp_path_info *__wrap_bgp_path_info_lock(struct bgp_path_info *path);
extern struct bgp_path_info *__real_bgp_path_info_lock(struct bgp_path_info *path);
extern void __wrap_vpn_leak_rd_changed(afi_t afi, const struct prefix_rd *old_rd,
				       const struct prefix_rd *new_rd);
extern void __real_vpn_leak_rd_changed(afi_t afi, const struct prefix_rd *old_rd,
				       const struct prefix_rd *new_rd);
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
/* asked once for each tree the program commits */
extern int __wrap_bgp_model_instance_rules(const struct nb_config *candidate,
					   const struct nb_config_cbs *changes, char *errmsg,
					   size_t errmsg_len);
extern int __real_bgp_model_instance_rules(const struct nb_config *candidate,
					   const struct nb_config_cbs *changes, char *errmsg,
					   size_t errmsg_len);

#endif /* _FRR_TEST_BGP_VPN_LEAK_H */
