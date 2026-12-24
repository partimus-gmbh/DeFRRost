// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The stand-ins of the unit program of what a changed EVPN route does to its
 * copies (test_bgp_evpn_import_changes.c), linked in place of the functions
 * they name (--wrap, tests/bgpd/subdir.am). They record the call.
 */

#ifndef _FRR_TEST_BGP_EVPN_IMPORT_CHANGES_H
#define _FRR_TEST_BGP_EVPN_IMPORT_CHANGES_H

#include "prefix.h"
#include "lib/zclient.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"

extern int __wrap_bgp_find_or_add_nexthop(struct bgp *bgp_route, struct bgp *bgp_nexthop, afi_t a,
					  safi_t safi, struct bgp_path_info *p, struct peer *peer,
					  int connected, const struct prefix *orig_prefix,
					  struct bgp_path_info *source_bpi);
extern enum zclient_send_status __wrap_zclient_send_message(struct zclient *zclient);
extern void __real_bgp_path_info_mark_for_delete(struct bgp_dest *dest, struct bgp_path_info *pi);
extern void __wrap_bgp_path_info_mark_for_delete(struct bgp_dest *dest, struct bgp_path_info *pi);
extern void __real_vpn_leak_from_vrf_withdraw(struct bgp *to_bgp, struct bgp *from_bgp,
					      struct bgp_path_info *path_vrf);
extern void __wrap_vpn_leak_from_vrf_withdraw(struct bgp *to_bgp, struct bgp *from_bgp,
					      struct bgp_path_info *path_vrf);
extern struct bgp_table *__real_bgp_rd_first(struct bgp_rd_iter *it, struct bgp_table *root);
extern struct bgp_table *__wrap_bgp_rd_first(struct bgp_rd_iter *it, struct bgp_table *root);
extern void __wrap_bgp_gr_waits_ask(struct bgp *bgp);

#endif /* _FRR_TEST_BGP_EVPN_IMPORT_CHANGES_H */
