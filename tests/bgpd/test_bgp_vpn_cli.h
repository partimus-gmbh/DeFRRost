// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The stand-ins of the call probe of the VPN area (test_bgp_vpn_cli.c).
 * Each is linked in place of the function of its name (--wrap=NAME, the
 * list is in tests/bgpd/subdir.am): while a command under test runs it
 * tells the frame its call (probe_note_call_args()), and it NEVER runs the
 * function itself, also not outside a command. So no route is leaked or
 * withdrawn in this program, no SID or label is asked for, and the
 * fixture's commands change the configuration and nothing more.
 *
 * What each stand-in hands the frame: the instance (bgp) and the
 * arguments a0, a1, a2 of the log, see probe_logged().
 *   vpn_leak_to_vrf_withdraw_all(to, afi)        bgp to,  a0 afi
 *   vpn_leak_to_vrf_update_all(to, from, afi)    bgp to,  a0 from, a1 afi
 *   vpn_leak_from_vrf_withdraw_all(to, from, afi) bgp from, a0 to, a1 afi
 *   vpn_leak_from_vrf_update_all(to, from, afi)  bgp from, a0 to, a1 afi
 *   vpn_leak_no_retain(to, from, afi)            bgp to,  a0 from, a1 afi
 *   vpn_leak_zebra_vrf_label_update(bgp, afi)    bgp,     a0 afi
 *   vpn_leak_zebra_vrf_sid_update(bgp, afi)      bgp,     a0 afi
 *   vpn_leak_zebra_vrf_sid_withdraw(bgp, afi)    bgp,     a0 afi
 *   ensure_vrf_tovpn_sid(vpn, vrf, afi)          bgp vrf, a0 vpn, a1 afi
 *   delete_vrf_tovpn_sid(vpn, vrf, afi)          bgp vrf, a0 vpn, a1 afi
 *   vrf_import_from_vrf(to, from, name, afi, safi)   bgp to, a0 from, a1 afi,
 *   vrf_unimport_from_vrf(to, from, name, afi, safi) a2 safi, and the program
 *                                                     keeps a copy of name
 * The hook bgp_snmp_init_stats gets a function of the program too: bgp,
 * no arguments. The frame's peer_clear_soft(): bgp of the peer, a0 the
 * peer, a1 afi, a2 safi, a3 the type of the clear.
 *
 * Not seen: a call of a function that has no stand-in (the label range
 * that vpn_leak_to_vpn_active() may ask zebra for, the hooks that the
 * moved commands do not call), and anything inside bgp_mplsvpn.c.
 */

#ifndef _FRR_TEST_BGP_VPN_CLI_H
#define _FRR_TEST_BGP_VPN_CLI_H

#include "bgpd/bgpd.h"

extern void __wrap_vpn_leak_to_vrf_withdraw_all(struct bgp *to_bgp, afi_t afi);
extern void __wrap_vpn_leak_to_vrf_update_all(struct bgp *to_bgp, struct bgp *from_bgp, afi_t afi);
extern void __wrap_vpn_leak_from_vrf_withdraw_all(struct bgp *to_bgp, struct bgp *from_bgp,
						  afi_t afi);
extern void __wrap_vpn_leak_from_vrf_update_all(struct bgp *to_bgp, struct bgp *from_bgp,
						afi_t afi);
extern void __wrap_vpn_leak_no_retain(struct bgp *to_bgp, struct bgp *vpn_from, afi_t afi);
extern void __wrap_vpn_leak_zebra_vrf_label_update(struct bgp *bgp, afi_t afi);
extern void __wrap_vpn_leak_zebra_vrf_sid_update(struct bgp *bgp, afi_t afi);
extern void __wrap_vpn_leak_zebra_vrf_sid_withdraw(struct bgp *bgp, afi_t afi);
extern void __wrap_ensure_vrf_tovpn_sid(struct bgp *vpn, struct bgp *vrf, afi_t afi);
extern void __wrap_delete_vrf_tovpn_sid(struct bgp *vpn, struct bgp *vrf, afi_t afi);
extern void __wrap_vrf_import_from_vrf(struct bgp *to_bgp, struct bgp *from_bgp,
				       const char *import_name, afi_t afi, safi_t safi);
extern void __wrap_vrf_unimport_from_vrf(struct bgp *to_bgp, struct bgp *from_bgp,
					 const char *import_name, afi_t afi, safi_t safi);

#endif /* _FRR_TEST_BGP_VPN_CLI_H */
