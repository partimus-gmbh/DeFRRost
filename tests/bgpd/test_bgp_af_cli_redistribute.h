// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The stand-ins of test_bgp_af_cli_redistribute.c (see test_bgp_af_cli.h for the frame
 * and for what --wrap does). A stand-in has its two prototypes here,
 * __wrap_NAME and __real_NAME, its option in the list
 * test_bgp_af_cli_wraps_redistribute of tests/bgpd/subdir.am.
 *
 * The functions of bgp_zebra.c that the redistribute commands call, and
 * bgp_redistribute_withdraw() of bgp_route.c, which bgp_zebra.c calls when
 * it takes a registration back. Each stand-in records the call while a
 * command under test runs (probe_note_call_args() and a line of its own in
 * the log of test_bgp_af_cli_redistribute.c) and then lets the function itself run,
 * whose answer it records too. Outside a command the function runs
 * without a record. The calls of the classic handlers come from bgp_vty.c,
 * the calls of the moved ones from bgp_af_cfg.c: the stand-ins see both.
 * What they do not see: a call inside bgp_zebra.c of a function of
 * bgp_zebra.c (bgp_redist_lookup(), bgp_redistribute_unreg(),
 * bgp_redist_del()), and zebra_redistribute_send(), which the program does
 * not reach (bgp_install_info_to_zebra() is false without a connection).
 */

#ifndef _FRR_TEST_BGP_AF_CLI_REDISTRIBUTE_H
#define _FRR_TEST_BGP_AF_CLI_REDISTRIBUTE_H

#include "bgpd/bgpd.h"

struct bgp_redist;
struct route_map;

extern struct bgp_redist *__wrap_bgp_redist_add(struct bgp *bgp, afi_t afi, uint8_t type,
						unsigned short instance);
extern struct bgp_redist *__real_bgp_redist_add(struct bgp *bgp, afi_t afi, uint8_t type,
						unsigned short instance);
extern bool __wrap_bgp_redistribute_rmap_set(struct bgp_redist *red, const char *name,
					     struct route_map *route_map);
extern bool __real_bgp_redistribute_rmap_set(struct bgp_redist *red, const char *name,
					     struct route_map *route_map);
extern bool __wrap_bgp_redistribute_rmap_unset(struct bgp_redist *red);
extern bool __real_bgp_redistribute_rmap_unset(struct bgp_redist *red);
extern bool __wrap_bgp_redistribute_metric_set(struct bgp *bgp, struct bgp_redist *red, afi_t afi,
					       int type, uint32_t metric);
extern bool __real_bgp_redistribute_metric_set(struct bgp *bgp, struct bgp_redist *red, afi_t afi,
					       int type, uint32_t metric);
extern bool __wrap_bgp_redistribute_metric_unset(struct bgp *bgp, struct bgp_redist *red,
						 afi_t afi, int type);
extern bool __real_bgp_redistribute_metric_unset(struct bgp *bgp, struct bgp_redist *red,
						 afi_t afi, int type);
extern int __wrap_bgp_redistribute_set(struct bgp *bgp, afi_t afi, int type,
				       unsigned short instance, bool changed);
extern int __real_bgp_redistribute_set(struct bgp *bgp, afi_t afi, int type,
				       unsigned short instance, bool changed);
extern void __wrap_bgp_redistribute_unset(struct bgp *bgp, afi_t afi, int type,
					  unsigned short instance);
extern void __real_bgp_redistribute_unset(struct bgp *bgp, afi_t afi, int type,
					  unsigned short instance);
extern void __wrap_bgp_redistribute_withdraw(struct bgp *bgp, afi_t afi, int type,
					     unsigned short instance);
extern void __real_bgp_redistribute_withdraw(struct bgp *bgp, afi_t afi, int type,
					     unsigned short instance);

#endif /* _FRR_TEST_BGP_AF_CLI_FD_H */
