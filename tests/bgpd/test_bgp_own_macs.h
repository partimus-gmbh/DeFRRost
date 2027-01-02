// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The stand-ins of tests/bgpd/test_bgp_own_macs.c, which the linker puts in place of
 * the functions of their names (--wrap, tests/bgpd/subdir.am).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _TEST_BGP_OWN_MACS_H
#define _TEST_BGP_OWN_MACS_H

struct ethaddr;
struct event;
struct event_loop;
struct xref_eventsched;

extern void __wrap_bgp_evpn_self_mac_changed(const struct ethaddr *mac);
extern struct ethaddr *__wrap_bgp_evpn_announced_macs(void);
extern void __wrap__event_add_timer_msec(const struct xref_eventsched *xref, struct event_loop *m,
					 void (*func)(struct event *), void *arg, long t,
					 struct event **ref);
extern void __wrap_event_cancel(struct event **ref);

#endif /* _TEST_BGP_OWN_MACS_H */
