// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The stand-ins of test_bgp_evpn_handover_records.c, linked with --wrap: the
 * first routes of the neighbors are in, and the own routes are counted on their
 * way to the neighbors.
 */

#ifndef _FRR_TEST_BGP_EVPN_HANDOVER_RECORDS_H
#define _FRR_TEST_BGP_EVPN_HANDOVER_RECORDS_H

#include "lib/evpn_handover.h"
#include "lib/frrevent.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_evpn_df.h"
#include "bgpd/bgp_evpn_first_routes.h"
#include "bgpd/bgp_nht.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"

extern int __real_clock_gettime(clockid_t clock, struct timespec *ts);
extern int __wrap_clock_gettime(clockid_t clock, struct timespec *ts);
extern void __real__event_add_timer_msec(const struct xref_eventsched *xref,
					 struct event_loop *loop, void (*func)(struct event *event),
					 void *arg, long ms, struct event **ref);
extern void __wrap__event_add_timer_msec(const struct xref_eventsched *xref,
					 struct event_loop *loop, void (*func)(struct event *event),
					 void *arg, long ms, struct event **ref);
extern enum evpn_ho_use __real_bgp_evpn_df_es_use(const struct bgp_evpn_es *es,
						  const struct bgp_evpn_es_evi *es_evi);
extern enum evpn_ho_use __wrap_bgp_evpn_df_es_use(const struct bgp_evpn_es *es,
						  const struct bgp_evpn_es_evi *es_evi);
extern enum evpn_first_routes __wrap_bgp_evpn_first_routes(enum bgp_evpn_absent wait);
extern bool __wrap_bgp_evpn_lease_may_open(bool is_open);
extern bool __wrap_bgp_nht_peer_ask(struct peer *asking);
extern struct bgp_path_nht_result __wrap_bgp_path_nht_sync(struct bgp_path_info *pi);
extern void __real_bgp_process(struct bgp *bgp, struct bgp_dest *dest, struct bgp_path_info *pi,
			       afi_t afi, safi_t safi);
extern void __wrap_bgp_process(struct bgp *bgp, struct bgp_dest *dest, struct bgp_path_info *pi,
			       afi_t afi, safi_t safi);

#endif /* _FRR_TEST_BGP_EVPN_HANDOVER_RECORDS_H */
