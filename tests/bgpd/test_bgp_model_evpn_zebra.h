// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The stand-ins of the unit program of a model bridge domain's binding
 * (test_bgp_model_evpn_zebra.c), linked in place of bgpd's connection to
 * zebra (--wrap, tests/bgpd/subdir.am): whether zebra is connected is a
 * flag of the program, the requests of replays, the SYNCs, the peers of
 * the segments and the ends of what zebra was told are recorded, and no message
 * is sent. The time of a held binding is counted and does not last.
 */

#ifndef _FRR_TEST_BGP_MODEL_EVPN_ZEBRA_H
#define _FRR_TEST_BGP_MODEL_EVPN_ZEBRA_H

#include "frrevent.h"
#include "zapi_evpn.h"
#include "zclient.h"

struct bgp;
struct bgp_rd_answer;
struct bgp_rd_want;

extern bool __wrap_bgp_zebra_evpn_connected(void);
extern void __wrap_bgp_zebra_evpn_replay_request(enum zapi_evpn_replay_scope scope,
						 const struct zapi_evpn_name *name, uint32_t id);
extern void __wrap_bgp_zebra_evpn_remote_end(const struct zapi_evpn_name *name);
extern void __real_bgp_evpn_mh_zebra_replay_es(struct bgp *bgp, bool vnis_named);
extern void __wrap_bgp_evpn_mh_zebra_replay_es(struct bgp *bgp, bool vnis_named);
extern enum zclient_send_status __wrap_zclient_send_message(struct zclient *zclient);
extern void __wrap_bgp_zebra_evpn_replay_sync(struct bgp *bgp, uint32_t id);
extern void __real__event_add_timer(const struct xref_eventsched *xref, struct event_loop *loop,
				    void (*func)(struct event *), void *arg, long timer,
				    struct event **t_ptr);
extern void __wrap__event_add_timer(const struct xref_eventsched *xref, struct event_loop *loop,
				    void (*func)(struct event *), void *arg, long timer,
				    struct event **t_ptr);
extern void __real__event_add_timer_msec(const struct xref_eventsched *xref,
					 struct event_loop *loop, void (*func)(struct event *),
					 void *arg, long timer, struct event **t_ptr);
extern void __wrap__event_add_timer_msec(const struct xref_eventsched *xref,
					 struct event_loop *loop, void (*func)(struct event *),
					 void *arg, long timer, struct event **t_ptr);
extern void __real_bgp_rd_assign(const struct bgp_rd_want *wants, struct bgp_rd_answer *answers,
				 unsigned int count, bool router_id_known, uint16_t max);
extern void __wrap_bgp_rd_assign(const struct bgp_rd_want *wants, struct bgp_rd_answer *answers,
				 unsigned int count, bool router_id_known, uint16_t max);

#endif /* _FRR_TEST_BGP_MODEL_EVPN_ZEBRA_H */
