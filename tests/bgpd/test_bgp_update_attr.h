// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The stand-ins of test_bgp_update_attr.c: every next hop is reachable, and
 * what a message tells the state machine is noted, not acted on. The threads
 * of a connection do not run.
 */

#ifndef _FRR_TEST_BGP_UPDATE_ATTR_H
#define _FRR_TEST_BGP_UPDATE_ATTR_H

#include "bgpd/bgpd.h"
#include "bgpd/bgp_fsm.h"
#include "bgpd/bgp_nht.h"
#include "bgpd/bgp_route.h"

extern bool __wrap_bgp_nht_peer_ask(struct peer *asking);
extern struct bgp_path_nht_result __wrap_bgp_path_nht_sync(struct bgp_path_info *pi);
extern int __real_bgp_event_update(struct peer_connection *connection, enum bgp_fsm_events event);
extern int __wrap_bgp_event_update(struct peer_connection *connection, enum bgp_fsm_events event);
extern void __wrap_bgp_writes_off(struct peer_connection *connection);
extern void __wrap_bgp_reads_off(struct peer_connection *connection);
extern void __wrap_bgp_keepalives_off(struct peer_connection *connection);

#endif /* _FRR_TEST_BGP_UPDATE_ATTR_H */
