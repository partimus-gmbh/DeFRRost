// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The stand-ins of test_bgp_session_hold (linker option --wrap=NAME, which
 * sends every call of NAME from another object file to __wrap_NAME and
 * gives the function itself the name __real_NAME).
 */

#ifndef _FRR_TEST_BGP_SESSION_HOLD_H
#define _FRR_TEST_BGP_SESSION_HOLD_H

#include "frrevent.h"
#include "bgpd/bgpd.h"

extern void __wrap_bgp_notify_send(struct peer_connection *connection, uint8_t code,
				   uint8_t sub_code);
extern void __real_bgp_notify_send(struct peer_connection *connection, uint8_t code,
				   uint8_t sub_code);
extern void __wrap_bgp_notify_send_with_data(struct peer_connection *connection, uint8_t code,
					     uint8_t sub_code, uint8_t *data, size_t datalen);
extern void __real_bgp_notify_send_with_data(struct peer_connection *connection, uint8_t code,
					     uint8_t sub_code, uint8_t *data, size_t datalen);
extern void __wrap__event_add_event(const struct xref_eventsched *xref, struct event_loop *m,
				    void (*func)(struct event *), void *arg, int val,
				    struct event **t_ptr);
extern void __real__event_add_event(const struct xref_eventsched *xref, struct event_loop *m,
				    void (*func)(struct event *), void *arg, int val,
				    struct event **t_ptr);
extern void __wrap_bgp_capability_send(struct peer_connection *connection, afi_t afi, safi_t safi,
				       int capability_code, int action);
extern void __real_bgp_capability_send(struct peer_connection *connection, afi_t afi, safi_t safi,
				       int capability_code, int action);
extern void __wrap_bgp_route_refresh_send(struct peer_connection *connection, afi_t afi,
					  safi_t safi, uint8_t orf_type, uint8_t when_to_refresh,
					  int remove, uint8_t subtype);
extern void __real_bgp_route_refresh_send(struct peer_connection *connection, afi_t afi,
					  safi_t safi, uint8_t orf_type, uint8_t when_to_refresh,
					  int remove, uint8_t subtype);
extern void __wrap_update_group_adjust_peer(struct peer_af *paf);
extern void __real_update_group_adjust_peer(struct peer_af *paf);
extern void __wrap_bgp_announce_route(struct peer *peer, afi_t afi, safi_t safi, bool force);
extern void __real_bgp_announce_route(struct peer *peer, afi_t afi, safi_t safi, bool force);
extern void __wrap_bgp_announce_route_all(struct peer *peer);
extern void __real_bgp_announce_route_all(struct peer *peer);
extern void __wrap_bgp_writes_on(struct peer_connection *connection);
extern void __real_bgp_writes_on(struct peer_connection *connection);

#endif /* _FRR_TEST_BGP_SESSION_HOLD_H */
