// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_TEST_BGP_NHT_SEARCH_H
#define _FRR_TEST_BGP_NHT_SEARCH_H

/*
 * What stands in for the zebra connection and the event loop
 * (test_bgp_nht_search.c): zclient_send_rnh_id() keeps zebra's questions,
 * the events of a connection and the request of the neighbor go into one queue
 * the search empties one by one, every other event is dropped, a dial succeeds later or fails at once, an
 * established connection has no address of its own socket, no socket has a hop
 * limit, and bgp_fsm_nht_update() records what a connection is told and runs.
 */
extern enum zclient_send_status __wrap_zclient_send_rnh_id(struct zclient *zclient, int command,
							   const struct prefix *p, safi_t safi,
							   bool connected, bool resolve_via_default,
							   vrf_id_t vrf_id, uint64_t id);
extern int __wrap_bgp_zebra_num_connects(void);
extern enum connect_result __wrap_bgp_connect(struct peer_connection *connection);
extern int __wrap_bgp_getsockname(struct peer_connection *connection);
extern int __wrap_bgp_set_socket_ttl(struct peer_connection *connection);
extern void __wrap__event_add_event(const struct xref_eventsched *xref, struct event_loop *master,
				    void (*fn)(struct event *event), void *arg, int val,
				    struct event **ref);
extern void __wrap__event_add_read_write(const struct xref_eventsched *xref,
					 struct event_loop *master, void (*fn)(struct event *event),
					 void *arg, int fd, struct event **ref);
extern void __wrap_event_cancel(struct event **event);
extern void __wrap_event_cancel_event_ready(struct event_loop *master, void *arg);
extern void __real_event_cancel_async(struct event_loop *master, struct event **event, void *arg);
extern void __wrap_event_cancel_async(struct event_loop *master, struct event **event, void *arg);
extern void __wrap_bgp_fsm_nht_update(struct peer_connection *connection, struct peer *peer,
				      bool has_valid_nexthops, bool was_up);

/* what the linker keeps of the functions wrapped */
extern void __real__event_add_event(const struct xref_eventsched *xref, struct event_loop *master,
				    void (*fn)(struct event *event), void *arg, int val,
				    struct event **ref);
extern void __real__event_add_read_write(const struct xref_eventsched *xref,
					 struct event_loop *master, void (*fn)(struct event *event),
					 void *arg, int fd, struct event **ref);
extern void __real_event_cancel(struct event **event);
extern void __real_event_cancel_event_ready(struct event_loop *master, void *arg);
extern void __real_bgp_fsm_nht_update(struct peer_connection *connection, struct peer *peer,
				      bool has_valid_nexthops, bool was_up);

#endif /* _FRR_TEST_BGP_NHT_SEARCH_H */
