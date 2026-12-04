// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The call probe of the neighbor and peer-group commands: its fixture, its
 * stand-ins, and the frame that the case files of the groups of commands
 * use (test_bgp_neighbor_cli_<group>.c). The generic half of the frame
 * (the cases, the sessions, the log of the calls, and the stand-ins of
 * event_cancel(), peer_clear_soft() and bgp_zebra_send_capabilities()) is
 * test_bgp_cli_probe.h, which this header includes.
 *
 * The fixture, made by its commands, never deleted or made anew by a case:
 * - the default instance, AS 65001, with the external neighbor 192.0.2.2
 *   (AS 65002), the internal neighbor 192.0.2.4 (AS 65001), the peer-group
 *   PG (AS 65003) with its member 192.0.2.3, the neighbor on the interface
 *   r1-eth0 (remote-as external), which has no interface in the program,
 *   and the listen range 192.0.2.128/25 of PG;
 * - a dynamic neighbor, 192.0.2.130, member of PG behind 192.0.2.3. It is
 *   made in process without a connection: peer_lookup_dynamic_neighbor(),
 *   the function that the acceptance of a connection calls with the
 *   remote address (bgp_network.c), finds the listen range and creates the
 *   neighbor through peer_create_bind_dynamic_neighbor(). No socket is
 *   involved in either.
 * - the instance of VRF RED, AS 65001, with the neighbor 192.0.2.6
 *   (AS 65002).
 * No neighbor ever had a session: their state is Idle. A case that needs
 * another state sets it and puts it back. A case leaves the fixture as it
 * found it, the flags, fields and reset causes it changed included.
 *
 * The stand-ins of this file, while a command under test runs: each
 * records the call in the frame's log (probe_logged()) with the instance
 * of the call and the arguments named below, and counts it. Outside of a
 * command the function itself runs.
 * - bgp_capability_send(connection, afi, safi, code, action), bgp_packet.c:
 *   recorded, nothing sent.
 * - bgp_zebra_initiate_radv(bgp, peer) and bgp_zebra_terminate_radv(bgp,
 *   peer), bgp_zebra.c: recorded (the argument is the peer), nothing sent.
 * - peer_notify_config_change(connection), bgpd.c: recorded, answers what
 *   probe_notification_answers() chose (false at the start: no session
 *   was notified).
 * - peer_notify_unconfig(connection), bgpd.c: recorded, nothing sent.
 * - bgp_session_reset(peer), bgpd.c: recorded, no event queued.
 * - bgp_notify_send(connection, code, subcode) and
 *   bgp_notify_send_with_data(connection, code, subcode, data, datalen),
 *   bgp_packet.c: recorded, nothing sent (a session of the fixture has no
 *   socket).
 * - _event_add_event(xref, loop, func, arg, val, tref), lib/event.c, the
 *   function behind event_add_event() and BGP_EVENT_ADD(): recorded with a
 *   record of its own (probe_event_add(): func, arg, val), and then the
 *   event is queued for real. The log keeps its first five arguments. The
 *   instance of the call is the one of the connection when func is
 *   bgp_event(), else NULL. Nothing runs the queue: a queued event never
 *   happens in this program.
 *
 * What the stand-ins see, by the object the call comes from. The linker
 * option --wrap replaces only a reference to a function that is defined
 * in another object file. A call inside bgpd.c of a function of bgpd.c
 * (peer_notify_config_change(), peer_notify_unconfig(),
 * bgp_session_reset(), peer_clear_soft()) is NOT seen by its stand-in; a
 * call of these from bgp_vty.c, bgp_fsm.c, bgp_neighbor_cfg.c or another
 * file is. What such a call does next is seen where it leaves bgpd.c:
 * bgp_notify_send() for a session in OpenSent, OpenConfirm or
 * Established, and the BGP_Stop event of a session reset
 * (_event_add_event() with bgp_event()).
 *
 * The reach of four functions of bgpd.c, from reading them at 81dd16e0ed
 * (named by the function, not counted per command):
 * - peer_flag_modify() (peer_flag_set(), peer_flag_unset()) for the
 *   extended next-hop flag: bgp_zebra_initiate_radv() or
 *   bgp_zebra_terminate_radv() for a peer and for each member of a group
 *   whose flag changes (not for a member on an interface). For a flag
 *   whose action is a reset, peer_flag_modify_action() for the peer or for
 *   each member whose flag changes:
 *   - shutdown set: peer_nsf_stop() when the peer waits for graceful
 *     restart, event_cancel() of the restart timer of the maximum prefix
 *     when it is scheduled, then bgp_notify_send_with_data() (a shutdown
 *     message) or bgp_notify_send() for a session in OpenSent,
 *     OpenConfirm or Established, else bgp_session_reset();
 *   - shutdown removed: the BGP_Stop event (BGP_EVENT_ADD);
 *   - extended next-hop while both sides have the dynamic capability:
 *     nothing but the reset cause;
 *   - every other flag: peer_notify_config_change(), and when it answers
 *     false bgp_session_reset(). bgp_session_reset() deletes a doppelganger
 *     that is no configured neighbor (peer_delete()) and queues the
 *     BGP_Stop event.
 * - peer_create(): the peer, bgp_peer_gr_flags_update(), and
 *   bgp_zebra_send_capabilities() when what zebra was told about graceful
 *   restart differs from what the peers of the instance say. Then
 *   peer_defaults_apply(): the flags of the instance's defaults, the
 *   shutdown of bgp default shutdown (no action), and the address
 *   families by peer_activate(), whose first one calls bgp_timer_set()
 *   when the neighbor becomes active (event_cancel() of its timers, timers
 *   that are added are not seen).
 * - peer_delete(): event_cancel() many times (bgp_stop() stops every timer
 *   of the connection, bgp_timer_set() for the state Deleted), with a
 *   session bgp_ls_withdraw_bgp_link() when the instance distributes
 *   BGP-LS, bgp_peer_remove_bfd_config() for a peer with BFD,
 *   bgp_peer_damp_disable() per address family with dampening,
 *   bgp_md5_unset() for a configured neighbor with a password. None of
 *   the frame's notifications and resets is called by peer_delete()
 *   itself.
 * - peer_group_bind(): of an existing neighbor, peer_group2peer_config_copy()
 *   (bgp_md5_set(), the BFD of the group, peer_ttl_update()), the address
 *   families, peer_notify_config_change() and, when it answers false,
 *   bgp_session_reset() (both inside bgpd.c, see above), and
 *   bgp_peer_bfd_update_source() when BFD is configured and the TTL or
 *   multihop changed; of a new neighbor, peer_create() (above), the copy,
 *   the address families and bgp_timer_set() when it is active.
 *   peer_ttl_update() and peer_ttl_apply() were not followed further.
 *
 * Not seen here: a call of a function without a stand-in (timers that are
 * added, event_cancel_event_ready(), the BFD and BGP-LS calls, which are
 * the groups' own), what the replaced functions do when they run, and a
 * call inside bgpd.c of a function of bgpd.c.
 */

#ifndef _FRR_TEST_BGP_NEIGHBOR_CLI_H
#define _FRR_TEST_BGP_NEIGHBOR_CLI_H

#include "frrevent.h"

#include "bgpd/bgpd.h"

#include "tests/bgpd/test_bgp_cli_probe.h"

extern void __wrap_bgp_capability_send(struct peer_connection *connection, afi_t afi, safi_t safi,
				       int capability_code, int action);
extern void __real_bgp_capability_send(struct peer_connection *connection, afi_t afi, safi_t safi,
				       int capability_code, int action);
extern void __wrap_bgp_zebra_initiate_radv(struct bgp *bgp, struct peer *peer);
extern void __real_bgp_zebra_initiate_radv(struct bgp *bgp, struct peer *peer);
extern void __wrap_bgp_zebra_terminate_radv(struct bgp *bgp, struct peer *peer);
extern void __real_bgp_zebra_terminate_radv(struct bgp *bgp, struct peer *peer);
extern bool __wrap_peer_notify_config_change(struct peer_connection *connection);
extern bool __real_peer_notify_config_change(struct peer_connection *connection);
extern void __wrap_peer_notify_unconfig(struct peer_connection *connection);
extern void __real_peer_notify_unconfig(struct peer_connection *connection);
extern void __wrap_bgp_session_reset(struct peer *peer);
extern void __real_bgp_session_reset(struct peer *peer);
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

/* The neighbors of the fixture. */
enum probe_neighbor {
	/* 192.0.2.2, AS 65002 */
	PROBE_EBGP,
	/* 192.0.2.4, AS 65001 */
	PROBE_IBGP,
	/* 192.0.2.3, member of PG */
	PROBE_MEMBER,
	/* r1-eth0, remote-as external, no interface */
	PROBE_INTERFACE,
	/* 192.0.2.130, made by the listen range of PG */
	PROBE_DYNAMIC,
	/* 192.0.2.6 in VRF RED */
	PROBE_RED,
	PROBE_NEIGHBORS,
};
extern struct peer *probe_neighbor(enum probe_neighbor which);
/* The peer-group PG of the default instance (its conf is group->conf). */
extern struct peer_group *probe_group(void);

/* The calls of the stand-ins of this file during the last command. */
extern int probe_capability_sends(void);
extern int probe_radv_initiations(void);
extern int probe_radv_terminations(void);
extern int probe_notifications(void);
extern int probe_unconfig_notifications(void);
extern int probe_session_resets(void);
extern int probe_notify_sends(void);
extern int probe_event_adds(void);
/*
 * What every peer_notify_config_change() answers from now on (true: a
 * session was notified). A case that sets it sets it back to false.
 */
extern void probe_notification_answers(bool notified);
/* The events of the last command, in their order (NULL beyond them). */
struct probe_event_add {
	void (*func)(struct event *event);
	void *arg;
	int val;
};
extern const struct probe_event_add *probe_event_add(int i);

/* The cases of the groups of commands, each in a file of its own. */
extern void neighbor_cli_cases_flags(struct bgp *bgp, struct bgp *red);
extern void neighbor_cli_cases_transport(struct bgp *bgp, struct bgp *red);
extern void neighbor_cli_cases_lifecycle(struct bgp *bgp, struct bgp *red);
extern void neighbor_cli_cases_graceful(struct bgp *bgp, struct bgp *red);

#endif /* _FRR_TEST_BGP_NEIGHBOR_CLI_H */
