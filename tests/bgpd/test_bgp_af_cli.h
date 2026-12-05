// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The call probe of the commands of the address-family nodes: its
 * fixture, its stand-ins, and the frame that the case files of the groups of commands
 * use (test_bgp_af_cli_<group>.c). The generic half of the frame (the
 * cases, the sessions, the log of the calls, and the stand-ins of
 * event_cancel(), peer_clear_soft() and bgp_zebra_send_capabilities()) is
 * test_bgp_cli_probe.h, which this header includes. The program is a
 * program of its own: the neighbor probe (test_bgp_neighbor_cli) and its
 * fixture are not changed by it.
 *
 * The fixture, made by its commands, never deleted or made anew by a case:
 * - the default instance, AS 65001, with the external neighbor 192.0.2.2
 *   (AS 65002), the internal neighbor 192.0.2.4 (AS 65001), the peer-group
 *   PG (AS 65003) with its member 192.0.2.3, the neighbor on the interface
 *   r1-eth0 (remote-as external), which has no interface in the program,
 *   and the listen range 192.0.2.128/25 of PG, as in the neighbor probe;
 * - a dynamic neighbor, 192.0.2.130, member of PG behind 192.0.2.3, made
 *   in process without a connection as in the neighbor probe
 *   (peer_lookup_dynamic_neighbor()). It takes its address families from
 *   PG when it is made, after the activations below;
 * - for labeled-unicast the external neighbor 192.0.2.5 (AS 65005) and the
 *   peer-group PGL (AS 65005) without a member. A neighbor cannot be
 *   active in unicast and labeled-unicast of one afi
 *   (BGP_ERR_PEER_SAFI_CONFLICT, bgpd.c peer_activate_af() and
 *   peer_activate()), and `bgp default ipv4-unicast` is on in every
 *   profile (bgp_create() sets default_af[AFI_IP][SAFI_UNICAST], no
 *   FRR_CFG_DEFAULT decides it), so both are made active in IPv4 unicast
 *   by `remote-as` and `peer-group` and are taken out of it with
 *   `no neighbor ... activate` first;
 * - the instance of VRF RED, AS 65001, with the neighbor 192.0.2.6
 *   (AS 65002).
 *
 * The activations (af_probe_family_of() names the nodes):
 * - 192.0.2.2, 192.0.2.4, PG (so 192.0.2.3 and 192.0.2.130) and r1-eth0:
 *   IPv4 and IPv6 unicast, multicast, vpn, flowspec and unreachability,
 *   and l2vpn evpn. Not labeled-unicast, not link-state.
 * - 192.0.2.5 and PGL: IPv4 and IPv6 labeled-unicast only.
 * - 192.0.2.6 in RED: IPv4 and IPv6 unicast and multicast. RED's entry of
 *   vpn, labeled-unicast, flowspec and unreachability is refused
 *   ("Only Unicast/Multicast/EVPN SAFIs supported in non-core
 *   instances."). Its entry of l2vpn evpn and of link-state is accepted,
 *   nobody is activated there.
 * - Link-state in no instance: the program has no connection to zebra, so
 *   the activation's registration with the link-state database fails
 *   (bgp_ls_register() -> ls_register() -> zclient_send_message() on a
 *   socket of -1). The activation stands and the command succeeds: the
 *   registration is tried again at the next connection to zebra
 *   (bgp_ls_registration_update()). A case file that probes the activation in
 *   link-state wraps ls_register() and zclient_opaque_request_notify() in
 *   its own list: bgp_ls_register() is called inside bgp_ls.c and a
 *   stand-in of it would not see the call.
 * - Flowspec works here: its activation queues the timer of the table
 *   manager (bgp_zebra_init_tm_connect(), a timer of event_add_timer(),
 *   not seen by _event_add_event()) and nothing runs it. That timer and the
 *   instance it remembers are of the process: the first activation of
 *   flowspec in any instance queues it, every later one finds it queued
 *   and does nothing.
 * No neighbor ever had a session: their state is Idle. A case that needs
 * another state sets it and puts it back. A case leaves the fixture as it
 * found it, the flags, fields and reset causes it changed included.
 *
 * The stand-ins of this file, while a command under test runs: each
 * records the call in the frame's log (probe_logged()) with the instance
 * of the call and the arguments named below, and counts it. Outside of a
 * command the function itself runs.
 * - bgp_capability_send(connection, afi, safi, code, action), bgp_packet.c:
 *   recorded, nothing sent. Instance: the one of the connection's peer.
 * - update_group_adjust_peer(paf), bgp_updgrp.c: recorded, nothing done.
 *   paf can be NULL (peer_on_policy_change() passes peer_af_find() of a
 *   family the neighbor is not active in); the instance is then NULL.
 * - bgp_announce_route(peer, afi, safi, force), bgp_route.c: recorded,
 *   nothing announced.
 * - bgp_notify_send(connection, code, subcode), bgp_packet.c: recorded,
 *   nothing sent.
 * - bgp_route_refresh_send(connection, afi, safi, orf_type,
 *   when_to_refresh, remove, subtype), bgp_packet.c: recorded with a record
 *   of its own (af_probe_route_refresh()), the log keeps its first five
 *   arguments. Nothing sent.
 * - _event_add_event(xref, loop, func, arg, val, tref), lib/event.c:
 *   recorded with a record of its own (af_probe_event_add(): func, arg,
 *   val), and then the event is queued for real. The log keeps its first
 *   five arguments. The instance is the one of the connection when func is
 *   bgp_event(), else NULL. Nothing runs the queue.
 *
 * What the stand-ins see, by the object the call comes from. The linker
 * option --wrap replaces only a reference to a function that is defined
 * in another object file. A call inside bgpd.c of a function of bgpd.c
 * (peer_notify_config_change(), peer_change_action(), peer_clear_soft(),
 * peer_on_policy_change(), bgp_recalculate_afi_safi_bestpaths()) is NOT
 * seen; what it calls in another file is. A call inside bgp_route.c of
 * bgp_announce_route() and one inside bgp_updgrp.c of
 * update_group_adjust_peer() (update_group_adjust_peer_afs()) are not
 * seen either. So a handler in bgp_route.c that calls a function of
 * bgp_route.c shows no call of its stand-in before its body moves to
 * bgp_af_cfg.c, and one after: such a stand-in cannot pin that call over
 * the move, the reader does.
 *
 * The reach of five functions of bgpd.c, from reading them at 75d667fa9e
 * (named by the function, not counted per command):
 * - peer_af_flag_modify() (peer_af_flag_set(), peer_af_flag_unset()):
 *   peer_sort() first (it writes peer->sort), then its refusals (an
 *   unknown flag, route-reflector-client of a neighbor that is not
 *   internal, remove-private-AS and as-override of an internal one), the
 *   flags of the peer, and for a neighbor (not a group's conf) whose
 *   session is Established: for the removal of soft-reconfiguration
 *   bgp_clear_adj_in() (bgp_route.c) unless bgp_adj_in_needed() says
 *   another consumer needs the Adj-RIB-In, else peer_set_last_reset() for
 *   four flags and peer_change_action() with the flag's type of change.
 *   For a group the same for each member whose flag changes and whose
 *   session is Established. Nothing for a session that is not
 *   Established.
 * - peer_change_action(): nothing for a group's conf or a session that is
 *   not Established. A reset: peer_delete() of a doppelganger that is no
 *   configured neighbor, then peer_notify_config_change(), seen as
 *   bgp_notify_send(CEASE, CONFIG_CHANGE). A reset inbound:
 *   bgp_route_refresh_send() when the peer can refresh
 *   (PEER_CAP_REFRESH_RCV), else as a reset. A change of the best path in
 *   a VPN family: the paths of the peer are checked and processed again
 *   (bgp_update_check_valid_flags(), bgp_process(), bgp_route.c). A reset
 *   outbound or a change of the best path: update_group_adjust_peer() and
 *   bgp_announce_route(force true).
 * - peer_on_policy_change(): outbound, update_group_adjust_peer() ALWAYS
 *   (also without a session, also with a NULL paf), then
 *   bgp_announce_route(force false) for an Established session. Inbound,
 *   for an Established session only: bgp_soft_reconfig_in() (bgp_route.c),
 *   and when it answers false and the peer can refresh, peer_clear_soft()
 *   inside bgpd.c, seen by what it calls (bgp_route_refresh_send()).
 * - peer_activate(): nothing when the peer or group is active in the family
 *   already. For a group: the conflict of unicast and labeled-unicast is
 *   refused on the group, then its afc is written and each member is
 *   activated, their results OR-ed into the result. For a neighbor
 *   (peer_activate_af()): the same conflict refused, peer_af_create(),
 *   afc written, the group's configuration copied in
 *   (peer_group2peer_config_copy_af(), which calls
 *   bgp_addpath_type_changed() (bgp_addpath.c) when the member has no
 *   addpath type), then bgp_timer_set() (bgp_fsm.c) when the neighbor
 *   became active by it; else for an Established session with the dynamic
 *   capability bgp_capability_send() (MP, and ENHE when it is advertised)
 *   and, when the peer had sent the family, update_group_adjust_peer() and
 *   bgp_announce_route(force false); else peer_set_last_reset() and
 *   peer_notify_config_change() (an Idle session: nothing more), and the
 *   same for a doppelganger. Behind the members: the first activation of
 *   labeled-unicast or vpn in the instance allocates labels and calls
 *   bgp_recalculate_afi_safi_bestpaths() (bgpd.c, not seen); flowspec
 *   calls bgp_zebra_init_tm_connect() (bgp_zebra.c); link-state calls
 *   bgp_ls_registration_update() (bgp_ls.c), which, when not registered
 *   yet, calls bgp_ls_register() in the same file; its failure leaves the
 *   activation and its success code (in an instance without link-state,
 *   not the default one, peer_activate() returns -1 after the activation).
 * - peer_deactivate(): nothing when not active. For a group its afc is
 *   cleared and each member deactivated; for a neighbor afc is cleared
 *   BEFORE peer_af_delete() can fail. peer_af_delete():
 *   bgp_soft_reconfig_table_task_cancel(), bgp_stop_announce_route_timer()
 *   (bgp_route.c), event_cancel() of the stale path timer and of the
 *   long-lived stale timer (both seen, the frame's stand-in),
 *   update_subgroup_remove_peer() (bgp_updgrp.c). Then for an Established
 *   session with the dynamic capability bgp_capability_send() and
 *   bgp_clear_route() (bgp_route.c), else peer_notify_config_change().
 *   Behind: the last labeled-unicast or vpn peer frees the labels
 *   (bgp_recalculate_afi_safi_bestpaths()); the last link-state peer
 *   bgp_ls_withdraw_ted() (bgp_ls_ted.c) and bgp_ls_unregister() (bgp_ls.c).
 *
 * Not seen here: a call of a function without a stand-in (the case files wrap
 * theirs in their own lists), what the replaced functions do when they
 * run, a call inside bgpd.c of a function of bgpd.c, and timers added by
 * event_add_timer().
 */

#ifndef _FRR_TEST_BGP_AF_CLI_H
#define _FRR_TEST_BGP_AF_CLI_H

#include "frrevent.h"

#include "bgpd/bgpd.h"

#include "tests/bgpd/test_bgp_cli_probe.h"

struct peer_af;

extern void __wrap_bgp_capability_send(struct peer_connection *connection, afi_t afi, safi_t safi,
				       int capability_code, int action);
extern void __real_bgp_capability_send(struct peer_connection *connection, afi_t afi, safi_t safi,
				       int capability_code, int action);
extern void __wrap_update_group_adjust_peer(struct peer_af *paf);
extern void __real_update_group_adjust_peer(struct peer_af *paf);
extern void __wrap_bgp_announce_route(struct peer *peer, afi_t afi, safi_t safi, bool force);
extern void __real_bgp_announce_route(struct peer *peer, afi_t afi, safi_t safi, bool force);
extern void __wrap_bgp_notify_send(struct peer_connection *connection, uint8_t code,
				   uint8_t sub_code);
extern void __real_bgp_notify_send(struct peer_connection *connection, uint8_t code,
				   uint8_t sub_code);
extern void __wrap_bgp_route_refresh_send(struct peer_connection *connection, afi_t afi,
					  safi_t safi, uint8_t orf_type, uint8_t when_to_refresh,
					  int remove, uint8_t subtype);
extern void __real_bgp_route_refresh_send(struct peer_connection *connection, afi_t afi,
					  safi_t safi, uint8_t orf_type, uint8_t when_to_refresh,
					  int remove, uint8_t subtype);
extern void __wrap__event_add_event(const struct xref_eventsched *xref, struct event_loop *m,
				    void (*func)(struct event *), void *arg, int val,
				    struct event **t_ptr);
extern void __real__event_add_event(const struct xref_eventsched *xref, struct event_loop *m,
				    void (*func)(struct event *), void *arg, int val,
				    struct event **t_ptr);

/* The instances of the fixture, as the line that enters each. */
#define AF_PROBE_DEF "router bgp 65001"
#define AF_PROBE_RED "router bgp 65001 vrf RED"

/* The neighbors of the fixture. */
enum af_probe_neighbor {
	/* 192.0.2.2, AS 65002 */
	AF_PROBE_EBGP,
	/* 192.0.2.4, AS 65001 */
	AF_PROBE_IBGP,
	/* 192.0.2.3, member of PG */
	AF_PROBE_MEMBER,
	/* r1-eth0, remote-as external, no interface */
	AF_PROBE_INTERFACE,
	/* 192.0.2.130, made by the listen range of PG */
	AF_PROBE_DYNAMIC,
	/* 192.0.2.5, AS 65005, labeled-unicast only */
	AF_PROBE_LABELED,
	/* 192.0.2.6 in VRF RED */
	AF_PROBE_RED_NEIGHBOR,
	AF_PROBE_NEIGHBORS,
};
extern struct peer *af_probe_neighbor(enum af_probe_neighbor which);
/* The peer-group PG of the default instance (its conf is group->conf). */
extern struct peer_group *af_probe_group(void);
/* The peer-group PGL of the default instance, labeled-unicast only. */
extern struct peer_group *af_probe_labeled_group(void);
/*
 * The session of peer Established, as an OPEN of the families active now
 * gives it: each of them negotiated (afc_nego). An inbound replay acts in
 * a negotiated family only (bgp_peer_in_negotiated()).
 */
extern void af_probe_session_up(struct peer *peer);
/* The session in status again, nothing negotiated (as bgp_fsm.c at a session's end). */
extern void af_probe_session_down(struct peer *peer, enum bgp_fsm_status status);

/* The address-family nodes. */
enum af_probe_family_id {
	AF_PROBE_4U,
	AF_PROBE_4M,
	AF_PROBE_4L,
	AF_PROBE_4V,
	AF_PROBE_4F,
	AF_PROBE_4X,
	AF_PROBE_6U,
	AF_PROBE_6M,
	AF_PROBE_6L,
	AF_PROBE_6V,
	AF_PROBE_6F,
	AF_PROBE_6X,
	AF_PROBE_EVPN,
	AF_PROBE_LS,
	AF_PROBE_FAMILIES,
};
struct af_probe_family {
	afi_t afi;
	safi_t safi;
	/* the line that enters the node from the instance's node */
	const char *enter;
};
extern const struct af_probe_family *af_probe_family_of(enum af_probe_family_id family);

/*
 * Give line in the node of family, in a new session that entered the
 * instance (AF_PROBE_DEF or AF_PROBE_RED): probe_session() with the line
 * that enters the node and then line. The counts, the log and the answer
 * are those of both lines; the line that enters a node prints nothing and
 * calls no stand-in when it succeeds (address_family_*() in bgp_vty.c only
 * set the node). That it succeeded is a due of the case (probe_due()).
 * Returns the result of line.
 */
extern int af_probe_command(const char *instance, enum af_probe_family_id family, const char *line);

/* The calls of the stand-ins of this file during the last command. */
extern int af_probe_capability_sends(void);
extern int af_probe_group_adjusts(void);
extern int af_probe_announces(void);
extern int af_probe_notify_sends(void);
extern int af_probe_route_refreshes(void);
extern int af_probe_event_adds(void);

/* The route refreshes of the last command, in their order (NULL beyond). */
struct af_probe_route_refresh {
	struct peer_connection *connection;
	afi_t afi;
	safi_t safi;
	uint8_t orf_type;
	uint8_t when_to_refresh;
	int remove;
	uint8_t subtype;
};
extern const struct af_probe_route_refresh *af_probe_route_refresh(int i);
/* The events of the last command, in their order (NULL beyond them). */
struct af_probe_event_add {
	void (*func)(struct event *event);
	void *arg;
	int val;
};
extern const struct af_probe_event_add *af_probe_event_add(int i);

/* The cases of the groups of commands, each in a file of its own. */
extern void af_cli_cases_flags(struct bgp *bgp, struct bgp *red);
extern void af_cli_cases_filters(struct bgp *bgp, struct bgp *red);
extern void af_cli_cases_activation(struct bgp *bgp, struct bgp *red);
extern void af_cli_cases_networks(struct bgp *bgp, struct bgp *red);
extern void af_cli_cases_redistribute(struct bgp *bgp, struct bgp *red);

#endif /* _FRR_TEST_BGP_AF_CLI_H */
