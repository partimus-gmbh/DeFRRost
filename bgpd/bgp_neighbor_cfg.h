// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Configuration API of the neighbor area: the neighbors and the
 * peer-groups of an instance, as checks and setters without a vty. The
 * rules are the ones of the other areas (bgp_cfg.h, bgp_instance_cfg.h).
 *
 * The object a setter takes is the live struct peer of a configured
 * neighbor or of a peer-group (the group's conf), which the caller looked
 * up. What the classic callers guarantee about a dynamic neighbor (one
 * that a listen range made): peer_and_group_lookup_vty() refuses one
 * however it found it, so the setters behind it are never given one.
 * peer_lookup_vty() refuses one only where the command names it by an
 * address: by a name it also finds a neighbor by its host name
 * (peer_lookup_by_hostname()), which can be a dynamic one, and
 * bgp_neighbor_member_unset() is then given it (kept from the classic
 * CLI). A function that makes or removes a neighbor or a group takes the
 * instance and the key: an address as union sockunion by value, the name
 * of an interface or of a group as const char *. The lookups by the text
 * of a command stay in bgp_vty.c (peer_and_group_lookup_vty(),
 * peer_lookup_vty()): they print their own texts.
 *
 * The file has a part that all commands of the area share, and then one
 * section per group of commands.
 */

#ifndef _FRR_BGP_NEIGHBOR_CFG_H
#define _FRR_BGP_NEIGHBOR_CFG_H

#include "bfd.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_cfg.h"

/* The part that all groups share. */

/*
 * Delete peer and its doppelganger (the connection that came in beside
 * it), each told "peer de-configured": the answer of peer_delete() for
 * peer.
 */
extern int bgp_neighbor_delete_with_doppelganger(struct peer *peer);

/*
 * Send a capability of peer by dynamic capability: for a peer-group (the
 * group's conf, PEER_STATUS_GROUP) bgp_capability_send() once per member
 * of the group in the order of its list, else once for the peer itself.
 * The conf of a group has no session. A group without its group pointer
 * and a NULL peer send nothing. The callers in bgp_vty.c: the extended
 * next-hop capability (set and removal) and the role of a neighbor.
 */
extern void bgp_neighbor_capability_send(struct peer *peer, afi_t afi, safi_t safi,
					 int capability_code, int action);

/* Flags and BFD of a neighbor. */

/*
 * The flags of a neighbor or of a peer-group (peer->flags). A check and a
 * setter take the live peer that the caller looked up (the group's conf
 * for a group). A check only reads it: it is not const because the
 * readers of bgpd.h that it calls (peergroup_flag_check()) take none.
 * name is the neighbor or the group as the caller names it: the texts of
 * two rules print it, nothing looks it up.
 *
 * The helper of the classic flag commands (peer_flag_set_vty() and
 * peer_flag_unset_vty() in bgp_vty.c), whose handlers stay as they are:
 * CLI: neighbor <A.B.C.D|X:X::X:X|WORD> passive
 * CLI: no neighbor <A.B.C.D|X:X::X:X|WORD> passive
 * CLI: no neighbor <A.B.C.D|X:X::X:X|WORD> shutdown message MSG...
 * CLI: no neighbor <A.B.C.D|X:X::X:X|WORD> shutdown
 * CLI: neighbor <A.B.C.D|X:X::X:X|WORD> capability dynamic
 * CLI: no neighbor <A.B.C.D|X:X::X:X|WORD> capability dynamic
 * CLI: neighbor <A.B.C.D|X:X::X:X|WORD> dont-capability-negotiate
 * CLI: no neighbor <A.B.C.D|X:X::X:X|WORD> dont-capability-negotiate
 * CLI: [no$no] neighbor <A.B.C.D|X:X::X:X|WORD>$neighbor aigp
 * CLI: neighbor <A.B.C.D|X:X::X:X|WORD> <disable-connected-check|enforce-multihop>
 * CLI: no neighbor <A.B.C.D|X:X::X:X|WORD> <disable-connected-check|enforce-multihop>
 * CLI: [no] neighbor <A.B.C.D|X:X::X:X|WORD>$neighbor extended-link-bandwidth
 * CLI: [no] neighbor <A.B.C.D|X:X::X:X|WORD>$neighbor send-nexthop-characteristics
 * CLI: neighbor <A.B.C.D|X:X::X:X|WORD> disable-link-bw-encoding-ieee
 * CLI: no neighbor <A.B.C.D|X:X::X:X|WORD> disable-link-bw-encoding-ieee
 * CLI: neighbor <A.B.C.D|X:X::X:X|WORD> extended-optional-parameters
 * CLI: no neighbor <A.B.C.D|X:X::X:X|WORD> extended-optional-parameters
 * CLI: neighbor <A.B.C.D|X:X::X:X|WORD> enforce-first-as
 * CLI: no neighbor <A.B.C.D|X:X::X:X|WORD> enforce-first-as
 * CLI: neighbor <A.B.C.D|X:X::X:X|WORD> override-capability
 * CLI: no neighbor <A.B.C.D|X:X::X:X|WORD> override-capability
 * CLI: neighbor <A.B.C.D|X:X::X:X|WORD> strict-capability-match
 * CLI: no neighbor <A.B.C.D|X:X::X:X|WORD> strict-capability-match
 * CLI: neighbor <A.B.C.D|X:X::X:X|WORD>$neighbor sender-as-path-loop-detection
 * CLI: no neighbor <A.B.C.D|X:X::X:X|WORD>$neighbor sender-as-path-loop-detection
 * The handler of graceful shutdown of a neighbor (below) calls the same
 * helper.
 */
/*
 * Rule: a neighbor on an interface is directly connected, its
 * disable-connected-check (also spelled enforce-multihop) is refused, in
 * both forms. on_interface: the neighbor is one on an interface.
 */
extern enum bgp_cfg_result bgp_neighbor_connected_check_rule(bool on_interface, const char *name,
							     struct bgp_cfg_out *out);
/*
 * Rule: override-capability and strict-capability-match are not set
 * together. Each argument: the flag would be set after the change.
 */
extern enum bgp_cfg_result bgp_neighbor_capability_match_rule(bool strict_cap_match,
							      bool override_capability,
							      struct bgp_cfg_out *out);
/*
 * The checks of the helper: for PEER_FLAG_DISABLE_CONNECTED_CHECK the
 * connected check rule, and when setting the capability match rule with
 * the flags of peer together with flag. The second is the refusal of
 * peer_flag_modify() (BGP_ERR_PEER_FLAG_CONFLICT), asked before the setter
 * with the same text.
 */
extern enum bgp_cfg_result bgp_neighbor_flag_set_check(struct peer *peer, uint64_t flag,
						       const char *name, struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_neighbor_flag_unset_check(struct peer *peer, uint64_t flag,
							 const char *name, struct bgp_cfg_out *out);
/*
 * The setters of the helper: peer_flag_set() or peer_flag_unset() with
 * flag. The removal of PEER_FLAG_SHUTDOWN first frees the shutdown message
 * of peer (peer_tx_shutdown_message_unset()), also when the flag is not
 * set: peer_flag_unset() refuses none of the flags of these commands (no
 * conflict on a removal, every flag in its action list), so nothing
 * refuses behind that write. peer_flag_modify() answers its errors before
 * its first write: such an error gives BGP_CFG_REFUSED with the text the
 * classic CLI prints for it. Behind the check of the helper no input of
 * the classic CLI reaches one. The commands below that call these setters
 * without the check reach BGP_ERR_PEER_FLAG_CONFLICT on a member that
 * holds both capability flags, one of them from its group (the group's
 * flag is copied to the member without a look at the member's other).
 */
extern enum bgp_cfg_result bgp_neighbor_flag_set(struct peer *peer, uint64_t flag,
						 struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_neighbor_flag_unset(struct peer *peer, uint64_t flag,
						   struct bgp_cfg_out *out);

/*
 * The commands below call the setters above for a flag that neither rule
 * refuses, so they have no check. The flag step refuses every flag on a
 * member that holds both capability flags (see above). Where a command
 * writes before the flag, that refusal comes behind the write: the setter
 * says which result it gives then.
 */

/* CLI: neighbor <A.B.C.D|X:X::X:X|WORD> shutdown message MSG... */
/* CLI: neighbor <A.B.C.D|X:X::X:X|WORD> shutdown */
/*
 * message (NULL: none given) is stored as the shutdown message of peer
 * first. Without one the message in place stays. Then the flag. A refusal
 * of the flag step with a message given: BGP_CFG_STORED_REFUSED with its
 * text, the new message in place and the flag as it was (kept: the
 * classic CLI printed the text and answered CMD_WARNING_CONFIG_FAILED
 * behind the write). Without a message: BGP_CFG_REFUSED with its text.
 */
extern enum bgp_cfg_result bgp_neighbor_shutdown_set(struct peer *peer, const char *message,
						     struct bgp_cfg_out *out);

/* CLI: neighbor <A.B.C.D|X:X::X:X|WORD> shutdown rtt (1-65535) [count (1-255)] */
/*
 * rtt is stored as the expected round-trip time and count, unless it is 0
 * (not given: the count in place stays), as the number of keepalives.
 * Then the flag. A refusal of the flag step: BGP_CFG_STORED_REFUSED with
 * its text, the new values in place and the flag as it was (kept: behind
 * the write, as in the classic CLI). Accepted with a change of the flag,
 * the time or the count, a trip of the RTT latch is released
 * (peer_rtt_shutdown_release(), of a group for its members). The same
 * setting given again leaves a trip as it is.
 */
extern enum bgp_cfg_result bgp_neighbor_shutdown_rtt_set(struct peer *peer, int rtt, uint8_t count,
							 struct bgp_cfg_out *out);

/* CLI: no neighbor <A.B.C.D|X:X::X:X|WORD> shutdown rtt [(1-65535) [count (1-255)]] */
/*
 * The round-trip time becomes 0 and the count 1, whatever was given. Then
 * the flag. Accepted with a change of the three, a trip of the RTT latch is
 * released (peer_rtt_shutdown_release()).
 */
extern enum bgp_cfg_result bgp_neighbor_shutdown_rtt_unset(struct peer *peer,
							   struct bgp_cfg_out *out);

/* CLI: [no$no] neighbor <A.B.C.D|X:X::X:X|WORD>$neighbor capability fqdn */
/*
 * The flag, then bgp_capability_send() of the FQDN capability to the
 * connection of peer (the group's conf for a group, not its members),
 * whatever the flag step answered.
 */
extern enum bgp_cfg_result bgp_neighbor_capability_fqdn_set(struct peer *peer,
							    struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_neighbor_capability_fqdn_unset(struct peer *peer,
							      struct bgp_cfg_out *out);

/* CLI: neighbor <A.B.C.D|X:X::X:X|WORD> capability extended-nexthop */
/*
 * A neighbor on an interface: nothing, BGP_CFG_OK. Else the flag, then
 * bgp_neighbor_capability_send() of the capability (SET), whatever the
 * flag step answered.
 */
extern enum bgp_cfg_result bgp_neighbor_capability_enhe_set(struct peer *peer,
							    struct bgp_cfg_out *out);

/* CLI: no neighbor <A.B.C.D|X:X::X:X|WORD> capability extended-nexthop */
/* Rule: a neighbor on an interface keeps the capability. */
extern enum bgp_cfg_result bgp_neighbor_capability_enhe_unset_rule(bool on_interface,
								   const char *name,
								   struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_neighbor_capability_enhe_unset_check(struct peer *peer,
								    const char *name,
								    struct bgp_cfg_out *out);
/*
 * bgp_neighbor_capability_send() of the capability (UNSET) while the flag
 * is still set, then the flag.
 */
extern enum bgp_cfg_result bgp_neighbor_capability_enhe_unset(struct peer *peer,
							      struct bgp_cfg_out *out);

/*
 * CLI: [no$no] neighbor <A.B.C.D|X:X::X:X|WORD>$neighbor capability software-version
 * [latest-encoding$latest_encoding]
 */
/*
 * The flag of the encoding (latest_encoding: the new one, else the old
 * one, the other flag stays as it is), then bgp_capability_send() of the
 * capability to the connection of peer, whatever the flag step answered.
 */
extern enum bgp_cfg_result bgp_neighbor_capability_software_version_set(struct peer *peer,
									bool latest_encoding,
									struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_neighbor_capability_software_version_unset(struct peer *peer,
									  bool latest_encoding,
									  struct bgp_cfg_out *out);

/* CLI: [no$no] neighbor <A.B.C.D|X:X::X:X|WORD>$neighbor capability link-local */
/*
 * The flag, then bgp_capability_send() of the capability to the
 * connection of peer, whatever the flag step answered.
 */
extern enum bgp_cfg_result bgp_neighbor_capability_link_local_set(struct peer *peer,
								  struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_neighbor_capability_link_local_unset(struct peer *peer,
								    struct bgp_cfg_out *out);

/* CLI: [no$no] neighbor <A.B.C.D|X:X::X:X|WORD>$neighbor rpki strict */
/*
 * peer_flag_set() or peer_flag_unset(). The classic handler printed no
 * text for an error of bgpd.c and returned its code as the code of the
 * command. No text for an error: BGP_ERR_PEER_FLAG_CONFLICT gives
 * BGP_CFG_FLAG_CONFLICT, any other error BGP_CFG_REFUSED. The set meets
 * the conflict on a member that holds both capability flags, one of them
 * from its group (the group's flag is copied to the member without a look
 * at the member's other flag); the removal meets none.
 */
extern enum bgp_cfg_result bgp_neighbor_rpki_strict_set(struct peer *peer);
extern enum bgp_cfg_result bgp_neighbor_rpki_strict_unset(struct peer *peer);

/* CLI: [no$no] neighbor <A.B.C.D|X:X::X:X|WORD>$neighbor ip-transparent */
/* Rule: IP_TRANSPARENT needs an update-source. update_source: it has one. */
extern enum bgp_cfg_result bgp_neighbor_ip_transparent_set_rule(bool update_source,
								struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_neighbor_ip_transparent_set_check(struct peer *peer,
								 struct bgp_cfg_out *out);
/* The flag. The removal has no check: it needs no update-source. */
extern enum bgp_cfg_result bgp_neighbor_ip_transparent_set(struct peer *peer,
							   struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_neighbor_ip_transparent_unset(struct peer *peer,
							     struct bgp_cfg_out *out);

/*
 * The BFD commands of a neighbor (bgp_bfd.c). They have no text: a setter
 * takes no output. Only bfd strict can be refused (see there). Where a
 * setter "configures BFD" first, that is bgp_group_configure_bfd() for a
 * group (the group's BFD with the defaults and the BFD of each member, not
 * manual, when the group has none yet) and bgp_peer_configure_bfd() with
 * manual for a neighbor (its
 * BFD session when it has none yet, else the manual mark when it lacks
 * it). bgp_peer_config_apply() then hands the configuration to the
 * session of the neighbor, or of each member of a group. No input of the
 * classic CLI gives a setter a dynamic neighbor.
 */

/* CLI: neighbor <A.B.C.D|X:X::X:X|WORD> bfd */
/* Configures BFD, then bgp_peer_config_apply() with the peer's group. */
extern enum bgp_cfg_result bgp_neighbor_bfd_set(struct peer *peer);

/* CLI: neighbor <A.B.C.D|X:X::X:X|WORD> bfd (2-255) (50-60000) (50-60000) */
/*
 * Configures BFD, stores the three timers, then bgp_peer_config_apply().
 * With bfdd the command is hidden and the configuration shows "bfd" only.
 */
extern enum bgp_cfg_result bgp_neighbor_bfd_param_set(struct peer *peer,
						      uint8_t detection_multiplier,
						      uint32_t min_rx, uint32_t min_tx);

/* CLI: no neighbor <A.B.C.D|X:X::X:X|WORD> bfd */
/* CLI: no neighbor <A.B.C.D|X:X::X:X|WORD> bfd [(2-255) (50-60000) (50-60000)] */
/*
 * bgp_peer_remove_bfd_config(): a group loses its BFD and each member its
 * own unless it is manual; a neighbor loses its BFD unless its group has
 * BFD, then it keeps the group's. Nothing without BFD.
 */
extern enum bgp_cfg_result bgp_neighbor_bfd_unset(struct peer *peer);

/* CLI: [no$no] neighbor <A.B.C.D|X:X::X:X|WORD>$neighbor bfd strict */
/*
 * Set: peer_flag_set() of PEER_FLAG_BFD_STRICT, then
 * bgp_peer_bfd_update_source() for the peer or for each member of a group
 * in the order of its list, whatever the flag step answered. Removed:
 * peer_flag_unset(). Neither configures BFD: without it the flag is stored
 * and the configuration does not show it. The classic handler printed no
 * text for an error of bgpd.c and returned its code as the code of the
 * command. As rpki strict: BGP_CFG_FLAG_CONFLICT on a member that holds
 * both capability flags, BGP_CFG_REFUSED for any other error, no text.
 */
extern enum bgp_cfg_result bgp_neighbor_bfd_strict_set(struct peer *peer);
extern enum bgp_cfg_result bgp_neighbor_bfd_strict_unset(struct peer *peer);

/*
 * CLI: [no$no] neighbor <A.B.C.D|X:X::X:X|WORD>$neighbor bfd strict hold-time
 * ![(1-4294967295)$hold_time]
 */
/*
 * Configures BFD (the removal too), event_cancel() of the hold timer,
 * stores hold_time (the removal: BFD_DEF_STRICT_HOLD_TIME), then
 * peer_flag_set() (the removal: peer_flag_unset()) of
 * PEER_FLAG_BFD_STRICT, whose answer is not looked at, then
 * bgp_peer_config_apply(). Always BGP_CFG_OK.
 */
extern enum bgp_cfg_result bgp_neighbor_bfd_strict_hold_time_set(struct peer *peer,
								 uint32_t hold_time);
extern enum bgp_cfg_result bgp_neighbor_bfd_strict_hold_time_unset(struct peer *peer);

/* CLI: [no] neighbor <A.B.C.D|X:X::X:X|WORD> bfd check-control-plane-failure */
/*
 * Configures BFD (the removal too), stores the control plane bit (set:
 * true, removed: false), then bgp_peer_config_apply().
 */
extern enum bgp_cfg_result bgp_neighbor_bfd_check_control_plane_failure_set(struct peer *peer);
extern enum bgp_cfg_result bgp_neighbor_bfd_check_control_plane_failure_unset(struct peer *peer);

/* CLI: neighbor <A.B.C.D|X:X::X:X|WORD> bfd profile BFDPROF */
/*
 * Configures BFD, stores profile (strlcpy(): a longer name is cut to
 * BFD_PROFILE_NAME_LEN - 1 bytes), then bgp_peer_config_apply().
 */
extern enum bgp_cfg_result bgp_neighbor_bfd_profile_set(struct peer *peer, const char *profile);

/* CLI: no neighbor <A.B.C.D|X:X::X:X|WORD> bfd profile [BFDPROF] */
/*
 * Without BFD nothing. Else configures BFD (a member whose BFD is its
 * group's becomes manual), clears the profile, then
 * bgp_peer_config_apply().
 */
extern enum bgp_cfg_result bgp_neighbor_bfd_profile_unset(struct peer *peer);

/* Transport, timers and identity of a neighbor. */

/*
 * The transport and the timers of a neighbor or of a peer-group. A check
 * and a setter take the live peer that the caller looked up (the group's
 * conf for a group), as for the flags. A check only reads it: it is not const
 * because the readers of bgpd.c that it calls (peer_gtsm_configured()) take
 * none. name is the neighbor as the caller names it: the texts of two
 * rules print it, nothing looks it up.
 *
 * The setters whose callee of bgpd.c answers an error code give, for an
 * error, BGP_CFG_REFUSED with the text that the classic CLI printed for it
 * (bgp_vty_return()), where the callee answers it before its first write.
 * Named at each setter: which errors the callee has, and whether a check
 * asks them first. The callees of bgpd.c that answer nothing (void) give
 * BGP_CFG_OK.
 */

/*
 * The helpers of the classic commands (peer_ebgp_multihop_set_vty() and
 * peer_ebgp_multihop_unset_vty() in bgp_vty.c), whose handlers stay:
 * CLI: neighbor <A.B.C.D|X:X::X:X|WORD> ebgp-multihop
 * CLI: neighbor <A.B.C.D|X:X::X:X|WORD> ebgp-multihop (1-255)
 */
/*
 * Rule: ebgp-multihop is refused on a neighbor on an interface (the text of
 * BGP_ERR_INVALID_FOR_DIRECT_PEER), then beside ttl-security (the text of
 * BGP_ERR_NO_EBGP_MULTIHOP_WITH_TTLHACK). on_interface: the neighbor is one
 * on an interface. ttl_security: ttl-security is configured on the peer,
 * or for a group on the group or on any of its members.
 */
extern enum bgp_cfg_result bgp_neighbor_ebgp_multihop_set_rule(bool on_interface, bool ttl_security,
							       struct bgp_cfg_out *out);
/* The rule with the facts of peer (peer_gtsm_configured()). */
extern enum bgp_cfg_result bgp_neighbor_ebgp_multihop_set_check(struct peer *peer,
								struct bgp_cfg_out *out);
/*
 * peer_ebgp_multihop_set() with ttl as the configured hop count. ttl:
 * MAXTTL when the command gives none. Its refusals (beside ttl-security,
 * for a hop count below MAXTTL) come before its first write and are a part
 * of what the check asks: behind the check no input reaches one.
 */
extern enum bgp_cfg_result bgp_neighbor_ebgp_multihop_set(struct peer *peer, int ttl,
							  struct bgp_cfg_out *out);
/* CLI: no neighbor <A.B.C.D|X:X::X:X|WORD> ebgp-multihop [(1-255)] */
/*
 * peer_ebgp_multihop_unset() of the configured hop count, whatever count
 * the command gives. It has no refusal.
 */
extern enum bgp_cfg_result bgp_neighbor_ebgp_multihop_unset(struct peer *peer,
							    struct bgp_cfg_out *out);

/*
 * The helper of the classic commands (peer_update_source_vty() in
 * bgp_vty.c), whose handlers stay:
 * CLI: neighbor <A.B.C.D|X:X::X:X|WORD> update-source <A.B.C.D|X:X::X:X|WORD>
 * CLI: no neighbor <A.B.C.D|X:X::X:X|WORD> update-source [<A.B.C.D|X:X::X:X|WORD>]
 */
/*
 * Rule: a neighbor on an interface keeps its update-source, in both forms:
 * BGP_CFG_WARNED without a text (kept: the classic CLI answers CMD_WARNING
 * and prints nothing).
 */
extern enum bgp_cfg_result bgp_neighbor_update_source_rule(bool on_interface,
							   struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_neighbor_update_source_set_check(struct peer *peer,
								struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_neighbor_update_source_unset_check(struct peer *peer,
								  struct bgp_cfg_out *out);
/*
 * The two kinds of source, each a setter of its own (bgpd.c keeps them in
 * two fields, and a source of one kind drops the other):
 * peer_update_source_addr_set() with addr, peer_update_source_if_set()
 * with the name of an interface. A text of the command that is a prefix is
 * refused by the caller while it parses ("Invalid update-source").
 */
extern enum bgp_cfg_result bgp_neighbor_update_source_addr_set(struct peer *peer,
							       union sockunion addr);
extern enum bgp_cfg_result bgp_neighbor_update_source_if_set(struct peer *peer, const char *ifname);
/* peer_update_source_unset(), whatever source the command gives. */
extern enum bgp_cfg_result bgp_neighbor_update_source_unset(struct peer *peer);

/*
 * The helper of the classic commands (peer_port_vty() in bgp_vty.c), whose
 * handlers stay:
 * CLI: neighbor <A.B.C.D|X:X::X:X|WORD> port (0-65535)
 */
/* peer_port_set(): the port, then the flag. */
extern enum bgp_cfg_result bgp_neighbor_port_set(struct peer *peer, uint16_t port);
/* CLI: no neighbor <A.B.C.D|X:X::X:X|WORD> port [(0-65535)] */
/*
 * Kept as the classic CLI does it: peer_port_set() (not peer_port_unset())
 * with the port of the service "bgp" over TCP (getservbyname()), or
 * BGP_PORT_DEFAULT when the system has none. The flag of the port is SET,
 * whatever port the command gives.
 */
extern enum bgp_cfg_result bgp_neighbor_port_unset(struct peer *peer);

/*
 * The helper of the classic commands (peer_interface_vty() in bgp_vty.c),
 * whose handlers stay:
 * CLI: neighbor <A.B.C.D|X:X::X:X> interface WORD
 * CLI: no neighbor <A.B.C.D|X:X::X:X> interface WORD
 */
/*
 * Rule: a neighbor on an interface is refused in both forms, with the text
 * that the helper also prints when its lookup finds no neighbor: "% BGP
 * invalid peer <name>".
 */
extern enum bgp_cfg_result bgp_neighbor_ifname_rule(bool on_interface, const char *name,
						       struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_neighbor_ifname_set_check(struct peer *peer, const char *name,
							    struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_neighbor_ifname_unset_check(struct peer *peer, const char *name,
							      struct bgp_cfg_out *out);
/* peer_interface_set() with ifname. */
extern enum bgp_cfg_result bgp_neighbor_ifname_set(struct peer *peer, const char *ifname);
/* peer_interface_unset(), whatever name the command gives. */
extern enum bgp_cfg_result bgp_neighbor_ifname_unset(struct peer *peer);

/*
 * The helper of the classic commands (peer_tcp_mss_vty() in bgp_vty.c),
 * whose handlers stay with the warning they print before the lookup:
 * CLI: neighbor <A.B.C.D|X:X::X:X|WORD> tcp-mss (1-65535)
 * CLI: no neighbor <A.B.C.D|X:X::X:X|WORD> tcp-mss [(1-65535)]
 */
/* peer_tcp_mss_set() with tcp_mss, peer_tcp_mss_unset() whatever size is given. */
extern enum bgp_cfg_result bgp_neighbor_tcp_mss_set(struct peer *peer, uint32_t tcp_mss);
extern enum bgp_cfg_result bgp_neighbor_tcp_mss_unset(struct peer *peer);

/*
 * The helpers of the classic commands (peer_timers_set_vty() and
 * peer_timers_unset_vty() in bgp_vty.c), whose handlers stay:
 * CLI: neighbor <A.B.C.D|X:X::X:X|WORD> timers (0-65535) (0-65535)
 */
/*
 * Rule: the refusals of peer_timers_set(), in its order, with the text of
 * BGP_ERR_INVALID_VALUE: a keepalive or a holdtime above UINT16_MAX, a
 * holdtime of 1 or 2. Only the last one is an input of the classic CLI.
 */
extern enum bgp_cfg_result bgp_neighbor_timers_set_rule(uint32_t keepalive, uint32_t holdtime,
							struct bgp_cfg_out *out);
/*
 * peer_timers_set(): the flag, the holdtime, and as keepalive the smaller
 * of keepalive and a third of the holdtime (kept). Its refusals come before
 * its first write and are the rule's: behind the rule no input reaches one.
 */
extern enum bgp_cfg_result bgp_neighbor_timers_set(struct peer *peer, uint32_t keepalive,
						   uint32_t holdtime, struct bgp_cfg_out *out);
/* CLI: no neighbor <A.B.C.D|X:X::X:X|WORD> timers [(0-65535) (0-65535)] */
/* peer_timers_unset(), whatever values are given. It has no refusal. */
extern enum bgp_cfg_result bgp_neighbor_timers_unset(struct peer *peer, struct bgp_cfg_out *out);

/*
 * The helpers of the classic commands (peer_timers_connect_set_vty() and
 * peer_timers_connect_unset_vty() in bgp_vty.c), whose handlers stay:
 * CLI: neighbor <A.B.C.D|X:X::X:X|WORD> timers connect (1-65535)
 */
/*
 * peer_timers_connect_set(). Its one refusal (above UINT16_MAX, before its
 * first write) is no input of the classic CLI and has no check.
 */
extern enum bgp_cfg_result bgp_neighbor_timers_connect_set(struct peer *peer, uint32_t connect,
							   struct bgp_cfg_out *out);
/* CLI: no neighbor <A.B.C.D|X:X::X:X|WORD> timers connect [(1-65535)] */
/* peer_timers_connect_unset(), whatever value is given. It has no refusal. */
extern enum bgp_cfg_result bgp_neighbor_timers_connect_unset(struct peer *peer,
							     struct bgp_cfg_out *out);

/*
 * The helper of the classic commands (peer_advertise_interval_vty() in
 * bgp_vty.c), whose handlers stay:
 * CLI: neighbor <A.B.C.D|X:X::X:X|WORD> advertisement-interval (0-600)
 */
/*
 * peer_advertise_interval_set(). Its one refusal (above 600, before its
 * first write) is no input of the classic CLI and has no check.
 */
extern enum bgp_cfg_result bgp_neighbor_advertise_interval_set(struct peer *peer, uint32_t routeadv,
							       struct bgp_cfg_out *out);
/* CLI: no neighbor <A.B.C.D|X:X::X:X|WORD> advertisement-interval [(0-600)] */
/* peer_advertise_interval_unset(), whatever value is given. It has no refusal. */
extern enum bgp_cfg_result bgp_neighbor_advertise_interval_unset(struct peer *peer,
								 struct bgp_cfg_out *out);

/* CLI: neighbor <A.B.C.D|X:X::X:X|WORD>$neighbor timers delayopen (1-240)$interval */
/*
 * peer_timers_delayopen_set(). The classic handler printed no text for an
 * error and answered CMD_WARNING_CONFIG_FAILED: an error gives
 * BGP_CFG_REFUSED without a text. The callee has none.
 */
extern enum bgp_cfg_result bgp_neighbor_timers_delayopen_set(struct peer *peer, uint32_t delayopen);
/* CLI: no neighbor <A.B.C.D|X:X::X:X|WORD>$neighbor timers delayopen [(0-65535)] */
/* peer_timers_delayopen_unset(), whatever value is given, as the setter above. */
extern enum bgp_cfg_result bgp_neighbor_timers_delayopen_unset(struct peer *peer);

/* CLI: neighbor <A.B.C.D|X:X::X:X|WORD> ttl-security hops (1-254) */
/*
 * Rule: a neighbor on an interface takes at most BGP_GTSM_HOPS_CONNECTED
 * hops: "<name> is directly connected peer, hops cannot exceed 1".
 */
extern enum bgp_cfg_result bgp_neighbor_ttl_security_set_rule(bool on_interface, int gtsm_hops,
							      const char *name,
							      struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_neighbor_ttl_security_set_check(struct peer *peer, int gtsm_hops,
							       const char *name,
							       struct bgp_cfg_out *out);
/*
 * peer_ttl_security_hops_set(). It refuses beside a configured
 * ebgp-multihop (the text of BGP_ERR_NO_EBGP_MULTIHOP_WITH_TTLHACK) before
 * its first write: BGP_CFG_REFUSED. The check does not ask that, because
 * the reader it needs (peer_ebgp_multihop_cfg()) is static in bgpd.c. It
 * has no other refusal.
 */
extern enum bgp_cfg_result bgp_neighbor_ttl_security_set(struct peer *peer, int gtsm_hops,
							 struct bgp_cfg_out *out);
/* CLI: no neighbor <A.B.C.D|X:X::X:X|WORD> ttl-security hops (1-254) */
/*
 * peer_ttl_security_hops_unset(), whatever count is given: a member takes
 * its group's hop count, any other peer BGP_GTSM_HOPS_DISABLED, and each
 * member of a group BGP_GTSM_HOPS_DISABLED. It has no refusal.
 */
extern enum bgp_cfg_result bgp_neighbor_ttl_security_unset(struct peer *peer,
							   struct bgp_cfg_out *out);

/*
 * The identity of a neighbor or of a peer-group: its local AS, its
 * description, solo and EBGP-OAD. A check and a setter take the live peer
 * that the caller looked up (the group's conf for a group).
 */

/*
 * CLI: neighbor <A.B.C.D|X:X::X:X|WORD> local-as ASNUM
 * CLI: neighbor <A.B.C.D|X:X::X:X|WORD> local-as ASNUM no-prepend
 * CLI: neighbor <A.B.C.D|X:X::X:X|WORD> local-as ASNUM no-prepend replace-as [dual-as$dual_as]
 */
/*
 * Rule: the local AS of a neighbor is not the AS of its instance
 * (bgp_as): the text of BGP_ERR_CANNOT_HAVE_LOCAL_AS_SAME_AS. Only the AS
 * of the instance is compared, not a confederation identifier.
 */
extern enum bgp_cfg_result bgp_neighbor_local_as_set_rule(as_t as, as_t bgp_as,
							  struct bgp_cfg_out *out);
/*
 * No check of the classic CLI asks the rule: the classic command reaches
 * the refusal of peer_local_as_set() below, behind its refresh of the
 * cached sort, and a later command reads that sort (path-attribute).
 *
 * peer_local_as_set() with the local AS as, the three options as given
 * (each false when the command does not name it) and as_str, the spelling
 * the configuration prints. Its one refusal (the AS of the instance, the
 * rule's) comes before its first write of the configuration: then
 * BGP_CFG_REFUSED with its text. Before that refusal it computes whether
 * the peer is multihop (PEER_IS_MULTIHOP()), which can write the cached
 * sort of the peer and of the members of a group (peer_sort()), also on
 * the refused path: the sort is computed from the configuration, which
 * the refusal leaves as it was. Kept: the same AS in the same options and the same spelling does nothing, the
 * same AS in another spelling is set again; a member of a group whose
 * local AS it only inherits takes the new AS without the mark of its own
 * setting (PEER_FLAG_LOCAL_AS is not set again, so the configuration of
 * the member does not print it); a neighbor that has a local AS already
 * gets the new one without a session reset of its own (peer_ttl_apply()
 * resets only when the TTL or multihop changed).
 */
extern enum bgp_cfg_result bgp_neighbor_local_as_set(struct peer *peer, as_t as, bool no_prepend,
						     bool replace_as, bool dual_as,
						     const char *as_str, struct bgp_cfg_out *out);
/*
 * CLI: no neighbor <A.B.C.D|X:X::X:X|WORD> local-as [ASNUM [no-prepend [replace-as] [dual-as]]]
 */
/*
 * peer_local_as_unset(), whatever AS and options the command gives. It has
 * no refusal. Kept: a member of a group takes the flags and the AS of the
 * group but keeps its own spelling (change_local_as_pretty), and a member
 * whose local AS is the group's only gets its session reset all the same
 * (peer_notify_config_change() or the BGP_Stop event).
 */
extern enum bgp_cfg_result bgp_neighbor_local_as_unset(struct peer *peer);

/*
 * CLI: neighbor <A.B.C.D|X:X::X:X|WORD> description LINE...
 */
/*
 * peer_description_set() with desc, the words of the command joined by
 * single spaces. Kept: no limit of length ("Up to 80 characters" is the
 * help text only), and a group's description stays on the group's conf
 * (its members neither take it nor print it).
 */
extern enum bgp_cfg_result bgp_neighbor_description_set(struct peer *peer, const char *desc);
/*
 * CLI: no neighbor <A.B.C.D|X:X::X:X|WORD> description
 * and its alias, whose text is not looked at:
 * CLI: no neighbor <A.B.C.D|X:X::X:X|WORD> description LINE...
 */
/* peer_description_unset(). */
extern enum bgp_cfg_result bgp_neighbor_description_unset(struct peer *peer);

/*
 * CLI: neighbor <A.B.C.D|X:X::X:X|WORD> solo
 * CLI: no neighbor <A.B.C.D|X:X::X:X|WORD> solo
 */
/*
 * update_group_adjust_soloness() with set true and false, which answers 0
 * on every path: no refusal. Kept: on a neighbor it writes the flag
 * without its mark of override (peer_lonesoul_or_not()), so the
 * configuration of a member of a group does not print the solo of its
 * own; on a group it calls peer_flag_set() or peer_flag_unset() of the
 * conf without reading their answer and then writes the flag of every
 * member, also of one that set its own.
 */
extern enum bgp_cfg_result bgp_neighbor_solo_set(struct peer *peer);
extern enum bgp_cfg_result bgp_neighbor_solo_unset(struct peer *peer);

/* CLI: [no$no] neighbor <A.B.C.D|X:X::X:X|WORD>$neighbor oad */
/*
 * The sub-sort of the peer: BGP_PEER_EBGP_OAD when the sort that the peer
 * has cached (peer->sort, not peer_sort()) is BGP_PEER_EBGP, else nothing.
 * The removal writes 0 whatever the sort. No refusal, no session reset.
 * Kept: a peer of another sort answers OK and keeps what it has, and a
 * group's sub-sort is not given to its members.
 */
extern enum bgp_cfg_result bgp_neighbor_oad_set(struct peer *peer);
extern enum bgp_cfg_result bgp_neighbor_oad_unset(struct peer *peer);

/* Making, removing and listening. */

/*
 * Making a neighbor or a peer-group and binding a member. A check reads
 * the instance and what the lookups of bgpd.c find there (peer_lookup(),
 * peer_lookup_by_conf_if(), peer_group_lookup()) and changes nothing. It
 * takes no const instance because those lookups take none. The parse of
 * an AS (asn_str2asn() and the keywords internal, external, auto) stays in
 * the classic helper, which passes the parsed value and as_str, the text
 * that a neighbor keeps as its AS as given.
 */

/* Rule: the address is one of the local system. self: it is. */
extern enum bgp_cfg_result bgp_neighbor_self_rule(bool self, struct bgp_cfg_out *out);
/*
 * The listener of bgp follows what its configuration wants: a listen
 * range or a neighbor whose AS is known opens it, the last one going
 * closes it. Answers result.
 */
extern enum bgp_cfg_result bgp_listen_follow(struct bgp *bgp, enum bgp_cfg_result result);
/* Rule: the neighbor is a dynamic one (made by a listen range). */
extern enum bgp_cfg_result bgp_neighbor_dynamic_rule(bool dynamic, struct bgp_cfg_out *out);
/* Rule: a name is a neighbor on an interface or a peer-group. found: it is. */
extern enum bgp_cfg_result bgp_neighbor_interface_or_group_rule(bool found,
								struct bgp_cfg_out *out);
/* Rule: the peer-group to bind to is there. found: it is. */
extern enum bgp_cfg_result bgp_neighbor_group_found_rule(bool found, struct bgp_cfg_out *out);

/*
 * The classic helper peer_remote_as_vty(), whose handler stays as it is:
 * CLI: neighbor <A.B.C.D|X:X::X:X|WORD> remote-as <ASNUM|internal|external|auto>
 *
 * The check of an address: the self rule. The address is one of the local
 * system when an interface of the VRF of the instance has it and a
 * listening socket of BGP has it or is the one of every address
 * (0.0.0.0 or ::) of its family.
 */
extern enum bgp_cfg_result bgp_neighbor_remote_as_set_check(const struct bgp *bgp,
							    union sockunion su,
							    struct bgp_cfg_out *out);
/*
 * bgp_need_listening(), then peer_remote_as() with the address: a new
 * neighbor is made, the AS of one that is there changed. peer_remote_as()
 * refuses a dynamic neighbor before its own first write. Kept: that
 * refusal comes behind bgp_need_listening(), so it gives
 * BGP_CFG_STORED_REFUSED with the text of the classic CLI. Behind the
 * refusal the listener of an instance other than the base instance
 * follows its neighbors (bgp_listen_follow()): it stays where they want
 * it, else it is closed and BGP_FLAG_VRF_MAY_LISTEN cleared. The neighbor
 * is as it was.
 */
extern enum bgp_cfg_result bgp_neighbor_remote_as_set(struct bgp *bgp, union sockunion su, as_t as,
						      enum peer_asn_type as_type,
						      const char *as_str, struct bgp_cfg_out *out);
/* The check of a name: the interface or group rule. */
extern enum bgp_cfg_result bgp_neighbor_remote_as_name_set_check(struct bgp *bgp, const char *name,
								 struct bgp_cfg_out *out);
/*
 * A name of a neighbor on an interface: peer_remote_as() with it. Else the
 * name of a peer-group: peer_group_remote_as() (the group and its members
 * without an AS of their own). In both cases the listener then follows the
 * neighbors of the instance (bgp_listen_follow(), also when
 * peer_remote_as() refuses): a neighbor on an interface with its AS or a
 * member with the group's AS opens it, the group alone does not. Else the
 * interface or group rule, which the check asked before.
 */
extern enum bgp_cfg_result bgp_neighbor_remote_as_name_set(struct bgp *bgp, const char *name,
							   as_t as, enum peer_asn_type as_type,
							   const char *as_str,
							   struct bgp_cfg_out *out);

/* CLI: no neighbor WORD remote-as <ASNUM|internal|external|auto> */
/* The check: the interface or group rule. */
extern enum bgp_cfg_result bgp_neighbor_remote_as_name_unset_check(struct bgp *bgp,
								   const char *name,
								   struct bgp_cfg_out *out);
/*
 * Kept: the AS of the command is not looked at. A neighbor on an interface
 * of that name: peer_as_change() to no AS. Else a peer-group of that name:
 * peer_group_remote_as_delete(). Else the interface or group rule, which
 * the check asked before.
 */
extern enum bgp_cfg_result bgp_neighbor_remote_as_name_unset(struct bgp *bgp, const char *name,
							     struct bgp_cfg_out *out);

/*
 * The classic helper peer_conf_interface_get(), whose handlers stay as
 * they are:
 * CLI: neighbor WORD interface [peer-group PGNAME]
 * CLI: neighbor WORD interface v6only [peer-group PGNAME]
 * CLI: neighbor WORD interface remote-as <ASNUM|internal|external|auto>
 * CLI: neighbor WORD interface v6only remote-as <ASNUM|internal|external|auto>
 */
/* Rule: a neighbor on an interface is not named like a peer-group. */
extern enum bgp_cfg_result bgp_neighbor_interface_name_rule(bool group_named,
							    struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_neighbor_interface_set_check(struct bgp *bgp, const char *conf_if,
							    struct bgp_cfg_out *out);
/*
 * The neighbor on the interface conf_if. When it is there and as_str is
 * given (NULL: not given), peer_remote_as() with as and as_type (kept: an
 * AS that the classic helper could not parse is given as AS_UNSPECIFIED).
 * When it is not there, peer_create() with as and as_type and the
 * instance's defaults (peer_defaults_apply()), the flag
 * PEER_FLAG_IFPEER_V6ONLY when v6only, and bgp_zebra_initiate_radv() when
 * the interface exists. Then, when the flag differs from v6only, the flag
 * is set or removed, the reset cause written, and
 * peer_notify_config_change() called and, when it answers false,
 * bgp_session_reset(). Extended next-hop is set as a default the neighbor
 * did not configure, unless it was configured. When group_name is given
 * (NULL: not given, the classic forms give it or as_str, never both) the
 * group is looked up, and peer_group_bind() binds the neighbor. Last the
 * listener follows the neighbors of the instance (one whose AS is known
 * opens it; the base instance listens anyway).
 *
 * Kept, refusals behind the steps above: a group that is not there gives
 * the text of the group rule and BGP_CFG_STORED_REFUSED, behind the
 * listener. A refusal of peer_group_bind() (another group, or
 * ebgp-multihop against ttl-security) gives BGP_CFG_STORED_REFUSED with the
 * text of the classic CLI, behind the listener. In both the
 * neighbor is in place with its v6only flag as given. peer_create() makes
 * a neighbor in every case: the classic text for a NULL answer stays, as
 * BGP_CFG_REFUSED.
 */
extern enum bgp_cfg_result bgp_neighbor_interface_set(struct bgp *bgp, const char *conf_if,
						      bool v6only, const char *group_name, as_t as,
						      enum peer_asn_type as_type,
						      const char *as_str, struct bgp_cfg_out *out);

/* CLI: neighbor WORD peer-group */
/* Rule: a peer-group is not named like a neighbor on an interface. */
extern enum bgp_cfg_result bgp_neighbor_group_name_rule(bool interface_named,
							struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_neighbor_group_set_check(struct bgp *bgp, const char *name,
							struct bgp_cfg_out *out);
/*
 * peer_group_get(): the group is made unless it is there. It never
 * answers NULL: the classic text for that stays, as BGP_CFG_REFUSED.
 */
extern enum bgp_cfg_result bgp_neighbor_group_set(struct bgp *bgp, const char *name,
						  struct bgp_cfg_out *out);

/* CLI: neighbor <A.B.C.D|X:X::X:X|WORD> peer-group PGNAME */
/* Rule: a name that is no address is a neighbor on an interface. */
extern enum bgp_cfg_result bgp_neighbor_member_name_rule(bool found, const char *name,
							 struct bgp_cfg_out *out);
/*
 * Rule: the refusals of peer_group_bind() for a neighbor that is there.
 * member: it is a member of a group. same_group: of the group to bind to,
 * which accepts before the rest (an early accept). ttl_conflict: it has
 * ebgp-multihop and the group ttl-security, or it has ttl-security and the
 * group a configured ebgp-multihop.
 */
extern enum bgp_cfg_result bgp_neighbor_bind_rule(bool member, bool same_group, bool ttl_conflict,
						  struct bgp_cfg_out *out);
/*
 * Rule: the refusal of peer_group_bind() for a new neighbor. no_remote_as:
 * the group has a specified AS that is 0.
 */
extern enum bgp_cfg_result bgp_neighbor_bind_new_rule(bool no_remote_as, struct bgp_cfg_out *out);
/*
 * The checks of an address and of a name, in the order of the classic
 * handler: the self rule, the dynamic rule (an address) or the member name
 * rule (a name), the group found rule, then the bind rules with what
 * peer_group_bind() reads.
 */
extern enum bgp_cfg_result bgp_neighbor_member_set_check(struct bgp *bgp, union sockunion su,
							 const char *group_name,
							 struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_neighbor_interface_member_set_check(struct bgp *bgp,
								   const char *conf_if,
								   const char *group_name,
								   struct bgp_cfg_out *out);
/*
 * peer_group_bind() of the neighbor (an address: made when it is not
 * there) to the group, then bgp_need_listening() when the bind succeeded
 * and the group has an AS, also when the neighbor was a member of it
 * already. peer_group_bind() answers its errors before its first write:
 * BGP_CFG_REFUSED with the text of the classic CLI. A name that is no
 * neighbor and a group that is not there give the texts of their rules,
 * which the checks asked before.
 */
extern enum bgp_cfg_result bgp_neighbor_member_set(struct bgp *bgp, union sockunion su,
						   const char *group_name, struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_neighbor_interface_member_set(struct bgp *bgp, const char *conf_if,
							     const char *group_name,
							     struct bgp_cfg_out *out);

/*
 * Removing a neighbor, a group or a member, and listening. A removal
 * deletes the neighbor and then its doppelganger (the session of the
 * other direction) when that one is not deleted yet: peer_notify_unconfig()
 * and peer_delete() for each; while sessions are held the neighbor's one
 * decision tells both instead (bgp_session_unconfig(),
 * bgp_session_hold.h). Where the classic command says so, a removal
 * ends with the stop of the listening: in an instance of a VRF or a view
 * without a listen range in any of its groups and without a neighbor
 * whose AS is known, bgp_handle_socket() is called to close the socket of
 * the VRF (for a view: the one of the default VRF where no other instance
 * of it needs it) and the flag BGP_FLAG_VRF_MAY_LISTEN is removed. In the
 * base instance it does nothing.
 *
 * bgp_config_inprocess() is defined in bgp_vty.c (true while bgpd reads
 * its configuration at the start). Declared here, as bgp_vty.h does,
 * until the maintainer moves it: the warnings of a listen range are not
 * given while it is true.
 */
extern bool bgp_config_inprocess(void);

/* Rule: a peer-group of that name is there (removal). found: it is. */
extern enum bgp_cfg_result bgp_neighbor_group_unset_rule(bool found, struct bgp_cfg_out *out);
/*
 * Rule: a peer-group with listen ranges is not removed. ranges: the number
 * of its listen ranges of one address family. The classic check asks it
 * per address family, IPv4 first, and refuses at the first family with a
 * range, with the count of that family alone. Kept: the text has no space
 * behind its "%".
 */
extern enum bgp_cfg_result bgp_neighbor_group_listen_range_rule(const char *name, int ranges,
								struct bgp_cfg_out *out);

/* CLI: no neighbor <WORD|<A.B.C.D|X:X::X:X> [remote-as <ASNUM|internal|external|auto>]> */
/*
 * The address form. Kept: the AS of the command is not looked at. The
 * check: the dynamic rule for the neighbor of that address, OK when there
 * is none.
 */
extern enum bgp_cfg_result bgp_neighbor_address_unset_check(struct bgp *bgp, union sockunion su,
							    struct bgp_cfg_out *out);
/*
 * The neighbor of that address, when there is one: when it has extended
 * next-hop (PEER_FLAG_CAPABILITY_ENHE), bgp_zebra_terminate_radv(), then
 * the removal with its doppelganger. Then, also when there was no neighbor
 * (kept), the stop of the listening. A dynamic neighbor gives the text of
 * the dynamic rule and BGP_CFG_REFUSED, which the check asked before.
 */
extern enum bgp_cfg_result bgp_neighbor_address_unset(struct bgp *bgp, union sockunion su,
						      struct bgp_cfg_out *out);
/*
 * The name form. The check: OK for the name of a neighbor on an
 * interface. Else the group unset rule, then the listen range rule per
 * address family.
 */
extern enum bgp_cfg_result bgp_neighbor_name_unset_check(struct bgp *bgp, const char *name,
							 struct bgp_cfg_out *out);
/*
 * A neighbor on an interface of that name: bgp_zebra_terminate_radv() when
 * it has its interface, then the removal with its doppelganger, nothing
 * more (kept: no stop of the listening). Else the peer-group of that name:
 * peer_group_notify_unconfig(), peer_group_delete() (the group and its
 * members), then the stop of the listening. Else the text of the group
 * unset rule and BGP_CFG_REFUSED, which the check asked before. The
 * listen ranges of a group are the check's: this setter deletes a group
 * with ranges.
 */
extern enum bgp_cfg_result bgp_neighbor_name_unset(struct bgp *bgp, const char *name,
						   struct bgp_cfg_out *out);

/* CLI: no neighbor WORD interface [v6only] [peer-group PGNAME] [remote-as <ASNUM|internal|external|auto>] */
/* Rule: a neighbor on an interface of that name is there. found: it is. */
extern enum bgp_cfg_result bgp_neighbor_interface_unset_rule(bool found, struct bgp_cfg_out *out);
/* Kept: v6only, the group and the AS of the command are not looked at. */
extern enum bgp_cfg_result bgp_neighbor_interface_unset_check(struct bgp *bgp, const char *conf_if,
							      struct bgp_cfg_out *out);
/*
 * bgp_zebra_terminate_radv() when the neighbor has its interface, then the
 * removal with its doppelganger. Kept: no stop of the listening. A name
 * without a neighbor gives the text of the rule and BGP_CFG_REFUSED, which
 * the check asked before.
 */
extern enum bgp_cfg_result bgp_neighbor_interface_unset(struct bgp *bgp, const char *conf_if,
							struct bgp_cfg_out *out);

/* CLI: no neighbor WORD peer-group */
/* The group unset rule, then the listen range rule per address family. */
extern enum bgp_cfg_result bgp_neighbor_group_unset_check(struct bgp *bgp, const char *name,
							  struct bgp_cfg_out *out);
/*
 * peer_group_notify_unconfig(), peer_group_delete() (the group and its
 * members), then the stop of the listening. A group that is not there
 * gives the text of the group unset rule and BGP_CFG_REFUSED, which the
 * check asked before. A group with listen ranges is deleted (the check
 * refuses it).
 */
extern enum bgp_cfg_result bgp_neighbor_group_unset(struct bgp *bgp, const char *name,
						    struct bgp_cfg_out *out);

/* CLI: no neighbor <A.B.C.D|X:X::X:X|WORD> peer-group PGNAME */
/*
 * The neighbor is looked up by the classic handler (peer_lookup_vty(),
 * which prints its own texts and refuses a dynamic neighbor named by an
 * address, not one found by its host name). The check: the group found
 * rule for group_name. Kept: nothing checks that the neighbor is a member
 * of that group, or of any.
 */
extern enum bgp_cfg_result bgp_neighbor_member_unset_check(struct bgp *bgp, const char *group_name,
							   struct bgp_cfg_out *out);
/*
 * Kept: the neighbor is deleted, whatever group it is in, with the
 * settings of its own, a dynamic neighbor too (see the head of this
 * file). bgp_zebra_terminate_radv() when it has extended
 * next-hop, the removal with its doppelganger, then the stop of the
 * listening of bgp, the instance of peer. The answer of peer_delete() is
 * mapped as the classic handler did (it answers 0).
 */
extern enum bgp_cfg_result bgp_neighbor_member_unset(struct bgp *bgp, struct peer *peer,
						     struct bgp_cfg_out *out);

/* CLI: bgp listen range <A.B.C.D/M|X:X::X:X/M> peer-group PGNAME */
/*
 * The parse of the range, its two "Malformed" texts and apply_mask() stay
 * in the classic handler: range is the masked prefix.
 *
 * Rule: the same range is attached to another group. other_group: the
 * name of that group (NULL: none, or the group named by the command).
 */
extern enum bgp_cfg_result bgp_listen_range_attached_rule(const char *other_group,
							  struct bgp_cfg_out *out);
/* Rule: the range overlaps a listen range of a group of the instance. */
extern enum bgp_cfg_result bgp_listen_range_overlap_rule(bool overlap, struct bgp_cfg_out *out);
/*
 * In the order of the classic handler: the same range in a group of the
 * instance gives OK when it is the group of the command (an early accept:
 * nothing more is read), else the attached rule. Then the overlap rule
 * (a range that contains the given one or is contained in it, in any
 * group), then the group found rule.
 */
extern enum bgp_cfg_result bgp_listen_range_set_check(struct bgp *bgp, struct prefix range,
						      const char *group_name,
						      struct bgp_cfg_out *out);
/*
 * Kept: when the group has the range, nothing is called and the answer is
 * OK. Else bgp_need_listening(), then peer_group_listen_range_add(). It
 * refuses a group without an AS before its own first write. Kept: that
 * refusal comes behind bgp_need_listening(), so it gives
 * BGP_CFG_STORED_REFUSED with the text of the classic CLI. Behind the
 * refusal the listener of an instance other than the base instance
 * follows its neighbors and ranges (bgp_listen_follow()): it stays where
 * they want it, else it is closed and BGP_FLAG_VRF_MAY_LISTEN cleared.
 * The ranges are as they were.
 * Added, and while bgp_config_inprocess() is false, a range of length 0
 * of a group without a password gives a warning, with BGP_CFG_OK. A group
 * that is not there gives the text of the group found rule, which the
 * check asked before. The other refusals of the check are not asked again.
 */
extern enum bgp_cfg_result bgp_listen_range_set(struct bgp *bgp, struct prefix range,
						const char *group_name, struct bgp_cfg_out *out);

/* CLI: no bgp listen range <A.B.C.D/M|X:X::X:X/M> peer-group PGNAME */
/* Rule: the peer-group of the command is there. found: it is. */
extern enum bgp_cfg_result bgp_listen_range_group_rule(bool found, struct bgp_cfg_out *out);
/* The group rule. */
extern enum bgp_cfg_result bgp_listen_range_unset_check(struct bgp *bgp, const char *group_name,
							struct bgp_cfg_out *out);
/*
 * peer_group_listen_range_del() (the dynamic neighbors of the range are
 * deleted with it), then the stop of the listening, also when the range
 * was not there (kept). A range that is not there: BGP_CFG_STORED_REFUSED
 * with the text of the classic CLI, behind the stop of the listening (for
 * an instance that is not the default one and has no range and no
 * neighbor left, the socket closed and BGP_FLAG_VRF_MAY_LISTEN cleared):
 * the range is absent, as the removal promises, and the ranges are as
 * they were. A group that is not there gives the text of the
 * group rule, which the check asked before.
 */
extern enum bgp_cfg_result bgp_listen_range_unset(struct bgp *bgp, struct prefix range,
						  const char *group_name, struct bgp_cfg_out *out);

/*
 * CLI: bgp listen limit (1-65535)
 * CLI: no bgp listen limit [(1-65535)]
 * The handlers stay as they are: they call bgp_listen_limit_set() and
 * bgp_listen_limit_unset() of bgpd.c, which take no vty and refuse
 * nothing. Kept: the removal does not look at the number given.
 */

/* CLI: neighbor <A.B.C.D|X:X::X:X|WORD> password LINE */
/*
 * The neighbor or the group is looked up by the classic handler
 * (peer_and_group_lookup_vty(), which prints its own texts and refuses a
 * dynamic neighbor).
 *
 * Rule: the length of a password, from PEER_PASSWORD_MINLEN to
 * PEER_PASSWORD_MAXLEN.
 */
extern enum bgp_cfg_result bgp_neighbor_password_set_rule(size_t len, struct bgp_cfg_out *out);
/* The rule with the length of password. */
extern enum bgp_cfg_result bgp_neighbor_password_set_check(const char *password,
							   struct bgp_cfg_out *out);
/*
 * peer_password_set(). It refuses the length before its first write:
 * BGP_CFG_REFUSED with the text of the classic CLI. Kept: the flag is set
 * before the password is compared, also when it is the same. When
 * bgp_md5_set() answers a failure, for the neighbor or for any member of
 * a group (the walk goes on), the password is in place and the answer is
 * BGP_CFG_STORED_REFUSED with the text of the classic CLI.
 */
extern enum bgp_cfg_result bgp_neighbor_password_set(struct peer *peer, const char *password,
						     struct bgp_cfg_out *out);

/* CLI: no neighbor <A.B.C.D|X:X::X:X|WORD> password [LINE] */
/*
 * Kept: the password of the command is not looked at. peer_password_unset()
 * (it answers 0). Then, for a peer-group and while bgp_config_inprocess()
 * is false, a warning per listen range of length 0 of the group (IPv4
 * first, each family in the order of its list) when the group has no
 * password now. The answer is BGP_CFG_OK.
 */
extern enum bgp_cfg_result bgp_neighbor_password_unset(struct peer *peer, struct bgp_cfg_out *out);

/* Graceful restart, shutdown, role, attributes, BGP-LS. */

/*
 * The mode of graceful restart of a neighbor or of a peer-group (the
 * group's conf). Each setter gives its command to the state machine of
 * the peer (bgp_neighbor_graceful_restart(), bgp_fsm.c), which answers an
 * error before its first write, BGP_GR_NO_OPERATION where the command has
 * nothing to do in the mode in place (nothing written, no call), or
 * BGP_GR_SUCCESS with the mode changed. Only behind a change the setter
 * asks bgp_instance_gr_tell_zebra() for the instance of peer, unless said
 * otherwise. No setter has a check: the lookup of the neighbor is the
 * caller's, and no input of the classic CLI reaches an error of the
 * state machine (the mode PEER_INVALID is never in place).
 *
 * The results where the step changed the mode: BGP_CFG_OK when the
 * message to zebra was not due or succeeded, BGP_CFG_STORED_REFUSED with
 * "% Invalid value" when it failed (the new mode is in place). Where the
 * step had nothing to do: BGP_CFG_OK without a text. Where it answered an
 * error: the text of the classic CLI for it and BGP_CFG_REFUSED, unless
 * said otherwise.
 */
/* CLI: neighbor <A.B.C.D|X:X::X:X|WORD> graceful-restart */
/*
 * Behind a change the message, then the note "Graceful restart
 * configuration changed, reset this peer to take effect". Kept: an error
 * of the step gives BGP_CFG_OK without a text, as the classic handler
 * answered it.
 */
extern enum bgp_cfg_result bgp_neighbor_gr_restarter_set(struct peer *peer,
							 struct bgp_cfg_out *out);
/* CLI: no neighbor <A.B.C.D|X:X::X:X|WORD> graceful-restart */
/*
 * Kept as the classic handler did it, whatever the step answered: the
 * message to zebra when due, then the note, also where the step had
 * nothing to do. A failed message is not looked at (BGP_CFG_OK). The
 * result is the step's: an error gives its text behind the note and
 * BGP_CFG_REFUSED.
 */
extern enum bgp_cfg_result bgp_neighbor_gr_restarter_unset(struct peer *peer,
							   struct bgp_cfg_out *out);
/* CLI: neighbor <A.B.C.D|X:X::X:X|WORD> graceful-restart-helper */
/* CLI: no neighbor <A.B.C.D|X:X::X:X|WORD> graceful-restart-helper */
/* Behind a change the message, then the note, then the text of a failed message. */
extern enum bgp_cfg_result bgp_neighbor_gr_helper_set(struct peer *peer, struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_neighbor_gr_helper_unset(struct peer *peer, struct bgp_cfg_out *out);
/* CLI: neighbor <A.B.C.D|X:X::X:X|WORD> graceful-restart-disable */
/* CLI: no neighbor <A.B.C.D|X:X::X:X|WORD> graceful-restart-disable */
/*
 * No note. The set calls, behind a change and before the message,
 * bgp_peer_gr_flags_update() for peer once more while the startup timer
 * of the instance is scheduled or BGP restarts gracefully.
 */
extern enum bgp_cfg_result bgp_neighbor_gr_disabled_set(struct peer *peer, struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_neighbor_gr_disabled_unset(struct peer *peer,
							  struct bgp_cfg_out *out);

/* CLI: [no$no] neighbor <A.B.C.D|X:X::X:X|WORD>$neighbor_str graceful-shutdown */
/*
 * The check is the one of the flag helper above
 * (bgp_neighbor_flag_set_check() and bgp_neighbor_flag_unset_check() with
 * PEER_FLAG_GRACEFUL_SHUTDOWN). The setter calls bgp_neighbor_flag_set()
 * or bgp_neighbor_flag_unset() with that flag and returns its result.
 * Only when that is BGP_CFG_OK it then calls, for a neighbor,
 * bgp_clear_peer_soft_in() with the instance of peer and name, and for a
 * group bgp_clear_group_soft_in() with the instance and name (bgp_clear.h
 * says what they look up, call and print, into out). name is the neighbor
 * or the group as the caller looked it up, the text of the classic
 * command: the clear looks it up again by that text, as the classic
 * command did. A neighbor on an interface that was found by the address
 * of its other end is cleared by that address, not by the name of its
 * interface. Behind the clear it calls, for the neighbor or for each
 * member of the group in the order of its list, update_group_adjust_peer()
 * and bgp_announce_route() in each address family that is activated and
 * has its peer_af.
 */
extern enum bgp_cfg_result bgp_neighbor_graceful_shutdown_set(struct peer *peer, const char *name,
							      struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_neighbor_graceful_shutdown_unset(struct peer *peer, const char *name,
								struct bgp_cfg_out *out);

/*
 * CLI: neighbor <A.B.C.D|X:X::X:X|WORD>$neighbor local-role
 * <provider|rs-server|rs-client|customer|peer>$role
 */
/*
 * CLI: neighbor <A.B.C.D|X:X::X:X|WORD>$neighbor local-role
 * <provider|rs-server|rs-client|customer|peer>$role strict-mode
 */
/*
 * Rule: a role is set for an external session only. external: the sort
 * of the neighbor, or of one member of the group, is BGP_PEER_EBGP.
 */
extern enum bgp_cfg_result bgp_neighbor_role_set_rule(bool external, struct bgp_cfg_out *out);
/*
 * The check: for a neighbor the rule with its sort (the field
 * peer->sort, as peer_role_set() reads it), for a group the rule with the
 * sort of each member in the order of the group's list up to the first
 * refusal (a group without members is accepted).
 */
extern enum bgp_cfg_result bgp_neighbor_role_set_check(struct peer *peer, struct bgp_cfg_out *out);
/*
 * role is one of ROLE_PROVIDER, ROLE_RS_SERVER, ROLE_RS_CLIENT,
 * ROLE_CUSTOMER, ROLE_PEER. peer_role_set() with role and strict_mode,
 * which answers its refusal before its first write (BGP_CFG_REFUSED with
 * the text of the classic CLI, nothing more is called). Else
 * bgp_neighbor_capability_send() of the role capability (SET), then
 * peer_clear_soft() in both directions in IPv4 unicast and in IPv6
 * unicast, of peer or of each member of the group in the order of its
 * list. The answers of the clears are not looked at.
 */
extern enum bgp_cfg_result bgp_neighbor_role_set(struct peer *peer, uint8_t role, bool strict_mode,
						 struct bgp_cfg_out *out);
/*
 * CLI: no neighbor <A.B.C.D|X:X::X:X|WORD>$neighbor local-role
 * <provider|rs-server|rs-client|customer|peer> [strict-mode]
 */
/*
 * Kept: the role the command names is not looked at. peer_role_unset()
 * (it answers CMD_SUCCESS on its one path), then the capability (UNSET)
 * and the clears as above, also when peer had no role. The role value
 * itself (peer->local_role) stays. BGP_CFG_OK.
 */
extern enum bgp_cfg_result bgp_neighbor_role_unset(struct peer *peer);

/*
 * The path attributes that a neighbor or a group (the group's conf, not
 * its members) discards (peer->discard_attrs) or treats as withdraw
 * (peer->withdraw_attrs) in the UPDATE messages it receives. attrs are
 * count attribute type numbers (1 to 255) in the order the command named
 * them, a number may stand twice.
 *
 * A rule decides for one attribute: BGP_CFG_REFUSED with its text for an
 * attribute that cannot be ignored at all (ORIGIN, AS_PATH, NEXT_HOP,
 * MULTI_EXIT_DISC, MP_REACH_NLRI, MP_UNREACH_NLRI, EXT_COMMUNITIES, OTC),
 * tested first, then for LOCAL_PREF, ORIGINATOR_ID and CLUSTER_LIST when
 * external is false (the neighbor's sort, the field peer->sort, is not
 * BGP_PEER_EBGP), else BGP_CFG_OK. The texts name the attribute by
 * bgp_path_attribute_type_name().
 *
 * A setter has no check: the lookup of the neighbor is the caller's, and
 * no attribute refuses the command. The set first takes every attribute
 * of its table off, the removal takes off only the ones it names, or all
 * when count is 0 (the classic `no` form without numbers). Then, per
 * attribute in order, the rule with the sort of peer: a refused attribute
 * is passed over with its text (kept: it is printed also by a removal),
 * else it is set or taken off. Behind the walk peer_clear_soft() inbound
 * for peer in every address family (FOREACH_AFI_SAFI), whose answers are
 * not looked at. BGP_CFG_OK, also where every attribute was refused
 * (kept: a set of only refused attributes leaves the table empty).
 */
/* CLI: neighbor <A.B.C.D|X:X::X:X|WORD>$neighbor path-attribute discard (1-255)... */
/* CLI: no neighbor <A.B.C.D|X:X::X:X|WORD>$neighbor path-attribute discard [(1-255)] */
extern enum bgp_cfg_result bgp_neighbor_path_attribute_discard_rule(uint8_t attr, bool external,
								    struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_neighbor_path_attribute_discard_set(struct peer *peer,
								   const uint8_t *attrs, int count,
								   struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_neighbor_path_attribute_discard_unset(struct peer *peer,
								     const uint8_t *attrs,
								     int count,
								     struct bgp_cfg_out *out);
/*
 * CLI: neighbor <A.B.C.D|X:X::X:X|WORD>$neighbor path-attribute
 * treat-as-withdraw (1-255)...
 */
/*
 * CLI: no neighbor <A.B.C.D|X:X::X:X|WORD>$neighbor path-attribute
 * treat-as-withdraw (1-255)...
 */
/*
 * The classic removal always names attributes: its count 0 (all) is
 * reached by no classic input.
 */
extern enum bgp_cfg_result
bgp_neighbor_path_attribute_treat_as_withdraw_rule(uint8_t attr, bool external,
						   struct bgp_cfg_out *out);
extern enum bgp_cfg_result
bgp_neighbor_path_attribute_treat_as_withdraw_set(struct peer *peer, const uint8_t *attrs,
						  int count, struct bgp_cfg_out *out);
extern enum bgp_cfg_result
bgp_neighbor_path_attribute_treat_as_withdraw_unset(struct peer *peer, const uint8_t *attrs,
						    int count, struct bgp_cfg_out *out);

/*
 * The BGP-LS link ids of a neighbor or of a group (the group's conf, not
 * its members): the value (peer->ls_local_link_id, peer->ls_remote_link_id)
 * and its flag in peer->flags (PEER_FLAG_LS_LOCAL_LINK_ID,
 * PEER_FLAG_LS_REMOTE_LINK_ID), written directly (no flag override, nothing
 * passed to the members). No check, no refusal, no text: BGP_CFG_OK.
 *
 * The set does nothing when the flag is set with this value, the removal
 * nothing when the flag is not set. Else, when the instance of peer has
 * BGP-LS (bgp->ls_info) with distribution enabled,
 * bgp_ls_withdraw_bgp_link() for the instance and peer before the write
 * and bgp_ls_originate_bgp_link() after it, whose answers are not looked
 * at. The instance of peer is the one of the classic handler's node: its
 * lookup found peer there.
 */
/* CLI: neighbor <A.B.C.D|X:X::X:X|WORD>$peer_str local-link-id (1-4294967295)$link_id */
/* CLI: no neighbor <A.B.C.D|X:X::X:X|WORD>$peer_str local-link-id [(1-4294967295)$link_id] */
/* Kept: the removal does not look at the value it names. The value is set to 0. */
extern enum bgp_cfg_result bgp_neighbor_ls_local_link_id_set(struct peer *peer, uint32_t link_id);
extern enum bgp_cfg_result bgp_neighbor_ls_local_link_id_unset(struct peer *peer);
/* CLI: neighbor <A.B.C.D|X:X::X:X|WORD>$peer_str remote-link-id (1-4294967295)$link_id */
/* CLI: no neighbor <A.B.C.D|X:X::X:X|WORD>$peer_str remote-link-id [(1-4294967295)$link_id] */
/* Kept: as for the local link id. */
extern enum bgp_cfg_result bgp_neighbor_ls_remote_link_id_set(struct peer *peer, uint32_t link_id);
extern enum bgp_cfg_result bgp_neighbor_ls_remote_link_id_unset(struct peer *peer);

/*
 * Calls of the model's owners (bgpd/bgp_model_neighbor.c) that no classic
 * command has: each takes a configured peer in no group (peer->group NULL
 * and not a group's conf), which it asserts.
 */

/*
 * The whole BFD configuration of a peer, as one resolved value: the
 * session timers, the control plane bit, the profile (empty: none),
 * strict mode (wait-for-bfd-up) and its hold time.
 */
struct bgp_neighbor_bfd {
	uint8_t detect_multiplier;
	uint32_t min_rx;
	uint32_t min_tx;
	bool cbit;
	bool strict;
	uint32_t hold_time;
	char profile[BFD_PROFILE_NAME_LEN];
};

/*
 * Make the BFD of peer wanted: its BFD configuration made where it has
 * none (bgp_peer_configure_bfd(), manual), every value of wanted written,
 * PEER_FLAG_BFD_STRICT set or unset (no session action:
 * peer_change_none), then bgp_peer_config_apply() once, which hands the
 * configuration to the BFD session and installs it. Without strict mode a
 * connection that strict mode holds (PEER_STATUS_BFD_STRICT_HOLD) is
 * released (bgp_bfd_strict_hold_release()): nothing would release it
 * before its hold timer. Always BGP_CFG_OK.
 */
extern enum bgp_cfg_result bgp_neighbor_bfd_apply(struct peer *peer,
						  const struct bgp_neighbor_bfd *wanted);

/*
 * The removal of the BFD of peer: bgp_peer_remove_bfd_config() (nothing
 * without BFD), PEER_FLAG_BFD_STRICT unset, and a held connection
 * released: the removal cancels the hold timer, which would have released
 * it. Always BGP_CFG_OK.
 */
extern enum bgp_cfg_result bgp_neighbor_bfd_remove(struct peer *peer);

/*
 * Install the TCP MD5 key of peer, which is stored (peer->password), on
 * the listen sockets again: bgp_md5_set(), which sets peer->md5_installed
 * on success. No session action: the key counts for the next connection.
 * A failure: BGP_CFG_REFUSED with the text of BGP_ERR_TCPSIG_FAILED, the
 * mark stays unset and the next apply tries again. A peer whose address is
 * not known yet (BGP_CONNECTION_SU_UNSPEC) has nothing to install:
 * BGP_CFG_OK.
 */
extern enum bgp_cfg_result bgp_neighbor_password_install(struct peer *peer,
							 struct bgp_cfg_out *out);

/*
 * The sections below are of the commands of a neighbor in an address family
 * (the nodes of `address-family ...`). Their setters are
 * bgp_neighbor_af_<leaf>_set() and bgp_neighbor_af_<leaf>_unset() and
 * take the peer that the caller looked up (as above) and the address
 * family: (struct peer *peer, afi_t afi, safi_t safi, ...). The mapping
 * of the node of a session to afi and safi (bgp_node_afi(),
 * bgp_node_safi()) stays in the handlers. No setter derives a key from
 * peer->host or peer->conf_if where the classic code looked something up
 * by the text of the command.
 */

/* Flags of a neighbor in an address family. */

/*
 * The flags of a neighbor or of a peer-group in an address family
 * (peer->af_flags[afi][safi]). The helper of the classic commands
 * (peer_af_flag_modify_vty() with peer_af_flag_set_vty() and
 * peer_af_flag_unset_vty() in bgp_vty.c) looks the neighbor up by the text
 * the operator typed and calls the setters below. Its handlers stay as
 * they are:
 * CLI: neighbor <A.B.C.D|X:X::X:X|WORD> next-hop-self
 * CLI: no neighbor <A.B.C.D|X:X::X:X|WORD> next-hop-self
 * CLI: neighbor <A.B.C.D|X:X::X:X|WORD> next-hop-self force
 * CLI: no neighbor <A.B.C.D|X:X::X:X|WORD> next-hop-self force
 * CLI: neighbor <A.B.C.D|X:X::X:X|WORD> as-override
 * CLI: no neighbor <A.B.C.D|X:X::X:X|WORD> as-override
 * CLI: neighbor <A.B.C.D|X:X::X:X|WORD> remove-private-AS
 * CLI: neighbor <A.B.C.D|X:X::X:X|WORD> remove-private-AS all
 * CLI: neighbor <A.B.C.D|X:X::X:X|WORD> remove-private-AS replace-AS
 * CLI: neighbor <A.B.C.D|X:X::X:X|WORD> remove-private-AS all replace-AS
 * CLI: no neighbor <A.B.C.D|X:X::X:X|WORD> remove-private-AS
 * CLI: no neighbor <A.B.C.D|X:X::X:X|WORD> remove-private-AS all
 * CLI: no neighbor <A.B.C.D|X:X::X:X|WORD> remove-private-AS replace-AS
 * CLI: no neighbor <A.B.C.D|X:X::X:X|WORD> remove-private-AS all replace-AS
 * CLI: neighbor <A.B.C.D|X:X::X:X|WORD> send-community
 * CLI: no neighbor <A.B.C.D|X:X::X:X|WORD> send-community
 * CLI: [no$no] neighbor <A.B.C.D|X:X::X:X|WORD>$neighbor send-community extended rpki
 * CLI: neighbor <A.B.C.D|X:X::X:X|WORD> soft-reconfiguration inbound
 * CLI: no neighbor <A.B.C.D|X:X::X:X|WORD> soft-reconfiguration inbound
 * CLI: neighbor <A.B.C.D|X:X::X:X|WORD> route-reflector-client
 * CLI: no neighbor <A.B.C.D|X:X::X:X|WORD> route-reflector-client
 * CLI: neighbor <A.B.C.D|X:X::X:X|WORD> route-server-client
 * CLI: no neighbor <A.B.C.D|X:X::X:X|WORD> route-server-client
 * CLI: neighbor <A.B.C.D|X:X::X:X|WORD> nexthop-local unchanged
 * CLI: no neighbor <A.B.C.D|X:X::X:X|WORD> nexthop-local unchanged
 * CLI: neighbor <A.B.C.D|X:X::X:X|WORD> disable-addpath-rx
 * CLI: no neighbor <A.B.C.D|X:X::X:X|WORD> disable-addpath-rx
 * The handlers of send-community by type and of the encapsulation flags
 * of the vpn nodes call the same helper (see below). The setters of ORF,
 * attribute-unchanged, encapsulation-srv6 and paths-limit below call
 * these. Two handlers call the setters directly, with the peer they
 * looked up:
 * CLI: [no$no] neighbor <A.B.C.D|X:X::X:X|WORD>$neighbor upa
 * CLI: [no$no] neighbor <A.B.C.D|X:X::X:X|WORD>$neighbor accept-own
 */
/*
 * Rule: the refusals of peer_af_flag_modify() by the sort of the neighbor,
 * the same for a set and a removal, in its order: route-reflector-client
 * (PEER_FLAG_REFLECTOR_CLIENT) of a neighbor that is not internal (the
 * text of BGP_ERR_NOT_INTERNAL_PEER), remove-private-AS
 * (PEER_FLAG_REMOVE_PRIVATE_AS only, not its forms with all or replace-AS,
 * which are flags of their own) of an internal one
 * (BGP_ERR_REMOVE_PRIVATE_AS), as-override of an internal one
 * (BGP_ERR_AS_OVERRIDE). internal: the sort is BGP_PEER_IBGP (a group or a
 * neighbor without an AS, BGP_PEER_INTERNAL, and a neighbor of the
 * confederation, BGP_PEER_CONFED, are not internal here).
 *
 * No check of the classic CLI asks the rule: peer_af_flag_modify()
 * computes the sort (peer_sort(), which writes peer->sort) before these
 * refusals, for a set and a removal, and a later command reads that cached
 * sort (path-attribute). A check in front of the setter that refused from
 * the cached sort would skip that write and could refuse where the
 * computed sort accepts.
 */
extern enum bgp_cfg_result bgp_neighbor_af_flag_rule(uint64_t flag, bool internal,
						     struct bgp_cfg_out *out);
/*
 * peer_af_flag_set() or peer_af_flag_unset() of flag in afi and safi for
 * peer (the conf for a group). Its refusals come before any write of a
 * flag: BGP_CFG_REFUSED with the text the classic CLI prints for the code,
 * and the flag is not set or removed. In the order of peer_af_flag_modify():
 * a flag that is not in its list (peer_af_flag_action_list) is refused
 * first, before peer_sort(), so the cached sort stays as it was, also when
 * it is stale; then peer_sort() writes the cached sort of peer from the
 * configuration, and the rule's three refusals follow, which leave that
 * written sort. Every flag the commands above give is in the list, so no
 * command reaches "Invalid flag".
 *
 * Kept from the classic CLI (bgpd.c): the removal of a flag that is not
 * set, and a set of a flag that is, changes no flag of a neighbor but
 * writes its mark of an own setting (af_flags_override) as a change
 * would (a group's conf has no such shortcut: the walk over its members
 * runs); in l2vpn evpn
 * next-hop-self and its force form clear PEER_FLAG_NEXTHOP_UNCHANGED and
 * their removal sets it; route-server-client sets
 * PEER_FLAG_NEXTHOP_UNCHANGED with it and its removal clears it; the
 * removal of the plain remove-private-AS leaves its other forms. For an
 * Established session peer_af_flag_modify() calls peer_change_action()
 * with the type of change of the flag, for the removal of
 * soft-reconfiguration bgp_clear_adj_in() instead unless
 * bgp_adj_in_needed(), and for a group the same for each member whose flag
 * changes.
 */
extern enum bgp_cfg_result bgp_neighbor_af_flag_set(struct peer *peer, afi_t afi, safi_t safi,
						    uint64_t flag, struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_neighbor_af_flag_unset(struct peer *peer, afi_t afi, safi_t safi,
						      uint64_t flag, struct bgp_cfg_out *out);

/*
 * The commands below make one or more flag calls through the setters
 * above, with the peer their handler looked up by the text the operator
 * typed (the classic code looked it up again by that text for each call,
 * and found the same peer: peer_lookup() finds only a configured neighbor,
 * and no flag call deletes one). None of their flags is refused by
 * peer_af_flag_modify() (it refuses an unknown flag and three flags by
 * the sort, none of them here), so on every input today each flag call
 * answers OK. Where a command makes several calls, its result says per
 * flag what is stored: OK when no call refused, BGP_CFG_STORED_REFUSED when
 * one refused and another answered OK (that flag is in place), a plain
 * BGP_CFG_REFUSED when every call refused. The text of a refused call is
 * added when the call returns.
 */
/*
 * The kinds of send-community and the encapsulation flags of the vpn nodes
 * are flag calls of the helper above, by the text of the command, from
 * handlers that stay as they are (`both` and `all` OR the CMD codes of two
 * or three calls):
 * CLI: neighbor <A.B.C.D|X:X::X:X|WORD> send-community <both|all|extended|standard|large>
 * CLI: no neighbor <A.B.C.D|X:X::X:X|WORD> send-community <both|all|extended|standard|large>
 * CLI: [no] neighbor <A.B.C.D|X:X::X:X|WORD>$peer_str <encapsulation-srv6$srv6|encapsulation-mpls$mpls>
 */
/*
 * CLI: neighbor <A.B.C.D|X:X::X:X|WORD> capability orf prefix-list <both|send|receive>
 * CLI: no neighbor <A.B.C.D|X:X::X:X|WORD> capability orf prefix-list <both|send|receive>
 * The flag calls of the directions given (send: PEER_FLAG_ORF_PREFIX_SM,
 * receive: PEER_FLAG_ORF_PREFIX_RM, in that order; `both` is both), then
 * bgp_capability_send() of CAPABILITY_CODE_ORF with CAPABILITY_ACTION_SET
 * or _UNSET for the session of peer (for a group its conf, not its
 * members), also after a refusal of a flag call.
 */
extern enum bgp_cfg_result bgp_neighbor_af_orf_prefix_set(struct peer *peer, afi_t afi,
							  safi_t safi, bool send, bool receive,
							  struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_neighbor_af_orf_prefix_unset(struct peer *peer, afi_t afi,
							    safi_t safi, bool send, bool receive,
							    struct bgp_cfg_out *out);
/*
 * CLI: neighbor <A.B.C.D|X:X::X:X|WORD> attribute-unchanged [{as-path|next-hop|med}]
 * CLI: no neighbor <A.B.C.D|X:X::X:X|WORD> attribute-unchanged [{as-path|next-hop|med}]
 * The flags PEER_FLAG_AS_PATH_UNCHANGED, PEER_FLAG_NEXTHOP_UNCHANGED and
 * PEER_FLAG_MED_UNCHANGED, in that order; none of the three named means
 * all three. The set sets each named flag and removes each other one
 * only where peer_af_flag_check() finds it set (no call for one that is
 * not: such a call would write the mark of an own setting). The removal
 * removes each named flag, set or not. Kept: in l2vpn evpn a neighbor
 * holds next-hop-unchanged from its creation, and a set that does not
 * name next-hop removes it.
 */
extern enum bgp_cfg_result bgp_neighbor_af_attr_unchanged_set(struct peer *peer, afi_t afi,
							      safi_t safi, bool as_path,
							      bool next_hop, bool med,
							      struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_neighbor_af_attr_unchanged_unset(struct peer *peer, afi_t afi,
								safi_t safi, bool as_path,
								bool next_hop, bool med,
								struct bgp_cfg_out *out);
/*
 * CLI: [no] neighbor <X:X::X:X|WORD>$neighbor <encapsulation-srv6|encapsulation-srv6-relax>$encap
 * One of two flags, PEER_FLAG_CONFIG_ENCAPSULATION_SRV6 or (relax)
 * PEER_FLAG_CONFIG_ENCAPSULATION_SRV6_RELAX. "Configured" is
 * peergroup_af_flag_check(): for a member of a peer-group its mark of an
 * own setting, so a flag the member holds from its group is not
 * configured. The handler passes SAFI_UNICAST whatever its node (it is
 * installed in IPv4 and IPv6 unicast only).
 *
 * Rule of the set: the form configured is accepted (and the setter does
 * nothing), else either form configured is refused ("% Peer is already
 * configured, unset it first.").
 */
extern enum bgp_cfg_result bgp_neighbor_af_encap_srv6_set_rule(bool configured,
							       bool either_configured,
							       struct bgp_cfg_out *out);
/* Rule of the removal: the form not configured is refused ("% Peer is not configured."). */
extern enum bgp_cfg_result bgp_neighbor_af_encap_srv6_unset_rule(bool configured,
								 struct bgp_cfg_out *out);
/*
 * The checks read the flags with peergroup_af_flag_check() in the order
 * of the classic handler (the form given, then encapsulation-srv6, then
 * the relaxed form) and ask the rules. They change nothing.
 */
extern enum bgp_cfg_result bgp_neighbor_af_encap_srv6_set_check(struct peer *peer, afi_t afi,
								safi_t safi, bool relax,
								struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_neighbor_af_encap_srv6_unset_check(struct peer *peer, afi_t afi,
								  safi_t safi, bool relax,
								  struct bgp_cfg_out *out);
/*
 * The set: nothing for the form configured, else its flag call. The
 * removal: its flag call.
 */
extern enum bgp_cfg_result bgp_neighbor_af_encap_srv6_set(struct peer *peer, afi_t afi, safi_t safi,
							  bool relax, struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_neighbor_af_encap_srv6_unset(struct peer *peer, afi_t afi,
							    safi_t safi, bool relax,
							    struct bgp_cfg_out *out);
/*
 * CLI: neighbor <A.B.C.D|X:X::X:X|WORD>$neighbor addpath-rx-paths-limit (1-65535)$paths_limit
 * CLI: no neighbor <A.B.C.D|X:X::X:X|WORD>$neighbor addpath-rx-paths-limit [(1-65535)]
 * The flag call of PEER_FLAG_ADDPATH_RX_PATHS_LIMIT, then the limit of
 * paths to receive (addpath_paths_limit[afi][safi].send) written, limit
 * for the set and 0 for the removal (the removal takes no limit: the one
 * typed is not compared), then bgp_capability_send() of
 * CAPABILITY_CODE_PATHS_LIMIT for the session of peer: SET for the set,
 * UNSET and then SET for the removal. The limit is written and the
 * capability sent whatever the flag call answered: a refusal of it is
 * BGP_CFG_STORED_REFUSED (the limit is in place). A group's limit is not
 * copied to its members, which take the flag (by reading: bgpd.c copies
 * the limit in peer_xfer_config() only).
 */
extern enum bgp_cfg_result bgp_neighbor_af_paths_limit_set(struct peer *peer, afi_t afi,
							   safi_t safi, uint16_t limit,
							   struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_neighbor_af_paths_limit_unset(struct peer *peer, afi_t afi,
							     safi_t safi, struct bgp_cfg_out *out);

/* Policies of a neighbor in an address family. */

/*
 * The filters of a neighbor or of a peer-group in an address family:
 * distribute-list, prefix-list, filter-list, route-map, unsuppress-map and
 * advertise-map. Each setter calls one function of bgpd.c (or of
 * bgp_conditional_adv.c) with the values given, and answers what the
 * classic CLI answered for that function's code: the text of
 * bgp_cfg_error_text() and BGP_CFG_REFUSED for a code that has one, else
 * BGP_CFG_OK (bgp_vty_return() of the classic helpers). Every error of
 * these callees comes before their first write (the callee named at each
 * setter), so no setter here has a STORED result.
 *
 * direct is the direction as bgpd.c takes it: FILTER_IN or FILTER_OUT for
 * the lists, RMAP_IN or RMAP_OUT for the route-map (both are 0 and 1). The
 * callees refuse any other value with BGP_ERR_INVALID_VALUE ("% Invalid
 * value") before they write. The classic helpers parse only "in" and "out",
 * so no command of the classic CLI reaches that refusal (each helper starts
 * from the IN value and sets OUT only for a text starting with "o").
 *
 * The callees store the name given and, in the same place, the object of
 * that name that exists now (an access-list, a prefix-list or an AS path
 * list of that name, looked up by the callee; a route-map that the CALLER
 * hands over, NULL when there is none). A name that names nothing is
 * stored as well. The removals take no name: they remove what is
 * configured in that direction, whatever name the command was given.
 *
 * On a peer-group the callees store the value on the group and then on
 * every member that has no value of its own (the member's override flag);
 * a member's own value stays. The removal on a member gives it the value
 * of its group again. Every set and removal calls peer_on_policy_change()
 * (bgpd.c) for each neighbor whose value it wrote (not for the group's
 * conf, except for the advertise-map, see there), outbound for a direction
 * out, for the unsuppress-map and for the advertise-map, inbound else.
 */

/*
 * Rules: a distribute-list and a prefix-list are not configured on one
 * neighbor in one direction together (BGP_ERR_PEER_FILTER_CONFLICT,
 * "% Prefix/distribute list can not co-exist"). The rule of each command
 * takes whether the OTHER list is configured in that direction now.
 */
extern enum bgp_cfg_result bgp_neighbor_af_distribute_list_set_rule(bool prefix_list,
								    struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_neighbor_af_prefix_list_set_rule(bool distribute_list,
								struct bgp_cfg_out *out);

/*
 * CLI: neighbor <A.B.C.D|X:X::X:X|WORD> distribute-list ACCESSLIST_NAME <in|out>
 * CLI: no neighbor <A.B.C.D|X:X::X:X|WORD> distribute-list ACCESSLIST_NAME <in|out>
 *
 * The check asks the rule with the prefix-list of peer in direct as peer
 * holds it: for a member that is also the one copied from its group. It
 * answers BGP_CFG_OK for a direct that is neither FILTER_IN nor FILTER_OUT
 * (the setter refuses that first, as peer_distribute_set() does).
 *
 * The setters call peer_distribute_set() and peer_distribute_unset().
 * peer_distribute_set() refuses a direct that is not FILTER_IN or
 * FILTER_OUT, then a neighbor or group that holds a prefix-list in direct,
 * both before its first write. Kept: on a group it writes the members
 * without that test, so a member with a prefix-list of its own gets the
 * group's distribute-list beside it. peer_distribute_unset() refuses only
 * the direct.
 */
extern enum bgp_cfg_result bgp_neighbor_af_distribute_list_set_check(struct peer *peer, afi_t afi,
								     safi_t safi, int direct,
								     struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_neighbor_af_distribute_list_set(struct peer *peer, afi_t afi,
							       safi_t safi, int direct,
							       const char *name,
							       struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_neighbor_af_distribute_list_unset(struct peer *peer, afi_t afi,
								 safi_t safi, int direct,
								 struct bgp_cfg_out *out);

/*
 * CLI: neighbor <A.B.C.D|X:X::X:X|WORD> prefix-list WORD <in|out>
 * CLI: no neighbor <A.B.C.D|X:X::X:X|WORD> prefix-list WORD <in|out>
 *
 * The same as the distribute-list with the two lists exchanged: the check
 * asks the rule with the distribute-list of peer in direct, the setters
 * call peer_prefix_list_set() and peer_prefix_list_unset(), which refuse
 * as their distribute-list twins do, before their first write. Kept: a
 * member with a distribute-list of its own gets its group's prefix-list
 * beside it.
 */
extern enum bgp_cfg_result bgp_neighbor_af_prefix_list_set_check(struct peer *peer, afi_t afi,
								 safi_t safi, int direct,
								 struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_neighbor_af_prefix_list_set(struct peer *peer, afi_t afi,
							   safi_t safi, int direct,
							   const char *name,
							   struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_neighbor_af_prefix_list_unset(struct peer *peer, afi_t afi,
							     safi_t safi, int direct,
							     struct bgp_cfg_out *out);

/*
 * CLI: neighbor <A.B.C.D|X:X::X:X|WORD> filter-list AS_PATH_FILTER_NAME <in|out>
 * CLI: no neighbor <A.B.C.D|X:X::X:X|WORD> filter-list AS_PATH_FILTER_NAME <in|out>
 *
 * The setters call peer_aslist_set() and peer_aslist_unset(), which refuse
 * only the direct, before their first write.
 */
extern enum bgp_cfg_result bgp_neighbor_af_filter_list_set(struct peer *peer, afi_t afi,
							   safi_t safi, int direct,
							   const char *name,
							   struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_neighbor_af_filter_list_unset(struct peer *peer, afi_t afi,
							     safi_t safi, int direct,
							     struct bgp_cfg_out *out);

/*
 * CLI: neighbor <A.B.C.D|X:X::X:X|WORD> route-map RMAP_NAME <in|out>
 * CLI: no neighbor <A.B.C.D|X:X::X:X|WORD> route-map RMAP_NAME <in|out>
 *
 * route_map is the route-map named name as the caller looked it up, NULL
 * when there is none: the classic helper looks it up with
 * route_map_lookup_warn_noexist(), whose note for a shell session stays in
 * the helper. The setters call peer_route_map_set() and
 * peer_route_map_unset(), which refuse only the direct, before their first
 * write. Kept: peer_route_map_set() does nothing at all, also not on the
 * members of a group and not peer_on_policy_change(), when the neighbor or
 * group holds a route-map of the same name in direct.
 */
extern enum bgp_cfg_result bgp_neighbor_af_route_map_set(struct peer *peer, afi_t afi, safi_t safi,
							 int direct, const char *name,
							 struct route_map *route_map,
							 struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_neighbor_af_route_map_unset(struct peer *peer, afi_t afi,
							   safi_t safi, int direct,
							   struct bgp_cfg_out *out);

/*
 * CLI: neighbor <A.B.C.D|X:X::X:X|WORD> unsuppress-map WORD
 * CLI: no neighbor <A.B.C.D|X:X::X:X|WORD> unsuppress-map WORD
 *
 * route_map as for the route-map. The setters call
 * peer_unsuppress_map_set() and peer_unsuppress_map_unset(), which answer
 * 0 on every path.
 */
extern enum bgp_cfg_result bgp_neighbor_af_unsuppress_map_set(struct peer *peer, afi_t afi,
							      safi_t safi, const char *name,
							      struct route_map *route_map,
							      struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_neighbor_af_unsuppress_map_unset(struct peer *peer, afi_t afi,
								safi_t safi,
								struct bgp_cfg_out *out);

/*
 * CLI: [no$no] neighbor <A.B.C.D|X:X::X:X|WORD>$neighbor advertise-map RMAP_NAME$advertise_str <exist-map|non-exist-map>$exist RMAP_NAME$condition_str
 *
 * advertise_map and condition_map as route_map above, condition is
 * CONDITION_EXIST or CONDITION_NON_EXIST. The setter calls
 * peer_advertise_map_set() (bgp_conditional_adv.c), which answers 0 on
 * every path. Unlike the other filters it also calls
 * peer_on_policy_change() for the group's conf, and
 * bgp_conditional_adv_recount() for each neighbor or conf that had no
 * advertise-map: the count of the instance is the number of neighbor
 * families that hold one (the conf of a group is not counted).
 *
 * The removal takes no names and no condition: the classic helper hands
 * the typed ones to peer_advertise_map_unset(), which reads none of them
 * (it hands them to peer_advertise_map_filter_update() with set false,
 * whose removal path reads only peer, afi and safi, and to no other
 * callee). The setter passes NULL and CONDITION_EXIST. The callee answers
 * 0 on every path and does nothing when the neighbor or group holds no
 * advertise-map. Whatever names the command was given, the advertise-map
 * in place is removed. A member takes its group's whole condition (the
 * advertise-map, the condition map and the condition) through
 * peer_advertise_map_filter_update(), or holds none when the group has
 * none; either way the count is derived again.
 */
extern enum bgp_cfg_result
bgp_neighbor_af_advertise_map_set(struct peer *peer, afi_t afi, safi_t safi,
				  const char *advertise_name, struct route_map *advertise_map,
				  const char *condition_name, struct route_map *condition_map,
				  bool condition, struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_neighbor_af_advertise_map_unset(struct peer *peer, afi_t afi,
							       safi_t safi,
							       struct bgp_cfg_out *out);

/*
 * The setters of default-originate, weight, soo and allowas-in. None of them
 * has a check: the one refusal of their callees (allowas-in, see there)
 * comes before any write and is no input of the classic CLI. Where a
 * callee calls peer_af_flag_set() or peer_af_flag_unset() of its own flags
 * (not where it returns before, weight's and allowas-in's removal without
 * the flag), that computes and caches the sort of the peer (peer_sort())
 * and refuses nothing for these flags: each is in the list of
 * peer_af_flag_modify() and none of the three flags it refuses by the sort.
 */

struct ecommunity;

/*
 * CLI: neighbor <A.B.C.D|X:X::X:X|WORD> default-originate
 * CLI: neighbor <A.B.C.D|X:X::X:X|WORD> default-originate route-map RMAP_NAME
 * CLI: no neighbor <A.B.C.D|X:X::X:X|WORD> default-originate [route-map RMAP_NAME]
 *
 * The classic helper (peer_default_originate_set_vty() in bgp_vty.c) looks
 * the neighbor up by the text typed, and the route-map with
 * route_map_lookup_warn_noexist() (its note goes to a shell session only),
 * and calls these setters. rmap is the name typed (NULL without
 * route-map), route_map the route-map of that name as the caller looked it
 * up, NULL when there is none.
 *
 * The set calls peer_default_originate_set(), which answers 0 on every
 * path: no refusal. It sets the flag, stores rmap and route_map when rmap
 * is not the name in place (the name in place again keeps the route-map
 * stored with it), removes the name in place when rmap is NULL; on a group
 * it sets the flag of each member that has no setting of its own and gives
 * it rmap when rmap is not NULL. Kept: without rmap a member keeps the name
 * it took from its group before. For each neighbor (not the group's conf)
 * whose session is Established and has negotiated the family it calls
 * update_group_adjust_peer(), bgp_default_originate_config() and
 * bgp_announce_route().
 *
 * The removal calls peer_default_originate_unset(), which answers 0 on
 * every path: no refusal. Kept: the classic CLI accepts a route-map name in
 * the removal and looks at none; the setting in place is removed. A member
 * takes its group's setting again.
 */
extern enum bgp_cfg_result bgp_neighbor_af_default_originate_set(struct peer *peer, afi_t afi,
								 safi_t safi, const char *rmap,
								 struct route_map *route_map);
extern enum bgp_cfg_result bgp_neighbor_af_default_originate_unset(struct peer *peer, afi_t afi,
								   safi_t safi);

/*
 * CLI: neighbor <A.B.C.D|X:X::X:X|WORD> weight (0-65535)
 * CLI: no neighbor <A.B.C.D|X:X::X:X|WORD> weight [(0-65535)]
 *
 * The classic helpers (peer_weight_set_vty(), peer_weight_unset_vty())
 * look the neighbor up by the text typed and call these setters; the set's
 * helper parses the number. The set calls peer_weight_set(), the removal
 * peer_weight_unset(): both answer 0 on every path, no refusal. Each calls
 * peer_on_policy_change() inbound for a neighbor whose weight it wrote.
 * Kept: the same weight again only sets the flag (and the mark of an own
 * setting), and the removal does nothing when the flag is not set; the
 * number given to the removal is not looked at.
 */
extern enum bgp_cfg_result bgp_neighbor_af_weight_set(struct peer *peer, afi_t afi, safi_t safi,
						      uint16_t weight);
extern enum bgp_cfg_result bgp_neighbor_af_weight_unset(struct peer *peer, afi_t afi, safi_t safi);

/*
 * CLI: neighbor <A.B.C.D|X:X::X:X|WORD>$neighbor soo ASN:NN_OR_IP-ADDRESS:NN$soo
 * CLI: no neighbor <A.B.C.D|X:X::X:X|WORD>$neighbor soo [ASN:NN_OR_IP-ADDRESS:NN$soo]
 *
 * The parse of the extended community, its text "% Malformed SoO extended
 * community" (CMD_WARNING) and the release of the parsed value stay in the
 * handler. soo is that parsed value: the callee stores a copy of it.
 *
 * The set calls peer_soo_set(), which answers the code of
 * peer_af_flag_set() of PEER_FLAG_SOO: 0 on every path (see above), no
 * refusal. Kept: the same value again only sets the flag (and the mark of
 * an own setting) and resets nothing; another value is stored on the
 * neighbor or group and on each member without a setting of its own, then
 * the flag is removed and set again, so an Established session is reset
 * twice (twice peer_change_action() with a reset, inside
 * peer_af_flag_modify()).
 *
 * The removal calls peer_soo_unset(), which answers the code of
 * peer_af_flag_unset() of PEER_FLAG_SOO: 0 on every path, no refusal. A
 * member takes a copy of its group's value. Kept: the value typed is not
 * looked at, the one in place is removed.
 */
extern enum bgp_cfg_result bgp_neighbor_af_soo_set(struct peer *peer, afi_t afi, safi_t safi,
						   struct ecommunity *soo);
extern enum bgp_cfg_result bgp_neighbor_af_soo_unset(struct peer *peer, afi_t afi, safi_t safi);

/*
 * CLI: neighbor <A.B.C.D|X:X::X:X|WORD>$neighbor allowas-in [route-map RMAP_NAME$rmap_name] [<(1-10)$allow_num|origin$origin_kw>]
 * CLI: no neighbor <A.B.C.D|X:X::X:X|WORD>$neighbor allowas-in [route-map [RMAP_NAME]] [<(1-10)|origin>]
 *
 * The handler gives allow_num as the classic one did: 0 with origin, the
 * number typed, else BGP_ALLOWAS_IN_DEFAULT. rmap_name is the name typed,
 * NULL without route-map; the callee looks the route-map up by it.
 *
 * The set calls peer_allowas_in_set(). Its one refusal: without origin a
 * number outside 1 to 10, BGP_ERR_INVALID_VALUE, "% Invalid value",
 * BGP_CFG_REFUSED, before anything is read or written of peer. The
 * grammar gives no such number. Else it answers 0. Each write of the
 * number, of origin or of a changed route-map calls
 * peer_on_policy_change() inbound for that neighbor. Kept: on a group each
 * member without a setting of its own is given rmap_name again also when
 * it did not change.
 *
 * The removal calls peer_allowas_in_unset(), which answers 0 on every path:
 * no refusal. It does nothing when the flag is not set. Kept: the
 * route-map, the number and origin given to the removal are not looked at.
 */
extern enum bgp_cfg_result bgp_neighbor_af_allowas_in_set(struct peer *peer, afi_t afi,
							  safi_t safi, int allow_num, bool origin,
							  const char *rmap_name,
							  struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_neighbor_af_allowas_in_unset(struct peer *peer, afi_t afi,
							    safi_t safi);

/* Activation, limits and addpath of a neighbor. */

/* CLI: neighbor <A.B.C.D|X:X::X:X|WORD> activate */
/*
 * Also the hidden alias of the instance's node, where the handler's
 * bgp_node_afi() and bgp_node_safi() give IPv4 unicast.
 *
 * Rule: the refusals that peer_activate() (bgpd.c) makes before its first
 * write, in its order. Already active in the family: accepted, nothing more
 * is looked at. Active in the other one of unicast and labeled-unicast of
 * the afi: BGP_CFG_REFUSED with the text of BGP_ERR_PEER_SAFI_CONFLICT,
 * "% Cannot activate peer for both 'ipv4 unicast' and 'ipv4
 * labeled-unicast'", which names IPv4 also for IPv6 (kept). activated is
 * the activation in the family, other_activated the one in the other
 * family (false where safi is neither unicast nor labeled-unicast).
 */
extern enum bgp_cfg_result bgp_neighbor_af_activate_set_rule(bool activated, bool other_activated,
							     struct bgp_cfg_out *out);
/*
 * The rule with the activations of peer (a neighbor, or the conf of a
 * group) in afi and safi. A conflict of a MEMBER of a group is not the
 * rule's: peer_activate() finds it after it has written the group's
 * activation, so the setter reports it.
 */
extern enum bgp_cfg_result bgp_neighbor_af_activate_set_check(const struct peer *peer, afi_t afi,
							      safi_t safi, struct bgp_cfg_out *out);
/*
 * peer_activate(peer, afi, safi), and its code as the classic CLI printed
 * it (bgp_vty_return()): a code with a text gives the text, a code without
 * one (0, 1) gives BGP_CFG_OK. Of a code with a text the result tells:
 * - BGP_CFG_REFUSED: peer is not active in the family. The code came
 *   before peer_activate() wrote anything: the conflict of unicast and
 *   labeled-unicast of the neighbor or of the group itself.
 * - BGP_CFG_STORED_REFUSED: peer is active in the family (an error comes
 *   only where peer_activate() found it inactive, so this call wrote it).
 *   Two paths. A group: its activation is written, then each member is
 *   activated and the codes of the members are OR-ed. A member active in
 *   the other one of unicast and labeled-unicast stays inactive and gives
 *   the code of the conflict, the others are active. With that code the
 *   first activation of labeled-unicast or vpn in the instance does not
 *   allocate labels (kept). Link-state: the activation is written, then
 *   in an instance without link-state data (bgp->ls_info: any but the
 *   default one) the code is -1, "% Invalid value". In the default
 *   instance bgp_ls_registration_update() registers with zebra's
 *   link-state database when not registered yet; a registration that
 *   fails is tried again at the next connection to zebra and leaves the
 *   code. A second call finds the activation in place and answers
 *   BGP_CFG_OK without a registration (kept).
 * Its one call that changes state is peer_activate().
 */
extern enum bgp_cfg_result bgp_neighbor_af_activate_set(struct peer *peer, afi_t afi, safi_t safi,
							struct bgp_cfg_out *out);
/* CLI: no neighbor <A.B.C.D|X:X::X:X|WORD> activate */
/*
 * Also the hidden alias of the instance's node. peer_deactivate(peer, afi,
 * safi), no refusal: BGP_CFG_OK on every path. Its codes are 0 and 1, and
 * the classic CLI printed nothing for either and answered success
 * (bgp_vty_return() has no text for 1). 1 is the code of a neighbor whose
 * family structure peer_af_delete() did not find: its activation was
 * cleared BEFORE that and stays cleared, bgpd.c logs the failure and goes
 * on with the next member (kept).
 */
extern enum bgp_cfg_result bgp_neighbor_af_activate_unset(struct peer *peer, afi_t afi,
							  safi_t safi);

/* CLI: neighbor <A.B.C.D|X:X::X:X|WORD> maximum-prefix-out (1-4294967295) */
/*
 * Also in the instance's node, where the handler's afi and safi are IPv4
 * unicast. peer_maximum_prefix_out_set(peer, afi, safi, max), which answers
 * 0 on every path: no refusal. It writes the flag and the value also in a
 * family that peer is not active in (kept).
 */
extern enum bgp_cfg_result bgp_neighbor_af_maximum_prefix_out_set(struct peer *peer, afi_t afi,
								  safi_t safi, uint32_t max);
/* CLI: no neighbor <A.B.C.D|X:X::X:X|WORD> maximum-prefix-out [(1-4294967295)] */
/*
 * peer_maximum_prefix_out_unset(peer, afi, safi), which answers 0 on every
 * path: no refusal. Kept: the number given is not looked at.
 */
extern enum bgp_cfg_result bgp_neighbor_af_maximum_prefix_out_unset(struct peer *peer, afi_t afi,
								    safi_t safi);

/* CLI: neighbor <A.B.C.D|X:X::X:X|WORD>$neighbor dampening [(1-45)$half [(1-20000)$reuse (1-20000)$suppress (1-255)$max]] */
/*
 * Also in the instance's node (IPv4 unicast). The values the handler gives
 * when they are absent stay in the handler: half DEFAULT_HALF_LIFE, and
 * without reuse DEFAULT_REUSE, DEFAULT_SUPPRESS and four times half as max
 * (also when half was given).
 *
 * Rule: suppress less than reuse is refused, BGP_CFG_REFUSED with
 * "Suppress value cannot be less than reuse value" and its newline, no "% "
 * (kept). Equal values are accepted.
 */
extern enum bgp_cfg_result bgp_neighbor_af_damp_set_rule(unsigned int reuse, unsigned int suppress,
							 struct bgp_cfg_out *out);
/*
 * bgp_peer_damp_enable() (bgp_damp.c) with half and max in seconds (the
 * minutes given times 60), no refusal. Kept: for a group only the group's
 * conf gets the values, not its members.
 */
extern enum bgp_cfg_result bgp_neighbor_af_damp_set(struct peer *peer, afi_t afi, safi_t safi,
						    unsigned int half, unsigned int reuse,
						    unsigned int suppress, unsigned int max);
/* CLI: no neighbor <A.B.C.D|X:X::X:X|WORD>$neighbor dampening [HALF [REUSE SUPPRESS MAX]] */
/*
 * bgp_peer_damp_disable() (bgp_damp.c), no refusal. Kept: the words given
 * behind dampening are not looked at, any word is accepted.
 */
extern enum bgp_cfg_result bgp_neighbor_af_damp_unset(struct peer *peer, afi_t afi, safi_t safi);

/* CLI: neighbor <A.B.C.D|X:X::X:X|WORD> maximum-prefix (1-4294967295) [force] */
/* CLI: neighbor <A.B.C.D|X:X::X:X|WORD> maximum-prefix (1-4294967295) (1-100) [force] */
/* CLI: neighbor <A.B.C.D|X:X::X:X|WORD> maximum-prefix (1-4294967295) warning-only [force] */
/* CLI: neighbor <A.B.C.D|X:X::X:X|WORD> maximum-prefix (1-4294967295) (1-100) warning-only [force] */
/* CLI: neighbor <A.B.C.D|X:X::X:X|WORD> maximum-prefix (1-4294967295) restart (1-65535) [force] */
/* CLI: neighbor <A.B.C.D|X:X::X:X|WORD> maximum-prefix (1-4294967295) (1-100) restart (1-65535) [force] */
/*
 * The six forms, each also a hidden alias of the instance's node (IPv4
 * unicast there). The values the classic helper gives when they are absent
 * stay with it: threshold MAXIMUM_PREFIX_THRESHOLD_DEFAULT, restart 0;
 * warning is true for the warning-only forms, force for the word force.
 *
 * peer_maximum_prefix_set(peer, afi, safi, max, threshold, warning,
 * restart, force), which answers 0 on every path: no refusal, BGP_CFG_OK
 * (the classic CLI printed nothing for 0). The flag calls inside it
 * (peer_af_flag_set(), peer_af_flag_unset()) have no refusal for the three
 * flags of maximum-prefix and their codes are not looked at. Kept: the
 * values are written also in a family that peer is not active in; a group
 * passes members that hold a value of their own by.
 */
extern enum bgp_cfg_result bgp_neighbor_af_maximum_prefix_set(struct peer *peer, afi_t afi,
							      safi_t safi, uint32_t max,
							      uint8_t threshold, bool warning,
							      uint16_t restart, bool force);
/* CLI: no neighbor <A.B.C.D|X:X::X:X|WORD> maximum-prefix [(1-4294967295) [(1-100)] [restart (1-65535)] [warning-only] [force]] */
/*
 * Also a hidden alias of the instance's node. peer_maximum_prefix_unset(peer,
 * afi, safi), which answers 0 on every path: no refusal, BGP_CFG_OK. Kept:
 * the arguments given behind maximum-prefix are not looked at; a member of
 * a group takes the group's values again.
 */
extern enum bgp_cfg_result bgp_neighbor_af_maximum_prefix_unset(struct peer *peer, afi_t afi,
								safi_t safi);

/* CLI: neighbor <A.B.C.D|X:X::X:X|WORD> addpath-tx-all-paths */
/*
 * Also a hidden alias of the instance's node (IPv4 unicast).
 * bgp_addpath_set_peer_type(peer, afi, safi, BGP_ADDPATH_ALL, 0)
 * (bgp_addpath.c), no refusal: BGP_CFG_OK. afi and safi are handed over as
 * the node gives them, labeled-unicast included: that function stores it
 * in unicast of the afi (kept).
 */
extern enum bgp_cfg_result bgp_neighbor_af_addpath_tx_all_paths_set(struct peer *peer, afi_t afi,
								    safi_t safi);
/* CLI: no neighbor <A.B.C.D|X:X::X:X|WORD> addpath-tx-all-paths */
/*
 * Also a hidden alias of the instance's node.
 *
 * Rule: configured is false (the type in the family is another one or
 * none): BGP_CFG_REFUSED with "% Peer not currently configured to transmit
 * all paths." WITHOUT a newline (kept).
 */
extern enum bgp_cfg_result bgp_neighbor_af_addpath_tx_all_paths_unset_rule(bool configured,
									   struct bgp_cfg_out *out);
/*
 * The rule with whether peer (a neighbor, or the conf of a group) holds
 * BGP_ADDPATH_ALL in afi and safi, labeled-unicast read as unicast of the
 * afi (where bgp_addpath_set_peer_type() stores it).
 */
extern enum bgp_cfg_result
bgp_neighbor_af_addpath_tx_all_paths_unset_check(const struct peer *peer, afi_t afi, safi_t safi,
						 struct bgp_cfg_out *out);
/*
 * bgp_addpath_set_peer_type(peer, afi, safi, BGP_ADDPATH_NONE, 0), no
 * refusal: BGP_CFG_OK. Kept: a member of a group is given the group's type
 * by that function.
 */
extern enum bgp_cfg_result bgp_neighbor_af_addpath_tx_all_paths_unset(struct peer *peer, afi_t afi,
								      safi_t safi);

/* CLI: neighbor <A.B.C.D|X:X::X:X|WORD>$neighbor addpath-tx-best-selected (1-6)$paths */
/*
 * No alias in the instance's node. bgp_addpath_set_peer_type(peer, afi,
 * safi, BGP_ADDPATH_BEST_SELECTED, paths), no refusal: BGP_CFG_OK. Kept: a
 * group that has best-selected already gets the new number, its members
 * keep theirs.
 */
extern enum bgp_cfg_result bgp_neighbor_af_addpath_tx_best_selected_set(struct peer *peer,
									afi_t afi, safi_t safi,
									uint16_t paths);
/* CLI: no neighbor <A.B.C.D|X:X::X:X|WORD>$neighbor addpath-tx-best-selected [(1-6)] */
/*
 * bgp_addpath_set_peer_type(peer, afi, safi, BGP_ADDPATH_BEST_SELECTED, 0),
 * no refusal: BGP_CFG_OK. Kept: the type becomes or stays best-selected
 * with the number 0, which the configuration does not print; the number
 * given is not looked at.
 */
extern enum bgp_cfg_result bgp_neighbor_af_addpath_tx_best_selected_unset(struct peer *peer,
									  afi_t afi, safi_t safi);

/* CLI: neighbor <A.B.C.D|X:X::X:X|WORD> addpath-tx-bestpath-per-AS */
/*
 * Also a hidden alias of the instance's node.
 * bgp_addpath_set_peer_type(peer, afi, safi, BGP_ADDPATH_BEST_PER_AS, 0),
 * no refusal: BGP_CFG_OK. Kept: that function turns deterministic-med of
 * the instance on where it is off.
 */
extern enum bgp_cfg_result bgp_neighbor_af_addpath_tx_bestpath_per_as_set(struct peer *peer,
									  afi_t afi, safi_t safi);
/* CLI: no neighbor <A.B.C.D|X:X::X:X|WORD> addpath-tx-bestpath-per-AS */
/*
 * Also a hidden alias of the instance's node.
 *
 * Rule: configured is false: BGP_CFG_REFUSED with "% Peer not currently
 * configured to transmit all best path per as." WITHOUT a newline (kept).
 */
extern enum bgp_cfg_result
bgp_neighbor_af_addpath_tx_bestpath_per_as_unset_rule(bool configured, struct bgp_cfg_out *out);
/*
 * The rule with whether peer holds BGP_ADDPATH_BEST_PER_AS in afi and
 * safi, labeled-unicast read as unicast of the afi.
 */
extern enum bgp_cfg_result
bgp_neighbor_af_addpath_tx_bestpath_per_as_unset_check(const struct peer *peer, afi_t afi,
						       safi_t safi, struct bgp_cfg_out *out);
/*
 * bgp_addpath_set_peer_type(peer, afi, safi, BGP_ADDPATH_NONE, 0), no
 * refusal: BGP_CFG_OK. Kept: deterministic-med stays on; a member of a
 * group is given the group's type.
 */
extern enum bgp_cfg_result bgp_neighbor_af_addpath_tx_bestpath_per_as_unset(struct peer *peer,
									    afi_t afi, safi_t safi);

#endif /* _FRR_BGP_NEIGHBOR_CFG_H */
