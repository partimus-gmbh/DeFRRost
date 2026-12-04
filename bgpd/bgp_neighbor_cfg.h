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
 * up. A setter is never given a dynamic neighbor (one that a listen range
 * made). A function that makes or removes a neighbor or a group takes the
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

#include "bgpd/bgpd.h"
#include "bgpd/bgp_cfg.h"

/* The part that all groups share. */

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
 * set. peer_flag_modify() answers its errors before its first write: such
 * an error gives BGP_CFG_REFUSED with the text the classic CLI prints for
 * it. Behind the checks no input of the classic CLI reaches one.
 */
extern enum bgp_cfg_result bgp_neighbor_flag_set(struct peer *peer, uint64_t flag,
						 struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_neighbor_flag_unset(struct peer *peer, uint64_t flag,
						   struct bgp_cfg_out *out);

/*
 * The commands below call the setters above for a flag that neither rule
 * refuses, so they have no check. Where they write before the flag, a
 * refusal of the flag step would come behind the write: no input reaches
 * one (every flag of this head is in the action list of bgpd.c, and none
 * is one of the two flags of the capability match).
 */

/* CLI: neighbor <A.B.C.D|X:X::X:X|WORD> shutdown message MSG... */
/* CLI: neighbor <A.B.C.D|X:X::X:X|WORD> shutdown */
/*
 * message (NULL: none given) is stored as the shutdown message of peer
 * first. Without one the message in place stays. Then the flag.
 */
extern enum bgp_cfg_result bgp_neighbor_shutdown_set(struct peer *peer, const char *message,
						     struct bgp_cfg_out *out);

/* CLI: neighbor <A.B.C.D|X:X::X:X|WORD> shutdown rtt (1-65535) [count (1-255)] */
/*
 * rtt is stored as the expected round-trip time and count, unless it is 0
 * (not given: the count in place stays), as the number of keepalives.
 * Then the flag.
 */
extern enum bgp_cfg_result bgp_neighbor_shutdown_rtt_set(struct peer *peer, int rtt,
							 uint8_t count, struct bgp_cfg_out *out);

/* CLI: no neighbor <A.B.C.D|X:X::X:X|WORD> shutdown rtt [(1-65535) [count (1-255)]] */
/* The round-trip time becomes 0 and the count 1, whatever was given. Then the flag. */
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
 * command: an error gives BGP_CFG_REFUSED without a text. No input of the
 * classic CLI reaches one.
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


/* Transport, timers and identity of a neighbor. */

/* Making, removing and listening. */

/* Graceful restart, shutdown, role, attributes, BGP-LS. */

#endif /* _FRR_BGP_NEIGHBOR_CFG_H */
