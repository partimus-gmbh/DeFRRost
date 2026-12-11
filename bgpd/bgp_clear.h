// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The soft clear of every peer of an instance for callers without a vty.
 * The functions live in bgp_vty.c with the clear of the classic CLI, which
 * they share. This header has their declarations alone, so that a caller
 * gets none of the CLI's with them.
 */

#ifndef _FRR_BGP_CLEAR_H
#define _FRR_BGP_CLEAR_H

#include <zebra.h>

#include "bgpd/bgp_cfg.h"

struct bgp;

/*
 * The inbound soft clear of every peer of bgp itself (no lookup of the
 * instance) in one address family, for a caller without an output: the
 * clear of the classic CLI (bgp_clear() in bgp_vty.c) with clear_all and
 * no vty, so what it would print goes to the log. Callers: the setter of `nexthop prefer-global`
 * (bgp_af_cfg.c) and vpn_leak_postchange() (bgp_mplsvpn.h).
 *
 * While the session hold is taken
 * (bgp_session_hold.h) the clear records instead, per peer activated in
 * the family, one inbound replay (bgp_peer_in_replay()): however many
 * callers ask during one apply, each peer and family is replayed once at
 * the release.
 */
extern void bgp_clear_soft_in(struct bgp *bgp, afi_t afi, safi_t safi);

/*
 * The soft clear that a setter ends with, inbound or outbound. The caller
 * has stored the value that the clear is to apply.
 *
 * The clear is NOT of bgp but of the instance that a lookup by the NAME
 * of bgp gives, because that is what the classic commands did
 * (bgp_clear_vty()) and the setters keep what they did:
 * bgp_lookup_by_name() for an instance with a name, bgp_get_default() for
 * one without. The lookup by name passes over an instance that carries
 * the mark of one that EVPN made itself (BGP_VRF_AUTO) and gives, of
 * several instances of one name, the first of the list without that mark.
 * So for a marked instance another instance of its name is cleared when
 * there is one, and none otherwise. Nothing here says which instances can
 * carry the mark when a caller has them.
 *
 * Where the lookup gives none, nothing is cleared and out gets one line
 * per address family (FOREACH_AFI_SAFI): "Can't find BGP instance NAME",
 * or "No BGP process is configured" for an instance without a name. out
 * is required.
 *
 * Else, for each address family, in the order of FOREACH_AFI_SAFI, and in
 * it for each peer of the instance found, in the order of its list:
 * bgp_peer_gr_flags_update(), and peer_clear_soft() when the peer is
 * activated in that address family. What such a call does, and whether it
 * does anything, is peer_clear_soft()'s and not said here. After the peers
 * of each address family bgp_zebra_send_capabilities() is called when what
 * zebra was told last about graceful restart differs from what the peers
 * say. Its result is not looked at.
 *
 * out gets a text for every call of peer_clear_soft() that answers
 * BGP_ERR_SOFT_RECONFIG_UNCONFIGURED or BGP_ERR_AF_UNCONFIGURED, when the
 * call has answered and before the next one, as the bytes the classic CLI
 * prints. The walk goes on, so a text is a note of an accepted change and
 * no refusal. A call that answers anything else adds no text. In the code
 * of today only the inbound clear can answer with one of the two (the
 * first). The outbound form takes an output all the same: the lines of a
 * failed lookup come in both directions.
 */
extern void bgp_clear_named_soft_in(const struct bgp *bgp, struct bgp_cfg_out *out);
extern void bgp_clear_named_soft_out(const struct bgp *bgp, struct bgp_cfg_out *out);

/*
 * The inbound soft clear of one neighbor, or of the members of one
 * peer-group, of bgp itself (no lookup of the instance): the clear of
 * `neighbor X graceful-shutdown`, with every text into out (required) as
 * the bytes the classic CLI printed.
 *
 * The neighbor is looked up by name as the classic clear does it: an
 * address with peer_lookup(), else the interface of a neighbor
 * (peer_lookup_by_conf_if()), else a host name
 * (peer_lookup_by_hostname()). None found: "Malformed address or name:
 * NAME" (no address) or "% BGP: Unknown neighbor - "NAME"" (an address),
 * and nothing more. Else bgp_peer_gr_flags_update() of the neighbor,
 * bgp_zebra_send_capabilities() for the instance of the neighbor when
 * what zebra was told last about graceful restart differs from what the
 * peers say (its result is not looked at), then peer_clear_soft() in each
 * address family the neighbor is activated in, and when the LAST of these
 * calls answered BGP_ERR_SOFT_RECONFIG_UNCONFIGURED or
 * BGP_ERR_AF_UNCONFIGURED one text for it (as in bgp_clear_named_soft_in()).
 *
 * The group is looked up by name (peer_group_lookup()). None: "% BGP: No
 * such peer-group NAME". Else, between bgp_clearing_batch_begin() and
 * bgp_clearing_batch_end_event_start() of bgp, for each member in the
 * order of the group's list the same calls of peer_clear_soft() and the
 * same text when the last one answered one of the two errors, and behind
 * the walk "% BGP: No Unknown peer belonging to peer-group NAME is
 * configured" when no member's last call answered 0 or more (a group
 * without members, or each member's last clear answered an error). No
 * update of the graceful restart flags and no message to zebra here.
 */
extern void bgp_clear_peer_soft_in(struct bgp *bgp, const char *name, struct bgp_cfg_out *out);
extern void bgp_clear_group_soft_in(struct bgp *bgp, const char *name, struct bgp_cfg_out *out);

#endif /* _FRR_BGP_CLEAR_H */
