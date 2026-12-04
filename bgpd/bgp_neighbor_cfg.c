// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Configuration API of the neighbor area, see bgp_neighbor_cfg.h. The
 * bodies of the setters are the ones of the classic CLI handlers: the
 * same order of side effects, the same result when the value is already
 * set.
 */

#include <zebra.h>

#include "linklist.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_neighbor_cfg.h"
#include "bgpd/bgp_open.h"
#include "bgpd/bgp_packet.h"

/* The part that all groups share. */

/*
 * The result of a callee of bgpd.c whose every error comes before its
 * first write, for the setter that calls it: the text that the classic CLI
 * prints for the code (bgp_cfg_error_text(), as bgp_vty_return() prints
 * it) and BGP_CFG_REFUSED, or BGP_CFG_OK for a code without a text. A
 * setter that uses it names the callee at its comment. peer_flag_modify()
 * (peer_flag_set(), peer_flag_unset()) is such a callee: it answers
 * BGP_ERR_INVALID_FLAG or BGP_ERR_PEER_FLAG_CONFLICT before it writes
 * anything. The result of any other callee is chosen path by path in its
 * setter.
 */
static enum bgp_cfg_result bgp_neighbor_refused(int ret, struct bgp_cfg_out *out)
{
	const char *str = bgp_cfg_error_text(ret);

	if (!str)
		return BGP_CFG_OK;
	bgp_cfg_out_add(out, "%% %s\n", str);
	return BGP_CFG_REFUSED;
}

/* Moved unchanged from bgp_vty.c (bgp_vty_capability_send_dynamic_peer_group()). */
void bgp_neighbor_capability_send(struct peer *peer, afi_t afi, safi_t safi, int capability_code,
				  int action)
{
	struct listnode *node;
	struct peer *member;
	struct peer_group *pg;

	if (!peer)
		return;

	if (CHECK_FLAG(peer->sflags, PEER_STATUS_GROUP)) {
		pg = peer->group;
		if (!pg)
			return;
		for (ALL_LIST_ELEMENTS_RO(pg->peer, node, member))
			bgp_capability_send(member->connection, afi, safi, capability_code, action);
	} else {
		bgp_capability_send(peer->connection, afi, safi, capability_code, action);
	}
}

/* Flags and BFD of a neighbor. */

enum bgp_cfg_result bgp_neighbor_connected_check_rule(bool on_interface, const char *name,
						      struct bgp_cfg_out *out)
{
	if (on_interface) {
		bgp_cfg_out_add(out,
				"%s is directly connected peer, cannot accept disable-connected-check\n",
				name);
		return BGP_CFG_REFUSED;
	}

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_neighbor_capability_match_rule(bool strict_cap_match,
						       bool override_capability,
						       struct bgp_cfg_out *out)
{
	if (strict_cap_match && override_capability)
		return bgp_neighbor_refused(BGP_ERR_PEER_FLAG_CONFLICT, out);

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_neighbor_flag_set_check(struct peer *peer, uint64_t flag, const char *name,
						struct bgp_cfg_out *out)
{
	uint64_t flags = peer->flags | flag;
	enum bgp_cfg_result ret = BGP_CFG_OK;

	if (flag == PEER_FLAG_DISABLE_CONNECTED_CHECK)
		ret = bgp_neighbor_connected_check_rule(peer->conf_if != NULL, name, out);
	if (ret == BGP_CFG_OK)
		ret = bgp_neighbor_capability_match_rule(CHECK_FLAG(flags,
								    PEER_FLAG_STRICT_CAP_MATCH),
							 CHECK_FLAG(flags,
								    PEER_FLAG_OVERRIDE_CAPABILITY),
							 out);

	return ret;
}

enum bgp_cfg_result bgp_neighbor_flag_unset_check(struct peer *peer, uint64_t flag,
						  const char *name, struct bgp_cfg_out *out)
{
	if (flag == PEER_FLAG_DISABLE_CONNECTED_CHECK)
		return bgp_neighbor_connected_check_rule(peer->conf_if != NULL, name, out);

	return BGP_CFG_OK;
}

/* The body of upstream FRR's peer_flag_modify_vty() (bgp_vty.c). */
enum bgp_cfg_result bgp_neighbor_flag_set(struct peer *peer, uint64_t flag, struct bgp_cfg_out *out)
{
	return bgp_neighbor_refused(peer_flag_set(peer, flag), out);
}

/* The body of upstream FRR's peer_flag_modify_vty() (bgp_vty.c). */
enum bgp_cfg_result bgp_neighbor_flag_unset(struct peer *peer, uint64_t flag,
					    struct bgp_cfg_out *out)
{
	if (flag == PEER_FLAG_SHUTDOWN)
		peer_tx_shutdown_message_unset(peer);

	return bgp_neighbor_refused(peer_flag_unset(peer, flag), out);
}

/* The body of upstream FRR's neighbor_shutdown_msg (bgp_vty.c). */
enum bgp_cfg_result bgp_neighbor_shutdown_set(struct peer *peer, const char *message,
					      struct bgp_cfg_out *out)
{
	if (message)
		peer_tx_shutdown_message_set(peer, message);

	return bgp_neighbor_flag_set(peer, PEER_FLAG_SHUTDOWN, out);
}

/* The body of upstream FRR's neighbor_shutdown_rtt (bgp_vty.c). */
enum bgp_cfg_result bgp_neighbor_shutdown_rtt_set(struct peer *peer, int rtt, uint8_t count,
						  struct bgp_cfg_out *out)
{
	peer->rtt_expected = rtt;

	if (count)
		peer->rtt_keepalive_conf = count;

	return bgp_neighbor_flag_set(peer, PEER_FLAG_RTT_SHUTDOWN, out);
}

/* The body of upstream FRR's no_neighbor_shutdown_rtt (bgp_vty.c). */
enum bgp_cfg_result bgp_neighbor_shutdown_rtt_unset(struct peer *peer, struct bgp_cfg_out *out)
{
	peer->rtt_expected = 0;
	peer->rtt_keepalive_conf = 1;

	return bgp_neighbor_flag_unset(peer, PEER_FLAG_RTT_SHUTDOWN, out);
}

/* The body of upstream FRR's neighbor_capability_fqdn (bgp_vty.c). */
enum bgp_cfg_result bgp_neighbor_capability_fqdn_set(struct peer *peer, struct bgp_cfg_out *out)
{
	enum bgp_cfg_result ret = bgp_neighbor_flag_set(peer, PEER_FLAG_CAPABILITY_FQDN, out);

	/* kept: sent also behind a refusal of the flag step */
	bgp_capability_send(peer->connection, AFI_IP, SAFI_UNICAST, CAPABILITY_CODE_FQDN,
			    CAPABILITY_ACTION_SET);

	return ret;
}

enum bgp_cfg_result bgp_neighbor_capability_fqdn_unset(struct peer *peer, struct bgp_cfg_out *out)
{
	enum bgp_cfg_result ret = bgp_neighbor_flag_unset(peer, PEER_FLAG_CAPABILITY_FQDN, out);

	/* kept: sent also behind a refusal of the flag step */
	bgp_capability_send(peer->connection, AFI_IP, SAFI_UNICAST, CAPABILITY_CODE_FQDN,
			    CAPABILITY_ACTION_UNSET);

	return ret;
}

/* The body of upstream FRR's neighbor_capability_enhe (bgp_vty.c). */
enum bgp_cfg_result bgp_neighbor_capability_enhe_set(struct peer *peer, struct bgp_cfg_out *out)
{
	enum bgp_cfg_result ret;

	/* kept: on a neighbor on an interface the command does nothing */
	if (peer->conf_if)
		return BGP_CFG_OK;

	ret = bgp_neighbor_flag_set(peer, PEER_FLAG_CAPABILITY_ENHE, out);

	/* kept: sent also behind a refusal of the flag step */
	bgp_neighbor_capability_send(peer, AFI_IP, SAFI_UNICAST, CAPABILITY_CODE_ENHE,
				     CAPABILITY_ACTION_SET);

	return ret;
}

enum bgp_cfg_result bgp_neighbor_capability_enhe_unset_rule(bool on_interface, const char *name,
							    struct bgp_cfg_out *out)
{
	if (on_interface) {
		bgp_cfg_out_add(out, "Peer %s cannot have capability extended-nexthop turned off\n",
				name);
		return BGP_CFG_REFUSED;
	}

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_neighbor_capability_enhe_unset_check(struct peer *peer, const char *name,
							     struct bgp_cfg_out *out)
{
	return bgp_neighbor_capability_enhe_unset_rule(peer->conf_if != NULL, name, out);
}

/* The body of upstream FRR's no_neighbor_capability_enhe (bgp_vty.c). */
enum bgp_cfg_result bgp_neighbor_capability_enhe_unset(struct peer *peer, struct bgp_cfg_out *out)
{
	/*
	 * Send dynamic UNSET while PEER_FLAG_CAPABILITY_ENHE is still set.
	 * bgp_capability_send() only encodes ENHE TLVs when that flag is set;
	 * bgp_neighbor_flag_unset() clears it on members first.
	 */
	bgp_neighbor_capability_send(peer, AFI_IP, SAFI_UNICAST, CAPABILITY_CODE_ENHE,
				     CAPABILITY_ACTION_UNSET);

	return bgp_neighbor_flag_unset(peer, PEER_FLAG_CAPABILITY_ENHE, out);
}

static uint64_t bgp_neighbor_software_version_flag(bool latest_encoding)
{
	return latest_encoding ? PEER_FLAG_CAPABILITY_SOFT_VERSION_NEW
			       : PEER_FLAG_CAPABILITY_SOFT_VERSION_OLD;
}

/* The body of upstream FRR's neighbor_capability_software_version (bgp_vty.c). */
enum bgp_cfg_result bgp_neighbor_capability_software_version_set(struct peer *peer,
								 bool latest_encoding,
								 struct bgp_cfg_out *out)
{
	enum bgp_cfg_result ret;

	ret = bgp_neighbor_flag_set(peer, bgp_neighbor_software_version_flag(latest_encoding), out);

	/* kept: sent also behind a refusal of the flag step */
	bgp_capability_send(peer->connection, AFI_IP, SAFI_UNICAST, CAPABILITY_CODE_SOFT_VERSION,
			    CAPABILITY_ACTION_SET);

	return ret;
}

enum bgp_cfg_result bgp_neighbor_capability_software_version_unset(struct peer *peer,
								   bool latest_encoding,
								   struct bgp_cfg_out *out)
{
	enum bgp_cfg_result ret;

	ret = bgp_neighbor_flag_unset(peer, bgp_neighbor_software_version_flag(latest_encoding),
				      out);

	/* kept: sent also behind a refusal of the flag step */
	bgp_capability_send(peer->connection, AFI_IP, SAFI_UNICAST, CAPABILITY_CODE_SOFT_VERSION,
			    CAPABILITY_ACTION_UNSET);

	return ret;
}

/* The body of upstream FRR's neighbor_capability_link_local (bgp_vty.c). */
enum bgp_cfg_result bgp_neighbor_capability_link_local_set(struct peer *peer,
							   struct bgp_cfg_out *out)
{
	enum bgp_cfg_result ret = bgp_neighbor_flag_set(peer, PEER_FLAG_CAPABILITY_LINK_LOCAL, out);

	/* kept: sent also behind a refusal of the flag step */
	bgp_capability_send(peer->connection, AFI_IP, SAFI_UNICAST, CAPABILITY_CODE_LINK_LOCAL,
			    CAPABILITY_ACTION_SET);

	return ret;
}

enum bgp_cfg_result bgp_neighbor_capability_link_local_unset(struct peer *peer,
							     struct bgp_cfg_out *out)
{
	enum bgp_cfg_result ret = bgp_neighbor_flag_unset(peer, PEER_FLAG_CAPABILITY_LINK_LOCAL,
							  out);

	/* kept: sent also behind a refusal of the flag step */
	bgp_capability_send(peer->connection, AFI_IP, SAFI_UNICAST, CAPABILITY_CODE_LINK_LOCAL,
			    CAPABILITY_ACTION_UNSET);

	return ret;
}

/* The body of upstream FRR's neighbor_rpki_strict (bgp_vty.c): no text for an error. */
enum bgp_cfg_result bgp_neighbor_rpki_strict_set(struct peer *peer)
{
	return peer_flag_set(peer, PEER_FLAG_RPKI_STRICT) ? BGP_CFG_REFUSED : BGP_CFG_OK;
}

enum bgp_cfg_result bgp_neighbor_rpki_strict_unset(struct peer *peer)
{
	return peer_flag_unset(peer, PEER_FLAG_RPKI_STRICT) ? BGP_CFG_REFUSED : BGP_CFG_OK;
}

enum bgp_cfg_result bgp_neighbor_ip_transparent_set_rule(bool update_source,
							 struct bgp_cfg_out *out)
{
	if (!update_source) {
		bgp_cfg_out_add(out, "%% Missing update-source\n");
		return BGP_CFG_REFUSED;
	}

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_neighbor_ip_transparent_set_check(struct peer *peer,
							  struct bgp_cfg_out *out)
{
	return bgp_neighbor_ip_transparent_set_rule(peergroup_flag_check(peer,
									 PEER_FLAG_UPDATE_SOURCE),
						    out);
}

/* The body of upstream FRR's neighbor_ip_transparent (bgp_vty.c). */
enum bgp_cfg_result bgp_neighbor_ip_transparent_set(struct peer *peer, struct bgp_cfg_out *out)
{
	return bgp_neighbor_flag_set(peer, PEER_FLAG_IP_TRANSPARENT, out);
}

enum bgp_cfg_result bgp_neighbor_ip_transparent_unset(struct peer *peer, struct bgp_cfg_out *out)
{
	return bgp_neighbor_flag_unset(peer, PEER_FLAG_IP_TRANSPARENT, out);
}


/* Transport, timers and identity of a neighbor. */

enum bgp_cfg_result bgp_neighbor_ebgp_multihop_set_rule(bool on_interface, bool ttl_security,
							struct bgp_cfg_out *out)
{
	if (on_interface)
		return bgp_neighbor_refused(BGP_ERR_INVALID_FOR_DIRECT_PEER, out);

	if (ttl_security)
		return bgp_neighbor_refused(BGP_ERR_NO_EBGP_MULTIHOP_WITH_TTLHACK, out);

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_neighbor_ebgp_multihop_set_check(struct peer *peer, struct bgp_cfg_out *out)
{
	/* the walk of peer_gtsm_configured() only after the first refusal */
	if (peer->conf_if)
		return bgp_neighbor_ebgp_multihop_set_rule(true, false, out);

	return bgp_neighbor_ebgp_multihop_set_rule(false, peer_gtsm_configured(peer), out);
}

/* The body of upstream FRR's peer_ebgp_multihop_set_vty() (bgp_vty.c). */
enum bgp_cfg_result bgp_neighbor_ebgp_multihop_set(struct peer *peer, int ttl,
						   struct bgp_cfg_out *out)
{
	return bgp_neighbor_refused(peer_ebgp_multihop_set(peer, ttl, true), out);
}

/* The body of upstream FRR's peer_ebgp_multihop_unset_vty() (bgp_vty.c). */
enum bgp_cfg_result bgp_neighbor_ebgp_multihop_unset(struct peer *peer, struct bgp_cfg_out *out)
{
	return bgp_neighbor_refused(peer_ebgp_multihop_unset(peer, true), out);
}

enum bgp_cfg_result bgp_neighbor_update_source_rule(bool on_interface, struct bgp_cfg_out *out)
{
	/* kept: a warning without a text */
	if (on_interface)
		return BGP_CFG_WARNED;

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_neighbor_update_source_set_check(struct peer *peer, struct bgp_cfg_out *out)
{
	return bgp_neighbor_update_source_rule(peer->conf_if != NULL, out);
}

enum bgp_cfg_result bgp_neighbor_update_source_unset_check(struct peer *peer,
							   struct bgp_cfg_out *out)
{
	return bgp_neighbor_update_source_rule(peer->conf_if != NULL, out);
}

/* The body of upstream FRR's peer_update_source_vty() (bgp_vty.c). */
enum bgp_cfg_result bgp_neighbor_update_source_addr_set(struct peer *peer, union sockunion addr)
{
	peer_update_source_addr_set(peer, &addr);
	return BGP_CFG_OK;
}

/* The body of upstream FRR's peer_update_source_vty() (bgp_vty.c): its answer is not read. */
enum bgp_cfg_result bgp_neighbor_update_source_if_set(struct peer *peer, const char *ifname)
{
	peer_update_source_if_set(peer, ifname);
	return BGP_CFG_OK;
}

/* The body of upstream FRR's peer_update_source_vty() (bgp_vty.c). */
enum bgp_cfg_result bgp_neighbor_update_source_unset(struct peer *peer)
{
	peer_update_source_unset(peer);
	return BGP_CFG_OK;
}

/* The body of upstream FRR's peer_port_vty() (bgp_vty.c). */
enum bgp_cfg_result bgp_neighbor_port_set(struct peer *peer, uint16_t port)
{
	peer_port_set(peer, port);
	return BGP_CFG_OK;
}

/* The body of upstream FRR's peer_port_vty() (bgp_vty.c). */
enum bgp_cfg_result bgp_neighbor_port_unset(struct peer *peer)
{
	struct servent *sp;
	uint16_t port;

	sp = getservbyname("bgp", "tcp");
	port = (sp == NULL) ? BGP_PORT_DEFAULT : ntohs(sp->s_port);

	/* kept: the flag of the port is set */
	peer_port_set(peer, port);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_neighbor_interface_rule(bool on_interface, const char *name,
						struct bgp_cfg_out *out)
{
	if (on_interface) {
		bgp_cfg_out_add(out, "%% BGP invalid peer %s\n", name);
		return BGP_CFG_REFUSED;
	}

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_neighbor_interface_set_check(struct peer *peer, const char *name,
						     struct bgp_cfg_out *out)
{
	return bgp_neighbor_interface_rule(peer->conf_if != NULL, name, out);
}

enum bgp_cfg_result bgp_neighbor_interface_unset_check(struct peer *peer, const char *name,
						       struct bgp_cfg_out *out)
{
	return bgp_neighbor_interface_rule(peer->conf_if != NULL, name, out);
}

/* The body of upstream FRR's peer_interface_vty() (bgp_vty.c). */
enum bgp_cfg_result bgp_neighbor_interface_set(struct peer *peer, const char *ifname)
{
	peer_interface_set(peer, ifname);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_neighbor_interface_unset(struct peer *peer)
{
	peer_interface_unset(peer);
	return BGP_CFG_OK;
}

/* The body of upstream FRR's peer_tcp_mss_vty() (bgp_vty.c). */
enum bgp_cfg_result bgp_neighbor_tcp_mss_set(struct peer *peer, uint32_t tcp_mss)
{
	peer_tcp_mss_set(peer, tcp_mss);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_neighbor_tcp_mss_unset(struct peer *peer)
{
	peer_tcp_mss_unset(peer);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_neighbor_timers_set_rule(uint32_t keepalive, uint32_t holdtime,
						 struct bgp_cfg_out *out)
{
	if (keepalive > UINT16_MAX || holdtime > UINT16_MAX || (holdtime < 3 && holdtime != 0))
		return bgp_neighbor_refused(BGP_ERR_INVALID_VALUE, out);

	return BGP_CFG_OK;
}

/* The body of upstream FRR's peer_timers_set_vty() (bgp_vty.c). */
enum bgp_cfg_result bgp_neighbor_timers_set(struct peer *peer, uint32_t keepalive,
					    uint32_t holdtime, struct bgp_cfg_out *out)
{
	return bgp_neighbor_refused(peer_timers_set(peer, keepalive, holdtime), out);
}

/* The body of upstream FRR's peer_timers_unset_vty() (bgp_vty.c). */
enum bgp_cfg_result bgp_neighbor_timers_unset(struct peer *peer, struct bgp_cfg_out *out)
{
	return bgp_neighbor_refused(peer_timers_unset(peer), out);
}

/* The body of upstream FRR's peer_timers_connect_set_vty() (bgp_vty.c). */
enum bgp_cfg_result bgp_neighbor_timers_connect_set(struct peer *peer, uint32_t connect,
						    struct bgp_cfg_out *out)
{
	return bgp_neighbor_refused(peer_timers_connect_set(peer, connect), out);
}

/* The body of upstream FRR's peer_timers_connect_unset_vty() (bgp_vty.c). */
enum bgp_cfg_result bgp_neighbor_timers_connect_unset(struct peer *peer, struct bgp_cfg_out *out)
{
	return bgp_neighbor_refused(peer_timers_connect_unset(peer), out);
}

/* The body of upstream FRR's peer_advertise_interval_vty() (bgp_vty.c). */
enum bgp_cfg_result bgp_neighbor_advertise_interval_set(struct peer *peer, uint32_t routeadv,
							struct bgp_cfg_out *out)
{
	return bgp_neighbor_refused(peer_advertise_interval_set(peer, routeadv), out);
}

enum bgp_cfg_result bgp_neighbor_advertise_interval_unset(struct peer *peer,
							  struct bgp_cfg_out *out)
{
	return bgp_neighbor_refused(peer_advertise_interval_unset(peer), out);
}

/* The body of upstream FRR's neighbor_timers_delayopen (bgp_vty.c): no text for an error. */
enum bgp_cfg_result bgp_neighbor_timers_delayopen_set(struct peer *peer, uint32_t delayopen)
{
	return peer_timers_delayopen_set(peer, delayopen) ? BGP_CFG_REFUSED : BGP_CFG_OK;
}

/* The body of upstream FRR's no_neighbor_timers_delayopen (bgp_vty.c): no text for an error. */
enum bgp_cfg_result bgp_neighbor_timers_delayopen_unset(struct peer *peer)
{
	return peer_timers_delayopen_unset(peer) ? BGP_CFG_REFUSED : BGP_CFG_OK;
}

enum bgp_cfg_result bgp_neighbor_ttl_security_set_rule(bool on_interface, int gtsm_hops,
						       const char *name, struct bgp_cfg_out *out)
{
	if (on_interface && gtsm_hops > BGP_GTSM_HOPS_CONNECTED) {
		bgp_cfg_out_add(out, "%s is directly connected peer, hops cannot exceed 1\n", name);
		return BGP_CFG_REFUSED;
	}

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_neighbor_ttl_security_set_check(struct peer *peer, int gtsm_hops,
							const char *name, struct bgp_cfg_out *out)
{
	return bgp_neighbor_ttl_security_set_rule(peer->conf_if != NULL, gtsm_hops, name, out);
}

/* The body of upstream FRR's neighbor_ttl_security (bgp_vty.c). */
enum bgp_cfg_result bgp_neighbor_ttl_security_set(struct peer *peer, int gtsm_hops,
						  struct bgp_cfg_out *out)
{
	return bgp_neighbor_refused(peer_ttl_security_hops_set(peer, gtsm_hops), out);
}

/* The body of upstream FRR's no_neighbor_ttl_security (bgp_vty.c). */
enum bgp_cfg_result bgp_neighbor_ttl_security_unset(struct peer *peer, struct bgp_cfg_out *out)
{
	/* kept: the refusal comes behind the write of the hop count */
	if (bgp_neighbor_refused(peer_ttl_security_hops_unset(peer), out) != BGP_CFG_OK)
		return BGP_CFG_STORED_REFUSED;

	return BGP_CFG_OK;
}


/* Making, removing and listening. */

/* Graceful restart, shutdown, role, attributes, BGP-LS. */
