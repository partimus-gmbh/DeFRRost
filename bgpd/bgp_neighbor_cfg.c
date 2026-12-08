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

#include "frrevent.h"
#include "linklist.h"
#include "sockunion.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_addpath.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_bfd.h"
#include "bgpd/bgp_clear.h"
#include "bgpd/bgp_damp.h"
#include "bgpd/bgp_fsm.h"
#include "bgpd/bgp_instance_cfg.h"
#include "bgpd/bgp_global_cfg.h"
#include "bgpd/bgp_ls.h"
#include "bgpd/bgp_neighbor_cfg.h"
#include "bgpd/bgp_network.h"
#include "bgpd/bgp_open.h"
#include "bgpd/bgp_packet.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_session_hold.h"
#include "bgpd/bgp_updgrp.h"
#include "bgpd/bgp_zebra.h"

static enum bgp_cfg_result bgp_listen_follow(struct bgp *bgp, enum bgp_cfg_result result);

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
	enum bgp_cfg_result ret;

	if (message)
		peer_tx_shutdown_message_set(peer, message);

	ret = bgp_neighbor_flag_set(peer, PEER_FLAG_SHUTDOWN, out);

	/* kept: a refusal of the flag comes behind the write of the message */
	if (ret != BGP_CFG_OK && message)
		return BGP_CFG_STORED_REFUSED;

	return ret;
}

/*
 * The setting of shutdown rtt as peer holds it: the flag, the threshold and
 * the count. A trip of the latch ends when it changes, not when the same
 * setting is given again (peer_rtt_shutdown_release()).
 */
struct bgp_rtt_setting {
	bool on;
	int rtt;
	uint8_t count;
};

static struct bgp_rtt_setting bgp_rtt_setting_of(const struct peer *peer)
{
	struct bgp_rtt_setting setting = {
		.on = CHECK_FLAG(peer->flags, PEER_FLAG_RTT_SHUTDOWN),
		.rtt = peer->rtt_expected,
		.count = peer->rtt_keepalive_conf,
	};

	return setting;
}

static bool bgp_rtt_setting_changed(const struct bgp_rtt_setting *before, const struct peer *peer)
{
	struct bgp_rtt_setting now = bgp_rtt_setting_of(peer);

	return now.on != before->on || now.rtt != before->rtt || now.count != before->count;
}

/* The body of upstream FRR's neighbor_shutdown_rtt (bgp_vty.c). */
enum bgp_cfg_result bgp_neighbor_shutdown_rtt_set(struct peer *peer, int rtt, uint8_t count,
						  struct bgp_cfg_out *out)
{
	struct bgp_rtt_setting before = bgp_rtt_setting_of(peer);

	peer->rtt_expected = rtt;

	if (count)
		peer->rtt_keepalive_conf = count;

	/* kept: a refusal of the flag comes behind the write of the values */
	if (bgp_neighbor_flag_set(peer, PEER_FLAG_RTT_SHUTDOWN, out) != BGP_CFG_OK)
		return BGP_CFG_STORED_REFUSED;

	/* a changed setting ends a trip of the old one, the same one does not */
	if (bgp_rtt_setting_changed(&before, peer))
		peer_rtt_shutdown_release(peer);

	return BGP_CFG_OK;
}

/* The body of upstream FRR's no_neighbor_shutdown_rtt (bgp_vty.c). */
enum bgp_cfg_result bgp_neighbor_shutdown_rtt_unset(struct peer *peer, struct bgp_cfg_out *out)
{
	struct bgp_rtt_setting before = bgp_rtt_setting_of(peer);
	enum bgp_cfg_result ret;

	peer->rtt_expected = 0;
	peer->rtt_keepalive_conf = 1;

	ret = bgp_neighbor_flag_unset(peer, PEER_FLAG_RTT_SHUTDOWN, out);
	/* without the setting no trip of it holds: released where it changed */
	if (ret == BGP_CFG_OK && bgp_rtt_setting_changed(&before, peer))
		peer_rtt_shutdown_release(peer);

	return ret;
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

/*
 * The result of peer_flag_set() or peer_flag_unset() for the setters whose
 * classic handler returned that answer as its own code, without a text.
 * BGP_ERR_PEER_FLAG_CONFLICT comes before the first write. The other error
 * of peer_flag_modify(), BGP_ERR_INVALID_FLAG, is for a flag that
 * peer_flag_action_list lacks, which the callers' flags are not: the
 * classic code returned -2 there, this gives BGP_CFG_REFUSED.
 */
static enum bgp_cfg_result bgp_neighbor_flag_code(int ret)
{
	if (ret == BGP_ERR_PEER_FLAG_CONFLICT)
		return BGP_CFG_FLAG_CONFLICT;

	return ret ? BGP_CFG_REFUSED : BGP_CFG_OK;
}

/* The body of upstream FRR's neighbor_rpki_strict (bgp_vty.c): no text for an error. */
enum bgp_cfg_result bgp_neighbor_rpki_strict_set(struct peer *peer)
{
	return bgp_neighbor_flag_code(peer_flag_set(peer, PEER_FLAG_RPKI_STRICT));
}

enum bgp_cfg_result bgp_neighbor_rpki_strict_unset(struct peer *peer)
{
	return bgp_neighbor_flag_code(peer_flag_unset(peer, PEER_FLAG_RPKI_STRICT));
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

/*
 * Upstream FRR: bgp_bfd.c (the handlers of the BFD commands): the BFD
 * configuration of a group, or the manual one of a neighbor.
 */
static void bgp_neighbor_bfd_configure(struct peer *peer)
{
	if (CHECK_FLAG(peer->sflags, PEER_STATUS_GROUP))
		bgp_group_configure_bfd(peer);
	else
		bgp_peer_configure_bfd(peer, true);
}

/* The body of upstream FRR's neighbor_bfd (bgp_bfd.c). */
enum bgp_cfg_result bgp_neighbor_bfd_set(struct peer *peer)
{
	bgp_neighbor_bfd_configure(peer);

	bgp_peer_config_apply(peer, peer->group);

	return BGP_CFG_OK;
}

/* The body of upstream FRR's neighbor_bfd_param (bgp_bfd.c), both forms. */
enum bgp_cfg_result bgp_neighbor_bfd_param_set(struct peer *peer, uint8_t detection_multiplier,
					       uint32_t min_rx, uint32_t min_tx)
{
	bgp_neighbor_bfd_configure(peer);

	peer->bfd_config->detection_multiplier = detection_multiplier;
	peer->bfd_config->min_rx = min_rx;
	peer->bfd_config->min_tx = min_tx;
	bgp_peer_config_apply(peer, peer->group);

	return BGP_CFG_OK;
}

/* The body of upstream FRR's no_neighbor_bfd (bgp_bfd.c), both forms. */
enum bgp_cfg_result bgp_neighbor_bfd_unset(struct peer *peer)
{
	/* the same choice between a group and a neighbor as the handlers made */
	bgp_peer_remove_bfd_config(peer);

	return BGP_CFG_OK;
}

/* The body of upstream FRR's neighbor_bfd_strict (bgp_bfd.c). */
enum bgp_cfg_result bgp_neighbor_bfd_strict_set(struct peer *peer)
{
	struct listnode *n;
	struct peer *pn;
	int ret;

	ret = peer_flag_set(peer, PEER_FLAG_BFD_STRICT);

	/*
	 * Strict mode needs the session installed for BGP to come up.
	 * kept: also behind a refusal of the flag step
	 */
	if (CHECK_FLAG(peer->sflags, PEER_STATUS_GROUP)) {
		for (ALL_LIST_ELEMENTS_RO(peer->group->peer, n, pn))
			bgp_peer_bfd_update_source(pn);
	} else
		bgp_peer_bfd_update_source(peer);

	return bgp_neighbor_flag_code(ret);
}

enum bgp_cfg_result bgp_neighbor_bfd_strict_unset(struct peer *peer)
{
	return bgp_neighbor_flag_code(peer_flag_unset(peer, PEER_FLAG_BFD_STRICT));
}

/* The body of upstream FRR's neighbor_bfd_strict_hold_time (bgp_bfd.c). */
enum bgp_cfg_result bgp_neighbor_bfd_strict_hold_time_set(struct peer *peer, uint32_t hold_time)
{
	bgp_neighbor_bfd_configure(peer);

	event_cancel(&peer->bfd_config->t_hold_timer);

	peer->bfd_config->hold_time = hold_time;
	/* kept: the answer of the flag step is not looked at */
	peer_flag_set(peer, PEER_FLAG_BFD_STRICT);

	bgp_peer_config_apply(peer, peer->group);

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_neighbor_bfd_strict_hold_time_unset(struct peer *peer)
{
	/* kept: the removal gives a neighbor or a group without BFD its BFD */
	bgp_neighbor_bfd_configure(peer);

	event_cancel(&peer->bfd_config->t_hold_timer);

	peer->bfd_config->hold_time = BFD_DEF_STRICT_HOLD_TIME;
	/* kept: the answer of the flag step is not looked at */
	peer_flag_unset(peer, PEER_FLAG_BFD_STRICT);

	bgp_peer_config_apply(peer, peer->group);

	return BGP_CFG_OK;
}

/* The body of upstream FRR's neighbor_bfd_check_controlplane_failure (bgp_bfd.c). */
enum bgp_cfg_result bgp_neighbor_bfd_check_control_plane_failure_set(struct peer *peer)
{
	bgp_neighbor_bfd_configure(peer);

	peer->bfd_config->cbit = true;
	bgp_peer_config_apply(peer, peer->group);

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_neighbor_bfd_check_control_plane_failure_unset(struct peer *peer)
{
	/* kept: the removal gives a neighbor or a group without BFD its BFD */
	bgp_neighbor_bfd_configure(peer);

	peer->bfd_config->cbit = false;
	bgp_peer_config_apply(peer, peer->group);

	return BGP_CFG_OK;
}

/* The body of upstream FRR's neighbor_bfd_profile (bgp_bfd.c). */
enum bgp_cfg_result bgp_neighbor_bfd_profile_set(struct peer *peer, const char *profile)
{
	bgp_neighbor_bfd_configure(peer);

	strlcpy(peer->bfd_config->profile, profile, sizeof(peer->bfd_config->profile));
	bgp_peer_config_apply(peer, peer->group);

	return BGP_CFG_OK;
}

/* The body of upstream FRR's no_neighbor_bfd_profile (bgp_bfd.c). */
enum bgp_cfg_result bgp_neighbor_bfd_profile_unset(struct peer *peer)
{
	if (!peer->bfd_config)
		return BGP_CFG_OK;

	/* kept: a member whose BFD is its group's gets the manual mark */
	bgp_neighbor_bfd_configure(peer);

	peer->bfd_config->profile[0] = 0;
	bgp_peer_config_apply(peer, peer->group);

	return BGP_CFG_OK;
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
	return bgp_neighbor_refused(peer_ebgp_multihop_set(peer, ttl), out);
}

/* The body of upstream FRR's peer_ebgp_multihop_unset_vty() (bgp_vty.c). */
enum bgp_cfg_result bgp_neighbor_ebgp_multihop_unset(struct peer *peer, struct bgp_cfg_out *out)
{
	return bgp_neighbor_refused(peer_ebgp_multihop_unset(peer), out);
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

enum bgp_cfg_result bgp_neighbor_ifname_rule(bool on_interface, const char *name,
						struct bgp_cfg_out *out)
{
	if (on_interface) {
		bgp_cfg_out_add(out, "%% BGP invalid peer %s\n", name);
		return BGP_CFG_REFUSED;
	}

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_neighbor_ifname_set_check(struct peer *peer, const char *name,
						     struct bgp_cfg_out *out)
{
	return bgp_neighbor_ifname_rule(peer->conf_if != NULL, name, out);
}

enum bgp_cfg_result bgp_neighbor_ifname_unset_check(struct peer *peer, const char *name,
						       struct bgp_cfg_out *out)
{
	return bgp_neighbor_ifname_rule(peer->conf_if != NULL, name, out);
}

/* The body of upstream FRR's peer_interface_vty() (bgp_vty.c). */
enum bgp_cfg_result bgp_neighbor_ifname_set(struct peer *peer, const char *ifname)
{
	peer_interface_set(peer, ifname);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_neighbor_ifname_unset(struct peer *peer)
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
	return bgp_neighbor_refused(peer_ttl_security_hops_unset(peer), out);
}

enum bgp_cfg_result bgp_neighbor_local_as_set_rule(as_t as, as_t bgp_as, struct bgp_cfg_out *out)
{
	if (as == bgp_as)
		return bgp_neighbor_refused(BGP_ERR_CANNOT_HAVE_LOCAL_AS_SAME_AS, out);

	return BGP_CFG_OK;
}

/*
 * Upstream FRR: bgp_vty.c (neighbor_local_as, neighbor_local_as_no_prepend,
 * neighbor_local_as_no_prepend_replace_as).
 */
enum bgp_cfg_result bgp_neighbor_local_as_set(struct peer *peer, as_t as, bool no_prepend,
					      bool replace_as, bool dual_as, const char *as_str,
					      struct bgp_cfg_out *out)
{
	int ret = peer_local_as_set(peer, as, no_prepend, replace_as, dual_as, as_str);

	/* kept: refused behind the refresh of the cached sort */
	return bgp_neighbor_refused(ret, out);
}

/* The body of upstream FRR's no_neighbor_local_as (bgp_vty.c): its callee answers 0. */
enum bgp_cfg_result bgp_neighbor_local_as_unset(struct peer *peer)
{
	peer_local_as_unset(peer);
	return BGP_CFG_OK;
}

/* The body of upstream FRR's neighbor_description (bgp_vty.c). */
enum bgp_cfg_result bgp_neighbor_description_set(struct peer *peer, const char *desc)
{
	peer_description_set(peer, desc);
	return BGP_CFG_OK;
}

/* The body of upstream FRR's no_neighbor_description (bgp_vty.c). */
enum bgp_cfg_result bgp_neighbor_description_unset(struct peer *peer)
{
	peer_description_unset(peer);
	return BGP_CFG_OK;
}

/* The body of upstream FRR's neighbor_solo (bgp_vty.c): its callee answers 0. */
enum bgp_cfg_result bgp_neighbor_solo_set(struct peer *peer)
{
	update_group_adjust_soloness(peer, 1);
	return BGP_CFG_OK;
}

/* The body of upstream FRR's no_neighbor_solo (bgp_vty.c): its callee answers 0. */
enum bgp_cfg_result bgp_neighbor_solo_unset(struct peer *peer)
{
	update_group_adjust_soloness(peer, 0);
	return BGP_CFG_OK;
}

/* The body of upstream FRR's neighbor_oad (bgp_vty.c). */
enum bgp_cfg_result bgp_neighbor_oad_set(struct peer *peer)
{
	/* kept: the cached sort, and nothing for another sort */
	if (peer->sort == BGP_PEER_EBGP)
		peer->sub_sort = BGP_PEER_EBGP_OAD;
	return BGP_CFG_OK;
}

/* The body of upstream FRR's neighbor_oad (bgp_vty.c). */
enum bgp_cfg_result bgp_neighbor_oad_unset(struct peer *peer)
{
	peer->sub_sort = 0;
	return BGP_CFG_OK;
}

/* Making, removing and listening. */

enum bgp_cfg_result bgp_neighbor_self_rule(bool self, struct bgp_cfg_out *out)
{
	if (self) {
		bgp_cfg_out_add(out, "%% Can not configure the local system as neighbor\n");
		return BGP_CFG_REFUSED;
	}

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_neighbor_dynamic_rule(bool dynamic, struct bgp_cfg_out *out)
{
	if (dynamic) {
		bgp_cfg_out_add(out, "%% Operation not allowed on a dynamic neighbor\n");
		return BGP_CFG_REFUSED;
	}

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_neighbor_interface_or_group_rule(bool found, struct bgp_cfg_out *out)
{
	if (!found) {
		bgp_cfg_out_add(out, "%% Create the peer-group or interface first\n");
		return BGP_CFG_REFUSED;
	}

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_neighbor_group_found_rule(bool found, struct bgp_cfg_out *out)
{
	if (!found) {
		bgp_cfg_out_add(out, "%% Configure the peer-group first\n");
		return BGP_CFG_REFUSED;
	}

	return BGP_CFG_OK;
}

/* The body of upstream FRR's peer_address_self_check() (bgp_vty.c), a reader of facts. */
static bool bgp_neighbor_address_is_self(const struct bgp *bgp, union sockunion *su)
{
	struct interface *ifp = NULL;
	struct listnode *node;
	struct bgp_listener *listener;
	union sockunion all_su;

	if (su->sa.sa_family == AF_INET) {
		(void)str2sockunion("0.0.0.0", &all_su);
		ifp = if_lookup_by_ipv4_exact(&su->sin.sin_addr, bgp->vrf_id);
	} else if (su->sa.sa_family == AF_INET6) {
		(void)str2sockunion("::", &all_su);
		ifp = if_lookup_by_ipv6_exact(&su->sin6.sin6_addr, su->sin6.sin6_scope_id,
					      bgp->vrf_id);
	}

	if (ifp) {
		for (ALL_LIST_ELEMENTS_RO(bm->listen_sockets, node, listener)) {
			if (sockunion_family(su) != sockunion_family(&listener->su))
				continue;

			/* If 0.0.0.0/:: is a listener, then treat as self and
			 * reject.
			 */
			if (!sockunion_cmp(&listener->su, su) ||
			    !sockunion_cmp(&listener->su, &all_su))
				return true;
		}
	}

	return false;
}

enum bgp_cfg_result bgp_neighbor_remote_as_set_check(const struct bgp *bgp, union sockunion su,
						     struct bgp_cfg_out *out)
{
	return bgp_neighbor_self_rule(bgp_neighbor_address_is_self(bgp, &su), out);
}

/* The body of upstream FRR's peer_remote_as_vty() (bgp_vty.c), the address. */
enum bgp_cfg_result bgp_neighbor_remote_as_set(struct bgp *bgp, union sockunion su, as_t as,
					       enum peer_asn_type as_type, const char *as_str,
					       struct bgp_cfg_out *out)
{
	/* if need start listening */
	bgp_need_listening(bgp);

	/* kept: a dynamic neighbor is refused behind bgp_need_listening() */
	if (bgp_neighbor_refused(peer_remote_as(bgp, &su, NULL, &as, as_type, as_str), out) !=
	    BGP_CFG_OK)
		return bgp_listen_follow(bgp, BGP_CFG_STORED_REFUSED);

	return BGP_CFG_OK;
}

/* A neighbor on an interface or a group of that name is there. */
static bool bgp_neighbor_interface_or_group(struct bgp *bgp, const char *name)
{
	return peer_lookup_by_conf_if(bgp, name) || peer_group_lookup(bgp, name);
}

enum bgp_cfg_result bgp_neighbor_remote_as_name_set_check(struct bgp *bgp, const char *name,
							  struct bgp_cfg_out *out)
{
	return bgp_neighbor_interface_or_group_rule(bgp_neighbor_interface_or_group(bgp, name),
						    out);
}

/* The body of upstream FRR's peer_remote_as_vty() (bgp_vty.c), the name. */
enum bgp_cfg_result bgp_neighbor_remote_as_name_set(struct bgp *bgp, const char *name, as_t as,
						    enum peer_asn_type as_type, const char *as_str,
						    struct bgp_cfg_out *out)
{
	struct peer *peer;
	int ret;

	/* Check if existing interface peer */
	peer = peer_lookup_by_conf_if(bgp, name);

	ret = peer_remote_as(bgp, NULL, name, &as, as_type, as_str);

	/* if not interface peer, check peer-group settings */
	if (ret < 0 && !peer) {
		ret = peer_group_remote_as(bgp, name, &as, as_type, as_str);
		if (ret < 0)
			return bgp_neighbor_interface_or_group_rule(false, out);
		/* if need start listening */
		bgp_need_listening(bgp);
		/* a group alone is no neighbor */
		return bgp_listen_follow(bgp, BGP_CFG_OK);
	}

	/* the neighbor on an interface has its AS now */
	return bgp_listen_follow(bgp, bgp_neighbor_refused(ret, out));
}

enum bgp_cfg_result bgp_neighbor_remote_as_name_unset_check(struct bgp *bgp, const char *name,
							    struct bgp_cfg_out *out)
{
	return bgp_neighbor_interface_or_group_rule(bgp_neighbor_interface_or_group(bgp, name),
						    out);
}

/* The body of upstream FRR's no_neighbor_interface_peer_group_remote_as (bgp_vty.c). */
enum bgp_cfg_result bgp_neighbor_remote_as_name_unset(struct bgp *bgp, const char *name,
						      struct bgp_cfg_out *out)
{
	struct peer_group *group;
	struct peer *peer;

	/* look up for neighbor by interface name config. */
	peer = peer_lookup_by_conf_if(bgp, name);
	if (peer) {
		peer_as_change(peer, 0, AS_UNSPECIFIED, NULL);
		/* without an AS it needs no listener */
		return bgp_listen_follow(bgp, BGP_CFG_OK);
	}

	group = peer_group_lookup(bgp, name);
	if (!group)
		return bgp_neighbor_interface_or_group_rule(false, out);

	peer_group_remote_as_delete(group);
	/* nor do its members without an AS of their own */
	return bgp_listen_follow(bgp, BGP_CFG_OK);
}

enum bgp_cfg_result bgp_neighbor_interface_name_rule(bool group_named, struct bgp_cfg_out *out)
{
	if (group_named) {
		bgp_cfg_out_add(out, "%% Name conflict with peer-group \n");
		return BGP_CFG_REFUSED;
	}

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_neighbor_interface_set_check(struct bgp *bgp, const char *conf_if,
						     struct bgp_cfg_out *out)
{
	return bgp_neighbor_interface_name_rule(peer_group_lookup(bgp, conf_if) != NULL, out);
}

/* The body of upstream FRR's peer_conf_interface_get() (bgp_vty.c). */
enum bgp_cfg_result bgp_neighbor_interface_set(struct bgp *bgp, const char *conf_if, bool v6only,
					       const char *group_name, as_t as,
					       enum peer_asn_type as_type, const char *as_str,
					       struct bgp_cfg_out *out)
{
	struct peer *peer;
	struct peer_group *group;
	int ret = 0;

	peer = peer_lookup_by_conf_if(bgp, conf_if);
	if (peer) {
		if (as_str)
			ret = peer_remote_as(bgp, NULL, conf_if, &as, as_type, as_str);
	} else {
		peer = peer_create(NULL, conf_if, bgp, as, as_type, NULL, true, as_str,
				   CONNECTION_OUTGOING);

		if (!peer) {
			bgp_cfg_out_add(out, "%% BGP failed to create peer\n");
			return BGP_CFG_REFUSED;
		}
		peer_defaults_apply(peer);

		if (v6only)
			peer_flag_set(peer, PEER_FLAG_IFPEER_V6ONLY);

		/* Request zebra to initiate IPv6 RAs on this interface. We do
		 * this
		 * any unnumbered peer in order to not worry about run-time
		 * transitions
		 * (e.g., peering is initially IPv4, but the IPv4 /30 or /31
		 * address
		 * gets deleted later etc.)
		 */
		if (peer->ifp)
			bgp_zebra_initiate_radv(bgp, peer);
	}

	if ((v6only && !CHECK_FLAG(peer->flags, PEER_FLAG_IFPEER_V6ONLY)) ||
	    (!v6only && CHECK_FLAG(peer->flags, PEER_FLAG_IFPEER_V6ONLY))) {
		if (v6only)
			peer_flag_set(peer, PEER_FLAG_IFPEER_V6ONLY);
		else
			peer_flag_unset(peer, PEER_FLAG_IFPEER_V6ONLY);

		peer_set_last_reset(peer, PEER_DOWN_V6ONLY_CHANGE);

		/* v6only flag changed. Reset bgp seession */
		if (!peer_notify_config_change(peer->connection))
			bgp_session_reset(peer);
	}

	if (!CHECK_FLAG(peer->flags_invert, PEER_FLAG_CAPABILITY_ENHE)) {
		SET_FLAG(peer->flags, PEER_FLAG_CAPABILITY_ENHE);
		SET_FLAG(peer->flags_invert, PEER_FLAG_CAPABILITY_ENHE);
		SET_FLAG(peer->flags_override, PEER_FLAG_CAPABILITY_ENHE);
	}

	if (group_name) {
		group = peer_group_lookup(bgp, group_name);
		if (!group) {
			/* kept: refused behind the neighbor and its flags */
			bgp_neighbor_group_found_rule(false, out);
			/* the neighbor is there */
			return bgp_listen_follow(bgp, BGP_CFG_STORED_REFUSED);
		}

		ret = peer_group_bind(bgp, NULL, peer, group, &as);
	}

	/* if need start listening; a VRF's follows its neighbors */
	if (bgp->inst_type == BGP_INSTANCE_TYPE_VRF)
		bgp_listen_follow(bgp, BGP_CFG_OK);
	else
		bgp_need_listening(bgp);

	/*
	 * kept: a refusal of peer_group_bind() comes behind the neighbor, its
	 * flags and bgp_need_listening(). peer_remote_as() of a neighbor on
	 * an interface that is there answers 0.
	 */
	if (bgp_neighbor_refused(ret, out) != BGP_CFG_OK)
		return BGP_CFG_STORED_REFUSED;

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_neighbor_group_name_rule(bool interface_named, struct bgp_cfg_out *out)
{
	if (interface_named) {
		bgp_cfg_out_add(out, "%% Name conflict with interface: \n");
		return BGP_CFG_REFUSED;
	}

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_neighbor_group_set_check(struct bgp *bgp, const char *name,
						 struct bgp_cfg_out *out)
{
	return bgp_neighbor_group_name_rule(peer_lookup_by_conf_if(bgp, name) != NULL, out);
}

/* The body of upstream FRR's neighbor_peer_group (bgp_vty.c). */
enum bgp_cfg_result bgp_neighbor_group_set(struct bgp *bgp, const char *name,
					   struct bgp_cfg_out *out)
{
	if (!peer_group_get(bgp, name)) {
		bgp_cfg_out_add(out, "%% BGP failed to find or create peer-group\n");
		return BGP_CFG_REFUSED;
	}

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_neighbor_member_name_rule(bool found, const char *name,
						  struct bgp_cfg_out *out)
{
	if (!found) {
		bgp_cfg_out_add(out, "%% Malformed address or name: %s\n", name);
		return BGP_CFG_REFUSED;
	}

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_neighbor_bind_rule(bool member, bool same_group, bool ttl_conflict,
					   struct bgp_cfg_out *out)
{
	if (member) {
		if (same_group)
			return BGP_CFG_OK;
		return bgp_neighbor_refused(BGP_ERR_PEER_GROUP_CANT_CHANGE, out);
	}

	if (ttl_conflict)
		return bgp_neighbor_refused(BGP_ERR_NO_EBGP_MULTIHOP_WITH_TTLHACK, out);

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_neighbor_bind_new_rule(bool no_remote_as, struct bgp_cfg_out *out)
{
	if (no_remote_as)
		return bgp_neighbor_refused(BGP_ERR_PEER_GROUP_NO_REMOTE_AS, out);

	return BGP_CFG_OK;
}

/* The bind rules with the facts that peer_group_bind() reads. */
static enum bgp_cfg_result bgp_neighbor_bind_check(struct peer *peer, struct peer_group *group,
						   struct bgp_cfg_out *out)
{
	if (!peer)
		return bgp_neighbor_bind_new_rule(group->conf->as_type == AS_SPECIFIED &&
							  !group->conf->as,
						  out);

	return bgp_neighbor_bind_rule(peer_group_active(peer),
				      peer_group_active(peer) &&
					      strcmp(peer->group->name, group->name) == 0,
				      (CHECK_FLAG(peer->flags, PEER_FLAG_EBGP_MULTIHOP) &&
				       group->conf->gtsm_hops != BGP_GTSM_HOPS_DISABLED) ||
					      (peer->gtsm_hops != BGP_GTSM_HOPS_DISABLED &&
					       group->conf->cfg_ttl != 0),
				      out);
}

enum bgp_cfg_result bgp_neighbor_member_set_check(struct bgp *bgp, union sockunion su,
						  const char *group_name, struct bgp_cfg_out *out)
{
	enum bgp_cfg_result ret;
	struct peer_group *group;
	struct peer *peer;

	ret = bgp_neighbor_self_rule(bgp_neighbor_address_is_self(bgp, &su), out);
	if (ret != BGP_CFG_OK)
		return ret;

	peer = peer_lookup_address(bgp, &su);
	ret = bgp_neighbor_dynamic_rule(peer && peer_dynamic_neighbor(peer), out);
	if (ret != BGP_CFG_OK)
		return ret;

	group = peer_group_lookup(bgp, group_name);
	ret = bgp_neighbor_group_found_rule(group != NULL, out);
	if (ret != BGP_CFG_OK)
		return ret;

	return bgp_neighbor_bind_check(peer, group, out);
}

enum bgp_cfg_result bgp_neighbor_interface_member_set_check(struct bgp *bgp, const char *conf_if,
							    const char *group_name,
							    struct bgp_cfg_out *out)
{
	enum bgp_cfg_result ret;
	struct peer_group *group;
	struct peer *peer;

	peer = peer_lookup_by_conf_if(bgp, conf_if);
	ret = bgp_neighbor_member_name_rule(peer != NULL, conf_if, out);
	if (ret != BGP_CFG_OK)
		return ret;

	group = peer_group_lookup(bgp, group_name);
	ret = bgp_neighbor_group_found_rule(group != NULL, out);
	if (ret != BGP_CFG_OK)
		return ret;

	return bgp_neighbor_bind_check(peer, group, out);
}

/*
 * Upstream FRR: bgp_vty.c (neighbor_set_peer_group): peer is the neighbor
 * that is there (NULL: su is made a member).
 */
static enum bgp_cfg_result bgp_neighbor_bind(struct bgp *bgp, union sockunion *su,
					     struct peer *peer, const char *group_name,
					     struct bgp_cfg_out *out)
{
	struct peer_group *group;
	as_t as = 0;
	int ret;

	group = peer_group_lookup(bgp, group_name);
	if (!group)
		return bgp_neighbor_group_found_rule(false, out);

	ret = peer_group_bind(bgp, su, peer, group, &as);

	if (ret == 0 && group->conf->as_type != AS_UNSPECIFIED)
		bgp_need_listening(bgp);

	return bgp_listen_follow(bgp, bgp_neighbor_refused(ret, out));
}

enum bgp_cfg_result bgp_neighbor_member_set(struct bgp *bgp, union sockunion su,
					    const char *group_name, struct bgp_cfg_out *out)
{
	return bgp_neighbor_bind(bgp, &su, peer_lookup_address(bgp, &su), group_name, out);
}

enum bgp_cfg_result bgp_neighbor_interface_member_set(struct bgp *bgp, const char *conf_if,
						      const char *group_name,
						      struct bgp_cfg_out *out)
{
	struct peer *peer = peer_lookup_by_conf_if(bgp, conf_if);

	if (!peer)
		return bgp_neighbor_member_name_rule(false, conf_if, out);

	/* the classic handler passed an address it had not set: not read */
	return bgp_neighbor_bind(bgp, NULL, peer, group_name, out);
}

/*
 * Upstream FRR: bgp_vty.c (the four removals of a neighbor): the neighbor,
 * then its doppelganger when that one is not deleted yet. The answer of
 * peer_delete() for the neighbor. While held the neighbor's one decision
 * tells both connections (bgp_session_unconfig()), else each is told
 * "peer de-configured" here.
 */
static int bgp_neighbor_delete_with_doppelganger(struct peer *peer)
{
	struct peer *other = peer->doppelganger;
	bool told = bgp_session_unconfig(peer);
	int ret;

	if (!told)
		peer_notify_unconfig(peer->connection);
	ret = peer_delete(peer);
	if (other && other->connection->status != Deleted) {
		if (!told)
			peer_notify_unconfig(other->connection);
		peer_delete(other);
	}

	return ret;
}

/*
 * Whether bgp has what a listener serves: a listen range, or a neighbor
 * that can have a session, one whose AS is known. A member of a peer-group
 * without remote-as (as upstream's bind, which listens only for a group
 * with an AS) or a neighbor on an interface without one has none yet. A
 * view shares the socket of the default instance: any neighbor of it
 * counts, as before.
 */
static bool bgp_listen_wanted(const struct bgp *bgp)
{
	struct listnode *node;
	struct peer_group *group;
	struct peer *peer;
	afi_t afi;

	for (ALL_LIST_ELEMENTS_RO(bgp->group, node, group))
		for (afi = AFI_IP; afi < AFI_MAX; afi++)
			if (!list_isempty(group->listen_range[afi]))
				return true;

	for (ALL_LIST_ELEMENTS_RO(bgp->peer, node, peer))
		if (peer->as_type != AS_UNSPECIFIED || bgp->inst_type != BGP_INSTANCE_TYPE_VRF)
			return true;

	return false;
}

/*
 * Upstream FRR: bgp_vty.c (bgp_may_stop_listening(), without its vty, which
 * it did not use): check if there is no neighbor nor listening range on
 * bgp (bgp_listen_wanted()).
 */
static void bgp_may_stop_listening(struct bgp *bgp)
{
	struct vrf *vrf;

	if (bgp->inst_type == BGP_INSTANCE_TYPE_DEFAULT)
		return;

	if (bgp_listen_wanted(bgp))
		return;

	vrf = bgp_vrf_lookup_by_instance_type(bgp);
	bgp_handle_socket(bgp, vrf, VRF_UNKNOWN, false);
	UNSET_FLAG(bgp->flags, BGP_FLAG_VRF_MAY_LISTEN);
}

/*
 * The listener of a VRF instance follows what the configuration of the
 * instance wants (bgp_listen_wanted()): a neighbor whose AS is known (with
 * an address, on an interface, a member of a group) or a listen range
 * opens it, the last one going closes it, also when the AS goes
 * (bgp_may_stop_listening() asks the same). An instance with only its AS
 * and router-id has none. Called at the end of a setter that makes or
 * removes a neighbor or a range, also where the setter refuses behind
 * bgp_need_listening() or behind a neighbor it made, so that neither a
 * refusal nor the kind of the neighbor leaves another state than the
 * configuration. The default instance listens while it is there and the
 * views share its socket: neither changes here, their calls of
 * bgp_need_listening() are as before. Answers result.
 */
static enum bgp_cfg_result bgp_listen_follow(struct bgp *bgp, enum bgp_cfg_result result)
{
	if (bgp->inst_type != BGP_INSTANCE_TYPE_VRF)
		return result;

	if (bgp_listen_wanted(bgp))
		bgp_need_listening(bgp);
	else
		bgp_may_stop_listening(bgp);

	return result;
}

enum bgp_cfg_result bgp_neighbor_group_unset_rule(bool found, struct bgp_cfg_out *out)
{
	if (!found) {
		bgp_cfg_out_add(out, "%% Create the peer-group first\n");
		return BGP_CFG_REFUSED;
	}

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_neighbor_group_listen_range_rule(const char *name, int ranges,
							 struct bgp_cfg_out *out)
{
	if (ranges) {
		bgp_cfg_out_add(out,
				"%%Peer-group %s is attached to %d listen-range(s), delete them first\n",
				name, ranges);
		return BGP_CFG_REFUSED;
	}

	return BGP_CFG_OK;
}

/* The checks of the two removals of a group by its name. */
static enum bgp_cfg_result bgp_neighbor_group_removal_check(struct peer_group *group,
							    struct bgp_cfg_out *out)
{
	enum bgp_cfg_result ret;
	afi_t afi;

	ret = bgp_neighbor_group_unset_rule(group != NULL, out);
	if (ret != BGP_CFG_OK)
		return ret;

	for (afi = AFI_IP; afi < AFI_MAX; afi++) {
		ret = bgp_neighbor_group_listen_range_rule(group->name,
							   listcount(group->listen_range[afi]),
							   out);
		if (ret != BGP_CFG_OK)
			return ret;
	}

	return BGP_CFG_OK;
}

/* The body of upstream FRR's no_neighbor and no_neighbor_peer_group (bgp_vty.c), a group. */
static void bgp_neighbor_group_delete(struct bgp *bgp, struct peer_group *group)
{
	peer_group_notify_unconfig(group);
	peer_group_delete(group);
	/*
	 * if need stop listening
	 */
	bgp_may_stop_listening(bgp);
}

/* The body of upstream FRR's no_neighbor and no_neighbor_interface_config (bgp_vty.c). */
static void bgp_neighbor_interface_delete(struct peer *peer)
{
	/* Request zebra to terminate IPv6 RAs on this interface. */
	if (peer->ifp)
		bgp_zebra_terminate_radv(peer->bgp, peer);
	bgp_neighbor_delete_with_doppelganger(peer);
}

enum bgp_cfg_result bgp_neighbor_address_unset_check(struct bgp *bgp, union sockunion su,
						     struct bgp_cfg_out *out)
{
	struct peer *peer = peer_lookup_address(bgp, &su);

	return bgp_neighbor_dynamic_rule(peer && peer_dynamic_neighbor(peer), out);
}

/* The body of upstream FRR's no_neighbor (bgp_vty.c), an address. */
enum bgp_cfg_result bgp_neighbor_address_unset(struct bgp *bgp, union sockunion su,
					       struct bgp_cfg_out *out)
{
	struct peer *peer;

	/* never the neighbor on an interface that derived the address */
	peer = peer_lookup_address(bgp, &su);
	if (peer) {
		if (peer_dynamic_neighbor(peer))
			return bgp_neighbor_dynamic_rule(true, out);

		if (CHECK_FLAG(peer->flags, PEER_FLAG_CAPABILITY_ENHE))
			bgp_zebra_terminate_radv(peer->bgp, peer);

		bgp_neighbor_delete_with_doppelganger(peer);
	}

	/*
	 * if need stop listening
	 */
	bgp_may_stop_listening(bgp);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_neighbor_name_unset_check(struct bgp *bgp, const char *name,
						  struct bgp_cfg_out *out)
{
	if (peer_lookup_by_conf_if(bgp, name))
		return BGP_CFG_OK;

	return bgp_neighbor_group_removal_check(peer_group_lookup(bgp, name), out);
}

/* The body of upstream FRR's no_neighbor (bgp_vty.c), a name. */
enum bgp_cfg_result bgp_neighbor_name_unset(struct bgp *bgp, const char *name,
					    struct bgp_cfg_out *out)
{
	struct peer_group *group;
	struct peer *peer;

	/* look up for neighbor by interface name config. */
	peer = peer_lookup_by_conf_if(bgp, name);
	if (peer) {
		bgp_neighbor_interface_delete(peer);
		/* the last neighbor closes the listener */
		return bgp_listen_follow(bgp, BGP_CFG_OK);
	}

	group = peer_group_lookup(bgp, name);
	if (!group)
		return bgp_neighbor_group_unset_rule(false, out);

	bgp_neighbor_group_delete(bgp, group);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_neighbor_interface_unset_rule(bool found, struct bgp_cfg_out *out)
{
	if (!found) {
		bgp_cfg_out_add(out, "%% Create the bgp interface first\n");
		return BGP_CFG_REFUSED;
	}

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_neighbor_interface_unset_check(struct bgp *bgp, const char *conf_if,
						       struct bgp_cfg_out *out)
{
	return bgp_neighbor_interface_unset_rule(peer_lookup_by_conf_if(bgp, conf_if) != NULL, out);
}

/* The body of upstream FRR's no_neighbor_interface_config (bgp_vty.c). */
enum bgp_cfg_result bgp_neighbor_interface_unset(struct bgp *bgp, const char *conf_if,
						 struct bgp_cfg_out *out)
{
	struct peer *peer;

	/* look up for neighbor by interface name config. */
	peer = peer_lookup_by_conf_if(bgp, conf_if);
	if (!peer)
		return bgp_neighbor_interface_unset_rule(false, out);

	bgp_neighbor_interface_delete(peer);
	/* the last neighbor closes the listener */
	return bgp_listen_follow(bgp, BGP_CFG_OK);
}

enum bgp_cfg_result bgp_neighbor_group_unset_check(struct bgp *bgp, const char *name,
						   struct bgp_cfg_out *out)
{
	return bgp_neighbor_group_removal_check(peer_group_lookup(bgp, name), out);
}

/* The body of upstream FRR's no_neighbor_peer_group (bgp_vty.c). */
enum bgp_cfg_result bgp_neighbor_group_unset(struct bgp *bgp, const char *name,
					     struct bgp_cfg_out *out)
{
	struct peer_group *group = peer_group_lookup(bgp, name);

	if (!group)
		return bgp_neighbor_group_unset_rule(false, out);

	bgp_neighbor_group_delete(bgp, group);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_neighbor_member_unset_check(struct bgp *bgp, const char *group_name,
						    struct bgp_cfg_out *out)
{
	return bgp_neighbor_group_found_rule(peer_group_lookup(bgp, group_name) != NULL, out);
}

/* The body of upstream FRR's no_neighbor_set_peer_group (bgp_vty.c). */
enum bgp_cfg_result bgp_neighbor_member_unset(struct bgp *bgp, struct peer *peer,
					      struct bgp_cfg_out *out)
{
	int ret;

	if (CHECK_FLAG(peer->flags, PEER_FLAG_CAPABILITY_ENHE))
		bgp_zebra_terminate_radv(peer->bgp, peer);

	ret = bgp_neighbor_delete_with_doppelganger(peer);

	/*
	 * if need stop listening
	 */
	bgp_may_stop_listening(bgp);

	return bgp_neighbor_refused(ret, out);
}

/*
 * Upstream FRR: bgp_vty.c (listen_range_exists()): the group of the instance
 * that has this listen range (exact) or one that overlaps it.
 */
static struct peer_group *bgp_listen_range_exists(struct bgp *bgp, struct prefix *range, int exact)
{
	struct listnode *node, *nnode;
	struct listnode *node1, *nnode1;
	struct peer_group *group;
	struct prefix *lr;
	afi_t afi;
	int match;

	afi = family2afi(range->family);
	for (ALL_LIST_ELEMENTS(bgp->group, node, nnode, group)) {
		for (ALL_LIST_ELEMENTS(group->listen_range[afi], node1, nnode1, lr)) {
			if (exact)
				match = prefix_same(range, lr);
			else
				match = (prefix_match(range, lr) || prefix_match(lr, range));
			if (match)
				return group;
		}
	}

	return NULL;
}

/* The body of upstream FRR's bgp_listen_range_warn() (bgp_vty.c), the text into out. */
static void bgp_listen_range_warn(const struct peer_group *group, const struct prefix *range,
				  struct bgp_cfg_out *out)
{
	if (range->prefixlen || group->conf->password)
		return;

	bgp_cfg_out_add(out,
			"%% Listen range %pFX of peer-group %s accepts connections from any address without a password\n",
			range, group->name);
}

/* The body of upstream FRR's bgp_listen_range_warn_group() (bgp_vty.c), the texts into out. */
static void bgp_listen_range_warn_group(const struct peer_group *group, struct bgp_cfg_out *out)
{
	struct listnode *node;
	struct prefix *range;
	afi_t afi;

	for (afi = AFI_IP; afi < AFI_MAX; afi++)
		for (ALL_LIST_ELEMENTS_RO(group->listen_range[afi], node, range))
			bgp_listen_range_warn(group, range, out);
}

enum bgp_cfg_result bgp_listen_range_attached_rule(const char *other_group, struct bgp_cfg_out *out)
{
	if (other_group) {
		bgp_cfg_out_add(out, "%% Same listen range is attached to peer-group %s\n",
				other_group);
		return BGP_CFG_REFUSED;
	}

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_listen_range_overlap_rule(bool overlap, struct bgp_cfg_out *out)
{
	if (overlap) {
		bgp_cfg_out_add(out, "%% Listen range overlaps with existing listen range\n");
		return BGP_CFG_REFUSED;
	}

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_listen_range_set_check(struct bgp *bgp, struct prefix range,
					       const char *group_name, struct bgp_cfg_out *out)
{
	struct peer_group *existing_group;
	enum bgp_cfg_result ret;

	/* Check if same listen range is already configured. */
	existing_group = bgp_listen_range_exists(bgp, &range, 1);
	if (existing_group) {
		/* the early accept: nothing more is read */
		if (strcmp(existing_group->name, group_name) == 0)
			return BGP_CFG_OK;
		return bgp_listen_range_attached_rule(existing_group->name, out);
	}

	/* Check if an overlapping listen range exists. */
	ret = bgp_listen_range_overlap_rule(bgp_listen_range_exists(bgp, &range, 0) != NULL, out);
	if (ret != BGP_CFG_OK)
		return ret;

	return bgp_neighbor_group_found_rule(peer_group_lookup(bgp, group_name) != NULL, out);
}

/* The body of upstream FRR's bgp_listen_range (bgp_vty.c). */
enum bgp_cfg_result bgp_listen_range_set(struct bgp *bgp, struct prefix range,
					 const char *group_name, struct bgp_cfg_out *out)
{
	struct peer_group *group, *existing_group;
	int ret;

	/* kept: the range in place in the group of the command calls nothing */
	existing_group = bgp_listen_range_exists(bgp, &range, 1);
	if (existing_group && strcmp(existing_group->name, group_name) == 0)
		return BGP_CFG_OK;

	group = peer_group_lookup(bgp, group_name);
	if (!group)
		return bgp_neighbor_group_found_rule(false, out);

	/* if need start listening */
	bgp_need_listening(bgp);

	/* kept: a group without an AS is refused behind bgp_need_listening() */
	ret = peer_group_listen_range_add(group, &range);
	if (!ret && !bgp_config_inprocess())
		bgp_listen_range_warn(group, &range, out);

	if (bgp_neighbor_refused(ret, out) != BGP_CFG_OK)
		/* no range was added */
		return bgp_listen_follow(bgp, BGP_CFG_STORED_REFUSED);

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_listen_range_group_rule(bool found, struct bgp_cfg_out *out)
{
	if (!found) {
		bgp_cfg_out_add(out, "%% Peer-group does not exist\n");
		return BGP_CFG_REFUSED;
	}

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_listen_range_unset_check(struct bgp *bgp, const char *group_name,
						 struct bgp_cfg_out *out)
{
	return bgp_listen_range_group_rule(peer_group_lookup(bgp, group_name) != NULL, out);
}

/* The body of upstream FRR's no_bgp_listen_range (bgp_vty.c). */
enum bgp_cfg_result bgp_listen_range_unset(struct bgp *bgp, struct prefix range,
					   const char *group_name, struct bgp_cfg_out *out)
{
	struct peer_group *group;
	int ret;

	group = peer_group_lookup(bgp, group_name);
	if (!group)
		return bgp_listen_range_group_rule(false, out);

	ret = peer_group_listen_range_del(group, &range);

	/*
	 * if need stop listening
	 */
	bgp_may_stop_listening(bgp);

	/*
	 * kept: a range that is not there is refused behind the stop of the
	 * listening. peer_group_listen_range_del() answers that before its
	 * first write: the range is absent, as the removal promises.
	 */
	if (bgp_neighbor_refused(ret, out) != BGP_CFG_OK)
		return BGP_CFG_STORED_REFUSED;

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_neighbor_password_set_rule(size_t len, struct bgp_cfg_out *out)
{
	if (len < PEER_PASSWORD_MINLEN || len > PEER_PASSWORD_MAXLEN)
		return bgp_neighbor_refused(BGP_ERR_INVALID_VALUE, out);

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_neighbor_password_set_check(const char *password, struct bgp_cfg_out *out)
{
	return bgp_neighbor_password_set_rule(password ? strlen(password) : 0, out);
}

/* The body of upstream FRR's neighbor_password (bgp_vty.c). */
enum bgp_cfg_result bgp_neighbor_password_set(struct peer *peer, const char *password,
					      struct bgp_cfg_out *out)
{
	int ret = peer_password_set(peer, password);

	/* the password is in place: bgp_md5_set() failed behind it */
	if (ret == BGP_ERR_TCPSIG_FAILED) {
		bgp_neighbor_refused(ret, out);
		return BGP_CFG_STORED_REFUSED;
	}

	/* BGP_ERR_INVALID_VALUE comes before the first write */
	return bgp_neighbor_refused(ret, out);
}

/* The body of upstream FRR's no_neighbor_password (bgp_vty.c). */
enum bgp_cfg_result bgp_neighbor_password_unset(struct peer *peer, struct bgp_cfg_out *out)
{
	int ret;

	ret = peer_password_unset(peer);
	if (!ret && peer->group && CHECK_FLAG(peer->sflags, PEER_STATUS_GROUP) &&
	    !bgp_config_inprocess())
		bgp_listen_range_warn_group(peer->group, out);

	return bgp_neighbor_refused(ret, out);
}

/* Graceful restart, shutdown, role, attributes, BGP-LS. */

#define BGP_NEIGHBOR_GR_NOTE                                                                      \
	"Graceful restart configuration changed, reset this peer to take effect\n"

/*
 * Behind a step that changed the mode of peer: the message to zebra when
 * due, the note when the command has one, and the result (see
 * bgp_neighbor_cfg.h). Upstream FRR: bgp_vty.c (the end of the six handlers,
 * VTY_BGP_GR_ROUTER_DETECT() and VTY_SEND_BGP_GR_CAPABILITY_TO_ZEBRA() for
 * the instance of peer, which bgp_instance_gr_tell_zebra() does alike).
 */
static enum bgp_cfg_result bgp_neighbor_gr_changed(struct peer *peer, bool note,
						   struct bgp_cfg_out *out)
{
	bool told = bgp_instance_gr_tell_zebra(peer->bgp);

	if (note)
		bgp_cfg_out_add(out, BGP_NEIGHBOR_GR_NOTE);
	if (!told) {
		/* the new mode is in place, the message to zebra failed */
		bgp_cfg_out_add(out, "%% %s\n", bgp_cfg_error_text(BGP_ERR_INVALID_VALUE));
		return BGP_CFG_STORED_REFUSED;
	}

	return BGP_CFG_OK;
}

/* The body of upstream FRR's bgp_neighbor_graceful_restart_set (bgp_vty.c). */
enum bgp_cfg_result bgp_neighbor_gr_restarter_set(struct peer *peer, struct bgp_cfg_out *out)
{
	int ret = bgp_neighbor_graceful_restart(peer, PEER_GR_CMD);

	/* kept: the classic handler answered an error of the step with success */
	if (ret != BGP_GR_SUCCESS)
		return BGP_CFG_OK;

	return bgp_neighbor_gr_changed(peer, true, out);
}

/* The body of upstream FRR's no_bgp_neighbor_graceful_restart (bgp_vty.c). */
enum bgp_cfg_result bgp_neighbor_gr_restarter_unset(struct peer *peer, struct bgp_cfg_out *out)
{
	int ret = bgp_neighbor_graceful_restart(peer, NO_PEER_GR_CMD);

	/*
	 * kept: the classic handler tested its other variable here, so the
	 * message and the note come whatever the step answered, and the
	 * answer of the message is not looked at
	 */
	bgp_instance_gr_tell_zebra(peer->bgp);
	bgp_cfg_out_add(out, BGP_NEIGHBOR_GR_NOTE);

	return bgp_neighbor_refused(ret, out);
}

/* The body of upstream FRR's bgp_neighbor_graceful_restart_helper_set (bgp_vty.c). */
enum bgp_cfg_result bgp_neighbor_gr_helper_set(struct peer *peer, struct bgp_cfg_out *out)
{
	int ret = bgp_neighbor_graceful_restart(peer, PEER_HELPER_CMD);

	if (ret != BGP_GR_SUCCESS)
		return bgp_neighbor_refused(ret, out);

	return bgp_neighbor_gr_changed(peer, true, out);
}

/* The body of upstream FRR's no_bgp_neighbor_graceful_restart_helper (bgp_vty.c). */
enum bgp_cfg_result bgp_neighbor_gr_helper_unset(struct peer *peer, struct bgp_cfg_out *out)
{
	int ret = bgp_neighbor_graceful_restart(peer, NO_PEER_HELPER_CMD);

	if (ret != BGP_GR_SUCCESS)
		return bgp_neighbor_refused(ret, out);

	return bgp_neighbor_gr_changed(peer, true, out);
}

/* The body of upstream FRR's bgp_neighbor_graceful_restart_disable_set (bgp_vty.c). */
enum bgp_cfg_result bgp_neighbor_gr_disabled_set(struct peer *peer, struct bgp_cfg_out *out)
{
	int ret = bgp_neighbor_graceful_restart(peer, PEER_DISABLE_CMD);

	if (ret != BGP_GR_SUCCESS)
		return bgp_neighbor_refused(ret, out);

	if (event_is_scheduled(peer->bgp->t_startup) || bgp_in_graceful_restart())
		bgp_peer_gr_flags_update(peer);

	return bgp_neighbor_gr_changed(peer, false, out);
}

/* The body of upstream FRR's no_bgp_neighbor_graceful_restart_disable (bgp_vty.c). */
enum bgp_cfg_result bgp_neighbor_gr_disabled_unset(struct peer *peer, struct bgp_cfg_out *out)
{
	int ret = bgp_neighbor_graceful_restart(peer, NO_PEER_DISABLE_CMD);

	if (ret != BGP_GR_SUCCESS)
		return bgp_neighbor_refused(ret, out);

	return bgp_neighbor_gr_changed(peer, false, out);
}

/* The body of upstream FRR's bgp_peer_announce_routes() (bgp_vty.c). */
static void bgp_neighbor_announce_routes(struct peer *peer)
{
	afi_t afi;
	safi_t safi;
	struct peer_af *paf = NULL;

	FOREACH_AFI_SAFI (afi, safi) {
		if (!peer->afc[afi][safi])
			continue;
		paf = peer_af_find(peer, afi, safi);
		if (paf) {
			update_group_adjust_peer(paf);
			bgp_announce_route(peer, afi, safi, false);
		}
	}
}

/*
 * Upstream FRR: bgp_vty.c (bgp_peer_soft_reset()). The classic clear is of
 * the instance of the session's node, which is the instance of peer (the
 * lookup of the command found peer there), by the text the command gave:
 * name is that text. Not one made from peer: an address finds a neighbor
 * on an interface by the address of its other end, and the name of the
 * interface, read again, can be another address.
 */
static void bgp_neighbor_soft_reset(struct peer *peer, const char *name, struct bgp_cfg_out *out)
{
	struct listnode *node, *nnode;
	struct peer_group *group;

	if (CHECK_FLAG(peer->sflags, PEER_STATUS_GROUP)) {
		bgp_clear_group_soft_in(peer->bgp, name, out);
		group = peer->group;
		for (ALL_LIST_ELEMENTS(group->peer, node, nnode, peer))
			bgp_neighbor_announce_routes(peer);
	} else {
		bgp_clear_peer_soft_in(peer->bgp, name, out);
		bgp_neighbor_announce_routes(peer);
	}
}

/* The body of upstream FRR's neighbor_graceful_shutdown (bgp_vty.c). */
enum bgp_cfg_result bgp_neighbor_graceful_shutdown_set(struct peer *peer, const char *name,
						       struct bgp_cfg_out *out)
{
	enum bgp_cfg_result ret = bgp_neighbor_flag_set(peer, PEER_FLAG_GRACEFUL_SHUTDOWN, out);

	if (ret == BGP_CFG_OK)
		bgp_neighbor_soft_reset(peer, name, out);

	return ret;
}

enum bgp_cfg_result bgp_neighbor_graceful_shutdown_unset(struct peer *peer, const char *name,
							 struct bgp_cfg_out *out)
{
	enum bgp_cfg_result ret = bgp_neighbor_flag_unset(peer, PEER_FLAG_GRACEFUL_SHUTDOWN, out);

	if (ret == BGP_CFG_OK)
		bgp_neighbor_soft_reset(peer, name, out);

	return ret;
}

enum bgp_cfg_result bgp_neighbor_role_set_rule(bool external, struct bgp_cfg_out *out)
{
	if (!external)
		return bgp_neighbor_refused(BGP_ERR_INVALID_INTERNAL_ROLE, out);

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_neighbor_role_set_check(struct peer *peer, struct bgp_cfg_out *out)
{
	enum bgp_cfg_result ret = BGP_CFG_OK;
	struct listnode *node;
	struct peer *member;

	if (!CHECK_FLAG(peer->sflags, PEER_STATUS_GROUP))
		return bgp_neighbor_role_set_rule(peer->sort == BGP_PEER_EBGP, out);

	for (ALL_LIST_ELEMENTS_RO(peer->group->peer, node, member)) {
		ret = bgp_neighbor_role_set_rule(member->sort == BGP_PEER_EBGP, out);
		if (ret != BGP_CFG_OK)
			break;
	}

	return ret;
}

/* Upstream FRR's bgp_vty_role_update() (bgp_vty.c): re-evaluate routes when the role changes. */
static void bgp_neighbor_role_update(struct peer *peer, int action)
{
	struct listnode *node;
	struct peer *member;

	bgp_neighbor_capability_send(peer, AFI_IP, SAFI_UNICAST, CAPABILITY_CODE_ROLE, action);

	if (CHECK_FLAG(peer->sflags, PEER_STATUS_GROUP)) {
		for (ALL_LIST_ELEMENTS_RO(peer->group->peer, node, member)) {
			peer_clear_soft(member, AFI_IP, SAFI_UNICAST, BGP_CLEAR_SOFT_BOTH);
			peer_clear_soft(member, AFI_IP6, SAFI_UNICAST, BGP_CLEAR_SOFT_BOTH);
		}

		return;
	}

	peer_clear_soft(peer, AFI_IP, SAFI_UNICAST, BGP_CLEAR_SOFT_BOTH);
	peer_clear_soft(peer, AFI_IP6, SAFI_UNICAST, BGP_CLEAR_SOFT_BOTH);
}

/* Upstream FRR's peer_role_set_vty() (bgp_vty.c), neighbor_role, neighbor_role_strict. */
enum bgp_cfg_result bgp_neighbor_role_set(struct peer *peer, uint8_t role, bool strict_mode,
					  struct bgp_cfg_out *out)
{
	enum bgp_cfg_result ret = bgp_neighbor_refused(peer_role_set(peer, role, strict_mode), out);

	if (ret != BGP_CFG_OK)
		return ret;

	bgp_neighbor_role_update(peer, CAPABILITY_ACTION_SET);

	return BGP_CFG_OK;
}

/* The body of upstream FRR's no_neighbor_role (bgp_vty.c). */
enum bgp_cfg_result bgp_neighbor_role_unset(struct peer *peer)
{
	/* it answers CMD_SUCCESS on its one path */
	peer_role_unset(peer);

	bgp_neighbor_role_update(peer, CAPABILITY_ACTION_UNSET);

	return BGP_CFG_OK;
}

/* An attribute that no neighbor may ignore. */
static bool bgp_neighbor_path_attribute_fixed(uint8_t attr)
{
	/*
	 * OTC is in this list because RFC 9234 forbids the operator from
	 * altering the route leak prevention procedures. Discarding it on
	 * ingress would let a Provider or an RS accept a leaked route.
	 */
	return attr == BGP_ATTR_ORIGIN || attr == BGP_ATTR_AS_PATH || attr == BGP_ATTR_NEXT_HOP ||
	       attr == BGP_ATTR_MULTI_EXIT_DISC || attr == BGP_ATTR_MP_REACH_NLRI ||
	       attr == BGP_ATTR_MP_UNREACH_NLRI || attr == BGP_ATTR_EXT_COMMUNITIES ||
	       attr == BGP_ATTR_OTC;
}

/* An attribute that only an external neighbor may ignore. */
static bool bgp_neighbor_path_attribute_ebgp_only(uint8_t attr)
{
	return attr == BGP_ATTR_LOCAL_PREF || attr == BGP_ATTR_ORIGINATOR_ID ||
	       attr == BGP_ATTR_CLUSTER_LIST;
}

/* The body of upstream FRR's bgp_path_attribute_discard_vty() (bgp_attr.c). */
enum bgp_cfg_result bgp_neighbor_path_attribute_discard_rule(uint8_t attr, bool external,
							     struct bgp_cfg_out *out)
{
	if (bgp_neighbor_path_attribute_fixed(attr)) {
		bgp_cfg_out_add(out, "%% Can't discard path-attribute %s, ignoring.\n",
				bgp_path_attribute_type_name(attr));
		return BGP_CFG_REFUSED;
	}

	if (!external && bgp_neighbor_path_attribute_ebgp_only(attr)) {
		bgp_cfg_out_add(out, "%% Can discard path-attribute %s only for eBGP, ignoring.\n",
				bgp_path_attribute_type_name(attr));
		return BGP_CFG_REFUSED;
	}

	return BGP_CFG_OK;
}

/* The body of upstream FRR's bgp_path_attribute_withdraw_vty() (bgp_attr.c). */
enum bgp_cfg_result bgp_neighbor_path_attribute_treat_as_withdraw_rule(uint8_t attr, bool external,
								       struct bgp_cfg_out *out)
{
	if (bgp_neighbor_path_attribute_fixed(attr)) {
		bgp_cfg_out_add(out, "%% Can't treat-as-withdraw path-attribute %s, ignoring.\n",
				bgp_path_attribute_type_name(attr));
		return BGP_CFG_REFUSED;
	}

	if (!external && bgp_neighbor_path_attribute_ebgp_only(attr)) {
		bgp_cfg_out_add(out,
				"%% Can treat-as-withdraw path-attribute %s only for eBGP, ignoring.\n",
				bgp_path_attribute_type_name(attr));
		return BGP_CFG_REFUSED;
	}

	return BGP_CFG_OK;
}

/*
 * Upstream FRR: bgp_attr.c (bgp_path_attribute_discard_vty() and
 * bgp_path_attribute_withdraw_vty(), which were alike but for the table
 * and the texts). The classic helper flushed the table for a removal
 * without attributes and for a set; a set without attributes is reached
 * by no classic input and flushes here too.
 *
 * The routes the peer sent were parsed under the old tables: the peer is
 * asked for them anew in every family the session has, by a ROUTE-REFRESH
 * where it can, else by a reset (bgp_peer_in_replay(), REFILL). Stored
 * routes are no substitute: the parser dropped from them what the old
 * tables said. The setter holds the sessions itself (one classic command:
 * one request per family); under the hold of a commit, which may change
 * both tables, the request goes out once per family at its release, after
 * both tables are final.
 */
static void bgp_neighbor_path_attributes_modify(
	struct peer *peer, bool *table, const uint8_t *attrs, int count, bool set,
	enum bgp_cfg_result (*rule)(uint8_t attr, bool external, struct bgp_cfg_out *out),
	struct bgp_cfg_out *out)
{
	int i;
	afi_t afi;
	safi_t safi;

	bgp_session_hold_scope();

	if (set || count == 0)
		for (i = 1; i <= BGP_ATTR_MAX; i++)
			table[i] = false;

	for (i = 0; i < count; i++) {
		/* the attribute is passed over, the command goes on */
		if (rule(attrs[i], peer->sort == BGP_PEER_EBGP, out) != BGP_CFG_OK)
			continue;
		table[attrs[i]] = set;
	}

	FOREACH_AFI_SAFI (afi, safi)
		bgp_peer_in_replay(peer, afi, safi, true);
}

enum bgp_cfg_result bgp_neighbor_path_attribute_discard_set(struct peer *peer, const uint8_t *attrs,
							    int count, struct bgp_cfg_out *out)
{
	bgp_neighbor_path_attributes_modify(peer, peer->discard_attrs, attrs, count, true,
					    bgp_neighbor_path_attribute_discard_rule, out);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_neighbor_path_attribute_discard_unset(struct peer *peer,
							      const uint8_t *attrs, int count,
							      struct bgp_cfg_out *out)
{
	bgp_neighbor_path_attributes_modify(peer, peer->discard_attrs, attrs, count, false,
					    bgp_neighbor_path_attribute_discard_rule, out);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_neighbor_path_attribute_treat_as_withdraw_set(struct peer *peer,
								      const uint8_t *attrs,
								      int count,
								      struct bgp_cfg_out *out)
{
	bgp_neighbor_path_attributes_modify(peer, peer->withdraw_attrs, attrs, count, true,
					    bgp_neighbor_path_attribute_treat_as_withdraw_rule,
					    out);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_neighbor_path_attribute_treat_as_withdraw_unset(struct peer *peer,
									const uint8_t *attrs,
									int count,
									struct bgp_cfg_out *out)
{
	bgp_neighbor_path_attributes_modify(peer, peer->withdraw_attrs, attrs, count, false,
					    bgp_neighbor_path_attribute_treat_as_withdraw_rule,
					    out);
	return BGP_CFG_OK;
}

/* BGP-LS of the instance of peer distributes. */
static bool bgp_neighbor_ls_distributes(const struct bgp *bgp)
{
	return bgp->ls_info && bgp->ls_info->enable_distribution;
}

/* The body of upstream FRR's neighbor_ls_local_link_id (bgp_vty.c). */
enum bgp_cfg_result bgp_neighbor_ls_local_link_id_set(struct peer *peer, uint32_t link_id)
{
	struct bgp *bgp = peer->bgp;

	/* If link ID unchanged, nothing to do. */
	if (CHECK_FLAG(peer->flags, PEER_FLAG_LS_LOCAL_LINK_ID) &&
	    peer->ls_local_link_id == link_id)
		return BGP_CFG_OK;

	/* Withdraw the existing link NLRI before changing the key. */
	if (bgp_neighbor_ls_distributes(bgp))
		bgp_ls_withdraw_bgp_link(bgp, peer);

	peer->ls_local_link_id = link_id;
	SET_FLAG(peer->flags, PEER_FLAG_LS_LOCAL_LINK_ID);

	/* Re-originate with the new local link ID. */
	if (bgp_neighbor_ls_distributes(bgp))
		bgp_ls_originate_bgp_link(bgp, peer);

	return BGP_CFG_OK;
}

/* The body of upstream FRR's no_neighbor_ls_local_link_id (bgp_vty.c). */
enum bgp_cfg_result bgp_neighbor_ls_local_link_id_unset(struct peer *peer)
{
	struct bgp *bgp = peer->bgp;

	if (!CHECK_FLAG(peer->flags, PEER_FLAG_LS_LOCAL_LINK_ID))
		return BGP_CFG_OK;

	/* Withdraw the existing link NLRI before clearing the key. */
	if (bgp_neighbor_ls_distributes(bgp))
		bgp_ls_withdraw_bgp_link(bgp, peer);

	peer->ls_local_link_id = 0;
	UNSET_FLAG(peer->flags, PEER_FLAG_LS_LOCAL_LINK_ID);

	/* Re-originate using the fallback local link ID (ifindex). */
	if (bgp_neighbor_ls_distributes(bgp))
		bgp_ls_originate_bgp_link(bgp, peer);

	return BGP_CFG_OK;
}

/* The body of upstream FRR's neighbor_ls_remote_link_id (bgp_vty.c). */
enum bgp_cfg_result bgp_neighbor_ls_remote_link_id_set(struct peer *peer, uint32_t link_id)
{
	struct bgp *bgp = peer->bgp;

	/* If link ID unchanged, nothing to do. */
	if (CHECK_FLAG(peer->flags, PEER_FLAG_LS_REMOTE_LINK_ID) &&
	    peer->ls_remote_link_id == link_id)
		return BGP_CFG_OK;

	/* Withdraw the existing link NLRI before changing the key. */
	if (bgp_neighbor_ls_distributes(bgp))
		bgp_ls_withdraw_bgp_link(bgp, peer);

	peer->ls_remote_link_id = link_id;
	SET_FLAG(peer->flags, PEER_FLAG_LS_REMOTE_LINK_ID);

	/* Re-originate with the new remote link ID. */
	if (bgp_neighbor_ls_distributes(bgp))
		bgp_ls_originate_bgp_link(bgp, peer);

	return BGP_CFG_OK;
}

/* The body of upstream FRR's no_neighbor_ls_remote_link_id (bgp_vty.c). */
enum bgp_cfg_result bgp_neighbor_ls_remote_link_id_unset(struct peer *peer)
{
	struct bgp *bgp = peer->bgp;

	if (!CHECK_FLAG(peer->flags, PEER_FLAG_LS_REMOTE_LINK_ID))
		return BGP_CFG_OK;

	/* Withdraw the existing link NLRI before clearing the key. */
	if (bgp_neighbor_ls_distributes(bgp))
		bgp_ls_withdraw_bgp_link(bgp, peer);

	peer->ls_remote_link_id = 0;
	UNSET_FLAG(peer->flags, PEER_FLAG_LS_REMOTE_LINK_ID);

	/* Re-originate using the fallback remote link ID (0). */
	if (bgp_neighbor_ls_distributes(bgp))
		bgp_ls_originate_bgp_link(bgp, peer);

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_neighbor_bfd_apply(struct peer *peer, const struct bgp_neighbor_bfd *wanted)
{
	assert(!peer->group && !CHECK_FLAG(peer->sflags, PEER_STATUS_GROUP));

	bgp_peer_configure_bfd(peer, true);

	peer->bfd_config->detection_multiplier = wanted->detect_multiplier;
	peer->bfd_config->min_rx = wanted->min_rx;
	peer->bfd_config->min_tx = wanted->min_tx;
	peer->bfd_config->cbit = wanted->cbit;
	peer->bfd_config->hold_time = wanted->hold_time;
	strlcpy(peer->bfd_config->profile, wanted->profile, sizeof(peer->bfd_config->profile));
	/* before the apply: the source of a strict session is chosen by it (bgp_peer_bfd_sync()) */
	if (wanted->strict)
		peer_flag_set(peer, PEER_FLAG_BFD_STRICT);
	else
		peer_flag_unset(peer, PEER_FLAG_BFD_STRICT);

	bgp_peer_config_apply(peer, NULL);

	/* a connection held for strict mode waits for nothing any more */
	if (!wanted->strict && CHECK_FLAG(peer->sflags, PEER_STATUS_BFD_STRICT_HOLD))
		bgp_bfd_strict_hold_release(peer);

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_neighbor_bfd_remove(struct peer *peer)
{
	assert(!peer->group && !CHECK_FLAG(peer->sflags, PEER_STATUS_GROUP));

	/* the removal cancels the hold timer: a held connection would wait for ever */
	bgp_peer_remove_bfd_config(peer);
	peer_flag_unset(peer, PEER_FLAG_BFD_STRICT);
	if (CHECK_FLAG(peer->sflags, PEER_STATUS_BFD_STRICT_HOLD))
		bgp_bfd_strict_hold_release(peer);

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_neighbor_password_install(struct peer *peer, struct bgp_cfg_out *out)
{
	assert(!peer->group && !CHECK_FLAG(peer->sflags, PEER_STATUS_GROUP));

	if (BGP_CONNECTION_SU_UNSPEC(peer->connection))
		return BGP_CFG_OK;
	if (bgp_md5_set(peer->connection) < 0)
		return bgp_neighbor_refused(BGP_ERR_TCPSIG_FAILED, out);

	return BGP_CFG_OK;
}

/* Flags of a neighbor in an address family. */

enum bgp_cfg_result bgp_neighbor_af_flag_rule(uint64_t flag, bool internal, struct bgp_cfg_out *out)
{
	if (CHECK_FLAG(flag, PEER_FLAG_REFLECTOR_CLIENT) && !internal)
		return bgp_neighbor_refused(BGP_ERR_NOT_INTERNAL_PEER, out);

	if (CHECK_FLAG(flag, PEER_FLAG_REMOVE_PRIVATE_AS) && internal)
		return bgp_neighbor_refused(BGP_ERR_REMOVE_PRIVATE_AS, out);

	if (CHECK_FLAG(flag, PEER_FLAG_AS_OVERRIDE) && internal)
		return bgp_neighbor_refused(BGP_ERR_AS_OVERRIDE, out);

	return BGP_CFG_OK;
}

/*
 * Upstream FRR: bgp_vty.c (peer_af_flag_modify_vty()). Kept: no check in
 * front, the refusals come from peer_af_flag_modify() behind its write of
 * the cached sort.
 */
enum bgp_cfg_result bgp_neighbor_af_flag_set(struct peer *peer, afi_t afi, safi_t safi,
					     uint64_t flag, struct bgp_cfg_out *out)
{
	return bgp_neighbor_refused(peer_af_flag_set(peer, afi, safi, flag), out);
}

/* The body of upstream FRR's peer_af_flag_modify_vty() (bgp_vty.c), as the set above. */
enum bgp_cfg_result bgp_neighbor_af_flag_unset(struct peer *peer, afi_t afi, safi_t safi,
					       uint64_t flag, struct bgp_cfg_out *out)
{
	return bgp_neighbor_refused(peer_af_flag_unset(peer, afi, safi, flag), out);
}

/*
 * The result of a command that made several flag calls, from the number
 * of calls that answered OK and that refused (the classic handlers OR-ed
 * their CMD codes): no refusal, OK; a refusal and a flag in place,
 * stored-then-refused; every call refused, a plain refusal.
 */
static enum bgp_cfg_result bgp_neighbor_af_flag_calls_result(int accepted, int refused)
{
	if (!refused)
		return BGP_CFG_OK;
	return accepted ? BGP_CFG_STORED_REFUSED : BGP_CFG_REFUSED;
}

/* Count the answer of one flag call for bgp_neighbor_af_flag_calls_result(). */
static void bgp_neighbor_af_flag_call_count(enum bgp_cfg_result ret, int *accepted, int *refused)
{
	if (ret == BGP_CFG_OK)
		(*accepted)++;
	else
		(*refused)++;
}

/*
 * Upstream FRR: bgp_vty.c (neighbor_capability_orf_prefix). The flag calls in
 * the classic order (`both`: send, then receive, which the classic `|` left
 * to the compiler), then the capability whatever they answered.
 */
enum bgp_cfg_result bgp_neighbor_af_orf_prefix_set(struct peer *peer, afi_t afi, safi_t safi,
						   bool send, bool receive, struct bgp_cfg_out *out)
{
	int accepted = 0;
	int refused = 0;

	if (send)
		bgp_neighbor_af_flag_call_count(bgp_neighbor_af_flag_set(peer, afi, safi,
									 PEER_FLAG_ORF_PREFIX_SM,
									 out),
						&accepted, &refused);
	if (receive)
		bgp_neighbor_af_flag_call_count(bgp_neighbor_af_flag_set(peer, afi, safi,
									 PEER_FLAG_ORF_PREFIX_RM,
									 out),
						&accepted, &refused);
	bgp_capability_send(peer->connection, afi, safi, CAPABILITY_CODE_ORF,
			    CAPABILITY_ACTION_SET);

	return bgp_neighbor_af_flag_calls_result(accepted, refused);
}

/* The body of upstream FRR's no_neighbor_capability_orf_prefix (bgp_vty.c), as the set. */
enum bgp_cfg_result bgp_neighbor_af_orf_prefix_unset(struct peer *peer, afi_t afi, safi_t safi,
						     bool send, bool receive,
						     struct bgp_cfg_out *out)
{
	int accepted = 0;
	int refused = 0;

	if (send)
		bgp_neighbor_af_flag_call_count(bgp_neighbor_af_flag_unset(peer, afi, safi,
									   PEER_FLAG_ORF_PREFIX_SM,
									   out),
						&accepted, &refused);
	if (receive)
		bgp_neighbor_af_flag_call_count(bgp_neighbor_af_flag_unset(peer, afi, safi,
									   PEER_FLAG_ORF_PREFIX_RM,
									   out),
						&accepted, &refused);
	bgp_capability_send(peer->connection, afi, safi, CAPABILITY_CODE_ORF,
			    CAPABILITY_ACTION_UNSET);

	return bgp_neighbor_af_flag_calls_result(accepted, refused);
}

/*
 * Upstream FRR: bgp_vty.c (neighbor_attr_unchanged). Without an attribute all
 * three are set. With attributes, each named one is set and each other one
 * removed only where the flag of peer is set (peer_af_flag_check()), in the
 * order as-path, next-hop, med.
 */
enum bgp_cfg_result bgp_neighbor_af_attr_unchanged_set(struct peer *peer, afi_t afi, safi_t safi,
						       bool as_path, bool next_hop, bool med,
						       struct bgp_cfg_out *out)
{
	static const uint64_t flags[] = { PEER_FLAG_AS_PATH_UNCHANGED, PEER_FLAG_NEXTHOP_UNCHANGED,
					  PEER_FLAG_MED_UNCHANGED };
	bool named[] = { as_path, next_hop, med };
	bool all = !as_path && !next_hop && !med;
	int accepted = 0;
	int refused = 0;
	size_t i;

	for (i = 0; i < array_size(flags); i++) {
		if (all || named[i])
			bgp_neighbor_af_flag_call_count(bgp_neighbor_af_flag_set(peer, afi, safi,
										 flags[i], out),
							&accepted, &refused);
		else if (peer_af_flag_check(peer, afi, safi, flags[i]))
			bgp_neighbor_af_flag_call_count(bgp_neighbor_af_flag_unset(peer, afi, safi,
										   flags[i], out),
							&accepted, &refused);
	}

	return bgp_neighbor_af_flag_calls_result(accepted, refused);
}

/*
 * Upstream FRR: bgp_vty.c (no_neighbor_attr_unchanged). Without an attribute
 * all three are removed (the classic `|` left their order to the compiler,
 * here as-path, next-hop, med), else each named one, also where its flag
 * is not set.
 */
enum bgp_cfg_result bgp_neighbor_af_attr_unchanged_unset(struct peer *peer, afi_t afi, safi_t safi,
							 bool as_path, bool next_hop, bool med,
							 struct bgp_cfg_out *out)
{
	static const uint64_t flags[] = { PEER_FLAG_AS_PATH_UNCHANGED, PEER_FLAG_NEXTHOP_UNCHANGED,
					  PEER_FLAG_MED_UNCHANGED };
	bool named[] = { as_path, next_hop, med };
	bool all = !as_path && !next_hop && !med;
	int accepted = 0;
	int refused = 0;
	size_t i;

	for (i = 0; i < array_size(flags); i++)
		if (all || named[i])
			bgp_neighbor_af_flag_call_count(bgp_neighbor_af_flag_unset(peer, afi, safi,
										   flags[i], out),
							&accepted, &refused);

	return bgp_neighbor_af_flag_calls_result(accepted, refused);
}

/* The flag of encapsulation-srv6 or of its relaxed form. */
static uint64_t bgp_neighbor_af_encap_srv6_flag(bool relax)
{
	return relax ? PEER_FLAG_CONFIG_ENCAPSULATION_SRV6_RELAX
		     : PEER_FLAG_CONFIG_ENCAPSULATION_SRV6;
}

enum bgp_cfg_result bgp_neighbor_af_encap_srv6_set_rule(bool configured, bool either_configured,
							struct bgp_cfg_out *out)
{
	if (configured)
		return BGP_CFG_OK;

	if (either_configured) {
		bgp_cfg_out_add(out, "%% Peer is already configured, unset it first.\n");
		return BGP_CFG_REFUSED;
	}

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_neighbor_af_encap_srv6_unset_rule(bool configured, struct bgp_cfg_out *out)
{
	if (!configured) {
		bgp_cfg_out_add(out, "%% Peer is not configured.\n");
		return BGP_CFG_REFUSED;
	}

	return BGP_CFG_OK;
}

/* The body of upstream FRR's neighbor_encap_srv6 (bgp_vty.c), the refusal of the set. */
enum bgp_cfg_result bgp_neighbor_af_encap_srv6_set_check(struct peer *peer, afi_t afi, safi_t safi,
							 bool relax, struct bgp_cfg_out *out)
{
	bool configured = peergroup_af_flag_check(peer, afi, safi,
						  bgp_neighbor_af_encap_srv6_flag(relax));

	if (configured)
		return bgp_neighbor_af_encap_srv6_set_rule(true, true, out);

	return bgp_neighbor_af_encap_srv6_set_rule(
		false,
		peergroup_af_flag_check(peer, afi, safi, PEER_FLAG_CONFIG_ENCAPSULATION_SRV6) ||
			peergroup_af_flag_check(peer, afi, safi,
						PEER_FLAG_CONFIG_ENCAPSULATION_SRV6_RELAX),
		out);
}

/* The body of upstream FRR's neighbor_encap_srv6 (bgp_vty.c), the refusal of the removal. */
enum bgp_cfg_result bgp_neighbor_af_encap_srv6_unset_check(struct peer *peer, afi_t afi,
							   safi_t safi, bool relax,
							   struct bgp_cfg_out *out)
{
	bool configured = peergroup_af_flag_check(peer, afi, safi,
						  bgp_neighbor_af_encap_srv6_flag(relax));

	return bgp_neighbor_af_encap_srv6_unset_rule(configured, out);
}

/*
 * Upstream FRR: bgp_vty.c (neighbor_encap_srv6). Kept: the form in place
 * (peergroup_af_flag_check()) is accepted without the flag call, so its
 * mark of an own setting is not written.
 */
enum bgp_cfg_result bgp_neighbor_af_encap_srv6_set(struct peer *peer, afi_t afi, safi_t safi,
						   bool relax, struct bgp_cfg_out *out)
{
	uint64_t flag = bgp_neighbor_af_encap_srv6_flag(relax);

	if (peergroup_af_flag_check(peer, afi, safi, flag))
		return BGP_CFG_OK;

	return bgp_neighbor_af_flag_set(peer, afi, safi, flag, out);
}

/* The body of upstream FRR's neighbor_encap_srv6 (bgp_vty.c), the removal. */
enum bgp_cfg_result bgp_neighbor_af_encap_srv6_unset(struct peer *peer, afi_t afi, safi_t safi,
						     bool relax, struct bgp_cfg_out *out)
{
	return bgp_neighbor_af_flag_unset(peer, afi, safi, bgp_neighbor_af_encap_srv6_flag(relax),
					  out);
}

/*
 * Upstream FRR: bgp_vty.c (neighbor_addpath_paths_limit). Kept: the limit is
 * written and the capability sent whatever the flag call answered.
 */
enum bgp_cfg_result bgp_neighbor_af_paths_limit_set(struct peer *peer, afi_t afi, safi_t safi,
						    uint16_t limit, struct bgp_cfg_out *out)
{
	enum bgp_cfg_result ret;
	bool changed = peer->addpath_paths_limit[afi][safi].send != limit;

	ret = bgp_neighbor_af_flag_set(peer, afi, safi, PEER_FLAG_ADDPATH_RX_PATHS_LIMIT, out);

	peer->addpath_paths_limit[afi][safi].send = limit;

	/*
	 * The session hears of the limit of a family it negotiated (the wire
	 * family's own setting): one it has not gets it with the OPEN that
	 * brings it. Held, the release judges by the families the commit ends
	 * with (bgp_session_hold.c), a family it activates included.
	 */
	if (changed && (peer->afc_nego[afi][safi] || bgp_session_held()))
		bgp_capability_send(peer->connection, afi, safi, CAPABILITY_CODE_PATHS_LIMIT,
				    CAPABILITY_ACTION_SET);
	/* the limit is in the OPEN, which may be out already */
	if (changed)
		peer_open_carried_change(peer);

	return ret == BGP_CFG_OK ? BGP_CFG_OK : BGP_CFG_STORED_REFUSED;
}

/* The body of upstream FRR's no_neighbor_addpath_paths_limit (bgp_vty.c), as the set. */
enum bgp_cfg_result bgp_neighbor_af_paths_limit_unset(struct peer *peer, afi_t afi, safi_t safi,
						      struct bgp_cfg_out *out)
{
	enum bgp_cfg_result ret;
	bool changed = peer->addpath_paths_limit[afi][safi].send != 0;

	ret = bgp_neighbor_af_flag_unset(peer, afi, safi, PEER_FLAG_ADDPATH_RX_PATHS_LIMIT, out);

	peer->addpath_paths_limit[afi][safi].send = 0;

	/* A tuple with zero Paths Limit is ignored by the receiver, so
	 * re-sending the capability alone would not clear the old limit.
	 * Withdraw the capability (clears all limits), and advertise it
	 * again with the limits still configured for other AFI/SAFIs.
	 */
	if (changed && (peer->afc_nego[afi][safi] || bgp_session_held())) {
		bgp_capability_send(peer->connection, afi, safi, CAPABILITY_CODE_PATHS_LIMIT,
				    CAPABILITY_ACTION_UNSET);
		bgp_capability_send(peer->connection, afi, safi, CAPABILITY_CODE_PATHS_LIMIT,
				    CAPABILITY_ACTION_SET);
	}
	if (changed)
		peer_open_carried_change(peer);

	return ret == BGP_CFG_OK ? BGP_CFG_OK : BGP_CFG_STORED_REFUSED;
}

/* Policies of a neighbor in an address family. */

enum bgp_cfg_result bgp_neighbor_af_distribute_list_set_rule(bool prefix_list,
							     struct bgp_cfg_out *out)
{
	if (prefix_list) {
		bgp_cfg_out_add(out, "%% %s\n", bgp_cfg_error_text(BGP_ERR_PEER_FILTER_CONFLICT));
		return BGP_CFG_REFUSED;
	}
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_neighbor_af_prefix_list_set_rule(bool distribute_list,
							 struct bgp_cfg_out *out)
{
	if (distribute_list) {
		bgp_cfg_out_add(out, "%% %s\n", bgp_cfg_error_text(BGP_ERR_PEER_FILTER_CONFLICT));
		return BGP_CFG_REFUSED;
	}
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_neighbor_af_distribute_list_set_check(struct peer *peer, afi_t afi,
							      safi_t safi, int direct,
							      struct bgp_cfg_out *out)
{
	const struct bgp_filter *filter = &peer->filter[afi][safi];

	/* peer_distribute_set() refuses such a direct first */
	if (direct != FILTER_IN && direct != FILTER_OUT)
		return BGP_CFG_OK;
	return bgp_neighbor_af_distribute_list_set_rule(filter->plist[direct].name != NULL, out);
}

/* peer_distribute_set(): every refusal before its first write. */
enum bgp_cfg_result bgp_neighbor_af_distribute_list_set(struct peer *peer, afi_t afi, safi_t safi,
							int direct, const char *name,
							struct bgp_cfg_out *out)
{
	return bgp_neighbor_refused(peer_distribute_set(peer, afi, safi, direct, name), out);
}

/* peer_distribute_unset(): every refusal before its first write. */
enum bgp_cfg_result bgp_neighbor_af_distribute_list_unset(struct peer *peer, afi_t afi, safi_t safi,
							  int direct, struct bgp_cfg_out *out)
{
	return bgp_neighbor_refused(peer_distribute_unset(peer, afi, safi, direct), out);
}

enum bgp_cfg_result bgp_neighbor_af_prefix_list_set_check(struct peer *peer, afi_t afi, safi_t safi,
							  int direct, struct bgp_cfg_out *out)
{
	const struct bgp_filter *filter = &peer->filter[afi][safi];

	/* peer_prefix_list_set() refuses such a direct first */
	if (direct != FILTER_IN && direct != FILTER_OUT)
		return BGP_CFG_OK;
	return bgp_neighbor_af_prefix_list_set_rule(filter->dlist[direct].name != NULL, out);
}

/* peer_prefix_list_set(): every refusal before its first write. */
enum bgp_cfg_result bgp_neighbor_af_prefix_list_set(struct peer *peer, afi_t afi, safi_t safi,
						    int direct, const char *name,
						    struct bgp_cfg_out *out)
{
	return bgp_neighbor_refused(peer_prefix_list_set(peer, afi, safi, direct, name), out);
}

/* peer_prefix_list_unset(): every refusal before its first write. */
enum bgp_cfg_result bgp_neighbor_af_prefix_list_unset(struct peer *peer, afi_t afi, safi_t safi,
						      int direct, struct bgp_cfg_out *out)
{
	return bgp_neighbor_refused(peer_prefix_list_unset(peer, afi, safi, direct), out);
}

/* peer_aslist_set(): every refusal before its first write. */
enum bgp_cfg_result bgp_neighbor_af_filter_list_set(struct peer *peer, afi_t afi, safi_t safi,
						    int direct, const char *name,
						    struct bgp_cfg_out *out)
{
	return bgp_neighbor_refused(peer_aslist_set(peer, afi, safi, direct, name), out);
}

/* peer_aslist_unset(): every refusal before its first write. */
enum bgp_cfg_result bgp_neighbor_af_filter_list_unset(struct peer *peer, afi_t afi, safi_t safi,
						      int direct, struct bgp_cfg_out *out)
{
	return bgp_neighbor_refused(peer_aslist_unset(peer, afi, safi, direct), out);
}

/* peer_route_map_set(): every refusal before its first write. */
enum bgp_cfg_result bgp_neighbor_af_route_map_set(struct peer *peer, afi_t afi, safi_t safi,
						  int direct, const char *name,
						  struct route_map *route_map,
						  struct bgp_cfg_out *out)
{
	return bgp_neighbor_refused(peer_route_map_set(peer, afi, safi, direct, name, route_map),
				    out);
}

/* peer_route_map_unset(): every refusal before its first write. */
enum bgp_cfg_result bgp_neighbor_af_route_map_unset(struct peer *peer, afi_t afi, safi_t safi,
						    int direct, struct bgp_cfg_out *out)
{
	return bgp_neighbor_refused(peer_route_map_unset(peer, afi, safi, direct), out);
}

/* peer_unsuppress_map_set(): answers 0 on every path. */
enum bgp_cfg_result bgp_neighbor_af_unsuppress_map_set(struct peer *peer, afi_t afi, safi_t safi,
						       const char *name,
						       struct route_map *route_map,
						       struct bgp_cfg_out *out)
{
	return bgp_neighbor_refused(peer_unsuppress_map_set(peer, afi, safi, name, route_map), out);
}

/* peer_unsuppress_map_unset(): answers 0 on every path. */
enum bgp_cfg_result bgp_neighbor_af_unsuppress_map_unset(struct peer *peer, afi_t afi, safi_t safi,
							 struct bgp_cfg_out *out)
{
	return bgp_neighbor_refused(peer_unsuppress_map_unset(peer, afi, safi), out);
}

/* peer_advertise_map_set(): answers 0 on every path. */
enum bgp_cfg_result bgp_neighbor_af_advertise_map_set(struct peer *peer, afi_t afi, safi_t safi,
						      const char *advertise_name,
						      struct route_map *advertise_map,
						      const char *condition_name,
						      struct route_map *condition_map,
						      bool condition, struct bgp_cfg_out *out)
{
	return bgp_neighbor_refused(peer_advertise_map_set(peer, afi, safi, advertise_name,
							   advertise_map, condition_name,
							   condition_map, condition),
				    out);
}

/*
 * peer_advertise_map_unset(): answers 0 on every path, reads none of the
 * names, maps and condition on its removal path (see the header).
 */
enum bgp_cfg_result bgp_neighbor_af_advertise_map_unset(struct peer *peer, afi_t afi, safi_t safi,
							struct bgp_cfg_out *out)
{
	return bgp_neighbor_refused(peer_advertise_map_unset(peer, afi, safi, NULL, NULL, NULL,
							     NULL, CONDITION_EXIST),
				    out);
}

/* The body of upstream FRR's peer_default_originate_set_vty() (bgp_vty.c). */
enum bgp_cfg_result bgp_neighbor_af_default_originate_set(struct peer *peer, afi_t afi,
							  safi_t safi, const char *rmap,
							  struct route_map *route_map)
{
	/* answers 0 on every path */
	peer_default_originate_set(peer, afi, safi, rmap, route_map);
	return BGP_CFG_OK;
}

/* The body of upstream FRR's peer_default_originate_set_vty() (bgp_vty.c). */
enum bgp_cfg_result bgp_neighbor_af_default_originate_unset(struct peer *peer, afi_t afi,
							    safi_t safi)
{
	/* answers 0 on every path */
	peer_default_originate_unset(peer, afi, safi);
	return BGP_CFG_OK;
}

/* The body of upstream FRR's peer_weight_set_vty() (bgp_vty.c). */
enum bgp_cfg_result bgp_neighbor_af_weight_set(struct peer *peer, afi_t afi, safi_t safi,
					       uint16_t weight)
{
	/* answers 0 on every path */
	peer_weight_set(peer, afi, safi, weight);
	return BGP_CFG_OK;
}

/* The body of upstream FRR's peer_weight_unset_vty() (bgp_vty.c). */
enum bgp_cfg_result bgp_neighbor_af_weight_unset(struct peer *peer, afi_t afi, safi_t safi)
{
	/* answers 0 on every path */
	peer_weight_unset(peer, afi, safi);
	return BGP_CFG_OK;
}

/* The body of upstream FRR's neighbor_soo (bgp_vty.c). */
enum bgp_cfg_result bgp_neighbor_af_soo_set(struct peer *peer, afi_t afi, safi_t safi,
					    struct ecommunity *soo)
{
	/* the code of peer_af_flag_set() of PEER_FLAG_SOO: 0 on every path */
	peer_soo_set(peer, afi, safi, soo);
	return BGP_CFG_OK;
}

/* The body of upstream FRR's no_neighbor_soo (bgp_vty.c). */
enum bgp_cfg_result bgp_neighbor_af_soo_unset(struct peer *peer, afi_t afi, safi_t safi)
{
	/* the code of peer_af_flag_unset() of PEER_FLAG_SOO: 0 on every path */
	peer_soo_unset(peer, afi, safi);
	return BGP_CFG_OK;
}

/*
 * Upstream FRR: bgp_vty.c (neighbor_allowas_in). peer_allowas_in_set(): its
 * one refusal comes before its first read of peer.
 */
enum bgp_cfg_result bgp_neighbor_af_allowas_in_set(struct peer *peer, afi_t afi, safi_t safi,
						   int allow_num, bool origin,
						   const char *rmap_name, struct bgp_cfg_out *out)
{
	return bgp_neighbor_refused(peer_allowas_in_set(peer, afi, safi, allow_num, origin,
							rmap_name),
				    out);
}

/* The body of upstream FRR's no_neighbor_allowas_in (bgp_vty.c). */
enum bgp_cfg_result bgp_neighbor_af_allowas_in_unset(struct peer *peer, afi_t afi, safi_t safi)
{
	/* answers 0 on every path */
	peer_allowas_in_unset(peer, afi, safi);
	return BGP_CFG_OK;
}

/* Activation, limits and addpath of a neighbor. */

enum bgp_cfg_result bgp_neighbor_af_activate_set_rule(bool activated, bool other_activated,
						      struct bgp_cfg_out *out)
{
	/* peer_activate(): nothing to do when active already */
	if (activated)
		return BGP_CFG_OK;
	if (other_activated) {
		bgp_cfg_out_add(out, "%% %s\n", bgp_cfg_error_text(BGP_ERR_PEER_SAFI_CONFLICT));
		return BGP_CFG_REFUSED;
	}
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_neighbor_af_activate_set_check(const struct peer *peer, afi_t afi,
						       safi_t safi, struct bgp_cfg_out *out)
{
	bool other_activated = false;

	/* the conflict of peer_activate() and peer_activate_af() */
	if (safi == SAFI_UNICAST)
		other_activated = peer->afc[afi][SAFI_LABELED_UNICAST];
	else if (safi == SAFI_LABELED_UNICAST)
		other_activated = peer->afc[afi][SAFI_UNICAST];

	return bgp_neighbor_af_activate_set_rule(peer->afc[afi][safi], other_activated, out);
}

enum bgp_cfg_result bgp_neighbor_af_activate_set(struct peer *peer, afi_t afi, safi_t safi,
						 struct bgp_cfg_out *out)
{
	int ret = peer_activate(peer, afi, safi);
	const char *str = bgp_cfg_error_text(ret);

	if (!str)
		return BGP_CFG_OK;
	bgp_cfg_out_add(out, "%% %s\n", str);
	/*
	 * Refused after the write: peer_activate() answers an error only where
	 * it found peer inactive, so an activation in place is this call's (a
	 * group with a member in conflict, a failed registration of
	 * link-state).
	 */
	if (peer->afc[afi][safi])
		return BGP_CFG_STORED_REFUSED;
	return BGP_CFG_REFUSED;
}

enum bgp_cfg_result bgp_neighbor_af_activate_unset(struct peer *peer, afi_t afi, safi_t safi)
{
	/*
	 * 0 or 1, neither has a text: the classic CLI answered success also
	 * when peer_af_delete() failed behind the cleared activation.
	 */
	peer_deactivate(peer, afi, safi);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_neighbor_af_maximum_prefix_out_set(struct peer *peer, afi_t afi,
							   safi_t safi, uint32_t max)
{
	/* answers 0 on every path */
	peer_maximum_prefix_out_set(peer, afi, safi, max);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_neighbor_af_maximum_prefix_out_unset(struct peer *peer, afi_t afi,
							     safi_t safi)
{
	/* answers 0 on every path */
	peer_maximum_prefix_out_unset(peer, afi, safi);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_neighbor_af_damp_set_rule(unsigned int reuse, unsigned int suppress,
						  struct bgp_cfg_out *out)
{
	if (suppress < reuse) {
		bgp_cfg_out_add(out, "Suppress value cannot be less than reuse value\n");
		return BGP_CFG_REFUSED;
	}
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_neighbor_af_damp_set(struct peer *peer, afi_t afi, safi_t safi,
					     unsigned int half, unsigned int reuse,
					     unsigned int suppress, unsigned int max)
{
	bgp_peer_damp_enable(peer, afi, safi, (time_t)half * 60, reuse, suppress, (time_t)max * 60);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_neighbor_af_damp_unset(struct peer *peer, afi_t afi, safi_t safi)
{
	bgp_peer_damp_disable(peer, afi, safi);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_neighbor_af_maximum_prefix_set(struct peer *peer, afi_t afi, safi_t safi,
						       uint32_t max, uint8_t threshold,
						       bool warning, uint16_t restart, bool force)
{
	/* answers 0 on every path */
	peer_maximum_prefix_set(peer, afi, safi, max, threshold, warning, restart, force);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_neighbor_af_maximum_prefix_unset(struct peer *peer, afi_t afi, safi_t safi)
{
	/* answers 0 on every path */
	peer_maximum_prefix_unset(peer, afi, safi);
	return BGP_CFG_OK;
}

/* The addpath type peer holds in the family, where bgp_addpath.c keeps it. */
static enum bgp_addpath_strat bgp_neighbor_af_addpath_type(const struct peer *peer, afi_t afi,
							   safi_t safi)
{
	return peer->addpath_type[afi][bgp_cfg_safi(BGP_CFG_ADDPATH_TX, safi)];
}

enum bgp_cfg_result bgp_neighbor_af_addpath_tx_all_paths_set(struct peer *peer, afi_t afi,
							     safi_t safi)
{
	bgp_addpath_set_peer_type(peer, afi, safi, BGP_ADDPATH_ALL, 0);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_neighbor_af_addpath_tx_all_paths_unset_rule(bool configured,
								    struct bgp_cfg_out *out)
{
	if (!configured) {
		bgp_cfg_out_add(out, "%% Peer not currently configured to transmit all paths.");
		return BGP_CFG_REFUSED;
	}
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_neighbor_af_addpath_tx_all_paths_unset_check(const struct peer *peer,
								     afi_t afi, safi_t safi,
								     struct bgp_cfg_out *out)
{
	return bgp_neighbor_af_addpath_tx_all_paths_unset_rule(bgp_neighbor_af_addpath_type(peer,
											    afi,
											    safi) ==
								       BGP_ADDPATH_ALL,
							       out);
}

enum bgp_cfg_result bgp_neighbor_af_addpath_tx_all_paths_unset(struct peer *peer, afi_t afi,
							       safi_t safi)
{
	bgp_addpath_set_peer_type(peer, afi, safi, BGP_ADDPATH_NONE, 0);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_neighbor_af_addpath_tx_best_selected_set(struct peer *peer, afi_t afi,
								 safi_t safi, uint16_t paths)
{
	bgp_addpath_set_peer_type(peer, afi, safi, BGP_ADDPATH_BEST_SELECTED, paths);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_neighbor_af_addpath_tx_best_selected_unset(struct peer *peer, afi_t afi,
								   safi_t safi)
{
	/* the type best-selected with no number, not none (kept) */
	bgp_addpath_set_peer_type(peer, afi, safi, BGP_ADDPATH_BEST_SELECTED, 0);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_neighbor_af_addpath_tx_bestpath_per_as_set(struct peer *peer, afi_t afi,
								   safi_t safi)
{
	bgp_addpath_set_peer_type(peer, afi, safi, BGP_ADDPATH_BEST_PER_AS, 0);
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_neighbor_af_addpath_tx_bestpath_per_as_unset_rule(bool configured,
									  struct bgp_cfg_out *out)
{
	if (!configured) {
		bgp_cfg_out_add(out,
				"%% Peer not currently configured to transmit all best path per as.");
		return BGP_CFG_REFUSED;
	}
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_neighbor_af_addpath_tx_bestpath_per_as_unset_check(const struct peer *peer,
									   afi_t afi, safi_t safi,
									   struct bgp_cfg_out *out)
{
	return bgp_neighbor_af_addpath_tx_bestpath_per_as_unset_rule(
		bgp_neighbor_af_addpath_type(peer, afi, safi) == BGP_ADDPATH_BEST_PER_AS, out);
}

enum bgp_cfg_result bgp_neighbor_af_addpath_tx_bestpath_per_as_unset(struct peer *peer, afi_t afi,
								     safi_t safi)
{
	bgp_addpath_set_peer_type(peer, afi, safi, BGP_ADDPATH_NONE, 0);
	return BGP_CFG_OK;
}
