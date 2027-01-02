// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * BFD daemon code
 * Copyright (C) 2018 Network Device Education Foundation, Inc. ("NetDEF")
 */

#include <zebra.h>

#include "lib/command.h"
#include "lib/json.h"
#include "lib/log.h"
#include "lib/northbound_cli.h"
#include "lib/termtable.h"
#include "lib/vty.h"

#include "bfd.h"
#include "bfd_trace.h"
#include "bfd_model.h"

#include "bfdd/bfdd_vty_clippy.c"

/*
 * Commands help string definitions.
 */
#define PEER_IPV4_STR "IPv4 peer address\n"
#define PEER_IPV6_STR "IPv6 peer address\n"
#define MHOP_STR "Configure multihop\n"
#define LOCAL_STR "Configure local address\n"
#define LOCAL_IPV4_STR "IPv4 local address\n"
#define LOCAL_IPV6_STR "IPv6 local address\n"
#define LOCAL_INTF_STR "Configure local interface name to use\n"

/*
 * Prototypes
 */
static int bfd_configure_peer(struct bfd_peer_cfg *bpc, bool mhop,
			      const struct sockaddr_any *peer,
			      const struct sockaddr_any *local,
			      const char *ifname, const char *vrfname,
			      char *ebuf, size_t ebuflen);

static void _display_peer_header(struct vty *vty, struct bfd_session *bs);
static struct json_object *__display_peer_json(struct bfd_session *bs);
static struct json_object *_peer_json_header(struct bfd_session *bs);
static void _display_peer_json(struct vty *vty, struct bfd_session *bs);
static void _display_peer(struct vty *vty, struct bfd_session *bs);
static void _display_all_peers(struct vty *vty, char *vrfname, bool use_json);
static void _display_peer_iter(struct bfd_session *bs, void *arg);
static void _display_peer_json_iter(struct bfd_session *bs, void *arg);
static void _display_peer_brief_json_iter(struct bfd_session *bs, void *arg);
static void _display_peer_counter(struct vty *vty, struct bfd_session *bs);
static struct json_object *__display_peer_counters_json(struct bfd_session *bs);
static void _display_peer_counters_json(struct vty *vty, struct bfd_session *bs);
static void _display_peer_counter_iter(struct bfd_session *bs, void *arg);
static void _display_peer_counter_json_iter(struct bfd_session *bs, void *arg);
static void _display_peers_counter(struct vty *vty, char *vrfname, bool use_json);

static struct bfd_session *
_find_peer_or_error(struct vty *vty, int argc, struct cmd_token **argv,
		    const char *label, const char *peer_str,
		    const char *local_str, const char *ifname,
		    const char *vrfname);
static void _display_bfd_by_bfdname_json_iter(struct bfd_session *bs, void *arg);
static void _display_bfd_by_bfdname_iter(struct bfd_session *bs, void *arg);
static void _display_bfd_by_bfdname(struct vty *vty, const char *vrfname, const char *bfdname,
				    bool use_json);
static void _display_bfd_counters_by_bfdname_iter(struct bfd_session *bs, void *arg);
static void _display_bfd_counters_json_by_bfdname_iter(struct bfd_session *bs, void *arg);
static void _display_bfd_counters_by_bfdname(struct vty *vty, const char *vrfname,
					     const char *bfdname, bool use_json);
static void _clear_bfd_counters_by_bfdname(const char *vrfname, const char *bfdname);
static void _clear_peer_counter(struct bfd_session *bs);

static const char *bfd_mode_type_to_string(enum bfd_mode_type mode)
{
	switch (mode) {
	case BFD_MODE_TYPE_BFD:
		return "bfd";
	case BFD_MODE_TYPE_SBFD_ECHO:
		return "sbfd-echo";
	case BFD_MODE_TYPE_SBFD_INIT:
		return "sbfd-init";
	default:
		return "Unknown";
	}
}

static char *sbfd_sidlist_to_string(struct in6_addr *sidlist, uint8_t segnum)
{
	static char buf[INET6_ADDRSTRLEN * SRV6_MAX_SEGS];
	int pos = 0;
	uint8_t i = 0;
	char addr_buf[INET6_ADDRSTRLEN];

	memset(buf, 0, 256);

	pos = snprintf(buf, sizeof(buf), "%s",
		       inet_ntop(AF_INET6, &sidlist[0], addr_buf, sizeof(addr_buf)));

	for (i = 1; i < segnum; i++)
		pos += snprintf(buf + pos, sizeof(buf) - pos, " %s",
				inet_ntop(AF_INET6, &sidlist[i], addr_buf, sizeof(addr_buf)));

	return buf;
}

/*
 * Show commands helper functions
 */
static void _display_peer_header(struct vty *vty, struct bfd_session *bs)
{
	char addr_buf[INET6_ADDRSTRLEN];

	vty_out(vty, "\tpeer %s",
		inet_ntop(bs->key.family, &bs->key.peer, addr_buf,
			  sizeof(addr_buf)));

	if (bs->bfd_mode == BFD_MODE_TYPE_SBFD_ECHO || bs->bfd_mode == BFD_MODE_TYPE_SBFD_INIT)
		vty_out(vty, " bfd-mode %s", bfd_mode_type_to_string(bs->bfd_mode));

	if (bs->bfd_name[0])
		vty_out(vty, " bfd-name %s", bs->bfd_name);

	if (CHECK_FLAG(bs->flags, BFD_SESS_FLAG_MH))
		vty_out(vty, " multihop");

	if (memcmp(&bs->key.local, &zero_addr, sizeof(bs->key.local)))
		vty_out(vty, " local-address %s",
			inet_ntop(bs->key.family, &bs->key.local, addr_buf,
				  sizeof(addr_buf)));

	if (bs->key.vrfname[0])
		vty_out(vty, " vrf %s", bs->key.vrfname);
	if (bs->key.ifname[0])
		vty_out(vty, " interface %s", bs->key.ifname);

	if (bs->bfd_mode == BFD_MODE_TYPE_SBFD_ECHO || bs->bfd_mode == BFD_MODE_TYPE_SBFD_INIT) {
		if (bs->bfd_mode == BFD_MODE_TYPE_SBFD_INIT)
			vty_out(vty, " remote-discr %u", bs->discrs.remote_discr);

		if (bs->bfd_name[0] && bs->segnum) {
			vty_out(vty, " srv6-source-ipv6 %s",
				inet_ntop(AF_INET6, &bs->out_sip6, addr_buf, sizeof(addr_buf)));

			vty_out(vty, " srv6-encap-data %s",
				sbfd_sidlist_to_string(bs->seg_list, bs->segnum));
		}
	}

	vty_out(vty, "\n");
}

static void _display_peer(struct vty *vty, struct bfd_session *bs)
{
	struct bfd_session_snapshot st;
	const struct bfd_state_entry *e = &st.entry;
	char buf[256];

	bfd_session_snapshot(bs, &st);
	_display_peer_header(vty, bs);

	if (e->auth_active)
		vty_out(vty,
			"\t\tAuthentication is enabled (key-chain-name %s, crypto-used %s%s)\n",
			e->key_chain, bfd_auth_type_get_description(e->auth_type),
			e->meticulous ? ", algo meticulous" : "");
	else if (e->key_chain)
		vty_out(vty, "\t\tAuthentication is configured (key-chain-name %s%s)\n",
			e->key_chain, e->meticulous ? ", algo meticulous" : "");

	vty_out(vty, "\t\tID: %u\n", e->local_discr);
	vty_out(vty, "\t\tRemote ID: %u\n", e->remote_discr);
	if (e->passive)
		vty_out(vty, "\t\tPassive mode\n");
	else
		vty_out(vty, "\t\tActive mode\n");
	if (e->log_changes)
		vty_out(vty, "\t\tLog session changes\n");
	if (e->demand)
		vty_out(vty, "\t\tDemand mode: %s\n",
			e->detection == BFD_DETECTION_DEMAND_WITH_ECHO ||
					e->detection == BFD_DETECTION_DEMAND_WITHOUT_ECHO
				? "active"
				: "configured");
	if (e->remote_demand)
		vty_out(vty, "\t\tPeer is in demand mode\n");
	if (e->has_min_ttl)
		vty_out(vty, "\t\tMinimum TTL: %d\n", e->min_ttl);
	vty_out(vty, "\t\tStatus: ");
	switch (e->local_state) {
	case PTM_BFD_ADM_DOWN:
		vty_out(vty, "shutdown\n");
		break;
	case PTM_BFD_DOWN:
		vty_out(vty, "down\n");
		integer2timestr(e->down_seconds, buf, sizeof(buf));
		vty_out(vty, "\t\tDowntime: %s\n", buf);
		break;
	case PTM_BFD_INIT:
		vty_out(vty, "init\n");
		break;
	case PTM_BFD_UP:
		vty_out(vty, "up\n");
		integer2timestr(e->up_seconds, buf, sizeof(buf));
		vty_out(vty, "\t\tUptime: %s\n", buf);
		break;

	default:
		vty_out(vty, "unknown\n");
		break;
	}

	vty_out(vty, "\t\tDiagnostics: %s\n", diag2str(e->local_diag));
	vty_out(vty, "\t\tRemote diagnostics: %s\n", diag2str(e->remote_diag));
	if (bs->bfd_mode == BFD_MODE_TYPE_SBFD_INIT) {
		vty_out(vty, "\t\tPeer Type: sbfd initiator\n");
	} else if (bs->bfd_mode == BFD_MODE_TYPE_SBFD_ECHO) {
		vty_out(vty, "\t\tPeer Type: echo\n");
	} else {
		vty_out(vty, "\t\tPeer Type: %s\n", e->configured ? "configured" : "dynamic");
		vty_out(vty, "\t\tRTT min/avg/max: %" PRIu64 "/%" PRIu64 "/%" PRIu64 " usec\n",
			e->rtt_min, e->rtt_avg, e->rtt_max);
	}
	if (e->profile)
		vty_out(vty, "\t\tProfile: %s\n", e->profile);

	vty_out(vty, "\t\tLocal timers:\n");
	vty_out(vty, "\t\t\tDetect-multiplier: %u\n", e->detect_mult);
	vty_out(vty, "\t\t\tReceive interval: %ums\n", e->required_rx / 1000);
	vty_out(vty, "\t\t\tTransmission interval: %ums\n", e->desired_tx / 1000);
	if (e->has_jittered_transmit)
		vty_out(vty, "\t\t\tTransmission interval (actual with jitter): %" PRIu64 "ms\n",
			e->jittered_transmit / 1000);
	if (e->has_detection_time)
		vty_out(vty, "\t\t\tDetection timeout: %" PRIu64 "ms\n", e->detection_time / 1000);
	if (e->required_echo_rx != 0)
		vty_out(vty, "\t\t\tEcho receive interval: %ums\n", e->required_echo_rx / 1000);
	else
		vty_out(vty, "\t\t\tEcho receive interval: disabled\n");
	if (e->has_desired_echo_tx) {
		vty_out(vty, "\t\t\tEcho transmission interval: %ums\n", e->desired_echo_tx / 1000);
		if (bs->echo_xmt_TO_actual > 0)
			vty_out(vty,
				"\t\t\tEcho transmission interval (actual with jitter): %" PRIu64
				"ms\n",
				bs->echo_xmt_TO_actual / 1000);
	} else
		vty_out(vty, "\t\t\tEcho transmission interval: disabled\n");


	if (bs->bfd_mode == BFD_MODE_TYPE_SBFD_INIT || bs->bfd_mode == BFD_MODE_TYPE_SBFD_ECHO) {
		vty_out(vty, "\t\tRemote timers:\n");
		vty_out(vty, "\t\t\tDetect-multiplier: -\n");
		vty_out(vty, "\t\t\tReceive interval: -\n");
		vty_out(vty, "\t\t\tTransmission interval: -\n");
		vty_out(vty, "\t\t\tEcho receive interval: -\n");
	} else {
		vty_out(vty, "\t\tRemote timers:\n");
		vty_out(vty, "\t\t\tDetect-multiplier: %u\n", e->remote_detect_mult);
		vty_out(vty, "\t\t\tReceive interval: %ums\n", e->remote_required_rx / 1000);
		vty_out(vty, "\t\t\tTransmission interval: %ums\n", e->remote_desired_tx / 1000);
		if (e->remote_required_echo_rx != 0)
			vty_out(vty, "\t\t\tEcho receive interval: %ums\n",
				e->remote_required_echo_rx / 1000);
		else
			vty_out(vty, "\t\t\tEcho receive interval: disabled\n");
	}

	vty_out(vty, "\n");
}

static struct json_object *_peer_json_header(struct bfd_session *bs)
{
	struct json_object *jo = json_object_new_object();
	char addr_buf[INET6_ADDRSTRLEN];

	if (bs->key.mhop)
		json_object_boolean_true_add(jo, "multihop");
	else
		json_object_boolean_false_add(jo, "multihop");

	json_object_string_add(jo, "peer",
			       inet_ntop(bs->key.family, &bs->key.peer,
					 addr_buf, sizeof(addr_buf)));
	if (memcmp(&bs->key.local, &zero_addr, sizeof(bs->key.local)))
		json_object_string_add(jo, "local",
				       inet_ntop(bs->key.family, &bs->key.local,
						 addr_buf, sizeof(addr_buf)));

	if (bs->key.vrfname[0])
		json_object_string_add(jo, "vrf", bs->key.vrfname);
	if (bs->key.ifname[0])
		json_object_string_add(jo, "interface", bs->key.ifname);

	return jo;
}

static struct json_object *__display_peer_json(struct bfd_session *bs)
{
	struct bfd_session_snapshot st;
	const struct bfd_state_entry *e = &st.entry;
	struct json_object *jo = _peer_json_header(bs);
	struct json_object *auth_jo = json_object_new_object();

	bfd_session_snapshot(bs, &st);
	if (e->ifname)
		json_object_string_add(jo, "interface", e->ifname);

	json_object_boolean_add(auth_jo, "enabled", e->auth_active);
	json_object_boolean_add(auth_jo, "configured", e->key_chain != NULL);
	if (e->key_chain) {
		json_object_string_add(auth_jo, "key-chain-name", e->key_chain);
		json_object_boolean_add(auth_jo, "key-algorithm-meticulous", e->meticulous);
	}
	if (e->auth_active)
		json_object_string_add(auth_jo, "cryptoName",
				       bfd_auth_type_get_description(e->auth_type));
	json_object_object_add(jo, "authentication", auth_jo);

	json_object_int_add(jo, "id", e->local_discr);
	json_object_int_add(jo, "remote-id", e->remote_discr);
	json_object_boolean_add(jo, "passive-mode", e->passive);
	json_object_boolean_add(jo, "log-session-changes", e->log_changes);
	json_object_boolean_add(jo, "demand-mode", e->demand);
	json_object_boolean_add(jo, "remote-demand-mode", e->remote_demand);
	json_object_boolean_add(jo, "control-plane-independent", e->cbit);
	json_object_boolean_add(jo, "remote-control-plane-independent", e->remote_cbit);
	if (e->has_min_ttl)
		json_object_int_add(jo, "minimum-ttl", e->min_ttl);

	if (bs->bfd_mode != BFD_MODE_TYPE_BFD)
		json_object_string_add(jo, "bfd-name", e->name ? e->name : "");

	switch (e->local_state) {
	case PTM_BFD_ADM_DOWN:
		json_object_string_add(jo, "status", "shutdown");
		break;
	case PTM_BFD_DOWN:
		json_object_string_add(jo, "status", "down");
		json_object_int_add(jo, "downtime", e->down_seconds);
		break;
	case PTM_BFD_INIT:
		json_object_string_add(jo, "status", "init");
		break;
	case PTM_BFD_UP:
		json_object_string_add(jo, "status", "up");
		json_object_int_add(jo, "uptime", e->up_seconds);
		break;

	default:
		json_object_string_add(jo, "status", "unknown");
		break;
	}

	json_object_string_add(jo, "diagnostic", diag2str(e->local_diag));
	json_object_string_add(jo, "remote-diagnostic", diag2str(e->remote_diag));
	json_object_string_add(jo, "type", e->configured ? "configured" : "dynamic");

	if (e->profile)
		json_object_string_add(jo, "profile", e->profile);

	json_object_int_add(jo, "receive-interval", e->required_rx / 1000);
	json_object_int_add(jo, "transmit-interval", e->desired_tx / 1000);
	if (e->has_jittered_transmit)
		json_object_int_add(jo, "transmit-interval-actual", e->jittered_transmit / 1000);
	if (e->has_detection_time)
		json_object_int_add(jo, "detection-timeout", e->detection_time / 1000);
	json_object_int_add(jo, "echo-receive-interval", e->required_echo_rx / 1000);
	if (bs->bfd_mode == BFD_MODE_TYPE_SBFD_INIT || bs->bfd_mode == BFD_MODE_TYPE_SBFD_ECHO) {
		json_object_int_add(jo, "configured-echo-transmit-interval",
				    e->desired_echo_tx / 1000);
		json_object_int_add(jo, "current-echo-transmit-interval", e->echo_transmit / 1000);
		json_object_int_add(jo, "current-detect-echo-receive-interval",
				    e->echo_detection_time / 1000);
	} else
		json_object_int_add(jo, "echo-transmit-interval", e->desired_echo_tx / 1000);

	json_object_int_add(jo, "detect-multiplier", e->detect_mult);

	json_object_int_add(jo, "remote-receive-interval", e->remote_required_rx / 1000);
	json_object_int_add(jo, "remote-transmit-interval", e->remote_desired_tx / 1000);
	json_object_int_add(jo, "remote-echo-receive-interval", e->remote_required_echo_rx / 1000);
	json_object_int_add(jo, "remote-detect-multiplier", e->remote_detect_mult);

	json_object_int_add(jo, "rtt-min", e->rtt_min);
	json_object_int_add(jo, "rtt-avg", e->rtt_avg);
	json_object_int_add(jo, "rtt-max", e->rtt_max);

	return jo;
}

static void _display_peer_json(struct vty *vty, struct bfd_session *bs)
{
	struct json_object *jo = __display_peer_json(bs);

	vty_json(vty, jo);
}

struct bfd_vrf_tuple {
	const char *vrfname;
	struct vty *vty;
	struct json_object *jo;
	const char *bfdname;
};

static void _display_peer_iter(struct bfd_session *bs, void *arg)
{
	struct bfd_vrf_tuple *bvt = (struct bfd_vrf_tuple *)arg;
	struct vty *vty;

	if (!bvt)
		return;
	vty = bvt->vty;

	if (bvt->vrfname) {
		if (!bs->key.vrfname[0] ||
		    !strmatch(bs->key.vrfname, bvt->vrfname))
			return;
	}
	_display_peer(vty, bs);
}

static void _display_bfd_by_bfdname_iter(struct bfd_session *bs, void *arg)
{
	struct bfd_vrf_tuple *bvt = (struct bfd_vrf_tuple *)arg;
	struct vty *vty;

	if (!bvt)
		return;
	vty = bvt->vty;

	if (bvt->vrfname) {
		if (!bs->key.vrfname[0] || !strmatch(bs->key.vrfname, bvt->vrfname))
			return;
	}

	if (bvt->bfdname) {
		if ((!bs->key.bfdname[0] || !strmatch(bs->key.bfdname, bvt->bfdname)) &&
		    (!bs->bfd_name[0] || !strmatch(bs->bfd_name, bvt->bfdname)))
			return;
	}

	_display_peer(vty, bs);
}

static void _display_peer_json_iter(struct bfd_session *bs, void *arg)
{
	struct bfd_vrf_tuple *bvt = (struct bfd_vrf_tuple *)arg;
	struct json_object *jo, *jon = NULL;

	if (!bvt)
		return;
	jo = bvt->jo;

	if (bvt->vrfname) {
		if (!bs->key.vrfname[0] ||
		    !strmatch(bs->key.vrfname, bvt->vrfname))
			return;
	}

	jon = __display_peer_json(bs);
	if (jon == NULL) {
		zlog_warn("%s: not enough memory", __func__);
		return;
	}

	json_object_array_add(jo, jon);
}

static void _display_bfd_by_bfdname_json_iter(struct bfd_session *bs, void *arg)
{
	struct bfd_vrf_tuple *bvt = (struct bfd_vrf_tuple *)arg;
	struct json_object *jo, *jon = NULL;

	if (!bvt)
		return;
	jo = bvt->jo;

	if (bvt->vrfname) {
		if (!bs->key.vrfname[0] || !strmatch(bs->key.vrfname, bvt->vrfname))
			return;
	}

	if (bvt->bfdname) {
		if ((!bs->key.bfdname[0] || !strmatch(bs->key.bfdname, bvt->bfdname)) &&
		    (!bs->bfd_name[0] || !strmatch(bs->bfd_name, bvt->bfdname)))
			return;
	}

	jon = __display_peer_json(bs);
	if (jon == NULL) {
		zlog_warn("%s: not enough memory", __func__);
		return;
	}

	json_object_array_add(jo, jon);
}
static void _display_bfd_by_bfdname(struct vty *vty, const char *vrfname, const char *bfdname,
				    bool use_json)
{
	struct json_object *jo;
	struct bfd_vrf_tuple bvt = { 0 };

	bvt.vrfname = vrfname;
	bvt.bfdname = bfdname;

	if (!use_json) {
		bvt.vty = vty;
		vty_out(vty, "BFD Peers:\n");
		bfd_id_iterate(_display_bfd_by_bfdname_iter, &bvt);
		return;
	}

	jo = json_object_new_array();
	bvt.jo = jo;
	bfd_id_iterate(_display_bfd_by_bfdname_json_iter, &bvt);

	vty_json(vty, jo);
}

/* A configured entry that holds no session, and why in words. */
static void _display_unheld(const char *path, enum bfd_no_session why, void *arg)
{
	struct vty *vty = arg;

	switch (why) {
	case BFD_NO_SESSION_ANOTHER_ENTRY:
		vty_out(vty,
			"\tEntry %s: holds no session, another entry holds the session it would use\n",
			path);
		break;
	case BFD_NO_SESSION_NONE:
		vty_out(vty, "\tEntry %s: holds no session\n", path);
		break;
	}
}

static void _display_all_peers(struct vty *vty, char *vrfname, bool use_json)
{
	struct json_object *jo;
	struct bfd_vrf_tuple bvt = {0};

	bvt.vrfname = vrfname;

	if (!use_json) {
		bvt.vty = vty;
		vty_out(vty, "BFD Peers:\n");
		bfd_id_iterate(_display_peer_iter, &bvt);
		bfd_model_unheld_iterate(vrfname, _display_unheld, vty);
		return;
	}

	jo = json_object_new_array();
	bvt.jo = jo;
	bfd_id_iterate(_display_peer_json_iter, &bvt);

	vty_json(vty, jo);
}

static void _display_peer_counter(struct vty *vty, struct bfd_session *bs)
{
	struct bfd_session_snapshot st;
	const struct bfd_state_counters *c = &st.entry.counters;

	_display_peer_header(vty, bs);

	/* Ask data plane for updated counters. */
	if (bfd_dplane_update_session_counters(bs) == -1) {
		zlog_debug("%s: failed to update BFD session counters (%s)",
			   __func__, bs_to_string(bs));
		frrtrace(3, frr_bfd, stats_error, 1, bs->discrs.my_discr, -1);
	}
	bfd_session_snapshot(bs, &st);

	vty_out(vty, "\t\tID: %u\n", st.entry.local_discr);
	vty_out(vty, "\t\tControl packet input: %" PRIu64 " packets\n", c->control_rx);
	vty_out(vty, "\t\tControl packet output: %" PRIu64 " packets\n", c->control_tx);
	vty_out(vty, "\t\tEcho packet input: %" PRIu64 " packets\n", c->echo_rx);
	vty_out(vty, "\t\tEcho packet output: %" PRIu64 " packets\n", c->echo_tx);
	vty_out(vty, "\t\tSession up events: %" PRIu64 "\n", c->up);
	vty_out(vty, "\t\tSession down events: %" PRIu64 "\n", c->down);
	vty_out(vty, "\t\tZebra notifications: %" PRIu64 "\n", c->client_notifications);
	if (bs->bfd_mode == BFD_MODE_TYPE_SBFD_INIT || bs->bfd_mode == BFD_MODE_TYPE_SBFD_ECHO)
		vty_out(vty, "\t\tTx fail packet: %" PRIu64 "\n", c->send_failures);
	vty_out(vty, "\t\tRX fail packet: %" PRIu64 "\n", c->control_rx_invalid);
	if (c->auth_failures)
		vty_out(vty, "\t\tRx Authentication failure: %" PRIu64 "\n", c->auth_failures);
	if (c->auth_type_mismatches)
		vty_out(vty, "\t\tRx Authentication type mismatch: %" PRIu64 "\n",
			c->auth_type_mismatches);
	if (c->auth_password_mismatches)
		vty_out(vty, "\t\tRx Authentication type simple password mismatch: %" PRIu64 "\n",
			c->auth_password_mismatches);
	if (c->auth_digest_mismatches)
		vty_out(vty, "\t\tRx Authentication type keyed sha-1 mismatch: %" PRIu64 "\n",
			c->auth_digest_mismatches);
	if (c->auth_sequence_errors)
		vty_out(vty, "\t\tRx Authentication type keyed sha-1 sequence error: %" PRIu64 "\n",
			c->auth_sequence_errors);
	if (c->auth_meticulous_sequence_errors)
		vty_out(vty,
			"\t\tRx Authentication type keyed sha-1 meticulous sequence error: %" PRIu64
			"\n",
			c->auth_meticulous_sequence_errors);
	vty_out(vty, "\n");
}

static struct json_object *__display_peer_counters_json(struct bfd_session *bs)
{
	struct json_object *jo = _peer_json_header(bs);
	struct bfd_session_snapshot st;
	const struct bfd_state_counters *c = &st.entry.counters;

	/* Ask data plane for updated counters. */
	if (bfd_dplane_update_session_counters(bs) == -1) {
		zlog_debug("%s: failed to update BFD session counters (%s)",
			   __func__, bs_to_string(bs));
		frrtrace(3, frr_bfd, stats_error, 1, bs->discrs.my_discr, -1);
	}
	bfd_session_snapshot(bs, &st);

	json_object_int_add(jo, "id", st.entry.local_discr);
	json_object_int_add(jo, "control-packet-input", c->control_rx);
	json_object_int_add(jo, "controlPacketBadInput", c->control_rx_invalid);
	json_object_int_add(jo, "control-packet-output", c->control_tx);
	json_object_int_add(jo, "echo-packet-input", c->echo_rx);
	json_object_int_add(jo, "echo-packet-output", c->echo_tx);
	json_object_int_add(jo, "session-up", c->up);
	json_object_int_add(jo, "session-down", c->down);
	json_object_int_add(jo, "zebra-notifications", c->client_notifications);
	if (c->auth_failures)
		json_object_int_add(jo, "rx-pkt-authentication-failure", c->auth_failures);
	if (c->auth_type_mismatches)
		json_object_int_add(jo, "rx-pkt-authentication-type-mismatch",
				    c->auth_type_mismatches);
	if (c->auth_password_mismatches)
		json_object_int_add(jo, "rx-pkt-authentication-simple-password-mismatch",
				    c->auth_password_mismatches);
	if (c->auth_digest_mismatches)
		json_object_int_add(jo, "rx-pkt-authentication-keyed-sha1-mismatch",
				    c->auth_digest_mismatches);
	if (c->auth_sequence_errors)
		json_object_int_add(jo, "rx-pkt-authentication-keyed-sha1-sequence-error",
				    c->auth_sequence_errors);
	if (c->auth_meticulous_sequence_errors)
		json_object_int_add(jo,
				    "rx-pkt-authentication-keyed-sha1-sequence-meticulous-error",
				    c->auth_meticulous_sequence_errors);

	if (bs->bfd_mode == BFD_MODE_TYPE_SBFD_INIT || bs->bfd_mode == BFD_MODE_TYPE_SBFD_ECHO)
		json_object_int_add(jo, "tx-fail-packet", c->send_failures);

	return jo;
}

static void _display_peer_counters_json(struct vty *vty, struct bfd_session *bs)
{
	struct json_object *jo = __display_peer_counters_json(bs);

	vty_json(vty, jo);
}

static void _display_peer_counter_iter(struct bfd_session *bs, void *arg)
{
	struct bfd_vrf_tuple *bvt = arg;
	struct vty *vty;

	if (!bvt)
		return;
	vty = bvt->vty;

	if (bvt->vrfname) {
		if (!bs->key.vrfname[0] ||
		    !strmatch(bs->key.vrfname, bvt->vrfname))
			return;
	}

	_display_peer_counter(vty, bs);
}

static void _display_peer_counter_json_iter(struct bfd_session *bs, void *arg)
{
	struct json_object *jo, *jon = NULL;
	struct bfd_vrf_tuple *bvt = arg;

	if (!bvt)
		return;
	jo  = bvt->jo;

	if (bvt->vrfname) {
		if (!bs->key.vrfname[0] ||
		    !strmatch(bs->key.vrfname, bvt->vrfname))
			return;
	}

	jon = __display_peer_counters_json(bs);
	if (jon == NULL) {
		zlog_warn("%s: not enough memory", __func__);
		return;
	}

	json_object_array_add(jo, jon);
}

static void _display_peers_counter(struct vty *vty, char *vrfname, bool use_json)
{
	struct json_object *jo;
	struct bfd_vrf_tuple bvt = {0};

	bvt.vrfname = vrfname;
	if (!use_json) {
		bvt.vty = vty;
		vty_out(vty, "BFD Peers:\n");
		bfd_id_iterate(_display_peer_counter_iter, &bvt);
		return;
	}

	jo = json_object_new_array();
	bvt.jo = jo;
	bfd_id_iterate(_display_peer_counter_json_iter, &bvt);

	vty_json(vty, jo);
}

static void _display_bfd_counters_by_bfdname_iter(struct bfd_session *bs, void *arg)
{
	struct bfd_vrf_tuple *bvt = arg;
	struct vty *vty;

	if (!bvt)
		return;
	vty = bvt->vty;

	if (bvt->vrfname) {
		if (!bs->key.vrfname[0] || !strmatch(bs->key.vrfname, bvt->vrfname))
			return;
	}

	if (bvt->bfdname) {
		if (!bs->key.bfdname[0] || !strmatch(bs->key.bfdname, bvt->bfdname))
			return;
	}

	_display_peer_counter(vty, bs);
}
static void _display_bfd_counters_json_by_bfdname_iter(struct bfd_session *bs, void *arg)
{
	struct json_object *jo, *jon = NULL;
	struct bfd_vrf_tuple *bvt = arg;

	if (!bvt)
		return;
	jo = bvt->jo;

	if (bvt->vrfname) {
		if (!bs->key.vrfname[0] || !strmatch(bs->key.vrfname, bvt->vrfname))
			return;
	}

	if (bvt->bfdname) {
		if (!bs->key.bfdname[0] || !strmatch(bs->key.bfdname, bvt->bfdname))
			return;
	}

	jon = __display_peer_counters_json(bs);
	if (jon == NULL) {
		zlog_warn("%s: not enough memory", __func__);
		return;
	}

	json_object_array_add(jo, jon);
}
static void _display_bfd_counters_by_bfdname(struct vty *vty, const char *vrfname,
					     const char *bfdname, bool use_json)
{
	struct json_object *jo;
	struct bfd_vrf_tuple bvt = { 0 };

	bvt.vrfname = vrfname;
	bvt.bfdname = bfdname;

	if (!use_json) {
		bvt.vty = vty;
		vty_out(vty, "BFD Peers:\n");
		bfd_id_iterate(_display_bfd_counters_by_bfdname_iter, &bvt);
		return;
	}

	jo = json_object_new_array();
	bvt.jo = jo;
	bfd_id_iterate(_display_bfd_counters_json_by_bfdname_iter, &bvt);

	vty_json(vty, jo);
}
static void _clear_bfd_counters_by_bfdname_iter(struct bfd_session *bs, void *arg)
{
	struct bfd_vrf_tuple *bvt = arg;

	if (!bvt)
		return;

	if (bvt->vrfname) {
		if (!bs->key.vrfname[0] || !strmatch(bs->key.vrfname, bvt->vrfname))
			return;
	}

	if (bvt->bfdname) {
		if (!bs->key.bfdname[0] || !strmatch(bs->key.bfdname, bvt->bfdname))
			return;
	}

	_clear_peer_counter(bs);
}

static void _clear_bfd_counters_by_bfdname(const char *vrfname, const char *bfdname)
{
	struct bfd_vrf_tuple bvt = { 0 };

	bvt.vrfname = vrfname;
	bvt.bfdname = bfdname;

	bfd_id_iterate(_clear_bfd_counters_by_bfdname_iter, &bvt);
}

static void _clear_peer_counter(struct bfd_session *bs)
{
	/* Clear only pkt stats, intention is not to loose system
	   events counters */
	bs->stats.rx_ctrl_pkt = 0;
	bs->stats.rx_bad_ctrl_pkt = 0;
	bs->stats.tx_ctrl_pkt = 0;
	bs->stats.rx_echo_pkt = 0;
	bs->stats.tx_echo_pkt = 0;
	bs->stats.send_failures = 0;
}

static void _display_peer_brief(struct vty *vty, struct bfd_session *bs)
{
	char addr_buf[INET6_ADDRSTRLEN];

	if (CHECK_FLAG(bs->flags, BFD_SESS_FLAG_MH)) {
		vty_out(vty, "%-10u", bs->discrs.my_discr);
		inet_ntop(bs->key.family, &bs->key.local, addr_buf, sizeof(addr_buf));
		vty_out(vty, " %-40s", addr_buf);
		inet_ntop(bs->key.family, &bs->key.peer, addr_buf, sizeof(addr_buf));
		vty_out(vty, " %-40s", addr_buf);
		vty_out(vty, "%-15s", state_list[bs->ses_state].str);
		vty_out(vty, " %-20s\n", bs->profile_name ? bs->profile_name : "-");
	} else {
		vty_out(vty, "%-10u", bs->discrs.my_discr);
		if (memcmp(&bs->key.local, &zero_addr, sizeof(bs->key.local)))
			vty_out(vty, " %-40s",
				inet_ntop(bs->key.family, &bs->key.local, addr_buf,
					  sizeof(addr_buf)));
		else
			vty_out(vty, " %-40s", satostr(&bs->local_address));
		inet_ntop(bs->key.family, &bs->key.peer, addr_buf, sizeof(addr_buf));
		vty_out(vty, " %-40s", addr_buf);

		vty_out(vty, "%-15s", state_list[bs->ses_state].str);
		vty_out(vty, " %-20s\n", bs->profile_name ? bs->profile_name : "-");
	}
}

static void _display_peer_brief_iter(struct bfd_session *bs, void *arg)
{
	struct bfd_vrf_tuple *bvt = arg;
	struct vty *vty;

	if (!bvt)
		return;
	vty = bvt->vty;

	if (bvt->vrfname) {
		if (!bs->key.vrfname[0] ||
			!strmatch(bs->key.vrfname, bvt->vrfname))
		return;
	}

	_display_peer_brief(vty, bs);
}

static struct json_object *_display_peer_brief_json(struct bfd_session *bs)
{
	struct json_object *jo = json_object_new_object();
	struct in6_addr key_local = bs->key.local;
	struct in6_addr key_peer = bs->key.peer;

	json_object_int_add(jo, "id", bs->discrs.my_discr);

	if (CHECK_FLAG(bs->flags, BFD_SESS_FLAG_MH)) {
		if (bs->key.family == AF_INET)
			json_object_string_addf(jo, "local", "%pI4",
						(const struct in_addr *)&key_local);
		else
			json_object_string_addf(jo, "local", "%pI6", &key_local);
	} else {
		if (memcmp(&bs->key.local, &zero_addr, sizeof(bs->key.local))) {
			if (bs->key.family == AF_INET)
				json_object_string_addf(jo, "local", "%pI4",
							(const struct in_addr *)&key_local);
			else
				json_object_string_addf(jo, "local", "%pI6", &key_local);
		} else
			json_object_string_add(jo, "local", satostr(&bs->local_address));
	}

	if (bs->key.family == AF_INET)
		json_object_string_addf(jo, "peer", "%pI4", (const struct in_addr *)&key_peer);
	else
		json_object_string_addf(jo, "peer", "%pI6", &key_peer);

	switch (bs->ses_state) {
	case PTM_BFD_ADM_DOWN:
		json_object_string_add(jo, "status", "shutdown");
		break;
	case PTM_BFD_DOWN:
		json_object_string_add(jo, "status", "down");
		break;
	case PTM_BFD_INIT:
		json_object_string_add(jo, "status", "init");
		break;
	case PTM_BFD_UP:
		json_object_string_add(jo, "status", "up");
		break;
	default:
		json_object_string_add(jo, "status", "unknown");
		break;
	}

	if (bs->profile_name)
		json_object_string_add(jo, "profile", bs->profile_name);

	return jo;
}

static void _display_peer_brief_json_iter(struct bfd_session *bs, void *arg)
{
	struct bfd_vrf_tuple *bvt = (struct bfd_vrf_tuple *)arg;
	struct json_object *jo;

	if (!bvt)
		return;
	jo = bvt->jo;

	if (bvt->vrfname) {
		if (!bs->key.vrfname[0] || !strmatch(bs->key.vrfname, bvt->vrfname))
			return;
	}

	json_object_array_add(jo, _display_peer_brief_json(bs));
}

static void _display_peers_brief(struct vty *vty, const char *vrfname, bool use_json)
{
	struct json_object *jo;
	struct bfd_vrf_tuple bvt = {0};

	bvt.vrfname = vrfname;

	if (!use_json) {
		bvt.vty = vty;

		vty_out(vty, "Session count: %lu\n", bfd_get_session_count());
		vty_out(vty, "%-10s", "SessionId");
		vty_out(vty, " %-40s", "LocalAddress");
		vty_out(vty, " %-40s", "PeerAddress");
		vty_out(vty, "%-15s", "Status");
		vty_out(vty, " %-20s\n", "Profile");

		vty_out(vty, "%-10s", "=========");
		vty_out(vty, " %-40s", "============");
		vty_out(vty, " %-40s", "===========");
		vty_out(vty, "%-15s", "======");
		vty_out(vty, " %-20s\n", "=======");

		bfd_id_iterate(_display_peer_brief_iter, &bvt);
		return;
	}

	jo = json_object_new_array();
	bvt.jo = jo;

	bfd_id_iterate(_display_peer_brief_json_iter, &bvt);

	vty_json(vty, jo);
}

static struct bfd_session *
_find_peer_or_error(struct vty *vty, int argc, struct cmd_token **argv,
		    const char *label, const char *peer_str,
		    const char *local_str, const char *ifname,
		    const char *vrfname)
{
	int idx;
	bool mhop;
	struct bfd_session *bs = NULL;
	struct bfd_peer_cfg bpc;
	struct sockaddr_any psa, lsa, *lsap;
	char errormsg[128];
	struct vrf *vrf = NULL;
	char *tmpName = NULL;

	if (peer_str) {
		strtosa(peer_str, &psa);
		if (local_str) {
			strtosa(local_str, &lsa);
			lsap = &lsa;
		} else
			lsap = NULL;

		idx = 0;
		mhop = argv_find(argv, argc, "multihop", &idx);

		tmpName = (char *)vrfname;
		if (vrfname) {
			vrf = vrf_lookup_by_name(vrfname);
			if (vrf == NULL) {
				vty_out(vty, "%% Vrf is not exist: %s\n", vrfname);
				return NULL;
			}
			tmpName = vrf->name;
		}

		if (bfd_configure_peer(&bpc, mhop, &psa, lsap, ifname, tmpName, errormsg,
				       sizeof(errormsg)) != 0) {
			vty_out(vty, "%% Invalid peer configuration: %s\n",
				errormsg);
			return NULL;
		}

		bs = bs_peer_find(&bpc);
	} else {
		vty_out(vty, "%% Invalid arguments\n");
		return NULL;
	}

	/* Find peer data. */
	if (bs == NULL) {
		vty_out(vty, "%% Unable to find 'peer %s",
			label ? label : peer_str);
		if (ifname)
			vty_out(vty, " interface %s", ifname);
		if (local_str)
			vty_out(vty, " local-address %s", local_str);
		if (vrfname)
			vty_out(vty, " vrf %s", vrfname);
		vty_out(vty, "'\n");

		return NULL;
	}

	return bs;
}

/*
 * Show commands.
 */
DEFPY(bfd_show_by_bfdname, bfd_show_by_bfdname_cmd,
      "show bfd [vrf NAME$vrf_name] bfd-name BFDNAME$bfdname [json]",
      SHOW_STR
      "Bidirection Forwarding Detection\n"
      VRF_CMD_HELP_STR
	  "Specify bfd session name\n"
	  "bfd session name\n"
	  JSON_STR)
{
	_display_bfd_by_bfdname(vty, vrf_name, bfdname, use_json(argc, argv));

	return CMD_SUCCESS;
}

DEFPY(bfd_show_counters_by_bfdname, bfd_show_counters_by_bfdname_cmd,
      "show bfd [vrf NAME$vrf_name] bfd-name BFDNAME$bfdname counters [json]",
      SHOW_STR
      "Bidirection Forwarding Detection\n"
      VRF_CMD_HELP_STR
	  "Specify bfd session name\n"
	  "bfd session name\n"
      "Show BFD peer counters information\n"
      JSON_STR)
{
	_display_bfd_counters_by_bfdname(vty, vrf_name, bfdname, use_json(argc, argv));

	return CMD_SUCCESS;
}

DEFPY(bfd_clear_counters_by_bfdname, bfd_clear_counters_by_bfdname_cmd,
      "clear bfd [vrf NAME$vrfname] bfd-name BFDNAME$bfdname counters",
      CLEAR_STR
      "Bidirection Forwarding Detection\n"
      VRF_CMD_HELP_STR
	  "Specify bfd session name\n"
	  "bfd session name\n"
	  "clear BFD peer counters information\n")
{
	_clear_bfd_counters_by_bfdname(vrfname, bfdname);

	return CMD_SUCCESS;
}

DEFPY(bfd_show_peers, bfd_show_peers_cmd, "show bfd [vrf NAME] peers [json]",
      SHOW_STR
      "Bidirection Forwarding Detection\n"
       VRF_CMD_HELP_STR
      "BFD peers status\n" JSON_STR)
{
	char *vrf_name = NULL;
	int idx_vrf = 0;

	if (argv_find(argv, argc, "vrf", &idx_vrf))
		vrf_name = argv[idx_vrf + 1]->arg;

	_display_all_peers(vty, vrf_name, use_json(argc, argv));

	return CMD_SUCCESS;
}

DEFPY(bfd_show_peer, bfd_show_peer_cmd,
      "show bfd [vrf NAME$vrf_name] peer <WORD$label|<A.B.C.D|X:X::X:X>$peer [{multihop|local-address <A.B.C.D|X:X::X:X>$local|interface IFNAME$ifname}]> [json]",
      SHOW_STR
      "Bidirection Forwarding Detection\n"
      VRF_CMD_HELP_STR
      "BFD peers status\n"
      "Peer label\n" PEER_IPV4_STR PEER_IPV6_STR MHOP_STR LOCAL_STR
	      LOCAL_IPV4_STR LOCAL_IPV6_STR INTERFACE_STR LOCAL_INTF_STR JSON_STR)
{
	struct bfd_session *bs;

	/* Look up the BFD peer. */
	bs = _find_peer_or_error(vty, argc, argv, label, peer_str, local_str,
				 ifname, vrf_name);
	if (bs == NULL)
		return CMD_WARNING_CONFIG_FAILED;

	if (use_json(argc, argv)) {
		_display_peer_json(vty, bs);
	} else {
		vty_out(vty, "BFD Peer:\n");
		_display_peer(vty, bs);
	}

	return CMD_SUCCESS;
}

DEFPY(bfd_show_peer_counters, bfd_show_peer_counters_cmd,
      "show bfd [vrf NAME$vrf_name] peer <WORD$label|<A.B.C.D|X:X::X:X>$peer [{multihop|local-address <A.B.C.D|X:X::X:X>$local|interface IFNAME$ifname}]> counters [json]",
      SHOW_STR
      "Bidirection Forwarding Detection\n"
      VRF_CMD_HELP_STR
      "BFD peers status\n"
      "Peer label\n"
      PEER_IPV4_STR
      PEER_IPV6_STR
      MHOP_STR
      LOCAL_STR
      LOCAL_IPV4_STR
      LOCAL_IPV6_STR
      INTERFACE_STR
      LOCAL_INTF_STR
      "Show BFD peer counters information\n"
      JSON_STR)
{
	struct bfd_session *bs;

	/* Look up the BFD peer. */
	bs = _find_peer_or_error(vty, argc, argv, label, peer_str, local_str,
				 ifname, vrf_name);
	if (bs == NULL)
		return CMD_WARNING_CONFIG_FAILED;

	if (use_json(argc, argv))
		_display_peer_counters_json(vty, bs);
	else
		_display_peer_counter(vty, bs);

	return CMD_SUCCESS;
}

DEFPY(bfd_show_peers_counters, bfd_show_peers_counters_cmd,
      "show bfd [vrf NAME] peers counters [json]",
      SHOW_STR
      "Bidirection Forwarding Detection\n"
      VRF_CMD_HELP_STR
      "BFD peers status\n"
      "Show BFD peer counters information\n"
      JSON_STR)
{
	char *vrf_name = NULL;
	int idx_vrf = 0;

	if (argv_find(argv, argc, "vrf", &idx_vrf))
		vrf_name = argv[idx_vrf + 1]->arg;

	_display_peers_counter(vty, vrf_name, use_json(argc, argv));

	return CMD_SUCCESS;
}

DEFPY(bfd_clear_peer_counters, bfd_clear_peer_counters_cmd,
      "clear bfd [vrf <NAME$vrfname>] peer <WORD$label|<A.B.C.D|X:X::X:X>$peer [{multihop|local-address <A.B.C.D|X:X::X:X>$local|interface IFNAME$ifname}]> counters",
      SHOW_STR
      "Bidirection Forwarding Detection\n"
      VRF_CMD_HELP_STR
      "BFD peers status\n"
      "Peer label\n"
      PEER_IPV4_STR
      PEER_IPV6_STR
      MHOP_STR
      LOCAL_STR
      LOCAL_IPV4_STR
      LOCAL_IPV6_STR
      INTERFACE_STR
      LOCAL_INTF_STR
      "clear BFD peer counters information\n")
{
	struct bfd_session *bs;

	/* Look up the BFD peer. */
	bs = _find_peer_or_error(vty, argc, argv, label, peer_str, local_str,
				ifname, vrfname);
	if (bs == NULL)
		return CMD_WARNING_CONFIG_FAILED;

	_clear_peer_counter(bs);

	return CMD_SUCCESS;
}

DEFPY(bfd_show_peers_brief, bfd_show_peers_brief_cmd,
      "show bfd [vrf <NAME$vrfname>] peers brief [json]",
      SHOW_STR
      "Bidirection Forwarding Detection\n"
      VRF_CMD_HELP_STR
      "BFD peers status\n"
      "Show BFD peer information in tabular form\n"
      JSON_STR)
{
	char *vrf_name = NULL;
	int idx_vrf = 0;

	if (argv_find(argv, argc, "vrf", &idx_vrf))
		vrf_name = argv[idx_vrf + 1]->arg;

	_display_peers_brief(vty, vrf_name, use_json(argc, argv));

	return CMD_SUCCESS;
}

DEFPY(show_bfd_distributed, show_bfd_distributed_cmd,
      "show bfd distributed",
      SHOW_STR
      "Bidirection Forwarding Detection\n"
      "Show BFD data plane (distributed BFD) statistics\n")
{
	bfd_dplane_show_counters(vty);
	return CMD_SUCCESS;
}

DEFPY(
	bfd_debug_distributed, bfd_debug_distributed_cmd,
	"[no] debug bfd distributed",
	NO_STR
	DEBUG_STR
	"Bidirection Forwarding Detection\n"
	"BFD data plane (distributed BFD) debugging\n")
{
	bglobal.debug_dplane = !no;
	return CMD_SUCCESS;
}

DEFPY(
	bfd_debug_peer, bfd_debug_peer_cmd,
	"[no] debug bfd peer",
	NO_STR
	DEBUG_STR
	"Bidirection Forwarding Detection\n"
	"Peer events debugging\n")
{
	bglobal.debug_peer_event = !no;
	return CMD_SUCCESS;
}

DEFPY(
	bfd_debug_zebra, bfd_debug_zebra_cmd,
	"[no] debug bfd zebra",
	NO_STR
	DEBUG_STR
	"Bidirection Forwarding Detection\n"
	"Zebra events debugging\n")
{
	bglobal.debug_zebra = !no;
	return CMD_SUCCESS;
}

DEFPY(
	bfd_debug_network, bfd_debug_network_cmd,
	"[no] debug bfd network",
	NO_STR
	DEBUG_STR
	"Bidirection Forwarding Detection\n"
	"Network layer debugging\n")
{
	bglobal.debug_network = !no;
	return CMD_SUCCESS;
}

/*
 * Function definitions.
 */

/*
 * Configuration rules:
 *
 * Single hop:
 * peer + (interface name)
 *
 * Multi hop:
 * peer + local + (optional vrf)
 *
 * Anything else is misconfiguration.
 */
static int bfd_configure_peer(struct bfd_peer_cfg *bpc, bool mhop,
			      const struct sockaddr_any *peer,
			      const struct sockaddr_any *local,
			      const char *ifname, const char *vrfname,
			      char *ebuf, size_t ebuflen)
{
	memset(bpc, 0, sizeof(*bpc));

	/* Defaults */
	bpc->bpc_shutdown = false;
	bpc->bpc_log_session_changes = false;
	bpc->bpc_detectmultiplier = BPC_DEF_DETECTMULTIPLIER;
	bpc->bpc_recvinterval = BPC_DEF_RECEIVEINTERVAL;
	bpc->bpc_txinterval = BPC_DEF_TRANSMITINTERVAL;
	bpc->bpc_echorecvinterval = BPC_DEF_ECHORECEIVEINTERVAL;
	bpc->bpc_echotxinterval = BPC_DEF_ECHOTRANSMITINTERVAL;

	/* Safety check: when no error buf is provided len must be zero. */
	if (ebuf == NULL)
		ebuflen = 0;

	/* Peer is always mandatory. */
	if (peer == NULL) {
		snprintf(ebuf, ebuflen, "peer must not be empty");
		return -1;
	}

	/* Validate address families. */
	if (peer->sa_sin.sin_family == AF_INET) {
		if (local && local->sa_sin.sin_family != AF_INET) {
			snprintf(ebuf, ebuflen,
				 "local is IPv6, but peer is IPv4");
			return -1;
		}

		bpc->bpc_ipv4 = true;
	} else if (peer->sa_sin.sin_family == AF_INET6) {
		if (local && local->sa_sin.sin_family != AF_INET6) {
			snprintf(ebuf, ebuflen,
				 "local is IPv4, but peer is IPv6");
			return -1;
		}

		bpc->bpc_ipv4 = false;
	} else {
		snprintf(ebuf, ebuflen, "invalid peer address family");
		return -1;
	}

	/* Copy local and/or peer addresses. */
	if (local)
		bpc->bpc_local = *local;

	bpc->bpc_peer = *peer;
	bpc->bpc_mhop = mhop;

	/* Handle interface specification configuration. */
	if (ifname) {
		bpc->bpc_has_localif = true;
		if (strlcpy(bpc->bpc_localif, ifname, sizeof(bpc->bpc_localif)) >=
		    sizeof(bpc->bpc_localif)) {
			snprintf(ebuf, ebuflen, "interface name too long");
			return -1;
		}
	}

	/* Handle VRF configuration. */
	if (vrfname) {
		bpc->bpc_has_vrfname = true;
		if (strlcpy(bpc->bpc_vrfname, vrfname, sizeof(bpc->bpc_vrfname))
		    > sizeof(bpc->bpc_vrfname)) {
			snprintf(ebuf, ebuflen, "vrf name too long");
			return -1;
		}
	} else {
		bpc->bpc_has_vrfname = true;
		strlcpy(bpc->bpc_vrfname, VRF_DEFAULT_NAME, sizeof(bpc->bpc_vrfname));
	}

	return 0;
}

static void _sbfd_reflector_show(const struct sbfd_reflector *sr, void *arg)
{
	struct ttable *tt = arg;

	if (sr->first == sr->last)
		ttable_add_row(tt, "%u|%s|%s", sr->first, "Active", "Software");
	else
		ttable_add_row(tt, "%u-%u|%s|%s", sr->first, sr->last, "Active", "Software");
}

DEFPY(
	sbfd_reflector_show_info, sbfd_reflector_show_info_cmd,
	"show sbfd reflector",
	"show\n"
    "seamless BFD\n"
    "sbfd reflector\n")
{
	struct ttable *tt;
	char *out;

	vty_out(vty, "sbfd reflector discriminator :\n");
	tt = ttable_new(&ttable_styles[TTSTYLE_BLANK]);
	ttable_add_row(tt, "SBFD-Discr|State|CreateType");
	ttable_rowseps(tt, 0, BOTTOM, true, '-');

	sbfd_reflector_iterate(_sbfd_reflector_show, tt);

	out = ttable_dump(tt, "\n");
	vty_out(vty, "%s", out);
	XFREE(MTYPE_TMP_TTABLE, out);
	ttable_del(tt);

	return CMD_SUCCESS;
}

DEFUN_NOSH(show_debugging_bfd,
	   show_debugging_bfd_cmd,
	   "show debugging [bfd]",
	   SHOW_STR
	   DEBUG_STR
	   "BFD daemon\n")
{
	vty_out(vty, "BFD debugging status:\n");
	if (bglobal.debug_dplane)
		vty_out(vty, "  Distributed BFD debugging is on.\n");
	if (bglobal.debug_peer_event)
		vty_out(vty, "  Peer events debugging is on.\n");
	if (bglobal.debug_zebra)
		vty_out(vty, "  Zebra events debugging is on.\n");
	if (bglobal.debug_network)
		vty_out(vty, "  Network layer debugging is on.\n");

	cmd_show_lib_debugs(vty);

	return CMD_SUCCESS;
}

static int bfdd_write_config(struct vty *vty)
{
	int written = 0;

	if (bglobal.debug_dplane) {
		vty_out(vty, "debug bfd distributed\n");
		written = 1;
	}

	if (bglobal.debug_peer_event) {
		vty_out(vty, "debug bfd peer\n");
		written = 1;
	}

	if (bglobal.debug_zebra) {
		vty_out(vty, "debug bfd zebra\n");
		written = 1;
	}

	if (bglobal.debug_network) {
		vty_out(vty, "debug bfd network\n");
		written = 1;
	}

	return written;
}

/* bfdd writes its debug settings, mgmtd its configuration. */
static struct cmd_node bfd_debug_node = {
	.name = "debug",
	.node = DEBUG_NODE,
	.prompt = "",
	.config_write = bfdd_write_config,
};

void bfdd_vty_init(void)
{
	install_element(ENABLE_NODE, &bfd_show_peers_counters_cmd);
	install_element(ENABLE_NODE, &bfd_show_peer_counters_cmd);
	install_element(ENABLE_NODE, &bfd_clear_peer_counters_cmd);
	install_element(ENABLE_NODE, &bfd_show_peers_cmd);
	install_element(ENABLE_NODE, &bfd_show_by_bfdname_cmd);
	install_element(ENABLE_NODE, &bfd_show_counters_by_bfdname_cmd);
	install_element(ENABLE_NODE, &bfd_clear_counters_by_bfdname_cmd);
	install_element(ENABLE_NODE, &bfd_show_peer_cmd);
	install_element(ENABLE_NODE, &bfd_show_peers_brief_cmd);
	install_element(ENABLE_NODE, &show_bfd_distributed_cmd);
	install_element(ENABLE_NODE, &show_debugging_bfd_cmd);

	install_element(ENABLE_NODE, &bfd_debug_distributed_cmd);
	install_element(ENABLE_NODE, &bfd_debug_peer_cmd);
	install_element(ENABLE_NODE, &bfd_debug_zebra_cmd);
	install_element(ENABLE_NODE, &bfd_debug_network_cmd);

	install_element(CONFIG_NODE, &bfd_debug_distributed_cmd);
	install_element(CONFIG_NODE, &bfd_debug_peer_cmd);
	install_element(CONFIG_NODE, &bfd_debug_zebra_cmd);
	install_element(CONFIG_NODE, &bfd_debug_network_cmd);

	install_element(VIEW_NODE, &sbfd_reflector_show_info_cmd);

	install_node(&bfd_debug_node);
}
