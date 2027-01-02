// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The state of a BFD session as one entry, from the facts of the session.
 * Pure, no I/O.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/printfrr.h"

#include "bfd_state.h"
#include "bfd_timer.h"

static bool kind_multi_hop(enum bfd_kind kind)
{
	return kind == BFD_KIND_MULTI_HOP || kind == BFD_KIND_SBFD_INIT_MULTI_HOP ||
	       kind == BFD_KIND_SBFD_ECHO_MULTI_HOP;
}

static bool kind_sbfd(enum bfd_kind kind)
{
	return kind == BFD_KIND_SBFD_INIT || kind == BFD_KIND_SBFD_ECHO ||
	       kind == BFD_KIND_SBFD_INIT_MULTI_HOP || kind == BFD_KIND_SBFD_ECHO_MULTI_HOP;
}

static bool kind_sbfd_echo(enum bfd_kind kind)
{
	return kind == BFD_KIND_SBFD_ECHO || kind == BFD_KIND_SBFD_ECHO_MULTI_HOP;
}

/* seconds of the real clock as date-and-time, UTC */
static void time_text(time_t when, char *buf, size_t len)
{
	struct tm tm;

	if (!gmtime_r(&when, &tm) || !strftime(buf, len, "%Y-%m-%dT%H:%M:%SZ", &tm))
		buf[0] = '\0';
}

/*
 * Since when the session is in a state that began at the monotonic second
 * at: the seconds since, and the real time then.
 */
static void since(const struct bfd_state_facts *f, time_t at, time_t *seconds, char *buf,
		  size_t len)
{
	*seconds = f->now_mono > at ? f->now_mono - at : 0;
	time_text(f->now_real - *seconds, buf, len);
}

static void rtt(const struct bfd_state_facts *f, struct bfd_state_entry *e)
{
	uint8_t count = f->rtt_count < BFD_STATE_RTT_SAMPLES ? f->rtt_count : BFD_STATE_RTT_SAMPLES;
	uint64_t sum = 0;
	uint8_t i;

	e->has_rtt = count > 0;
	if (!e->has_rtt)
		return;
	e->rtt_min = e->rtt_max = f->rtt[0];
	for (i = 0; i < count; i++) {
		if (f->rtt[i] < e->rtt_min)
			e->rtt_min = f->rtt[i];
		if (f->rtt[i] > e->rtt_max)
			e->rtt_max = f->rtt[i];
		sum += f->rtt[i];
	}
	e->rtt_avg = sum / count;
}

void bfd_state_map(const struct bfd_state_facts *f, struct bfd_state_entry *e)
{
	/* a setting that does not apply to the kind is not reported */
	uint32_t applies = bfd_settings_applying(f->kind);
	bool demand_active;

	memset(e, 0, sizeof(*e));

	e->kind = f->kind;
	e->multi_hop = kind_multi_hop(f->kind);
	e->vrf = f->vrf;
	e->vrf_entry = f->vrf_entry;
	e->peer = f->peer;
	e->local = f->local;
	e->ifname = f->ifname && f->ifname[0] ? f->ifname : NULL;
	e->name = kind_sbfd(f->kind) && f->name && f->name[0] ? f->name : NULL;
	e->configured = f->configured;
	e->clients = f->clients;
	e->profile = f->profile;

	e->local_discr = f->local_discr;
	e->remote_discr = f->remote_discr;
	e->local_state = f->local_state;
	e->remote_state = f->remote_state;
	e->local_diag = f->local_diag;
	e->remote_diag = f->remote_diag;
	e->detect_mult = f->detect_mult;
	e->remote_detect_mult = f->remote_detect_mult;

	e->passive = f->passive;
	e->demand = f->demand;
	e->remote_demand = f->remote_demand;
	e->cbit = f->cbit;
	e->remote_cbit = f->remote_cbit;
	e->log_changes = f->log_changes;
	e->has_min_ttl = applies & BFD_SET_BIT(BFD_SET_MIN_TTL);
	e->min_ttl = e->has_min_ttl ? f->min_ttl : 0;

	e->transmit = f->xmt_to;
	e->receive = bfd_negotiated_rx_us(f->cur_required_min_rx, f->remote_desired_min_tx);
	e->has_detection_time = f->detection_timed && f->detect_to > 0;
	e->detection_time = f->detect_to;
	e->has_jittered_transmit = f->xmt_to_jittered > 0;
	e->jittered_transmit = f->xmt_to_jittered;

	e->desired_tx = f->desired_min_tx;
	e->has_required_rx = applies & BFD_SET_BIT(BFD_SET_MIN_RX);
	e->required_rx = e->has_required_rx ? f->required_min_rx : 0;
	e->required_echo_rx = f->required_min_echo_rx;
	e->has_desired_echo_tx = (f->kind == BFD_KIND_SINGLE_HOP && f->echo) ||
				 kind_sbfd_echo(f->kind);
	e->desired_echo_tx = e->has_desired_echo_tx ? f->desired_min_echo_tx : 0;

	e->echo_in_use = f->echo_active || kind_sbfd_echo(f->kind);
	e->echo_transmit = e->echo_in_use ? f->echo_xmt_to : 0;
	e->echo_detection_time = e->echo_in_use ? f->echo_detect_to : 0;

	demand_active = bfd_state_demand_active(f->demand, f->local_state, f->remote_state,
						f->polling);
	if (demand_active)
		e->detection = e->echo_in_use ? BFD_DETECTION_DEMAND_WITH_ECHO
					      : BFD_DETECTION_DEMAND_WITHOUT_ECHO;
	else
		e->detection = e->echo_in_use ? BFD_DETECTION_ASYNC_WITH_ECHO
					      : BFD_DETECTION_ASYNC_WITHOUT_ECHO;

	e->remote_desired_tx = f->remote_desired_min_tx;
	e->remote_required_rx = f->remote_required_min_rx;
	e->remote_required_echo_rx = f->remote_required_min_echo_rx;

	rtt(f, e);

	e->has_up_since = f->local_state == BFD_STATE_UP;
	if (e->has_up_since)
		since(f, f->up_at, &e->up_seconds, e->up_since, sizeof(e->up_since));
	e->has_down_since = f->local_state == BFD_STATE_DOWN;
	if (e->has_down_since)
		since(f, f->down_at, &e->down_seconds, e->down_since, sizeof(e->down_since));

	/* a kind without authentication reports none, whatever a profile names */
	e->key_chain = (applies & BFD_SET_BIT(BFD_SET_AUTH)) && f->key_chain && f->key_chain[0]
			       ? f->key_chain
			       : NULL;
	e->meticulous = e->key_chain && f->meticulous;
	e->auth_active = e->key_chain && bfd_state_auth_type_name(f->auth_type);
	e->auth_type = e->auth_active ? f->auth_type : 0;

	e->counters = f->counters;
}

const char *bfd_state_ms_text(uint64_t us, char *buf, size_t len)
{
	snprintfrr(buf, len, "%" PRIu64 ".%03" PRIu64, us / 1000, us % 1000);
	return buf;
}

const char *bfd_state_kind_name(enum bfd_kind kind)
{
	switch (kind) {
	case BFD_KIND_SINGLE_HOP:
		return "single-hop";
	case BFD_KIND_MULTI_HOP:
		return "multi-hop";
	case BFD_KIND_SBFD_INIT:
	case BFD_KIND_SBFD_INIT_MULTI_HOP:
		return "sbfd-initiator";
	case BFD_KIND_SBFD_ECHO:
	case BFD_KIND_SBFD_ECHO_MULTI_HOP:
		return "sbfd-echo";
	case BFD_KIND_COUNT:
		break;
	}
	return NULL;
}

const char *bfd_state_state_name(uint8_t state)
{
	static const char *const names[] = {
		[BFD_STATE_ADMIN_DOWN] = "admin-down",
		[BFD_STATE_DOWN] = "down",
		[BFD_STATE_INIT] = "init",
		[BFD_STATE_UP] = "up",
	};

	return state < sizeof(names) / sizeof(names[0]) ? names[state] : NULL;
}

/* RFC 5880 section 4.1, Diagnostic codes 0 to 8 */
const char *bfd_state_diag_name(uint8_t diag)
{
	static const char *const names[] = {
		"none",
		"control-detection-time-expired",
		"echo-function-failed",
		"neighbor-signaled-session-down",
		"forwarding-plane-reset",
		"path-down",
		"concatenated-path-down",
		"administratively-down",
		"reverse-concatenated-path-down",
	};

	return diag < sizeof(names) / sizeof(names[0]) ? names[diag] : NULL;
}

const char *bfd_state_detection_name(enum bfd_state_detection detection)
{
	switch (detection) {
	case BFD_DETECTION_ASYNC_WITH_ECHO:
		return "async-with-echo";
	case BFD_DETECTION_ASYNC_WITHOUT_ECHO:
		return "async-without-echo";
	case BFD_DETECTION_DEMAND_WITH_ECHO:
		return "demand-with-echo";
	case BFD_DETECTION_DEMAND_WITHOUT_ECHO:
		return "demand-without-echo";
	}
	return NULL;
}

/* RFC 5880 section 4.1, Auth Type 1 to 5 */
const char *bfd_state_auth_type_name(uint8_t auth_type)
{
	static const char *const names[] = {
		[1] = "simple-password",       [2] = "keyed-md5",
		[3] = "meticulous-keyed-md5",  [4] = "keyed-sha1",
		[5] = "meticulous-keyed-sha1",
	};

	return auth_type < sizeof(names) / sizeof(names[0]) ? names[auth_type] : NULL;
}
