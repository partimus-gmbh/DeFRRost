// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The state of a BFD session as one entry, from the facts of the session.
 * Pure, no I/O: the caller reads the session and the clocks into the
 * facts, the entry is all that frr-bfd's list session and the classic show
 * commands give of the session.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_BFD_STATE_H_
#define _FRR_BFD_STATE_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>

#include "bfd_settings.h"

#ifdef __cplusplus
extern "C" {
#endif

/* RFC 5880 section 4.1: the session states, the values of the State field */
#define BFD_STATE_ADMIN_DOWN 0
#define BFD_STATE_DOWN	     1
#define BFD_STATE_INIT	     2
#define BFD_STATE_UP	     3

/* the samples of the round trip time of echo packets a session keeps */
#define BFD_STATE_RTT_SAMPLES 8

/* "YYYY-MM-DDTHH:MM:SSZ" and its terminator */
#define BFD_STATE_TIME_LEN 21

/* the longest text of an interval in milliseconds: 20 digits, '.', 3 digits */
#define BFD_STATE_MS_LEN 25

struct bfd_state_counters {
	uint64_t up;
	uint64_t down;
	uint64_t control_rx;
	uint64_t control_rx_invalid;
	uint64_t control_tx;
	uint64_t send_failures;
	uint64_t echo_rx;
	uint64_t echo_tx;
	uint64_t client_notifications;
	/* every packet authentication dropped, and the reasons one by one */
	uint64_t auth_failures;
	uint64_t auth_type_mismatches;
	uint64_t auth_password_mismatches;
	uint64_t auth_digest_mismatches;
	uint64_t auth_sequence_errors;
	uint64_t auth_meticulous_sequence_errors;
};

/* What the session is and holds now. Texts are NULL where it has none. */
struct bfd_state_facts {
	enum bfd_kind kind;
	/* the Linux VRF */
	const char *vrf;
	/* the entry of /frr-vrf:vrf whose Linux VRF is the session's */
	const char *vrf_entry;
	const char *peer;
	/* the local address of the session's key, NULL for none */
	const char *local;
	const char *ifname;
	/* the name of an S-BFD session */
	const char *name;
	bool configured;
	uint32_t clients;
	/* the profile in use, also one that does not exist */
	const char *profile;

	uint32_t local_discr;
	uint32_t remote_discr;
	uint8_t local_state;
	uint8_t remote_state;
	uint8_t local_diag;
	uint8_t remote_diag;
	uint8_t detect_mult;
	uint8_t remote_detect_mult;

	/* the settings the session runs with */
	bool passive;
	bool demand;
	bool log_changes;
	bool echo;
	uint8_t min_ttl;

	/* the run of the protocol */
	bool remote_demand;
	/* the control plane independent bit this system sends, and its peer's */
	bool cbit;
	bool remote_cbit;
	bool echo_active;
	bool polling;

	/* intervals in microseconds: the settings, the ones in force, the peer's */
	uint32_t desired_min_tx;
	uint32_t required_min_rx;
	uint32_t cur_required_min_rx;
	uint32_t desired_min_echo_tx;
	uint32_t required_min_echo_rx;
	uint32_t remote_desired_min_tx;
	uint32_t remote_required_min_rx;
	uint32_t remote_required_min_echo_rx;
	/* the timers the state machine set */
	uint64_t xmt_to;
	uint64_t xmt_to_jittered;
	uint64_t detect_to;
	/*
	 * the session times its peer's control packets now: its detection
	 * timer runs (not while down without packets of the peer, shut down,
	 * in demand mode)
	 */
	bool detection_timed;
	uint64_t echo_xmt_to;
	uint64_t echo_detect_to;
	uint64_t rtt[BFD_STATE_RTT_SAMPLES];
	uint8_t rtt_count;

	/*
	 * Seconds of the monotonic clock of the last change into Up and of the
	 * last change into Down (or of the session's making), and the monotonic
	 * and the real clock now.
	 */
	time_t up_at;
	time_t down_at;
	time_t now_mono;
	time_t now_real;

	/* the key chain the session runs with, NULL for none */
	const char *key_chain;
	bool meticulous;
	/* RFC 5880 section 4.1 Auth Type of the key in use, 0 where no key is usable */
	uint8_t auth_type;

	struct bfd_state_counters counters;
};

enum bfd_state_detection {
	BFD_DETECTION_ASYNC_WITH_ECHO,
	BFD_DETECTION_ASYNC_WITHOUT_ECHO,
	BFD_DETECTION_DEMAND_WITH_ECHO,
	BFD_DETECTION_DEMAND_WITHOUT_ECHO,
};

/* The entry of a session. Texts are NULL where absent. Intervals in microseconds. */
struct bfd_state_entry {
	enum bfd_kind kind;
	bool multi_hop;
	const char *vrf;
	const char *vrf_entry;
	const char *peer;
	const char *local;
	const char *ifname;
	const char *name;
	bool configured;
	uint32_t clients;
	const char *profile;

	uint32_t local_discr;
	uint32_t remote_discr;
	uint8_t local_state;
	uint8_t remote_state;
	uint8_t local_diag;
	uint8_t remote_diag;
	uint8_t detect_mult;
	uint8_t remote_detect_mult;

	bool passive;
	bool demand;
	bool remote_demand;
	bool cbit;
	bool remote_cbit;
	bool log_changes;
	bool has_min_ttl;
	uint8_t min_ttl;
	enum bfd_state_detection detection;

	/* negotiated: the interval of sending, of receiving, the detection time */
	uint64_t transmit;
	uint64_t receive;
	/* while the session times its peer's control packets */
	bool has_detection_time;
	uint64_t detection_time;
	bool has_jittered_transmit;
	uint64_t jittered_transmit;

	/* this system's values the session sends */
	uint32_t desired_tx;
	/* the session's kind has a receive interval setting */
	bool has_required_rx;
	uint32_t required_rx;
	uint32_t required_echo_rx;
	bool has_desired_echo_tx;
	uint32_t desired_echo_tx;

	/* echo packets: sent and timed out at these intervals while in use */
	bool echo_in_use;
	uint64_t echo_transmit;
	uint64_t echo_detection_time;

	/* the peer's values */
	uint32_t remote_desired_tx;
	uint32_t remote_required_rx;
	uint32_t remote_required_echo_rx;

	/* the round trip time of the echo packets of the samples kept */
	bool has_rtt;
	uint64_t rtt_min;
	uint64_t rtt_avg;
	uint64_t rtt_max;

	/* Up: since when and for how long, Down: the same */
	bool has_up_since;
	time_t up_seconds;
	char up_since[BFD_STATE_TIME_LEN];
	bool has_down_since;
	time_t down_seconds;
	char down_since[BFD_STATE_TIME_LEN];

	const char *key_chain;
	bool meticulous;
	/* a key of the key chain is usable: packets are sent and checked with it */
	bool auth_active;
	uint8_t auth_type;

	struct bfd_state_counters counters;
};

/*
 * Whether the peer stops sending control packets to a session that asked
 * for Demand mode (RFC 5880 section 6.6): the session sets Demand, both
 * systems are Up and no Poll Sequence runs. The session then does not time
 * out the peer's control packets.
 */
static inline bool bfd_state_demand_active(bool demand, uint8_t local_state, uint8_t remote_state,
					   bool polling)
{
	return demand && local_state == BFD_STATE_UP && remote_state == BFD_STATE_UP && !polling;
}

/* The entry of the session of facts. */
extern void bfd_state_map(const struct bfd_state_facts *facts, struct bfd_state_entry *entry);

/* Microseconds as milliseconds with three fraction digits: 3300 is "3.300". */
extern const char *bfd_state_ms_text(uint64_t us, char *buf, size_t len);

/* The names of the schema, NULL for a value it does not name. */
extern const char *bfd_state_kind_name(enum bfd_kind kind);
extern const char *bfd_state_state_name(uint8_t state);
extern const char *bfd_state_diag_name(uint8_t diag);
extern const char *bfd_state_detection_name(enum bfd_state_detection detection);
extern const char *bfd_state_auth_type_name(uint8_t auth_type);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_BFD_STATE_H_ */
