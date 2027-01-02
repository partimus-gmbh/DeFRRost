// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What resolving a BFD session does, in its order: from the session as it
 * is and the settings it is to run with, the ordered list of effects that
 * carry it over. Pure, no I/O.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _BFD_PLAN_H_
#define _BFD_PLAN_H_

#include <stdbool.h>
#include <stdint.h>

#include "bfdd/bfd_settings.h"

#ifdef __cplusplus
extern "C" {
#endif

enum bfd_effect {
	/* the session takes its key chain and meticulous, nothing goes out */
	BFD_EFFECT_KEYS,
	/*
	 * the session takes its intervals, multiplier, TTL and the flags echo,
	 * demand, passive, administrative down, log and C bit, nothing goes out
	 */
	BFD_EFFECT_SETTINGS,
	/* a new session starts: socket, timers, the data plane's first message */
	BFD_EFFECT_START,
	/* one message to the data plane with every setting the session runs with */
	BFD_EFFECT_PUBLISH,
	/* administrative down ends: state Down, notified, the timers of its kind start */
	BFD_EFFECT_ADMIN_UP,
	/* a Poll Sequence carries changed intervals or demand to the peer */
	BFD_EFFECT_POLL,
	/* echo stops: not active, its timers stopped */
	BFD_EFFECT_ECHO_OFF,
	/* echo runs with the session's echo intervals */
	BFD_EFFECT_ECHO_ON,
	/* the detection timer runs again: demand ended while Up */
	BFD_EFFECT_DETECT,
	/* a Down session stops its transmit timer and waits for the peer */
	BFD_EFFECT_PASSIVE_ON,
	/* a Down session starts the timers of its kind */
	BFD_EFFECT_PASSIVE_OFF,
	/* administrative down: state AdminDown, diagnostic AdminDown, notified, AdminDown sent */
	BFD_EFFECT_ADMIN_DOWN,
	BFD_EFFECT_COUNT,
};

/* The local state of a session, numbered as bfdd numbers it. */
enum bfd_plan_state {
	BFD_PLAN_ADMIN_DOWN,
	BFD_PLAN_DOWN,
	BFD_PLAN_INIT,
	BFD_PLAN_UP,
};

/*
 * What a resolve starts from: the session as it is, read from the session
 * itself, and the settings it is to run with. A data plane reports the
 * state of a session it runs, so the state is what bfdd last heard.
 */
struct bfd_plan_facts {
	/* registered, never started: no socket, no timers, no data plane entry */
	bool is_new;
	enum bfd_plan_state state;
	/* its local diagnostic is AdminDown */
	bool diag_admin_down;
	/* the peer's last state is Up */
	bool remote_up;
	/* the peer's last packet asked for demand mode */
	bool remote_demand;
	/* the peer takes echo packets: its Required Min Echo RX is not zero */
	bool peer_echo;
	/* bfdd runs it: no data plane runs it and its socket is open */
	bool in_bfdd;
	/* a data plane runs it and did not take the session's last message */
	bool dplane_behind;
	/* the transmit timer of its kind runs */
	bool tx_timer;
	/* the echo function: marked active, and its timers run */
	bool echo_active;
	bool echo_timers;
	/* the keys of the key chain changed under its name, or it was made or removed */
	bool keys;
	/* the settings the session holds, read from it, for a session that is not new */
	struct bfd_settings old;
	bool old_cbit;
	/* what it is to run with */
	struct bfd_settings now;
	bool cbit;
};

/* An ordered list of effects. */
struct bfd_plan {
	unsigned int count;
	enum bfd_effect effects[2 * BFD_EFFECT_COUNT];
};

/* The effects that carry a session from what it is to what facts->now asks for. */
extern void bfd_plan_make(const struct bfd_plan_facts *facts, struct bfd_plan *plan);

/* The name of an effect for the log, NULL for none. */
extern const char *bfd_effect_name(enum bfd_effect effect);

#ifdef __cplusplus
}
#endif

#endif /* _BFD_PLAN_H_ */
