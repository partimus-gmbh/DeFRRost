// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Who asks for a device's protodown, and what zebra does about it
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_PD_H
#define _ZEBRA_PD_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Each interface has one record of who wants its device down or up. After
 * each event zebra_pd_step() compares what is wanted with what the kernel was
 * last seen to hold, and says what is to be done: a look, a write, and when
 * its one timer fires. It does no I/O and takes the time from its caller, in
 * monotonic ms (never 0). The caller carries out what it says in that order,
 * zebra/interface.c.
 *
 * The invariant: while somebody asks, the kernel is looked at after each
 * event and at least every 30 s, and written when it does not hold what is
 * asked. The last one leaves a direction behind, which is seen to in the
 * same way until a reading shows it once. After that nothing is sent.
 */

/* what the gateway set that has the device wants of it */
enum zebra_pd_set {
	ZEBRA_PD_SET_NONE,
	ZEBRA_PD_SET_HOLD, /* down */
	ZEBRA_PD_SET_FREE, /* up. While a pass over the sets is due it counts as KEEP */
	ZEBRA_PD_SET_KEEP, /* nothing for now, neither a release nor a hold */
};

/* the clients that can ask */
enum zebra_pd_client {
	ZEBRA_PD_VRRP,
	ZEBRA_PD_SHARP,
	ZEBRA_PD_CLIENTS,
};

enum zebra_pd_ask {
	ZEBRA_PD_ASK_NONE,
	ZEBRA_PD_ASK_DOWN,
	ZEBRA_PD_ASK_UP, /* vrrpd's only: a master's device */
};

/* what is left to do once nobody asks any more, until a reading shows it */
enum zebra_pd_last {
	ZEBRA_PD_LAST_NONE,
	ZEBRA_PD_LAST_IN,
	ZEBRA_PD_LAST_OUT,
};

/*
 * A direction. In: FRR's reason is on and, for a macvlan, the carrier is
 * off. Out: FRR's reason is off.
 */
enum zebra_pd_want {
	ZEBRA_PD_NOBODY,
	ZEBRA_PD_KEEP,
	ZEBRA_PD_IN,
	ZEBRA_PD_OUT,
};

/* what a look at the device in the kernel brought */
struct zebra_pd_reading {
	bool ok; /* false: no reading, the rest says nothing */
	bool flag;
	bool frr;   /* FRR's reason */
	bool other; /* a reason of another program */
	bool carrier;
};

struct zebra_pd {
	enum zebra_pd_set set;
	struct {
		enum zebra_pd_ask ask;
		uint32_t session; /* the client's session that said it */
	} client[ZEBRA_PD_CLIENTS];
	/* only while nobody asks */
	enum zebra_pd_last last;

	/* the direction wanted last, IN or OUT. KEEP does not change it */
	enum zebra_pd_want dir;

	/*
	 * The number of the look whose answer counts, 0: none is out. It has no
	 * limit of its own: the dataplane answers each look it was given, see
	 * dplane_intf_protodown_read().
	 */
	uint32_t look;
	/* the kernel told of the device while that look was out */
	bool look_stale;

	/*
	 * The last reading, whether it still counts, whether it can be from
	 * before a change the kernel told of, and when it came (0: never)
	 */
	struct zebra_pd_reading reading;
	bool counts;
	bool doubt;
	int64_t read_at;

	/* the last write (0: none), and how long the next one waits after it */
	int64_t write_at;
	uint32_t wait;

	/* when the one timer fires, 0: it does not run */
	int64_t timer_at;
};

enum zebra_pd_event_type {
	ZEBRA_PD_EV_CHECK,	 /* nothing new but what struct zebra_pd_env says */
	ZEBRA_PD_EV_TIMER,	 /* the timer fired */
	ZEBRA_PD_EV_SET,	 /* a whole pass over the sets decided: set */
	ZEBRA_PD_EV_DOWN,	 /* client, session */
	ZEBRA_PD_EV_UP,		 /* client, session. sharpd's ends what it asked */
	ZEBRA_PD_EV_LEAVE,	 /* client: it has nothing to do with the device any more */
	ZEBRA_PD_EV_SESSION_END, /* client, session: the connection closed */
	ZEBRA_PD_EV_START,	 /* zebra's start is over: old_reason */
	ZEBRA_PD_EV_READING,	 /* look, reading: the answer of a look */
	ZEBRA_PD_EV_LINK,	 /* the kernel told of the device */
	ZEBRA_PD_EV_WRITTEN,	 /* somebody else in zebra wrote the device's protodown */
	ZEBRA_PD_EV_GONE,	 /* the device left the kernel */
};

struct zebra_pd_event {
	enum zebra_pd_event_type type;
	enum zebra_pd_set set;
	enum zebra_pd_client client;
	uint32_t session;
	/* the device was last seen with FRR's reason, and an EVPN reason holds it now */
	bool old_reason, evpn;
	uint32_t look;
	struct zebra_pd_reading reading;
};

/* what is around the record when the event comes */
struct zebra_pd_env {
	bool open;     /* zebra's start is over and its end has not begun */
	bool port;     /* in the bond of an Ethernet segment: the segment's code writes */
	bool macvlan;  /* its carrier follows its protodown */
	bool pass_due; /* a pass over the sets is about to run */
	/* the number a look gets: never 0, never one that was used in this run */
	uint32_t next_look;
};

/* first the write, then the look */
struct zebra_pd_action {
	enum zebra_pd_want write; /* IN, OUT, or NOBODY: none */
	bool look;		  /* with zebra_pd_env.next_look */
};

/* what is wanted of the device now */
extern enum zebra_pd_want zebra_pd_want(const struct zebra_pd *pd, bool pass_due);

/* whether a reading shows what want, IN or OUT, asks for. No reading never does */
extern bool zebra_pd_as_wanted(enum zebra_pd_want want, const struct zebra_pd_reading *r,
			       bool macvlan);

/* what ev and env at the time now ask for. pd->timer_at is when to come back */
extern struct zebra_pd_action zebra_pd_step(struct zebra_pd *pd, const struct zebra_pd_event *ev,
					    const struct zebra_pd_env *env, int64_t now);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_PD_H */
