// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Why an interface is wanted down, and what zebra does to its link about it
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_ADMIN_H
#define _ZEBRA_ADMIN_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Each interface has one record of the reasons to have it down. After each
 * event zebra_admin_step() says the one thing to do next: look at the link in
 * the kernel, or write to it. The caller does it, tells what came of it, and
 * asks again until there is nothing to do, zebra/zebra_admin_if.c. The step does
 * no I/O and takes the time from its caller, in monotonic ms (never 0).
 *
 * What a message of the kernel says is never acted upon, it can be old: it
 * leads to a look, and a write follows from a look alone.
 *
 * The operator's shutdown is written once, and so is its end: a link somebody
 * else sets up or down afterwards stays that way. A shutdown waits for as long as
 * there is no device or its link is down, and is written when the link is up for
 * the first time. Each device that gets the name begins anew, and each zebra.
 *
 * Every other reason holds the link: it goes down again whoever sets it up, and
 * when the last hold ends it is as it would be without them, or down if a shutdown
 * is configured then. So zebra has to know which link is down by a hold alone. It
 * has a mark in the kernel, put before the link goes down and taken off after it
 * is up: it outlives zebra, and a new one finds it.
 */

enum zebra_admin_reason {
	ZEBRA_ADMIN_OPERATOR, /* "shutdown" */
	/* the filters of an all-active segment cannot cover it as it is built */
	ZEBRA_ADMIN_UNCOVERED,
	/* an entry of a segment closes it, and there is no segment that does, zebra_evpn_es_plan.h */
	ZEBRA_ADMIN_NO_BOND,
	/* no uplink of the node has a link */
	ZEBRA_ADMIN_UPLINKS,
	/* the host is to use another node of the segment, zebra_evpn_mh_signal.h */
	ZEBRA_ADMIN_SIGNAL,
	/* the first routes of the other nodes are not in, zebra_evpn_mh_hold.h */
	ZEBRA_ADMIN_START_DELAY,
	/* all daemons are about to stop, and another node serves the segment, the same */
	ZEBRA_ADMIN_STOP,
	ZEBRA_ADMIN_REASONS,
};

#define ZEBRA_ADMIN_BIT(reason) (1u << (reason))

/* the first write is done at once, the same again after 100 ms, doubled up to this */
#define ZEBRA_ADMIN_PAUSE_MIN 100
#define ZEBRA_ADMIN_PAUSE_MAX 1000
/* so long without the same write, and the next one is a first one */
#define ZEBRA_ADMIN_CALM 60000
/* a link that is held is looked at so often, a message can be lost */
#define ZEBRA_ADMIN_LOOK_AGAIN 30000

/*
 * A bond with LACP looks at its members every 100 ms or so, and picks its
 * aggregator at times of its own. If a member is back before the bond has seen it
 * go, and the pick fell in between, no aggregator is active, and the bond stays
 * without a carrier for good. It never does once the bond has seen the loss.
 */
enum zebra_admin_loss {
	ZEBRA_ADMIN_LOSS_SEEN,	  /* or the link is in no such bond */
	ZEBRA_ADMIN_LOSS_DELAYED, /* seen, and the bond waits its downdelay */
	ZEBRA_ADMIN_LOSS_UNSEEN,
};

/* so long is the bond waited for, a message tells when it has seen the loss */
#define ZEBRA_ADMIN_LOSS_WAIT 3000

/* what a look at the link in the kernel brought */
struct zebra_admin_reading {
	bool ok; /* false: no reading, the rest says nothing */
	bool up; /* set up, with or without a carrier */
	bool carrier;
	bool mark;
	/* the kernel has it in the same bond or bridge as zebra, or both in none */
	bool placed;
	enum zebra_admin_loss loss; /* of a link that is down */
};

enum zebra_admin_op {
	ZEBRA_ADMIN_NOTHING,
	ZEBRA_ADMIN_LOOK, /* tell with READING */
	/* tell each of these with DONE */
	ZEBRA_ADMIN_MARK,
	ZEBRA_ADMIN_DOWN,
	ZEBRA_ADMIN_UP,
	ZEBRA_ADMIN_UNMARK,
};

struct zebra_admin {
	/* of ZEBRA_ADMIN_BIT() */
	uint32_t reasons;

	/* the operator's word that is not written yet: down, which waits for a link that is up, up */
	bool push, pull;
	/* a hold took the link down, or keeps it from going up: without holds it is up */
	bool held;
	/* it had a carrier when this zebra was to take it down for the hold. Of use once it is down */
	bool had_link;
	/*
	 * It was down with the mark before this zebra did anything: an earlier one held it,
	 * for a reason that nobody knows. Over when the link goes up.
	 */
	bool found;
	/* a mark that is still there is of a hold that is over, the link stays as it is */
	bool old_mark;
	/* the kernel refused the mark. It is tried again with the look after a long time */
	bool unmarkable;

	/* the last write, when (0: none), and how long the same one waits after it */
	enum zebra_admin_op wrote;
	int64_t wrote_at;
	uint32_t pause;
	/* errno of the last write or look that failed since one went well, 0: none */
	int error;

	/* the link goes up then though its bond has not seen it down, 0: no such wait */
	int64_t unseen_until;

	/* when the one timer fires, 0: it does not run */
	int64_t timer_at;
};

enum zebra_admin_event_type {
	ZEBRA_ADMIN_EV_WANT, /* reason, on. The operator's "off" also sets a link up that was not shut */
	ZEBRA_ADMIN_EV_JUDGED, /* whether a hold is wanted is known now, WANT told it if so */
	ZEBRA_ADMIN_EV_LINK,   /* the kernel told of the device */
	ZEBRA_ADMIN_EV_TIMER,  /* the timer fired */
	/*
	 * The first message of the device is applied, or zebra's start is over: the
	 * link is looked at.
	 */
	ZEBRA_ADMIN_EV_FOUND,
	ZEBRA_ADMIN_EV_LEFT,	/* it is no member of its bond any more: no hold is left */
	ZEBRA_ADMIN_EV_GONE,	/* the device left the kernel */
	ZEBRA_ADMIN_EV_READING, /* reading */
	ZEBRA_ADMIN_EV_DONE,	/* the write the step asked for: error */
};

struct zebra_admin_event {
	enum zebra_admin_event_type type;
	enum zebra_admin_reason reason;
	bool on;
	struct zebra_admin_reading reading;
	int error;
};

/* what is around the record when the event comes */
struct zebra_admin_env {
	bool device; /* it is in the kernel */
	/*
	 * Nobody knows yet whether a hold is wanted: zebra starts or ends, or the
	 * segment has no verdict. A link that is down is not set up.
	 */
	bool open_question;
	/*
	 * zebra starts or ends. An entry of a segment can name any link, and which ones do
	 * is known behind the start: one with the mark of a hold is not set up before. A
	 * link without it is not waited for.
	 */
	bool starts_or_ends;
};

/* some reason holds the link down */
extern bool zebra_admin_holds(const struct zebra_admin *adm);
/* without the reason the link would be down all the same, as far as the record knows */
extern bool zebra_admin_holds_beside(const struct zebra_admin *adm, enum zebra_admin_reason reason);

/* what ev and env at the time now ask for. adm->timer_at is when to come back */
extern enum zebra_admin_op zebra_admin_step(struct zebra_admin *adm,
					    const struct zebra_admin_event *ev,
					    const struct zebra_admin_env *env, int64_t now);

/*
 * The uplinks of the node, for ZEBRA_ADMIN_UPLINKS. The counts follow each word
 * of the configuration and each message at once. The verdict is made behind
 * them, by an event of its own: a commit names the uplinks one by one, and
 * halfway through it the only ones named can be those that are down.
 */
struct zebra_admin_uplinks {
	uint32_t configured;
	uint32_t good; /* of these: has a link */
	bool down;     /* the verdict: there are uplinks and none is good */
};

/* one of them, as it is counted */
struct zebra_admin_uplink {
	bool configured, good;
};

/* An uplink is now as in to. True: the verdict can have changed, judge it soon. */
extern bool zebra_admin_uplink_set(struct zebra_admin_uplinks *all, struct zebra_admin_uplink *one,
				   struct zebra_admin_uplink to);

/*
 * The verdict. True: it is another one, tell the ports. Before zebra has read all
 * links and its configuration there is none, a link that is not read looks down.
 */
extern bool zebra_admin_uplinks_judge(struct zebra_admin_uplinks *all, bool started);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_ADMIN_H */
