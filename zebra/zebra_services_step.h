// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What this node is to be for the MAC of a set with a standby, and the steps
 * to it, without I/O.
 *
 * Three kernel objects make the delivery of such a MAC in a bridge domain: the
 * set's addresses on the device that has the MAC, the bridge's own entry of the
 * MAC, which draws the frames, and the drop filter on the SVI, which stops
 * them. The goal says how the three are to stand. The way there is one word for
 * each object, asked in an order that belongs to the goal, where a word can
 * depend on what the kernel has confirmed of the objects before it.
 *
 * Who owns an object, what is on its way to the kernel and what was wanted
 * before is not known here. The code that drives the object knows it
 * (zebra_services.c), and says only whether the kernel is confirmed to hold
 * what the word asks for.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_SERVICES_STEP_H
#define _ZEBRA_SERVICES_STEP_H

#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ---- the goal ---- */

/* What the election says of this node, in the order of who wins between two parts with one MAC */
enum zsvc_vrrp_state {
	ZSVC_VRRP_INITIALIZE,
	ZSVC_VRRP_BACKUP,
	ZSVC_VRRP_MASTER,
};

enum zsvc_goal {
	/* no frame to the MAC is routed here: it goes to the node that serves */
	ZSVC_GOAL_CLOSED,
	/* the gateway itself, with its addresses */
	ZSVC_GOAL_SERVING,
	/* a backup that routes what is sent to the MAC, without the addresses */
	ZSVC_GOAL_FORWARDING,
};

/* Whether the kernel's reverse path filter lets a packet in on a device without an address */
enum zsvc_rpf {
	ZSVC_RPF_PASSES,
	ZSVC_RPF_DROPS,
	/* nothing is known to drop, and something could not be read */
	ZSVC_RPF_UNKNOWN,
};

/* Why a node is closed that does not serve, in the order they are looked at */
enum zsvc_why {
	ZSVC_WHY_NOTHING,
	/* it is not asked to forward, or nobody says that it is a backup */
	ZSVC_WHY_NO_BACKUP,
	/* the filter can only be named once the filters of the SVI are read */
	ZSVC_WHY_HANDLE,
	/* the device is down by the operator, or in another VRF than the SVI */
	ZSVC_WHY_DEVICE,
	/* another bridge domain has the MAC on the same SVI, or bridge and VLAN */
	ZSVC_WHY_NOT_ALONE,
	ZSVC_WHY_RPF,
	ZSVC_WHY_RPF_UNKNOWN,
	/* another drop filter may stop the frames, or the filters are not read yet */
	ZSVC_WHY_OTHER_FILTER,
};

struct zsvc_goal_facts {
	/* of the one election that decides the MAC */
	enum zsvc_vrrp_state role;
	bool standby_forwarding;
	/* the MAC is a part's: a device that only carries advertisements has no steps */
	bool routes;
	/* it is up by the operator and in the SVI's VRF */
	bool device;
	/* the filter can be named */
	bool handle;
	/* no other bridge domain draws the frames of the same place */
	bool alone;
	/* the MAC has IPv4 addresses */
	bool ipv4;
	enum zsvc_rpf rpf;
	bool other_filter;
};

extern enum zsvc_goal zsvc_goal(const struct zsvc_goal_facts *facts, enum zsvc_why *why);

/* ---- the steps ---- */

enum zsvc_obj {
	ZSVC_OBJ_ADDR,
	ZSVC_OBJ_ENTRY,
	ZSVC_OBJ_FILTER,
	ZSVC_OBJS,
};

/* What a pass over the objects knows */
struct zsvc_known {
	/* the object was asked in this pass, and is confirmed to be so */
	bool done[ZSVC_OBJS];

	/* The rest is read before the first is asked, and only where standby-forwarding is set */

	/* the kernel refused the put of the entry that is asked for */
	bool entry_refused;
	/* the last removal of the filter has failed, and it is not known to be out */
	bool filter_stays;
	/* the last add of the filter has failed, or the removal of what is in its place */
	bool filter_refused;
};

enum zsvc_word {
	/* a step before has no answer: as it was asked last, and nothing new is sent */
	ZSVC_WORD_WAIT = -1,
	ZSVC_WORD_OUT = 0,
	ZSVC_WORD_IN = 1,
};

/* The object that is asked as number i */
extern enum zsvc_obj zsvc_step_order(enum zsvc_goal goal, unsigned int i);
extern enum zsvc_word zsvc_step_word(enum zsvc_goal goal, enum zsvc_obj obj,
				     const struct zsvc_known *known);
/*
 * Behind the last object: whether the delivery has come to its own filter, so that
 * one from before, in front of it, may go
 */
extern bool zsvc_step_filter_due(enum zsvc_goal goal, const struct zsvc_known *known);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_SERVICES_STEP_H */
