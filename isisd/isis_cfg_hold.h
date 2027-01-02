// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * When isisd generates its LSPs: not while its configuration comes in.
 *
 * Two things hold the generation of LSPs back:
 * - a load of configuration on a vty, from its begin to its end or its
 *   abandon (the load markers, cmd_init_config_callbacks() in
 *   lib/command.h);
 * - the first configuration of a connection to mgmtd: from isisd's start,
 *   and from the start of every connection, to the end of that
 *   configuration (mgmtd's CFG_INIT_DONE, the client's config_init_done).
 *   A connection that closes before keeps it awaited: the next connection
 *   brings it.
 *
 * Loads are counted: the end of one leaves another's in place. Both
 * reasons together make one hold.
 *
 * A generation asked for while held, a first one or a regeneration, is
 * remembered, and the LSPs of every area are generated once when the hold
 * ends. A generation nobody asked for during the hold is not made: a first
 * configuration that changes nothing (mgmtd restarted with the same tree)
 * generates nothing. A bound ends the hold ISIS_CFG_HOLD_BOUND seconds
 * after it began, whatever reasons begin in it (a reconnect, a load): a
 * first configuration that never comes (isisd started without mgmtd,
 * refused every time) does not hold the LSPs back for ever. The reasons
 * still there stay counted, the next reason to begin starts a new hold.
 *
 * isis_cfg_hold_step() is the decision: no I/O, no global state. Its caller
 * acts as the returned bits say.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_ISIS_CFG_HOLD_H_
#define _FRR_ISIS_CFG_HOLD_H_

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* The longest a hold lasts, in seconds. */
#define ISIS_CFG_HOLD_BOUND 600

struct isis_cfg_hold {
	/* the first configuration from mgmtd is awaited */
	bool first;
	/* the loads on vtys that began and did not end */
	uint16_t loads;
	/* the bound ended the hold: the reasons above hold nothing */
	bool expired;
	/* a generation was asked for while held */
	bool wanted;
};

enum isis_cfg_hold_event {
	/* isisd starts and awaits its first configuration from mgmtd */
	ISIS_CFG_HOLD_START,
	/* a connection to mgmtd opened: its first configuration follows */
	ISIS_CFG_HOLD_CONNECTED,
	/* the connection to mgmtd closed */
	ISIS_CFG_HOLD_LOST,
	/* the first configuration of the connection is applied */
	ISIS_CFG_HOLD_FIRST_DONE,
	/* a load on a vty began */
	ISIS_CFG_HOLD_LOAD_BEGIN,
	/* the load ended or was abandoned */
	ISIS_CFG_HOLD_LOAD_END,
	/* the generation of an area's LSP is asked for */
	ISIS_CFG_HOLD_GENERATE,
	/* the bound ran out */
	ISIS_CFG_HOLD_BOUND_EXPIRED,
	ISIS_CFG_HOLD_EVENT_COUNT,
};

/* What the caller does after a step: none, one or several. */
/* start the bound again, ISIS_CFG_HOLD_BOUND seconds from now */
#define ISIS_CFG_HOLD_ARM_BOUND 0x01
/* stop the bound */
#define ISIS_CFG_HOLD_CANCEL_BOUND 0x02
/* generate the LSPs of every area now: the hold ended and one was asked for */
#define ISIS_CFG_HOLD_GENERATE_ALL 0x04
/* the generation asked for goes ahead now (ISIS_CFG_HOLD_GENERATE) */
#define ISIS_CFG_HOLD_GO 0x08

/*
 * The hold after event, and what the caller does. hold is updated in
 * place. The begin of a hold starts the bound, its end stops it.
 */
uint8_t isis_cfg_hold_step(struct isis_cfg_hold *hold, enum isis_cfg_hold_event event);

/* Whether the generation of LSPs is held back now. */
static inline bool isis_cfg_held(const struct isis_cfg_hold *hold)
{
	return (hold->first || hold->loads) && !hold->expired;
}

#ifdef __cplusplus
}
#endif

#endif /* _FRR_ISIS_CFG_HOLD_H_ */
