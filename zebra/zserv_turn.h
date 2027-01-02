// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What zebra takes from a client in one turn, without I/O.
 *
 * The messages of one client are taken in the order they came, without an
 * exception. A message whose handler puts something into the meta queue needs
 * room there: a client that has to wait for it stands in line, and only the
 * first in line is served. A message that queues nothing waits neither for room
 * nor for other clients, only for the messages of its own client before it.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_ZSERV_TURN_H
#define _ZEBRA_ZSERV_TURN_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* the next message of the client */
enum zserv_turn_msg {
	ZSERV_TURN_MSG_NONE = 0,
	/* its handler can put something into the meta queue */
	ZSERV_TURN_MSG_QUEUES,
	/* its handler never does */
	ZSERV_TURN_MSG_DIRECT,
};

enum zserv_turn_step {
	/* take the message and ask again */
	ZSERV_TURN_TAKE = 0,
	/* the turn ends, nothing is left */
	ZSERV_TURN_DONE,
	/* the turn ends, the client stands in line for room, at its end if it took a message */
	ZSERV_TURN_LINE,
	/* the turn ends, the next one comes behind the events that are due */
	ZSERV_TURN_AGAIN,
};

struct zserv_turn {
	/* how many messages that queue something can still be taken */
	uint32_t room;
	/* how many messages of either kind can still be taken */
	uint32_t bound;
	/* another client stands in line before this one */
	bool behind;
};

/* What to do with next, the first message not taken yet. A message taken is counted in turn. */
enum zserv_turn_step zserv_turn_step(struct zserv_turn *turn, enum zserv_turn_msg next);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_ZSERV_TURN_H */
