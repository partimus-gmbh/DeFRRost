// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What zebra takes from a client in one turn, without I/O.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/zserv_turn.h"

enum zserv_turn_step zserv_turn_step(struct zserv_turn *turn, enum zserv_turn_msg next)
{
	switch (next) {
	case ZSERV_TURN_MSG_NONE:
		return ZSERV_TURN_DONE;
	case ZSERV_TURN_MSG_QUEUES:
		/* also at the bound: the others in line come before its next turn */
		if (turn->behind || !turn->room || !turn->bound)
			return ZSERV_TURN_LINE;
		turn->room--;
		break;
	case ZSERV_TURN_MSG_DIRECT:
		if (!turn->bound)
			return ZSERV_TURN_AGAIN;
		break;
	}
	turn->bound--;
	return ZSERV_TURN_TAKE;
}
