// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * When a client of redistribution is told that it has been given every route of a
 * registration, without I/O.
 *
 * A client that was there before zebra takes back at the end what it still has of
 * an earlier zebra and was not given again. A zebra that starts does not have all
 * routes yet: their owners connect to it again one by one, and with -K the routes
 * of an owner that does not come back stay for a time. So the ends are held until
 * both are over, counted from the start of zebra. That happens once: whoever
 * registers later is told at once.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_REDIST_ENDS_H
#define _ZEBRA_REDIST_ENDS_H

#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * How long behind the start of zebra the owners of routes have to connect again and
 * to add them, in seconds: twice what a client waits at most between two tries.
 */
#define ZEBRA_REDIST_OWNERS_SEC 10

/* All false: a zebra that starts. */
struct zebra_redist_hold {
	/* the routes that an earlier zebra left in the kernel are swept */
	bool swept;
	/* the time for the owners is over */
	bool owners;
};

enum zebra_redist_ends_event {
	/* a registration was given its routes */
	ZEBRA_REDIST_ENDS_GIVEN,
	ZEBRA_REDIST_ENDS_SWEPT,
	ZEBRA_REDIST_ENDS_OWNERS,
};

enum zebra_redist_ends_does {
	ZEBRA_REDIST_ENDS_NOTHING,
	/* the end of this registration waits with its client */
	ZEBRA_REDIST_ENDS_KEEP,
	ZEBRA_REDIST_ENDS_SEND,
	/* every end that waits goes out */
	ZEBRA_REDIST_ENDS_RELEASE,
};

extern enum zebra_redist_ends_does zebra_redist_ends_step(struct zebra_redist_hold *hold,
							  enum zebra_redist_ends_event event);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_REDIST_ENDS_H */
