// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Who holds the name of a pseudowire: a static pseudowire of the
 * configuration or a client's (LDP). One holder per name. The configured
 * static pseudowire of a name is kept while a client holds the name, and
 * takes the name when the client lets it go. A client never takes a name
 * that is held, and the configuration never takes it from a client.
 *
 * The decision is a function without I/O (zebra_pw_name.c), zebra_pw.c
 * carries it out.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_PW_NAME_H_
#define _ZEBRA_PW_NAME_H_

#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/* who holds a name */
enum pw_name_holder {
	PW_NAME_FREE,
	PW_NAME_STATIC,
	PW_NAME_CLIENT,
};

/* what happens to a name */
enum pw_name_event {
	/* the configuration sets or changes the static pseudowire */
	PW_NAME_STATIC_SET,
	/* the configuration removes the static pseudowire */
	PW_NAME_STATIC_UNSET,
	/* a client asks for a pseudowire of the name */
	PW_NAME_CLIENT_ADD,
	/* the client that holds the name lets it go */
	PW_NAME_CLIENT_GONE,
};

/* what zebra does for an event */
enum pw_name_action {
	PW_NAME_NONE,
	/* make the static pseudowire with the configuration's settings */
	PW_NAME_STATIC_TAKE,
	/* give the static pseudowire that holds the name the settings */
	PW_NAME_STATIC_CHANGE,
	/* keep the settings, a client holds the name */
	PW_NAME_STATIC_WAIT,
	/* remove the static pseudowire */
	PW_NAME_STATIC_DROP,
	/* make the client's pseudowire */
	PW_NAME_CLIENT_TAKE,
	/* refuse the client, the name is held */
	PW_NAME_CLIENT_REFUSE,
	/* remove the client's pseudowire */
	PW_NAME_CLIENT_DROP,
	/* remove the client's pseudowire, then make the static one */
	PW_NAME_CLIENT_DROP_STATIC_TAKE,
};

/*
 * The action for event on a name held by holder. configured: the
 * configuration holds a static pseudowire of the name, after the event for
 * PW_NAME_STATIC_SET and PW_NAME_STATIC_UNSET. stopping: zebra shuts down,
 * nothing new is made.
 */
extern enum pw_name_action pw_name_next(enum pw_name_holder holder, bool configured,
					enum pw_name_event event, bool stopping);

/* The holder of the name after action, from holder before it. */
extern enum pw_name_holder pw_name_holder_after(enum pw_name_holder holder,
						enum pw_name_action action);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_PW_NAME_H_ */
