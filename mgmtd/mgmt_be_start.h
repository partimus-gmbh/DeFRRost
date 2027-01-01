// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * How far a backend got with its first configuration, and how its last
 * connection ended: what mgmtd says of a backend that is down. All of it is
 * what mgmtd saw over its own connections, a daemon that ends before it
 * connects leaves nothing here. The decision alone, without I/O
 * (tests/mgmtd/test_mgmt_be_start.c): times, names and the texts of the
 * reasons are the caller's (mgmtd/mgmt_be_adapter.c).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_MGMTD_BE_START_H_
#define _FRR_MGMTD_BE_START_H_

#include <stdbool.h>

/* How far the connection of the backend is */
enum mgmt_be_start_step {
	MGMT_BE_STEP_DOWN,	 /* there is none */
	MGMT_BE_STEP_WAITING,	 /* subscribed, its first configuration is not sent yet */
	MGMT_BE_STEP_VALIDATING, /* sent, the backend has not accepted it yet */
	MGMT_BE_STEP_APPLYING,	 /* accepted, the backend applies it */
	MGMT_BE_STEP_CONFIGURED, /* it has its configuration */
	MGMT_BE_STEP_COUNT,
};

enum mgmt_be_start_event {
	MGMT_BE_START_CONNECTED,  /* the backend subscribed on a new connection */
	MGMT_BE_START_SENT,	  /* mgmtd sends its first configuration */
	MGMT_BE_START_ACCEPTED,	  /* it validated it, mgmtd asks for the apply */
	MGMT_BE_START_REFUSED,	  /* it refused it (text) */
	MGMT_BE_START_TROUBLE,	  /* it applied it, but not all of it (text) */
	MGMT_BE_START_LATE,	  /* it did not answer in time */
	MGMT_BE_START_CONFIGURED, /* it has its configuration, also when that is empty */
	MGMT_BE_START_DROPPED,	  /* mgmtd closes the connection for what it did (text) */
	MGMT_BE_START_GONE,	  /* the connection is closed, whoever closed it */
	MGMT_BE_START_EVENT_COUNT,
};

/* How a connection ended */
enum mgmt_be_end {
	MGMT_BE_END_NONE, /* nothing to say: none ended, or the backend has its configuration */
	MGMT_BE_END_RAN,  /* it had its configuration */
	MGMT_BE_END_RAN_PARTLY,	     /* it had it, but could not apply all of it (text) */
	MGMT_BE_END_REFUSED,	     /* it refused its configuration (text) */
	MGMT_BE_END_LATE_VALIDATING, /* it did not validate it in time */
	MGMT_BE_END_LATE_APPLYING,   /* it did not apply it in time */
	MGMT_BE_END_LEFT_WAITING,    /* it was closed before mgmtd sent its configuration */
	MGMT_BE_END_LEFT_VALIDATING, /* it was closed before the backend accepted it */
	MGMT_BE_END_LEFT_APPLYING,   /* it was closed while the backend applied it */
	MGMT_BE_END_DROPPED,	     /* mgmtd closed it (text) */
	MGMT_BE_END_COUNT,
};

/* Zeroed: a backend that never connected */
struct mgmt_be_start {
	enum mgmt_be_start_step step;
	/* why the connection of step ends, the first reason counts */
	enum mgmt_be_end cause;
	/* the backend could not apply all of the configuration of step */
	bool partly;
	/*
	 * The last end, until the backend has its configuration. A connection
	 * closed before mgmtd sent the configuration leaves the failed start
	 * before it in place.
	 */
	enum mgmt_be_end last;
};

/*
 * event happens to the backend. Returns true when the text of the event is
 * the reason of the connection from here on, and for GONE when the end of
 * the connection is the last end from here on, with the reason it has.
 */
extern bool mgmt_be_start_step(struct mgmt_be_start *start, enum mgmt_be_start_event event);

/* Whether the end has a text of its own beside mgmt_be_end_text() */
extern bool mgmt_be_end_has_reason(enum mgmt_be_end end);

/* The end as a word for JSON, and in words, both of the backend */
extern const char *mgmt_be_end_name(enum mgmt_be_end end);
extern const char *mgmt_be_end_text(enum mgmt_be_end end);

#endif /* _FRR_MGMTD_BE_START_H_ */
