// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Who holds a BFD session: the configuration (one session entry of
 * frr-bfd) and the clients that registered it over zebra.
 *
 * A commit of the configuration acquires nothing before its apply: the
 * prepare of a created entry only checks it, the apply looks the session up
 * at that moment and takes it or makes it, and an abort has nothing to give
 * back. So a client that registers the same peer between the prepare and
 * the apply is found by the apply, and a prepare that is aborted (another
 * backend refused the commit, the commit was only validated) leaves no mark
 * on a session. The destroys of a commit apply before its creates, so a
 * destroyed entry has given its session back when a created entry that
 * matches the same session looks it up.
 *
 * bfd_hold_step() is the decision: no I/O, no global state. Its caller acts
 * on the session as the returned action says.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_BFD_HOLD_H_
#define _FRR_BFD_HOLD_H_

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* The holders of the session of one key: no session when both are none. */
struct bfd_hold {
	bool config;	  /* a configured entry holds it */
	uint64_t clients; /* the registrations of clients that hold it */
};

enum bfd_hold_event {
	BFD_HOLD_CREATE_PREPARE,
	BFD_HOLD_CREATE_APPLY,
	BFD_HOLD_CREATE_ABORT,
	BFD_HOLD_DESTROY_PREPARE,
	BFD_HOLD_DESTROY_APPLY,
	BFD_HOLD_DESTROY_ABORT,
	BFD_HOLD_CLIENT_REGISTER,
	BFD_HOLD_CLIENT_END,
	BFD_HOLD_SHUTDOWN,
	BFD_HOLD_EVENT_COUNT,
};

/* Why a configured entry holds no session. */
enum bfd_no_session {
	/* it holds one, or no other reason is known (logged) */
	BFD_NO_SESSION_NONE,
	/*
	 * another entry holds the session it would use: one a client asked
	 * for without an interface or a source address matches both
	 */
	BFD_NO_SESSION_ANOTHER_ENTRY,
};

enum bfd_hold_action {
	BFD_HOLD_NOTHING,
	/* a new session, held by the entry (create) or the client (register) */
	BFD_HOLD_MAKE,
	/* the entry takes the clients' session: configured, one more reference */
	BFD_HOLD_TAKE,
	/* one more client of an existing session */
	BFD_HOLD_ADD_CLIENT,
	/* the entry gives the session back to its clients (unconfigure) */
	BFD_HOLD_RELEASE,
	/* one client less, others or the entry still hold it */
	BFD_HOLD_DROP_CLIENT,
	/* the last holder went: the session is freed */
	BFD_HOLD_FREE,
	/*
	 * A second entry for a session an entry holds already. Validation
	 * refuses two entries that match one session, so it does not happen:
	 * the caller logs it, the second entry holds no session, the state is
	 * unchanged.
	 */
	BFD_HOLD_CONFLICT,
	/* the event does not fit the state (an end without a holder) */
	BFD_HOLD_UNEXPECTED,
};

/*
 * The holders of a session after event, and what the caller does to the
 * session. hold is updated in place.
 */
enum bfd_hold_action bfd_hold_step(struct bfd_hold *hold, enum bfd_hold_event event);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_BFD_HOLD_H_ */
