// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * When the keys of a key chain sign and verify: a key's send and accept
 * state at a time, the key a protocol takes, and the time of the next
 * change, as functions of the chain and the time. Without I/O: the caller
 * reads the clock.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_KEYCHAIN_TIME_H
#define _FRR_KEYCHAIN_TIME_H

#include "keychain.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Whether the span holds at now: its start (0: none, it has always
 * started) and its end (-1: none, it never ends) are both seconds of the
 * span.
 */
extern bool key_range_holds(const struct key_range *range, time_t now);

/*
 * The first second after now at which key_range_holds() changes for the
 * span, 0 when it never changes again.
 */
extern time_t key_range_next_change(const struct key_range *range, time_t now);

/*
 * The key that signs at now: the first of the chain, by id, whose send
 * span holds and that usable takes (NULL: any key). NULL if none.
 */
extern struct key *keychain_send_key_at(const struct keychain *keychain, time_t now,
					bool (*usable)(const struct key *key));

/*
 * The key that verifies a packet of key id at now: the key of that id
 * when exact, else the first of the chain with an id at or above it,
 * whose accept span holds. NULL if none.
 */
extern struct key *keychain_accept_key_at(const struct keychain *keychain, uint32_t id, bool exact,
					  time_t now);

/*
 * The first second after now at which the send state (send true) or the
 * accept state of a key of the chain changes, 0 when none changes again.
 */
extern time_t keychain_next_change(const struct keychain *keychain, bool send, time_t now);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_KEYCHAIN_TIME_H */
