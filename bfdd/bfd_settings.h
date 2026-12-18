// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The settings of a BFD session from its layers, and who gives a session
 * its own layer. Pure, no I/O.
 *
 * A layer holds the settings one source sets: a session's configuration,
 * a client's registration or a profile. A setting a layer does not set is
 * unset there, also when another layer would give it the value of the
 * default: unset and set to the default are two states.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_BFD_SETTINGS_H_
#define _FRR_BFD_SETTINGS_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* The kind of a session: which settings apply to it. */
enum bfd_kind {
	BFD_KIND_SINGLE_HOP,
	BFD_KIND_MULTI_HOP,
	BFD_KIND_SBFD_INIT,
	BFD_KIND_SBFD_ECHO,
	BFD_KIND_SBFD_INIT_MULTI_HOP,
	BFD_KIND_SBFD_ECHO_MULTI_HOP,
	BFD_KIND_COUNT,
};

/* The settings, each one bit of a layer's set. */
enum bfd_setting {
	BFD_SET_ADMIN_DOWN,
	BFD_SET_LOG_CHANGES,
	BFD_SET_DETECT_MULT,
	BFD_SET_MIN_TX,
	BFD_SET_MIN_RX,
	BFD_SET_PASSIVE,
	BFD_SET_DEMAND,
	BFD_SET_ECHO,
	BFD_SET_ECHO_TX,
	BFD_SET_ECHO_RX,
	BFD_SET_MIN_TTL,
	/* the key chain and meticulous, one unit */
	BFD_SET_AUTH,
	BFD_SET_COUNT,
};

#define BFD_SET_BIT(s) (1u << (s))

struct bfd_layer {
	/* BFD_SET_BIT() of each setting the layer sets */
	uint32_t set;
	bool admin_down;
	bool log_changes;
	uint8_t detect_mult;
	/* intervals in microseconds */
	uint32_t min_tx;
	uint32_t min_rx;
	bool passive;
	bool demand;
	bool echo;
	uint32_t echo_tx;
	uint32_t echo_rx;
	uint8_t min_ttl;
	/*
	 * BFD_SET_AUTH: the key chain is set, meticulous belongs to it. The
	 * name is whole and held once per name (bfd_key_chain_name()): equal
	 * names are equal pointers, so a layer compares by its bytes.
	 */
	const char *key_chain;
	bool meticulous;
};

/* The settings a session runs with: every setting has a value. */
struct bfd_settings {
	/* BFD_SET_BIT() of each setting that applies to the session's kind */
	uint32_t applies;
	bool admin_down;
	bool log_changes;
	uint8_t detect_mult;
	uint32_t min_tx;
	uint32_t min_rx;
	bool passive;
	bool demand;
	bool echo;
	uint32_t echo_tx;
	uint32_t echo_rx;
	uint8_t min_ttl;
	/* a layer's key chain, "" for no authentication */
	const char *key_chain;
	bool meticulous;
};

/* The values of a setting no layer sets. */
#define BFD_SETTINGS_DETECT_MULT 3
#define BFD_SETTINGS_MIN_TX	 (300 * 1000)
#define BFD_SETTINGS_MIN_RX	 (300 * 1000)
#define BFD_SETTINGS_ECHO_TX	 (50 * 1000)
#define BFD_SETTINGS_ECHO_RX	 (50 * 1000)
#define BFD_SETTINGS_MIN_TTL	 254

/* The settings that apply to a kind of session. */
extern uint32_t bfd_settings_applying(enum bfd_kind kind);

/*
 * The settings of a session of kind from its own layer and the layer of its
 * profile (NULL without one, or when the profile it names does not exist).
 * Each setting that applies to the kind takes the value of the nearest
 * layer that sets it, the session's first, else the default. The key chain
 * and meticulous are one unit: both come from the nearest layer that sets
 * the key chain, meticulous is false where that layer does not set it. A
 * setting that does not apply to the kind has its default, whatever the
 * layers set.
 */
extern void bfd_settings_resolve(enum bfd_kind kind, const struct bfd_layer *session,
				 const struct bfd_layer *profile, struct bfd_settings *out);

/*
 * Who gives a session its own layer and the name of its profile.
 *
 * The facts: the configured entry of the session, if any, and the
 * registrations of the clients (daemons) that hold it, each with the layer
 * of what it sent and the profile it names. They are in no order: the
 * answer depends on them alone, not on the order they came in.
 *
 * - An entry: its layer and its profile, none where it names none. What
 *   the clients send and the profiles they name do not reach it.
 * - No entry, one client: that client's layer and profile.
 * - No entry, several clients: each client asks for a value of each
 *   setting, what bfd_settings_resolve() gives for its layer and its own
 *   profile's (its value, else its profile's, else the default). The
 *   session's layer sets each ordered setting that applies to the kind to
 *   the most demanding value any client asks for:
 *     detect-multiplier, transmit, receive, echo transmit and echo receive
 *     interval: the smallest;
 *     minimum-ttl: the largest;
 *     passive: only where every client asks for it (active beats passive);
 *     log of session changes: where any client asks for it.
 *   The other settings (admin-down, demand, echo on or off, and the key
 *   chain with meticulous) are not ordered: the layer leaves them unset,
 *   they come from the clients' profile below, else the default.
 * The clients' profile: of the profile names the clients give, the first
 * in byte order, none where no client names one.
 * The control plane independent bit: set where any client asks for it,
 * whoever gives the layer. An entry does not set or clear it.
 */
struct bfd_client_reg {
	/* the client, unique among the registrations of one session */
	uint64_t id;
	struct bfd_layer layer;
	/* it asks for the control plane independent bit (RFC 5880 section 4.1) */
	bool cbit;
	/* empty: none */
	const char *profile;
	/*
	 * the layer of the profile it names: sets nothing where it names none
	 * or no profile of that name exists
	 */
	struct bfd_layer profile_layer;
};

enum bfd_owner_source {
	BFD_OWNER_NONE,
	BFD_OWNER_ENTRY,
	BFD_OWNER_CLIENT,
	BFD_OWNER_CLIENTS,
};

struct bfd_owner {
	enum bfd_owner_source source;
	/* NULL: no layer of its own */
	const struct bfd_layer *layer;
	/* NULL: no profile */
	const char *profile;
	/* BFD_OWNER_CLIENTS: the layer, the most demanding of the clients' values */
	struct bfd_layer clients;
	/* the session sends the control plane independent bit */
	bool cbit;
};

/*
 * kind is the session's. entry is NULL without a configured entry,
 * entry_profile NULL or empty where the entry names none. The answer points
 * into the arguments, or at out->clients.
 */
extern void bfd_owner_resolve(enum bfd_kind kind, const struct bfd_layer *entry,
			      const char *entry_profile, const struct bfd_client_reg *clients,
			      size_t nclients, struct bfd_owner *out);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_BFD_SETTINGS_H_ */
