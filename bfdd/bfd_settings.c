// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The settings of a BFD session from its own layer and its profile's.
 * Pure, no I/O.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <string.h>

#include "bfd_settings.h"

#define BIT(s) BFD_SET_BIT(s)

/*
 * The settings of every kind. S-BFD as the packet code does it: no
 * authentication, an initiator asks for no control packets (Required Min
 * RX Interval 0, RFC 7880 section 7.3.2), an echo session does not check
 * the TTL of what comes back.
 */
#define SBFD                                                                                      \
	(BIT(BFD_SET_ADMIN_DOWN) | BIT(BFD_SET_LOG_CHANGES) | BIT(BFD_SET_DETECT_MULT) |          \
	 BIT(BFD_SET_MIN_TX))
#define COMMON	       (SBFD | BIT(BFD_SET_MIN_RX) | BIT(BFD_SET_AUTH))
#define ECHO_INTERVALS (BIT(BFD_SET_ECHO_TX) | BIT(BFD_SET_ECHO_RX))

uint32_t bfd_settings_applying(enum bfd_kind kind)
{
	switch (kind) {
	case BFD_KIND_SINGLE_HOP:
		return COMMON | BIT(BFD_SET_PASSIVE) | BIT(BFD_SET_DEMAND) | BIT(BFD_SET_ECHO) |
		       ECHO_INTERVALS;
	case BFD_KIND_MULTI_HOP:
		return COMMON | BIT(BFD_SET_PASSIVE) | BIT(BFD_SET_DEMAND) | BIT(BFD_SET_MIN_TTL);
	case BFD_KIND_SBFD_INIT:
		return SBFD;
	case BFD_KIND_SBFD_ECHO:
	case BFD_KIND_SBFD_ECHO_MULTI_HOP:
		return SBFD | BIT(BFD_SET_MIN_RX) | ECHO_INTERVALS;
	case BFD_KIND_SBFD_INIT_MULTI_HOP:
		return SBFD | BIT(BFD_SET_MIN_TTL);
	case BFD_KIND_COUNT:
		break;
	}
	return 0;
}

/* The nearest of the two layers that sets s and applies, NULL for the default. */
static const struct bfd_layer *source_of(enum bfd_setting s, uint32_t applies,
					 const struct bfd_layer *session,
					 const struct bfd_layer *profile)
{
	if (!(applies & BIT(s)))
		return NULL;
	if (session && (session->set & BIT(s)))
		return session;
	if (profile && (profile->set & BIT(s)))
		return profile;
	return NULL;
}

void bfd_settings_resolve(enum bfd_kind kind, const struct bfd_layer *session,
			  const struct bfd_layer *profile, struct bfd_settings *out)
{
	uint32_t applies = bfd_settings_applying(kind);
	const struct bfd_layer *from;

	memset(out, 0, sizeof(*out));
	out->applies = applies;
	out->detect_mult = BFD_SETTINGS_DETECT_MULT;
	out->min_tx = BFD_SETTINGS_MIN_TX;
	out->min_rx = BFD_SETTINGS_MIN_RX;
	out->echo_tx = BFD_SETTINGS_ECHO_TX;
	out->echo_rx = BFD_SETTINGS_ECHO_RX;
	out->min_ttl = BFD_SETTINGS_MIN_TTL;
	out->key_chain = "";

	from = source_of(BFD_SET_ADMIN_DOWN, applies, session, profile);
	if (from)
		out->admin_down = from->admin_down;
	from = source_of(BFD_SET_LOG_CHANGES, applies, session, profile);
	if (from)
		out->log_changes = from->log_changes;
	from = source_of(BFD_SET_DETECT_MULT, applies, session, profile);
	if (from)
		out->detect_mult = from->detect_mult;
	from = source_of(BFD_SET_MIN_TX, applies, session, profile);
	if (from)
		out->min_tx = from->min_tx;
	from = source_of(BFD_SET_MIN_RX, applies, session, profile);
	if (from)
		out->min_rx = from->min_rx;
	from = source_of(BFD_SET_PASSIVE, applies, session, profile);
	if (from)
		out->passive = from->passive;
	from = source_of(BFD_SET_DEMAND, applies, session, profile);
	if (from)
		out->demand = from->demand;
	from = source_of(BFD_SET_ECHO, applies, session, profile);
	if (from)
		out->echo = from->echo;
	from = source_of(BFD_SET_ECHO_TX, applies, session, profile);
	if (from)
		out->echo_tx = from->echo_tx;
	from = source_of(BFD_SET_ECHO_RX, applies, session, profile);
	if (from)
		out->echo_rx = from->echo_rx;
	from = source_of(BFD_SET_MIN_TTL, applies, session, profile);
	if (from)
		out->min_ttl = from->min_ttl;
	from = source_of(BFD_SET_AUTH, applies, session, profile);
	if (from) {
		out->key_chain = from->key_chain ? from->key_chain : "";
		out->meticulous = from->meticulous;
	}
}
