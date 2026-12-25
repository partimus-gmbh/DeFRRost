// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The settings of a BFD session from its own layer and its profile's
 * (bfd_settings_resolve()), the whole space:
 *
 * - every kind of session (single hop, multi hop, S-BFD initiator and echo,
 *   each S-BFD kind single and multi hop);
 * - every setting but authentication, on the session's layer unset, set
 *   to the default, set to another value, and on the profile's layer
 *   absent (no profile), unset, set to the default, set to a third value:
 *   twelve cells, each against three backgrounds (every other setting
 *   unset everywhere, set on the session, set on the profile), so that
 *   one setting never moves another;
 * - authentication as one unit: each layer without it, with a key chain,
 *   with a key chain and meticulous, with meticulous alone (which is no
 *   authentication), the profile's absent too;
 * - a setting that does not apply to a kind keeps its default whatever
 *   the layers set.
 *
 * The expected value of a cell is the table, not a second resolver: set on
 * the session, the session's value (the default included); unset there and
 * set on the profile, the profile's; else the default.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "printfrr.h"

#include "bfdd/bfd_settings.h"

static const char *const kind_names[BFD_KIND_COUNT] = {
	[BFD_KIND_SINGLE_HOP] = "single-hop",
	[BFD_KIND_MULTI_HOP] = "multi-hop",
	[BFD_KIND_SBFD_INIT] = "sbfd-initiator",
	[BFD_KIND_SBFD_ECHO] = "sbfd-echo",
	[BFD_KIND_SBFD_INIT_MULTI_HOP] = "sbfd-initiator-multi-hop",
	[BFD_KIND_SBFD_ECHO_MULTI_HOP] = "sbfd-echo-multi-hop",
};

static const char *const setting_names[BFD_SET_COUNT] = {
	[BFD_SET_ADMIN_DOWN] = "admin-state",
	[BFD_SET_LOG_CHANGES] = "log-session-changes",
	[BFD_SET_DETECT_MULT] = "detect-multiplier",
	[BFD_SET_MIN_TX] = "transmit-interval",
	[BFD_SET_MIN_RX] = "receive-interval",
	[BFD_SET_PASSIVE] = "passive",
	[BFD_SET_DEMAND] = "demand-mode",
	[BFD_SET_ECHO] = "echo",
	[BFD_SET_ECHO_TX] = "echo-transmit-interval",
	[BFD_SET_ECHO_RX] = "echo-receive-interval",
	[BFD_SET_MIN_TTL] = "minimum-ttl",
	[BFD_SET_AUTH] = "authentication",
};

/*
 * What applies to each kind, written out (bfd_settings_applying() is
 * checked against it). S-BFD as the packet code does it: no
 * authentication of any S-BFD kind, an initiator sends Required Min RX
 * Interval 0 (RFC 7880 section 7.3.2), an echo session does not check the
 * TTL of what comes back.
 */
#define B(s)   BFD_SET_BIT(BFD_SET_##s)
#define SBFD   (B(ADMIN_DOWN) | B(LOG_CHANGES) | B(DETECT_MULT) | B(MIN_TX))
#define COMMON (SBFD | B(MIN_RX) | B(AUTH))
static const uint32_t applies[BFD_KIND_COUNT] = {
	[BFD_KIND_SINGLE_HOP] = COMMON | B(PASSIVE) | B(DEMAND) | B(ECHO) | B(ECHO_TX) | B(ECHO_RX),
	[BFD_KIND_MULTI_HOP] = COMMON | B(PASSIVE) | B(DEMAND) | B(MIN_TTL),
	[BFD_KIND_SBFD_INIT] = SBFD,
	[BFD_KIND_SBFD_ECHO] = SBFD | B(MIN_RX) | B(ECHO_TX) | B(ECHO_RX),
	[BFD_KIND_SBFD_INIT_MULTI_HOP] = SBFD | B(MIN_TTL),
	[BFD_KIND_SBFD_ECHO_MULTI_HOP] = SBFD | B(MIN_RX) | B(ECHO_TX) | B(ECHO_RX),
};

/* The values of the cells: the default, the session's other, the profile's other. */
enum value { DEFAULT, SESSION, PROFILE };

/* A setting's value as a number: v of which. */
static uint32_t value_of(enum bfd_setting s, enum value v)
{
	switch (s) {
	case BFD_SET_ADMIN_DOWN:
	case BFD_SET_LOG_CHANGES:
	case BFD_SET_PASSIVE:
	case BFD_SET_DEMAND:
	case BFD_SET_ECHO:
		/* a boolean has one other value: the session's and the profile's are true */
		return v != DEFAULT;
	case BFD_SET_DETECT_MULT:
		return v == DEFAULT ? BFD_SETTINGS_DETECT_MULT : v == SESSION ? 7 : 9;
	case BFD_SET_MIN_TX:
		return v == DEFAULT ? BFD_SETTINGS_MIN_TX : v == SESSION ? 100000 : 2000000;
	case BFD_SET_MIN_RX:
		return v == DEFAULT ? BFD_SETTINGS_MIN_RX : v == SESSION ? 150000 : 2500000;
	case BFD_SET_ECHO_TX:
		return v == DEFAULT ? BFD_SETTINGS_ECHO_TX : v == SESSION ? 20000 : 90000;
	case BFD_SET_ECHO_RX:
		return v == DEFAULT ? BFD_SETTINGS_ECHO_RX : v == SESSION ? 0 : 80000;
	case BFD_SET_MIN_TTL:
		return v == DEFAULT ? BFD_SETTINGS_MIN_TTL : v == SESSION ? 10 : 200;
	case BFD_SET_AUTH:
	case BFD_SET_COUNT:
		break;
	}
	return 0;
}

static void layer_set(struct bfd_layer *l, enum bfd_setting s, uint32_t value)
{
	l->set |= BFD_SET_BIT(s);
	switch (s) {
	case BFD_SET_ADMIN_DOWN:
		l->admin_down = value;
		break;
	case BFD_SET_LOG_CHANGES:
		l->log_changes = value;
		break;
	case BFD_SET_DETECT_MULT:
		l->detect_mult = value;
		break;
	case BFD_SET_MIN_TX:
		l->min_tx = value;
		break;
	case BFD_SET_MIN_RX:
		l->min_rx = value;
		break;
	case BFD_SET_PASSIVE:
		l->passive = value;
		break;
	case BFD_SET_DEMAND:
		l->demand = value;
		break;
	case BFD_SET_ECHO:
		l->echo = value;
		break;
	case BFD_SET_ECHO_TX:
		l->echo_tx = value;
		break;
	case BFD_SET_ECHO_RX:
		l->echo_rx = value;
		break;
	case BFD_SET_MIN_TTL:
		l->min_ttl = value;
		break;
	case BFD_SET_AUTH:
	case BFD_SET_COUNT:
		break;
	}
}

static uint32_t settings_get(const struct bfd_settings *o, enum bfd_setting s)
{
	switch (s) {
	case BFD_SET_ADMIN_DOWN:
		return o->admin_down;
	case BFD_SET_LOG_CHANGES:
		return o->log_changes;
	case BFD_SET_DETECT_MULT:
		return o->detect_mult;
	case BFD_SET_MIN_TX:
		return o->min_tx;
	case BFD_SET_MIN_RX:
		return o->min_rx;
	case BFD_SET_PASSIVE:
		return o->passive;
	case BFD_SET_DEMAND:
		return o->demand;
	case BFD_SET_ECHO:
		return o->echo;
	case BFD_SET_ECHO_TX:
		return o->echo_tx;
	case BFD_SET_ECHO_RX:
		return o->echo_rx;
	case BFD_SET_MIN_TTL:
		return o->min_ttl;
	case BFD_SET_AUTH:
	case BFD_SET_COUNT:
		break;
	}
	return 0;
}

/* The states of a cell: on the session, on the profile (ABSENT: no profile). */
enum state { UNSET, AT_DEFAULT, OTHER, ABSENT };
static const char *const state_names[] = { "unset", "set to the default", "set other", "absent" };

/* The table: the value of a setting that applies, from the two states. */
static enum value expected(enum state session, enum state profile)
{
	if (session == OTHER)
		return SESSION;
	if (session == AT_DEFAULT)
		return DEFAULT;
	if (profile == OTHER)
		return PROFILE;
	return DEFAULT;
}

/* The backgrounds: where every other setting is set (to its other value). */
enum background { NOWHERE, ON_SESSION, ON_PROFILE, BACKGROUNDS };
static const char *const background_names[] = { "others unset", "others set on the session",
						"others set on the profile" };

static int failures;

static void fill(struct bfd_layer *l, enum bfd_setting except, enum value v)
{
	enum bfd_setting o;

	for (o = 0; o < BFD_SET_AUTH; o++)
		if (o != except)
			layer_set(l, o, value_of(o, v));
}

/* One setting of one kind over all cells: the number of cells that failed. */
static int setting_cells(enum bfd_kind kind, enum bfd_setting s)
{
	int bad = 0;

	for (enum background bg = 0; bg < BACKGROUNDS; bg++)
		for (enum state ss = UNSET; ss <= OTHER; ss++)
			for (enum state ps = UNSET; ps <= ABSENT; ps++) {
				struct bfd_layer session = {}, profile = {};
				struct bfd_settings out;
				uint32_t want, got;
				enum bfd_setting o;

				if (bg == ON_SESSION)
					fill(&session, s, SESSION);
				if (bg == ON_PROFILE)
					fill(&profile, s, PROFILE);
				if (ss == AT_DEFAULT)
					layer_set(&session, s, value_of(s, DEFAULT));
				if (ss == OTHER)
					layer_set(&session, s, value_of(s, SESSION));
				if (ps == AT_DEFAULT)
					layer_set(&profile, s, value_of(s, DEFAULT));
				if (ps == OTHER)
					layer_set(&profile, s, value_of(s, PROFILE));

				bfd_settings_resolve(kind, &session,
						     ps == ABSENT ? NULL : &profile, &out);
				want = (applies[kind] & BFD_SET_BIT(s))
					       ? value_of(s, expected(ss, ps))
					       : value_of(s, DEFAULT);
				got = settings_get(&out, s);
				if (got != want) {
					printf("%s %s, %s: session %s, profile %s: got %u, want %u\n",
					       kind_names[kind], setting_names[s],
					       background_names[bg], state_names[ss],
					       state_names[ps], got, want);
					bad++;
				}
				/* the background stays as the table says */
				for (o = 0; o < BFD_SET_AUTH; o++) {
					enum value v = DEFAULT;

					if (o == s || !(applies[kind] & BFD_SET_BIT(o)))
						continue;
					if (bg == ON_SESSION)
						v = SESSION;
					if (bg == ON_PROFILE && ps != ABSENT)
						v = PROFILE;
					if (settings_get(&out, o) != value_of(o, v)) {
						printf("%s %s, %s: session %s, profile %s: %s moved to %u\n",
						       kind_names[kind], setting_names[s],
						       background_names[bg], state_names[ss],
						       state_names[ps], setting_names[o],
						       settings_get(&out, o));
						bad++;
					}
				}
			}
	return bad;
}

/* Authentication: each layer none, a key chain, a key chain and meticulous, meticulous alone. */
enum auth { NO_AUTH, KEY_CHAIN, KEY_CHAIN_METICULOUS, METICULOUS_ALONE, AUTH_ABSENT };
static const char *const auth_names[] = { "none", "a key chain", "a key chain and meticulous",
					  "meticulous alone", "absent" };

/* Names longer than 32 bytes: the key chain module bounds none. */
#define SESSION_CHAIN "SK-a-key-chain-name-of-33-bytes-1"
#define PROFILE_CHAIN                                                                              \
	"PK-a-key-chain-name-of-100-bytes-0123456789012345678901234567890123456789012345678901234" \
	"567890123456"

static void auth_set(struct bfd_layer *l, enum auth a, const char *name)
{
	if (a == KEY_CHAIN || a == KEY_CHAIN_METICULOUS) {
		l->set |= BFD_SET_BIT(BFD_SET_AUTH);
		l->key_chain = name;
	}
	l->meticulous = a == KEY_CHAIN_METICULOUS || a == METICULOUS_ALONE;
}

static int auth_cells(enum bfd_kind kind)
{
	int bad = 0;

	for (enum auth sa = NO_AUTH; sa <= METICULOUS_ALONE; sa++)
		for (enum auth pa = NO_AUTH; pa <= AUTH_ABSENT; pa++) {
			struct bfd_layer session = {}, profile = {};
			struct bfd_settings out;
			const char *want_kc = "";
			bool want_met = false;

			auth_set(&session, sa, SESSION_CHAIN);
			auth_set(&profile, pa, PROFILE_CHAIN);
			bfd_settings_resolve(kind, &session, pa == AUTH_ABSENT ? NULL : &profile,
					     &out);
			if (!(applies[kind] & B(AUTH))) {
				/* a key chain of either layer does not reach the session */
			} else if (sa == KEY_CHAIN || sa == KEY_CHAIN_METICULOUS) {
				want_kc = SESSION_CHAIN;
				want_met = sa == KEY_CHAIN_METICULOUS;
			} else if (pa == KEY_CHAIN || pa == KEY_CHAIN_METICULOUS) {
				want_kc = PROFILE_CHAIN;
				want_met = pa == KEY_CHAIN_METICULOUS;
			}
			if (strcmp(out.key_chain, want_kc) || out.meticulous != want_met) {
				printf("%s authentication: session %s, profile %s: got '%s' %d, want '%s' %d\n",
				       kind_names[kind], auth_names[sa], auth_names[pa],
				       out.key_chain, out.meticulous, want_kc, want_met);
				bad++;
			}
		}
	return bad;
}

static void report(const char *name, int bad)
{
	printf("%s: %s\n", name, bad ? "failed" : "OK");
	if (bad)
		failures++;
}

int main(int argc, char **argv)
{
	char name[128];

	for (enum bfd_kind kind = 0; kind < BFD_KIND_COUNT; kind++) {
		snprintfrr(name, sizeof(name), "%s: what applies", kind_names[kind]);
		report(name, bfd_settings_applying(kind) != applies[kind]);
		for (enum bfd_setting s = 0; s < BFD_SET_AUTH; s++) {
			snprintfrr(name, sizeof(name), "%s: %s", kind_names[kind],
				   setting_names[s]);
			report(name, setting_cells(kind, s));
		}
		snprintfrr(name, sizeof(name), "%s: authentication", kind_names[kind]);
		report(name, auth_cells(kind));
	}
	return failures ? 1 : 0;
}
