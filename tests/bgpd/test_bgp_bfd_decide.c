// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * bgp_bfd_decide(): what a reported state of a peer's BFD session asks of
 * its BGP session. A Down after Up ends an established session (or arms the
 * BFD hold timer under a BGP hold time of 0) unless graceful restart keeps
 * it, an Up starts a session that is not established or releases the
 * connection strict mode holds, nothing else acts. A report that repeats
 * the state before it (the first report after a change of the session's
 * registration can) does nothing. The named cases come first, then every
 * combination of the inputs against the rules above.
 */

#include <zebra.h>

#include "privs.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_bfd.h"

/* Satisfy link requirements from including bgpd.h */
struct zebra_privs_t bgpd_privs = {};

static int failed;

static void result(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

static const enum bfd_session_state states[] = { BSS_UNKNOWN, BSS_ADMIN_DOWN, BSS_DOWN, BSS_UP };

static const char *action_name(enum bgp_bfd_action action)
{
	switch (action) {
	case BGP_BFD_KEEP:
		return "keep";
	case BGP_BFD_RESET:
		return "reset";
	case BGP_BFD_HOLD:
		return "hold";
	case BGP_BFD_START:
		return "start";
	case BGP_BFD_RELEASE:
		return "release";
	}
	return "?";
}

/* An established session whose BFD was Up, a Down just reported. */
static struct bgp_bfd_report down_after_up(void)
{
	struct bgp_bfd_report r = {
		.state = BSS_DOWN,
		.previous = BSS_UP,
		.established = true,
		.after_uptime = true,
	};

	return r;
}

/* A session not established yet, BFD coming Up. */
static struct bgp_bfd_report up_before_established(void)
{
	struct bgp_bfd_report r = {
		.state = BSS_UP,
		.previous = BSS_DOWN,
	};

	return r;
}

static bool decides(const struct bgp_bfd_report *r, enum bgp_bfd_action want)
{
	enum bgp_bfd_action got = bgp_bfd_decide(r);

	if (got != want)
		printf("  %s -> %s: %s where %s was due\n", bfd_get_status_str(r->previous),
		       bfd_get_status_str(r->state), action_name(got), action_name(want));
	return got == want;
}

/* The rules, written out independently of bgp_bfd_decide(). */
static enum bgp_bfd_action rule(const struct bgp_bfd_report *r)
{
	bool from_up = r->previous == BSS_UP;

	if (r->state == BSS_DOWN && from_up) {
		if (r->nsf && r->cbit && !r->remote_cbit)
			return BGP_BFD_KEEP;
		if (!r->established || !r->after_uptime)
			return BGP_BFD_KEEP;
		return r->holdtime_zero ? BGP_BFD_HOLD : BGP_BFD_RESET;
	}
	if (r->state == BSS_UP && !from_up && !r->established && !r->start_suppressed)
		return r->strict_held ? BGP_BFD_RELEASE : BGP_BFD_START;
	return BGP_BFD_KEEP;
}

#define FLAGS 8

static void report_of(unsigned int bits, enum bfd_session_state state,
		      enum bfd_session_state previous, struct bgp_bfd_report *r)
{
	memset(r, 0, sizeof(*r));
	r->state = state;
	r->previous = previous;
	r->nsf = bits & (1 << 0);
	r->cbit = bits & (1 << 1);
	r->remote_cbit = bits & (1 << 2);
	r->established = bits & (1 << 3);
	r->after_uptime = bits & (1 << 4);
	r->holdtime_zero = bits & (1 << 5);
	r->start_suppressed = bits & (1 << 6);
	r->strict_held = bits & (1 << 7);
}

/* Every combination against rule(); prints the first few that differ. */
static bool every_combination(void)
{
	struct bgp_bfd_report r;
	unsigned int cases = 0, wrong = 0;

	for (size_t s = 0; s < array_size(states); s++)
		for (size_t p = 0; p < array_size(states); p++)
			for (unsigned int bits = 0; bits < (1u << FLAGS); bits++) {
				report_of(bits, states[s], states[p], &r);
				cases++;
				if (bgp_bfd_decide(&r) == rule(&r))
					continue;
				if (wrong++ < 5)
					decides(&r, rule(&r));
			}
	printf("  %u combinations, %u decided otherwise\n", cases, wrong);
	return wrong == 0;
}

/* A report that repeats the state before it does nothing, whatever the peer's facts. */
static bool repeat_does_nothing(void)
{
	struct bgp_bfd_report r;
	unsigned int wrong = 0;

	for (size_t s = 0; s < array_size(states); s++)
		for (unsigned int bits = 0; bits < (1u << FLAGS); bits++) {
			report_of(bits, states[s], states[s], &r);
			if (bgp_bfd_decide(&r) != BGP_BFD_KEEP)
				wrong++;
		}
	if (wrong)
		printf("  %u repeated states acted on\n", wrong);
	return wrong == 0;
}

int main(int argc, char **argv)
{
	struct bgp_bfd_report r;
	bool ok;

	r = down_after_up();
	result("Down after Up ends an established session", decides(&r, BGP_BFD_RESET));

	r = down_after_up();
	r.holdtime_zero = true;
	result("Down after Up under BGP hold time 0 arms the BFD hold timer",
	       decides(&r, BGP_BFD_HOLD));

	r = down_after_up();
	r.nsf = r.cbit = true;
	ok = decides(&r, BGP_BFD_KEEP);
	r.remote_cbit = true;
	ok = decides(&r, BGP_BFD_RESET) && ok;
	result("Down after Up in graceful restart is kept only with the peer's C bit clear", ok);

	r = down_after_up();
	r.established = false;
	ok = decides(&r, BGP_BFD_KEEP);
	r = down_after_up();
	r.after_uptime = false;
	ok = decides(&r, BGP_BFD_KEEP) && ok;
	result("Down after Up keeps a session not established or come up after it", ok);

	r = down_after_up();
	r.previous = BSS_DOWN;
	ok = decides(&r, BGP_BFD_KEEP);
	r.previous = BSS_UNKNOWN;
	ok = decides(&r, BGP_BFD_KEEP) && ok;
	result("Down not after Up keeps the session", ok);

	r = down_after_up();
	r.state = BSS_ADMIN_DOWN;
	result("Admin Down keeps the session", decides(&r, BGP_BFD_KEEP));

	r = up_before_established();
	ok = decides(&r, BGP_BFD_START);
	r.strict_held = true;
	ok = decides(&r, BGP_BFD_RELEASE) && ok;
	r.start_suppressed = true;
	ok = decides(&r, BGP_BFD_KEEP) && ok;
	r = up_before_established();
	r.established = true;
	ok = decides(&r, BGP_BFD_KEEP) && ok;
	result("Up starts a session not established or releases the strict hold", ok);

	r = up_before_established();
	r.previous = BSS_UP;
	ok = decides(&r, BGP_BFD_KEEP);
	r = down_after_up();
	r.previous = BSS_DOWN;
	ok = decides(&r, BGP_BFD_KEEP) && ok;
	result("a repeated state does nothing", ok && repeat_does_nothing());

	result("every combination of the inputs", every_combination());

	return failed;
}
