// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * How long a bridge domain goes on while its SVI is outside of the tenant's VRF:
 * every way of looks through where the SVI is, whether the rest of the place serves,
 * and time, against what was so before. Then the same with steps that are wrong.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "printfrr.h"

#include "zebra/zebra_evpn_place.h"

static int failed;

static void result(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	failed |= !ok;
}

/* Where the SVI is at a look */
enum side { FITS, OUTSIDE, OTHER_TENANT, SIDES };

/* What one look finds, and how long after the one before */
struct finds {
	enum side side;
	/* the device, the bridge and the VLAN are as they have to be */
	bool rest;
	int64_t after;
};

static const int64_t afters[] = { 0, ZEVPN_SVI_WAIT_USEC / 2, ZEVPN_SVI_WAIT_USEC - 1,
				  ZEVPN_SVI_WAIT_USEC };

#define FINDS (SIDES * 2 * array_size(afters))
#define LOOKS 5

static struct finds finds_of(unsigned int n)
{
	return (struct finds){ n % SIDES, n / SIDES % 2, afters[n / SIDES / 2] };
}

typedef struct zevpn_svi_wait (*step_fn)(const struct zevpn_svi_wait *, bool, bool, int64_t);

/* A look as zebra has it: the word that zevpn_place_decide() would have, then the time */
static bool serves_after(step_fn step, struct zevpn_svi_wait *wait, const struct finds *f,
			 bool served, int64_t now)
{
	enum zevpn_word word = !f->rest			 ? ZEVPN_PLACE_VXLAN_DEVICE_DOWN
			       : f->side == OTHER_TENANT ? ZEVPN_PLACE_VRF_MISMATCH
							 : ZEVPN_PLACE_UP;

	*wait = step(wait, f->side == OUTSIDE, served, now);
	return zevpn_svi_wait_word(wait, word) == ZEVPN_PLACE_UP;
}

/*
 * What has to be, from the whole way and from no state: the SVI is outside without a
 * break since look first. The instance goes on if it served at the look before that,
 * and first is less than the time ago. A look at the end of the time is one too late.
 */
static bool should_serve(const struct finds *way, const int64_t *at, const bool *served, int n)
{
	int first = n;

	if (!way[n].rest || way[n].side == OTHER_TENANT)
		return false;
	if (way[n].side == FITS)
		return true;
	while (first > 0 && way[first - 1].side == OUTSIDE)
		first--;
	return first > 0 && served[first - 1] && at[n] - at[first] < ZEVPN_SVI_WAIT_USEC;
}

/* Every way of LOOKS looks, from an instance that is new. NULL: all as they should be */
static const char *every_way(step_fn step, bool say)
{
	unsigned int digits[LOOKS] = {};
	static char text[160];
	unsigned long ways = 0;

	while (true) {
		struct zevpn_svi_wait wait = {};
		struct finds way[LOOKS];
		bool served[LOOKS];
		int64_t at[LOOKS], now = 1000;
		int n;

		for (n = 0; n < LOOKS; n++) {
			way[n] = finds_of(digits[n]);
			now += way[n].after;
			at[n] = now;
			served[n] = serves_after(step, &wait, &way[n], n && served[n - 1], now);
			if (served[n] != should_serve(way, at, served, n)) {
				snprintfrr(text, sizeof(text), "look %d of way %lu: it %s", n,
					   ways, served[n] ? "serves" : "does not serve");
				return text;
			}
			if (wait.runs && wait.over)
				return "a time that runs and is over";
		}
		ways++;
		for (n = 0; n < LOOKS && ++digits[n] == FINDS; n++)
			digits[n] = 0;
		if (n == LOOKS)
			break;
	}
	if (say)
		printf("%lu ways\n", ways);
	return NULL;
}

/* ---- steps that are wrong ---- */

static struct zevpn_svi_wait begins_anew(const struct zevpn_svi_wait *before, bool outside,
					 bool serves, int64_t now)
{
	struct zevpn_svi_wait next = zevpn_svi_wait_step(before, outside, serves, now);

	if (next.runs)
		next.since = now;
	return next;
}

static struct zevpn_svi_wait never_over(const struct zevpn_svi_wait *before, bool outside,
					bool serves, int64_t now)
{
	if (before->runs && outside)
		return *before;
	return zevpn_svi_wait_step(before, outside, serves, now);
}

static struct zevpn_svi_wait one_too_late(const struct zevpn_svi_wait *before, bool outside,
					  bool serves, int64_t now)
{
	if (before->runs && outside && now - before->since == ZEVPN_SVI_WAIT_USEC)
		return *before;
	return zevpn_svi_wait_step(before, outside, serves, now);
}

static struct zevpn_svi_wait time_for_a_new_one(const struct zevpn_svi_wait *before, bool outside,
						bool serves, int64_t now)
{
	return zevpn_svi_wait_step(before, outside, true, now);
}

static struct zevpn_svi_wait no_time(const struct zevpn_svi_wait *before, bool outside,
				     bool serves, int64_t now)
{
	return zevpn_svi_wait_step(before, outside, false, now);
}

static struct zevpn_svi_wait again_after_the_end(const struct zevpn_svi_wait *before, bool outside,
						 bool serves, int64_t now)
{
	static const struct zevpn_svi_wait none;

	return zevpn_svi_wait_step(before->over ? &none : before, outside, serves || before->over,
				   now);
}

static struct zevpn_svi_wait stays_over(const struct zevpn_svi_wait *before, bool outside,
					bool serves, int64_t now)
{
	return before->over ? *before : zevpn_svi_wait_step(before, outside, serves, now);
}

static struct zevpn_svi_wait ends_with_a_break(const struct zevpn_svi_wait *before, bool outside,
					       bool serves, int64_t now)
{
	if (before->runs && outside && !serves)
		return (struct zevpn_svi_wait){ .over = true };
	return zevpn_svi_wait_step(before, outside, serves, now);
}

static const struct {
	const char *name;
	step_fn step;
} faults[] = {
	{ "each look begins the time anew", begins_anew },
	{ "the time is never over", never_over },
	{ "the look at the end of the time still goes on", one_too_late },
	{ "an instance that did not serve gets the time", time_for_a_new_one },
	{ "one that served gets none", no_time },
	{ "the time begins again after its end", again_after_the_end },
	{ "it stays over when the SVI is back", stays_over },
	{ "a device that goes and is back within the time ends it", ends_with_a_break },
};

/* ---- outside or not ---- */

static const struct vrf vrf_a, vrf_b, vrf_default;

static void every_side(void)
{
	static const struct vrf *const vrfs[] = { &vrf_a, &vrf_b, &vrf_default };
	static const struct vrf *const tenants[] = { NULL, &vrf_a, &vrf_default };
	bool ok = true;

	/* the bits: up, its number leads to its VRF, the tenant's VRF runs, an L3 instance */
	for (unsigned int n = 0; n < array_size(vrfs) * array_size(tenants) * 16; n++) {
		const struct vrf *in = vrfs[n / 16 % array_size(vrfs)];
		const struct vrf *tenant = tenants[n / 16 / array_size(vrfs)];
		const bool up = n & 1, found = n & 2, runs = tenant && (n & 4), l3 = n & 8;
		const struct zevpn_place_facts f = {
			.kind = l3 ? ZEVPN_INST_L3 : ZEVPN_INST_L2,
			.evpn = true,
			.transport = true,
			.tenant = tenant,
			.tenant_runs = runs,
			.default_vrf = &vrf_default,
			.carriers = 1,
			.vxlan = { .id = { 1, 1 }, .up = true },
			.bridge = { .id = { 2, 1 }, .up = up, .vrf = in, .vrf_found = found },
		};

		ok &= zevpn_place_decide(&f).svi_outside ==
		      (!l3 && up && found && in == &vrf_default && runs && tenant == &vrf_a);
	}
	result("outside: up in the default VRF, and the tenant's own one runs", ok);
}

int main(int argc, char **argv)
{
	const char *what = every_way(zevpn_svi_wait_step, true);

	if (what)
		printf("%s\n", what);
	result("every way of looks", !what);
	for (size_t i = 0; i < array_size(faults); i++) {
		what = every_way(faults[i].step, false);
		printf("%s\n", what ? what : "nothing breaks");
		result(faults[i].name, what);
	}
	every_side();
	printf("end.\n");
	return failed;
}
