// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Every row of evpn_domain_status() (bgpd/bgp_evpn_domain_status.c): its four
 * facts, 16 rows. After each row:
 * - on exactly when the transport is not disabled, the underlay's BGP runs
 *   and EVPN is on in it;
 * - no reason when on, exactly one when off: the first that holds of
 *   transport disabled, underlay BGP not running, not on in its BGP;
 * - the VRF fact is reported as given and never changes on or the reason
 *   (the row with it flipped tells the same);
 * - the reason has a fixed name, empty exactly when on.
 * Then the names of the reasons are distinct.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <stdio.h>
#include <string.h>

#include "bgpd/bgp_evpn_domain_status.h"

static int failed;

/* The reason a row must give, told by a walk over the facts in their order. */
static enum evpn_domain_reason expected_reason(const struct evpn_domain_facts *f)
{
	const struct {
		bool holds;
		enum evpn_domain_reason reason;
	} order[] = {
		{ f->transport_disabled, EVPN_DOMAIN_REASON_TRANSPORT_DISABLED },
		{ !f->underlay_bgp_runs, EVPN_DOMAIN_REASON_NO_UNDERLAY_BGP },
		{ !f->on_in_bgp, EVPN_DOMAIN_REASON_NOT_ON_IN_BGP },
	};
	unsigned int i;

	for (i = 0; i < sizeof(order) / sizeof(order[0]); i++)
		if (order[i].holds)
			return order[i].reason;
	return EVPN_DOMAIN_REASON_NONE;
}

static bool row_ok(const struct evpn_domain_facts *f)
{
	struct evpn_domain_status st = evpn_domain_status(f);
	struct evpn_domain_facts flipped = *f;
	struct evpn_domain_status other;
	bool want_on = !f->transport_disabled && f->underlay_bgp_runs && f->on_in_bgp;
	const char *name = evpn_domain_reason_str(st.reason);
	bool ok = true;

	flipped.vrf_active = !f->vrf_active;
	other = evpn_domain_status(&flipped);
	if (st.on != want_on) {
		printf("  on is %d, wanted %d\n", st.on, want_on);
		ok = false;
	}
	if ((st.reason == EVPN_DOMAIN_REASON_NONE) != st.on) {
		printf("  reason %d with on %d\n", st.reason, st.on);
		ok = false;
	}
	if (st.reason != expected_reason(f)) {
		printf("  reason %d, wanted %d\n", st.reason, expected_reason(f));
		ok = false;
	}
	if (st.vrf_active != f->vrf_active || other.vrf_active != flipped.vrf_active) {
		printf("  the VRF fact is not reported as given\n");
		ok = false;
	}
	if (other.on != st.on || other.reason != st.reason) {
		printf("  the VRF fact changes the state\n");
		ok = false;
	}
	if (!name || !strcmp(name, "unknown") || (name[0] == '\0') != st.on) {
		printf("  reason name \"%s\" with on %d\n", name ? name : "(null)", st.on);
		ok = false;
	}
	return ok;
}

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

static void check_row(const struct evpn_domain_facts *f)
{
	bool ok = row_ok(f);

	printf("row disabled %d running %d on there %d vrf active %d: %s\n", f->transport_disabled,
	       f->underlay_bgp_runs, f->on_in_bgp, f->vrf_active, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

int main(void)
{
	const enum evpn_domain_reason reasons[] = {
		EVPN_DOMAIN_REASON_TRANSPORT_DISABLED,
		EVPN_DOMAIN_REASON_NO_UNDERLAY_BGP,
		EVPN_DOMAIN_REASON_NOT_ON_IN_BGP,
	};
	struct evpn_domain_facts f;
	unsigned int row, i, j;
	bool distinct = true;

	setvbuf(stdout, NULL, _IONBF, 0);
	for (row = 0; row < 16; row++) {
		f.transport_disabled = row & 8;
		f.underlay_bgp_runs = row & 4;
		f.on_in_bgp = row & 2;
		f.vrf_active = row & 1;
		check_row(&f);
	}
	for (i = 0; i < sizeof(reasons) / sizeof(reasons[0]); i++)
		for (j = i + 1; j < sizeof(reasons) / sizeof(reasons[0]); j++)
			if (!strcmp(evpn_domain_reason_str(reasons[i]),
				    evpn_domain_reason_str(reasons[j])))
				distinct = false;
	check("the reasons have distinct names", distinct);
	printf("end.\n");
	return failed;
}
