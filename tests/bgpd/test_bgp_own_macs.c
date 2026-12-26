// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Which MACs are this node's own (bgpd/bgp_mac.c), with all who can have one: two
 * interfaces, the endpoints of a bridge domain and of a tenant, a primary pair.
 *
 * From every state, each sequence of three events: an interface comes, gets another MAC,
 * goes, or goes with a MAC that no message had before; an endpoint gets a MAC, another
 * one or none, by the configuration or because zebra says that its instance is gone; the
 * primary pair the same; the bridge domain gets or loses the L3VNI without which its routes
 * have no router MAC; the announced MACs are gathered now or later; zebra or bgpd
 * starts again. After each event:
 *
 * - a MAC is an own one if an interface has it, whether or not all is gathered;
 * - behind a gathering it is one exactly if somebody has it, and the imports have looked
 *   at it since it became so;
 * - the imports are told of a MAC only when the answer for it is another one.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "darr.h"
#include "frrevent.h"
#include "if.h"
#include "privs.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_mac.h"

#include "tests/bgpd/test_bgp_own_macs.h"

/* need these to link in libbgp */
struct zebra_privs_t bgpd_privs = {};

enum who {
	PORT_A = 0,
	PORT_B,
	BRIDGE_DOMAIN,
	TENANT,
	PRIMARY,
	WHO,
};
#define PORTS 2
/* the MACs 1 and 2 are had, 3 only by a message of an interface's end, 0 is none */
#define MACS 3

enum event_kind {
	GATHER = 0,
	ZEBRA_STARTS,
	BGPD_STARTS,
	/* behind them: who gets the MAC m, by 3 * who + m */
	GETS,
	/* then: the end of an interface whose message has the MAC 3 */
	ENDS_OTHER = GETS + WHO * 3,
	/* the bridge domain is linked to an L3VNI, or not any more */
	LINK = ENDS_OTHER + PORTS,
	EVENTS,
};

static struct bgp_master test_bm;
static int failed;
/* what each has, by the last octet */
static uint8_t has[WHO];
/* the routes of the bridge domain have its router MAC */
static bool linked;
/* what the imports went by when they looked last */
static bool looked[MACS + 1];
/* the event of the gathering */
static void (*gather)(struct event *);
static bool told_twice;

static struct ethaddr mac_of(uint8_t last)
{
	return (struct ethaddr){ { 2, 0, 0, 0, 0, last } };
}

static bool own(uint8_t last)
{
	const struct ethaddr mac = mac_of(last);

	return bgp_mac_exist(&mac);
}

void __wrap_bgp_evpn_self_mac_changed(const struct ethaddr *mac)
{
	const uint8_t last = mac->octet[5];

	if (looked[last] == bgp_mac_exist(mac))
		told_twice = true;
	looked[last] = bgp_mac_exist(mac);
}

struct ethaddr *__wrap_bgp_evpn_announced_macs(void)
{
	struct ethaddr *macs = NULL;

	for (enum who w = PORTS; w < WHO; w++)
		if (has[w] && (w != BRIDGE_DOMAIN || linked))
			*darr_append(macs) = mac_of(has[w]);
	/* a tenant without a written MAC says zero */
	*darr_append(macs) = (struct ethaddr){};
	return macs;
}

void __wrap__event_add_timer_msec(const struct xref_eventsched *xref, struct event_loop *m,
				  void (*func)(struct event *), void *arg, long t,
				  struct event **ref)
{
	gather = func;
}

void __wrap_event_cancel(struct event **ref)
{
	gather = NULL;
}

static void gather_now(void)
{
	void (*func)(struct event *) = gather;

	gather = NULL;
	if (func)
		func(NULL);
}

static struct interface port(enum who w, uint8_t last)
{
	struct interface ifp = { .hw_addr_len = ETH_ALEN };
	const struct ethaddr mac = mac_of(last);

	strlcpy(ifp.name, w == PORT_A ? "a" : "b", sizeof(ifp.name));
	memcpy(ifp.hw_addr, &mac, ETH_ALEN);
	return ifp;
}

static void port_says(enum who w, uint8_t last)
{
	struct interface ifp = port(w, last);

	bgp_mac_add_mac_entry(&ifp);
}

static void port_ends(enum who w, uint8_t last)
{
	struct interface ifp = port(w, last);

	bgp_mac_del_mac_entry(&ifp);
	has[w] = 0;
}

static void gets(enum who w, uint8_t last)
{
	if (w >= PORTS) {
		has[w] = last;
		bgp_mac_announced_ask();
	} else if (last) {
		has[w] = last;
		port_says(w, last);
	} else {
		port_ends(w, has[w]);
	}
}

static void happens(unsigned int event)
{
	if (event == LINK) {
		linked = !linked;
		bgp_mac_announced_ask();
	} else if (event >= ENDS_OTHER) {
		port_ends(event - ENDS_OTHER, 3);
	} else if (event >= GETS) {
		gets((event - GETS) / 3, (event - GETS) % 3);
	} else if (event == GATHER) {
		gather_now();
	} else {
		if (event == BGPD_STARTS) {
			bgp_mac_finish();
			memset(looked, 0, sizeof(looked));
			bgp_mac_init();
		}
		/* zebra says all again that it has */
		for (enum who w = 0; w < PORTS; w++)
			if (has[w])
				port_says(w, has[w]);
		bgp_mac_announced_ask();
	}
}

static void result(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

static bool interfaces_ok = true, gathered_ok = true, looked_ok = true;

static void judge(void)
{
	for (uint8_t m = 1; m <= MACS; m++) {
		const bool interface = has[PORT_A] == m || has[PORT_B] == m;
		const bool any = interface || (linked && has[BRIDGE_DOMAIN] == m) ||
				 has[TENANT] == m || has[PRIMARY] == m;

		interfaces_ok &= !interface || own(m);
		looked_ok &= looked[m] == own(m);
		if (!gather)
			gathered_ok &= own(m) == any;
	}
}

static void state_make(unsigned int state)
{
	bgp_mac_finish();
	memset(looked, 0, sizeof(looked));
	memset(has, 0, sizeof(has));
	gather = NULL;
	linked = true;
	bgp_mac_init();
	for (enum who w = 0; w < WHO; w++, state /= 3)
		if (state % 3)
			gets(w, state % 3);
	gather_now();
}

int main(int argc, char **argv)
{
	const unsigned int states = 3 * 3 * 3 * 3 * 3;
	unsigned long n = 0;

	bm = &test_bm;
	bgp_mac_init();
	for (unsigned int state = 0; state < states; state++)
		for (unsigned int events = 0; events < EVENTS * EVENTS * EVENTS; events++) {
			state_make(state);
			judge();
			for (unsigned int k = 0, e = events; k < 3; k++, e /= EVENTS) {
				happens(e % EVENTS);
				judge();
			}
			gather_now();
			judge();
			n++;
		}
	printf("%lu sequences\n", n);
	result("a MAC that an interface has is an own one at any time", interfaces_ok);
	result("behind a gathering a MAC is an own one exactly if somebody has it", gathered_ok);
	result("the imports have looked at each MAC since its answer changed", looked_ok);
	result("the imports are told only of another answer", !told_twice);
	bgp_mac_finish();

	test_bm.terminating = true;
	bgp_mac_init();
	bgp_mac_announced_ask();
	result("nothing is gathered while the daemon ends", !gather);
	bgp_mac_finish();
	return failed;
}
