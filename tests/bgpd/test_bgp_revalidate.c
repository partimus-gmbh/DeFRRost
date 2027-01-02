// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The revalidation of single prefixes of an instance and family
 * (bgp_revalidate.h): every prefix given runs its callback once, however
 * many are given before the event runs, and nothing given is kept after
 * it runs or after the instance ends.
 */

#include <zebra.h>

#include "frrevent.h"
#include "linklist.h"
#include "memory.h"
#include "prefix.h"
#include "privs.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_network.h"
#include "bgpd/bgp_revalidate.h"

/* bgpd's privileges are defined in bgp_main.c, which a test program does not link */
struct zebra_privs_t bgpd_privs = {};
struct event_loop *master;

static struct bgp bgp;
static struct prefix ran[8];
static unsigned int runs;
static int failed;

static void revalidated(struct bgp *of, afi_t afi, safi_t safi, const struct prefix *p)
{
	assert(of == &bgp && afi == AFI_IP && safi == SAFI_UNICAST);
	if (runs < array_size(ran))
		ran[runs] = *p;
	runs++;
}

static bool stopped;

static void stop(struct event *event)
{
	stopped = true;
}

/* The events due now run, then a timer of 10 ms ends the loop. */
static void run_events(void)
{
	struct event ev;

	stopped = false;
	event_add_timer_msec(master, stop, NULL, 10, NULL);
	while (!stopped && event_fetch(master, &ev))
		event_call(&ev);
}

static void given(const char *text)
{
	struct prefix p;

	assert(str2prefix(text, &p));
	bgp_revalidate_prefix(&bgp, AFI_IP, SAFI_UNICAST, &p, revalidated);
}

static bool ran_for(const char *text)
{
	struct prefix p;
	unsigned int i;

	assert(str2prefix(text, &p));
	for (i = 0; i < runs && i < array_size(ran); i++)
		if (prefix_same(&ran[i], &p))
			return true;
	return false;
}

static void due(const char *what, uint64_t got, uint64_t want)
{
	if (got == want)
		return;
	printf("  %s is %" PRIu64 " where %" PRIu64 " was due\n", what, got, want);
	fflush(stdout);
	failed++;
}

static void end_case(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	/* before a leak check at the exit ends the program */
	fflush(stdout);
}

int main(void)
{
	uint64_t records;
	int before;

	master = event_master_create(NULL);
	bgp_master_init(master, BGP_SOCKET_SNDBUF_SIZE, list_new());

	before = failed;
	records = MTYPE_BGP_REVALIDATE->n_alloc;
	runs = 0;
	given("10.1.0.0/16");
	given("10.2.0.0/16");
	run_events();
	due("the runs of the callback", runs, 2);
	due("the run for 10.1.0.0/16", ran_for("10.1.0.0/16"), true);
	due("the run for 10.2.0.0/16", ran_for("10.2.0.0/16"), true);
	due("the records left", MTYPE_BGP_REVALIDATE->n_alloc, records);
	end_case("two prefixes given before the event runs", failed == before);

	before = failed;
	records = MTYPE_BGP_REVALIDATE->n_alloc;
	runs = 0;
	given("10.3.0.0/16");
	run_events();
	given("10.4.0.0/16");
	run_events();
	due("the runs of the callback", runs, 2);
	due("the run for 10.4.0.0/16", ran_for("10.4.0.0/16"), true);
	due("the records left", MTYPE_BGP_REVALIDATE->n_alloc, records);
	end_case("a prefix given after the event ran", failed == before);

	before = failed;
	records = MTYPE_BGP_REVALIDATE->n_alloc;
	runs = 0;
	given("10.5.0.0/16");
	given("10.6.0.0/16");
	bgp_revalidate_end(&bgp);
	run_events();
	due("the runs of the callback", runs, 0);
	due("the records left", MTYPE_BGP_REVALIDATE->n_alloc, records);
	end_case("prefixes given, the instance ends before the event runs", failed == before);

	return failed != 0;
}
