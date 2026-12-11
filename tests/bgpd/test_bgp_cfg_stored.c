// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The setters of bgpd's configuration API that go through their local
 * change and then report that a later step failed (the two forms of the
 * timer): the result they return and the state they leave.
 *
 * The setters are called on an instance that is nothing but a zeroed
 * structure with the fields of the case set by hand.
 */

#include <zebra.h>

#include "printfrr.h"
#include "privs.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_cfg.h"
#include "bgpd/bgp_instance_cfg.h"
#include "bgpd/bgp_mplsvpn.h"
#include "bgpd/bgp_zebra.h"

#include "tests/bgpd/test_bgp_cfg_stored.h"

/* Satisfy link requirements from including bgpd.h */
struct zebra_privs_t bgpd_privs = {};

static int failed;
static struct bgp bgp;

/* One case: its name, and what was not as due. */
static const char *case_name;
static char case_bad[2048];

static void begin(const char *name)
{
	case_name = name;
	case_bad[0] = '\0';
	memset(&bgp, 0, sizeof(bgp));
}

static void due(const char *what, uint64_t got, uint64_t want)
{
	char line[256];

	if (got == want)
		return;
	snprintfrr(line, sizeof(line), "  %s is %" PRIu64 " where %" PRIu64 " was due\n", what,
		   got, want);
	strlcat(case_bad, line, sizeof(case_bad));
}

static void end(void)
{
	if (!case_bad[0]) {
		printf("%s: OK\n", case_name);
	} else {
		printf("%s: failed\n%s", case_name, case_bad);
		failed = 1;
	}
	fflush(stdout);
}

/* Stand-in for the timer message to zebra, which answers as it is told. */
static struct {
	int answer;
	int calls;
} zebra;

int __wrap_bgp_zebra_stale_timer_update(struct bgp *instance)
{
	zebra.calls++;
	return zebra.answer;
}

/*
 * The timer removal stores the default and tells zebra. When zebra cannot
 * be told, the default is in place and the result is not a refusal.
 */
static void rib_stale_time_case(const char *name, uint32_t before, int zebra_answer,
				enum bgp_cfg_result want)
{
	begin(name);
	zebra.answer = zebra_answer;
	zebra.calls = 0;
	bgp.rib_stale_time = before;
	due("the result", bgp_instance_gr_rib_stale_time_unset(&bgp), want);
	due("the stored timer", bgp.rib_stale_time, BGP_DEFAULT_RIB_STALE_TIME);
	due("the number of messages to zebra", zebra.calls, 1);
	end();
}

/* The same for the form that stores a timer of its own. */
static void rib_stale_time_set_case(const char *name, uint32_t before, uint32_t timer,
				    int zebra_answer, enum bgp_cfg_result want)
{
	begin(name);
	zebra.answer = zebra_answer;
	zebra.calls = 0;
	bgp.rib_stale_time = before;
	due("the result", bgp_instance_gr_rib_stale_time_set(&bgp, timer), want);
	due("the stored timer", bgp.rib_stale_time, timer);
	due("the number of messages to zebra", zebra.calls, 1);
	end();
}

/* The one text of out is want, or out is empty when want is NULL. */
static void text_due(const struct bgp_cfg_out *out, const char *want)
{
	if (!want) {
		due("the presence of a text", out->first != NULL, false);
		return;
	}
	due("the presence of a text", out->first != NULL, true);
	if (!out->first)
		return;
	due("the text being another", strcmp(out->first->text, want) != 0, false);
	due("the presence of a second text", out->first->next != NULL, false);
}

struct bgp *stored_begin(const char *name)
{
	begin(name);
	return &bgp;
}

void stored_due(const char *what, uint64_t got, uint64_t want)
{
	due(what, got, want);
}

void stored_text_due(const struct bgp_cfg_out *out, const char *want)
{
	text_due(out, want);
}

void stored_end(void)
{
	end();
}

/*
 * The process every bgpd has (bgp_master_init()), with no instance in it:
 * the instances of the cases are not in it. A setter of bgp_evpn_cfg.c
 * takes the hold of its transaction (bgp_commit_hold.h), whose take and
 * release walk the instances of the process. The cases that need
 * instances in the process make one of their own and put this one back.
 */
static struct bgp_master base_process;

int main(int argc, char **argv)
{
	base_process.bgp = list_new();
	bm = &base_process;

	rib_stale_time_case("timer removal, zebra takes it", 120, BGP_GR_SUCCESS, BGP_CFG_OK);
	rib_stale_time_case("timer removal, zebra fails", 120, BGP_GR_FAILURE,
			    BGP_CFG_STORED_WARNED);
	rib_stale_time_case("timer removal, the default before, zebra fails",
			    BGP_DEFAULT_RIB_STALE_TIME, BGP_GR_FAILURE, BGP_CFG_STORED_WARNED);

	rib_stale_time_set_case("timer set, zebra takes it", 120, 600, BGP_GR_SUCCESS, BGP_CFG_OK);
	rib_stale_time_set_case("timer set, zebra fails", 120, 600, BGP_GR_FAILURE,
				BGP_CFG_STORED_WARNED);
	rib_stale_time_set_case("timer set, the same before, zebra fails", 600, 600,
				BGP_GR_FAILURE, BGP_CFG_STORED_WARNED);

	cfg_stored_cases_instance_graceful();
	cfg_stored_cases_instance_timers();
	cfg_stored_cases_instance_process();
	cfg_stored_cases_instance_lifecycle();
	cfg_stored_cases_neighbor_flags();
	cfg_stored_cases_neighbor_transport();
	cfg_stored_cases_neighbor_lifecycle();
	cfg_stored_cases_neighbor_graceful();
	cfg_stored_cases_af_flags();
	cfg_stored_cases_af_filters();
	cfg_stored_cases_af_networks();
	cfg_stored_cases_af_redistribute();

	/* the hold of the last setter is released: the process is as it was made */
	stored_begin("the process after the cases");
	stored_due("the instances in the process", listcount(base_process.bgp), 0);
	stored_due("the process pointer being another", bm != &base_process, false);
	stored_end();
	bm = NULL;
	list_delete(&base_process.bgp);

	return failed;
}
