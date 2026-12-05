// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The setters of bgpd's configuration API that go through their local
 * change and then report that a later step failed or was refused (the two
 * forms of the timer, the removal of the per-VRF SID): the result they
 * return, which the classic CLI cannot tell from a refusal (the same
 * command code), and the state they leave.
 *
 * The setters are called on an instance that is nothing but a zeroed
 * structure with the fields of the case set by hand. The second case
 * family is a state that no sequence of classic commands is known to
 * reach: the per-VRF SID, in one of its three modes, together with a
 * per-AF or a unicast SID.
 *
 * Not observed here: the step the late refusal skips (the routes taken
 * back and exported again). It is a static function over inline helpers.
 * That the refusal returns in front of it is from reading the setter.
 */

#include <zebra.h>

#include "printfrr.h"
#include "privs.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_cfg.h"
#include "bgpd/bgp_instance_cfg.h"
#include "bgpd/bgp_mplsvpn.h"
#include "bgpd/bgp_srv6.h"
#include "bgpd/bgp_vpn_cfg.h"
#include "bgpd/bgp_zebra.h"

#include "tests/bgpd/test_bgp_cfg_stored.h"

/* Satisfy link requirements from including bgpd.h */
struct zebra_privs_t bgpd_privs = {};

#define PER_AF                                                                                    \
	"per-vrf sid and per-af sid are mutually exclusive\n"                                     \
	"Failed: per-af sid is configured. Remove per-af sid before configuring per-vrf sid\n"
#define UNICAST "sid export is configured on unicast\nRemove it before configuring sid vpn"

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

/* The modes of a per-VRF SID. An instance has one of them, never two. */
enum sid_mode { SID_NONE, SID_INDEX, SID_AUTO, SID_EXPLICIT };

static struct in6_addr explicit_sid;

/*
 * The removal of the per-VRF SID clears its local state and asks the
 * exclusion rule only then. What the rule refuses is the step behind the
 * change: the result says that the state is cleared, the text is the
 * rule's, and a second removal finds nothing to remove.
 */
static void sid_per_vrf_case(const char *name, enum sid_mode mode, bool per_af, bool unicast,
			     enum bgp_cfg_result want, const char *text)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;

	begin(name);
	/* a flag of the VRF that the removal has no business with */
	SET_FLAG(bgp.vrf_flags, BGP_VRF_RD_CFGD);
	switch (mode) {
	case SID_NONE:
		break;
	case SID_INDEX:
		bgp.tovpn_sid_index = 7;
		break;
	case SID_AUTO:
		SET_FLAG(bgp.vrf_flags, BGP_VRF_TOVPN_SID_AUTO);
		break;
	case SID_EXPLICIT:
		SET_FLAG(bgp.vrf_flags, BGP_VRF_TOVPN_SID_EXPLICIT);
		bgp.tovpn_sid_explicit = &explicit_sid;
		break;
	}
	if (per_af)
		bgp.vpn_policy[AFI_IP6].tovpn_sid_index = 5;
	if (unicast)
		bgp.srv6_unicast[AFI_IP].sid_index = 6;

	due("the result", bgp_vpn_sid_per_vrf_export_unset(&bgp, &out), want);
	text_due(&out, text);
	bgp_cfg_out_fini(&out);
	due("the per-VRF SID index", bgp.tovpn_sid_index, 0);
	due("the auto flag of the per-VRF SID", CHECK_FLAG(bgp.vrf_flags, BGP_VRF_TOVPN_SID_AUTO),
	    0);
	due("the explicit flag of the per-VRF SID",
	    CHECK_FLAG(bgp.vrf_flags, BGP_VRF_TOVPN_SID_EXPLICIT), 0);
	due("the other flag of the VRF", CHECK_FLAG(bgp.vrf_flags, BGP_VRF_RD_CFGD),
	    BGP_VRF_RD_CFGD);
	/* the address is released by the step the refusal skips */
	due("the explicit SID being held", bgp.tovpn_sid_explicit != NULL, mode == SID_EXPLICIT);
	due("the per-AF SID index", bgp.vpn_policy[AFI_IP6].tovpn_sid_index, per_af ? 5 : 0);
	due("the unicast SID index", bgp.srv6_unicast[AFI_IP].sid_index, unicast ? 6 : 0);

	/* again: the SID is gone, there is nothing to remove and to refuse */
	due("the result of the second removal", bgp_vpn_sid_per_vrf_export_unset(&bgp, &out),
	    BGP_CFG_OK);
	text_due(&out, NULL);
	bgp_cfg_out_fini(&out);
	end();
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

	sid_per_vrf_case("per-vrf sid removal, none configured, a per-af sid", SID_NONE, true,
			 false, BGP_CFG_OK, NULL);
	sid_per_vrf_case("per-vrf sid removal, an index, a per-af sid", SID_INDEX, true, false,
			 BGP_CFG_STORED_REFUSED, PER_AF);
	sid_per_vrf_case("per-vrf sid removal, auto, a per-af sid", SID_AUTO, true, false,
			 BGP_CFG_STORED_REFUSED, PER_AF);
	sid_per_vrf_case("per-vrf sid removal, an explicit sid, a per-af sid", SID_EXPLICIT, true,
			 false, BGP_CFG_STORED_REFUSED, PER_AF);
	sid_per_vrf_case("per-vrf sid removal, an index, a unicast sid", SID_INDEX, false, true,
			 BGP_CFG_STORED_REFUSED, UNICAST);
	sid_per_vrf_case("per-vrf sid removal, auto, a per-af and a unicast sid", SID_AUTO, true,
			 true, BGP_CFG_STORED_REFUSED, PER_AF);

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
	cfg_stored_cases_af_activation();
	cfg_stored_cases_af_networks();
	cfg_stored_cases_af_redistribute();
	cfg_stored_cases_evpn_ipvrf();

	/* the hold of the last setter is released: the process is as it was made */
	stored_begin("the process after the cases");
	stored_due("the instances in the process", listcount(base_process.bgp), 0);
	stored_due("the process pointer being another", bm != &base_process, false);
	stored_end();
	bm = NULL;
	list_delete(&base_process.bgp);

	return failed;
}
