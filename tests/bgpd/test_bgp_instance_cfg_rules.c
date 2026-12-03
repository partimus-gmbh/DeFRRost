// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The rules of the instance area of bgpd's configuration API
 * (bgp_instance_cfg.h) over their facts, and each classic adapter on an
 * instance that is nothing but a zeroed structure with the fields of the
 * case set by hand: what it says, its text, and that it leaves the
 * instance and its peers as they were.
 */

#include <zebra.h>

#include "linklist.h"
#include "printfrr.h"
#include "privs.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_cfg.h"
#include "bgpd/bgp_instance_cfg.h"

/* Satisfy link requirements from including bgpd.h */
struct zebra_privs_t bgpd_privs = {};

#define IN_USE                                                                                    \
	"bgp deterministic-med cannot be disabled while addpath-tx-bestpath-per-AS is in use\n"

static int failed;

/* One case: its name, and what was not as due. */
static const char *case_name;
static char case_bad[2048];

static void begin(const char *name)
{
	case_name = name;
	case_bad[0] = '\0';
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

/* The one text of out is want, or out is empty when want is NULL. out ends. */
static void text_due(struct bgp_cfg_out *out, const char *want)
{
	due("the presence of a text", out->first != NULL, want != NULL);
	if (want && out->first) {
		due("the text being another", strcmp(out->first->text, want) != 0, false);
		due("the presence of a second text", out->first->next != NULL, false);
	}
	bgp_cfg_out_fini(out);
}

static void rule_case(const char *name, bool deterministic_med, bool in_use,
		      enum bgp_cfg_result want, const char *text)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;

	begin(name);
	due("the result", bgp_deterministic_med_unset_rule(deterministic_med, in_use, &out), want);
	text_due(&out, text);
	end();
}

/*
 * The adapter on an instance with two peers. The second peer sends the
 * best path per AS in IPv6 unicast when in_use says so.
 */
static void adapter_case(const char *name, bool deterministic_med, bool in_use,
			 enum bgp_cfg_result want, const char *text)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	/* static: the two structures are large */
	static struct bgp bgp, bgp_before;
	static struct peer peers[2], peers_before[2];
	size_t i;

	begin(name);
	memset(&bgp, 0, sizeof(bgp));
	memset(peers, 0, sizeof(peers));
	bgp.peer = list_new();
	for (i = 0; i < array_size(peers); i++)
		listnode_add(bgp.peer, &peers[i]);
	if (deterministic_med)
		SET_FLAG(bgp.flags, BGP_FLAG_DETERMINISTIC_MED);
	/* another flag, which the question does not depend on */
	SET_FLAG(bgp.flags, BGP_FLAG_ALWAYS_COMPARE_MED);
	if (in_use)
		peers[1].addpath_type[AFI_IP6][SAFI_UNICAST] = BGP_ADDPATH_BEST_PER_AS;
	bgp_before = bgp;
	memcpy(peers_before, peers, sizeof(peers));

	due("the result", bgp_instance_deterministic_med_unset_check(&bgp, &out), want);
	text_due(&out, text);
	due("the instance being changed", memcmp(&bgp, &bgp_before, sizeof(bgp)) != 0, false);
	due("a peer being changed", memcmp(peers, peers_before, sizeof(peers)) != 0, false);

	list_delete(&bgp.peer);
	end();
}

int main(int argc, char **argv)
{
	rule_case("deterministic-med rule: not set, no peer needs it", false, false, BGP_CFG_OK,
		  NULL);
	rule_case("deterministic-med rule: not set, a peer needs it", false, true, BGP_CFG_OK,
		  NULL);
	rule_case("deterministic-med rule: set, no peer needs it", true, false, BGP_CFG_OK, NULL);
	rule_case("deterministic-med rule: set, a peer needs it", true, true, BGP_CFG_REFUSED,
		  IN_USE);

	adapter_case("deterministic-med check: not set, no peer needs it", false, false,
		     BGP_CFG_OK, NULL);
	adapter_case("deterministic-med check: not set, a peer needs it", false, true, BGP_CFG_OK,
		     NULL);
	adapter_case("deterministic-med check: set, no peer needs it", true, false, BGP_CFG_OK,
		     NULL);
	adapter_case("deterministic-med check: set, a peer needs it", true, true, BGP_CFG_REFUSED,
		     IN_USE);

	return failed;
}
