// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What pimd and pim6d do about the prefix lists that a commit changed: each
 * binding that has a state made from a list is acted on once for a commit, in
 * its instance alone, however many of its lists changed. Built once for each
 * daemon.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "filter.h"
#include "linklist.h"
#include "memory.h"
#include "plist.h"
#include "plist_int.h"
#include "policy_hold.h"
#include "policy_object.h"
#include "routemap.h"
#include "vrf.h"

#include "pimd/pimd.h"
#include "pimd/pim_autorp.h"
#include "pimd/pim_instance.h"
#include "pimd/pim_policy_step.h"
#include "pimd/pim_rp.h"
#include "pimd/pim_ssm.h"
#include "pimd/pim_upstream.h"

#define OTHER_AFI (PIM_AFI == AFI_IP ? AFI_IP6 : AFI_IP)

enum effect { RP, SSM, SPT, CANDIDATE, EFFECTS };

static const char *const effect_names[] = { "RP", "SSM", "SPT", "candidate" };

static struct pim_instance pims[2];
static unsigned int counted[2][EFFECTS];
static int failed;

static void count(const struct pim_instance *pim, enum effect effect)
{
	counted[pim - pims][effect]++;
}

void pim_rp_refresh_group_to_rp_mapping(struct pim_instance *pim)
{
	count(pim, RP);
}

void pim_ssm_range_reevaluate(struct pim_instance *pim)
{
	count(pim, SSM);
}

void pim_upstream_remove_lhr_star_pimreg(struct pim_instance *pim, struct prefix_list *plist)
{
	/* the list that the instance has */
	assert(plist && plist == pim->spt.plist);
	count(pim, SPT);
}

void pim_autorp_new_announcement(struct pim_instance *pim)
{
	count(pim, CANDIDATE);
}

#define DO(effect) (1U << (effect))

/* The effects since the last question are those of each instance, once each and no other. */
static void check(const char *what, unsigned int first, unsigned int second)
{
	unsigned int expected[2][EFFECTS] = {};
	bool ok;

	for (unsigned int i = 0; i < EFFECTS; i++) {
		if (i == CANDIDATE && PIM_IPV == 6)
			continue;
		expected[0][i] = !!(first & DO(i));
		expected[1][i] = !!(second & DO(i));
	}
	ok = !memcmp(counted, expected, sizeof(counted));
	printf("%s: %s\n", what, ok ? "OK" : "failed!");
	for (unsigned int i = 0; !ok && i < 2; i++)
		for (unsigned int j = 0; j < EFFECTS; j++)
			if (counted[i][j] != expected[i][j])
				printf("   instance %u, %s: %u for %u\n", i, effect_names[j],
				       counted[i][j], expected[i][j]);
	if (!ok)
		failed++;
	memset(counted, 0, sizeof(counted));
}

/* One more entry for the list, which is defined by it. */
static void entry_add(afi_t afi, unsigned int space, const char *name)
{
	struct prefix_list *plist = prefix_list_get(afi, space, name);
	struct prefix_list_entry *entry = prefix_list_entry_new();

	entry->seq = prefix_new_seq_get(plist);
	entry->type = PREFIX_PERMIT;
	assert(str2prefix(afi == AFI_IP ? "239.1.0.0/16" : "ff1e:1::/32", &entry->prefix));
	policy_object_edit(&plist->obj, NULL, entry);
	prefix_list_changed(plist);
}

/* A commit that changes the lists of the names. */
static void change(const char *one, const char *other)
{
	policy_hold_begin();
	entry_add(PIM_AFI, POLICY_SPACE_CONFIG, one);
	if (other)
		entry_add(PIM_AFI, POLICY_SPACE_CONFIG, other);
	policy_hold_end(NULL, NULL);
}

static void rp_add(struct pim_instance *pim, const char *name)
{
	struct rp_info *rp_info = XCALLOC(MTYPE_TMP, sizeof(*rp_info));

	prefix_list_bind(&rp_info->plist, PIM_AFI, name);
	listnode_add(pim->rp_list, rp_info);
}

static void rp_free(void *data)
{
	struct rp_info *rp_info = data;

	prefix_list_bind(&rp_info->plist, PIM_AFI, NULL);
	XFREE(MTYPE_TMP, rp_info);
}

#if PIM_IPV == 4
static struct pim_autorp autorps[2];

static void candidate_add(unsigned int instance, const char *address, const char *name)
{
	struct pim_autorp_rp *rp = XCALLOC(MTYPE_TMP, sizeof(*rp));

	assert(inet_aton(address, &rp->addr));
	prefix_list_bind(&rp->plist, AFI_IP, name);
	pim_autorp_rp_add(&autorps[instance].candidate_rp_list, rp);
}

static void candidates_drop(unsigned int instance)
{
	struct pim_autorp_rp *rp;

	while ((rp = pim_autorp_rp_pop(&autorps[instance].candidate_rp_list))) {
		prefix_list_bind(&rp->plist, AFI_IP, NULL);
		XFREE(MTYPE_TMP, rp);
	}
}
#endif

static void instances_start(void)
{
	static struct pim_ssm ssm[2];

	for (unsigned int i = 0; i < 2; i++) {
		struct vrf *vrf = vrf_get(i ? 10 : VRF_DEFAULT, i ? "red" : VRF_DEFAULT_NAME);

		vrf->info = &pims[i];
		pims[i].vrf = vrf;
		pims[i].ssm_info = &ssm[i];
		pims[i].rp_list = list_new();
		pims[i].rp_list->del = rp_free;
	}
	/* a VRF that has no instance */
	vrf_get(11, "blue");

	/* an RP for a group and two for lists, one of which is that of the other instance too */
	rp_add(&pims[0], NULL);
	rp_add(&pims[0], "RP-1");
	rp_add(&pims[0], "RP-2");
	rp_add(&pims[1], "RP-2");
	prefix_list_bind(&ssm[0].plist, PIM_AFI, "SSM");
	prefix_list_bind(&pims[1].spt.plist, PIM_AFI, "SPT");
#if PIM_IPV == 4
	for (unsigned int i = 0; i < 2; i++)
		pim_autorp_rp_init(&autorps[i].candidate_rp_list);
	/* the second instance starts without Auto-RP */
	pims[0].autorp = &autorps[0];
	candidate_add(0, "10.0.0.1", NULL);
	candidate_add(0, "10.0.0.2", "CANDIDATE-1");
	candidate_add(0, "10.0.0.3", "CANDIDATE-2");
	candidate_add(1, "10.0.0.2", "CANDIDATE-1");
#endif
}

static void instances_finish(void)
{
	for (unsigned int i = 0; i < 2; i++) {
#if PIM_IPV == 4
		candidates_drop(i);
#endif
		list_delete(&pims[i].rp_list);
		prefix_list_bind(&pims[i].ssm_info->plist, PIM_AFI, NULL);
		prefix_list_bind(&pims[i].spt.plist, PIM_AFI, NULL);
		pims[i].vrf->info = NULL;
	}
}

static void binding_cases(void)
{
	change("RP-1", NULL);
	check("the list of an RP maps the groups of its instance once", DO(RP), 0);
	change("RP-2", NULL);
	check("a list that two instances name maps the groups of both", DO(RP), DO(RP));
	change("SSM", NULL);
	check("the list of the SSM range is asked again once", DO(SSM), 0);
	change("SPT", NULL);
	check("the list of the switchover is asked again once", 0, DO(SPT));
	change("CANDIDATE-1", NULL);
	check("the list of a candidate RP is announced once", DO(CANDIDATE), 0);
	change("NOBODY", NULL);
	check("a list that nobody names does nothing", 0, 0);
}

static void together_cases(void)
{
	change("RP-1", "RP-2");
	check("the lists of two RPs are one mapping of the groups", DO(RP), DO(RP));
	change("CANDIDATE-1", "CANDIDATE-2");
	check("the lists of two candidates are one announcement", DO(CANDIDATE), 0);
	change("RP-1", "SSM");
	check("the lists of two kinds are one effect each", DO(RP) | DO(SSM), 0);
	change("SSM", "SPT");
	check("the lists of two instances are one effect in each", DO(SSM), DO(SPT));
	change("RP-1", "RP-1");
	check("two entries of one list are one change", DO(RP), 0);

	policy_hold_begin();
	policy_hold_begin();
	entry_add(PIM_AFI, POLICY_SPACE_CONFIG, "RP-1");
	policy_hold_end(NULL, NULL);
	entry_add(PIM_AFI, POLICY_SPACE_CONFIG, "RP-2");
	check("nothing happens before the commit is over", 0, 0);
	policy_hold_end(NULL, NULL);
	check("then all of it once", DO(RP), DO(RP));
}

/* One list for every binding of the first instance. */
static void shared_cases(void)
{
	rp_add(&pims[0], "ALL");
	prefix_list_bind(&pims[0].ssm_info->plist, PIM_AFI, "ALL");
	prefix_list_bind(&pims[0].spt.plist, PIM_AFI, "ALL");
#if PIM_IPV == 4
	candidate_add(0, "10.0.0.4", "ALL");
#endif
	change("ALL", NULL);
	check("a list that every binding names is one effect for each",
	      DO(RP) | DO(SSM) | DO(SPT) | DO(CANDIDATE), 0);
	change("SSM", "SPT");
	check("a list that a binding had before does nothing for it", 0, DO(SPT));
	prefix_list_bind(&pims[0].ssm_info->plist, PIM_AFI, "SSM");
	prefix_list_bind(&pims[0].spt.plist, PIM_AFI, NULL);
}

/* The list of a name comes and goes, and other things have the name. */
static void life_cases(void)
{
	policy_hold_begin();
	prefix_list_delete(prefix_list_lookup(PIM_AFI, "SSM"));
	prefix_list_delete(prefix_list_lookup(PIM_AFI, "RP-1"));
	policy_hold_end(NULL, NULL);
	check("lists that go are one effect each", DO(RP) | DO(SSM), 0);

	change("SSM", NULL);
	check("a list that comes back is one effect", DO(SSM), 0);

	policy_hold_begin();
	prefix_list_delete(prefix_list_lookup(PIM_AFI, "SSM"));
	entry_add(PIM_AFI, POLICY_SPACE_CONFIG, "SSM");
	policy_hold_end(NULL, NULL);
	check("a list that is replaced in one commit is one effect", DO(SSM), 0);

	policy_hold_begin();
	entry_add(OTHER_AFI, POLICY_SPACE_CONFIG, "RP-2");
	entry_add(OTHER_AFI, POLICY_SPACE_CONFIG, "SSM");
	entry_add(OTHER_AFI, POLICY_SPACE_CONFIG, "SPT");
	policy_hold_end(NULL, NULL);
	check("a list of the other family is another one", 0, 0);

	entry_add(PIM_AFI, prefix_list_space_new(), "SSM");
	check("a list that the daemon makes is another one", 0, 0);

	entry_add(PIM_AFI, POLICY_SPACE_CONFIG, "RP-1");
	check("a change without a commit acts at once", DO(RP), 0);

	policy_hold_begin();
	route_map_get("SSM");
	access_list_get(PIM_AFI, "RP-2");
	policy_hold_end(NULL, NULL);
	check("a route-map and an access list are asked for each packet", 0, 0);
}

int main(int argc, char **argv)
{
	cmd_init(0);
	access_list_init_new(true);
	prefix_list_init();
	route_map_init_new(true);
	pim_policy_step_init();
	instances_start();

	binding_cases();
	together_cases();
	shared_cases();
	life_cases();

	pim_policy_step_finish();
	change("RP-2", "SSM");
	check("nothing happens behind the end of the daemon", 0, 0);

	instances_finish();
	route_map_finish();
	printf("end.\n");
	/* a leak report at exit ends the program without a flush */
	fflush(stdout);
	return failed ? 1 : 0;
}
