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
#include "policy_config.h"
#include "policy_chain.h"
#include "policy_hold.h"
#include "policy_prefix_set.h"
#include "policy_statement.h"
#include "vrf.h"

#include "pimd/pimd.h"
#include "pimd/pim_autorp.h"
#include "pimd/pim_dm.h"
#include "pimd/pim_iface.h"
#include "pimd/pim_instance.h"
#include "pimd/pim_nht.h"
#include "pimd/pim_policy_step.h"
#include "pimd/pim_rp.h"
#include "pimd/pim_ssm.h"
#include "pimd/pim_upstream.h"

enum effect { RP, SSM, DENSE, SPT, LOOKUP, CANDIDATE, EMBEDDED, PROXY, EFFECTS };

static const char *const effect_names[] = { "RP",	  "SSM",       "dense mode",  "SPT",
					    "RPF lookup", "candidate", "embedded RP", "proxy" };

static struct pim_instance pims[2];
static unsigned int counted[2][EFFECTS];
/* the list of the one lookup mode of an instance */
static struct policy_config *lookup_lists[2];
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

void pim_dm_range_reevaluate(struct pim_instance *pim)
{
	count(pim, DENSE);
}

void pim_upstream_spt_reevaluate(struct pim_instance *pim)
{
	count(pim, SPT);
}

bool pim_lookup_mode_any(struct pim_instance *pim, bool (*names)(const struct policy_config *list))
{
	return names(lookup_lists[pim - pims]);
}

void pim_lookup_mode_reevaluate(struct pim_instance *pim)
{
	count(pim, LOOKUP);
}

void pim_autorp_new_announcement(struct pim_instance *pim)
{
	count(pim, CANDIDATE);
}

#if PIM_IPV == 6
void pim_embedded_rp_reevaluate(struct pim_instance *pim)
{
	count(pim, EMBEDDED);
}
#endif

void pim_if_gm_proxy_reevaluate(struct interface *proxy_ifp)
{
	const struct pim_interface *pim_ifp = proxy_ifp->info;

	count(pim_ifp->pim, PROXY);
}

#define DO(effect) (1U << (effect))

/* The effects since the last question are those of each instance, once each and no other. */
static void check(const char *what, unsigned int first, unsigned int second)
{
	unsigned int expected[2][EFFECTS] = {};
	bool ok;

	for (unsigned int i = 0; i < EFFECTS; i++) {
		/* a daemon has one of these two */
		if (i == (PIM_IPV == 6 ? CANDIDATE : EMBEDDED))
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

/* The binding of a list, NULL for none. */
static void bind_list(struct policy_config **list, const char *name)
{
	struct policy_config *old = *list;

	*list = name ? policy_config_of(policy_object_hold_name(POLICY_PREFIXES, 0,
								POLICY_SPACE_CONFIG, name))
		     : NULL;
	if (old)
		policy_object_release(&old->obj);
}

/* The list has one prefix, which defines it. */
static void list_set(const char *name)
{
	struct policy_prefix_builder *builder = policy_prefix_builder_new();
	struct prefix prefix;

	assert(str2prefix(PIM_IPV == 4 ? "239.1.0.0/16" : "ff1e:1::/32", &prefix));
	assert(policy_prefix_builder_add(builder, &prefix, POLICY_PREFIX_ORLONGER, 0, 0));
	policy_config_prefixes_set(policy_config_define(POLICY_PREFIXES, name),
				   policy_prefix_builder_finish(builder, NULL));
}

static void list_drop(const char *name)
{
	policy_config_undefine(policy_config_find(POLICY_PREFIXES, name));
}

static void commit_end(void)
{
	policy_config_settle();
	policy_hold_end(NULL);
}

/* A commit that changes the lists of the names. */
static void change(const char *one, const char *other)
{
	policy_hold_begin();
	list_set(one);
	if (other)
		list_set(other);
	commit_end();
}

static void rp_add(struct pim_instance *pim, const char *name)
{
	struct rp_info *rp_info = XCALLOC(MTYPE_TMP, sizeof(*rp_info));

	bind_list(&rp_info->plist, name);
	listnode_add(pim->rp_list, rp_info);
}

static void rp_free(void *data)
{
	struct rp_info *rp_info = data;

	bind_list(&rp_info->plist, NULL);
	XFREE(MTYPE_TMP, rp_info);
}

#if PIM_IPV == 4
static struct pim_autorp autorps[2];

static void candidate_add(unsigned int instance, const char *address, const char *name)
{
	struct pim_autorp_rp *rp = XCALLOC(MTYPE_TMP, sizeof(*rp));

	assert(inet_aton(address, &rp->addr));
	bind_list(&rp->plist, name);
	pim_autorp_rp_add(&autorps[instance].candidate_rp_list, rp);
}

static void candidates_drop(unsigned int instance)
{
	struct pim_autorp_rp *rp;

	while ((rp = pim_autorp_rp_pop(&autorps[instance].candidate_rp_list))) {
		bind_list(&rp->plist, NULL);
		XFREE(MTYPE_TMP, rp);
	}
}
#endif

static void policy_bind(struct policy_chain **chain, const char *name)
{
	struct policy_chain *old = *chain;

	*chain = policy_chain_hold_names(POLICY_STATEMENT, &name, !!name);
	policy_chain_release(old);
}

/* Two interfaces of the second instance with the policy PROXY, one of them is a proxy. */
static struct pim_interface pim_ifps[2];

static void interfaces_start(void)
{
	static const char *const names[] = { "eth0", "eth1" };

	for (unsigned int i = 0; i < array_size(names); i++) {
		struct interface *ifp = if_get_by_name(names[i], pims[1].vrf->vrf_id,
						       pims[1].vrf->name);

		pim_ifps[i].pim = &pims[1];
		pim_ifps[i].gm_proxy = i == 0;
		policy_bind(&pim_ifps[i].gm_proxy_filter.policy, "PROXY");
		ifp->info = &pim_ifps[i];
	}
	/* one that pimd does not know */
	if_get_by_name("eth2", pims[1].vrf->vrf_id, pims[1].vrf->name);
}

/* A commit that changes the policy. */
static void change_policy(const char *name, enum policy_type verdict)
{
	struct policy_builder *builder = policy_builder_new();

	policy_hold_begin();
	policy_builder_entry(builder, "one", verdict);
	policy_config_statement_set(policy_config_define(POLICY_STATEMENT, name),
				    policy_builder_finish(builder), NULL);
	commit_end();
}

static void instances_start(void)
{
	static struct pim_ssm ssm[2];
	static struct pim_dm dm[2];

	for (unsigned int i = 0; i < 2; i++) {
		struct vrf *vrf = vrf_get(i ? 10 : VRF_DEFAULT, i ? "red" : VRF_DEFAULT_NAME);

		vrf->info = &pims[i];
		pims[i].vrf = vrf;
		pims[i].ssm_info = &ssm[i];
		pims[i].dm_info = &dm[i];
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
	bind_list(&ssm[0].plist, "SSM");
	bind_list(&dm[1].plist, "DENSE");
	bind_list(&pims[1].spt.plist, "SPT");
	bind_list(&lookup_lists[0], "LOOKUP");
#if PIM_IPV == 6
	bind_list(&pims[1].embedded_rp.group_list, "EMBEDDED");
#endif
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
		policy_bind(&pim_ifps[i].gm_proxy_filter.policy, NULL);
#if PIM_IPV == 4
		candidates_drop(i);
#endif
		list_delete(&pims[i].rp_list);
		bind_list(&pims[i].ssm_info->plist, NULL);
		bind_list(&pims[i].dm_info->plist, NULL);
		bind_list(&pims[i].spt.plist, NULL);
		bind_list(&lookup_lists[i], NULL);
#if PIM_IPV == 6
		bind_list(&pims[i].embedded_rp.group_list, NULL);
#endif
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
	change("DENSE", NULL);
	check("the list of the dense mode is asked again once", 0, DO(DENSE));
	change("SPT", NULL);
	check("the list of the switchover is asked again once", 0, DO(SPT));
	change("LOOKUP", NULL);
	check("the list of a lookup mode is asked again once", DO(LOOKUP), 0);
	change("CANDIDATE-1", NULL);
	check("the list of a candidate RP is announced once", DO(CANDIDATE), 0);
	change("EMBEDDED", NULL);
	check("the list of the embedded RPs is asked again once", 0, DO(EMBEDDED));
	change_policy("PROXY", POLICY_ACCEPT);
	check("the policy of a proxy is asked again once", 0, DO(PROXY));
	change_policy("NOBODY", POLICY_ACCEPT);
	check("a policy that nobody names does nothing", 0, 0);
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
	list_set("RP-1");
	commit_end();
	list_set("RP-2");
	check("nothing happens before the commit is over", 0, 0);
	commit_end();
	check("then all of it once", DO(RP), DO(RP));
}

/* One list for every binding of the first instance. */
static void shared_cases(void)
{
	rp_add(&pims[0], "ALL");
	bind_list(&pims[0].ssm_info->plist, "ALL");
	bind_list(&pims[0].dm_info->plist, "ALL");
	bind_list(&pims[0].spt.plist, "ALL");
#if PIM_IPV == 4
	candidate_add(0, "10.0.0.4", "ALL");
#endif
	change("ALL", NULL);
	check("a list that every binding names is one effect for each",
	      DO(RP) | DO(SSM) | DO(DENSE) | DO(SPT) | DO(CANDIDATE), 0);
	change("SSM", "SPT");
	check("a list that a binding had before does nothing for it", 0, DO(SPT));
	bind_list(&pims[0].ssm_info->plist, "SSM");
	bind_list(&pims[0].dm_info->plist, NULL);
	bind_list(&pims[0].spt.plist, NULL);
}

/* The list of a name comes and goes, and other things have the name. */
static void life_cases(void)
{
	policy_hold_begin();
	list_drop("SSM");
	list_drop("RP-1");
	commit_end();
	check("lists that go are one effect each", DO(RP) | DO(SSM), 0);

	change("SSM", NULL);
	check("a list that comes back is one effect", DO(SSM), 0);

	policy_hold_begin();
	list_drop("SSM");
	list_set("SSM");
	commit_end();
	check("a list that is replaced in one commit is one effect", DO(SSM), 0);

	policy_hold_begin();
	policy_config_define(POLICY_STATEMENT, "SSM");
	access_list_get(PIM_AFI, "RP-2");
	commit_end();
	check("a policy and an access list are asked for each packet", 0, 0);
}

int main(int argc, char **argv)
{
	cmd_init(0);
	access_list_init_new(true);
	pim_policy_step_init();
	instances_start();
	interfaces_start();

	binding_cases();
	together_cases();
	shared_cases();
	life_cases();

	pim_policy_step_finish();
	change("RP-2", "SSM");
	check("nothing happens behind the end of the daemon", 0, 0);

	instances_finish();
	policy_config_end();
	printf("end.\n");
	/* a leak report at exit ends the program without a flush */
	fflush(stdout);
	return failed ? 1 : 0;
}
