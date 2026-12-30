// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The policies that the filters of pimd and pim6d name. Only the daemon has
 * these bindings, so it refuses a commit of /policy that leaves one of them with
 * a policy that a filter can not apply, and a binding that names such a policy.
 * A policy that is not there is taken at both.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "debug.h"
#include "frrevent.h"
#include "northbound.h"
#include "policy_config.h"
#include "policy_hold.h"
#include "policy_module.h"
#include "printfrr.h"
#include "yang.h"

#include "pimd/pimd.h"
#include "pimd/pim_nb.h"
#include "pimd/pim_policy_bind.h"
#include "pimd/pim_policy_clauses.h"

#define PIM_XPATH                                                                                 \
	"/frr-routing:routing/control-plane-protocols/control-plane-protocol[type='frr-pim:pimd'][name='pim'][vrf='default']/frr-pim:pim"
#define GMP_XPATH   "/frr-interface:lib/interface[name='eth0']/frr-gmp:gmp"
#define ENTRY_XPATH "/frr-policy:policy/policy-statement[name=%pSX]/entry[name='ten']/%s"

#define OTHER_AF (PIM_IPV == 4 ? "frr-routing:ipv6" : "frr-routing:ipv4")

/* The modules of the bindings, without the callbacks of the daemon. */
#define MODULE(var, module)                                                                       \
	static const struct frr_yang_module_info var = {                                          \
		.name = module,                                                                   \
		.ignore_cfg_cbs = true,                                                           \
		.nodes = { { .xpath = NULL } },                                                   \
	}

MODULE(interface_module, "frr-interface");
MODULE(vrf_module, "frr-vrf");
MODULE(routing_module, "frr-routing");
MODULE(pim_module, "frr-pim");
MODULE(gmp_module, "frr-gmp");
#if PIM_IPV == 4
MODULE(rp_module, "frr-pim-rp");
#endif

static const struct frr_yang_module_info *const modules[] = {
	&frr_policy_info, &interface_module, &vrf_module,
	&routing_module,  &pim_module,	     &gmp_module,
#if PIM_IPV == 4
	&rp_module,
#endif
};

/* A binding: what has it for each address family, and the leaf as a refusal names it. */
static const struct binding {
	const char *name, *parent, *leaf;
} bindings[] = {
	{ "the filter of joins", PIM_XPATH, "pim-join-policy" },
	{ "the filter of reports", GMP_XPATH, "policy" },
	{ "the filter of the proxy", GMP_XPATH, "proxy-policy" },
};

static struct nb_config *candidate;
static int failed;

static void check(const char *who, const char *what, bool ok)
{
	printf("%s: %s: %s\n", who, what, ok ? "OK" : "failed!");
	if (!ok)
		failed++;
}

static void edit(enum nb_operation op, const char *xpath, const char *value)
{
	if (!candidate)
		candidate = nb_config_dup(running_config);
	if (nb_candidate_edit_config_change(candidate, op, xpath, value, false) != NB_CHANGE_OK) {
		printf("   not edited: %s\n", xpath);
		failed++;
	}
}

/* An entry that accepts, with one leaf more. */
static void policy_edit(const char *policy, const char *leaf, const char *value)
{
	char xpath[XPATH_MAXLEN];

	snprintfrr(xpath, sizeof(xpath), ENTRY_XPATH, policy, "action/type");
	edit(NB_OP_MODIFY, xpath, "accept");
	snprintfrr(xpath, sizeof(xpath), ENTRY_XPATH, policy, leaf);
	edit(NB_OP_MODIFY, xpath, value);
}

static void policy_remove(const char *policy)
{
	char xpath[XPATH_MAXLEN];

	snprintfrr(xpath, sizeof(xpath), "/frr-policy:policy/policy-statement[name=%pSX]", policy);
	edit(NB_OP_DESTROY, xpath, NULL);
}

static void binding_xpath(const struct binding *binding, const char *family, char *xpath,
			  size_t len)
{
	snprintfrr(xpath, len, "%s/address-family[address-family=%pSX]/%s", binding->parent,
		   family, binding->leaf);
}

/* NULL takes the binding away. */
static void bind_edit(const struct binding *binding, const char *family, const char *policy)
{
	char xpath[XPATH_MAXLEN];

	binding_xpath(binding, family, xpath, sizeof(xpath));
	edit(policy ? NB_OP_MODIFY : NB_OP_DESTROY, xpath, policy);
}

static bool commit(char *errmsg, size_t len)
{
	struct nb_context context = { .client = NB_CLIENT_NONE };
	int ret;

	errmsg[0] = '\0';
	ret = nb_candidate_commit(context, candidate, errmsg, len);
	nb_config_free(candidate);
	candidate = NULL;
	return ret == NB_OK;
}

static bool commits(void)
{
	char errmsg[BUFSIZ];

	if (commit(errmsg, sizeof(errmsg)))
		return true;
	printf("   refused: %s\n", errmsg);
	return false;
}

/* The refusal names the leaf and says why. */
static bool refused(const char *leaf, const char *reason)
{
	char errmsg[BUFSIZ];

	if (commit(errmsg, sizeof(errmsg))) {
		printf("   taken\n");
		return false;
	}
	printf("   %s\n", errmsg);
	return strstr(errmsg, leaf) && strstr(errmsg, reason);
}

/* What the callback of the binding asks, for the candidate that is not committed. */
static bool binding_taken(const struct binding *binding)
{
	char xpath[XPATH_MAXLEN], errmsg[BUFSIZ] = "";
	bool ok;

	binding_xpath(binding, FRR_PIM_AF_XPATH_VAL, xpath, sizeof(xpath));
	ok = pim_policy_binding_check(yang_dnode_get(candidate->dnode, xpath), errmsg,
				      sizeof(errmsg));
	if (!ok && !strstr(errmsg, binding->leaf)) {
		printf("   without its leaf: %s\n", errmsg);
		failed++;
	}
	return ok;
}

static void binding_cases(const struct binding *binding)
{
	policy_edit("BGP", "action/metric/set", "igp");
	check(binding->name, "a policy that it does not name is not refused", commits());

	bind_edit(binding, FRR_PIM_AF_XPATH_VAL, "BGP");
	check(binding->name, "the binding of a policy that it can not apply is refused",
	      !binding_taken(binding));
	bind_edit(binding, FRR_PIM_AF_XPATH_VAL, "ABSENT");
	check(binding->name, "the binding of a policy that is not there is taken",
	      binding_taken(binding) && commits());

	policy_edit("ABSENT", "action/metric/set", "igp");
	check(binding->name, "a commit that brings it with an action is refused",
	      refused(binding->leaf, "ABSENT"));
	policy_edit("ABSENT", "from/tag", "7");
	check(binding->name, "a commit that brings it with a condition of another place is refused",
	      refused(binding->leaf, "ABSENT"));
	policy_edit("ABSENT", "from/multicast/group-address",
		    PIM_IPV == 4 ? "239.1.1.1" : "ff1e::1");
	policy_edit("ABSENT", "from/multicast/interface", "eth1");
	check(binding->name, "a commit that brings it with its own conditions is taken", commits());

	policy_edit("ABSENT", "action/metric/set", "7");
	check(binding->name, "a commit that adds an action to it is refused",
	      refused(binding->leaf, "ABSENT"));
	policy_remove("ABSENT");
	check(binding->name, "a commit that takes it away is taken", commits());

	bind_edit(binding, FRR_PIM_AF_XPATH_VAL, NULL);
	bind_edit(binding, OTHER_AF, "ABSENT");
	policy_edit("ABSENT", "action/metric/set", "igp");
	check(binding->name, "the binding of the other family is for the other daemon", commits());

	bind_edit(binding, OTHER_AF, NULL);
	policy_remove("ABSENT");
	policy_remove("BGP");
	if (!commits())
		failed++;
}

#if PIM_IPV == 4
#define AUTORP_XPATH                                                                              \
	PIM_XPATH "/address-family[address-family='frr-routing:ipv4']/frr-pim-rp:rp/auto-rp"

/* Candidate number i with a group, or with a list. */
static void candidate_edit(unsigned int i, const char *leaf, const char *value)
{
	char xpath[XPATH_MAXLEN];

	snprintfrr(xpath, sizeof(xpath),
		   AUTORP_XPATH "/candidate-rp-list[rp-address='10.1.%u.%u']/%s", i / 256, i % 256,
		   leaf);
	edit(NB_OP_MODIFY, xpath, value);
}

/* The entries from first up to end of a list, each a group of its own. */
static void list_edit(const char *name, unsigned int first, unsigned int end, const char *type)
{
	char xpath[XPATH_MAXLEN];

	for (unsigned int i = first; i < end; i++) {
		snprintfrr(xpath, sizeof(xpath),
			   "/frr-policy:policy/prefix-list[name=%pSX]/prefix[ip-prefix='239.%u.%u.0/24'][type=%pSX]",
			   name, i / 256, i % 256, type);
		edit(NB_OP_CREATE, xpath, NULL);
	}
}

/* What the commit is asked about the candidates: taken with why NULL, else refused with it. */
static bool candidates_are(const char *why)
{
	char errmsg[BUFSIZ] = "";
	bool ok;

	ok = pim_autorp_candidates_check(yang_dnode_get(candidate->dnode, AUTORP_XPATH), errmsg,
					 sizeof(errmsg));
	if (!ok)
		printf("   %s\n", errmsg);
	return why ? !ok && strstr(errmsg, why) : ok;
}

static void candidates_drop(void)
{
	nb_config_free(candidate);
	candidate = NULL;
}

static void autorp_cases(void)
{
	static const char who[] = "the announcement of Auto-RP";

	for (unsigned int i = 0; i < 255; i++)
		candidate_edit(i, "group", "239.1.0.0/16");
	check(who, "255 candidates are taken", candidates_are(NULL));
	candidate_edit(255, "prefix-list", "ABSENT");
	check(who, "one more without a group is taken", candidates_are(NULL));
	list_edit("ABSENT", 0, 1, "exact");
	check(who, "one more whose list gets a group is refused",
	      candidates_are("256 candidate RPs, an Auto-RP message has room for 255"));
	candidates_drop();

	candidate_edit(0, "prefix-list", "MANY");
	list_edit("MANY", 0, 255, "exact");
	list_edit("MANY", 0, 255, "orlonger");
	edit(NB_OP_CREATE,
	     "/frr-policy:policy/prefix-list[name='MANY']/prefix[ip-prefix='10.0.0.0/8'][type='exact']",
	     NULL);
	edit(NB_OP_CREATE,
	     "/frr-policy:policy/prefix-list[name='MANY']/prefix[ip-prefix='ff1e::/64'][type='exact']",
	     NULL);
	check(who, "a list with 255 groups is taken", candidates_are(NULL));
	for (unsigned int i = 1; i < 42; i++)
		candidate_edit(i, "prefix-list", "MANY");
	check(who, "42 candidates with 255 groups are taken", candidates_are(NULL));
	/* 8 and 42 times 6 and 255 times 6 are 64520, which leaves room for 987 bytes */
	list_edit("REST", 0, 163, "exact");
	candidate_edit(42, "prefix-list", "REST");
	check(who, "as many bytes as there is room for are taken", candidates_are(NULL));
	list_edit("REST", 163, 164, "exact");
	check(who, "one group more is refused",
	      candidates_are("take 65510 bytes, an Auto-RP message has room for 65507"));
	list_edit("MANY", 255, 256, "exact");
	check(who, "a list with 256 groups is refused",
	      candidates_are(
		      "candidate RP 10.1.0.0: prefix-list MANY has 256 groups, an Auto-RP message has room for 255 of an RP"));
	candidates_drop();
}
#endif

static void step_none(void)
{
}

int main(int argc, char **argv)
{
	struct event_loop *loop = event_master_create(NULL);

	setvbuf(stdout, NULL, _IOLBF, 0);
	cmd_init(1);
	debug_init();
	policy_module_start(&pim_policy_daemon, pim_policy_vote);
	policy_hold_step_set(step_none);
	nb_init(loop, modules, array_size(modules), false);

	edit(NB_OP_CREATE, "/frr-vrf:vrf[name='default']", NULL);
	if (!commits())
		return 1;
	for (size_t i = 0; i < array_size(bindings); i++)
		binding_cases(&bindings[i]);
#if PIM_IPV == 4
	autorp_cases();
#endif

	policy_hold_step_set(NULL);
	policy_config_end();
	nb_terminate();
	yang_terminate();
	cmd_terminate();
	event_master_free(loop);
	printf("end.\n");
	return failed ? 1 : 0;
}
