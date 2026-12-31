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

static const struct frr_yang_module_info *const modules[] = {
	&frr_policy_info, &interface_module, &vrf_module,
	&routing_module,  &pim_module,	     &gmp_module,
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

	policy_hold_step_set(NULL);
	policy_config_end();
	nb_terminate();
	yang_terminate();
	cmd_terminate();
	event_master_free(loop);
	printf("end.\n");
	return failed ? 1 : 0;
}
