// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Who uses a policy or a list in bgpd: each place of the configuration that
 * names one is a user of it from the commit that names it to the one that ends
 * it, also when that one takes the neighbor, the group or the instance away.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "filter.h"
#include "northbound.h"
#include "policy_config.h"
#include "policy_module.h"
#include "printfrr.h"
#include "sockunion.h"
#include "vty.h"
#include "yang.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_af_cfg.h"
#include "bgpd/bgp_debug.h"
#include "bgpd/bgp_model.h"

#include "tests/bgpd/test_bgp_model_process.h"

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

static const struct frr_yang_module_info *const modules[] = {
	&frr_policy_info,
	&frr_bgp_cli_info,
};

#define BGP	 "/frr-vrf:vrf[name='default']/frr-bgp:bgp"
#define GROUP	 "/group[name='G']"
#define ALONE	 "/neighbor[address='192.0.2.2']"
#define MEMBER	 "/neighbor[address='192.0.2.3']"
#define UNICAST4 "/address-family/ipv4-unicast"

/* The places in the family of a neighbor or a group, with what must stand beside them. */
struct place {
	const char *leaf;
	struct {
		const char *leaf;
		const char *value;
	} beside[2];
};

static const struct place neighbor_places[] = {
	{ "import-policy" },
	{ "export-policy" },
	{ "allow-own-as-policy", { { "allow-own-as", "1" } } },
	{ "unsuppress-policy" },
	{ "conditional-advertisement/advertise-policy",
	  { { "conditional-advertisement/condition", "exist" },
	    { "conditional-advertisement/condition-policy[.='BESIDE']", NULL } } },
	{ "conditional-advertisement/condition-policy",
	  { { "conditional-advertisement/condition", "exist" },
	    { "conditional-advertisement/advertise-policy[.='BESIDE']", NULL } } },
	{ "default-originate/policy", { { "default-originate/enabled", "true" } } },
};

static const struct place instance_places[] = {
	{ "rib-policy" },
	{ "network[prefix='10.1.0.0/16']/policy" },
	{ "aggregate[prefix='10.2.0.0/16']/policy" },
	{ "aggregate[prefix='10.3.0.0/16']/suppress-policy" },
	{ "redistribute[protocol='static']/policy" },
	{ "vpn-leaking/import-policy" },
	{ "vpn-leaking/export-policy" },
};

static void edit(struct nb_config *candidate, enum nb_operation op, const char *xpath,
		 const char *value)
{
	if (nb_candidate_edit_config_change(candidate, op, xpath, value, false) == NB_CHANGE_OK)
		return;
	printf("   failed: %s\n", xpath);
	failed = 1;
}

static void commit(struct nb_config *candidate)
{
	struct nb_context context = { .client = NB_CLIENT_NONE };
	char errmsg[BUFSIZ] = "";

	if (nb_candidate_commit(context, candidate, errmsg, sizeof(errmsg)) != NB_OK) {
		printf("   refused: %s\n", errmsg);
		failed = 1;
	}
	nb_config_free(candidate);
}

/* The instance with a neighbor alone, a group and its member. */
#define INSTANCE                                                                                  \
	"{\"frr-vrf:vrf\":[{\"name\":\"default\",\"type\":\"shared\",\"frr-bgp:bgp\":{"           \
	"\"autonomous-system\":65001,\"group\":[{\"name\":\"G\",\"remote-as\":65003}],"           \
	"\"neighbor\":[{\"address\":\"192.0.2.2\",\"remote-as\":65002},"                          \
	"{\"address\":\"192.0.2.3\",\"group\":\"G\"}]}}]}"

/* The place names the policy name, and from no more (NULL: it named none). */
static void place_edit(struct nb_config *candidate, const char *owner, const struct place *place,
		       const char *from, const char *name)
{
	char xpath[XPATH_MAXLEN];

	for (unsigned int i = 0; i < array_size(place->beside) && place->beside[i].leaf; i++) {
		snprintfrr(xpath, sizeof(xpath), BGP "%s" UNICAST4 "/%s", owner,
			   place->beside[i].leaf);
		edit(candidate, NB_OP_MODIFY, xpath, place->beside[i].value);
	}
	if (from) {
		snprintfrr(xpath, sizeof(xpath), BGP "%s" UNICAST4 "/%s[.=%pSX]", owner,
			   place->leaf, from);
		edit(candidate, NB_OP_DESTROY, xpath, NULL);
	}
	snprintfrr(xpath, sizeof(xpath), BGP "%s" UNICAST4 "/%s[.=%pSX]", owner, place->leaf, name);
	edit(candidate, NB_OP_CREATE, xpath, NULL);
}

static void policy_edit(struct nb_config *candidate, const char *name, bool there)
{
	char xpath[XPATH_MAXLEN];

	snprintfrr(xpath, sizeof(xpath), "/frr-policy:policy/policy-statement[name=%pSX]", name);
	if (!there) {
		edit(candidate, NB_OP_DESTROY, xpath, NULL);
		return;
	}
	strlcat(xpath, "/entry[name='10']/action/type", sizeof(xpath));
	edit(candidate, NB_OP_MODIFY, xpath, "accept");
}

/* The holders of the policy, 0 when it is not there. */
static unsigned int policy_users(const char *name)
{
	const struct policy_config *policy = policy_config_find(POLICY_STATEMENT, name);

	return policy ? policy->obj.holds : 0;
}

/*
 * A policy that a place names: the commit that names it, one that makes the
 * policy anew, one that names another one, and the end of the whole instance.
 */
static void place_case(const char *what, const char *owner, const struct place *place)
{
	struct nb_config *candidate = nb_config_new(model_parsed(INSTANCE));
	unsigned int before, again, after;
	char name[192];

	policy_edit(candidate, "M", true);
	policy_edit(candidate, "N", true);
	policy_edit(candidate, "BESIDE", true);
	place_edit(candidate, owner, place, NULL, "M");
	commit(candidate);
	before = policy_users("M");

	candidate = nb_config_dup(running_config);
	policy_edit(candidate, "M", false);
	policy_edit(candidate, "M", true);
	edit(candidate, NB_OP_MODIFY,
	     "/frr-policy:policy/policy-statement[name='M']/entry[name='20']/action/type",
	     "reject");
	commit(candidate);
	again = policy_users("M");

	candidate = nb_config_dup(running_config);
	place_edit(candidate, owner, place, "M", "N");
	commit(candidate);
	after = policy_users("M");
	if (!before || before != again || after)
		printf("   users: %u, of the policy made anew %u, after the place %u\n", before,
		       again, after);
	snprintfrr(name, sizeof(name), "users: %s %s", what, place->leaf);
	check(name, before && before == again && !after);

	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_DESTROY, "/frr-vrf:vrf[name='default']/frr-bgp:bgp", NULL);
	commit(candidate);
	after = policy_users("N") + policy_users("BESIDE");
	if (after)
		printf("   users behind the instance: %u\n", after);
	snprintfrr(name, sizeof(name), "end: %s %s", what, place->leaf);
	check(name, !after);
}

/* Three places with one policy hold its one chain, until the last of them ends. */
static void shared_case(void)
{
	struct nb_config *candidate = nb_config_new(model_parsed(INSTANCE));
	unsigned int users[3];

	policy_edit(candidate, "M", true);
	policy_edit(candidate, "N", true);
	place_edit(candidate, ALONE, &neighbor_places[0], NULL, "M");
	place_edit(candidate, ALONE, &neighbor_places[1], NULL, "M");
	place_edit(candidate, "", &instance_places[0], NULL, "M");
	commit(candidate);
	users[0] = policy_users("M");

	candidate = nb_config_dup(running_config);
	place_edit(candidate, ALONE, &neighbor_places[1], "M", "N");
	commit(candidate);
	users[1] = policy_users("M");

	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_DESTROY, "/frr-vrf:vrf[name='default']/frr-bgp:bgp", NULL);
	commit(candidate);
	users[2] = policy_users("M");
	if (users[0] != 1 || users[1] != 1 || users[2])
		printf("   users: %u, %u, %u\n", users[0], users[1], users[2]);
	check("shared: a policy is held until the last place that names it ends",
	      users[0] == 1 && users[1] == 1 && !users[2]);
}

static void list_edit(struct nb_config *candidate, enum nb_operation op, const char *prefix)
{
	char xpath[XPATH_MAXLEN];

	snprintfrr(xpath, sizeof(xpath),
		   "/frr-policy:policy/prefix-list[name='D']/prefix[ip-prefix='%s'][type='exact']",
		   prefix);
	edit(candidate, op, xpath, NULL);
}

static bool debugged(const char *pfx)
{
	union sockunion su;
	struct prefix prefix;

	str2sockunion("192.0.2.2", &su);
	str2prefix(pfx, &prefix);
	return bgp_debug_update(peer_lookup(bgp_get_default(), &su), &prefix, NULL, 1);
}

/* The debug of a neighbor's updates with a prefix-list, given before the list is there. */
static void debug_case(void)
{
	struct nb_config *candidate = nb_config_new(model_parsed(INSTANCE));
	struct vty *vty = vty_new();
	bool ok;

	commit(candidate);
	vty->node = ENABLE_NODE;
	ok = cmd_execute(vty, "debug bgp updates in 192.0.2.2 prefix-list D", NULL, 0) ==
	     CMD_SUCCESS;
	check("debug: a list that is not there gives nothing", ok && !debugged("10.1.0.0/16"));

	candidate = nb_config_dup(running_config);
	list_edit(candidate, NB_OP_CREATE, "10.1.0.0/16");
	list_edit(candidate, NB_OP_CREATE, "2001:db8::/32");
	commit(candidate);
	check("debug: the list comes",
	      debugged("10.1.0.0/16") && !debugged("10.2.0.0/16") && debugged("2001:db8::/32"));

	candidate = nb_config_dup(running_config);
	list_edit(candidate, NB_OP_DESTROY, "10.1.0.0/16");
	list_edit(candidate, NB_OP_CREATE, "10.2.0.0/16");
	commit(candidate);
	check("debug: the list changes", !debugged("10.1.0.0/16") && debugged("10.2.0.0/16"));

	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_DESTROY, "/frr-policy:policy/prefix-list[name='D']", NULL);
	commit(candidate);
	check("debug: the list goes", !debugged("10.2.0.0/16") && !debugged("2001:db8::/32"));
	cmd_execute(vty, "no debug bgp updates in 192.0.2.2 prefix-list D", NULL, 0);
	vty_close(vty);
}

static bool access_list_held(const char *name)
{
	return policy_object_find(POLICY_ACCESS_LIST, AFI_IP, POLICY_SPACE_CONFIG, name) != NULL;
}

/*
 * The access-list of a distance, which nothing defines: it is there as long as
 * it is held. The instance is the one that debug_case() leaves.
 */
static void distance_case(void)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	struct bgp *bgp = bgp_get_default();
	struct nb_config *candidate;
	struct prefix from;
	bool ok;

	str2prefix("192.0.2.0/24", &from);
	bgp_af_distance_source_set(bgp, AFI_IP, SAFI_UNICAST, &from, 50, "NEAR");
	ok = access_list_held("NEAR");
	bgp_af_distance_source_set(bgp, AFI_IP, SAFI_UNICAST, &from, 50, "FAR");
	check("distance: another access-list",
	      ok && !access_list_held("NEAR") && access_list_held("FAR"));
	bgp_af_distance_source_unset(bgp, AFI_IP, SAFI_UNICAST, &from, 50, &out);
	bgp_cfg_out_fini(&out);
	check("distance: its end", !access_list_held("FAR"));

	bgp_af_distance_source_set(bgp, AFI_IP, SAFI_UNICAST, &from, 50, "NEAR");
	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_DESTROY, "/frr-vrf:vrf[name='default']/frr-bgp:bgp", NULL);
	commit(candidate);
	check("distance: the end of the instance", !access_list_held("NEAR"));
}

int main(void)
{
	unsigned int i;

	model_process_modules_set(modules, array_size(modules));
	model_process_startup();

	for (i = 0; i < array_size(neighbor_places); i++) {
		place_case("neighbor", ALONE, &neighbor_places[i]);
		place_case("group", GROUP, &neighbor_places[i]);
	}
	for (i = 0; i < array_size(instance_places); i++)
		place_case("instance", "", &instance_places[i]);
	shared_case();
	debug_case();
	distance_case();
	model_process_shutdown();

	printf("end.\n");
	/* a leak report at exit ends the program without a flush */
	fflush(stdout);
	return failed;
}
