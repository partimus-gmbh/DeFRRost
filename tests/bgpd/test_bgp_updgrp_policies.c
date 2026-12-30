// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Which policies of two neighbors make them two update groups: those on the
 * way out, by what they name. Two established neighbors differ in nothing but
 * the one place that a case is about. A place that names a policy at one of
 * them alone, and one that names another policy, is asked at each place of the
 * family. The condition of a conditional advertisement separates no groups,
 * its result does (update_type), and neither does a policy on the way in.
 *
 * A policy that asks to which neighbor the route goes (sent-to) is asked once for
 * each: its neighbor is alone in its group, and the announcing gives that
 * neighbor to the policy. Each way into such a group and out of it is a case:
 * the policy changes while it runs, the neighbor names another chain, the
 * condition stands in the second policy of the chain or in one that is called,
 * and two neighbors name the same chain.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "northbound.h"
#include "policy_config.h"
#include "policy_module.h"
#include "printfrr.h"
#include "sockunion.h"
#include "yang.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_model.h"
#include "bgpd/bgp_updgrp.h"

#include "tests/bgpd/test_bgp_model_process.h"

static int failed;

static void check(const char *place, const char *what, bool ok)
{
	printf("%s: %s: %s\n", place, what, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

static const struct frr_yang_module_info *const modules[] = {
	&frr_policy_info,
	&frr_bgp_cli_info,
};

#define UNICAST4 "/address-family/ipv4-unicast"
#define NEIGHBOR "/frr-vrf:vrf[name='default']/frr-bgp:bgp/neighbor[address=%pSX]" UNICAST4 "/%s"

/* two neighbors of one AS */
#define INSTANCE                                                                                  \
	"{\"frr-vrf:vrf\":[{\"name\":\"default\",\"type\":\"shared\",\"frr-bgp:bgp\":{"           \
	"\"autonomous-system\":65001,\"neighbor\":["                                              \
	"{\"address\":\"192.0.2.2\",\"remote-as\":65002},"                                        \
	"{\"address\":\"192.0.2.3\",\"remote-as\":65002}]}}]}"

static const char *const address[2] = { "192.0.2.2", "192.0.2.3" };
static struct peer *neighbor[2];

struct beside {
	const char *leaf;
	const char *value;
};

/* The places of a neighbor's family, and whether they separate groups. */
static const struct place {
	const char *leaf;
	bool separates;
	/* a chain of policies, else one list */
	bool chain;
	/* what both neighbors have beside it */
	struct beside beside[2];
} places[] = {
	{ "export-policy", true, true },
	{ "unsuppress-policy", true, true },
	{ "conditional-advertisement/advertise-policy",
	  true,
	  true,
	  { { "conditional-advertisement/condition", "exist" },
	    { "conditional-advertisement/condition-policy[.='BESIDE']", NULL } } },
	{ "conditional-advertisement/condition-policy",
	  false,
	  true,
	  { { "conditional-advertisement/condition", "exist" },
	    { "conditional-advertisement/advertise-policy[.='BESIDE']", NULL } } },
	{ "default-originate/policy", true, true, { { "default-originate/enabled", "true" } } },
	{ "export-prefix-list", true },
	{ "export-as-path-list", true },
	{ "import-policy", false, true },
	{ "allow-own-as-policy", false, true, { { "allow-own-as", "1" } } },
	{ "import-prefix-list", false },
};

static const char *const names[] = { "FIRST", "SECOND", "BESIDE" };

static struct nb_config *candidate;

static void edit(enum nb_operation op, const char *value, const char *fmt, ...) PRINTFRR(3, 4);
static void edit(enum nb_operation op, const char *value, const char *fmt, ...)
{
	char xpath[XPATH_MAXLEN];
	va_list ap;

	va_start(ap, fmt);
	vsnprintfrr(xpath, sizeof(xpath), fmt, ap);
	va_end(ap);
	if (nb_candidate_edit_config_change(candidate, op, xpath, value, false) == NB_CHANGE_OK)
		return;
	printf("   failed: %s\n", xpath);
	failed = 1;
}

static void commit(void)
{
	struct nb_context context = { .client = NB_CLIENT_NONE };
	char errmsg[BUFSIZ] = "";

	if (nb_candidate_commit(context, candidate, errmsg, sizeof(errmsg)) != NB_OK) {
		printf("   refused: %s\n", errmsg);
		failed = 1;
	}
	nb_config_free(candidate);
	candidate = nb_config_dup(running_config);
}

static struct update_group *group_of(struct peer *peer)
{
	struct peer_af *paf = peer_af_find(peer, AFI_IP, SAFI_UNICAST);

	update_group_adjust_peer(paf);
	assert(PAF_SUBGRP(paf));
	return PAF_SUBGRP(paf)->update_group;
}

static bool one_group(void)
{
	struct update_group *first;

	/* the second one can take the first out of the group that both had */
	group_of(neighbor[0]);
	group_of(neighbor[1]);
	first = group_of(neighbor[0]);
	return first == group_of(neighbor[1]);
}

static void place_name(unsigned int which, const struct place *place, const char *name)
{
	char chain[XPATH_MAXLEN];

	if (!place->chain) {
		edit(name ? NB_OP_MODIFY : NB_OP_DESTROY, name, NEIGHBOR, address[which],
		     place->leaf);
		return;
	}
	for (unsigned int i = 0; i < array_size(names); i++) {
		snprintfrr(chain, sizeof(chain), "%s[.=%pSX]", place->leaf, names[i]);
		if (yang_dnode_existsf(candidate->dnode, NEIGHBOR, address[which], chain))
			edit(NB_OP_DESTROY, NULL, NEIGHBOR, address[which], chain);
	}
	if (!name)
		return;
	snprintfrr(chain, sizeof(chain), "%s[.=%pSX]", place->leaf, name);
	edit(NB_OP_CREATE, NULL, NEIGHBOR, address[which], chain);
}

static void place_case(const struct place *place)
{
	unsigned int i, j;

	for (i = 0; i < 2; i++) {
		for (j = 0; j < array_size(place->beside) && place->beside[j].leaf; j++)
			edit(place->beside[j].value ? NB_OP_MODIFY : NB_OP_CREATE,
			     place->beside[j].value, NEIGHBOR, address[i], place->beside[j].leaf);
		place_name(i, place, "FIRST");
	}
	commit();
	check(place->leaf, "the same name is one group", one_group());

	place_name(1, place, "SECOND");
	commit();
	check(place->leaf,
	      place->separates ? "another name is another group" : "another name is the same group",
	      one_group() == !place->separates);

	place_name(0, place, "SECOND");
	commit();
	check(place->leaf, "both move to it and are one group", one_group());

	/* the policies of a condition stand together */
	if (!strstr(place->leaf, "conditional-advertisement")) {
		place_name(1, place, NULL);
		commit();
		check(place->leaf,
		      place->separates ? "one without a name is another group"
				       : "one without a name is the same group",
		      one_group() == !place->separates);
		place_name(0, place, NULL);
	} else {
		for (i = 0; i < 2; i++) {
			place_name(i, place, NULL);
			edit(NB_OP_DESTROY, NULL, NEIGHBOR, address[i],
			     "conditional-advertisement/condition");
		}
	}
	for (i = 0; i < 2; i++)
		for (j = 0; j < array_size(place->beside) && place->beside[j].leaf; j++)
			if (strcmp(place->beside[j].leaf, "conditional-advertisement/condition"))
				edit(NB_OP_DESTROY, NULL, NEIGHBOR, address[i],
				     place->beside[j].leaf);
	commit();
	check(place->leaf, "both without one are one group", one_group());
}

#define POLICY "/frr-policy:policy/policy-statement[name=%pSX]"
#define LIST   "/frr-policy:policy/%s[name=%pSX]"

static void policies_made(void)
{
	unsigned int i;

	for (i = 0; i < array_size(names); i++) {
		edit(NB_OP_MODIFY, "accept", POLICY "/entry[name='10']/action/type", names[i]);
		edit(NB_OP_CREATE, NULL, LIST "/prefix[ip-prefix='10.0.0.0/8'][type='exact']",
		     "prefix-list", names[i]);
		edit(NB_OP_MODIFY, "permit", LIST "/entry[name='10']/action", "as-path-list",
		     names[i]);
		edit(NB_OP_MODIFY, "_65001_", LIST "/entry[name='10']/regular-expression",
		     "as-path-list", names[i]);
	}
}

/* The group as the commit left it: nothing here puts a neighbor into its group again. */
static struct update_group *group_left(unsigned int which)
{
	struct peer_af *paf = peer_af_find(neighbor[which], AFI_IP, SAFI_UNICAST);

	assert(PAF_SUBGRP(paf));
	return PAF_SUBGRP(paf)->update_group;
}

static bool one_group_left(void)
{
	return group_left(0) == group_left(1);
}

/* The entry behind the first one of the policy asks for the neighbor, or for nothing. */
static void policy_asks(const char *name, const char *to)
{
	edit(NB_OP_MODIFY, "accept", POLICY "/entry[name='20']/action/type", name);
	if (to)
		edit(NB_OP_MODIFY, to, POLICY "/entry[name='20']/from/sent-to/address", name);
	else
		edit(NB_OP_DESTROY, NULL, POLICY "/entry[name='20']/from", name);
}

static bool alone(unsigned int which)
{
	const struct update_group *group = group_left(which);
	const struct update_subgroup *subgrp;
	unsigned int peers = 0;

	UPDGRP_FOREACH_SUBGRP (group, subgrp)
		peers += subgrp->peer_count;
	return peers == 1 &&
	       update_subgroup_receiver(PAF_SUBGRP(
		       peer_af_find(neighbor[which], AFI_IP, SAFI_UNICAST))) == neighbor[which];
}

/* The policies of a group of two are given what stands for both, neither of them. */
static bool shared(void)
{
	const struct peer *receiver;

	if (!one_group_left())
		return false;
	receiver = update_subgroup_receiver(
		PAF_SUBGRP(peer_af_find(neighbor[0], AFI_IP, SAFI_UNICAST)));
	return receiver != neighbor[0] && receiver != neighbor[1];
}

static void receiver_check(const char *what, bool ok)
{
	check("receiver", what, ok);
}

static void receiver_cases(void)
{
	const struct place *export = &places[0];

	place_name(0, export, "FIRST");
	place_name(1, export, "FIRST");
	commit();
	receiver_check("a chain that asks for no neighbor is one group", shared());

	policy_asks("FIRST", "192.0.2.2");
	commit();
	receiver_check("the policy begins to ask while it runs: each is alone",
		       alone(0) && alone(1) && !one_group_left());

	policy_asks("FIRST", "192.0.2.3");
	commit();
	receiver_check("the policy asks for another neighbor: each stays alone",
		       alone(0) && alone(1) && !one_group_left());

	policy_asks("FIRST", NULL);
	commit();
	receiver_check("the policy asks no more: one group again", shared());

	policy_asks("SECOND", "192.0.2.2");
	place_name(1, export, "SECOND");
	commit();
	receiver_check("one neighbor names a chain that asks", !one_group_left() && alone(1));

	place_name(0, export, "SECOND");
	commit();
	receiver_check("two neighbors with the same chain are not one group",
		       !one_group_left() && alone(0) && alone(1));

	place_name(0, export, "FIRST");
	place_name(1, export, "FIRST");
	commit();
	receiver_check("both name a chain that does not ask: one group", shared());

	edit(NB_OP_CREATE, NULL, NEIGHBOR, address[0], "export-policy[.='SECOND']");
	edit(NB_OP_CREATE, NULL, NEIGHBOR, address[1], "export-policy[.='SECOND']");
	commit();
	receiver_check("the second policy of the chain asks",
		       !one_group_left() && alone(0) && alone(1));

	edit(NB_OP_DESTROY, NULL, NEIGHBOR, address[0], "export-policy[.='SECOND']");
	edit(NB_OP_DESTROY, NULL, NEIGHBOR, address[1], "export-policy[.='SECOND']");
	commit();
	receiver_check("the chain loses the policy that asks: one group", shared());

	edit(NB_OP_MODIFY, "SECOND", POLICY "/entry[name='10']/from/policy", "FIRST");
	commit();
	receiver_check("a called policy asks", !one_group_left() && alone(0) && alone(1));

	policy_asks("SECOND", NULL);
	commit();
	receiver_check("the called policy asks no more: one group", shared());

	edit(NB_OP_DESTROY, NULL, POLICY "/entry[name='10']/from", "FIRST");
	place_name(0, export, NULL);
	place_name(1, export, NULL);
	commit();
	receiver_check("no neighbor names a policy: one group", shared());
}

#define ROUTES_BACK                                                                               \
	"/frr-vrf:vrf[name='default']/frr-bgp:bgp/neighbor[address=%pSX]/advertise-routes-back"

/* A neighbor that is alone for another reason stays so. Its policies are asked with it, or not. */
static void lonesoul_cases(void)
{
	const struct place *export = &places[0];

	place_name(0, export, "FIRST");
	place_name(1, export, "FIRST");
	commit();
	edit(NB_OP_MODIFY, "false", ROUTES_BACK, address[0]);
	commit();
	assert(CHECK_FLAG(neighbor[0]->flags, PEER_FLAG_LONESOUL));
	group_of(neighbor[0]);
	receiver_check("alone for another reason: the policy is asked for nobody",
		       !one_group_left() && !alone(0));

	policy_asks("FIRST", "192.0.2.2");
	commit();
	receiver_check("alone already, the policy begins to ask: with the neighbor", alone(0));

	policy_asks("FIRST", NULL);
	commit();
	receiver_check("alone already, the policy asks no more: for nobody",
		       !one_group_left() && !alone(0));

	edit(NB_OP_DESTROY, NULL, ROUTES_BACK, address[0]);
	commit();
	assert(!CHECK_FLAG(neighbor[0]->flags, PEER_FLAG_LONESOUL));
	group_of(neighbor[0]);
	receiver_check("alone for no reason any more: one group", shared());
	place_name(0, export, NULL);
	place_name(1, export, NULL);
	commit();
}

static void soo_set(struct peer *conf, const struct ecommunity_val *soo)
{
	struct ecommunity_val value = *soo;

	conf->soo[AFI_IP][SAFI_UNICAST] = ecommunity_new();
	ecommunity_add_val(conf->soo[AFI_IP][SAFI_UNICAST], &value, false, false);
}

/* Make the settings of an update group others in one thing. False: there is no such row. */
static bool other_in(unsigned int row, struct peer *conf, const char **what)
{
	const afi_t afi = AFI_IP;
	const safi_t safi = SAFI_UNICAST;
	const struct ecommunity_val soo = { .val = { 0, ECOMMUNITY_SITE_ORIGIN, 1, 2, 3, 4, 5,
						     6 } };

	switch (row) {
	case 0:
		*what = "the kind of session";
		conf->sort = BGP_PEER_IBGP;
		return true;
	case 1:
		*what = "one administrative domain";
		conf->sub_sort = BGP_PEER_EBGP_OAD;
		return true;
	case 2:
		*what = "the size of a message";
		conf->max_packet_size = BGP_EXTENDED_MESSAGE_MAX_PACKET_SIZE;
		return true;
	case 3:
		*what = "the site of origin";
		soo_set(conf, &soo);
		return true;
	case 4:
		*what = "the capability for link-local next hops, sent";
		SET_FLAG(conf->cap, PEER_CAP_LINK_LOCAL_ADV);
		return true;
	case 5:
		*what = "the capability for link-local next hops, received";
		SET_FLAG(conf->cap, PEER_CAP_LINK_LOCAL_RCV);
		return true;
	case 6:
		*what = "the receiver";
		conf->receiver_asked[afi][safi] = true;
		return true;
	case 7:
		*what = "BGP-LS of IPv4";
		SET_FLAG(conf->af_flags[AFI_BGP_LS][SAFI_BGP_LS], PEER_FLAG_BGP_LS_IPV4);
		return true;
	case 8:
		*what = "BGP-LS of IPv6";
		SET_FLAG(conf->af_flags[AFI_BGP_LS][SAFI_BGP_LS], PEER_FLAG_BGP_LS_IPV6);
		return true;
	case 9:
		*what = "the paths sent of a prefix";
		conf->pmax_out[afi][safi] = 7;
		return true;
	case 10:
		*what = "the interval of the updates";
		conf->v_routeadv = 7;
		return true;
	case 11:
		*what = "a role";
		SET_FLAG(conf->flags, PEER_FLAG_ROLE);
		return true;
	case 12:
		*what = "an AS of its own";
		conf->change_local_as = 65009;
		return true;
	case 13:
		*what = "a flag of the family";
		SET_FLAG(conf->af_flags[afi][safi], PEER_FLAG_REFLECTOR_CLIENT);
		return true;
	case 14:
		*what = "a limit of the paths";
		conf->addpath_paths_limit[afi][safi].send = 7;
		return true;
	default:
		return false;
	}
}

/*
 * Two groups that differ in one thing are two for the hash and for the comparison:
 * two hashes can be the same by chance.
 */
static void key_cases(void)
{
	struct update_group *group = group_of(neighbor[0]);
	const struct hash *groups = group->bgp->update_groups[group->afid];
	/* 65000:1 with an AS of two octets and with one of four */
	const struct ecommunity_val as2 = { .val = { ECOMMUNITY_ENCODE_AS, ECOMMUNITY_SITE_ORIGIN,
						     0xfd, 0xe8, 0, 0, 0, 1 } };
	const struct ecommunity_val as4 = { .val = { ECOMMUNITY_ENCODE_AS4, ECOMMUNITY_SITE_ORIGIN,
						     0, 0, 0xfd, 0xe8, 0, 1 } };
	struct update_group other = *group;
	struct peer *conf = XMALLOC(MTYPE_TMP, sizeof(*conf));
	const char *what;
	char text[128];

	other.conf = conf;
	memcpy(conf, group->conf, sizeof(*conf));
	check("key", "a copy is the same group",
	      groups->hash_cmp(group, &other) &&
		      groups->hash_key(group) == groups->hash_key(&other));
	for (unsigned int row = 0; other_in(row, conf, &what); row++) {
		snprintfrr(text, sizeof(text), "%s makes another group", what);
		check("key", text,
		      !groups->hash_cmp(group, &other) &&
			      groups->hash_key(group) != groups->hash_key(&other));
		if (conf->soo[AFI_IP][SAFI_UNICAST] != group->conf->soo[AFI_IP][SAFI_UNICAST])
			ecommunity_free(&conf->soo[AFI_IP][SAFI_UNICAST]);
		memcpy(conf, group->conf, sizeof(*conf));
	}
	soo_set(group->conf, &as2);
	soo_set(conf, &as4);
	check("key", "two encodings of one site of origin make two groups",
	      strmatch(ecommunity_str(group->conf->soo[AFI_IP][SAFI_UNICAST]),
		       ecommunity_str(conf->soo[AFI_IP][SAFI_UNICAST])) &&
		      !groups->hash_cmp(group, &other) &&
		      groups->hash_key(group) != groups->hash_key(&other));
	ecommunity_free(&group->conf->soo[AFI_IP][SAFI_UNICAST]);
	ecommunity_free(&conf->soo[AFI_IP][SAFI_UNICAST]);
	XFREE(MTYPE_TMP, conf);
}

/* The groups are gone, nothing names a policy any more: none is held. */
static void end_case(void)
{
	bool held = false;
	unsigned int i;

	for (i = 0; i < array_size(names); i++)
		edit(NB_OP_DESTROY, NULL, POLICY, names[i]);
	commit();
	for (i = 0; i < array_size(names); i++)
		held |= policy_object_find(POLICY_STATEMENT, 0, POLICY_SPACE_CONFIG, names[i]) !=
			NULL;
	check("end", "no group holds a policy that is gone", !held);
}

static void session_up(unsigned int which)
{
	union sockunion su;

	str2sockunion(address[which], &su);
	neighbor[which] = peer_lookup(bgp_get_default(), &su);
	assert(neighbor[which]);
	neighbor[which]->connection->status = Established;
	neighbor[which]->afc_nego[AFI_IP][SAFI_UNICAST] = 1;
	SET_FLAG(neighbor[which]->cap, PEER_CAP_REFRESH_RCV);
}

static void session_down(unsigned int which)
{
	update_group_remove_peer_afs(neighbor[which]);
	neighbor[which]->connection->status = Idle;
	neighbor[which]->afc_nego[AFI_IP][SAFI_UNICAST] = 0;
}

int main(void)
{
	unsigned int i;

	model_process_modules_set(modules, array_size(modules));
	model_process_startup();

	candidate = nb_config_new(model_parsed(INSTANCE));
	policies_made();
	/* a changed policy on the way in goes through the store, nobody is asked */
	for (i = 0; i < 2; i++)
		edit(NB_OP_MODIFY, "true", NEIGHBOR, address[i], "keep-pre-policy-routes");
	commit();
	for (i = 0; i < 2; i++)
		session_up(i);

	for (i = 0; i < array_size(places); i++)
		place_case(&places[i]);
	receiver_cases();
	lonesoul_cases();
	key_cases();

	for (i = 0; i < 2; i++)
		session_down(i);
	end_case();
	nb_config_free(candidate);
	model_process_shutdown();

	printf("end.\n");
	/* a leak report at exit ends the program without a flush */
	fflush(stdout);
	return failed;
}
