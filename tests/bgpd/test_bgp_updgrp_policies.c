// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Which policies of two neighbors make them two update groups: those on the
 * way out, by what they name. Two established neighbors differ in nothing but
 * the one place that a case is about. A place that names a policy at one of
 * them alone, and one that names another policy, is asked at each place of the
 * family. The condition of a conditional advertisement separates no groups,
 * its result does (update_type), and neither does a policy on the way in.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "filter.h"
#include "northbound.h"
#include "policy_object.h"
#include "printfrr.h"
#include "routemap.h"
#include "sockunion.h"
#include "yang.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_model.h"
#include "bgpd/bgp_routemap_nb.h"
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
	&frr_filter_info,  &frr_route_map_info,	 &frr_bgp_route_map_info,
	&frr_bgp_cli_info, &frr_bgp_policy_info,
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
	/* what both neighbors have beside it */
	struct beside beside[2];
} places[] = {
	{ "export-route-map", true },
	{ "unsuppress-route-map", true },
	{ "conditional-advertisement/advertise-route-map",
	  true,
	  { { "conditional-advertisement/condition", "exist" },
	    { "conditional-advertisement/condition-route-map", "BESIDE" } } },
	{ "conditional-advertisement/condition-route-map",
	  false,
	  { { "conditional-advertisement/condition", "exist" },
	    { "conditional-advertisement/advertise-route-map", "BESIDE" } } },
	{ "default-originate/route-map", true, { { "default-originate/enabled", "true" } } },
	{ "export-prefix-list", true },
	{ "export-access-list", true },
	{ "export-as-path-list", true },
	{ "import-route-map", false },
	{ "allow-own-as-route-map", false, { { "allow-own-as", "1" } } },
	{ "import-prefix-list", false },
};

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
	edit(name ? NB_OP_MODIFY : NB_OP_DESTROY, name, NEIGHBOR, address[which], place->leaf);
}

static void place_case(const struct place *place)
{
	unsigned int i, j;

	for (i = 0; i < 2; i++) {
		for (j = 0; j < array_size(place->beside) && place->beside[j].leaf; j++)
			edit(NB_OP_MODIFY, place->beside[j].value, NEIGHBOR, address[i],
			     place->beside[j].leaf);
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

	/* the maps of a condition stand together */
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

static const char *const names[] = { "FIRST", "SECOND", "BESIDE" };

static void policies_made(void)
{
	unsigned int i;

	for (i = 0; i < array_size(names); i++) {
		edit(NB_OP_MODIFY, "permit",
		     "/frr-route-map:lib/route-map[name=%pSX]/entry[sequence='10']/action",
		     names[i]);
		edit(NB_OP_MODIFY, "permit",
		     "/frr-filter:lib/prefix-list[type='ipv4'][name=%pSX]/entry[sequence='10']/action",
		     names[i]);
		edit(NB_OP_MODIFY, "10.0.0.0/8",
		     "/frr-filter:lib/prefix-list[type='ipv4'][name=%pSX]/entry[sequence='10']/ipv4-prefix",
		     names[i]);
		edit(NB_OP_MODIFY, "permit",
		     "/frr-filter:lib/access-list[type='ipv4'][name=%pSX]/entry[sequence='10']/action",
		     names[i]);
		edit(NB_OP_MODIFY, "10.0.0.0/8",
		     "/frr-filter:lib/access-list[type='ipv4'][name=%pSX]/entry[sequence='10']/ipv4-prefix",
		     names[i]);
		edit(NB_OP_MODIFY, "permit",
		     "/frr-bgp-policy:bgp-policy/as-path-list[name=%pSX]/entry[sequence='10']/action",
		     names[i]);
		edit(NB_OP_MODIFY, "_65001_",
		     "/frr-bgp-policy:bgp-policy/as-path-list[name=%pSX]/entry[sequence='10']/regex",
		     names[i]);
	}
}

/* The groups are gone, nothing names a map any more: none is held. */
static void end_case(void)
{
	bool held = false;
	unsigned int i;

	for (i = 0; i < array_size(names); i++)
		edit(NB_OP_DESTROY, NULL, "/frr-route-map:lib/route-map[name=%pSX]", names[i]);
	commit();
	for (i = 0; i < array_size(names); i++)
		held |= policy_object_find(POLICY_ROUTE_MAP, 0, POLICY_SPACE_CONFIG, names[i]) !=
			NULL;
	check("end", "no group holds a map that is gone", !held);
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
