// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Commits with a set metric that isisd's rule does not take and bgpd's does:
 * they are taken while isisd does not use the map, whose entry never matches
 * in isisd then, and refused where a redistribution names the map, itself or
 * by a map that calls it, whichever of the two is written last.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "affinitymap.h"
#include "command.h"
#include "debug.h"
#include "filter.h"
#include "if.h"
#include "keychain.h"
#include "lib_vty.h"
#include "northbound.h"
#include "qobj.h"
#include "routemap.h"
#include "vrf.h"

#include "isisd/isisd.h"
#include "isisd/isis_nb.h"
#include "isisd/isis_redist.h"
#include "isisd/isis_routemap.h"

#include "tests/isisd/test_common.h"

#define MAP(name)    "/frr-route-map:lib/route-map[name='" name "']/entry[sequence='10']"
#define ACTION(name) MAP(name) "/action"
#define CALL(name)   MAP(name) "/call"
#define METRIC(name, leaf)                                                                        \
	MAP(name) "/set-action[action='frr-route-map:set-metric']/rmap-set-action/" leaf
#define AREA  "/frr-isisd:isis/instance[area-tag='1'][vrf='default']"
#define PLACE AREA "/redistribute/ipv4[protocol='static'][level='level-2']/route-map"

struct edit {
	const char *xpath, *value;
};

/* of all: the map that no place names, with a value of bgpd */
#define FOREIGN_MAP { ACTION("BGP"), "permit" }, { METRIC("BGP", "use-igp"), "true" }
#define OWN_MAP	    { ACTION("OWN"), "permit" }, { METRIC("OWN", "value"), "100" }

static const struct frr_yang_module_info *const modules[] = {
	&frr_filter_info,    &frr_interface_info,    &frr_key_chain_nb_info, &frr_isisd_info,
	&frr_route_map_info, &frr_affinity_map_info, &frr_vrf_info,
};

static int failed;

static void check(const char *what, bool ok)
{
	printf("%s: %s\n", what, ok ? "OK" : "failed!");
	if (!ok)
		failed++;
}

/* What is running with the edits, NULL when one fails. */
static struct nb_config *edited(const struct edit *edits)
{
	struct nb_config *candidate = nb_config_dup(running_config);

	for (; edits->xpath; edits++)
		if (nb_candidate_edit_config_change(candidate, NB_OP_MODIFY, edits->xpath,
						    edits->value, false) != NB_CHANGE_OK) {
			printf("   no edit of %s\n", edits->xpath);
			nb_config_free(candidate);
			return NULL;
		}
	return candidate;
}

/* Whether a commit of the edits is taken, refused for the value or for another reason. */
enum verdict { TAKEN, VALUE_REFUSED, ELSE };

static enum verdict validated(const struct edit *edits, bool snapshot)
{
	struct nb_context context = { .client = NB_CLIENT_NONE, .snapshot = snapshot };
	struct nb_config *candidate = edited(edits);
	char errmsg[BUFSIZ] = "";
	int ret;

	if (!candidate)
		return ELSE;
	ret = nb_candidate_validate(&context, candidate, errmsg, sizeof(errmsg));
	nb_config_free(candidate);
	if (ret == NB_OK)
		return TAKEN;
	printf("   refused: %s\n", errmsg);
	return strstr(errmsg, "set metric: the value") ? VALUE_REFUSED : ELSE;
}

static bool committed(const struct edit *edits)
{
	struct nb_context context = { .client = NB_CLIENT_NONE };
	struct nb_config *candidate = edited(edits);
	char errmsg[BUFSIZ] = "";
	bool ok;

	ok = candidate && nb_candidate_commit(context, candidate, errmsg, sizeof(errmsg)) == NB_OK;
	if (!ok)
		printf("   the commit fails: %s\n", errmsg);
	if (candidate)
		nb_config_free(candidate);
	return ok;
}

/* Each form of a metric that bgpd takes and isisd does not. */
static void form_cases(void)
{
	static const struct edit forms[] = {
		{ METRIC("M", "value"), "4261412865" },
		{ METRIC("M", "add-metric"), "5" },
		{ METRIC("M", "subtract-metric"), "5" },
		{ METRIC("M", "use-round-trip-time"), "true" },
		{ METRIC("M", "add-round-trip-time"), "true" },
		{ METRIC("M", "subtract-round-trip-time"), "true" },
		{ METRIC("M", "use-igp"), "true" },
		{ METRIC("M", "use-aigp"), "true" },
	};
	bool unused = true, used = true;

	for (size_t i = 0; i < array_size(forms); i++) {
		const struct edit alone[] = { { ACTION("M"), "permit" }, forms[i], {} };
		const struct edit named[] = {
			{ ACTION("M"), "permit" }, forms[i], { PLACE, "M" }, {}
		};

		if (validated(alone, false) != TAKEN) {
			printf("   %s = %s\n", forms[i].xpath, forms[i].value);
			unused = false;
		}
		if (validated(named, false) != VALUE_REFUSED) {
			printf("   used: %s = %s\n", forms[i].xpath, forms[i].value);
			used = false;
		}
	}
	check("a map that isisd does not use can set each metric of bgpd", unused);
	check("a map that a redistribution names can set none of them", used);
}

int main(int argc, char **argv)
{
	static const struct edit foreign[] = { FOREIGN_MAP, {} };
	static const struct edit beside[] = { FOREIGN_MAP, OWN_MAP, { PLACE, "OWN" }, {} };
	static const struct edit called[] = {
		FOREIGN_MAP, OWN_MAP, { CALL("OWN"), "BGP" }, { PLACE, "OWN" }, {}
	};
	static const struct edit called_unused[] = {
		FOREIGN_MAP, OWN_MAP, { CALL("OWN"), "BGP" }, {}
	};
	static const struct edit place[] = { { PLACE, "BGP" }, {} };
	static const struct edit place_and_call[] = {
		OWN_MAP, { CALL("OWN"), "BGP" }, { PLACE, "OWN" }, {}
	};
	static const struct edit other_entry[] = { OWN_MAP, {} };
	struct isis_ext_info info = { .metric = 77 };
	struct route_map *map;
	struct prefix prefix;

	setvbuf(stdout, NULL, _IOLBF, 0);
	qobj_init();
	cmd_init(1);
	master = event_master_create("test isis routemap commit");
	vty_init(master, false);
	lib_cmd_init();
	debug_init();
	nb_init(master, modules, array_size(modules), false);
	isis_master_init(master);
	isis_route_map_init();

	form_cases();
	check("a map with a metric of bgpd stands beside one that isisd uses",
	      validated(beside, false) == TAKEN);
	check("a map that one in use calls can not set a metric of bgpd",
	      validated(called, false) == VALUE_REFUSED);
	check("a map that one without a use calls can set a metric of bgpd",
	      validated(called_unused, false) == TAKEN);

	check("a commit of a map with a metric of bgpd alone is applied", committed(foreign));
	map = route_map_lookup_by_name("BGP");
	assert(str2prefix("10.1.0.0/24", &prefix));
	check("its entry never matches in isisd",
	      map && route_map_apply(map, &prefix, &info) == RMAP_DENYMATCH && info.metric == 77);
	check("a redistribution can not name it later", validated(place, false) == VALUE_REFUSED);
	check("nor name a map that calls it", validated(place_and_call, false) == VALUE_REFUSED);
	check("a change of another map is taken beside it", validated(other_entry, false) == TAKEN);
	check("a snapshot in which isisd uses it is taken", validated(place, true) == TAKEN);
	return failed ? 1 : 0;
}
