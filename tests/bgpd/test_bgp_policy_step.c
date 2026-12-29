// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * What bgpd does about the policies that a commit changed, seen through the
 * calls it makes. One instance with an established neighbor names a route-map
 * of its own at each place, all of them call one more map. Each case is a
 * commit through the northbound, and the acts are counted:
 * - bgp_session_record_af(), bgp_session_hold.c: what goes into the plan of
 *   the neighbor, passed on;
 * - bgp_route_refresh_send(), bgp_packet.c: the question for the routes, with
 *   or without a filter, not sent;
 * - subgroup_announce_route(), subgroup_default_originate(),
 *   bgp_updgrp_adv.c: the acts on an update group, not done;
 * - bgp_static_update(), bgp_aggregate_route(),
 *   bgp_aggregate_toggle_suppressed(), bgp_route.c, passed on;
 * - bgp_zebra_announce_table(), bgp_redistribute_resend(), bgp_zebra.c, not
 *   done, and bgp_redistribute_set() of a changed entry, passed on.
 * The VPN import and export are asked in test_bgp_vpn_leak.c, the type 5
 * routes in test_bgp_evpn_type5_pass.c.
 */

#include <zebra.h>

#include "northbound.h"
#include "printfrr.h"
#include "routemap.h"
#include "yang.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_model.h"
#include "bgpd/bgp_packet.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_routemap_nb.h"
#include "bgpd/bgp_session_hold.h"
#include "bgpd/bgp_updgrp.h"
#include "bgpd/bgp_zebra.h"

#include "tests/bgpd/test_bgp_model_process.h"
#include "tests/bgpd/test_bgp_policy_step.h"

enum act {
	IN,
	OUT,
	ASKED,
	FILTER_SENT,
	ANNOUNCE,
	DEFAULT,
	NETWORK,
	AGGREGATE,
	SUPPRESS,
	TABLE,
	RESEND,
	ACTS,
};

static const char *const act_name[ACTS] = {
	"replay",  "export",	"question", "filter", "announce", "default",
	"network", "aggregate", "suppress", "table",  "resend",
};

static bool counting;
static unsigned int seen[ACTS];
/* a group was announced while the sessions were still held, or not in the group of its policy */
static bool too_early;

static struct peer *neighbor;

bool __wrap_bgp_session_record_af(struct peer *peer, afi_t afi, safi_t safi, unsigned int acts)
{
	bool held = __real_bgp_session_record_af(peer, afi, safi, acts);

	if (counting && held) {
		if (acts & BGP_SESSION_AF_IN)
			seen[IN]++;
		if (acts & (BGP_SESSION_AF_OUT | BGP_SESSION_AF_OUT_FORCE))
			seen[OUT]++;
	}
	return held;
}

void __wrap_bgp_route_refresh_send(struct peer_connection *connection, afi_t afi, safi_t safi,
				   uint8_t orf_type, uint8_t when_to_refresh, int remove,
				   uint8_t subtype)
{
	if (counting)
		seen[orf_type ? FILTER_SENT : ASKED]++;
}

void __wrap_subgroup_announce_route(struct update_subgroup *subgrp)
{
	const struct peer *conf = SUBGRP_PEER(subgrp);
	const struct peer_af *paf = peer_af_find(neighbor, AFI_IP, SAFI_UNICAST);

	if (!counting)
		return;
	seen[ANNOUNCE]++;
	if (bgp_session_held() || PAF_SUBGRP(paf) != subgrp ||
	    ROUTE_MAP_OUT(&conf->filter[AFI_IP][SAFI_UNICAST]) !=
		    ROUTE_MAP_OUT(&neighbor->filter[AFI_IP][SAFI_UNICAST]))
		too_early = true;
}

void __wrap_subgroup_default_originate(struct update_subgroup *subgrp)
{
	if (counting)
		seen[DEFAULT]++;
}

void __wrap_bgp_static_update(struct bgp *bgp, const struct prefix *p, struct bgp_static *s,
			      afi_t afi, safi_t safi)
{
	if (counting)
		seen[NETWORK]++;
	__real_bgp_static_update(bgp, p, s, afi, safi);
}

bool __wrap_bgp_aggregate_route(struct bgp *bgp, const struct prefix *p, afi_t afi, safi_t safi,
				struct bgp_aggregate *aggregate)
{
	if (counting)
		seen[AGGREGATE]++;
	return __real_bgp_aggregate_route(bgp, p, afi, safi, aggregate);
}

void __wrap_bgp_aggregate_toggle_suppressed(struct bgp_aggregate *aggregate, struct bgp *bgp,
					    const struct prefix *p, afi_t afi, safi_t safi,
					    bool suppress)
{
	if (counting)
		seen[SUPPRESS]++;
	__real_bgp_aggregate_toggle_suppressed(aggregate, bgp, p, afi, safi, suppress);
}

void __wrap_bgp_zebra_announce_table(struct bgp *bgp, afi_t afi, safi_t safi)
{
	if (counting)
		seen[TABLE]++;
}

int __wrap_bgp_redistribute_resend(struct bgp *bgp, afi_t afi, int type, unsigned short instance)
{
	if (counting)
		seen[RESEND]++;
	return CMD_SUCCESS;
}

int __wrap_bgp_redistribute_set(struct bgp *bgp, afi_t afi, int type, unsigned short instance,
				bool changed)
{
	if (counting && changed)
		seen[RESEND]++;
	return __real_bgp_redistribute_set(bgp, afi, type, instance, changed);
}

static int failed;

static void check(const char *name, bool ok)
{
	unsigned int i;

	if (!ok) {
		printf("  ");
		for (i = 0; i < ACTS; i++)
			if (seen[i])
				printf(" %s %u", act_name[i], seen[i]);
		printf("%s\n", too_early ? ", a group in front of the plans" : "");
		failed = 1;
	}
	printf("%s: %s\n", name, ok ? "OK" : "failed");
}

/* Exactly the acts of due happened, each once. */
static bool once(unsigned int due)
{
	unsigned int i;

	for (i = 0; i < ACTS; i++)
		if (seen[i] != ((due >> i) & 1))
			return false;
	return !too_early;
}

#define BIT(act) (1U << (act))

/* The places, each with a map of its own, and what a change of the map asks for. */
static const struct place {
	const char *name;
	const char *owner;
	const char *leaf;
	unsigned int due;
} places[] = {
	{ "import-route-map", "N", "import-route-map", BIT(IN) | BIT(ASKED) },
	{ "allow-own-as", "N", "allow-own-as-route-map", BIT(IN) | BIT(ASKED) },
	{ "export-route-map", "N", "export-route-map", BIT(ANNOUNCE) },
	{ "unsuppress-route-map", "N", "unsuppress-route-map", BIT(ANNOUNCE) },
	{ "advertise-route-map", "N", "conditional-advertisement/advertise-route-map", BIT(OUT) },
	{ "condition-route-map", "N", "conditional-advertisement/condition-route-map", BIT(OUT) },
	{ "default-originate", "N", "default-originate/route-map", BIT(DEFAULT) },
	{ "rib-route-map", "", "rib-route-map", BIT(TABLE) },
	{ "network", "", "network[prefix='10.1.0.0/16']/route-map", BIT(NETWORK) },
	{ "aggregate", "", "aggregate[prefix='10.2.0.0/16']/route-map", BIT(AGGREGATE) },
	{ "suppress-route-map", "", "aggregate[prefix='10.3.0.0/16']/suppress-route-map",
	  BIT(AGGREGATE) | BIT(SUPPRESS) },
	{ "redistribute", "", "redistribute[protocol='static']/route-map", BIT(RESEND) },
};

static const struct frr_yang_module_info *const modules[] = {
	&frr_filter_info,  &frr_route_map_info,	 &frr_bgp_route_map_info,
	&frr_bgp_cli_info, &frr_bgp_policy_info,
};

#define BGP	 "/frr-vrf:vrf[name='default']/frr-bgp:bgp"
#define NEIGHBOR "/neighbor[address='192.0.2.2']"
#define UNICAST4 "/address-family/ipv4-unicast/"
#define MAP	 "/frr-route-map:lib/route-map[name=%pSX]"
#define LIST	 "/frr-filter:lib/prefix-list[type='ipv4'][name=%pSX]"
#define INSTANCE                                                                                  \
	"{\"frr-vrf:vrf\":[{\"name\":\"default\",\"type\":\"shared\",\"frr-bgp:bgp\":{"           \
	"\"autonomous-system\":65001,"                                                            \
	"\"neighbor\":[{\"address\":\"192.0.2.2\",\"remote-as\":65002}]}}]}"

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

	memset(seen, 0, sizeof(seen));
	too_early = false;
	counting = true;
	if (nb_candidate_commit(context, candidate, errmsg, sizeof(errmsg)) != NB_OK) {
		printf("   refused: %s\n", errmsg);
		failed = 1;
	}
	counting = false;
	nb_config_free(candidate);
	candidate = nb_config_dup(running_config);
}

static void place_leaf(const struct place *place, enum nb_operation op, const char *value)
{
	edit(op, value, BGP "%s" UNICAST4 "%s", place->owner[0] ? NEIGHBOR : "", place->leaf);
}

/* Another content for the map, one time after the other. */
static void map_change(const char *name)
{
	static unsigned int sequence = 100;

	edit(NB_OP_MODIFY, "deny", MAP "/entry[sequence='%u']/action", name, sequence++);
}

static void list_change(const char *name)
{
	static unsigned int sequence = 1;
	char prefix[PREFIX_STRLEN];

	snprintfrr(prefix, sizeof(prefix), "10.%u.0.0/16", sequence);
	edit(NB_OP_MODIFY, prefix, LIST "/entry[sequence='%u']/ipv4-prefix", name, sequence);
	edit(NB_OP_MODIFY, "permit", LIST "/entry[sequence='%u']/action", name, sequence++);
}

static void base_config(void)
{
	unsigned int i;

	candidate = nb_config_new(model_parsed(INSTANCE));
	edit(NB_OP_MODIFY, "permit", MAP "/entry[sequence='10']/action", "SHARED");
	edit(NB_OP_MODIFY, "permit", MAP "/entry[sequence='10']/action", "OTHER");
	list_change("IN");
	list_change("OUT");
	list_change("UNUSED");
	edit(NB_OP_MODIFY, "1", BGP NEIGHBOR UNICAST4 "allow-own-as");
	edit(NB_OP_MODIFY, "exist", BGP NEIGHBOR UNICAST4 "conditional-advertisement/condition");
	edit(NB_OP_MODIFY, "true", BGP NEIGHBOR UNICAST4 "default-originate/enabled");
	edit(NB_OP_MODIFY, "IN", BGP NEIGHBOR UNICAST4 "import-prefix-list");
	edit(NB_OP_MODIFY, "OUT", BGP NEIGHBOR UNICAST4 "export-prefix-list");
	for (i = 0; i < array_size(places); i++) {
		edit(NB_OP_MODIFY, "permit", MAP "/entry[sequence='10']/action", places[i].name);
		edit(NB_OP_MODIFY, "SHARED", MAP "/entry[sequence='10']/call", places[i].name);
		place_leaf(&places[i], NB_OP_MODIFY, places[i].name);
	}
	commit();
}

static void session_up(void)
{
	struct peer_af *paf;
	union sockunion su;

	str2sockunion("192.0.2.2", &su);
	neighbor = peer_lookup(bgp_get_default(), &su);
	assert(neighbor);
	neighbor->connection->status = Established;
	neighbor->afc_nego[AFI_IP][SAFI_UNICAST] = 1;
	SET_FLAG(neighbor->cap, PEER_CAP_REFRESH_RCV);
	paf = peer_af_find(neighbor, AFI_IP, SAFI_UNICAST);
	assert(paf);
	update_group_adjust_peer(paf);
	assert(PAF_SUBGRP(paf));
}

static void session_down(void)
{
	update_group_remove_peer_afs(neighbor);
	neighbor->connection->status = Idle;
	neighbor->afc_nego[AFI_IP][SAFI_UNICAST] = 0;
}

static void change_cases(void)
{
	unsigned int i, all = 0;
	char name[128];

	for (i = 0; i < array_size(places); i++) {
		map_change(places[i].name);
		commit();
		snprintfrr(name, sizeof(name), "change: the map of %s", places[i].name);
		check(name, once(places[i].due));
		all |= places[i].due;
	}

	map_change("OTHER");
	commit();
	check("change: a map that no place names", once(0));

	/* two places ask for a replay, two for the neighbor's export, three for an aggregate */
	map_change("SHARED");
	commit();
	check("change: the map that all others call is one act at each place",
	      seen[IN] == 1 && seen[OUT] == 1 && seen[ASKED] == 1 && seen[ANNOUNCE] == 1 &&
		      seen[DEFAULT] == 1 && seen[NETWORK] == 1 && seen[AGGREGATE] == 2 &&
		      seen[SUPPRESS] == 1 && seen[TABLE] == 1 && seen[RESEND] == 1 && !too_early);

	map_change("export-route-map");
	map_change("unsuppress-route-map");
	list_change("OUT");
	commit();
	check("change: three policies of a group are one walk", once(BIT(ANNOUNCE)));
}

static void filter_cases(void)
{
	list_change("IN");
	commit();
	check("filter: a list that no neighbor was told is a replay", once(BIT(IN) | BIT(ASKED)));

	SET_FLAG(neighbor->af_cap[AFI_IP][SAFI_UNICAST],
		 PEER_CAP_ORF_PREFIX_SM_ADV | PEER_CAP_ORF_PREFIX_RM_RCV);
	list_change("UNUSED");
	commit();
	check("filter: another list sends none", once(0));
	list_change("OUT");
	commit();
	check("filter: the list on the way out sends none", once(BIT(ANNOUNCE)));
	list_change("IN");
	commit();
	check("filter: its own list sends it once", once(BIT(IN) | BIT(FILTER_SENT)));
	list_change("IN");
	map_change("import-route-map");
	commit();
	check("filter: its list and the import map are one question",
	      once(BIT(IN) | BIT(FILTER_SENT)));
	UNSET_FLAG(neighbor->af_cap[AFI_IP][SAFI_UNICAST],
		   PEER_CAP_ORF_PREFIX_SM_ADV | PEER_CAP_ORF_PREFIX_RM_RCV);
}

/* A neighbor that moves to another export map, whose content changes too. */
static void order_case(void)
{
	place_leaf(&places[2], NB_OP_MODIFY, "OTHER");
	map_change("OTHER");
	commit();
	check("order: the walk of the groups finds the neighbor in the one of its new map",
	      seen[OUT] == 1 && seen[ANNOUNCE] == 1 && !too_early);
	place_leaf(&places[2], NB_OP_MODIFY, places[2].name);
	commit();
}

/* A commit takes the map and the place that names it away: the writer of the place acts. */
static void gone_cases(void)
{
	char name[128];
	unsigned int i, j, acts;

	for (i = 0; i < array_size(places); i++) {
		/* the two maps of a condition go together */
		if (places[i].due == BIT(OUT))
			continue;
		place_leaf(&places[i], NB_OP_DESTROY, NULL);
		edit(NB_OP_DESTROY, NULL, MAP, places[i].name);
		commit();
		for (j = 0, acts = 0; j < ACTS; j++)
			acts += seen[j];
		snprintfrr(name, sizeof(name), "gone: the map of %s and the place", places[i].name);
		check(name, acts && !route_map_lookup_by_name(places[i].name));
	}
}

int main(int argc, char **argv)
{
	model_process_modules_set(modules, array_size(modules));
	model_process_startup();

	base_config();
	session_up();
	change_cases();
	filter_cases();
	order_case();
	gone_cases();
	session_down();
	model_process_shutdown();

	printf("end.\n");
	/* a leak report at exit ends the program without a flush */
	fflush(stdout);
	return failed;
}
