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
 * - bgp_conditional_adv_config_changed(), bgp_conditional_adv.c: the condition
 *   is read again because its configuration changed, passed on;
 * - bgp_route_refresh_send(), bgp_packet.c: the question for the routes, with
 *   or without a filter, not sent;
 * - subgroup_announce_route(), subgroup_default_originate(),
 *   bgp_updgrp_adv.c: the acts on an update group, not done;
 * - bgp_static_update(), bgp_aggregate_route(),
 *   bgp_aggregate_toggle_suppressed(), bgp_route.c, passed on;
 * - bgp_zebra_announce_table(), bgp_redistribute_resend(), bgp_zebra.c, not
 *   done, and bgp_redistribute_set() of a changed entry, passed on;
 * - vpn_leak_hold_note(), bgp_leak_hold.c, of an install, passed on;
 * - bgp_evpn_type5_vrf_pass(), bgp_evpn.c, not done.
 * What the VPN import and export make of it is asked in test_bgp_vpn_leak.c,
 * the type 5 routes in test_bgp_evpn_type5_pass.c.
 */

#include <zebra.h>

#include "northbound.h"
#include "policy_hold.h"
#include "printfrr.h"
#include "routemap.h"
#include "yang.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_commit_hold.h"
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
	SCAN,
	ASKED,
	FILTER_SENT,
	ANNOUNCE,
	DEFAULT,
	NETWORK,
	AGGREGATE,
	SUPPRESS,
	TABLE,
	RESEND,
	RESEND_INSTANCE,
	VPN_EXPORT,
	VPN_IMPORT,
	TYPE5,
	ACTS,
};

static const char *const act_name[ACTS] = {
	"replay",	   "export",	 "scan",       "question", "filter", "announce",
	"default",	   "network",	 "aggregate",  "suppress", "table",  "resend",
	"resend-instance", "vpn-export", "vpn-import", "type-5",
};

static bool counting;
static unsigned int seen[ACTS];
/* a group was announced while the sessions were still held, or not in the group of its policy */
static bool too_early;

static struct peer *neighbor;

/* the map that changes while the step tells zebra the table */
static const char *changes_inside;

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

void __wrap_bgp_conditional_adv_config_changed(struct peer *peer, afi_t afi, safi_t safi)
{
	if (counting && peer->advmap_config_change[afi][safi])
		seen[SCAN]++;
	__real_bgp_conditional_adv_config_changed(peer, afi, safi);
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
	const char *map = changes_inside;

	if (counting)
		seen[TABLE]++;
	changes_inside = NULL;
	if (map)
		policy_hold_tell(POLICY_ROUTE_MAP, 0, map);
}

int __wrap_bgp_redistribute_resend(struct bgp *bgp, afi_t afi, int type, unsigned short instance)
{
	if (counting)
		seen[instance ? RESEND_INSTANCE : RESEND]++;
	return CMD_SUCCESS;
}

int __wrap_bgp_redistribute_set(struct bgp *bgp, afi_t afi, int type, unsigned short instance,
				bool changed)
{
	if (counting && changed)
		seen[instance ? RESEND_INSTANCE : RESEND]++;
	return __real_bgp_redistribute_set(bgp, afi, type, instance, changed);
}

void __wrap_vpn_leak_hold_note(struct bgp *bgp, afi_t afi, enum vpn_policy_direction dir,
			       bool install, bool shrinks)
{
	if (counting && install)
		seen[dir == BGP_VPN_POLICY_DIR_TOVPN ? VPN_EXPORT : VPN_IMPORT]++;
	__real_vpn_leak_hold_note(bgp, afi, dir, install, shrinks);
}

void __wrap_bgp_evpn_type5_vrf_pass(struct bgp *bgp_vrf)
{
	if (counting)
		seen[TYPE5]++;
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

#define BGP	 "/frr-vrf:vrf[name='default']/frr-bgp:bgp"
#define UNICAST4 "/address-family/ipv4-unicast"
#define INSTANCE BGP UNICAST4
#define NEIGHBOR BGP "/neighbor[address='192.0.2.2']" UNICAST4
#define TENANT	 "/frr-vrf:vrf[name='red']"
#define VPN_NETWORK                                                                               \
	BGP "/address-family/ipv4-vpn/network/"                                                   \
	    "rd-as2[administrator='65000'][assigned-number='7'][prefix='10.4.0.0/16']"
#define LEAKING TENANT "/frr-bgp:bgp" UNICAST4 "/vpn-leaking"
#define TYPE5_4 TENANT "/frr-services:l3vpn/domain[name='dc']/evpn/ip-prefix-routes/ipv4"

/*
 * The places, each with a map of its own, what a change of the map asks for,
 * and what a commit asks for that takes the place away or moves it. An
 * aggregate is a new one then, and the old one suppresses nothing any more.
 */
static const struct place {
	const char *name;
	const char *owner;
	const char *leaf;
	unsigned int due;
	unsigned int gone;
} places[] = {
	{ "import-route-map", NEIGHBOR, "import-route-map", BIT(IN) | BIT(ASKED),
	  BIT(IN) | BIT(ASKED) },
	{ "allow-own-as", NEIGHBOR, "allow-own-as-route-map", BIT(IN) | BIT(ASKED),
	  BIT(IN) | BIT(ASKED) },
	{ "export-route-map", NEIGHBOR, "export-route-map", BIT(ANNOUNCE), BIT(OUT) },
	{ "unsuppress-route-map", NEIGHBOR, "unsuppress-route-map", BIT(ANNOUNCE), BIT(OUT) },
	{ "advertise-route-map", NEIGHBOR, "conditional-advertisement/advertise-route-map",
	  BIT(OUT) | BIT(SCAN), BIT(OUT) },
	{ "condition-route-map", NEIGHBOR, "conditional-advertisement/condition-route-map",
	  BIT(OUT) | BIT(SCAN), BIT(OUT) },
	{ "default-originate", NEIGHBOR, "default-originate/route-map", BIT(DEFAULT), BIT(OUT) },
	{ "rib-route-map", INSTANCE, "rib-route-map", BIT(TABLE), BIT(TABLE) },
	{ "network", INSTANCE, "network[prefix='10.1.0.0/16']/route-map", BIT(NETWORK),
	  BIT(NETWORK) },
	{ "aggregate", INSTANCE, "aggregate[prefix='10.2.0.0/16']/route-map", BIT(AGGREGATE),
	  BIT(AGGREGATE) },
	{ "suppress-route-map", INSTANCE, "aggregate[prefix='10.3.0.0/16']/suppress-route-map",
	  BIT(AGGREGATE) | BIT(SUPPRESS), BIT(AGGREGATE) },
	{ "redistribute", INSTANCE, "redistribute[protocol='static']/route-map", BIT(RESEND),
	  BIT(RESEND) },
	{ "redistribute-instance", INSTANCE, "redistribute-ospf-instance[instance='3']/route-map",
	  BIT(RESEND_INSTANCE), BIT(RESEND_INSTANCE) },
	{ "vpn-network", VPN_NETWORK, "route-map", BIT(NETWORK), BIT(NETWORK) },
	{ "vpn-export", LEAKING, "export-route-map", BIT(VPN_EXPORT), BIT(VPN_EXPORT) },
	{ "vpn-import", LEAKING, "import-route-map", BIT(VPN_IMPORT), BIT(VPN_IMPORT) },
	{ "type-5", TYPE5_4, "export-route-map", BIT(TYPE5), BIT(TYPE5) },
};

/* the two maps of a condition go together */
#define ADVERTISE 4
#define CONDITION 5

static const struct frr_yang_module_info *const modules[] = {
	&frr_filter_info,  &frr_route_map_info,	 &frr_bgp_route_map_info,
	&frr_bgp_cli_info, &frr_bgp_policy_info,
};

#define MAP	 "/frr-route-map:lib/route-map[name=%pSX]"
#define LIST	 "/frr-filter:lib/prefix-list[type='ipv4'][name=%pSX]"
#define BACKDOOR INSTANCE "/network[prefix='10.5.0.0/16']"
#define BASE                                                                                        \
	"{\"frr-services:services\":{\"domain\":[{\"name\":\"dc\",\"underlay-vrf\":\"default\","    \
	"\"transport\":{\"vxlan\":{}}}]},"                                                          \
	"\"frr-vrf:vrf\":[{\"name\":\"default\",\"type\":\"shared\",\"frr-bgp:bgp\":{"              \
	"\"autonomous-system\":65001,"                                                              \
	"\"neighbor\":[{\"address\":\"192.0.2.2\",\"remote-as\":65002}]}},"                         \
	"{\"name\":\"red\",\"type\":\"tenant\",\"frr-bgp:bgp\":{\"autonomous-system\":65001,"       \
	"\"address-family\":{\"ipv4-unicast\":{\"vpn-leaking\":{\"export-label\":100,"              \
	"\"export-to-vpn\":true,\"import-from-vpn\":true,"                                          \
	"\"export-route-distinguisher\":{\"as2\":{\"administrator\":65001,\"assigned-number\":7}}," \
	"\"export-route-target\":{\"as2\":[{\"global-admin\":65001,\"local-admin\":7}]},"           \
	"\"import-route-target\":{\"as2\":[{\"global-admin\":65001,\"local-admin\":8}]}}}}},"       \
	"\"frr-services:l3vpn\":{\"domain\":[{\"name\":\"dc\",\"evpn\":{\"l3vni\":4001,"            \
	"\"ip-prefix-routes\":{\"ipv4\":{\"advertise\":\"enable\"}}}}]}}]}"

static struct nb_config *candidate;

static void edit_failed(const char *xpath)
{
	printf("   failed: %s\n", xpath);
	failed = 1;
}

static void edit(enum nb_operation op, const char *value, const char *fmt, ...) PRINTFRR(3, 4);
static void edit(enum nb_operation op, const char *value, const char *fmt, ...)
{
	char xpath[XPATH_MAXLEN];
	va_list ap;

	va_start(ap, fmt);
	vsnprintfrr(xpath, sizeof(xpath), fmt, ap);
	va_end(ap);
	/* the services have no callbacks in this process, their leaves are written into the tree */
	if (!nb_node_find(xpath)) {
		if (op == NB_OP_DESTROY)
			lyd_free_tree(yang_dnode_get(candidate->dnode, xpath));
		else if (lyd_new_path(candidate->dnode, NULL, xpath, value, /* dflt-ok */
				      LYD_NEW_PATH_UPDATE, NULL))
			edit_failed(xpath);
		return;
	}
	if (nb_candidate_edit_config_change(candidate, op, xpath, value, false) != NB_CHANGE_OK)
		edit_failed(xpath);
}

static void count_start(void)
{
	memset(seen, 0, sizeof(seen));
	too_early = false;
	counting = true;
}

/* A commit whose acts are counted beside those before it. */
static void commit_on(void)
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

static void commit(void)
{
	count_start();
	commit_on();
	counting = false;
}

static void place_leaf(const struct place *place, enum nb_operation op, const char *value)
{
	edit(op, value, "%s/%s", place->owner, place->leaf);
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

/* The place with its own map, which calls the one of all. */
static void place_made(const struct place *place)
{
	edit(NB_OP_MODIFY, "permit", MAP "/entry[sequence='10']/action", place->name);
	edit(NB_OP_MODIFY, "SHARED", MAP "/entry[sequence='10']/call", place->name);
	place_leaf(place, NB_OP_MODIFY, place->name);
}

static void base_config(void)
{
	unsigned int i;

	candidate = nb_config_new(model_parsed(BASE));
	edit(NB_OP_MODIFY, "permit", MAP "/entry[sequence='10']/action", "SHARED");
	edit(NB_OP_MODIFY, "permit", MAP "/entry[sequence='10']/action", "OTHER");
	edit(NB_OP_MODIFY, "permit", MAP "/entry[sequence='10']/action", "BACKDOOR");
	list_change("IN");
	list_change("OUT");
	list_change("UNUSED");
	edit(NB_OP_MODIFY, "1", NEIGHBOR "/allow-own-as");
	edit(NB_OP_MODIFY, "exist", NEIGHBOR "/conditional-advertisement/condition");
	edit(NB_OP_MODIFY, "true", NEIGHBOR "/default-originate/enabled");
	edit(NB_OP_MODIFY, "IN", NEIGHBOR "/import-prefix-list");
	edit(NB_OP_MODIFY, "OUT", NEIGHBOR "/export-prefix-list");
	edit(NB_OP_MODIFY, "100", VPN_NETWORK "/label");
	edit(NB_OP_MODIFY, "true", BACKDOOR "/backdoor");
	edit(NB_OP_MODIFY, "BACKDOOR", BACKDOOR "/route-map");
	for (i = 0; i < array_size(places); i++)
		place_made(&places[i]);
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
	unsigned int i;
	char name[128];

	for (i = 0; i < array_size(places); i++) {
		map_change(places[i].name);
		commit();
		snprintfrr(name, sizeof(name), "change: the map of %s", places[i].name);
		check(name, once(places[i].due));
	}

	map_change("BACKDOOR");
	commit();
	check("change: the map of a network that is not announced", once(0));

	map_change("OTHER");
	commit();
	check("change: a map that no place names", once(0));

	/*
	 * Two places ask for a replay, two for the neighbor's export, two for a
	 * network and for an aggregate.
	 */
	map_change("SHARED");
	commit();
	check("change: the map that all others call is one act at each place",
	      seen[IN] == 1 && seen[OUT] == 1 && seen[SCAN] == 1 && seen[ASKED] == 1 &&
		      seen[ANNOUNCE] == 1 && seen[DEFAULT] == 1 && seen[NETWORK] == 2 &&
		      seen[AGGREGATE] == 2 && seen[SUPPRESS] == 1 && seen[TABLE] == 1 &&
		      seen[RESEND] == 1 && seen[RESEND_INSTANCE] == 1 && seen[VPN_EXPORT] == 1 &&
		      seen[VPN_IMPORT] == 1 && seen[TYPE5] == 1 && !too_early);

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

	/* the store holds what the old filter let through */
	edit(NB_OP_MODIFY, "true", NEIGHBOR "/keep-pre-policy-routes");
	commit();
	list_change("IN");
	commit();
	check("filter: its own list sends it where the routes are stored",
	      once(BIT(IN) | BIT(FILTER_SENT)));
	map_change("import-route-map");
	commit();
	check("filter: the import map goes through the stored routes", once(BIT(IN)));
	edit(NB_OP_DESTROY, NULL, NEIGHBOR "/keep-pre-policy-routes");
	commit();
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

/*
 * The groups are walked when the outermost hold of bgpd ends: behind every
 * step that ran in it, for the policies of all of them.
 */
static void behind_cases(void)
{
	map_change("export-route-map");
	map_change("rib-route-map");
	changes_inside = "default-originate";
	commit();
	check("behind: a policy that changes inside the step is another one of the walk",
	      once(BIT(ANNOUNCE) | BIT(TABLE) | BIT(DEFAULT)));

	count_start();
	bgp_commit_hold_take();
	map_change("export-route-map");
	commit_on();
	map_change("default-originate");
	commit_on();
	check("behind: no group is walked before the outer hold ends", once(0));
	bgp_commit_hold_release();
	counting = false;
	check("behind: the policies of two commits in one hold are one walk",
	      once(BIT(ANNOUNCE) | BIT(DEFAULT)));

	map_change("OTHER");
	commit();
	check("behind: the next commit finds nothing of them", once(0));
}

/* A commit takes a place and its map away. */
static void place_goes(const struct place *place)
{
	place_leaf(place, NB_OP_DESTROY, NULL);
	edit(NB_OP_DESTROY, NULL, MAP, place->name);
}

/* The place names another map, a commit takes the old one away. */
static void place_moves(const struct place *place)
{
	place_leaf(place, NB_OP_MODIFY, "OTHER");
	edit(NB_OP_DESTROY, NULL, MAP, place->name);
}

/*
 * The map is not there any more, so no place is left that asks for it: the
 * writer of the place acts, and exactly once.
 */
static void gone_cases(void)
{
	const struct place *advertise = &places[ADVERTISE], *condition = &places[CONDITION];
	static const struct {
		const char *name;
		void (*act)(const struct place *place);
	} how[] = { { "gone", place_goes }, { "moved", place_moves } };
	unsigned int i, j, due;
	char name[128];

	for (i = 0; i < array_size(places); i++) {
		for (j = 0; j < array_size(how); j++) {
			if (&places[i] == condition)
				continue;
			how[j].act(&places[i]);
			if (&places[i] == advertise) {
				how[j].act(condition);
				/* a condition without its maps is refused */
				if (how[j].act == place_goes)
					edit(NB_OP_DESTROY, NULL,
					     NEIGHBOR "/conditional-advertisement/condition");
			}
			commit();
			snprintfrr(name, sizeof(name), "%s: the map of %s with the place",
				   how[j].name, places[i].name);
			due = places[i].gone;
			/* the condition of the new maps is read at once */
			if (&places[i] == advertise && how[j].act == place_moves)
				due |= BIT(SCAN);
			check(name, once(due) && !route_map_lookup_by_name(places[i].name));
			place_made(&places[i]);
			if (&places[i] == advertise) {
				place_made(condition);
				edit(NB_OP_MODIFY, "exist",
				     NEIGHBOR "/conditional-advertisement/condition");
			}
			commit();
		}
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
	behind_cases();
	gone_cases();
	session_down();
	model_process_shutdown();

	printf("end.\n");
	/* a leak report at exit ends the program without a flush */
	fflush(stdout);
	return failed;
}
