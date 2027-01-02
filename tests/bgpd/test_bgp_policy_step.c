// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * What bgpd does about the policies that a commit changed, seen through the
 * calls it makes. One instance with an established neighbor names a policy
 * of its own at each place, all of them call one more policy. Each case is a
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
#include "policy_config.h"
#include "policy_module.h"
#include "policy_release.h"
#include "printfrr.h"
#include "yang.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_commit_hold.h"
#include "bgpd/bgp_model.h"
#include "bgpd/bgp_packet.h"
#include "bgpd/bgp_route.h"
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
/* a scan of conditional advertisement runs */
static bool scanning;
static unsigned int seen[ACTS];
/* a group was announced while the sessions were still held, or not in the group of its policy */
static bool too_early;

static struct peer *neighbor;

/* the policy that changes while the step tells zebra the table */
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
	scanning = true;
	__real_bgp_conditional_adv_config_changed(peer, afi, safi);
	scanning = false;
}

void __wrap_bgp_route_refresh_send(struct peer_connection *connection, afi_t afi, safi_t safi,
				   uint8_t orf_type, uint8_t when_to_refresh, int remove,
				   uint8_t subtype)
{
	if (counting)
		seen[orf_type ? FILTER_SENT : ASKED]++;
}

void __wrap_subgroup_announce_route(struct update_subgroup *subgrp, bool all_routes)
{
	const struct peer *conf = SUBGRP_PEER(subgrp);
	const struct peer_af *paf = peer_af_find(neighbor, AFI_IP, SAFI_UNICAST);

	/* what the scan asks for is part of the scan */
	if (!counting || scanning)
		return;
	seen[ANNOUNCE]++;
	if (bgp_session_held() || PAF_SUBGRP(paf) != subgrp ||
	    !strmatch(conf->filter[AFI_IP][SAFI_UNICAST].map[RMAP_OUT].name,
		      neighbor->filter[AFI_IP][SAFI_UNICAST].map[RMAP_OUT].name))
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
	const char *policy = changes_inside;

	if (counting)
		seen[TABLE]++;
	changes_inside = NULL;
	if (policy)
		policy_release_add(&policy_config_find(POLICY_STATEMENT, policy)->obj);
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
 * The places, each with a policy of its own, what a change of the policy asks for,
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
	{ "import-policy", NEIGHBOR, "import-policy", BIT(IN) | BIT(ASKED), BIT(IN) | BIT(ASKED) },
	{ "allow-own-as", NEIGHBOR, "allow-own-as-policy", BIT(IN) | BIT(ASKED),
	  BIT(IN) | BIT(ASKED) },
	{ "export-policy", NEIGHBOR, "export-policy", BIT(ANNOUNCE), BIT(OUT) },
	{ "unsuppress-policy", NEIGHBOR, "unsuppress-policy", BIT(ANNOUNCE), BIT(OUT) },
	{ "advertise-policy", NEIGHBOR, "conditional-advertisement/advertise-policy",
	  BIT(OUT) | BIT(SCAN), BIT(OUT) },
	{ "condition-policy", NEIGHBOR, "conditional-advertisement/condition-policy",
	  BIT(OUT) | BIT(SCAN), BIT(OUT) },
	{ "default-originate", NEIGHBOR, "default-originate/policy", BIT(DEFAULT), BIT(OUT) },
	{ "rib-policy", INSTANCE, "rib-policy", BIT(TABLE), BIT(TABLE) },
	{ "network", INSTANCE, "network[prefix='10.1.0.0/16']/policy", BIT(NETWORK), BIT(NETWORK) },
	{ "aggregate", INSTANCE, "aggregate[prefix='10.2.0.0/16']/policy", BIT(AGGREGATE),
	  BIT(AGGREGATE) },
	{ "suppress-policy", INSTANCE, "aggregate[prefix='10.3.0.0/16']/suppress-policy",
	  BIT(AGGREGATE) | BIT(SUPPRESS), BIT(AGGREGATE) },
	{ "redistribute", INSTANCE, "redistribute[protocol='static']/policy", BIT(RESEND),
	  BIT(RESEND) },
	{ "redistribute-instance", INSTANCE, "redistribute-ospf-instance[instance='3']/policy",
	  BIT(RESEND_INSTANCE), BIT(RESEND_INSTANCE) },
	{ "vpn-network", VPN_NETWORK, "policy", BIT(NETWORK), BIT(NETWORK) },
	{ "vpn-export", LEAKING, "export-policy", BIT(VPN_EXPORT), BIT(VPN_EXPORT) },
	{ "vpn-import", LEAKING, "import-policy", BIT(VPN_IMPORT), BIT(VPN_IMPORT) },
	{ "type-5", TYPE5_4, "export-policy", BIT(TYPE5), BIT(TYPE5) },
};

/* the two policies of a condition go together */
#define ADVERTISE 4
#define CONDITION 5

static const struct frr_yang_module_info *const modules[] = {
	&frr_policy_info,
	&frr_bgp_cli_info,
};

#define POLICY	 "/frr-policy:policy/policy-statement[name=%pSX]"
#define LIST	 "/frr-policy:policy/prefix-list[name=%pSX]"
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

/* The place names another policy than before, NULL for none. */
static void place_names(const struct place *place, const char *from, const char *to)
{
	if (from)
		edit(NB_OP_DESTROY, NULL, "%s/%s[.=%pSX]", place->owner, place->leaf, from);
	if (to)
		edit(NB_OP_CREATE, NULL, "%s/%s[.=%pSX]", place->owner, place->leaf, to);
}

/* Another content for the policy, one time after the other. */
static void policy_change(const char *name)
{
	static unsigned int sequence = 100;

	edit(NB_OP_MODIFY, "reject", POLICY "/entry[name='%u']/action/type", name, sequence++);
}

static void list_change(const char *name)
{
	static unsigned int sequence = 1;

	edit(NB_OP_CREATE, NULL, LIST "/prefix[ip-prefix='10.%u.0.0/16'][type='exact']", name,
	     sequence++);
}

/* The place with its own policy, which calls the one of all. */
static void place_made(const struct place *place)
{
	edit(NB_OP_MODIFY, "accept", POLICY "/entry[name='10']/action/type", place->name);
	edit(NB_OP_MODIFY, "SHARED", POLICY "/entry[name='10']/from/policy", place->name);
	place_names(place, NULL, place->name);
}

static void base_config(void)
{
	unsigned int i;

	candidate = nb_config_new(model_parsed(BASE));
	edit(NB_OP_MODIFY, "accept", POLICY "/entry[name='10']/action/type", "SHARED");
	edit(NB_OP_MODIFY, "accept", POLICY "/entry[name='10']/action/type", "OTHER");
	edit(NB_OP_MODIFY, "accept", POLICY "/entry[name='10']/action/type", "BACKDOOR");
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
	edit(NB_OP_CREATE, NULL, BACKDOOR "/policy[.='BACKDOOR']");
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

#define PATHS "/frr-policy:policy/as-path-list[name='PATHS']/entry[name='10']"

static void change_cases(void)
{
	unsigned int i;
	char name[128];

	for (i = 0; i < array_size(places); i++) {
		policy_change(places[i].name);
		commit();
		snprintfrr(name, sizeof(name), "change: the policy of %s", places[i].name);
		check(name, once(places[i].due));
	}

	policy_change("BACKDOOR");
	commit();
	check("change: the policy of a network that is not announced", once(0));

	policy_change("OTHER");
	commit();
	check("change: a policy that no place names", once(0));

	/*
	 * Two places ask for a replay, two for the neighbor's export, two for a
	 * network and for an aggregate.
	 */
	policy_change("SHARED");
	commit();
	check("change: the policy that all others call is one act at each place",
	      seen[IN] == 1 && seen[OUT] == 1 && seen[SCAN] == 1 && seen[ASKED] == 1 &&
		      seen[ANNOUNCE] == 1 && seen[DEFAULT] == 1 && seen[NETWORK] == 2 &&
		      seen[AGGREGATE] == 2 && seen[SUPPRESS] == 1 && seen[TABLE] == 1 &&
		      seen[RESEND] == 1 && seen[RESEND_INSTANCE] == 1 && seen[VPN_EXPORT] == 1 &&
		      seen[VPN_IMPORT] == 1 && seen[TYPE5] == 1 && !too_early);

	edit(NB_OP_MODIFY, "PATHS", POLICY "/entry[name='10']/action/as-path/exclude/list",
	     "import-policy");
	edit(NB_OP_MODIFY, "permit", PATHS "/action");
	edit(NB_OP_MODIFY, "^65001", PATHS "/regular-expression");
	commit();
	check("change: a policy takes an AS path list", once(places[0].due));
	edit(NB_OP_MODIFY, "^65002", PATHS "/regular-expression");
	commit();
	check("change: the AS path list of a policy", once(places[0].due));

	policy_change("export-policy");
	policy_change("unsuppress-policy");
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
	policy_change("import-policy");
	commit();
	check("filter: its list and the import policy are one question",
	      once(BIT(IN) | BIT(FILTER_SENT)));

	/* the store holds what the old filter let through */
	edit(NB_OP_MODIFY, "true", NEIGHBOR "/keep-pre-policy-routes");
	commit();
	list_change("IN");
	commit();
	check("filter: its own list sends it where the routes are stored",
	      once(BIT(IN) | BIT(FILTER_SENT)));
	policy_change("import-policy");
	commit();
	check("filter: the import policy goes through the stored routes", once(BIT(IN)));
	edit(NB_OP_DESTROY, NULL, NEIGHBOR "/keep-pre-policy-routes");
	commit();
	UNSET_FLAG(neighbor->af_cap[AFI_IP][SAFI_UNICAST],
		   PEER_CAP_ORF_PREFIX_SM_ADV | PEER_CAP_ORF_PREFIX_RM_RCV);
}

/* A neighbor that moves to another export policy, whose content changes too. */
static void order_case(void)
{
	place_names(&places[2], places[2].name, "OTHER");
	policy_change("OTHER");
	commit();
	check("order: the walk of the groups finds the neighbor in the one of its new policy",
	      seen[OUT] == 1 && seen[ANNOUNCE] == 1 && !too_early);
	place_names(&places[2], "OTHER", places[2].name);
	commit();
}

/*
 * The groups are walked when the outermost hold of bgpd ends: behind every
 * step that ran in it, for the policies of all of them.
 */
static void behind_cases(void)
{
	policy_change("export-policy");
	policy_change("rib-policy");
	changes_inside = "default-originate";
	commit();
	check("behind: a policy that changes inside the step is another one of the walk",
	      once(BIT(ANNOUNCE) | BIT(TABLE) | BIT(DEFAULT)));

	count_start();
	bgp_commit_hold_take();
	policy_change("export-policy");
	commit_on();
	policy_change("default-originate");
	commit_on();
	check("behind: no group is walked before the outer hold ends", once(0));
	bgp_commit_hold_release();
	counting = false;
	check("behind: the policies of two commits in one hold are one walk",
	      once(BIT(ANNOUNCE) | BIT(DEFAULT)));

	policy_change("OTHER");
	commit();
	check("behind: the next commit finds nothing of them", once(0));
}

/* A commit takes a place and its policy away. */
static void place_goes(const struct place *place)
{
	place_names(place, place->name, NULL);
	edit(NB_OP_DESTROY, NULL, POLICY, place->name);
}

/* The place names another policy, a commit takes the old one away. */
static void place_moves(const struct place *place)
{
	place_names(place, place->name, "OTHER");
	edit(NB_OP_DESTROY, NULL, POLICY, place->name);
}

/*
 * The policy is not there any more, so no place is left that asks for it: the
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
				/* a condition without its policies is refused */
				if (how[j].act == place_goes)
					edit(NB_OP_DESTROY, NULL,
					     NEIGHBOR "/conditional-advertisement/condition");
			}
			commit();
			snprintfrr(name, sizeof(name), "%s: the policy of %s with the place",
				   how[j].name, places[i].name);
			due = places[i].gone;
			/* the condition of the new policies is read at once */
			if (&places[i] == advertise && how[j].act == place_moves)
				due |= BIT(SCAN);
			check(name,
			      once(due) && !policy_config_find(POLICY_STATEMENT, places[i].name));
			if (how[j].act == place_moves)
				place_names(&places[i], "OTHER", NULL);
			place_made(&places[i]);
			if (&places[i] == advertise) {
				if (how[j].act == place_moves)
					place_names(condition, "OTHER", NULL);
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
