// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The settings of a neighbor of the default instance or of a view in its
 * address families, in the model: the policy side, see
 * bgp_model_neighbor.h, and the session side (below). Of the leaves that
 * name a route-map, list or filter those of name_rows[] are built, each
 * in the families whose node of the classic CLI has its command, and
 * conditional advertisement (the unit conditional-advertisement/, one
 * setter pair) in unicast, multicast, labeled unicast and VPN: the shared
 * rules refuse the others.
 *
 * Each leaf resolves over the layers of its neighbor (bgp_model_inherited():
 * own, group; neighbor-defaults has no such leaf) and is compared with
 * what the peer holds as configuration. bgpd stores the settings of a
 * family that is not active as well, so every family of the tree is
 * applied, active or not. A family the neighbor's entry does not have (a
 * neighbor of a view has six) is neither read nor applied: the model does
 * not own its slots. Owners, by what bgpd stores:
 * - plain rows: one leaf, one flag (af_flag_rows[]), or one leaf, one value
 *   with its setter pair (weight, advertised-prefix-limit,
 *   default-originate/enabled);
 * - the names: one leaf that names a route-map or a list, one name bgpd
 *   stores with its setter pair (name_rows[]);
 * - the next hop, one owner per family: route-server-client,
 *   next-hop-self/enabled and force, and next-hop-unchanged, which is
 *   send-unchanged/next-hop where a layer writes it, else derived
 *   (bgp_model_next_hop_unchanged()); set in the order route-server-client,
 *   self, force, next-hop-unchanged last, so that the side effects of
 *   peer_af_flag_modify() on next-hop-unchanged (route-server-client,
 *   next-hop-self in l2vpn-evpn) end as the tree says;
 * - remove-private-as: one of four flags;
 * - allow-own-as, site-of-origin and dampening: a route of labeled unicast
 *   is received into unicast (bgp_update()), which reads these three from
 *   the unicast slot of its AFI. The unicast slot takes them from the one
 *   of unicast and labeled unicast that resolves enabled (the shared rules
 *   allow one), else from unicast; the labeled unicast slot holds no
 *   allow-own-as and no dampening (nothing reads them). site-of-origin is
 *   also read when routes go out, in the slot of the family that sends
 *   them (subgroup_announce_check()): the labeled unicast slot holds its
 *   own site-of-origin as well.
 *
 * Two passes inside the hold of the commit: pass R, before the rows of
 * the neighbor's instance (bgp_model_settings_apply()) and so before the
 * neighbors' owners, which run after the rows of every instance, plans the
 * session action of every change of the commit and removes what goes,
 * under the sort the neighbor had (bgpd refuses the removal of
 * route-reflector-client, as-override and remove-private-as by the sort,
 * peer_af_flag_modify()); pass I, after the neighbor's owners (the sort is
 * final), sets what comes.
 *
 * The session side, in the same passes:
 * - the prefix limit, one owner per family (the unit prefix-limit/, one
 *   call of peer_maximum_prefix_set() or _unset()); its check waits for an
 *   inbound replay of the same commit (bgp_session_hold.h, PMAX_CHECK);
 * - addpath send, one owner per slot: bgpd stores the type and count of
 *   labeled unicast in the unicast slot of its AFI and announces them per
 *   family (bgp_addpath_set_peer_type()), so the unicast slot takes them
 *   from the one of unicast and labeled unicast that resolves enabled,
 *   else from unicast; the labeled unicast slot is never written. A type
 *   that goes is removed by the all-paths removal (type none), never by
 *   the best-selected removal, which leaves best-selected with count 0;
 * - addpath receive (the flag disable-addpath-rx, inverted) and
 *   receive-paths-limit, per family;
 * - the families of unreachability (allow-own-as, advertised-prefix-limit
 *   and the prefix limit) and link-state (admin-state only, which the
 *   owner of the families in bgp_model_neighbor.c applies with the
 *   others).
 * The setters' resets are planned before the first call (af_plan()): a
 * changed send type or receive on an Established session, any change the
 * OPEN carries (send type, receive, receive-paths-limit) while an OPEN of
 * the neighbor is out or an incoming connection waits, an inbound replay
 * nothing can give.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "log.h"
#include "printfrr.h"
#include "routemap.h"
#include "yang.h"
#include "yang_wrappers.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_cfg.h"
#include "bgpd/bgp_damp.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_model.h"
#include "bgpd/bgp_model_neighbor.h"
#include "bgpd/bgp_neighbor_cfg.h"
#include "bgpd/bgp_open.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_session_hold.h"

/* The thresholds the shared rules take where the tree writes none are bgpd's. */
_Static_assert(BGP_MODEL_DAMP_REUSE == DEFAULT_REUSE, "the reuse threshold of the rules is bgpd's");
_Static_assert(BGP_MODEL_DAMP_SUPPRESS == DEFAULT_SUPPRESS,
	       "the suppress threshold of the rules is bgpd's");

/*
 * The kinds of family, as bits: which leaves a family has (the nodes of the
 * classic CLI), the leaves of its row in the table of the families
 * (bgp_model.h).
 */
#define FAM_UNICAST  BGP_MODEL_FAM_LEAVES_UNICAST /* unicast, multicast, labeled unicast */
#define FAM_VPN	     BGP_MODEL_FAM_LEAVES_VPN
#define FAM_EVPN     BGP_MODEL_FAM_LEAVES_EVPN
#define FAM_FLOWSPEC BGP_MODEL_FAM_LEAVES_FLOWSPEC
#define FAM_V6U	     BGP_MODEL_FAM_LEAVES_V6U /* IPv6 unicast alone */
#define FAM_UNREACH  BGP_MODEL_FAM_LEAVES_UNREACH

#define IN_EVERY  (FAM_UNICAST | FAM_VPN | FAM_EVPN | FAM_FLOWSPEC)
#define IN_ROUTES (FAM_UNICAST | FAM_VPN | FAM_EVPN)
#define IN_TABLES (FAM_UNICAST | FAM_VPN)
/* the families with a prefix limit, allow-own-as; with advertised-prefix-limit */
#define IN_LIMITS  (IN_ROUTES | FAM_UNREACH)
#define IN_OUT_MAX (IN_TABLES | FAM_UNREACH)

/* the families of a neighbor: every one of the table of the families (bgp_model.h) */
#define AF_COUNT BGP_MODEL_FAM_COUNT

/*
 * The plain rows of one flag: the flag set where the leaf resolves true,
 * dflt where no layer writes it (the YANG texts: "Unset leaves: true" of
 * send-community but extended-rpki). The setters are bgp_neighbor_af_flag_set()
 * and _unset() (peer_af_flag_modify()).
 */
static const struct af_flag_row {
	const char *path;
	unsigned int in;
	uint64_t flag;
	bool dflt;
} af_flag_rows[] = {
	{ "route-reflector-client", IN_EVERY, PEER_FLAG_REFLECTOR_CLIENT },
	{ "keep-pre-policy-routes", IN_EVERY, PEER_FLAG_SOFT_RECONFIG },
	{ "send-unchanged/as-path", IN_EVERY, PEER_FLAG_AS_PATH_UNCHANGED },
	{ "send-unchanged/med", IN_EVERY, PEER_FLAG_MED_UNCHANGED },
	{ "as-override", IN_TABLES, PEER_FLAG_AS_OVERRIDE },
	{ "send-community/standard", IN_TABLES, PEER_FLAG_SEND_COMMUNITY, true },
	{ "send-community/extended", IN_TABLES, PEER_FLAG_SEND_EXT_COMMUNITY, true },
	{ "send-community/large", IN_TABLES, PEER_FLAG_SEND_LARGE_COMMUNITY, true },
	{ "send-community/extended-rpki", IN_TABLES, PEER_FLAG_SEND_EXT_COMMUNITY_RPKI },
	{ "upa", FAM_UNICAST, PEER_FLAG_UPA },
	{ "accept-own", FAM_VPN, PEER_FLAG_ACCEPT_OWN },
	{ "link-local-next-hop-unchanged", FAM_V6U, PEER_FLAG_NEXTHOP_LOCAL_UNCHANGED },
};

#define RS_CLIENT     "route-server-client"
#define NH_SELF	      "next-hop-self/enabled"
#define NH_FORCE      "next-hop-self/force"
#define UNCHANGED     "send-unchanged/next-hop"
#define PRIVATE_AS    "remove-private-as"
#define WEIGHT	       "weight"
#define PMAX_OUT      "advertised-prefix-limit"
#define ORIGINATE     "default-originate/enabled"
#define ORIGINATE_MAP  "default-originate/route-map"
#define ALLOW_OWN     "allow-own-as"
#define ALLOW_OWN_MAP  "allow-own-as-route-map"
#define ALLOW_OWN_RUN  "allow-own-as-only-consecutive"
#define COND_AMAP      "conditional-advertisement/advertise-route-map"
#define COND_SENSE     "conditional-advertisement/condition"
#define COND_CMAP      "conditional-advertisement/condition-route-map"
#define SOO_KEY	      "site-of-origin/as2/global-admin"
#define DAMP_ON	      "dampening/enabled"
#define DAMP_HALF     "dampening/half-life"
#define DAMP_REUSE    "dampening/reuse-threshold"
#define DAMP_SUPPRESS "dampening/suppress-threshold"
#define DAMP_MAX      "dampening/max-suppress-time"
#define PMAX_MAX       "prefix-limit/maximum"
#define PMAX_THRESHOLD "prefix-limit/warning-threshold"
#define PMAX_WARNING   "prefix-limit/warning-only"
#define PMAX_RESTART   "prefix-limit/restart-interval"
#define PMAX_FORCE     "prefix-limit/count-rejected-routes"
#define AP_SEND	       "addpath/send"
#define AP_COUNT       "addpath/best-selected-count"
#define AP_RX	       "addpath/receive"
#define AP_LIMIT       "addpath/receive-paths-limit"
#define ORF_SEND       "orf-prefix-list/send"
#define ORF_RECEIVE    "orf-prefix-list/receive"

/* The other leaves and their owners, with the families that have them. */
static const struct af_leaf {
	const char *path;
	unsigned int in;
	enum bgp_model_owner owner;
} af_leaves[] = {
	{ RS_CLIENT, IN_EVERY, BGP_MODEL_NEXT_HOP },
	{ UNCHANGED, IN_EVERY, BGP_MODEL_NEXT_HOP },
	{ NH_SELF, IN_ROUTES, BGP_MODEL_NEXT_HOP },
	{ NH_FORCE, IN_ROUTES, BGP_MODEL_NEXT_HOP },
	/* unreachability has it too */
	{ ALLOW_OWN, IN_LIMITS, BGP_MODEL_ALLOW_OWN_AS },
	{ ALLOW_OWN_MAP, IN_LIMITS, BGP_MODEL_ALLOW_OWN_AS },
	{ ALLOW_OWN_RUN, IN_LIMITS, BGP_MODEL_ALLOW_OWN_AS },
	{ "site-of-origin/as2/global-admin", IN_ROUTES, BGP_MODEL_SOO },
	{ "site-of-origin/as2/local-admin", IN_ROUTES, BGP_MODEL_SOO },
	{ "site-of-origin/ipv4/global-admin", IN_ROUTES, BGP_MODEL_SOO },
	{ "site-of-origin/ipv4/local-admin", IN_ROUTES, BGP_MODEL_SOO },
	{ "site-of-origin/as4/global-admin", IN_ROUTES, BGP_MODEL_SOO },
	{ "site-of-origin/as4/local-admin", IN_ROUTES, BGP_MODEL_SOO },
	{ PRIVATE_AS, IN_TABLES, BGP_MODEL_PRIVATE_AS },
	{ COND_AMAP, IN_TABLES, BGP_MODEL_COND_ADV },
	{ COND_SENSE, IN_TABLES, BGP_MODEL_COND_ADV },
	{ COND_CMAP, IN_TABLES, BGP_MODEL_COND_ADV },
	{ WEIGHT, IN_TABLES, BGP_MODEL_PLAIN },
	/* unreachability has it too */
	{ PMAX_OUT, IN_OUT_MAX, BGP_MODEL_PLAIN },
	{ ORIGINATE, FAM_UNICAST, BGP_MODEL_PLAIN },
	{ ORIGINATE_MAP, FAM_UNICAST, BGP_MODEL_PLAIN },
	{ DAMP_ON, FAM_UNICAST, BGP_MODEL_DAMPENING },
	{ DAMP_HALF, FAM_UNICAST, BGP_MODEL_DAMPENING },
	{ DAMP_REUSE, FAM_UNICAST, BGP_MODEL_DAMPENING },
	{ DAMP_SUPPRESS, FAM_UNICAST, BGP_MODEL_DAMPENING },
	{ DAMP_MAX, FAM_UNICAST, BGP_MODEL_DAMPENING },
	{ PMAX_MAX, IN_LIMITS, BGP_MODEL_PREFIX_LIMIT },
	{ PMAX_THRESHOLD, IN_LIMITS, BGP_MODEL_PREFIX_LIMIT },
	{ PMAX_WARNING, IN_LIMITS, BGP_MODEL_PREFIX_LIMIT },
	{ PMAX_RESTART, IN_LIMITS, BGP_MODEL_PREFIX_LIMIT },
	{ PMAX_FORCE, IN_LIMITS, BGP_MODEL_PREFIX_LIMIT },
	{ AP_SEND, IN_ROUTES, BGP_MODEL_ADDPATH },
	{ AP_COUNT, IN_ROUTES, BGP_MODEL_ADDPATH },
	{ AP_RX, IN_ROUTES, BGP_MODEL_PLAIN },
	{ AP_LIMIT, IN_ROUTES, BGP_MODEL_PLAIN },
	{ ORF_SEND, FAM_UNICAST, BGP_MODEL_PLAIN },
	{ ORF_RECEIVE, FAM_UNICAST, BGP_MODEL_PLAIN },
};

/* What bgpd stores the name of a row of name_rows[] in. */
enum name_kind {
	NAME_ROUTE_MAP,
	NAME_PREFIX_LIST,
	/* the distribute-list of the classic CLI */
	NAME_ACCESS_LIST,
	/* the filter-list of the classic CLI */
	NAME_AS_PATH_LIST,
	/* the routes an aggregate's summary-only suppresses that still go out */
	NAME_UNSUPPRESS_MAP,
};

/* the families with an AS path list of a neighbor; a prefix-list is IN_TABLES' */
#define IN_FILTERS (IN_TABLES | FAM_FLOWSPEC)

/*
 * The leaves of a family that name a route-map or a list (owner
 * BGP_MODEL_PLAIN), each with the families that have it, what bgpd
 * stores the name in and the direction of the routes it applies to: the
 * setter and its removal redo the routes of that direction where the
 * name changes, inbound by a replay (planned by af_plan()), outbound by
 * the update group's advertisement (no session action). The rules make
 * sure that the route-map or list is in the tree.
 */
static const struct name_row {
	const char *path;
	unsigned int in;
	enum name_kind kind;
	/* FILTER_IN or FILTER_OUT (RMAP_IN, RMAP_OUT) */
	int direct;
} name_rows[] = {
	{ "import-route-map", IN_EVERY, NAME_ROUTE_MAP, FILTER_IN },
	{ "export-route-map", IN_EVERY, NAME_ROUTE_MAP, FILTER_OUT },
	{ "import-prefix-list", IN_TABLES, NAME_PREFIX_LIST, FILTER_IN },
	{ "export-prefix-list", IN_TABLES, NAME_PREFIX_LIST, FILTER_OUT },
	{ "import-access-list", IN_TABLES, NAME_ACCESS_LIST, FILTER_IN },
	{ "export-access-list", IN_TABLES, NAME_ACCESS_LIST, FILTER_OUT },
	{ "import-as-path-list", IN_FILTERS, NAME_AS_PATH_LIST, FILTER_IN },
	{ "export-as-path-list", IN_FILTERS, NAME_AS_PATH_LIST, FILTER_OUT },
	{ "unsuppress-route-map", IN_TABLES, NAME_UNSUPPRESS_MAP, FILTER_OUT },
};

#define NAME_COUNT array_size(name_rows)

/* The values of remove-private-as and the flag each is (one flag each, bgp_vty.c). */
static const struct {
	const char *name;
	uint64_t flag;
} private_as_rows[] = {
	{ "if-only-private", PEER_FLAG_REMOVE_PRIVATE_AS },
	{ "all", PEER_FLAG_REMOVE_PRIVATE_AS_ALL },
	{ "replace-if-only-private", PEER_FLAG_REMOVE_PRIVATE_AS_REPLACE },
	{ "replace-all", PEER_FLAG_REMOVE_PRIVATE_AS_ALL_REPLACE },
};

/* The flags of the next-hop owner, in the order it sets them; next-hop-unchanged last. */
static const struct {
	const char *path;
	uint64_t flag;
} next_hop_rows[] = {
	{ RS_CLIENT, PEER_FLAG_RSERVER_CLIENT },
	{ NH_SELF, PEER_FLAG_NEXTHOP_SELF },
	{ NH_FORCE, PEER_FLAG_FORCE_NEXTHOP_SELF },
	{ UNCHANGED, PEER_FLAG_NEXTHOP_UNCHANGED },
};

/* What one family of a neighbor resolves to. */
struct af_want {
	/* the neighbor's entry has the family (bgp_model_entry_has_family()); else all is 0 */
	bool present;
	/* the flags of the plain rows and of the next-hop owner the family has, and the wanted ones */
	uint64_t owned;
	uint64_t flags;
	/* the flag of remove-private-as, 0 for none */
	uint64_t private_as;
	bool weight;
	uint16_t weight_value;
	/* 0: none */
	uint32_t pmax_out;
	/*
	 * conditional advertisement: the advertise-map (NULL: none), with the
	 * condition map and sense of its layer; values of the tree
	 */
	const char *cond_amap;
	const char *cond_cmap;
	bool cond_exist;
	bool originate;
	/* the route-map of default-originate, a value of the tree; NULL: none */
	const char *originate_map;
	/* the names of name_rows[], values of the tree; NULL: none */
	const char *names[NAME_COUNT];
	/* the slot of the family (see above): allow-own-as is there, and its value */
	bool allowas;
	struct own_as_allowance own_as;
	/* its route-map, a value of the tree; NULL: none */
	const char *allowas_map;
	/*
	 * unicast whose slot labeled unicast of its AFI gives (it is enabled):
	 * a change of allow-own-as replays the routes of labeled unicast too
	 */
	bool lu_source;
	/* NULL: none; owned here, freed by want_free() */
	struct ecommunity *soo;
	/* dampening: off, or on with the effective four values (minutes) */
	bool damp;
	uint32_t half;
	uint32_t reuse;
	uint32_t suppress;
	uint32_t max;
	/* prefix-limit: off, or on with its values as bgpd holds them (force: count-rejected) */
	bool pmax;
	uint32_t pmax_max;
	uint8_t pmax_threshold;
	bool pmax_warning;
	uint16_t pmax_restart;
	bool pmax_force;
	/* the addpath send slot (see above): BGP_ADDPATH_NONE for none, the count of best-selected */
	enum bgp_addpath_strat addpath;
	uint16_t addpath_count;
	/* addpath receive (true where unset), receive-paths-limit (0: none) */
	bool addpath_rx;
	uint16_t paths_limit;
	/* the prefix ORF: PEER_FLAG_ORF_PREFIX_SM and _RM */
	uint64_t orf;
};

static bool has_leaf(size_t fam, unsigned int in)
{
	return CHECK_FLAG(bgp_model_fam(fam)->leaves, in);
}

bool bgp_model_neighbor_af_owner(const char *path, enum bgp_model_owner *owner)
{
	size_t prefix = strlen("address-family/"), fam, i, len;

	if (strncmp(path, "address-family/", prefix))
		return false;
	for (fam = 0; fam < AF_COUNT; fam++) {
		len = strlen(bgp_model_fam(fam)->name);
		if (strncmp(path + prefix, bgp_model_fam(fam)->name, len) ||
		    path[prefix + len] != '/')
			continue;
		path += prefix + len + 1;
		for (i = 0; i < array_size(af_flag_rows); i++)
			if (has_leaf(fam, af_flag_rows[i].in) &&
			    !strcmp(af_flag_rows[i].path, path)) {
				*owner = BGP_MODEL_PLAIN;
				return true;
			}
		for (i = 0; i < array_size(af_leaves); i++)
			if (has_leaf(fam, af_leaves[i].in) && !strcmp(af_leaves[i].path, path)) {
				*owner = af_leaves[i].owner;
				return true;
			}
		for (i = 0; i < NAME_COUNT; i++)
			if (has_leaf(fam, name_rows[i].in) && !strcmp(name_rows[i].path, path)) {
				*owner = BGP_MODEL_PLAIN;
				return true;
			}
		return false;
	}
	return false;
}

size_t bgp_model_neighbor_af_count(void)
{
	size_t count = 0, fam, i;

	for (fam = 0; fam < AF_COUNT; fam++) {
		for (i = 0; i < array_size(af_flag_rows); i++)
			count += has_leaf(fam, af_flag_rows[i].in);
		for (i = 0; i < array_size(af_leaves); i++)
			count += has_leaf(fam, af_leaves[i].in);
		for (i = 0; i < NAME_COUNT; i++)
			count += has_leaf(fam, name_rows[i].in);
	}
	return count;
}

/*
 * The readers of the leaf path of family fam, over the layers. Each leaf
 * has its row in the table of the shared rules (owners_check() of
 * bgp_model_neighbor.c checks that the two agree).
 */
static const char *af_path(char *buf, size_t size, size_t fam, const char *path)
{
	snprintfrr(buf, size, "address-family/%s/%s", bgp_model_fam(fam)->name, path);
	return buf;
}

static bool af_bool(const struct bgp_model_layers *layers, size_t fam, const char *path, bool dflt)
{
	char full[XPATH_MAXLEN];

	return bgp_model_inherited_bool(layers, af_path(full, sizeof(full), fam, path), dflt);
}

static uint32_t af_number(const struct bgp_model_layers *layers, size_t fam, const char *path,
			  uint32_t dflt)
{
	char full[XPATH_MAXLEN];

	return bgp_model_inherited_number(layers, af_path(full, sizeof(full), fam, path), dflt);
}

static const char *af_string(const struct bgp_model_layers *layers, size_t fam, const char *path)
{
	char full[XPATH_MAXLEN];

	return bgp_model_inherited_string(layers, af_path(full, sizeof(full), fam, path), NULL);
}

static bool af_written(const struct bgp_model_layers *layers, size_t fam, const char *path)
{
	char full[XPATH_MAXLEN];

	return bgp_model_inherited(layers, af_path(full, sizeof(full), fam, path)) != NULL;
}

/* Whether a layer that can write a leaf of the family (own, group) has its container. */
static bool af_any(const struct bgp_model_layers *layers, size_t fam)
{
	char container[XPATH_MAXLEN];

	snprintfrr(container, sizeof(container), "address-family/%s", bgp_model_fam(fam)->name);
	return bgp_model_written(layers->own, container) ||
	       bgp_model_written(layers->group, container);
}

/*
 * site-of-origin of fam: one value of the encoding of the arm the layer of
 * the unit writes (as2, ipv4 or as4; a text would lose it), as the
 * extended community bgpd stores (subtype site of origin, transitive).
 * NULL where no layer writes it.
 */
static struct ecommunity *soo_resolve(const struct bgp_model_layers *layers, size_t fam)
{
	char full[XPATH_MAXLEN], arm[XPATH_MAXLEN];
	const struct lyd_node *from, *value;
	struct ecommunity_val eval;
	struct ecommunity *soo;
	struct in_addr ip;

	from = bgp_model_inherited(layers, af_path(full, sizeof(full), fam, SOO_KEY));
	if (!from)
		return NULL;
	memset(&eval, 0, sizeof(eval));
	value = yang_dnode_get(from, af_path(arm, sizeof(arm), fam, "site-of-origin/as2"));
	if (value) {
		encode_route_target_as(bgp_model_leaf_number(value, "global-admin", 0),
				       bgp_model_leaf_number(value, "local-admin", 0), &eval, true);
	} else if ((value = yang_dnode_get(from, af_path(arm, sizeof(arm), fam,
							 "site-of-origin/ipv4")))) {
		memset(&ip, 0, sizeof(ip));
		if (bgp_model_written(value, "global-admin"))
			yang_dnode_get_ipv4(&ip, value, "global-admin");
		encode_route_target_ip(&ip, bgp_model_leaf_number(value, "local-admin", 0), &eval,
				       true);
	} else if ((value = yang_dnode_get(from, af_path(arm, sizeof(arm), fam,
							 "site-of-origin/as4")))) {
		encode_route_target_as4(bgp_model_leaf_number(value, "global-admin", 0),
					bgp_model_leaf_number(value, "local-admin", 0), &eval,
					true);
	} else {
		return NULL;
	}
	/* the encoders write the route target subtype */
	eval.val[1] = ECOMMUNITY_SITE_ORIGIN;
	soo = ecommunity_new();
	ecommunity_add_val(soo, &eval, false, false);
	return soo;
}

/*
 * The session side of fam as its own leaves give them (the addpath slot
 * comes after, slots_resolve()), for a family a layer writes: the prefix
 * limit (the layer that writes maximum gives the options, each unset one
 * at the value of its YANG text: threshold 75, no warning-only, no
 * restart, no count of the rejected routes), addpath send (the layer that
 * writes send gives best-selected-count), receive, receive-paths-limit.
 */
static void session_resolve(const struct bgp_model_layers *layers, size_t fam, struct af_want *want)
{
	const struct lyd_node *from;
	char full[XPATH_MAXLEN];

	if (has_leaf(fam, IN_LIMITS) && af_written(layers, fam, PMAX_MAX)) {
		want->pmax = true;
		want->pmax_max = af_number(layers, fam, PMAX_MAX, 0);
		want->pmax_threshold = af_number(layers, fam, PMAX_THRESHOLD,
						 MAXIMUM_PREFIX_THRESHOLD_DEFAULT);
		want->pmax_warning = af_bool(layers, fam, PMAX_WARNING, false);
		want->pmax_restart = af_number(layers, fam, PMAX_RESTART, 0);
		want->pmax_force = af_bool(layers, fam, PMAX_FORCE, false);
	}
	if (!has_leaf(fam, IN_ROUTES))
		return;
	from = bgp_model_inherited(layers, af_path(full, sizeof(full), fam, AP_SEND));
	if (bgp_model_value_is(from, full, "all")) {
		want->addpath = BGP_ADDPATH_ALL;
	} else if (bgp_model_value_is(from, full, "best-per-neighbor-as")) {
		want->addpath = BGP_ADDPATH_BEST_PER_AS;
	} else if (bgp_model_value_is(from, full, "best-selected")) {
		/* the YANG gives the count beside best-selected at the same layer */
		want->addpath = BGP_ADDPATH_BEST_SELECTED;
		want->addpath_count = af_number(layers, fam, AP_COUNT, 0);
	}
	want->addpath_rx = af_bool(layers, fam, AP_RX, true);
	want->paths_limit = af_number(layers, fam, AP_LIMIT, 0);
}

/* The value of allow-own-as, NULL where no layer has one, and the leaf beside it. */
static struct own_as_allowance own_as_read(const char *text, bool only_consecutive)
{
	struct own_as_allowance allowance = {};

	if (!text)
		return allowance;
	allowance.only_consecutive = only_consecutive;
	if (!strcmp(text, "origin")) {
		allowance.kind = OWN_AS_ORIGIN;
	} else if (!strcmp(text, "unlimited")) {
		allowance.kind = OWN_AS_UNLIMITED;
	} else {
		allowance.kind = OWN_AS_COUNT;
		allowance.number = atoi(text);
	}
	return allowance;
}

/* The values of one family as its own leaves give them (the slots come after). */
static void family_resolve(const struct bgp_model_layers *layers, size_t fam, struct af_want *want)
{
	const struct af_flag_row *row;
	bool rs, self = false, force = false, any = af_any(layers, fam);
	const char *text;
	size_t i;

	memset(want, 0, sizeof(*want));
	want->present = true;
	/* the values where no layer writes them (BGP_ADDPATH_ALL is 0) */
	want->addpath = BGP_ADDPATH_NONE;
	want->addpath_rx = true;
	for (i = 0; i < array_size(af_flag_rows); i++) {
		row = &af_flag_rows[i];
		if (!has_leaf(fam, row->in))
			continue;
		SET_FLAG(want->owned, row->flag);
		if (any ? af_bool(layers, fam, row->path, row->dflt) : row->dflt)
			SET_FLAG(want->flags, row->flag);
	}

	/* the next hop: the written leaf beats the derived value */
	/* unreachability and link-state have no next hop */
	if (has_leaf(fam, IN_EVERY)) {
		rs = any && af_bool(layers, fam, RS_CLIENT, false);
		SET_FLAG(want->owned, PEER_FLAG_RSERVER_CLIENT | PEER_FLAG_NEXTHOP_UNCHANGED);
		if (has_leaf(fam, IN_ROUTES)) {
			SET_FLAG(want->owned,
				 PEER_FLAG_NEXTHOP_SELF | PEER_FLAG_FORCE_NEXTHOP_SELF);
			self = any && af_bool(layers, fam, NH_SELF, false);
			force = any && af_bool(layers, fam, NH_FORCE, false);
		}
		COND_FLAG(want->flags, PEER_FLAG_RSERVER_CLIENT, rs);
		COND_FLAG(want->flags, PEER_FLAG_NEXTHOP_SELF, self);
		COND_FLAG(want->flags, PEER_FLAG_FORCE_NEXTHOP_SELF, force);
		COND_FLAG(want->flags, PEER_FLAG_NEXTHOP_UNCHANGED,
			  bgp_model_next_hop_unchanged(any && af_written(layers, fam, UNCHANGED),
						       any && af_bool(layers, fam, UNCHANGED, false),
						       rs, bgp_model_fam(fam)->safi == SAFI_EVPN,
						       self, force));
	}

	if (!any)
		return;

	if (has_leaf(fam, IN_TABLES)) {
		text = af_string(layers, fam, PRIVATE_AS);
		for (i = 0; text && i < array_size(private_as_rows); i++)
			if (!strcmp(text, private_as_rows[i].name))
				want->private_as = private_as_rows[i].flag;
		if (text && !want->private_as)
			zlog_err("BGP model: remove-private-as %s is no value bgpd knows", text);
		want->weight = af_written(layers, fam, WEIGHT);
		want->weight_value = af_number(layers, fam, WEIGHT, 0);
		/* the unit: the layer that writes the advertise-map gives all three */
		want->cond_amap = af_string(layers, fam, COND_AMAP);
		want->cond_cmap = af_string(layers, fam, COND_CMAP);
		text = af_string(layers, fam, COND_SENSE);
		want->cond_exist = !text || strcmp(text, "non-exist") != 0;
	}
	/* unreachability has advertised-prefix-limit too */
	if (has_leaf(fam, IN_OUT_MAX))
		want->pmax_out = af_number(layers, fam, PMAX_OUT, 0);
	if (has_leaf(fam, FAM_UNICAST)) {
		want->originate = af_bool(layers, fam, ORIGINATE, false);
		want->originate_map = af_string(layers, fam, ORIGINATE_MAP);
		want->damp = af_bool(layers, fam, DAMP_ON, false);
		/* the unit: the layer that writes half-life gives all four (bgp_vty.c's defaults) */
		want->half = af_number(layers, fam, DAMP_HALF, DEFAULT_HALF_LIFE);
		want->reuse = af_number(layers, fam, DAMP_REUSE, DEFAULT_REUSE);
		want->suppress = af_number(layers, fam, DAMP_SUPPRESS, DEFAULT_SUPPRESS);
		want->max = af_number(layers, fam, DAMP_MAX, want->half * 4);
		if (af_bool(layers, fam, ORF_SEND, false))
			SET_FLAG(want->orf, PEER_FLAG_ORF_PREFIX_SM);
		if (af_bool(layers, fam, ORF_RECEIVE, false))
			SET_FLAG(want->orf, PEER_FLAG_ORF_PREFIX_RM);
	}
	for (i = 0; i < NAME_COUNT; i++)
		if (has_leaf(fam, name_rows[i].in))
			want->names[i] = af_string(layers, fam, name_rows[i].path);
	/* unreachability has allow-own-as too */
	if (has_leaf(fam, IN_LIMITS)) {
		/* a number, unlimited or origin (the union of the YANG) */
		text = af_string(layers, fam, ALLOW_OWN);
		want->allowas = text != NULL;
		want->own_as = own_as_read(text, af_bool(layers, fam, ALLOW_OWN_RUN, false));
		want->allowas_map = af_string(layers, fam, ALLOW_OWN_MAP);
	}
	if (has_leaf(fam, IN_ROUTES))
		want->soo = soo_resolve(layers, fam);
	session_resolve(layers, fam, want);
}

/*
 * The family of afi and safi in the table of the families, into *found.
 * false for every other pair bgpd has: encapsulation and the pairs of no
 * family. Total: a pair from the peer or from another table never stops
 * bgpd (bgp_model_fam_by_pair()).
 */
static bool family_find(afi_t afi, safi_t safi, size_t *found)
{
	*found = bgp_model_fam_by_pair(afi, safi);
	return *found < AF_COUNT;
}

/*
 * The labeled unicast whose routes the slot of fam receives (see above),
 * into *lu: only for a unicast whose AFI has labeled unicast, false for
 * every other family (multicast, VPN, flowspec, l2vpn-evpn):
 * bgp_model_fam_labeled(), from the receive RIB of the rows.
 */
static bool labeled_of(size_t fam, size_t *lu)
{
	*lu = bgp_model_fam_labeled(fam);
	return *lu < AF_COUNT;
}

const char *bgp_model_neighbor_af_family(afi_t afi, safi_t safi, const char **labeled)
{
	size_t fam, lu;

	*labeled = NULL;
	if (!family_find(afi, safi, &fam))
		return NULL;
	if (labeled_of(fam, &lu))
		*labeled = bgp_model_fam(lu)->name;
	return bgp_model_fam(fam)->name;
}

/*
 * The slots of the unicast fam and its labeled unicast lu (see above): the
 * unicast slot from the one of the two that is enabled, else from unicast.
 */
static void slots_resolve(const struct bgp_model_layers *layers, size_t fam, size_t lu,
			  struct af_want *wants)
{
	struct af_want *unicast = &wants[fam];
	struct af_want *labeled = &wants[lu];
	char path[XPATH_MAXLEN];

	if (bgp_model_inherited_is(layers, af_path(path, sizeof(path), lu, "admin-state"),
				   "enable", "disable")) {
		unicast->lu_source = true;
		unicast->allowas = labeled->allowas;
		unicast->own_as = labeled->own_as;
		unicast->allowas_map = labeled->allowas_map;
		unicast->damp = labeled->damp;
		unicast->half = labeled->half;
		unicast->reuse = labeled->reuse;
		unicast->suppress = labeled->suppress;
		unicast->max = labeled->max;
		ecommunity_free(&unicast->soo);
		unicast->soo = labeled->soo ? ecommunity_dup(labeled->soo) : NULL;
		unicast->addpath = labeled->addpath;
		unicast->addpath_count = labeled->addpath_count;
	}
	/* nothing reads them in the slot of labeled unicast */
	labeled->allowas = false;
	labeled->damp = false;
}

/* Every family of a neighbor, into wants[AF_COUNT]; one its entry lacks is not present. */
static void wants_resolve(const struct bgp_model_layers *layers, struct af_want *wants)
{
	size_t fam, lu;

	for (fam = 0; fam < AF_COUNT; fam++) {
		if (bgp_model_entry_has_family(bgp_model_layers_entry(layers),
					       bgp_model_fam(fam)->name))
			family_resolve(layers, fam, &wants[fam]);
		else
			memset(&wants[fam], 0, sizeof(wants[fam]));
	}
	for (fam = 0; fam < AF_COUNT; fam++)
		if (labeled_of(fam, &lu) && wants[fam].present && wants[lu].present)
			slots_resolve(layers, fam, lu, wants);
}

static void wants_free(struct af_want *wants)
{
	size_t fam;

	for (fam = 0; fam < AF_COUNT; fam++)
		ecommunity_free(&wants[fam].soo);
}

/* What the peer holds of the family. */
static bool held(const struct peer *peer, size_t fam, uint64_t flag)
{
	return CHECK_FLAG(peer->af_flags[bgp_model_fam(fam)->afi][bgp_model_fam(fam)->safi], flag);
}

static bool weight_differs(const struct peer *peer, size_t fam, const struct af_want *want)
{
	afi_t afi = bgp_model_fam(fam)->afi;
	safi_t safi = bgp_model_fam(fam)->safi;

	if (!want->weight)
		return held(peer, fam, PEER_FLAG_WEIGHT);
	return !held(peer, fam, PEER_FLAG_WEIGHT) || peer->weight[afi][safi] != want->weight_value;
}

/* The setters replay inbound where the value they hold changes (peer_weight_set(), _unset()). */
static bool weight_replays(const struct peer *peer, size_t fam, const struct af_want *want)
{
	afi_t afi = bgp_model_fam(fam)->afi;
	safi_t safi = bgp_model_fam(fam)->safi;

	if (!want->weight)
		return held(peer, fam, PEER_FLAG_WEIGHT);
	return peer->weight[afi][safi] != want->weight_value;
}

/* The name bgpd holds for row i of name_rows[]. */
static const char *name_held(const struct peer *peer, size_t fam, size_t i)
{
	const struct bgp_filter *filter =
		&peer->filter[bgp_model_fam(fam)->afi][bgp_model_fam(fam)->safi];

	switch (name_rows[i].kind) {
	case NAME_ROUTE_MAP:
		return filter->map[name_rows[i].direct].name;
	case NAME_PREFIX_LIST:
		return filter->plist[name_rows[i].direct].name;
	case NAME_ACCESS_LIST:
		return filter->dlist[name_rows[i].direct].name;
	case NAME_AS_PATH_LIST:
		return filter->aslist[name_rows[i].direct].name;
	case NAME_UNSUPPRESS_MAP:
		return filter->usmap.name;
	}
	return NULL;
}

/* The setters redo the routes where the name they hold changes (peer_route_map_set(), _unset()). */
static bool name_differs(const struct peer *peer, size_t fam, const struct af_want *want, size_t i)
{
	const char *name = name_held(peer, fam, i);

	if (!want->names[i] || !name)
		return want->names[i] != name;
	return strcmp(want->names[i], name) != 0;
}

/* An inbound name of fam changes: the setters replay the routes received. */
static bool names_replay(const struct peer *peer, size_t fam, const struct af_want *want)
{
	size_t i;

	for (i = 0; i < NAME_COUNT; i++)
		if (has_leaf(fam, name_rows[i].in) && name_rows[i].direct == FILTER_IN &&
		    name_differs(peer, fam, want, i))
			return true;
	return false;
}

/* The setter of row i of name_rows[], with the name the family wants. */
static enum bgp_cfg_result name_set(struct peer *peer, size_t fam, const struct af_want *want,
				    size_t i, struct bgp_cfg_out *out)
{
	afi_t afi = bgp_model_fam(fam)->afi;
	safi_t safi = bgp_model_fam(fam)->safi;
	const char *name = want->names[i];

	switch (name_rows[i].kind) {
	case NAME_ROUTE_MAP:
		/* the library holds the map */
		return bgp_neighbor_af_route_map_set(peer, afi, safi, name_rows[i].direct, name,
						     route_map_lookup_by_name(name), out);
	case NAME_PREFIX_LIST:
		return bgp_neighbor_af_prefix_list_set(peer, afi, safi, name_rows[i].direct, name,
						       out);
	case NAME_ACCESS_LIST:
		return bgp_neighbor_af_distribute_list_set(peer, afi, safi, name_rows[i].direct,
							   name, out);
	case NAME_AS_PATH_LIST:
		return bgp_neighbor_af_filter_list_set(peer, afi, safi, name_rows[i].direct, name,
						       out);
	case NAME_UNSUPPRESS_MAP:
		return bgp_neighbor_af_unsuppress_map_set(peer, afi, safi, name,
							  route_map_lookup_by_name(name), out);
	}
	return BGP_CFG_OK;
}

/* The removal of row i of name_rows[]. */
static enum bgp_cfg_result name_unset(struct peer *peer, size_t fam, size_t i,
				      struct bgp_cfg_out *out)
{
	afi_t afi = bgp_model_fam(fam)->afi;
	safi_t safi = bgp_model_fam(fam)->safi;

	switch (name_rows[i].kind) {
	case NAME_ROUTE_MAP:
		return bgp_neighbor_af_route_map_unset(peer, afi, safi, name_rows[i].direct, out);
	case NAME_PREFIX_LIST:
		return bgp_neighbor_af_prefix_list_unset(peer, afi, safi, name_rows[i].direct, out);
	case NAME_ACCESS_LIST:
		return bgp_neighbor_af_distribute_list_unset(peer, afi, safi, name_rows[i].direct,
							     out);
	case NAME_AS_PATH_LIST:
		return bgp_neighbor_af_filter_list_unset(peer, afi, safi, name_rows[i].direct, out);
	case NAME_UNSUPPRESS_MAP:
		return bgp_neighbor_af_unsuppress_map_unset(peer, afi, safi, out);
	}
	return BGP_CFG_OK;
}

/* default-originate with its route-map: one call sets both (peer_default_originate_set()). */
static bool originate_differs(const struct peer *peer, size_t fam, const struct af_want *want)
{
	const char *name =
		peer->default_rmap[bgp_model_fam(fam)->afi][bgp_model_fam(fam)->safi].name;

	if (!held(peer, fam, PEER_FLAG_DEFAULT_ORIGINATE))
		return true;
	if (!want->originate_map || !name)
		return want->originate_map != name;
	return strcmp(want->originate_map, name) != 0;
}

/*
 * Conditional advertisement: the advertise-map, the condition map and the
 * sense, set by one call (peer_advertise_map_set()), which starts the
 * scan of the family again.
 */
static bool cond_adv_differs(const struct peer *peer, size_t fam, const struct af_want *want)
{
	const struct bgp_filter *filter =
		&peer->filter[bgp_model_fam(fam)->afi][bgp_model_fam(fam)->safi];

	if (!want->cond_amap || !filter->advmap.aname)
		return want->cond_amap != filter->advmap.aname;
	return strcmp(want->cond_amap, filter->advmap.aname) != 0 || !filter->advmap.cname ||
	       !want->cond_cmap || strcmp(want->cond_cmap, filter->advmap.cname) != 0 ||
	       filter->advmap.condition != want->cond_exist;
}

static bool pmax_out_differs(const struct peer *peer, size_t fam, const struct af_want *want)
{
	if (!want->pmax_out)
		return held(peer, fam, PEER_FLAG_MAX_PREFIX_OUT);
	return !held(peer, fam, PEER_FLAG_MAX_PREFIX_OUT) ||
	       peer->pmax_out[bgp_model_fam(fam)->afi][bgp_model_fam(fam)->safi] != want->pmax_out;
}

/* allow-own-as: the flag, the value and its route-map (one call sets all). */
static bool allowas_differs(const struct peer *peer, size_t fam, const struct af_want *want)
{
	afi_t afi = bgp_model_fam(fam)->afi;
	safi_t safi = bgp_model_fam(fam)->safi;
	bool has = held(peer, fam, PEER_FLAG_ALLOWAS_IN);
	const char *name = peer->allowas_in_rmap[afi][safi].name;

	if (!want->allowas)
		return has;
	if (!has || !want->allowas_map != !name || (name && strcmp(want->allowas_map, name) != 0))
		return true;
	return !own_as_allowance_same(&peer->own_as[afi][safi].allowance, &want->own_as);
}

static bool soo_differs(const struct peer *peer, size_t fam, const struct af_want *want)
{
	const struct ecommunity *has = peer->soo[bgp_model_fam(fam)->afi][bgp_model_fam(fam)->safi];

	if (!want->soo)
		return held(peer, fam, PEER_FLAG_SOO);
	return !held(peer, fam, PEER_FLAG_SOO) || !has || has->size != want->soo->size ||
	       !ecommunity_match(has, want->soo);
}

/* dampening: the configuration bgpd holds against the effective values, in seconds there. */
static bool damp_differs(const struct peer *peer, size_t fam, const struct af_want *want)
{
	const struct bgp_damp_config *bdc =
		peer->damp[bgp_model_fam(fam)->afi][bgp_model_fam(fam)->safi];

	if (!want->damp)
		return bdc != NULL;
	return !bdc || bdc->half_life != (time_t)want->half * 60 ||
	       bdc->reuse_limit != want->reuse || bdc->suppress_value != want->suppress ||
	       bdc->max_suppress_time != (time_t)want->max * 60;
}

static void plan_raise(enum bgp_session_action *action, uint8_t *reason, uint8_t why)
{
	if (*action >= BGP_SESSION_RESET)
		return;
	*action = BGP_SESSION_RESET;
	*reason = why;
}

/* Whether fam writes the addpath send slot: every family with addpath but labeled unicast. */
static bool owns_send_slot(size_t fam)
{
	return has_leaf(fam, IN_ROUTES) && bgp_model_fam(fam)->safi != SAFI_LABELED_UNICAST;
}

/* The prefix limit bgpd holds against the resolved one, its options included. */
static bool pmax_differs(const struct peer *peer, size_t fam, const struct af_want *want)
{
	afi_t afi = bgp_model_fam(fam)->afi;
	safi_t safi = bgp_model_fam(fam)->safi;

	if (!want->pmax)
		return held(peer, fam, PEER_FLAG_MAX_PREFIX);
	return !held(peer, fam, PEER_FLAG_MAX_PREFIX) || peer->pmax[afi][safi] != want->pmax_max ||
	       peer->pmax_threshold[afi][safi] != want->pmax_threshold ||
	       peer->pmax_restart[afi][safi] != want->pmax_restart ||
	       held(peer, fam, PEER_FLAG_MAX_PREFIX_WARNING) != want->pmax_warning ||
	       held(peer, fam, PEER_FLAG_MAX_PREFIX_FORCE) != want->pmax_force;
}

/* The send type of the slot differs: the OPEN carries it, a change resets. */
static bool addpath_type_differs(const struct peer *peer, size_t fam, const struct af_want *want)
{
	return peer->addpath_type[bgp_model_fam(fam)->afi][bgp_model_fam(fam)->safi] !=
	       want->addpath;
}

/* The type or, for best-selected, the count (not in the OPEN: no reset, bgp_addpath.c). */
static bool addpath_differs(const struct peer *peer, size_t fam, const struct af_want *want)
{
	afi_t afi = bgp_model_fam(fam)->afi;
	safi_t safi = bgp_model_fam(fam)->safi;

	return addpath_type_differs(peer, fam, want) ||
	       (want->addpath == BGP_ADDPATH_BEST_SELECTED &&
		peer->addpath_best_selected[afi][safi] != want->addpath_count);
}

/* receive true is the flag disable-addpath-rx unset. */
static bool rx_differs(const struct peer *peer, size_t fam, const struct af_want *want)
{
	return held(peer, fam, PEER_FLAG_DISABLE_ADDPATH_RX) == want->addpath_rx;
}

static bool paths_limit_differs(const struct peer *peer, size_t fam, const struct af_want *want)
{
	if (!want->paths_limit)
		return held(peer, fam, PEER_FLAG_ADDPATH_RX_PATHS_LIMIT);
	return !held(peer, fam, PEER_FLAG_ADDPATH_RX_PATHS_LIMIT) ||
	       peer->addpath_paths_limit[bgp_model_fam(fam)->afi][bgp_model_fam(fam)->safi].send !=
		       want->paths_limit;
}

/*
 * Whether the inbound replay the setters ask for in afi of fam and safi
 * (labeled unicast beside unicast) ends in a reset at the release
 * (bgp_peer_in_replay()): in a family the session negotiated only
 * (bgp_peer_in_negotiated()), since no route of another one can come from
 * the peer; where the peer cannot resend by ROUTE-REFRESH; for a replay
 * (not a REFILL, which asks the peer anew) only where the final keep-pre-policy-routes (soft) stores nothing
 * and the family's routes are not ignored (peer_af_rx_disabled()).
 */
static bool replay_resets(const struct peer *peer, safi_t safi, size_t fam, bool refill, bool soft)
{
	afi_t afi = bgp_model_fam(fam)->afi;

	if (!bgp_peer_in_negotiated(peer, afi, safi) || CHECK_FLAG(peer->cap, PEER_CAP_REFRESH_RCV))
		return false;
	if (refill)
		return true;
	return !soft && !peer_af_rx_disabled(peer, afi, safi);
}

/*
 * The resets of the setters of the session side, into action and reason:
 * - a send type of a slot or receive that changes in a negotiated family:
 *   on an Established session the setters reset it
 *   (bgp_addpath_set_peer_type(), the peer_change_reset of
 *   disable-addpath-rx), the dynamic capability notwithstanding;
 * - a send type, receive or receive-paths-limit that changes while an OPEN
 *   of the neighbor is out (OpenSent, OpenConfirm) or its incoming
 *   connection waits beside a configured one that is not up: the OPEN
 *   carries the old value, peer_open_carried_change() resets it;
 * - receive-paths-limit of a negotiated family on an Established session:
 *   its capability goes out at the release where the dynamic capability is
 *   negotiated; without it the session is reset (the model's, the classic
 *   command leaves the old limit with the peer until the next OPEN), so
 *   that the peer holds what a start on the same tree gives it;
 * - the prefix limit: none; its check at the release may end the session
 *   with the Cease of the limit, which is no action of the hold.
 */
/* The prefix ORF the family's slot holds differs from the tree's. */
static bool orf_differs(const struct peer *peer, size_t fam, const struct af_want *want)
{
	return has_leaf(fam, FAM_UNICAST) &&
	       (held(peer, fam, PEER_FLAG_ORF_PREFIX_SM) !=
			!!CHECK_FLAG(want->orf, PEER_FLAG_ORF_PREFIX_SM) ||
		held(peer, fam, PEER_FLAG_ORF_PREFIX_RM) !=
			!!CHECK_FLAG(want->orf, PEER_FLAG_ORF_PREFIX_RM));
}

static void session_plan(const struct peer *peer, const struct af_want *wants,
			 enum bgp_session_action *action, uint8_t *reason)
{
	enum bgp_fsm_status status = peer->connection->status;
	bool established = peer_established(peer->connection);
	bool opened = status == OpenSent || status == OpenConfirm;
	bool incoming = !established && peer_incoming(peer);
	bool dynamic = established && peer_cap_dynamic_nego(peer);
	bool resets = false, carried = false, type, rx, limit, nego, own, orf;
	size_t fam;

	for (fam = 0; fam < AF_COUNT; fam++) {
		if (!wants[fam].present || !has_leaf(fam, IN_ROUTES))
			continue;
		/*
		 * The prefix ORF is in the OPEN: a session that negotiated the
		 * family takes a change by the dynamic capability where both
		 * sides have it (peer_af_flag_modify()), else in a new session.
		 */
		orf = orf_differs(peer, fam, &wants[fam]);
		type = owns_send_slot(fam) && addpath_type_differs(peer, fam, &wants[fam]);
		rx = rx_differs(peer, fam, &wants[fam]);
		limit = paths_limit_differs(peer, fam, &wants[fam]);
		/*
		 * An Established session keeps what it did not negotiate
		 * (peer_change_action()). The send slot of unicast is labeled
		 * unicast's too (bgp_cfg_safi()); receive and its paths limit
		 * are the wire family's own (peer_af_flag_change()).
		 */
		nego = bgp_peer_in_negotiated(peer, bgp_model_fam(fam)->afi,
					      bgp_model_fam(fam)->safi);
		own = peer->afc_nego[bgp_model_fam(fam)->afi][bgp_model_fam(fam)->safi];
		resets = resets || (nego && type) || (own && (rx || ((limit || orf) && !dynamic)));
		carried = carried || type || rx || limit || orf;
	}
	if ((established && resets) || ((opened || incoming) && carried))
		plan_raise(action, reason, PEER_DOWN_CAPABILITY_CHANGE);
}

/* The setter of the send type of the slot; none is the all-paths removal (type none). */
static enum bgp_cfg_result addpath_call(struct peer *peer, size_t fam, const struct af_want *want)
{
	afi_t afi = bgp_model_fam(fam)->afi;
	safi_t safi = bgp_model_fam(fam)->safi;

	switch (want->addpath) {
	case BGP_ADDPATH_ALL:
		return bgp_neighbor_af_addpath_tx_all_paths_set(peer, afi, safi);
	case BGP_ADDPATH_BEST_PER_AS:
		return bgp_neighbor_af_addpath_tx_bestpath_per_as_set(peer, afi, safi);
	case BGP_ADDPATH_BEST_SELECTED:
		return bgp_neighbor_af_addpath_tx_best_selected_set(peer, afi, safi,
								    want->addpath_count);
	case BGP_ADDPATH_MAX:
	case BGP_ADDPATH_NONE:
		break;
	}
	return bgp_neighbor_af_addpath_tx_all_paths_unset(peer, afi, safi);
}

/*
 * The session action of the changes of both passes, before the first call
 * of pass R (one session action per peer and commit). Each setter acts only on an
 * Established session (peer_change_action(), bgp_peer_in_replay()):
 * - route-reflector-client, route-server-client, accept-own and
 *   site-of-origin reset it (peer_change_reset);
 * - keep-pre-policy-routes turned on asks the peer for its routes (a
 *   REFILL), which a peer without route refresh cannot give: the release
 *   resets it (bgp_session_hold.c, plan_in_raise());
 * - an inbound replay (weight, allow-own-as, an inbound name) that
 *   neither storage (the final keep-pre-policy-routes) nor a
 *   ROUTE-REFRESH can give: likewise;
 * - the others go out again or act on nothing: no action.
 * An inbound replay in a family the session did not negotiate
 * replays nothing (no route of it can come from the peer,
 * bgp_peer_in_replay()): no reset for it; and the resets of the session
 * side (session_plan()).
 */
static void af_plan(struct peer *peer, const struct af_want *wants)
{
	enum bgp_session_action action = BGP_SESSION_NONE;
	uint8_t reason = PEER_DOWN_NONE;
	const struct af_want *want;
	bool soft, in;
	size_t fam, lu;

	session_plan(peer, wants, &action, &reason);
	/* the rest acts on an Established session only */
	for (fam = 0; peer_established(peer->connection) && fam < AF_COUNT; fam++) {
		want = &wants[fam];
		/*
		 * A family the session did not negotiate: its settings act at its
		 * activation, the setters reset and replay nothing for it
		 * (peer_change_action(), bgp_peer_in_replay()).
		 */
		if (!want->present || !bgp_peer_in_negotiated(peer, bgp_model_fam(fam)->afi,
							      bgp_model_fam(fam)->safi))
			continue;
		/* a flag no row of the family owns is not compared */
		if (CHECK_FLAG(want->owned, PEER_FLAG_REFLECTOR_CLIENT) &&
		    held(peer, fam, PEER_FLAG_REFLECTOR_CLIENT) !=
			    !!CHECK_FLAG(want->flags, PEER_FLAG_REFLECTOR_CLIENT))
			plan_raise(&action, &reason, PEER_DOWN_RR_CLIENT_CHANGE);
		if (CHECK_FLAG(want->owned, PEER_FLAG_RSERVER_CLIENT) &&
		    held(peer, fam, PEER_FLAG_RSERVER_CLIENT) !=
			    !!CHECK_FLAG(want->flags, PEER_FLAG_RSERVER_CLIENT))
			plan_raise(&action, &reason, PEER_DOWN_RS_CLIENT_CHANGE);
		if (CHECK_FLAG(want->owned, PEER_FLAG_ACCEPT_OWN) &&
		    held(peer, fam, PEER_FLAG_ACCEPT_OWN) !=
			    !!CHECK_FLAG(want->flags, PEER_FLAG_ACCEPT_OWN))
			plan_raise(&action, &reason, PEER_DOWN_CEASE_CONFIG_CHANGE);
		if (has_leaf(fam, IN_ROUTES) && soo_differs(peer, fam, want))
			plan_raise(&action, &reason, PEER_DOWN_CEASE_CONFIG_CHANGE);
		soft = CHECK_FLAG(want->flags, PEER_FLAG_SOFT_RECONFIG);
		if (soft && !held(peer, fam, PEER_FLAG_SOFT_RECONFIG) &&
		    bgp_adj_in_slot_stores(peer, bgp_model_fam(fam)->afi,
					   bgp_model_fam(fam)->safi) &&
		    replay_resets(peer, bgp_model_fam(fam)->safi, fam, true, false))
			plan_raise(&action, &reason, PEER_DOWN_CEASE_CONFIG_CHANGE);
		in = (has_leaf(fam, IN_TABLES) && weight_replays(peer, fam, want)) ||
		     names_replay(peer, fam, want) ||
		     (has_leaf(fam, IN_LIMITS) && allowas_differs(peer, fam, want));
		if (in && replay_resets(peer, bgp_model_fam(fam)->safi, fam, false, soft))
			plan_raise(&action, &reason, PEER_DOWN_CEASE_CONFIG_CHANGE);
		/* the replay of labeled unicast beside it (lu_replay()), unicast only */
		if (want->lu_source && labeled_of(fam, &lu) && allowas_differs(peer, fam, want) &&
		    replay_resets(peer, SAFI_LABELED_UNICAST, fam, false,
				  CHECK_FLAG(wants[lu].flags, PEER_FLAG_SOFT_RECONFIG)))
			plan_raise(&action, &reason, PEER_DOWN_CEASE_CONFIG_CHANGE);
	}
	if (action != BGP_SESSION_NONE)
		bgp_session_plan(peer, action, reason, NULL);
}

/* What a setter answered for a leaf of a family of a neighbor, into the log. */
static void applied(const char *address, size_t fam, const char *path, enum bgp_cfg_result ret,
		    struct bgp_cfg_out *out)
{
	char text[256];

	bgp_model_out_line(out, text, sizeof(text));
	if (ret != BGP_CFG_OK)
		zlog_err("BGP model: neighbor %s: address-family/%s/%s was not applied (%s)",
			 address, bgp_model_fam(fam)->name, path, text);
}

/* One flag of a plain row or of the next-hop owner, set or removed. */
static void flag_call(struct peer *peer, const char *address, size_t fam, const char *path,
		      uint64_t flag, bool set)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	afi_t afi = bgp_model_fam(fam)->afi;
	safi_t safi = bgp_model_fam(fam)->safi;

	applied(address, fam, path,
		set ? bgp_neighbor_af_flag_set(peer, afi, safi, flag, &out)
		    : bgp_neighbor_af_flag_unset(peer, afi, safi, flag, &out),
		&out);
}

/* A setter of bgpd.c without output, for the log as the others. */
static void value_call(const char *address, size_t fam, const char *path, enum bgp_cfg_result ret)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;

	applied(address, fam, path, ret, &out);
}

/*
 * allow-own-as of the unicast slot changed while labeled unicast gives it:
 * the setter replayed unicast, the routes that the change decides came by
 * labeled unicast (bgp_peer_in_replay(), recorded while held).
 */
static void lu_replay(struct peer *peer, size_t fam, const struct af_want *want)
{
	if (want->lu_source)
		peer_on_policy_change(peer, bgp_model_fam(fam)->afi, SAFI_LABELED_UNICAST, 0);
}

/*
 * Pass R of the session side of one family: the prefix limit that goes, the
 * send type that goes (the all-paths removal: type none), receive
 * that comes back, the receive-paths-limit that goes. A send type that
 * goes is out before the instance rows of the commit, so that
 * deterministic MED can go there with its last user.
 */
static void session_release(struct peer *peer, const char *address, size_t fam,
			    const struct af_want *want)
{
	afi_t afi = bgp_model_fam(fam)->afi;
	safi_t safi = bgp_model_fam(fam)->safi;

	if (has_leaf(fam, IN_LIMITS) && !want->pmax && held(peer, fam, PEER_FLAG_MAX_PREFIX))
		value_call(address, fam, "prefix-limit",
			   bgp_neighbor_af_maximum_prefix_unset(peer, afi, safi));
	if (!has_leaf(fam, IN_ROUTES))
		return;
	if (owns_send_slot(fam) && want->addpath == BGP_ADDPATH_NONE &&
	    peer->addpath_type[afi][safi] != BGP_ADDPATH_NONE)
		value_call(address, fam, AP_SEND,
			   bgp_neighbor_af_addpath_tx_all_paths_unset(peer, afi, safi));
	if (want->addpath_rx && held(peer, fam, PEER_FLAG_DISABLE_ADDPATH_RX))
		flag_call(peer, address, fam, AP_RX, PEER_FLAG_DISABLE_ADDPATH_RX, false);
	if (!want->paths_limit && held(peer, fam, PEER_FLAG_ADDPATH_RX_PATHS_LIMIT)) {
		struct bgp_cfg_out out = BGP_CFG_OUT_INIT;

		applied(address, fam, AP_LIMIT,
			bgp_neighbor_af_paths_limit_unset(peer, afi, safi, &out), &out);
	}
}

/*
 * Pass I of the session side of one family: the prefix limit that comes or
 * changes (its check waits for the release, bgp_peer_pmax_check()), the
 * send type and count of the slot (best-per-neighbor-as after the instance
 * rows turned deterministic MED on), receive turned off, the
 * receive-paths-limit that comes or changes.
 */
/*
 * The prefix ORF of a family: both flags to the tree's value, then one
 * dynamic capability message with what is left, as the OPEN would carry
 * it (bgp_capability_send() sends only where both sides have the dynamic
 * capability).
 */
static void orf_apply(struct peer *peer, const char *address, size_t fam,
		      const struct af_want *want)
{
	static const struct {
		const char *path;
		uint64_t flag;
	} rows[] = { { ORF_SEND, PEER_FLAG_ORF_PREFIX_SM },
		     { ORF_RECEIVE, PEER_FLAG_ORF_PREFIX_RM } };
	afi_t afi = bgp_model_fam(fam)->afi;
	safi_t safi = bgp_model_fam(fam)->safi;
	bool wanted;
	size_t i;

	for (i = 0; i < array_size(rows); i++) {
		wanted = CHECK_FLAG(want->orf, rows[i].flag);
		if (held(peer, fam, rows[i].flag) != wanted)
			flag_call(peer, address, fam, rows[i].path, rows[i].flag, wanted);
	}
	bgp_neighbor_capability_send(peer, afi, safi, CAPABILITY_CODE_ORF,
				     want->orf ? CAPABILITY_ACTION_SET : CAPABILITY_ACTION_UNSET);
}

static void session_apply(struct peer *peer, const char *address, size_t fam,
			  const struct af_want *want)
{
	afi_t afi = bgp_model_fam(fam)->afi;
	safi_t safi = bgp_model_fam(fam)->safi;

	if (has_leaf(fam, IN_LIMITS) && want->pmax && pmax_differs(peer, fam, want))
		value_call(address, fam, "prefix-limit",
			   bgp_neighbor_af_maximum_prefix_set(peer, afi, safi, want->pmax_max,
							      want->pmax_threshold,
							      want->pmax_warning,
							      want->pmax_restart,
							      want->pmax_force));
	if (!has_leaf(fam, IN_ROUTES))
		return;
	if (owns_send_slot(fam) && want->addpath != BGP_ADDPATH_NONE &&
	    addpath_differs(peer, fam, want))
		value_call(address, fam, AP_SEND, addpath_call(peer, fam, want));
	if (!want->addpath_rx && !held(peer, fam, PEER_FLAG_DISABLE_ADDPATH_RX))
		flag_call(peer, address, fam, AP_RX, PEER_FLAG_DISABLE_ADDPATH_RX, true);
	if (want->paths_limit && paths_limit_differs(peer, fam, want)) {
		struct bgp_cfg_out out = BGP_CFG_OUT_INIT;

		applied(address, fam, AP_LIMIT,
			bgp_neighbor_af_paths_limit_set(peer, afi, safi, want->paths_limit, &out),
			&out);
	}
	if (orf_differs(peer, fam, want))
		orf_apply(peer, address, fam, want);
}

/* Pass R of one family: what goes, under the sort the neighbor has. */
static void family_release(struct peer *peer, const char *address, size_t fam,
			   const struct af_want *want)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	afi_t afi = bgp_model_fam(fam)->afi;
	safi_t safi = bgp_model_fam(fam)->safi;
	size_t i;

	/* the next hop in its order, next-hop-unchanged last */
	for (i = 0; i < array_size(next_hop_rows); i++)
		if (CHECK_FLAG(want->owned, next_hop_rows[i].flag) &&
		    held(peer, fam, next_hop_rows[i].flag) &&
		    !CHECK_FLAG(want->flags, next_hop_rows[i].flag))
			flag_call(peer, address, fam, next_hop_rows[i].path, next_hop_rows[i].flag,
				  false);
	for (i = 0; i < array_size(af_flag_rows); i++)
		if (has_leaf(fam, af_flag_rows[i].in) && held(peer, fam, af_flag_rows[i].flag) &&
		    !CHECK_FLAG(want->flags, af_flag_rows[i].flag))
			flag_call(peer, address, fam, af_flag_rows[i].path, af_flag_rows[i].flag,
				  false);
	if (has_leaf(fam, IN_TABLES)) {
		for (i = 0; i < array_size(private_as_rows); i++)
			if (held(peer, fam, private_as_rows[i].flag) &&
			    want->private_as != private_as_rows[i].flag)
				flag_call(peer, address, fam, PRIVATE_AS, private_as_rows[i].flag,
					  false);
		if (!want->weight && held(peer, fam, PEER_FLAG_WEIGHT))
			value_call(address, fam, WEIGHT,
				   bgp_neighbor_af_weight_unset(peer, afi, safi));
		if (!want->cond_amap && cond_adv_differs(peer, fam, want))
			applied(address, fam, COND_AMAP,
				bgp_neighbor_af_advertise_map_unset(peer, afi, safi, &out), &out);
	}
	/* unreachability has advertised-prefix-limit too */
	if (has_leaf(fam, IN_OUT_MAX) && !want->pmax_out &&
	    held(peer, fam, PEER_FLAG_MAX_PREFIX_OUT))
		value_call(address, fam, PMAX_OUT,
			   bgp_neighbor_af_maximum_prefix_out_unset(peer, afi, safi));
	if (has_leaf(fam, FAM_UNICAST)) {
		if (!want->originate && held(peer, fam, PEER_FLAG_DEFAULT_ORIGINATE))
			value_call(address, fam, ORIGINATE,
				   bgp_neighbor_af_default_originate_unset(peer, afi, safi));
		if (!want->damp && peer->damp[afi][safi])
			value_call(address, fam, DAMP_ON,
				   bgp_neighbor_af_damp_unset(peer, afi, safi));
	}
	/* in pass R: bgpd refuses a prefix-list beside an access-list */
	for (i = 0; i < NAME_COUNT; i++)
		if (has_leaf(fam, name_rows[i].in) && !want->names[i] &&
		    name_differs(peer, fam, want, i))
			applied(address, fam, name_rows[i].path, name_unset(peer, fam, i, &out),
				&out);
	/* unreachability has allow-own-as too */
	if (has_leaf(fam, IN_LIMITS) && !want->allowas && held(peer, fam, PEER_FLAG_ALLOWAS_IN)) {
		value_call(address, fam, ALLOW_OWN,
			   bgp_neighbor_af_allowas_in_unset(peer, afi, safi));
		lu_replay(peer, fam, want);
	}
	if (has_leaf(fam, IN_ROUTES) && !want->soo && held(peer, fam, PEER_FLAG_SOO))
		value_call(address, fam, "site-of-origin",
			   bgp_neighbor_af_soo_unset(peer, afi, safi));
	session_release(peer, address, fam, want);
}

/* Pass I of one family: what comes or changes, under the final sort. */
static void family_apply(struct peer *peer, const char *address, size_t fam,
			 const struct af_want *want)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	afi_t afi = bgp_model_fam(fam)->afi;
	safi_t safi = bgp_model_fam(fam)->safi;
	uint64_t flag;
	bool wanted;
	size_t i;

	/*
	 * The next hop: route-server-client, self and force that come, then
	 * next-hop-unchanged to its value either way (the calls before may
	 * have moved it).
	 */
	for (i = 0; i < array_size(next_hop_rows); i++) {
		flag = next_hop_rows[i].flag;
		if (!CHECK_FLAG(want->owned, flag))
			continue;
		wanted = CHECK_FLAG(want->flags, flag);
		if (flag == PEER_FLAG_NEXTHOP_UNCHANGED ? held(peer, fam, flag) != wanted
							: wanted && !held(peer, fam, flag))
			flag_call(peer, address, fam, next_hop_rows[i].path, flag, wanted);
	}
	for (i = 0; i < array_size(af_flag_rows); i++)
		if (has_leaf(fam, af_flag_rows[i].in) && !held(peer, fam, af_flag_rows[i].flag) &&
		    CHECK_FLAG(want->flags, af_flag_rows[i].flag))
			flag_call(peer, address, fam, af_flag_rows[i].path, af_flag_rows[i].flag,
				  true);
	if (has_leaf(fam, IN_TABLES)) {
		if (want->private_as && !held(peer, fam, want->private_as))
			flag_call(peer, address, fam, PRIVATE_AS, want->private_as, true);
		if (want->weight && weight_differs(peer, fam, want))
			value_call(address, fam, WEIGHT,
				   bgp_neighbor_af_weight_set(peer, afi, safi, want->weight_value));
		/* outbound: the update group advertises again, no session action */
		if (want->cond_amap && cond_adv_differs(peer, fam, want))
			applied(address, fam, COND_AMAP,
				bgp_neighbor_af_advertise_map_set(peer, afi, safi, want->cond_amap,
								  route_map_lookup_by_name(
									  want->cond_amap),
								  want->cond_cmap,
								  route_map_lookup_by_name(
									  want->cond_cmap),
								  want->cond_exist, &out),
				&out);
	}
	/* unreachability has advertised-prefix-limit too */
	if (has_leaf(fam, IN_OUT_MAX) && want->pmax_out && pmax_out_differs(peer, fam, want))
		value_call(address, fam, PMAX_OUT,
			   bgp_neighbor_af_maximum_prefix_out_set(peer, afi, safi, want->pmax_out));
	if (has_leaf(fam, FAM_UNICAST)) {
		/*
		 * with its route-map or none (the call removes a map it is not
		 * given); the update group advertises again, no session action
		 */
		if (want->originate && originate_differs(peer, fam, want))
			value_call(address, fam, ORIGINATE,
				   bgp_neighbor_af_default_originate_set(
					   peer, afi, safi, want->originate_map,
					   want->originate_map
						   ? route_map_lookup_by_name(want->originate_map)
						   : NULL));
		/* a change of the values replaces the configuration (bgp_peer_damp_enable()) */
		if (want->damp && damp_differs(peer, fam, want))
			value_call(address, fam, DAMP_ON,
				   bgp_neighbor_af_damp_set(peer, afi, safi, want->half,
							    want->reuse, want->suppress,
							    want->max));
	}
	for (i = 0; i < NAME_COUNT; i++)
		if (has_leaf(fam, name_rows[i].in) && want->names[i] &&
		    name_differs(peer, fam, want, i))
			applied(address, fam, name_rows[i].path,
				name_set(peer, fam, want, i, &out), &out);
	/* unreachability has allow-own-as too */
	if (has_leaf(fam, IN_LIMITS) && want->allowas && allowas_differs(peer, fam, want)) {
		value_call(address, fam, ALLOW_OWN,
			   bgp_neighbor_af_allowas_in_set(peer, afi, safi, &want->own_as,
							  want->allowas_map));
		lu_replay(peer, fam, want);
	}
	/* a new value: the setter resets an Established session (planned) */
	if (has_leaf(fam, IN_ROUTES) && want->soo && soo_differs(peer, fam, want))
		value_call(address, fam, "site-of-origin",
			   bgp_neighbor_af_soo_set(peer, afi, safi, want->soo));
	session_apply(peer, address, fam, want);
}

void bgp_model_neighbor_af_release(struct peer *peer, const struct bgp_model_layers *layers,
				   const char *address)
{
	struct af_want wants[AF_COUNT];
	size_t fam;

	wants_resolve(layers, wants);
	af_plan(peer, wants);
	for (fam = 0; fam < AF_COUNT; fam++)
		if (wants[fam].present)
			family_release(peer, address, fam, &wants[fam]);
	wants_free(wants);
}

void bgp_model_neighbor_af_apply(struct peer *peer, const struct bgp_model_layers *layers,
				 const char *address)
{
	struct af_want wants[AF_COUNT];
	size_t fam;

	wants_resolve(layers, wants);
	/*
	 * Pass R planned and removed for a peer it saw: the removals find
	 * nothing left. A peer made by this apply has no session (no plan) and
	 * the flags peer_new() gives (send-community, next-hop-unchanged of
	 * l2vpn-evpn): the tree may remove them.
	 */
	for (fam = 0; fam < AF_COUNT; fam++) {
		if (!wants[fam].present)
			continue;
		family_release(peer, address, fam, &wants[fam]);
		family_apply(peer, address, fam, &wants[fam]);
	}
	wants_free(wants);
}
