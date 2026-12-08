// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The apply of the ranges of dynamic neighbors in a model bgpd, on trees
 * of the real schema committed through bgpd's finish of /frr-bgp:bgp as
 * the backend runs it (the running tree is the old one during the apply,
 * the committed one after it):
 * - the ranges and the limit of the tree in the instance's table
 *   (bgpd/bgp_listen_range.h): a range added, removed, moved to another
 *   group, the password of its group, the container removed, the
 *   instance ended; a cold start ends equal to a live change;
 * - the dynamic neighbor a connection from a range makes
 *   (peer_lookup_dynamic_neighbor(), as bgp_accept() asks): its settings
 *   resolved from the range's group over neighbor-defaults, its
 *   membership, the limit, a disabled group, a view;
 * - what a commit does to the dynamic neighbors bgpd runs: a range
 *   removed, narrowed, moved or widened, a setting of the group or of
 *   neighbor-defaults, the group disabled, the limit lowered, a
 *   configured neighbor at their address (also of a view), the group's
 *   remote-as and password; a range re-pointed to another group, as a
 *   configured neighbor that moves;
 * - a changed remote-as against a live session, of a dynamic neighbor's
 *   group and of a configured neighbor: the session stays where it would
 *   still be accepted with the same kind and the same OPEN of ours
 *   (peer_remote_as_keeps_session()), else it ends; the mode stored equals
 *   a cold start's.
 *
 * The fixture: no listener (BGP_OPT_NO_LISTEN), no zebra. The default
 * instance is made and ended by the trees. A session is stood in for by
 * the state Established and what its OPEN taught (session_up()). The
 * stand-ins of bgp_notify_send() and bgp_notify_send_with_data(),
 * bgp_packet.c, count the NOTIFICATIONs per peer and send nothing.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "debug.h"
#include "frr_pthread.h"
#include "frrevent.h"
#include "lib_vty.h"
#include "linklist.h"
#include "northbound.h"
#include "policy_hold.h"
#include "printfrr.h"
#include "privs.h"
#include "sockunion.h"
#include "vrf.h"
#include "vty.h"
#include "yang.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_fsm.h"
#include "bgpd/bgp_listen_range.h"
#include "bgpd/bgp_model.h"
#include "bgpd/bgp_model_evpn.h"
#include "bgpd/bgp_network.h"
#include "bgpd/bgp_session_hold.h"
#include "bgpd/bgp_membership.h"

struct zebra_privs_t bgpd_privs = {};
struct event_loop *master;

static const struct frr_yang_module_info *const modules[] = {
	&frr_bgp_cli_info,
	&frr_bgp_policy_cli_info,
};

static int failed;

/* The NOTIFICATIONs sent, by the peer of their connection. */
#define TOLD_MAX 16
static struct {
	const struct peer *peer;
	unsigned int count;
} told_list[TOLD_MAX];

extern void __wrap_bgp_notify_send(struct peer_connection *connection, uint8_t code,
				   uint8_t sub_code);
extern void __wrap_bgp_notify_send_with_data(struct peer_connection *connection, uint8_t code,
					     uint8_t sub_code, uint8_t *data, size_t datalen);

static void told_note(const struct peer *peer)
{
	size_t i;

	for (i = 0; i < TOLD_MAX; i++) {
		if (told_list[i].peer == peer || !told_list[i].peer) {
			told_list[i].peer = peer;
			told_list[i].count++;
			return;
		}
	}
}

void __wrap_bgp_notify_send(struct peer_connection *connection, uint8_t code, uint8_t sub_code)
{
	told_note(connection->peer);
}

void __wrap_bgp_notify_send_with_data(struct peer_connection *connection, uint8_t code,
				      uint8_t sub_code, uint8_t *data, size_t datalen)
{
	told_note(connection->peer);
}

/* The NOTIFICATIONs sent to peer since told_clear(). */
static unsigned int told(const struct peer *peer)
{
	size_t i;

	for (i = 0; i < TOLD_MAX && told_list[i].peer; i++)
		if (told_list[i].peer == peer)
			return told_list[i].count;
	return 0;
}

static void told_clear(void)
{
	memset(told_list, 0, sizeof(told_list));
}

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* The BGP of l3vpn default with AS 65001 and body. */
#define BGP(body)                                                                                 \
	"{\"frr-services:services\":{\"l3vpn\":[{\"name\":\"default\",\"frr-bgp:bgp\":{"          \
	"\"autonomous-system\":65001" body "}}]}}"
/* The groups, each entry after a comma. */
#define GROUPS(entries) ",\"group\":[" entries "]"
/* A group name with remote-as and leaves (each after a comma). */
#define GROUP(name, remote, leaves) "{\"name\":\"" name "\",\"remote-as\":" remote leaves "}"
/* dynamic-neighbors with body. */
#define DYNAMIC(body)	     ",\"dynamic-neighbors\":{" body "}"
#define RANGES(entries)	     "\"range\":[" entries "]"
#define RANGE(prefix, group) "{\"prefix\":\"" prefix "\",\"group\":\"" group "\"}"

/* The tree of json with implicit defaults, NULL where libyang refuses it. */
static struct lyd_node *parsed(const char *json)
{
	struct lyd_node *dnode = NULL;

	if (lyd_parse_data_mem(ly_native_ctx, json, LYD_JSON, LYD_PARSE_STRICT,
			       LYD_VALIDATE_NO_STATE, &dnode)) {
		printf("cannot parse %s: %s\n", json, ly_last_errmsg());
		lyd_free_all(dnode);
		return NULL;
	}
	return dnode;
}

/*
 * Commit json (NULL: the empty tree) as the backend does: bgpd's rules on
 * the candidate, then inside the policy hold the finish with the running
 * tree as the old one and the applied step that ends bgpd's commit, then
 * the committed tree replaces the running one. false where the rules
 * refuse it (nothing applied) or it does not parse.
 */
static bool committed(const char *json)
{
	struct lyd_node *new = json ? parsed(json) : NULL;
	struct nb_cb_apply_finish_args args = {};
	struct nb_transaction_applied_args applied = {};
	struct nb_config *candidate;
	char errmsg[1024] = "";

	if (json && !new)
		return false;
	candidate = nb_config_new(new);
	if (frr_bgp_info.validate_candidate(candidate, NULL, errmsg, sizeof(errmsg)) != NB_OK) {
		printf("refused: %s\n", errmsg);
		nb_config_free(candidate);
		return false;
	}
	args.tree = candidate->dnode;
	args.dnode = candidate->dnode ? candidate->dnode : running_config->dnode;
	args.deleted = !candidate->dnode;
	args.errmsg = errmsg;
	args.errmsg_len = sizeof(errmsg);
	applied.old_tree = running_config->dnode;
	applied.new_tree = candidate->dnode;
	policy_hold_begin();
	if (args.dnode)
		frr_bgp_info.nodes[0].cbs.apply_finish(&args);
	bgp_model_transaction_applied(&applied);
	policy_hold_end(NULL, running_config->dnode);
	nb_config_replace(running_config, candidate, false);
	return true;
}

/* The table of bgp as text: "PREFIX GROUP PASSWORD;" per entry, in its order. */
static const char *table_of(const struct bgp *bgp)
{
	static char buf[1024];
	const struct bgp_listen_range *range;
	struct listnode *node;
	size_t len = 0;

	buf[0] = '\0';
	if (!bgp)
		return "(no instance)";
	for (BGP_LISTEN_RANGES(bgp, node, range))
		len += snprintfrr(buf + len, sizeof(buf) - len, "%pFX %s %s;", &range->prefix,
				  range->group, range->password ? range->password : "-");
	return buf;
}

/* Due: the table of the default instance is want. */
static void table_due(const char *name, const char *want)
{
	const char *got = table_of(bgp_get_default());
	bool ok = !strcmp(got, want);

	if (!ok)
		printf("table '%s' where '%s' was due\n", got, want);
	check(name, ok);
}

#define GROUP_G GROUP("G", "\"external\"", "")
#define GROUP_H GROUP("H", "\"internal\"", "")

static void ranges_cases(void)
{
	struct bgp *bgp;

	check("ranges: a tree with a range is taken",
	      committed(BGP(GROUPS(GROUP_G "," GROUP_H)
				    DYNAMIC(RANGES(RANGE("192.0.2.0/24", "G"))))));
	table_due("ranges: the range is in the instance's table", "192.0.2.0/24 G -;");
	bgp = bgp_get_default();
	check("ranges: the limit is the default", bgp && bgp->dynamic_neighbors_limit == 100);

	committed(BGP(GROUPS(GROUP_G "," GROUP_H) DYNAMIC("\"maximum\":7," RANGES(
		RANGE("192.0.2.0/24", "G") "," RANGE("2001:db8::/32",
						     "H") "," RANGE("198.51.100.0/24", "G")))));
	table_due("ranges: two more ranges, in the order of the table",
		  "192.0.2.0/24 G -;198.51.100.0/24 G -;2001:db8::/32 H -;");
	bgp = bgp_get_default();
	check("ranges: the limit is the tree's", bgp && bgp->dynamic_neighbors_limit == 7);

	committed(BGP(GROUPS(GROUP_G "," GROUP_H) DYNAMIC("\"maximum\":7," RANGES(
		RANGE("192.0.2.0/24", "H") "," RANGE("2001:db8::/32", "H")))));
	table_due("ranges: a range removed and one moved to another group",
		  "192.0.2.0/24 H -;2001:db8::/32 H -;");

	committed(
		BGP(GROUPS(GROUP_G "," GROUP("H", "\"internal\"", ",\"tcp-md5-password\":\"one\""))
			    DYNAMIC("\"maximum\":7," RANGES(
				    RANGE("192.0.2.0/24", "H") "," RANGE("2001:db8::/32", "H")))));
	table_due("ranges: the password of the group is the ranges'",
		  "192.0.2.0/24 H one;2001:db8::/32 H one;");

	committed(
		BGP(GROUPS(GROUP_G "," GROUP("H", "\"internal\"", ",\"tcp-md5-password\":\"two\""))
			    DYNAMIC("\"maximum\":7," RANGES(
				    RANGE("192.0.2.0/24", "H") "," RANGE("2001:db8::/32", "H")))));
	table_due("ranges: a changed password of the group",
		  "192.0.2.0/24 H two;2001:db8::/32 H two;");

	committed(BGP(GROUPS(GROUP_G "," GROUP_H) DYNAMIC("\"maximum\":7," RANGES(
		RANGE("192.0.2.0/24", "H") "," RANGE("2001:db8::/32", "H")))));
	table_due("ranges: the password of the group removed",
		  "192.0.2.0/24 H -;2001:db8::/32 H -;");

	committed(BGP(GROUPS(GROUP_G "," GROUP_H)));
	table_due("ranges: the container removed", "");
	bgp = bgp_get_default();
	check("ranges: the limit is the default again", bgp && bgp->dynamic_neighbors_limit == 100);
}

/* The same tree reached from the empty one and from another: the same table and limit. */
#define COLD                                                                                      \
	BGP(GROUPS(GROUP_G "," GROUP("H", "\"internal\"", ",\"tcp-md5-password\":\"pw\""))        \
		    DYNAMIC("\"maximum\":3," RANGES(                                              \
			    RANGE("10.0.0.0/8", "H") "," RANGE("2001:db8:1::/48", "G"))))

static void cold_start_cases(void)
{
	char live[1024];
	struct bgp *bgp;
	int limit;

	committed(BGP(GROUPS(GROUP_G "," GROUP_H) DYNAMIC("\"maximum\":9," RANGES(
		RANGE("10.0.0.0/8", "G") "," RANGE("192.0.2.0/24", "H")))));
	committed(COLD);
	bgp = bgp_get_default();
	strlcpy(live, table_of(bgp), sizeof(live));
	limit = bgp ? bgp->dynamic_neighbors_limit : 0;

	committed(NULL);
	check("cold start: the instance ends with the tree", bgp_get_default() == NULL);
	committed(COLD);
	bgp = bgp_get_default();
	table_due("cold start: the table equals the live change's", live);
	check("cold start: the limit equals the live change's",
	      bgp && bgp->dynamic_neighbors_limit == limit && limit == 3);
	committed(NULL);
}

/* The dynamic neighbor bgp makes for a connection from address, as bgp_accept() asks. */
static struct peer *accepted(struct bgp *bgp, const char *address)
{
	union sockunion su;

	assert(str2sockunion(address, &su) == 0);
	return bgp ? peer_lookup_dynamic_neighbor(bgp, &su) : NULL;
}

/* The group G with a description, neighbor-defaults with timers, and a range of G. */
#define MADE(group_leaves, maximum)                                                               \
	BGP(",\"neighbor-defaults\":{\"timers\":{\"holdtime\":30,\"keepalive\":10}}" GROUPS(      \
		GROUP("G", "65002", ",\"description\":\"dyn\"" group_leaves))                     \
		    DYNAMIC(maximum RANGES(                                                       \
			    RANGE("192.0.2.0/24", "G") "," RANGE("2001:db8::/32", "G"))))

static void make_cases(void)
{
	struct peer *peer, *peer6, *other;
	struct bgp *bgp;

	check("make: a tree with a range is taken", committed(MADE("", "")));
	bgp = bgp_get_default();
	peer = accepted(bgp, "192.0.2.5");
	check("make: a connection from the range makes a peer", peer != NULL);
	if (!peer) {
		committed(NULL);
		return;
	}
	check("make: the peer is a dynamic neighbor",
	      peer_dynamic_neighbor(peer) && peer_is_config_node(peer));
	check("make: the peer is a member of the range's group",
	      peer->membership && !strcmp(peer->membership->name, "G") && !peer->group);
	check("make: the peer has the group's remote-as",
	      peer->as_type == AS_SPECIFIED && peer->as == 65002);
	check("make: the peer has the group's description",
	      peer->desc && !strcmp(peer->desc, "dyn"));
	check("make: the peer has the timers of neighbor-defaults",
	      peer_cfg_holdtime(peer) == 30 && peer_cfg_keepalive(peer) == 10);
	check("make: the peer has the family the group resolves",
	      peer->afc[AFI_IP][SAFI_UNICAST] && !peer->afc[AFI_IP6][SAFI_UNICAST]);
	check("make: the peer has no session action pending",
	      peer->connection->status == Idle && !bgp_session_held());
	check("make: the peer is counted", bgp->dynamic_neighbors_count == 1);

	peer6 = accepted(bgp, "2001:db8::5");
	check("make: an IPv6 connection from the range makes a peer",
	      peer6 && peer_dynamic_neighbor(peer6) && bgp->dynamic_neighbors_count == 2);
	check("make: no peer from outside the ranges", accepted(bgp, "198.51.100.5") == NULL);
	if (peer6)
		peer_delete(peer6);
	peer_delete(peer);
	check("make: the deleted peers give their places back", bgp->dynamic_neighbors_count == 0);

	committed(MADE("", "\"maximum\":1,"));
	bgp = bgp_get_default();
	peer = accepted(bgp, "192.0.2.5");
	other = accepted(bgp, "192.0.2.6");
	check("make: at the limit no peer is made",
	      peer && !other && bgp->dynamic_neighbors_count == 1);
	if (peer)
		peer_delete(peer);

	committed(MADE(",\"admin-state\":\"disable\"", ""));
	bgp = bgp_get_default();
	check("make: a disabled group makes no peer",
	      accepted(bgp, "192.0.2.5") == NULL && bgp->dynamic_neighbors_count == 0);
	committed(NULL);
}

/* A range of a view: its peer is made in the view, from the view's tree. */
static void view_make_cases(void)
{
	struct listnode *node;
	struct bgp *bgp, *view = NULL;
	struct peer *peer;

	check("make: a view with a range is taken",
	      committed(
		      "{\"frr-bgp:bgp\":{\"view\":[{\"name\":\"v1\",\"autonomous-system\":65010" GROUPS(
			      GROUP("G", "\"internal\"", ""))
			      DYNAMIC(RANGES(RANGE("192.0.2.0/24", "G"))) "}]}}"));
	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp))
		if (bgp->inst_type == BGP_INSTANCE_TYPE_VIEW)
			view = bgp;
	peer = accepted(view, "192.0.2.5");
	check("make: the view makes the peer of its range",
	      peer && peer->bgp == view && peer_dynamic_neighbor(peer) &&
		      peer->as_type == AS_INTERNAL && peer_sort(peer) == BGP_PEER_IBGP);
	if (peer)
		peer_delete(peer);
	committed(NULL);
}

/* The peer bgpd runs at address in bgp, NULL where none. */
static struct peer *peer_at(struct bgp *bgp, const char *address)
{
	union sockunion su;

	assert(str2sockunion(address, &su) == 0);
	return bgp ? peer_lookup(bgp, &su) : NULL;
}

/* The tree of the live cases: G and H in l3vpn default, ranges and other parts. */
#define LIVE(g_leaves, more, ranges)                                                              \
	BGP(GROUPS(GROUP("G", "65002", g_leaves) "," GROUP_H) more DYNAMIC(ranges))
#define LIVE_G LIVE("", "", RANGES(RANGE("192.0.2.0/24", "G")))

/*
 * One live case: commit LIVE_G, accept from 192.0.2.5 and 192.0.2.200,
 * commit json, then *kept the peers that stay (NULL where gone) and the
 * instance in *bgp.
 */
static void live(const char *json, struct bgp **bgp, struct peer **low, struct peer **high,
		 struct peer **low_was)
{
	committed(LIVE_G);
	*bgp = bgp_get_default();
	*low_was = accepted(*bgp, "192.0.2.5");
	(void)accepted(*bgp, "192.0.2.200");
	committed(json);
	*bgp = bgp_get_default();
	*low = peer_at(*bgp, "192.0.2.5");
	*high = peer_at(*bgp, "192.0.2.200");
}

/* The end of a live case: every peer gone with the instance. */
static void live_end(void)
{
	committed(NULL);
}

static void live_cases(void)
{
	struct peer *low, *high, *was;
	struct bgp *bgp;

	live(LIVE("", "", ""), &bgp, &low, &high, &was);
	check("live: a range removed removes its dynamic neighbors",
	      was && !low && !high && bgp->dynamic_neighbors_count == 0);
	live_end();

	live(LIVE("", "", RANGES(RANGE("192.0.2.128/25", "G"))), &bgp, &low, &high, &was);
	check("live: a range narrowed removes the neighbors it no longer covers",
	      was && !low && high && peer_dynamic_neighbor(high) &&
		      bgp->dynamic_neighbors_count == 1);
	live_end();

	live(LIVE("", "", RANGES(RANGE("192.0.2.0/24", "H"))), &bgp, &low, &high, &was);
	check("live: a range moved to a group of another remote-as removes its neighbors without a "
	      "session",
	      was && !low && !high);
	live_end();

	live(LIVE("", "", RANGES(RANGE("192.0.0.0/16", "G"))), &bgp, &low, &high, &was);
	check("live: a wider range of the same group keeps the neighbors",
	      was && low == was && high && bgp->dynamic_neighbors_count == 2);
	live_end();

	live(LIVE(",\"description\":\"new\"",
		  ",\"neighbor-defaults\":{\"timers\":{\"holdtime\":60}}",
		  RANGES(RANGE("192.0.2.0/24", "G"))),
	     &bgp, &low, &high, &was);
	check("live: a setting of the group and of neighbor-defaults reaches the neighbors",
	      was && low == was && low->desc && !strcmp(low->desc, "new") &&
		      peer_cfg_holdtime(low) == 60 && high && high->desc &&
		      !strcmp(high->desc, "new"));
	live_end();

	live(LIVE(",\"admin-state\":\"disable\"", "", RANGES(RANGE("192.0.2.0/24", "G"))), &bgp,
	     &low, &high, &was);
	check("live: a disabled group shuts its neighbors down",
	      was && low == was && CHECK_FLAG(low->flags, PEER_FLAG_SHUTDOWN));
	live_end();

	live(LIVE("", "", "\"maximum\":1," RANGES(RANGE("192.0.2.0/24", "G"))), &bgp, &low, &high,
	     &was);
	check("live: a limit lowered below the count keeps the neighbors",
	      was && low == was && high && bgp->dynamic_neighbors_count == 2 &&
		      !accepted(bgp, "192.0.2.7"));
	live_end();

	live(LIVE("", ",\"neighbor\":[{\"address\":\"192.0.2.5\",\"remote-as\":65005}]",
		  RANGES(RANGE("192.0.2.0/24", "G"))),
	     &bgp, &low, &high, &was);
	check("live: a configured neighbor at a dynamic neighbor's address takes it",
	      was && low && !peer_dynamic_neighbor(low) && low->as == 65005 && high &&
		      bgp->dynamic_neighbors_count == 1);
	live_end();

	committed(LIVE_G);
	bgp = bgp_get_default();
	was = accepted(bgp, "192.0.2.5");
	committed(LIVE("", "", RANGES(RANGE("192.0.2.0/24", "G"))));
	committed("{\"frr-bgp:bgp\":{\"view\":[{\"name\":\"v1\",\"autonomous-system\":65010,"
		  "\"neighbor\":[{\"address\":\"192.0.2.5\",\"remote-as\":65005}]}]},"
		  "\"frr-services:services\":{\"l3vpn\":[{\"name\":\"default\",\"frr-bgp:bgp\":{"
		  "\"autonomous-system\":65001" GROUPS(GROUP("G", "65002", "") "," GROUP_H)
			  DYNAMIC(RANGES(RANGE("192.0.2.0/24", "G"))) "}}]}}");
	bgp = bgp_get_default();
	check("live: a neighbor of a view at a dynamic neighbor's address takes it",
	      was && !peer_at(bgp, "192.0.2.5") && bgp->dynamic_neighbors_count == 0);
	live_end();

	live(BGP(GROUPS(GROUP("G", "65003", "") "," GROUP_H)
			 DYNAMIC(RANGES(RANGE("192.0.2.0/24", "G")))),
	     &bgp, &low, &high, &was);
	check("live: a changed remote-as of the group removes its neighbors without a session",
	      was && !low && !high);
	live_end();

	live(LIVE(",\"tcp-md5-password\":\"pw\"", "", RANGES(RANGE("192.0.2.0/24", "G"))), &bgp,
	     &low, &high, &was);
	check("live: a password of the group reaches its neighbors and its ranges",
	      was && low == was && low->password && !strcmp(low->password, "pw") &&
		      !strcmp(table_of(bgp), "192.0.2.0/24 G pw;"));
	live_end();
}

/* The session of peer is up with the neighbor in remote, as its OPEN leaves it. */
static void session_up(struct peer *peer, as_t remote)
{
	bgp_fsm_change_status(peer->connection, Established);
	peer_remote_as_learn(peer, remote);
}

static void session_down(struct peer *peer)
{
	if (peer)
		bgp_fsm_change_status(peer->connection, Idle);
}

/* The configured mode of peer is as, as_type (what an OPEN taught aside). */
static bool mode_is(const struct peer *peer, as_t as, enum peer_asn_type as_type)
{
	if (!peer)
		return false;
	if (CHECK_FLAG(as_type, AS_AUTO))
		return CHECK_FLAG(peer->as_type, AS_AUTO);
	if (as_type == AS_SPECIFIED)
		return peer->as_type == AS_SPECIFIED && peer->as == as;
	return peer->as_type == as_type;
}

/* The instance with the neighbor 192.0.2.9 of remote-as remote and leaves, and more. */
static void neighbor_tree(char *buf, size_t size, const char *more, const char *remote,
			  const char *leaves)
{
	snprintfrr(buf, size,
		   BGP("%s,\"neighbor\":[{\"address\":\"192.0.2.9\",\"remote-as\":%s%s}]"), more,
		   remote, leaves);
}

#define CONFED ",\"confederation\":{\"identifier\":64500,\"member-as\":[65003]}"

/*
 * peer_remote_as_keeps_session() for the neighbor of remote-as remote with
 * leaves (in an instance with more), its session up with learned (none
 * where learned is 0), asked about as, as_type.
 */
static bool keeps(const char *more, const char *remote, const char *leaves, as_t learned, as_t as,
		  enum peer_asn_type as_type)
{
	char tree[1024];
	struct peer *peer;
	bool ret;

	neighbor_tree(tree, sizeof(tree), more, remote, leaves);
	if (!committed(tree))
		return false;
	peer = peer_at(bgp_get_default(), "192.0.2.9");
	if (!peer) {
		committed(NULL);
		return false;
	}
	if (learned)
		session_up(peer, learned);
	ret = peer_remote_as_keeps_session(peer, as, as_type);
	if (learned)
		session_down(peer);
	committed(NULL);
	return ret;
}

static void keeps_cases(void)
{
	check("keeps: 65002 to external, the neighbor in 65002",
	      keeps("", "65002", "", 65002, 0, AS_EXTERNAL));
	check("keeps: external to 65002, the neighbor in 65002",
	      keeps("", "\"external\"", "", 65002, 65002, AS_SPECIFIED));
	check("keeps: not external to 65003, the neighbor in 65002",
	      !keeps("", "\"external\"", "", 65002, 65003, AS_SPECIFIED));
	check("keeps: 65002 to auto", keeps("", "65002", "", 65002, 0, AS_AUTO));
	check("keeps: external to auto", keeps("", "\"external\"", "", 65002, 0, AS_AUTO));
	check("keeps: auto to 65002, the neighbor in 65002",
	      keeps("", "\"auto\"", "", 65002, 65002, AS_SPECIFIED));
	check("keeps: auto to internal, the neighbor in 65001",
	      keeps("", "\"auto\"", "", 65001, 0, AS_INTERNAL));
	check("keeps: not external to internal",
	      !keeps("", "\"external\"", "", 65002, 0, AS_INTERNAL));
	check("keeps: not internal to external",
	      !keeps("", "\"internal\"", "", 65001, 0, AS_EXTERNAL));
	check("keeps: not 65001 to external", !keeps("", "65001", "", 65001, 0, AS_EXTERNAL));
	check("keeps: not without a session", !keeps("", "65002", "", 0, 0, AS_EXTERNAL));
	check("keeps: confederation, not 65002 outside it to external (another AS in our OPEN)",
	      !keeps(CONFED, "65002", "", 65002, 0, AS_EXTERNAL));
	check("keeps: confederation, the member 65003 to external",
	      keeps(CONFED, "65003", "", 65003, 0, AS_EXTERNAL));
	check("keeps: confederation, external to the member 65003",
	      keeps(CONFED, "\"external\"", "", 65003, 65003, AS_SPECIFIED));
	check("keeps: not local-as 65005 and 65005 to external (internal becomes external)",
	      !keeps("", "65005", ",\"local-as\":{\"as-number\":65005}", 65005, 0, AS_EXTERNAL));
}

/*
 * One configured case: the neighbor of remote-as before, its session up
 * with learned, then remote-as after. *kept: the same peer and no
 * NOTIFICATION; the mode stored is mode and equals a cold start's.
 */
static void configured_case(const char *name, const char *before, as_t learned, const char *after,
			    as_t as, enum peer_asn_type as_type, bool stays)
{
	char tree[1024], text[256];
	struct peer *was, *peer;
	bool kept, stored;

	neighbor_tree(tree, sizeof(tree), "", before, "");
	committed(tree);
	was = peer_at(bgp_get_default(), "192.0.2.9");
	if (!was) {
		check(name, false);
		committed(NULL);
		return;
	}
	session_up(was, learned);
	told_clear();
	neighbor_tree(tree, sizeof(tree), "", after, "");
	committed(tree);
	peer = peer_at(bgp_get_default(), "192.0.2.9");
	kept = peer == was && told(peer) == 0 && peer_established(peer->connection) &&
	       peer->as == learned;
	stored = mode_is(peer, as, as_type);
	snprintfrr(text, sizeof(text), "%s: %s", name, stays ? "the session stays" : "it ends");
	check(text, stays ? kept : (peer == was && told(peer) == 1));
	session_down(peer);
	snprintfrr(text, sizeof(text), "%s: the mode is stored", name);
	check(text, stored);
	committed(NULL);
	committed(tree);
	snprintfrr(text, sizeof(text), "%s: a cold start stores the same", name);
	check(text, mode_is(peer_at(bgp_get_default(), "192.0.2.9"), as, as_type));
	committed(NULL);
}

static void configured_cases(void)
{
	configured_case("configured 65002 to external", "65002", 65002, "\"external\"", 0,
			AS_EXTERNAL, true);
	configured_case("configured external to 65002", "\"external\"", 65002, "65002", 65002,
			AS_SPECIFIED, true);
	configured_case("configured external to 65003", "\"external\"", 65002, "65003", 65003,
			AS_SPECIFIED, false);
	configured_case("configured external to auto", "\"external\"", 65002, "\"auto\"", 0,
			AS_AUTO, true);
	configured_case("configured auto to 65002", "\"auto\"", 65002, "65002", 65002,
			AS_SPECIFIED, true);
	configured_case("configured external to internal", "\"external\"", 65002, "\"internal\"",
			0, AS_INTERNAL, false);
}

/* The tree of the dynamic cases: G with remote-as remote and the range 192.0.2.0/24 of G. */
static void dynamic_tree(char *buf, size_t size, const char *remote)
{
	snprintfrr(buf, size,
		   BGP(",\"group\":[{\"name\":\"G\",\"remote-as\":%s}]" DYNAMIC(
			   RANGES(RANGE("192.0.2.0/24", "G")))),
		   remote);
}

/*
 * One dynamic case: G of remote-as before, the dynamic neighbors
 * 192.0.2.5 up with low and 192.0.2.200 up with high (none where 0), then
 * G of remote-as after. Each stays (the same peer, no NOTIFICATION, the
 * mode stored) or leaves as due.
 */
static void dynamic_case(const char *name, const char *before, as_t low, as_t high,
			 const char *after, as_t as, enum peer_asn_type as_type, bool low_stays,
			 bool high_stays)
{
	char tree[1024], text[256];
	struct peer *low_was, *high_was = NULL, *peer;
	struct bgp *bgp;
	bool ok;

	dynamic_tree(tree, sizeof(tree), before);
	committed(tree);
	bgp = bgp_get_default();
	low_was = accepted(bgp, "192.0.2.5");
	if (low_was)
		session_up(low_was, low);
	if (high) {
		high_was = accepted(bgp, "192.0.2.200");
		if (high_was)
			session_up(high_was, high);
	}
	told_clear();
	dynamic_tree(tree, sizeof(tree), after);
	committed(tree);
	bgp = bgp_get_default();

	peer = peer_at(bgp, "192.0.2.5");
	if (low_stays)
		ok = low_was && peer == low_was && told(peer) == 0 && mode_is(peer, as, as_type) &&
		     peer->as == low;
	else
		ok = low_was && !peer && told(low_was) == 1;
	snprintfrr(text, sizeof(text), "%s: the neighbor in %u %s", name, low,
		   low_stays ? "stays" : "leaves");
	check(text, ok);
	session_down(peer);
	if (high) {
		peer = peer_at(bgp, "192.0.2.200");
		if (high_stays)
			ok = high_was && peer == high_was && told(peer) == 0 &&
			     mode_is(peer, as, as_type) && peer->as == high;
		else
			ok = high_was && !peer && told(high_was) == 1;
		snprintfrr(text, sizeof(text), "%s: the neighbor in %u %s", name, high,
			   high_stays ? "stays" : "leaves");
		check(text, ok);
		session_down(peer);
	}
	committed(NULL);
}

static void dynamic_cases(void)
{
	dynamic_case("dynamic 65002 to external", "65002", 65002, 0, "\"external\"", 0,
		     AS_EXTERNAL, true, false);
	dynamic_case("dynamic external to 65002", "\"external\"", 65002, 0, "65002", 65002,
		     AS_SPECIFIED, true, false);
	dynamic_case("dynamic external to 65003", "\"external\"", 65002, 65003, "65003", 65003,
		     AS_SPECIFIED, false, true);
	dynamic_case("dynamic external to auto", "\"external\"", 65002, 65003, "\"auto\"", 0,
		     AS_AUTO, true, true);
	dynamic_case("dynamic auto to 65002", "\"auto\"", 65002, 0, "65002", 65002, AS_SPECIFIED,
		     true, false);
	dynamic_case("dynamic external to internal", "\"external\"", 65002, 0, "\"internal\"", 0,
		     AS_INTERNAL, false, false);
}

/*
 * The tree of the move cases: G of 65002 and K of remote-as k with leaves,
 * the range 192.0.2.0/24 of group.
 */
static void move_tree(char *buf, size_t size, const char *k, const char *leaves, const char *group)
{
	snprintfrr(buf, size,
		   BGP(",\"group\":[{\"name\":\"G\",\"remote-as\":65002},"
		       "{\"name\":\"K\",\"remote-as\":%s%s}]" DYNAMIC(
			       "\"range\":[{\"prefix\":\"192.0.2.0/24\",\"group\":\"%s\"}]")),
		   k, leaves, group);
}

/*
 * One move case: the dynamic neighbor 192.0.2.5 of G up with 65002, then
 * the range re-pointed to K of remote-as k with leaves. stays: the same
 * peer, no NOTIFICATION, a member of K (also by the name a route-map's
 * match peer reads); resets: the same peer, one NOTIFICATION, a member of
 * K; else it leaves with one NOTIFICATION.
 */
static void move_case(const char *name, const char *k, const char *leaves, bool stays, bool resets)
{
	char tree[1024], text[256];
	struct peer *was, *peer;
	struct bgp *bgp;
	bool ok;

	move_tree(tree, sizeof(tree), k, leaves, "G");
	committed(tree);
	was = accepted(bgp_get_default(), "192.0.2.5");
	if (was)
		session_up(was, 65002);
	told_clear();
	move_tree(tree, sizeof(tree), k, leaves, "K");
	committed(tree);
	bgp = bgp_get_default();
	peer = peer_at(bgp, "192.0.2.5");
	if (stays || resets)
		ok = was && peer == was && told(peer) == (resets ? 1 : 0) &&
		     peer_dynamic_neighbor(peer) && peer->membership &&
		     !strcmp(peer->membership->name, "K") && peer_group_name(peer) &&
		     !strcmp(peer_group_name(peer), "K") && bgp->dynamic_neighbors_count == 1;
	else
		ok = was && !peer && told(was) == 1 && bgp->dynamic_neighbors_count == 0;
	snprintfrr(text, sizeof(text), "move: %s: %s", name,
		   stays    ? "the session stays"
		   : resets ? "the session is reset"
			    : "it leaves");
	check(text, ok);
	session_down(peer);
	committed(NULL);
}

static void move_cases(void)
{
	char tree[1024];
	struct peer *peer;

	move_case("to a group that accepts the session", "65002", ",\"description\":\"moved\"",
		  true, false);
	move_case("to external", "\"external\"", "", true, false);
	move_case("to a group whose remote-as refuses its AS", "65003", "", false, false);
	move_case("to a group with another password", "65002", ",\"tcp-md5-password\":\"pw\"",
		  false, true);

	move_tree(tree, sizeof(tree), "65002", ",\"description\":\"moved\"", "K");
	committed(tree);
	peer = accepted(bgp_get_default(), "192.0.2.5");
	check("move: a cold start makes the neighbor a member of K",
	      peer && peer->membership && !strcmp(peer->membership->name, "K") && peer->desc &&
		      !strcmp(peer->desc, "moved"));
	committed(NULL);
}

int main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	qobj_init();
	cmd_init(1);
	zlog_aux_init("NONE: ", LOG_ERR);
	zprivs_preinit(&bgpd_privs);
	zprivs_init(&bgpd_privs);
	master = event_master_create(NULL);
	vty_init(master, false);
	lib_cmd_init();
	debug_init();
	nb_init(master, modules, array_size(modules), false);
	bgp_model_mode_set();
	bgp_master_init(master, BGP_SOCKET_SNDBUF_SIZE, list_new());
	bgp_option_set(BGP_OPT_NO_LISTEN);
	bgp_option_set(BGP_OPT_NO_ZEBRA);
	vrf_init(NULL, NULL, NULL, NULL);
	frr_pthread_init();
	bgp_init(0);
	bgp_pthreads_run();

	ranges_cases();
	cold_start_cases();
	make_cases();
	view_make_cases();
	live_cases();
	keeps_cases();
	configured_cases();
	dynamic_cases();
	move_cases();

	printf("end.\n");
	bgp_model_evpn_terminate();
	bgp_pthreads_finish();
	zprivs_terminate(&bgpd_privs);
	return failed;
}
