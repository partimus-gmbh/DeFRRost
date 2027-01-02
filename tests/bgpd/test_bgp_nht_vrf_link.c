// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The VRF link of a BGP instance (bgp_vrf_link()) when the instance's
 * known VRF id is replaced by another while it has a next-hop registration
 * in zebra: what is sent to zebra, and what an answer made for the old id
 * does when it arrives after the link.
 *
 * The process is a model bgpd (test_bgp_model_process.h) whose zebra
 * connection is one end of a socket pair nobody reads. Two functions have
 * a stand-in (linker option --wrap, see tests/bgpd/subdir.am):
 * - zclient_send_rnh_id(): records each register and unregister (command,
 *   prefix, VRF id, lifetime id) and sends nothing,
 * - bgp_zebra_num_connects(): one connection was made.
 * The instance RED is made at VRF id 42 by a commit while the connection
 * is up, the address of its neighbor is registered as bgp_start() does it,
 * then lib renames RED's object (42) to OTHER and makes a new object RED
 * at 43, as zebra's inventory after a restart does when another device
 * took RED's index, and bgp_vrf_link() moves the instance to 43 as the
 * enable hook does.
 *
 * Not seen here: zebra itself (the topotest bgp_nht_vrf_lifetime), the
 * enable hook's other steps (bgp_instance_up()), and the hold the renamed
 * object keeps on the instance, which the program gives back by hand.
 */

#include <zebra.h>

#include "printfrr.h"
#include "sockunion.h"
#include "vrf.h"
#include "zclient.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_nexthop.h"
#include "bgpd/bgp_nht.h"
#include "bgpd/bgp_zebra.h"
#include "bgpd/bgp_zebra_assoc.h"

#include "tests/bgpd/test_bgp_model_process.h"
#include "tests/bgpd/test_bgp_nht_vrf_link.h"

#define RED_ID	    42
#define RED_ID_NEXT 43
#define NEIGHBOR    "192.0.2.1"

static int failed;
static const char *case_name;
static bool case_bad;

static void begin(const char *name)
{
	case_name = name;
	case_bad = false;
}

static void end(void)
{
	if (case_bad)
		printf("%s: failed\n", case_name);
	else
		printf("%s: OK\n", case_name);
	fflush(stdout);
	if (case_bad)
		failed = 1;
}

static void check(const char *what, bool holds)
{
	if (holds)
		return;
	printf("  not as due: %s\n", what);
	case_bad = true;
}

/* What bgpd sent to zebra, in order. */
struct rnh_sent {
	int command;
	struct prefix prefix;
	vrf_id_t vrf_id;
	uint64_t id;
};

#define SENT_KEPT 8
static struct rnh_sent sent[SENT_KEPT];
static int nsent;

enum zclient_send_status __wrap_zclient_send_rnh_id(struct zclient *zclient, int command,
						    const struct prefix *p, safi_t safi,
						    bool connected, bool resolve_via_default,
						    vrf_id_t vrf_id, uint64_t id)
{
	if (nsent < SENT_KEPT) {
		sent[nsent].command = command;
		prefix_copy(&sent[nsent].prefix, p);
		sent[nsent].vrf_id = vrf_id;
		sent[nsent].id = id;
	}
	nsent++;
	return ZCLIENT_SEND_SUCCESS;
}

int __wrap_bgp_zebra_num_connects(void)
{
	return 1;
}

/* The one message sent since the last clear is command for the neighbor in vrf_id. */
static bool sent_one(int command, vrf_id_t vrf_id)
{
	struct prefix p;

	str2prefix(NEIGHBOR "/32", &p);
	return nsent == 1 && sent[0].command == command && prefix_same(&sent[0].prefix, &p) &&
	       sent[0].vrf_id == vrf_id;
}

/* The tree of the program: vrf default and RED, each with BGP, RED with a neighbor. */
static const char *const tree_parts[] = {
	"{\"frr-vrf:vrf\":[{\"name\":\"default\",\"type\":\"shared\",",
	"\"frr-bgp:bgp\":{\"autonomous-system\":65001}},",
	"{\"name\":\"RED\",\"type\":\"tenant\",\"linux-vrf\":\"RED\",",
	"\"frr-bgp:bgp\":{\"autonomous-system\":65001,",
	"\"neighbor\":[{\"address\":\"" NEIGHBOR "\",\"remote-as\":65002}]}}]}",
};

static void id_replaced_case(struct bgp *red)
{
	struct bgp_nexthop_cache *bnc;
	struct zapi_nht_answer answer = { .producer = ZAPI_NHT_PRODUCER_RIB };
	struct zapi_route nhr = {};
	struct vrf *old, *next;
	union sockunion su;
	struct prefix match;
	struct peer *peer;
	uint64_t reg_id;

	begin("a known VRF id replaced by another");
	str2sockunion(NEIGHBOR, &su);
	str2prefix(NEIGHBOR "/32", &match);
	peer = peer_lookup(red, &su);
	check("RED's neighbor", peer != NULL);
	if (!peer) {
		end();
		return;
	}

	nsent = 0;
	bgp_nht_peer_ask(peer);
	bnc = peer->nht_entry;
	check("the neighbor's entry", bnc && prefix_same(&bnc->prefix, &match));
	/* a route through this address that needs no connected route has another one */
	check("the entry of a single-hop neighbor must be connected",
	      bnc && bnc->must_be_connected &&
		      !bnc_find(&red->nexthop_cache_table[AFI_IP], &match, 0, 0, false));
	check("one register of the neighbor's address in 42", sent_one(ZEBRA_NEXTHOP_REGISTER, 42));
	reg_id = sent[0].id;
	check("the register under a living id", reg_id && bgp_zebra_assoc_living(reg_id));
	if (!bnc) {
		end();
		return;
	}

	old = vrf_lookup_by_id(RED_ID);
	vrf_get(RED_ID, "OTHER");
	next = vrf_get(RED_ID_NEXT, "RED");
	check("lib's new object RED at 43, OTHER at 42 still naming RED's instance",
	      old && next && next != old && old->info == red);

	nsent = 0;
	bgp_vrf_link(red, next);
	check("RED at 43", red->vrf_id == RED_ID_NEXT);
	check("one unregister of the neighbor's address in 42",
	      sent_one(ZEBRA_NEXTHOP_UNREGISTER, RED_ID));
	check("the unregister under the id of the register", nsent == 1 && sent[0].id == reg_id);
	check("that id has ended", !bgp_zebra_assoc_living(reg_id));
	check("the entry keeps its mark", CHECK_FLAG(bnc->flags, BGP_NEXTHOP_REGISTERED));

	/* zebra's answer for the old registration, read after the link */
	str2prefix("192.0.2.0/24", &nhr.prefix);
	nhr.type = ZEBRA_ROUTE_CONNECT;
	nhr.nexthop_num = 1;
	nhr.nexthops[0].type = NEXTHOP_TYPE_IFINDEX;
	nhr.nexthops[0].ifindex = 5;
	nhr.nexthops[0].vrf_id = RED_ID;
	answer.id = reg_id;
	nsent = 0;
	if (old)
		bgp_nexthop_update(old, &match, &nhr, &answer);
	check("the answer under the ended id not applied",
	      !CHECK_FLAG(bnc->flags, BGP_NEXTHOP_VALID) && bnc->nexthop_num == 0);
	check("nothing sent at the answer", nsent == 0);

	/* the hold the renamed object keeps, given back by hand */
	if (old && old->info == red) {
		old->info = NULL;
		bgp_unlock(red);
	}
	end();
}

int main(void)
{
	char tree_text[512] = "";
	struct bgp *red;
	size_t i;
	int sv[2];

	model_process_startup();
	assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
	bgp_zclient = zclient_new(bm->master, &zclient_options_default, NULL, 0);
	bgp_zclient->sock = sv[0];

	vrf_get(RED_ID, "RED");
	for (i = 0; i < array_size(tree_parts); i++)
		strlcat(tree_text, tree_parts[i], sizeof(tree_text));
	if (!model_committed(tree_text)) {
		printf("the commit of the instances refused: %s\n", model_refusal());
		return 1;
	}
	red = bgp_lookup_by_name("RED");
	assert(red && red->vrf_id == RED_ID);

	id_replaced_case(red);

	/* bgp_zebra_destroy() stops the connection and closes sv[0] */
	model_process_shutdown();
	close(sv[1]);
	return failed;
}
