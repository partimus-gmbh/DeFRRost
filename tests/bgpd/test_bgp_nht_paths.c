// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * What the answers about one address do to the paths that use it as their
 * next hop, where the cache has several entries for the address.
 *
 * - The local label of a received VPN route (l3vpn-multi-domain-switching)
 *   is swapped to the received label and forwarded to the gateway the next
 *   hop of that route resolves through. Two routes with one next hop and
 *   one received label can resolve apart: by their color, or because one
 *   needs a connected next hop.
 * - The label per next hop of a VPN export is the one of the gateway and
 *   the interface the route's next hop resolves through.
 * - A path whose new next hop is not tracked (it is the path's own prefix,
 *   or a link-local address its neighbor may send) has nothing more to do
 *   with the next hop before: no answer about that one decides for it.
 *
 * The process is a model bgpd without zebra (test_bgp_model_process.h) with
 * the stand-ins of test_bgp_nht_paths.h. Routes come through bgp_update(),
 * an answer through bgp_nexthop_update(), the queues run by hand. The two
 * interface settings the model refuses, the switching and the label per
 * next hop, are set as flags.
 *
 * Not seen here: zebra's resolution (an answer is made by hand), the
 * sessions, what a peer is sent.
 */

#include <zebra.h>

#include "command.h"
#include "if.h"
#include "mpls.h"
#include "printfrr.h"
#include "skiplist.h"
#include "sockunion.h"
#include "vrf.h"
#include "vty.h"
#include "workqueue.h"
#include "zclient.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_label.h"
#include "bgpd/bgp_labelpool.h"
#include "bgpd/bgp_mplsvpn.h"
#include "bgpd/bgp_nexthop.h"
#include "bgpd/bgp_nht.h"
#include "bgpd/bgp_rd.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_zebra.h"

#include "tests/bgpd/test_bgp_model_process.h"
#include "tests/bgpd/test_bgp_nht_paths.h"

#define RED_ID	 42
#define INTERNAL "198.51.100.2"
#define EXTERNAL "198.51.100.3"
#define RED_PEER "192.0.2.2"
#define HOP	 "10.9.9.9"
#define LABEL	 200

static int failed;
static const char *title;
static bool bad;

static struct bgp *def;
static struct bgp *red;

static void begin(const char *name)
{
	title = name;
	bad = false;
}

static void end(void)
{
	printf("%s: %s\n", title, bad ? "failed" : "OK");
	fflush(stdout);
	if (bad)
		failed = 1;
}

static void check(const char *what, bool holds)
{
	if (holds)
		return;
	printf("  not as due: %s\n", what);
	bad = true;
}

/* ------------------------------------------------------------------ */
/* zebra                                                              */
/* ------------------------------------------------------------------ */

/* the MPLS entries zebra holds, by their label */
struct lsp {
	mpls_label_t label;
	struct prefix gate;
	ifindex_t ifindex;
	/* the label it swaps to, MPLS_INVALID_LABEL: none */
	mpls_label_t out;
};

static struct lsp lsps[16];
static unsigned int nlsps;

static struct lsp *lsp_find(mpls_label_t label)
{
	for (unsigned int i = 0; i < nlsps; i++)
		if (lsps[i].label == label)
			return &lsps[i];
	return NULL;
}

bool __wrap_bgp_zebra_send_nexthop_label(int cmd, mpls_label_t label, ifindex_t ifindex,
					 vrf_id_t vrf_id, enum lsp_types_t ltype, struct prefix *p,
					 uint8_t num_labels, mpls_label_t out_labels[])
{
	struct lsp *lsp = lsp_find(label);

	if (cmd == ZEBRA_MPLS_LABELS_DELETE) {
		check("a deleted MPLS entry was there", lsp != NULL);
		if (lsp)
			*lsp = lsps[--nlsps];
		return true;
	}
	check("an MPLS entry is added once and replaced after that",
	      (cmd == ZEBRA_MPLS_LABELS_ADD) == (lsp == NULL));
	if (!lsp) {
		assert(nlsps < array_size(lsps));
		lsp = &lsps[nlsps++];
	}
	lsp->label = label;
	prefix_copy(&lsp->gate, p);
	lsp->ifindex = ifindex;
	lsp->out = num_labels ? out_labels[num_labels - 1] : MPLS_INVALID_LABEL;
	return true;
}

int __wrap_bgp_zebra_num_connects(void)
{
	return 1;
}

bool __wrap_bgp_zebra_request_label_range(uint32_t base, uint32_t chunk_size, bool label_auto)
{
	return true;
}

struct interface *__wrap_if_get_vrf_loopback(vrf_id_t vrf_id)
{
	static struct interface device = { .name = "vrf-dev", .ifindex = 100, .flags = IFF_UP };

	return vrf_id == RED_ID ? &device : __real_if_get_vrf_loopback(vrf_id);
}

static void queue_emptied(struct work_queue *wq)
{
	struct event ev = { .master = bm->master, .yield = ULONG_MAX, .arg = wq };

	monotime(&ev.real);
	while (!work_queue_empty(wq))
		work_queue_run(&ev);
}

/* a chunk of labels for the requests that wait, and the pool serves them */
static void chunk_given(void)
{
	static uint32_t next = 1000;
	void (*serve)(struct event *event);

	assert(bm->t_bgp_sync_label_manager);
	serve = bm->t_bgp_sync_label_manager->func;
	event_cancel(&bm->t_bgp_sync_label_manager);
	bm->labelpool.pending_count = 16;
	bgp_lp_event_chunk(next, next + 15);
	next += 16;
	serve(NULL);
}

/* the selections and the grants of labels, until nothing waits */
static void settle(void)
{
	struct listnode *node;
	struct bgp *bgp;
	bool more = true;

	while (more) {
		more = false;
		for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp))
			if (bgp->process_queue && !work_queue_empty(bgp->process_queue)) {
				queue_emptied(bgp->process_queue);
				more = true;
			}
		if (bm->labelpool.requests.sh.count) {
			chunk_given();
			more = true;
		}
		if (!work_queue_empty(bm->labelpool.callback_q)) {
			queue_emptied(bm->labelpool.callback_q);
			more = true;
		}
	}
}

/*
 * zebra's answer to bgp's question about a next hop, connected or not: the
 * route goes through gate on the interface, NULL for no route. A color is
 * the answer of a policy.
 */
static void answer(struct bgp *bgp, const char *hop, bool connected, uint32_t color,
		   const char *gate, ifindex_t ifindex)
{
	struct zapi_nht_answer header = { .producer = ZAPI_NHT_PRODUCER_RIB };
	struct zapi_route nhr = { .safi = SAFI_UNICAST, .srte_color = color };
	struct prefix match, via;

	assert(str2prefix(hop, &match));
	if (connected)
		header.flags = ZAPI_NHT_CONNECTED;
	nhr.prefix = match;
	if (gate) {
		assert(str2prefix(gate, &via));
		nhr.type = ZEBRA_ROUTE_OSPF;
		nhr.nexthop_num = 1;
		nhr.nexthops[0].ifindex = ifindex;
		nhr.nexthops[0].vrf_id = bgp->vrf_id;
		if (via.family == AF_INET) {
			nhr.nexthops[0].type = NEXTHOP_TYPE_IPV4_IFINDEX;
			nhr.nexthops[0].gate.ipv4 = via.u.prefix4;
		} else {
			nhr.nexthops[0].type = NEXTHOP_TYPE_IPV6_IFINDEX;
			nhr.nexthops[0].gate.ipv6 = via.u.prefix6;
		}
	}
	bgp_nexthop_update(vrf_lookup_by_id(bgp->vrf_id), &match, &nhr, &header);
	settle();
}

/* ------------------------------------------------------------------ */
/* the tree and the routes                                            */
/* ------------------------------------------------------------------ */

#define VPN_PEER(address, as)                                                                     \
	"{\"address\":\"" address "\",\"remote-as\":" #as                                         \
	",\"address-family\":{\"ipv4-vpn\":{\"admin-state\":\"enable\"}}}"
#define VPN_PEERS VPN_PEER(INTERNAL, 65001) "," VPN_PEER(EXTERNAL, 65002)
/* RED exports 65001:9 under 65001:7 */
#define RED_LEAKS                                                                                 \
	"\"vpn-leaking\":{\"export-route-distinguisher\":{\"as2\":{\"administrator\":65001,"      \
	"\"assigned-number\":7}},\"export-route-target\":{\"as2\":[{\"global-admin\":65001,"      \
	"\"local-admin\":9}]},\"export-label\":100,\"export-to-vpn\":true}"

/* RED imports the IPv6 routes of 65001:1 */
#define RED_IMPORTS                                                                               \
	"\"vpn-leaking\":{\"import-route-target\":{\"as2\":[{\"global-admin\":65001,"             \
	"\"local-admin\":1}]},\"import-from-vpn\":true}"

#define TREE                                                                                        \
	"{\"frr-vrf:vrf\":[{\"name\":\"default\",\"type\":\"shared\",\"frr-bgp:bgp\":{"             \
	"\"autonomous-system\":65001,\"ebgp-requires-policy\":false,"                               \
	"\"network-requires-rib-route\":false,\"neighbor\":[" VPN_PEERS "]}},"                      \
	"{\"name\":\"RED\",\"type\":\"tenant\",\"linux-vrf\":\"RED\",\"frr-bgp:bgp\":{"             \
	"\"autonomous-system\":65001,\"neighbor\":[{\"address\":\"" RED_PEER "\","                  \
	"\"remote-as\":65001,\"address-family\":{\"ipv4-unicast\":{\"admin-state\":\"enable\"}}}]," \
	"\"address-family\":{\"ipv4-unicast\":{" RED_LEAKS "},"                                     \
	"\"ipv6-unicast\":{" RED_IMPORTS "}}}}]}"

static struct peer *neighbor(struct bgp *bgp, const char *address)
{
	union sockunion su;
	struct peer *peer;

	assert(str2sockunion(address, &su) == 0);
	peer = peer_lookup(bgp, &su);
	assert(peer);
	return peer;
}

/* a path is selected only while its neighbor's session is up */
static void sessions_up(bool up)
{
	enum bgp_fsm_status status = up ? Established : Idle;

	neighbor(def, INTERNAL)->connection->status = status;
	neighbor(def, EXTERNAL)->connection->status = status;
	neighbor(red, RED_PEER)->connection->status = status;
}

static void tree_made(void)
{
	bool taken;

	taken = model_committed(TREE);
	if (!taken)
		printf("the commit refused: %s\n", model_refusal());
	assert(taken);
	def = bgp_get_default();
	red = bgp_lookup_by_name("RED");
	assert(def && red && red->vrf_id == RED_ID);
	def->allocate_mpls_labels[AFI_IP][SAFI_MPLS_VPN] = 1;
	sessions_up(true);
	settle();
}

static void sent_by(struct peer *peer, struct attr *attr, const char *prefix, safi_t safi,
		    uint32_t color)
{
	struct ecommunity_val val = { .val = { ECOMMUNITY_ENCODE_OPAQUE, ECOMMUNITY_COLOR } };
	struct ecommunity *ecom;
	struct prefix_rd rd;
	struct prefix p;
	mpls_label_t label;
	bool vpn = safi == SAFI_MPLS_VPN;

	assert(str2prefix(prefix, &p));
	assert(str2prefix_rd("65002:1", &rd));
	ecom = ecommunity_str2com("65001:1", ECOMMUNITY_ROUTE_TARGET, 0);
	if (color) {
		val.val[7] = color;
		ecommunity_add_val(ecom, &val, false, false);
	}
	bgp_attr_set_ecommunity(attr, ecommunity_intern(ecom));
	encode_label(LABEL, &label);
	bgp_set_valid_label(&label);
	/* as bgp_nlri_parse_ip() does before handing the NLRI to bgp_update() */
	memset(&attr->attr_intern_reuse, 0, sizeof(attr->attr_intern_reuse));
	attr->attr_intern_reuse.parsed_attr = attr;
	bgp_update(peer, &p, 0, attr, family2afi(p.family), safi, ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL,
		   vpn ? &rd : NULL, vpn ? &label : NULL, vpn ? 1 : 0, 0, NULL, NULL);
	bgp_attr_unintern_sub(attr);
}

/* the VPN route prefix of a peer through HOP with the label LABEL */
static void vpn_route(const char *from, const char *prefix, uint32_t color)
{
	struct attr attr;

	bgp_attr_default_set(&attr, def, BGP_ORIGIN_IGP);
	assert(inet_pton(AF_INET, HOP, &attr.nexthop) == 1);
	attr.mp_nexthop_global_in = attr.nexthop;
	attr.mp_nexthop_len = BGP_ATTR_NHLEN_VPNV4;
	sent_by(neighbor(def, from), &attr, prefix, SAFI_MPLS_VPN, color);
	settle();
}

static void vpn_withdrawn(const char *from, const char *prefix)
{
	struct prefix_rd rd;
	struct prefix p;

	assert(str2prefix(prefix, &p));
	assert(str2prefix_rd("65002:1", &rd));
	bgp_withdraw(neighbor(def, from), &p, 0, AFI_IP, SAFI_MPLS_VPN, ZEBRA_ROUTE_BGP,
		     BGP_ROUTE_NORMAL, &rd, NULL, 0);
	settle();
}

/* a route of RED's neighbor through hop */
static void red_route(const char *prefix, const char *hop, uint32_t color)
{
	struct attr attr;

	bgp_attr_default_set(&attr, red, BGP_ORIGIN_IGP);
	assert(inet_pton(AF_INET, hop, &attr.nexthop) == 1);
	bgp_attr_set(&attr, BGP_ATTR_NEXT_HOP);
	/* the default attributes have the length of an IPv6 next hop */
	attr.mp_nexthop_len = 0;
	sent_by(neighbor(red, RED_PEER), &attr, prefix, SAFI_UNICAST, color);
	settle();
}

/* the first path of a destination that is not removed */
static struct bgp_path_info *path_of(struct bgp_dest *dest)
{
	struct bgp_path_info *pi;

	if (!dest)
		return NULL;
	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
		if (!CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
			break;
	bgp_dest_unlock_node(dest);
	return pi;
}

/* the path of a prefix in the VPN table, under an RD */
static struct bgp_path_info *vpn_path(const char *rd_text, const char *prefix)
{
	struct prefix_rd rd;
	struct prefix p;
	afi_t afi;

	assert(str2prefix(prefix, &p));
	assert(str2prefix_rd(rd_text, &rd));
	afi = family2afi(p.family);
	return path_of(bgp_safi_node_lookup(def->rib[afi][SAFI_MPLS_VPN], SAFI_MPLS_VPN, &p, &rd));
}

static struct bgp_path_info *received(const char *prefix)
{
	return vpn_path("65002:1", prefix);
}

static struct bgp_path_info *red_path(const char *prefix)
{
	struct prefix p;

	assert(str2prefix(prefix, &p));
	return path_of(bgp_node_lookup(red->rib[family2afi(p.family)][SAFI_UNICAST], &p));
}

/* ------------------------------------------------------------------ */
/* the swaps of received VPN routes                                   */
/* ------------------------------------------------------------------ */

/* what the default VRF's next hops resolve through, switching MPLS */
#define VIA_X	"10.0.1.1"
#define VIA_X2	"10.0.1.2"
#define VIA_Y	"10.0.2.1"
#define ON_X	5
#define ON_Y	6
#define ROUTE_A "10.1.0.0/24"
#define ROUTE_B "10.2.0.0/24"

static void switching_interface(const char *name, ifindex_t ifindex)
{
	struct interface *ifp = if_get_by_name(name, VRF_DEFAULT, VRF_DEFAULT_NAME);
	struct bgp_interface *iifp = ifp->info;

	assert(iifp);
	if_set_index(ifp, ifindex);
	SET_FLAG(iifp->flags, BGP_INTERFACE_MPLS_L3VPN_SWITCHING);
}

/* the local label of a received VPN route, MPLS_INVALID_LABEL for none */
static mpls_label_t local_label(const char *prefix)
{
	struct bgp_path_info *pi = received(prefix);
	mpls_label_t label;

	if (!pi)
		return MPLS_INVALID_LABEL;
	label = bgp_mplsvpn_nh_label_bind_get_label(pi);
	return label == MPLS_INVALID_LABEL ? label : decode_label(&label);
}

static bool forwards(mpls_label_t label, mpls_label_t out, const char *gate, ifindex_t ifindex)
{
	const struct lsp *lsp = lsp_find(label);
	struct prefix via;

	assert(str2prefix(gate, &via));
	return lsp && lsp->out == out && lsp->ifindex == ifindex && prefix_same(&lsp->gate, &via);
}

/* zebra swaps the local label of the route to its received one through gate */
static bool swapped(const char *prefix, const char *gate, ifindex_t ifindex)
{
	return forwards(local_label(prefix), LABEL, gate, ifindex);
}

static size_t swaps(void)
{
	return bgp_mplsvpn_nh_label_bind_cache_count(&def->mplsvpn_nh_label_bind);
}

static unsigned int labels_in_use(void)
{
	return skiplist_count(bm->labelpool.inuse);
}

/* both routes gone: nothing of a case is left */
static void withdrawn_all(void)
{
	vpn_withdrawn(INTERNAL, ROUTE_A);
	vpn_withdrawn(INTERNAL, ROUTE_B);
	vpn_withdrawn(EXTERNAL, ROUTE_A);
	check("no swap is left", swaps() == 0 && nlsps == 0 && labels_in_use() == 0);
}

/* route A needs a connected next hop, route B does not */
static void two_questions(void)
{
	vpn_route(EXTERNAL, ROUTE_A, 10);
	vpn_route(INTERNAL, ROUTE_B, 20);
	answer(def, HOP, true, 0, VIA_Y, ON_Y);
	answer(def, HOP, false, 0, VIA_X, ON_X);
}

static void swap_question_case(void)
{
	mpls_label_t a, b;

	begin("two swaps of one next hop and label, one resolved by a connected route");
	two_questions();
	a = local_label(ROUTE_A);
	b = local_label(ROUTE_B);
	check("the route that needs a connected next hop is swapped to it",
	      swapped(ROUTE_A, VIA_Y, ON_Y));
	check("the other one through the other gateway", swapped(ROUTE_B, VIA_X, ON_X));

	answer(def, HOP, false, 0, VIA_X2, ON_X);
	check("a new gateway of the ordinary answer moves the other one",
	      swapped(ROUTE_B, VIA_X2, ON_X));
	check("and leaves the connected one", swapped(ROUTE_A, VIA_Y, ON_Y));
	check("both keep their local label",
	      a != b && local_label(ROUTE_A) == a && local_label(ROUTE_B) == b);
	withdrawn_all();
	end();
}

static void swap_color_case(void)
{
	mpls_label_t a, b;

	begin("two swaps of one next hop and label, one resolved by a policy of its color");
	vpn_route(INTERNAL, ROUTE_A, 10);
	vpn_route(INTERNAL, ROUTE_B, 20);
	answer(def, HOP, false, 0, VIA_X, ON_X);
	check("both through the gateway of the address",
	      swapped(ROUTE_A, VIA_X, ON_X) && swapped(ROUTE_B, VIA_X, ON_X));
	a = local_label(ROUTE_A);
	b = local_label(ROUTE_B);
	answer(def, HOP, false, 20, VIA_Y, ON_Y);
	check("the policy's color follows the policy", swapped(ROUTE_B, VIA_Y, ON_Y));
	check("the other color does not", swapped(ROUTE_A, VIA_X, ON_X));
	check("both keep their local label",
	      a != b && local_label(ROUTE_A) == a && local_label(ROUTE_B) == b);
	withdrawn_all();
	end();
}

static void swap_shared_case(void)
{
	mpls_label_t label;

	begin("one swap of two routes with one next hop, color and label");
	vpn_route(INTERNAL, ROUTE_A, 10);
	vpn_route(INTERNAL, ROUTE_B, 10);
	answer(def, HOP, false, 0, VIA_X, ON_X);
	label = local_label(ROUTE_A);
	check("one local label", label != MPLS_INVALID_LABEL && local_label(ROUTE_B) == label &&
					 swaps() == 1 && labels_in_use() == 1);
	answer(def, HOP, false, 0, VIA_X2, ON_X);
	check("a new gateway keeps it", local_label(ROUTE_A) == label &&
						local_label(ROUTE_B) == label &&
						swapped(ROUTE_A, VIA_X2, ON_X));
	withdrawn_all();
	end();
}

static void swap_move_case(void)
{
	mpls_label_t a, b;

	begin("a route moves between two swaps");
	vpn_route(INTERNAL, ROUTE_A, 10);
	vpn_route(INTERNAL, ROUTE_B, 20);
	answer(def, HOP, false, 0, VIA_X, ON_X);
	answer(def, HOP, false, 20, VIA_Y, ON_Y);
	a = local_label(ROUTE_A);
	b = local_label(ROUTE_B);
	check("two swaps", swaps() == 2 && labels_in_use() == 2);

	vpn_route(INTERNAL, ROUTE_B, 10);
	check("with another color it has the label of that swap",
	      a != b && local_label(ROUTE_A) == a && local_label(ROUTE_B) == a &&
		      swapped(ROUTE_B, VIA_X, ON_X));
	check("the swap it left is gone with its last route",
	      swaps() == 1 && !lsp_find(b) && labels_in_use() == 1);

	/* the entry of the color asks for a connected next hop from now on */
	vpn_route(EXTERNAL, "10.3.0.0/24", 10);
	answer(def, HOP, true, 0, VIA_Y, ON_Y);
	check("with another question they have the swap of that question",
	      swapped(ROUTE_A, VIA_Y, ON_Y) && swapped(ROUTE_B, VIA_Y, ON_Y) &&
		      swapped("10.3.0.0/24", VIA_Y, ON_Y));
	check("one, and the one they left is gone",
	      swaps() == 1 && nlsps == 1 && labels_in_use() == 1);
	vpn_withdrawn(EXTERNAL, "10.3.0.0/24");
	withdrawn_all();
	end();
}

static void swap_last_route_case(void)
{
	mpls_label_t a, b;

	begin("a swap goes with its last route, the other one stays");
	two_questions();
	a = local_label(ROUTE_A);
	b = local_label(ROUTE_B);
	vpn_withdrawn(EXTERNAL, ROUTE_A);
	check("the withdrawn route's swap is gone",
	      a != b && !lsp_find(a) && swaps() == 1 && labels_in_use() == 1);
	check("the other route keeps its own",
	      local_label(ROUTE_B) == b && swapped(ROUTE_B, VIA_X, ON_X));
	withdrawn_all();
	end();
}

static void swap_reconnect_case(void)
{
	begin("two swaps after a reconnection to zebra");
	two_questions();
	/* the MPLS part of the disconnect callback, zebra drops what it held */
	bgp_mplsvpn_nh_labels_zebra_lost();
	nlsps = 0;
	bgp_lp_event_zebra_down();
	bgp_lp_event_zebra_up();
	settle();
	check("two swaps with a label each", swaps() == 2 && nlsps == 2 && labels_in_use() == 2 &&
						     local_label(ROUTE_A) != local_label(ROUTE_B));
	check("the connected one to its gateway", swapped(ROUTE_A, VIA_Y, ON_Y));
	check("the ordinary one to its own", swapped(ROUTE_B, VIA_X, ON_X));
	withdrawn_all();
	end();
}

static void swap_show_case(void)
{
	struct vty *vty = vty_new();
	char line[128], *shown;

	begin("the show tells two swaps of one next hop and label apart");
	two_questions();
	vty->type = VTY_TERM;
	vty->node = ENABLE_NODE;
	check("the show runs",
	      cmd_execute(vty, "show bgp mplsvpn-nh-label-bind", NULL, 0) == CMD_SUCCESS);
	shown = buffer_getstr(vty->obuf);
	snprintfrr(line, sizeof(line),
		   " %s, label %u, color 10, connected, local label %u #paths 1", HOP, LABEL,
		   local_label(ROUTE_A));
	check("the connected one of its color", strstr(shown, line) != NULL);
	snprintfrr(line, sizeof(line), " %s, label %u, color 20, local label %u #paths 1", HOP,
		   LABEL, local_label(ROUTE_B));
	check("the ordinary one of its color", strstr(shown, line) != NULL);
	XFREE(MTYPE_TMP, shown);
	vty_close(vty);
	withdrawn_all();
	end();
}

/* ------------------------------------------------------------------ */
/* the label per next hop of a VPN export                             */
/* ------------------------------------------------------------------ */

static mpls_label_t next_hop_label(const char *prefix)
{
	struct bgp_path_info *pi = red_path(prefix);

	return pi && pi->mplsvpn.blnc.label_nexthop_cache
		       ? pi->mplsvpn.blnc.label_nexthop_cache->label
		       : MPLS_INVALID_LABEL;
}

/* zebra pops the label of the route's next hop and forwards to gate */
static bool popped(const char *prefix, const char *gate, ifindex_t ifindex)
{
	return forwards(next_hop_label(prefix), MPLS_INVALID_LABEL, gate, ifindex);
}

static void label_per_next_hop_case(void)
{
	mpls_label_t b;

	begin("the labels per next hop of one address that resolves apart");
	SET_FLAG(red->vpn_policy[AFI_IP].flags, BGP_VPN_POLICY_TOVPN_LABEL_PER_NEXTHOP);
	red_route(ROUTE_A, HOP, 10);
	red_route(ROUTE_B, HOP, 20);
	answer(red, HOP, false, 0, VIA_X, ON_X);
	check("one gateway, one label",
	      popped(ROUTE_A, VIA_X, ON_X) && next_hop_label(ROUTE_A) == next_hop_label(ROUTE_B));
	answer(red, HOP, false, 20, VIA_Y, ON_Y);
	b = next_hop_label(ROUTE_B);
	check("the policy's color has the label of the policy's gateway",
	      popped(ROUTE_B, VIA_Y, ON_Y));
	check("the other color keeps its own", popped(ROUTE_A, VIA_X, ON_X));
	answer(red, HOP, false, 0, VIA_X2, ON_X);
	/* a colorless answer is taken by every color, the policy answers again */
	answer(red, HOP, false, 20, VIA_Y, ON_Y);
	check("a new gateway of the other color is a label of its own",
	      popped(ROUTE_A, VIA_X2, ON_X) && next_hop_label(ROUTE_A) != b);
	check("the policy's gateway is popped to as before", popped(ROUTE_B, VIA_Y, ON_Y));
	end();
}

/* ------------------------------------------------------------------ */
/* paths that leave a next hop for one that is not tracked            */
/* ------------------------------------------------------------------ */

#define HOST	 "10.4.4.4"
#define HOP_V6	 "2001:db8:9::9"
#define HOST_V6	 "2001:db8:5::1"
#define HOP_LL	 "fe80::9"
#define VIA_X_V6 "2001:db8:a::1"

static bool valid(const struct bgp_path_info *pi)
{
	return pi && CHECK_FLAG(pi->flags, BGP_PATH_VALID);
}

/* the paths of all next hops of bgp in afi, by its entries */
static int tracked(struct bgp *bgp, afi_t afi)
{
	struct bgp_nexthop_cache *bnc;
	int n = 0;

	frr_each (bgp_nexthop_cache, &bgp->nexthop_cache_table[afi], bnc)
		n += bnc->path_count;
	return n;
}

static void red_withdrawn(const char *prefix)
{
	struct prefix p;

	assert(str2prefix(prefix, &p));
	bgp_withdraw(neighbor(red, RED_PEER), &p, 0, family2afi(p.family), SAFI_UNICAST,
		     ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL, NULL, NULL, 0);
	settle();
}

static void attr_v6(struct attr *attr, struct bgp *bgp, const char *hop, uint8_t len)
{
	bgp_attr_default_set(attr, bgp, BGP_ORIGIN_IGP);
	assert(inet_pton(AF_INET6, hop, &attr->mp_nexthop_global) == 1);
	attr->mp_nexthop_len = len;
}

/* per_next_hop: the export of the route asks for the label of its next hop, too */
static void refused_next_hop_case(bool per_next_hop, const char *name)
{
	/* the routes of the case before */
	int others = tracked(red, AFI_IP);

	begin(name);
	COND_FLAG(red->vpn_policy[AFI_IP].flags, BGP_VPN_POLICY_TOVPN_LABEL_PER_NEXTHOP,
		  per_next_hop);
	red_route(HOST "/32", HOP, 0);
	answer(red, HOP, false, 0, VIA_X, ON_X);
	check("valid through the next hop", valid(red_path(HOST "/32")));
	red_route(HOST "/32", HOST, 0);
	check("not through its own prefix", !valid(red_path(HOST "/32")));
	check("no next hop is tracked for it", tracked(red, AFI_IP) == others);
	answer(red, HOP, false, 0, VIA_X2, ON_X);
	check("nor made valid by the next hop before", !valid(red_path(HOST "/32")));
	answer(red, HOST, false, 0, VIA_X, ON_X);
	check("nor by an answer about its own prefix", !valid(red_path(HOST "/32")));
	red_route(HOST "/32", HOP, 0);
	answer(red, HOP, false, 0, VIA_X, ON_X);
	check("valid again through the next hop", valid(red_path(HOST "/32")));
	red_withdrawn(HOST "/32");
	check("nothing is left", tracked(red, AFI_IP) == others);
	end();
}

/* the VPN route HOST_V6/128 through HOP_V6, with a label or with its own address as the SID */
static void vpn_host_v6(bool srv6)
{
	struct bgp_attr_srv6_service *service;
	struct attr attr;

	attr_v6(&attr, def, HOP_V6, BGP_ATTR_NHLEN_VPNV6_GLOBAL);
	if (srv6) {
		service = XCALLOC(MTYPE_BGP_SRV6_SERVICE, sizeof(*service));
		assert(inet_pton(AF_INET6, HOST_V6, &service->sid) == 1);
		service->endpoint_behavior = SRV6_ENDPOINT_BEHAVIOR_END_DT6;
		bgp_attr_set_srv6_l3service(&attr, bgp_attr_srv6_l3service_intern(service));
	}
	sent_by(neighbor(def, INTERNAL), &attr, HOST_V6 "/128", SAFI_MPLS_VPN, 0);
	settle();
}

static void refused_import_case(void)
{
	struct bgp_path_info *import;
	struct prefix_rd rd;
	struct prefix p;

	begin("an import from a label to a SID that is its own prefix, the next hop answered");
	vpn_host_v6(false);
	import = red_path(HOST_V6 "/128");
	check("the import has the next hop of its VPN route",
	      import && import->nexthop && import->nexthop == received(HOST_V6 "/128")->nexthop);
	vpn_host_v6(true);
	check("the same import, now of the SID",
	      red_path(HOST_V6 "/128") == import && bgp_attr_get_srv6_l3service(import->attr));
	check("not valid", !valid(import));
	check("no next hop is tracked for it", import && !import->nexthop);
	answer(def, HOP_V6, false, 0, VIA_X_V6, ON_X);
	check("nor made valid by the next hop before", !valid(import));

	assert(str2prefix(HOST_V6 "/128", &p) && str2prefix_rd("65002:1", &rd));
	bgp_withdraw(neighbor(def, INTERNAL), &p, 0, AFI_IP6, SAFI_MPLS_VPN, ZEBRA_ROUTE_BGP,
		     BGP_ROUTE_NORMAL, &rd, NULL, 0);
	settle();
	check("nothing is left", !red_path(HOST_V6 "/128") && tracked(def, AFI_IP6) == 0);
	end();
}

/* a route of RED's neighbor through an IPv6 next hop */
static void red_route_v6(const char *prefix, const char *hop)
{
	struct attr attr;

	attr_v6(&attr, red, hop, BGP_ATTR_NHLEN_IPV6_GLOBAL);
	sent_by(neighbor(red, RED_PEER), &attr, prefix, SAFI_UNICAST, 0);
	settle();
}

static void link_local_case(void)
{
	struct peer *peer = neighbor(red, RED_PEER);

	begin("a route whose new next hop is a link-local address, the one before lost");
	SET_FLAG(peer->flags, PEER_FLAG_CAPABILITY_LINK_LOCAL);
	SET_FLAG(peer->cap, PEER_CAP_LINK_LOCAL_ADV | PEER_CAP_LINK_LOCAL_RCV);
	assert(inet_pton(AF_INET6, HOP_LL, &peer->nexthop.v6_local) == 1);
	red_route_v6("2001:db8:6::/48", HOP_V6);
	answer(red, HOP_V6, false, 0, VIA_X_V6, ON_X);
	check("valid through the next hop", valid(red_path("2001:db8:6::/48")));
	red_route_v6("2001:db8:6::/48", HOP_LL);
	check("valid, the neighbor may send it", valid(red_path("2001:db8:6::/48")));
	check("no next hop is tracked for it", tracked(red, AFI_IP6) == 0);
	answer(red, HOP_V6, false, 0, NULL, 0);
	check("nor made invalid by the next hop before", valid(red_path("2001:db8:6::/48")));
	red_withdrawn("2001:db8:6::/48");
	check("nothing is left", tracked(red, AFI_IP6) == 0);
	end();
}

int main(void)
{
	model_process_startup();
	bgp_if_init();
	switching_interface("to-x", ON_X);
	switching_interface("to-y", ON_Y);
	vrf_get(RED_ID, "RED");
	tree_made();

	swap_question_case();
	swap_color_case();
	swap_shared_case();
	swap_move_case();
	swap_last_route_case();
	swap_reconnect_case();
	swap_show_case();
	label_per_next_hop_case();
	refused_next_hop_case(false,
			      "a route whose new next hop is its own prefix, the one before answered");
	refused_next_hop_case(true,
			      "a route whose new next hop is its own prefix, a label per next hop");
	refused_import_case();
	link_local_case();

	sessions_up(false);
	model_process_shutdown();
	return failed;
}
