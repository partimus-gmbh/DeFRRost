// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * allow-own-as of a neighbor and the VRFs that import its routes. A VRF has a
 * route when a receipt with the settings of now accepts it and the question for
 * the AS of the VRF does too, whatever changed and in which order.
 *
 * The fixture is a model bgpd: vrf default with BGP 65001 and the neighbors
 * 192.0.2.2 and 192.0.2.3 of IPv4 VPN, the tenants BLUE (AS 65010), SAME (AS
 * 65001, the one of vrf default) and FAR (AS 65030, in no path), which import
 * 65002:10, and RED (AS 65020), which exports the routes of its neighbor
 * 192.0.2.9 with that route-target. vrf default does the same with those of its
 * IPv4 unicast neighbor 192.0.2.4. Two neighbors of vrf default send IP prefix
 * routes of EVPN: 192.0.2.5 those of IPv6 without an encapsulation, which have
 * a copy in the VPN table, and 192.0.2.6 those of IPv4 over VXLAN for the L3VNI
 * of RED, which exports what it imports of them. Every neighbor sends a route
 * for each path of paths[]. The VRFs of the importers do not exist: they get a
 * VRF ID by hand and a device from the stand-in. The neighbors have no session:
 * no route comes again but by the program's own hand, as with a neighbor that
 * is away.
 *
 * The number in EVPN is about the AS of vrf default, which has the EVPN neighbors.
 * BLUE, which has another one, takes no EVPN route with its AS, whatever the
 * setting is, also where its AS is the local-as of the neighbor.
 *
 * The matrix: ordered pairs of events (pair_is_due()), one after the other and
 * both in one leak hold, from each start. The answer it compares with is written here and
 * reads the paths as text. The faults run the same matrix with one call
 * swallowed or one answer wrong: it has to find each.
 */

#include <zebra.h>

#include "if.h"
#include "memory.h"
#include "prefix.h"
#include "printfrr.h"
#include "vrf.h"
#include "workqueue.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_aspath.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_attr_evpn.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_encap_types.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_import_pass.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_label.h"
#include "bgpd/bgp_leak_hold.h"
#include "bgpd/bgp_memory.h"
#include "bgpd/bgp_model_evpn.h"
#include "bgpd/bgp_mplsvpn.h"
#include "bgpd/bgp_neighbor_cfg.h"
#include "bgpd/bgp_own_as_grant.h"
#include "bgpd/bgp_rd.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"

#include "tests/bgpd/test_bgp_policies.h"
#include "tests/bgpd/test_bgp_model_process.h"
#include "tests/bgpd/test_bgp_vpn_own_as.h"

#define VRF_ID_FIRST 4242
#define RED_ID	     (VRF_ID_FIRST + IMPORTERS)
#define L3VNI	     4000

enum importer { BLUE, SAME, FAR, IMPORTERS };
static const struct {
	const char *name;
	const char *as;
} importers[IMPORTERS] = { { "BLUE", "65010" }, { "SAME", "65001" }, { "FAR", "65030" } };
static struct bgp *target[IMPORTERS];
/* the import of BLUE is off */
static bool blue_off;
/* how often the import policy of a target ran, and for a route of whom not */
static unsigned int asked[IMPORTERS];
static const struct peer *asked_only;
static bool asked_other;

/* X: the AS of the instance that receives the route */
static const char *const paths[] = {
	"65002",
	"65002 65010",
	"65002 65010 65002 65010",
	"65002 X 65010 X",
	"65002 X",
	"65002 65010 X",
	/* as from a neighbor in the same AS */
	"",
};
#define EMPTY (array_size(paths) - 1)
#define PATHS array_size(paths)

/* A neighbor and what it has sent */
static struct sender {
	const char *address;
	/* of the instance that receives */
	const char *as;
	const char *rd;
	/* the local-as of the neighbor, NULL: none */
	const char *local_as;
	/* the AS that receipt has put in front of its stored paths, NULL: none */
	const char *in_front;
	afi_t afi;
	safi_t safi;
	/* the family of the VRFs that import the routes */
	afi_t vrf_afi;
	struct bgp *bgp;
	struct peer *peer;
	size_t setting;
	/* receipt has the route, and judged it with the setting of now */
	bool there[PATHS];
	bool judged[PATHS];
	/* the policy beside the setting rejected it at its receipt */
	bool denied[PATHS];
} senders[] = {
	{ "192.0.2.2", "65001", "65002:2", NULL, NULL, AFI_IP, SAFI_MPLS_VPN, AFI_IP },
	{ "192.0.2.3", "65001", "65002:3", NULL, NULL, AFI_IP, SAFI_MPLS_VPN, AFI_IP },
	{ "192.0.2.9", "65020", "65001:7", NULL, NULL, AFI_IP, SAFI_UNICAST, AFI_IP },
	{ "192.0.2.4", "65001", "65001:5", NULL, NULL, AFI_IP, SAFI_UNICAST, AFI_IP },
	{ "192.0.2.5", "65001", "65002:6", NULL, NULL, AFI_L2VPN, SAFI_EVPN, AFI_IP6 },
	{ "192.0.2.6", "65001", "65002:7", NULL, NULL, AFI_L2VPN, SAFI_EVPN, AFI_IP },
};
#define SENDERS array_size(senders)
/* the one of RED, and the one of vrf default in unicast */
#define OF_RED 2
#define OF_DEF 3
/* by EVPN: with a copy in the VPN table, and by RED */
#define OF_COPY	 4
#define OF_L3VNI 5
static struct bgp *def, *red;

static const struct setting {
	struct own_as_allowance allowance;
	/* the name of a route-map beside it: DENY-ALL, PERMIT-ALL */
	const char *gate;
} settings[] = {
	{ { OWN_AS_NONE }, NULL },
	{ { OWN_AS_COUNT, 1 }, NULL },
	{ { OWN_AS_COUNT, 2 }, NULL },
	{ { OWN_AS_ORIGIN }, NULL },
	{ { OWN_AS_COUNT, 2 }, "DENY-ALL" },
	{ { OWN_AS_ORIGIN }, "PERMIT-ALL" },
	{ { OWN_AS_ORIGIN }, "DENY-ALL" },
	{ { OWN_AS_UNLIMITED, 0, true }, NULL },
	/* the matrix has those above */
	{ { OWN_AS_UNLIMITED }, NULL },
	{ { OWN_AS_COUNT, 0 }, NULL },
	{ { OWN_AS_COUNT, 255 }, NULL },
	{ { OWN_AS_COUNT, 2, true }, NULL },
	{ { OWN_AS_ORIGIN, 0, true }, NULL },
	{ { OWN_AS_COUNT, 0, true }, NULL },
};
#define IN_MATRIX 8

static int failed, bad;
static unsigned int wrong;
static bool quiet;

static struct interface vrf_device;

struct interface *__wrap_if_get_vrf_loopback(vrf_id_t vrf_id)
{
	if (vrf_id >= VRF_ID_FIRST && vrf_id <= VRF_ID_FIRST + IMPORTERS)
		return &vrf_device;
	return __real_if_get_vrf_loopback(vrf_id);
}

enum zclient_send_status __wrap_zclient_send_vrf_label(struct zclient *zclient, vrf_id_t vrf_id,
						       afi_t afi, mpls_label_t label,
						       enum lsp_types_t ltype)
{
	return ZCLIENT_SEND_SUCCESS;
}

enum fault {
	NO_FAULT,
	NOT_NOTED,
	NOTED_BEFORE_THE_WRITE,
	NO_WALK,
	WALK_OF_ONE_FAMILY,
	SAME_VERSION,
	WALK_ASKS_THE_VRFS_ALONE,
	IMPORT_ASKS_THE_VRF_ALONE,
	DUPLICATE_LEFT_ALONE,
};
static const char *const fault_names[] = {
	[NOT_NOTED] = "a change is not noted",
	[NOTED_BEFORE_THE_WRITE] = "a change is noted in front of the write",
	[NO_WALK] = "the release walks over nothing",
	[WALK_OF_ONE_FAMILY] = "the release walks over the routes of IPv4 alone",
	[SAME_VERSION] = "a changed setting keeps its version",
	[WALK_ASKS_THE_VRFS_ALONE] = "the walk asks no receipt",
	[IMPORT_ASKS_THE_VRF_ALONE] = "an import asks no receipt",
};
static enum fault fault;

/* the setting in front of the write */
static struct own_as_allowance allowance_before;

void __wrap_vpn_leak_allowance_changed(struct peer *peer, afi_t afi, safi_t safi)
{
	struct own_as_allowance *now = &peer->own_as[afi][safi].allowance, written = *now;

	if (fault == NOT_NOTED)
		return;
	if (fault == NOTED_BEFORE_THE_WRITE)
		*now = allowance_before;
	__real_vpn_leak_allowance_changed(peer, afi, safi);
	*now = written;
}

void __wrap_vpn_leak_allowance_walk(afi_t afi, uint32_t first)
{
	if (fault != NO_WALK && (fault != WALK_OF_ONE_FAMILY || afi == AFI_IP))
		__real_vpn_leak_allowance_walk(afi, first);
}

void __wrap_own_as_setting_changed(struct own_as_setting *setting, struct own_as_versions *versions)
{
	if (fault != SAME_VERSION)
		__real_own_as_setting_changed(setting, versions);
}

enum own_as_receipt __wrap_bgp_own_as_stored_receipt(struct peer *peer, afi_t afi, safi_t safi,
						     const struct bgp_path_info *received)
{
	if (fault == IMPORT_ASKS_THE_VRF_ALONE)
		return OWN_AS_ACCEPTED;
	return __real_bgp_own_as_stored_receipt(peer, afi, safi, received);
}

bool __wrap_own_as_receipt_asks(bool changed, bool held, const struct own_as_answer *before,
				const struct own_as_answer *now)
{
	if (fault == DUPLICATE_LEFT_ALONE)
		return changed;
	return __real_own_as_receipt_asks(changed, held, before, now);
}

enum own_as_ask __wrap_own_as_stored_asks(bool receipt_admits, bool held)
{
	if (fault == WALK_ASKS_THE_VRFS_ALONE)
		return OWN_AS_ASK_IN_PATH;
	return __real_own_as_stored_asks(receipt_admits, held);
}

static void check(bool ok, const char *what)
{
	if (ok)
		return;
	printf("  %s\n", what);
	bad = 1;
}

static void check_of(bool ok, size_t s, const char *what)
{
	if (!ok)
		printf("  the neighbor %s:\n", senders[s].address);
	check(ok, what);
}

static void end_case(const char *name)
{
	printf("%s: %s\n", name, bad ? "failed" : "OK");
	failed |= bad;
	bad = 0;
}

/*
 * the tree
 */

/* what vrf default, its neighbors and that of RED have besides */
static const char *def_more = "";
static const char *red_more = "";
static const char *more_of[SENDERS] = { "", "", "", "", "", "" };
/* leaves of the family of each */
static const char *leaves_of[SENDERS] = { "", "", "", "", "", "" };
static bool without_first;

static const char *family_of(size_t s)
{
	if (senders[s].safi == SAFI_EVPN)
		return "l2vpn-evpn";
	return senders[s].safi == SAFI_UNICAST ? "ipv4-unicast" : "ipv4-vpn";
}

static void add_neighbor(struct fbuf *text, size_t s)
{
	bprintfrr(text, "{\"address\":\"%s\",%s\"remote-as\":65002,", senders[s].address,
		  more_of[s]);
	bprintfrr(text, "\"address-family\":{\"%s\":{%s\"admin-state\":\"enable\"}}}",
		  family_of(s), leaves_of[s]);
}

/* the unicast routes are in no VPN table */
static bool export_off;

/* What exports the unicast routes of an instance, with the RD 65001:rd. */
static void add_export(struct fbuf *text, unsigned int rd)
{
	bprintfrr(text, "\"address-family\":{\"ipv4-unicast\":{");
	bprintfrr(text, "\"vpn-leaking\":{\"export-to-vpn\":%s,\"export-label\":%u,",
		  export_off ? "false" : "true", 100 + rd);
	bprintfrr(text, "\"export-route-distinguisher\":{\"as2\":{");
	bprintfrr(text, "\"administrator\":65001,\"assigned-number\":%u}},", rd);
	bprintfrr(text, "\"export-route-target\":{\"as2\":[{");
	bprintfrr(text, "\"global-admin\":65002,\"local-admin\":10}]}}}}");
}

/* BLUE and the others import 65002:10. */
static void add_import(struct fbuf *text, const char *family, bool on)
{
	bprintfrr(text, "\"%s\":{\"vpn-leaking\":{\"import-from-vpn\":%s,", family,
		  on ? "true" : "false");
	bprintfrr(text, "\"import-route-target\":");
	bprintfrr(text, "{\"as2\":[{\"global-admin\":65002,\"local-admin\":10}]}}}");
}

static bool tree_committed(void)
{
	char buf[8192];
	struct fbuf text = { .buf = buf, .pos = buf, .len = sizeof(buf) - 1 };
	size_t i;

	bprintfrr(&text, "{\"frr-services:services\":{\"domain\":[{\"name\":\"dc\",");
	bprintfrr(&text, "\"underlay-vrf\":\"default\",\"transport\":{\"vxlan\":{}}}]},");
	bprintfrr(&text, "\"frr-vrf:vrf\":[{\"name\":\"default\",\"type\":\"shared\",");
	bprintfrr(&text, "\"frr-bgp:bgp\":{\"autonomous-system\":65001,");
	bprintfrr(&text, "\"router-id\":\"192.0.2.1\",\"ebgp-requires-policy\":false,%s", def_more);
	bprintfrr(&text, "\"neighbor\":[");
	if (!without_first) {
		add_neighbor(&text, 0);
		bprintfrr(&text, ",");
	}
	add_neighbor(&text, 1);
	bprintfrr(&text, ",");
	add_neighbor(&text, OF_DEF);
	bprintfrr(&text, ",");
	add_neighbor(&text, OF_COPY);
	bprintfrr(&text, ",");
	add_neighbor(&text, OF_L3VNI);
	bprintfrr(&text, "],");
	add_export(&text, 5);
	bprintfrr(&text, "}}");
	for (i = 0; i < IMPORTERS; i++) {
		bprintfrr(&text, ",{\"name\":\"%s\",\"type\":\"tenant\",\"frr-bgp:bgp\":{",
			  importers[i].name);
		bprintfrr(&text, "\"autonomous-system\":%s,\"address-family\":{", importers[i].as);
		add_import(&text, "ipv4-unicast", i != BLUE || !blue_off);
		bprintfrr(&text, ",");
		add_import(&text, "ipv6-unicast", i != BLUE || !blue_off);
		bprintfrr(&text, "}}}");
	}
	bprintfrr(&text, ",{\"name\":\"RED\",\"type\":\"tenant\",\"frr-bgp:bgp\":{");
	bprintfrr(&text, "\"autonomous-system\":65020,\"router-id\":\"192.0.2.7\",");
	bprintfrr(&text, "\"ebgp-requires-policy\":false,%s\"neighbor\":[", red_more);
	add_neighbor(&text, OF_RED);
	bprintfrr(&text, "],");
	add_export(&text, 7);
	bprintfrr(&text, "},\"frr-services:l3vpn\":{\"domain\":[{\"name\":\"dc\",\"evpn\":{");
	bprintfrr(&text, "\"l3vni\":%u,\"route-target\":{\"import\":{\"as2\":[{", L3VNI);
	bprintfrr(&text, "\"global-admin\":65001,\"local-admin\":%u}]}}}}]}}]}", L3VNI);
	*text.pos = '\0';
	return model_committed(buf);
}

static void tree_apply(void)
{
	if (!tree_committed()) {
		printf("the tree is refused: %s\n", model_refusal());
		exit(2);
	}
}

static void peers_find(void)
{
	union sockunion su;
	size_t s;

	for (s = 0; s < SENDERS; s++) {
		senders[s].bgp = s == OF_RED ? red : def;
		assert(str2sockunion(senders[s].address, &su) == 0);
		senders[s].peer = peer_lookup(senders[s].bgp, &su);
	}
}

/*
 * the routes
 */

static struct prefix prefix_of(size_t s, size_t path)
{
	char text[PREFIX_STRLEN];
	struct prefix prefix;

	snprintfrr(text, sizeof(text),
		   senders[s].vrf_afi == AFI_IP6 ? "2001:db8:%zu:%zu::/64" : "10.%zu.%zu.0/24",
		   s + 1, path);
	assert(str2prefix(text, &prefix));
	return prefix;
}

/* The key of the route in the table that receives it. */
static struct prefix received_prefix(size_t s, size_t path)
{
	struct prefix prefix = prefix_of(s, path);
	struct prefix_evpn evpn = { .family = AF_EVPN, .prefixlen = EVPN_ROUTE_PREFIXLEN };
	struct prefix key = {};

	if (senders[s].safi != SAFI_EVPN)
		return prefix;
	evpn.prefix.route_type = BGP_EVPN_IP_PREFIX_ROUTE;
	evpn.prefix.prefix_addr.ip_prefix_length = prefix.prefixlen;
	if (prefix.family == AF_INET6)
		ipaddr_set_v6(&evpn.prefix.prefix_addr.ip, &prefix.u.prefix6);
	else
		ipaddr_set_v4(&evpn.prefix.prefix_addr.ip, prefix.u.prefix4);
	prefix_copy(&key, (struct prefix *)&evpn);
	return key;
}

static void path_text(char *text, size_t len, size_t s, size_t path)
{
	const char *at;

	*text = '\0';
	for (at = paths[path]; *at; at++) {
		if (*at == 'X')
			strlcat(text, senders[s].as, len);
		else
			snprintfrr(text + strlen(text), len - strlen(text), "%c", *at);
	}
}

static struct bgp_dest *dest_of(size_t s, size_t path)
{
	const struct sender *from = &senders[s];
	struct prefix prefix = received_prefix(s, path);
	struct prefix_rd rd;

	assert(str2prefix_rd(from->rd, &rd));
	return bgp_safi_node_lookup(from->bgp->rib[from->afi][from->safi], from->safi, &prefix,
				    from->safi != SAFI_UNICAST ? &rd : NULL);
}

static struct bgp_path_info *received(size_t s, size_t path)
{
	struct bgp_dest *dest = dest_of(s, path);
	struct bgp_path_info *pi = NULL;

	if (!dest)
		return NULL;
	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
		if (pi->peer == senders[s].peer && !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
			break;
	bgp_dest_unlock_node(dest);
	return pi;
}

/* the gateway IP of the routes by EVPN, which comes beside the attributes, NULL: none */
static const char *gateway;

static struct bgp_route_evpn *overlay_of(size_t s)
{
	struct bgp_route_evpn *overlay;

	if (!gateway || senders[s].safi != SAFI_EVPN)
		return NULL;
	overlay = XCALLOC(MTYPE_BGP_EVPN_OVERLAY, sizeof(*overlay));
	overlay->type = OVERLAY_INDEX_GATEWAY_IP;
	assert(!str2ipaddr(gateway, &overlay->gw_ip));
	return overlay;
}

/* the EVPN neighbor whose routes have a copy in the VPN table sends a router MAC too */
static bool router_mac_too;

/* The communities of a route by s: over VXLAN it says so, with a router MAC. */
static struct ecommunity *communities_of(size_t s)
{
	const struct ethaddr rmac = { .octet = { 0x02, 0, 0, 0, 3, 1 } };
	struct ecommunity_val val;
	struct ecommunity *ecom;

	ecom = ecommunity_str2com(s == OF_L3VNI ? "65001:4000" : "65002:10",
				  ECOMMUNITY_ROUTE_TARGET, 0);
	if (s == OF_L3VNI) {
		encode_encap_extcomm(BGP_ENCAP_TYPE_VXLAN, &val);
		ecommunity_add_val(ecom, &val, true, true);
	}
	if (s == OF_L3VNI || (s == OF_COPY && router_mac_too)) {
		encode_rmac_extcomm(&val, &rmac);
		ecommunity_add_val(ecom, &val, true, true);
	}
	return ecom;
}

static void label_of(size_t s, mpls_label_t *label)
{
	if (s == OF_L3VNI) {
		vni2label(L3VNI, label);
		return;
	}
	encode_label(100, label);
	bgp_set_valid_label(label);
}

/* The neighbor sends the route. Nobody answers for its next hop: it is reachable. */
static void send_route(size_t s, size_t path)
{
	struct sender *from = &senders[s];
	struct prefix prefix = received_prefix(s, path);
	const bool had = !!received(s, path), vpn = from->safi != SAFI_UNICAST;
	const bool evpn = from->safi == SAFI_EVPN;
	struct bgp_attr_section section;
	struct bgp_path_info *pi;
	struct prefix_rd rd;
	struct bgp_dest *dest;
	struct attr attr;
	struct ethaddr rmac;
	mpls_label_t label = 0;
	char text[100];

	assert(str2prefix_rd(from->rd, &rd));
	path_text(text, sizeof(text), s, path);
	bgp_attr_default_set(&attr, from->bgp, BGP_ORIGIN_IGP);
	bgp_attr_unset(&attr, BGP_ATTR_LOCAL_PREF);
	attr.local_pref = 0;
	aspath_unintern(&attr.aspath);
	attr.aspath = aspath_intern(aspath_str2aspath(text, ASNOTATION_PLAIN));
	if (vpn) {
		attr.mp_nexthop_global_in.s_addr = htonl(0xc000020a);
		attr.mp_nexthop_len = evpn ? BGP_ATTR_NHLEN_IPV4 : BGP_ATTR_NHLEN_VPNV4;
		attr.nexthop = attr.mp_nexthop_global_in;
		bgp_attr_set_ecommunity(&attr, ecommunity_intern(communities_of(s)));
		if (bgp_attr_rmac(&attr, &rmac))
			bgp_attr_set_rmac(&attr, &rmac);
	} else {
		attr.nexthop = from->peer->connection->su.sin.sin_addr;
		bgp_attr_set(&attr, BGP_ATTR_NEXT_HOP);
		attr.mp_nexthop_len = 0;
	}
	bgp_attr_section_begin(&section, &attr);
	label_of(s, &label);
	bgp_update(from->peer, &prefix, 0, &attr, from->afi, from->safi, ZEBRA_ROUTE_BGP,
		   BGP_ROUTE_NORMAL, vpn ? &rd : NULL, vpn ? &label : NULL, vpn ? 1 : 0, 0,
		   overlay_of(s), NULL);
	bgp_attr_section_end(&section, &attr);
	bgp_attr_unintern_sub(&attr);

	pi = received(s, path);
	if (!pi)
		return;
	dest = dest_of(s, path);
	bgp_path_info_set_flag(dest, pi, BGP_PATH_VALID);
	/* a new one was not reachable when its copies were asked for */
	if (!had && !vpn)
		vpn_leak_from_vrf_update(def, from->bgp, pi);
	if (!had && evpn)
		bgp_evpn_import_pass(pi, EVPN_IMPORT_UPDATE, evpn_import_everywhere);
	bgp_dest_unlock_node(dest);
}

static void withdraw_route(size_t s, size_t path)
{
	const struct sender *from = &senders[s];
	struct prefix prefix = received_prefix(s, path);
	struct prefix_rd rd;
	mpls_label_t label = 0;

	assert(str2prefix_rd(from->rd, &rd));
	label_of(s, &label);
	bgp_withdraw(from->peer, &prefix, 0, from->afi, from->safi, ZEBRA_ROUTE_BGP,
		     BGP_ROUTE_NORMAL, &rd, &label, 1);
}

/* The processing of every instance, until no destination waits. */
static void run_queues(void)
{
	struct event ev = { .master = bm->master, .yield = ULONG_MAX };
	struct listnode *node;
	struct bgp *bgp;
	bool ran = true;

	monotime(&ev.real);
	while (ran) {
		ran = false;
		for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp))
			if (bgp->process_queue && !work_queue_empty(bgp->process_queue)) {
				ev.arg = bgp->process_queue;
				work_queue_run(&ev);
				ran = true;
			}
	}
}

/*
 * the answer
 */

/* What allowance says to as in the path of text, read as text. */
static bool text_accepted(const char *text, const char *as,
			  const struct own_as_allowance *allowance)
{
	unsigned int in = 0, runs = 0;
	bool before = false, is = false;
	char copy[100], *save = NULL, *word;

	strlcpy(copy, text, sizeof(copy));
	for (word = strtok_r(copy, " ", &save); word; word = strtok_r(NULL, " ", &save)) {
		is = strmatch(word, as);
		in += is;
		runs += is && !before;
		before = is;
	}
	if (!in)
		return true;
	if (allowance->only_consecutive && runs > 1)
		return false;
	return allowance->kind == OWN_AS_UNLIMITED ||
	       (allowance->kind == OWN_AS_COUNT && in <= allowance->number) ||
	       (allowance->kind == OWN_AS_ORIGIN && is);
}

static bool denies(size_t s)
{
	const char *gate = settings[senders[s].setting].gate;

	return gate && strmatch(gate, "DENY-ALL");
}

/*
 * What a receipt with the setting of now says, denied: what its policy says of the
 * route. Of one that is stored it said so when the route came.
 */
static bool receipt_accepts(size_t s, size_t path, bool denied)
{
	const struct setting *setting = &settings[senders[s].setting];
	static const struct own_as_allowance nothing = {};
	char text[100];

	path_text(text, sizeof(text), s, path);
	return text_accepted(text, senders[s].as, denied ? &nothing : &setting->allowance) &&
	       (!senders[s].local_as ||
		text_accepted(text, senders[s].local_as, denied ? &nothing : &setting->allowance));
}

/* The policy of now is none, or it rejected the stored route when that came. */
static bool stays_denied(size_t s, size_t path)
{
	return settings[senders[s].setting].gate && senders[s].denied[path];
}

/*
 * What a VRF says: nothing is allowed where the policy rejected the route. In EVPN
 * nothing is allowed but for the AS that receives. It reads the path as it is stored.
 */
static bool importer_accepts(enum importer to, size_t s, size_t path)
{
	const struct setting *setting = &settings[senders[s].setting];
	static const struct own_as_allowance nothing = {};
	bool denied = stays_denied(s, path);
	const char *as = importers[to].as;
	bool foreign = senders[s].safi == SAFI_EVPN && !strmatch(as, senders[s].as);
	char text[100], stored[120];

	path_text(text, sizeof(text), s, path);
	snprintfrr(stored, sizeof(stored), "%s %s", senders[s].in_front ? senders[s].in_front : "",
		   text);
	return text_accepted(stored, as, denied || foreign ? &nothing : &setting->allowance);
}

static bool is_imported(enum importer to, size_t s, size_t path)
{
	struct prefix prefix = prefix_of(s, path);
	struct bgp_table *table = target[to]->rib[senders[s].vrf_afi][SAFI_UNICAST];
	struct bgp_dest *dest = bgp_node_lookup(table, &prefix);
	struct bgp_path_info *pi;

	if (!dest)
		return false;
	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
		if (!CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
			break;
	bgp_dest_unlock_node(dest);
	return !!pi;
}

static void expect_all(const char *when)
{
	size_t s, path;
	bool may, due;
	int to;

	for (s = 0; s < SENDERS; s++)
		for (path = 0; path < PATHS; path++) {
			may = senders[s].there[path] &&
			      (senders[s].judged[path] ||
			       receipt_accepts(s, path, stays_denied(s, path)));
			if (!!received(s, path) != senders[s].there[path]) {
				wrong++;
				if (!quiet && wrong < 10)
					printf("  %s: %s sent \"%s\", it is %s\n", when,
					       senders[s].address, paths[path],
					       senders[s].there[path] ? "missing" : "there");
			}
			for (to = 0; to < IMPORTERS; to++) {
				due = may && !(to == BLUE && blue_off) &&
				      importer_accepts(to, s, path);
				if (is_imported(to, s, path) == due)
					continue;
				wrong++;
				if (!quiet && wrong < 10)
					printf("  %s: \"%s\" of %s with setting %zu is %s in %s\n",
					       when, paths[path], senders[s].address,
					       senders[s].setting, due ? "missing" : "there",
					       importers[to].name);
			}
		}
}

/*
 * the events
 */

static void send_all(size_t s)
{
	size_t path;

	for (path = 0; path < PATHS; path++) {
		send_route(s, path);
		senders[s].there[path] = receipt_accepts(s, path, denies(s));
		senders[s].judged[path] = true;
		senders[s].denied[path] = denies(s);
	}
}

/* The setting is another one for the program, whoever writes it. */
static void setting_is(size_t s, size_t to)
{
	if (senders[s].setting == to)
		return;
	senders[s].setting = to;
	memset(senders[s].judged, 0, sizeof(senders[s].judged));
}

static void setting_write(size_t s, size_t to)
{
	const struct sender *from = &senders[s];

	allowance_before = settings[senders[s].setting].allowance;
	setting_is(s, to);
	if (settings[to].allowance.kind == OWN_AS_NONE)
		bgp_neighbor_af_allowas_in_unset(from->peer, from->afi, from->safi);
	else
		bgp_neighbor_af_allowas_in_set(from->peer, from->afi, from->safi,
					       &settings[to].allowance, settings[to].gate);
}

/* Every import is taken away and made again. */
static void import_all(void)
{
	afi_t afi;
	int to;

	for (to = 0; to < IMPORTERS; to++)
		for (afi = AFI_IP; afi <= AFI_IP6; afi++) {
			vpn_leak_to_vrf_withdraw_all(target[to], afi);
			vpn_leak_to_vrf_update_all(target[to], def, afi);
		}
}

enum { CHANGE, SEND = CHANGE + SENDERS * IN_MATRIX, IMPORT = SEND + SENDERS, EXPORT, EVENTS };

static void event_run(unsigned int event)
{
	if (event < SEND) {
		setting_write(event / IN_MATRIX, event % IN_MATRIX);
	} else if (event < IMPORT) {
		send_all(event - SEND);
	} else if (event == IMPORT) {
		import_all();
	} else {
		vpn_leak_from_vrf_update_all(def, def, AFI_IP);
		vpn_leak_from_vrf_update_all(def, red, AFI_IP);
	}
}

/* A change alone, outside a hold: who has to be asked, and who not. */
static void change_run(unsigned int event)
{
	const struct sender *from;
	bool all_judged = true;
	size_t path;

	if (event >= SEND) {
		event_run(event);
		return;
	}
	from = &senders[event / IN_MATRIX];
	for (path = 0; path < PATHS; path++)
		all_judged = all_judged && (!from->there[path] || from->judged[path]);
	memset(asked, 0, sizeof(asked));
	asked_only = from->peer;
	asked_other = false;
	event_run(event);
	asked_only = NULL;
	if (asked_other || (all_judged && asked[FAR])) {
		wrong++;
		if (!quiet && wrong < 10)
			printf("  a change asked for %s\n",
			       asked_other ? "a route of another neighbor"
					   : "a VRF whose AS stands in no path");
	}
}

static void compare(const char *when, const char *after_queues)
{
	expect_all(when);
	run_queues();
	expect_all(after_queues);
}

static const size_t starts[] = { 0, 1, 3 };

static void matrix_run(unsigned int first, unsigned int second, bool held, size_t start)
{
	size_t s;

	for (s = 0; s < SENDERS; s++) {
		setting_write(s, start);
		send_all(s);
	}
	run_queues();
	import_all();
	run_queues();
	expect_all("before");

	if (held) {
		vpn_leak_hold_take();
		event_run(first);
		event_run(second);
		vpn_leak_hold_release();
		compare("after both events in one hold", "after both events and the queues");
	} else {
		change_run(first);
		compare("after the first event", "after the first event and the queues");
		change_run(second);
		compare("after the second event", "after the second event and the queues");
	}
	import_all();
	compare("after a new import", "after a new import and the queues");
}

static bool is_by_evpn(unsigned int event)
{
	return event < IMPORT && (event < SEND ? event / IN_MATRIX : event - SEND) >= OF_COPY;
}

static bool is_of_first(unsigned int event)
{
	return event == SEND || event / IN_MATRIX == 0;
}

/* The neighbors by EVPN go with each other and with the first one of the others. */
static bool pair_is_due(unsigned int first, unsigned int second)
{
	if (is_by_evpn(first) == is_by_evpn(second))
		return true;
	if (is_by_evpn(second))
		return is_of_first(first) || first >= IMPORT;
	return is_of_first(second) || second >= IMPORT;
}

/* Every run, or up to the first wrong one. */
static unsigned int matrix(bool up_to_first)
{
	const unsigned int runs = EVENTS * EVENTS * 2 * array_size(starts);
	unsigned int run, pair, done = 0;

	wrong = 0;
	for (run = 0; run < runs; run++) {
		pair = run / 2 / array_size(starts);
		if (!pair_is_due(pair / EVENTS, pair % EVENTS))
			continue;
		done++;
		matrix_run(pair / EVENTS, pair % EVENTS, run % 2,
			   starts[run / 2 % array_size(starts)]);
		if (up_to_first && wrong)
			break;
	}
	return done;
}

/* But for the one of a duplicate, which needs an import policy: duplicate_case(). */
static void faults_case(void)
{
	unsigned int run;

	quiet = true;
	for (fault = NO_FAULT + 1; fault < DUPLICATE_LEFT_ALONE; fault++) {
		run = matrix(true);
		printf("  fault: %s: %s in run %u\n", fault_names[fault],
		       wrong ? "found" : "NOT found", run);
		check(wrong, "a planted fault is not found");
	}
	fault = NO_FAULT;
	quiet = false;
	end_case("each planted fault is found");
}

/* an import policy that accepts all and counts */
static bool asked_holds(const void *value, const struct prefix *prefix, const void *object)
{
	const struct bgp_policy_object *obj = object;

	asked[*(const uint32_t *)value]++;
	asked_other = asked_other || (asked_only && obj->path.peer != asked_only);
	return true;
}

static void asked_free(void *value)
{
}

static const struct policy_condition_type asked_type = {
	.name = "asked",
	.holds = asked_holds,
	.value_free = asked_free,
};

static void policies_set(void)
{
	static uint32_t numbers[IMPORTERS];
	struct policy_builder *builder;
	char name[20];
	int to;

	for (to = 0; to < IMPORTERS; to++) {
		snprintfrr(name, sizeof(name), "ASKED-%d", to);
		numbers[to] = to;
		if (!policy_config_find(POLICY_STATEMENT, name)) {
			builder = policy_builder_new();
			policy_builder_entry(builder, "10", POLICY_ACCEPT);
			policy_builder_condition(builder, &asked_type, &numbers[to]);
			policy_config_statement_set(policy_config_define(POLICY_STATEMENT, name),
						    policy_builder_finish(builder), NULL);
			policy_config_settle();
		}
		bgp_rmap_bind(&target[to]->vpn_policy[AFI_IP].rmap[BGP_VPN_POLICY_DIR_FROMVPN],
			      name);
		bgp_rmap_bind(&target[to]->vpn_policy[AFI_IP6].rmap[BGP_VPN_POLICY_DIR_FROMVPN],
			      name);
	}
}

/*
 * cases of a commit
 */

/* Every neighbor without a setting, and every route sent. */
static void restart(void)
{
	size_t s;

	def_more = red_more = "";
	without_first = blue_off = false;
	for (s = 0; s < SENDERS; s++)
		more_of[s] = leaves_of[s] = "";
	tree_apply();
	peers_find();
	for (s = 0; s < SENDERS; s++) {
		setting_is(s, 0);
		send_all(s);
	}
	run_queues();
	import_all();
	run_queues();
	wrong = 0;
	expect_all("at the start of a case");
	check(!wrong, "a case starts with what the inputs say");
}

/* Commit the tree, in which the neighbor s has the setting to. */
static void commit(size_t s, size_t to, const char *when)
{
	tree_apply();
	setting_is(s, to);
	wrong = 0;
	compare(when, "after the queues");
	check(!wrong, when);
}

#define ORIGIN "\"allow-own-as\":\"origin\","
#define ONE    "\"allow-own-as\":1,"
#define TWO    "\"allow-own-as\":2,"

/*
 * The route of every neighbor goes from "origin" to 1: receipt refuses it, a VRF
 * accepts it. By EVPN that is one whose AS is not in the path.
 */
static void two_answers_case(void)
{
	enum importer to;
	size_t s;

	for (s = 0; s < SENDERS; s++) {
		to = senders[s].safi == SAFI_EVPN ? FAR : BLUE;
		restart();
		leaves_of[s] = ORIGIN;
		commit(s, 3, "origin is set");
		send_all(s);
		run_queues();
		check(!!received(s, 3), "receipt takes its AS at the origin");
		check(!is_imported(BLUE, s, 3), "a VRF whose AS stands in the middle does not");
		check(is_imported(FAR, s, 3), "a VRF whose AS is not in it has the route");
		leaves_of[s] = ONE;
		commit(s, 1, "from origin to 1");
		check(!is_imported(to, s, 3), "a route that receipt refuses now is not imported");
		leaves_of[s] = TWO;
		commit(s, 2, "from 1 to 2");
		check(is_imported(to, s, 3), "a route that receipt accepts again is imported");
	}
	end_case("receipt and a VRF answer a change differently");
}

/* A VRF begins to import while the route waits for its receipt. */
static void later_importer_case(void)
{
	size_t s;

	for (s = 0; s < SENDERS; s++) {
		restart();
		leaves_of[s] = ORIGIN;
		commit(s, 3, "origin is set");
		send_all(s);
		run_queues();
		blue_off = true;
		leaves_of[s] = ONE;
		commit(s, 1, "a change and the end of an import in one commit");
		blue_off = false;
		commit(s, 1, "the import begins again");
		check(!is_imported(BLUE, s, 3), "a later importer does not get the route");
		blue_off = true;
		commit(s, 1, "the import ends");
		blue_off = false;
		leaves_of[s] = TWO;
		commit(s, 2, "a change and a new import in one commit");
	}
	end_case("a VRF begins to import behind the change");
}

/* The group GOLD with these leaves in the family of the neighbor s. */
static void group_write(char *text, size_t len, size_t s, const char *leaves)
{
	struct fbuf out = { .buf = text, .pos = text, .len = len - 1 };

	bprintfrr(&out, "\"group\":[{\"name\":\"GOLD\",\"address-family\":{\"%s\":{%s",
		  family_of(s), leaves);
	bprintfrr(&out, "\"admin-state\":\"enable\"}}}],");
	*out.pos = '\0';
}

/* The setting is the one of a group. */
static void group_case(void)
{
	static const char *const none = "\"group\":[{\"name\":\"GOLD\"}],";
	const char **more;
	char two[200];
	size_t s;

	for (s = 0; s < SENDERS; s++) {
		restart();
		more = s == OF_RED ? &red_more : &def_more;
		group_write(two, sizeof(two), s, TWO);
		more_of[s] = "\"group\":\"GOLD\",";
		*more = none;
		commit(s, 0, "a neighbor joins a group without a setting");
		*more = two;
		commit(s, 2, "the group gets one");
		leaves_of[s] = ONE;
		commit(s, 1, "the member has its own");
		leaves_of[s] = "";
		commit(s, 2, "the member has the one of its group again");
		*more = none;
		commit(s, 0, "the group loses it");
		*more = two;
		commit(s, 2, "the group gets it again");
		more_of[s] = "";
		commit(s, 0, "the neighbor leaves the group");
	}
	end_case("the setting of a group");
}

/* The leaves of setting to, "" for none. */
static const char *leaves_text(size_t to)
{
	const struct own_as_allowance *allowance = &settings[to].allowance;
	static char text[100];

	*text = '\0';
	if (allowance->kind == OWN_AS_COUNT)
		snprintfrr(text, sizeof(text), "\"allow-own-as\":%u,", allowance->number);
	else if (allowance->kind != OWN_AS_NONE)
		snprintfrr(text, sizeof(text), "\"allow-own-as\":\"%s\",",
			   allowance->kind == OWN_AS_ORIGIN ? "origin" : "unlimited");
	if (allowance->only_consecutive)
		strlcat(text, "\"allow-own-as-only-consecutive\":true,", sizeof(text));
	return text;
}

static size_t setting_of(enum own_as_kind kind, uint8_t number, bool only_consecutive)
{
	const struct own_as_allowance want = { kind, number, only_consecutive };
	size_t i;

	for (i = 0; i < array_size(settings); i++)
		if (!settings[i].gate && own_as_allowance_same(&settings[i].allowance, &want))
			return i;
	assert(!"no such setting");
	return 0;
}

/* Every value of the leaves, at the neighbor, at its group, and one over the other. */
static void leaves_case(void)
{
	const size_t two = setting_of(OWN_AS_COUNT, 2, false);
	const size_t two_run = setting_of(OWN_AS_COUNT, 2, true);
	const size_t none = setting_of(OWN_AS_COUNT, 0, false);
	char group[300];
	const char **more;
	size_t s, i;

	for (s = 0; s < SENDERS; s++) {
		restart();
		more = s == OF_RED ? &red_more : &def_more;
		for (i = 0; i < array_size(settings); i++) {
			if (settings[i].gate)
				continue;
			leaves_of[s] = leaves_text(i);
			commit(s, i, "at the neighbor");
			send_all(s);
			run_queues();
		}
		leaves_of[s] = "";
		commit(s, 0, "unset at the neighbor");

		more_of[s] = "\"group\":\"GOLD\",";
		*more = group;
		for (i = 0; i < array_size(settings); i++) {
			if (settings[i].gate)
				continue;
			group_write(group, sizeof(group), s, leaves_text(i));
			commit(s, i, "at the group");
			send_all(s);
			run_queues();
		}

		group_write(group, sizeof(group), s, leaves_text(two_run));
		commit(s, two_run, "2 in one run at the group");
		leaves_of[s] = "\"allow-own-as-only-consecutive\":false,";
		commit(s, two, "the neighbor takes the number and not the rest");
		leaves_of[s] = "\"allow-own-as\":0,";
		commit(s, setting_of(OWN_AS_COUNT, 0, true), "0 hides the number of the group");
		leaves_of[s] = "\"allow-own-as\":0,\"allow-own-as-only-consecutive\":false,";
		commit(s, none, "0 hides it, and no run counts");
		group_write(group, sizeof(group), s, leaves_text(two));
		leaves_of[s] = "\"allow-own-as-only-consecutive\":true,";
		commit(s, two_run, "the neighbor narrows the number of its group");

		*more = "\"group\":[{\"name\":\"GOLD\"}],";
		check(!tree_committed() && strstr(model_refusal(), "needs allow-own-as"),
		      "only-consecutive without allow-own-as is refused");
		leaves_of[s] = "\"allow-own-as-only-consecutive\":false,";
		commit(s, 0, "false says nothing without it");
	}
	end_case("the leaves at the neighbor and at its group");
}

/* labeled unicast gives the value of the unicast slot while it is enabled */
static void labeled_case(void)
{
	restart();
	leaves_of[OF_DEF] = "\"admin-state\":\"disable\"},\"ipv4-labeled-unicast\":{" TWO;
	commit(OF_DEF, 2, "labeled unicast starts to give the value");
	leaves_of[OF_DEF] = "";
	commit(OF_DEF, 0, "labeled unicast ends");
	end_case("the value of labeled unicast");
}

/* A route by EVPN is under the setting of that family, no other one says anything. */
static void other_families_case(void)
{
	static const char *const others = "\"admin-state\":\"enable\"},\"ipv4-unicast\":{" TWO
					  "\"admin-state\":\"enable\"},\"ipv6-unicast\":{" TWO
					  "\"admin-state\":\"enable\"},\"ipv4-vpn\":{" TWO
					  "\"admin-state\":\"enable\"},\"ipv6-vpn\":{" TWO;
	char all[400];
	size_t s;

	for (s = OF_COPY; s <= OF_L3VNI; s++) {
		restart();
		leaves_of[s] = others;
		commit(s, 0, "2 in unicast and VPN, unset in EVPN");
		send_all(s);
		run_queues();
		commit(s, 0, "the routes come again");
		snprintfrr(all, sizeof(all), "%s%s", TWO, others);
		leaves_of[s] = all;
		commit(s, 2, "and 2 in EVPN");
		leaves_of[s] = TWO;
		commit(s, 2, "2 in EVPN alone");
	}
	end_case("the setting of EVPN alone holds for a route by EVPN");
}

/* Receipt asks for the local-as of an EVPN neighbor too, a VRF that has it as its AS is another one. */
static void local_as_case(void)
{
	size_t s;

	for (s = OF_COPY; s <= OF_L3VNI; s++) {
		restart();
		leaves_of[s] = TWO;
		commit(s, 2, "2 without a local-as");
		send_all(s);
		run_queues();
		more_of[s] = "\"local-as\":{\"as-number\":65010,\"prepend-on-receive\":false},";
		tree_apply();
		senders[s].local_as = importers[BLUE].as;
		send_all(s);
		run_queues();
		commit(s, 2, "2 with a local-as");
		check_of(!!received(s, 1) && is_imported(FAR, s, 1), s,
			 "receipt takes the local-as in the path");
		check_of(!is_imported(BLUE, s, 1), s, "the number says nothing to BLUE");
		check_of(is_imported(SAME, s, 4), s, "it does to the AS of vrf default");
		leaves_of[s] = "";
		commit(s, 0, "no number with a local-as");
		senders[s].local_as = NULL;
	}
	end_case("the local-as of an EVPN neighbor");
}

static void expect_quiet(size_t s, const char *when)
{
	wrong = 0;
	expect_all(when);
	check_of(!wrong, s, when);
}

/* The neighbor s has a local-as from now on, NULL: none. Its routes stay as they are. */
static void local_as_commit(size_t s, const char *as)
{
	static char leaves[64];

	*leaves = '\0';
	if (as)
		snprintfrr(leaves, sizeof(leaves), "\"local-as\":{\"as-number\":%s},", as);
	more_of[s] = leaves;
	tree_apply();
	senders[s].local_as = as;
	memset(senders[s].judged, 0, sizeof(senders[s].judged));
}

/*
 * The local-as stands in front of the stored paths. The neighbor has not sent it,
 * so no setting is about it: a change is answered for a stored path as for the
 * same path when it comes again. FAR reads what is stored, and 65030 is its AS.
 */
static void prepended_case(void)
{
	static const char *const numbers[] = { "65040", "65030" };
	size_t s, number, from, to;

	for (s = 0; s < SENDERS; s++)
		for (number = 0; number < array_size(numbers); number++) {
			restart();
			local_as_commit(s, numbers[number]);
			senders[s].in_front = numbers[number];
			for (from = 0; from < IN_MATRIX; from++)
				for (to = 0; to < IN_MATRIX; to++) {
					setting_write(s, from);
					send_all(s);
					run_queues();
					expect_quiet(s, "routes with a local-as in front");
					setting_write(s, to);
					run_queues();
					expect_quiet(s, "they are under another setting");
				}
			local_as_commit(s, NULL);
			send_all(s);
			senders[s].in_front = NULL;
			run_queues();
			setting_write(s, 0);
			run_queues();
		}
	end_case("a local-as in front of the stored paths");
}

/*
 * The local-as comes, is another one and goes, while the routes stay, as with a
 * neighbor that is away: what stands in front of a path is what receipt has put
 * there, not what it would put there now.
 */
static void prepended_before_case(void)
{
	static const struct {
		const char *then;
		const char *now;
	} of[] = {
		{ NULL, "65040" }, { "65040", NULL }, { "65040", "65030" }, { "65010", "65040" }
	};
	size_t s, i, to;

	for (s = 0; s < SENDERS; s++)
		for (i = 0; i < array_size(of); i++) {
			restart();
			local_as_commit(s, of[i].then);
			setting_write(s, 3);
			send_all(s);
			senders[s].in_front = of[i].then;
			run_queues();
			local_as_commit(s, of[i].now);
			for (to = 0; to < IN_MATRIX; to++) {
				setting_write(s, (to + 4) % IN_MATRIX);
				run_queues();
				expect_quiet(s, "another local-as and another setting");
			}
			send_all(s);
			senders[s].in_front = of[i].now;
			run_queues();
			expect_quiet(s, "the routes come again");
			local_as_commit(s, NULL);
			setting_write(s, 0);
			send_all(s);
			senders[s].in_front = NULL;
			run_queues();
		}
	end_case("another local-as over stored paths");
}

/* a policy beside the setting that accepts all and writes down the path it saw */
static char saw[100];

static bool saw_holds(const void *value, const struct prefix *prefix, const void *object)
{
	const struct bgp_policy_object *obj = object;

	strlcpy(saw, aspath_print(obj->path.attr->aspath), sizeof(saw));
	return true;
}

static const struct policy_condition_type saw_type = {
	.name = "saw",
	.holds = saw_holds,
	.value_free = asked_free,
};

/* The policy beside the setting sees what the neighbor sent, and nobody asks it of a stored path. */
static void gate_case(void)
{
	static const struct own_as_allowance two = { OWN_AS_COUNT, 2 }, three = { OWN_AS_COUNT, 3 };
	struct policy_builder *builder = policy_builder_new();
	static uint32_t nothing;
	char text[100];
	size_t s;

	policy_builder_entry(builder, "10", POLICY_ACCEPT);
	policy_builder_condition(builder, &saw_type, &nothing);
	policy_config_statement_set(policy_config_define(POLICY_STATEMENT, "SAW"),
				    policy_builder_finish(builder), NULL);
	policy_config_settle();
	for (s = 0; s < SENDERS; s++) {
		restart();
		local_as_commit(s, "65040");
		path_text(text, sizeof(text), s, 4);
		bgp_neighbor_af_allowas_in_set(senders[s].peer, senders[s].afi, senders[s].safi,
					       &two, "SAW");
		*saw = '\0';
		send_route(s, 4);
		check_of(strmatch(saw, text), s, "the policy sees the path that comes");
		run_queues();
		*saw = '\0';
		bgp_neighbor_af_allowas_in_set(senders[s].peer, senders[s].afi, senders[s].safi,
					       &three, "SAW");
		import_all();
		run_queues();
		check_of(!*saw, s, "and is not asked about the stored one");
		local_as_commit(s, NULL);
		bgp_neighbor_af_allowas_in_unset(senders[s].peer, senders[s].afi, senders[s].safi);
		send_all(s);
		run_queues();
	}
	end_case("the policy beside the setting and a local-as");
}

/* A policy of one entry, which allows number times an AS of this router: for the ASes of list. */
static void gives_put(const char *name, enum own_as_kind kind, uint8_t number,
		      const struct policy_number_list *list)
{
	const struct own_as_allowance allowance = { .kind = kind, .number = number };
	const struct bgp_own_as_giver by = { .policy = name,
					     .entry = "10",
					     .list = list ? "ASES" : NULL };
	struct bgp_policy_own_as *own_as = bgp_policy_value_new(sizeof(*own_as));
	struct policy_builder *builder = policy_builder_new();

	own_as->list = list;
	own_as->grant = bgp_own_as_grant_new(&allowance, &by, list ? list->set : NULL);
	policy_builder_entry(builder, "10", POLICY_ACCEPT);
	policy_builder_action(builder, &bgp_policy_allow_own_as, own_as);
	policy_config_statement_set(policy_config_define(POLICY_STATEMENT, name),
				    policy_builder_finish(builder), NULL);
	policy_config_settle();
}

static const struct bgp_own_as_grant *kept_grant(const struct bgp_path_info *path)
{
	return bgp_own_as_grant_of(bgp_own_as_kept(path).grant);
}

/* A copy of a received path says nothing of a receipt. */
static bool copy_says_nothing(struct bgp_path_info *path)
{
	struct bgp_policy_object object;
	struct bgp_path_info copy;

	bgp_path_info_copy_for_eval(&copy, path, path->attr);
	bgp_policy_object_over(&object, path->net, path, path->peer, NULL, path->attr);
	return !CHECK_FLAG(copy.flags | object.path.flags,
			   BGP_PATH_OWN_AS_DENIED | BGP_PATH_OWN_AS_HELD) &&
	       !object.extra.own_as_grant;
}

/* What the policy gave is the route's from its receipt to the next one, or to its end. */
static void kept_case(void)
{
	const struct own_as_allowance *two = &settings[2].allowance;
	const struct bgp_own_as_grant *given;
	uint32_t before;
	size_t s;

	for (s = 0; s < SENDERS; s++) {
		restart();
		gives_put("GIVES", OWN_AS_COUNT, 2, NULL);
		bgp_neighbor_af_allowas_in_set(senders[s].peer, senders[s].afi, senders[s].safi,
					       two, "GIVES");
		for (size_t path = 0; path < PATHS; path++)
			withdraw_route(s, path);
		run_queues();
		send_route(s, 4);
		given = received(s, 4) ? kept_grant(received(s, 4)) : NULL;
		check_of(given && strmatch(given->by.policy, "GIVES") && given->holders == 2, s,
			 "the route has what the entry gave");
		if (!given)
			continue;
		before = given->number;
		check_of(copy_says_nothing(received(s, 4)), s, "a copy of it has it too");
		send_route(s, 4);
		check_of(given->holders == 2, s, "the same route again is no other holder");

		withdraw_route(s, 4);
		send_route(s, 4);
		run_queues();
		check_of(received(s, 4) && kept_grant(received(s, 4)) == given &&
				 given->holders == 2,
			 s, "it is withdrawn and there again");

		gives_put("GIVES", OWN_AS_COUNT, 3, NULL);
		check_of(kept_grant(received(s, 4)) == given && given->holders == 1, s,
			 "the policy is another one, and the route has what it was given");
		send_route(s, 4);
		check_of(kept_grant(received(s, 4)) &&
				 kept_grant(received(s, 4))->grant.allowance.number == 3 &&
				 !bgp_own_as_grant_find(before),
			 s, "the next receipt asks the policy of now");

		bgp_neighbor_af_allowas_in_set(senders[s].peer, senders[s].afi, senders[s].safi,
					       two, NULL);
		send_route(s, 4);
		check_of(received(s, 4) && !kept_grant(received(s, 4)), s,
			 "without a policy a receipt keeps nothing");
		bgp_neighbor_af_allowas_in_set(senders[s].peer, senders[s].afi, senders[s].safi,
					       two, "GIVES");
		send_route(s, 4);
		check_of(bgp_own_as_grants_count() == 1, s, "what is there is held");
		withdraw_route(s, 4);
		run_queues();
		policy_gone("GIVES");
		check_of(!bgp_own_as_grants_count(), s, "nobody holds it behind its last route");
		bgp_neighbor_af_allowas_in_unset(senders[s].peer, senders[s].afi, senders[s].safi);
	}
	end_case("what a policy allowed stays with the route");
}

/* a policy beside the setting that counts its questions */
static unsigned int gate_asked;

static bool counted_holds(const void *value, const struct prefix *prefix, const void *object)
{
	gate_asked++;
	return true;
}

static const struct policy_condition_type counted_type = {
	.name = "counted",
	.holds = counted_holds,
	.value_free = asked_free,
};

/* Accept or reject by one condition, whose value is freed with the policy. */
static void condition_put(const char *name, enum policy_type type,
			  const struct policy_condition_type *condition, void *value)
{
	struct policy_builder *builder = policy_builder_new();

	policy_builder_entry(builder, "10", type);
	policy_builder_condition(builder, condition, value);
	policy_config_statement_set(policy_config_define(POLICY_STATEMENT, name),
				    policy_builder_finish(builder), NULL);
	policy_config_settle();
}

/*
 * The policies are asked once for each receipt, whatever ASes the path has: what they
 * say is for the VRFs too, and the import policy can write the AS of one into it.
 */
static void every_receipt_case(void)
{
	size_t s, path;

	condition_put("COUNTED", POLICY_REJECT, &counted_type, NULL);
	for (s = 0; s < SENDERS; s++) {
		restart();
		setting_write(s, 2);
		send_all(s);
		bgp_neighbor_af_allowas_in_set(senders[s].peer, senders[s].afi, senders[s].safi,
					       &settings[2].allowance, "COUNTED");
		for (path = 0; path < PATHS; path++) {
			gate_asked = 0;
			send_route(s, path);
			check_of(gate_asked == 1, s,
				 path == EMPTY ? "the policy is asked for an empty path"
					       : "the policy is asked once for a route");
			check_of(!received(s, path) == !!strchr(paths[path], 'X'), s,
				 "a route without the AS of the receiver is taken");
			check_of(!received(s, path) || bgp_own_as_kept(received(s, path)).kind ==
							       OWN_AS_ANSWER_DENIED,
				 s, "that the policy rejected it stays with the route");
		}
		run_queues();
		check_of(copy_says_nothing(received(s, EMPTY)), s, "a copy of it says so too");
		bgp_neighbor_af_allowas_in_unset(senders[s].peer, senders[s].afi, senders[s].safi);
		send_all(s);
		run_queues();
		check_of(bgp_own_as_kept(received(s, EMPTY)).kind == OWN_AS_ANSWER_SETTING, s,
			 "without a policy the setting holds");
	}
	policy_gone("COUNTED");
	end_case("the policy beside the setting at every receipt");
}

/*
 * The path has the AS of SAME twice. What the policy allows holds at receipt and in the
 * VRFs, before the setting, until the route comes again. By EVPN a VRF with another AS
 * than the receiving instance has nothing of it.
 */
static void allowed_case(void)
{
	static const struct own_as_allowance origin = { OWN_AS_ORIGIN };
	const struct own_as_allowance *one = &settings[1].allowance;
	const size_t path = 3;
	struct sender *from;
	bool same;
	size_t s;

	for (s = 0; s < SENDERS; s++) {
		from = &senders[s];
		/* the VRF SAME has the AS of the instance that receives */
		same = strmatch(from->as, importers[SAME].as);
		restart();
		gives_put("GIVES", OWN_AS_COUNT, 2, NULL);
		bgp_neighbor_af_allowas_in_set(from->peer, from->afi, from->safi, one, "GIVES");
		send_route(s, path);
		run_queues();
		check_of(!!received(s, path), s, "a policy allows more than the setting");
		if (same)
			check_of(is_imported(SAME, s, path), s, "a VRF is allowed the same");

		gives_put("GIVES", OWN_AS_COUNT, 1, NULL);
		import_all();
		run_queues();
		if (same)
			check_of(is_imported(SAME, s, path), s,
				 "it holds until the route comes again");
		send_route(s, path);
		run_queues();
		check_of(!received(s, path) && !is_imported(FAR, s, path), s,
			 "then the policy of now decides");

		/* the last AS is that of BLUE */
		gives_put("GIVES", OWN_AS_COUNT, 255, NULL);
		bgp_neighbor_af_allowas_in_set(from->peer, from->afi, from->safi, &origin, "GIVES");
		send_route(s, 1);
		run_queues();
		check_of(is_imported(BLUE, s, 1) == (from->safi != SAFI_EVPN), s,
			 "the AS of another tenant by EVPN is not allowed by any policy");
		bgp_neighbor_af_allowas_in_unset(from->peer, from->afi, from->safi);
		send_all(s);
		run_queues();
		policy_gone("GIVES");
	}
	end_case("what a policy allows holds in the VRFs too");
}

/*
 * The setting refuses a stored route that is not exported then. The VRFs are refused it
 * by their imports, once it is, and a setting that takes it asks all of them again.
 */
static void export_case(void)
{
	static const size_t of[] = { OF_RED, OF_DEF };
	size_t i, s;

	for (i = 0; i < array_size(of); i++) {
		s = of[i];
		restart();
		/* in the tree, whose commits would write it otherwise */
		leaves_of[s] = TWO;
		tree_apply();
		send_route(s, 4);
		run_queues();
		check_of(is_imported(FAR, s, 4), s, "the route is there");
		export_off = true;
		tree_apply();
		run_queues();
		check_of(!is_imported(FAR, s, 4), s, "it is not exported");
		leaves_of[s] = "\"allow-own-as\":0,";
		tree_apply();
		run_queues();
		export_off = false;
		tree_apply();
		run_queues();
		check_of(!is_imported(FAR, s, 4), s,
			 "an import is refused what receipt would refuse");
		leaves_of[s] = TWO;
		tree_apply();
		run_queues();
		check_of(is_imported(FAR, s, 4), s, "the setting takes it again");
	}
	end_case("a route that is exported while the setting refuses it");
}

/*
 * The session is up again with another own AS, and the routes from before are still there.
 * Path 1 has that AS, and no other one of the receiver.
 */
static void receiver_case(void)
{
	struct peer *peer;
	size_t s;

	for (s = 0; s < SENDERS; s++) {
		restart();
		peer = senders[s].peer;
		check_of(!peer_own_as_receiver_follow(peer, true) || is_imported(FAR, s, 1), s,
			 "the first session");
		send_route(s, 1);
		run_queues();
		check_of(is_imported(FAR, s, 1), s, "the route is there");

		/* as an attempt of dual-as */
		peer->change_local_as = 65010;
		import_all();
		run_queues();
		check_of(is_imported(FAR, s, 1), s, "an attempt decides nothing");
		check_of(peer_own_as_receiver_follow(peer, true), s, "the session has another AS");
		run_queues();
		check_of(received(s, 1) && !is_imported(FAR, s, 1), s,
			 "no VRF has what a receipt would not take");
		check_of(!peer_own_as_receiver_follow(peer, true), s, "the next one has the same");

		peer->change_local_as = 0;
		check_of(peer_own_as_receiver_follow(peer, true), s, "the first AS is back");
		run_queues();
		check_of(is_imported(FAR, s, 1), s, "and the route in the VRFs");

		/* without routes from before it is remembered alone */
		peer->change_local_as = 65010;
		check_of(peer_own_as_receiver_follow(peer, false), s, "a session without routes");
		peer->change_local_as = 0;
		peer_own_as_receiver_follow(peer, true);
		send_all(s);
		run_queues();
	}
	end_case("a session with another own AS over stored routes");
}

/* One change after the other, each with a version of its own, until left are left. */
static void versions_use(struct peer *peer, uint32_t left)
{
	const struct own_as_setting *setting = &peer->own_as[AFI_IP][SAFI_MULTICAST];

	vpn_leak_hold_take();
	do {
		vpn_leak_hold_note_own_as(peer, AFI_IP, SAFI_MULTICAST);
	} while (setting->version != OWN_AS_VERSION_NONE &&
		 setting->version < OWN_AS_VERSION_MAX - left);
	vpn_leak_hold_release();
}

/*
 * The versions come to their end. The import policy puts the AS of the receiver into the
 * path, so that one word of receipt decides: the stored path alone is refused.
 */
static void versions_case(void)
{
	static const uint32_t left[] = { OWN_AS_VERSIONS_LEFT / 2, 0 };
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	struct peer *other;
	char text[40];
	size_t i, s;

	for (s = 0; s < SENDERS; s++) {
		other = senders[!s].peer;
		for (i = 0; i < array_size(left); i++) {
			restart();
			snprintfrr(text, sizeof(text), "accept prepend %s", senders[s].as);
			policy_put("WRITES-OWN", text);
			assert(bgp_neighbor_af_route_map_set(senders[s].peer, senders[s].afi,
							     senders[s].safi, RMAP_IN,
							     "WRITES-OWN", &out) == BGP_CFG_OK);
			versions_use(other, left[i]);
			setting_write(s, 13);
			send_route(s, 0);
			run_queues();
			/* a change of another neighbor */
			versions_use(other, OWN_AS_VERSION_MAX);
			import_all();
			run_queues();
			check_of(is_imported(FAR, s, 0), s, "what receipt took is taken still");

			versions_use(other, left[i]);
			setting_write(s, 9);
			run_queues();
			check_of(!is_imported(FAR, s, 0), s, "a change is still one");
			versions_use(other, OWN_AS_VERSION_MAX);
			import_all();
			run_queues();
			check_of(!is_imported(FAR, s, 0), s, "what receipt has not judged is not");
			send_route(s, 0);
			run_queues();
			import_all();
			run_queues();
			check_of(is_imported(FAR, s, 0), s, "until it has");

			assert(bgp_neighbor_af_route_map_unset(senders[s].peer, senders[s].afi,
							       senders[s].safi, RMAP_IN,
							       &out) == BGP_CFG_OK);
			setting_write(s, 0);
			send_all(s);
			run_queues();
		}
	}
	end_case("the versions of the setting come to their end");
}

static void *address_value(const char *text)
{
	struct ipaddr *value = bgp_policy_value_new(sizeof(*value));

	assert(!str2ipaddr(text, value));
	return value;
}

/* A route by EVPN is asked about with the gateway IP that came with it. */
static void overlay_case(void)
{
	size_t s;

	condition_put("BY-GATEWAY", POLICY_ACCEPT, &bgp_policy_gateway_ip_address,
		      address_value("192.0.2.77"));
	/* its routes are of IPv4 */
	s = OF_L3VNI;
	restart();
	gateway = "192.0.2.77";
	bgp_neighbor_af_allowas_in_set(senders[s].peer, senders[s].afi, senders[s].safi,
				       &settings[2].allowance, "BY-GATEWAY");
	send_route(s, 4);
	check_of(!!received(s, 4), s, "the policy sees the gateway IP of a route that comes");
	gateway = "192.0.2.78";
	send_route(s, 4);
	check_of(!received(s, 4), s, "and that it is another one");
	gateway = NULL;
	send_route(s, 4);
	check_of(!received(s, 4), s, "and that there is none");
	bgp_neighbor_af_allowas_in_unset(senders[s].peer, senders[s].afi, senders[s].safi);
	send_all(s);
	run_queues();
	policy_gone("BY-GATEWAY");
	end_case("the gateway IP of a route and the policy beside the setting");
}

/* A neighbor is taken away and made again, with another setting: another neighbor. */
static void again_case(void)
{
	size_t path;

	restart();
	leaves_of[0] = TWO;
	commit(0, 2, "2 is set");
	send_all(0);
	run_queues();
	without_first = true;
	tree_apply();
	run_queues();
	/* it had no session, so its routes wait to be cleared: nobody takes them any more */
	import_all();
	run_queues();
	for (path = 0; path < PATHS; path++) {
		check(is_imported(BLUE, 0, path) == (!path || path == EMPTY) &&
			      is_imported(FAR, 0, path) == !strchr(paths[path], 'X'),
		      "a neighbor that has gone allows nothing");
		withdraw_route(0, path);
		senders[0].there[path] = false;
	}
	run_queues();
	without_first = false;
	leaves_of[0] = "";
	tree_apply();
	peers_find();
	setting_is(0, 0);
	send_all(0);
	run_queues();
	wrong = 0;
	expect_all("the neighbor is made again");
	check(!wrong, "the routes of the new neighbor have its setting");
	end_case("a neighbor is made again");
}

/*
 * The import policy writes the AS of the instance into the path, so a stored
 * path says more than receipt saw. Behind a change it is refused, and it comes
 * back with the same route from the neighbor.
 */
static void duplicate_case(void)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	const struct bgp_path_info *pi;
	char text[40];
	size_t s;

	for (s = 0; s < SENDERS; s++) {
		restart();
		snprintfrr(text, sizeof(text), "accept prepend %s", senders[s].as);
		policy_put("WRITES-OWN", text);
		assert(bgp_neighbor_af_route_map_set(senders[s].peer, senders[s].afi,
						     senders[s].safi, RMAP_IN, "WRITES-OWN",
						     &out) == BGP_CFG_OK);
		send_route(s, 0);
		run_queues();
		check_of(is_imported(FAR, s, 0), s, "the policy changes nothing for a VRF");
		import_all();
		run_queues();
		check_of(is_imported(FAR, s, 0), s, "nor for an import that is made again");

		setting_write(s, 9);
		run_queues();
		check_of(!is_imported(FAR, s, 0), s, "the stored path is judged behind a change");
		pi = received(s, 0);
		send_route(s, 0);
		check_of(pi && received(s, 0) == pi, s, "the same route comes again");
		run_queues();
		check_of(is_imported(FAR, s, 0), s, "and is imported again");

		if (s == OF_COPY) {
			setting_write(s, 13);
			run_queues();
			check_of(!is_imported(FAR, s, 0), s, "it is held back once more");
			router_mac_too = true;
			send_route(s, 0);
			run_queues();
			check_of(is_imported(FAR, s, 0), s,
				 "it comes with a community that its copy has not");
		}

		setting_write(s, 0);
		fault = DUPLICATE_LEFT_ALONE;
		send_route(s, 0);
		run_queues();
		check_of(!is_imported(FAR, s, 0), s, "a duplicate that is left alone is found");
		fault = NO_FAULT;

		assert(bgp_neighbor_af_route_map_unset(senders[s].peer, senders[s].afi,
						       senders[s].safi, RMAP_IN,
						       &out) == BGP_CFG_OK);
		setting_write(s, 0);
		router_mac_too = false;
	}
	end_case("a route that is held back comes again as it was");
}

/* zebra has the L3VNI of RED */
static struct zapi_evpn_name l3vni_name;

static void l3vni_said(void)
{
	struct zapi_evpn_l3_said said = { .own = { .octet = { 0x02, 0, 0, 0, 2, 1 } } };

	assert(red->vrf_id == RED_ID);
	str2ipaddr("192.0.2.1", &said.source);
	zapi_evpn_name_l3(&l3vni_name, "dc", "RED", L3VNI);
	bgp_model_evpn_l3vni_add(&l3vni_name, RED_ID, &said);
	bgp_evpn_import_finish(def);
	assert(red->l3vni == L3VNI);
}

int main(void)
{
	unsigned int runs;
	int i;

	model_process_startup();
	vrf_enable(vrf_get(RED_ID, "RED"));
	tree_apply();
	def = bgp_get_default();
	red = bgp_lookup_by_name("RED");
	assert(def && red);
	SET_FLAG(vrf_device.flags, IFF_UP | IFF_RUNNING);
	for (i = 0; i < IMPORTERS; i++) {
		target[i] = bgp_lookup_by_name(importers[i].name);
		assert(target[i]);
		target[i]->vrf_id = VRF_ID_FIRST + i;
	}
	l3vni_said();
	/* zebra would have answered: the labels of the exports are reserved */
	SET_FLAG(red->vpn_policy[AFI_IP].flags, BGP_VPN_POLICY_TOVPN_LABEL_MANUAL_REG);
	SET_FLAG(def->vpn_policy[AFI_IP].flags, BGP_VPN_POLICY_TOVPN_LABEL_MANUAL_REG);
	policy_put("DENY-ALL", "reject");
	policy_put("PERMIT-ALL", "accept");
	peers_find();

	policies_set();
	runs = matrix(false);
	printf("  %u runs of the matrix, %u comparisons wrong\n", runs, wrong);
	check(wrong == 0, "a VRF has what the settings of now say");
	end_case("each pair of events");
	faults_case();

	two_answers_case();
	later_importer_case();
	group_case();
	leaves_case();
	labeled_case();
	other_families_case();
	local_as_case();
	prepended_case();
	prepended_before_case();
	gate_case();
	kept_case();
	every_receipt_case();
	overlay_case();
	allowed_case();
	export_case();
	receiver_case();
	versions_case();
	again_case();
	duplicate_case();

	for (i = 0; i < IMPORTERS; i++) {
		bgp_rmap_bind(&target[i]->vpn_policy[AFI_IP].rmap[BGP_VPN_POLICY_DIR_FROMVPN],
			      NULL);
		bgp_rmap_bind(&target[i]->vpn_policy[AFI_IP6].rmap[BGP_VPN_POLICY_DIR_FROMVPN],
			      NULL);
		target[i]->vrf_id = VRF_UNKNOWN;
	}
	bgp_model_evpn_l3vni_del(&l3vni_name, RED_ID);
	model_process_shutdown();
	return failed ? 1 : 0;
}
