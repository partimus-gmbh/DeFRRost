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
 * IPv4 unicast neighbor 192.0.2.4. Every neighbor sends a route for each path
 * of paths[]. Their VRFs do not exist: they get a VRF ID by hand and a device
 * from the stand-in. The neighbors have no session: no route comes again but by
 * the program's own hand, as with a neighbor that is away.
 *
 * The matrix: every ordered pair of events, one after the other and both in one
 * leak hold, from each start. The answer it compares with is written here and
 * reads the paths as text. The faults run the same matrix with one call
 * swallowed or one answer wrong: it has to find each.
 */

#include <zebra.h>

#include "if.h"
#include "memory.h"
#include "prefix.h"
#include "printfrr.h"
#include "routemap.h"
#include "vrf.h"
#include "workqueue.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_aspath.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_label.h"
#include "bgpd/bgp_leak_hold.h"
#include "bgpd/bgp_mplsvpn.h"
#include "bgpd/bgp_neighbor_cfg.h"
#include "bgpd/bgp_own_as.h"
#include "bgpd/bgp_rd.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"

#include "tests/bgpd/test_bgp_model_process.h"
#include "tests/bgpd/test_bgp_vpn_own_as.h"

#define VRF_ID_FIRST 4242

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
	"65002",	   "65002 65010", "65002 65010 65002 65010",
	"65002 X 65010 X", "65002 X",	  "65002 65010 X",
};
#define PATHS array_size(paths)

/* A neighbor and what it has sent */
static struct sender {
	const char *address;
	/* of the instance that receives */
	const char *as;
	const char *rd;
	safi_t safi;
	struct bgp *bgp;
	struct peer *peer;
	size_t setting;
	/* receipt has the route, and judged it with the setting of now */
	bool there[PATHS];
	bool judged[PATHS];
} senders[] = {
	{ "192.0.2.2", "65001", "65002:2", SAFI_MPLS_VPN },
	{ "192.0.2.3", "65001", "65002:3", SAFI_MPLS_VPN },
	{ "192.0.2.9", "65020", "65001:7", SAFI_UNICAST },
	{ "192.0.2.4", "65001", "65001:5", SAFI_UNICAST },
};
#define SENDERS array_size(senders)
/* the one of RED, and the one of vrf default in unicast */
#define OF_RED 2
#define OF_DEF 3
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
	SAME_VERSION,
	WALK_ASKS_THE_VRFS_ALONE,
	IMPORT_ASKS_THE_VRF_ALONE,
	DUPLICATE_LEFT_ALONE,
};
static const char *const fault_names[] = {
	[NOT_NOTED] = "a change is not noted",
	[NOTED_BEFORE_THE_WRITE] = "a change is noted in front of the write",
	[NO_WALK] = "the release walks over nothing",
	[SAME_VERSION] = "a changed setting keeps its version",
	[WALK_ASKS_THE_VRFS_ALONE] = "the walk asks no receipt",
	[IMPORT_ASKS_THE_VRF_ALONE] = "an import asks no receipt",
};
static enum fault fault;

/* the setting in front of the write */
static struct own_as_allowance allowance_before;
/* a neighbor sends a route, and receipt asks for it */
static bool sending;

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
	if (fault != NO_WALK)
		__real_vpn_leak_allowance_walk(afi, first);
}

void __wrap_own_as_setting_changed(struct own_as_setting *setting, struct own_as_versions *versions)
{
	if (fault != SAME_VERSION)
		__real_own_as_setting_changed(setting, versions);
}

enum own_as_receipt __wrap_bgp_own_as_receipt(struct peer *peer, afi_t afi, safi_t safi,
					      struct bgp_dest *dest, struct attr *attr,
					      struct bgp_labels *labels)
{
	if (!sending && fault == IMPORT_ASKS_THE_VRF_ALONE)
		return OWN_AS_ACCEPTED;
	return __real_bgp_own_as_receipt(peer, afi, safi, dest, attr, labels);
}

bool __wrap_bgp_own_as_may_be_held_back(const struct peer *peer, afi_t afi, safi_t safi,
					const struct attr *attr, uint32_t version)
{
	return fault != DUPLICATE_LEFT_ALONE &&
	       __real_bgp_own_as_may_be_held_back(peer, afi, safi, attr, version);
}

enum own_as_ask __wrap_bgp_own_as_change_asks(struct peer *peer, afi_t afi, safi_t safi,
					      struct bgp_dest *dest, struct attr *attr,
					      struct bgp_labels *labels, uint32_t version)
{
	if (fault == WALK_ASKS_THE_VRFS_ALONE)
		return OWN_AS_ASK_IN_PATH;
	return __real_bgp_own_as_change_asks(peer, afi, safi, dest, attr, labels, version);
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
static const char *more_of[SENDERS] = { "", "", "", "" };
/* leaves of the family of each */
static const char *leaves_of[SENDERS] = { "", "", "", "" };
static bool without_first;

static const char *family_of(size_t s)
{
	return senders[s].safi == SAFI_UNICAST ? "ipv4-unicast" : "ipv4-vpn";
}

static void add_neighbor(struct fbuf *text, size_t s)
{
	bprintfrr(text, "{\"address\":\"%s\",%s\"remote-as\":65002,", senders[s].address,
		  more_of[s]);
	bprintfrr(text, "\"address-family\":{\"%s\":{%s\"admin-state\":\"enable\"}}}",
		  family_of(s), leaves_of[s]);
}

/* What exports the unicast routes of an instance, with the RD 65001:rd. */
static void add_export(struct fbuf *text, unsigned int rd)
{
	bprintfrr(text, "\"address-family\":{\"ipv4-unicast\":{");
	bprintfrr(text, "\"vpn-leaking\":{\"export-to-vpn\":true,\"export-label\":%u,", 100 + rd);
	bprintfrr(text, "\"export-route-distinguisher\":{\"as2\":{");
	bprintfrr(text, "\"administrator\":65001,\"assigned-number\":%u}},", rd);
	bprintfrr(text, "\"export-route-target\":{\"as2\":[{");
	bprintfrr(text, "\"global-admin\":65002,\"local-admin\":10}]}}}}");
}

static bool tree_committed(void)
{
	char buf[8192];
	struct fbuf text = { .buf = buf, .pos = buf, .len = sizeof(buf) - 1 };
	size_t i;

	bprintfrr(&text, "{\"frr-vrf:vrf\":[{\"name\":\"default\",\"type\":\"shared\",");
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
	bprintfrr(&text, "],");
	add_export(&text, 5);
	bprintfrr(&text, "}}");
	for (i = 0; i < IMPORTERS; i++) {
		bprintfrr(&text, ",{\"name\":\"%s\",\"type\":\"tenant\",\"frr-bgp:bgp\":{",
			  importers[i].name);
		bprintfrr(&text, "\"autonomous-system\":%s,\"address-family\":{\"ipv4-unicast\":{",
			  importers[i].as);
		bprintfrr(&text, "\"vpn-leaking\":{\"import-from-vpn\":%s,\"import-route-target\":",
			  i == BLUE && blue_off ? "false" : "true");
		bprintfrr(&text, "{\"as2\":[{\"global-admin\":65002,\"local-admin\":10}]}}}}}}");
	}
	bprintfrr(&text, ",{\"name\":\"RED\",\"type\":\"tenant\",\"frr-bgp:bgp\":{");
	bprintfrr(&text, "\"autonomous-system\":65020,\"router-id\":\"192.0.2.7\",");
	bprintfrr(&text, "\"ebgp-requires-policy\":false,%s\"neighbor\":[", red_more);
	add_neighbor(&text, OF_RED);
	bprintfrr(&text, "],");
	add_export(&text, 7);
	bprintfrr(&text, "}}]}");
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

	snprintfrr(text, sizeof(text), "10.%zu.%zu.0/24", s + 1, path);
	assert(str2prefix(text, &prefix));
	return prefix;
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
	struct prefix prefix = prefix_of(s, path);
	struct prefix_rd rd;

	assert(str2prefix_rd(from->rd, &rd));
	return bgp_safi_node_lookup(from->bgp->rib[AFI_IP][from->safi], from->safi, &prefix,
				    from->safi == SAFI_MPLS_VPN ? &rd : NULL);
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

/* The neighbor sends the route. Nobody answers for its next hop: it is reachable. */
static void send_route(size_t s, size_t path)
{
	struct sender *from = &senders[s];
	struct prefix prefix = prefix_of(s, path);
	const bool had = !!received(s, path), vpn = from->safi == SAFI_MPLS_VPN;
	struct bgp_attr_section section;
	struct bgp_path_info *pi;
	struct prefix_rd rd;
	struct bgp_dest *dest;
	struct attr attr;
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
		attr.mp_nexthop_len = BGP_ATTR_NHLEN_VPNV4;
		attr.nexthop = attr.mp_nexthop_global_in;
		bgp_attr_set_ecommunity(&attr,
					ecommunity_intern(
						ecommunity_str2com("65002:10",
								   ECOMMUNITY_ROUTE_TARGET, 0)));
	} else {
		attr.nexthop = from->peer->connection->su.sin.sin_addr;
		bgp_attr_set(&attr, BGP_ATTR_NEXT_HOP);
		attr.mp_nexthop_len = 0;
	}
	bgp_attr_section_begin(&section, &attr);
	encode_label(100, &label);
	bgp_set_valid_label(&label);
	sending = true;
	bgp_update(from->peer, &prefix, 0, &attr, AFI_IP, from->safi, ZEBRA_ROUTE_BGP,
		   BGP_ROUTE_NORMAL, vpn ? &rd : NULL, vpn ? &label : NULL, vpn ? 1 : 0, 0, NULL,
		   NULL);
	sending = false;
	bgp_attr_section_end(&section, &attr);
	bgp_attr_unintern_sub(&attr);

	pi = received(s, path);
	if (!pi)
		return;
	dest = dest_of(s, path);
	bgp_path_info_set_flag(dest, pi, BGP_PATH_VALID);
	/* a new one was not reachable when its export was asked for */
	if (!had && !vpn)
		vpn_leak_from_vrf_update(def, from->bgp, pi);
	bgp_dest_unlock_node(dest);
}

static void withdraw_route(size_t s, size_t path)
{
	const struct sender *from = &senders[s];
	struct prefix prefix = prefix_of(s, path);
	struct prefix_rd rd;
	mpls_label_t label = 0;

	assert(str2prefix_rd(from->rd, &rd));
	encode_label(100, &label);
	bgp_set_valid_label(&label);
	bgp_withdraw(from->peer, &prefix, 0, AFI_IP, from->safi, ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL,
		     &rd, &label, 1);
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

/* What a receipt with the setting of now says. */
static bool receipt_accepts(size_t s, size_t path)
{
	const struct setting *setting = &settings[senders[s].setting];
	static const struct own_as_allowance nothing = {};
	bool denied = setting->gate && strmatch(setting->gate, "DENY-ALL");
	char text[100];

	path_text(text, sizeof(text), s, path);
	return text_accepted(text, senders[s].as, denied ? &nothing : &setting->allowance);
}

/* What a VRF says: it does not know what the route-map permits, and takes no origin then. */
static bool importer_accepts(enum importer to, size_t s, size_t path)
{
	const struct setting *setting = &settings[senders[s].setting];
	static const struct own_as_allowance nothing = {};
	bool unknown = setting->gate && setting->allowance.kind == OWN_AS_ORIGIN;
	char text[100];

	path_text(text, sizeof(text), s, path);
	return text_accepted(text, importers[to].as, unknown ? &nothing : &setting->allowance);
}

static bool is_imported(enum importer to, size_t s, size_t path)
{
	struct prefix prefix = prefix_of(s, path);
	struct bgp_dest *dest = bgp_node_lookup(target[to]->rib[AFI_IP][SAFI_UNICAST], &prefix);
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
			      (senders[s].judged[path] || receipt_accepts(s, path));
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
		senders[s].there[path] = receipt_accepts(s, path);
		senders[s].judged[path] = true;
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
		bgp_neighbor_af_allowas_in_unset(from->peer, AFI_IP, from->safi);
	else
		bgp_neighbor_af_allowas_in_set(from->peer, AFI_IP, from->safi,
					       &settings[to].allowance, settings[to].gate);
}

/* Every import is taken away and made again. */
static void import_all(void)
{
	int to;

	for (to = 0; to < IMPORTERS; to++) {
		vpn_leak_to_vrf_withdraw_all(target[to], AFI_IP);
		vpn_leak_to_vrf_update_all(target[to], def, AFI_IP);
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

/* Every run, or up to the first wrong one. */
static unsigned int matrix(bool up_to_first)
{
	const unsigned int runs = EVENTS * EVENTS * 2 * array_size(starts);
	unsigned int run, pair;

	wrong = 0;
	for (run = 0; run < runs; run++) {
		pair = run / 2 / array_size(starts);
		matrix_run(pair / EVENTS, pair % EVENTS, run % 2,
			   starts[run / 2 % array_size(starts)]);
		if (up_to_first && wrong)
			return run + 1;
	}
	return runs;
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

/* an import policy that permits all and counts */
static enum route_map_cmd_result_t asked_match(void *rule, const struct prefix *prefix,
					       void *object)
{
	const struct bgp_path_info *path = object;

	asked[*(int *)rule]++;
	asked_other = asked_other || (asked_only && path->peer != asked_only);
	return RMAP_MATCH;
}

static void *asked_compile(const char *arg)
{
	int *rule = XMALLOC(MTYPE_ROUTE_MAP_COMPILED, sizeof(*rule));

	*rule = atoi(arg);
	return rule;
}

static void asked_free(void *rule)
{
	XFREE(MTYPE_ROUTE_MAP_COMPILED, rule);
}

static const struct route_map_rule_cmd asked_cmd = { "asked", asked_match, asked_compile,
						     asked_free };

static void policies_set(void)
{
	struct route_map_index *index;
	struct route_map *map;
	char name[20], arg[4];
	int to;

	for (to = 0; to < IMPORTERS; to++) {
		snprintfrr(name, sizeof(name), "ASKED-%d", to);
		snprintfrr(arg, sizeof(arg), "%d", to);
		map = route_map_get(name);
		index = route_map_index_get(map, RMAP_PERMIT, 10);
		if (!index->match_list.head)
			assert(route_map_add_match(index, "asked", arg, RMAP_EVENT_MATCH_ADDED) ==
			       RMAP_COMPILE_SUCCESS);
		target[to]->vpn_policy[AFI_IP].rmap[BGP_VPN_POLICY_DIR_FROMVPN] = map;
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

/* The route of every neighbor goes from "origin" to 1: receipt refuses it, a VRF accepts it. */
static void two_answers_case(void)
{
	size_t s;

	for (s = 0; s < SENDERS; s++) {
		restart();
		leaves_of[s] = ORIGIN;
		commit(s, 3, "origin is set");
		send_all(s);
		run_queues();
		check(!!received(s, 3), "receipt takes its AS at the origin");
		check(!is_imported(BLUE, s, 3), "a VRF whose AS stands in the middle does not");
		leaves_of[s] = ONE;
		commit(s, 1, "from origin to 1");
		check(!is_imported(BLUE, s, 3), "a route that receipt refuses now is not imported");
		leaves_of[s] = TWO;
		commit(s, 2, "from 1 to 2");
		check(is_imported(BLUE, s, 3), "a route that receipt accepts again is imported");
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
		check(is_imported(BLUE, 0, path) == !path &&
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
	struct route_map *map = route_map_get("WRITES-OWN");
	struct route_map_index *index = route_map_index_get(map, RMAP_PERMIT, 10);
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	const struct bgp_path_info *pi;
	const char *own;
	size_t s;

	for (s = 0; s < SENDERS; s++) {
		restart();
		own = senders[s].as;
		if (index->set_list.head)
			route_map_delete_set(index, "as-path prepend",
					     index->set_list.head->rule_str);
		assert(route_map_add_set(index, "as-path prepend", own) == RMAP_COMPILE_SUCCESS);
		assert(bgp_neighbor_af_route_map_set(senders[s].peer, AFI_IP, senders[s].safi,
						     RMAP_IN, "WRITES-OWN", map,
						     &out) == BGP_CFG_OK);
		send_route(s, 0);
		run_queues();
		check_of(is_imported(FAR, s, 0), s, "the policy changes nothing for a VRF");
		import_all();
		run_queues();
		check_of(is_imported(FAR, s, 0), s, "nor for an import that is made again");

		setting_write(s, 4);
		run_queues();
		check_of(!is_imported(FAR, s, 0), s, "the stored path is judged behind a change");
		pi = received(s, 0);
		send_route(s, 0);
		check_of(pi && received(s, 0) == pi, s, "the same route comes again");
		run_queues();
		check_of(is_imported(FAR, s, 0), s, "and is imported again");

		setting_write(s, 0);
		fault = DUPLICATE_LEFT_ALONE;
		send_route(s, 0);
		run_queues();
		check_of(!is_imported(FAR, s, 0), s, "a duplicate that is left alone is found");
		fault = NO_FAULT;

		assert(bgp_neighbor_af_route_map_unset(senders[s].peer, AFI_IP, senders[s].safi,
						       RMAP_IN, &out) == BGP_CFG_OK);
		setting_write(s, 0);
	}
	end_case("a route that is held back comes again as it was");
}

int main(void)
{
	unsigned int runs;
	int i;

	model_process_startup();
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
	red->vrf_id = VRF_ID_FIRST + IMPORTERS;
	/* zebra would have answered: the labels of the exports are reserved */
	SET_FLAG(red->vpn_policy[AFI_IP].flags, BGP_VPN_POLICY_TOVPN_LABEL_MANUAL_REG);
	SET_FLAG(def->vpn_policy[AFI_IP].flags, BGP_VPN_POLICY_TOVPN_LABEL_MANUAL_REG);
	route_map_install_match(&asked_cmd);
	route_map_index_get(route_map_get("DENY-ALL"), RMAP_DENY, 10);
	route_map_index_get(route_map_get("PERMIT-ALL"), RMAP_PERMIT, 10);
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
	again_case();
	duplicate_case();

	for (i = 0; i < IMPORTERS; i++) {
		target[i]->vpn_policy[AFI_IP].rmap[BGP_VPN_POLICY_DIR_FROMVPN] = NULL;
		target[i]->vrf_id = VRF_UNKNOWN;
	}
	red->vrf_id = VRF_UNKNOWN;
	model_process_shutdown();
	return failed ? 1 : 0;
}
