// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * An aggregate and the domains that its contributors have passed (D-PATH, RFC
 * 10039 section 5.3), on a model bgpd: the tenant RED has an aggregate, BLUE imports
 * from RED. Contributors of every kind come and go, and RED gets its domain id and
 * loses it: every sequence of STEPS of these, for an aggregate beside its routes, in
 * place of them, and in place of those that a map takes, which are all.
 *
 * After each step, by a second statement of the rules from what is there:
 * - where all contributors have passed the same domains the aggregate has their
 *   D-PATH, else none, and the Partial bit when the D-PATH of one of them has it;
 * - with an id and different domains it goes to no other domain: not into the
 *   fabric, and BLUE has no copy of it. BLUE's copy says whether it came over the fabric;
 * - a contributor is suppressed if the configuration wants it, but not where the
 *   aggregate stays. Without an id the domains suppress and release nothing.
 */

#include <zebra.h>

#include "printfrr.h"
#include "vrf.h"
#include "workqueue.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_af_cfg.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_copy.h"
#include "bgpd/bgp_dpath_path.h"
#include "bgpd/bgp_dpath_wire.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_mplsvpn.h"
#include "bgpd/bgp_path.h"
#include "bgpd/bgp_rd.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"

#include "tests/bgpd/test_bgp_policies.h"
#include "tests/bgpd/test_bgp_dpath_aggregate.h"
#include "tests/bgpd/test_bgp_model_process.h"

#define STEPS	5
#define RED_ID	11
#define BLUE_ID 12

static struct bgp *base, *red, *blue;
static struct prefix summary_prefix;

/* The kinds of contributors */
enum kind {
	/* made in RED */
	KIND_HOME,
	/* over the fabric of RED, from another leaf */
	KIND_FABRIC,
	/* the same, from the domain 65000:201 */
	KIND_GATEWAY,
	/* the same domain with another type */
	KIND_GATEWAY_TYPE,
	/* leaked into RED on this node, from the domain 65000:201 */
	KIND_LEAKED,
	/* the same, and its D-PATH came with the Partial bit */
	KIND_LEAKED_PARTIAL,
	/* nobody knows from where */
	KIND_UNKNOWN,
	KINDS,
};

/* The step that gives RED its id or takes it */
#define STEP_ID KINDS

static struct {
	struct bgp_path_info *path;
	/* what it was imported from */
	struct bgp_path_info *source;
} contributor[KINDS];
static bool has_id;

enum shape { SHAPE_BESIDE, SHAPE_IN_PLACE, SHAPE_MAP, SHAPES };
static const char *const shapes[SHAPES] = {
	[SHAPE_BESIDE] = "beside its routes",
	[SHAPE_IN_PLACE] = "in place of its routes",
	[SHAPE_MAP] = "in place of the routes of a map",
};

/* Every next hop is reachable, there is no zebra to ask */
struct bgp_path_nht_result __wrap_bgp_path_nht_sync(struct bgp_path_info *pi)
{
	return (struct bgp_path_nht_result){ .says = true, .valid = true };
}

static bool drain(struct bgp *bgp)
{
	struct event ev = { .arg = bgp->process_queue, .master = bm->master };
	bool ran = false;

	while (bgp->process_queue && !work_queue_empty(bgp->process_queue)) {
		event_cancel(&bgp->process_queue->event);
		work_queue_run(&ev);
		ran = true;
	}
	return ran;
}

static void drain_all(void)
{
	bool ran;

	do {
		ran = drain(red);
		ran = drain(blue) || ran;
		ran = drain(base) || ran;
	} while (ran);
}

static struct bgp_path_info *path_add(struct bgp *bgp, afi_t afi, safi_t safi,
				      const struct prefix *p, uint8_t sub_type, int isf,
				      bool partial, struct bgp_path_info *parent,
				      enum bgp_copy_kind copy)
{
	const struct bgp_dpath_domain domain = { { 65000, 201 }, isf };
	struct bgp_dpath_wire *written, *dpath;
	struct prefix_rd rd;
	struct bgp_dest *dest;
	struct bgp_path_info *pi;
	struct attr attr;

	assert(str2prefix_rd("65001:9", &rd));
	dest = bgp_afi_node_get(bgp->rib[afi][safi], afi, safi, p,
				safi == SAFI_UNICAST ? NULL : &rd);
	bgp_attr_default_set(&attr, bgp, BGP_ORIGIN_IGP);
	attr.nexthop.s_addr = htonl(0xc0000209);
	if (isf >= 0) {
		/* a gateway's came as octets, that of a leak was written here */
		dpath = written = bgp_dpath_wire_prepend(NULL, &domain);
		if (safi == SAFI_EVPN || (parent && copy == BGP_COPY_EVPN_IMPORT)) {
			dpath = bgp_dpath_wire_read(written->octets, written->size);
			bgp_dpath_wire_unintern(&written);
		}
		bgp_attr_set_dpath(&attr, dpath);
	}
	if (partial)
		bgp_attr_set_partial_attrs(&attr, 1ull << (BGP_ATTR_D_PATH - 1));
	pi = info_make(ZEBRA_ROUTE_BGP, sub_type, 0, bgp->peer_self, bgp_attr_intern(&attr), dest);
	bgp_path_info_flags_init(pi, BGP_PATH_VALID);
	if (parent) {
		bgp_path_info_extra_get(pi)->vrfleak =
			XCALLOC(MTYPE_BGP_ROUTE_EXTRA_VRFLEAK,
				sizeof(struct bgp_path_info_extra_vrfleak));
		bgp_path_info_leak_parent_set(pi, parent, copy, 0);
	}
	bgp_path_info_add(dest, pi);
	bgp_dest_unlock_node(dest);
	return pi;
}

static void comes(enum kind kind)
{
	struct prefix evpn = { .family = AF_EVPN, .prefixlen = EVPN_ROUTE_PREFIXLEN };
	struct bgp_path_info *source = NULL;
	const bool partial = kind == KIND_LEAKED_PARTIAL;
	char text[PREFIX2STR_BUFFER];
	struct prefix p;
	int isf = -1;

	snprintfrr(text, sizeof(text), "10.30.%d.0/24", kind + 1);
	assert(str2prefix(text, &p));
	evpn.u.prefix_evpn.route_type = BGP_EVPN_IP_PREFIX_ROUTE;
	evpn.u.prefix_evpn.prefix_addr.ip_prefix_length = p.prefixlen;
	SET_IPADDR_V4(&evpn.u.prefix_evpn.prefix_addr.ip);
	evpn.u.prefix_evpn.prefix_addr.ip.ipaddr_v4 = p.u.prefix4;
	if (kind == KIND_GATEWAY)
		isf = BGP_DPATH_ISF_EVPN;
	else if (kind == KIND_GATEWAY_TYPE || kind == KIND_LEAKED || partial)
		isf = BGP_DPATH_ISF_LOCAL;

	switch (kind) {
	case KIND_FABRIC:
	case KIND_GATEWAY:
	case KIND_GATEWAY_TYPE:
		source = path_add(base, AFI_L2VPN, SAFI_EVPN, &evpn, BGP_ROUTE_NORMAL, isf, false,
				  NULL, 0);
		break;
	case KIND_LEAKED:
	case KIND_LEAKED_PARTIAL:
		source = path_add(base, AFI_IP, SAFI_MPLS_VPN, &p, BGP_ROUTE_IMPORTED, isf,
				  partial, NULL, 0);
		bgp_path_info_extra_get(source)->vrfleak =
			XCALLOC(MTYPE_BGP_ROUTE_EXTRA_VRFLEAK,
				sizeof(struct bgp_path_info_extra_vrfleak));
		source->extra->vrfleak->bgp_orig = bgp_lock(blue);
		break;
	case KIND_HOME:
	case KIND_UNKNOWN:
	case KINDS:
		break;
	}
	contributor[kind].source = source;
	contributor[kind].path = path_add(red, AFI_IP, SAFI_UNICAST, &p,
					  kind == KIND_HOME ? BGP_ROUTE_NORMAL : BGP_ROUTE_IMPORTED,
					  isf, partial, source,
					  kind == KIND_LEAKED || partial ? BGP_COPY_VRF_IMPORT
									 : BGP_COPY_EVPN_IMPORT);
	bgp_process(red, contributor[kind].path->net, contributor[kind].path, AFI_IP, SAFI_UNICAST);
	vpn_leak_from_vrf_update(base, red, contributor[kind].path);
}

static void goes(enum kind kind)
{
	struct bgp_path_info *pi = contributor[kind].path, *source = contributor[kind].source;

	vpn_leak_from_vrf_withdraw(base, red, pi);
	bgp_path_info_mark_for_delete(pi->net, pi);
	bgp_process(red, pi->net, pi, AFI_IP, SAFI_UNICAST);
	drain_all();
	if (source)
		bgp_path_info_reap(source->net, source);
	contributor[kind].path = contributor[kind].source = NULL;
}

static void step(unsigned int which)
{
	const struct bgp_dpath_tenant none = {}, id = { true, { 65000, 101 } };

	if (which == STEP_ID) {
		has_id = !has_id;
		bgp_dpath_tenant_set(red, has_id ? &id : &none);
	} else if (contributor[which].path) {
		goes(which);
	} else {
		comes(which);
	}
	drain_all();
}

/* The live path of the prefix of the aggregate in bgp */
static struct bgp_path_info *summary_in(struct bgp *bgp)
{
	struct bgp_dest *dest = bgp_node_lookup(bgp->rib[AFI_IP][SAFI_UNICAST], &summary_prefix);
	struct bgp_path_info *pi;

	if (!dest)
		return NULL;
	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
		if (!CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
			break;
	bgp_dest_unlock_node(dest);
	return pi;
}

static bool dpath_is(const struct bgp_path_info *pi, const uint8_t *octets, size_t size,
		     uint16_t written)
{
	const struct bgp_dpath_wire *has = bgp_attr_get_dpath(pi->attr);

	return has ? has->size == size && !memcmp(has->octets, octets, size) &&
			       has->path.written == written
		   : !size;
}

/* What is wrong, NULL for nothing */
static const char *wrong(enum shape shape)
{
	const bool there[KINDS] = {
		!!contributor[0].path, !!contributor[1].path, !!contributor[2].path,
		!!contributor[3].path, !!contributor[4].path, !!contributor[5].path,
		!!contributor[6].path,
	};
	const bool here = there[KIND_HOME] || there[KIND_FABRIC];
	const bool over_evpn = there[KIND_GATEWAY], over_type = there[KIND_GATEWAY_TYPE];
	const bool elsewhere = over_evpn || over_type || there[KIND_LEAKED] ||
			       there[KIND_LEAKED_PARTIAL];
	const bool differ = (here && elsewhere) || there[KIND_UNKNOWN], stays = has_id && differ;
	const bool crossed = there[KIND_FABRIC] || over_evpn || over_type;
	/* one route that came with the domain is enough: the aggregate has passed it too */
	const uint16_t written = over_evpn || over_type || !elsewhere ? 0 : 1;
	struct bgp_path_info *summary = summary_in(red), *copy = summary_in(blue);
	/* RED's domain in front of the one of the contributors */
	uint8_t both[15] = { 2, 0, 0,	 0xfd, 0xe8, 0,	 101, crossed ? 70 : 0,
			     0, 0, 0xfd, 0xe8, 0,    201 };
	uint8_t one[8] = { 1, 0, 0, 0xfd, 0xe8, 0, 201 };
	struct bgp_dpath_from from;

	if (!summary != !(here || elsewhere || there[KIND_UNKNOWN]))
		return summary ? "an aggregate of nothing" : "no aggregate";
	if (!summary)
		return copy ? "a copy of no aggregate" : NULL;

	/* of two of one length the lower octets */
	one[7] = both[14] = over_type || !over_evpn ? 0 : 70;
	if (!dpath_is(summary, one, elsewhere && !differ ? sizeof(one) : 0, written))
		return "the D-PATH of the aggregate";
	if (!bgp_attr_partial(summary->attr, BGP_ATTR_D_PATH) !=
	    !(there[KIND_LEAKED_PARTIAL] && !differ))
		return "the Partial bit of the aggregate";
	from = bgp_dpath_from_of(summary);
	if ((from.origin == BGP_DPATH_NOT_KNOWN) != differ)
		return "where the aggregate comes from";
	if (!differ && from.crossed_fabric != crossed)
		return "whether the aggregate came over the fabric";
	if (bgp_dpath_path_stays(red, summary) != stays)
		return stays ? "it is announced" : "it is not announced";
	if (!copy != stays)
		return copy ? "BLUE has a copy" : "BLUE has no copy";
	if (copy && has_id) {
		if (!elsewhere)
			both[0] = 1;
		if (!dpath_is(copy, both, elsewhere ? 15 : 8, written + 1))
			return "the D-PATH of BLUE's copy";
	} else if (copy && !dpath_is(copy, one, elsewhere && !differ ? sizeof(one) : 0, written)) {
		return "the D-PATH of BLUE's copy without an id";
	}

	for (enum kind kind = 0; kind < KINDS; kind++) {
		const bool due = shape != SHAPE_BESIDE && !stays;

		if (there[kind] && bgp_path_suppressed(contributor[kind].path) != due)
			return due ? "a route is not suppressed" : "a route is suppressed";
	}
	return NULL;
}

static bool aggregate_set(enum shape shape)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	bool done;

	done = bgp_af_aggregate_set(red, AFI_IP, SAFI_UNICAST, &summary_prefix, NULL,
				    shape == SHAPE_IN_PLACE, AGGREGATE_AS_UNSET,
				    BGP_ORIGIN_UNSPECIFIED, false,
				    shape == SHAPE_MAP ? "ALL" : NULL, false, false, 0,
				    &out) == BGP_CFG_OK;
	bgp_cfg_out_fini(&out);
	return done;
}

/* Every sequence, as the digits of a number. Back to the start after each. */
static bool sequences(enum shape shape)
{
	unsigned int count = 1, bad = 0;

	for (unsigned int i = 0; i < STEPS; i++)
		count *= KINDS + 1;
	for (unsigned int number = 0; number < count && bad < 5; number++) {
		unsigned int rest = number;
		char said[100] = "";
		const char *found = NULL;

		for (unsigned int i = 0; i < STEPS && !found; i++, rest /= KINDS + 1) {
			step(rest % (KINDS + 1));
			snprintfrr(said + strlen(said), sizeof(said) - strlen(said), " %u",
				   rest % (KINDS + 1));
			found = wrong(shape);
		}
		if (found) {
			printf("  the steps%s: %s\n", said, found);
			bad++;
		}
		for (enum kind kind = 0; kind < KINDS; kind++)
			if (contributor[kind].path)
				step(kind);
		if (has_id)
			step(STEP_ID);
	}
	return !bad;
}

static void vrf_end(const char *name)
{
	struct vrf *vrf = vrf_lookup_by_name(name);
	struct bgp *held = vrf->info;

	vrf_delete(vrf);
	if (held)
		bgp_unlock(held);
}

int main(void)
{
	static const char tree[] =
		"{\"frr-vrf:vrf\":[{\"name\":\"default\",\"type\":\"shared\",\"frr-bgp:bgp\":{"
		"\"autonomous-system\":65001,\"router-id\":\"192.0.2.1\"}},"
		"{\"name\":\"RED\",\"linux-vrf\":\"RED\",\"type\":\"tenant\",\"frr-bgp:bgp\":{"
		"\"autonomous-system\":65001,\"address-family\":{\"ipv4-unicast\":{\"vpn-leaking\":{"
		"\"export-route-distinguisher\":{\"as2\":{\"administrator\":65001,"
		"\"assigned-number\":7}}}}}}},"
		"{\"name\":\"BLUE\",\"linux-vrf\":\"BLUE\",\"type\":\"tenant\",\"frr-bgp:bgp\":{"
		"\"autonomous-system\":65001,\"address-family\":{\"ipv4-unicast\":{\"vpn-leaking\":{"
		"\"import-from-instance\":[{\"instance\":\"RED\"}]}}}}}]}";
	int failed = 0;

	model_process_startup();
	vrf_enable(vrf_get(RED_ID, "RED"));
	vrf_enable(vrf_get(BLUE_ID, "BLUE"));
	if (!model_committed(tree)) {
		printf("the commit refused: %s\n", model_refusal());
		return 2;
	}
	base = bgp_get_default();
	red = bgp_lookup_by_name("RED");
	blue = bgp_lookup_by_name("BLUE");
	assert(base && red && blue && str2prefix("10.30.0.0/16", &summary_prefix));
	policy_put("ALL", "accept");
	drain_all();

	for (enum shape shape = 0; shape < SHAPES; shape++) {
		bool good = aggregate_set(shape) && sequences(shape);

		printf("an aggregate %s and the domains of its contributors: %s\n", shapes[shape],
		       good ? "OK" : "failed");
		failed |= !good;
	}
	model_committed(NULL);
	vrf_end("BLUE");
	vrf_end("RED");
	model_process_shutdown();
	if (bgp_dpath_wire_count()) {
		printf("%zu D-PATHs are left\n", bgp_dpath_wire_count());
		failed = 1;
	}
	return failed;
}
