// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * What an EVPN route may be in an IP-VRF: every combination of the facts
 * against a table written by hand, and every sequence of two wishes for the
 * copy of a route.
 */

#include <zebra.h>

#include "privs.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_attr_evpn.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_encap_types.h"
#include "bgpd/bgp_evpn_vrf_import.h"


/* bgpd's own files, which the communities are part of, want it */
struct zebra_privs_t bgpd_privs = {};

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

enum mac { MAC_MISSING, MAC_ZERO, MAC_MULTICAST, MAC_BROADCAST, MAC_OWN, MAC_GOOD, MACS };

static const struct ethaddr macs[MACS] = {
	[MAC_MULTICAST] = { { 0x01, 0x00, 0x5e, 0, 0, 1 } },
	[MAC_BROADCAST] = { { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff } },
	[MAC_OWN] = { { 0x02, 0, 0, 0, 0, 1 } },
	[MAC_GOOD] = { { 0x02, 0, 0, 0, 0, 2 } },
};

/* what the encapsulation communities name */
enum encap { ENCAP_NONE, ENCAP_VXLAN, ENCAP_OTHERS, ENCAPS };

#define BIT(n)	   (1u << (n))
#define ANY	   0xffu
#define UNUSABLE   (BIT(MAC_MISSING) | BIT(MAC_ZERO))
#define GROUP	   (BIT(MAC_MULTICAST) | BIT(MAC_BROADCAST))
#define NO	   BIT(false)
#define YES	   BIT(true)
#define OVERLAY(x) BIT(EVPN_VRF_IMPORT_OVERLAY_##x)

/* A row applies where every fact is in its set. The first row that applies counts. */
struct row {
	unsigned int macip, strips, own_site, local_segment, vpn_route;
	unsigned int mac, encap, label, overlay;
	enum evpn_vrf_import_answer answer;
	/* the copy has the route's router MAC, else none */
	bool with_mac;
};

/* clang-format off */
static const struct row table[] = {
	/* MAC/IP: what the IP-VRF and the place of the host say */
	{ YES, YES, ANY, ANY, ANY, ANY, ANY, ANY, ANY, EVPN_VRF_IMPORT_STRIPPED },
	{ YES, NO, YES, ANY, ANY, ANY, ANY, ANY, ANY, EVPN_VRF_IMPORT_OWN_SITE },
	{ YES, NO, NO, YES, ANY, ANY, ANY, ANY, ANY, EVPN_VRF_IMPORT_LOCAL_SEGMENT },
	/* IP prefix: one table or the other */
	{ NO, ANY, ANY, ANY, YES, ANY, ANY, ANY, ANY, EVPN_VRF_IMPORT_VPN_ROUTE },
	/* both */
	{ ANY, ANY, ANY, ANY, ANY, BIT(MAC_OWN), ANY, ANY, ANY, EVPN_VRF_IMPORT_OWN_MAC },
	/* IP prefix behind a gateway IP: nothing else of the route counts */
	{ NO, ANY, ANY, ANY, NO, ANY, ANY, ANY, OVERLAY(GATEWAY), EVPN_VRF_IMPORT, false },
	{ NO, ANY, ANY, ANY, NO, ANY, ANY, ANY, OVERLAY(GATEWAY_UNUSABLE), EVPN_VRF_IMPORT_BAD_GATEWAY },
	/* named, and VXLAN is not among them */
	{ ANY, ANY, ANY, ANY, ANY, ANY, BIT(ENCAP_OTHERS), ANY, ANY, EVPN_VRF_IMPORT_NOT_VXLAN },
	/* MAC/IP: the second label */
	{ YES, ANY, ANY, ANY, ANY, ANY, ANY, NO, ANY, EVPN_VRF_IMPORT_NO_LABEL2 },
	/* IP prefix: an overlay index to resolve, or no VNI */
	{ NO, ANY, ANY, ANY, ANY, ANY, ANY, ANY, OVERLAY(ESI) | OVERLAY(GATEWAY_ZERO), EVPN_VRF_IMPORT_NOT_DIRECT },
	{ NO, ANY, ANY, ANY, ANY, ANY, ANY, NO, OVERLAY(NONE), EVPN_VRF_IMPORT_NOT_DIRECT },
	/* the inner destination MAC of the frame to the VTEP */
	{ ANY, ANY, ANY, ANY, ANY, UNUSABLE, ANY, ANY, ANY, EVPN_VRF_IMPORT_NO_MAC },
	{ ANY, ANY, ANY, ANY, ANY, GROUP, ANY, ANY, ANY, EVPN_VRF_IMPORT_GROUP_MAC },
	{ ANY, ANY, ANY, ANY, ANY, BIT(MAC_GOOD), ANY, YES, ANY, EVPN_VRF_IMPORT, true },
};
/* clang-format on */

struct input {
	bool macip, strips, own_site, local_segment, vpn_route;
	enum mac mac;
	enum encap encap;
	bool label;
	enum evpn_vrf_import_overlay overlay;
};

static const struct row *row_of(const struct input *in)
{
	for (size_t i = 0; i < array_size(table); i++) {
		const struct row *row = &table[i];

		if ((row->macip & BIT(in->macip)) && (row->strips & BIT(in->strips)) &&
		    (row->own_site & BIT(in->own_site)) &&
		    (row->local_segment & BIT(in->local_segment)) &&
		    (row->vpn_route & BIT(in->vpn_route)) && (row->mac & BIT(in->mac)) &&
		    (row->encap & BIT(in->encap)) && (row->label & BIT(in->label)) &&
		    (row->overlay & BIT(in->overlay)))
			return row;
	}
	return NULL;
}

static void facts_of(const struct input *in, struct evpn_vrf_import_facts *facts)
{
	*facts = (struct evpn_vrf_import_facts){
		.macip = in->macip,
		.strips = in->strips,
		.own_site = in->own_site,
		.local_segment = in->local_segment,
		.vpn_route = in->vpn_route,
		.rmac = macs[in->mac],
		.own_rmac = in->mac == MAC_OWN,
		.encap_named = in->encap != ENCAP_NONE,
		.encap_vxlan = in->encap == ENCAP_VXLAN,
		.vni = in->label ? 4001 : 0,
		.overlay = in->overlay,
	};
}

static bool same_mac(const struct ethaddr *a, const struct ethaddr *b)
{
	return !memcmp(a, b, sizeof(*a));
}

static struct {
	bool as_table, mac_as_table, copies_sound, own_facts_only;
	unsigned int seen[EVPN_VRF_IMPORT_ANSWERS];
} judged = { true, true, true, true };

static void judge_one(const struct input *in)
{
	enum evpn_vrf_import_answer answer, other;
	struct evpn_vrf_import_facts facts;
	struct ethaddr rmac, other_rmac;
	const struct row *row;

	facts_of(in, &facts);
	/* the judge sets it in every case */
	memset(&rmac, 0xa5, sizeof(rmac));
	answer = evpn_vrf_import_judge(&facts, &rmac);
	row = row_of(in);
	if (!row || answer != row->answer) {
		judged.as_table = false;
		return;
	}
	judged.seen[answer]++;
	if (!same_mac(&rmac, row->with_mac ? &macs[in->mac] : &macs[MAC_ZERO]))
		judged.mac_as_table = false;
	if (answer == EVPN_VRF_IMPORT && same_mac(&rmac, &macs[MAC_OWN]))
		judged.copies_sound = false;
	if (answer == EVPN_VRF_IMPORT &&
	    (in->macip || in->overlay != EVPN_VRF_IMPORT_OVERLAY_GATEWAY) &&
	    (in->mac != MAC_GOOD || !in->label || in->encap == ENCAP_OTHERS ||
	     (!in->macip && in->overlay)))
		judged.copies_sound = false;
	/* what is not asked of the type changes nothing */
	if (in->macip) {
		facts.vpn_route = !facts.vpn_route;
		facts.overlay = (in->overlay + 1) % EVPN_VRF_IMPORT_OVERLAYS;
	} else {
		facts.strips = !facts.strips;
		facts.own_site = !facts.own_site;
		facts.local_segment = !facts.local_segment;
	}
	other = evpn_vrf_import_judge(&facts, &other_rmac);
	if (other != answer || !same_mac(&rmac, &other_rmac))
		judged.own_facts_only = false;
}

static void test_judge(void)
{
	/* the flags, the MAC, the encapsulations, the label and the overlay index as digits of one number */
	const unsigned int all = 32 * MACS * ENCAPS * 2 * EVPN_VRF_IMPORT_OVERLAYS;
	struct evpn_vrf_import_facts facts;
	bool every_answer = true;
	struct ethaddr rmac;

	for (unsigned int n = 0; n < all; n++) {
		const unsigned int flags = n % 32;
		unsigned int rest = n / 32;
		struct input in = {
			.macip = flags & 1,
			.strips = flags & 2,
			.own_site = flags & 4,
			.local_segment = flags & 8,
			.vpn_route = flags & 16,
		};

		in.mac = rest % MACS;
		rest /= MACS;
		in.encap = rest % ENCAPS;
		rest /= ENCAPS;
		in.label = rest % 2;
		rest /= 2;
		in.overlay = rest;
		judge_one(&in);
	}

	for (int i = 0; i < EVPN_VRF_IMPORT_ANSWERS; i++)
		every_answer = every_answer && judged.seen[i];
	check("the answer is the table's for every combination", judged.as_table);
	check("the router MAC of a copy is the table's, a refusal gives none", judged.mac_as_table);
	check("a copy without a gateway IP has a VNI, a usable router MAC and no overlay index",
	      judged.copies_sound);
	check("a fact of the other route type changes no answer", judged.own_facts_only);
	check("every answer is given", every_answer);

	/* nothing known of a route: no copy from it */
	memset(&facts, 0, sizeof(facts));
	facts.macip = true;
	facts.own_rmac = true;
	check("a router MAC of zero is never one of this node",
	      evpn_vrf_import_judge(&facts, &rmac) != EVPN_VRF_IMPORT_OWN_MAC);
}

/* the addresses at both ends of each range that names no host, and beside it */
static const struct {
	const char *text;
	bool host;
} addresses[] = {
	{ "0.0.0.0", false },
	{ "10.0.0.1", true },
	{ "126.255.255.255", true },
	{ "127.0.0.0", false },
	{ "127.255.255.255", false },
	{ "128.0.0.0", true },
	{ "169.253.255.255", true },
	{ "169.254.0.0", false },
	{ "169.254.255.255", false },
	{ "169.255.0.0", true },
	{ "223.255.255.255", true },
	{ "224.0.0.0", false },
	{ "239.255.255.255", false },
	{ "255.255.255.255", false },
	{ "::", false },
	{ "::1", false },
	{ "2001:db8::1", true },
	{ "fc00::1", true },
	{ "fe7f:ffff::1", true },
	{ "fe80::1", false },
	{ "febf:ffff::1", false },
	{ "ff02::1", false },
	{ "::ffff:10.0.0.1", false },
};

static void test_addresses(void)
{
	bool as_listed = true;

	for (size_t i = 0; i < array_size(addresses); i++) {
		struct ipaddr ip;

		assert(!str2ipaddr(addresses[i].text, &ip));
		if (ipaddr_is_remote_host(&ip) == addresses[i].host)
			continue;
		printf("  %s\n", addresses[i].text);
		as_listed = false;
	}
	check("an address of one host, seen from another node", as_listed);
}

/* one community of each kind that can stand in a route's list */
static const struct {
	uint8_t type, sub_type;
	uint16_t tunnel;
	bool names, vxlan;
} encap_kinds[] = {
	{ ECOMMUNITY_ENCODE_OPAQUE, ECOMMUNITY_OPAQUE_SUBTYPE_ENCAP, BGP_ENCAP_TYPE_VXLAN, true,
	  true },
	{ ECOMMUNITY_ENCODE_OPAQUE, ECOMMUNITY_OPAQUE_SUBTYPE_ENCAP, BGP_ENCAP_TYPE_GRE, true },
	{ ECOMMUNITY_ENCODE_OPAQUE, ECOMMUNITY_OPAQUE_SUBTYPE_ENCAP, BGP_ENCAP_TYPE_MPLS, true },
	/* reserved */
	{ ECOMMUNITY_ENCODE_OPAQUE, ECOMMUNITY_OPAQUE_SUBTYPE_ENCAP, 0 },
	/* not transitive */
	{ ECOMMUNITY_ENCODE_OPAQUE_NON_TRANS, ECOMMUNITY_OPAQUE_SUBTYPE_ENCAP,
	  BGP_ENCAP_TYPE_VXLAN },
	{ ECOMMUNITY_ENCODE_AS, ECOMMUNITY_ROUTE_TARGET, BGP_ENCAP_TYPE_VXLAN },
};

/* Every set of the communities, and no list at all. */
static void test_encaps(void)
{
	bool as_expected = true, named, vxlan;
	struct attr attr = {};

	bgp_attr_evpn_encaps(&attr, &named, &vxlan);
	check("a route without communities names no encapsulation", !named && !vxlan);

	for (unsigned int set = 0; set < BIT(array_size(encap_kinds)); set++) {
		struct ecommunity *ecom = ecommunity_new();
		bool want_named = false, want_vxlan = false;

		for (size_t i = 0; i < array_size(encap_kinds); i++) {
			struct ecommunity_val val = {};

			if (!(set & BIT(i)))
				continue;
			val.val[0] = encap_kinds[i].type;
			val.val[1] = encap_kinds[i].sub_type;
			val.val[7] = encap_kinds[i].tunnel;
			ecommunity_add_val(ecom, &val, false, false);
			want_named = want_named || encap_kinds[i].names;
			want_vxlan = want_vxlan || encap_kinds[i].vxlan;
		}
		bgp_attr_set_ecommunity(&attr, ecom);
		bgp_attr_evpn_encaps(&attr, &named, &vxlan);
		if (named != want_named || vxlan != want_vxlan)
			as_expected = false;
		ecommunity_free(&ecom);
	}
	check("the encapsulations of every set of communities", as_expected);
}

/* One path's copy as the caller keeps it: what is in it, and its state. */
struct copy {
	enum evpn_vrf_copy_state state;
	int content;
	/* route selection was asked */
	unsigned int queued;
};

/* 0: refused or ended, else the content of the wanted copy */
static enum evpn_vrf_copy_action wish(struct copy *copy, int content)
{
	enum evpn_vrf_copy_action action = evpn_vrf_copy_action(copy->state, content != 0,
								copy->content == content);

	switch (action) {
	case EVPN_VRF_COPY_NOTHING:
		return action;
	case EVPN_VRF_COPY_MAKE:
		assert(copy->state == EVPN_VRF_COPY_ABSENT);
		break;
	case EVPN_VRF_COPY_UPDATE:
		assert(copy->state == EVPN_VRF_COPY_LIVE);
		break;
	case EVPN_VRF_COPY_RESTORE:
		assert(copy->state == EVPN_VRF_COPY_REMOVED);
		break;
	case EVPN_VRF_COPY_REMOVE:
		assert(copy->state == EVPN_VRF_COPY_LIVE);
		copy->state = EVPN_VRF_COPY_REMOVED;
		copy->queued++;
		return action;
	}
	copy->state = EVPN_VRF_COPY_LIVE;
	copy->content = content;
	copy->queued++;
	return action;
}

static void reap(struct copy *copy)
{
	if (copy->state != EVPN_VRF_COPY_REMOVED)
		return;
	copy->state = EVPN_VRF_COPY_ABSENT;
	copy->content = 0;
}

static bool equals(const struct copy *copy, int content)
{
	if (!content)
		return copy->state != EVPN_VRF_COPY_LIVE;
	return copy->state == EVPN_VRF_COPY_LIVE && copy->content == content;
}

static void test_step(void)
{
	static const enum evpn_vrf_copy_action expected[EVPN_VRF_COPY_STATES][2][2] = {
		/* [state][wanted][same] */
		[EVPN_VRF_COPY_ABSENT] = { { EVPN_VRF_COPY_NOTHING, EVPN_VRF_COPY_NOTHING },
					   { EVPN_VRF_COPY_MAKE, EVPN_VRF_COPY_MAKE } },
		[EVPN_VRF_COPY_LIVE] = { { EVPN_VRF_COPY_REMOVE, EVPN_VRF_COPY_REMOVE },
					 { EVPN_VRF_COPY_UPDATE, EVPN_VRF_COPY_NOTHING } },
		[EVPN_VRF_COPY_REMOVED] = { { EVPN_VRF_COPY_NOTHING, EVPN_VRF_COPY_NOTHING },
					    { EVPN_VRF_COPY_RESTORE, EVPN_VRF_COPY_RESTORE } },
	};
	bool as_table = true, last_wins = true, quiet = true;

	for (int state = 0; state < EVPN_VRF_COPY_STATES; state++)
		for (int wanted = 0; wanted < 2; wanted++)
			for (int same = 0; same < 2; same++)
				if (evpn_vrf_copy_action(state, wanted, same) !=
				    expected[state][wanted][same])
					as_table = false;
	check("the step is the table's for every copy and wish", as_table);

	/* from every state, two wishes, with and without reaping before each */
	for (int state = 0; state < EVPN_VRF_COPY_STATES; state++)
		for (int first = 0; first < 3; first++)
			for (int second = 0; second < 3; second++)
				for (int reaps = 0; reaps < 4; reaps++) {
					struct copy copy = { .state = state,
							     .content = state ? 1 : 0 };
					unsigned int queued;

					if (reaps & 1)
						reap(&copy);
					wish(&copy, first);
					last_wins = last_wins && equals(&copy, first);
					if (reaps & 2)
						reap(&copy);
					queued = copy.queued;
					wish(&copy, second);
					last_wins = last_wins && equals(&copy, second);
					if (first == second && copy.queued != queued)
						quiet = false;
				}
	check("the copy equals the last wish after every sequence of two", last_wins);
	check("the same wish again does nothing", quiet);
}

int main(int argc, char **argv)
{
	test_addresses();
	test_encaps();
	test_judge();
	test_step();
	return failed;
}
