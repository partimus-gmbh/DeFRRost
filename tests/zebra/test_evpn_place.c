// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Where an L3 instance stands and what bgpd is told of it. The three
 * functions are asked with every combination of their facts. Then a model of
 * a node (two VXLAN devices, two bridges, SVIs, MAC-VLANs, two tenants with
 * an L3VNI and an endpoint each, bgpd and the kernel's rows) runs every sequence of three
 * events through them, and what has to be true behind each event is checked.
 * Each fault planted in the model has to be found.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/hash.h"
#include "lib/jhash.h"
#include "lib/memory.h"
#include "lib/printfrr.h"
#include "lib/typesafe.h"

#include "zebra/zebra_evpn_place.h"

DEFINE_MGROUP(TEST_L3_BIND, "test_evpn_place");
DEFINE_MTYPE_STATIC(TEST_L3_BIND, NODE, "States of the model");

static int failed;

static void result(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* the VRFs, never read by the functions */
static const struct vrf vrf_a, vrf_b, vrf_default;
#define A (&vrf_a)
#define B (&vrf_b)
#define D (&vrf_default)

static bool same_if(struct zevpn_if_id a, struct zevpn_if_id b)
{
	return a.ifindex == b.ifindex && a.incarnation == b.incarnation;
}

/* ---- the place and the word ---- */

#define VX  { 10, 1 }
#define BR  { 20, 2 }
#define V1  { 31, 3 }
#define V2  { 32, 4 }
#define VID 99

/* an instance that serves: its device in a bridge that filters, its SVI in its VRF */
static const struct zevpn_place_vlan one_svi[] = { { V1, VID, true, A } };
static struct zevpn_place_facts serving = {
	.kind = ZEVPN_INST_L3,
	.evpn = true,
	.transport = true,
	.tenant = A,
	.carriers = 1,
	.vxlan = { .id = VX,
		   .up = true,
		   .vlan = VID,
		   .stay = 5,
		   .source_fact = ZEVPN_FACT_VALUE,
		   .udp_port_fact = ZEVPN_FACT_VALUE,
		   .udp_port = 4789 },
	.bridge = { .id = BR, .filters = true, .up = true },
	.vlan_ifs = one_svi,
	.n_vlan_ifs = 1,
	.default_vrf = D,
};

static struct ipaddr address(const char *text)
{
	struct ipaddr ip;

	assert(!str2ipaddr(text, &ip));
	return ip;
}

/* None, that of the device above, one that differs in the port alone, and an IPv6 one */
static struct zevpn_inst_endpoint endpoints[4];

static void addresses_make(void)
{
	serving.vxlan.source = address("192.0.2.11");
	endpoints[1] = (struct zevpn_inst_endpoint){ "a", address("192.0.2.11"), 4789 };
	endpoints[2] = (struct zevpn_inst_endpoint){ "b", address("192.0.2.11"), 8472 };
	endpoints[3] = (struct zevpn_inst_endpoint){ "c", address("2001:db8::1"), 4789 };
}

/* "vxlan 10 bridge 20 vlan 99 svi 31 macvlan 0 up" */
static void decides(const char *name, const struct zevpn_place_facts *f, const char *want)
{
	struct zevpn_place p = zevpn_place_decide(f);
	const char *word = zevpn_word_name(p.word);
	char got[128];

	snprintfrr(got, sizeof(got), "vxlan %d bridge %d vlan %u svi %d macvlan %d %s",
		   p.vxlan.ifindex, p.bridge.ifindex, p.vlan, p.svi.ifindex, p.macvlan,
		   word			      ? word
		   : p.word == ZEVPN_PLACE_UP ? "up"
					      : "without a name");
	result(name, strmatch(got, want));
	if (!strmatch(got, want))
		printf("  got:  %s\n  want: %s\n", got, want);
}

#define DECIDES(name, want, ...)                                                                  \
	do {                                                                                      \
		struct zevpn_place_facts f = serving;                                             \
                                                                                                  \
		__VA_ARGS__;                                                                      \
		decides("place: " name, &f, want);                                                \
	} while (0)

static void places(void)
{
	static const struct zevpn_place_vlan down_first[] = { { V1, VID, false, A },
							      { V2, VID, true, A } };
	static const struct zevpn_place_vlan stranger_first[] = { { V1, VID, true, B },
								  { V2, VID, true, A } };
	static const struct zevpn_place_vlan both_up[] = { { V2, VID, true, A },
							   { V1, VID, true, A } };
	static const struct zevpn_place_vlan strangers[] = { { V2, VID, true, B },
							     { V1, VID, false, A } };
	static const struct zevpn_place_vlan other_vlan[] = { { V1, VID + 1, true, A } };
	static const struct zevpn_place_vlan no_vlan[] = { { V1, 0, true, A } };
	static const struct zevpn_place_vlan down[] = { { V1, VID, false, A } };
	static const struct zevpn_place_macvlan macvlans[] = { { 44, 31, true, A },
							       { 43, 31, true, A },
							       { 42, 31, false, A },
							       { 41, 31, true, B },
							       { 40, 32, true, A } };

	DECIDES("it serves", "vxlan 10 bridge 20 vlan 99 svi 31 macvlan 0 up");
	DECIDES("EVPN is off", "vxlan 10 bridge 20 vlan 99 svi 31 macvlan 0 evpn-disabled",
		f.evpn = false);
	DECIDES("no tenant", "vxlan 0 bridge 0 vlan 0 svi 0 macvlan 0 no-vrf", f.tenant = NULL);
	DECIDES("the transport is off",
		"vxlan 0 bridge 0 vlan 0 svi 0 macvlan 0 transport-disabled", f.tenant = NULL,
		f.transport = false);
	DECIDES("no device", "vxlan 0 bridge 0 vlan 0 svi 0 macvlan 0 no-vxlan-device",
		f.carriers = 0);
	DECIDES("two devices", "vxlan 0 bridge 0 vlan 0 svi 0 macvlan 0 ambiguous", f.carriers = 2);
	DECIDES("a link in another namespace",
		"vxlan 10 bridge 20 vlan 99 svi 31 macvlan 0 link-other-namespace",
		f.vxlan.link_other_ns = true);
	DECIDES("a device with another address than the endpoint's",
		"vxlan 10 bridge 20 vlan 99 svi 31 macvlan 0 endpoint-address",
		f.endpoint = endpoints[1], f.vxlan.source = address("192.0.2.12"));
	DECIDES("a device with another port than the endpoint's",
		"vxlan 10 bridge 20 vlan 99 svi 31 macvlan 0 endpoint-port",
		f.endpoint = endpoints[2]);
	DECIDES("a device whose port was not read",
		"vxlan 10 bridge 20 vlan 99 svi 31 macvlan 0 endpoint-unread",
		f.endpoint = endpoints[1], f.vxlan.udp_port_fact = ZEVPN_FACT_UNKNOWN);
	DECIDES("the endpoint's device", "vxlan 10 bridge 20 vlan 99 svi 31 macvlan 0 up",
		f.endpoint = endpoints[1]);
	DECIDES("the device is down",
		"vxlan 10 bridge 20 vlan 99 svi 31 macvlan 0 vxlan-device-down",
		f.vxlan.up = false);
	DECIDES("no bridge", "vxlan 10 bridge 0 vlan 99 svi 0 macvlan 0 no-bridge",
		f.bridge.id.ifindex = 0);
	DECIDES("the VLAN is blocked", "vxlan 10 bridge 20 vlan 99 svi 31 macvlan 0 vlan-blocked",
		f.vxlan.blocked = true);
	DECIDES("no VLAN", "vxlan 10 bridge 20 vlan 0 svi 0 macvlan 0 no-vlan", f.vxlan.vlan = 0,
		f.vlan_ifs = no_vlan);
	DECIDES("another VNI is on the VLAN",
		"vxlan 10 bridge 20 vlan 99 svi 31 macvlan 0 vlan-claimed-twice",
		f.vlan_taken = true);
	DECIDES("a bridge without filtering is the SVI",
		"vxlan 10 bridge 20 vlan 99 svi 20 macvlan 0 up", f.bridge.filters = false,
		f.bridge.vrf = A);
	DECIDES("a single device needs filtering",
		"vxlan 10 bridge 20 vlan 99 svi 20 macvlan 0 no-vlan", f.bridge.filters = false,
		f.bridge.vrf = A, f.vxlan.single = true);
	DECIDES("no SVI in the VLAN", "vxlan 10 bridge 20 vlan 99 svi 0 macvlan 0 no-svi",
		f.vlan_ifs = other_vlan);
	DECIDES("the SVI is down", "vxlan 10 bridge 20 vlan 99 svi 31 macvlan 0 svi-down",
		f.vlan_ifs = down);
	DECIDES("the SVI is in another VRF",
		"vxlan 10 bridge 20 vlan 99 svi 32 macvlan 0 vrf-mismatch", f.vlan_ifs = strangers,
		f.n_vlan_ifs = 2);
	DECIDES("an SVI that is up goes first", "vxlan 10 bridge 20 vlan 99 svi 32 macvlan 0 up",
		f.vlan_ifs = down_first, f.n_vlan_ifs = 2);
	DECIDES("one in the tenant's VRF too", "vxlan 10 bridge 20 vlan 99 svi 32 macvlan 0 up",
		f.vlan_ifs = stranger_first, f.n_vlan_ifs = 2);
	DECIDES("of two alike the lowest index", "vxlan 10 bridge 20 vlan 99 svi 31 macvlan 0 up",
		f.vlan_ifs = both_up, f.n_vlan_ifs = 2);
	DECIDES("the MAC-VLAN is up on the SVI and in its VRF, the lowest index",
		"vxlan 10 bridge 20 vlan 99 svi 31 macvlan 43 up", f.macvlan_ifs = macvlans,
		f.n_macvlan_ifs = 5);
}

/* The same devices under an L2 instance */
static void claim_words(void)
{
	static const bool want[ZEVPN_PLACE_WORDS] = {
		[ZEVPN_PLACE_UP] = true,	   [ZEVPN_PLACE_VLAN_CLAIMED_TWICE] = true,
		[ZEVPN_PLACE_NO_SVI] = true,	   [ZEVPN_PLACE_SVI_DOWN] = true,
		[ZEVPN_PLACE_VRF_MISMATCH] = true, [ZEVPN_PLACE_BRIDGE_UNSETTLED] = true,
	};
	bool ok = true;

	for (unsigned int word = 0; word < ZEVPN_PLACE_WORDS; word++)
		ok &= zevpn_place_claims(word) == want[word];
	result("claims: with each word that frames pass with", ok);
}

static void places_l2(void)
{
	static const struct zevpn_place_vlan own[] = { { V1, VID, true, A, true } };
	static const struct zevpn_place_vlan own_down[] = { { V1, VID, false, A, true } };
	static const struct zevpn_place_vlan foreign[] = { { V1, VID, true, B, true } };
	static const struct zevpn_place_vlan foreign_down[] = { { V1, VID, false, B, true } };
	static const struct zevpn_place_vlan in_default[] = { { V1, VID, true, D, true } };
	static const struct zevpn_place_vlan shared_number[] = { { V1, VID, true, A, false } };
	static const struct zevpn_place_vlan foreign_first[] = { { V1, VID, true, B, true },
								 { V2, VID, true, A, true } };
	static const struct zevpn_place_macvlan macvlan[] = { { 41, 31, true, A } };

#define L2(name, want, ...) DECIDES("L2, " name, want, f.kind = ZEVPN_INST_L2, ##__VA_ARGS__)
	L2("on the SVI of its VRF", "vxlan 10 bridge 20 vlan 99 svi 31 macvlan 0 up",
	   f.vlan_ifs = own);
	L2("it has no MAC-VLAN", "vxlan 10 bridge 20 vlan 99 svi 31 macvlan 0 up",
	   f.vlan_ifs = own, f.macvlan_ifs = macvlan, f.n_macvlan_ifs = 1);
	L2("the transport is off", "vxlan 10 bridge 20 vlan 99 svi 31 macvlan 0 transport-disabled",
	   f.vlan_ifs = own, f.transport = false);
	L2("the transport is off and it has no device",
	   "vxlan 0 bridge 0 vlan 0 svi 0 macvlan 0 transport-disabled", f.transport = false,
	   f.carriers = 0);
	L2("without an SVI", "vxlan 10 bridge 20 vlan 99 svi 0 macvlan 0 up", f.n_vlan_ifs = 0);
	L2("on an SVI that is down", "vxlan 10 bridge 20 vlan 99 svi 31 macvlan 0 up",
	   f.vlan_ifs = own_down);
	L2("an SVI in the VRF of another tenant",
	   "vxlan 10 bridge 20 vlan 99 svi 31 macvlan 0 vrf-mismatch", f.vlan_ifs = foreign);
	L2("one of another tenant that is down", "vxlan 10 bridge 20 vlan 99 svi 31 macvlan 0 up",
	   f.vlan_ifs = foreign_down);
	L2("an SVI that is in no VRF of its own", "vxlan 10 bridge 20 vlan 99 svi 31 macvlan 0 up",
	   f.vlan_ifs = in_default);
	L2("an SVI in a VRF whose number leads to another one",
	   "vxlan 10 bridge 20 vlan 99 svi 31 macvlan 0 vrf-mismatch", f.vlan_ifs = shared_number);
	L2("of two SVIs the one in its VRF", "vxlan 10 bridge 20 vlan 99 svi 32 macvlan 0 up",
	   f.vlan_ifs = foreign_first, f.n_vlan_ifs = 2);
	L2("another VNI is on the VLAN",
	   "vxlan 10 bridge 20 vlan 99 svi 31 macvlan 0 vlan-claimed-twice", f.vlan_ifs = own,
	   f.vlan_taken = true);
	L2("the VRF of its entry is not there", "vxlan 10 bridge 20 vlan 99 svi 31 macvlan 0 up",
	   f.tenant = NULL, f.vlan_ifs = in_default);
	L2("a device for one VNI needs no filtering",
	   "vxlan 10 bridge 20 vlan 0 svi 20 macvlan 0 up", f.vxlan.vlan = 0,
	   f.bridge.filters = false, f.bridge.vrf = A, f.bridge.vrf_found = true);
	L2("a single device needs it", "vxlan 10 bridge 20 vlan 0 svi 20 macvlan 0 no-vlan",
	   f.vxlan.vlan = 0, f.vxlan.single = true, f.bridge.filters = false, f.bridge.vrf = A,
	   f.bridge.vrf_found = true);
#undef L2
}

/*
 * An SVI of the walk: absent, down in either VRF, up in either, up in another VLAN,
 * up in the default VRF, up in the first VRF whose number leads to another one
 */
#define SVI_FORMS 8

static bool svi_of(unsigned int form, struct zevpn_if_id id, struct zevpn_place_vlan *svi)
{
	*svi = (struct zevpn_place_vlan){
		.id = id,
		.vlan = form == 5 ? VID + 1 : VID,
		.up = form >= 3,
		.vrf = form == 2 || form == 4 ? B
		       : form == 6	      ? D
					      : A,
		.vrf_found = form != 7,
	};
	return form != 0;
}

/* The first reason that holds, by a list and not by branches */
static enum zevpn_word word_of(const struct zevpn_place_facts *f,
			       const struct zevpn_place_vlan *svi)
{
	const bool l2 = f->kind == ZEVPN_INST_L2;
	const typeof(f->vxlan) *v = &f->vxlan;
	const bool wanted = f->endpoint.name[0];
	const bool same_source = !ipaddr_cmp(&v->source, &f->endpoint.source);
	const struct {
		enum zevpn_word word;
		bool holds;
	} words[] = {
		{ ZEVPN_PLACE_EVPN_DISABLED, !f->evpn },
		{ ZEVPN_PLACE_TRANSPORT_DISABLED, !f->transport },
		{ ZEVPN_PLACE_NO_VRF, !l2 && !f->tenant },
		{ ZEVPN_PLACE_AMBIGUOUS, f->carriers > 1 },
		{ ZEVPN_PLACE_NO_VXLAN_DEVICE, !f->carriers },
		{ ZEVPN_PLACE_LINK_OTHER_NAMESPACE, f->vxlan.link_other_ns },
		{ ZEVPN_PLACE_ENDPOINT_ADDRESS, wanted && v->source_fact == ZEVPN_FACT_NONE },
		{ ZEVPN_PLACE_ENDPOINT_ADDRESS,
		  wanted && v->source_fact == ZEVPN_FACT_VALUE && !same_source },
		{ ZEVPN_PLACE_ENDPOINT_PORT, wanted && v->udp_port_fact == ZEVPN_FACT_NONE },
		{ ZEVPN_PLACE_ENDPOINT_PORT, wanted && v->udp_port_fact == ZEVPN_FACT_VALUE &&
						     v->udp_port != f->endpoint.udp_port },
		{ ZEVPN_PLACE_ENDPOINT_UNREAD, wanted && v->source_fact == ZEVPN_FACT_UNKNOWN },
		{ ZEVPN_PLACE_ENDPOINT_UNREAD, wanted && v->udp_port_fact == ZEVPN_FACT_UNKNOWN },
		{ ZEVPN_PLACE_VXLAN_DEVICE_DOWN, !f->vxlan.up },
		{ ZEVPN_PLACE_NO_BRIDGE, !f->bridge.id.ifindex },
		{ ZEVPN_PLACE_VLAN_BLOCKED, f->vxlan.blocked },
		{ ZEVPN_PLACE_NO_VLAN, f->bridge.filters && !f->vxlan.vlan },
		{ ZEVPN_PLACE_NO_VLAN, !f->bridge.filters && f->vxlan.single },
		{ ZEVPN_PLACE_VLAN_CLAIMED_TWICE, f->vlan_taken },
		{ ZEVPN_PLACE_NO_SVI, !l2 && !svi },
		{ ZEVPN_PLACE_SVI_DOWN, !l2 && svi && !svi->up },
		{ ZEVPN_PLACE_VRF_MISMATCH, !l2 && svi && svi->vrf != f->tenant },
		{ ZEVPN_PLACE_VRF_MISMATCH, l2 && svi && svi->up && !svi->vrf_found },
		{ ZEVPN_PLACE_VRF_MISMATCH,
		  l2 && svi && svi->up && svi->vrf != f->tenant && svi->vrf != D },
	};

	for (size_t i = 0; i < array_size(words); i++)
		if (words[i].holds)
			return words[i].word;
	return ZEVPN_PLACE_UP;
}

/* The SVI by its rank: down, up in another VRF, up in the tenant's, then the index */
static const struct zevpn_place_vlan *svi_wanted(const struct zevpn_place_facts *f,
						 const struct zevpn_place_vlan *bridge)
{
	const struct zevpn_place_vlan *best = NULL, *svi;
	int best_rank = -1, rank;

	if (!f->bridge.id.ifindex)
		return NULL;
	if (!f->bridge.filters)
		return bridge;
	for (unsigned int i = 0; i < f->n_vlan_ifs && f->vxlan.vlan; i++) {
		svi = &f->vlan_ifs[i];
		if (svi->vlan != f->vxlan.vlan)
			continue;
		rank = (svi->up ? 1000 + (svi->vrf == f->tenant ? 1000 : 0) : 0) + 999 -
		       svi->id.ifindex;
		if (rank > best_rank) {
			best_rank = rank;
			best = svi;
		}
	}
	return best;
}

static bool decided_well(const struct zevpn_place_facts *f)
{
	const struct zevpn_place_vlan bridge = { f->bridge.id, 0, f->bridge.up, f->bridge.vrf,
						 f->bridge.vrf_found };
	const bool device = (f->tenant || f->kind == ZEVPN_INST_L2) && f->carriers == 1;
	const bool port = device && f->bridge.id.ifindex;
	const struct zevpn_place_vlan *svi = device ? svi_wanted(f, &bridge) : NULL;
	const struct zevpn_if_id none = {};
	const struct zevpn_place p = zevpn_place_decide(f);
	const bool endpoint = !f->endpoint.name[0] ||
			      (f->vxlan.source_fact == ZEVPN_FACT_VALUE &&
			       f->vxlan.udp_port_fact == ZEVPN_FACT_VALUE &&
			       !ipaddr_cmp(&f->vxlan.source, &f->endpoint.source) &&
			       f->vxlan.udp_port == f->endpoint.udp_port);
	/* frames pass there from the endpoint, and nobody else has the VLAN */
	const bool has = endpoint && !f->vxlan.link_other_ns && f->evpn && f->transport &&
			 (f->tenant || f->kind == ZEVPN_INST_L2) && port && f->vxlan.up &&
			 !f->vxlan.blocked &&
			 (f->bridge.filters ? f->vxlan.vlan != 0 : !f->vxlan.single) &&
			 !f->vlan_taken;

	return p.has == has && same_if(p.vxlan, device ? f->vxlan.id : none) &&
	       same_if(p.bridge, device ? f->bridge.id : none) &&
	       p.filters == (port && f->bridge.filters) && p.stay == (port ? f->vxlan.stay : 0) &&
	       p.svi_up == (svi && svi->up) && p.vlan == (device ? f->vxlan.vlan : 0) &&
	       same_if(p.svi, svi ? svi->id : none) && p.macvlan == 0 && p.word == word_of(f, svi);
}

static void every_place(void)
{
	const struct zevpn_if_id v1 = V1, v2 = V2;
	unsigned int wrong = 0, n = 0;

	for (unsigned int bits = 0; bits < 1 << 13; bits++)
		for (unsigned int carriers = 0; carriers < 3; carriers++)
			for (unsigned int svis = 0; svis < 2 * SVI_FORMS * SVI_FORMS; svis++) {
				struct zevpn_place_facts f = serving;
				struct zevpn_place_vlan vlan_ifs[2];
				bool turned = svis >= SVI_FORMS * SVI_FORMS;

				f.kind = bits & 2048 ? ZEVPN_INST_L2 : ZEVPN_INST_L3;
				f.evpn = bits & 1;
				f.transport = bits & 2;
				f.tenant = bits & 4 ? A : NULL;
				f.carriers = carriers;
				f.vxlan.up = bits & 8;
				f.vxlan.single = bits & 16;
				f.vxlan.link_other_ns = bits & 32;
				f.vxlan.vlan = bits & 64 ? VID : 0;
				f.vxlan.blocked = bits & 128;
				f.vlan_taken = bits & 4096;
				if (bits & 256)
					f.bridge.id = (struct zevpn_if_id){};
				f.bridge.filters = bits & 512;
				f.bridge.up = !(bits & 1024);
				f.bridge.vrf = svis % SVI_FORMS == 4   ? B
					       : svis % SVI_FORMS == 6 ? D
								       : A;
				f.bridge.vrf_found = svis % SVI_FORMS != 7;
				f.vlan_ifs = vlan_ifs;
				f.n_vlan_ifs = 0;
				if (svi_of(svis % SVI_FORMS, turned ? v2 : v1,
					   &vlan_ifs[f.n_vlan_ifs]))
					f.n_vlan_ifs++;
				if (svi_of(svis / SVI_FORMS % SVI_FORMS, turned ? v1 : v2,
					   &vlan_ifs[f.n_vlan_ifs]))
					f.n_vlan_ifs++;
				n++;
				wrong += !decided_well(&f);
			}
	printf("%u of %u combinations wrong\n", wrong, n);
	result("place: every combination of the facts", !wrong);
}

/* Every endpoint against every device, with each other reason beside it or without */
static void every_endpoint(void)
{
	const struct ipaddr sources[] = { address("0.0.0.0"),	  address("0.0.0.0"),
					  address("192.0.2.11"),  address("192.0.2.12"),
					  address("2001:db8::1"), address("2001:db8::2") };
	unsigned int wrong = 0, n = 0, up = 0;

	for (unsigned int form = 0; form < 4 * 6 * 4; form++)
		for (unsigned int bits = 0; bits < 1 << 9; bits++)
			for (unsigned int carriers = 0; carriers < 3; carriers++) {
				const unsigned int source = form / 4 % 6, port = form / 24;
				struct zevpn_place_facts f = serving;

				f.endpoint = endpoints[form % 4];
				f.vxlan.source_fact = MIN(source, ZEVPN_FACT_VALUE);
				f.vxlan.source = sources[source];
				f.vxlan.udp_port_fact = MIN(port, ZEVPN_FACT_VALUE);
				f.vxlan.udp_port = port == 2 ? 4789 : port == 3 ? 8472 : 0;
				f.kind = bits & 1 ? ZEVPN_INST_L2 : ZEVPN_INST_L3;
				f.evpn = !(bits & 2);
				f.tenant = bits & 4 ? NULL : A;
				f.carriers = carriers;
				f.vxlan.link_other_ns = bits & 8;
				f.vxlan.up = !(bits & 16);
				if (bits & 32)
					f.bridge.id = (struct zevpn_if_id){};
				f.vxlan.blocked = bits & 64;
				f.vlan_taken = bits & 128;
				f.n_vlan_ifs = bits & 256 ? 0 : 1;
				n++;
				wrong += !decided_well(&f);
				up += zevpn_place_decide(&f).word == ZEVPN_PLACE_UP;
			}
	/* 24 devices without an endpoint, one with each: L3, and L2 with and without its tenant */
	printf("%u of %u combinations wrong, %u serve\n", wrong, n, up);
	result("place: every endpoint against every device", !wrong && up == (24 + 3) * 3);
}

/* Which source bgpd may be told: that of the endpoint, any without one */
static void every_source(void)
{
	const struct ipaddr sources[] = {
		address("192.0.2.11"), address("192.0.2.12"), address("2001:db8::1"), {}
	};
	bool ok = true;

	for (unsigned int e = 0; e < 4; e++)
		for (unsigned int s = 0; s < 4; s++)
			ok &= zevpn_endpoint_has_source(&endpoints[e], &sources[s]) ==
			      (!e || (e == 3 ? s == 2 : s == 0));
	result("place: the source that bgpd may be told with an endpoint", ok);
}

/* The MAC of an endpoint goes with its address alone, whatever its port is */
static void every_router_mac(void)
{
	const struct ipaddr sources[] = {
		address("192.0.2.11"), address("192.0.2.12"), address("2001:db8::1"), {}
	};
	bool ok = true;

	for (unsigned int e = 0; e < 4; e++)
		for (unsigned int s = 0; s < 4; s++)
			for (uint8_t last = 0; last < 2; last++) {
				struct zevpn_inst_endpoint endpoint = endpoints[e];
				bool its = e && (e == 3 ? s == 2 : s == 0);
				struct ethaddr mac;

				endpoint.router_mac.octet[5] = last;
				mac = zevpn_endpoint_router_mac(&endpoint, &sources[s]);
				ok &= mac.octet[5] == (its ? last : 0);
			}
	result("place: the router MAC of an endpoint goes with its address", ok);
}

/* Two MAC-VLANs: absent, down, up in the SVI's VRF, up in another one, up on another interface */
static void every_macvlan(void)
{
	bool ok = true;

	for (unsigned int form = 0; form < 50; form++) {
		const unsigned int forms[] = { form % 5, form / 5 % 5 };
		struct zevpn_place_macvlan macvlans[2];
		struct zevpn_place_facts f = serving;
		ifindex_t want = 0;

		for (unsigned int i = 0; i < 2; i++) {
			ifindex_t index = 40 + (form >= 25 ? 1 - i : i);

			if (!forms[i])
				continue;
			macvlans[f.n_macvlan_ifs++] = (struct zevpn_place_macvlan){
				index, forms[i] == 4 ? 32 : 31, forms[i] > 1, forms[i] == 3 ? B : A
			};
			if (forms[i] == 2 && (!want || index < want))
				want = index;
		}
		f.macvlan_ifs = macvlans;
		ok &= zevpn_place_decide(&f).macvlan == want;
	}
	result("place: every pair of MAC-VLANs", ok);
}

/*
 * A declared instance that is not there: the first reason that holds, by a list. The
 * rows for which an L2 instance is due are those without a reason of their own.
 */
static void every_absent_word(void)
{
	static const enum zevpn_word own[] = {
		ZEVPN_PLACE_EVPN_DISABLED,
		ZEVPN_PLACE_TRANSPORT_DISABLED,
		ZEVPN_PLACE_AMBIGUOUS,
		ZEVPN_PLACE_NO_VXLAN_DEVICE,
	};
	static const enum zevpn_inst_kind kinds[] = { ZEVPN_INST_L2, ZEVPN_INST_L3,
						      ZEVPN_INST_CONSUMER };
	bool ok = true;

	/* every word that zevpn_place_decide() has for an L2 instance */
	for (enum zevpn_word facts = ZEVPN_PLACE_UP; facts < ZEVPN_PLACE_BRIDGE_UNSETTLED;
	     facts++) {
		bool has_own = false;

		if (facts == ZEVPN_PLACE_NO_VRF)
			continue;
		for (size_t i = 0; i < array_size(own); i++)
			has_own |= facts == own[i];
		for (unsigned int i = 0; i < array_size(kinds) * 4; i++) {
			const bool started = i & 1, read_ahead = i & 2;
			const bool l2 = kinds[i / 4] == ZEVPN_INST_L2;
			const struct {
				enum zevpn_word word;
				bool holds;
			} words[] = {
				{ ZEVPN_PLACE_STARTING, !started },
				{ facts, l2 && has_own },
				{ ZEVPN_PLACE_STARTING, l2 && read_ahead },
				{ ZEVPN_PLACE_NO_INSTANCE, true },
			};
			unsigned int first = 0;

			while (!words[first].holds)
				first++;
			ok &= zevpn_absent_word(kinds[i / 4], facts, started, read_ahead) ==
			      words[first].word;
		}
	}
	result("absent: every word of the facts, before the start and before the first read", ok);
}

static void every_word(void)
{
	bool ok = !zevpn_word_name(ZEVPN_PLACE_UP);

	for (enum zevpn_word i = ZEVPN_PLACE_UP + 1; i < ZEVPN_PLACE_WORDS; i++) {
		const char *name = zevpn_word_name(i);

		ok &= name != NULL;
		for (enum zevpn_word j = ZEVPN_PLACE_UP + 1; ok && j < i; j++)
			ok &= !strmatch(name, zevpn_word_name(j));
	}
	result("words: each has a name of its own, up has none", ok);
}

/* ---- what bgpd is told ---- */

static const struct zevpn_content content = {
	.vrf_id = 10,
	.l2 = {
		.source = { .ipa_type = IPADDR_V4, .ipaddr_v4.s_addr = 1 },
		.linux_vrf = "RED",
		.svi = ZAPI_EVPN_SVI_OUTSIDE,
	},
	.l3 = {
		.source = { .ipa_type = IPADDR_V4, .ipaddr_v4.s_addr = 1 },
		.own = { { 2, 0, 0, 0, 0, 1 } },
		.has_shared = true,
		.shared = { { 2, 0, 0, 0, 0, 2 } },
	},
};

static struct zevpn_content other_content(unsigned int field)
{
	struct zevpn_content other = content;

	switch (field) {
	case 1:
		other.l2.svi = ZAPI_EVPN_SVI_NO_VRF;
		break;
	case 2:
		other.l3.own.octet[5]++;
		break;
	case 3:
		other.l3.shared.octet[5]++;
		break;
	case 4:
		other.l3.has_shared = false;
		break;
	case 5:
		other.l2.source.ipaddr_v4.s_addr++;
		break;
	case 6:
		other.l2.group.s_addr++;
		break;
	case 7:
		other.vrf_id++;
		break;
	case 8:
		other.l3.source = (struct ipaddr){};
		break;
	case 9:
		other.l2.linux_vrf[0] = 'B';
		break;
	case 10:
		other.l2.svi = ZAPI_EVPN_SVI_ROUTED;
		break;
	}
	return other;
}

/* Every set of facts against the rule: the first that applies, in the order of the words */
static void every_svi_word(void)
{
	bool ok = true;

	for (unsigned int k = 0; k < 16; k++) {
		const struct zevpn_svi_facts f = {
			.tenant = k & 1,
			.up = k & 2,
			.vrf_runs = k & 4,
			.in_vrf = k & 8,
		};
		enum zapi_evpn_svi want = !(k & 1)   ? ZAPI_EVPN_SVI_NO_TENANT
					  : !(k & 2) ? ZAPI_EVPN_SVI_NONE
					  : !(k & 4) ? ZAPI_EVPN_SVI_NO_VRF
					  : !(k & 8) ? ZAPI_EVPN_SVI_OUTSIDE
						     : ZAPI_EVPN_SVI_ROUTED;

		ok &= zevpn_svi_word(&f) == want;
	}
	result("the word for an SVI: routed only up and in the VRF of its tenant", ok);
}

static void every_tell(void)
{
	static const char *const names[] = {
		"told: the same content again is told on request alone",
		"told: the VRF of the tenant is missing",
		"told: another MAC of the SVI",
		"told: another anycast MAC",
		"told: the same MAC, now an anycast one",
		"told: another source",
		"told: another group",
		"told: another VRF ends what was told first",
		"told: no source any more",
		"told: another Linux VRF",
		"told: another word for the SVI",
	};
	const enum zevpn_inst_kind l2 = ZEVPN_INST_L2, l3 = ZEVPN_INST_L3;
	bool first = true, over = true, l2_vrf = true;

	for (unsigned int field = 0; field < array_size(names); field++) {
		const struct zevpn_content now = other_content(field);
		struct zevpn_told told = { true, 7, content };
		enum zevpn_tell want = field == 7 ? ZEVPN_TELL_DEL
				       : field	  ? ZEVPN_TELL_ADD
						  : ZEVPN_TELL_NOTHING;

		result(names[field],
		       zevpn_place_tell(l3, &told, 7, &now, true, false) == want &&
			       zevpn_place_tell(l3, &told, 7, &now, true, true) ==
				       (field == 7 ? ZEVPN_TELL_DEL : ZEVPN_TELL_ADD));
		/* an L2 instance goes with its SVI into another VRF and its routes stay */
		l2_vrf &= zevpn_place_tell(l2, &told, 7, &now, true, false) ==
				  (field ? ZEVPN_TELL_ADD : ZEVPN_TELL_NOTHING) &&
			  zevpn_place_tell(l2, &told, 7, &now, true, true) == ZEVPN_TELL_ADD;
		for (enum zevpn_inst_kind kind = l2; kind <= l3; kind++)
			for (unsigned int asked = 0; asked < 2; asked++) {
				/* down: the end once, to the session that was told */
				told.there = true;
				over &= zevpn_place_tell(kind, &told, 7, &now, false, asked) ==
						ZEVPN_TELL_DEL &&
					zevpn_place_tell(kind, &told, 8, &now, false, asked) ==
						ZEVPN_TELL_NOTHING;
				first &= zevpn_place_tell(kind, &told, 8, &now, true, asked) ==
					 ZEVPN_TELL_ADD;
				told.there = false;
				over &= zevpn_place_tell(kind, &told, 7, &now, false, asked) ==
					ZEVPN_TELL_NOTHING;
				first &= zevpn_place_tell(kind, &told, 7, &now, true, asked) ==
					 ZEVPN_TELL_ADD;
			}
	}
	result("told: an L2 instance is told each change without an end", l2_vrf);
	result("told: a session that was told nothing gets it", first);
	result("told: the end goes once, to the session that was told", over);
}

/* ---- what a look has to do ---- */

/* Where an instance may stand: a device in two lives and a second one, and so on */
#define STANDS (4 * 3 * 2 * 3 * 2 * 2 * 2 * 2)

static struct zevpn_stand stand_of(unsigned int n, unsigned int more)
{
	static const struct zevpn_if_id vxlans[] = { {}, { 10, 1 }, { 10, 2 }, { 11, 3 } };
	static const struct zevpn_if_id bridges[] = { {}, { 20, 4 }, { 20, 5 } };
	static const struct zevpn_if_id svis[] = { {}, { 31, 6 }, { 31, 7 } };
	struct zevpn_stand s = {
		.place = { .vxlan = vxlans[n % 4],
			   .bridge = bridges[n / 4 % 3],
			   .vlan = VID + n / 12 % 2,
			   .svi = svis[n / 24 % 3],
			   .macvlan = more & 1 ? 41 : 0,
			   .word = n / 72 % 2	 ? ZEVPN_PLACE_UP
				   : n / 576 % 2 ? ZEVPN_PLACE_SVI_DOWN
						 : ZEVPN_PLACE_VLAN_CLAIMED_TWICE,
			   .has = n / 576 % 2,
			   .filters = n / 144 % 2,
			   .stay = n / 288 % 2 },
		/* a device is of one kind as long as it lives */
		.single = n % 4 >= 2,
		.svi_vrf = more & 2 ? B : A,
	};

	s.svi_mac.octet[5] = !!(more & 4);
	s.vxlan_mac.octet[5] = !!(more & 8);
	return s;
}

/* The change from h to n asks for what the rules say, the first letter of what it does not */
static char moved_ill(const struct zevpn_stand *h, const struct zevpn_stand *n)
{
	const struct zevpn_l3_moves m = zevpn_l3_moves(h, n);
	const bool device = !same_if(h->place.vxlan, n->place.vxlan);
	const bool svi = !same_if(h->place.svi, n->place.svi);
	const bool rows = device || !same_if(h->place.bridge, n->place.bridge) ||
			  h->place.vlan != n->place.vlan || h->place.filters != n->place.filters ||
			  h->place.stay != n->place.stay || h->place.has != n->place.has;
	const bool lost = h->place.has && !n->place.has;
	/* the single device that carries it while it is up, nothing else is offered or held */
	const bool on = h->place.word == ZEVPN_PLACE_UP && h->single && h->place.vxlan.ifindex;
	const bool on_now = n->place.word == ZEVPN_PLACE_UP && n->single && n->place.vxlan.ifindex;
	const bool new_mac = memcmp(&h->vxlan_mac, &n->vxlan_mac, ETH_ALEN);

	if (m.release != ((device || lost) && h->single && h->place.vxlan.ifindex))
		return 'r';
	if (m.macs != rows)
		return 'm';
	if (m.write != (rows || svi || h->place.macvlan != n->place.macvlan ||
			h->place.word != n->place.word))
		return 'w';
	if (m.hops !=
	    (svi || h->svi_vrf != n->svi_vrf || memcmp(&h->svi_mac, &n->svi_mac, ETH_ALEN) ||
	     (h->place.word != ZEVPN_PLACE_UP && n->place.word == ZEVPN_PLACE_UP)))
		return 'h';
	if (m.leftovers != (device && n->place.vxlan.ifindex))
		return 'l';
	if (m.hold != (on_now && (!on || device)))
		return 'o';
	if (m.neighbors != (on_now && (!on || device || new_mac)))
		return 'n';
	return 0;
}

/* an instance that is up has a device and its place */
static bool stand_is(const struct zevpn_stand *s)
{
	return (s->place.vxlan.ifindex && s->place.has) || s->place.word != ZEVPN_PLACE_UP;
}

static void every_move(void)
{
	static const char *const names[] = {
		"r moves: the references are given back at the device that is left and at a loss",
		"m moves: the router MACs' rows go with the device, the bridge and the VLAN it has",
		"w moves: what differs is written",
		"h moves: the next hops go with the SVI, its VRF and its MAC, and come with up",
		"l moves: leftovers are looked for at a device that is new",
		"o moves: references are taken when it is up on a single device",
		"n moves: a new MAC of the single device brings its neighbors again",
		"f moves: the offer goes with up and with the device",
	};
	unsigned int ill[256] = {};

	for (unsigned int from = 0; from < STANDS; from++)
		for (unsigned int to = 0; to < STANDS; to++)
			for (unsigned int more = 0; more < 16; more++) {
				const struct zevpn_stand h = stand_of(from, 0);
				const struct zevpn_stand n = stand_of(to, more);

				if (stand_is(&h) && stand_is(&n))
					ill[(uint8_t)moved_ill(&h, &n)]++;
			}
	for (size_t i = 0; i < array_size(names); i++)
		result(names[i] + 2, !ill[(uint8_t)names[i][0]]);
}

/* ---- one look of an L2 instance, from every place to every other ---- */

#define L2_PLACES (3 * 3 * 2 * 2 * 3 * 3 * 2 * 3)

static struct zevpn_place l2_place(unsigned int n)
{
	static const struct zevpn_if_id vxlans[] = { {}, { 10, 1 }, { 10, 2 } };
	static const struct zevpn_if_id bridges[] = { {}, { 20, 4 }, { 21, 5 } };
	static const struct zevpn_if_id svis[] = { {}, { 31, 6 }, { 32, 7 } };
	static const enum zevpn_word words[] = { ZEVPN_PLACE_UP, ZEVPN_PLACE_VLAN_BLOCKED,
						 ZEVPN_PLACE_VRF_MISMATCH };

	return (struct zevpn_place){
		.vxlan = vxlans[n % 3],
		.bridge = bridges[n / 3 % 3],
		.filters = n / 9 % 2,
		.stay = n / 18 % 2,
		.vlan = n / 36 % 3 ? VID + n / 36 % 3 : 0,
		.svi = svis[n / 108 % 3],
		.svi_up = n / 324 % 2,
		.word = words[n / 648 % 3],
		.has = n / 648 % 3 != 1,
	};
}

/* What zevpn_place_decide() can say: nothing stands on what is not there */
static bool l2_place_is(const struct zevpn_place *p)
{
	const bool vxlan = p->vxlan.ifindex, bridge = p->bridge.ifindex, svi = p->svi.ifindex;

	return (vxlan || (!bridge && !p->vlan)) && (bridge || (!p->filters && !p->stay && !svi)) &&
	       (svi || !p->svi_up) &&
	       (p->word != ZEVPN_PLACE_UP || (bridge && !p->filters == !p->vlan)) &&
	       (p->word != ZEVPN_PLACE_VRF_MISMATCH || (p->svi_up && !p->filters == !p->vlan));
}

/* the port and the VLAN that MACs are learned at, none: no MACs are there */
static bool l2_same_port(const struct zevpn_place *a, const struct zevpn_place *b)
{
	return same_if(a->vxlan, b->vxlan) && same_if(a->bridge, b->bridge) &&
	       a->filters == b->filters && a->stay == b->stay && a->vlan == b->vlan &&
	       a->has == b->has;
}

/* An instance with its hosts, and what bgpd has of it */
struct l2_node {
	struct zevpn_place held;
	/* where they were read */
	bool macs, neighbors;
	struct zevpn_place macs_at, neighbors_at;
	struct zevpn_told told;
	uint32_t session;
	struct {
		bool there;
		struct zevpn_content content;
	} bgpd;
};

static struct zevpn_content l2_content(const struct zevpn_place *p)
{
	return (struct zevpn_content){
		.l2.svi = p->svi_up ? ZAPI_EVPN_SVI_ROUTED : ZAPI_EVPN_SVI_NONE,
	};
}

/* It stood there and nothing was open. told: 0 this bgpd, 1 the one before, 2 none was there */
static struct l2_node l2_node_at(const struct zevpn_place *held, unsigned int told)
{
	const bool up = held->word == ZEVPN_PLACE_UP;
	struct l2_node n = {
		.held = *held,
		.macs = up,
		.macs_at = *held,
		.neighbors = up && held->svi_up,
		.neighbors_at = *held,
		.told = { .there = up && told < 2, .session = 7, .content = l2_content(held) },
		.session = told ? 8 : 7,
	};

	n.bgpd.there = up && !told;
	n.bgpd.content = l2_content(held);
	return n;
}

/* The look, in the order of zevpn_l2_look(). unsettled: the endpoint has no pair. */
static unsigned int l2_look(struct l2_node *n, struct zevpn_place now, bool asked, bool unsettled)
{
	const struct zevpn_place held = n->held;
	const struct zevpn_l2_moves place = zevpn_l2_moves(&held, &now);
	const struct zevpn_content now_says = l2_content(&now);
	struct zevpn_l2_moves up;
	unsigned int sent = 0;

	if (place.rows)
		n->macs = false;
	if (place.svi)
		n->neighbors = false;
	if (place.write)
		n->held = now;
	if (now.word == ZEVPN_PLACE_UP && unsettled)
		n->held.word = now.word = ZEVPN_PLACE_BRIDGE_UNSETTLED;
	if (now.word != ZEVPN_PLACE_UP)
		n->macs = n->neighbors = false;
	up = zevpn_l2_moves(&held, &now);
	switch (zevpn_place_tell(ZEVPN_INST_L2, &n->told, n->session, &now_says,
				 now.word == ZEVPN_PLACE_UP, asked)) {
	case ZEVPN_TELL_NOTHING:
		break;
	case ZEVPN_TELL_ADD:
		sent++;
		n->bgpd.there = true;
		n->bgpd.content = now_says;
		n->told = (struct zevpn_told){ true, n->session, now_says };
		break;
	case ZEVPN_TELL_DEL:
		sent++;
		n->bgpd.there = n->told.there = false;
		break;
	}
	if (up.read_hosts) {
		sent++;
		n->macs = true;
		n->macs_at = now;
	}
	if (up.read_neighbors) {
		sent++;
		n->neighbors = true;
		n->neighbors_at = now;
	}
	return sent;
}

/* The first letter of what is not as a zebra that starts now would have it */
static char l2_stands_ill(const struct l2_node *n, const struct zevpn_place *now, bool unsettled)
{
	const bool up = now->word == ZEVPN_PLACE_UP && !unsettled;
	const struct zevpn_content now_says = l2_content(now);

	if (n->held.word != (now->word == ZEVPN_PLACE_UP && unsettled ? ZEVPN_PLACE_BRIDGE_UNSETTLED
								      : now->word) ||
	    !l2_same_port(&n->held, now) || !same_if(n->held.svi, now->svi) ||
	    n->held.svi_up != now->svi_up)
		return 'w';
	if (n->macs != up || (up && !l2_same_port(&n->macs_at, now)))
		return 'm';
	if (n->neighbors != (up && now->svi_up) ||
	    (n->neighbors && !same_if(n->neighbors_at.svi, now->svi)))
		return 'n';
	if (n->bgpd.there != up || (up && n->bgpd.content.l2.svi != now_says.l2.svi))
		return 'b';
	return 0;
}

static void every_l2_look(void)
{
	static const char *const names[] = {
		"w L2 look: what is held is the place of now",
		"m L2 look: the MACs are those of the port and the VLAN of now",
		"n L2 look: the neighbors are those of the SVI that is in use now",
		"b L2 look: bgpd has it exactly if it serves, with the content of now",
		"s L2 look: a second one says and reads nothing",
		"l L2 look: leftovers are looked for on a new device and in a new VLAN",
		"r L2 look: rows are looked at exactly if the place is another one",
	};
	static struct zevpn_place at[L2_PLACES];
	unsigned int ill[256] = {}, n_at = 0, n = 0;

	for (unsigned int i = 0; i < L2_PLACES; i++) {
		at[n_at] = l2_place(i);
		n_at += l2_place_is(&at[n_at]);
	}
	for (unsigned int from = 0; from < n_at; from++)
		for (unsigned int to = 0; to < n_at; to++) {
			const struct zevpn_place *h = &at[from], *now = &at[to];
			const struct zevpn_l2_moves m = zevpn_l2_moves(h, now);
			const bool same = l2_same_port(h, now);

			if (m.rows == same || m.svi != (!same || !same_if(h->svi, now->svi) ||
							h->svi_up != now->svi_up))
				ill['r']++;
			if (m.leftovers !=
			    (now->vxlan.ifindex && (!same_if(h->vxlan, now->vxlan) ||
						    (now->vlan && now->vlan != h->vlan))))
				ill['l']++;
			for (unsigned int form = 0; form < 12; form++) {
				struct l2_node node = l2_node_at(h, form % 3);
				const bool asked = form / 3 % 2, unsettled = form / 6;

				l2_look(&node, *now, asked, unsettled);
				ill[(uint8_t)l2_stands_ill(&node, now, unsettled)]++;
				/* the endpoint's word is taken again each time */
				ill['s'] += l2_look(&node, *now, false, unsettled) != 0;
				n++;
			}
		}
	printf("%u looks between %u places\n", n, n_at);
	for (size_t i = 0; i < array_size(names); i++)
		result(names[i] + 2, !ill[(uint8_t)names[i][0]]);
}

/* ---- the model ---- */

enum fault {
	FAULT_NONE,
	FAULT_OLD_SVI_KEPT,
	FAULT_ASKED_BEHIND_ONLY,
	FAULT_LIFE_IGNORED,
	FAULT_TOLD_OUTLIVES_SESSION,
	FAULT_FLAG_NOT_COMPARED,
	FAULT_RELEASED_BEHIND_THE_BIND,
	FAULT_WORD_BEFORE_ENDPOINT,
	FAULT_LOSS_BEHIND_GAIN,
	FAULT_ROUTE_WITHOUT_TENANT,
	FAULT_ANY_SVI_ENDS,
	FAULT_OLD_ROWS_STAY,
	FAULT_NEXT_HOPS_LEFT,
	FAULT_MOVE_EMPTIES,
	FAULT_LOOK_INSIDE_MESSAGE,
	FAULT_OLD_SOURCE_TOLD,
	FAULT_REFUSED_IS_NONE,
	FAULT_AWAY_IS_NONE,
	FAULT_REFUSED_IS_WRITTEN,
	FAULT_COMMIT_MARKS_NONE,
	FAULTS,
};

static const char *const fault_names[] = {
	[FAULT_NONE] = "model: every sequence of three events",
	[FAULT_OLD_SVI_KEPT] = "fault: the SVI of the filtering before is kept",
	[FAULT_ASKED_BEHIND_ONLY] = "fault: who is touched is asked behind the message alone",
	[FAULT_LIFE_IGNORED] = "fault: a new interface with an old index counts as the old one",
	[FAULT_TOLD_OUTLIVES_SESSION] = "fault: a new session counts as told",
	[FAULT_FLAG_NOT_COMPARED] = "fault: the flag of the anycast MAC is not compared",
	[FAULT_RELEASED_BEHIND_THE_BIND] = "fault: references are given back behind the bind",
	[FAULT_WORD_BEFORE_ENDPOINT] = "fault: the word is taken in front of the endpoint",
	[FAULT_LOSS_BEHIND_GAIN] = "fault: a loss is told behind a gain",
	[FAULT_ROUTE_WITHOUT_TENANT] = "fault: a route enters an instance without a tenant",
	[FAULT_ANY_SVI_ENDS] = "fault: an SVI that is not the held one ends the instance",
	[FAULT_OLD_ROWS_STAY] = "fault: the rows at the old place are not looked at",
	[FAULT_NEXT_HOPS_LEFT] = "fault: the next hops are not looked at with the router MACs",
	[FAULT_MOVE_EMPTIES] = "fault: a move empties the tables of routes",
	[FAULT_LOOK_INSIDE_MESSAGE] = "fault: a look runs before a message is applied to its end",
	[FAULT_OLD_SOURCE_TOLD] =
		"fault: the source that waits for the bridge is told with an endpoint",
	[FAULT_REFUSED_IS_NONE] = "fault: a device that is not the endpoint's is none",
	[FAULT_AWAY_IS_NONE] = "fault: a device with its link in another namespace is none",
	[FAULT_REFUSED_IS_WRITTEN] = "fault: rows are written on a device that may not be used",
	[FAULT_COMMIT_MARKS_NONE] = "fault: nobody is looked at behind another endpoint",
};

static enum fault fault;

/* The indexes of the interfaces: bridges, VLAN devices, MAC-VLANs, and the VXLAN devices */
#define BRIDGE(i)  (1 + (i))
#define SVI(i)	   (3 + (i))
#define MACVLAN(i) (6 + (i))
#define VXLAN(i)   (8 + (i))
#define IFS	   10

/* The kernel's interface, all of them in one form */
struct dev {
	bool there;
	bool up;
	uint8_t life;
	/* the VRF by its number, 0: none */
	uint8_t vrf;
	/* the last byte of its MAC */
	uint8_t mac;
	/* a bridge */
	bool filters;
	/* the bridge of a VLAN device or a VXLAN device, the SVI of a MAC-VLAN, 0: none */
	uint8_t lower;
	uint8_t vlan;
	/* a VXLAN device: the VLAN of each VNI it carries. The first has the first VNI alone. */
	bool away;
	bool no_source;
	uint8_t source;
	/* its address could not be read, nor its port, which is 0, 1 or none */
	bool unread;
	bool port_unread;
	uint8_t port;
	/* the interface does not have the bridge of its record yet: the pair waits */
	bool unsettled;
	bool blocked;
	uint8_t vlans[2];
};

/* zebra's, the kernel's and bgpd's side of one instance */
struct inst {
	/* the declaration, the endpoint by its place in wanted[] */
	uint8_t tenant;
	uint8_t endpoint;
	/* zebra */
	struct zevpn_stand held;
	/* the life of the device the endpoint has a pair on, and its source */
	struct zevpn_if_id pair;
	uint8_t source;
	/* where rows of an earlier zebra were looked for last */
	struct zevpn_if_id looked;
	struct zevpn_told told;
	/* a route's next hop and router MAC are in the tables */
	bool entry;
	/* it has a reference on the neighbor of this VXLAN device */
	bool counted;
	/* the entry has been in an instance that was up since it got the device */
	bool was_up;
	/* the kernel: bits of (VXLAN device, bridge, VLAN), and of the SVI */
	uint16_t macs;
	uint16_t hops;
	/* bgpd: what it was told, and that a peer has a route for the tenant */
	bool has;
	struct zevpn_content content;
	bool route;
};

struct node {
	bool evpn;
	/* 0: bgpd is away */
	uint32_t session, last_session;
	struct dev ifs[IFS];
	struct inst inst[2];
	/* of each VXLAN device: the references on its neighbor, and the kernel's row */
	int8_t refs[2];
	bool neighbor[2];
};

/* what the last event broke, NULL: nothing */
static const char *broken;

static void breaks(const char *what)
{
	if (!broken)
		broken = what;
}

static struct zevpn_if_id if_id(const struct node *n, uint8_t index)
{
	return index && n->ifs[index].there ? (struct zevpn_if_id){ index, n->ifs[index].life }
					    : (struct zevpn_if_id){};
}

static const struct vrf *vrf_of(uint8_t vrf)
{
	return vrf == 0 ? NULL : vrf == 1 ? A : B;
}

static bool carries(const struct node *n, unsigned int device, unsigned int i)
{
	const struct dev *vx = &n->ifs[VXLAN(device)];

	return vx->there && (device ? vx->vlans[i] != 0 : i == 0);
}

static struct ipaddr source_of(uint8_t source)
{
	return (struct ipaddr){ .ipa_type = IPADDR_V4, .ipaddr_v4.s_addr = source };
}

/* The endpoints of the instances: none, two addresses, and another port at the first */
static const struct {
	uint8_t source;
	uint8_t port;
} wanted[] = { {}, { 0x41, 0 }, { 1, 0 }, { 1, 1 } };
#define PORT(port) (4789 + (port))

/* what zebra gathers */
static struct zevpn_place_facts facts_of(const struct node *n, unsigned int i,
					 struct zevpn_place_vlan vlan_ifs[3],
					 struct zevpn_place_macvlan macvlan_ifs[2])
{
	struct zevpn_place_facts f = {
		.kind = ZEVPN_INST_L3,
		.evpn = n->evpn,
		.transport = true,
		.tenant = vrf_of(n->inst[i].tenant),
		.vlan_ifs = vlan_ifs,
		.macvlan_ifs = macvlan_ifs,
	};
	const struct dev *vx = NULL, *br;
	uint8_t vxlan = 0;

	for (unsigned int device = 0; device < 2; device++)
		if (carries(n, device, i)) {
			f.carriers++;
			vxlan = VXLAN(device);
		}
	if (n->inst[i].endpoint) {
		f.endpoint.source = source_of(wanted[n->inst[i].endpoint].source);
		f.endpoint.udp_port = PORT(wanted[n->inst[i].endpoint].port);
	}
	if (f.carriers != 1)
		return f;
	vx = &n->ifs[vxlan];
	f.vxlan.source_fact = vx->unread      ? ZEVPN_FACT_UNKNOWN
			      : vx->no_source ? ZEVPN_FACT_NONE
					      : ZEVPN_FACT_VALUE;
	f.vxlan.source = source_of(vx->source);
	f.vxlan.udp_port_fact = vx->port_unread ? ZEVPN_FACT_UNKNOWN
				: vx->port == 2 ? ZEVPN_FACT_NONE
						: ZEVPN_FACT_VALUE;
	f.vxlan.udp_port = PORT(vx->port);
	f.vxlan.id = if_id(n, vxlan);
	f.vxlan.up = vx->up;
	f.vxlan.single = vxlan == VXLAN(1);
	f.vxlan.link_other_ns = vx->away;
	f.vxlan.vlan = vx->vlans[i];
	f.vxlan.blocked = vx->blocked && i == 0;
	f.bridge.id = if_id(n, vx->lower);
	if (!f.bridge.id.ifindex)
		return f;
	br = &n->ifs[vx->lower];
	f.bridge.filters = br->filters;
	f.bridge.up = br->up;
	f.bridge.vrf = vrf_of(br->vrf);
	for (unsigned int k = 0; k < 3; k++) {
		const struct dev *svi = &n->ifs[SVI(k)];

		if (svi->there && svi->lower == vx->lower)
			vlan_ifs[f.n_vlan_ifs++] = (struct zevpn_place_vlan){ if_id(n, SVI(k)),
									      svi->vlan, svi->up,
									      vrf_of(svi->vrf) };
	}
	for (unsigned int k = 0; k < 2; k++) {
		const struct dev *mv = &n->ifs[MACVLAN(k)];

		if (mv->there)
			macvlan_ifs[f.n_macvlan_ifs++] = (struct zevpn_place_macvlan){
				MACVLAN(k), mv->lower, mv->up, vrf_of(mv->vrf)
			};
	}
	return f;
}

static struct zevpn_stand stand_now(const struct node *n, unsigned int i)
{
	struct zevpn_place_vlan vlan_ifs[3];
	struct zevpn_place_macvlan macvlan_ifs[2];
	const struct zevpn_place_facts f = facts_of(n, i, vlan_ifs, macvlan_ifs);
	struct zevpn_stand s = { .place = zevpn_place_decide(&f) };

	if (s.place.vxlan.ifindex) {
		s.single = f.vxlan.single;
		s.vxlan_mac.octet[5] = n->ifs[s.place.vxlan.ifindex].mac;
	}
	if (s.place.svi.ifindex) {
		s.svi_vrf = vrf_of(n->ifs[s.place.svi.ifindex].vrf);
		s.svi_mac.octet[5] = n->ifs[s.place.svi.ifindex].mac;
	}
	return s;
}

static struct zevpn_content content_now(const struct node *n, unsigned int i)
{
	const struct zevpn_place *p = &n->inst[i].held.place;
	struct zevpn_content c = {
		.vrf_id = n->inst[i].tenant,
		.l3.source = source_of(n->inst[i].source),
		.l3.own.octet[5] = n->ifs[p->svi.ifindex].mac,
		.l3.has_shared = p->macvlan != 0,
	};

	if (p->macvlan)
		c.l3.shared.octet[5] = n->ifs[p->macvlan].mac;
	return c;
}

static bool same_content(const struct zevpn_content *a, const struct zevpn_content *b)
{
	return a->vrf_id == b->vrf_id && a->l3.own.octet[5] == b->l3.own.octet[5] &&
	       a->l3.shared.octet[5] == b->l3.shared.octet[5] &&
	       a->l3.has_shared == b->l3.has_shared &&
	       ipaddr_is_same(&a->l3.source, &b->l3.source);
}

/*
 * ---- the rows, which read the place when they are sent ----
 *
 * A row without a VLAN stays in a bridge that filters, where no frame finds
 * it. It counts as gone here.
 */

static uint16_t mac_bit(const struct zevpn_place *p, const struct node *n)
{
	const bool filters = n->ifs[p->bridge.ifindex].filters;

	if (!p->has || !p->vxlan.ifindex || !p->bridge.ifindex || (filters && !p->vlan))
		return 0;
	return 1 << ((p->vxlan.ifindex - VXLAN(0)) * 6 + (p->bridge.ifindex - BRIDGE(0)) * 3 +
		     (filters ? p->vlan : 0));
}

static void macs_sent(struct node *n, unsigned int i, bool old_too)
{
	struct inst *it = &n->inst[i];
	const uint16_t now = it->entry ? mac_bit(&it->held.place, n) : 0;

	it->macs = (old_too ? 0 : it->macs) | now;
}

/* The row stands while the instance has the VLAN, the kernel takes none on an SVI that is down */
static uint16_t hop_bit(const struct node *n, unsigned int i)
{
	const struct zevpn_place *p = &n->inst[i].held.place;

	return n->inst[i].entry && p->has && p->svi.ifindex && n->ifs[p->svi.ifindex].up
		       ? 1 << p->svi.ifindex
		       : 0;
}

/* a reference on the neighbor of the single device that the instance has now */
static void ref(struct node *n, unsigned int i, bool take)
{
	struct inst *it = &n->inst[i];
	const ifindex_t vxlan = it->held.place.vxlan.ifindex;

	if (it->counted == take || !it->entry)
		return;
	it->counted = take;
	/* without a device there is nobody to give it back to */
	if (vxlan)
		n->refs[vxlan - VXLAN(0)] += take ? 1 : -1;
	if (vxlan && !n->refs[vxlan - VXLAN(0)])
		n->neighbor[vxlan - VXLAN(0)] = false;
}

static void entry_set(struct node *n, unsigned int i, bool there)
{
	struct inst *it = &n->inst[i];
	const bool up = it->held.place.word == ZEVPN_PLACE_UP;

	if (there && !it->tenant && fault != FAULT_ROUTE_WITHOUT_TENANT)
		return;
	if (it->entry == there)
		return;
	if (!there)
		ref(n, i, false);
	it->entry = there;
	it->was_up = there && up;
	if (there && up && it->held.single) {
		ref(n, i, true);
		n->neighbor[it->held.place.vxlan.ifindex - VXLAN(0)] = true;
	}
	macs_sent(n, i, true);
	it->hops = hop_bit(n, i);
}

/* ---- what zebra tells ---- */

/* the instances that were up in front of the event, on which device and with which source */
static struct was {
	bool up;
	uint8_t tenant;
	struct zevpn_if_id vxlan;
	uint8_t source;
} was[2];
static bool ended[2];
/* bgpd was told a start behind the event */
static bool started[2];

static void bgpd_gets(struct node *n, unsigned int i, enum zevpn_tell what, bool requested)
{
	struct inst *it = &n->inst[i], *other = &n->inst[!i];
	const struct zevpn_content now = content_now(n, i);

	if (what == ZEVPN_TELL_DEL) {
		if (!it->has)
			breaks("an end that nobody was told the start of");
		if (started[i])
			breaks("bgpd is told a start that the same event ends");
		it->has = false;
		ended[i] = true;
		it->told.there = false;
		return;
	}
	if (it->has && same_content(&it->content, &now) && !requested)
		breaks("the same twice");
	if (it->has && it->content.vrf_id != now.vrf_id)
		breaks("a new tenant without an end of the old one");
	if (other->has && other->content.vrf_id == now.vrf_id)
		breaks("two L3VNIs of one tenant");
	started[i] = true;
	it->has = true;
	it->content = now;
	it->told = (struct zevpn_told){ true, n->session, now };
}

static void tell(struct node *n, unsigned int i, bool up, bool requested)
{
	struct inst *it = &n->inst[i];
	struct zevpn_content now = content_now(n, i);
	enum zevpn_tell what;

	if (!n->session)
		return;
	for (unsigned int turns = 0; turns < 3; turns++) {
		const struct zevpn_told *told = &it->told;

		if (fault == FAULT_FLAG_NOT_COMPARED && told->there)
			now.l3.has_shared = told->content.l3.has_shared;
		what = zevpn_place_tell(ZEVPN_INST_L3, told,
					fault == FAULT_TOLD_OUTLIVES_SESSION ? told->session
									     : n->session,
					&now, up, requested);
		if (what == ZEVPN_TELL_NOTHING)
			return;
		bgpd_gets(n, i, what, requested);
		if (what == ZEVPN_TELL_ADD)
			return;
	}
	breaks("the telling has no end");
}

/* ---- the look ---- */

static struct zevpn_if_id if_alone(struct zevpn_if_id from)
{
	struct zevpn_if_id to;

	memset(&to, 0, sizeof(to));
	to.ifindex = from.ifindex;
	to.incarnation = from.incarnation;
	return to;
}

static void content_alone(struct zevpn_content *said)
{
	const struct zevpn_content from = *said;

	memset(said, 0, sizeof(*said));
	said->vrf_id = from.vrf_id;
	said->l3.own = from.l3.own;
	said->l3.has_shared = from.l3.has_shared;
	said->l3.shared = from.l3.shared;
	said->l3.source.ipa_type = from.l3.source.ipa_type;
	said->l3.source.ipaddr_v4 = from.l3.source.ipaddr_v4;
}

/* The states are compared byte by byte: what is between the fields is no part of them */
static void fields_alone(struct inst *it)
{
	const struct zevpn_stand from = it->held;
	struct zevpn_stand *to = &it->held;

	memset(to, 0, sizeof(*to));
	to->place.vxlan = if_alone(from.place.vxlan);
	to->place.bridge = if_alone(from.place.bridge);
	to->place.vlan = from.place.vlan;
	to->place.svi = if_alone(from.place.svi);
	to->place.macvlan = from.place.macvlan;
	to->place.has = from.place.has;
	to->place.word = from.place.word;
	to->single = from.single;
	to->vxlan_mac = from.vxlan_mac;
	to->svi_vrf = from.svi_vrf;
	to->svi_mac = from.svi_mac;
	it->pair = if_alone(it->pair);
	it->looked = if_alone(it->looked);
	content_alone(&it->content);
	content_alone(&it->told.content);
}

/*
 * The pair is that of the device. What is not read stays, and all of it does while the
 * bridge is not settled. Another device or another source is another pair. A device with
 * its link in another namespace has none: its source is an address there.
 */
static void pair_follows(struct node *n, unsigned int i, struct zevpn_if_id vxlan)
{
	const struct dev *vx = &n->ifs[vxlan.ifindex];
	struct inst *it = &n->inst[i];
	struct zevpn_if_id pair = {};
	uint8_t source = 0;

	if (vxlan.ifindex && same_if(it->pair, vxlan) && (vx->unsettled || vx->unread))
		return;
	if (vxlan.ifindex && !vx->unsettled && (vx->unread || !vx->no_source)) {
		pair = vxlan;
		source = vx->unread ? 0 : vx->source;
	}
	if (same_if(it->pair, pair) && it->source == source)
		return;
	if (it->pair.ifindex)
		tell(n, i, false, false);
	it->pair = pair;
	it->source = source;
}

/* It has a pair, and with an endpoint that has the endpoint's source */
static bool pair_serves(const struct inst *it)
{
	const struct ipaddr source = source_of(it->source);
	struct zevpn_inst_endpoint endpoint = {};

	if (it->endpoint)
		endpoint.source = source_of(wanted[it->endpoint].source);
	return it->pair.ifindex &&
	       (fault == FAULT_OLD_SOURCE_TOLD || zevpn_endpoint_has_source(&endpoint, &source));
}

/* The device is the instance's, and zebra may not use it */
static bool refused(enum zevpn_word word)
{
	return word == ZEVPN_PLACE_LINK_OTHER_NAMESPACE || word == ZEVPN_PLACE_ENDPOINT_ADDRESS ||
	       word == ZEVPN_PLACE_ENDPOINT_PORT || word == ZEVPN_PLACE_ENDPOINT_UNREAD;
}

static void look(struct node *n, unsigned int i, bool requested)
{
	struct inst *it = &n->inst[i];
	const struct zevpn_stand held = it->held;
	struct zevpn_stand now = stand_now(n, i);
	struct zevpn_l3_moves m;

	if (fault == FAULT_OLD_SVI_KEPT && held.place.svi.ifindex && now.place.svi.ifindex &&
	    n->ifs[held.place.svi.ifindex].up &&
	    held.place.bridge.ifindex == now.place.bridge.ifindex)
		now.place.svi = if_id(n, held.place.svi.ifindex);
	if (fault == FAULT_LIFE_IGNORED) {
		if (held.place.bridge.ifindex == now.place.bridge.ifindex)
			now.place.bridge = held.place.bridge;
		if (held.place.svi.ifindex == now.place.svi.ifindex)
			now.place.svi = held.place.svi;
	}

	if (fault == FAULT_REFUSED_IS_NONE && now.place.word >= ZEVPN_PLACE_ENDPOINT_ADDRESS &&
	    now.place.word <= ZEVPN_PLACE_ENDPOINT_UNREAD)
		now = (struct zevpn_stand){ .place.word = now.place.word };
	if (fault == FAULT_AWAY_IS_NONE && now.place.word == ZEVPN_PLACE_LINK_OTHER_NAMESPACE)
		now = (struct zevpn_stand){ .place.word = now.place.word };
	if (fault == FAULT_REFUSED_IS_WRITTEN && refused(now.place.word))
		now.place.has = true;

	m = zevpn_l3_moves(&held, &now);
	if (now.place.word != ZEVPN_PLACE_UP)
		tell(n, i, false, false);
	if (m.release && fault != FAULT_RELEASED_BEHIND_THE_BIND)
		ref(n, i, false);
	if (m.write)
		it->held = now;
	it->held.svi_mac = now.svi_mac;
	it->held.svi_vrf = now.svi_vrf;
	it->held.vxlan_mac = now.vxlan_mac;
	if (m.release && fault == FAULT_RELEASED_BEHIND_THE_BIND)
		ref(n, i, false);
	if (m.leftovers || !now.place.vxlan.ifindex || !now.place.has)
		it->was_up = false;
	if (m.leftovers)
		it->looked = now.place.vxlan;
	if (m.macs && fault == FAULT_MOVE_EMPTIES)
		entry_set(n, i, false);
	if (m.macs)
		macs_sent(n, i, fault != FAULT_OLD_ROWS_STAY);
	/* all rows of the instance are looked at then, those of the next hops too */
	if (m.macs && fault != FAULT_NEXT_HOPS_LEFT)
		it->hops = hop_bit(n, i);

	pair_follows(n, i,
		     n->ifs[now.place.vxlan.ifindex].away ? (struct zevpn_if_id){}
							  : now.place.vxlan);
	if (now.place.word == ZEVPN_PLACE_UP && !pair_serves(it) &&
	    fault != FAULT_WORD_BEFORE_ENDPOINT) {
		now.place.word = it->held.place.word = ZEVPN_PLACE_BRIDGE_UNSETTLED;
		tell(n, i, false, false);
	}

	m = zevpn_l3_moves(&held, &now);
	if (m.hops)
		it->hops = hop_bit(n, i);
	if (now.place.word == ZEVPN_PLACE_UP)
		it->was_up = it->entry;
	if (m.hold)
		ref(n, i, true);
	if (m.neighbors && n->refs[1])
		n->neighbor[1] = true;
	tell(n, i, now.place.word == ZEVPN_PLACE_UP, requested);
	fields_alone(it);
}

/* ---- who is looked at ---- */

static unsigned int touched(const struct node *n, uint8_t index)
{
	const struct dev *dev = &n->ifs[index];
	unsigned int due = 0;

	for (unsigned int i = 0; i < 2; i++) {
		const struct zevpn_place *p = &n->inst[i].held.place;
		const struct dev *vx = &n->ifs[p->vxlan.ifindex];

		if (index == p->vxlan.ifindex || index == p->bridge.ifindex ||
		    index == p->svi.ifindex || index == p->macvlan)
			due |= 1 << i;
		/* its device names the bridge, which zebra may not know yet */
		else if (index < SVI(0) && p->vxlan.ifindex && vx->lower == index)
			due |= 1 << i;
		else if (index >= SVI(0) && index < MACVLAN(0) && dev->there &&
			 dev->lower == p->bridge.ifindex && dev->vlan == p->vlan)
			due |= 1 << i;
		else if (index >= MACVLAN(0) && index < VXLAN(0) && dev->there && p->svi.ifindex &&
			 dev->lower == p->svi.ifindex)
			due |= 1 << i;
		else if (index >= VXLAN(0) && carries(n, index - VXLAN(0), i))
			due |= 1 << i;
	}
	return due;
}

/* ---- the events ---- */

enum change {
	COMES_OR_GOES,
	UP_OR_DOWN,
	RENAMED,
	OTHER_MAC,
	OTHER_VRF,
	FILTERING,
	OTHER_BRIDGE,
	FIRST_VLAN,
	SECOND_VLAN,
	EXCHANGE,
	BRIDGE_AND_VLAN,
	AWAY,
	OTHER_SOURCE,
	NO_SOURCE,
	SOURCE_READ,
	OTHER_PORT,
	PORT_READ,
	/* one message with both */
	SOURCE_AND_BRIDGE,
	SETTLED,
	BLOCKED,
	NOTHING_NEW,
	/* these are of no interface */
	TENANT,
	TENANTS_CHANGE,
	/* one instance has another endpoint, or each of them in one commit */
	ENDPOINT,
	ENDPOINTS,
	EVPN_SWITCHED,
	PEER_ROUTE,
	LATE_ROUTE,
	BGPD_ANSWERS,
	BGPD_ENDS,
	BGPD_COMES,
	BGPD_ASKS,
};

static const struct happening {
	enum change change;
	uint8_t of;
} *events;
static unsigned int n_events;

/* the kernel's rows that go with what an interface was */
static void rows_go(struct node *n, uint8_t index, bool macs, bool hops)
{
	for (unsigned int i = 0; i < 2; i++) {
		if (hops)
			n->inst[i].hops &= ~(1 << index);
		if (macs && index >= VXLAN(0))
			n->inst[i].macs &= ~(0x3f << (index - VXLAN(0)) * 6);
		else if (macs && index < SVI(0))
			n->inst[i].macs &= ~(0x1c7 << (index - BRIDGE(0)) * 3);
	}
	if (hops && index >= VXLAN(0))
		n->neighbor[index - VXLAN(0)] = false;
}

static void one_change(struct node *n, const struct happening *e)
{
	struct dev *dev = &n->ifs[e->of];
	uint8_t vlan;

	/* a message about an interface that is not there comes from nobody */
	if (!dev->there && e->change != COMES_OR_GOES)
		return;
	switch (e->change) {
	case COMES_OR_GOES:
		dev->there = !dev->there;
		dev->life++;
		rows_go(n, e->of, true, true);
		/* the kernel takes the port, the VLAN device and the MAC-VLAN along */
		for (unsigned int k = 1; k < IFS; k++)
			if (!dev->there && n->ifs[k].there && n->ifs[k].lower == e->of) {
				if (k >= VXLAN(0))
					n->ifs[k].lower = 0;
				else
					one_change(n, &(struct happening){ COMES_OR_GOES, k });
			}
		return;
	case UP_OR_DOWN:
		dev->up = !dev->up;
		if (!dev->up)
			rows_go(n, e->of, false, true);
		return;
	case RENAMED:
		/* zebra sees its end and another one with this index, the kernel keeps its rows */
		dev->life++;
		return;
	case OTHER_MAC:
		dev->mac ^= 0x40;
		rows_go(n, e->of, false, true);
		return;
	case OTHER_VRF:
		dev->vrf = (dev->vrf + 1) % 3;
		rows_go(n, e->of, false, true);
		return;
	case FILTERING:
		dev->filters = !dev->filters;
		return;
	case BRIDGE_AND_VLAN:
	case SOURCE_AND_BRIDGE:
	case OTHER_BRIDGE:
		dev->lower = (dev->lower + 1) % 3;
		rows_go(n, e->of, true, false);
		if (e->change == BRIDGE_AND_VLAN)
			dev->vlans[0] = (dev->vlans[0] + 1) % 3;
		if (e->change == SOURCE_AND_BRIDGE && fault != FAULT_LOOK_INSIDE_MESSAGE)
			dev->source ^= 0x40;
		return;
	case FIRST_VLAN:
		dev->vlans[0] = (dev->vlans[0] + 1) % 3;
		return;
	case SECOND_VLAN:
		dev->vlans[1] = (dev->vlans[1] + 1) % 3;
		return;
	case EXCHANGE:
		vlan = dev->vlans[0];
		dev->vlans[0] = dev->vlans[1];
		dev->vlans[1] = vlan;
		return;
	case AWAY:
		dev->away = !dev->away;
		return;
	case OTHER_SOURCE:
		dev->source ^= 0x40;
		return;
	case NO_SOURCE:
		dev->no_source = !dev->no_source;
		return;
	case SOURCE_READ:
		dev->unread = !dev->unread;
		return;
	case OTHER_PORT:
		dev->port = (dev->port + 1) % 3;
		return;
	case PORT_READ:
		dev->port_unread = !dev->port_unread;
		return;
	case SETTLED:
		dev->unsettled = !dev->unsettled;
		return;
	case BLOCKED:
		dev->blocked = !dev->blocked;
		return;
	case NOTHING_NEW:
	case TENANT:
	case TENANTS_CHANGE:
	case ENDPOINT:
	case ENDPOINTS:
	case EVPN_SWITCHED:
	case PEER_ROUTE:
	case LATE_ROUTE:
	case BGPD_ANSWERS:
	case BGPD_ENDS:
	case BGPD_COMES:
	case BGPD_ASKS:
		return;
	}
}

/* the instance loses its tenant: the tables are emptied, then the end is told at once */
static void loss(struct node *n, unsigned int i)
{
	entry_set(n, i, false);
	n->inst[i].tenant = 0;
	look(n, i, false);
}

static void tenants(struct node *n, const struct happening *e)
{
	struct inst *it = &n->inst[e->of];
	const uint8_t first = n->inst[0].tenant, second = n->inst[1].tenant;

	if (e->change == TENANT) {
		if (it->tenant)
			loss(n, e->of);
		else
			it->tenant = 1 + e->of == n->inst[!e->of].tenant ? 2 - e->of : 1 + e->of;
	} else if (fault == FAULT_LOSS_BEHIND_GAIN) {
		entry_set(n, 0, false);
		n->inst[0].tenant = second;
		look(n, 0, false);
		loss(n, 1);
		n->inst[1].tenant = first;
	} else {
		loss(n, 0);
		loss(n, 1);
		n->inst[0].tenant = second;
		n->inst[1].tenant = first;
	}
	/* the end of a pass looks at all */
	look(n, 0, false);
	look(n, 1, false);
}

/* The values are compared, so a commit marks each instance and asks nobody which one changed */
static void endpoints_change(struct node *n, const struct happening *e)
{
	for (unsigned int i = 0; i < 2; i++)
		if (e->change == ENDPOINTS || e->of == i)
			n->inst[i].endpoint = (n->inst[i].endpoint + 1) % array_size(wanted);
	for (unsigned int i = 0; i < 2 && fault != FAULT_COMMIT_MARKS_NONE; i++)
		look(n, i, false);
}

static void of_bgpd(struct node *n, const struct happening *e)
{
	if (e->change == PEER_ROUTE) {
		n->inst[e->of].route = !n->inst[e->of].route;
	} else if (e->change == LATE_ROUTE) {
		if (n->session)
			entry_set(n, e->of, true);
	} else if (e->change == BGPD_ANSWERS) {
		for (unsigned int i = 0; n->session && i < 2; i++)
			entry_set(n, i, n->inst[i].has && n->inst[i].route);
	} else if (e->change == BGPD_ENDS) {
		n->session = 0;
		n->inst[0].has = n->inst[1].has = false;
	} else {
		if (e->change == BGPD_COMES && !n->session)
			n->session = ++n->last_session;
		look(n, 0, true);
		look(n, 1, true);
	}
}

static void event_runs(struct node *n, const struct happening *e)
{
	struct node before = *n;
	unsigned int due = 0;

	for (unsigned int i = 0; i < 2; i++) {
		const struct inst *it = &n->inst[i];

		was[i] = (struct was){ it->held.place.word == ZEVPN_PLACE_UP, it->tenant,
				       it->held.place.vxlan, it->source };
		ended[i] = started[i] = false;
	}
	if (e->change == TENANT || e->change == TENANTS_CHANGE) {
		tenants(n, e);
		return;
	}
	if (e->change == ENDPOINT || e->change == ENDPOINTS) {
		endpoints_change(n, e);
		return;
	}
	if (e->change > EVPN_SWITCHED) {
		of_bgpd(n, e);
		return;
	}
	if (fault == FAULT_LOOK_INSIDE_MESSAGE && e->change == SOURCE_AND_BRIDGE &&
	    n->ifs[e->of].there) {
		n->ifs[e->of].source ^= 0x40;
		due = touched(n, e->of);
		for (unsigned int i = 0; i < 2; i++)
			if (due & 1 << i)
				look(n, i, false);
	}
	if (e->change == EVPN_SWITCHED) {
		n->evpn = !n->evpn;
		due = 3;
	} else {
		one_change(n, e);
		/* each interface the message is about, those too that go with it */
		for (unsigned int k = 1; k < IFS; k++) {
			if (k != e->of &&
			    !memcmp(&before.ifs[k], &n->ifs[k], sizeof(before.ifs[k])))
				continue;
			if (fault != FAULT_ASKED_BEHIND_ONLY)
				due |= touched(&before, k);
			due |= touched(n, k);
		}
	}
	for (unsigned int i = 0; i < 2; i++) {
		if (fault == FAULT_ANY_SVI_ENDS && e->change == UP_OR_DOWN && e->of >= SVI(0) &&
		    e->of < MACVLAN(0) && !n->ifs[e->of].up &&
		    n->ifs[e->of].lower == n->inst[i].held.place.bridge.ifindex &&
		    n->ifs[e->of].vlan == n->inst[i].held.place.vlan)
			tell(n, i, false, false);
		if (due & 1 << i)
			look(n, i, false);
	}
	/* the rows' owner looks itself at a bridge that filters or no more */
	for (unsigned int i = 0; e->change == FILTERING && i < 2; i++)
		macs_sent(n, i, true);
}

/* ---- what is true behind each event ---- */

static void holds(const struct node *n)
{
	int8_t refs[2] = {};
	bool served[2] = {};

	for (unsigned int i = 0; i < 2; i++) {
		const struct inst *it = &n->inst[i];
		const struct zevpn_place *p = &it->held.place;
		struct zevpn_stand now = stand_now(n, i);
		const struct dev *vx = &n->ifs[now.place.vxlan.ifindex];
		const struct zevpn_content told = content_now(n, i);
		const bool up = p->word == ZEVPN_PLACE_UP;

		if (now.place.word == ZEVPN_PLACE_UP &&
		    (!it->pair.ifindex ||
		     (it->endpoint && it->source != wanted[it->endpoint].source)))
			now.place.word = ZEVPN_PLACE_BRIDGE_UNSETTLED;
		if (now.place.vxlan.ifindex && vx->away && it->pair.ifindex)
			breaks("a pair of another namespace");
		if (!vx->unsettled && !vx->unread && !vx->away && now.place.vxlan.ifindex &&
		    (vx->no_source
			     ? it->pair.ifindex != 0
			     : !same_if(it->pair, now.place.vxlan) || it->source != vx->source))
			breaks("the pair is not that of the device");
		if (now.place.vxlan.ifindex && !same_if(it->looked, now.place.vxlan))
			breaks("rows of an earlier zebra stay on its device");
		if (refused(now.place.word) && (it->macs || it->hops || it->counted))
			breaks("rows on a device that may not be used");
		if (n->session && it->has && it->endpoint &&
		    it->content.l3.source.ipaddr_v4.s_addr != wanted[it->endpoint].source)
			breaks("bgpd has another address than the endpoint's");
		if (!same_if(p->vxlan, now.place.vxlan) || !same_if(p->bridge, now.place.bridge) ||
		    !same_if(p->svi, now.place.svi) || p->vlan != now.place.vlan ||
		    p->macvlan != now.place.macvlan || p->word != now.place.word)
			breaks("a zebra started now has another binding");
		if (n->session && it->has != up)
			breaks(up ? "bgpd is not told" : "bgpd is not told the end");
		if (n->session && it->has && up && !same_content(&it->content, &told))
			breaks("bgpd has something old");
		if (ended[i] && was[i].up && up && was[i].tenant == it->tenant &&
		    same_if(was[i].vxlan, p->vxlan) && was[i].source == it->source)
			breaks("an end between two states that serve");
		if (it->macs != (it->entry ? mac_bit(p, n) : 0))
			breaks("a router MAC is not at the present place alone");
		if (it->hops & ~hop_bit(n, i))
			breaks("a next hop is where the instance has none");
		if (up && it->hops != hop_bit(n, i))
			breaks("a next hop is not on the present SVI");
		if (it->entry && !it->tenant)
			breaks("an entry in an instance without a tenant");
		if (it->entry && it->held.single && it->was_up)
			refs[p->vxlan.ifindex - VXLAN(0)]++;
		if (it->entry && it->held.single && up)
			served[p->vxlan.ifindex - VXLAN(0)] = true;
	}
	for (unsigned int k = 0; k < 2; k++) {
		if (n->refs[k] != refs[k])
			breaks("the references are not those of the next hops there");
		if (served[k] && !n->neighbor[k])
			breaks("a single device has no neighbor");
	}
}

/* a second look at each changes nothing and tells nothing */
static void look_again(struct node *n)
{
	const struct node before = *n;

	look(n, 0, false);
	look(n, 1, false);
	if (memcmp(&before, n, sizeof(before)))
		breaks("a second look does something");
}

/* The entries stay when an instance moves, and go with their tenant alone */
static void entries_stay(const struct node *before, const struct node *n, const struct happening *e)
{
	for (unsigned int i = 0; i < 2; i++)
		if (before->inst[i].entry && !n->inst[i].entry && e->change < TENANT)
			breaks("a message of the kernel takes a route's entry away");
}

/* ---- the walk ---- */

/* The states reached so far, each once, in the order in which they came */
static struct {
	struct node *node;
	/* the way there: the event and the state in front of it */
	unsigned int event, from;
} *states;
static unsigned int n_states, max_states;
static struct hash *seen;

static unsigned int state_key(const void *arg)
{
	return jhash(&states[(uintptr_t)arg - 1].node[0], sizeof(struct node), 0x5a17);
}

static bool state_same(const void *a, const void *b)
{
	return !memcmp(states[(uintptr_t)a - 1].node, states[(uintptr_t)b - 1].node,
		       sizeof(struct node));
}

static void state_add(const struct node *n, unsigned int event, unsigned int from)
{
	if (n_states == max_states) {
		max_states = max_states ? 2 * max_states : 1024;
		states = XREALLOC(MTYPE_NODE, states, max_states * sizeof(states[0]));
	}
	states[n_states].node = XMALLOC(MTYPE_NODE, sizeof(*n));
	memcpy(states[n_states].node, n, sizeof(*n));
	states[n_states].event = event;
	states[n_states].from = from;
	n_states++;
	if (hash_get(seen, (void *)(uintptr_t)n_states, hash_alloc_intern) !=
	    (void *)(uintptr_t)n_states) {
		n_states--;
		XFREE(MTYPE_NODE, states[n_states].node);
	}
}

static void states_free(void)
{
	while (n_states) {
		n_states--;
		XFREE(MTYPE_NODE, states[n_states].node);
	}
	XFREE(MTYPE_NODE, states);
	max_states = 0;
	hash_clean_and_free(&seen, NULL);
}

static void way_print(unsigned int state)
{
	if (!state)
		return;
	way_print(states[state].from);
	printf(" (%u of %u)", events[states[state].event].change, events[states[state].event].of);
}

/*
 * The first VNI on a device of its own, the second on the single one, both
 * in the first bridge and each with an SVI in its tenant's VRF. The third SVI
 * and the MAC-VLANs are down. Zebra starts now, and bgpd has a route in each.
 */
static struct node node_start(void)
{
	struct node n;

	/* compared and hashed as bytes */
	memset(&n, 0, sizeof(n));
	n.evpn = true;
	n.session = n.last_session = 1;
	for (unsigned int k = 1; k < IFS; k++) {
		n.ifs[k].there = n.ifs[k].up = true;
		n.ifs[k].mac = k;
	}
	n.ifs[BRIDGE(0)].filters = n.ifs[BRIDGE(1)].filters = true;
	n.ifs[BRIDGE(1)].vrf = 1;
	for (unsigned int k = 0; k < 3; k++) {
		n.ifs[SVI(k)].lower = BRIDGE(0);
		n.ifs[SVI(k)].vlan = k == 1 ? 2 : 1;
		n.ifs[SVI(k)].vrf = k == 1 ? 2 : 1;
	}
	n.ifs[SVI(2)].up = false;
	for (unsigned int k = 0; k < 2; k++) {
		n.ifs[MACVLAN(k)].lower = SVI(0);
		n.ifs[MACVLAN(k)].vrf = 1;
		n.ifs[MACVLAN(k)].up = false;
		n.ifs[VXLAN(k)].lower = BRIDGE(0);
		n.ifs[VXLAN(k)].source = 1;
	}
	/* a gateway that gives its SVI's MAC to the MAC-VLAN */
	n.ifs[MACVLAN(1)].mac = n.ifs[SVI(0)].mac;
	n.ifs[VXLAN(0)].vlans[0] = 1;
	n.ifs[VXLAN(1)].vlans[1] = 2;
	for (unsigned int i = 0; i < 2; i++) {
		n.inst[i].tenant = 1 + i;
		n.inst[i].route = true;
	}
	return n;
}

#define DEPTH 3

/* Every sequence of DEPTH events from the start, up to the first thing that breaks */
static const char *walk(bool say)
{
	struct node start = node_start();
	unsigned int from = 0, to, edges = 0;

	broken = NULL;
	memset(ended, 0, sizeof(ended));
	seen = hash_create(state_key, state_same, "states");
	look(&start, 0, true);
	look(&start, 1, true);
	of_bgpd(&start, &(struct happening){ BGPD_ANSWERS, 0 });
	holds(&start);
	state_add(&start, 0, 0);
	for (unsigned int depth = 0; depth < DEPTH && !broken; depth++) {
		to = n_states;
		for (; from < to && !broken; from++)
			for (unsigned int k = 0; k < n_events && !broken; k++) {
				struct node n;

				memcpy(&n, states[from].node, sizeof(n));
				event_runs(&n, &events[k]);
				holds(&n);
				entries_stay(states[from].node, &n, &events[k]);
				look_again(&n);
				edges++;
				if (depth + 1 < DEPTH || broken)
					state_add(&n, k, from);
				if (!broken || !say)
					continue;
				printf("%s, behind", broken);
				way_print(from);
				printf(" (%u of %u)\n", events[k].change, events[k].of);
			}
	}
	if (say)
		printf("%u states, %u events\n", n_states, edges);
	states_free();
	return broken;
}

static void model(void)
{
	static struct happening all[128];
	static const enum change of_any[] = { COMES_OR_GOES, UP_OR_DOWN, RENAMED, NOTHING_NEW };
	static const enum change of_vxlan[] = {
		OTHER_BRIDGE, FIRST_VLAN,  BRIDGE_AND_VLAN,  AWAY,	OTHER_SOURCE,
		NO_SOURCE,    SOURCE_READ, OTHER_PORT,	     PORT_READ, SETTLED,
		BLOCKED,      OTHER_MAC,   SOURCE_AND_BRIDGE
	};
	static const enum change of_none[] = { TENANTS_CHANGE, ENDPOINTS, EVPN_SWITCHED,
					       BGPD_ANSWERS,   BGPD_ENDS, BGPD_COMES,
					       BGPD_ASKS };

	for (uint8_t k = 1; k < IFS; k++) {
		for (size_t c = 0; c < array_size(of_any); c++)
			all[n_events++] = (struct happening){ of_any[c], k };
		if (k < VXLAN(0))
			all[n_events++] = (struct happening){ OTHER_VRF, k };
		if (k < MACVLAN(0))
			all[n_events++] = (struct happening){ OTHER_MAC, k };
		if (k < SVI(0))
			all[n_events++] = (struct happening){ FILTERING, k };
		for (size_t c = 0; k >= VXLAN(0) && c < array_size(of_vxlan); c++)
			all[n_events++] = (struct happening){ of_vxlan[c], k };
	}
	all[n_events++] = (struct happening){ SECOND_VLAN, VXLAN(1) };
	all[n_events++] = (struct happening){ EXCHANGE, VXLAN(1) };
	for (uint8_t i = 0; i < 2; i++) {
		all[n_events++] = (struct happening){ TENANT, i };
		all[n_events++] = (struct happening){ ENDPOINT, i };
		all[n_events++] = (struct happening){ PEER_ROUTE, i };
		all[n_events++] = (struct happening){ LATE_ROUTE, i };
	}
	for (size_t c = 0; c < array_size(of_none); c++)
		all[n_events++] = (struct happening){ of_none[c], 0 };
	events = all;

	for (fault = FAULT_NONE; fault < FAULTS; fault++) {
		const char *what = walk(fault == FAULT_NONE);

		/* a fault is found once the model without one holds */
		if (fault != FAULT_NONE)
			printf("%s\n", what ? what : "nothing breaks");
		result(fault_names[fault], fault == FAULT_NONE ? !what : !failed && what);
	}
}

int main(int argc, char **argv)
{
	addresses_make();
	places();
	places_l2();
	claim_words();
	every_place();
	every_endpoint();
	every_source();
	every_router_mac();
	every_macvlan();
	every_absent_word();
	every_word();
	every_svi_word();
	every_tell();
	every_move();
	every_l2_look();
	model();
	printf("end.\n");
	return failed;
}
