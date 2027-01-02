// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The name of an EVPN instance in a message (lib/zapi_evpn.h): which two
 * are the same, what comes back out of a stream, and what a stream may not
 * hold.
 */

#include <zebra.h>

#include "stream.h"
#include "zapi_evpn.h"
#include "zclient.h"

static bool all_ok = true;

static void result(const char *what, bool ok)
{
	printf("%s: %s\n", what, ok ? "OK" : "failed");
	if (!ok)
		all_ok = false;
}

/* the parts the names of the pairs are built of: an L3VNI has no tenant */
static const char *const domains[] = { "evpn1", "evpn2" };
static const char *const entries[] = { "bd100", "RED" };
static const char *const tenants[] = { "", "RED", "BLUE" };
static const vni_t vnis[] = { 100, 200 };

#define N_NAMES (2 * 2 * 3 * 2 + 2 * 2 * 2)

static size_t names_all(struct zapi_evpn_name *names)
{
	size_t n = 0;

	for (size_t d = 0; d < array_size(domains); d++)
		for (size_t e = 0; e < array_size(entries); e++)
			for (size_t v = 0; v < array_size(vnis); v++) {
				for (size_t t = 0; t < array_size(tenants); t++)
					zapi_evpn_name_l2(&names[n++], domains[d], entries[e],
							  tenants[t], vnis[v]);
				zapi_evpn_name_l3(&names[n++], domains[d], entries[e], vnis[v]);
			}
	return n;
}

static bool through_stream(const struct zapi_evpn_name *name, struct zapi_evpn_name *back)
{
	struct stream *s = stream_new(ZAPI_EVPN_NAME_MAX + 4);
	uint32_t behind = 0;
	bool ok;

	zapi_evpn_name_encode(s, name);
	stream_putl(s, 0xfeedbeef);
	/* what is behind the name is read from where the name ends */
	ok = zapi_evpn_name_decode(s, back) && stream_getl2(s, &behind) && behind == 0xfeedbeef &&
	     STREAM_READABLE(s) == 0;
	stream_free(s);
	return ok;
}

static void test_pairs(void)
{
	struct zapi_evpn_name names[N_NAMES], back;
	bool compare = true, wire = true;
	size_t n = names_all(names);

	assert(n == N_NAMES);
	for (size_t a = 0; a < n; a++) {
		wire &= through_stream(&names[a], &back);
		for (size_t b = 0; b < n; b++) {
			compare &= zapi_evpn_name_same(&names[a], &names[b]) == (a == b);
			wire &= zapi_evpn_name_same(&back, &names[b]) == (a == b);
		}
	}
	result("pairs: two names are the same exactly if every part is", compare);
	result("pairs: a name is the same behind the stream", wire);
}

/* A name with a domain, an entry and a tenant of these lengths, as a stream has it. */
static struct stream *raw(uint8_t kind, size_t domain, size_t entry, size_t tenant, uint8_t encap)
{
	struct stream *s = stream_new(4 * UINT8_MAX);
	size_t lens[] = { domain, entry, tenant };

	stream_putc(s, kind);
	for (size_t k = 0; k < array_size(lens); k++) {
		stream_putc(s, lens[k]);
		for (size_t c = 0; c < lens[k]; c++)
			stream_putc(s, 'a' + k);
	}
	stream_putc(s, encap);
	stream_putl(s, 100);
	return s;
}

static bool raw_read(uint8_t kind, size_t domain, size_t entry, size_t tenant, uint8_t encap)
{
	struct stream *s = raw(kind, domain, entry, tenant, encap);
	struct zapi_evpn_name name;
	bool ok = zapi_evpn_name_decode(s, &name);

	if (ok)
		ok = strlen(name.domain) == domain && strlen(name.entry) == entry &&
		     strlen(name.tenant) == tenant && name.wire.vni == 100;
	stream_free(s);
	return ok;
}

static void test_lengths(void)
{
	static const size_t lens[] = { 0, 1, 64, 65, 255 };
	bool l2 = true, l3 = true;

	for (size_t d = 0; d < array_size(lens); d++)
		for (size_t e = 0; e < array_size(lens); e++)
			for (size_t t = 0; t < array_size(lens); t++) {
				bool named = lens[d] && lens[d] <= 64 && lens[e] && lens[e] <= 64;

				l2 &= raw_read(ZAPI_EVPN_L2, lens[d], lens[e], lens[t],
					       EVPN_ENCAP_VXLAN) == (named && lens[t] <= 64);
				l3 &= raw_read(ZAPI_EVPN_L3, lens[d], lens[e], lens[t],
					       EVPN_ENCAP_VXLAN) == (named && !lens[t]);
			}
	result("lengths: a bridge domain has a domain and an entry of 1 to 64, a tenant of 0 to 64",
	       l2);
	result("lengths: an L3VNI has a domain and an entry of 1 to 64 and no tenant", l3);
}

static void test_longest(void)
{
	char text[ZAPI_EVPN_NAMSIZ], str[ZAPI_EVPN_NAME_STRLEN];
	struct stream *s = stream_new(ZAPI_EVPN_NAME_MAX);
	struct zapi_evpn_name name, back;

	memset(text, 'x', sizeof(text) - 1);
	text[sizeof(text) - 1] = '\0';
	zapi_evpn_name_l2(&name, text, text, text, 16777215);
	zapi_evpn_name_encode(s, &name);
	result("longest: it has ZAPI_EVPN_NAME_MAX octets",
	       stream_get_endp(s) == ZAPI_EVPN_NAME_MAX);
	result("longest: no part of it is cut",
	       zapi_evpn_name_decode(s, &back) && zapi_evpn_name_same(&name, &back));
	/* every part and the last bracket are in the text */
	zapi_evpn_name_str(&name, str, sizeof(str));
	result("longest: its text is whole",
	       strlen(str) < sizeof(str) - 1 && str[strlen(str) - 1] == ')');
	stream_free(s);
}

static void test_cut(void)
{
	struct zapi_evpn_name name, back;
	struct stream *s = stream_new(ZAPI_EVPN_NAME_MAX), *cut;
	bool ok = true;

	zapi_evpn_name_l2(&name, "evpn1", "bd100", "RED", 100);
	zapi_evpn_name_encode(s, &name);
	for (size_t len = 0; len < stream_get_endp(s); len++) {
		cut = stream_new(ZAPI_EVPN_NAME_MAX);
		stream_put(cut, STREAM_DATA(s), len);
		ok &= !zapi_evpn_name_decode(cut, &back);
		stream_free(cut);
	}
	result("cut: a message that ends in the name has none", ok);
	stream_free(s);
}

static void test_refused(void)
{
	struct zapi_evpn_name back;
	struct stream *s;
	bool ok = true;

	for (unsigned int kind = 0; kind <= UINT8_MAX; kind++)
		ok &= raw_read(kind, 5, 5, 0, EVPN_ENCAP_VXLAN) ==
		      (kind == ZAPI_EVPN_L2 || kind == ZAPI_EVPN_L3);
	result("refused: a kind that is none", ok);

	ok = true;
	for (unsigned int encap = 0; encap <= UINT8_MAX; encap++)
		ok &= raw_read(ZAPI_EVPN_L2, 5, 5, 5, encap) == (encap == EVPN_ENCAP_VXLAN);
	result("refused: an encapsulation that is not built", ok);

	/* the third character of the domain: "aa" would be another name */
	s = raw(ZAPI_EVPN_L2, 5, 5, 5, EVPN_ENCAP_VXLAN);
	stream_putc_at(s, 4, '\0');
	result("refused: a string with a NUL in it", !zapi_evpn_name_decode(s, &back));
	stream_free(s);
}

static bool replay_same(const struct zapi_evpn_replay *a, const struct zapi_evpn_replay *b)
{
	return a->scope == b->scope && a->id == b->id &&
	       (a->scope == ZAPI_EVPN_REPLAY_ALL || zapi_evpn_name_same(&a->name, &b->name));
}

/* Whether the request, or the end of its replay, comes back whole and not from a part of it. */
static bool replay_through(const struct zapi_evpn_replay *request, bool complete, bool ready,
			   bool is_done)
{
	struct stream *s = stream_new(ZAPI_EVPN_NAME_MAX + 16), *cut;
	struct zapi_evpn_replay_done done = { .complete = complete, .ready = ready }, back;
	bool ok = true;

	done.request = *request;
	if (is_done)
		zapi_evpn_replay_done_encode(s, &done);
	else
		zapi_evpn_replay_encode(s, request);
	for (size_t len = 0; len <= stream_get_endp(s); len++) {
		bool whole = len == stream_get_endp(s), read;

		cut = stream_new(ZAPI_EVPN_NAME_MAX + 16);
		stream_put(cut, STREAM_DATA(s), len);
		read = is_done ? zapi_evpn_replay_done_decode(cut, &back)
			       : zapi_evpn_replay_decode(cut, &back.request);
		ok &= read == whole;
		if (whole)
			ok &= replay_same(&back.request, request) && STREAM_READABLE(cut) == 0 &&
			      (!is_done || (back.complete == complete && back.ready == ready));
		stream_free(cut);
	}
	stream_free(s);
	return ok;
}

static void test_replay(void)
{
	struct zapi_evpn_replay requests[3] = {
		{ .scope = ZAPI_EVPN_REPLAY_ALL, .id = 1 },
		{ .scope = ZAPI_EVPN_REPLAY_INSTANCE, .id = 0xf0000000 },
		{ .scope = ZAPI_EVPN_REPLAY_INSTANCE, .id = 0 },
	}, back;
	bool asked = true, ended = true, scopes = true;
	struct stream *s;

	zapi_evpn_name_l2(&requests[1].name, "evpn1", "bd100", "", 100);
	zapi_evpn_name_l3(&requests[2].name, "evpn1", "RED", 4000);
	for (size_t k = 0; k < array_size(requests); k++) {
		asked &= replay_through(&requests[k], false, false, false);
		for (unsigned int bits = 0; bits < 4; bits++)
			ended &= replay_through(&requests[k], bits & 1, bits & 2, true);
	}
	result("replay: a request is whole or none", asked);
	result("replay: the end of one is whole or none", ended);

	for (unsigned int scope = 0; scope <= UINT8_MAX; scope++) {
		s = stream_new(ZAPI_EVPN_NAME_MAX + 16);
		stream_putc(s, scope);
		if (scope != ZAPI_EVPN_REPLAY_ALL)
			zapi_evpn_name_encode(s, &requests[1].name);
		stream_putl(s, 7);
		scopes &= zapi_evpn_replay_decode(s, &back) ==
			  (scope == ZAPI_EVPN_REPLAY_ALL || scope == ZAPI_EVPN_REPLAY_INSTANCE);
		stream_free(s);
	}
	result("replay: a scope that is none is refused", scopes);
}

/* every pair of identities: each kind with the VNI 0 and with one */
static void test_hop(void)
{
	static const vni_t vni[] = { 0, 5000 };
	struct stream *s = stream_new(64);
	bool right = true, cut = true, same = true;

	for (unsigned int n = 0; n < 5 * 5 * 4; n++) {
		struct zapi_evpn_hop hop = {
			.own = { .encap = n % 5, .vni = vni[(n / 25) & 1] },
			.target = { .encap = n / 5 % 5, .vni = vni[n / 50] },
		};
		struct zapi_evpn_hop back;
		bool own = hop.own.encap == EVPN_ENCAP_VXLAN && hop.own.vni;
		bool target = hop.target.encap == EVPN_ENCAP_VXLAN && hop.target.vni;
		bool no_own = hop.own.encap == EVPN_ENCAP_NONE && !hop.own.vni;
		bool no_target = hop.target.encap == EVPN_ENCAP_NONE && !hop.target.vni;
		bool good = (own && target) || (own && no_target) || (no_own && target);
		size_t len;

		stream_reset(s);
		zapi_evpn_hop_encode(s, &hop);
		len = stream_get_endp(s);
		right = right && zapi_evpn_hop_decode(s, &back) == good;
		if (!good)
			continue;
		same = same && !evpn_wire_id_cmp(&hop.own, &back.own) &&
		       !evpn_wire_id_cmp(&hop.target, &back.target) && !STREAM_READABLE(s);
		while (len--) {
			stream_set_getp(s, 0);
			stream_set_endp(s, len);
			cut = cut && !zapi_evpn_hop_decode(s, &back);
		}
	}
	result("next hop: it has its own identity, a target or both", right);
	result("next hop: what is read is what was said", same);
	result("next hop: a message that ends in it is refused", cut);
	stream_free(s);
}

/* a next hop is read as it is: the member of a group has a name and brings no router MAC */
static void test_hop_flags(void)
{
	static const uint8_t of_flags[] = { 0, ZAPI_NEXTHOP_FLAG_EVPN, ZAPI_NEXTHOP_FLAG_EVPN_NAMED,
					    ZAPI_NEXTHOP_FLAG_EVPN | ZAPI_NEXTHOP_FLAG_EVPN_NAMED };
	static const char *const names[] = {
		"next hop: neither of EVPN nor with a name, it is read",
		"next hop: of EVPN and without a name, it is read",
		"next hop: with a name and not of EVPN, it is read",
		"next hop: of EVPN and with a name, it is read",
	};

	for (unsigned int i = 0; i < array_size(of_flags); i++) {
		struct zapi_nexthop nh = {
			.type = NEXTHOP_TYPE_IPV4_IFINDEX,
			.flags = of_flags[i],
			.ifindex = CHECK_FLAG(of_flags[i], ZAPI_NEXTHOP_FLAG_EVPN_NAMED) ? 0 : 7,
			.evpn = { .own = evpn_wire_id_vni(5000), .target = evpn_wire_id_vni(5000) },
		};
		struct zapi_nexthop back = {};
		struct stream *s = stream_new(256);

		zapi_nexthop_encode(s, &nh, 0, 0);
		result(names[i],
		       !zapi_nexthop_decode(s, &back, 0, 0) && !STREAM_READABLE(s) &&
			       CHECK_FLAG(back.flags, ZAPI_NEXTHOP_FLAG_EVPN_NAMED) ==
				       CHECK_FLAG(of_flags[i], ZAPI_NEXTHOP_FLAG_EVPN_NAMED));
		stream_free(s);
	}
}

int main(int argc, char **argv)
{
	test_pairs();
	test_lengths();
	test_longest();
	test_cut();
	test_refused();
	test_replay();
	test_hop();
	test_hop_flags();
	return all_ok ? 0 : 1;
}
