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

#include "evpn_lease.h"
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

/* The words that evpn_es_word_make() can make, by which names there are. */
static bool word_through(const struct evpn_es_word *word, size_t *octets)
{
	const esi_t esi = { { 0x00, 1, 2, 3, 4, 5, 6, 7, 8, 9 } };
	struct stream *s = stream_new(ZAPI_EVPN_ES_WORDS_MAX(1, EVPN_ES_CLOSED_MAX) + 4);
	/* one that was there: it is replaced, and its memory freed */
	struct ipaddr was_closed = { .ipa_type = IPADDR_V4, .ipaddr_v4.s_addr = htonl(1) };
	struct evpn_es_word was = { .second = was_closed, .closed_count = 1, .closed = &was_closed };
	struct evpn_es_word back = {};
	uint32_t behind = 0;
	esi_t of = {};
	bool ok;

	evpn_es_word_copy(&back, &was);
	zapi_evpn_es_word_encode(s, &esi, word);
	*octets = stream_get_endp(s);
	stream_putl(s, 0xfeedbeef);
	ok = zapi_evpn_es_word_decode(s, &of, &back) && !memcmp(&of, &esi, sizeof(of)) &&
	     evpn_es_word_is_same(&back, word) && stream_getl2(s, &behind) &&
	     behind == 0xfeedbeef && !STREAM_READABLE(s);
	evpn_es_word_clear(&back);
	stream_free(s);
	return ok;
}

/* The record of word, cut to its first octets: whether it is read, with nothing left behind. */
static bool word_cut_read(const struct evpn_es_word *word, size_t octets)
{
	const esi_t esi = {};
	struct stream *s = stream_new(ZAPI_EVPN_ES_WORDS_MAX(1, EVPN_ES_CLOSED_MAX));
	struct evpn_es_word back = {};
	esi_t of;
	bool ok;

	zapi_evpn_es_word_encode(s, &esi, word);
	stream_set_endp(s, octets);
	ok = zapi_evpn_es_word_decode(s, &of, &back);
	if (!ok && (!evpn_es_word_is_none(&back) || back.closed || back.closed_count))
		ok = true;
	evpn_es_word_clear(&back);
	stream_free(s);
	return ok;
}

static bool word_raw_read(uint8_t flags, unsigned int names, unsigned int closed)
{
	const esi_t esi = {};
	struct ipaddr node = { .ipa_type = IPADDR_V4, .ipaddr_v4.s_addr = htonl(0xc0000201) };
	struct stream *s = stream_new(ZAPI_EVPN_ES_WORDS_MAX(1, EVPN_ES_CLOSED_MAX));
	struct evpn_es_word back = {};
	esi_t of;
	bool ok;

	stream_put(s, &esi, sizeof(esi));
	stream_putc(s, flags);
	for (unsigned int i = 0; i < names; i++)
		stream_put_ipaddr(s, &node);
	stream_putc(s, closed);
	for (unsigned int i = 0; i < closed; i++)
		stream_put_ipaddr(s, &node);
	ok = zapi_evpn_es_word_decode(s, &of, &back);
	evpn_es_word_clear(&back);
	stream_free(s);
	return ok;
}

static void test_es_word(void)
{
	static struct ipaddr nodes[EVPN_ES_CLOSED_MAX];
	const unsigned int counts[] = { 0, 1, 2, EVPN_ES_CLOSED_MAX };
	bool same = true, cut = true;
	size_t octets, longest = 0;

	for (unsigned int v6 = 0; v6 < 2; v6++) {
		for (unsigned int i = 0; i < array_size(nodes); i++) {
			memset(&nodes[i], 0, sizeof(nodes[i]));
			nodes[i].ipa_type = v6 ? IPADDR_V6 : IPADDR_V4;
			if (v6)
				nodes[i].ipaddr_v6.s6_addr[15] = i + 1;
			else
				nodes[i].ipaddr_v4.s_addr = htonl(0xc0000200 + i);
		}
		/* names: 1 the first, 2 the second, 3 both */
		for (unsigned int k = 0; k < 3 * 2 * array_size(counts); k++) {
			unsigned int names = 1 + k % 3, closed = counts[k / 6];
			struct evpn_es_word word = { .rest = k / 3 % 2 };

			if (names & 1)
				word.first = nodes[7];
			if (names & 2)
				word.second = nodes[8];
			/* only a word without a first name has closed ones */
			if (closed && names != 2)
				continue;
			word.closed_count = closed;
			word.closed = closed ? nodes : NULL;
			same &= word_through(&word, &octets);
			longest = MAX(longest, octets);
			for (size_t end = 0; end < octets; end++)
				cut &= !word_cut_read(&word, end);
		}
	}
	result("word of a segment: what is read is what was said", same);
	result("word of a segment: a message that ends in it is refused", cut);
	result("word of a segment: it is no longer than its bound",
	       longest <= ZAPI_EVPN_ES_WORDS_MAX(1, EVPN_ES_CLOSED_MAX));
	result("word of a segment: one that names nobody is refused",
	       word_raw_read(1, 1, 0) && !word_raw_read(0, 0, 0) && !word_raw_read(4, 0, 0));
	result("word of a segment: closed nodes beside a first name are refused",
	       word_raw_read(2, 1, 1) && !word_raw_read(1, 1, 1) && !word_raw_read(3, 2, 1));
	result("word of a segment: a flag that is none is refused", !word_raw_read(9, 1, 0));
}

/* The EVI of a segment as zebra tells it: whole or none, and nothing it cannot be. */
static void test_es_evi(void)
{
	static const struct zapi_evpn_es_evi good[] = {
		{ .number = 1 },
		{ .number = 0x0102030405060708, .vid = 4094, .older = EVPN_DF_OLDER_HELD },
		{ .number = UINT64_MAX, .vid = 1, .older = EVPN_DF_OLDER_KEPT },
	};
	struct zapi_evpn_es_evi back;
	bool whole = true, refused = true;
	struct stream *s;

	for (size_t k = 0; k < array_size(good); k++) {
		s = stream_new(64);
		zapi_evpn_es_evi_encode(s, &good[k]);
		for (size_t cut = 0; cut < 11; cut++) {
			stream_set_getp(s, 0);
			stream_set_endp(s, cut);
			whole &= !zapi_evpn_es_evi_decode(s, &back);
		}
		stream_set_getp(s, 0);
		stream_set_endp(s, 11);
		whole &= zapi_evpn_es_evi_decode(s, &back) && !STREAM_READABLE(s) &&
			 back.number == good[k].number && back.vid == good[k].vid &&
			 back.older == good[k].older;
		stream_free(s);
	}
	for (unsigned int k = 0; k < 3; k++) {
		s = stream_new(64);
		stream_putq(s, k == 0 ? 0 : 5);
		stream_putw(s, k == 1 ? 4095 : 10);
		stream_putc(s, k == 2 ? EVPN_DF_OLDER_KEPT + 1 : EVPN_DF_OLDER_HELD);
		refused &= !zapi_evpn_es_evi_decode(s, &back);
		stream_free(s);
	}
	result("EVI of a segment: it is whole or none", whole);
	result("EVI of a segment: no number, no such VLAN, no such word before it", refused);
}

/* An EVI that ends was closed if zebra says so, and by no other octet nor by none */
static void test_es_evi_closed(void)
{
	bool right = true;
	struct stream *s;

	for (unsigned int k = 0; k < 4; k++) {
		s = stream_new(8);
		if (k < 2)
			zapi_evpn_es_evi_closed_encode(s, k);
		else if (k == 2)
			stream_putc(s, 2);
		right &= zapi_evpn_es_evi_closed_decode(s) == (k == 1) && !STREAM_READABLE(s);
		stream_free(s);
	}
	result("EVI of a segment: it ends closed only if zebra says so", right);
}

/* zebra saw an EVI of a segment closed. longest: a name with the most octets */
static void test_es_closed(const struct zapi_evpn_name *longest)
{
	struct zapi_evpn_es_closed closed = { .number = 0x0102030405060708, .count = 0x090a0b0c };
	const struct zapi_evpn_es_closed good = closed;
	struct zapi_evpn_es_closed back;
	bool whole, refused = true;
	struct stream *s;
	size_t end;

	closed.name = *longest;
	s = stream_new(ZAPI_EVPN_ES_CLOSED_MAX);
	zapi_evpn_es_closed_encode(s, &closed);
	end = stream_get_endp(s);
	whole = zapi_evpn_es_closed_decode(s, &back) && !STREAM_READABLE(s) &&
		back.number == good.number && back.count == good.count &&
		zapi_evpn_name_same(&back.name, longest);
	for (size_t cut = 0; cut < end; cut++) {
		stream_set_getp(s, 0);
		stream_set_endp(s, cut);
		whole &= !zapi_evpn_es_closed_decode(s, &back);
	}
	/* no life, no word, no L2VNI */
	for (unsigned int k = 0; k < 3; k++) {
		closed = good;
		closed.name = *longest;
		if (k == 0)
			closed.number = 0;
		else if (k == 1)
			closed.count = 0;
		else
			zapi_evpn_name_l3(&closed.name, "evpn1", "RED", 100);
		stream_reset(s);
		zapi_evpn_es_closed_encode(s, &closed);
		refused &= !zapi_evpn_es_closed_decode(s, &back);
	}
	stream_free(s);
	result("an EVI that is closed: it is whole or none, and fits", whole);
	result("an EVI that is closed: no number, no word, the name of an L3VNI", refused);
}

/* bgpd's word for an EVI of a segment */
static void test_es_role(void)
{
	struct zapi_evpn_es_role role = { .number = 0x0102030405060708, .count = 0x090a0b0c }, back;
	bool whole = true, refused = true, room;
	struct stream *s;
	size_t end;

	zapi_evpn_name_l2(&role.name, "evpn1", "bd100", "RED", 100);
	for (unsigned int word = 0; word <= UINT8_MAX; word++) {
		s = stream_new(ZAPI_EVPN_ES_ROLE_MAX);
		role.word = word;
		zapi_evpn_es_role_encode(s, &role);
		if (word > EVPN_DF_WORD_OPEN) {
			refused &= !zapi_evpn_es_role_decode(s, &back);
			stream_free(s);
			continue;
		}
		end = stream_get_endp(s);
		whole &= zapi_evpn_es_role_decode(s, &back) && !STREAM_READABLE(s) &&
			 back.number == role.number && back.word == role.word &&
			 back.count == role.count && zapi_evpn_name_same(&back.name, &role.name);
		for (size_t cut = 0; cut < end; cut++) {
			stream_set_getp(s, 0);
			stream_set_endp(s, cut);
			whole &= !zapi_evpn_es_role_decode(s, &back);
		}
		stream_free(s);
	}
	role.word = EVPN_DF_WORD_NOT;
	for (unsigned int k = 0; k < 2; k++) {
		s = stream_new(ZAPI_EVPN_ES_ROLE_MAX);
		if (k)
			zapi_evpn_name_l3(&role.name, "evpn1", "RED", 100);
		else
			role.number = 0;
		zapi_evpn_es_role_encode(s, &role);
		refused &= !zapi_evpn_es_role_decode(s, &back);
		stream_free(s);
		role.number = 1;
	}

	role.name = (struct zapi_evpn_name){ .kind = ZAPI_EVPN_L2, .wire = evpn_wire_id_vni(100) };
	memset(role.name.domain, 'd', ZAPI_EVPN_NAMSIZ - 1);
	memset(role.name.entry, 'e', ZAPI_EVPN_NAMSIZ - 1);
	memset(role.name.tenant, 't', ZAPI_EVPN_NAMSIZ - 1);
	s = stream_new(2 * ZAPI_EVPN_ES_ROLE_MAX);
	zapi_evpn_es_role_encode(s, &role);
	room = stream_get_endp(s) <= ZAPI_EVPN_ES_ROLE_MAX;
	stream_free(s);

	result("word for an EVI: it is whole or none", whole);
	result("word for an EVI: no number, no such word, the name of an L3VNI", refused);
	result("word for an EVI: ZAPI_EVPN_ES_ROLE_MAX octets are enough", room);
	test_es_closed(&role.name);
}

/* What is in front of the words of a message */
static void test_es_roles(void)
{
	const struct zapi_evpn_es_roles roles = {
		.esi.val = { 3, 1, 2, 3, 4, 5, 6, 7, 8, 9 },
		.keep_sec = 0x0102,
		.breaks = 0x03040506,
	};
	struct zapi_evpn_es_roles back;
	struct stream *s = stream_new(64);
	const size_t at = zapi_evpn_es_roles_encode(s, &roles), end = stream_get_endp(s);
	bool whole;

	zapi_evpn_es_roles_count(s, at, 0x0708);
	whole = end == ZAPI_EVPN_ES_ROLES_LEN && zapi_evpn_es_roles_decode(s, &back) &&
		!STREAM_READABLE(s) && !memcmp(&back.esi, &roles.esi, sizeof(back.esi)) &&
		back.keep_sec == roles.keep_sec && back.breaks == roles.breaks &&
		back.count == 0x0708;
	for (size_t cut = 0; cut < end; cut++) {
		stream_set_getp(s, 0);
		stream_set_endp(s, cut);
		whole &= !zapi_evpn_es_roles_decode(s, &back);
	}
	stream_free(s);
	result("words for EVIs: what is in front of them is whole or none", whole);
}

/* bgpd's heartbeat */
static void test_es_lease(void)
{
	const uint64_t signs[] = {
		evpn_lease_sign_of(0, 0),
		evpn_lease_sign_of(7, 123456789),
		evpn_lease_sign_of(EVPN_LEASE_BREAKS, EVPN_LEASE_FOREVER),
	};
	const struct {
		uint32_t breaks;
		uint64_t until;
	} none[] = { { EVPN_LEASE_BREAKS + 1, 5 }, { 5, EVPN_LEASE_FOREVER + 1 } };
	struct stream *s = stream_new(64);
	bool whole = true, refused = true;
	uint64_t back;

	for (unsigned int i = 0; i < array_size(signs); i++) {
		stream_reset(s);
		zapi_evpn_es_lease_encode(s, signs[i]);
		whole &= stream_get_endp(s) == ZAPI_EVPN_ES_LEASE_LEN &&
			 zapi_evpn_es_lease_decode(s, &back) && !STREAM_READABLE(s) &&
			 back == signs[i];
		for (size_t cut = 0; cut < ZAPI_EVPN_ES_LEASE_LEN; cut++) {
			stream_set_getp(s, 0);
			stream_set_endp(s, cut);
			whole &= !zapi_evpn_es_lease_decode(s, &back);
		}
	}
	for (unsigned int i = 0; i < array_size(none); i++) {
		stream_reset(s);
		stream_putl(s, none[i].breaks);
		stream_putq(s, none[i].until);
		refused &= !zapi_evpn_es_lease_decode(s, &back);
	}
	stream_free(s);
	result("the heartbeat of the open ports: it is whole or none", whole);
	result("the heartbeat of the open ports: no such count, no such time", refused);
}

/* Where an address is that zebra answers about */
static void test_place(void)
{
	struct zapi_nht_place places[] = {
		{ .kind = ZAPI_NHT_PLACE_NONE }, { .kind = ZAPI_NHT_PLACE_UNKNOWN },
		{ .kind = ZAPI_NHT_PLACE_BD },	 { .kind = ZAPI_NHT_PLACE_BD },
		{ .kind = ZAPI_NHT_PLACE_BD },	 { .kind = ZAPI_NHT_PLACE_BD },
	};
	struct zapi_nht_place back;
	bool same = true, whole = true, short_ones = true, refused = true;
	uint32_t behind;
	struct stream *s;
	size_t end;

	zapi_evpn_name_l2(&places[2].bd, "evpn1", "bd100", "RED", 100);
	zapi_evpn_name_l2(&places[3].bd, "evpn1", "bd100", "RED", 200);
	zapi_evpn_name_l2(&places[4].bd, "evpn1", "bd100", "", 100);
	zapi_evpn_name_l2(&places[5].bd, "evpn1", "bd200", "RED", 100);
	for (size_t i = 0; i < array_size(places); i++) {
		for (size_t j = 0; j < array_size(places); j++)
			same &= zapi_nht_place_same(&places[i], &places[j]) == (i == j);

		s = stream_new(ZAPI_NHT_PLACE_MAX + 4);
		zapi_nht_place_encode(s, &places[i]);
		end = stream_get_endp(s);
		short_ones &= places[i].kind == ZAPI_NHT_PLACE_BD || end == 1;
		stream_putl(s, 0xfeedbeef);
		whole &= zapi_nht_place_decode(s, &back) &&
			 zapi_nht_place_same(&back, &places[i]) && stream_getl2(s, &behind) &&
			 behind == 0xfeedbeef;
		for (size_t cut = 0; cut < end; cut++) {
			stream_set_getp(s, 0);
			stream_set_endp(s, cut);
			whole &= !zapi_nht_place_decode(s, &back);
		}
		stream_free(s);
	}

	/* what a name is of is no part of a place that has none */
	back = (struct zapi_nht_place){ .kind = ZAPI_NHT_PLACE_NONE, .bd = places[2].bd };
	same &= zapi_nht_place_same(&back, &places[0]);

	for (unsigned int kind = ZAPI_NHT_PLACE_UNKNOWN + 1; kind <= UINT8_MAX; kind++) {
		s = stream_new(ZAPI_NHT_PLACE_MAX);
		stream_putc(s, kind);
		zapi_evpn_name_encode(s, &places[2].bd);
		refused &= !zapi_nht_place_decode(s, &back);
		stream_free(s);
	}
	s = stream_new(ZAPI_NHT_PLACE_MAX);
	back = (struct zapi_nht_place){ .kind = ZAPI_NHT_PLACE_BD };
	zapi_evpn_name_l3(&back.bd, "evpn1", "RED", 100);
	zapi_nht_place_encode(s, &back);
	refused &= !zapi_nht_place_decode(s, &back);
	stream_free(s);

	result("place of an address: two are the same exactly if they say the same", same);
	result("place of an address: it is whole or none", whole);
	result("place of an address: without a bridge domain it has one octet", short_ones);
	result("place of an address: no such kind, the name of an L3VNI", refused);
}

/* What is said of a bridge domain: each value against each other one, with a tenant and without */
static void test_l2_said(void)
{
	static const struct ipaddr v4 = { .ipa_type = IPADDR_V4, .ipaddr_v4.s_addr = 9 };
	struct zapi_evpn_l2_said said[2 * 2 * 2 * ZAPI_EVPN_SVIS * 2], back;
	struct zapi_evpn_name with, without;
	bool whole = true, same = true, refused = true;
	const struct zapi_evpn_name *name;
	char longest[ZAPI_EVPN_NAMSIZ];
	struct stream *s;
	size_t end;

	memset(longest, 'v', sizeof(longest) - 1);
	longest[sizeof(longest) - 1] = '\0';
	zapi_evpn_name_l2(&with, "dc", "bd", "RED", 100);
	zapi_evpn_name_l2(&without, "dc", "bd", "", 100);
	for (size_t k = 0; k < array_size(said); k++) {
		said[k] = (struct zapi_evpn_l2_said){ .svi = k / 8 % ZAPI_EVPN_SVIS };
		if (k >= array_size(said) / 2)
			said[k].router_mac = (struct ethaddr){ { 2, 0, 0, 0, 2, 1 } };
		if (k & 1)
			said[k].source = v4;
		said[k].group.s_addr = k & 2 ? 7 : 0;
		if (said[k].svi != ZAPI_EVPN_SVI_NO_TENANT)
			strlcpy(said[k].linux_vrf, k & 4 ? "RED" : longest,
				sizeof(said[k].linux_vrf));
		else if (k & 4)
			said[k].group.s_addr += 100;
	}
	for (size_t k = 0; k < array_size(said); k++) {
		name = said[k].linux_vrf[0] ? &with : &without;
		s = stream_new(ZAPI_EVPN_L2_SAID_MAX);
		zapi_evpn_l2_said_encode(s, &said[k]);
		end = stream_get_endp(s);
		for (size_t cut = 0; cut <= end; cut++) {
			stream_set_getp(s, 0);
			stream_set_endp(s, cut);
			whole &= zapi_evpn_l2_said_decode(s, name, &back) == (cut == end);
		}
		whole &= !STREAM_READABLE(s);
		for (size_t j = 0; j < array_size(said); j++)
			same &= zapi_evpn_l2_said_same(&back, &said[j]) == (j == k);
		stream_set_getp(s, 0);
		refused &= !zapi_evpn_l2_said_decode(s, name == &with ? &without : &with, &back);
		stream_free(s);
	}
	/* no such word, "layer 2 only" beside a Linux VRF, the MAC of a group */
	for (unsigned int k = 0; k < 3; k++) {
		back = (struct zapi_evpn_l2_said){ .linux_vrf = "RED",
						   .svi = k == 0   ? 0
							  : k == 1 ? ZAPI_EVPN_SVIS
								   : ZAPI_EVPN_SVI_ROUTED };
		if (k == 2)
			back.router_mac = (struct ethaddr){ { 3, 0, 0, 0, 2, 1 } };
		s = stream_new(ZAPI_EVPN_L2_SAID_MAX);
		zapi_evpn_l2_said_encode(s, &back);
		refused &= !zapi_evpn_l2_said_decode(s, &with, &back);
		stream_free(s);
	}
	result("what is said of a bridge domain: it is whole or none", whole);
	result("what is said of a bridge domain: two are the same exactly if they say the same",
	       same);
	result("what is said of a bridge domain: no such word, one that does not fit the name",
	       refused);
}

/* What an L3VNI has: each address of the device, with and without a shared MAC */
static void test_l3_said(void)
{
	static const struct ipaddr sources[] = {
		{ .ipa_type = IPADDR_NONE },
		{ .ipa_type = IPADDR_V4, .ipaddr_v4.s_addr = 0x01020304 },
		{ .ipa_type = IPADDR_V6, .ipaddr_v6.s6_addr = { 0xfd, 1, [15] = 7 } },
	};
	struct zapi_evpn_l3_said said[array_size(sources) * 4 * 2], back;
	bool whole = true, same = true, refused = true, fits = true;
	const struct ethaddr group = { { 3, 0, 0, 0, 2, 1 } };
	const struct ethaddr *rmac;
	struct stream *s;
	size_t end;

	for (size_t k = 0; k < array_size(said); k++) {
		said[k] = (struct zapi_evpn_l3_said){
			.source = sources[k / 4 % array_size(sources)],
			.own = { { 2, 0, 0, 0, 0, 1 + (k & 1) } },
			.has_shared = k & 2,
		};
		if (k & 2)
			said[k].shared = (struct ethaddr){ { 2, 0, 0, 0, 1, 1 } };
		if (k >= array_size(said) / 2)
			said[k].router_mac = (struct ethaddr){ { 2, 0, 0, 0, 2, 1 } };
	}
	for (size_t k = 0; k < array_size(said); k++) {
		s = stream_new(64);
		zapi_evpn_l3_said_encode(s, &said[k]);
		end = stream_get_endp(s);
		fits &= end <= ZAPI_EVPN_L3_SAID_MAX;
		for (size_t cut = 0; cut <= end; cut++) {
			stream_set_getp(s, 0);
			stream_set_endp(s, cut);
			whole &= zapi_evpn_l3_said_decode(s, &back) == (cut == end);
		}
		whole &= !STREAM_READABLE(s);
		for (size_t j = 0; j < array_size(said); j++)
			same &= zapi_evpn_l3_said_same(&back, &said[j]) == (j == k);
		rmac = zapi_evpn_l3_said_rmac(&back);
		same &= rmac->octet[4] == !!(k & 2);
		stream_free(s);
	}
	for (unsigned int k = 0; k < 3; k++) {
		s = stream_new(64);
		stream_putw(s, k == 0 ? 7 : IPADDR_NONE);
		stream_put(s, NULL, ETH_ALEN);
		stream_putc(s, k == 1 ? 2 : 1);
		stream_put(s, NULL, ETH_ALEN);
		stream_put(s, k == 2 ? &group : NULL, ETH_ALEN);
		refused &= !zapi_evpn_l3_said_decode(s, &back);
		stream_free(s);
	}
	result("what an L3VNI has: it is whole or none", whole);
	result("what an L3VNI has: two are the same exactly if they say the same", same);
	result("what an L3VNI has: no such address, no such shared MAC, no MAC of a group",
	       refused);
	result("what an L3VNI has: ZAPI_EVPN_L3_SAID_MAX octets are enough", fits);
}

/* bgpd's word for the port of a segment */
static void test_es_port(void)
{
	bool whole = true, refused = true;

	for (unsigned int word = 0; word <= UINT8_MAX; word++)
		for (unsigned int bits = 0; bits < 16; bits++)
			for (uint64_t newest = 0; newest < 3; newest++) {
				struct stream *s = stream_new(16);
				struct zapi_evpn_es_port back;
				unsigned int member = bits % 4, shared = bits / 4;
				bool good = newest && member < 2 && shared < 2 &&
					    word <= EVPN_PORT_FREE;

				stream_putq(s, newest << 40);
				stream_putc(s, word);
				stream_putc(s, member);
				stream_putc(s, shared);
				refused &= zapi_evpn_es_port_decode(s, &back) == good;
				if (good) {
					stream_reset(s);
					zapi_evpn_es_port_encode(s, &back);
					whole &= zapi_evpn_es_port_decode(s, &back) &&
						 !STREAM_READABLE(s) &&
						 back.newest == newest << 40 &&
						 back.word == word && back.member == !!member &&
						 back.shared == !!shared;
				}
				for (size_t cut = 0; cut < 11; cut++) {
					stream_set_getp(s, 0);
					stream_set_endp(s, cut);
					whole &= !zapi_evpn_es_port_decode(s, &back);
				}
				stream_free(s);
			}
	result("word for a port: it is whole or none", whole);
	result("word for a port: no number, no such word, a member twice", refused);
}

/* bgpd's word whether it has the first routes of its neighbors */
static void test_first_routes(void)
{
	enum zapi_evpn_first_routes back;
	bool ok = true;

	for (unsigned int octet = 0; octet <= UINT8_MAX; octet++) {
		const bool good = octet <= ZAPI_EVPN_FIRST_ROUTES_NO_NEIGHBOR;
		struct stream *s = stream_new(4);

		stream_putc(s, octet);
		ok &= zapi_evpn_first_routes_decode(s, &back) == good;
		ok &= !zapi_evpn_first_routes_decode(s, &back);
		if (good) {
			stream_reset(s);
			zapi_evpn_first_routes_encode(s, octet);
			ok &= zapi_evpn_first_routes_decode(s, &back) && back == octet &&
			      !STREAM_READABLE(s);
		}
		stream_free(s);
	}
	result("first routes: one octet with one of the words, or none", ok);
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
	test_es_word();
	test_es_evi();
	test_es_evi_closed();
	test_es_role();
	test_es_roles();
	test_es_lease();
	test_place();
	test_l3_said();
	test_l2_said();
	test_es_port();
	test_first_routes();
	return all_ok ? 0 : 1;
}
