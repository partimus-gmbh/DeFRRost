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

int main(int argc, char **argv)
{
	test_pairs();
	test_lengths();
	test_longest();
	test_cut();
	test_refused();
	return all_ok ? 0 : 1;
}
