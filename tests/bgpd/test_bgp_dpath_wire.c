// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The octets of a D-PATH (bgpd/bgp_dpath_wire.c): written out by hand, then every
 * row of segments, also cut at every octet. The sections are those of RFC 10039.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "bgpd/bgp_dpath_wire.h"

static unsigned int asked, failed;

static void expect(bool holds)
{
	asked++;
	failed += !holds;
}

static bool result(const char *name)
{
	const bool good = asked && !failed;

	printf("%s: %u asked, %u wrong: %s\n", name, asked, failed, good ? "OK" : "failed");
	asked = failed = 0;
	return good;
}

/* The example of section 4 item 1: {length=2, <6500:2:IPVPN>,<6500:1:EVPN>} */
static const uint8_t example[] = { 2, 0, 0, 0x19, 0x64, 0, 2, 128, 0, 0, 0x19, 0x64, 0, 1, 70 };
/* each number with octets of its own */
static const uint8_t distinct[] = { 1, 0x81, 0x92, 0xa3, 0xb4, 0xc5, 0xd6, 0xe7 };

static bool same_domain(const struct bgp_dpath_domain *domain, uint32_t global, uint16_t local,
			uint8_t isf)
{
	return domain->id.global_admin == global && domain->id.local_admin == local &&
	       domain->isf == isf;
}

static bool ask_by_hand(void)
{
	const struct bgp_dpath_domain transit = { { 6500, 2 }, 128 };
	const struct bgp_dpath_domain wide = { { 0x8192a3b4, 0xc5d6 }, 0xe7 };
	struct bgp_dpath_wire *read, *made, *longer;

	read = bgp_dpath_wire_read(example, sizeof(example));
	expect(read && read->path.length == 2 && same_domain(&read->path.domain[0], 6500, 2, 128) &&
	       same_domain(&read->path.domain[1], 6500, 1, 70));
	bgp_dpath_wire_unintern(&read);
	expect(!read);

	read = bgp_dpath_wire_read(distinct, sizeof(distinct));
	expect(read && read->path.length == 1 &&
	       same_domain(&read->path.domain[0], 0x8192a3b4, 0xc5d6, 0xe7));
	made = bgp_dpath_wire_prepend(NULL, &wide);
	expect(made && made->size == sizeof(distinct) &&
	       !memcmp(made->octets, distinct, made->size));
	bgp_dpath_wire_unintern(&read);
	bgp_dpath_wire_unintern(&made);

	/* the example grows out of its last domain */
	made = bgp_dpath_wire_prepend(NULL,
				      &(struct bgp_dpath_domain){ .id = { 6500, 1 }, .isf = 70 });
	longer = made ? bgp_dpath_wire_prepend(made, &transit) : NULL;
	expect(longer && longer->size == sizeof(example) &&
	       !memcmp(longer->octets, example, sizeof(example)));
	expect(made && made->path.length == 1 && made->size == BGP_DPATH_MIN_SIZE);
	bgp_dpath_wire_unintern(&made);
	bgp_dpath_wire_unintern(&longer);

	expect(bgp_dpath_of(NULL)->length == 0);
	return result("octets written by hand");
}

/* 4 item 7, one by one */
static bool ask_faults(void)
{
	static const struct {
		size_t size;
		/* the number of domains that the octet at 0, at 8 and at 15 says */
		uint8_t at_0, at_8, at_15;
		enum bgp_dpath_fault fault;
	} cases[] = {
		{ 0, 1, 1, 1, BGP_DPATH_TOO_SHORT },	 { 1, 0, 1, 1, BGP_DPATH_TOO_SHORT },
		{ 7, 1, 1, 1, BGP_DPATH_TOO_SHORT },	 { 8, 1, 1, 1, BGP_DPATH_SOUND },
		{ 8, 0, 1, 1, BGP_DPATH_EMPTY_SEGMENT }, { 8, 2, 1, 1, BGP_DPATH_OVER_END },
		{ 8, 255, 1, 1, BGP_DPATH_OVER_END },	 { 9, 1, 0, 1, BGP_DPATH_SHORT_REST },
		{ 9, 1, 1, 1, BGP_DPATH_SHORT_REST },	 { 15, 1, 1, 1, BGP_DPATH_SHORT_REST },
		{ 15, 2, 0, 1, BGP_DPATH_SOUND },	 { 14, 2, 0, 1, BGP_DPATH_OVER_END },
		{ 16, 1, 1, 0, BGP_DPATH_SOUND },	 { 16, 1, 0, 0, BGP_DPATH_EMPTY_SEGMENT },
		{ 16, 1, 2, 0, BGP_DPATH_OVER_END },	 { 16, 2, 0, 1, BGP_DPATH_SHORT_REST },
		{ 16, 3, 0, 0, BGP_DPATH_OVER_END },	 { 23, 2, 9, 1, BGP_DPATH_SOUND },
		{ 23, 1, 2, 0, BGP_DPATH_SOUND },	 { 23, 3, 0, 0, BGP_DPATH_SHORT_REST },
		{ 23, 4, 0, 0, BGP_DPATH_OVER_END },
	};
	uint8_t octets[32] = {};

	for (unsigned int c = 0; c < array_size(cases); c++) {
		struct bgp_dpath_wire *read;

		octets[0] = cases[c].at_0;
		octets[8] = cases[c].at_8;
		octets[15] = cases[c].at_15;
		expect(bgp_dpath_wire_check(octets, cases[c].size) == cases[c].fault);
		read = bgp_dpath_wire_read(octets, cases[c].size);
		expect(!read == (cases[c].fault != BGP_DPATH_SOUND));
		bgp_dpath_wire_unintern(&read);
	}
	/* words of its own for each */
	for (enum bgp_dpath_fault a = 0; a < BGP_DPATH_FAULTS; a++) {
		expect(bgp_dpath_fault_str(a)[0]);
		for (enum bgp_dpath_fault b = 0; b < a; b++)
			expect(strcmp(bgp_dpath_fault_str(a), bgp_dpath_fault_str(b)));
	}
	return result("malformed");
}

#define SEGMENTS 3

/* segments one behind the other, each domain another one, written octet by octet */
static size_t row(uint8_t *octets, const uint8_t *segments, unsigned int count)
{
	size_t size = 0;
	uint8_t number = 0;

	for (unsigned int s = 0; s < count; s++) {
		octets[size++] = segments[s];
		for (unsigned int d = 0; d < segments[s]; d++) {
			const uint8_t domain[] = { 0, 1, 0, number, 0, number, number };

			memcpy(octets + size, domain, sizeof(domain));
			size += sizeof(domain);
			number++;
		}
	}
	return size;
}

/* Every row of up to three segments: read, cut at every octet, longer by a domain */
static bool ask_rows(void)
{
	static const uint8_t sizes[] = { 1, 2, 3, 254, 255 };
	const struct bgp_dpath_domain front = { { 0xfffefdfc, 0xfbfa }, 0 };
	uint8_t octets[SEGMENTS * (1 + 255 * BGP_DPATH_DOMAIN_SIZE)];

	for (unsigned int pick = 0; pick < 5 * 5 * 5 * SEGMENTS; pick++) {
		const uint8_t segments[SEGMENTS] = { sizes[pick % 5], sizes[pick / 5 % 5],
						     sizes[pick / 25 % 5] };
		const unsigned int count = pick / 125 + 1;
		const size_t size = row(octets, segments, count);
		struct bgp_dpath_wire *read = bgp_dpath_wire_read(octets, size);
		struct bgp_dpath_wire *longer;
		unsigned int domains = 0, ends = 0;
		bool numbered = true;

		for (unsigned int s = 0; s < count; s++)
			domains += segments[s];
		expect(read && read->path.length == domains && read->size == size &&
		       !memcmp(read->octets, octets, size));
		if (!read)
			continue;
		for (unsigned int d = 0; d < domains; d++)
			numbered &= same_domain(&read->path.domain[d], 0x10000 + (d & 0xff),
						d & 0xff, d & 0xff);
		expect(numbered);

		/* sound where a segment ends, and nowhere else */
		for (size_t cut = 0; cut < size; cut++)
			ends += bgp_dpath_wire_check(octets, cut) == BGP_DPATH_SOUND;
		expect(ends == count - 1);

		longer = bgp_dpath_wire_prepend(read, &front);
		expect(longer && longer->path.length == domains + 1 &&
		       bgp_dpath_wire_check(longer->octets, longer->size) == BGP_DPATH_SOUND);
		if (longer) {
			const bool full = segments[0] == 255;

			expect(same_domain(&longer->path.domain[0], 0xfffefdfc, 0xfbfa, 0));
			expect(!memcmp(&longer->path.domain[1], read->path.domain,
				       domains * sizeof(front)));
			expect(longer->octets[0] == (full ? 1 : segments[0] + 1));
			expect(longer->size == size + BGP_DPATH_DOMAIN_SIZE + full);
		}
		expect(!memcmp(read->octets, octets, size));
		bgp_dpath_wire_unintern(&read);
		bgp_dpath_wire_unintern(&longer);
	}
	return result("rows of segments");
}

/* An attribute has two octets for its length */
static bool ask_longest(void)
{
	const struct bgp_dpath_domain front = { { 7, 7 }, 0 };
	/* 36 full segments and one of 176: 65529 octets */
	uint8_t *octets = calloc(1, UINT16_MAX + 1);
	struct bgp_dpath_wire *read, *longer;
	size_t at;

	for (at = 0; at < 36 * 1786; at += 1786)
		octets[at] = 255;
	octets[at] = (UINT16_MAX - at - 1) / BGP_DPATH_DOMAIN_SIZE;
	at += 1 + octets[at] * BGP_DPATH_DOMAIN_SIZE;
	read = bgp_dpath_wire_read(octets, at);
	expect(read && at > UINT16_MAX - BGP_DPATH_MIN_SIZE && at <= UINT16_MAX);
	expect(read && !bgp_dpath_wire_prepend(read, &front));
	bgp_dpath_wire_unintern(&read);

	/* the last one that takes another domain: the first segment has room for it */
	memset(octets, 0, UINT16_MAX);
	octets[0] = 254;
	for (at = 1 + 254 * BGP_DPATH_DOMAIN_SIZE; at + 1786 <= UINT16_MAX - 7; at += 1786)
		octets[at] = 255;
	octets[at] = (UINT16_MAX - 7 - at - 1) / BGP_DPATH_DOMAIN_SIZE;
	at += 1 + octets[at] * BGP_DPATH_DOMAIN_SIZE;
	read = bgp_dpath_wire_read(octets, at);
	longer = read ? bgp_dpath_wire_prepend(read, &front) : NULL;
	expect(longer && longer->size == at + BGP_DPATH_DOMAIN_SIZE && longer->octets[0] == 255);
	bgp_dpath_wire_unintern(&read);
	bgp_dpath_wire_unintern(&longer);
	free(octets);
	return result("the longest attribute");
}

/* One shared copy for the same octets, another one for the same domains in other segments */
static bool ask_shared(void)
{
	static const uint8_t two_segments[] = { 1, 0, 0, 0x19, 0x64, 0, 2, 128,
						1, 0, 0, 0x19, 0x64, 0, 1, 70 };
	struct bgp_dpath_wire *one, *again, *other, *third, *alone;

	one = bgp_dpath_wire_read(example, sizeof(example));
	again = bgp_dpath_wire_read(example, sizeof(example));
	other = bgp_dpath_wire_read(two_segments, sizeof(two_segments));
	expect(one && again && other);
	if (!one || !again || !other)
		return result("shared copies");
	expect(bgp_dpath_wire_key(one) == bgp_dpath_wire_key(again));
	expect(bgp_dpath_wire_key(one) != bgp_dpath_wire_key(other));

	one = bgp_dpath_wire_intern(one);
	expect(one->refcnt == 1 && bgp_dpath_wire_count() == 1);
	again = bgp_dpath_wire_intern(again);
	expect(again == one && one->refcnt == 2 && bgp_dpath_wire_count() == 1);
	third = bgp_dpath_wire_intern(one);
	expect(third == one && one->refcnt == 3 && bgp_dpath_wire_count() == 1);
	other = bgp_dpath_wire_intern(other);
	expect(other != one && other->refcnt == 1 && bgp_dpath_wire_count() == 2);
	expect(other->path.length == one->path.length &&
	       !memcmp(other->path.domain, one->path.domain,
		       one->path.length * sizeof(*one->path.domain)));

	/* one that was never shared takes no reference and no member away */
	alone = bgp_dpath_wire_read(example, sizeof(example));
	bgp_dpath_wire_unintern(&alone);
	expect(!alone && one->refcnt == 3 && bgp_dpath_wire_count() == 2);

	bgp_dpath_wire_unintern(&third);
	bgp_dpath_wire_unintern(&again);
	expect(!third && !again && one->refcnt == 1 && bgp_dpath_wire_count() == 2);
	bgp_dpath_wire_unintern(&one);
	expect(!one && bgp_dpath_wire_count() == 1);
	bgp_dpath_wire_unintern(&other);
	bgp_dpath_wire_unintern(&other);
	expect(!other && bgp_dpath_wire_count() == 0);
	return result("shared copies");
}

/*
 * Which domains this node wrote is beside the octets: no octet says it, and what a
 * neighbor gets reads back as a D-PATH of which none was written here.
 */
static bool ask_written(void)
{
	const struct bgp_dpath_domain first = { { 65000, 101 }, 70 },
				      second = { { 65000, 102 }, 0 };
	struct bgp_dpath_wire *came, *one, *two, *sent, *shared, *dup;

	came = bgp_dpath_wire_read(example, sizeof(example));
	one = bgp_dpath_wire_prepend(came, &first);
	two = bgp_dpath_wire_prepend(one, &second);
	expect(!bgp_dpath_of(NULL)->written && !came->path.written);
	expect(one->path.written == 1 && one->path.length == came->path.length + 1);
	expect(two->path.written == 2 && two->path.length == came->path.length + 2);

	sent = bgp_dpath_wire_read(two->octets, two->size);
	expect(sent && sent->size == two->size && !memcmp(sent->octets, two->octets, two->size));
	expect(sent && sent->path.length == two->path.length && !sent->path.written);

	/* the same octets and not the same value: one of each in the table, also for a copy */
	dup = bgp_dpath_wire_dup(two);
	expect(!dup->refcnt && dup->path.written == 2 && dup->octets != two->octets);
	two = bgp_dpath_wire_intern(two);
	shared = bgp_dpath_wire_intern(dup);
	sent = bgp_dpath_wire_intern(sent);
	expect(shared == two && two->refcnt == 2 && sent != two && bgp_dpath_wire_count() == 2);

	bgp_dpath_wire_unintern(&shared);
	bgp_dpath_wire_unintern(&two);
	bgp_dpath_wire_unintern(&sent);
	bgp_dpath_wire_unintern(&one);
	bgp_dpath_wire_unintern(&came);
	expect(!bgp_dpath_wire_count());
	return result("the domains that this node wrote");
}

struct keyed {
	uint32_t key;
	uint32_t number;
};

static int keyed_cmp(const void *a, const void *b)
{
	const struct keyed *one = a, *two = b;

	return numcmp(one->key, two->key) ?: numcmp(one->number, two->number);
}

static struct bgp_dpath_wire *numbered(uint32_t number)
{
	const struct bgp_dpath_domain domain = { { number, 1 }, BGP_DPATH_ISF_EVPN };

	return bgp_dpath_wire_prepend(NULL, &domain);
}

/* Two D-PATHs of one size and one key are still two */
static bool ask_same_key(void)
{
	const uint32_t count = 300000;
	struct bgp_dpath_wire *first = numbered(0);
	struct keyed *all;
	unsigned int pairs = 0;

	expect(first);
	if (!first)
		return result("one key for two");
	bgp_dpath_wire_unintern(&first);
	all = calloc(count, sizeof(*all));

	for (uint32_t n = 0; n < count; n++) {
		struct bgp_dpath_wire *wire = numbered(n);

		all[n] = (struct keyed){ bgp_dpath_wire_key(wire), n };
		bgp_dpath_wire_unintern(&wire);
	}
	qsort(all, count, sizeof(*all), keyed_cmp);
	for (uint32_t n = 1; n < count; n++) {
		struct bgp_dpath_wire *one, *two;

		if (all[n].key != all[n - 1].key)
			continue;
		pairs++;
		one = bgp_dpath_wire_intern(numbered(all[n - 1].number));
		two = bgp_dpath_wire_intern(numbered(all[n].number));
		expect(one != two && bgp_dpath_wire_count() == 2);
		expect(two->path.domain[0].id.global_admin == all[n].number);
		bgp_dpath_wire_unintern(&one);
		bgp_dpath_wire_unintern(&two);
	}
	expect(pairs && !bgp_dpath_wire_count());
	free(all);
	return result("one key for two");
}

/* Section 4: with routes of IP-VPN and EVPN and no other. Item 7: any other is withdrawn. */
static bool ask_families(void)
{
	unsigned int carry = 0;

	for (afi_t afi = AFI_UNSPEC; afi < AFI_MAX; afi++)
		for (safi_t safi = SAFI_UNSPEC; safi < SAFI_MAX; safi++) {
			const bool carries = (afi == AFI_IP && safi == SAFI_MPLS_VPN) ||
					     (afi == AFI_IP6 && safi == SAFI_MPLS_VPN) ||
					     (afi == AFI_L2VPN && safi == SAFI_EVPN);
			struct bgp_dpath_update update = { .afi = afi, .safi = safi };

			carry += carries;
			expect(bgp_dpath_family(afi, safi) == carries);
			/* withdrawals alone, or an End-of-RIB */
			expect(!bgp_dpath_update_refused(&update));
			update.mp_reach = true;
			expect(bgp_dpath_update_refused(&update) == !carries);
			/* the routes of the NLRI field stand beside those of an MP_REACH_NLRI */
			update.nlri = true;
			expect(bgp_dpath_update_refused(&update));
			update.mp_reach = false;
			expect(bgp_dpath_update_refused(&update));
		}
	expect(carry == 3);
	return result("families");
}

int main(void)
{
	bool good = ask_by_hand();

	good &= ask_faults();
	good &= ask_rows();
	good &= ask_longest();
	good &= ask_shared();
	good &= ask_written();
	good &= ask_same_key();
	good &= ask_families();
	return good ? 0 : 1;
}
