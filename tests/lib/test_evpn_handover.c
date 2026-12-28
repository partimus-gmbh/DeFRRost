// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * What is read out of the extended communities of an Ethernet A-D per EVI
 * route: each of the 65536 values of the Control Flags, no such community, the
 * same one twice, two that differ, and one that is cut. And the question and the
 * answer beside them: what counts, what is ignored, each length, every sequence of
 * up to four communities of those that matter, random octets, and that what is
 * written is read as it was meant.
 */

#include <zebra.h>

#include "lib/evpn_handover.h"
#include "lib/memory.h"
#include "tests/helpers/c/prng.h"

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* a route target, an encapsulation, a router MAC, and an ESI label whose sub-type is another */
static const uint8_t others[] = {
	0x00, 0x02, 0xfd, 0xe8, 0x00, 0x00, 0x06, 0x04, 0x03, 0x0c, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x08, 0x06, 0x03, 0x02, 0xaa, 0x00, 0x00,
	0x00, 0x01, 0x06, 0x01, 0x03, 0x03, 0x00, 0x00, 0x00, 0x00,
};

/* The attributes with these flags and MTU, behind before octets of others. */
static size_t put(uint8_t *out, uint16_t flags, uint16_t mtu)
{
	const uint8_t one[] = { 0x06, 0x04, flags >> 8, flags & 0xff, mtu >> 8, mtu & 0xff, 0, 0 };

	memcpy(out, one, sizeof(one));
	return sizeof(one);
}

static bool is(struct evpn_ho_said said, enum evpn_ho_l2 l2, bool p, bool b)
{
	return said.l2 == l2 && said.p == p && said.b == b;
}

/* One of the communities with a number, behind what is in out. */
static size_t put_number(uint8_t *out, uint8_t sub_type, uint64_t number)
{
	out[0] = 0x8d;
	out[1] = sub_type;
	for (unsigned int i = 0; i < 6; i++)
		out[2 + i] = number >> (40 - 8 * i);
	return 8;
}

static bool same(const struct evpn_ho_wire *a, const struct evpn_ho_wire *b)
{
	return a->said.l2 == b->said.l2 && a->said.p == b->said.p && a->said.b == b->said.b &&
	       a->mark == b->mark && a->question == b->question && a->answer == b->answer &&
	       a->bye == b->bye;
}

/* The same rules once more, by counting: what the octets have to be read as. */
static struct evpn_ho_wire expected(const uint8_t *values, size_t octets, bool *ignored)
{
	struct evpn_ho_wire wire = { .said = evpn_ho_said_decode(values, octets) };
	unsigned int n[3] = {};
	uint64_t number[3] = {};
	bool answers;

	for (size_t at = 0; at + 8 <= octets; at += 8) {
		const uint8_t *one = values + at;

		if (one[0] != 0x8d || one[1] < 1 || one[1] > 3)
			continue;
		n[one[1] - 1]++;
		number[one[1] - 1] = (uint64_t)one[2] << 40 | (uint64_t)one[3] << 32 |
				     (uint64_t)one[4] << 24 | one[5] << 16 | one[6] << 8 | one[7];
	}
	wire.mark = wire.said.l2 == EVPN_HO_L2_ONE && n[0] == 1;
	answers = wire.mark && !wire.said.p && n[1] == 1 && (number[1] & 0xffffff);
	wire.question = wire.mark ? number[0] : 0;
	wire.answer = answers ? number[1] : 0;
	wire.bye = wire.mark && !wire.said.p && n[2] == 1 && !number[2];
	*ignored = (n[0] && !wire.mark) || (n[1] && !answers) || (n[2] && !wire.bye);
	return wire;
}

static bool reads_as_expected(const uint8_t *values, size_t octets)
{
	bool ignored, ignores;
	struct evpn_ho_wire got = evpn_ho_wire_decode(values, octets, &ignored);
	struct evpn_ho_wire want = expected(values, octets, &ignores);

	return same(&got, &want) && ignored == ignores;
}

#define NUMBER_10_7 UINT64_C(0x00000a000007)
#define NUMBER_10_8 UINT64_C(0x00000a000008)
#define NUMBER_10_0 UINT64_C(0x00000a000000)

struct numbers {
	uint64_t is[2];
	unsigned int count;
};

/* flags: of the attributes, -1 for none. A row of what one route says. */
static bool row(int flags, struct numbers questions, struct numbers answers,
		struct evpn_ho_wire want, bool want_ignored)
{
	uint8_t route[sizeof(others) + 8 * 8];
	size_t end = sizeof(others);
	struct evpn_ho_wire got;
	bool ignored;

	memcpy(route, others, sizeof(others));
	/* the numbers in front of the attributes: the order says nothing */
	for (unsigned int i = 0; i < answers.count; i++)
		end += put_number(route + end, 2, answers.is[i]);
	for (unsigned int i = 0; i < questions.count; i++)
		end += put_number(route + end, 1, questions.is[i]);
	if (flags >= 0)
		end += put(route + end, flags, 0);
	got = evpn_ho_wire_decode(route, end, &ignored);
	return same(&got, &want) && ignored == want_ignored;
}

#define Q(...)                                                                                    \
	((struct numbers){ .is = { __VA_ARGS__ },                                                 \
			   .count = array_size(((const uint64_t[]){ __VA_ARGS__ })) })
#define NO_Q ((struct numbers){})
#define P0   { .l2 = EVPN_HO_L2_ONE }
#define P1   { .l2 = EVPN_HO_L2_ONE, .p = true }

static void check_rows(void)
{
	const struct evpn_ho_wire nothing = {}, closed = { .said = P0 };

	check("a question is the mark, its number names the EVI",
	      row(0, Q(NUMBER_10_7), NO_Q,
		  (struct evpn_ho_wire){ .said = P0, .mark = true, .question = NUMBER_10_7 },
		  false));
	check("a question that asks nothing is the mark too",
	      row(2, Q(NUMBER_10_0), NO_Q,
		  (struct evpn_ho_wire){ .said = P1, .mark = true, .question = NUMBER_10_0 },
		  false) &&
		      row(0, Q(0), NO_Q, (struct evpn_ho_wire){ .said = P0, .mark = true }, false));
	check("an answer beside the last question",
	      row(0, Q(NUMBER_10_7), Q(NUMBER_10_8),
		  (struct evpn_ho_wire){
			  .said = P0, .mark = true, .question = NUMBER_10_7, .answer = NUMBER_10_8 },
		  false));
	check("without the attributes neither counts",
	      row(-1, Q(NUMBER_10_7), Q(NUMBER_10_8), nothing, true) &&
		      row(-1, Q(NUMBER_10_7), NO_Q, nothing, true) &&
		      row(-1, NO_Q, NO_Q, nothing, false));
	check("two questions, equal or not: neither counts, nor the answer beside them",
	      row(0, Q(NUMBER_10_7, NUMBER_10_7), Q(NUMBER_10_8), closed, true) &&
		      row(0, Q(NUMBER_10_7, NUMBER_10_8), NO_Q, closed, true));
	check("two answers, equal or not: the question alone counts",
	      row(0, Q(NUMBER_10_7), Q(NUMBER_10_8, NUMBER_10_8),
		  (struct evpn_ho_wire){ .said = P0, .mark = true, .question = NUMBER_10_7 },
		  true) &&
		      row(0, Q(NUMBER_10_7), Q(NUMBER_10_8, NUMBER_10_7),
			  (struct evpn_ho_wire){ .said = P0, .mark = true, .question = NUMBER_10_7 },
			  true));
	check("an answer without a question is ignored",
	      row(0, NO_Q, Q(NUMBER_10_8), closed, true));
	check("an answer of a node that is open is ignored",
	      row(2, Q(NUMBER_10_7), Q(NUMBER_10_8),
		  (struct evpn_ho_wire){ .said = P1, .mark = true, .question = NUMBER_10_7 },
		  true));
	check("an answer to nothing is ignored",
	      row(0, Q(NUMBER_10_7), Q(NUMBER_10_0),
		  (struct evpn_ho_wire){ .said = P0, .mark = true, .question = NUMBER_10_7 },
		  true));
}

/* The goodbye behind a question or without one. twice: the same one again */
static struct evpn_ho_wire goodbye(int flags, bool question, bool twice, bool *ignored)
{
	uint8_t route[4 * 8];
	size_t end = put_number(route, 3, 0);

	if (twice)
		end += put_number(route + end, 3, 0);
	if (question)
		end += put_number(route + end, 1, NUMBER_10_7);
	end += put(route + end, flags, 0);
	return evpn_ho_wire_decode(route, end, ignored);
}

static void check_goodbye(void)
{
	struct evpn_ho_wire got;
	bool ignored, zeros = true;

	got = goodbye(0, true, false, &ignored);
	check("a goodbye beside the last question",
	      got.bye && got.mark && got.question == NUMBER_10_7 && !ignored);
	got = goodbye(2, true, false, &ignored);
	check("a goodbye of a node that is open is ignored", !got.bye && got.said.p && ignored);
	got = goodbye(0, false, false, &ignored);
	check("a goodbye without a question is ignored", !got.bye && !got.mark && ignored);
	got = goodbye(0, true, true, &ignored);
	check("two goodbyes are none", !got.bye && got.mark && ignored);
	for (unsigned int octet = 0; octet < 6; octet++) {
		uint8_t route[3 * 8];
		size_t end = put_number(route, 3, 1ULL << 8 * octet);

		end += put_number(route + end, 1, NUMBER_10_7);
		end += put(route + end, 0, 0);
		got = evpn_ho_wire_decode(route, end, &ignored);
		zeros &= !got.bye && got.mark && ignored;
	}
	check("a goodbye that has more than zeros is ignored", zeros);
}

/* Every sequence of up to four communities of those that matter, and each cut of its end. */
static void check_sequences(void)
{
	uint8_t kinds[12][8], route[4 * 8];
	unsigned int n = 0, count[] = { 0, 12, 144, 1728, 20736 };
	bool ok = true, cut = true;

	put(kinds[n++], 0, 0);
	put(kinds[n++], 1, 0);
	put(kinds[n++], 2, 0);
	put_number(kinds[n++], 1, NUMBER_10_0);
	put_number(kinds[n++], 1, NUMBER_10_7);
	put_number(kinds[n++], 1, UINT64_C(0xffffffffffff));
	put_number(kinds[n++], 2, NUMBER_10_0);
	put_number(kinds[n++], 2, NUMBER_10_8);
	/* sub-types and types that are not known */
	put_number(kinds[n++], 0, NUMBER_10_7);
	put_number(kinds[n++], 3, 0);
	put_number(kinds[n++], 0xff, NUMBER_10_7);
	put_number(kinds[n], 1, NUMBER_10_7);
	kinds[n++][0] = 0xcd;
	assert(n == array_size(kinds));

	for (unsigned int len = 1; len <= 4; len++)
		for (unsigned int s = 0; s < count[len]; s++) {
			for (unsigned int i = 0, rest = s; i < len; i++, rest /= n)
				memcpy(route + i * 8, kinds[rest % n], 8);
			ok &= reads_as_expected(route, len * 8);
			for (size_t end = len * 8 - 7; end < len * 8; end++) {
				bool ignored, ignores;
				struct evpn_ho_wire a = evpn_ho_wire_decode(route, end, &ignored);
				struct evpn_ho_wire b = evpn_ho_wire_decode(route, (len - 1) * 8,
									    &ignores);

				cut &= same(&a, &b) && ignored == ignores;
			}
		}
	check("every sequence of up to four communities", ok);
	check("a last one that is cut is no one, in each of them", cut);
}

static void check_random(void)
{
	struct prng *prng = prng_new(20261225);
	bool ok = true;

	/* a block of its own for each length: a read behind the end is a fault of the sanitizer */
	for (size_t len = 0; len <= 80; len++)
		for (unsigned int round = 0; round < 2000; round++) {
			uint8_t *octets = XMALLOC(MTYPE_TMP, len + 1);

			for (size_t i = 0; i < len; i++)
				octets[i] = prng_rand(prng);
			/* the types that are read, else hardly one of them would come */
			for (size_t i = 0; i + 8 <= len; i += 8) {
				if (prng_rand(prng) & 1) {
					octets[i] = 0x8d;
					octets[i + 1] = prng_rand(prng) & 3;
				} else if (prng_rand(prng) & 1) {
					octets[i] = 0x06;
					octets[i + 1] = 0x04;
				}
			}
			ok &= reads_as_expected(octets, len);
			XFREE(MTYPE_TMP, octets);
		}
	prng_free(prng);
	check("random octets of each length up to 80", ok);
}

static void check_written(void)
{
	const uint64_t numbers[] = {
		0, 1, NUMBER_10_0, NUMBER_10_7, UINT64_C(0xffffff000000), UINT64_C(0xffffffffffff)
	};
	const uint8_t whole[] = { 0x06, 0x04, 0, 1, 0,	  0,	0, 0, 0x8d, 0x01, 0, 0,
				  0x0a, 0,    0, 7, 0x8d, 0x02, 0, 0, 0x0a, 0,	  0, 8 };
	const uint8_t left[] = { 0x06, 0x04, 0, 0, 0,	 0,    0, 0, 0x8d, 0x01, 0, 0,
				 0x0a, 0,    0, 7, 0x8d, 0x03, 0, 0, 0,	   0,	 0, 0 };
	struct evpn_ho_wire wire, got;
	uint8_t out[EVPN_HO_WIRE_OCTETS + 1];
	bool ok = true, ignored;
	size_t octets;

	for (unsigned int i = 0; i < 8 * array_size(numbers) * array_size(numbers); i++) {
		wire = (struct evpn_ho_wire){
			.said = { .l2 = EVPN_HO_L2_ONE, .p = i & 1, .b = i & 2 },
			.mark = true,
			.bye = i & 4,
			.question = numbers[i / 8 % array_size(numbers)],
			.answer = numbers[i / 8 / array_size(numbers)],
		};
		memset(out, 0xa5, sizeof(out));
		octets = evpn_ho_wire_encode(&wire, out);
		got = evpn_ho_wire_decode(out, octets, &ignored);
		if (wire.said.p || !evpn_ho_asks(wire.answer))
			wire.answer = 0;
		wire.bye &= !wire.said.p;
		ok &= octets == (wire.answer ? 24U : 16U) + (wire.bye ? 8 : 0) &&
		      same(&got, &wire) && !ignored && out[sizeof(out) - 1] == 0xa5;
	}
	check("what is written is read as it was meant, and nothing of it is ignored", ok);

	wire = (struct evpn_ho_wire){ .said = { .b = true },
				      .question = NUMBER_10_7,
				      .answer = NUMBER_10_8 };
	check("the octets of a backup that answers",
	      evpn_ho_wire_encode(&wire, out) == sizeof(whole) &&
		      !memcmp(out, whole, sizeof(whole)));

	wire = (struct evpn_ho_wire){ .question = NUMBER_10_7, .bye = true };
	check("the octets of a goodbye",
	      evpn_ho_wire_encode(&wire, out) == sizeof(left) && !memcmp(out, left, sizeof(left)));
}

int main(void)
{
	uint8_t route[sizeof(others) + 2 * 8];
	size_t end = sizeof(others);
	bool ok = true, behind = true;

	memcpy(route, others, sizeof(others));
	check("no attributes",
	      is(evpn_ho_said_decode(route, end), EVPN_HO_L2_NONE, false, false) &&
		      is(evpn_ho_said_decode(NULL, 0), EVPN_HO_L2_NONE, false, false));

	for (uint32_t flags = 0; flags <= UINT16_MAX; flags++) {
		bool p = flags & 2, b = flags & 1;
		uint8_t alone[8];

		put(alone, flags, 0);
		ok &= is(evpn_ho_said_decode(alone, sizeof(alone)), EVPN_HO_L2_ONE, p, b);
		put(route + end, flags, 1500);
		behind &= is(evpn_ho_said_decode(route, end + 8), EVPN_HO_L2_ONE, p, b);
	}
	check("each value of the flags: the lowest bit is the backup's, the next the primary's",
	      ok);
	check("behind other communities, with an MTU", behind);

	/* as a VPWS of SR OS sends them */
	put(route + end, 0x0002, 1514);
	check("what a primary of SR OS sends",
	      is(evpn_ho_said_decode(route, end + 8), EVPN_HO_L2_ONE, true, false));
	put(route + end, 0x0001, 1514);
	check("what a backup of SR OS sends",
	      is(evpn_ho_said_decode(route, end + 8), EVPN_HO_L2_ONE, false, true));

	put(route + end, 0x0002, 0);
	put(route + end + 8, 0x0002, 0);
	check("the same one twice is one",
	      is(evpn_ho_said_decode(route, end + 16), EVPN_HO_L2_ONE, true, false));
	put(route + end + 8, 0x0000, 0);
	check("two with other flags: none of them counts",
	      is(evpn_ho_said_decode(route, end + 16), EVPN_HO_L2_SEVERAL, false, false));
	put(route + end + 8, 0x0002, 1500);
	check("two with another MTU: none of them counts",
	      is(evpn_ho_said_decode(route, end + 16), EVPN_HO_L2_SEVERAL, false, false));

	put(route + end, 0x0002, 0);
	ok = true;
	for (size_t cut = 1; cut < 8; cut++)
		ok &= is(evpn_ho_said_decode(route, end + cut), EVPN_HO_L2_NONE, false, false);
	check("one that is cut is no one", ok);

	check_rows();
	check_goodbye();
	check_sequences();
	check_random();
	check_written();
	return failed;
}
