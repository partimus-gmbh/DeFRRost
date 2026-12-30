// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The outbound route filter of a set of prefixes (policy_prefix_set_orf()): its
 * octets are read back by the function that takes the filter of a neighbor, and
 * the list that comes out takes the same prefixes as the set. What the RFC says
 * of the bounds is checked on every entry.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "darr.h"
#include "orf_prefix_list.h"
#include "policy_prefix_set.h"
#include "stream.h"

#define FLAG_INIT   0x01
#define FLAG_PERMIT 0x20
#define FLAG_DENY   0x40

static bool failed;
static unsigned int wrong;

static void result(const char *what)
{
	printf("%s: %s\n", what, wrong ? "failed!" : "OK");
	if (wrong)
		printf("  %u times\n", wrong);
	failed = failed || wrong;
	wrong = 0;
}

static void expect(bool ok, const char *what)
{
	if (ok)
		return;
	if (!wrong++)
		printf("  %s\n", what);
}

static uint64_t random_state = 88172645463325252ULL;
static uint32_t random_below(uint32_t limit)
{
	random_state ^= random_state << 13;
	random_state ^= random_state >> 7;
	random_state ^= random_state << 17;
	return (random_state >> 16) % limit;
}

static uint8_t host_length(afi_t afi)
{
	return afi == AFI_IP ? IPV4_MAX_BITLEN : IPV6_MAX_BITLEN;
}

/* Take the filter as bgpd does. NULL when an entry is refused, else the count of its entries. */
static struct prefix_list *filter_read(struct stream *s, afi_t afi, unsigned int *count)
{
	char name[] = "neighbor";
	struct prefix_list *plist;
	struct orf_prefix entry;
	uint8_t flag, length;

	prefix_bgp_orf_remove_all(afi, name);
	for (*count = 0; STREAM_READABLE(s); ++*count) {
		memset(&entry, 0, sizeof(entry));
		flag = stream_getc(s);
		entry.seq = stream_getl(s);
		entry.ge = stream_getc(s);
		entry.le = stream_getc(s);
		length = stream_getc(s);
		entry.p.family = afi2family(afi);
		entry.p.prefixlen = length;
		stream_get(entry.p.u.val, s, PSIZE(length));

		expect(entry.seq == *count + 1, "the number is the position");
		expect(flag == (FLAG_INIT | FLAG_PERMIT) || flag == (FLAG_INIT | FLAG_DENY),
		       "the flags");
		/* RFC 5292: a bound is 0, or length < ge <= le <= the length of a host */
		expect(!entry.ge || entry.ge > length, "ge is longer than the prefix");
		expect(!entry.le || (entry.le > length && entry.le <= host_length(afi)),
		       "le is longer than the prefix");
		expect(!entry.ge || !entry.le || entry.ge <= entry.le, "ge is not above le");
		expect(prefix_bgp_orf_set(name, afi, &entry, flag & FLAG_PERMIT, 1) == CMD_SUCCESS,
		       "the neighbor refuses an entry");
	}
	plist = prefix_bgp_orf_lookup(afi, name);
	expect(plist != NULL, "the neighbor has a filter");
	return plist;
}

static void random_prefix(struct prefix *prefix, afi_t afi)
{
	memset(prefix, 0, sizeof(*prefix));
	prefix->family = afi2family(afi);
	prefix->u.val[0] = random_below(2) ? 0x20 : 0x21;
	prefix->u.val[1] = random_below(4) << 6;
	prefix->u.val[afi == AFI_IP ? 3 : 15] = random_below(3);
	prefix->prefixlen = random_below(host_length(afi) + 1);
}

static void check_random(void)
{
	struct stream *s = stream_new(65536);
	struct policy_prefix_builder *builder;
	struct policy_prefix_set *set;
	unsigned int round, i, count, sent;
	enum policy_prefix_type type;
	struct prefix_list *plist;
	struct prefix prefix;
	uint8_t min;
	afi_t afi;

	for (round = 0; round < 4000; round++) {
		builder = policy_prefix_builder_new();
		count = random_below(round % 10 ? 10 : 100);
		for (i = 0; i < count; i++) {
			afi = random_below(2) ? AFI_IP : AFI_IP6;
			/* some prefixes come again with another type */
			if (!i || random_below(3))
				random_prefix(&prefix, afi);
			else
				afi = family2afi(prefix.family);
			type = random_below(POLICY_PREFIX_RANGE + 1);
			min = prefix.prefixlen +
			      random_below(host_length(afi) - prefix.prefixlen + 1);
			if (random_below(3) == 0)
				min = prefix.prefixlen;
			policy_prefix_builder_add(builder, &prefix, type, min,
						  random_below(3) ? host_length(afi) : min);
		}
		set = policy_prefix_builder_finish(builder, NULL);
		for (afi = AFI_IP; afi <= AFI_IP6; afi++) {
			stream_reset(s);
			expect(policy_prefix_set_orf(set, afi, s, FLAG_INIT, FLAG_PERMIT,
						     FLAG_DENY),
			       "the filter is written");
			plist = filter_read(s, afi, &sent);
			expect(sent && sent <= MAX(policy_prefix_set_count_afi(set, afi), 1u),
			       "the count of the entries that are sent");
			for (i = 0; plist && i < 40; i++) {
				random_prefix(&prefix, afi);
				expect((prefix_list_apply(plist, &prefix) == PREFIX_PERMIT) ==
					       (policy_prefix_set_decider(set, &prefix, false) !=
						POLICY_PREFIX_NONE),
				       "the neighbor filters as the set does");
			}
		}
		policy_prefix_set_free(set);
	}
	prefix_bgp_orf_remove_all(AFI_IP, (char *)"neighbor");
	prefix_bgp_orf_remove_all(AFI_IP6, (char *)"neighbor");
	stream_free(s);
}

/* clang-format off */
static const uint8_t octets[] = {
	/* flag, number, ge, le, length, prefix: 10.0.0.0/8 exact */
	0x21, 0, 0, 0, 1, 0, 0, 8, 10,
	/* orlonger */
	0x21, 0, 0, 0, 2, 0, 32, 8, 10,
	/* longer */
	0x21, 0, 0, 0, 3, 9, 32, 8, 10,
	/* through 24 */
	0x21, 0, 0, 0, 4, 0, 24, 8, 10,
	/* range 16 to 24 */
	0x21, 0, 0, 0, 5, 16, 24, 8, 10,
	/* 192.0.2.0/24 through 32, range 24 to 32 and orlonger are one */
	0x21, 0, 0, 0, 6, 0, 32, 24, 192, 0, 2,
	/* a host */
	0x21, 0, 0, 0, 7, 0, 0, 32, 192, 0, 2, 1,
};
static const uint8_t deny_ipv6[] = { 0x41, 0, 0, 0, 1, 0, 128, 0 };
/* clang-format on */

/* The set that has these octets. */
static struct policy_prefix_set *octets_set(void)
{
	struct policy_prefix_builder *builder = policy_prefix_builder_new();
	struct prefix prefix;

	str2prefix("10.0.0.0/8", &prefix);
	policy_prefix_builder_add(builder, &prefix, POLICY_PREFIX_EXACT, 0, 0);
	policy_prefix_builder_add(builder, &prefix, POLICY_PREFIX_ORLONGER, 0, 0);
	policy_prefix_builder_add(builder, &prefix, POLICY_PREFIX_LONGER, 0, 0);
	policy_prefix_builder_add(builder, &prefix, POLICY_PREFIX_THROUGH, 0, 24);
	policy_prefix_builder_add(builder, &prefix, POLICY_PREFIX_RANGE, 16, 24);
	str2prefix("192.0.2.0/24", &prefix);
	policy_prefix_builder_add(builder, &prefix, POLICY_PREFIX_ORLONGER, 0, 0);
	policy_prefix_builder_add(builder, &prefix, POLICY_PREFIX_THROUGH, 0, 32);
	policy_prefix_builder_add(builder, &prefix, POLICY_PREFIX_RANGE, 24, 32);
	str2prefix("192.0.2.1/32", &prefix);
	policy_prefix_builder_add(builder, &prefix, POLICY_PREFIX_ORLONGER, 0, 0);
	policy_prefix_builder_add(builder, &prefix, POLICY_PREFIX_EXACT, 0, 0);
	return policy_prefix_builder_finish(builder, NULL);
}

static void check_octets(void)
{
	struct policy_prefix_set *set = octets_set();
	struct stream *s = stream_new(sizeof(octets) + 1);

	expect(policy_prefix_set_orf(set, AFI_IP, s, FLAG_INIT, FLAG_PERMIT, FLAG_DENY),
	       "the filter is written");
	expect(stream_get_endp(s) == sizeof(octets) &&
		       !memcmp(STREAM_DATA(s), octets, sizeof(octets)),
	       "the octets of a filter");
	/* the half without an entry: a neighbor that gets nothing filters nothing */
	stream_reset(s);
	expect(policy_prefix_set_orf(set, AFI_IP6, s, FLAG_INIT, FLAG_PERMIT, FLAG_DENY) &&
		       stream_get_endp(s) == sizeof(deny_ipv6) &&
		       !memcmp(STREAM_DATA(s), deny_ipv6, sizeof(deny_ipv6)),
	       "a family without an entry denies all");
	stream_reset(s);
	expect(policy_prefix_set_orf(NULL, AFI_IP6, s, FLAG_INIT, FLAG_PERMIT, FLAG_DENY) &&
		       stream_get_endp(s) == sizeof(deny_ipv6),
	       "no set denies all");
	stream_reset(s);
	expect(!policy_prefix_set_orf(set, AFI_L2VPN, s, FLAG_INIT, FLAG_PERMIT, FLAG_DENY) &&
		       !stream_get_endp(s),
	       "a family that has no filter");
	stream_free(s);

	/* all or nothing, behind what is there already */
	s = stream_new(sizeof(octets));
	expect(policy_prefix_set_orf(set, AFI_IP, s, FLAG_INIT, FLAG_PERMIT, FLAG_DENY),
	       "a filter that just fits");
	stream_reset(s);
	stream_putc(s, 7);
	expect(!policy_prefix_set_orf(set, AFI_IP, s, FLAG_INIT, FLAG_PERMIT, FLAG_DENY) &&
		       stream_get_endp(s) == 1,
	       "a filter that is one octet too long");
	stream_free(s);
	s = stream_new(sizeof(deny_ipv6) - 1);
	expect(!policy_prefix_set_orf(set, AFI_IP6, s, FLAG_INIT, FLAG_PERMIT, FLAG_DENY) &&
		       !stream_get_endp(s),
	       "no room for the entry that denies");
	stream_free(s);
	policy_prefix_set_free(set);
}

/* A name that is NULL names no filter, beside a filter that is there. */
static void check_no_name(void)
{
	struct orf_prefix entry = { .seq = 1 };
	char name[] = "neighbor";

	assert(str2prefix("192.0.2.0/24", &entry.p));
	expect(prefix_bgp_orf_set(name, AFI_IP, &entry, 1, 1) == CMD_SUCCESS,
	       "the neighbor refuses an entry");
	expect(!prefix_bgp_orf_lookup(AFI_IP, NULL), "no name finds a filter");
	prefix_bgp_orf_remove_all(AFI_IP, NULL);
	expect(!prefix_bgp_show_prefix_list(NULL, AFI_IP, NULL, false), "no name has entries");
	expect(prefix_bgp_show_prefix_list(NULL, AFI_IP, name, false) == 1,
	       "the filter of the neighbor stays");
	prefix_bgp_orf_remove_all(AFI_IP, name);
}

int main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	check_octets();
	result("the octets of a filter, all of them or none");
	check_random();
	result("a neighbor that reads the filter takes what the set takes");
	check_no_name();
	result("no name is no filter");
	return failed;
}
