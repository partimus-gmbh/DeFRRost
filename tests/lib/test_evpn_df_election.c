// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The election of the forwarder of an Ethernet segment (lib/evpn_df_election.h)
 * against the table of the RFCs' answers, and over every segment of up to three
 * members of five addresses, each with every say, and of four with fewer says.
 * Each member has its Ethernet A-D routes for the EVI or not, in every pattern.
 *
 * by_the_text() is the election once more, written from the text of the RFCs
 * without a look at speed. It stands beside the function for each segment, and
 * with one planted fault each it shows that the rules below would find it.
 */

#include <zebra.h>

#include "lib/evpn_df_election.h"

typedef void (*elect_fn)(const struct evpn_df_member *members, unsigned int count, const esi_t *esi,
			 uint32_t v, bool lowest_here, struct evpn_df_answer *answer);

enum fault {
	NO_FAULT,
	ARRIVAL,
	BACKUP_NEXT,
	BACKUP_SAME,
	SIX_FIRST,
	TEXT,
	OTHER_ADDRESS,
	AGAINST_OWN,
	CAPS_PREF,
	CAPS_HRW,
	UNKNOWN,
	D_FIRST,
	AC_COUNTS,
	D_MODULO,
	WEIGHT_N,
	EQUAL_HIGHER,
	RANGE_FALLBACK,
	RANGE_LOWEST,
	BIT_OF_ALL,
	FALLBACK_LEFT,
	OWN_ROUTES,
	NONE_STANDS,
	FAULTS,
};

static const char *const planted[FAULTS] = {
	[ARRIVAL] = "ordinals by arrival",
	[BACKUP_NEXT] = "the backup of modulo by V + 1",
	[BACKUP_SAME] = "the backup may be the forwarder",
	[SIX_FIRST] = "IPv6 before IPv4",
	[TEXT] = "addresses as text",
	[OTHER_ADDRESS] = "a member is compared by another address than it announces",
	[AGAINST_OWN] = "each compares the others with itself, not all with each other",
	[CAPS_PREF] = "a bitmap that differs falls back with a preference",
	[CAPS_HRW] = "a bitmap that differs does not matter to HRW",
	[UNKNOWN] = "an algorithm nobody knows is taken for the preference",
	[D_FIRST] = "do not preempt goes before the preference",
	[AC_COUNTS] = "AC influenced counts like do not preempt",
	[D_MODULO] = "do not preempt counts with modulo",
	[WEIGHT_N] = "the weight takes the number of members",
	[EQUAL_HIGHER] = "of equal weights the higher address wins",
	[RANGE_FALLBACK] = "a range counts during a fallback",
	[RANGE_LOWEST] = "a range turns the lowest preference round",
	[BIT_OF_ALL] = "the routes count only when all say AC influenced",
	[FALLBACK_LEFT] = "one that does not stand has no part in the algorithm",
	[OWN_ROUTES] = "the one that computes takes its own routes for granted",
	[NONE_STANDS] = "where nobody stands all of them do",
};

static enum fault fault;
static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	failed |= !ok;
}

/* The election by the text. */

/* The CRC of Ethernet, bit by bit. */
static uint32_t text_digest(const esi_t *esi, uint32_t v)
{
	uint8_t octets[4 + ESI_BYTES] = { v >> 24, v >> 16, v >> 8, v };
	uint32_t rest = UINT32_MAX;

	memcpy(octets + 4, esi->val, ESI_BYTES);
	for (size_t i = 0; i < sizeof(octets); i++) {
		rest ^= octets[i];
		for (int bit = 0; bit < 8; bit++)
			rest = rest >> 1 ^ (rest & 1 ? 0xedb88320 : 0);
	}
	return (rest ^ UINT32_MAX) % (1U << 31);
}

static uint64_t text_weight(uint32_t digest, const struct ipaddr *address)
{
	const uint8_t *octets = (const uint8_t *)&address->ipaddr_v4;
	uint64_t low = 0;

	if (address->ipa_type == IPADDR_V6)
		octets = &address->ipaddr_v6.s6_addr[12];
	for (int i = 0; i < 4; i++)
		low = low << 8 | octets[i];
	low %= 1ULL << 31;
	low = (1103515245 * low + 12345) % (1ULL << 31) ^ digest;
	return (1103515245 * low + 12345) % (1ULL << 31);
}

/* a stands before b: IPv4 before IPv6, each as numbers. */
static bool text_before(const struct ipaddr *a, const struct ipaddr *b)
{
	char as[INET6_ADDRSTRLEN], bs[INET6_ADDRSTRLEN];

	if (fault == TEXT)
		return strcmp(ipaddr2str(a, as, sizeof(as)), ipaddr2str(b, bs, sizeof(bs))) < 0;
	if (a->ipa_type != b->ipa_type)
		return (a->ipa_type == IPADDR_V4) != (fault == SIX_FIRST);
	return memcmp(&a->ipaddr_v4, &b->ipaddr_v4,
		      a->ipa_type == IPADDR_V4 ? IPV4_MAX_BYTELEN : IPV6_MAX_BYTELEN) < 0;
}

static uint8_t text_algorithm(const struct evpn_df_member *members, unsigned int count,
			      enum evpn_df_reason *reason, uint16_t *caps_differ)
{
	uint16_t some = 0, all = UINT16_MAX;
	uint8_t alg = members[0].say.alg;
	bool same = true;

	for (unsigned int i = 0; i < count; i++) {
		some |= members[i].say.caps;
		all &= members[i].say.caps;
		/* the planted one asks its neighbor in the list for the first two alone */
		if (fault != AGAINST_OWN || i < 2)
			same &= members[i].say.alg == alg;
	}
	*caps_differ = some & ~all;
	*reason = EVPN_DF_AGREED;
	if (!same)
		*reason = EVPN_DF_ALGS_DIFFER;
	else if (alg > 3 && fault == UNKNOWN)
		return EVPN_DF_ALG_HIGHEST;
	else if (alg > 3)
		*reason = EVPN_DF_ALG_UNKNOWN;
	else if (*caps_differ &&
		 ((alg == 1 && fault != CAPS_HRW) || (alg > 1 && fault == CAPS_PREF)))
		*reason = EVPN_DF_HRW_CAPS_DIFFER;
	return *reason == EVPN_DF_AGREED ? alg : EVPN_DF_ALG_MODULO;
}

/* Whether the routes of the members for the EVI count: one of them says that they do. */
static bool text_ac_df(const struct evpn_df_member *members, unsigned int count)
{
	unsigned int say = 0;

	for (unsigned int i = 0; i < count; i++)
		say += !!(members[i].say.caps & EVPN_DF_CAP_AC_INFLUENCED);
	return fault == BIT_OF_ALL ? say == count : say;
}

/* a wins over b. */
static bool text_wins(const struct evpn_df_member *a, const struct evpn_df_member *b, uint8_t alg,
		      bool lowest, uint32_t digest)
{
	const uint16_t bits = EVPN_DF_CAP_DONT_PREEMPT |
			      (fault == AC_COUNTS ? EVPN_DF_CAP_AC_INFLUENCED : 0);
	const bool a_stays = a->say.caps & bits, b_stays = b->say.caps & bits;
	uint64_t a_weight, b_weight;

	if (alg == EVPN_DF_ALG_HRW) {
		a_weight = text_weight(digest, &a->originator);
		b_weight = text_weight(digest, &b->originator);
		if (a_weight != b_weight)
			return a_weight > b_weight;
		return text_before(&a->originator, &b->originator) != (fault == EQUAL_HIGHER);
	}
	if (fault == D_FIRST && a_stays != b_stays)
		return a_stays;
	if (a->say.pref != b->say.pref)
		return (a->say.pref < b->say.pref) == lowest;
	if (a_stays != b_stays)
		return a_stays;
	return text_before(&a->originator, &b->originator);
}

/* Among count members, all of which stand, by the algorithm in answer. */
static void text_order(const struct evpn_df_member *members, unsigned int count, const esi_t *esi,
		       uint32_t v, bool lowest_here, struct evpn_df_answer *answer)
{
	unsigned int order[8], place, at;
	uint32_t digest;
	bool lowest, before;

	lowest = answer->alg == EVPN_DF_ALG_LOWEST;
	if (lowest_here && (answer->alg == EVPN_DF_ALG_HIGHEST || fault == RANGE_LOWEST))
		lowest = !lowest;
	digest = text_digest(esi, v + (fault == WEIGHT_N ? count : 0));

	/* sorted: the winner first, or the order of the addresses */
	for (unsigned int i = 0; i < count; i++) {
		for (place = i; place > 0; place--) {
			at = order[place - 1];
			if (answer->alg != EVPN_DF_ALG_MODULO)
				before = text_wins(&members[i], &members[at], answer->alg, lowest,
						   digest);
			else if (fault == ARRIVAL)
				before = false;
			else if (fault == D_MODULO && (members[i].say.caps ^ members[at].say.caps) &
							      EVPN_DF_CAP_DONT_PREEMPT)
				before = members[i].say.caps & EVPN_DF_CAP_DONT_PREEMPT;
			else
				before = text_before(&members[i].originator,
						     &members[at].originator);
			if (!before)
				break;
			order[place] = at;
		}
		order[place] = i;
	}

	place = 0;
	if (answer->alg == EVPN_DF_ALG_MODULO) {
		place = v % count;
		if (lowest_here && fault == RANGE_FALLBACK)
			place = count - 1 - place;
	}
	answer->forwarder = order[place];
	if (count == 1)
		return;
	if (answer->alg != EVPN_DF_ALG_MODULO)
		answer->backup = order[1];
	else if (fault == BACKUP_NEXT)
		answer->backup = order[(v + 1) % count];
	else if (fault == BACKUP_SAME)
		answer->backup = order[v % (count - 1)];
	else {
		/* the list without the forwarder */
		memmove(&order[place], &order[place + 1], (count - 1 - place) * sizeof(order[0]));
		answer->backup = order[v % (count - 1)];
	}
}

static void by_the_text(const struct evpn_df_member *asked, unsigned int count, const esi_t *esi,
			uint32_t v, bool lowest_here, struct evpn_df_answer *answer)
{
	struct evpn_df_member members[8], left[8];
	unsigned int places[8], standing = 0;

	*answer = (struct evpn_df_answer){ .forwarder = EVPN_DF_NONE, .backup = EVPN_DF_NONE };
	if (!count)
		return;
	memcpy(members, asked, count * sizeof(*members));
	/* the one that computes takes its own address from elsewhere */
	if (fault == OTHER_ADDRESS)
		str2ipaddr("172.16.0.1", &members[0].originator);
	/* and does not look for its own routes */
	if (fault == OWN_ROUTES)
		members[0].routes = true;

	answer->ac_df = text_ac_df(members, count);
	for (unsigned int i = 0; i < count; i++)
		if (!answer->ac_df || members[i].routes) {
			places[standing] = i;
			left[standing++] = members[i];
		}
	if (!standing && fault == NONE_STANDS)
		for (; standing < count; standing++) {
			places[standing] = standing;
			left[standing] = members[standing];
		}
	if (fault == FALLBACK_LEFT && standing)
		answer->alg = text_algorithm(left, standing, &answer->reason, &answer->caps_differ);
	else
		answer->alg = text_algorithm(members, count, &answer->reason, &answer->caps_differ);
	if (!standing)
		return;
	text_order(left, standing, esi, v, lowest_here, answer);
	answer->forwarder = places[answer->forwarder];
	if (answer->backup != EVPN_DF_NONE)
		answer->backup = places[answer->backup];
}

/* The rules, over one segment. */

static esi_t segment;

static bool same_address(const struct evpn_df_member *a, unsigned int i,
			 const struct evpn_df_member *b, unsigned int j)
{
	if (i == EVPN_DF_NONE || j == EVPN_DF_NONE)
		return i == j;
	return ipaddr_is_same(&a[i].originator, &b[j].originator);
}

/* Two lists give one answer. */
static bool same_answer(const struct evpn_df_member *a, const struct evpn_df_answer *to_a,
			const struct evpn_df_member *b, const struct evpn_df_answer *to_b)
{
	return to_a->alg == to_b->alg && to_a->reason == to_b->reason &&
	       to_a->ac_df == to_b->ac_df &&
	       same_address(a, to_a->forwarder, b, to_b->forwarder) &&
	       same_address(a, to_a->backup, b, to_b->backup);
}

/* Each member asks with itself in front, and once the list is turned round. */
static bool all_agree(elect_fn elect, const struct evpn_df_member *members, unsigned int count,
		      uint32_t v, bool range, const struct evpn_df_answer *answer)
{
	struct evpn_df_member list[4];
	struct evpn_df_answer other;

	for (unsigned int turn = 1; turn <= count; turn++) {
		for (unsigned int i = 0; i < count; i++)
			list[i] = members[turn < count ? (i + turn) % count : count - 1 - i];
		elect(list, count, &segment, v, range, &other);
		if (!same_answer(members, answer, list, &other) ||
		    other.caps_differ != answer->caps_differ)
			return false;
	}
	return true;
}

/* The algorithm in use is the one all say, and the reason says why not. */
static bool algorithm_right(const struct evpn_df_member *members, unsigned int count,
			    const struct evpn_df_answer *answer)
{
	bool differ = false, known = true;
	uint16_t caps = 0;

	for (unsigned int i = 0; i < count; i++) {
		known &= members[i].say.alg <= 3;
		for (unsigned int j = 0; j < i; j++) {
			differ |= members[i].say.alg != members[j].say.alg;
			caps |= members[i].say.caps ^ members[j].say.caps;
		}
	}
	if (answer->caps_differ != caps)
		return false;
	if (differ)
		return !answer->alg && answer->reason == EVPN_DF_ALGS_DIFFER;
	if (!known)
		return !answer->alg && answer->reason == EVPN_DF_ALG_UNKNOWN;
	if (members[0].say.alg == 1 && caps)
		return !answer->alg && answer->reason == EVPN_DF_HRW_CAPS_DIFFER;
	return answer->alg == members[0].say.alg && answer->reason == EVPN_DF_AGREED;
}

/* Who stands, in the order of members. Returns how many. */
static unsigned int standing(const struct evpn_df_member *members, unsigned int count,
			     unsigned int *who)
{
	unsigned int n = 0;
	bool counts = false;

	for (unsigned int i = 0; i < count; i++)
		counts |= !!(members[i].say.caps & EVPN_DF_CAP_AC_INFLUENCED);
	for (unsigned int i = 0; i < count; i++)
		if (members[i].routes || !counts)
			who[n++] = i;
	return n;
}

static bool among(const unsigned int *who, unsigned int n, unsigned int one)
{
	for (unsigned int i = 0; i < n; i++)
		if (who[i] == one)
			return true;
	return false;
}

/*
 * The routes of one come or go. The algorithm does not follow them. Without the
 * bit nothing does. With it one that comes to stand is the forwarder or changes
 * nothing, but for modulo.
 */
static bool routes_right(elect_fn elect, const struct evpn_df_member *members, unsigned int count,
			 uint32_t v, bool range, const struct evpn_df_answer *answer)
{
	struct evpn_df_answer other;
	struct evpn_df_member list[4];

	memcpy(list, members, count * sizeof(*list));
	for (unsigned int i = 0; i < count; i++) {
		list[i].routes = !members[i].routes;
		elect(list, count, &segment, v, range, &other);
		list[i].routes = members[i].routes;
		if (other.alg != answer->alg || other.reason != answer->reason ||
		    other.caps_differ != answer->caps_differ || other.ac_df != answer->ac_df)
			return false;
		if (!answer->ac_df && !same_answer(members, answer, list, &other))
			return false;
		if (answer->alg && !members[i].routes && other.forwarder != i &&
		    other.forwarder != answer->forwarder)
			return false;
	}
	return true;
}

/*
 * One leaves. If it was the forwarder, the backup is the new one. If it was
 * not, the forwarder stays, but for modulo. An election with another algorithm
 * is another one. Read backwards this is a member that comes.
 */
static bool leaving_right(elect_fn elect, const struct evpn_df_member *members, unsigned int count,
			  uint32_t v, bool range, const struct evpn_df_answer *answer)
{
	struct evpn_df_member list[4];
	struct evpn_df_answer without;
	unsigned int expected;

	for (unsigned int gone = 0; gone < count; gone++) {
		if (!answer->alg && gone != answer->forwarder)
			continue;
		memcpy(list, members, gone * sizeof(*list));
		memcpy(list + gone, members + gone + 1, (count - gone - 1) * sizeof(*list));
		elect(list, count - 1, &segment, v, range, &without);
		expected = gone == answer->forwarder ? answer->backup : answer->forwarder;
		if (count > 1 && (without.alg != answer->alg || without.ac_df != answer->ac_df))
			continue;
		if (!same_address(members, expected, list, without.forwarder))
			return false;
	}
	return true;
}

/* A bit of the first member turns: which one may change who forwards. */
static bool bits_right(elect_fn elect, const struct evpn_df_member *members, unsigned int count,
		       uint32_t v, bool range, const struct evpn_df_answer *answer)
{
	static const uint16_t bits[] = { EVPN_DF_CAP_AC_INFLUENCED, EVPN_DF_CAP_DONT_PREEMPT };
	struct evpn_df_member list[4];
	struct evpn_df_answer other;

	/* HRW wants equal bitmaps, or there is no HRW */
	if (members[0].say.alg == 1)
		return true;
	memcpy(list, members, count * sizeof(*list));
	for (size_t i = 0; i < array_size(bits); i++) {
		if (answer->alg && bits[i] == EVPN_DF_CAP_DONT_PREEMPT)
			continue;
		list[0].say.caps = members[0].say.caps ^ bits[i];
		elect(list, count, &segment, v, range, &other);
		/* the first to say it, or the last */
		if (other.ac_df != answer->ac_df)
			continue;
		if (!same_answer(members, answer, list, &other))
			return false;
	}
	return true;
}

/* members are in the order of their addresses, as numbers and IPv4 first. */
static bool winner_right(const struct evpn_df_member *members, unsigned int count, uint32_t v,
			 bool range, const unsigned int *who, unsigned int n,
			 const struct evpn_df_answer *answer)
{
	const struct evpn_df_say *wins = &members[answer->forwarder].say;
	const bool lowest = answer->alg == 3 || range;
	bool stays, other_stays;

	if (!answer->alg)
		return answer->forwarder == who[v % n];
	if (answer->alg == 1)
		return true;
	stays = wins->caps & EVPN_DF_CAP_DONT_PREEMPT;
	for (unsigned int i = 0; i < count; i++) {
		if (!among(who, n, i))
			continue;
		if (members[i].say.pref != wins->pref) {
			if ((members[i].say.pref < wins->pref) == lowest)
				return false;
			continue;
		}
		other_stays = members[i].say.caps & EVPN_DF_CAP_DONT_PREEMPT;
		if (other_stays > stays || (other_stays == stays && i < answer->forwarder))
			return false;
	}
	return true;
}

/* All rules. elect: the function, or the text with a planted fault. */
static bool segment_right(elect_fn elect, const struct evpn_df_member *members, unsigned int count,
			  uint32_t v, bool range)
{
	struct evpn_df_answer answer, text;
	unsigned int who[4], n = standing(members, count, who);

	elect(members, count, &segment, v, range, &answer);
	if (n ? !among(who, n, answer.forwarder) : answer.forwarder != EVPN_DF_NONE)
		return false;
	if (n < 2 ? answer.backup != EVPN_DF_NONE
		  : !among(who, n, answer.backup) || answer.backup == answer.forwarder)
		return false;
	if (elect == evpn_df_elect) {
		by_the_text(members, count, &segment, v, range, &text);
		if (!same_answer(members, &answer, members, &text) ||
		    answer.caps_differ != text.caps_differ)
			return false;
	}
	return algorithm_right(members, count, &answer) &&
	       (!n || winner_right(members, count, v, range, who, n, &answer)) &&
	       all_agree(elect, members, count, v, range, &answer) &&
	       leaving_right(elect, members, count, v, range, &answer) &&
	       bits_right(elect, members, count, v, range, &answer) &&
	       routes_right(elect, members, count, v, range, &answer);
}

/* Every segment. */

#define ADDRESSES 5
/* in order. The first two of a family have the same low 31 bits, or text has another order */
static const char *const names[ADDRESSES] = {
	"9.0.0.2", "10.0.0.1", "138.0.0.1", "2001:db8:1::1", "2001:db8:2::1",
};
static struct ipaddr addresses[ADDRESSES];

static const uint32_t numbers[] = { 0, 1, 2, 10, 12, 4094, 16777215 };

#define SAYS_MAX 40
struct says {
	struct evpn_df_say say[SAYS_MAX];
	unsigned int count;
};

/* Every algorithm with every bitmap, and with every preference if it has one. */
static void says_fill(struct says *says, size_t bitmaps, const uint16_t *prefs, size_t n)
{
	static const uint8_t algs[] = { 0, 1, 2, 3, 31 };
	static const uint16_t caps[] = {
		0,
		EVPN_DF_CAP_AC_INFLUENCED,
		EVPN_DF_CAP_DONT_PREEMPT,
		EVPN_DF_CAP_AC_INFLUENCED | EVPN_DF_CAP_DONT_PREEMPT,
	};

	for (size_t a = 0; a < array_size(algs); a++)
		for (size_t c = 0; c < bitmaps; c++)
			for (size_t p = 0; p < (algs[a] == 2 || algs[a] == 3 ? n : 1); p++) {
				assert(says->count < SAYS_MAX);
				says->say[says->count++] = (struct evpn_df_say){
					.alg = algs[a],
					.caps = caps[c],
					.pref = algs[a] == 2 || algs[a] == 3 ? prefs[p] : 0,
				};
			}
}

/* The numbers: all where the members say one algorithm, else they take turns. */
static bool numbers_right(elect_fn elect, const struct evpn_df_member *members, unsigned int count,
			  unsigned long *segments)
{
	bool same = count < 4;

	for (unsigned int i = 1; i < count; i++)
		same &= members[i].say.alg == members[0].say.alg;
	for (size_t i = 0; i < (same ? array_size(numbers) : 1); i++) {
		size_t at = same ? i : *segments % array_size(numbers);

		for (int range = 0; range < 2; range++)
			if (!segment_right(elect, members, count, numbers[at], range))
				return false;
	}
	(*segments)++;
	return true;
}

enum routes {
	ALL_ROUTES,
	EVERY_PATTERN,
	/* one pattern for each segment */
	IN_TURN,
};

static bool routes_every(elect_fn elect, struct evpn_df_member *members, unsigned int count,
			 enum routes routes, unsigned long *segments)
{
	const unsigned int patterns = 1U << count;
	unsigned int pattern = routes == IN_TURN ? *segments % patterns : 0;
	const unsigned int end = routes == EVERY_PATTERN ? patterns : pattern + 1;

	for (; pattern < end; pattern++) {
		for (unsigned int i = 0; i < count; i++)
			members[i].routes = routes == ALL_ROUTES || pattern & 1U << i;
		if (!numbers_right(elect, members, count, segments))
			return false;
	}
	return true;
}

static bool every_say(elect_fn elect, struct evpn_df_member *members, unsigned int count,
		      unsigned int at, const struct says *says, enum routes routes,
		      unsigned long *segments)
{
	if (at == count)
		return routes_every(elect, members, count, routes, segments);
	for (unsigned int i = 0; i < says->count; i++) {
		members[at].say = says->say[i];
		if (!every_say(elect, members, count, at + 1, says, routes, segments))
			return false;
	}
	return true;
}

/* Every choice of count addresses, each with every say. */
static bool every_segment(elect_fn elect, unsigned int count, const struct says *says,
			  enum routes routes)
{
	struct evpn_df_member members[4];
	unsigned long segments = 0;
	unsigned int chosen;

	for (unsigned int set = 0; set < 1U << ADDRESSES; set++) {
		chosen = 0;
		for (unsigned int i = 0; i < ADDRESSES; i++)
			if (set & 1U << i && chosen++ < count)
				members[chosen - 1].originator = addresses[i];
		if (chosen != count)
			continue;
		if (every_say(elect, members, count, 0, says, routes, &segments))
			continue;
		if (elect == evpn_df_elect)
			for (unsigned int i = 0; i < count; i++)
				printf("%pIA alg %u caps %04x pref %u%s\n", &members[i].originator,
				       members[i].say.alg, members[i].say.caps, members[i].say.pref,
				       members[i].routes ? "" : " without its routes");
		return false;
	}
	return true;
}

/* The table. */

static void given(const char *what, bool holds)
{
	if (holds)
		return;
	printf("the table cannot be read: %s\n", what);
	exit(2);
}

static uint32_t number(const char *text, int base)
{
	char *end;
	unsigned long value = strtoul(text, &end, base);

	given(text, *text && !*end);
	return value;
}

static void octets_read(const char *text, uint8_t *octets)
{
	char two[3] = "";

	given(text, strlen(text) >= 2 * EVPN_DF_SAY_OCTETS);
	for (int i = 0; i < EVPN_DF_SAY_OCTETS; i++) {
		memcpy(two, text + 2 * i, 2);
		octets[i] = number(two, 16);
	}
}

/* address=community, several with +, or address=none */
static void member_read(char *text, struct evpn_df_member *member)
{
	uint8_t octets[EVPN_DF_SAY_OCTETS];
	char *community = strchr(text, '=');
	unsigned int heard = 0;

	given(text, community);
	*community++ = '\0';
	given(text, str2ipaddr(text, &member->originator) == 0);
	if (strcmp(community, "none"))
		for (; community; community = strchr(community, '+')) {
			community += *community == '+';
			octets_read(community, octets);
			given(community, evpn_df_say_decode(octets, &member->say));
			heard++;
		}
	if (heard != 1)
		member->say = (struct evpn_df_say){};
}

static bool named(const struct evpn_df_member *members, unsigned int at, const char *text)
{
	struct ipaddr address;

	if (at == EVPN_DF_NONE)
		return !strcmp(text, "-");
	return str2ipaddr(text, &address) == 0 && ipaddr_is_same(&address, &members[at].originator);
}

/* section esi v in_range members -> algorithm forwarder backup. A ! at a member: without its routes */
static bool elect_row(char **word, int words, elect_fn elect)
{
	struct evpn_df_member members[8] = {};
	struct evpn_df_answer answer;
	unsigned int count = 0;
	char *more;
	esi_t esi;

	given("nine words", words == 9);
	given(word[1], str_to_esi(word[1], &esi));
	for (char *text = strtok_r(word[4], ",", &more); text; text = strtok_r(NULL, ",", &more)) {
		given(text, count < array_size(members));
		members[count].routes = *text != '!';
		text += *text == '!';
		member_read(text, &members[count++]);
	}
	elect(members, count, &esi, number(word[2], 10), !strcmp(word[3], "yes"), &answer);
	return answer.alg == number(word[6], 10) && named(members, answer.forwarder, word[7]) &&
	       named(members, answer.backup, word[8]);
}

/* esi v address -> digest weight */
static bool weight_row(char **word, int words, elect_fn elect)
{
	struct ipaddr address;
	uint32_t digest;
	esi_t esi;

	given("six words", words == 6);
	given(word[0], str_to_esi(word[0], &esi));
	given(word[2], str2ipaddr(word[2], &address) == 0);
	digest = evpn_df_digest(&esi, number(word[1], 10));
	return digest == number(word[4], 10) &&
	       evpn_df_weight(digest, &address) == number(word[5], 10);
}

/* community -> algorithm bitmap preference */
static bool hear_row(char **word, int words, elect_fn elect)
{
	uint8_t octets[EVPN_DF_SAY_OCTETS];
	struct evpn_df_say say;

	given("five words", words == 5);
	octets_read(word[0], octets);
	return evpn_df_say_decode(octets, &say) && say.alg == number(word[2], 10) &&
	       say.caps == number(word[3], 16) &&
	       say.pref == (strcmp(word[4], "-") ? number(word[4], 10) : 0);
}

/* algorithm bitmap preference -> community */
static bool say_row(char **word, int words, elect_fn elect)
{
	uint8_t octets[EVPN_DF_SAY_OCTETS], expected[EVPN_DF_SAY_OCTETS];
	struct evpn_df_say say;

	given("five words", words == 5);
	say.alg = number(word[0], 10);
	say.caps = number(word[1], 16);
	say.pref = number(word[2], 10);
	octets_read(word[4], expected);
	evpn_df_say_encode(&say, octets);
	return !memcmp(octets, expected, sizeof(octets));
}

/* Every row of one table. */
static bool table_right(FILE *table, const char *name,
			bool (*row_right)(char **word, int words, elect_fn elect), elect_fn elect)
{
	char line[1024], copy[1024], *word[10], *more;
	unsigned int rows = 0;
	bool here = false, right = true;
	int words;

	rewind(table);
	while (fgets(line, sizeof(line), table)) {
		given("a short line", strchr(line, '\n'));
		if (line[0] == '#' || line[0] == '\n')
			continue;
		if (!strncmp(line, "table ", 6)) {
			here = !strncmp(line + 6, name, strlen(name)) &&
			       line[6 + strlen(name)] == ':';
			continue;
		}
		if (!here)
			continue;
		strlcpy(copy, line, sizeof(copy));
		words = 0;
		for (char *text = strtok_r(copy, "\n ", &more); text && words < 10;
		     text = strtok_r(NULL, "\n ", &more))
			word[words++] = text;
		rows++;
		if (row_right(word, words, elect))
			continue;
		right = false;
		if (elect == evpn_df_elect)
			printf("wrong: %s", line);
	}
	given(name, rows);
	return right;
}

/*
 * Nodes that do not agree whether the routes count have two lists, of all members
 * and of those that stand. Two forwarders that both have the EVI are possible with
 * modulo and three members only. Returns the segments in which there are two.
 */
static unsigned int two_lists(unsigned int count, uint8_t alg)
{
	const unsigned int patterns = 1U << count;
	struct evpn_df_member all[4], left[4];
	struct evpn_df_answer by_all, by_left;
	unsigned int two = 0;

	for (unsigned int bits = 0; bits < patterns * patterns * patterns; bits++) {
		const unsigned int stand = bits % patterns, high = bits / patterns % patterns,
				   stays = bits / patterns / patterns;

		if (alg < 2 && (high || stays))
			break;
		for (unsigned int i = 0; i < count; i++) {
			all[i] = (struct evpn_df_member){
				.originator = addresses[i],
				.say = { .alg = alg, .pref = high >> i & 1 ? 200 : 100 },
				.routes = stand >> i & 1,
			};
			if (alg < 2)
				all[i].say.pref = 0;
			if (stays >> i & 1)
				all[i].say.caps = EVPN_DF_CAP_DONT_PREEMPT;
			left[i] = all[i];
			left[i].say.caps |= EVPN_DF_CAP_AC_INFLUENCED;
		}
		for (size_t n = 0; n < array_size(numbers); n++) {
			evpn_df_elect(all, count, &segment, numbers[n], false, &by_all);
			evpn_df_elect(left, count, &segment, numbers[n], false, &by_left);
			two += by_left.forwarder != EVPN_DF_NONE && all[by_all.forwarder].routes &&
			       by_all.forwarder != by_left.forwarder;
		}
	}
	return two;
}

static bool two_lists_right(void)
{
	for (unsigned int count = 2; count <= 4; count++)
		for (uint8_t alg = 0; alg <= EVPN_DF_ALG_LOWEST; alg++)
			if (!!two_lists(count, alg) != (!alg && count > 2))
				return false;
	return true;
}

/* No member, and one: nothing is divided by 0. */
static bool few_members(void)
{
	struct evpn_df_member one = { .originator = addresses[0], .say = { .alg = 1 } };
	uint8_t other[EVPN_DF_SAY_OCTETS] = { 0x06, 0x02, 2 };
	struct evpn_df_say say = { .alg = 9 };
	struct evpn_df_answer answer;

	evpn_df_elect(NULL, 0, &segment, 5, true, &answer);
	if (answer.forwarder != EVPN_DF_NONE || answer.backup != EVPN_DF_NONE || answer.alg ||
	    answer.reason != EVPN_DF_NO_MEMBER || answer.caps_differ)
		return false;
	evpn_df_elect(&one, 1, &segment, 5, true, &answer);
	if (answer.forwarder || answer.backup != EVPN_DF_NONE || answer.alg != 1)
		return false;
	return !evpn_df_say_decode(other, &say) && say.alg == 9;
}

int main(int argc, char **argv)
{
	static const uint16_t prefs[] = { 0, 32767, 65535 }, two_prefs[] = { 0, 65535 };
	struct says every = {}, some = {};
	const char *path = getenv("EVPN_DF_ELECTION_TBL");
	FILE *table;
	bool found;

	table = fopen(path ? path : "test_evpn_df_election.tbl", "r");
	given("open", table);
	str_to_esi("03:44:38:39:ff:ff:01:00:00:01", &segment);
	for (int i = 0; i < ADDRESSES; i++)
		str2ipaddr(names[i], &addresses[i]);
	says_fill(&every, 4, prefs, array_size(prefs));
	says_fill(&some, 3, two_prefs, array_size(two_prefs));

	check("table elect", table_right(table, "elect", elect_row, evpn_df_elect));
	check("table weight", table_right(table, "weight", weight_row, NULL));
	check("table hear", table_right(table, "hear", hear_row, NULL));
	check("table say", table_right(table, "say", say_row, NULL));
	check("no member, one member", few_members());
	check("one to three members, every say",
	      every_segment(evpn_df_elect, 1, &every, ALL_ROUTES) &&
		      every_segment(evpn_df_elect, 2, &every, ALL_ROUTES) &&
		      every_segment(evpn_df_elect, 3, &every, ALL_ROUTES));
	check("one to three members, with and without their routes",
	      every_segment(evpn_df_elect, 1, &every, EVERY_PATTERN) &&
		      every_segment(evpn_df_elect, 2, &every, EVERY_PATTERN) &&
		      every_segment(evpn_df_elect, 3, &some, EVERY_PATTERN));
	check("four members", every_segment(evpn_df_elect, 4, &some, IN_TURN));
	check("two lists give two forwarders with modulo and three members only",
	      two_lists_right());

	/* the text itself is right, and wrong with each fault */
	given("the text", every_segment(by_the_text, 2, &every, EVERY_PATTERN) &&
				  every_segment(by_the_text, 3, &some, EVERY_PATTERN) &&
				  table_right(table, "elect", elect_row, by_the_text));
	for (fault = NO_FAULT + 1; fault < FAULTS; fault++) {
		found = !every_segment(by_the_text, 2, &every, EVERY_PATTERN) ||
			!every_segment(by_the_text, 3, &every, ALL_ROUTES);
		if (!found && !table_right(table, "elect", elect_row, by_the_text)) {
			printf("(by the table alone) ");
			found = true;
		}
		printf("planted: ");
		check(planted[fault], found);
	}
	fclose(table);
	return failed;
}
