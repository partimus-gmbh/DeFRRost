// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * What a policy asks a path about a set of ASes: every path of up to five
 * members out of three ASes, in every kind of segment and with every cut
 * between them, with every set of these ASes. Each answer is compared with what
 * aspath_as_facts() says of each AS of the set alone, and the length with a
 * reading of the members that sees no segment. A few long paths come behind.
 */

#include <zebra.h>

#include "policy_number_set.h"
#include "privs.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_aspath.h"
#include "bgpd/bgp_aspath_ask.h"
#include "bgpd/bgp_own_as.h"

#define MEMBERS	    5
#define MEMBERS_MAX 40

static const as_t ases[] = { 64500, 64501, 4200000000 };

/* every set of them */
#define SETS (1U << array_size(ases))

static const uint8_t types[] = { AS_SEQUENCE, AS_SET, AS_CONFED_SEQUENCE, AS_CONFED_SET };

/* A member of a path as the generator says it */
struct member {
	as_t as;
	uint8_t type;
	/* it begins a segment */
	bool cut;
};

struct path {
	struct member members[MEMBERS_MAX];
	unsigned int count;

	struct aspath aspath;
	/* with room for one without members, in front of member empty_at */
	struct assegment segments[MEMBERS_MAX + 1];
	uint8_t empty_type;
	unsigned int empty_at;
	as_t numbers[MEMBERS_MAX];
};

/* asked for by the library */
struct zebra_privs_t bgpd_privs = {};

static struct policy_number_set *sets[SETS];
static int failed;
static unsigned int said;

static void end_case(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
	said = 0;
}

static struct policy_number_set *set_of(unsigned int which)
{
	struct policy_number_builder *builder = policy_number_builder_new();

	for (size_t as = 0; as < array_size(ases); as++)
		if (which & 1U << as)
			(void)policy_number_builder_add(builder, ases[as], ases[as]);
	return policy_number_builder_finish(builder);
}

static struct assegment *segment_add(struct path *path, unsigned int *used, uint8_t type,
				     as_t *numbers)
{
	struct assegment *seg = &path->segments[*used];

	memset(seg, 0, sizeof(*seg));
	seg->type = type;
	seg->as = numbers;
	if (*used)
		path->segments[*used - 1].next = seg;
	else
		path->aspath.segments = seg;
	++*used;
	return seg;
}

static void path_build(struct path *path)
{
	struct assegment *seg = NULL;
	unsigned int used = 0;
	unsigned int i;

	path->aspath.segments = NULL;
	for (i = 0; i <= path->count; i++) {
		if (path->empty_type && path->empty_at == i)
			segment_add(path, &used, path->empty_type, NULL);
		if (i == path->count)
			break;
		path->numbers[i] = path->members[i].as;
		if (path->members[i].cut)
			seg = segment_add(path, &used, path->members[i].type, &path->numbers[i]);
		seg->length++;
	}
}

static void path_say(const struct path *path)
{
	for (unsigned int i = 0; i < path->count; i++)
		printf("%s%u%s", path->members[i].cut ? " |" : " ", path->members[i].as,
		       path->members[i].type == AS_SEQUENCE	? ""
		       : path->members[i].type == AS_SET	? "{}"
		       : path->members[i].type == AS_CONFED_SET ? "[]"
								: "()");
	printf("\n");
}

/* The same number, or the path is said. */
static bool same(const struct path *path, const char *what, unsigned int which, uint32_t have,
		 uint32_t want)
{
	if (have == want)
		return true;
	if (said++ < 5) {
		printf("  %s of set %u: %u, expected %u:", what, which, have, want);
		path_say(path);
	}
	return false;
}

static bool check_set(const struct path *path, unsigned int which)
{
	const struct aspath *aspath = &path->aspath;
	const struct policy_number_set *set = sets[which];
	bool neighbor = false, transit = false, origin = false;
	uint32_t total = 0, separate = 0, longest = 0;
	struct aspath_as_facts facts;
	bool ok = true;

	for (size_t as = 0; as < array_size(ases); as++) {
		if (!(which & 1U << as))
			continue;
		facts = aspath_as_facts(aspath, ases[as], ASPATH_SCOPE_PUBLIC);
		neighbor = neighbor || facts.neighbor;
		transit = transit || facts.transit;
		origin = origin || facts.origin;
		total = MAX(total, facts.count);
		separate = MAX(separate, facts.separate);
		longest = MAX(longest, facts.longest);
	}
	ok &= same(path, "neighbor", which, aspath_has_at(aspath, ASPATH_PLACE_NEIGHBOR, set),
		   neighbor);
	ok &= same(path, "transit", which, aspath_has_at(aspath, ASPATH_PLACE_TRANSIT, set),
		   transit);
	ok &= same(path, "origin", which, aspath_has_at(aspath, ASPATH_PLACE_ORIGIN, set), origin);
	ok &= same(path, "anywhere", which, aspath_has_at(aspath, ASPATH_PLACE_ANYWHERE, set),
		   total > 0);
	ok &= same(path, "total", which, aspath_occurrences(aspath, ASPATH_COUNTING_TOTAL, set),
		   total);
	ok &= same(path, "separate", which,
		   aspath_occurrences(aspath, ASPATH_COUNTING_SEPARATE, set), separate);
	ok &= same(path, "consecutive", which,
		   aspath_occurrences(aspath, ASPATH_COUNTING_CONSECUTIVE, set), longest);
	return ok;
}

/* A member begins no run where the last one before it is of a sequence too and the same AS. */
static uint32_t length_read(const struct path *path)
{
	const struct member *before = NULL, *member;
	uint32_t length = 0;

	for (unsigned int i = 0; i < path->count; i++) {
		member = &path->members[i];
		if (member->type == AS_CONFED_SEQUENCE || member->type == AS_CONFED_SET)
			continue;
		if (member->type == AS_SET)
			length += member->cut;
		else if (!before || before->type != AS_SEQUENCE || before->as != member->as)
			length++;
		before = member;
	}
	return length;
}

static bool check_path(struct path *path)
{
	bool ok = true;

	for (unsigned int which = 0; which < SETS; which++)
		ok = check_set(path, which) && ok;
	return same(path, "length", 0, aspath_length_without_prepends(&path->aspath),
		    length_read(path)) &&
	       ok;
}

/* One member further of every kind, down to count of them */
static bool paths_from(struct path *path, unsigned int count)
{
	struct member *member = &path->members[path->count];
	uint8_t before = path->count ? member[-1].type : 0;
	size_t as, type;
	bool ok = true;
	int cut;

	if (path->count == count) {
		path_build(path);
		return check_path(path);
	}
	path->count++;
	for (as = 0; as < array_size(ases); as++)
		for (type = 0; type < array_size(types); type++)
			for (cut = types[type] != before; cut < 2; cut++) {
				*member = (struct member){ ases[as], types[type], cut };
				ok = paths_from(path, count) && ok;
			}
	path->count--;
	return ok;
}

static bool every_path(void)
{
	struct path path = {};
	bool ok = true;

	for (unsigned int count = 0; count <= MEMBERS; count++)
		ok = paths_from(&path, count) && ok;
	return ok;
}

/* A segment without members says nothing, wherever it stands. */
static bool empty_segments(void)
{
	static const struct member members[] = {
		{ 64500, AS_SEQUENCE, true },
		{ 64500, AS_SEQUENCE, true },
		{ 64501, AS_SET, true },
		{ 64500, AS_SEQUENCE, true },
	};
	struct path path = { .count = array_size(members) };
	bool ok = true;

	memcpy(path.members, members, sizeof(members));
	for (size_t type = 0; type < array_size(types); type++)
		for (path.empty_at = 0; path.empty_at <= path.count; path.empty_at++) {
			path.empty_type = types[type];
			path_build(&path);
			ok = check_path(&path) && ok;
		}
	return ok;
}

static uint64_t random_state = 88172645463325252ULL;
static uint32_t random_below(uint32_t limit)
{
	random_state ^= random_state << 13;
	random_state ^= random_state >> 7;
	random_state ^= random_state << 17;
	return (random_state >> 16) % limit;
}

static bool long_paths(void)
{
	struct path path = {};
	struct member *member;
	bool ok = true;

	for (unsigned int round = 0; round < 20000; round++) {
		path.count = 6 + random_below(MEMBERS_MAX - 5);
		for (unsigned int i = 0; i < path.count; i++) {
			member = &path.members[i];
			/* mostly the AS and the segment of the one before it */
			if (i && random_below(3)) {
				*member = member[-1];
				member->cut = !random_below(6);
				continue;
			}
			member->as = ases[random_below(array_size(ases))];
			member->type = types[random_below(array_size(types))];
			member->cut = !i || member->type != member[-1].type || !random_below(3);
		}
		path_build(&path);
		ok = check_path(&path) && ok;
	}
	return ok;
}

static bool no_path(void)
{
	const struct policy_number_set *every = sets[SETS - 1];
	const struct aspath empty = {};
	const struct aspath *const paths[] = { NULL, &empty };
	struct path path = { .members = { { 64500, AS_SEQUENCE, true } }, .count = 1 };
	bool ok = true;

	for (size_t i = 0; i < array_size(paths); i++) {
		for (int place = ASPATH_PLACE_NEIGHBOR; place <= ASPATH_PLACE_ANYWHERE; place++)
			ok = !aspath_has_at(paths[i], place, every) && ok;
		for (int how = ASPATH_COUNTING_TOTAL; how <= ASPATH_COUNTING_CONSECUTIVE; how++)
			ok = !aspath_occurrences(paths[i], how, every) && ok;
		ok = !aspath_length_without_prepends(paths[i]) && ok;
	}
	path_build(&path);
	return ok && !aspath_has_at(&path.aspath, ASPATH_PLACE_ANYWHERE, NULL) &&
	       !aspath_occurrences(&path.aspath, ASPATH_COUNTING_TOTAL, NULL);
}

int main(void)
{
	unsigned int which;

	for (which = 0; which < SETS; which++)
		sets[which] = set_of(which);

	end_case("every path of up to five members with every set", every_path());
	end_case("a segment without members says nothing", empty_segments());
	end_case("long paths by chance with every set", long_paths());
	end_case("no path, an empty one and no set", no_path());

	for (which = 0; which < SETS; which++)
		policy_number_set_release(sets[which]);
	return failed;
}
