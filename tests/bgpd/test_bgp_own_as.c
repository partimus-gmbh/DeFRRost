// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Where an AS stands in a path, and what an allowance says to it: every path
 * of up to five members out of the ASes a router asks for and a foreign one, in
 * every kind of segment and with every cut between them, against a second
 * reading. That one writes the path down as a line of letters, one for each
 * element, and reads the answers off the line. It never sees a segment.
 */

#include <zebra.h>

#include "privs.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_aspath.h"
#include "bgpd/bgp_own_as.h"

#define AS_ROUTER  65000
#define AS_LOCAL   65100
#define AS_CONFED  65200
#define AS_FOREIGN 65300

static const as_t ases[] = { AS_ROUTER, AS_LOCAL, AS_CONFED, AS_FOREIGN };

#define MEMBERS_FACTS	 5
#define MEMBERS_DECISION 4
#define MEMBERS_EMPTY	 3
#define MEMBERS_MAX	 12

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
	/* a segment without members in front of member empty_at (at the end: count) */
	uint8_t empty_type;
	unsigned int empty_at;

	struct aspath aspath;
	struct assegment segments[MEMBERS_MAX + 2];
	as_t numbers[MEMBERS_MAX];
};

/* asked for by the library */
struct zebra_privs_t bgpd_privs = {};

static int failed;

static void end_case(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/*
 * the paths
 */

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

static const uint8_t types[] = { AS_SEQUENCE, AS_SET, AS_CONFED_SEQUENCE, AS_CONFED_SET };

/* One member further of every kind, down to count of them */
static bool paths_from(struct path *path, unsigned int count, bool (*check)(struct path *path))
{
	struct member *member = &path->members[path->count];
	uint8_t before = path->count ? member[-1].type : 0;
	size_t as, type;
	bool ok = true;
	int cut;

	if (path->count == count) {
		path_build(path);
		return check(path);
	}
	path->count++;
	for (as = 0; as < array_size(ases); as++)
		for (type = 0; type < array_size(types); type++)
			for (cut = types[type] != before; cut < 2; cut++) {
				*member = (struct member){ ases[as], types[type], cut };
				ok = paths_from(path, count, check) && ok;
			}
	path->count--;
	return ok;
}

static bool paths_all(unsigned int most, bool (*check)(struct path *path))
{
	struct path path = {};
	unsigned int count;
	bool ok = true;

	for (count = 0; count <= most; count++)
		ok = paths_from(&path, count, check) && ok;
	return ok;
}

/*
 * the second reading: x an AS of a sequence that is asked for and . another one,
 * and for a set how often it has the AS
 */

static bool type_is_set(uint8_t type)
{
	return type == AS_SET || type == AS_CONFED_SET;
}

static void line_write(const struct path *path, as_t as, enum aspath_scope scope, char *line)
{
	unsigned int i;
	bool confed;

	for (i = 0; i < path->count; i++) {
		const struct member *member = &path->members[i];

		confed = member->type == AS_CONFED_SEQUENCE || member->type == AS_CONFED_SET;
		if (confed && scope == ASPATH_SCOPE_PUBLIC)
			continue;
		if (!type_is_set(member->type))
			*line++ = member->as == as ? 'x' : '.';
		else if (member->cut)
			*line++ = member->as == as ? '1' : '0';
		else if (member->as == as)
			line[-1]++;
	}
	*line = '\0';
}

/* the elements with the AS: of a sequence, or of a set with how often it has it */
#define HAS "x123456789"

static uint32_t line_members(char element)
{
	return element == 'x' ? 1 : element == '.' ? 0 : element - '0';
}

static struct aspath_as_facts line_facts(const char *line)
{
	struct aspath_as_facts facts = {};
	const char *at, *end = line + strlen(line);

	for (at = line; (at = strpbrk(at, HAS));) {
		size_t run = *at == 'x' ? strspn(at, "x") : 1;
		uint32_t members = *at == 'x' ? run : line_members(*at);

		facts.count += members;
		facts.separate++;
		if (members > facts.longest)
			facts.longest = members;
		if (at == line)
			facts.neighbor = true;
		at += run;
		if (at == end)
			facts.origin = true;
		else
			facts.transit = true;
	}
	return facts;
}

static bool line_accepted(const char *line, const struct own_as_allowance *allowance)
{
	const char *first = strpbrk(line, HAS);
	const char *behind;
	size_t in = 0;
	const char *at;

	if (!first)
		return true;
	behind = *first == 'x' ? first + strspn(first, "x") : first + 1;
	if (allowance->only_consecutive && strpbrk(behind, HAS))
		return false;
	for (at = line; *at; at++)
		in += line_members(*at);

	return allowance->kind == OWN_AS_UNLIMITED ||
	       (allowance->kind == OWN_AS_COUNT && in <= allowance->number) ||
	       (allowance->kind == OWN_AS_ORIGIN && strchr(HAS, line[strlen(line) - 1]));
}

static bool facts_same(const struct aspath_as_facts *a, const struct aspath_as_facts *b)
{
	return a->count == b->count && a->separate == b->separate && a->longest == b->longest &&
	       a->neighbor == b->neighbor && a->transit == b->transit && a->origin == b->origin;
}

static void facts_say(const char *what, const struct aspath_as_facts *facts)
{
	printf("    %s: count %u, separate %u, longest %u, neighbor %d, transit %d, origin %d\n",
	       what, facts->count, facts->separate, facts->longest, facts->neighbor,
	       facts->transit, facts->origin);
}

static const enum aspath_scope scopes[] = { ASPATH_SCOPE_ALL, ASPATH_SCOPE_PUBLIC };

static unsigned int said;

static bool check_facts(struct path *path)
{
	struct aspath_as_facts have, want;
	char line[MEMBERS_MAX + 1];
	size_t scope, as;
	bool ok = true;

	for (as = 0; as < array_size(ases); as++)
		for (scope = 0; scope < array_size(scopes); scope++) {
			have = aspath_as_facts(&path->aspath, ases[as], scopes[scope]);
			line_write(path, ases[as], scopes[scope], line);
			want = line_facts(line);
			if (facts_same(&have, &want))
				continue;
			ok = false;
			if (said++ >= 5)
				continue;
			printf("  %s\n", line);
			facts_say("read", &have);
			facts_say("expected", &want);
		}
	return ok;
}

static bool check_facts_empty(struct path *path)
{
	bool ok = true;
	size_t type;

	for (type = 0; type < array_size(types); type++)
		for (path->empty_at = 0; path->empty_at <= path->count; path->empty_at++) {
			/* it stands between two segments, not in one */
			if (path->empty_at < path->count && !path->members[path->empty_at].cut)
				continue;
			path->empty_type = types[type];
			path_build(path);
			ok = check_facts(path) && ok;
		}
	path->empty_type = 0;
	return ok;
}

/* The count is the one of the functions that are asked elsewhere. */
static bool check_loop_functions(struct path *path)
{
	struct aspath_as_facts all, public;
	size_t as;

	for (as = 0; as < array_size(ases); as++) {
		all = aspath_as_facts(&path->aspath, ases[as], ASPATH_SCOPE_ALL);
		public = aspath_as_facts(&path->aspath, ases[as], ASPATH_SCOPE_PUBLIC);
		if (all.count != (uint32_t)aspath_loop_check(&path->aspath, ases[as]) ||
		    public.count != (uint32_t)aspath_loop_check_confed(&path->aspath, ases[as]))
			return false;
	}
	return true;
}

static const uint8_t numbers[] = { 0, 1, 2, 3, 4, 254, 255 };

static bool decisions_same(const struct aspath_as_facts *facts, const char *line)
{
	struct own_as_allowance allowance = {};
	bool ok = true;
	size_t number;
	int kind, consecutive;

	for (kind = OWN_AS_NONE; kind <= OWN_AS_ORIGIN; kind++)
		for (number = 0; number < array_size(numbers); number++)
			for (consecutive = 0; consecutive < 2; consecutive++) {
				allowance.kind = kind;
				allowance.number = numbers[number];
				allowance.only_consecutive = consecutive;
				if (own_as_accepts(facts, &allowance) ==
				    line_accepted(line, &allowance))
					continue;
				ok = false;
				if (said++ < 5)
					printf("  %.40s: kind %d, number %u, only consecutive %d\n",
					       line, kind, allowance.number, consecutive);
			}
	return ok;
}

static bool check_decision(struct path *path)
{
	char line[MEMBERS_MAX + 1];
	struct aspath_as_facts facts;
	size_t scope, as;
	bool ok = true;

	for (as = 0; as < array_size(ases); as++)
		for (scope = 0; scope < array_size(scopes); scope++) {
			facts = aspath_as_facts(&path->aspath, ases[as], scopes[scope]);
			line_write(path, ases[as], scopes[scope], line);
			ok = decisions_same(&facts, line) && ok;
		}
	return ok;
}

/*
 * paths by hand, asked for AS 100: a sequence as it is, {set}, (sequence of a
 * confederation), [set of a confederation], | begins a segment of the same kind
 */

struct by_hand {
	const char *text;
	struct aspath_as_facts all;
	/* the scope without the confederation has an answer of its own */
	bool confed;
	struct aspath_as_facts public;
};

static const struct by_hand by_hand[] = {
	{ "", { 0 } },
	{ "200 300", { 0 } },
	{ "100", { 1, 1, 1, true, false, true } },
	{ "100 200 300", { 1, 1, 1, true, true, false } },
	{ "200 100 300", { 1, 1, 1, false, true, false } },
	{ "200 100 100", { 2, 1, 2, false, false, true } },
	{ "100 200 100", { 2, 2, 1, true, true, true } },
	{ "100 100 | 100 200", { 3, 1, 3, true, true, false } },
	{ "200 {100 300}", { 1, 1, 1, false, false, true } },
	{ "{100 100}", { 2, 1, 2, true, false, true } },
	{ "{100} | {100}", { 2, 2, 1, true, true, true } },
	{ "100 {100} 100", { 3, 3, 1, true, true, true } },
	{ "100 (200) 100", { 2, 2, 1, true, true, true }, true, { 2, 1, 2, true, false, true } },
	{ "(100) 200", { 1, 1, 1, true, true, false }, true, { 0 } },
	{ "[100 300] 200", { 1, 1, 1, true, true, false }, true, { 0 } },
	{ "(200) 100", { 1, 1, 1, false, false, true }, true, { 1, 1, 1, true, false, true } },
	{ "100 (100) 100", { 3, 1, 3, true, false, true }, true, { 2, 1, 2, true, false, true } },
};

static void by_hand_read(struct path *path, const char *text)
{
	uint8_t type = AS_SEQUENCE;
	bool cut = true;
	char *end;

	memset(path, 0, sizeof(*path));
	while (*text) {
		if (isdigit((unsigned char)*text)) {
			assert(path->count < MEMBERS_MAX);
			path->members[path->count++] = (struct member){ strtoul(text, &end, 10),
									type, cut };
			cut = false;
			text = end;
			continue;
		}
		if (*text != ' ')
			cut = true;
		if (*text == '{')
			type = AS_SET;
		else if (*text == '(')
			type = AS_CONFED_SEQUENCE;
		else if (*text == '[')
			type = AS_CONFED_SET;
		else if (strchr("})]", *text))
			type = AS_SEQUENCE;
		text++;
	}
	path_build(path);
}

static bool by_hand_check(void)
{
	const struct aspath_as_facts *want;
	struct aspath_as_facts all, public;
	struct path path;
	bool ok = true;
	size_t i;

	for (i = 0; i < array_size(by_hand); i++) {
		by_hand_read(&path, by_hand[i].text);
		all = aspath_as_facts(&path.aspath, 100, ASPATH_SCOPE_ALL);
		public = aspath_as_facts(&path.aspath, 100, ASPATH_SCOPE_PUBLIC);
		want = by_hand[i].confed ? &by_hand[i].public : &by_hand[i].all;
		if (facts_same(&all, &by_hand[i].all) && facts_same(&public, want))
			continue;
		ok = false;
		printf("  %s\n", by_hand[i].text);
		facts_say("all", &all);
		facts_say("public", &public);
	}
	return ok;
}

/*
 * long ones: a neighbor's prepends fill a segment of 255 and go on in the next
 */

static bool long_check(unsigned int length, unsigned int per_segment, as_t as, uint8_t type)
{
	unsigned int count = (length + per_segment - 1) / per_segment;
	struct assegment *segments = calloc(count, sizeof(*segments));
	as_t *members = calloc(length, sizeof(*members));
	bool set = type_is_set(type);
	struct aspath aspath = { .segments = segments };
	char *line = calloc(length + 1, 1);
	struct aspath_as_facts have, want;
	bool ok = true;
	int foreign;
	unsigned int i;

	for (i = 0; i < count; i++) {
		segments[i].type = type;
		segments[i].as = members + i * per_segment;
		segments[i].length = MIN(per_segment, length - i * per_segment);
		segments[i].next = i + 1 < count ? &segments[i + 1] : NULL;
	}
	/* the AS alone, and with a foreign one at the end */
	for (foreign = 0; foreign < 2; foreign++) {
		for (i = 0; i < length; i++)
			members[i] = as;
		memset(line, set ? '1' : 'x', set ? count : length);
		if (foreign) {
			members[length - 1] = as + 1;
			if (!set)
				line[length - 1] = '.';
			else if (segments[count - 1].length == 1)
				line[count - 1] = '0';
		}
		have = aspath_as_facts(&aspath, as, ASPATH_SCOPE_ALL);
		want = line_facts(line);
		if (set) {
			/* a set has the AS once for each member, more than a line says */
			want.count = length - foreign;
			want.longest = MIN(per_segment, length - (count == 1 ? foreign : 0));
		}
		if (!facts_same(&have, &want)) {
			ok = false;
			printf("  %u members of type %u in segments of %u\n", length, type,
			       per_segment);
			facts_say("read", &have);
			facts_say("expected", &want);
		}
		if (!set || per_segment == 1)
			ok = decisions_same(&have, line) && ok;
	}
	free(line);
	free(members);
	free(segments);
	return ok;
}

static bool long_checks(void)
{
	static const unsigned int lengths[] = { 254, 255, 256, 510, 511, 5000 };
	static const unsigned int per_segment[] = { 1, 255, 5000 };
	/* the numbers at the ends of the range too */
	static const as_t which[] = { 0, AS_ROUTER, UINT32_MAX };
	bool ok = true;
	size_t l, p, a, t;

	for (l = 0; l < array_size(lengths); l++)
		for (p = 0; p < array_size(per_segment); p++)
			for (a = 0; a < array_size(which); a++)
				for (t = 0; t < array_size(types); t++)
					ok = long_check(lengths[l], per_segment[p], which[a],
							types[t]) &&
					     ok;
	return ok;
}

static bool no_path_check(void)
{
	const struct own_as_allowance nothing = {};
	struct aspath_as_facts none = {};
	struct aspath_as_facts facts = aspath_as_facts(NULL, AS_ROUTER, ASPATH_SCOPE_ALL);

	return facts_same(&facts, &none) && own_as_accepts(&facts, &nothing);
}

int main(void)
{
	end_case("no path is an empty one", no_path_check());
	end_case("paths by hand", by_hand_check());
	end_case("the facts of every path", paths_all(MEMBERS_FACTS, check_facts));
	end_case("an empty segment says nothing", paths_all(MEMBERS_EMPTY, check_facts_empty));
	end_case("the count is that of the loop functions",
		 paths_all(MEMBERS_DECISION, check_loop_functions));
	end_case("the decision over every path and allowance",
		 paths_all(MEMBERS_DECISION, check_decision));
	end_case("paths of more than one full segment", long_checks());
	return failed;
}
