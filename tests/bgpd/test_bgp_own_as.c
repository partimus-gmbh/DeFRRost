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
#include "bgpd/bgp_own_as_answer.h"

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

/*
 * the receipt: the table of the local AS in front of the path, and every path
 * against the questions one by one
 */

static const struct own_as_allowance allowances[] = {
	{ OWN_AS_NONE },
	{ OWN_AS_COUNT, 0 },
	{ OWN_AS_COUNT, 1 },
	{ OWN_AS_COUNT, 2 },
	{ OWN_AS_UNLIMITED },
	{ OWN_AS_ORIGIN },
	{ OWN_AS_COUNT, 1, true },
	{ OWN_AS_COUNT, 2, true },
	{ OWN_AS_UNLIMITED, 0, true },
	{ OWN_AS_ORIGIN, 0, true },
};

/* The local AS in front of path, as receipt puts it there */
static void path_prepend(struct path *to, const struct path *path, as_t as)
{
	*to = *path;
	memmove(&to->members[1], &to->members[0], path->count * sizeof(to->members[0]));
	to->members[0] = (struct member){ as, AS_SEQUENCE, true };
	/* aspath_add_seq() goes on with the sequence that is there */
	if (path->count && path->members[0].type == AS_SEQUENCE)
		to->members[1].cut = false;
	to->count++;
	path_build(to);
}

static enum own_as_receipt line_receipt(const struct path *path,
					const struct own_as_receiver *receiver,
					const struct own_as_allowance *allowance, bool denied)
{
	struct own_as_allowance is = denied ? (struct own_as_allowance){} : *allowance;
	char line[MEMBERS_MAX + 1];

	line_write(path, receiver->local_as, ASPATH_SCOPE_ALL, line);
	if (receiver->local_as && !line_accepted(line, &is))
		return OWN_AS_REFUSED;
	line_write(path, receiver->as, ASPATH_SCOPE_ALL, line);
	if (!line_accepted(line, &is))
		return OWN_AS_REFUSED;
	line_write(path, receiver->confed_id, ASPATH_SCOPE_PUBLIC, line);
	if (receiver->confed_id && !line_accepted(line, &is))
		return OWN_AS_REFUSED_CONFED;
	return OWN_AS_ACCEPTED;
}

static const struct own_as_grant once = { { OWN_AS_COUNT, 1, true } };
static const struct own_as_grant any = { { OWN_AS_UNLIMITED } };

/* What the policies beside the setting said */
static const struct policies_said {
	bool has_policy;
	struct own_as_answer answer;
} policies[] = {
	/* an answer from before the policies went */
	{ false, { OWN_AS_ANSWER_DENIED } },	 { true, { OWN_AS_ANSWER_SETTING } },
	{ true, { OWN_AS_ANSWER_DENIED } },	 { true, { OWN_AS_ANSWER_GRANT, &once } },
	{ true, { OWN_AS_ANSWER_GRANT, &any } },
};

/* What the neighbor sent, and the same behind the AS that receipt puts in front */
static bool check_receipt(struct path *path)
{
	static const struct own_as_receiver receivers[] = {
		{ AS_ROUTER },
		{ AS_ROUTER, AS_LOCAL },
		{ AS_ROUTER, 0, AS_CONFED },
		{ AS_ROUTER, AS_LOCAL, AS_CONFED },
	};
	enum own_as_receipt of_sent;
	struct path prepended;
	const struct own_as_path sent = { &path->aspath }, stored = { &prepended.aspath, true };
	bool ok = true;
	size_t r, a, i;

	path_prepend(&prepended, path, AS_LOCAL);
	for (r = 0; r < array_size(receivers); r++)
		for (a = 0; a < array_size(allowances); a++)
			for (i = 0; i < array_size(policies); i++) {
				of_sent = own_as_receipt(&sent, &receivers[r], &allowances[a],
							 policies[i].has_policy,
							 &policies[i].answer);
				ok = ok &&
				     of_sent ==
					     line_receipt(path, &receivers[r],
							  policies[i].answer.grant
								  ? &policies[i].answer.grant->allowance
								  : &allowances[a],
							  policies[i].has_policy &&
								  policies[i].answer.kind ==
									  OWN_AS_ANSWER_DENIED);
				ok = ok && of_sent == own_as_receipt(&stored, &receivers[r],
								     &allowances[a],
								     policies[i].has_policy,
								     &policies[i].answer);
			}
	return ok;
}

/* The local AS 65100 in front of what the neighbor sent, as receipt has it */
static bool own_prepend_check(void)
{
	static const struct own_as_receiver receiver = { AS_ROUTER, AS_LOCAL };
	static const struct {
		struct own_as_allowance allowance;
		/* the neighbor sent the local AS too */
		bool local;
	} cases[] = {
		{ { OWN_AS_NONE }, false },	      { { OWN_AS_COUNT, 0 }, false },
		{ { OWN_AS_COUNT, 1 }, true },	      { { OWN_AS_COUNT, 2 }, true },
		{ { OWN_AS_UNLIMITED }, true },	      { { OWN_AS_ORIGIN }, true },
		{ { OWN_AS_COUNT, 1, true }, true },  { { OWN_AS_UNLIMITED, 0, true }, true },
		{ { OWN_AS_ORIGIN, 0, true }, true },
	};
	static const struct own_as_answer denied = { OWN_AS_ANSWER_DENIED };
	struct path foreign, local;
	const struct own_as_path of_foreign = { &foreign.aspath, true };
	const struct own_as_path of_local = { &local.aspath, true };
	bool ok = true;
	size_t i;

	by_hand_read(&foreign, "65100 65200 65300");
	by_hand_read(&local, "65100 65200 65100");
	for (i = 0; i < array_size(cases); i++) {
		ok = ok && own_as_receipt(&of_foreign, &receiver, &cases[i].allowance, false,
					  NULL) == OWN_AS_ACCEPTED;
		ok = ok && (own_as_receipt(&of_local, &receiver, &cases[i].allowance, false,
					   NULL) == OWN_AS_ACCEPTED) == cases[i].local;
		ok = ok && own_as_receipt(&of_foreign, &receiver, &cases[i].allowance, true,
					  &denied) == OWN_AS_ACCEPTED;
		ok = ok && own_as_receipt(&of_local, &receiver, &cases[i].allowance, true,
					  &denied) == OWN_AS_REFUSED;
	}
	return ok;
}

/*
 * what a stored path says of the AS in front of it, whatever local-as the
 * neighbor has when the path is asked
 */

enum mark_fault {
	MARK_RIGHT,
	/* no path says that an AS is in front */
	MARK_NONE,
	/* what receipt would do now is taken for what it did */
	MARK_OF_NOW,
	/* the route comes again with the path that is stored, and what it says is left */
	MARK_LEFT,
	MARK_FAULTS,
};

static enum mark_fault mark_fault;
static unsigned long marks_wrong;

static const struct front {
	as_t local_as;
	bool prepend;
	/* what receipt puts in front, 0: nothing */
	as_t as;
} fronts[] = {
	{ 0, true, 0 },
	{ 0, false, 0 },
	{ AS_LOCAL, true, AS_LOCAL },
	{ AS_LOCAL, false, 0 },
	{ AS_CONFED, true, AS_CONFED },
	/* dual-as: the neighbor has the AS of the instance */
	{ AS_ROUTER, true, 0 },
};

static bool in_front_check(void)
{
	bool ok = true;
	size_t i;

	for (i = 0; i < array_size(fronts); i++)
		ok = ok && own_as_in_front(AS_ROUTER, fronts[i].local_as, fronts[i].prepend) ==
				   fronts[i].as;
	return ok;
}

/* A route as receipt stores it */
struct kept {
	struct path path;
	bool prepended;
};

static void keep(struct kept *kept, const struct path *sent, const struct front *front)
{
	kept->prepended = front->as && mark_fault != MARK_NONE;
	if (front->as) {
		path_prepend(&kept->path, sent, front->as);
	} else {
		kept->path = *sent;
		path_build(&kept->path);
	}
}

static bool path_same(const struct path *a, const struct path *b)
{
	unsigned int i;

	for (i = 0; i < a->count && i < b->count; i++)
		if (a->members[i].as != b->members[i].as ||
		    a->members[i].type != b->members[i].type)
			return false;
	return a->count == b->count;
}

/* The answers for the stored path are those for what the neighbor sent. */
static void kept_ask(const struct kept *kept, struct path *sent, const struct front *now)
{
	const struct own_as_receiver receiver = { AS_ROUTER, now->local_as };
	const struct own_as_path of_sent = { &sent->aspath };
	const struct own_as_path stored = { &kept->path.aspath, mark_fault == MARK_OF_NOW
									? now->as != 0
									: kept->prepended };
	size_t a, i;

	for (a = 0; a < array_size(allowances); a++)
		for (i = 0; i < array_size(policies); i++)
			marks_wrong += own_as_receipt(&stored, &receiver, &allowances[a],
						      policies[i].has_policy,
						      &policies[i].answer) !=
				       own_as_receipt(&of_sent, &receiver, &allowances[a],
						      policies[i].has_policy, &policies[i].answer);
}

/* The route comes, the local-as changes under it, and a route comes again. */
static bool check_marks(struct path *path)
{
	struct kept first, again;
	struct path other;
	size_t then, now;
	int same;

	for (then = 0; then < array_size(fronts); then++) {
		keep(&first, path, &fronts[then]);
		kept_ask(&first, path, &fronts[then]);
		for (now = 0; now < array_size(fronts); now++) {
			kept_ask(&first, path, &fronts[now]);
			for (same = 0; same < 2; same++) {
				/* the same again, or what is stored: the neighbor sends the AS now */
				other = same ? *path : first.path;
				path_build(&other);
				keep(&again, &other, &fronts[now]);
				if (mark_fault == MARK_LEFT && path_same(&again.path, &first.path))
					again.prepended = first.prepended;
				kept_ask(&again, &other, &fronts[now]);
			}
		}
	}
	return true;
}

static bool marks_check(void)
{
	marks_wrong = 0;
	paths_all(MEMBERS_EMPTY, check_marks);
	return !marks_wrong;
}

static bool mark_faults_check(void)
{
	bool ok = true;

	for (mark_fault = MARK_RIGHT + 1; mark_fault < MARK_FAULTS; mark_fault++)
		if (marks_check()) {
			printf("  fault %d is not found\n", mark_fault);
			ok = false;
		}
	mark_fault = MARK_RIGHT;
	return ok;
}

/*
 * a change of the setting: one route of a neighbor, two importers of which one
 * has the AS of the instance and the other AS 65200, and everything that comes
 * behind the change before the neighbor has sent the route again
 */

enum fault {
	FAULT_NONE,
	/* the walk asks the VRFs alone */
	FAULT_WALK_ASKS_VRF_ONLY,
	/* and so does an import that comes behind it */
	FAULT_IMPORT_ASKS_VRF_ONLY,
	/* no walk */
	FAULT_NO_WALK,
	/* a duplicate is left alone */
	FAULT_DUPLICATE_ALONE,
	/* the version stays */
	FAULT_SAME_VERSION,
	/* a second change in one transition is none */
	FAULT_SECOND_CHANGE_UNSEEN,
	/* nobody writes down that a VRF was refused the route */
	FAULT_NOT_MARKED,
	/* everybody is never asked */
	FAULT_NEVER_EVERYBODY,
	FAULTS,
};

static enum fault fault;

enum session { SESSION_UP, SESSION_STALE };

#define VRFS 2
static const as_t vrf_as[VRFS] = { AS_ROUTER, AS_CONFED };

struct route {
	/* as it was sent, and as the import policy and receipt left it */
	const struct aspath *sent;
	struct own_as_path stored;
	bool there;
	/* receipt has spoken with the setting of now, and what the route says of that */
	bool judged;
	uint32_t version;
	/* what the policy said then, and that a VRF was refused the route since */
	struct own_as_answer answer;
	bool held;
	bool imported[VRFS];
};

struct node {
	struct own_as_versions versions;
	struct own_as_setting setting;
	bool denies;
	struct route route;
};

static const struct own_as_receiver plain = { AS_ROUTER };
static const struct own_as_receiver with_local_as = { AS_ROUTER, AS_LOCAL };
static const struct own_as_receiver *router = &plain;

static struct own_as_answer policy_says(const struct node *node)
{
	return own_as_answer_of(!node->denies, NULL);
}

static enum own_as_receipt node_receipt(const struct node *node, const struct own_as_path *path,
					const struct own_as_answer *answer)
{
	return own_as_receipt(path, router, &node->setting.allowance, node->denies, answer);
}

/* What receipt says to the route when it comes. */
static enum own_as_receipt sent_receipt(const struct node *node)
{
	const struct own_as_path sent = { node->route.sent };
	const struct own_as_answer answer = policy_says(node);

	return node_receipt(node, &sent, &answer);
}

/* Receipt has judged the stored path with the setting of now, or would take it. */
static bool stored_admitted(const struct node *node)
{
	const struct route *route = &node->route;

	return own_as_judged(&node->setting, route->version) ||
	       node_receipt(node, &route->stored, &route->answer) == OWN_AS_ACCEPTED;
}

static bool vrf_accepts(const struct node *node, unsigned int vrf)
{
	struct aspath_as_facts facts = aspath_as_facts(node->route.stored.aspath, vrf_as[vrf],
						       ASPATH_SCOPE_ALL);

	return own_as_door_admits(OWN_AS_DOOR_VPN, vrf_as[vrf], &facts, &node->setting.allowance,
				  node->denies, &node->route.answer);
}

static void node_import(struct node *node, unsigned int vrf, bool walk)
{
	struct route *route = &node->route;
	bool accepts = vrf_accepts(node, vrf);

	if (fault != FAULT_IMPORT_ASKS_VRF_ONLY && !(walk && fault == FAULT_WALK_ASKS_VRF_ONLY) &&
	    !stored_admitted(node)) {
		accepts = false;
		route->held = fault != FAULT_NOT_MARKED;
	}
	route->imported[vrf] = route->there && accepts;
}

/* The neighbor sends the route, the one it has sent before. */
static void node_receives(struct node *node)
{
	struct route *route = &node->route;
	const struct own_as_answer answer = policy_says(node);
	bool again = fault == FAULT_DUPLICATE_ALONE
			     ? !route->there
			     : own_as_receipt_asks(!route->there, route->held, &route->answer,
						   &answer);
	unsigned int vrf;

	route->there = sent_receipt(node) == OWN_AS_ACCEPTED;
	route->judged = true;
	route->version = node->setting.version;
	route->answer = answer;
	route->held = false;
	for (vrf = 0; vrf < VRFS && (again || !route->there); vrf++)
		node_import(node, vrf, false);
}

static void node_change(struct node *node, const struct own_as_allowance *to, bool denies)
{
	bool differs = !own_as_allowance_same(&node->setting.allowance, to) ||
		       node->denies != denies;

	node->setting.allowance = *to;
	node->denies = denies;
	if (differs)
		node->route.judged = false;
	if (differs && fault != FAULT_SAME_VERSION &&
	    !(fault == FAULT_SECOND_CHANGE_UNSEEN &&
	      own_as_setting_is_new(&node->setting, node->versions.first)))
		own_as_setting_changed(&node->setting, &node->versions);
}

static void node_walk(struct node *node)
{
	struct route *route = &node->route;
	enum own_as_ask ask;
	unsigned int vrf;

	if (fault == FAULT_NO_WALK || !route->there ||
	    !own_as_setting_is_new(&node->setting, node->versions.first))
		return;
	ask = own_as_stored_asks(stored_admitted(node), route->held);
	if (fault == FAULT_WALK_ASKS_VRF_ONLY ||
	    (fault == FAULT_NEVER_EVERYBODY && ask == OWN_AS_ASK_EVERYBODY))
		ask = OWN_AS_ASK_IN_PATH;
	if (ask == OWN_AS_ASK_NOBODY)
		route->held = fault != FAULT_NOT_MARKED;
	for (vrf = 0; vrf < VRFS; vrf++) {
		if (ask == OWN_AS_ASK_NOBODY)
			route->imported[vrf] = false;
		else if (ask == OWN_AS_ASK_EVERYBODY ||
			 aspath_as_facts(route->stored.aspath, vrf_as[vrf], ASPATH_SCOPE_ALL).count)
			node_import(node, vrf, true);
	}
}

/*
 * What a VRF has is what receipt and its own question say to the path with the
 * setting of now. A route that receipt has judged itself: the question alone.
 */
static bool node_right(const struct node *node)
{
	const struct route *route = &node->route;
	/* at the end of the versions nobody can tell that receipt has spoken */
	bool judged = route->judged && node->setting.version != OWN_AS_VERSION_NONE;
	bool may = route->there && (judged || node_receipt(node, &route->stored, &route->answer) ==
						      OWN_AS_ACCEPTED);
	unsigned int vrf;

	for (vrf = 0; vrf < VRFS; vrf++)
		if (route->imported[vrf] != (may && vrf_accepts(node, vrf)))
			return false;
	return true;
}

/* the first version that is given, so that the end of the counter is met too */
static uint32_t version_start;

static struct node node_new(const struct own_as_allowance *allowance, bool denies,
			    const struct aspath *sent, const struct own_as_path *stored)
{
	struct node node = {
		.versions = { .last = version_start },
		.setting = { .allowance = *allowance, .version = OWN_AS_VERSION_MADE },
		.denies = denies,
		.route = { .sent = sent, .stored = *stored },
	};

	node_receives(&node);
	return node;
}

/*
 * Two changes, in one transition or in two, with a receipt between them or not,
 * and an import of every VRF for another reason. Then the route comes again: from
 * a neighbor that is up as its answer to the change, from one that was away when
 * it is back.
 */
static bool changes_right(struct node start, const struct own_as_allowance *first,
			  bool first_denies, const struct own_as_allowance *second,
			  bool second_denies, bool one_transition, bool receipt_between,
			  enum session session)
{
	struct node node = start;
	unsigned int vrf;
	bool ok;

	ok = node_right(&node);
	own_as_versions_open(&node.versions);
	node_change(&node, first, first_denies);
	if (receipt_between && session == SESSION_UP)
		node_receives(&node);
	if (!one_transition) {
		node_walk(&node);
		ok = ok && node_right(&node);
		if (session == SESSION_UP && receipt_between) {
			node_receives(&node);
			ok = ok && node_right(&node);
		}
		own_as_versions_open(&node.versions);
	}
	node_change(&node, second, second_denies);
	if (receipt_between && session == SESSION_UP && !one_transition)
		node_receives(&node);
	node_walk(&node);
	ok = ok && node_right(&node);
	for (vrf = 0; vrf < VRFS; vrf++)
		node_import(&node, vrf, false);
	ok = ok && node_right(&node);
	node_receives(&node);
	ok = ok && node_right(&node);
	/* the receipt has the last word */
	return ok && node.route.there == (sent_receipt(&node) == OWN_AS_ACCEPTED);
}

static unsigned long changes_wrong;

/* sent and stored: the same path, or the import policy put another in its place */
static void changes_of(const struct aspath *sent, const struct own_as_path *stored)
{
	/* in one transition, a receipt between, the session */
	static const struct {
		bool one;
		bool receipt;
		enum session session;
	} ways[] = {
		{ false, false, SESSION_UP },	 { false, true, SESSION_UP },
		{ true, false, SESSION_UP },	 { true, true, SESSION_UP },
		{ false, false, SESSION_STALE }, { true, false, SESSION_STALE },
	};
	static const struct {
		struct own_as_allowance allowance;
		bool denies;
	} of[] = {
		{ { OWN_AS_NONE } },
		{ { OWN_AS_COUNT, 1 } },
		{ { OWN_AS_COUNT, 2 } },
		{ { OWN_AS_COUNT, 2 }, true },
		{ { OWN_AS_ORIGIN } },
		{ { OWN_AS_ORIGIN }, true },
		{ { OWN_AS_UNLIMITED, 0, true } },
	};
	size_t before, first, second, way;
	struct node start;

	for (before = 0; before < array_size(of); before++) {
		start = node_new(&of[before].allowance, of[before].denies, sent, stored);
		if (!start.route.there)
			continue;
		for (first = 0; first < array_size(of); first++)
			for (second = 0; second < array_size(of); second++)
				for (way = 0; way < array_size(ways); way++)
					if (!changes_right(start, &of[first].allowance,
							   of[first].denies, &of[second].allowance,
							   of[second].denies, ways[way].one,
							   ways[way].receipt, ways[way].session) &&
					    !changes_wrong++ && fault == FAULT_NONE)
						printf("  first wrong: %zu, then %zu and %zu, way %zu, versions from %u, a path of %u stored as %u\n",
						       before, first, second, way, version_start,
						       aspath_count_hops(sent),
						       aspath_count_hops(stored->aspath));
	}
}

static bool sequence_alone(const struct path *path)
{
	unsigned int i;

	for (i = 0; i < path->count; i++)
		if (path->members[i].type != AS_SEQUENCE || path->members[i].as == AS_LOCAL ||
		    (i && path->members[i].cut))
			return false;
	return true;
}

static bool check_changes(struct path *path)
{
	struct path rewritten;
	const struct own_as_path as_sent = { &path->aspath }, other = { &rewritten.aspath };
	const struct own_as_path prepended = { &rewritten.aspath, true };

	/* a planted fault that was found */
	if (!sequence_alone(path) || (fault != FAULT_NONE && changes_wrong))
		return true;
	changes_of(&path->aspath, &as_sent);
	if (path->count == MEMBERS_DECISION)
		return true;
	by_hand_read(&rewritten, "65000 65300");
	changes_of(&path->aspath, &other);
	by_hand_read(&rewritten, "65300");
	changes_of(&path->aspath, &other);
	/* the local AS toward the neighbor in front of it */
	path_prepend(&rewritten, path, AS_LOCAL);
	router = &with_local_as;
	changes_of(&path->aspath, &prepended);
	router = &plain;
	return true;
}

static bool changes_check(void)
{
	static const uint32_t starts[] = { OWN_AS_VERSION_MADE, OWN_AS_VERSION_MAX - 1,
					   OWN_AS_VERSION_MAX, OWN_AS_VERSION_NONE };
	size_t i;

	changes_wrong = 0;
	for (i = 0; i < array_size(starts); i++) {
		version_start = starts[i];
		paths_all(i ? 3 : MEMBERS_DECISION, check_changes);
	}
	version_start = OWN_AS_VERSION_MADE;
	if (changes_wrong)
		printf("  %lu wrong\n", changes_wrong);
	return !changes_wrong;
}

/*
 * The instance has AS 65000, the VRF AS 65200: from "origin" to 1 the VRF
 * begins to accept the route and receipt to refuse it.
 */
static bool one_change_two_answers(void)
{
	static const struct own_as_allowance origin = { OWN_AS_ORIGIN }, one = { OWN_AS_COUNT, 1 };
	struct path path;
	const struct own_as_path stored = { &path.aspath };
	struct node node;

	by_hand_read(&path, "65300 65000 65200 65000");
	node = node_new(&origin, false, &path.aspath, &stored);
	own_as_versions_open(&node.versions);
	node_change(&node, &one, false);
	node_walk(&node);
	return node.route.there && !node.route.imported[0] && !node.route.imported[1];
}

static bool faults_check(void)
{
	bool ok = true;

	for (fault = FAULT_NONE + 1; fault < FAULTS; fault++) {
		changes_wrong = 0;
		paths_all(3, check_changes);
		if (!changes_wrong) {
			printf("  fault %d is not found\n", fault);
			ok = false;
		}
		if (fault == FAULT_WALK_ASKS_VRF_ONLY && one_change_two_answers()) {
			printf("  the walk that asks the VRFs alone passes\n");
			ok = false;
		}
	}
	fault = FAULT_NONE;
	return ok;
}

/* A version is never given twice, and what has none is not judged. */
static bool versions_check(void)
{
	struct own_as_setting setting = { .version = OWN_AS_VERSION_MADE }, other = setting;
	struct own_as_versions versions = { .last = OWN_AS_VERSION_MAX - 2 };
	uint32_t judged[5];
	bool ok = own_as_judged(&setting, OWN_AS_VERSION_MADE) &&
		  !own_as_judged(&setting, OWN_AS_VERSION_NONE);
	size_t i, j;

	for (i = 0; i < array_size(judged); i++) {
		judged[i] = setting.version;
		own_as_versions_open(&versions);
		own_as_setting_changed(&setting, &versions);
		own_as_setting_changed(&other, &versions);
		/* one transition, one version */
		ok = ok && setting.version == other.version;
		ok = ok && own_as_setting_is_new(&setting, versions.first);
		for (j = 0; j <= i; j++)
			ok = ok && !own_as_judged(&setting, judged[j]);
	}
	ok = ok && setting.version == OWN_AS_VERSION_NONE &&
	     !own_as_judged(&setting, setting.version);

	/* a neighbor that ended or that is not one yet */
	setting.version = OWN_AS_VERSION_NONE;
	return ok && !own_as_judged(&setting, OWN_AS_VERSION_MADE) &&
	       !own_as_judged(&setting, OWN_AS_VERSION_NONE);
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
	end_case("a local AS that receipt put in front", own_prepend_check());
	end_case("the receipt of every path", paths_all(MEMBERS_EMPTY, check_receipt));
	end_case("the AS that receipt puts in front", in_front_check());
	end_case("every stored path under every local-as", marks_check());
	end_case("each wrong word of a path is found", mark_faults_check());
	end_case("no version is given twice", versions_check());
	end_case("one change that receipt and VRF answer differently", one_change_two_answers());
	end_case("every change of the setting of a stored route", changes_check());
	end_case("each planted fault is found", faults_check());
	return failed;
}
