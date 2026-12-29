// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The walk over a route-map, route_map_apply_ext() of lib/routemap.c, against
 * a plain one that goes through the entries in the order of their sequences
 * and asks each of them (walk_plain() below). The prefix index may leave out
 * an entry whose prefix list cannot match, it may change nothing else:
 * - every map of three entries over a small set of matches and of ends of an
 *   entry (deny, permit, on-match next and goto, call), for routes of IPv4,
 *   IPv6, a VPN, EVPN and FlowSpec, with the index and without: the same
 *   verdict, the same deciding sequence, the same sets in the same order,
 *   each entry asked at most once and in order, and an entry that was not
 *   asked is one whose prefix lists do not match;
 * - a match that ignores the routes of other kinds, and one that is false
 *   for them;
 * - every sequence of three changes of the map and of its lists, with a walk
 *   behind each of them and with one at the end;
 * - a map that calls itself ends at the same depth for every route;
 * - the index after each of 20000 changes of a map and its lists against one
 *   that is built from them as they are.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "memory.h"
#include "plist.h"
#include "plist_int.h"
#include "printfrr.h"
#include "qobj.h"
#include "routemap.h"
#include "routemap_walk.h"

#include "tests/helpers/c/prng.h"

static int failed;

static void check(const char *what, bool ok)
{
	printf("%s: %s\n", what, ok ? "OK" : "failed!");
	if (!ok)
		failed++;
}

/* The routes. inner: the prefix a prefix list compares. */
struct walk_route {
	const char *name;
	/* the kind, and what the lib sees of it */
	enum route_kind { K_IPV4, K_IPV6, K_VPN, K_EVPN, K_FLOWSPEC, K_MAX } kind;
	uint8_t family;
	const char *inner;
	/* a match "test-labelled" speaks about this route */
	bool labelled;

	struct prefix prefix;
	struct prefix compared;
};

static struct walk_route routes[] = {
	{ "10.1.1.0/24", K_IPV4, AF_INET, "10.1.1.0/24" },
	{ "10.2.0.0/16", K_IPV4, AF_INET, "10.2.0.0/16" },
	{ "2001:db8:1::/48", K_IPV6, AF_INET6, "2001:db8:1::/48" },
	{ "VPN 10.1.1.0/24", K_VPN, AF_INET, "10.1.1.0/24" },
	{ "EVPN type 5 10.1.1.0/24", K_EVPN, AF_EVPN, "10.1.1.0/24", true },
	{ "EVPN type 3", K_EVPN, AF_EVPN, NULL },
	{ "FlowSpec to 2001:db8:1::/48", K_FLOWSPEC, AF_FLOWSPEC, "2001:db8:1::/48" },
};

static const char *const kind_names[K_MAX] = { "IPv4", "IPv6", "VPN", "EVPN", "FlowSpec" };

/* What a walk did, in the order it did it: "3" entry 3 asked, "s3" its set run. */
struct walk_object {
	const struct walk_route *route;
	char asked[64];
	char sets[256];
};

/* Does "test-labelled" ignore the routes it says nothing about, or is it false for them? */
static bool labelled_ignores;

static void trace(char *buf, size_t len, char c)
{
	size_t used = strlen(buf);

	if (used + 1 < len) {
		buf[used] = c;
		buf[used + 1] = '\0';
	}
}

/*
 * The matches. The argument of the first match of an entry starts with the
 * letter of the entry, which notes that the entry was asked. A second match
 * has '-' there. A list has the argument as its name, letter and all.
 */
static void note_asked(const char *arg, struct walk_object *object)
{
	if (*arg != '-')
		trace(object->asked, sizeof(object->asked), *arg);
}

static enum route_map_cmd_result_t match_prefix_list(afi_t afi, const char *arg, void *obj)
{
	struct walk_object *object = obj;
	const struct prefix *p = &object->route->compared;
	struct prefix_list *plist = prefix_list_lookup(afi, arg);

	note_asked(arg, object);
	if (!object->route->inner || family2afi(p->family) != afi || !plist || !plist->count)
		return RMAP_NOMATCH;
	return prefix_list_apply(plist, p) == PREFIX_DENY ? RMAP_NOMATCH : RMAP_MATCH;
}

static enum route_map_cmd_result_t match_ipv4_list(void *rule, const struct prefix *p, void *object)
{
	return match_prefix_list(AFI_IP, rule, object);
}

static enum route_map_cmd_result_t match_ipv6_list(void *rule, const struct prefix *p, void *object)
{
	return match_prefix_list(AFI_IP6, rule, object);
}

/* true for the routes with a label, for the others as labelled_ignores says */
static enum route_map_cmd_result_t match_labelled(void *rule, const struct prefix *p, void *obj)
{
	struct walk_object *object = obj;

	note_asked(rule, object);
	if (object->route->labelled)
		return RMAP_MATCH;
	return labelled_ignores ? RMAP_NOOP : RMAP_NOMATCH;
}

/* an answer that is none of a match */
static enum route_map_cmd_result_t match_okay(void *rule, const struct prefix *p, void *obj)
{
	note_asked(rule, obj);
	return RMAP_OKAY;
}

static enum route_map_cmd_result_t match_false(void *rule, const struct prefix *p, void *obj)
{
	note_asked(rule, obj);
	return RMAP_NOMATCH;
}

static enum route_map_cmd_result_t set_trace(void *rule, const struct prefix *p, void *obj)
{
	struct walk_object *object = obj;

	trace(object->sets, sizeof(object->sets), *(const char *)rule);
	return RMAP_OKAY;
}

static void *compile_str(const char *arg)
{
	return XSTRDUP(MTYPE_ROUTE_MAP_COMPILED, arg);
}

static void free_str(void *rule)
{
	XFREE(MTYPE_ROUTE_MAP_COMPILED, rule);
}

#define V4_LIST "ip address prefix-list"
#define V6_LIST "ipv6 address prefix-list"

static const struct route_map_rule_cmd ipv4_list_cmd = { V4_LIST, match_ipv4_list, compile_str,
							 free_str };
static const struct route_map_rule_cmd ipv6_list_cmd = { V6_LIST, match_ipv6_list, compile_str,
							 free_str };
static const struct route_map_rule_cmd labelled_cmd = { "test-labelled", match_labelled,
							compile_str, free_str };
static const struct route_map_rule_cmd okay_cmd = { "test-okay", match_okay, compile_str,
						    free_str };
static const struct route_map_rule_cmd false_cmd = { "test-false", match_false, compile_str,
						     free_str };
static const struct route_map_rule_cmd set_cmd = { "test-set", set_trace, compile_str, free_str };

/* The verdict of a walk and where it was decided, 65536 for nowhere. */
struct walk_result {
	bool permit;
	int decider;
	struct walk_object object;
};

/* One entry: true, false or ignored. Only MATCH is true. */
static enum route_map_cmd_result_t entry_plain(const struct route_map_index *entry,
					       const struct prefix *p, struct walk_object *object)
{
	enum route_map_cmd_result_t ret = entry->match_list.head ? RMAP_NOOP : RMAP_MATCH;
	const struct route_map_rule *rule;

	for (rule = entry->match_list.head; rule; rule = rule->next) {
		switch (rule->cmd->func_apply(rule->value, p, object)) {
		case RMAP_MATCH:
			ret = RMAP_MATCH;
			break;
		case RMAP_NOOP:
			break;
		case RMAP_NOMATCH:
		case RMAP_OKAY:
		case RMAP_ERROR:
			return RMAP_NOMATCH;
		}
	}
	return ret;
}

/*
 * The plain walk. A route that no entry takes is denied. The one exception:
 * a route that has no IP prefix, and that every entry ignores, passes.
 */
static bool walk_plain(const struct route_map *map, const struct prefix *p,
		       struct walk_object *object, int *decider, unsigned int depth)
{
	const struct route_map_index *entry = map->head, *last = NULL;
	bool permit = p->family != AF_INET && p->family != AF_INET6;
	const struct route_map_rule *set;
	const struct route_map *called;

	*decider = 65536;
	if (depth > RMAP_RECURSION_LIMIT || !entry)
		return false;

	while (entry) {
		enum route_map_cmd_result_t ret = entry_plain(entry, p, object);
		int unused, from;

		last = entry;
		if (ret != RMAP_MATCH) {
			if (ret == RMAP_NOMATCH)
				permit = false;
			entry = entry->next;
			continue;
		}
		if (entry->type == RMAP_DENY)
			return false;

		permit = true;
		for (set = entry->set_list.head; set; set = set->next)
			(void)set->cmd->func_apply(set->value, p, object);
		called = entry->nextrm ? route_map_lookup_by_name(entry->nextrm) : NULL;
		if (called && !walk_plain(called, p, object, &unused, depth + 1))
			return false;

		if (entry->exitpolicy == RMAP_EXIT) {
			*decider = entry->pref;
			return true;
		}
		from = entry->exitpolicy == RMAP_GOTO ? entry->nextpref : 0;
		for (entry = entry->next; entry && entry->pref < from; entry = entry->next)
			last = entry;
		if (!entry && from) {
			/* no entry to go to: the walk ends on the last one */
			*decider = last->pref;
			return true;
		}
	}
	return permit;
}

static void walk_reference(const struct route_map *map, const struct walk_route *route,
			   struct walk_result *res)
{
	memset(res, 0, sizeof(*res));
	res->object.route = route;
	res->permit = walk_plain(map, &route->prefix, &res->object, &res->decider, 0);
	if (!res->permit)
		res->decider = 65536;
}

static void walk_lib(struct route_map *map, const struct walk_route *route, struct walk_result *res)
{
	memset(res, 0, sizeof(*res));
	res->object.route = route;
	res->permit = route_map_apply_ext(map, &route->prefix, &res->object, &res->object,
					  &res->decider) == RMAP_PERMITMATCH;
}

/* Of the entries the plain walk asked, may the index leave out the one of letter c? */
static bool may_leave_out(const struct route_map *map, const struct walk_route *route, char c)
{
	struct walk_object object = { .route = route };
	const struct route_map_index *entry;
	const struct route_map_rule *rule;

	if (route->family != AF_INET && route->family != AF_INET6)
		return false;
	for (entry = map->head; entry; entry = entry->next) {
		bool noted = false, no_match = false;

		for (rule = entry->match_list.head; rule; rule = rule->next) {
			noted |= *(const char *)rule->value == c;
			if ((strmatch(rule->cmd->str, V4_LIST) ||
			     strmatch(rule->cmd->str, V6_LIST)) &&
			    rule->cmd->func_apply(rule->value, &route->prefix, &object) ==
				    RMAP_NOMATCH)
				no_match = true;
		}
		if (noted)
			return no_match;
	}
	return false;
}

/* The ways a walk of the library can differ from the plain one. */
enum { D_VERDICT, D_DECIDER, D_SETS, D_ASKED, D_MAX };
static const char *const difference_names[D_MAX] = {
	"the verdict",
	"the deciding sequence",
	"the sets that ran",
	"each entry asked once, in order, left out only where its list does not match",
};

static unsigned int walk_differences(const struct route_map *map, const struct walk_route *route,
				     const struct walk_result *want, const struct walk_result *got)
{
	const char *w, *g = got->object.asked;
	unsigned int diff = 0;

	if (want->permit != got->permit)
		SET_FLAG(diff, 1U << D_VERDICT);
	if (want->decider != got->decider)
		SET_FLAG(diff, 1U << D_DECIDER);
	if (!strmatch(want->object.sets, got->object.sets))
		SET_FLAG(diff, 1U << D_SETS);
	for (w = want->object.asked; *w; w++) {
		if (*g == *w)
			g++;
		else if (map->optimization_disabled || !may_leave_out(map, route, *w))
			SET_FLAG(diff, 1U << D_ASKED);
	}
	if (*g)
		SET_FLAG(diff, 1U << D_ASKED);
	return diff;
}

static void print_map(const struct route_map *map)
{
	const struct route_map_index *entry;
	const struct route_map_rule *rule;

	for (entry = map->head; entry; entry = entry->next) {
		printf("     %s %d {", entry->type == RMAP_PERMIT ? "permit" : "deny", entry->pref);
		for (rule = entry->match_list.head; rule; rule = rule->next)
			printf(" %s %s;", rule->cmd->str, rule->rule_str);
		printf(" }%s%s", entry->nextrm ? " call " : "", entry->nextrm ? entry->nextrm : "");
		if (entry->exitpolicy == RMAP_NEXT)
			printf(" on-match next");
		else if (entry->exitpolicy == RMAP_GOTO)
			printf(" on-match goto %d", entry->nextpref);
		printf("\n");
	}
}

/* Differences counted by the kind of the route, by the index and by their way. */
struct tally {
	unsigned int count[K_MAX][2][D_MAX];
	unsigned int walks;
};

static void walk_compare(struct route_map *map, struct tally *tally)
{
	struct walk_result want, got;
	unsigned int r, off, d, diff;

	for (r = 0; r < array_size(routes); r++) {
		walk_reference(map, &routes[r], &want);
		for (off = 0; off < 2; off++) {
			map->optimization_disabled = off;
			walk_lib(map, &routes[r], &got);
			tally->walks++;
			diff = walk_differences(map, &routes[r], &want, &got);
			for (d = 0; diff && d < D_MAX; d++) {
				if (!CHECK_FLAG(diff, 1U << d) ||
				    tally->count[routes[r].kind][off][d]++)
					continue;
				/* the first of its sort in full */
				printf("   %s, index %s, %s:\n", routes[r].name,
				       off ? "off" : "on", difference_names[d]);
				print_map(map);
				printf("     want %s by %d, asked \"%s\", sets \"%s\"\n",
				       want.permit ? "permit" : "deny", want.decider,
				       want.object.asked, want.object.sets);
				printf("     got  %s by %d, asked \"%s\", sets \"%s\"\n",
				       got.permit ? "permit" : "deny", got.decider,
				       got.object.asked, got.object.sets);
			}
		}
		map->optimization_disabled = false;
	}
}

static void tally_check(const struct tally *tally, const char *what)
{
	unsigned int kind, off, d;
	char name[256];

	for (kind = 0; kind < K_MAX; kind++)
		for (off = 0; off < 2; off++)
			for (d = 0; d < D_MAX; d++) {
				snprintfrr(name, sizeof(name), "%s, %s, index %s: %s", what,
					   kind_names[kind], off ? "off" : "on",
					   difference_names[d]);
				if (tally->count[kind][off][d])
					printf("   %u walks differ\n", tally->count[kind][off][d]);
				check(name, !tally->count[kind][off][d]);
			}
}

static const char letters[] = "abc-";

static struct prefix_list_entry *list_add(afi_t afi, const char *name, int64_t seq,
					  const char *text, int ge, int le)
{
	struct prefix_list *plist = prefix_list_get(afi, 0, name);
	struct prefix_list_entry *ple = prefix_list_entry_new();

	ple->seq = seq;
	ple->type = PREFIX_PERMIT;
	ple->ge = ge;
	ple->le = le;
	assert(str2prefix(text, &ple->prefix));
	policy_object_edit(&plist->obj, prefix_list_entry_find(plist, NULL, seq), ple);
	return ple;
}

static void match_add(struct route_map_index *entry, const char *cmd, char letter, const char *arg)
{
	bool list = strmatch(cmd, V4_LIST) || strmatch(cmd, V6_LIST);
	char text[32];

	snprintfrr(text, sizeof(text), "%c%s", letter, arg);
	assert(route_map_add_match(entry, cmd, text,
				   list ? RMAP_EVENT_PLIST_ADDED : RMAP_EVENT_MATCH_ADDED) ==
	       RMAP_COMPILE_SUCCESS);
}

static void match_del(struct route_map_index *entry, const char *cmd)
{
	const char *arg = route_map_get_match_arg(entry, cmd);
	char copy[32];

	/* with a copy of its argument, as generic_match_delete() does */
	if (!arg)
		return;
	snprintfrr(copy, sizeof(copy), "%s", arg);
	(void)route_map_delete_match(entry, cmd, copy, RMAP_EVENT_PLIST_DELETED);
}

/* What an entry matches: up to two matches. */
static const struct {
	struct {
		const char *cmd, *arg;
	} match[2];
} conditions[] = {
	{},
	{ { { V4_LIST, "wide" } } },
	{ { { V4_LIST, "nested" } } },
	{ { { V4_LIST, "missing" } } },
	{ { { V4_LIST, "empty" } } },
	{ { { V6_LIST, "six" } } },
	{ { { V4_LIST, "wide" }, { V6_LIST, "six" } } },
	{ { { V4_LIST, "nested" }, { "test-false", "" } } },
	{ { { "test-labelled", "" } } },
	{ { { V4_LIST, "wide" }, { "test-labelled", "" } } },
	{ { { "test-okay", "" }, { V4_LIST, "wide" } } },
};

/* What an entry does when it matches. */
static const struct {
	enum route_map_type type;
	route_map_end_t exit;
	int go;
	const char *call;
} ends[] = {
	{ RMAP_DENY, RMAP_EXIT },
	{ RMAP_PERMIT, RMAP_EXIT },
	{ RMAP_PERMIT, RMAP_NEXT },
	{ RMAP_PERMIT, RMAP_GOTO, 30 },
	{ RMAP_PERMIT, RMAP_NEXT, 0, "ACCEPTS" },
	{ RMAP_PERMIT, RMAP_EXIT, 0, "DENIES" },
};

static void condition_put(struct route_map_index *entry, char letter, unsigned int c)
{
	unsigned int m;

	while (entry->match_list.head)
		match_del(entry, entry->match_list.head->cmd->str);
	for (m = 0; m < 2 && conditions[c].match[m].cmd; m++)
		match_add(entry, conditions[c].match[m].cmd, m ? '-' : letter,
			  conditions[c].match[m].arg);
}

static void end_put(struct route_map_index *entry, unsigned int e)
{
	entry->type = ends[e].type;
	entry->exitpolicy = ends[e].exit;
	entry->nextpref = ends[e].go;
	XFREE(MTYPE_ROUTE_MAP_NAME, entry->nextrm);
	if (ends[e].call)
		entry->nextrm = XSTRDUP(MTYPE_ROUTE_MAP_NAME, ends[e].call);
}

static void lists_make(void)
{
	char name[32];
	unsigned int i;

	for (i = 0; i < strlen(letters); i++) {
		snprintfrr(name, sizeof(name), "%cwide", letters[i]);
		list_add(AFI_IP, name, 5, "10.0.0.0/8", 0, 32);
		snprintfrr(name, sizeof(name), "%cnested", letters[i]);
		list_add(AFI_IP, name, 5, "10.1.0.0/16", 0, 24);
		list_add(AFI_IP, name, 10, "10.0.0.0/8", 0, 24);
		list_add(AFI_IP, name, 15, "0.0.0.0/0", 8, 15);
		snprintfrr(name, sizeof(name), "%cempty", letters[i]);
		prefix_list_get(AFI_IP, 0, name);
		snprintfrr(name, sizeof(name), "%csix", letters[i]);
		list_add(AFI_IP6, name, 5, "2001:db8::/32", 0, 64);
	}
}

static void every_map(void)
{
	static struct tally tally;
	struct route_map *map = route_map_get("THREE");
	struct route_map_index *entry[3], *sub;
	unsigned int c0, c1, c2, e, i, n = array_size(ends);
	char set[2] = {};

	for (i = 0; i < 3; i++) {
		entry[i] = route_map_index_get(map, RMAP_PERMIT, 10 * (i + 1));
		set[0] = '1' + i;
		assert(route_map_add_set(entry[i], "test-set", set) == RMAP_COMPILE_SUCCESS);
	}
	sub = route_map_index_get(route_map_get("ACCEPTS"), RMAP_PERMIT, 10);
	assert(route_map_add_set(sub, "test-set", "A") == RMAP_COMPILE_SUCCESS);
	route_map_index_get(route_map_get("DENIES"), RMAP_DENY, 10);

	for (c0 = 0; c0 < array_size(conditions); c0++) {
		condition_put(entry[0], letters[0], c0);
		for (c1 = 0; c1 < array_size(conditions); c1++) {
			condition_put(entry[1], letters[1], c1);
			for (c2 = 0; c2 < array_size(conditions); c2++) {
				condition_put(entry[2], letters[2], c2);
				for (e = 0; e < n * n * n; e++) {
					end_put(entry[0], e % n);
					end_put(entry[1], e / n % n);
					end_put(entry[2], e / n / n);
					walk_compare(map, &tally);
				}
			}
		}
	}
	printf("   %u walks\n", tally.walks);
	tally_check(&tally, labelled_ignores ? "every map, a match that ignores other routes"
					     : "every map, a match that is false for other routes");
	memset(&tally, 0, sizeof(tally));
	for (i = 0; i < 3; i++)
		end_put(entry[i], 0);
	route_map_delete(map);
	route_map_delete(route_map_get("ACCEPTS"));
	route_map_delete(route_map_get("DENIES"));
}

/*
 * The changes of a map and its lists. It starts as
 * 10 permit { aL }, 20 deny { bM }, 30 permit { }, with aL = 10.0.0.0/8 le 32
 * and bM without entries. A change that finds nothing to change does nothing.
 */
enum change {
	C_NONE,
	C_L_NARROW,
	C_L_DROP_WIDE,
	C_L_DROP_NARROW,
	C_L_MOVE_WIDE,
	C_L_GONE,
	C_M_ADD,
	C_M_DROP,
	C_10_IPV6,
	C_10_NO_IPV6,
	C_10_NO_IPV4,
	C_10_OTHER_LIST,
	C_10_GONE,
	C_15_NEW,
	C_20_PERMIT,
	C_MAX,
};

static struct route_map_index *entry_of(struct route_map *map, int seq)
{
	struct route_map_index *entry;

	for (entry = map->head; entry; entry = entry->next)
		if (entry->pref == seq)
			return entry;
	return NULL;
}

static struct prefix_list_entry *list_entry_of(const char *name, int64_t seq)
{
	struct prefix_list *plist = prefix_list_lookup(AFI_IP, name);
	struct prefix_list_entry *ple;

	for (ple = plist ? plist->head : NULL; ple; ple = ple->next)
		if (ple->seq == seq)
			return ple;
	return NULL;
}

static void list_entry_drop(const char *name, int64_t seq)
{
	struct prefix_list_entry *ple = list_entry_of(name, seq);

	if (ple)
		policy_object_edit(&prefix_list_lookup(AFI_IP, name)->obj, ple, NULL);
}

static void change_do(struct route_map *map, enum change change)
{
	struct route_map_index *ten = entry_of(map, 10), *entry;
	struct prefix_list_entry *ple;

	switch (change) {
	case C_NONE:
	case C_MAX:
		break;
	case C_L_NARROW:
		if (!list_entry_of("aL", 20))
			list_add(AFI_IP, "aL", 20, "10.1.0.0/16", 0, 24);
		break;
	case C_L_DROP_WIDE:
		list_entry_drop("aL", 5);
		break;
	case C_L_DROP_NARROW:
		list_entry_drop("aL", 20);
		break;
	case C_L_MOVE_WIDE:
		ple = list_entry_of("aL", 5);
		if (ple)
			list_add(AFI_IP, "aL", 5, "10.2.0.0/16", ple->ge, ple->le);
		break;
	case C_L_GONE:
		if (prefix_list_lookup(AFI_IP, "aL"))
			prefix_list_delete(prefix_list_lookup(AFI_IP, "aL"));
		break;
	case C_M_ADD:
		if (!list_entry_of("bM", 5))
			list_add(AFI_IP, "bM", 5, "10.2.0.0/16", 0, 0);
		break;
	case C_M_DROP:
		list_entry_drop("bM", 5);
		break;
	case C_10_IPV6:
		if (ten)
			match_add(ten, V6_LIST, '-', "six");
		break;
	case C_10_NO_IPV6:
		if (ten)
			match_del(ten, V6_LIST);
		break;
	case C_10_NO_IPV4:
		if (ten)
			match_del(ten, V4_LIST);
		break;
	case C_10_OTHER_LIST:
		if (ten)
			match_add(ten, V4_LIST, 'a', "nested");
		break;
	case C_10_GONE:
		if (ten)
			route_map_index_delete(ten, 1);
		break;
	case C_15_NEW:
		entry = route_map_index_get(map, RMAP_DENY, 15);
		match_add(entry, V4_LIST, 'c', "nested");
		break;
	case C_20_PERMIT:
		/* another type makes another entry */
		entry = route_map_index_get(map, RMAP_PERMIT, 20);
		match_add(entry, V4_LIST, 'b', "M");
		break;
	}
}

static struct route_map *changes_start(void)
{
	struct route_map *map = route_map_get("CHANGES");

	list_add(AFI_IP, "aL", 5, "10.0.0.0/8", 0, 32);
	prefix_list_get(AFI_IP, 0, "bM");
	match_add(route_map_index_get(map, RMAP_PERMIT, 10), V4_LIST, 'a', "L");
	match_add(route_map_index_get(map, RMAP_DENY, 20), V4_LIST, 'b', "M");
	route_map_index_get(map, RMAP_PERMIT, 30);
	return map;
}

static void every_change(void)
{
	static struct tally tally;
	unsigned int first, second, third, each;
	struct route_map *map;

	for (each = 0; each < 2; each++)
		for (first = 0; first < C_MAX; first++)
			for (second = 0; second < C_MAX; second++)
				for (third = 0; third < C_MAX; third++) {
					map = changes_start();
					if (each)
						walk_compare(map, &tally);
					change_do(map, first);
					if (each)
						walk_compare(map, &tally);
					change_do(map, second);
					if (each)
						walk_compare(map, &tally);
					change_do(map, third);
					walk_compare(map, &tally);
					route_map_delete(map);
					if (prefix_list_lookup(AFI_IP, "aL"))
						prefix_list_delete(
							prefix_list_lookup(AFI_IP, "aL"));
					prefix_list_delete(prefix_list_lookup(AFI_IP, "bM"));
				}
	printf("   %u walks\n", tally.walks);
	tally_check(&tally, "every three changes");
}

/* A map that calls itself is left at the limit, at the same depth each time. */
/* An index as rmap_index_iterate() tells it: each prefix with the sequences of its entries. */
struct index_text {
	unsigned int rows;
	struct {
		struct prefix prefix;
		unsigned int count;
		int seq[16];
	} row[32];
};

static void index_text_add(const struct prefix *prefix, struct route_map_index *const *entry,
			   unsigned int count, void *arg)
{
	struct index_text *text = arg;
	unsigned int i;

	assert(text->rows < array_size(text->row) && count <= array_size(text->row[0].seq));
	if (prefix)
		prefix_copy(&text->row[text->rows].prefix, prefix);
	text->row[text->rows].count = count;
	for (i = 0; i < count; i++)
		text->row[text->rows].seq[i] = entry[i]->pref;
	text->rows++;
}

static bool index_same(struct route_map *map, struct route_map *twin, afi_t afi)
{
	struct index_text got = {}, want = {};

	rmap_index_iterate(map, afi, index_text_add, &got);
	rmap_index_iterate(twin, afi, index_text_add, &want);
	return !memcmp(&got, &want, sizeof(got));
}

/* The entries name three lists of each family, one twice, one entry a list of each family. */
static struct route_map *index_map(const char *name)
{
	static const struct {
		int seq;
		const char *cmd[2], *list[2];
	} entries[] = {
		{ 10, { V4_LIST }, { "RA" } },
		{ 20, { V6_LIST }, { "RA" } },
		{ 30, {}, {} },
		{ 40, { V4_LIST }, { "RB" } },
		{ 50, { V4_LIST, V6_LIST }, { "RB", "RB" } },
		{ 60, { V4_LIST }, { "RA" } },
		{ 70, { V6_LIST }, { "RC" } },
		{ 80, { V4_LIST }, { "RC" } },
	};
	struct route_map *map = route_map_get(name);
	struct route_map_index *entry;
	unsigned int i, m;

	for (i = 0; i < array_size(entries); i++) {
		entry = route_map_index_get(map, RMAP_PERMIT, entries[i].seq);
		for (m = 0; m < 2 && entries[i].cmd[m]; m++)
			assert(route_map_add_match(entry, entries[i].cmd[m], entries[i].list[m],
						   RMAP_EVENT_PLIST_ADDED) == RMAP_COMPILE_SUCCESS);
	}
	return map;
}

static const char *const index_lists[] = { "RA", "RB", "RC" };
static const char *const index_prefixes[][8] = {
	{ "0.0.0.0/0", "10.0.0.0/8", "10.1.0.0/16", "10.1.1.0/24", "10.1.1.128/25", "10.1.1.1/32",
	  "10.2.0.0/15", "192.0.2.0/24" },
	{ "::/0", "2001:db8::/32", "2001:db8:1::/48", "2001:db8:1::/64", "2001:db8:1::1/128",
	  "2001:db8:2::/47", "2001::/16", "fe80::/10" },
};

/* One change of one list. The lists hold a prefix more than once, with different ranges. */
static void index_change(struct prng *prng)
{
	afi_t afi = prng_rand(prng) % 2 ? AFI_IP : AFI_IP6;
	const char *name = index_lists[prng_rand(prng) % array_size(index_lists)];
	const char *prefix = index_prefixes[afi == AFI_IP ? 0 : 1][prng_rand(prng) % 8];
	struct prefix_list *plist = prefix_list_lookup(afi, name);
	struct prefix_list_entry *ple = plist ? plist->head : NULL;
	unsigned int what = prng_rand(prng) % 100, at;

	if (what < 2 && plist) {
		prefix_list_delete(plist);
		return;
	}
	if (!ple || (what < 50 && plist->count < 16)) {
		list_add(afi, name, 1 + prng_rand(prng) % 1000, prefix, 0, 0);
		return;
	}
	for (at = prng_rand(prng) % plist->count; at; at--)
		ple = ple->next;
	if (what < 60)
		list_add(afi, name, ple->seq, prefix, ple->ge, ple->le);
	else
		policy_object_edit(&plist->obj, ple, NULL);
}

/* One change of the map, the same one in both: an entry or a list that an entry names. */
static void index_map_change(struct prng *prng, struct route_map *const maps[2])
{
	int seq = 5 * (1 + prng_rand(prng) % 16);
	const char *cmd = prng_rand(prng) % 2 ? V4_LIST : V6_LIST;
	const char *list = index_lists[prng_rand(prng) % array_size(index_lists)];
	unsigned int what = prng_rand(prng) % 3, i;
	struct route_map_index *entry;

	for (i = 0; i < 2; i++) {
		entry = entry_of(maps[i], seq);
		if (!entry)
			(void)route_map_index_get(maps[i], RMAP_PERMIT, seq);
		else if (what == 0)
			route_map_index_delete(entry, 0);
		else if (what == 1)
			assert(route_map_add_match(entry, cmd, list, RMAP_EVENT_PLIST_ADDED) ==
			       RMAP_COMPILE_SUCCESS);
		else
			match_del(entry, cmd);
	}
}

/*
 * The index after each of many changes of a map and its lists is the one
 * that is built from them as they are: that of twin, the same map, which is
 * built anew at each step. A single change is corrected in the index, which
 * is what the pointer says. More changes than a walk sees one by one drop
 * it.
 */
static void index_corrected_case(void)
{
	struct route_map *map = index_map("CORRECTED"), *twin = index_map("TWIN");
	struct route_map *const maps[2] = { map, twin };
	struct prng *prng = prng_new(20261226);
	bool same = true, kept = true, dropped = false, corrected = false;
	unsigned int step, burst, many;

	(void)index_same(map, twin, AFI_IP);
	(void)index_same(map, twin, AFI_IP6);
	for (step = 0; step < 20000 && same; step++) {
		/* most steps are one change, some a commit of many */
		many = step % 100 ? 1 : 50 << (step / 100 % 7);
		for (burst = many; burst; burst--)
			if (prng_rand(prng) % 4)
				index_change(prng);
			else
				index_map_change(prng, maps);
		if (many == 1)
			kept = kept && map->prefix_index[0] && map->prefix_index[1];
		else if (map->prefix_index[0])
			corrected = true;
		else
			dropped = true;
		rmap_index_free(twin);
		same = index_same(map, twin, AFI_IP) && index_same(map, twin, AFI_IP6);
	}
	if (!same)
		printf("   step %u\n", step);
	check("the index after a change is the one that is built from the map and its lists", same);
	check("one change of a list or of the map does not build the index again", kept);
	check("many changes between two walks correct the index or drop it, both were seen",
	      corrected && dropped);
	prng_free(prng);
	route_map_delete(map);
	route_map_delete(twin);
}

static void index_count_one(const struct prefix *prefix, struct route_map_index *const *entry,
			    unsigned int count, void *arg)
{
	*(unsigned int *)arg += prefix ? count : 0;
}

static unsigned int index_count(struct route_map *map)
{
	unsigned int count = 0;

	rmap_index_iterate(map, AFI_IP, index_count_one, &count);
	return count;
}

/* The walk that the index is for: the index of both maps has count prefixes then. */
static bool index_counts(struct route_map *map, struct route_map *twin, unsigned int count)
{
	struct walk_result got;

	rmap_index_free(twin);
	walk_lib(map, &routes[0], &got);
	walk_lib(twin, &routes[0], &got);
	return index_count(map) == count && index_count(twin) == count;
}

static void index_prefixes_come(unsigned int from, unsigned int to)
{
	char prefix[PREFIX_STRLEN];
	unsigned int i;

	for (i = from; i < to; i++) {
		snprintfrr(prefix, sizeof(prefix), "10.%u.%u.0/24", i / 256, i % 256);
		(void)list_add(AFI_IP, "LONG", i + 1, prefix, 0, 0);
	}
}

static void index_prefixes_go(unsigned int count)
{
	struct prefix_list *plist = prefix_list_lookup(AFI_IP, "LONG");

	for (; count; count--)
		policy_object_edit(&plist->obj, plist->tail, NULL);
}

/*
 * The bound goes by the work: no number of changes makes a long list cost a
 * build that is more work than the changes.
 */
static void index_bound_case(void)
{
	struct route_map *map = route_map_get("LONG1"), *twin = route_map_get("LONG2");
	bool same = true, whole, corrected = true, most;
	unsigned int count = 0, i;
	static const unsigned int more[] = { 65, 200, 1000, 5000 };

	assert(route_map_add_match(route_map_index_get(map, RMAP_PERMIT, 10), V4_LIST, "LONG",
				   RMAP_EVENT_PLIST_ADDED) == RMAP_COMPILE_SUCCESS);
	assert(route_map_add_match(route_map_index_get(twin, RMAP_PERMIT, 10), V4_LIST, "LONG",
				   RMAP_EVENT_PLIST_ADDED) == RMAP_COMPILE_SUCCESS);
	same = index_counts(map, twin, 0);

	index_prefixes_come(0, 10000);
	count = 10000;
	whole = !map->prefix_index[0];
	same = same && index_counts(map, twin, count);
	for (i = 0; i < array_size(more); i++) {
		index_prefixes_come(count, count + more[i]);
		count += more[i];
		corrected = corrected && map->prefix_index[0];
		same = same && index_counts(map, twin, count);
	}
	for (i = 0; i < array_size(more); i++) {
		index_prefixes_go(more[i]);
		count -= more[i];
		corrected = corrected && map->prefix_index[0];
		same = same && index_counts(map, twin, count);
	}
	index_prefixes_go(8000);
	count -= 8000;
	most = !map->prefix_index[0];
	same = same && index_counts(map, twin, count);

	check("a list that arrives whole drops the index for one build", whole);
	check("65, 200, 1000 and 5000 prefixes of a list of 10000 correct the index", corrected);
	check("most prefixes of a list that go drop the index", most);
	check("the index has every prefix of the list on both sides of the bound", same);
	route_map_delete(map);
	route_map_delete(twin);
}

static void depth_case(void)
{
	struct route_map *map = route_map_get("SELF");
	struct route_map_index *entry = route_map_index_get(map, RMAP_PERMIT, 10);
	size_t depth[4];
	unsigned int i;
	bool ok = true;

	assert(route_map_add_set(entry, "test-set", "x") == RMAP_COMPILE_SUCCESS);
	entry->nextrm = XSTRDUP(MTYPE_ROUTE_MAP_NAME, "SELF");
	for (i = 0; i < array_size(depth); i++) {
		struct walk_result got;

		walk_lib(map, &routes[0], &got);
		depth[i] = strlen(got.object.sets);
		if (got.permit || depth[i] != RMAP_RECURSION_LIMIT + 1) {
			printf("   route %u: %s, %zu maps deep\n", i,
			       got.permit ? "permit" : "deny", depth[i]);
			ok = false;
		}
	}
	check("a map that calls itself ends at the same depth for every route", ok);
	route_map_delete(map);
}

/* An entry counts as invoked when it is asked, whether the index led there or not. */
static void counter_case(void)
{
	struct route_map *map = route_map_get("COUNT");
	struct route_map_index *first = route_map_index_get(map, RMAP_PERMIT, 10);
	struct route_map_index *left_out = route_map_index_get(map, RMAP_PERMIT, 20);
	struct route_map_index *taken = route_map_index_get(map, RMAP_PERMIT, 30);
	struct route_map_index *behind = route_map_index_get(map, RMAP_PERMIT, 40);
	struct walk_result got;

	match_add(first, "test-false", 'a', "");
	match_add(left_out, V6_LIST, 'b', "six");
	walk_lib(map, &routes[0], &got);
	check("an entry that was asked and does not match is counted", first->applied == 1);
	check("an entry that the index left out is not counted", left_out->applied == 0);
	check("the entry that decides is counted once", taken->applied == 1);
	check("an entry behind it is not counted", behind->applied == 0);
	route_map_delete(map);
}

int main(int argc, char **argv)
{
	unsigned int i;

	/* what was printed stays when a sanitizer ends the program */
	setvbuf(stdout, NULL, _IOLBF, 0);
	qobj_init();
	cmd_init(0);
	prefix_list_init();
	route_map_init();
	route_map_install_match(&ipv4_list_cmd);
	route_map_install_match(&ipv6_list_cmd);
	route_map_install_match(&labelled_cmd);
	route_map_install_match(&okay_cmd);
	route_map_install_match(&false_cmd);
	route_map_install_set(&set_cmd);

	for (i = 0; i < array_size(routes); i++) {
		if (routes[i].inner)
			assert(str2prefix(routes[i].inner, &routes[i].compared));
		if (routes[i].family == AF_INET || routes[i].family == AF_INET6)
			routes[i].prefix = routes[i].compared;
		routes[i].prefix.family = routes[i].family;
	}
	lists_make();

	depth_case();
	counter_case();
	index_corrected_case();
	index_bound_case();
	labelled_ignores = false;
	every_map();
	labelled_ignores = true;
	every_map();
	every_change();

	route_map_finish();
	prefix_list_reset();
	return failed ? 1 : 0;
}
