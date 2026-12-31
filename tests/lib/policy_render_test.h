// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What the programs of the renderer share: a configuration that is committed
 * with the hook a daemon has, and the same policies as lines of text from two
 * sides, from the tree and from the objects that the daemon made of it. The
 * side of the tree asks nothing of the renderer.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _TEST_POLICY_RENDER_TEST_H
#define _TEST_POLICY_RENDER_TEST_H

#include <zebra.h>
#include <regex.h>

#include "command.h"
#include "darr.h"
#include "debug.h"
#include "frrevent.h"
#include "ipaddr.h"
#include "northbound.h"
#include "policy_check.h"
#include "policy_community_set.h"
#include "policy_config.h"
#include "policy_hold.h"
#include "policy_module.h"
#include "policy_number_set.h"
#include "policy_prefix_set.h"
#include "policy_release.h"
#include "policy_render.h"
#include "policy_value_set.h"
#include "vrf.h"

#include "tests/lib/policy_cases.h"

/* The kinds of the objects of /policy, by the list that makes them. */
static const struct {
	enum policy_kind kind;
	const char *list;
	/* of a member, 0 for what has none */
	unsigned int size;
} render_kinds[] = {
	{ POLICY_STATEMENT, "policy-statement" },
	{ POLICY_PREFIXES, "prefix-list" },
	{ POLICY_MACS, "mac-list", ETH_ALEN },
	{ POLICY_COMMUNITIES, "community-list", POLICY_COMMUNITY_SIZE },
	{ POLICY_COMMUNITY_PATTERNS, "community-regex-list" },
	{ POLICY_COMMUNITY_NAMED, "community-alias", POLICY_COMMUNITY_SIZE },
	{ POLICY_LARGE_COMMUNITIES, "large-community-list", POLICY_LARGE_COMMUNITY_SIZE },
	{ POLICY_LARGE_COMMUNITY_PATTERNS, "large-community-regex-list" },
	{ POLICY_LARGE_COMMUNITY_NAMED, "large-community-alias", POLICY_LARGE_COMMUNITY_SIZE },
	{ POLICY_EXT_COMMUNITIES, "extended-community-list", POLICY_EXT_COMMUNITY_SIZE },
	{ POLICY_EXT_COMMUNITY_PATTERNS, "extended-community-regex-list" },
	{ POLICY_AS_NUMBERS, "as-number-list" },
};

/* The texts that the patterns are asked about. */
static const char *const render_probes[] = {
	"64500:100", "64500:1",	   "65000:80",	    "64500:1:2", "64500:100:7", "65535:666",
	"100",	     "RT:64500:1", "SoO:64500:100", "no-export", "0",		"",
};

/* The ASes that a list of them is asked about: the ends of what is written, and those beside. */
static const uint32_t render_ases[] = {
	0,	    1,		2,	    3,		9,	    10,	   11,
	12,	    23455,	23456,	    23457,	64495,	    64496, 64500,
	64501,	    64502,	64507,	    64508,	64510,	    64511, 64512,
	65000,	    65534,	65535,	    65536,	65551,	    65552, 4199999999,
	4200000000, 4200000001, 4294967293, 4294967294, 4294967295,
};

struct lines {
	char **text;
};

static inline void line_add(struct lines *lines, const char *format, ...) PRINTFRR(2, 3);
static inline void line_add(struct lines *lines, const char *format, ...)
{
	va_list ap;

	va_start(ap, format);
	*darr_append(lines->text) = vasprintfrr(MTYPE_TMP, format, ap);
	va_end(ap);
}

static inline int line_cmp(const void *a, const void *b)
{
	return strcmp(*(char *const *)a, *(char *const *)b);
}

/* The lines in their order, each once. It ends them. The text is a darr. */
static inline char *lines_end(struct lines *lines)
{
	char *all = darr_strdup(""), **line, *last = NULL;

	if (lines->text)
		qsort(lines->text, darr_len(lines->text), sizeof(*lines->text), line_cmp);
	darr_foreach_p (lines->text, line) {
		if (!last || !strmatch(last, *line)) {
			darr_in_strcat(all, *line);
			darr_in_strcat(all, "\n");
		}
		last = *line;
	}
	darr_foreach_p (lines->text, line)
		XFREE(MTYPE_TMP, *line);
	darr_free(lines->text);
	return all;
}

/* False, with the first line in which the two differ, when they do. */
static inline bool lines_same(const char *what, const char *made, const char *told)
{
	size_t start = 0;

	if (strmatch(made, told))
		return true;
	for (size_t at = 0; made[at] && made[at] == told[at]; at++)
		if (made[at] == '\n')
			start = at + 1;
	printf("   %s: '%.*s', the tree has '%.*s'\n", what, (int)strcspn(made + start, "\n"),
	       made + start, (int)strcspn(told + start, "\n"), told + start);
	return false;
}

/* ---- from the objects ---- */

/* How the value of a row is read back, by "from/" or "action/" and its name. */
struct row_reader {
	const char *path;
	void (*read)(struct lines *lines, const char *path, const void *value);
	/* what a row without a value stands for, in place of read */
	const char *word;
};

static inline void read_number(struct lines *lines, const char *path, const void *value)
{
	line_add(lines, "%s=%u", path, *(const uint32_t *)value);
}

static inline void read_text(struct lines *lines, const char *path, const void *value)
{
	line_add(lines, "%s=%s", path, (const char *)value);
}

static inline void read_address(struct lines *lines, const char *path, const void *value)
{
	line_add(lines, "%s=%pIA", path, (const struct ipaddr *)value);
}

/* 1 or 2 for a metric type of OSPF */
static inline void read_type_number(struct lines *lines, const char *path, const void *value)
{
	line_add(lines, "%s=type-%u", path, *(const uint32_t *)value);
}

static inline void read_protocol(struct lines *lines, const char *path, const void *value)
{
	line_add(lines, "%s=%s", path, zebra_route_string(*(const uint32_t *)value));
}

/* The name that a thing of lib/policy_config.h belongs to. */
#define THING_NAME(value, type, member)                                                           \
	(container_of((struct type *)(value), struct policy_config, member)->obj.name)

static inline void read_prefix_list(struct lines *lines, const char *path, const void *value)
{
	line_add(lines, "%s=%s", path, THING_NAME(value, policy_prefix_list, prefixes));
}

static inline void read_value_list(struct lines *lines, const char *path, const void *value)
{
	line_add(lines, "%s=%s", path, THING_NAME(value, policy_value_list, values));
}

static inline void read_vrf(struct lines *lines, const char *path, const void *value)
{
	line_add(lines, "%s=%s", path, THING_NAME(value, policy_vrf, vrf));
	line_add(lines, "%s in Linux=%s", path,
		 ((const struct policy_vrf *)value)->linux_name ?: "none");
}

/* A statement that is read back. */
struct body_lines {
	struct lines *lines;
	const struct row_reader *readers;
	const char *statement;
	unsigned int entry;
};

#define ENTRY_FMT     "policy-statement %s/%03u "
#define ENTRY_DEFAULT 999

static inline const char *type_word(enum policy_type type)
{
	switch (type) {
	case POLICY_ACCEPT:
		return "accept";
	case POLICY_REJECT:
		return "reject";
	case POLICY_NEXT_ENTRY:
		return "next-entry";
	case POLICY_NEXT_POLICY:
		return "next-policy";
	}
	return "?";
}

static inline void read_entry(void *arg, const char *name, enum policy_type type,
			      uint32_t families, bool broken)
{
	struct body_lines *at = arg;

	at->entry = name ? at->entry + 1 : ENTRY_DEFAULT;
	line_add(at->lines, ENTRY_FMT "is %s, %s, families %x%s", at->statement, at->entry,
		 name ?: "default-action", type_word(type), families, broken ? ", broken" : "");
}

static inline void read_row(struct body_lines *at, const char *side, const char *name,
			    const void *value)
{
	const struct row_reader *reader = at->readers;
	char path[256];

	snprintfrr(path, sizeof(path), "%s/%s", side, name);
	while (reader->path && !strmatch(reader->path, path))
		reader++;
	snprintfrr(path, sizeof(path), ENTRY_FMT "%s/%s", at->statement, at->entry, side, name);
	if (reader->read)
		reader->read(at->lines, path, value);
	else
		line_add(at->lines, "%s=%s", path, reader->path ? reader->word : "no reader");
}

static inline void read_condition(void *arg, const struct policy_condition_type *type,
				  const void *value)
{
	read_row(arg, "from", type->name, value);
}

static inline void read_call(void *arg, const struct policy_statement *called)
{
	struct body_lines *at = arg;

	line_add(at->lines, ENTRY_FMT "from/policy=%s", at->statement, at->entry,
		 policy_statement_name(called));
}

static inline void read_action(void *arg, const struct policy_action_type *type, const void *value)
{
	read_row(arg, "action", type->name, value);
}

static const struct policy_body_reader body_reader = {
	.entry = read_entry,
	.condition = read_condition,
	.call = read_call,
	.action = read_action,
};

/* A line for each member of a set, an open one with a star. */
static inline void read_members(struct lines *lines, const char *path,
				const struct policy_value_set *set, unsigned int size)
{
	char text[2 * POLICY_VALUE_SIZE_MAX + 1];
	const uint8_t *member;
	unsigned int octets;
	bool open;

	for (uint32_t i = 0; set && i < policy_value_set_count(set); i++) {
		member = policy_value_set_member(set, i, &open);
		/* an extended community of any value has its type and sub-type */
		octets = open ? 2 : size;
		for (unsigned int n = 0; n < octets; n++)
			snprintfrr(text + 2 * n, 3, "%02x", member[n]);
		line_add(lines, "%s=%s%s", path, text, open ? "*" : "");
	}
}

/* What the daemon has of a name. size: that of a member, 0 for a kind without. */
static inline void read_object(struct lines *lines, const struct policy_config *config,
			       const char *list, unsigned int size,
			       const struct row_reader *readers)
{
	struct body_lines at = { lines, readers, config->obj.name };
	const struct policy_content *content = config->content;
	struct policy_prefix_entry entry;
	char path[256];

	snprintfrr(path, sizeof(path), "%s %s", list, config->obj.name);
	line_add(lines, "%s", path);
	if (config->obj.kind == POLICY_STATEMENT) {
		policy_body_read(content->body, &body_reader, &at);
		return;
	}
	if (config->obj.kind == POLICY_PREFIXES) {
		for (uint32_t i = 0; i < policy_prefix_set_count(config->prefixes.set); i++) {
			policy_prefix_set_entry(config->prefixes.set, i, &entry);
			line_add(lines, "%s %pFX, type %u, %u to %u", path, &entry.prefix,
				 entry.type, entry.shortest, entry.longest);
		}
		return;
	}
	if (config->obj.kind == POLICY_AS_NUMBERS) {
		for (size_t i = 0; i < array_size(render_ases); i++)
			if (policy_number_set_has(config->numbers.set, render_ases[i]))
				line_add(lines, "%s has %u", path, render_ases[i]);
		return;
	}
	if (size) {
		read_members(lines, path, config->values.values, size);
		return;
	}
	for (size_t i = 0; i < array_size(render_probes); i++)
		if (config->values.patterns &&
		    policy_pattern_set_match(config->values.patterns, render_probes[i]))
			line_add(lines, "%s takes '%s'", path, render_probes[i]);
}

/* All that the daemon has now. */
static inline void read_objects(struct lines *lines, const struct row_reader *readers)
{
	struct policy_object *obj;
	enum policy_kind kind;

	for (size_t i = 0; i < array_size(render_kinds); i++) {
		kind = render_kinds[i].kind;
		for (obj = policy_object_next(kind, 0, POLICY_SPACE_CONFIG, NULL); obj;
		     obj = policy_object_next(kind, 0, POLICY_SPACE_CONFIG, obj))
			if (obj->present)
				read_object(lines, policy_config_of(obj), render_kinds[i].list,
					    render_kinds[i].size, readers);
	}
}

/* ---- from the tree ---- */

/* Whether the daemon applies the leaf at the path below an entry, with this value. */
typedef bool (*leaf_applies)(const char *path, const struct lyd_node *leaf);

static inline const struct lyd_node *tree_child(const struct lyd_node *node, const char *name)
{
	const struct lyd_node *child;

	LY_LIST_FOR (lyd_child(node), child)
		if (strmatch(LYD_NAME(child), name))
			return child;
	return NULL;
}

static inline const char *tree_value(const struct lyd_node *node, const char *name)
{
	const struct lyd_node *child = tree_child(node, name);

	return child ? lyd_get_value(child) : NULL;
}

static inline uint32_t tree_number(const struct lyd_node *node, const char *name)
{
	return strtoul(tree_value(node, name), NULL, 10);
}

/* The registry of IANA, "BGP Well-known Communities". */
static inline uint32_t well_known(const char *name)
{
	static const struct {
		const char *name;
		uint32_t value;
	} known[] = {
		{ "graceful-shutdown", 0xffff0000 },
		{ "accept-own", 0xffff0001 },
		{ "route-filter-translated-v4", 0xffff0002 },
		{ "route-filter-v4", 0xffff0003 },
		{ "route-filter-translated-v6", 0xffff0004 },
		{ "route-filter-v6", 0xffff0005 },
		{ "llgr-stale", 0xffff0006 },
		{ "no-llgr", 0xffff0007 },
		{ "accept-own-nexthop", 0xffff0008 },
		{ "blackhole", 0xffff029a },
		{ "no-export", 0xffffff01 },
		{ "no-advertise", 0xffffff02 },
		{ "local-as", 0xffffff03 },
		{ "no-peer", 0xffffff04 },
	};

	for (size_t i = 0; i < array_size(known); i++)
		if (strmatch(known[i].name, name))
			return known[i].value;
	return 0;
}

static inline void tell_raw(struct lines *lines, const char *path, const struct lyd_node *raw)
{
	const char *type = tree_value(raw, "type") + strlen("0x");
	const char *subtype = tree_value(raw, "sub-type") + strlen("0x");
	const struct lyd_node *child;

	if (!tree_child(raw, "value"))
		line_add(lines, "%s=%s%s*", path, type, subtype);
	LY_LIST_FOR (lyd_child(raw), child)
		if (strmatch(LYD_NAME(child), "value"))
			line_add(lines, "%s=%s%s%s", path, type, subtype,
				 (const char *)lyd_get_value(child) + strlen("0x"));
}

/* An administrator and a number: route-target 2, route-origin 3 */
static inline void tell_typed(struct lines *lines, const char *path, const struct lyd_node *node)
{
	const unsigned int subtype = strmatch(LYD_NAME(lyd_parent(node)), "route-origin") ? 3 : 2;
	const uint32_t local = tree_number(node, "local-admin");
	struct in_addr address;

	if (strmatch(LYD_NAME(node), "as2")) {
		line_add(lines, "%s=00%02x%04x%08x", path, subtype,
			 tree_number(node, "global-admin"), local);
	} else if (strmatch(LYD_NAME(node), "as4")) {
		line_add(lines, "%s=02%02x%08x%04x", path, subtype,
			 tree_number(node, "global-admin"), local);
	} else {
		(void)inet_pton(AF_INET, tree_value(node, "global-admin"), &address);
		line_add(lines, "%s=01%02x%08x%04x", path, subtype, ntohl(address.s_addr), local);
	}
}

/* The members of a list, whatever kind it is, or those that stand in an action. */
static inline void tell_members(struct lines *lines, const char *path, const struct lyd_node *node)
{
	const struct lyd_node *child;
	struct in_addr address;
	const char *name;

	LY_LIST_FOR (lyd_child(node), child) {
		name = LYD_NAME(child);
		if (strmatch(name, "community")) {
			line_add(lines, "%s=%04x%04x", path, tree_number(child, "global-admin"),
				 tree_number(child, "local-admin"));
		} else if (strmatch(name, "well-known")) {
			line_add(lines, "%s=%08x", path, well_known(lyd_get_value(child)));
		} else if (strmatch(name, "large-community")) {
			line_add(lines, "%s=%08x%08x%08x", path, tree_number(child, "global-admin"),
				 tree_number(child, "local-data-1"),
				 tree_number(child, "local-data-2"));
		} else if (strmatch(name, "as2") || strmatch(name, "as4") ||
			   strmatch(name, "ipv4")) {
			tell_typed(lines, path, child);
		} else if (strmatch(name, "router-id")) {
			(void)inet_pton(AF_INET, lyd_get_value(child), &address);
			line_add(lines, "%s=0109%08x0000", path, ntohl(address.s_addr));
		} else if (strmatch(name, "color")) {
			line_add(lines, "%s=030b0000%08x", path,
				 (uint32_t)strtoul(lyd_get_value(child), NULL, 10));
		} else if (strmatch(name, "raw")) {
			tell_raw(lines, path, child);
		} else if (child->schema->nodetype == LYS_CONTAINER) {
			tell_members(lines, path, child);
		}
	}
}

static inline void tell_prepend(struct lines *lines, const char *path, const struct lyd_node *node)
{
	const struct lyd_node *one;
	char *ases;

	if (tree_child(node, "last-as")) {
		line_add(lines, "%s=last-as %u", path, tree_number(node, "repeat"));
		return;
	}
	ases = darr_strdup("");
	for (uint32_t i = 0; tree_child(node, "as-number") && i < tree_number(node, "repeat"); i++)
		darr_in_strcatf(ases, " %u", tree_number(node, "as-number"));
	LY_LIST_FOR (lyd_child(node), one)
		for (uint32_t i = 0;
		     strmatch(LYD_NAME(one), "sequence") && i < tree_number(one, "repeat"); i++)
			darr_in_strcatf(ases, " %u", tree_number(one, "as-number"));
	line_add(lines, "%s=%s", path, ases);
	darr_free(ases);
}

static inline void tell_source_vrf(struct lines *lines, const char *path,
				   const struct lyd_node *node)
{
	const char *name = lyd_get_value(node);
	const struct lyd_node *vrf = yang_dnode_getf(node, "/frr-vrf:vrf[name=%pSX]", name);

	line_add(lines, "%s=%s", path, name);
	line_add(lines, "%s in Linux=%s", path,
		 vrf ? tree_value(vrf, "linux-vrf") ?: name : "none");
}

/*
 * The leaves below node, the container at the path below the entry. begin is
 * what stands before that path in a line. False when the daemon applies not all.
 */
static inline bool tell_clauses(struct lines *lines, const char *begin, const char *path,
				const struct lyd_node *node, leaf_applies applies)
{
	const struct lyd_node *child;
	char below[256], line[512];
	bool all = true, members = false;

	LY_LIST_FOR (lyd_child(node), child) {
		if (CHECK_FLAG(child->flags, LYD_DEFAULT))
			continue;
		snprintfrr(below, sizeof(below), "%s/%s", path, LYD_NAME(child));
		snprintfrr(line, sizeof(line), "%s%s", begin, below);
		if (strmatch(below, "from/family") || strmatch(below, "action/type"))
			continue;
		if (strmatch(below, "from/policy")) {
			line_add(lines, "%s=%s", line, lyd_get_value(child));
			continue;
		}
		if (child->schema->nodetype == LYS_CONTAINER) {
			if (!tell_clauses(lines, begin, below, child, applies))
				all = false;
			continue;
		}
		if (!applies(below, child)) {
			all = false;
			continue;
		}
		if (strmatch(path, "action/as-path/prepend")) {
			snprintfrr(line, sizeof(line), "%s%s", begin, path);
			tell_prepend(lines, line, node);
			return all;
		}
		if (strmatch(below, "from/source-vrf"))
			tell_source_vrf(lines, line, child);
		else if (child->schema->nodetype == LYS_LIST ||
			 strmatch(LYD_NAME(child), "well-known") ||
			 strmatch(LYD_NAME(child), "router-id") ||
			 (strmatch(LYD_NAME(child), "color") &&
			  child->schema->nodetype == LYS_LEAFLIST))
			members = true;
		else
			line_add(lines, "%s=%s", line, lyd_get_value(child));
	}
	if (!members)
		return all;
	/* all that stand in one action are one set, by the word set, add or remove */
	snprintfrr(line, sizeof(line), "%s%s", begin, path);
	for (size_t i = 0; i < 3; i++) {
		static const char *const words[] = { "/set/", "/add/", "/remove/" };
		char *at = strstr(line, words[i]);

		if (at)
			at[strlen(words[i]) - 1] = '\0';
	}
	tell_members(lines, line, node);
	return all;
}

/* An entry, or the default action when entry is NULL. */
static inline void tell_entry(struct lines *lines, const char *statement, unsigned int number,
			      const struct lyd_node *entry, const struct lyd_node *action,
			      leaf_applies applies)
{
	const struct lyd_node *from = entry ? tree_child(entry, "from") : NULL, *child;
	uint32_t families = 0;
	char begin[256];
	bool all = true;

	snprintfrr(begin, sizeof(begin), ENTRY_FMT, statement, number);
	LY_LIST_FOR (from ? lyd_child(from) : NULL, child)
		for (enum policy_family family = 0; family < POLICY_FAMILY_END; family++)
			if (strmatch(LYD_NAME(child), "family") &&
			    strmatch(policy_family_name(family), lyd_get_value(child)))
				families |= 1U << family;
	if (from && !tell_clauses(lines, begin, "from", from, applies))
		all = false;
	if (!tell_clauses(lines, begin, "action", action, applies))
		all = false;
	line_add(lines, "%sis %s, %s, families %x%s", begin,
		 entry ? tree_value(entry, "name") : "default-action", tree_value(action, "type"),
		 families ?: POLICY_FAMILIES_ALL, all ? "" : ", broken");
}

static inline void tell_prefix(struct lines *lines, const char *path, const struct lyd_node *entry)
{
	static const char *const types[] = { "exact", "orlonger", "longer", "through", "range" };
	const char *word = tree_value(entry, "type");
	unsigned int type = 0, from, to;
	struct prefix prefix;

	(void)str2prefix(tree_value(entry, "ip-prefix"), &prefix);
	while (!strmatch(types[type], word))
		type++;
	from = prefix.prefixlen + strmatch(word, "longer");
	to = strmatch(word, "exact") ? prefix.prefixlen : prefix.family == AF_INET ? 32 : 128;
	if (strmatch(word, "range"))
		from = tree_number(entry, "min-length");
	if (strmatch(word, "range") || strmatch(word, "through"))
		to = tree_number(entry, "max-length");
	line_add(lines, "%s %pFX, type %u, %u to %u", path, &prefix, type, from, to);
}

static inline void tell_pattern(struct lines *lines, const char *path, const char *pattern)
{
	regex_t regex;

	assert(!regcomp(&regex, pattern, REG_EXTENDED | REG_NOSUB));
	for (size_t i = 0; i < array_size(render_probes); i++)
		if (!regexec(&regex, render_probes[i], 0, NULL, 0))
			line_add(lines, "%s takes '%s'", path, render_probes[i]);
	regfree(&regex);
}

/* RFC 6996, RFC 5398, RFC 7300 and RFC 6793 */
static inline bool as_is_well_known(const char *word, uint32_t as)
{
	if (strmatch(word, "private"))
		return (as >= 64512 && as <= 65534) || (as >= 4200000000 && as <= 4294967294);
	if (strmatch(word, "documentation"))
		return (as >= 64496 && as <= 64511) || (as >= 65536 && as <= 65551);
	if (strmatch(word, "reserved"))
		return as == 65535 || as == 4294967295;
	return strmatch(word, "as-trans") && as == 23456;
}

/* A line for each AS of the members of the list, the same one more than once. */
static inline void tell_as_numbers(struct lines *lines, const char *path,
				   const struct lyd_node *list)
{
	const struct lyd_node *child;
	uint32_t as;
	bool has;

	LY_LIST_FOR (lyd_child(list), child)
		for (size_t i = 0; i < array_size(render_ases); i++) {
			as = render_ases[i];
			if (strmatch(LYD_NAME(child), "as-number"))
				has = as == strtoul(lyd_get_value(child), NULL, 10);
			else if (strmatch(LYD_NAME(child), "range"))
				has = as >= tree_number(child, "first") &&
				      as <= tree_number(child, "last");
			else
				has = strmatch(LYD_NAME(child), "well-known") &&
				      as_is_well_known(lyd_get_value(child), as);
			if (has)
				line_add(lines, "%s has %u", path, as);
		}
}

static inline void tell_list(struct lines *lines, const char *path, const struct lyd_node *list)
{
	const struct lyd_node *child;
	struct ethaddr mac;

	tell_members(lines, path, list);
	LY_LIST_FOR (lyd_child(list), child) {
		if (strmatch(LYD_NAME(child), "mac")) {
			(void)prefix_str2mac(tree_value(child, "address"), &mac);
			line_add(lines, "%s=%02x%02x%02x%02x%02x%02x", path, mac.octet[0],
				 mac.octet[1], mac.octet[2], mac.octet[3], mac.octet[4],
				 mac.octet[5]);
		} else if (strmatch(LYD_NAME(child), "prefix")) {
			tell_prefix(lines, path, child);
		} else if (strmatch(LYD_NAME(child), "regular-expression")) {
			tell_pattern(lines, path, lyd_get_value(child));
		}
	}
}

static inline void tell_statement(struct lines *lines, const struct lyd_node *statement,
				  leaf_applies applies)
{
	const char *name = tree_value(statement, "name");
	const struct lyd_node *child;
	unsigned int number = 0;

	LY_LIST_FOR (lyd_child(statement), child) {
		if (strmatch(LYD_NAME(child), "entry"))
			tell_entry(lines, name, ++number, child, tree_child(child, "action"),
				   applies);
		else if (strmatch(LYD_NAME(child), "default-action"))
			tell_entry(lines, name, ENTRY_DEFAULT, NULL, child, applies);
	}
}

/* The policies of the tree as read_objects() has them of the objects, without AS path lists. */
static inline void tell_tree(struct lines *lines, const struct lyd_node *tree, leaf_applies applies)
{
	const struct lyd_node *top, *node;
	char path[256];

	LY_LIST_FOR (tree ? lyd_first_sibling(tree) : NULL, top)
		if (strmatch(LYD_NAME(top), "policy"))
			break;
	LY_LIST_FOR (top ? lyd_child(top) : NULL, node) {
		if (strmatch(LYD_NAME(node), "as-path-list"))
			continue;
		snprintfrr(path, sizeof(path), "%s %s", LYD_NAME(node), tree_value(node, "name"));
		line_add(lines, "%s", path);
		if (strmatch(LYD_NAME(node), "policy-statement"))
			tell_statement(lines, node, applies);
		else if (strmatch(LYD_NAME(node), "as-number-list"))
			tell_as_numbers(lines, path, node);
		else
			tell_list(lines, path, node);
	}
}

/* ---- commits ---- */

/* A program that asks nothing of the release step. */
static inline void render_step_none(void)
{
}

/* the name that the programs with a list of modules of their own have for it */
#define render_policy_info frr_policy_info

/* more: another module that the process has to know, NULL for none */
static inline void render_begin(struct event_loop *loop, const struct policy_daemon *daemon,
				const struct frr_yang_module_info *more)
{
	const struct frr_yang_module_info *const modules[] = { &frr_vrf_info, &frr_policy_info,
							       more };

	setvbuf(stdout, NULL, _IOLBF, 0);
	cmd_init(1);
	debug_init();
	policy_module_start(daemon, NULL);
	policy_hold_step_set(render_step_none);
	nb_init(loop, modules, more ? 3 : 2, false);
	ly_log_options(LY_LOSTORE);
}

/* A copy of tree becomes the configuration, NULL is an empty one. */
static inline bool render_commit(const struct lyd_node *tree)
{
	struct nb_context context = { .client = NB_CLIENT_NONE };
	struct nb_config *candidate = nb_config_new(NULL);
	char errmsg[BUFSIZ] = "";
	int ret;

	if (tree) {
		lyd_free_all(candidate->dnode);
		candidate->dnode = NULL;
		assert(!lyd_dup_siblings(tree, NULL, LYD_DUP_RECURSIVE | LYD_DUP_WITH_FLAGS,
					 &candidate->dnode));
	}
	ret = nb_candidate_commit(context, candidate, errmsg, sizeof(errmsg));
	nb_config_free(candidate);
	if (ret != NB_OK && ret != NB_ERR_NO_CHANGES)
		printf("   refused: %s\n", errmsg);
	return ret == NB_OK || ret == NB_ERR_NO_CHANGES;
}

static inline int memory_left(void *arg, struct memgroup *group, struct memtype *type)
{
	size_t *left = arg;

	/* a call without a type begins a group */
	if (type && strstr(type->name, "olicy") && type->n_alloc) {
		printf("   %zu of %s\n", type->n_alloc, type->name);
		*left += type->n_alloc;
	}
	return 0;
}

/* What the types of memory of the policies have allocated. */
static inline unsigned int memory_is_left(void)
{
	size_t left = 0;

	qmem_walk(memory_left, &left);
	return left;
}

static inline bool nothing_is_there(void)
{
	for (size_t i = 0; i < array_size(render_kinds); i++)
		if (policy_object_next(render_kinds[i].kind, 0, POLICY_SPACE_CONFIG, NULL))
			return false;
	return !policy_object_next(POLICY_VRF, 0, POLICY_SPACE_CONFIG, NULL) &&
	       !policy_object_next(POLICY_AS_PATH_LIST, 0, POLICY_SPACE_POLICY, NULL);
}

/* The end of the daemon, with whatever it has. */
static inline void render_end(void)
{
	policy_config_end();
	policy_release_run(render_step_none);
	policy_release_over();
	nb_terminate();
	yang_terminate();
	cmd_terminate();
}

#endif /* _TEST_POLICY_RENDER_TEST_H */
