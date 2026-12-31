// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What this process applies of /policy, for an operator.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "debug.h"
#include "json.h"
#include "policy_community_set.h"
#include "policy_config.h"
#include "policy_number_set.h"
#include "policy_prefix_set.h"
#include "policy_value_set.h"
#include "policy_vty.h"

#include "lib/policy_vty_clippy.c"

/* The object behind obj of the kind that something defines, the first one for NULL. */
static struct policy_object *name_next(enum policy_kind kind, const struct policy_object *obj)
{
	struct policy_object *next = policy_object_next(kind, 0, POLICY_SPACE_CONFIG, obj);

	while (next && !next->present)
		next = policy_object_next(kind, 0, POLICY_SPACE_CONFIG, next);
	return next;
}

/* ---- the policies ---- */

static const char *type_word(enum policy_type type)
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
	return "unknown";
}

/* The conditions or the changes of an entry, each its path and its value. */
static void clauses_show(struct vty *vty, const struct policy_statement *statement, uint32_t entry,
			 enum policy_note note, json_object *json)
{
	const bool from = note == POLICY_NOTE_FROM;
	json_object *clauses = NULL;
	const char *path, *text;
	uint32_t at = 0;

	if (json) {
		clauses = json_object_new_array();
		json_object_object_add(json, from ? "matchClauses" : "setClauses", clauses);
	} else {
		vty_out(vty, "  %s:\n", from ? "From" : "Action");
	}
	while ((path = policy_statement_note(statement, entry, note, &at, &text))) {
		if (json)
			json_array_string_addf(clauses, "%s%s%s", path, *text ? " " : "", text);
		else
			vty_out(vty, "    %s%s%s\n", path, *text ? " " : "", text);
	}
}

/* Why this process cannot run the entry. */
static void broken_show(struct vty *vty, const struct policy_statement *statement, uint32_t entry,
			bool fallback, json_object *json)
{
	json_object *clauses = NULL, *clause;
	const char *path, *text;
	uint32_t at = 0;

	if (json) {
		clauses = json_object_new_array();
		json_object_object_add(json, "inactiveClauses", clauses);
	} else {
		vty_out(vty, "  Inactive here, %s:\n",
			fallback ? "counts as not set" : "never matches");
	}
	while ((path = policy_statement_note(statement, entry, POLICY_NOTE_BROKEN, &at, &text))) {
		if (json) {
			clause = json_object_new_object();
			json_object_string_add(clause, "clause", path);
			json_object_string_add(clause, "reason", text);
			json_object_array_add(clauses, clause);
		} else {
			vty_out(vty, "    %s: %s\n", path, text);
		}
	}
}

/* The entry at the position from 0, behind the last one the default action. */
static void entry_show(struct vty *vty, const struct policy_statement *statement, uint32_t entry,
		       json_object *json, json_object *rules)
{
	const bool fallback = entry == policy_statement_entries(statement);
	json_object *rule = NULL;
	struct policy_entry_state state;

	if (!policy_statement_entry_state(statement, entry, &state))
		return;
	if (json) {
		rule = json_object_new_object();
		if (fallback) {
			json_object_object_add(json, "defaultAction", rule);
		} else {
			json_object_array_add(rules, rule);
			json_object_int_add(rule, "sequenceNumber", entry + 1);
			json_object_string_add(rule, "name", state.name);
		}
		json_object_string_add(rule, "type", type_word(state.type));
		json_object_int_add(rule, "invoked", state.asked);
	} else if (fallback) {
		vty_out(vty, " default-action %s Invoked %" PRIu64 "\n", type_word(state.type),
			state.asked);
	} else {
		vty_out(vty, " %s, sequence %u, entry %s Invoked %" PRIu64 "\n",
			type_word(state.type), entry + 1, state.name, state.asked);
	}
	if (state.broken)
		broken_show(vty, statement, entry, fallback, rule);
	if (!fallback)
		clauses_show(vty, statement, entry, POLICY_NOTE_FROM, rule);
	clauses_show(vty, statement, entry, POLICY_NOTE_ACTION, rule);
}

/* json is NULL for the text. */
static void statement_show(struct vty *vty, const struct policy_config *config, json_object *json)
{
	const struct policy_statement *statement = config->statement;
	const unsigned int uses = policy_chain_uses(&config->obj);
	json_object *policy = NULL, *rules = NULL;

	if (json) {
		policy = json_object_new_object();
		rules = json_object_new_array();
		json_object_object_add(json, config->obj.name, policy);
		json_object_int_add(policy, "invoked", policy_statement_asked(statement));
		json_object_int_add(policy, "useCount", uses);
		json_object_object_add(policy, "rules", rules);
	} else {
		vty_out(vty, "route-map: %s Invoked: %" PRIu64 " Uses: %u\n", config->obj.name,
			policy_statement_asked(statement), uses);
	}
	for (uint32_t entry = 0; entry <= policy_statement_entries(statement); entry++)
		entry_show(vty, statement, entry, policy, rules);
}

DEFPY_NOSH (show_route_map,
       show_route_map_cmd,
       "show route-map [RMAP_NAME$name] [json$uj]",
       SHOW_STR
       "route-map information\n"
       "route-map name\n"
       JSON_STR)
{
	json_object *json = uj ? json_object_new_object() : NULL;
	const struct policy_config *config;
	struct policy_object *obj;

	if (!json)
		vty_out(vty, "%s:\n", frr_protonameinst);
	if (name) {
		config = policy_config_find(POLICY_STATEMENT, name);
		if (config)
			statement_show(vty, config, json);
		else if (!json)
			vty_out(vty, "%s: 'route-map %s' not found\n", frr_protonameinst, name);
	} else {
		for (obj = name_next(POLICY_STATEMENT, NULL); obj;
		     obj = name_next(POLICY_STATEMENT, obj))
			statement_show(vty, policy_config_of(obj), json);
	}
	return vty_json(vty, json);
}

DEFPY_NOSH (show_route_map_unused,
       show_route_map_unused_cmd,
       "show route-map-unused [json$uj]",
       SHOW_STR
       "unused route-map information\n"
       JSON_STR)
{
	json_object *json = uj ? json_object_new_object() : NULL;
	struct policy_object *obj;
	bool unused = false;

	for (obj = name_next(POLICY_STATEMENT, NULL); obj; obj = name_next(POLICY_STATEMENT, obj)) {
		if (policy_chain_uses(obj))
			continue;
		if (!unused && !json)
			vty_out(vty, "\n%s:\n", frr_protonameinst);
		unused = true;
		statement_show(vty, policy_config_of(obj), json);
	}
	if (!unused && !json)
		vty_out(vty, "\n%s: None\n", frr_protonameinst);
	return vty_json(vty, json);
}

DEFPY (clear_route_map_counters,
       clear_route_map_counters_cmd,
       "clear route-map counters [RMAP_NAME$name]",
       CLEAR_STR
       "route-map information\n"
       "counters associated with the specified route-map\n"
       "route-map name\n")
{
	struct policy_config *config;
	struct policy_object *obj;

	if (!name) {
		for (obj = name_next(POLICY_STATEMENT, NULL); obj;
		     obj = name_next(POLICY_STATEMENT, obj))
			policy_statement_clear(policy_config_of(obj)->statement);
		return CMD_SUCCESS;
	}
	config = policy_config_find(POLICY_STATEMENT, name);
	if (config)
		policy_statement_clear(config->statement);
	else
		vty_out(vty, "%s: 'route-map %s' not found\n", frr_protonameinst, name);
	return CMD_SUCCESS;
}

DEFPY (debug_route_map,
       debug_route_map_cmd,
       "[no] debug route-map [detail]$detail",
       NO_STR
       DEBUG_STR
       "Debug option set for route-maps\n"
       "Detailed output\n")
{
	const uint32_t mode = DEBUG_NODE2MODE(vty->node);

	/* the detail comes with the rest and goes alone */
	if (!no || !detail)
		DEBUG_MODE_SET(&policy_dbg, mode, !no);
	if (detail || no)
		DEBUG_MODE_SET(&policy_dbg_detail, mode, !no);
	return CMD_SUCCESS;
}

/* ---- the prefix lists ---- */

static const char *const prefix_types[] = {
	[POLICY_PREFIX_EXACT] = "exact",   [POLICY_PREFIX_ORLONGER] = "orlonger",
	[POLICY_PREFIX_LONGER] = "longer", [POLICY_PREFIX_THROUGH] = "through",
	[POLICY_PREFIX_RANGE] = "range",
};

enum prefixes_form { PREFIXES_ENTRIES, PREFIXES_SUMMARY, PREFIXES_DETAIL };

/* The entries of a family are those from first up to end, where the next one begins. */
struct prefixes_part {
	struct policy_prefix_set *set;
	uint32_t first;
	uint32_t end;
};

static struct prefixes_part part_of(const struct policy_config *config, afi_t afi)
{
	struct prefixes_part part = { .set = config->prefixes.set };

	if (!part.set)
		return part;
	if (afi == AFI_IP6)
		part.first = policy_prefix_set_count_afi(part.set, AFI_IP);
	part.end = part.first + policy_prefix_set_count_afi(part.set, afi);
	return part;
}

/* The prefix and its type, as the operator writes them. */
static void prefix_say(struct vty *vty, const struct policy_prefix_entry *entry)
{
	vty_out(vty, "%pFX %s", &entry->prefix, prefix_types[entry->type]);
	if (entry->type == POLICY_PREFIX_RANGE)
		vty_out(vty, " min-length %u", entry->shortest);
	if (entry->type == POLICY_PREFIX_RANGE || entry->type == POLICY_PREFIX_THROUGH)
		vty_out(vty, " max-length %u", entry->longest);
}

/* entries is NULL for the text. */
static void prefix_show(struct vty *vty, const struct policy_prefix_entry *entry,
			json_object *entries)
{
	json_object *json;

	if (!entries) {
		vty_out(vty, "   ");
		prefix_say(vty, entry);
		vty_out(vty, " (hit count: %" PRIu64 ")\n", entry->hits);
		return;
	}
	json = json_object_new_object();
	json_object_string_addf(json, "prefix", "%pFX", &entry->prefix);
	json_object_string_add(json, "type", prefix_types[entry->type]);
	json_object_int_add(json, "minimumPrefixLength", entry->shortest);
	json_object_int_add(json, "maximumPrefixLength", entry->longest);
	json_object_int_add(json, "hitCount", entry->hits);
	json_object_array_add(entries, json);
}

/* The entries for more than one length. */
static uint32_t part_ranges(const struct prefixes_part *part)
{
	struct policy_prefix_entry entry;
	uint32_t ranges = 0;

	for (uint32_t i = part->first; i < part->end; i++) {
		policy_prefix_set_entry(part->set, i, &entry);
		ranges += entry.type != POLICY_PREFIX_EXACT;
	}
	return ranges;
}

/* json is NULL for the text. */
static void prefixes_show(struct vty *vty, const struct policy_config *config, afi_t afi,
			  enum prefixes_form form, json_object *json)
{
	const struct prefixes_part part = part_of(config, afi);
	const uint32_t count = part.end - part.first;
	json_object *list = NULL, *entries = NULL;
	struct policy_prefix_entry entry;

	if (json) {
		list = json_object_new_object();
		json_object_object_add(json, config->obj.name, list);
		json_object_string_add(list, "addressFamily", afi2str(afi));
		json_object_int_add(list, "count", count);
		if (form != PREFIXES_ENTRIES)
			json_object_int_add(list, "rangeEntries", part_ranges(&part));
	} else {
		vty_out(vty, "%s: ip%s prefix-list %s:", frr_protoname, afi == AFI_IP ? "" : "v6",
			config->obj.name);
		if (form == PREFIXES_ENTRIES)
			vty_out(vty, " %u entries\n", count);
		else
			vty_out(vty, "\n   count: %u, range entries: %u\n", count,
				part_ranges(&part));
	}
	if (form == PREFIXES_SUMMARY)
		return;
	if (json) {
		entries = json_object_new_array();
		json_object_object_add(list, "entries", entries);
	}
	for (uint32_t i = part.first; i < part.end; i++) {
		policy_prefix_set_entry(part.set, i, &entry);
		prefix_show(vty, &entry, entries);
	}
}

static struct policy_config *prefixes_find(struct vty *vty, const char *name, bool json)
{
	struct policy_config *config = policy_config_find(POLICY_PREFIXES, name);

	if (!config && !json)
		vty_out(vty, "%% Can't find specified prefix-list\n");
	return config;
}

/* Without a name: the lists of the family, and those that have nothing of either. */
static int prefixes_show_all(struct vty *vty, afi_t afi, const char *name, enum prefixes_form form,
			     bool uj)
{
	json_object *json = uj ? json_object_new_object() : NULL;
	const struct policy_config *config;
	struct prefixes_part part;
	struct policy_object *obj;

	if (name) {
		config = prefixes_find(vty, name, uj);
		if (config)
			prefixes_show(vty, config, afi, form, json);
		vty_json(vty, json);
		return config ? CMD_SUCCESS : CMD_WARNING;
	}
	for (obj = name_next(POLICY_PREFIXES, NULL); obj; obj = name_next(POLICY_PREFIXES, obj)) {
		config = policy_config_of(obj);
		part = part_of(config, afi);
		if (part.first < part.end || !part.set || !policy_prefix_set_count(part.set))
			prefixes_show(vty, config, afi, form, json);
	}
	return vty_json(vty, json);
}

static bool entry_takes(const struct policy_prefix_entry *entry, const struct prefix *prefix)
{
	return prefix_match(&entry->prefix, prefix) && prefix->prefixlen >= entry->shortest &&
	       prefix->prefixlen <= entry->longest;
}

/* The entries that take the prefix, or with longer those of the prefix and of what is below it. */
static int prefixes_show_prefix(struct vty *vty, const char *name, const struct prefix *prefix,
				bool longer, bool first)
{
	const struct policy_config *config = prefixes_find(vty, name, false);
	struct policy_prefix_entry entry;
	struct prefixes_part part;

	if (!config)
		return CMD_WARNING;
	part = part_of(config, family2afi(prefix->family));
	if (first) {
		part.first = policy_prefix_set_decider(part.set, prefix, false);
		if (part.first == POLICY_PREFIX_NONE)
			return CMD_SUCCESS;
		part.end = part.first + 1;
	}
	for (uint32_t i = part.first; i < part.end; i++) {
		policy_prefix_set_entry(part.set, i, &entry);
		if (longer ? prefix_match(prefix, &entry.prefix) : entry_takes(&entry, prefix))
			prefix_show(vty, &entry, NULL);
	}
	return CMD_SUCCESS;
}

/* The hits of a family, with a prefix those of the entries whose prefix covers it. */
static void prefixes_clear(struct policy_config *config, afi_t afi, const struct prefix *prefix)
{
	const struct prefixes_part part = part_of(config, afi);
	struct policy_prefix_entry entry;

	for (uint32_t i = part.first; i < part.end; i++) {
		policy_prefix_set_entry(part.set, i, &entry);
		if (!prefix || prefix_match(&entry.prefix, prefix))
			policy_prefix_set_clear(part.set, i);
	}
}

static int prefixes_clear_all(struct vty *vty, afi_t afi, const char *name,
			      const struct prefix *prefix)
{
	struct policy_config *config;
	struct policy_object *obj;

	if (!name) {
		for (obj = name_next(POLICY_PREFIXES, NULL); obj;
		     obj = name_next(POLICY_PREFIXES, obj))
			prefixes_clear(policy_config_of(obj), afi, NULL);
		return CMD_SUCCESS;
	}
	config = prefixes_find(vty, name, false);
	if (!config)
		return CMD_WARNING;
	prefixes_clear(config, afi, prefix);
	return CMD_SUCCESS;
}

DEFPY_NOSH (show_ip_prefix_list,
       show_ip_prefix_list_cmd,
       "show ip prefix-list [PREFIXLIST4_NAME$name] [json$uj]",
       SHOW_STR
       IP_STR
       PREFIX_LIST_STR
       "Name of a prefix list\n"
       JSON_STR)
{
	return prefixes_show_all(vty, AFI_IP, name, PREFIXES_ENTRIES, !!uj);
}

DEFPY_NOSH (show_ip_prefix_list_summary,
       show_ip_prefix_list_summary_cmd,
       "show ip prefix-list summary [PREFIXLIST4_NAME$name] [json$uj]",
       SHOW_STR
       IP_STR
       PREFIX_LIST_STR
       "Summary of prefix lists\n"
       "Name of a prefix list\n"
       JSON_STR)
{
	return prefixes_show_all(vty, AFI_IP, name, PREFIXES_SUMMARY, !!uj);
}

DEFPY_NOSH (show_ip_prefix_list_detail,
       show_ip_prefix_list_detail_cmd,
       "show ip prefix-list detail [PREFIXLIST4_NAME$name] [json$uj]",
       SHOW_STR
       IP_STR
       PREFIX_LIST_STR
       "Detail of prefix lists\n"
       "Name of a prefix list\n"
       JSON_STR)
{
	return prefixes_show_all(vty, AFI_IP, name, PREFIXES_DETAIL, !!uj);
}

DEFPY (show_ip_prefix_list_prefix,
       show_ip_prefix_list_prefix_cmd,
       "show ip prefix-list PREFIXLIST4_NAME$name A.B.C.D/M$prefix [longer$dl|first-match$dfm]",
       SHOW_STR
       IP_STR
       PREFIX_LIST_STR
       "Name of a prefix list\n"
       "IP prefix <network>/<length>, e.g., 35.0.0.0/8\n"
       "Lookup longer prefix\n"
       "First matched prefix\n")
{
	struct prefix asked;

	prefix_copy(&asked, prefix);
	return prefixes_show_prefix(vty, name, &asked, !!dl, !!dfm);
}

DEFPY (clear_ip_prefix_list,
       clear_ip_prefix_list_cmd,
       "clear ip prefix-list [PREFIXLIST4_NAME$name [A.B.C.D/M$prefix]]",
       CLEAR_STR
       IP_STR
       PREFIX_LIST_STR
       "Name of a prefix list\n"
       "IP prefix <network>/<length>, e.g., 35.0.0.0/8\n")
{
	struct prefix covered;

	if (prefix_str)
		prefix_copy(&covered, prefix);
	return prefixes_clear_all(vty, AFI_IP, name, prefix_str ? &covered : NULL);
}

DEFPY_NOSH (show_ipv6_prefix_list,
       show_ipv6_prefix_list_cmd,
       "show ipv6 prefix-list [PREFIXLIST6_NAME$name] [json$uj]",
       SHOW_STR
       IPV6_STR
       PREFIX_LIST_STR
       "Name of a prefix list\n"
       JSON_STR)
{
	return prefixes_show_all(vty, AFI_IP6, name, PREFIXES_ENTRIES, !!uj);
}

DEFPY_NOSH (show_ipv6_prefix_list_summary,
       show_ipv6_prefix_list_summary_cmd,
       "show ipv6 prefix-list summary [PREFIXLIST6_NAME$name] [json$uj]",
       SHOW_STR
       IPV6_STR
       PREFIX_LIST_STR
       "Summary of prefix lists\n"
       "Name of a prefix list\n"
       JSON_STR)
{
	return prefixes_show_all(vty, AFI_IP6, name, PREFIXES_SUMMARY, !!uj);
}

DEFPY_NOSH (show_ipv6_prefix_list_detail,
       show_ipv6_prefix_list_detail_cmd,
       "show ipv6 prefix-list detail [PREFIXLIST6_NAME$name] [json$uj]",
       SHOW_STR
       IPV6_STR
       PREFIX_LIST_STR
       "Detail of prefix lists\n"
       "Name of a prefix list\n"
       JSON_STR)
{
	return prefixes_show_all(vty, AFI_IP6, name, PREFIXES_DETAIL, !!uj);
}

DEFPY (show_ipv6_prefix_list_prefix,
       show_ipv6_prefix_list_prefix_cmd,
       "show ipv6 prefix-list PREFIXLIST6_NAME$name X:X::X:X/M$prefix [longer$dl|first-match$dfm]",
       SHOW_STR
       IPV6_STR
       PREFIX_LIST_STR
       "Name of a prefix list\n"
       "IPv6 prefix <network>/<length>, e.g., 3ffe::/16\n"
       "Lookup longer prefix\n"
       "First matched prefix\n")
{
	struct prefix asked;

	prefix_copy(&asked, prefix);
	return prefixes_show_prefix(vty, name, &asked, !!dl, !!dfm);
}

DEFPY (clear_ipv6_prefix_list,
       clear_ipv6_prefix_list_cmd,
       "clear ipv6 prefix-list [PREFIXLIST6_NAME$name [X:X::X:X/M$prefix]]",
       CLEAR_STR
       IPV6_STR
       PREFIX_LIST_STR
       "Name of a prefix list\n"
       "IPv6 prefix <network>/<length>, e.g., 3ffe::/16\n")
{
	struct prefix covered;

	if (prefix_str)
		prefix_copy(&covered, prefix);
	return prefixes_clear_all(vty, AFI_IP6, name, prefix_str ? &covered : NULL);
}

DEFPY (debug_prefix_list_match,
       debug_prefix_list_match_cmd,
       "debug prefix-list WORD$prefix-list match <A.B.C.D/M|X:X::X:X/M> [address-mode$addr_mode]",
       DEBUG_STR
       "Prefix-list test access\n"
       "Name of a prefix list\n"
       "Test prefix for prefix list result\n"
       "Prefix to test in ip prefix-list\n"
       "Prefix to test in ipv6 prefix-list\n"
       "Use address matching mode (PIM RP)\n")
{
	const struct policy_config *config = prefixes_find(vty, prefix_list, false);
	struct policy_prefix_entry entry;
	uint32_t decider;

	if (!config)
		return CMD_WARNING;
	decider = policy_prefix_set_decider(config->prefixes.set, match, !!addr_mode);
	/* the result is for scripts */
	if (decider == POLICY_PREFIX_NONE) {
		vty_out(vty, "prefix-list %s does not take %pFX\n", prefix_list, match);
		return CMD_WARNING;
	}
	policy_prefix_set_entry(config->prefixes.set, decider, &entry);
	vty_out(vty, "prefix-list %s takes %pFX: ", prefix_list, match);
	prefix_say(vty, &entry);
	vty_out(vty, "\n");
	return CMD_SUCCESS;
}

/* ---- the lists of a daemon's own commands ---- */

static uint32_t values_count(const struct policy_config *config)
{
	return config->values.values ? policy_value_set_count(config->values.values) : 0;
}

static uint32_t patterns_count(const struct policy_config *config)
{
	return policy_pattern_set_count(config->values.patterns);
}

static uint32_t numbers_count(const struct policy_config *config)
{
	return policy_number_set_count(config->numbers.set);
}

static const char *mac_say(const struct policy_config *config, uint32_t index, char *buf,
			   size_t len)
{
	bool open;

	snprintfrr(buf, len, "%pEA",
		   (const struct ethaddr *)policy_value_set_member(config->values.values, index,
								   &open));
	return buf;
}

static const char *community_say(const struct policy_config *config, uint32_t index, char *buf,
				 size_t len)
{
	bool open;

	policy_community_say(policy_value_set_member(config->values.values, index, &open), buf,
			     len);
	return buf;
}

static const char *large_community_say(const struct policy_config *config, uint32_t index,
				       char *buf, size_t len)
{
	bool open;

	policy_large_community_say(policy_value_set_member(config->values.values, index, &open),
				   buf, len);
	return buf;
}

static const char *ext_community_say(const struct policy_config *config, uint32_t index, char *buf,
				     size_t len)
{
	const uint8_t *value;
	bool open;

	value = policy_value_set_member(config->values.values, index, &open);
	policy_ext_community_say(value, open, buf, len);
	return buf;
}

static const char *pattern_say(const struct policy_config *config, uint32_t index, char *buf,
			       size_t len)
{
	return policy_pattern_set_text(config->values.patterns, index);
}

static const char *numbers_say(const struct policy_config *config, uint32_t index, char *buf,
			       size_t len)
{
	policy_number_range_say(policy_number_set_range(config->numbers.set, index), buf, len);
	return buf;
}

/* What the lists of one kind have: how many, and the text of each, which may be in buf. */
struct list_members {
	const char *word;
	uint32_t (*count)(const struct policy_config *config);
	const char *(*say)(const struct policy_config *config, uint32_t index, char *buf,
			   size_t len);
};

static const struct list_members macs = { "members", values_count, mac_say };
static const struct list_members communities = { "members", values_count, community_say };
static const struct list_members large_communities = { "members", values_count,
						       large_community_say };
static const struct list_members ext_communities = { "members", values_count, ext_community_say };
static const struct list_members patterns = { "patterns", patterns_count, pattern_say };
/* a range is one member */
static const struct list_members as_numbers = { "members", numbers_count, numbers_say };

/* A list is what the module calls it. */
static const struct list_kind {
	enum policy_kind kind;
	/* of the values that the patterns are for */
	enum policy_kind values;
	const char *word;
	const struct list_members *members;
} list_kinds[] = {
	{ POLICY_MACS, POLICY_MACS, "mac-list", &macs },
	{ POLICY_COMMUNITIES, POLICY_COMMUNITIES, "community-list", &communities },
	{ POLICY_COMMUNITY_PATTERNS, POLICY_COMMUNITIES, "community-regex-list", &patterns },
	{ POLICY_COMMUNITY_NAMED, POLICY_COMMUNITY_NAMED, "community-alias", &communities },
	{ POLICY_LARGE_COMMUNITIES, POLICY_LARGE_COMMUNITIES, "large-community-list",
	  &large_communities },
	{ POLICY_LARGE_COMMUNITY_PATTERNS, POLICY_LARGE_COMMUNITIES, "large-community-regex-list",
	  &patterns },
	{ POLICY_LARGE_COMMUNITY_NAMED, POLICY_LARGE_COMMUNITY_NAMED, "large-community-alias",
	  &large_communities },
	{ POLICY_EXT_COMMUNITIES, POLICY_EXT_COMMUNITIES, "extended-community-list",
	  &ext_communities },
	{ POLICY_EXT_COMMUNITY_PATTERNS, POLICY_EXT_COMMUNITIES, "extended-community-regex-list",
	  &patterns },
	{ POLICY_AS_NUMBERS, POLICY_AS_NUMBERS, "as-number-list", &as_numbers },
};

/* lists is NULL for the text. */
static void list_show(struct vty *vty, const struct list_kind *kind,
		      const struct policy_config *config, json_object *lists)
{
	const struct list_members *members = kind->members;
	const uint32_t count = members->count(config);
	json_object *json = NULL, *array = NULL;
	char buf[POLICY_COMMUNITY_TEXT_MAX];
	const char *text;

	if (lists) {
		json = json_object_new_object();
		array = json_object_new_array();
		json_object_object_add(lists, config->obj.name, json);
		json_object_int_add(json, "count", count);
		json_object_object_add(json, members->word, array);
	} else {
		vty_out(vty, "%s %s: %u %s\n", kind->word, config->obj.name, count, members->word);
	}
	for (uint32_t i = 0; i < count; i++) {
		text = members->say(config, i, buf, sizeof(buf));
		if (lists)
			json_array_string_add(array, text);
		else
			vty_out(vty, "    %s\n", text);
	}
}

int policy_vty_show_lists(struct vty *vty, enum policy_kind kind, const char *name, bool uj)
{
	json_object *json = uj ? json_object_new_object() : NULL, *lists = NULL;
	const struct list_kind *shown;
	const char *word = NULL;
	struct policy_object *obj;
	bool found = false;

	for (size_t i = 0; i < array_size(list_kinds); i++) {
		shown = &list_kinds[i];
		if (shown->values != kind)
			continue;
		if (!word)
			word = shown->word;
		if (json) {
			lists = json_object_new_object();
			json_object_object_add(json, shown->word, lists);
		}
		for (obj = name_next(shown->kind, NULL); obj; obj = name_next(shown->kind, obj)) {
			if (name && !strmatch(obj->name, name))
				continue;
			found = true;
			list_show(vty, shown, policy_config_of(obj), lists);
		}
	}
	assert(word);
	if (name && !found && !json)
		vty_out(vty, "%% Can't find specified %s\n", word);
	vty_json(vty, json);
	return name && !found ? CMD_WARNING : CMD_SUCCESS;
}

DEFPY (show_mac_access_list,
       show_mac_access_list_cmd,
       "show mac access-list [ACCESSLIST_MAC_NAME$name]",
       SHOW_STR
       "mac access lists\n"
       "List mac access lists\n"
       "mac address\n")
{
	vty_out(vty, "%s:\n", frr_protonameinst);
	return policy_vty_show_lists(vty, POLICY_MACS, name, false);
}

/* ---- names ---- */

static void names_complete(enum policy_kind kind, vector comps)
{
	struct policy_object *obj;

	for (obj = name_next(kind, NULL); obj; obj = name_next(kind, obj))
		vector_set(comps, XSTRDUP(MTYPE_COMPLETION, obj->name));
}

static void complete_statement(vector comps, struct cmd_token *token)
{
	names_complete(POLICY_STATEMENT, comps);
}

static void complete_prefixes(vector comps, struct cmd_token *token)
{
	names_complete(POLICY_PREFIXES, comps);
}

static void complete_macs(vector comps, struct cmd_token *token)
{
	names_complete(POLICY_MACS, comps);
}

static void complete_as_numbers(vector comps, struct cmd_token *token)
{
	names_complete(POLICY_AS_NUMBERS, comps);
}

static const struct cmd_variable_handler handlers[] = {
	{ .tokenname = "RMAP_NAME", .completions = complete_statement },
	{ .varname = "prefix_list", .completions = complete_prefixes },
	{ .tokenname = "PREFIXLIST_NAME", .completions = complete_prefixes },
	{ .tokenname = "PREFIXLIST4_NAME", .completions = complete_prefixes },
	{ .tokenname = "PREFIXLIST6_NAME", .completions = complete_prefixes },
	{ .tokenname = "ACCESSLIST_MAC_NAME", .completions = complete_macs },
	{ .tokenname = "AS_NUMBER_LIST_NAME", .completions = complete_as_numbers },
	{ .completions = NULL },
};

void policy_vty_init(void)
{
	cmd_variable_handler_register(handlers);
	debug_install(&policy_dbg);
	debug_install(&policy_dbg_detail);

	install_element(ENABLE_NODE, &show_route_map_cmd);
	install_element(ENABLE_NODE, &show_route_map_unused_cmd);
	install_element(ENABLE_NODE, &clear_route_map_counters_cmd);
	install_element(ENABLE_NODE, &debug_route_map_cmd);
	install_element(CONFIG_NODE, &debug_route_map_cmd);

	install_element(VIEW_NODE, &show_ip_prefix_list_cmd);
	install_element(VIEW_NODE, &show_ip_prefix_list_summary_cmd);
	install_element(VIEW_NODE, &show_ip_prefix_list_detail_cmd);
	install_element(VIEW_NODE, &show_ip_prefix_list_prefix_cmd);
	install_element(ENABLE_NODE, &clear_ip_prefix_list_cmd);
	install_element(VIEW_NODE, &show_ipv6_prefix_list_cmd);
	install_element(VIEW_NODE, &show_ipv6_prefix_list_summary_cmd);
	install_element(VIEW_NODE, &show_ipv6_prefix_list_detail_cmd);
	install_element(VIEW_NODE, &show_ipv6_prefix_list_prefix_cmd);
	install_element(ENABLE_NODE, &clear_ipv6_prefix_list_cmd);
	install_element(VIEW_NODE, &debug_prefix_list_match_cmd);
	install_element(ENABLE_NODE, &show_mac_access_list_cmd);
}
