// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What pimd and pim6d ask a chain of policies and the prefix lists of /policy
 * (pimd/pim_policy_ask.c). Each question about a list is asked of a prefix-list
 * with the same entries too, by the functions that the daemon has for those.
 * Built once for each daemon.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "if.h"
#include "memory.h"
#include "plist.h"
#include "plist_int.h"
#include "policy_chain.h"
#include "policy_check.h"
#include "policy_config.h"
#include "policy_object.h"
#include "policy_prefix_set.h"
#include "prefix.h"

#include "pimd/pimd.h"
#include "pimd/pim_autorp.h"
#include "pimd/pim_iface.h"
#include "pimd/pim_instance.h"
#include "pimd/pim_policy_ask.h"
#include "pimd/pim_policy_clauses.h"
#include "pimd/pim_util.h"

/* its debug flags are read, none is set */
static struct pim_router test_router;
struct pim_router *router = &test_router;

static int failed;

static void check(const char *what, bool ok)
{
	printf("%s: %s\n", what, ok ? "OK" : "failed!");
	if (!ok)
		failed++;
}

struct entry {
	const char *prefix;
	enum policy_prefix_type type;
	uint8_t shortest, longest;
	/* the bounds of the same entry of a prefix-list */
	int ge, le;
};

struct probe {
	const char *address;
	/* the length of the prefix that covers it, 0 for none */
	uint8_t length;
	/* a prefix of the length of a host is taken */
	bool takes;
};

/* The longest prefix first: a prefix-list is asked in this order. */
#if PIM_IPV == 4
static const struct entry entries[] = {
	{ "224.5.5.5/32", POLICY_PREFIX_EXACT },
	{ "224.2.3.0/24", POLICY_PREFIX_LONGER, .ge = 25 },
	{ "224.1.0.0/16", POLICY_PREFIX_EXACT },
	{ "224.2.0.0/16", POLICY_PREFIX_ORLONGER, .le = 32 },
	{ "225.0.0.0/8", POLICY_PREFIX_RANGE, 24, 32, .ge = 24, .le = 32 },
	{ "226.0.0.0/8", POLICY_PREFIX_THROUGH, 0, 24, .le = 24 },
};

static const struct probe probes[] = {
	{ "224.5.5.5", 32, true }, { "224.5.5.4", 0, false },  { "224.2.3.4", 24, true },
	{ "224.2.4.4", 16, true }, { "224.1.0.1", 16, false }, { "225.1.1.1", 8, true },
	{ "226.1.1.1", 8, false }, { "230.0.0.1", 0, false },  { "0.0.0.0", 0, false },
};

static const char *const ranges[] = { "224.2.3.0/25", "224.2.3.0/24", "224.2.0.0/20",
				      "224.2.0.0/15", "225.0.0.0/8",  "224.0.0.0/4" };
#define SOURCE	"192.0.2.1"
#define OTHER	"192.0.2.2"
#define ANY	"0.0.0.0"
#define GROUP	"224.2.3.4"
#define FAMILY	POLICY_FAMILY_IPV4_MULTICAST
#define FOREIGN POLICY_FAMILY_IPV6_MULTICAST
#else
static const struct entry entries[] = {
	{ "ff1e:5::5/128", POLICY_PREFIX_EXACT },
	{ "ff1e:2:3::/48", POLICY_PREFIX_LONGER, .ge = 49 },
	{ "ff1e:1::/32", POLICY_PREFIX_EXACT },
	{ "ff1e:2::/32", POLICY_PREFIX_ORLONGER, .le = 128 },
	{ "ff1e:6::/32", POLICY_PREFIX_RANGE, 64, 128, .ge = 64, .le = 128 },
	{ "ff1e:7::/32", POLICY_PREFIX_THROUGH, 0, 64, .le = 64 },
};

static const struct probe probes[] = {
	{ "ff1e:5::5", 128, true },  { "ff1e:5::4", 0, false },	 { "ff1e:2:3::4", 48, true },
	{ "ff1e:2:4::4", 32, true }, { "ff1e:1::1", 32, false }, { "ff1e:6::1", 32, true },
	{ "ff1e:7::1", 32, false },  { "ff1e:9::1", 0, false },	 { "::", 0, false },
};

static const char *const ranges[] = { "ff1e:2:3::/64", "ff1e:2:3::/48", "ff1e:2::/40",
				      "ff1e:2::/31",   "ff1e:6::/32",	"ff00::/8" };
#define SOURCE	"2001:db8::1"
#define OTHER	"2001:db8::2"
#define ANY	"::"
#define GROUP	"ff1e:2:3::4"
#define FAMILY	POLICY_FAMILY_IPV6_MULTICAST
#define FOREIGN POLICY_FAMILY_IPV4_MULTICAST
#endif

static pim_addr address(const char *text)
{
	pim_addr addr;

	assert(inet_pton(PIM_AF, text, &addr) == 1);
	return addr;
}

/* The list of the name with these entries, in the place of what it had. */
static struct policy_config *list_define(const char *name, const struct entry *entry, size_t count)
{
	struct policy_prefix_builder *builder = policy_prefix_builder_new();
	struct policy_config *list;
	struct prefix prefix;

	for (; count--; entry++) {
		assert(str2prefix(entry->prefix, &prefix));
		assert(policy_prefix_builder_add(builder, &prefix, entry->type, entry->shortest,
						 entry->longest));
	}
	policy_commit_begin();
	list = policy_config_define(POLICY_PREFIXES, name);
	policy_config_prefixes_set(list, policy_prefix_builder_finish(builder, NULL));
	policy_config_settle();
	policy_commit_end();
	return list;
}

static struct prefix_list *old_define(const char *name)
{
	struct prefix_list *plist = prefix_list_get(PIM_AFI, POLICY_SPACE_CONFIG, name);
	const struct entry *entry;

	for (entry = entries; entry < entries + array_size(entries); entry++) {
		struct prefix_list_entry *old = prefix_list_entry_new();

		old->seq = prefix_new_seq_get(plist);
		old->type = PREFIX_PERMIT;
		old->ge = entry->ge;
		old->le = entry->le;
		assert(str2prefix(entry->prefix, &old->prefix));
		policy_object_edit(&plist->obj, NULL, old);
	}
	return plist;
}

static uint64_t hits(const struct policy_config *list)
{
	struct policy_prefix_entry entry;
	uint64_t sum = 0;

	for (uint32_t i = 0; i < policy_prefix_set_count(list->prefixes.set); i++) {
		policy_prefix_set_entry(list->prefixes.set, i, &entry);
		sum += entry.hits;
	}
	return sum;
}

/* The daemon's function for the prefix-list: whether the list covers the address. */
static bool old_covers(struct prefix_list *plist, pim_addr addr)
{
	struct prefix host;

	pim_addr_to_prefix(&host, addr);
	return prefix_list_apply_ext(plist, NULL, &host, true) == PREFIX_PERMIT;
}

static bool old_takes(struct prefix_list *plist, pim_addr addr)
{
	struct pim_interface pim_ifp = { .allow_rp = true,
					 .allow_rp_plist = (char *)prefix_list_name(plist) };

	return pim_is_rp_allowed(&pim_ifp, &addr);
}

static bool old_filtered(struct prefix_list *plist, pim_addr addr)
{
	struct pim_interface pim_ifp = { .boundary_oil_plist = plist };

	return pim_is_group_filtered(&pim_ifp, &addr, NULL);
}

static uint8_t old_rp(struct prefix_list *plist, const struct prefix *group)
{
	const struct prefix_list_entry *entry;

	if (prefix_list_apply_ext(plist, &entry, group, true) == PREFIX_DENY)
		return 0;
	return entry->prefix.prefixlen;
}

/* The length that the list offers for the groups, 0 for none. */
static uint8_t offer(const struct policy_config *list, const struct prefix *group)
{
	uint8_t length = 77;

	if (pim_policy_ask_rp(list, group, &length))
		return length;
	return length == 77 ? 0 : 77;
}

static void list_cases(void)
{
	struct policy_config *list = list_define("LIST", entries, array_size(entries));
	struct prefix_list *plist = old_define("LIST");
	bool covers = true, takes = true, rp = true, dense = true, same = true, counts = true;
	const struct probe *probe;
	struct prefix group;
	uint64_t before;

	for (probe = probes; probe < probes + array_size(probes); probe++) {
		pim_addr addr = address(probe->address);

		before = hits(list);
		covers &= pim_policy_list_covers(list, addr) == !!probe->length;
		counts &= hits(list) == before + !!probe->length;
		before = hits(list);
		takes &= pim_policy_list_takes(list, addr) == probe->takes;
		counts &= hits(list) == before + probe->takes;
		pim_addr_to_prefix(&group, addr);
		before = hits(list);
		rp &= offer(list, &group) == probe->length;
		counts &= hits(list) == before + !!probe->length;
		dense &= pim_policy_ask_dense(list, addr) == !!probe->length;
#if PIM_IPV == 6
		dense &= pim_policy_refuses_embedded_rp(list, addr) == !probe->length;
#endif
		same &= old_covers(plist, addr) == !!probe->length;
		same &= old_takes(plist, addr) == probe->takes;
		same &= old_rp(plist, &group) == probe->length;
		if (PIM_IPV == 4)
			same &= old_filtered(plist, addr) == !probe->length;
	}
	check("a list covers an address whatever lengths its entry has", covers);
	check("a list takes the length of a host or not", takes);
	check("the longest prefix is what a list offers for an RP", rp);
	check("a dense group and an embedded RP are what the list covers", dense);
	check("each question is one hit", counts);
	check("a prefix-list with the same entries answers the same", same);

	same = true;
	for (unsigned int i = 0; i < array_size(ranges); i++) {
		assert(str2prefix(ranges[i], &group));
		same &= offer(list, &group) == old_rp(plist, &group);
	}
	assert(str2prefix(ranges[1], &group));
	check("a range of groups is one of the entry that covers all of it",
	      same && offer(list, &group) == group.prefixlen);
	assert(str2prefix(ranges[array_size(ranges) - 1], &group));
	check("a range that no entry covers has no RP", !offer(list, &group));
}

/* A name that nothing defines, then a list without an entry, and one of the other family. */
static void missing_cases(void)
{
	static const struct entry other = { PIM_IPV == 4 ? "ff00::/8" : "224.0.0.0/4",
					    POLICY_PREFIX_ORLONGER };
	struct policy_object *obj = policy_object_hold_name(POLICY_PREFIXES, 0,
							    POLICY_SPACE_CONFIG, "MISSING");
	struct policy_config *list = policy_config_of(obj);
	pim_addr addr = address(GROUP);
	struct prefix group;

	pim_addr_to_prefix(&group, addr);
	check("a list that nothing defines takes nothing",
	      !pim_policy_list_covers(list, addr) && !pim_policy_list_takes(list, addr) &&
		      !offer(list, &group));
	check("every group may be dense then", pim_policy_ask_dense(list, addr));
#if PIM_IPV == 6
	check("and every group may have its RP inside",
	      !pim_policy_refuses_embedded_rp(list, addr));
#endif

	for (unsigned int i = 0; i < 2; i++) {
		assert(list_define("MISSING", &other, i) == list);
		check(i ? "nor does a list of the other family"
			: "a list without an entry takes nothing",
		      !pim_policy_list_covers(list, addr) && !pim_policy_list_takes(list, addr) &&
			      !offer(list, &group) && !pim_policy_ask_dense(list, addr));
#if PIM_IPV == 6
		check(i ? "one of the other family refuses it too"
			: "one without an entry refuses every RP inside of a group",
		      pim_policy_refuses_embedded_rp(list, addr));
#endif
	}
	policy_object_release(obj);
}

#if PIM_IPV == 4
/* The groups of the list are those of the text: prefixes with a space behind each. */
static bool announces(const struct policy_config *list, const char *expected)
{
	struct autorp_pkt_grp groups[PIM_POLICY_CANDIDATE_GROUPS];
	uint8_t count = pim_policy_candidate_groups(list, groups);
	char text[512] = "";
	size_t len = 0;

	for (unsigned int i = 0; i < count; i++) {
		struct in_addr addr = { .s_addr = groups[i].addr };

		len += snprintfrr(text + len, sizeof(text) - len, "%s%pI4/%u ",
				  groups[i].negprefix || groups[i].reserved ? "!" : "", &addr,
				  groups[i].masklen);
	}
	if (strmatch(text, expected))
		return true;
	printf("   \"%s\" for \"%s\"\n", text, expected);
	return false;
}

static void candidate_cases(void)
{
	static const struct entry mixed[] = {
		{ "225.0.0.0/8", POLICY_PREFIX_ORLONGER }, { "224.1.0.0/16", POLICY_PREFIX_EXACT },
		{ "224.1.0.0/16", POLICY_PREFIX_LONGER },  { "10.0.0.0/8", POLICY_PREFIX_EXACT },
		{ "224.0.0.0/3", POLICY_PREFIX_EXACT },	   { "ff1e::/16", POLICY_PREFIX_EXACT },
		{ "239.1.1.1/32", POLICY_PREFIX_EXACT },   { "224.0.0.0/4", POLICY_PREFIX_EXACT },
		{ "226.0.0.0/8", POLICY_PREFIX_EXACT },
	};
	struct policy_prefix_builder *builder = policy_prefix_builder_new();
	struct autorp_pkt_grp groups[PIM_POLICY_CANDIDATE_GROUPS];
	struct policy_config *list = list_define("CANDIDATE", mixed, array_size(mixed));
	struct policy_object *obj = policy_object_hold_name(POLICY_PREFIXES, 0,
							    POLICY_SPACE_CONFIG, "NOTHING");
	struct prefix prefix;

	check("a candidate announces each multicast prefix once, the longest first",
	      announces(list, "239.1.1.1/32 224.1.0.0/16 225.0.0.0/8 226.0.0.0/8 224.0.0.0/4 "));
	check("no group of a list that nothing defines", announces(policy_config_of(obj), ""));
	policy_object_release(obj);

	/* 224.0.0.0/16 to 224.255.0.0/16, 225.0.0.0/16 and the one that covers them all */
	for (unsigned int i = 0; i <= 256; i++) {
		prefix = (struct prefix){ .family = AF_INET, .prefixlen = 16 };
		prefix.u.prefix4.s_addr = htonl(0xe0000000 + (i << 16));
		assert(policy_prefix_builder_add(builder, &prefix, POLICY_PREFIX_EXACT, 0, 0));
	}
	assert(str2prefix("224.0.0.0/4", &prefix));
	assert(policy_prefix_builder_add(builder, &prefix, POLICY_PREFIX_EXACT, 0, 0));
	policy_commit_begin();
	policy_config_prefixes_set(list, policy_prefix_builder_finish(builder, NULL));
	policy_config_settle();
	policy_commit_end();
	check("as many as the message has room for",
	      pim_policy_candidate_groups(list, groups) == PIM_POLICY_CANDIDATE_GROUPS &&
		      groups[0].addr == htonl(0xe0000000) &&
		      groups[PIM_POLICY_CANDIDATE_GROUPS - 1].addr == htonl(0xe0fe0000));
}
#endif

/* The values of the one entry of a statement, NULL for a condition that it has not. */
struct content {
	const char *source, *group, *interface, *source_interface;
	const char *source_list, *group_list;
	uint32_t families;
};

static void condition_address(struct policy_builder *builder,
			      const struct policy_condition_type *type, const char *text)
{
	struct ipaddr *value;

	if (!text)
		return;
	value = pim_policy_value_new(sizeof(*value));
	assert(!str2ipaddr(text, value));
	policy_builder_condition(builder, type, value);
}

static void condition_interface(struct policy_builder *builder,
				const struct policy_condition_type *type, const char *text)
{
	char *value;

	if (!text)
		return;
	value = pim_policy_value_new(strlen(text) + 1);
	memcpy(value, text, strlen(text));
	policy_builder_condition(builder, type, value);
}

static void condition_list(struct policy_builder *builder,
			   const struct policy_condition_type *type, const char *name)
{
	if (name)
		policy_builder_condition(builder, type,
					 &policy_config_find(POLICY_PREFIXES, name)->prefixes);
}

/* The statement accepts what its entry has and leaves everything else open. */
static void define(const char *name, const struct content *content)
{
	struct policy_builder *builder = policy_builder_new();

	policy_builder_entry(builder, "one", POLICY_ACCEPT);
	if (content->families)
		policy_builder_families(builder, content->families);
	condition_address(builder, &pim_policy_source_address, content->source);
	condition_address(builder, &pim_policy_group_address, content->group);
	condition_list(builder, &pim_policy_source_prefix_list, content->source_list);
	condition_list(builder, &pim_policy_group_prefix_list, content->group_list);
	condition_interface(builder, &pim_policy_interface, content->interface);
	condition_interface(builder, &pim_policy_source_interface, content->source_interface);
	policy_commit_begin();
	policy_config_statement_set(policy_config_define(POLICY_STATEMENT, name),
				    policy_builder_finish(builder), NULL);
	policy_config_settle();
	policy_commit_end();
}

static struct interface in = { .name = "in" }, from = { .name = "from" };

static bool passes(const struct policy_chain *chain, const char *source, const char *group,
		   const struct interface *interface, const struct interface *source_interface)
{
	struct prefix_sg sg = { .family = PIM_AF, .prefixlen = PIM_MAX_BITLEN };

	assert(!str2ipaddr(source, &sg.src));
	assert(!str2ipaddr(group, &sg.grp));
	return pim_policy_ask_filter(chain, &sg, interface, source_interface);
}

static struct policy_chain *chain_of(const char *first, const char *second)
{
	const char *const names[] = { first, second };

	return policy_chain_hold_names(POLICY_STATEMENT, names, second ? 2 : 1);
}

static void filter_cases(void)
{
	struct policy_chain *chain = chain_of("FILTER", NULL), *two;

	check("a name that nothing defines lets nothing through",
	      !passes(chain, SOURCE, GROUP, &in, &from));

	define("FILTER", &(struct content){ .source = SOURCE });
	check("a source, and no join for all of them",
	      passes(chain, SOURCE, GROUP, &in, &from) &&
		      !passes(chain, OTHER, GROUP, &in, &from) &&
		      !passes(chain, ANY, GROUP, &in, &from));
	define("FILTER", &(struct content){ .source = ANY, .group = GROUP });
	check("the source 0 is a join for all sources",
	      passes(chain, ANY, GROUP, &in, &from) && !passes(chain, SOURCE, GROUP, &in, &from));
	define("FILTER", &(struct content){ .group = GROUP });
	check("a group", passes(chain, SOURCE, GROUP, NULL, NULL) &&
				 !passes(chain, SOURCE, probes[0].address, NULL, NULL));

	define("FILTER", &(struct content){ .group_list = "LIST" });
	check("a list of groups covers an address whatever lengths its entry has",
	      passes(chain, SOURCE, GROUP, NULL, NULL) &&
		      passes(chain, SOURCE, probes[4].address, NULL, NULL) &&
		      !passes(chain, SOURCE, probes[7].address, NULL, NULL));
	define("FILTER", &(struct content){ .source_list = "LIST" });
	check("a list of sources is not asked for the group",
	      !passes(chain, SOURCE, GROUP, NULL, NULL) && passes(chain, GROUP, GROUP, NULL, NULL));

	define("FILTER", &(struct content){ .interface = "in" });
	check("where the join came in", passes(chain, SOURCE, GROUP, &in, &from) &&
						!passes(chain, SOURCE, GROUP, &from, &in) &&
						!passes(chain, SOURCE, GROUP, NULL, &in));
	define("FILTER", &(struct content){ .source_interface = "from" });
	check("where the source is", passes(chain, SOURCE, GROUP, &in, &from) &&
					     !passes(chain, SOURCE, GROUP, &from, &in) &&
					     !passes(chain, SOURCE, GROUP, &from, NULL));

	define("FILTER", &(struct content){ .families = 1U << FAMILY });
	check("the family is that of the daemon", passes(chain, SOURCE, GROUP, NULL, NULL));
	define("FILTER", &(struct content){ .families = 1U << FOREIGN });
	check("an entry of the other family is not asked",
	      !passes(chain, SOURCE, GROUP, NULL, NULL));
	policy_chain_release(chain);
	two = chain_of("SOURCE", "GROUP");
	define("SOURCE", &(struct content){ .source = SOURCE });
	define("GROUP", &(struct content){ .group = GROUP });
	check("what one policy leaves open the next one decides",
	      passes(two, SOURCE, probes[0].address, NULL, NULL) &&
		      passes(two, OTHER, GROUP, NULL, NULL) &&
		      !passes(two, OTHER, probes[0].address, NULL, NULL));
	policy_chain_release(two);
}

int main(int argc, char **argv)
{
	prefix_list_init();
	list_cases();
	missing_cases();
#if PIM_IPV == 4
	candidate_cases();
#endif
	filter_cases();
	policy_config_end();
	prefix_list_delete(prefix_list_lookup(PIM_AFI, "LIST"));
	printf("end.\n");
	/* a leak report at exit ends the program without a flush */
	fflush(stdout);
	return failed ? 1 : 0;
}
