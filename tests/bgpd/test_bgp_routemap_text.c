// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What the rules of bgpd get from the configuration: every clause of the
 * inventory that bgpd applies, with each of its operands, is committed, and
 * the entry has the rule of the clause with the text the rule compiles.
 * Then each clause is given other operands, or goes.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "debug.h"
#include "filter.h"
#include "lib_vty.h"
#include "northbound.h"
#include "printfrr.h"
#include "privs.h"
#include "qobj.h"
#include "routemap.h"
#include "routemap_clauses.h"
#include "vty.h"
#include "yang.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_model.h"
#include "bgpd/bgp_network.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_routemap_nb.h"

/* need these to link in libbgp */
struct zebra_privs_t bgpd_privs = {};
struct event_loop *master;

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

#define RM "frr-route-map:"
#define BG "frr-bgp-route-map:"

/* The operands of a clause, as paths below its container, and the rule text. */
struct sample {
	bool set;
	const char *clause;
	struct {
		const char *path;
		const char *value;
	} operands[3];
	/* NULL: the rule has no text */
	const char *text;
};

static const struct sample samples[] = {
	{ false, RM "interface", { { "interface", "eth0" } }, "eth0" },
	{ false, RM "ipv4-address-list", { { "list-name", "A" } }, "A" },
	{ false, RM "ipv4-prefix-list", { { "list-name", "P" } }, "P" },
	{ false, RM "ipv4-next-hop-list", { { "list-name", "A" } }, "A" },
	{ false, RM "ipv4-next-hop-prefix-list", { { "list-name", "P" } }, "P" },
	{ false, RM "ipv4-next-hop-type", { { "ipv4-next-hop-type", "blackhole" } }, "blackhole" },
	{ false, RM "ipv6-address-list", { { "list-name", "A" } }, "A" },
	{ false, RM "ipv6-prefix-list", { { "list-name", "P" } }, "P" },
	{ false, RM "ipv6-next-hop-list", { { "list-name", "A" } }, "A" },
	{ false, RM "ipv6-next-hop-prefix-list", { { "list-name", "P" } }, "P" },
	{ false, RM "ipv6-next-hop-type", { { "ipv6-next-hop-type", "blackhole" } }, "blackhole" },
	{ false, RM "match-metric", { { "metric", "7" } }, "7" },
	{ false, RM "match-tag", { { "tag", "8" } }, "8" },
	{ true, RM "ipv4-next-hop", { { "ipv4-address", "192.0.2.1" } }, "192.0.2.1" },
	{ true, RM "ipv6-next-hop", { { "ipv6-address", "fe80::1" } }, "fe80::1" },
	{ true, RM "set-metric", { { "value", "10" } }, "10" },
	{ true, RM "set-metric", { { "add-metric", "11" } }, "+11" },
	{ true, RM "set-metric", { { "subtract-metric", "12" } }, "-12" },
	{ true, RM "set-metric", { { "use-round-trip-time", "true" } }, "rtt" },
	{ true, RM "set-metric", { { "add-round-trip-time", "true" } }, "+rtt" },
	{ true, RM "set-metric", { { "subtract-round-trip-time", "true" } }, "-rtt" },
	{ true, RM "set-metric", { { "use-igp", "true" } }, "igp" },
	{ true, RM "set-metric", { { "use-aigp", "true" } }, "aigp" },
	{ true, RM "set-tag", { { "tag", "9" } }, "9" },
	{ true, RM "set-sr-te-color", { { "policy", "100" } }, "100" },

	{ false, BG "match-alias", { { BG "alias", "one" } }, "one" },
	{ false, BG "match-vpn-dataplane", { { BG "vpn-dataplane", "mpls" } }, "mpls" },
	{ false, BG "match-local-preference", { { BG "local-preference", "150" } }, "150" },
	{ false, BG "match-origin", { { BG "origin", "egp" } }, "egp" },
	{ false, BG "rpki-extcommunity", { { BG "rpki-extcommunity", "valid" } }, "valid" },
	{ false, BG "probability", { { BG "probability", "50" } }, "50" },
	{ false, BG "source-vrf", { { BG "source-vrf", "red" } }, "red" },
	{ false, BG "peer", { { BG "peer-ipv4-address", "192.0.2.2" } }, "192.0.2.2" },
	{ false, BG "peer", { { BG "peer-interface", "eth1" } }, "eth1" },
	{ false, BG "peer", { { BG "peer-ipv6-address", "2001:db8::2" } }, "2001:db8::2" },
	{ false, BG "peer", { { BG "peer-local", "true" } }, "local" },
	{ false, BG "src-peer", { { BG "src-peer-ipv4-address", "192.0.2.3" } }, "192.0.2.3" },
	{ false, BG "src-peer", { { BG "src-peer-interface", "eth2" } }, "eth2" },
	{ false, BG "src-peer", { { BG "src-peer-ipv6-address", "2001:db8::3" } }, "2001:db8::3" },
	{ false, BG "mac-address-list", { { BG "list-name", "M" } }, "M" },
	{ false, BG "ip-route-source", { { BG "list-name", "A" } }, "A" },
	{ false, BG "ip-route-source-prefix-list", { { BG "list-name", "P" } }, "P" },
	{ false, BG "evpn-route-type", { { BG "evpn-route-type", "prefix" } }, "prefix" },
	{ false, BG "evpn-default-route", { { BG "evpn-default-route", NULL } }, NULL },
	{ false, BG "evpn-vni", { { BG "evpn-vni", "1000" } }, "1000" },
	{ false, BG "evpn-l2vni", { { BG "evpn-l2vni", "1001" } }, "1001" },
	{ false, BG "evpn-l3vni", { { BG "evpn-l3vni", "1002" } }, "1002" },
	{ false, BG "evpn-rt2-mpls-label1", { { BG "evpn-rt2-mpls-label1", "1003" } }, "1003" },
	{ false, BG "evpn-rt2-mpls-label2", { { BG "evpn-rt2-mpls-label2", "1004" } }, "1004" },
	{ false, BG "evpn-rt5-mpls-label", { { BG "evpn-rt5-mpls-label", "1005" } }, "1005" },
	{ false, BG "evpn-rd", { { BG "route-distinguisher", "65001:100" } }, "65001:100" },
	{ false, BG "match-community", { { BG "comm-list/comm-list-name", "C" } }, "C" },
	{ false,
	  BG "match-community",
	  { { BG "comm-list/comm-list-name", "C" },
	    { BG "comm-list/comm-list-name-exact-match", "true" } },
	  "C exact-match" },
	{ false,
	  BG "match-community",
	  { { BG "comm-list/comm-list-name", "C" }, { BG "comm-list/comm-list-name-any", "true" } },
	  "C any" },
	{ false,
	  BG "match-community",
	  { { BG "comm-list/comm-list-name", "C" },
	    { BG "comm-list/comm-list-name-exact-match", "false" },
	    { BG "comm-list/comm-list-name-any", "false" } },
	  "C" },
	{ false, BG "match-community-limit", { { BG "community-limit", "5" } }, "5" },
	{ false,
	  BG "match-large-community",
	  { { BG "comm-list/comm-list-name", "L" }, { BG "comm-list/comm-list-name-any", "true" } },
	  "L any" },
	{ false,
	  BG "match-extcommunity",
	  { { BG "comm-list/comm-list-name", "E" },
	    { BG "comm-list/comm-list-name-exact-match", "true" } },
	  "E exact-match" },
	{ false, BG "match-extcommunity-limit", { { BG "extcommunity-limit", "6" } }, "6" },
	{ false, BG "as-path-list", { { BG "list-name", "S" } }, "S" },
	{ false, BG "match-as-path-count", { { BG "as-path-count", "4" } }, "4" },
	{ false, BG "ipv4-nexthop", { { BG "ipv4-address", "192.0.2.4" } }, "192.0.2.4" },
	{ false, BG "ipv6-nexthop", { { BG "ipv6-address", "2001:db8::4" } }, "2001:db8::4" },
	{ false, BG "source-protocol", { { BG "source-protocol", "static" } }, "static" },
	{ true, BG "distance", { { BG "distance", "30" } }, "30" },
	{ true, BG "set-extcommunity-none", { { BG "extcommunity-none", "true" } }, "none" },
	{ true, BG "set-extcommunity-rt", { { BG "extcommunity-rt", "65001:1" } }, "65001:1" },
	{ true,
	  BG "set-extcommunity-nt",
	  { { BG "extcommunity-nt", "192.0.2.1:0" } },
	  "192.0.2.1:0" },
	{ true, BG "set-extcommunity-soo", { { BG "extcommunity-soo", "65001:2" } }, "65001:2" },
	{ true,
	  BG "set-extcommunity-lb",
	  { { BG "extcommunity-lb/lb-type", "explicit-bandwidth" },
	    { BG "extcommunity-lb/bandwidth", "100" } },
	  "100" },
	{ true,
	  BG "set-extcommunity-lb",
	  { { BG "extcommunity-lb/lb-type", "cumulative-bandwidth" },
	    { BG "extcommunity-lb/two-octet-as-specific", "true" } },
	  "cumulative non-transitive" },
	{ true,
	  BG "set-extcommunity-lb",
	  { { BG "extcommunity-lb/lb-type", "computed-bandwidth" } },
	  "num-multipaths" },
	{ true, BG "set-extcommunity-color", { { BG "extcommunity-color", "01:100" } }, "01:100" },
	{ true, BG "set-ipv4-nexthop", { { BG "ipv4-nexthop", "peer-address" } }, "peer-address" },
	{ true, BG "ipv4-vpn-address", { { BG "ipv4-address", "192.0.2.5" } }, "192.0.2.5" },
	{ true, BG "ipv6-nexthop-global", { { BG "ipv6-address", "2001:db8::5" } }, "2001:db8::5" },
	{ true, BG "ipv6-prefer-global", { { BG "preference", "true" } }, NULL },
	{ true, BG "ipv6-peer-address", { { BG "preference", "true" } }, NULL },
	{ true, BG "ipv6-vpn-address", { { BG "ipv6-address", "2001:db8::6" } }, "2001:db8::6" },
	{ true, BG "label-index", { { BG "label-index", "3" } }, "3" },
	{ true, BG "set-local-preference", { { BG "local-pref", "+20" } }, "+20" },
	{ true, BG "set-origin", { { BG "origin", "igp" } }, "igp" },
	{ true, BG "weight", { { BG "weight", "40" } }, "40" },
	{ true, BG "originator-id", { { BG "originator-id", "192.0.2.6" } }, "192.0.2.6" },
	{ true, BG "table", { { BG "table", "50" } }, "50" },
	{ true, BG "atomic-aggregate", { { BG "atomic-aggregate", NULL } }, NULL },
	{ true, BG "aigp-metric", { { BG "aigp-metric", "igp-metric" } }, "igp-metric" },
	{ true, BG "as-path-prepend", { { BG "prepend-as-path", "65001 65001" } }, "65001 65001" },
	{ true, BG "as-path-prepend", { { BG "last-as", "3" } }, "last-as 3" },
	{ true, BG "as-path-exclude", { { BG "exclude-as-path", "65002" } }, "65002" },
	{ true,
	  BG "as-path-replace",
	  { { BG "replace-as-path", "as-path-access-list S" } },
	  "as-path-access-list S" },
	{ true, BG "set-community", { { BG "community-none", "true" } }, "none" },
	{ true,
	  BG "set-community",
	  { { BG "community-string", "65001:1 additive" } },
	  "65001:1 additive" },
	{ true, BG "set-large-community", { { BG "large-community-none", "true" } }, "none" },
	{ true, BG "set-large-community", { { BG "large-community-string", "1:2:3" } }, "1:2:3" },
	{ true,
	  BG "aggregator",
	  { { BG "aggregator/aggregator-asn", "65003" },
	    { BG "aggregator/aggregator-address", "192.0.2.7" } },
	  "65003 192.0.2.7" },
	{ true, BG "comm-list-add", { { BG "comm-list-name-add", "C" } }, "C add" },
	{ true, BG "comm-list-delete", { { BG "comm-list-name-delete", "C" } }, "C delete" },
	{ true, BG "comm-list-replace", { { BG "comm-list-name-replace", "C" } }, "C replace" },
	{ true, BG "large-comm-list-delete", { { BG "comm-list-name", "L" } }, "L" },
	{ true, BG "extended-comm-list-delete", { { BG "comm-list-name", "E" } }, "E" },
	{ true,
	  BG "set-evpn-gateway-ip-ipv4",
	  { { BG "evpn-gateway-ip-ipv4", "192.0.2.8" } },
	  "192.0.2.8" },
	{ true,
	  BG "set-evpn-gateway-ip-ipv6",
	  { { BG "evpn-gateway-ip-ipv6", "2001:db8::8" } },
	  "2001:db8::8" },
	{ true, BG "set-evpn-l2vni", { { BG "evpn-l2vni", "2001" } }, "2001" },
	{ true, BG "set-evpn-l3vni", { { BG "evpn-l3vni", "2002" } }, "2002" },
	{ true, BG "set-evpn-rt2-mpls-label1", { { BG "evpn-rt2-mpls-label1", "2003" } }, "2003" },
	{ true, BG "set-evpn-rt2-mpls-label2", { { BG "evpn-rt2-mpls-label2", "none" } }, "none" },
	{ true, BG "set-evpn-rt5-mpls-label", { { BG "evpn-rt5-mpls-label", "2005" } }, "2005" },
	{ true,
	  BG "set-extcommunity-evpn-rmac",
	  { { BG "extcommunity-evpn-rmac", "02:00:00:00:00:01" } },
	  "02:00:00:00:00:01" },
	{ true,
	  BG "set-l3vpn-nexthop-encapsulation",
	  { { BG "l3vpn-nexthop-encapsulation", "gre" } },
	  "gre" },
};

/* Not here: their rules are installed with a module or a build option. */
static const char *const elsewhere[] = { BG "rpki", BG "aspa", BG "match-script" };

static void edit(struct nb_config *candidate, enum nb_operation op, const char *xpath,
		 const char *value)
{
	if (nb_candidate_edit_config_change(candidate, op, xpath, value, false) == NB_CHANGE_OK)
		return;
	printf("   failed: %s\n", xpath);
	failed = 1;
}

static int commit(struct nb_config *candidate, bool wanted)
{
	struct nb_context context = { .client = NB_CLIENT_NONE };
	char errmsg[BUFSIZ] = "";
	int ret;

	ret = nb_candidate_commit(context, candidate, errmsg, sizeof(errmsg));
	if (wanted && ret != NB_OK)
		printf("   refused (%d): %s\n", ret, errmsg);
	nb_config_free(candidate);
	return ret;
}

static void clause_xpath(char *xpath, size_t len, unsigned int seq, const struct sample *sample)
{
	snprintfrr(xpath, len,
		   "/frr-route-map:lib/route-map[name='T']/entry[sequence='%u']/%s[%s='%s']", seq,
		   sample->set ? "set-action" : "match-condition",
		   sample->set ? "action" : "condition", sample->clause);
}

static void sample_edit(struct nb_config *candidate, unsigned int seq, const struct sample *sample)
{
	char clause[512], xpath[XPATH_MAXLEN];
	unsigned int i;

	snprintfrr(xpath, sizeof(xpath),
		   "/frr-route-map:lib/route-map[name='T']/entry[sequence='%u']/action", seq);
	edit(candidate, NB_OP_MODIFY, xpath, "permit");
	clause_xpath(clause, sizeof(clause), seq, sample);
	for (i = 0; i < array_size(sample->operands) && sample->operands[i].path; i++) {
		snprintfrr(xpath, sizeof(xpath), "%s/%s/%s", clause,
			   sample->set ? "rmap-set-action" : "rmap-match-condition",
			   sample->operands[i].path);
		edit(candidate, NB_OP_MODIFY, xpath, sample->operands[i].value);
	}
}

/* The entry seq has the rule of sample and no other. */
static bool sample_holds(unsigned int seq, const struct sample *sample)
{
	const struct routemap_clause *row = routemap_clause_by_value(sample->clause);
	struct route_map *map = route_map_lookup_by_name("T");
	const struct route_map_rule *rule = NULL;
	struct route_map_index *entry;
	const char *text;

	for (entry = map ? map->head : NULL; entry; entry = entry->next)
		if (entry->pref == (int)seq)
			break;
	if (entry)
		rule = sample->set ? entry->set_list.head : entry->match_list.head;
	if (!row || !rule || rule->next ||
	    (sample->set ? entry->match_list.head : entry->set_list.head)) {
		printf("   %s: %s\n", sample->clause, rule ? "another rule beside it" : "no rule");
		return false;
	}
	text = rule->rule_str;
	if (!strcmp(rule->cmd->str, row->rule) &&
	    (text == sample->text || (text && sample->text && !strcmp(text, sample->text))))
		return true;
	printf("   %s: the rule \"%s\" has \"%s\", not \"%s\"\n", sample->clause, rule->cmd->str,
	       text ?: "(null)", sample->text ?: "(null)");
	return false;
}

static bool all_hold(size_t shift)
{
	bool ok = true;

	for (size_t i = 0; i < array_size(samples); i++)
		ok &= sample_holds(10 * (i + 1), &samples[(i + shift) % array_size(samples)]);
	return ok;
}

static void every_row_case(void)
{
	bool ok = true;

	for (size_t r = 0; r < routemap_clauses_count; r++) {
		const struct routemap_clause *row = &routemap_clauses[r];
		char clause[128];
		bool found = false;

		if (!CHECK_FLAG(row->daemons, ROUTEMAP_DAEMON_BGPD))
			continue;
		snprintfrr(clause, sizeof(clause), "%s:%s", row->module, row->identity);
		for (size_t i = 0; i < array_size(samples); i++)
			found |= !strcmp(samples[i].clause, clause) &&
				 samples[i].set == (row->kind == ROUTEMAP_CLAUSE_SET);
		for (size_t i = 0; i < array_size(elsewhere); i++)
			found |= !strcmp(elsewhere[i], clause);
		if (!found)
			printf("   %s has no sample\n", clause);
		ok &= found;
	}
	check("text: every clause that bgpd applies has a sample", ok);
}

static void text_cases(void)
{
	struct nb_config *candidate = nb_config_dup(running_config);
	char xpath[XPATH_MAXLEN];
	bool ok = true;

	for (size_t i = 0; i < array_size(samples); i++)
		sample_edit(candidate, 10 * (i + 1), &samples[i]);
	check("text: a commit with every clause is taken", commit(candidate, true) == NB_OK);
	check("text: each entry has the rule and the text of its clause", all_hold(0));

	/* each entry takes the clause of the next one: another, or the same with another operand */
	candidate = nb_config_dup(running_config);
	for (size_t i = 0; i < array_size(samples); i++) {
		clause_xpath(xpath, sizeof(xpath), 10 * (i + 1), &samples[i]);
		edit(candidate, NB_OP_DESTROY, xpath, NULL);
		sample_edit(candidate, 10 * (i + 1), &samples[(i + 1) % array_size(samples)]);
	}
	check("text: a commit that exchanges every clause is taken",
	      commit(candidate, true) == NB_OK);
	check("text: each entry has the rule and the text of its new clause", all_hold(1));

	candidate = nb_config_dup(running_config);
	for (size_t i = 0; i < array_size(samples); i++) {
		clause_xpath(xpath, sizeof(xpath), 10 * (i + 1),
			     &samples[(i + 1) % array_size(samples)]);
		edit(candidate, NB_OP_DESTROY, xpath, NULL);
	}
	commit(candidate, true);
	for (struct route_map_index *entry = route_map_lookup_by_name("T")->head; entry;
	     entry = entry->next)
		ok &= !entry->match_list.head && !entry->set_list.head;
	check("text: an entry whose clause goes has no rule", ok);
}

/* A value that its leaf takes and the rule does not. */
static void refused_cases(void)
{
	static const struct sample refused[] = {
		{ false, BG "match-alias", { { BG "alias", "65001:1" } } },
		{ false, BG "evpn-rd", { { BG "route-distinguisher", "6:00:11:22:33:44:55" } } },
		{ true, BG "set-extcommunity-rt", { { BG "extcommunity-rt", "junk" } } },
		{ true, BG "set-extcommunity-nt", { { BG "extcommunity-nt", "junk" } } },
		{ true, BG "set-extcommunity-soo", { { BG "extcommunity-soo", "junk" } } },
		{ true, BG "ipv6-nexthop-global", { { BG "ipv6-address", "fe80::1" } } },
		{ true, BG "ipv6-nexthop-global", { { BG "ipv6-address", "ff02::1" } } },
		{ true, BG "ipv6-nexthop-global", { { BG "ipv6-address", "::" } } },
		{ true, BG "as-path-replace", { { BG "replace-as-path", "junk" } } },
		{ true, RM "set-metric", { { "add-metric", "0" } } },
		{ true, RM "set-metric", { { "subtract-metric", "0" } } },
		{ true, RM "ipv6-next-hop", { { "ipv6-address", "2001:db8::1" } } },
		{ true, RM "ipv4-next-hop", { { "ipv4-address", "0.0.0.0" } } },
		{ true, RM "ipv4-next-hop", { { "ipv4-address", "224.0.0.1" } } },
	};
	/* a text that no check but the compile of the rule refuses */
	static const struct sample late[] = {
		{ true, BG "set-community", { { BG "community-string", "junk" } } },
		{ true, BG "set-large-community", { { BG "large-community-string", "junk" } } },
		{ true, BG "as-path-prepend", { { BG "prepend-as-path", "junk" } } },
		{ true, BG "set-local-preference", { { BG "local-pref", "junk" } } },
	};
	struct nb_config *candidate;
	bool ok = true;

	for (size_t i = 0; i < array_size(refused); i++) {
		candidate = nb_config_dup(running_config);
		sample_edit(candidate, 5, &refused[i]);
		if (commit(candidate, false) == NB_ERR_VALIDATION)
			continue;
		printf("   %s %s is taken\n", refused[i].clause, refused[i].operands[0].value);
		ok = false;
	}
	check("refused: a value that the rule cannot have", ok);
	ok = true;
	for (size_t i = 0; i < array_size(late); i++) {
		candidate = nb_config_dup(running_config);
		sample_edit(candidate, 5, &late[i]);
		if (commit(candidate, false) == NB_ERR_VALIDATION)
			continue;
		printf("   %s %s is taken\n", late[i].clause, late[i].operands[0].value);
		ok = false;
	}
	check("refused: a text that the rule does not compile", ok);
}

static const struct frr_yang_module_info *const modules[] = {
	&frr_filter_info,
	&frr_route_map_info,
	&frr_bgp_route_map_info,
	/* frr-bgp: bgpd reads its profile defaults from it */
	&frr_bgp_cli_info,
	&frr_bgp_policy_cli_info,
};

int main(void)
{
	/* what was printed stays when a sanitizer ends the program */
	setvbuf(stdout, NULL, _IOLBF, 0);
	qobj_init();
	cmd_init(1);
	cmd_hostname_set("test");
	master = event_master_create("test bgp routemap text");
	/* the order of frr_init: nb_init installs its debugs into debug_init's list */
	vty_init(master, false);
	lib_cmd_init();
	debug_init();
	nb_init(master, modules, array_size(modules), false);
	bgp_master_init(master, BGP_SOCKET_SNDBUF_SIZE, list_new());
	bgp_attr_init();
	bgp_route_map_init();

	every_row_case();
	text_cases();
	refused_cases();

	printf("end.\n");
	/* a leak report at exit ends the program without a flush */
	fflush(stdout);
	return failed;
}
