// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The rules and classic adapters of the commands that act on the process,
 * of the two BGP commands of an interface and of the shutdown of an
 * instance with a message (see test_bgp_instance_cfg_rules.c and its
 * header). Every rule with each of its results and its exact text, and
 * every adapter on what it reads, which it leaves as it was.
 */

#include <zebra.h>

#include "if.h"
#include "printfrr.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_instance_cfg.h"
#include "bgpd/bgp_process_cfg.h"

#include "tests/bgpd/test_bgp_instance_cfg_rules.h"

#define TOO_LONG "% Shutdown message size exceeded 255\n"

/* The rule of the shutdown message: the bytes of the message. */
static void shutdown_message_rule_case(size_t len, enum bgp_cfg_result want, const char *text)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	char name[96];

	snprintfrr(name, sizeof(name), "shutdown message rule: %zu bytes", len);
	rules_begin(name);
	rules_due("the result", bgp_shutdown_message_rule(len, &out), want);
	rules_text_due(&out, text);
	rules_end();
}

/*
 * Its adapter on a message of len bytes, or on none (has_msg false). The
 * message is not changed.
 */
static void shutdown_message_check_case(bool has_msg, size_t len, enum bgp_cfg_result want,
					const char *text)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	char msg[400], msg_before[400];
	char name[96];

	assert(len < sizeof(msg));
	memset(msg, 'm', len);
	msg[len] = '\0';
	memcpy(msg_before, msg, sizeof(msg));

	if (has_msg)
		snprintfrr(name, sizeof(name), "shutdown message check: %zu bytes", len);
	else
		snprintfrr(name, sizeof(name), "shutdown message check: no message");
	rules_begin(name);
	rules_due("the result",
		  bgp_instance_shutdown_message_set_check(has_msg ? msg : NULL, &out), want);
	rules_text_due(&out, text);
	rules_due("the message being changed", memcmp(msg, msg_before, len + 1) != 0, false);
	rules_end();
}

#define NOT_THERE "Default BGP instance is not there\n"

/* The rule of the default instance: whether the process has one to use. */
static void default_instance_rule_case(const char *name, bool usable, enum bgp_cfg_result want,
				       const char *text)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;

	rules_begin(name);
	rules_due("the result", bgp_default_instance_rule(usable, &out), want);
	rules_text_due(&out, text);
	rules_end();
}

/*
 * The adapter of the two commands of the local MAC on a default instance,
 * hidden or not, which it leaves as it was, and on none.
 */
static void local_mac_check_case(const char *name, bool there, bool hidden,
				 enum bgp_cfg_result want, const char *text)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	/* static: the structure is large */
	static struct bgp bgp, bgp_before;

	rules_begin(name);
	memset(&bgp, 0, sizeof(bgp));
	bgp.inst_type = BGP_INSTANCE_TYPE_DEFAULT;
	/* another flag of the instance, which the question does not ask for */
	SET_FLAG(bgp.flags, BGP_FLAG_SHUTDOWN);
	if (hidden)
		SET_FLAG(bgp.flags, BGP_FLAG_INSTANCE_HIDDEN);
	memcpy(&bgp_before, &bgp, sizeof(bgp));

	rules_due("the result", bgp_process_local_mac_check(there ? &bgp : NULL, &out), want);
	rules_text_due(&out, text);
	rules_due("the instance being changed", memcmp(&bgp, &bgp_before, sizeof(bgp)) != 0, false);
	rules_end();
}

#define INVALID "Invalid community format\n"

/* The rule of the alias: what the text of the community parses as. */
static void community_alias_rule_case(const char *name, bool is_community, bool is_large_community,
				      enum bgp_cfg_result want, const char *text)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;

	rules_begin(name);
	rules_due("the result", bgp_community_alias_rule(is_community, is_large_community, &out),
		  want);
	rules_text_due(&out, text);
	rules_end();
}

/* Its adapter on a text, which it leaves as it was. */
static void community_alias_check_case(const char *community, enum bgp_cfg_result want,
				       const char *text)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	char given[64], given_before[64];
	char name[128];

	strlcpy(given, community, sizeof(given));
	memcpy(given_before, given, sizeof(given));
	snprintfrr(name, sizeof(name), "community alias check: %s", community);
	rules_begin(name);
	rules_due("the result", bgp_process_community_alias_check(given, &out), want);
	rules_text_due(&out, text);
	rules_due("the text of the community being changed",
		  memcmp(given, given_before, sizeof(given)) != 0, false);
	rules_end();
}

/* The rule of the BGP data of an interface. */
static void interface_rule_case(const char *name, bool has_data, const char *ifname,
				enum bgp_cfg_result want, const char *text)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;

	rules_begin(name);
	rules_due("the result", bgp_interface_bgp_data_rule(has_data, ifname, &out), want);
	rules_text_due(&out, text);
	rules_end();
}

/*
 * Its adapter on an interface with BGP data or without. Neither the
 * interface nor its BGP data changes.
 */
static void interface_check_case(const char *name, bool has_data, enum bgp_cfg_result want,
				 const char *text)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	struct bgp_interface data = { .flags = BGP_INTERFACE_MPLS_BGP_FORWARDING };
	struct bgp_interface data_before = data;
	/* static: the structure is large */
	static struct interface ifp, ifp_before;

	rules_begin(name);
	memset(&ifp, 0, sizeof(ifp));
	strlcpy(ifp.name, "eth7", sizeof(ifp.name));
	ifp.flags = IFF_UP;
	ifp.info = has_data ? &data : NULL;
	memcpy(&ifp_before, &ifp, sizeof(ifp));

	rules_due("the result", bgp_interface_bgp_data_check(&ifp, &out), want);
	rules_text_due(&out, text);
	rules_due("the interface being changed", memcmp(&ifp, &ifp_before, sizeof(ifp)) != 0,
		  false);
	rules_due("the BGP data of the interface being changed", data.flags != data_before.flags,
		  false);
	rules_end();
}

void instance_cfg_rules_cases_process(void)
{
	static const struct {
		size_t len;
		enum bgp_cfg_result want;
		const char *text;
	} messages[] = {
		{ 0, BGP_CFG_OK, NULL },
		{ 1, BGP_CFG_OK, NULL },
		{ 255, BGP_CFG_OK, NULL },
		{ 256, BGP_CFG_REFUSED, TOO_LONG },
		{ 300, BGP_CFG_REFUSED, TOO_LONG },
	};
	size_t i;

	for (i = 0; i < array_size(messages); i++)
		shutdown_message_rule_case(messages[i].len, messages[i].want, messages[i].text);
	shutdown_message_check_case(false, 0, BGP_CFG_OK, NULL);
	for (i = 0; i < array_size(messages); i++)
		shutdown_message_check_case(true, messages[i].len, messages[i].want,
					    messages[i].text);

	default_instance_rule_case("default instance rule: one to use", true, BGP_CFG_OK, NULL);
	default_instance_rule_case("default instance rule: none to use", false, BGP_CFG_WARNED,
				   NOT_THERE);
	local_mac_check_case("local MAC check: a default instance", true, false, BGP_CFG_OK, NULL);
	local_mac_check_case("local MAC check: a hidden default instance", true, true,
			     BGP_CFG_WARNED, NOT_THERE);
	local_mac_check_case("local MAC check: no default instance", false, false, BGP_CFG_WARNED,
			     NOT_THERE);

	community_alias_rule_case("community alias rule: a community", true, false, BGP_CFG_OK,
				  NULL);
	community_alias_rule_case("community alias rule: a large community", false, true,
				  BGP_CFG_OK, NULL);
	community_alias_rule_case("community alias rule: both", true, true, BGP_CFG_OK, NULL);
	community_alias_rule_case("community alias rule: neither", false, false, BGP_CFG_WARNED,
				  INVALID);
	community_alias_check_case("65000:1", BGP_CFG_OK, NULL);
	community_alias_check_case("65000:1:1", BGP_CFG_OK, NULL);
	community_alias_check_case("no-export", BGP_CFG_OK, NULL);
	community_alias_check_case("foo", BGP_CFG_WARNED, INVALID);
	community_alias_check_case("65000:1:1:1", BGP_CFG_WARNED, INVALID);

	interface_rule_case("interface BGP data rule: it has its data", true, "eth7", BGP_CFG_OK,
			    NULL);
	interface_rule_case("interface BGP data rule: it has none", false, "eth7", BGP_CFG_REFUSED,
			    "Interface eth7 not available\n");
	interface_rule_case("interface BGP data rule: it has none, another name", false, "swp1",
			    BGP_CFG_REFUSED, "Interface swp1 not available\n");
	interface_check_case("interface BGP data check: it has its data", true, BGP_CFG_OK, NULL);
	interface_check_case("interface BGP data check: it has none", false, BGP_CFG_REFUSED,
			     "Interface eth7 not available\n");
}
