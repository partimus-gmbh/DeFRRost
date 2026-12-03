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

#include "printfrr.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_instance_cfg.h"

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
}
