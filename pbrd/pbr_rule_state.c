// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Whether a rule stands is one question, asked again whenever one of its facts
 * changes: the interface, the map's binding to it, the validity of the
 * sequence with the table it looks up. The order in which they come does not
 * enter.
 *
 * What follows from it is measured against what zebra was asked for last, not
 * against what it has confirmed. A rule that is to go while the answer to its
 * add is on its way is still deleted, and one that is wanted again behind a
 * delete is still added. A message that did not go out changes nothing, so the
 * next look sends it again. zebra removes the rules of a client that goes, and
 * its answers are lost with the connection: each one begins with no rule.
 */

#include <zebra.h>

#include "pbrd/pbr_rule_state.h"

bool pbr_rule_wanted(const struct pbr_rule_facts *facts)
{
	return facts->interface && facts->sequence;
}

enum pbr_rule_message pbr_rule_next(const struct pbr_rule_state *rule, bool wanted, bool changed)
{
	if (wanted)
		return rule->asked && !changed ? PBR_RULE_SEND_NOTHING : PBR_RULE_SEND_ADD;
	return rule->asked ? PBR_RULE_SEND_DELETE : PBR_RULE_SEND_NOTHING;
}

void pbr_rule_sent(struct pbr_rule_state *rule, enum pbr_rule_message message)
{
	if (message == PBR_RULE_SEND_NOTHING)
		return;
	rule->asked = message == PBR_RULE_SEND_ADD;
	rule->unanswered++;
}

void pbr_rule_answered(struct pbr_rule_state *rule, enum zapi_rule_notify_owner note)
{
	switch (note) {
	case ZAPI_RULE_INSTALLED:
		rule->installed = true;
		break;
	case ZAPI_RULE_FAIL_INSTALL:
	case ZAPI_RULE_REMOVED:
		rule->installed = false;
		break;
	case ZAPI_RULE_FAIL_REMOVE:
		/* the rule is still there */
		break;
	}

	if (rule->unanswered)
		rule->unanswered--;
	/* the answer to the last message: a failed one is sent again when asked for */
	if (!rule->unanswered)
		rule->asked = rule->installed;
}

void pbr_rule_session_begins(struct pbr_rule_state *rule)
{
	*rule = (struct pbr_rule_state){};
}

bool pbr_rule_gone(const struct pbr_rule_state *rule)
{
	return !rule->asked && !rule->installed && !rule->unanswered;
}
