// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef __PBR_RULE_STATE_H__
#define __PBR_RULE_STATE_H__

#include "zclient.h"

/*
 * The rule of one sequence of a map on one interface: what zebra was asked
 * for, and what it has answered.
 */
struct pbr_rule_state {
	/* the last message was an add. The answer to it can still be on its way */
	bool asked;
	/* by the last answer */
	bool installed;
	/* messages that went out and have no answer, zebra answers each once and in order */
	uint32_t unanswered;
};

struct pbr_rule_facts {
	/* the interface is in the kernel and the map is applied to it */
	bool interface;
	/* the sequence is valid, whatever the other ones of its map are */
	bool sequence;
};

enum pbr_rule_message {
	PBR_RULE_SEND_NOTHING,
	PBR_RULE_SEND_ADD,
	PBR_RULE_SEND_DELETE,
};

extern bool pbr_rule_wanted(const struct pbr_rule_facts *facts);

/* What to send to zebra. changed: an add has other content than the last one */
extern enum pbr_rule_message pbr_rule_next(const struct pbr_rule_state *rule, bool wanted,
					   bool changed);
/* The message went out, or waits in the buffer. One that did not is no question */
extern void pbr_rule_sent(struct pbr_rule_state *rule, enum pbr_rule_message message);
extern void pbr_rule_answered(struct pbr_rule_state *rule, enum zapi_rule_notify_owner note);

/* A new connection: zebra has no rule and owes no answer */
extern void pbr_rule_session_begins(struct pbr_rule_state *rule);

/* zebra has no rule and will have none by what it was sent */
extern bool pbr_rule_gone(const struct pbr_rule_state *rule);

#endif /* __PBR_RULE_STATE_H__ */
