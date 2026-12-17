// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Which way an edit of the candidate by an XPath goes, see mgmt_edit_way.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include "mgmtd/mgmt_edit_way.h"

struct mgmt_edit_way_answer mgmt_edit_way(const struct mgmt_edit_way_ask *ask)
{
	struct mgmt_edit_way_answer answer = { .way = MGMT_EDIT_WAY_NORMAL };
	unsigned int engine;

	/* the root and every edit with data: the copy and the comparison */
	if (ask->root || (ask->kind != MGMT_EDIT_DELETE && ask->kind != MGMT_EDIT_REMOVE))
		return answer;
	/* a module that is not loaded: lib refuses it on the normal way */
	if (!ask->xpath_known)
		return answer;
	engine = MGMT_OWNER_ENGINE_BIT(ask->xpath_engine);
	if (!(ask->admitted & engine)) {
		answer.way = MGMT_EDIT_WAY_REFUSE;
		return answer;
	}
	/*
	 * An XPath can lead out of its first module (a parent step, a
	 * union): the node it finds decides, and one in another engine is
	 * left to the comparison, which undoes a change outside the admitted
	 * engines.
	 */
	if (ask->found && ask->found_engine != ask->xpath_engine)
		return answer;
	if (ask->backup_outlives)
		return answer;
	answer.way = MGMT_EDIT_WAY_FAST;
	answer.engines = engine;
	return answer;
}

const char *mgmt_edit_way_name(enum mgmt_edit_way way)
{
	switch (way) {
	case MGMT_EDIT_WAY_NORMAL:
		return "normal";
	case MGMT_EDIT_WAY_FAST:
		return "fast";
	case MGMT_EDIT_WAY_REFUSE:
		return "refuse";
	}
	return "unknown";
}
