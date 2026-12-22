// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Which way an edit of the candidate goes, see mgmt_edit_way.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include "mgmtd/mgmt_edit_way.h"

static const struct mgmt_edit_way_answer compare = {
	.way = MGMT_EDIT_WAY_COMPARE,
	.copy = true,
};
static const struct mgmt_edit_way_answer refuse = { .way = MGMT_EDIT_WAY_REFUSE };

/* The edit names engines: it changes no other, and maybe none of them. */
static struct mgmt_edit_way_answer known(const struct mgmt_edit_way_ask *ask, unsigned int engines)
{
	/* the commit takes what the edit changed, not what it repeats */
	if (ask->backup_outlives && (ask->admitted & (ask->admitted - 1)))
		return compare;
	return (struct mgmt_edit_way_answer){
		.way = MGMT_EDIT_WAY_KNOWN,
		.engines = engines,
		.copy = ask->backup_outlives,
	};
}

static struct mgmt_edit_way_answer data_way(const struct mgmt_edit_way_ask *ask)
{
	if (ask->data_engines & ~ask->admitted)
		return refuse;
	/* what the data does not hold goes as well */
	if (ask->kind == MGMT_EDIT_REPLACE && ask->root)
		return compare;
	return known(ask, ask->data_engines);
}

static struct mgmt_edit_way_answer delete_way(const struct mgmt_edit_way_ask *ask)
{
	unsigned int engine;

	/* the whole tree, or a module that is not loaded: lib refuses that one */
	if (ask->root || !ask->xpath_known)
		return compare;
	engine = MGMT_OWNER_ENGINE_BIT(ask->xpath_engine);
	if (!(ask->admitted & engine))
		return refuse;
	/*
	 * An XPath can lead out of its first module (a parent step, a
	 * union): the node it finds decides, and one in another engine is
	 * left to the comparison, which undoes a change outside the admitted
	 * engines.
	 */
	if (ask->found && ask->found_engine != ask->xpath_engine)
		return compare;
	return known(ask, engine);
}

struct mgmt_edit_way_answer mgmt_edit_way(const struct mgmt_edit_way_ask *ask)
{
	switch (ask->kind) {
	case MGMT_EDIT_DELETE:
	case MGMT_EDIT_REMOVE:
		return delete_way(ask);
	case MGMT_EDIT_DATA:
	case MGMT_EDIT_REPLACE:
		return data_way(ask);
	case MGMT_EDIT_OTHER:
	case MGMT_EDIT_KIND_COUNT:
		break;
	}
	return compare;
}

const char *mgmt_edit_way_name(enum mgmt_edit_way way)
{
	switch (way) {
	case MGMT_EDIT_WAY_COMPARE:
		return "compare";
	case MGMT_EDIT_WAY_KNOWN:
		return "known";
	case MGMT_EDIT_WAY_REFUSE:
		return "refuse";
	}
	return "unknown";
}
