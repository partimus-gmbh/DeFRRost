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

	(void)ask;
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
