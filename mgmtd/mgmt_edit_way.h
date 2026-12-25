// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Which way an edit of the candidate by an XPath goes, decided before
 * anything is changed: the decision alone, without I/O (mgmtd/mgmt_ds.c
 * gathers what it needs, the MD-CLI's edit and the native frontend's edit
 * act on the answer).
 *
 * The normal way keeps a copy of the whole candidate before the edit and
 * compares the copy with the candidate after it to learn which engines
 * the edit changed. A delete or a remove of one node below the root needs
 * neither: it frees that node's subtree or nothing, so it can change only
 * the engine of the node's top-level module, and when it fails it has
 * changed nothing that a copy would have to put back. That is the fast way.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_MGMTD_EDIT_WAY_H_
#define _FRR_MGMTD_EDIT_WAY_H_

#include <stdbool.h>

#include "mgmtd/mgmt_owner.h"

#ifdef __cplusplus
extern "C" {
#endif

/* The operations of an edit, as the decision tells them apart. */
enum mgmt_edit_kind {
	/* delete: refused when the node is not there */
	MGMT_EDIT_DELETE,
	/* remove: nothing to do when the node is not there */
	MGMT_EDIT_REMOVE,
	/* create, merge, replace: an edit with data */
	MGMT_EDIT_DATA,
	/* any other operation */
	MGMT_EDIT_OTHER,
	MGMT_EDIT_KIND_COUNT,
};

struct mgmt_edit_way_ask {
	enum mgmt_edit_kind kind;
	/* the XPath names the root, the whole candidate */
	bool root;
	/* the first node of the XPath names a loaded module, of engine xpath_engine */
	bool xpath_known;
	enum mgmt_owner_engine xpath_engine;
	/* the candidate holds the one node a delete of the XPath would free,
	 * below a top-level node of engine found_engine
	 */
	bool found;
	enum mgmt_owner_engine found_engine;
	/* the engines (MGMT_OWNER_ENGINE_BIT) the owner admitted the edit for */
	unsigned int admitted;
	/* the copy of the candidate is still needed after the edit's end: an
	 * edit with its commit puts it back when the commit fails
	 */
	bool backup_outlives;
};

enum mgmt_edit_way {
	/* the copy before the edit and the comparison after it */
	MGMT_EDIT_WAY_NORMAL,
	/* no copy, no comparison: the edit changes engines or nothing */
	MGMT_EDIT_WAY_FAST,
	/* the XPath lies outside the engines admitted: no edit */
	MGMT_EDIT_WAY_REFUSE,
};

struct mgmt_edit_way_answer {
	enum mgmt_edit_way way;
	/* the fast way: the one engine the edit can change, else 0 */
	unsigned int engines;
};

extern struct mgmt_edit_way_answer mgmt_edit_way(const struct mgmt_edit_way_ask *ask);

extern const char *mgmt_edit_way_name(enum mgmt_edit_way way);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_MGMTD_EDIT_WAY_H_ */
