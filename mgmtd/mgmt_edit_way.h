// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Which way an edit of the candidate goes, decided before anything is
 * changed: the decision alone, without I/O (mgmtd/mgmt_ds.c gathers what
 * it needs and acts on the answer, for the MD-CLI's edit and for the
 * native frontend's).
 *
 * An edit can change only the engines of the top-level nodes it names: a
 * delete or a remove of one node the engine of that node's top-level
 * module, an edit with data those of its data. Data that reaches beyond
 * the engines the edit is admitted for is refused before it is merged. An
 * edit that fails leaves the candidate as it was
 * (nb_candidate_edit_tree()), so it needs no copy of the candidate.
 *
 * An edit that takes the whole tree away, and one whose XPath does not
 * tell what it changes, is compared: a copy of the whole candidate is kept
 * before the edit and compared with the candidate after it. So is an edit
 * with its commit that is admitted for several engines: the commit takes
 * all the candidate holds of each engine the edit changed, and data can
 * name an engine and repeat what is there. The changes others have pending
 * in that engine must not go with it. The copy is there for that edit
 * anyway.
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
	/* create, merge: data that is added to what is there */
	MGMT_EDIT_DATA,
	/* replace: the data in place of what is there */
	MGMT_EDIT_REPLACE,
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
	/* the engines (MGMT_OWNER_ENGINE_BIT) of the data's top-level nodes */
	unsigned int data_engines;
	/* the engines the owner admitted the edit for */
	unsigned int admitted;
	/* the copy of the candidate is still needed after the edit's end: an
	 * edit with its commit puts it back when the commit fails
	 */
	bool backup_outlives;
};

enum mgmt_edit_way {
	/* the copy before the edit is compared with the candidate after it */
	MGMT_EDIT_WAY_COMPARE,
	/* no comparison: an edit that succeeds changes engines at most, one that fails nothing */
	MGMT_EDIT_WAY_KNOWN,
	/* the edit reaches outside the engines admitted: no edit */
	MGMT_EDIT_WAY_REFUSE,
};

struct mgmt_edit_way_answer {
	enum mgmt_edit_way way;
	/* MGMT_EDIT_WAY_KNOWN: the engines the edit can change, else 0 */
	unsigned int engines;
	/* a copy of the candidate is made before the edit */
	bool copy;
};

extern struct mgmt_edit_way_answer mgmt_edit_way(const struct mgmt_edit_way_ask *ask);

extern const char *mgmt_edit_way_name(enum mgmt_edit_way way);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_MGMTD_EDIT_WAY_H_ */
