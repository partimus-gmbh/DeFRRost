// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The MD-CLI engine, shared by its files:
 *   mgmt_mdcli.c       sessions, configuration modes, commands, the hidden
 *                      commands vtysh talks to
 *   mgmt_mdcli_path.c  words, paths and the walk over the schema
 *   mgmt_mdcli_word.c  a value of several parts as one word
 *   mgmt_mdcli_show.c  info, compare and the replies of /state
 *   mgmt_mdcli_load.c  edit, load and rollback: whole trees into the
 *                      candidate
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _MGMT_MDCLI_H_
#define _MGMT_MDCLI_H_

#include "northbound.h"
#include "vty.h"
#include "yang.h"

#include "mgmtd/mgmt_mdcli_word.h"

#ifdef __cplusplus
extern "C" {
#endif

enum mdcli_mode {
	MDCLI_MODE_NONE = 0, /* operational mode */
	MDCLI_MODE_EXCLUSIVE,
	MDCLI_MODE_GLOBAL,
	MDCLI_MODE_READ_ONLY,
};

/* The top of the hierarchy a place is in. */
enum mdcli_region {
	MDCLI_ROOT = 0,	 /* [/] */
	MDCLI_CONFIGURE, /* /configure: the model-driven configuration */
	MDCLI_STATE,	 /* /state: operational data of every module */
	MDCLI_SHOW,	 /* /show: the show commands of the legacy CLI */
};

#define MDCLI_DEPTH 48
#define MDCLI_WORDS 256

/* One level of a place: the schema node it is at (NULL at the top of a
 * region and in /show) and how much of the xpath and of the display path
 * it adds.
 */
struct mdcli_level {
	const struct lysc_node *snode;
	size_t xpath_len;
	size_t disp_len;
};

/* A place in the hierarchy. Level 0 is the root, level 1 the region. */
struct mdcli_pos {
	enum mdcli_region region;
	int depth;
	struct mdcli_level lv[MDCLI_DEPTH];
	char xpath[XPATH_MAXLEN];
	char disp[XPATH_MAXLEN];
	/* the place is a list without its key values: every entry, read only */
	bool select;
};

enum mdcli_format {
	MDCLI_FMT_TREE = 0,
	MDCLI_FMT_FLAT,
	MDCLI_FMT_FULL,
	MDCLI_FMT_JSON,
	MDCLI_FMT_XML,
};

struct mdcli_session {
	struct mdcli_session *next;
	struct vty *vty;
	enum mdcli_mode mode;
	/* edit-config (true) or configure (false) */
	bool explicit_workflow;
	/* a get-data of /state waits for its reply */
	bool state_pending;
	enum mdcli_format state_fmt;
	bool state_detail;
	struct mdcli_pos state_pos;

	struct mdcli_pos pos;
};

struct mdcli_word {
	char *s;
	bool quoted;
};

/* What stopped a walk. */
enum mdcli_walk {
	MDCLI_WALK_END,	   /* all words used, at a container, list entry or region */
	MDCLI_WALK_LEAF,   /* at a leaf or leaf-list, the values follow */
	MDCLI_WALK_STOP,   /* the word at the index is no child here */
	MDCLI_WALK_ERR,	   /* an error was printed */
	MDCLI_WALK_SELECT, /* all words used, at a list without its key values */
};

/* What a walk takes at its last word beside a container, an entry or a leaf. */
enum mdcli_walk_select {
	MDCLI_SELECT_NONE, /* a list needs its key values */
	MDCLI_SELECT_LIST, /* a list without them selects every entry (a read) */
};

/*
 * The leaf a walk ended at, with the values given for it. A container whose
 * leafs one word sets (frr-cli:compact-form) is one as well: vals has the
 * word, value its parts.
 */
struct mdcli_leaf {
	const struct lysc_node *snode;
	char xpath[XPATH_MAXLEN];
	const char *vals[MDCLI_WORDS];
	int nvals;
	/* the values were in brackets: they replace a leaf-list */
	bool bracketed;
	/* the values that are no word as typed: identities as module:name */
	char valbuf[XPATH_MAXLEN];
	size_t valbuf_len;
	struct mdcli_value value;
};

/* mgmt_mdcli_path.c */
extern int mdcli_tokenize(const char *line, char *buf, struct mdcli_word *w, int max);
extern bool mdcli_word_is(const struct mdcli_word *w, const char *word);
extern void mdcli_pos_root(struct mdcli_pos *pos);
extern void mdcli_pos_region(struct mdcli_pos *pos, enum mdcli_region region);
extern void mdcli_pos_up(struct mdcli_pos *pos, int depth);
extern void mdcli_pos_add_word(struct mdcli_pos *pos, const char *word);
extern const struct lysc_node *mdcli_pos_snode(const struct mdcli_pos *pos);
extern bool mdcli_is_numeric(const struct lysc_node *snode);
extern bool mdcli_leaf_is_empty(const struct lysc_node *snode);
extern void mdcli_add_value(char *out, size_t size, const char *value, bool always_quote);
/* The data node at xpath in tree into *node, the first one for a leaf-list
 * without a value, NULL when there is none. An error when the lookup failed.
 */
extern LY_ERR mdcli_find(const struct lyd_node *tree, const char *xpath, struct lyd_node **node);
/*
 * Whether a path can name an instance of snode, a key or a leaf-list, by
 * value: an XPath literal has no escapes [XPath 1.0 3.7], so none holds both
 * quotes. False with a message.
 */
extern bool mdcli_value_in_path(struct vty *vty, const struct lysc_node *snode, const char *value);
/* value is one that mdcli_value_in_path() took. */
extern void mdcli_add_predicate(char *xpath, size_t size, const char *key, const char *value);
/*
 * How many of the n words at w name an instance of the list or leaf-list
 * snode: one for a value or a compact word, else as many as it has keys.
 */
extern size_t mdcli_instance_words(const struct lysc_node *snode, const struct mdcli_word *w,
				   int n);
/*
 * Add the predicates of the instance those words w name to xpath, which ends
 * at the list or leaf-list snode, and its text to disp. False, with a
 * message, for a word that is no value.
 */
extern bool mdcli_add_instance(struct vty *vty, const struct lysc_node *snode,
			       enum mdcli_region region, const struct mdcli_word *w, char *xpath,
			       size_t xpath_size, char *disp, size_t disp_size);
/*
 * Add the text of an entry of the list snode with the key values vals, or of
 * a leaf-list with the value vals[0], to out: its name and what names it. One
 * word for a list with a compact form, and that word alone below a container
 * that takes it. Without named the name is left out.
 */
extern void mdcli_add_entry(char *out, size_t size, const struct lysc_node *snode,
			    enum mdcli_region region, const char *const *vals, bool named);
/* The changes that give the leafs of a container the value of leaf. */
extern void mdcli_value_changes(const struct mdcli_leaf *leaf, struct nb_cfg_change **changes);
/*
 * A vty whose output goes nowhere: the messages of a walk that is no
 * command (completion), a rendering that is only counted. Its output is
 * dropped, never written: close it with mdcli_vty_discard_close().
 */
extern struct vty *mdcli_vty_discard_new(void);
extern void mdcli_vty_discard_close(struct vty *vty);
/* The name of snode in region: module:name where a sibling carries its
 * name, else the bare name. Uses buf for the qualified form.
 */
extern const char *mdcli_name(const struct lysc_node *snode, enum mdcli_region region, char *buf,
			      size_t size);
/* The value of a leaf of snode that word names, *value: an identity as
 * module:name (in buf), any other word as it is. False, with a message,
 * for a word that names no identity the leaf takes, or several, and for a
 * key or a value of a leaf-list that no path can name.
 */
extern bool mdcli_value_in(struct vty *vty, const struct lysc_node *snode, const char *word,
			   char *buf, size_t size, const char **value);
/* A value of a leaf of snode as output shows it: an identity by its bare
 * name where no other identity the leaf takes has that name.
 */
extern const char *mdcli_value_out(const struct lysc_node *snode, const char *value);

typedef void (*mdcli_child_fn)(const struct lysc_node *c, void *arg);
extern void mdcli_each_child(const struct lysc_node *parent, enum mdcli_region region,
			     mdcli_child_fn fn, void *arg);

/* Follow words from pos as far as they name schema nodes. With changes,
 * a list entry or a presence container the candidate does not have is
 * added to *changes (a darr) as a creation. With MDCLI_SELECT_LIST a list
 * without its key values at the last word ends the walk there
 * (MDCLI_WALK_SELECT, pos->select set), else it is an error.
 */
extern enum mdcli_walk mdcli_walk(struct mdcli_session *s, struct mdcli_pos *pos,
				  struct mdcli_word *w, int n, int *i, struct mdcli_leaf *leaf,
				  struct nb_cfg_change **changes, enum mdcli_walk_select select);
/*
 * The list or leaf-list the user orders that a walk stopped at an entry of
 * (a leaf-list: at itself, leaf has the values), its path without the entry
 * in list. NULL when the walk stopped elsewhere.
 */
extern const struct lysc_node *mdcli_ordered_target(enum mdcli_walk walk,
						    const struct mdcli_pos *pos,
						    const struct mdcli_leaf *leaf, char *list,
						    size_t size);
extern void mdcli_complete(struct mdcli_session *s, char *line);

/* mgmt_mdcli_show.c */
/* False, with a message, when the data could not be rendered whole. */
extern bool mdcli_render_info(struct vty *vty, const struct lyd_node *tree,
			      const struct mdcli_pos *pos, enum mdcli_format fmt, bool detail);
/*
 * The reply to a read of /state at pos: result in format (JSON or LYB),
 * rendered as info renders it. partial_error is the reply's: not 0 when a
 * part of the state could not be read. A CMD_ value.
 */
extern int mdcli_render_state(struct vty *vty, LYD_FORMAT format, const void *result,
			      int partial_error, const struct mdcli_pos *pos,
			      enum mdcli_format fmt, bool detail);
extern int mdcli_compare(struct mdcli_session *s, struct mdcli_word *w, int n);

/* mgmt_mdcli_load.c */
extern int mdcli_cmd_edit(struct mdcli_session *s, const char *args);
extern int mdcli_cmd_load(struct mdcli_session *s, struct mdcli_word *w, int n);
extern int mdcli_cmd_rollback(struct mdcli_session *s, struct mdcli_word *w, int n);

/* mgmt_mdcli.c */
extern struct nb_config *mdcli_candidate(void);
extern bool mdcli_writable(const struct mdcli_session *s);
/* True in a mode that may change the candidate, else it says why not. */
extern bool mdcli_may_change(struct mdcli_session *s);
/*
 * A change of the model-driven candidate, asked of mgmt_owner before it is
 * made: false, and the user told why, when another session or a commit
 * holds the candidate. replace: the change replaces the whole model-driven
 * part (mgmt_owner's MDCLI_REPLACE). destructive: a replacement refused
 * while the candidate holds changes that are not committed (the exclusive
 * entry, load replace, rollback).
 */
extern bool mdcli_change_begin(struct mdcli_session *s, bool replace, bool destructive);
/*
 * The end of the change, right after it: ok false for a change that
 * failed, changed the engines (CLI_ENGINE_BIT) it changed, as compared
 * with backup (none for a change that failed and undid itself). mgmt_owner
 * puts back from backup what must not stay. False when the change did not
 * stay, the user is told why when it reached outside the model-driven
 * modules.
 */
extern bool mdcli_change_end(struct mdcli_session *s, bool ok, unsigned int changed,
			     const struct nb_config *backup);
/* The place that word (first, last, before, after) names, false for another word. */
extern bool mdcli_move_place(const char *word, enum nb_move_place *place);
/*
 * Move the entry at xpath of a list or leaf-list the user orders to place,
 * for before and after counted from the one at anchor (else NULL). Both
 * must be set, in one list. name and anchor_name are what the user is told
 * of them. A CMD_ value, with a message for anything but success.
 */
extern int mdcli_move_entry(struct mdcli_session *s, const char *xpath, const char *name,
			    enum nb_move_place place, const char *anchor, const char *anchor_name);
extern bool mdcli_navigable(const struct mdcli_session *s, enum mdcli_region region);

#ifdef __cplusplus
}
#endif

#endif /* _MGMT_MDCLI_H_ */
