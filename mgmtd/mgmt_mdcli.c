// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The MD-CLI engine.
 *
 * A model-driven CLI in the workflow of SR OS's MD-CLI for the
 * model-driven roots (lib/model_driven.h). Every command under
 * /configure and /state comes from the compiled YANG schema: nothing here
 * knows a node of a module.
 *
 * The engine runs in mgmtd, on a vty of its own that vtysh opens for it
 * (vtysh/vtysh_mdcli.c). vtysh owns the terminal and the show commands of
 * the legacy CLI. It sends every line to the hidden command
 * "XFRR_mdcli exec", asks "XFRR_mdcli prompt" for the state the prompt
 * shows and "XFRR_mdcli complete" for help and completion. The session
 * keeps the place (the context), the configuration mode and the workflow.
 *
 * Configuration modes, on mgmtd's one candidate datastore. The locks are
 * the MD-CLI's (lib/model_driven.h): they cover the model-driven roots
 * only and leave the legacy CLI free.
 *   exclusive  the candidate lock from entry to exit, the model-driven
 *              part of the candidate starts as running, the running lock
 *              for the length of a validate or commit
 *   global     the shared candidate without a lock, the locks are taken
 *              for the length of a validate or commit
 *   read-only  views the candidate, changes nothing
 *   private    refused: mgmtd has no candidate per session
 *
 * Workflows: "edit-config <mode>" (explicit, moves freely, leaves with
 * quit-config at the root) and "configure <mode>" (implicit, stays below
 * /configure, leaves with exit at its top or exit all).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "base64.h"
#include "command.h"
#include "darr.h"
#include "defaults_show.h"
#include "memory.h"
#include "mgmt_msg_native.h"
#include "model_driven.h"

#include "mgmtd/mgmt.h"
#include "mgmtd/mgmt_ds.h"
#include "mgmtd/mgmt_mdcli.h"

DEFINE_MTYPE_STATIC(MGMTD, MDCLI, "MD-CLI session");

static struct mdcli_session *sessions;

static const char *const mode_names[] = {
	[MDCLI_MODE_NONE] = "operational",
	[MDCLI_MODE_EXCLUSIVE] = "exclusive",
	[MDCLI_MODE_GLOBAL] = "global",
	[MDCLI_MODE_READ_ONLY] = "read-only",
};
static const char *const mode_tags[] = {
	[MDCLI_MODE_NONE] = "-",
	[MDCLI_MODE_EXCLUSIVE] = "ex",
	[MDCLI_MODE_GLOBAL] = "gl",
	[MDCLI_MODE_READ_ONLY] = "ro",
};

struct nb_config *mdcli_candidate(void)
{
	return mgmt_ds_get_nb_config(mgmt_ds_get_ctx_by_id(mm, MGMTD_DS_CANDIDATE));
}

bool mdcli_writable(const struct mdcli_session *s)
{
	return s->mode == MDCLI_MODE_EXCLUSIVE || s->mode == MDCLI_MODE_GLOBAL;
}

/* The implicit workflow stays below /configure. */
bool mdcli_navigable(const struct mdcli_session *s, enum mdcli_region region)
{
	if (s->mode == MDCLI_MODE_NONE || s->explicit_workflow)
		return region != MDCLI_CONFIGURE || s->mode != MDCLI_MODE_NONE;
	return region == MDCLI_CONFIGURE;
}

static struct mdcli_session *session_find(struct vty *vty)
{
	struct mdcli_session *s;

	for (s = sessions; s; s = s->next)
		if (s->vty == vty)
			return s;
	return NULL;
}

static struct mdcli_session *session_get(struct vty *vty)
{
	struct mdcli_session *s = session_find(vty);

	if (s)
		return s;
	s = XCALLOC(MTYPE_MDCLI, sizeof(*s));
	s->vty = vty;
	mdcli_pos_root(&s->pos);
	s->next = sessions;
	sessions = s;
	return s;
}

/* The model-driven part of the candidate back to running. */
static void candidate_reset(void)
{
	struct nb_config *candidate = mdcli_candidate();

	yang_dnode_copy_engine(&candidate->dnode, running_config->dnode, CLI_ENGINE_MD);
}

static void unlock(struct vty *vty)
{
	vty_mgmt_unlock_for_change(vty, CLI_ENGINE_MD);
}

/* mgmt_owner's EDIT of a change of the model-driven candidate */
static bool owner_edit(struct mdcli_session *s, bool replace, bool destructive,
		       struct mgmt_owner_answer *answer)
{
	struct mgmt_owner_event event = {
		.type = MGMT_OWNER_EDIT,
		.session = s->vty->mgmt_session_id,
		.origin = replace ? MGMT_OWNER_MDCLI_REPLACE : MGMT_OWNER_MDCLI_EDIT,
		.engines = CLI_ENGINE_BIT(CLI_ENGINE_MD),
		.destructive = destructive,
	};

	if (destructive && mgmt_ds_md_candidate_differs())
		event.dirty = CLI_ENGINE_BIT(CLI_ENGINE_MD);
	mgmt_ds_owner_step(&event, answer, NULL);
	return answer->verdict == MGMT_OWNER_ADMIT;
}

bool mdcli_change_begin(struct mdcli_session *s, bool replace, bool destructive)
{
	struct mgmt_owner_answer answer;
	struct vty *vty = s->vty;
	char holder[80];

	if (owner_edit(s, replace, destructive, &answer))
		return true;
	if (answer.reason == MGMT_OWNER_DIRTY)
		vty_out(vty,
			"%% Refused, the candidate holds changes that are not committed: commit them, or discard them in the global mode\n");
	else if (answer.holder == MGMT_OWNER_HOLDER_OP ||
		 answer.holder == MGMT_OWNER_HOLDER_SESSION ||
		 answer.holder == MGMT_OWNER_HOLDER_INIT)
		vty_out(vty, "%% Busy, %s holds the candidate, try again\n",
			mgmt_ds_holder_text(&answer, holder, sizeof(holder)));
	else if (answer.reason == MGMT_OWNER_TERMINATING)
		vty_out(vty, "%% mgmtd is shutting down\n");
	else
		vty_out(vty,
			"%% Another session or a commit in progress holds the candidate, try again\n");
	return false;
}

/* The first root of a that b does not have the same, as module:name in buf */
static const char *root_differs(const struct lyd_node *a, const struct lyd_node *b, char *buf,
				size_t size)
{
	const struct lyd_node *n;
	struct lyd_node *match;

	LY_LIST_FOR (a, n) {
		if (lyd_find_sibling_first(b, n, &match) ||
		    lyd_compare_single(n, match,
				       LYD_COMPARE_FULL_RECURSION | LYD_COMPARE_DEFAULTS)) {
			snprintfrr(buf, size, "%s:%s", lyd_owner_module(n)->name, LYD_NAME(n));
			return buf;
		}
	}
	return NULL;
}

/* The classic root a change from backup to the candidate reached, NULL for none */
static const char *legacy_root_changed(const struct nb_config *backup, char *buf, size_t size)
{
	struct lyd_node *before, *after;
	const char *name;

	if (!backup)
		return NULL;
	before = yang_dnode_dup_engine(backup->dnode, CLI_ENGINE_LEGACY);
	after = yang_dnode_dup_engine(mdcli_candidate()->dnode, CLI_ENGINE_LEGACY);
	name = root_differs(after, before, buf, size) ?: root_differs(before, after, buf, size);
	lyd_free_all(before);
	lyd_free_all(after);
	return name;
}

bool mdcli_change_end(struct mdcli_session *s, bool ok, unsigned int changed,
		      const struct nb_config *backup)
{
	struct mgmt_owner_event done = {
		.type = MGMT_OWNER_EDIT_DONE,
		.session = s->vty->mgmt_session_id,
		.ok = ok,
		.changed = changed,
	};
	struct mgmt_owner_effects effects;
	struct mgmt_owner_answer answer;
	const char *root = NULL;
	char buf[256];

	mgmt_ds_owner_step(&done, &answer, &effects);
	/* named before the owner's effects put the candidate back */
	if (answer.reason == MGMT_OWNER_OUT_OF_MASK)
		root = legacy_root_changed(backup, buf, sizeof(buf));
	mgmt_ds_owner_apply(&effects, NULL, false, backup);
	if (answer.reason == MGMT_OWNER_OUT_OF_MASK && root)
		vty_out(s->vty,
			"%% The data holds configuration of %s, which is not model-driven, the legacy CLI configures it\n",
			root);
	else if (answer.reason == MGMT_OWNER_OUT_OF_MASK)
		vty_out(s->vty,
			"%% The data holds configuration that is not model-driven, the legacy CLI configures it\n");
	return ok && answer.verdict == MGMT_OWNER_ADMIT;
}

/* The whole model-driven candidate back to running */
static bool candidate_discard(struct mdcli_session *s, bool tell)
{
	struct mgmt_owner_answer answer;

	if (tell ? !mdcli_change_begin(s, true, false) : !owner_edit(s, true, false, &answer))
		return false;
	candidate_reset();
	return mdcli_change_end(s, true, CLI_ENGINE_BIT(CLI_ENGINE_MD), NULL);
}

/*
 * Configuration modes
 */

static int mode_enter(struct mdcli_session *s, const char *name, bool explicit_workflow)
{
	struct vty *vty = s->vty;
	enum mdcli_mode mode;
	struct mdcli_session *o;

	if (s->mode != MDCLI_MODE_NONE) {
		vty_out(vty, "%% Already in the %s mode\n", mode_names[s->mode]);
		return CMD_WARNING;
	}
	if (!strcmp(name, "private")) {
		vty_out(vty,
			"%% The private mode is not available: there is one candidate, shared by all sessions\n");
		return CMD_WARNING;
	}
	if (!strcmp(name, "exclusive"))
		mode = MDCLI_MODE_EXCLUSIVE;
	else if (!strcmp(name, "global"))
		mode = MDCLI_MODE_GLOBAL;
	else if (!strcmp(name, "read-only"))
		mode = MDCLI_MODE_READ_ONLY;
	else {
		vty_out(vty, "%% Unknown mode %s, the modes are exclusive, global and read-only\n",
			name);
		return CMD_WARNING;
	}

	for (o = sessions; o; o = o->next) {
		if (o == s)
			continue;
		if (mode == MDCLI_MODE_EXCLUSIVE &&
		    (o->mode == MDCLI_MODE_EXCLUSIVE || o->mode == MDCLI_MODE_GLOBAL)) {
			vty_out(vty, "%% Another session is in the %s mode\n", mode_names[o->mode]);
			return CMD_WARNING;
		}
		if (mode == MDCLI_MODE_GLOBAL && o->mode == MDCLI_MODE_EXCLUSIVE) {
			vty_out(vty, "%% Another session is in the exclusive mode\n");
			return CMD_WARNING;
		}
	}

	/*
	 * The exclusive mode starts from running: refused while the shared
	 * candidate holds changes that are not committed.
	 */
	if (mode == MDCLI_MODE_EXCLUSIVE) {
		if (vty_mgmt_lock_candidate(vty, CLI_ENGINE_MD))
			return CMD_WARNING;
		if (!mdcli_change_begin(s, true, true)) {
			unlock(vty);
			return CMD_WARNING;
		}
		/* admitted on a candidate equal to running: the reset changes nothing */
		candidate_reset();
		mdcli_change_end(s, true, 0, NULL);
	}

	s->mode = mode;
	s->explicit_workflow = explicit_workflow;
	if (!explicit_workflow)
		mdcli_pos_region(&s->pos, MDCLI_CONFIGURE);

	switch (mode) {
	case MDCLI_MODE_EXCLUSIVE:
		vty_out(vty,
			"Exclusive mode: changes not committed are dropped when you leave it\n");
		break;
	case MDCLI_MODE_GLOBAL:
		vty_out(vty,
			"Global mode: the candidate is shared with the other global sessions\n");
		break;
	case MDCLI_MODE_READ_ONLY:
		vty_out(vty, "Read-only mode\n");
		break;
	case MDCLI_MODE_NONE:
		break;
	}
	return CMD_SUCCESS;
}

/* Leave the mode. The exclusive mode goes with its changes, or it stays. */
static int mode_leave(struct mdcli_session *s)
{
	struct vty *vty = s->vty;
	enum mdcli_mode mode = s->mode;

	if (mode == MDCLI_MODE_NONE)
		return CMD_SUCCESS;
	if (mode == MDCLI_MODE_EXCLUSIVE) {
		if (!candidate_discard(s, true)) {
			vty_out(vty, "%% The exclusive mode stays, its changes are not dropped\n");
			return CMD_WARNING;
		}
		unlock(vty);
	} else if (mode == MDCLI_MODE_GLOBAL && mgmt_ds_md_candidate_differs()) {
		vty_out(vty, "The shared candidate keeps the changes that are not committed\n");
	}
	s->mode = MDCLI_MODE_NONE;
	mdcli_pos_root(&s->pos);
	vty_out(vty, "Left the %s mode\n", mode_names[mode]);
	return CMD_SUCCESS;
}

const char *mgmt_mdcli_session_mode(struct vty *vty)
{
	struct mdcli_session *s = session_find(vty);

	return s && s->mode != MDCLI_MODE_NONE ? mode_names[s->mode] : NULL;
}

void mgmt_mdcli_session_close(struct vty *vty)
{
	struct mdcli_session *s = session_find(vty), **pp;

	if (!s)
		return;
	/*
	 * mgmt_owner refuses the discard when mgmtd ends: the datastores take
	 * no change. A vty closes during its own validate or commit only when
	 * its session ended under it (lib/vty.c waits for the answer else).
	 */
	if (s->mode == MDCLI_MODE_EXCLUSIVE) {
		if (!candidate_discard(s, false) && !mm->terminating)
			zlog_err("MD-CLI: the exclusive session %" PRIu64
				 " ended during its own commit, its changes stay in the candidate",
				 vty->mgmt_session_id);
		unlock(vty);
	}
	for (pp = &sessions; *pp; pp = &(*pp)->next)
		if (*pp == s) {
			*pp = s->next;
			break;
		}
	XFREE(MTYPE_MDCLI, s);
}

/*
 * Edits
 */

/*
 * The candidate's model-driven part changes only while no other session
 * holds it (an exclusive session, a native session's lock) and no commit
 * of its modules runs: that commit's end would erase the change
 * (mdcli_change_begin()).
 */
static int apply_changes(struct mdcli_session *s, struct nb_cfg_change *changes)
{
	struct nb_config *candidate = mdcli_candidate();
	char errmsg[BUFSIZ];
	bool error = false;
	size_t applied;

	if (!darr_len(changes))
		return CMD_SUCCESS;
	if (!mdcli_change_begin(s, false, false))
		return CMD_WARNING;

	/* a line that fails halfway changes nothing */
	applied = nb_candidate_edit_config_changes(candidate, changes, darr_len(changes), NULL,
						   false, errmsg, sizeof(errmsg), &error);
	/*
	 * Without the owner's mark the model-driven candidate was running's
	 * before the line: a failed line that changed it gets running's back,
	 * so its end reports no change by construction, not by the undo.
	 */
	if (error && applied && !mgmt_ds_md_candidate_may_differ())
		candidate_reset();
	mdcli_change_end(s, !error, error ? 0 : CLI_ENGINE_BIT(CLI_ENGINE_MD), NULL);
	if (error) {
		vty_out(s->vty, "%s\n", errmsg);
		return CMD_WARNING;
	}
	return CMD_SUCCESS;
}

bool mdcli_may_change(struct mdcli_session *s)
{
	if (s->mode == MDCLI_MODE_READ_ONLY) {
		vty_out(s->vty, "%% The read-only mode cannot change the configuration\n");
		return false;
	}
	if (s->mode == MDCLI_MODE_NONE) {
		vty_out(s->vty,
			"%% Not in a configuration mode, enter one with edit-config or configure\n");
		return false;
	}
	return true;
}

static bool may_edit(struct mdcli_session *s, const struct mdcli_pos *pos)
{
	if (!mdcli_may_change(s))
		return false;
	if (pos->region != MDCLI_CONFIGURE) {
		vty_out(s->vty, "%% Only /configure can be changed\n");
		return false;
	}
	return true;
}

static void unknown_word(struct vty *vty, const struct mdcli_pos *pos, const char *word)
{
	if (pos->region == MDCLI_ROOT)
		vty_out(vty, "%% Unknown command or path: %s\n", word);
	else
		vty_out(vty, "%% %s is no element of %s\n", word, pos->disp);
}

/* Split off the leading "/" of an absolute path: the walk then starts at
 * the root. Returns the place the walk starts at.
 */
static void path_start(struct mdcli_session *s, struct mdcli_word **w, int *n,
		       struct mdcli_pos *pos)
{
	if (*n && !(*w)[0].quoted && (*w)[0].s[0] == '/') {
		(*w)[0].s++;
		if (!*(*w)[0].s) {
			(*w)++;
			(*n)--;
		}
		mdcli_pos_root(pos);
		return;
	}
	*pos = s->pos;
}

/* The leaf a line ends at gets its values. */
static int set_leaf(struct mdcli_session *s, struct mdcli_leaf *leaf,
		    struct nb_cfg_change **changes)
{
	struct nb_config *candidate = mdcli_candidate();
	struct ly_set *set = NULL;
	struct nb_cfg_change *c;

	if (leaf->snode->nodetype == LYS_CONTAINER) {
		mdcli_value_changes(leaf, changes);
		return CMD_SUCCESS;
	}
	if (leaf->snode->nodetype == LYS_LEAF) {
		if (mdcli_leaf_is_empty(leaf->snode)) {
			if (leaf->nvals) {
				vty_out(s->vty, "%% %s takes no value\n", leaf->snode->name);
				return CMD_WARNING;
			}
		} else if (leaf->nvals != 1 || leaf->bracketed) {
			vty_out(s->vty, "%% %s needs one value\n", leaf->snode->name);
			return CMD_WARNING;
		}
		c = darr_append(*changes);
		strlcpy(c->xpath, leaf->xpath, sizeof(c->xpath));
		c->operation = leaf->nvals ? NB_OP_MODIFY : NB_OP_CREATE;
		c->value = leaf->nvals ? leaf->vals[0] : NULL;
		return CMD_SUCCESS;
	}

	if (!leaf->nvals) {
		vty_out(s->vty, "%% %s needs a value\n", leaf->snode->name);
		return CMD_WARNING;
	}
	/* [a b] replaces the leaf-list in that order, a single value adds */
	if (leaf->bracketed && candidate->dnode &&
	    !lyd_find_xpath(candidate->dnode, leaf->xpath, &set)) {
		for (uint32_t k = 0; k < set->count; k++) {
			const char *value = lyd_get_value(set->dnodes[k]);

			if (!mdcli_value_in_path(s->vty, leaf->snode, value)) {
				ly_set_free(set, NULL);
				return CMD_WARNING;
			}
			c = darr_append(*changes);
			strlcpy(c->xpath, leaf->xpath, sizeof(c->xpath));
			mdcli_add_predicate(c->xpath, sizeof(c->xpath), ".", value);
			c->operation = NB_OP_DESTROY;
			c->value = NULL;
		}
		ly_set_free(set, NULL);
	}
	for (int k = 0; k < leaf->nvals; k++) {
		c = darr_append(*changes);
		strlcpy(c->xpath, leaf->xpath, sizeof(c->xpath));
		c->operation = NB_OP_CREATE;
		c->value = leaf->vals[k];
	}
	return CMD_SUCCESS;
}

/* A path: move there, creating what it names, or set the leaf it ends at. */
static int cmd_path(struct mdcli_session *s, struct mdcli_word *w, int n)
{
	struct nb_cfg_change *changes = NULL;
	struct mdcli_leaf leaf;
	struct mdcli_pos pos;
	enum mdcli_walk r;
	int i = 0, ret = CMD_WARNING;

	path_start(s, &w, &n, &pos);
	r = mdcli_walk(s, &pos, w, n, &i, &leaf, &changes, MDCLI_SELECT_NONE);
	switch (r) {
	case MDCLI_WALK_ERR:
	case MDCLI_WALK_SELECT:
		break;
	case MDCLI_WALK_STOP:
		unknown_word(s->vty, &pos, w[i].s);
		break;
	case MDCLI_WALK_LEAF:
		if (i < n)
			vty_out(s->vty, "%% Unexpected after %s: %s\n", leaf.snode->name, w[i].s);
		else if (may_edit(s, &pos) && set_leaf(s, &leaf, &changes) == CMD_SUCCESS)
			ret = apply_changes(s, changes);
		break;
	case MDCLI_WALK_END:
		if (!mdcli_navigable(s, pos.region)) {
			if (pos.region == MDCLI_CONFIGURE)
				vty_out(s->vty,
					"%% Not in a configuration mode, enter one with edit-config or configure\n");
			else
				vty_out(s->vty,
					"%% The configure workflow stays below /configure, edit-config moves freely\n");
			break;
		}
		ret = apply_changes(s, changes);
		if (ret == CMD_SUCCESS)
			s->pos = pos;
		break;
	}
	darr_free(changes);
	return ret;
}

static int cmd_delete(struct mdcli_session *s, struct mdcli_word *w, int n)
{
	struct nb_config *candidate = mdcli_candidate();
	struct nb_cfg_change *changes = NULL;
	struct mdcli_leaf leaf;
	struct mdcli_pos pos;
	struct ly_set *set = NULL;
	char xpath[XPATH_MAXLEN];
	enum mdcli_walk r;
	int i = 0, ret = CMD_WARNING;

	path_start(s, &w, &n, &pos);
	/* a list without its key values is refused: no bulk delete */
	r = mdcli_walk(s, &pos, w, n, &i, &leaf, NULL, MDCLI_SELECT_NONE);
	if (r == MDCLI_WALK_ERR || r == MDCLI_WALK_SELECT)
		return CMD_WARNING;
	if (r == MDCLI_WALK_STOP) {
		unknown_word(s->vty, &pos, w[i].s);
		return CMD_WARNING;
	}
	if (i < n) {
		vty_out(s->vty, "%% Unexpected: %s\n", w[i].s);
		return CMD_WARNING;
	}
	if (!may_edit(s, &pos))
		return CMD_WARNING;

	if (r == MDCLI_WALK_END) {
		if (!pos.xpath[0]) {
			vty_out(s->vty, "%% delete needs a path below /configure\n");
			return CMD_WARNING;
		}
		strlcpy(xpath, pos.xpath, sizeof(xpath));
	} else {
		strlcpy(xpath, leaf.xpath, sizeof(xpath));
	}

	if (r == MDCLI_WALK_LEAF && leaf.snode->nodetype == LYS_LEAFLIST && leaf.nvals) {
		for (int k = 0; k < leaf.nvals; k++) {
			struct nb_cfg_change *c = darr_append(changes);

			strlcpy(c->xpath, xpath, sizeof(c->xpath));
			mdcli_add_predicate(c->xpath, sizeof(c->xpath), ".", leaf.vals[k]);
			c->operation = NB_OP_DESTROY;
			c->value = NULL;
			if (!candidate->dnode || !yang_dnode_exists(candidate->dnode, c->xpath)) {
				vty_out(s->vty, "%% Nothing to delete: %s is not set\n",
					mdcli_value_out(leaf.snode, leaf.vals[k]));
				darr_free(changes);
				return CMD_WARNING;
			}
		}
	} else {
		if (r == MDCLI_WALK_LEAF && leaf.nvals) {
			vty_out(s->vty, "%% delete takes no value for %s\n", leaf.snode->name);
			return CMD_WARNING;
		}
		/* every instance: a leaf-list without a value is all of it */
		if (candidate->dnode && !lyd_find_xpath(candidate->dnode, xpath, &set)) {
			for (uint32_t k = 0; k < set->count; k++) {
				const struct lyd_node *node = set->dnodes[k];
				struct nb_cfg_change *c;

				if (node->schema->nodetype == LYS_LEAFLIST &&
				    !mdcli_value_in_path(s->vty, node->schema,
							 lyd_get_value(node))) {
					ly_set_free(set, NULL);
					darr_free(changes);
					return CMD_WARNING;
				}
				c = darr_append(changes);
				lyd_path(node, LYD_PATH_STD, c->xpath, sizeof(c->xpath));
				c->operation = NB_OP_DESTROY;
				c->value = NULL;
			}
			ly_set_free(set, NULL);
		}
		if (!darr_len(changes)) {
			vty_out(s->vty, "%% Nothing to delete: it is not set\n");
			return CMD_WARNING;
		}
	}
	ret = apply_changes(s, changes);
	darr_free(changes);
	return ret;
}

static bool insert_is_place(const struct mdcli_word *w, enum nb_move_place *place)
{
	return !w->quoted && mdcli_move_place(w->s, place);
}

static bool insert_usage(struct vty *vty)
{
	vty_out(vty, "%% insert PATH first|last|before ENTRY|after ENTRY\n");
	return false;
}

/*
 * The words behind the entry of an insert: its place, and for before and
 * after the path of the entry it is counted from in anchor and its words in
 * name, both of size. list is the path of the list or leaf-list snode.
 * False with a message.
 */
static bool insert_place(struct vty *vty, const struct lysc_node *snode, const char *list,
			 const struct mdcli_word *w, int n, enum nb_move_place *place,
			 char *anchor, char *name, size_t size)
{
	size_t words = 1;

	anchor[0] = '\0';
	name[0] = '\0';
	if (n < 1 || !insert_is_place(&w[0], place))
		return insert_usage(vty);
	if (*place == NB_MOVE_BEFORE || *place == NB_MOVE_AFTER)
		words += mdcli_instance_words(snode, w + 1, n - 1);
	if ((size_t)n != words)
		return insert_usage(vty);
	if (words == 1)
		return true;
	strlcpy(anchor, list, size);
	return mdcli_add_instance(vty, snode, MDCLI_CONFIGURE, &w[1], anchor, size, name, size);
}

bool mdcli_move_place(const char *word, enum nb_move_place *place)
{
	static const struct {
		const char *word;
		enum nb_move_place place;
	} places[] = {
		{ "first", NB_MOVE_FIRST },
		{ "last", NB_MOVE_LAST },
		{ "before", NB_MOVE_BEFORE },
		{ "after", NB_MOVE_AFTER },
	};

	for (size_t i = 0; i < array_size(places); i++) {
		if (!strcmp(word, places[i].word)) {
			*place = places[i].place;
			return true;
		}
	}
	return false;
}

/* The entry at xpath that somebody set, NULL with a message for none. */
static const struct lyd_node *move_find(struct vty *vty, const char *name, const char *xpath)
{
	const struct nb_config *candidate = mdcli_candidate();
	const struct lyd_node *dnode;

	dnode = candidate->dnode ? yang_dnode_get(candidate->dnode, xpath) : NULL;
	if (dnode && !CHECK_FLAG(dnode->flags, LYD_DEFAULT))
		return dnode;
	vty_out(vty, "%% %s is not set\n", name);
	return NULL;
}

int mdcli_move_entry(struct mdcli_session *s, const char *xpath, const char *name,
		     enum nb_move_place place, const char *anchor, const char *anchor_name)
{
	struct nb_cfg_change *changes = NULL, *change;
	const struct lyd_node *dnode, *at = NULL;
	int ret;

	dnode = move_find(s->vty, name, xpath);
	if (!dnode)
		return CMD_WARNING;
	if (anchor) {
		at = move_find(s->vty, anchor_name, anchor);
		if (!at)
			return CMD_WARNING;
	}
	if (at == dnode) {
		vty_out(s->vty, "%% An entry cannot go before or after itself\n");
		return CMD_WARNING;
	}
	if (at && (at->schema != dnode->schema || lyd_parent(at) != lyd_parent(dnode))) {
		vty_out(s->vty, "%% %s and %s are not in one list\n", name, anchor_name);
		return CMD_WARNING;
	}

	change = darr_appendz(changes);
	change->operation = NB_OP_MOVE;
	change->place = place;
	change->anchor = anchor;
	strlcpy(change->xpath, xpath, sizeof(change->xpath));
	ret = apply_changes(s, changes);
	darr_free(changes);
	return ret;
}

/* insert PATH PLACE: an entry of a list the user orders goes elsewhere in it. */
static int cmd_insert(struct mdcli_session *s, struct mdcli_word *w, int n)
{
	char list[XPATH_MAXLEN], anchor[XPATH_MAXLEN], name[XPATH_MAXLEN];
	const struct lysc_node *snode;
	enum nb_move_place place;
	struct mdcli_leaf leaf;
	struct mdcli_pos pos;
	enum mdcli_walk r;
	int i = 0;

	path_start(s, &w, &n, &pos);
	r = mdcli_walk(s, &pos, w, n, &i, &leaf, NULL, MDCLI_SELECT_NONE);
	if (r == MDCLI_WALK_ERR || r == MDCLI_WALK_SELECT)
		return CMD_WARNING;
	if (!may_edit(s, &pos))
		return CMD_WARNING;

	snode = mdcli_ordered_target(r, &pos, &leaf, list, sizeof(list));
	if (!snode) {
		if (r == MDCLI_WALK_STOP && !insert_is_place(&w[i], &place))
			unknown_word(s->vty, &pos, w[i].s);
		else
			vty_out(s->vty, "%% %s is not ordered by the user\n",
				r == MDCLI_WALK_LEAF ? leaf.snode->name : pos.disp);
		return CMD_WARNING;
	}
	if (r == MDCLI_WALK_LEAF && (leaf.nvals != 1 || leaf.bracketed)) {
		vty_out(s->vty, "%% %s needs one value\n", snode->name);
		return CMD_WARNING;
	}
	if (!insert_place(s->vty, snode, list, w + i, n - i, &place, anchor, name, sizeof(anchor)))
		return CMD_WARNING;

	/* a leaf-list: the walk stopped at the list, the value is in leaf */
	if (r == MDCLI_WALK_LEAF)
		mdcli_add_predicate(list, sizeof(list), ".", leaf.vals[0]);
	return mdcli_move_entry(s, r == MDCLI_WALK_LEAF ? list : pos.xpath,
				r == MDCLI_WALK_LEAF ? leaf.vals[0] : pos.disp, place,
				anchor[0] ? anchor : NULL, name);
}

/* The node of tree at the place of node (of another tree), NULL if none. */
static struct lyd_node *find_same(const struct lyd_node *tree, const struct lyd_node *node)
{
	char xpath[XPATH_MAXLEN];
	struct lyd_node *found = NULL;

	if (!lyd_path(node, LYD_PATH_STD, xpath, sizeof(xpath)) ||
	    lyd_find_path(tree, xpath, false, &found))
		return NULL;
	return found;
}

/* The instance of the same ordered list before n, NULL for the first. */
static struct lyd_node *ordered_prev(const struct lyd_node *n)
{
	/* the first sibling's prev is the last one, whose next is NULL */
	if (!n->prev->next || n->prev->schema != n->schema)
		return NULL;
	return n->prev;
}

enum restore { RESTORE_DONE, RESTORE_NO_PLACE, RESTORE_FAILED };

/* A copy of node (recursive) inserted by insert at its place, false if not. */
static bool insert_copy(const struct lyd_node *node, struct lyd_node *place,
			LY_ERR (*insert)(struct lyd_node *, struct lyd_node *))
{
	struct lyd_node *dup = NULL;

	if (lyd_dup_single(node, NULL, LYD_DUP_RECURSIVE, &dup))
		return false;
	if (insert(place, dup)) {
		lyd_free_tree(dup);
		return false;
	}
	return true;
}

/*
 * Restore the member run of an ordered-by-user list from running into the
 * tree at its place: one the tree has keeps its position and gets
 * running's content, a missing one goes after the member running has
 * before it, or first. RESTORE_NO_PLACE when the tree has no place for it
 * (no parent), the caller merges it then.
 */
static enum restore restore_ordered(struct lyd_node *tree, const struct lyd_node *run)
{
	struct lyd_node *cand, *anchor, *child, *next;
	const struct lyd_node *rchild;

	cand = find_same(tree, run);
	if (cand) {
		if (run->schema->nodetype == LYS_LEAFLIST)
			return RESTORE_DONE;
		for (child = lyd_child(cand); child; child = next) {
			next = child->next;
			if (!lysc_is_key(child->schema))
				lyd_free_tree(child);
		}
		LY_LIST_FOR (lyd_child(run), rchild)
			if (!lysc_is_key(rchild->schema) &&
			    !insert_copy(rchild, cand, lyd_insert_child))
				return RESTORE_FAILED;
		return RESTORE_DONE;
	}

	anchor = ordered_prev(run);
	anchor = anchor ? find_same(tree, anchor) : NULL;
	if (anchor)
		return insert_copy(run, anchor, lyd_insert_after) ? RESTORE_DONE : RESTORE_FAILED;

	/* first: before the tree's first member, if it has one */
	if (!lyd_parent(run))
		return RESTORE_NO_PLACE;
	cand = find_same(tree, lyd_parent(run));
	if (!cand)
		return RESTORE_NO_PLACE;
	LY_LIST_FOR (lyd_child(cand), child)
		if (child->schema == run->schema)
			break;
	if (!child)
		return RESTORE_NO_PLACE;
	return insert_copy(run, child, lyd_insert_before) ? RESTORE_DONE : RESTORE_FAILED;
}

/*
 * Running's instances of xpath back in tree, *tree its first sibling. False
 * when one of them could not be restored.
 */
static bool discard_xpath(struct lyd_node **tree, const char *xpath)
{
	struct lyd_node *node, *dup = NULL;
	struct ly_set *set = NULL;
	enum restore restored;
	bool member, ok = true;

	/*
	 * every instance: a leaf-list without a value is all of it. A named
	 * member of an ordered-by-user list that running has too stays where it
	 * is, restore_ordered() gives it running's content. A whole list (the
	 * path ends without a key or value) gets running's members in running's
	 * order.
	 */
	member = xpath[strlen(xpath) - 1] == ']';
	if (*tree && !lyd_find_xpath(*tree, xpath, &set)) {
		for (uint32_t k = 0; k < set->count; k++) {
			node = set->dnodes[k];
			if (member && lysc_is_userordered(node->schema) && running_config->dnode &&
			    find_same(running_config->dnode, node))
				continue;
			if (node == *tree)
				*tree = node->next ?: (node->prev != node ? node->prev : NULL);
			lyd_free_tree(node);
		}
		ly_set_free(set, NULL);
		set = NULL;
	}
	if (!running_config->dnode || lyd_find_xpath(running_config->dnode, xpath, &set))
		return true;
	for (uint32_t k = 0; k < set->count && ok; k++) {
		if (member && lysc_is_userordered(set->dnodes[k]->schema)) {
			restored = *tree ? restore_ordered(*tree, set->dnodes[k])
					 : RESTORE_NO_PLACE;
			if (restored == RESTORE_FAILED)
				ok = false;
			if (restored != RESTORE_NO_PLACE)
				continue;
		}
		if (lyd_dup_single(set->dnodes[k], NULL, LYD_DUP_RECURSIVE | LYD_DUP_WITH_PARENTS,
				   &dup)) {
			ok = false;
			continue;
		}
		while (lyd_parent(dup))
			dup = lyd_parent(dup);
		if (yang_config_merge(tree, dup, LYD_MERGE_DESTRUCT))
			ok = false;
	}
	ly_set_free(set, NULL);
	return ok;
}

/* discard [path]: running back over the model-driven candidate or one part */
static int cmd_discard(struct mdcli_session *s, struct mdcli_word *w, int n)
{
	struct nb_config *candidate = mdcli_candidate(), *backup;
	char xpath[XPATH_MAXLEN];
	struct mdcli_leaf leaf;
	struct mdcli_pos pos;
	enum mdcli_walk r;
	int i = 0;

	if (!mdcli_writable(s)) {
		vty_out(s->vty, "%% Not in a configuration mode that changes the candidate\n");
		return CMD_WARNING;
	}
	/* the whole of it is allowed on any candidate: the way out of a refusal */
	if (!n)
		return candidate_discard(s, true) ? CMD_SUCCESS : CMD_WARNING;
	path_start(s, &w, &n, &pos);
	r = mdcli_walk(s, &pos, w, n, &i, &leaf, NULL, MDCLI_SELECT_NONE);
	if (r == MDCLI_WALK_ERR || r == MDCLI_WALK_SELECT)
		return CMD_WARNING;
	if (r == MDCLI_WALK_STOP || i < n) {
		unknown_word(s->vty, &pos, w[i].s);
		return CMD_WARNING;
	}
	if (pos.region != MDCLI_CONFIGURE) {
		vty_out(s->vty, "%% discard works below /configure\n");
		return CMD_WARNING;
	}
	strlcpy(xpath, r == MDCLI_WALK_LEAF ? leaf.xpath : pos.xpath, sizeof(xpath));
	if (!xpath[0])
		return candidate_discard(s, true) ? CMD_SUCCESS : CMD_WARNING;
	if (r == MDCLI_WALK_LEAF && leaf.snode->nodetype == LYS_LEAFLIST && leaf.nvals)
		mdcli_add_predicate(xpath, sizeof(xpath), ".", leaf.vals[0]);

	if (!mdcli_change_begin(s, false, false))
		return CMD_WARNING;
	/* a discard that fails leaves the candidate as it was */
	backup = nb_config_dup(candidate);
	if (!discard_xpath(&candidate->dnode, xpath)) {
		nb_config_replace(candidate, backup, false);
		mdcli_change_end(s, false, 0, NULL);
		vty_out(s->vty, "%% The discard failed, the candidate is unchanged\n");
		return CMD_WARNING;
	}
	nb_config_free(backup);
	mdcli_change_end(s, true, CLI_ENGINE_BIT(CLI_ENGINE_MD), NULL);
	return CMD_SUCCESS;
}

/*
 * info
 */

enum info_source { INFO_DEFAULT, INFO_RUNNING, INFO_CANDIDATE };

static int cmd_info(struct mdcli_session *s, struct mdcli_word *w, int n)
{
	enum mdcli_format fmt = MDCLI_FMT_TREE;
	enum info_source source = INFO_DEFAULT;
	const struct lyd_node *tree;
	struct lyd_node *shown;
	bool ok;
	struct mdcli_leaf leaf;
	struct mdcli_pos pos;
	bool detail = false;
	enum mdcli_walk r;
	int i = 0;

	for (; n && !w[0].quoted; w++, n--) {
		if (!strcmp(w[0].s, "flat"))
			fmt = MDCLI_FMT_FLAT;
		else if (!strcmp(w[0].s, "full-context"))
			fmt = MDCLI_FMT_FULL;
		else if (!strcmp(w[0].s, "json"))
			fmt = MDCLI_FMT_JSON;
		else if (!strcmp(w[0].s, "xml"))
			fmt = MDCLI_FMT_XML;
		else if (!strcmp(w[0].s, "detail"))
			detail = true;
		else if (!strcmp(w[0].s, "running") || !strcmp(w[0].s, "intended"))
			source = INFO_RUNNING;
		else if (!strcmp(w[0].s, "candidate"))
			source = INFO_CANDIDATE;
		else
			break;
	}

	path_start(s, &w, &n, &pos);
	/* a read: a list without its key values shows every entry */
	r = mdcli_walk(s, &pos, w, n, &i, &leaf, NULL, MDCLI_SELECT_LIST);
	if (r == MDCLI_WALK_ERR)
		return CMD_WARNING;
	if (r == MDCLI_WALK_STOP || i < n) {
		unknown_word(s->vty, &pos, w[i].s);
		return CMD_WARNING;
	}
	if (r == MDCLI_WALK_LEAF) {
		strlcpy(pos.xpath, leaf.xpath, sizeof(pos.xpath));
		if (leaf.snode->nodetype == LYS_LEAFLIST && leaf.nvals)
			mdcli_add_predicate(pos.xpath, sizeof(pos.xpath), ".", leaf.vals[0]);
	}

	switch (pos.region) {
	case MDCLI_ROOT:
	case MDCLI_SHOW:
		vty_out(s->vty, "%% info needs a place below /configure or /state\n");
		return CMD_WARNING;
	case MDCLI_STATE:
		s->state_pending = true;
		s->state_fmt = fmt;
		s->state_detail = detail;
		s->state_pos = pos;
		if (vty_mgmt_send_get_data_req(s->vty, MGMT_MSG_DATASTORE_OPERATIONAL, LYD_JSON,
					       GET_DATA_FLAG_STATE | GET_DATA_FLAG_CONFIG,
					       detail ? GET_DATA_DEFAULTS_ALL
						      : GET_DATA_DEFAULTS_EXPLICIT,
					       pos.xpath[0] ? pos.xpath : "/")) {
			s->state_pending = false;
			return CMD_WARNING;
		}
		return CMD_SUCCESS;
	case MDCLI_CONFIGURE:
		break;
	}

	if (source == INFO_DEFAULT)
		source = s->mode == MDCLI_MODE_NONE ? INFO_RUNNING : INFO_CANDIDATE;
	tree = source == INFO_RUNNING ? running_config->dnode : mdcli_candidate()->dnode;
	if (!detail)
		return mdcli_render_info(s->vty, tree, &pos, fmt, false) ? CMD_SUCCESS
									 : CMD_WARNING;

	/* the unset profile leaves with the values of the datastore's profile */
	shown = frr_profile_defaults_dup(tree, frr_profile_of_config(tree));
	ok = mdcli_render_info(s->vty, shown, &pos, fmt, true);
	lyd_free_all(shown);
	return ok ? CMD_SUCCESS : CMD_WARNING;
}

bool mgmt_mdcli_get_reply(struct vty *vty, LYD_FORMAT format, const void *result, size_t len,
			  int partial_error)
{
	struct mdcli_session *s = session_find(vty);
	int ret;

	if (!s || !s->state_pending)
		return false;
	s->state_pending = false;
	ret = mdcli_render_state(vty, format, result, partial_error, &s->state_pos, s->state_fmt,
				 s->state_detail);
	vty_mgmt_resume_response(vty, ret);
	return true;
}

/*
 * validate and commit
 */

/*
 * A validate or commit is mgmt_owner's op: it takes the model-driven parts
 * of candidate and running the session does not hold (the exclusive mode
 * holds the candidate's) until it ends. Nothing else is admitted on the
 * model-driven roots meanwhile.
 */
static int cmd_commit(struct mdcli_session *s, bool validate_only)
{
	struct vty *vty = s->vty;
	struct mgmt_owner_event event = {
		.type = MGMT_OWNER_COMMIT,
		.session = vty->mgmt_session_id,
		.origin = validate_only ? MGMT_OWNER_MDCLI_VALIDATE : MGMT_OWNER_MDCLI_COMMIT,
		.engine = MGMT_OWNER_MD,
	};
	struct mgmt_owner_answer answer;

	if (!mdcli_writable(s)) {
		vty_out(vty, "%% Not in a configuration mode that changes the candidate\n");
		return CMD_WARNING;
	}
	if (!validate_only && !mgmt_ds_md_candidate_differs())
		return CMD_SUCCESS;

	mgmt_fe_vty_op_step(vty->mgmt_session_id, &event, &answer, NULL);
	if (answer.verdict != MGMT_OWNER_ADMIT) {
		vty_mgmt_refuse_op(vty, &answer);
		return CMD_WARNING;
	}
	if (vty_mgmt_send_commit_config(vty, CLI_ENGINE_MD,
					validate_only ? VTY_MGMT_VALIDATE : VTY_MGMT_COMMIT))
		return CMD_WARNING_CONFIG_FAILED;
	return CMD_SUCCESS;
}

/*
 * The place
 */

static int floor_depth(const struct mdcli_session *s)
{
	return s->mode != MDCLI_MODE_NONE && !s->explicit_workflow ? 1 : 0;
}

static int cmd_up(struct mdcli_session *s, struct mdcli_word *w, int n)
{
	bool all = n > 0 && mdcli_word_is(&w[0], "all");
	bool implicit = s->mode != MDCLI_MODE_NONE && !s->explicit_workflow;

	if (n > (all ? 1 : 0)) {
		vty_out(s->vty, "%% exit [all]\n");
		return CMD_WARNING;
	}
	if (all) {
		if (implicit)
			return mode_leave(s);
		mdcli_pos_root(&s->pos);
		return CMD_SUCCESS;
	}
	if (s->pos.depth > floor_depth(s)) {
		mdcli_pos_up(&s->pos, s->pos.depth - 1);
		return CMD_SUCCESS;
	}
	if (implicit)
		return mode_leave(s);
	if (s->mode != MDCLI_MODE_NONE)
		vty_out(s->vty, "At the root: leave the %s mode with quit-config\n",
			mode_names[s->mode]);
	return CMD_SUCCESS;
}

static int cmd_quit_config(struct mdcli_session *s)
{
	if (s->mode == MDCLI_MODE_NONE) {
		vty_out(s->vty, "%% Not in a configuration mode\n");
		return CMD_WARNING;
	}
	if (!s->explicit_workflow) {
		vty_out(s->vty,
			"%% quit-config leaves edit-config, configure is left with exit all\n");
		return CMD_WARNING;
	}
	if (s->pos.depth) {
		vty_out(s->vty, "%% quit-config works at the root, go there with exit all\n");
		return CMD_WARNING;
	}
	return mode_leave(s);
}

static bool is_mode_word(const char *w)
{
	return !strcmp(w, "exclusive") || !strcmp(w, "global") || !strcmp(w, "read-only") ||
	       !strcmp(w, "private");
}

/* "/" followed by a word is an absolute path, a word of its own is the root */
static bool word_after_slash(struct mdcli_word *w, int n, int k)
{
	return n > k && !w[k].quoted && w[k].s[0] == '/';
}

/* The commands without arguments. commit has no "confirmed" yet. */
static bool takes_no_arguments(const char *cmd)
{
	static const char *const commands[] = {
		"commit", "pwd", "quit-config", "top", "validate", NULL,
	};

	for (const char *const *p = commands; *p; p++)
		if (!strcmp(cmd, *p))
			return true;
	return false;
}

static int dispatch(struct mdcli_session *s, struct mdcli_word *w, int n)
{
	const char *cmd = w[0].quoted ? "" : w[0].s;

	if (n > 1 && takes_no_arguments(cmd)) {
		vty_out(s->vty, "%% %s takes no arguments\n", cmd);
		return CMD_WARNING;
	}

	if (!strcmp(cmd, "edit-config") ||
	    (!strcmp(cmd, "configure") && n == 2 && !w[1].quoted && is_mode_word(w[1].s))) {
		if (n != 2 || w[1].quoted) {
			vty_out(s->vty, "%% %s exclusive|global|read-only\n", cmd);
			return CMD_WARNING;
		}
		return mode_enter(s, w[1].s, cmd[0] == 'e');
	}
	if (!strcmp(cmd, "configure") && n == 1 && s->mode == MDCLI_MODE_NONE) {
		vty_out(s->vty, "%% configure exclusive|global|read-only\n");
		return CMD_WARNING;
	}
	if (!strcmp(cmd, "quit-config"))
		return cmd_quit_config(s);
	if (!strcmp(cmd, "exit") || !strcmp(cmd, "back"))
		return cmd_up(s, w + 1, n - 1);
	if (!strcmp(cmd, "top")) {
		if (floor_depth(s))
			mdcli_pos_region(&s->pos, MDCLI_CONFIGURE);
		else
			mdcli_pos_root(&s->pos);
		return CMD_SUCCESS;
	}
	if (!strcmp(cmd, "pwd")) {
		vty_out(s->vty, "%s\n", s->pos.disp);
		return CMD_SUCCESS;
	}
	if (!strcmp(cmd, "info"))
		return cmd_info(s, w + 1, n - 1);
	if (!strcmp(cmd, "compare"))
		return mdcli_compare(s, w + 1, n - 1);
	if (!strcmp(cmd, "validate"))
		return cmd_commit(s, true);
	if (!strcmp(cmd, "commit"))
		return cmd_commit(s, false);
	if (!strcmp(cmd, "discard"))
		return cmd_discard(s, w + 1, n - 1);
	if (!strcmp(cmd, "delete"))
		return cmd_delete(s, w + 1, n - 1);
	if (!strcmp(cmd, "insert"))
		return cmd_insert(s, w + 1, n - 1);
	if (!strcmp(cmd, "load"))
		return mdcli_cmd_load(s, w + 1, n - 1);
	if (!strcmp(cmd, "rollback"))
		return mdcli_cmd_rollback(s, w + 1, n - 1);
	return cmd_path(s, w, n);
}

/* The arguments of a line that is the command word, NULL for another line. */
static const char *command_args(const char *line, const char *word)
{
	size_t len = strlen(word);

	while (isspace((unsigned char)*line))
		line++;
	if (strncmp(line, word, len) || (line[len] && !isspace((unsigned char)line[len])))
		return NULL;
	return line + len;
}

static int mdcli_execute(struct vty *vty, const char *line)
{
	struct mdcli_session *s;
	struct mdcli_word w[MDCLI_WORDS];
	const char *args;
	char *buf;
	int n, ret;

	/* every line, whatever it does: the vty may be in another workflow */
	if (!vty_mgmt_workflow_admit(vty, MGMT_WORKFLOW_MDCLI))
		return CMD_WARNING;
	s = session_get(vty);

	/* edit takes data the words of a line cannot hold, JSON say */
	args = command_args(line, "edit");
	if (args)
		return mdcli_cmd_edit(s, args);

	buf = XMALLOC(MTYPE_TMP, strlen(line) * 2 + 2);
	n = mdcli_tokenize(line, buf, w, MDCLI_WORDS);
	if (n < 0) {
		vty_out(vty, "%% A quote is not closed, or the line has too many words\n");
		ret = CMD_WARNING;
	} else if (!n) {
		ret = CMD_SUCCESS;
	} else if (word_after_slash(w, n, 0)) {
		/* an absolute path, never a command */
		ret = cmd_path(s, w, n);
	} else {
		ret = dispatch(s, w, n);
	}
	XFREE(MTYPE_TMP, buf);
	return ret;
}

/*
 * The hidden commands vtysh talks to
 */

/* The state the prompt shows: dirty mark, mode, workflow, the place. */
static void mdcli_prompt(struct vty *vty)
{
	struct mdcli_session *s = session_get(vty);
	bool dirty = mdcli_writable(s) && mgmt_ds_md_candidate_may_differ();

	vty_out(vty, "%c %s %c %s\n", dirty ? '*' : '-', mode_tags[s->mode],
		s->explicit_workflow ? 'e' : 'i', s->pos.disp);
}

/* The argument: one marker character, so an empty line is still a word,
 * then the line in base64.
 */
static char *decode_arg(const char *arg)
{
	size_t clen = strlen(arg);
	char *out = XMALLOC(MTYPE_TMP, clen + 1);
	struct base64_decodestate state;
	int len = 0;

	if (clen > 1) {
		base64_init_decodestate(&state);
		len = base64_decode_block(arg + 1, clen - 1, out, &state);
	}
	out[len] = '\0';
	return out;
}

DEFUN_HIDDEN(mdcli_exec, mdcli_exec_cmd, "XFRR_mdcli exec WORD",
	     "MD-CLI engine\n"
	     "Run a line\n"
	     "The line, base64 encoded behind one character\n")
{
	char *line = decode_arg(argv[2]->arg);
	int ret = mdcli_execute(vty, line);

	XFREE(MTYPE_TMP, line);
	return ret;
}

DEFUN_HIDDEN(mdcli_prompt_fn, mdcli_prompt_cmd, "XFRR_mdcli prompt",
	     "MD-CLI engine\n"
	     "The state the prompt shows\n")
{
	mdcli_prompt(vty);
	return CMD_SUCCESS;
}

DEFUN_HIDDEN(mdcli_complete_fn, mdcli_complete_cmd, "XFRR_mdcli complete WORD",
	     "MD-CLI engine\n"
	     "Complete a line\n"
	     "The line, base64 encoded behind one character\n")
{
	char *line = decode_arg(argv[2]->arg);

	mdcli_complete(session_get(vty), line);
	XFREE(MTYPE_TMP, line);
	return CMD_SUCCESS;
}

/* The CLI engines a session may use, the first one it starts in, from
 * running: "legacy-cli md-cli" when cli-engine has no value.
 */
DEFUN_HIDDEN(mdcli_engines_fn, mdcli_engines_cmd, "XFRR_mdcli engines",
	     "MD-CLI engine\n"
	     "The CLI engines a session may use\n")
{
	struct ly_set *set = NULL;

	if (running_config->dnode &&
	    !lyd_find_xpath(running_config->dnode, "/frr-cli:cli/cli-engine", &set) && set->count) {
		for (uint32_t i = 0; i < set->count; i++)
			vty_out(vty, "%s%s", i ? " " : "", lyd_get_value(set->dnodes[i]));
		vty_out(vty, "\n");
	} else {
		vty_out(vty, "legacy-cli md-cli\n");
	}
	ly_set_free(set, NULL);
	return CMD_SUCCESS;
}

/*
 * A schema node with the name of a command cannot be reached by name, one
 * with a compact form that fits no node has no word.
 */
static void check_name(const struct lysc_node *c, void *arg)
{
	static const char *const commands[] = {
		"back", "commit",      "compare",  "configure", "delete",   "discard",
		"edit", "edit-config", "exit",	   "info",	"insert",   "load",
		"pwd",	"quit-config", "rollback", "top",	"validate", NULL,
	};

	for (const char *const *p = commands; *p; p++)
		if (!strcmp(c->name, *p))
			zlog_err("MD-CLI: %s:%s has the name of a command and cannot be reached",
				 c->module->name, c->name);
	if (mdcli_form_broken(c))
		zlog_err("MD-CLI: the compact form of %s:%s does not fit its nodes, it is shown part by part",
			 c->module->name, c->name);
	if (c->nodetype & (LYS_CONTAINER | LYS_LIST))
		mdcli_each_child(c, MDCLI_CONFIGURE, check_name, arg);
}

void mgmt_mdcli_init(void)
{
	mdcli_each_child(NULL, MDCLI_CONFIGURE, check_name, NULL);

	install_element(VIEW_NODE, &mdcli_exec_cmd);
	install_element(VIEW_NODE, &mdcli_prompt_cmd);
	install_element(VIEW_NODE, &mdcli_complete_cmd);
	install_element(VIEW_NODE, &mdcli_engines_cmd);
}
