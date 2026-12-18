// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The staging of a load's classic lines into its private target
 * (mgmtd/mgmt_stage_lines.h).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/buffer.h"
#include "lib/darr.h"
#include "lib/memory.h"
#include "lib/vty.h"
#include "mgmtd/mgmt_stage.h"
#include "mgmtd/mgmt_stage_class.h"
#include "mgmtd/mgmt_stage_lines.h"

/* Direct blocks inside direct blocks, at most */
#define STAGE_DIRECT_DEPTH 8

struct stage {
	struct vty *vty;
	/* the nodes the open direct blocks were opened from */
	enum node_type direct_from[STAGE_DIRECT_DEPTH];
	unsigned int depth;
	struct mgmt_stage_outcome *out;
};

static const char *const class_names[MGMT_STAGE_CLASS_COUNT] = {
	[MGMT_STAGE_MODEL] = "model",	  [MGMT_STAGE_STRUCTURAL] = "structural",
	[MGMT_STAGE_SPLIT] = "split",	  [MGMT_STAGE_DEFERRED] = "direct",
	[MGMT_STAGE_REFUSED] = "refused",
};

static const char *node_name(enum node_type node)
{
	struct cmd_node *cnode = vector_lookup(cmdvec, node);

	return cnode && cnode->name ? cnode->name : "?";
}

/* What the line wrote on the staging vty, and nothing more */
static char *stage_output(struct vty *vty)
{
	char *text = buffer_getstr(vty->obuf);

	buffer_reset(vty->obuf);
	return text;
}

static void stage_refuse(struct stage *st, const struct mgmt_stage_input *line,
			 enum mgmt_stage_reason reason, const char *fmt, ...) PRINTFRR(4, 5);
static void stage_refuse(struct stage *st, const struct mgmt_stage_input *line,
			 enum mgmt_stage_reason reason, const char *fmt, ...)
{
	char *said = stage_output(st->vty);
	va_list ap;

	st->out->staging = mgmt_stage_report(reason);
	st->out->refused_line = line->number;
	st->out->refused_written_exit = line->written_exit;
	if (said && *said) {
		st->out->refused_text = said;
		return;
	}
	XFREE(MTYPE_TMP, said);
	va_start(ap, fmt);
	st->out->refused_text = vasprintfrr(MTYPE_TMP, fmt, ap);
	va_end(ap);
}

/* What an accepted line wrote, into the outcome's notes */
static void stage_note(struct stage *st, const struct mgmt_stage_input *line, char *said)
{
	struct mgmt_stage_note *note = darr_append(st->out->notes);

	note->number = line->number;
	note->text = said;
}

static enum mgmt_stage_result stage_result(int ret)
{
	switch (ret) {
	case CMD_SUCCESS:
		return MGMT_STAGE_SUCCESS;
	case CMD_ERR_NOTHING_TODO:
		return MGMT_STAGE_NOTHING_TODO;
	case CMD_WARNING:
		return MGMT_STAGE_WARNING;
	case CMD_ERR_NO_MATCH:
		return MGMT_STAGE_NO_MATCH;
	}
	return MGMT_STAGE_ERROR;
}

/* The node change a handler made */
static enum mgmt_stage_node stage_node_change(enum node_type before, enum node_type after)
{
	if (after == before)
		return MGMT_STAGE_NODE_NONE;
	for (enum node_type n = after; n > CONFIG_NODE; n = node_parent(n))
		if (n == before)
			return MGMT_STAGE_NODE_ENTER;
	return MGMT_STAGE_NODE_EXIT;
}

/* A direct line into the stream, its node change simulated */
static bool stage_record(struct stage *st, const struct mgmt_stage_input *line,
			 const struct mgmt_stage_class_entry *entry, int depth_change)
{
	struct mgmt_stage_direct *direct;

	if (depth_change > 0 && st->depth == STAGE_DIRECT_DEPTH) {
		stage_refuse(st, line, MGMT_STAGE_REASON_CONTEXT,
			     "direct blocks nest deeper than %d", STAGE_DIRECT_DEPTH);
		return false;
	}
	direct = darr_append(st->out->direct);
	direct->number = line->number;
	direct->node = st->vty->node;
	direct->effect = depth_change > 0   ? MGMT_STAGE_NODE_ENTER
			 : depth_change < 0 ? MGMT_STAGE_NODE_EXIT
					    : MGMT_STAGE_NODE_NONE;
	direct->text = XSTRDUP(MTYPE_TMP, line->text);
	if (depth_change > 0) {
		st->direct_from[st->depth++] = st->vty->node;
		st->vty->node = entry->enters;
	} else if (depth_change < 0) {
		st->vty->node = st->direct_from[--st->depth];
	}
	return true;
}

/* One line: false when it refused the load */
static bool stage_line(struct stage *st, const struct mgmt_stage_input *line)
{
	const struct mgmt_stage_class_entry *entry = NULL;
	struct mgmt_stage_match match = {};
	struct cmd_stage_match m;
	struct mgmt_stage_step step;
	enum node_type node = st->vty->node;
	bool ok = false;
	int ret;

	ret = cmd_stage_match(st->vty, line->text, &m);
	if (ret == CMD_ERR_NOTHING_TODO) {
		cmd_stage_match_free(&m);
		return true;
	}
	match.matched = ret == CMD_SUCCESS;
	if (match.matched)
		entry = mgmt_stage_class_lookup(node, m.el);
	match.cls = entry ? entry->cls : MGMT_STAGE_CLASS_COUNT;
	match.node = entry ? entry->effect : MGMT_STAGE_NODE_NONE;
	match.sticky = st->vty->stage_sticky;
	match.in_direct = st->depth > 0;

	mgmt_stage_line_dispatch(&match, &step);
	switch (step.action) {
	case MGMT_STAGE_RUN: {
		struct mgmt_stage_line run = {
			.cls = match.cls,
			.in_direct = match.in_direct,
		};
		char *said;

		ret = cmd_stage_run(st->vty, &m);
		run.result = stage_result(ret);
		run.sticky = st->vty->stage_sticky;
		run.node = stage_node_change(node, st->vty->node);
		said = buffer_getstr(st->vty->obuf);
		run.output = said && *said;
		mgmt_stage_line_step(&run, &step);
		if (step.action == MGMT_STAGE_CONTINUE && step.keeps_output) {
			stage_note(st, line, said);
			said = NULL;
		}
		XFREE(MTYPE_TMP, said);
		if (step.action == MGMT_STAGE_CONTINUE) {
			buffer_reset(st->vty->obuf);
			ok = true;
			break;
		}
		stage_refuse(st, line, step.reason, "the line failed in node %s", node_name(node));
		break;
	}
	case MGMT_STAGE_RECORD_DIRECT:
		ok = stage_record(st, line, entry, step.direct_depth);
		break;
	case MGMT_STAGE_REFUSE:
		if (step.reason == MGMT_STAGE_REASON_UNKNOWN)
			stage_refuse(st, line, step.reason, "no command matches in node %s",
				     node_name(node));
		else if (!entry)
			stage_refuse(st, line, step.reason, "the command has no staging class");
		else
			stage_refuse(st, line, step.reason, "a %s line has no place %s",
				     class_names[entry->cls],
				     match.in_direct ? "in a block of direct lines" : "in a load");
		break;
	case MGMT_STAGE_CONTINUE:
	case MGMT_STAGE_ACTION_COUNT:
		/* dispatch decides nothing else */
		stage_refuse(st, line, MGMT_STAGE_REASON_CONTEXT, "no staging decision");
		break;
	}
	cmd_stage_match_free(&m);
	return ok;
}

void mgmt_stage_lines(struct nb_config *target, const struct mgmt_stage_input *lines, size_t n,
		      struct mgmt_stage_outcome *outcome)
{
	struct stage st = { .out = outcome };
	struct mgmt_stage_step step;
	size_t i;

	memset(outcome, 0, sizeof(*outcome));
	outcome->staging = MGMT_LOAD_STAGE_OK;
	st.vty = vty_stage_new(target);

	for (i = 0; i < n; i++)
		if (!stage_line(&st, &lines[i]))
			break;

	if (i == n) {
		mgmt_stage_end(st.depth > 0, st.vty->stage_sticky, &step);
		if (step.action == MGMT_STAGE_REFUSE && n)
			stage_refuse(&st, &lines[n - 1], step.reason,
				     "a block of direct lines is open at the end");
		else if (step.action == MGMT_STAGE_REFUSE)
			outcome->staging = mgmt_stage_report(step.reason);
	}
	vty_stage_free(&st.vty);
}

void mgmt_stage_outcome_fini(struct mgmt_stage_outcome *outcome)
{
	struct mgmt_stage_direct *direct;
	struct mgmt_stage_note *note;

	darr_foreach_p (outcome->direct, direct)
		XFREE(MTYPE_TMP, direct->text);
	darr_free(outcome->direct);
	darr_foreach_p (outcome->notes, note)
		XFREE(MTYPE_TMP, note->text);
	darr_free(outcome->notes);
	XFREE(MTYPE_TMP, outcome->refused_text);
	memset(outcome, 0, sizeof(*outcome));
}
