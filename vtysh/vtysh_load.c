// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * vtysh's side of a configuration load, without I/O (vtysh/vtysh_load.h).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "config_load.h"
#include "memory.h"
#include "vtysh/vtysh_load.h"

void vtysh_load_capture_init(struct vtysh_load_capture *c)
{
	memset(c, 0, sizeof(*c));
	c->at = CONFIG_NODE;
}

void vtysh_load_capture_free(struct vtysh_load_capture *c)
{
	XFREE(MTYPE_TMP, c->buf);
	XFREE(MTYPE_TMP, c->text);
	vtysh_load_capture_init(c);
}

void vtysh_load_capture_read(struct vtysh_load_capture *c, unsigned long number)
{
	if (number <= c->last || c->ended)
		c->refused = true;
	c->last = number;
}

static bool refuse(struct vtysh_load_capture *c)
{
	c->refused = true;
	return false;
}

/* Append a record; false: the record is refused */
static bool append(struct vtysh_load_capture *c, unsigned long number,
		   enum config_load_record_kind kind, const char *text)
{
	size_t need = config_load_record(NULL, 0, number, kind, text);

	if (!need)
		return false;
	if (c->len + need > c->cap) {
		c->cap = MAX(c->cap * 2, c->len + need);
		c->buf = XREALLOC(MTYPE_TMP, c->buf, c->cap);
	}
	config_load_record(c->buf + c->len, c->cap - c->len, number, kind, text);
	c->len += need;
	return true;
}

static bool append_exits(struct vtysh_load_capture *c, unsigned int exits, unsigned long number)
{
	while (exits--)
		if (!append(c, number, CONFIG_LOAD_RECORD_EXIT, "exit"))
			return false;
	return true;
}

bool vtysh_load_capture_line(struct vtysh_load_capture *c, const enum node_type *parent,
			     unsigned long number, const char *text, enum node_type match,
			     enum vtysh_node_effect effect, enum node_type entered)
{
	enum node_type after;
	unsigned int exits;

	if (c->refused || c->ended || !number || number != c->last || strchr(text, '\n') ||
	    !vtysh_deliver_context(parent, c->at, match, effect, entered, &exits, &after))
		return refuse(c);
	/* the exits carry the last line before this one */
	if ((exits && !append_exits(c, exits, number - 1)) ||
	    !append(c, number, CONFIG_LOAD_RECORD_LINE, text))
		return refuse(c);
	c->at = after;
	return true;
}

bool vtysh_load_capture_end(struct vtysh_load_capture *c, const enum node_type *parent)
{
	unsigned int exits;

	if (c->refused || c->ended || !vtysh_deliver_context_end(parent, c->at, &exits))
		return refuse(c);
	if (exits && !append_exits(c, exits, c->last))
		return refuse(c);
	c->at = CONFIG_NODE;
	c->ended = true;
	return true;
}

bool vtysh_load_capture_section(struct vtysh_load_capture *c, unsigned long number,
				const char *divider, const char *section, size_t len)
{
	if (c->refused || !c->ended || c->section || number <= c->last ||
	    !append(c, number, CONFIG_LOAD_RECORD_SECTION, divider))
		return refuse(c);
	if (c->len + len > c->cap) {
		c->cap = c->len + len;
		c->buf = XREALLOC(MTYPE_TMP, c->buf, c->cap);
	}
	memcpy(c->buf + c->len, section, len);
	c->len += len;
	c->last = number;
	c->section = true;
	return true;
}

/*
 * The effect of a line of mgmtd's that matched in node match, from vtysh's
 * node after the line (after vtysh's handler ran): STAYS when that is
 * match, LEAVES when it is match's parent, else ENTERS it. The capture
 * follows the parser: mgmtd's text is in vtysh's node after each line.
 */
static enum vtysh_node_effect vtysh_node_effect(const enum node_type *parent, enum node_type match,
						enum node_type after)
{
	if (after == match)
		return VTYSH_NODE_STAYS;
	if (match > CONFIG_NODE && match < NODE_TYPE_MAX && after == parent[match])
		return VTYSH_NODE_LEAVES;
	return VTYSH_NODE_ENTERS;
}

/* The line without the one LF it was read with, in a buffer of the capture's */
static const char *file_text(struct vtysh_load_capture *c, const char *line)
{
	size_t len = strlen(line);

	if (len && line[len - 1] == '\n')
		len--;
	if (len + 1 > c->text_cap) {
		c->text_cap = len + 1;
		c->text = XREALLOC(MTYPE_TMP, c->text, c->text_cap);
	}
	memcpy(c->text, line, len);
	c->text[len] = '\0';
	return c->text;
}

bool vtysh_load_capture_file_line(struct vtysh_load_capture *c, const enum node_type *parent,
				  unsigned long number, const char *line, enum vtysh_load_line kind,
				  enum node_type match, enum node_type after)
{
	vtysh_load_capture_read(c, number);
	switch (kind) {
	case VTYSH_LOAD_LINE_OTHER:
		break;
	case VTYSH_LOAD_LINE_MGMTD:
		return vtysh_load_capture_line(c, parent, number, file_text(c, line), match,
					       vtysh_node_effect(parent, match, after), after);
	case VTYSH_LOAD_LINE_UNMATCHED:
		return refuse(c);
	}
	return !c->refused;
}

bool vtysh_load_capture_file_section(struct vtysh_load_capture *c, unsigned long number,
				     const char *line, const char *section, size_t len)
{
	return vtysh_load_capture_section(c, number, file_text(c, line), section, len);
}

void vtysh_load_capture_incomplete(struct vtysh_load_capture *c)
{
	c->refused = true;
}

enum vtysh_load_result vtysh_load_result(bool submitted, const char *answer)
{
	struct config_load_answer a;

	if (!submitted)
		return VTYSH_LOAD_NOT_SUBMITTED;
	if (!answer || !config_load_answer_decode(answer, &a))
		return VTYSH_LOAD_UNKNOWN;
	switch (a.kind) {
	case CONFIG_LOAD_ANSWER_COMMITTED:
		return VTYSH_LOAD_COMMITTED;
	case CONFIG_LOAD_ANSWER_WITH_PROBLEMS:
		return VTYSH_LOAD_WITH_PROBLEMS;
	case CONFIG_LOAD_ANSWER_REFUSED:
		return VTYSH_LOAD_REFUSED;
	case CONFIG_LOAD_ANSWER_BUSY:
		return VTYSH_LOAD_BUSY;
	case CONFIG_LOAD_ANSWER_KIND_COUNT:
		break;
	}
	return VTYSH_LOAD_UNKNOWN;
}

struct vtysh_load_next vtysh_load_exit(enum vtysh_load_result result, unsigned int retries)
{
	switch (result) {
	case VTYSH_LOAD_COMMITTED:
		return (struct vtysh_load_next){ .exit = 0 };
	case VTYSH_LOAD_WITH_PROBLEMS:
		return (struct vtysh_load_next){ .exit = 2 };
	case VTYSH_LOAD_BUSY:
		/* the holder is named by the caller; past the bound it is refused */
		if (retries < VTYSH_LOAD_BUSY_BOUND)
			return (struct vtysh_load_next){ .retry = true };
		return (struct vtysh_load_next){ .exit = 1 };
	case VTYSH_LOAD_UNKNOWN:
		/* never sent again: a replace may have been applied */
		return (struct vtysh_load_next){ .exit = 3 };
	case VTYSH_LOAD_NOT_SUBMITTED:
	case VTYSH_LOAD_REFUSED:
	case VTYSH_LOAD_RESULT_COUNT:
		break;
	}
	return (struct vtysh_load_next){ .exit = 1 };
}

enum vtysh_load_action vtysh_load_run_init(struct vtysh_load_run *run, bool request, bool other)
{
	memset(run, 0, sizeof(*run));
	run->request = request;
	run->other = other;
	return VTYSH_LOAD_DO_NONE;
}

enum vtysh_load_action vtysh_load_step(struct vtysh_load_run *run, const struct vtysh_load_ev *ev)
{
	return VTYSH_LOAD_DO_NONE;
}

int vtysh_load_status(bool request, int request_exit, bool other, int other_status)
{
	return -1;
}
