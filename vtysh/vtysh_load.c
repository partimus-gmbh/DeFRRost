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

bool vtysh_load_capture_file_line(struct vtysh_load_capture *c, const enum node_type *parent,
				  unsigned long number, const char *line, enum vtysh_load_line kind,
				  enum node_type match, enum node_type after)
{
	return true;
}

bool vtysh_load_capture_file_section(struct vtysh_load_capture *c, unsigned long number,
				     const char *line, const char *section, size_t len)
{
	return true;
}

void vtysh_load_capture_incomplete(struct vtysh_load_capture *c)
{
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
