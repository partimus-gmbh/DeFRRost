// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * vtysh's side of a configuration load, without I/O (vtysh/vtysh_load.h).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "config_load.h"
#include "memory.h"
#include "policy_file.h"
#include "printfrr.h"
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
	case VTYSH_LOAD_LINE_FAILED:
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

bool vtysh_load_capture_complete(const struct vtysh_load_capture *c)
{
	return c->ended && !c->refused;
}

enum vtysh_load_pre vtysh_load_pre_next(enum vtysh_load_pre pre, bool dry_run, bool stopped,
					int status)
{
	switch (pre) {
	case VTYSH_LOAD_PRE_LINES:
	case VTYSH_LOAD_PRE_NOT_BEGUN:
	case VTYSH_LOAD_PRE_COUNT:
		return pre;
	case VTYSH_LOAD_PRE_ENABLE:
	case VTYSH_LOAD_PRE_AWAIT:
	case VTYSH_LOAD_PRE_CONFIGURE:
	case VTYSH_LOAD_PRE_START:
		break;
	}
	/* a stopped load writes nothing more */
	if (stopped)
		return VTYSH_LOAD_PRE_NOT_BEGUN;
	switch (pre) {
	case VTYSH_LOAD_PRE_ENABLE:
		return dry_run ? VTYSH_LOAD_PRE_CONFIGURE : VTYSH_LOAD_PRE_AWAIT;
	case VTYSH_LOAD_PRE_AWAIT:
		return VTYSH_LOAD_PRE_CONFIGURE;
	case VTYSH_LOAD_PRE_CONFIGURE:
		if (status != CMD_SUCCESS)
			return VTYSH_LOAD_PRE_NOT_BEGUN;
		return dry_run ? VTYSH_LOAD_PRE_LINES : VTYSH_LOAD_PRE_START;
	case VTYSH_LOAD_PRE_START:
	case VTYSH_LOAD_PRE_LINES:
	case VTYSH_LOAD_PRE_NOT_BEGUN:
	case VTYSH_LOAD_PRE_COUNT:
		break;
	}
	return VTYSH_LOAD_PRE_LINES;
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

int vtysh_load_status(bool request, int request_exit, bool other, int other_status)
{
	if (request && request_exit)
		return request_exit;
	if (other)
		return other_status;
	return request ? request_exit : 0;
}

static enum vtysh_load_action run_done(struct vtysh_load_run *run)
{
	int request_exit = run->request ? vtysh_load_exit(run->result, run->retries).exit : 0;

	run->state = VTYSH_LOAD_S_DONE;
	run->exit = run->unread ? run->unread
				: vtysh_load_status(run->request, request_exit, run->other,
						    run->other_status);
	return VTYSH_LOAD_DO_EXIT;
}

/* The request ended with result: the other daemons' lines come now */
/*
 * The request ended with result: mgmtd's connection is closed, so that
 * mgmtd holds nothing of it (a busy request it would keep for another
 * submit, a request whose frame it refused), whatever the result was.
 */
static enum vtysh_load_action run_request_end(struct vtysh_load_run *run,
					      enum vtysh_load_result result)
{
	run->result = result;
	run->state = VTYSH_LOAD_S_CLOSE;
	return VTYSH_LOAD_DO_CLOSE;
}

/* mgmtd's connection was closed: the other daemons' lines come now */
static enum vtysh_load_action run_closed(struct vtysh_load_run *run)
{
	/* an input that was not read gives the other daemons nothing */
	if (!run->other || run->unread)
		return run_done(run);
	run->state = VTYSH_LOAD_S_LINES;
	return VTYSH_LOAD_DO_LINES;
}

enum vtysh_load_ev_kind vtysh_load_frame_event(enum vtysh_send_result sent, bool answer)
{
	switch (sent) {
	case VTYSH_SENT_NOTHING:
	case VTYSH_SENT_PART:
		/* not all of it reached mgmtd: whatever it held is not the frame */
		return VTYSH_LOAD_EV_UNSENT;
	case VTYSH_SENT_ANSWER_LOST:
	case VTYSH_SENT_RESULT_COUNT:
		return answer ? VTYSH_LOAD_EV_ANSWER : VTYSH_LOAD_EV_GONE;
	case VTYSH_SENT_TAKEN:
		return answer ? VTYSH_LOAD_EV_ANSWER : VTYSH_LOAD_EV_TAKEN;
	case VTYSH_SENT_WARNING:
	case VTYSH_SENT_REFUSED:
	case VTYSH_SENT_OTHER_INSTANCE:
		break;
	}
	/* the answer line is the answer, a failed status without one a refusal */
	return answer ? VTYSH_LOAD_EV_ANSWER : VTYSH_LOAD_EV_REFUSED;
}

enum vtysh_load_action vtysh_load_run_init(struct vtysh_load_run *run, bool request, bool other)
{
	memset(run, 0, sizeof(*run));
	run->request = request;
	run->other = other;
	if (request) {
		run->state = VTYSH_LOAD_S_CAPTURE;
		return VTYSH_LOAD_DO_CAPTURE;
	}
	if (other) {
		run->state = VTYSH_LOAD_S_LINES;
		return VTYSH_LOAD_DO_LINES;
	}
	return run_done(run);
}

/*
 * The capture was refused: it is never submitted, but mgmtd must see its
 * request end, or a boot waits for the bound. The request is begun and
 * the connection closed once the begin is taken.
 */
static enum vtysh_load_action run_capture_refused(struct vtysh_load_run *run,
						  const struct vtysh_load_ev *ev)
{
	run->drop = true;
	if (ev->kind == VTYSH_LOAD_EV_CAPTURE_REFUSED && ev->status && run->other)
		run->unread = ev->status;
	run->state = VTYSH_LOAD_S_CONNECT;
	return VTYSH_LOAD_DO_CONNECT;
}

/* A frame before the submit was taken: the next chunk, or the submit */
static enum vtysh_load_action run_next_frame(struct vtysh_load_run *run)
{
	if (run->sent < run->chunks) {
		run->state = VTYSH_LOAD_S_CHUNK;
		return VTYSH_LOAD_DO_CHUNK;
	}
	run->state = VTYSH_LOAD_S_SUBMIT;
	return VTYSH_LOAD_DO_SUBMIT;
}

static enum vtysh_load_action run_before_submit(struct vtysh_load_run *run,
						const struct vtysh_load_ev *ev)
{
	/* a refused capture's request: only its begin, then the close */
	if (run->drop && (ev->kind == VTYSH_LOAD_EV_TAKEN || ev->kind == VTYSH_LOAD_EV_ANSWER ||
			  ev->kind == VTYSH_LOAD_EV_REFUSED || ev->kind == VTYSH_LOAD_EV_UNSENT ||
			  ev->kind == VTYSH_LOAD_EV_GONE))
		return run_request_end(run, VTYSH_LOAD_NOT_SUBMITTED);
	switch (ev->kind) {
	case VTYSH_LOAD_EV_TAKEN:
		if (run->state == VTYSH_LOAD_S_CHUNK)
			run->sent++;
		return run_next_frame(run);
	case VTYSH_LOAD_EV_ANSWER:
		/* the request ended before its submit: nothing else is understood */
		return run_request_end(run, ev->result == VTYSH_LOAD_REFUSED ? VTYSH_LOAD_REFUSED
									     : VTYSH_LOAD_UNKNOWN);
	case VTYSH_LOAD_EV_UNSENT:
	case VTYSH_LOAD_EV_REFUSED:
	case VTYSH_LOAD_EV_GONE:
		/* a frame mgmtd did not take is followed by no other */
		return run_request_end(run, VTYSH_LOAD_NOT_SUBMITTED);
	case VTYSH_LOAD_EV_CAPTURED:
	case VTYSH_LOAD_EV_CAPTURE_REFUSED:
	case VTYSH_LOAD_EV_CONNECTED:
	case VTYSH_LOAD_EV_WAITED:
	case VTYSH_LOAD_EV_CLOSED:
	case VTYSH_LOAD_EV_DELIVERED:
	case VTYSH_LOAD_EV_COUNT:
		break;
	}
	return VTYSH_LOAD_DO_NONE;
}

static enum vtysh_load_action run_submitted(struct vtysh_load_run *run,
					    const struct vtysh_load_ev *ev)
{
	enum vtysh_load_result result;

	switch (ev->kind) {
	case VTYSH_LOAD_EV_ANSWER:
		result = ev->result;
		if (result == VTYSH_LOAD_NOT_SUBMITTED || result >= VTYSH_LOAD_RESULT_COUNT)
			result = VTYSH_LOAD_UNKNOWN;
		if (vtysh_load_exit(result, run->retries).retry) {
			/* the first busy answer is shown: it names who the load waits for */
			run->tell = !run->retries;
			run->state = VTYSH_LOAD_S_BUSY;
			return VTYSH_LOAD_DO_WAIT;
		}
		return run_request_end(run, result);
	case VTYSH_LOAD_EV_UNSENT:
	case VTYSH_LOAD_EV_REFUSED:
		/* not written whole, or not taken: mgmtd has no submit of it */
		return run_request_end(run, VTYSH_LOAD_NOT_SUBMITTED);
	case VTYSH_LOAD_EV_TAKEN:
	case VTYSH_LOAD_EV_GONE:
		/* written, and no answer: whether it committed is not known */
		return run_request_end(run, VTYSH_LOAD_UNKNOWN);
	case VTYSH_LOAD_EV_CAPTURED:
	case VTYSH_LOAD_EV_CAPTURE_REFUSED:
	case VTYSH_LOAD_EV_CONNECTED:
	case VTYSH_LOAD_EV_WAITED:
	case VTYSH_LOAD_EV_CLOSED:
	case VTYSH_LOAD_EV_DELIVERED:
	case VTYSH_LOAD_EV_COUNT:
		break;
	}
	return VTYSH_LOAD_DO_NONE;
}

enum vtysh_load_action vtysh_load_step(struct vtysh_load_run *run, const struct vtysh_load_ev *ev)
{
	switch (run->state) {
	case VTYSH_LOAD_S_CAPTURE:
		if (ev->kind == VTYSH_LOAD_EV_CAPTURE_REFUSED ||
		    (ev->kind == VTYSH_LOAD_EV_CAPTURED && ev->len > CONFIG_LOAD_PAYLOAD_MAX))
			return run_capture_refused(run, ev);
		if (ev->kind != VTYSH_LOAD_EV_CAPTURED)
			break;
		run->chunks = (ev->len + CONFIG_LOAD_CHUNK_MAX - 1) / CONFIG_LOAD_CHUNK_MAX;
		run->state = VTYSH_LOAD_S_CONNECT;
		return VTYSH_LOAD_DO_CONNECT;
	case VTYSH_LOAD_S_CONNECT:
		if (ev->kind == VTYSH_LOAD_EV_UNSENT)
			return run_request_end(run, VTYSH_LOAD_NOT_SUBMITTED);
		if (ev->kind != VTYSH_LOAD_EV_CONNECTED)
			break;
		run->state = VTYSH_LOAD_S_BEGIN;
		return VTYSH_LOAD_DO_BEGIN;
	case VTYSH_LOAD_S_BEGIN:
	case VTYSH_LOAD_S_CHUNK:
		return run_before_submit(run, ev);
	case VTYSH_LOAD_S_SUBMIT:
		return run_submitted(run, ev);
	case VTYSH_LOAD_S_BUSY:
		if (ev->kind != VTYSH_LOAD_EV_WAITED)
			break;
		run->retries++;
		run->tell = false;
		run->state = VTYSH_LOAD_S_SUBMIT;
		return VTYSH_LOAD_DO_SUBMIT;
	case VTYSH_LOAD_S_CLOSE:
		if (ev->kind != VTYSH_LOAD_EV_CLOSED)
			break;
		return run_closed(run);
	case VTYSH_LOAD_S_LINES:
		if (ev->kind != VTYSH_LOAD_EV_DELIVERED)
			break;
		run->other_status = ev->status;
		return run_done(run);
	case VTYSH_LOAD_S_DONE:
	case VTYSH_LOAD_S_COUNT:
		break;
	}
	return VTYSH_LOAD_DO_NONE;
}

bool vtysh_load_input_whole(const char *data, size_t len)
{
	return !len || !memchr(data, '\0', len);
}

enum vtysh_input_answer vtysh_load_input_ask(const char *path, const char *data, size_t len,
					     char *why, size_t size)
{
	struct policy_file_old old;

	if (!vtysh_load_input_whole(data, len)) {
		snprintfrr(why, size,
			   "Could not read the configuration file %s: it holds a NUL byte", path);
		return VTYSH_INPUT_NOT_READ;
	}
	if (policy_file_ask(data, len, &old) == POLICY_FILE_OLD_FORMAT) {
		policy_file_say(why, size, path, path, &old);
		return VTYSH_INPUT_OLD_FORMAT;
	}
	return VTYSH_INPUT_TAKEN;
}
