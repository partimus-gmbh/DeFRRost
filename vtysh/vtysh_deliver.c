// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What vtysh writes to each connection of a daemon, what follows from the
 * answer, and how a load or a configuration stops, without I/O
 * (vtysh/vtysh_deliver.h).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "vtysh/vtysh_deliver.h"

bool vtysh_conn_member(const struct vtysh_scope *scope, const struct vtysh_conn *c)
{
	return (scope->config && c->cfg_member) || (scope->load && c->load_member);
}

void vtysh_send_plan(const struct vtysh_scope *scope, const struct vtysh_conn *c,
		     enum vtysh_send_kind kind, struct vtysh_send_plan *plan)
{
	memset(plan, 0, sizeof(*plan));
	if (c->excluded) {
		plan->action = VTYSH_SEND_SKIP_EXCLUDED;
		return;
	}
	if (scope->load || scope->config) {
		/* its recipients are fixed: nobody is connected inside it */
		if (!vtysh_conn_member(scope, c))
			plan->action = VTYSH_SEND_SKIP_ABSENT;
		else if (c->open && !c->remade)
			plan->action = VTYSH_SEND_WRITE;
		else
			plan->action = VTYSH_SEND_STOP;
		return;
	}
	if (!c->open && (!c->can_reconnect || c->held)) {
		plan->action = VTYSH_SEND_SKIP_ABSENT;
		return;
	}
	/*
	 * as upstream: a lost connection is made again quietly, but not a
	 * held one: what the lost one held would not be in the new one
	 */
	plan->action = VTYSH_SEND_WRITE;
	plan->connect = !c->open;
	plan->retry = !c->held;
}

void vtysh_send_done(const struct vtysh_scope *scope, const struct vtysh_conn *c,
		     enum vtysh_send_kind kind, const struct vtysh_send_plan *plan, bool retried,
		     enum vtysh_send_result result, struct vtysh_send_done *done)
{
	memset(done, 0, sizeof(*done));
	done->cfg_member = c->cfg_member;
	done->armed = c->armed;

	switch (result) {
	case VTYSH_SENT_NOTHING:
	case VTYSH_SENT_PART:
	case VTYSH_SENT_ANSWER_LOST:
	case VTYSH_SENT_RESULT_COUNT:
		/* the connection is closed: its vty left everything in the daemon */
		done->cfg_member = false;
		done->armed = false;
		if (scope->load || scope->config)
			done->outcome = VTYSH_SENT_ENDS;
		else if (result == VTYSH_SENT_NOTHING) {
			done->outcome = VTYSH_SENT_GONE;
			/* only a command nothing of which was written is written again */
			done->retry = plan->retry && !retried;
		} else
			done->outcome = VTYSH_SENT_BROKE;
		return;
	case VTYSH_SENT_TAKEN:
		done->outcome = VTYSH_SENT_TOOK;
		break;
	case VTYSH_SENT_WARNING:
	case VTYSH_SENT_REFUSED:
		done->outcome = VTYSH_SENT_DID_NOT_TAKE;
		break;
	case VTYSH_SENT_OTHER_INSTANCE:
		done->outcome = VTYSH_SENT_NOT_ITS;
		break;
	}

	switch (kind) {
	case VTYSH_SEND_CONFIGURE:
		if (result == VTYSH_SENT_TAKEN)
			done->cfg_member = true;
		break;
	case VTYSH_SEND_END:
		done->cfg_member = false;
		break;
	case VTYSH_SEND_MARKER:
		/* the daemon read it: what it armed is held until the end marker */
		done->armed = true;
		break;
	case VTYSH_SEND_MARKER_END:
		/* answered after the daemon took the state back */
		done->armed = false;
		break;
	case VTYSH_SEND_LINE:
	case VTYSH_SEND_QUERY:
	case VTYSH_SEND_KIND_COUNT:
		break;
	}
}

bool vtysh_send_next(enum vtysh_deliver_executor executor, enum vtysh_send_kind kind,
		     enum vtysh_send_outcome outcome, enum vtysh_send_result result)
{
	/* the configuration ends for everybody */
	if (kind == VTYSH_SEND_END)
		return true;
	if (outcome == VTYSH_SENT_ENDS)
		return false;
	switch (kind) {
	case VTYSH_SEND_MARKER:
	case VTYSH_SEND_MARKER_END:
	case VTYSH_SEND_QUERY:
		return true;
	case VTYSH_SEND_CONFIGURE:
	case VTYSH_SEND_LINE:
	case VTYSH_SEND_END:
	case VTYSH_SEND_KIND_COUNT:
		break;
	}
	switch (outcome) {
	case VTYSH_SENT_TOOK:
	case VTYSH_SENT_NOT_ITS:
	case VTYSH_SENT_GONE:
		return true;
	case VTYSH_SENT_DID_NOT_TAKE:
		/* a daemon's CMD_WARNING: the file reader goes on, -c does not */
		return kind == VTYSH_SEND_LINE && result == VTYSH_SENT_WARNING &&
		       executor == VTYSH_DELIVER_FILE;
	case VTYSH_SENT_BROKE:
	case VTYSH_SENT_ENDS:
	case VTYSH_SENT_OUTCOME_COUNT:
		break;
	}
	return false;
}

void vtysh_line_add(struct vtysh_line_in *in, unsigned int bit, const struct vtysh_send_plan *plan,
		    enum vtysh_send_outcome outcome, enum vtysh_send_result result)
{
	switch (plan->action) {
	case VTYSH_SEND_SKIP_EXCLUDED:
		in->excluded |= bit;
		return;
	case VTYSH_SEND_SKIP_ABSENT:
		in->absent |= bit;
		return;
	case VTYSH_SEND_STOP:
		in->ends |= bit;
		return;
	case VTYSH_SEND_WRITE:
	case VTYSH_SEND_ACTION_COUNT:
		break;
	}
	switch (outcome) {
	case VTYSH_SENT_TOOK:
		in->written |= bit;
		in->took |= bit;
		in->last_answered = false;
		break;
	case VTYSH_SENT_DID_NOT_TAKE:
		in->written |= bit;
		if (result == VTYSH_SENT_WARNING)
			in->warned |= bit;
		else
			in->refused |= bit;
		in->last_answered = true;
		break;
	case VTYSH_SENT_NOT_ITS:
		in->written |= bit;
		in->other |= bit;
		break;
	case VTYSH_SENT_GONE:
		in->absent |= bit;
		break;
	case VTYSH_SENT_BROKE:
		in->written |= bit;
		in->broke |= bit;
		in->last_answered = true;
		break;
	case VTYSH_SENT_ENDS:
	case VTYSH_SENT_OUTCOME_COUNT:
		in->ends |= bit;
		break;
	}
}

void vtysh_line_decide(const struct vtysh_line_in *in, struct vtysh_line_out *out)
{
	unsigned int eligible = in->mask & ~in->excluded;
	unsigned int answered = in->took | in->refused | in->warned | in->broke;

	memset(out, 0, sizeof(*out));
	/* no connection of the daemon got the line: not running, or gone outside a load */
	out->absent = eligible & in->absent & ~in->written & ~in->ends;
	/* every instance that answered said another instance's (upstream's rule) */
	out->no_instance = eligible & in->other & ~answered & ~in->ends;

	if (in->mask & in->ends)
		out->verdict = VTYSH_LINE_ENDS;
	else if (in->executor == VTYSH_DELIVER_COMMAND && in->kind == VTYSH_SEND_LINE &&
		 !in->leaves && !(in->mask & in->excluded) && eligible &&
		 !(eligible & ~out->absent))
		out->verdict = VTYSH_LINE_NO_DAEMON;
	else if (eligible & in->broke)
		out->verdict = VTYSH_LINE_BROKE;
	else if (eligible & in->refused)
		out->verdict = VTYSH_LINE_REFUSED;
	else if (out->no_instance)
		out->verdict = VTYSH_LINE_NO_INSTANCE;
	else if (eligible & in->warned)
		out->verdict = VTYSH_LINE_WARNING;
	else
		out->verdict = VTYSH_LINE_OK;

	out->failed = out->verdict != VTYSH_LINE_OK && out->verdict != VTYSH_LINE_WARNING;
	out->undo = in->kind == VTYSH_SEND_CONFIGURE && out->verdict != VTYSH_LINE_OK;

	switch (in->kind) {
	case VTYSH_SEND_END:
		out->handler = out->verdict != VTYSH_LINE_ENDS;
		break;
	case VTYSH_SEND_CONFIGURE:
		out->handler = out->verdict == VTYSH_LINE_OK;
		break;
	case VTYSH_SEND_LINE:
		if (in->executor == VTYSH_DELIVER_COMMAND)
			/* as upstream, vtysh enters a node whose daemons are not running */
			out->handler = out->verdict == VTYSH_LINE_OK ||
				       out->verdict == VTYSH_LINE_NO_DAEMON;
		else
			/* as upstream, the file reader follows the last daemon it wrote to */
			out->handler = (out->verdict == VTYSH_LINE_OK ||
					out->verdict == VTYSH_LINE_WARNING) &&
				       !in->last_answered;
		break;
	case VTYSH_SEND_MARKER:
	case VTYSH_SEND_MARKER_END:
	case VTYSH_SEND_QUERY:
	case VTYSH_SEND_KIND_COUNT:
		break;
	}
}

enum vtysh_stop_action vtysh_stop_conn(const struct vtysh_conn *c, bool load_ends)
{
	/* a closed or remade connection: its vty left it all in the daemon */
	if (!c->open || c->remade)
		return VTYSH_STOP_KEEP;
	if (load_ends && c->armed)
		return VTYSH_STOP_ABANDON;
	if (c->cfg_member)
		return VTYSH_STOP_END;
	return VTYSH_STOP_KEEP;
}

enum vtysh_stop_action vtysh_stop_end_done(enum vtysh_send_result result)
{
	return result == VTYSH_SENT_TAKEN ? VTYSH_STOP_KEEP : VTYSH_STOP_ABANDON;
}

int vtysh_command_stopped(int status, bool stopped, int *node)
{
	if (!stopped)
		return status;
	if (*node >= CONFIG_NODE)
		*node = ENABLE_NODE;
	return CMD_WARNING_CONFIG_FAILED;
}

bool vtysh_save_whole(unsigned int excluded, unsigned int unreachable)
{
	return !excluded && !unreachable;
}

unsigned int vtysh_save_broke(unsigned int asked, unsigned int gave)
{
	return asked & ~gave;
}

unsigned int vtysh_save_line_lost(unsigned int mask, unsigned int gave)
{
	return mask & gave ? 0 : mask;
}

static bool config_node(enum node_type node)
{
	return node > CONFIG_NODE && node < NODE_TYPE_MAX;
}

/*
 * The exits from at up to match, following the registered parents: -1 when
 * match is not at or above at, or the parents of at do not end in
 * CONFIG_NODE.
 */
static int exits_to(const enum node_type *parent, enum node_type at, enum node_type match)
{
	int exits = 0;

	while (at != match) {
		if (!config_node(at) || exits >= NODE_TYPE_MAX)
			return -1;
		at = parent[at];
		exits++;
	}
	return exits;
}

bool vtysh_deliver_context(const enum node_type *parent, enum node_type at, enum node_type match,
			   enum vtysh_node_effect effect, enum node_type entered,
			   unsigned int *exits, enum node_type *after)
{
	int n = exits_to(parent, at, match);

	/* a match below CONFIG_NODE never comes, a broken chain above at refuses too */
	if (n < 0 || exits_to(parent, at, CONFIG_NODE) < 0)
		return false;

	switch (effect) {
	case VTYSH_NODE_LEAVES:
		if (match == CONFIG_NODE)
			return false;
		*after = parent[match];
		break;
	case VTYSH_NODE_ENTERS:
		/* where the node was entered from does not count: its parents do */
		if (!config_node(entered) || exits_to(parent, entered, CONFIG_NODE) < 0)
			return false;
		*after = entered;
		break;
	case VTYSH_NODE_STAYS:
	case VTYSH_NODE_EFFECT_COUNT:
		*after = match;
		break;
	}
	*exits = n;
	return true;
}

bool vtysh_deliver_context_end(const enum node_type *parent, enum node_type at, unsigned int *exits)
{
	int n = exits_to(parent, at, CONFIG_NODE);

	if (n < 0)
		return false;
	*exits = n;
	return true;
}
