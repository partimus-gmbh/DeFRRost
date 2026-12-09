// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The generic half of a call probe of the classic CLI, see
 * test_bgp_cli_probe.h. test_bgp_instance_cli.c and
 * test_bgp_neighbor_cli.c share it. The code was the first half of
 * test_bgp_instance_cli.c and is moved unchanged: the instance program's
 * output is the same.
 */

#include <zebra.h>

#include "buffer.h"
#include "command.h"
#include "memory.h"
#include "printfrr.h"
#include "vty.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_zebra.h"

#include "tests/bgpd/test_bgp_cli_probe.h"

static int failed;

/* One case: its name, the call it is at, and what was not as due. */
static const char *case_call;
static char case_bad[8192];

void probe_due(const char *when, const char *what, uint64_t got, uint64_t want)
{
	char line[256];

	if (got == want)
		return;
	snprintfrr(line, sizeof(line),
		   "  %s, %s: %s is 0x%" PRIx64 " where 0x%" PRIx64 " was due\n", case_call, when,
		   what, got, want);
	strlcat(case_bad, line, sizeof(case_bad));
}

void probe_end_case(const char *name, const char *start)
{
	if (!case_bad[0]) {
		printf("%s, %s: OK\n", name, start);
	} else {
		printf("%s, %s: failed\n%s", name, start, case_bad);
		failed = 1;
	}
	/* a whole line at once: the log lines of the library come in between */
	fflush(stdout);
	case_bad[0] = '\0';
}

void probe_call(const char *call)
{
	case_call = call;
}

int probe_failed(void)
{
	return failed;
}

/* Whether a command under test runs: the stand-ins record and answer. */
static bool armed;

void (*probe_at_call)(const char *callee, struct bgp *bgp);
void (*probe_on_command)(void);

/* The calls that any stand-in of the program recorded during a command. */
static int calls_total;
static struct probe_logged logged[PROBE_CALLS_KEPT];

void probe_note_call_args(const char *callee, struct bgp *bgp, uintptr_t a0, uintptr_t a1,
			  uintptr_t a2, uintptr_t a3, uintptr_t a4)
{
	if (calls_total < PROBE_CALLS_KEPT)
		logged[calls_total] = (struct probe_logged){ callee, bgp, { a0, a1, a2, a3, a4 } };
	calls_total++;
	if (probe_at_call)
		probe_at_call(callee, bgp);
}

void probe_note_call(const char *callee, struct bgp *bgp)
{
	probe_note_call_args(callee, bgp, 0, 0, 0, 0, 0);
}

const struct probe_logged *probe_logged(int i)
{
	return i >= 0 && i < calls_total && i < PROBE_CALLS_KEPT ? &logged[i] : NULL;
}

int probe_calls_total(void)
{
	return calls_total;
}

/*
 * Stand-in for the cancellation of a timer: the timer it is given, and
 * then the cancellation itself, so that the command goes on as it does in
 * the daemon.
 */
static struct {
	int calls;
	struct event **arg[8];
} cancel;

void __wrap_event_cancel(struct event **event)
{
	if (armed) {
		if (cancel.calls < (int)array_size(cancel.arg))
			cancel.arg[cancel.calls] = event;
		cancel.calls++;
		probe_note_call_args("event_cancel", NULL, (uintptr_t)event, 0, 0, 0, 0);
	}
	__real_event_cancel(event);
}

int probe_event_cancels(void)
{
	return cancel.calls;
}

/* Stand-in for the soft clear of one peer in one address family. */
static struct {
	int answer;
	int calls;
	struct probe_clear call[PROBE_CALLS_KEPT];
} clear;

int __wrap_peer_clear_soft(struct peer *peer, afi_t afi, safi_t safi, enum bgp_clear_type stype)
{
	if (!armed)
		return __real_peer_clear_soft(peer, afi, safi, stype);
	if (clear.calls < PROBE_CALLS_KEPT)
		clear.call[clear.calls] = (struct probe_clear){ peer, afi, safi, stype };
	clear.calls++;
	probe_note_call_args("peer_clear_soft", peer->bgp, (uintptr_t)peer, afi, safi, stype, 0);
	return clear.answer;
}

int probe_clears(void)
{
	return clear.calls;
}

const struct probe_clear *probe_clear(int i)
{
	return i >= 0 && i < clear.calls && i < PROBE_CALLS_KEPT ? &clear.call[i] : NULL;
}

void probe_clear_answers(int answer)
{
	clear.answer = answer;
}

/* Stand-in for the message to zebra about graceful restart. */
static struct {
	int answer;
	bool writes_down;
	int calls;
	struct probe_gr_message call[PROBE_CALLS_KEPT];
} gr_message = { .answer = BGP_GR_SUCCESS };

int __wrap_bgp_zebra_send_capabilities(struct bgp *bgp, bool disable)
{
	if (!armed)
		return __real_bgp_zebra_send_capabilities(bgp, disable);
	if (gr_message.calls < PROBE_CALLS_KEPT)
		gr_message.call[gr_message.calls] = (struct probe_gr_message){ bgp, disable };
	gr_message.calls++;
	probe_note_call_args("bgp_zebra_send_capabilities", bgp, disable, 0, 0, 0, 0);
	if (gr_message.answer == BGP_GR_SUCCESS && gr_message.writes_down)
		bgp->present_zebra_gr_state = disable ? ZEBRA_GR_DISABLE : ZEBRA_GR_ENABLE;
	return gr_message.answer;
}

int probe_gr_messages(void)
{
	return gr_message.calls;
}

const struct probe_gr_message *probe_gr_message(int i)
{
	return i >= 0 && i < gr_message.calls && i < PROBE_CALLS_KEPT ? &gr_message.call[i] : NULL;
}

void probe_gr_message_answers(int answer, bool writes_down)
{
	gr_message.answer = answer;
	gr_message.writes_down = writes_down;
}

struct event **probe_event_cancel_arg(int i)
{
	if (i < 0 || i >= cancel.calls || i >= (int)array_size(cancel.arg))
		return NULL;
	return cancel.arg[i];
}

/* The session of the command under test while it runs, and what it printed. */
static struct vty *probe_vty;
static char *answer;
/* The node of that session when its last command had run. */
static int node_after;
/* The step of a case behind the entry of the next session, with its argument. */
static void (*after_enter)(void *arg);
static void *after_enter_arg;

int probe_execute(struct vty *vty, const char *line)
{
	vector vline = cmd_make_strvec(line);
	int ret = cmd_execute_command(vline, vty, NULL, 0);

	cmd_free_strvec(vline);
	return ret;
}

/*
 * Give line in a new session after `enter` (NULL: in the configuration
 * mode, outside any instance), with the stand-ins recording: the result.
 */
static int probe_lines(const char *enter, const char *const *lines, int n, int *results)
{
	struct vty *vty = vty_new();
	int ret = CMD_SUCCESS;
	int i;

	vty->type = VTY_TERM;
	vty->node = CONFIG_NODE;
	if (enter)
		assert(probe_execute(vty, enter) == CMD_SUCCESS);
	/* what entering the node printed is not the command's */
	buffer_reset(vty->obuf);
	if (after_enter) {
		after_enter(after_enter_arg);
		after_enter = NULL;
	}

	if (probe_on_command)
		probe_on_command();
	cancel.calls = 0;
	clear.calls = 0;
	gr_message.calls = 0;
	calls_total = 0;
	armed = true;
	probe_vty = vty;
	for (i = 0; i < n; i++) {
		ret = probe_execute(vty, lines[i]);
		if (results)
			results[i] = ret;
	}
	/* what the commands printed stays for probe_answer() */
	probe_answer();
	node_after = vty->node;
	probe_vty = NULL;
	armed = false;

	vty_close(vty);
	return ret;
}

int probe_session(const char *enter, const char *const *lines, int n, int *results)
{
	return probe_lines(enter, lines, n, results);
}

int probe_node(void)
{
	return node_after;
}

void probe_after_enter(void (*step)(void *arg), void *arg)
{
	after_enter = step;
	after_enter_arg = arg;
}

/*
 * The session is one of a terminal: it puts a carriage return in front of
 * every line feed a command gives (buffer_put_crlf()). Exactly that one is
 * taken out again, so the answer has the bytes the command gave, a
 * carriage return of its own included. What the command that entered the
 * node printed is not in it: the buffer is emptied before the command
 * under test.
 */
const char *probe_answer(void)
{
	char *from, *to;

	if (!probe_vty)
		return answer ? answer : "";
	XFREE(MTYPE_TMP, answer);
	answer = buffer_getstr(probe_vty->obuf);
	for (from = to = answer; *from; from++) {
		if (from[0] == '\r' && from[1] == '\n')
			continue;
		*to++ = *from;
	}
	*to = '\0';
	return answer;
}

int probe_command(const char *enter, const char *line)
{
	return probe_lines(enter, &line, 1, NULL);
}

int probe_setup(const char *enter, const char *line)
{
	struct vty *vty = vty_new();
	int ret;

	vty->type = VTY_TERM;
	vty->node = CONFIG_NODE;
	if (enter)
		assert(probe_execute(vty, enter) == CMD_SUCCESS);
	ret = probe_execute(vty, line);
	vty_close(vty);
	return ret;
}

bool probe_running(void)
{
	return armed;
}

void probe_set_running(bool running)
{
	armed = running;
}
