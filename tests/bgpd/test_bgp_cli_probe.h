// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The generic half of a call probe of the classic CLI: what a probe
 * program of an area (test_bgp_instance_cli, test_bgp_neighbor_cli) and
 * the case files of its groups share. It gives commands through
 * cmd_execute_command() in a session of a terminal, as a vty session does
 * it, keeps the log of the calls of every stand-in, and prints the cases.
 *
 * Three stand-ins belong here because more than one area meets them: the
 * cancellation of a timer, the soft clear of one peer in one address
 * family and the message that tells zebra whether BGP restarts gracefully.
 * A program that links this file wraps the three (linker option
 * --wrap=NAME, which sends every call of NAME from another object file to
 * __wrap_NAME and gives the function itself the name __real_NAME). The
 * program's own stand-ins and fixture are in its own file, which says what
 * they record.
 */

#ifndef _FRR_TEST_BGP_CLI_PROBE_H
#define _FRR_TEST_BGP_CLI_PROBE_H

#include "bgpd/bgpd.h"

struct vty;

extern void __wrap_event_cancel(struct event **event);
extern void __real_event_cancel(struct event **event);
extern int __wrap_peer_clear_soft(struct peer *peer, afi_t afi, safi_t safi,
				  enum bgp_clear_type stype);
extern int __real_peer_clear_soft(struct peer *peer, afi_t afi, safi_t safi,
				  enum bgp_clear_type stype);
extern int __wrap_bgp_zebra_send_capabilities(struct bgp *bgp, bool disable);
extern int __real_bgp_zebra_send_capabilities(struct bgp *bgp, bool disable);

/*
 * A case names the call it is at (probe_call), gives a command
 * (probe_command), compares what it finds with what is due (probe_due) and
 * ends (probe_end_case), which prints "<name>, <start>: OK" or the lines
 * of what was not as due. A case leaves the fixture as it found it.
 * probe_failed() is what the program returns: 1 when a case failed.
 */
extern void probe_call(const char *call);
extern void probe_due(const char *when, const char *what, uint64_t got, uint64_t want);
extern void probe_end_case(const char *name, const char *start);
extern int probe_failed(void);

/*
 * Give line in a new session after `enter` (NULL: in the configuration
 * mode, outside any instance) with the stand-ins recording, and return the
 * result code. The counts below start at zero with each command.
 */
extern int probe_command(const char *enter, const char *line);
/*
 * What the command under test has printed: while it runs (from a stand-in
 * or from probe_at_call) the bytes so far, afterwards all of them, until
 * the next probe_command(). The string is the frame's. These are the bytes
 * the command handed to its session, in the session's buffer: what a
 * session writes to its socket and when is the session's. The session is
 * one of a terminal (VTY_TERM). A text that a command gives only to
 * another kind of session is not seen here.
 */
extern const char *probe_answer(void);
/*
 * Several commands in ONE session, for a command that changes the node of
 * its session or whose effect shows in a command given behind it: the
 * lines one after the other after `enter`, the stand-ins recording over
 * all of them, the counts and the answer are those of all lines together.
 * results gets the result of each line (NULL: not wanted), the result of
 * the last line is returned. probe_node() is the node of the session after
 * the last line of the last probe_command() or probe_session().
 */
extern int probe_session(const char *enter, const char *const *lines, int n, int *results);
extern int probe_node(void);
/*
 * A step of the case between the command that enters the node and the
 * first line of the NEXT probe_command() or probe_session(): for a state
 * that entering the node takes away again. It is called once, the command
 * after that one has none.
 */
extern void probe_after_enter(void (*step)(void *arg), void *arg);
/* The same without recording: for what a case needs before its command. */
extern int probe_setup(const char *enter, const char *line);
/* One line in a session the caller made, without recording: the result. */
extern int probe_execute(struct vty *vty, const char *line);
/* A command under test runs: a stand-in of a case file records only then. */
extern bool probe_running(void);
/*
 * For a case that asks a stand-in directly (its answer, its record): the
 * stand-ins record and answer as during a command while running is true.
 * The case sets it back to false.
 */
extern void probe_set_running(bool running);
/*
 * Called at the start of every probe_command() and probe_session(), before
 * the first line: the program sets its own counts back to zero there.
 * NULL: nothing to do.
 */
extern void (*probe_on_command)(void);

/*
 * event_cancel() belongs to the frame because more than one group meets
 * it. Its stand-in records the call and then cancels for real. The timers
 * that were handed to it during the last command, in the order of the
 * calls (i from 0, NULL beyond the calls and beyond the first eight).
 */
extern int probe_event_cancels(void);
extern struct event **probe_event_cancel_arg(int i);

/*
 * The soft clear of one peer in one address family and the message that
 * tells zebra whether BGP restarts gracefully belong to the frame too:
 * every command that ends with a clear meets both. The calls of the last
 * command, in their order (NULL beyond the calls and beyond the first
 * PROBE_CALLS_KEPT of each of the two).
 *
 * What a stand-in answers is the case's choice, because a caller may use
 * the answer: probe_clear_answers() sets what every clear answers (0, or
 * an error of the clear), probe_gr_message_answers() what every message
 * answers (BGP_GR_SUCCESS or BGP_GR_FAILURE) and whether a message that
 * succeeds writes down what zebra was told, as the function itself does.
 * Without that the instance looks unchanged to the next address family and
 * the message repeats. A case sets both back: 0, and BGP_GR_SUCCESS without
 * the write, are what the program starts with.
 */
#define PROBE_CALLS_KEPT 128
struct probe_clear {
	struct peer *peer;
	afi_t afi;
	safi_t safi;
	enum bgp_clear_type stype;
};
extern int probe_clears(void);
extern const struct probe_clear *probe_clear(int i);
extern void probe_clear_answers(int answer);
struct probe_gr_message {
	struct bgp *bgp;
	bool disable;
};
extern int probe_gr_messages(void);
extern const struct probe_gr_message *probe_gr_message(int i);
extern void probe_gr_message_answers(int answer, bool writes_down);

/*
 * EVERY stand-in of the program, the ones of the case files included,
 * tells the frame each call it records while a command under test runs:
 * its function's name and the instance it works on (NULL where it has
 * none). probe_calls_total() is the number of such calls during the last
 * command. A case compares it with the sum of the calls it expects, so a
 * call of ANY stand-in that the case does not expect fails the case, also
 * a stand-in of another group that the case knows nothing about.
 */
extern void probe_note_call(const char *callee, struct bgp *bgp);
extern int probe_calls_total(void);
/*
 * The same with the arguments of the call, which the frame keeps: the
 * callee's own arguments in their order, without a leading instance (that
 * is bgp), each as a number (a pointer, an enumerator or an integer), 0
 * where there is none. So a group that meets a function another group
 * wraps reads the call here and needs no stand-in of its own:
 * probe_logged(i) is call i of the last command over ALL stand-ins, NULL
 * beyond the calls and beyond the first PROBE_CALLS_KEPT calls of the
 * command (of all stand-ins together, not of each). The count of calls is
 * not cut. A case checks that a record it reads is there. A pointer among
 * the arguments is the caller's and may be gone when the command is over:
 * what it points to is read at the call, from probe_at_call. A call with
 * more than PROBE_ARGS arguments loses the rest here: its group gives it a
 * stand-in with a record of its own.
 */
#define PROBE_ARGS 5
struct probe_logged {
	const char *callee;
	struct bgp *bgp;
	uintptr_t arg[PROBE_ARGS];
};
extern void probe_note_call_args(const char *callee, struct bgp *bgp, uintptr_t a0, uintptr_t a1,
				 uintptr_t a2, uintptr_t a3, uintptr_t a4);
extern const struct probe_logged *probe_logged(int i);
/*
 * Called at every probe_note_call(), so that a case can take what the
 * instance holds AT THE CALL. NULL: nobody. A case sets it back to NULL.
 */
extern void (*probe_at_call)(const char *callee, struct bgp *bgp);

#endif /* _FRR_TEST_BGP_CLI_PROBE_H */
