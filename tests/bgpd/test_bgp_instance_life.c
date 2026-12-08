// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The two commands that make and end a BGP instance, `router bgp` and
 * `no router bgp`, observed through the classic CLI in a PROGRAM that
 * owns every instance it has. Each case function starts without any
 * instance and makes the ones it needs by their commands. The named cases
 * of one function share those instances, one after the other (the default
 * instance that the first case of a function makes is the one its later
 * cases enter). What is left at the end of a function is ended by a call
 * of the function behind `no router bgp` itself, bgp_delete(), not by a
 * command (wipe()). So a case can end the default instance, have a
 * process with none or with exactly one, and end an instance for real
 * while the stand-ins record. The shared probe (test_bgp_instance_cli.c)
 * cannot: its instances belong to every group.
 *
 * Every line is parsed and run by cmd_execute_command() in a session of a
 * terminal that starts in the configuration node, as a vty session does
 * it. Nothing here names a handler or a function behind one, so the
 * program is the same before and after the code behind the commands
 * moves.
 *
 * Five functions the two commands call have a stand-in (linker option
 * --wrap, see tests/bgpd/subdir.am). Each records its call into ONE log,
 * in the order of the calls, and then runs the function itself, except
 * where a case selected an answer of the socket:
 * - bgp_lookup_by_as_name_type(): all seven arguments, the texts copied,
 * - bgp_handle_socket(): its arguments. A case can make it answer an
 *   error in place of the function,
 * - bgp_vpn_leak_export() and bgp_delete(): the instance,
 * - vpn_leak_postchange_all(): nothing of its own, the leaks
 *   that waited for a default instance that appears.
 * Every record also holds what the command had printed at the call, the
 * number of instances of the process, its EVPN instance and, of the
 * instance of the call, the number, the number as it was given, the name,
 * the notation, the configured marks, the flags, the flags of the VRF and
 * the local number of its first peer as they were at the call. A text
 * that does not fit its record fails the case that runs.
 *
 * What the linker cannot give: a call inside the object file that defines
 * the callee is not sent to a stand-in. bgp_get() and bgp_delete() call
 * bgp_handle_socket() from bgpd.c, bgp_get() calls
 * bgp_lookup_by_as_name_type() from bgpd.c: those calls are not in the
 * log. The log has the calls from the file of the handlers and from the
 * file of the setters, which is where the two commands call from before
 * and after the move. bgp_get_vty() has no stand-in: its caller was in
 * its own file before the move.
 *
 * A case compares, each for itself: the result code, every byte the
 * command printed, the node of the session and the instance it is in
 * afterwards, the number of calls of all five stand-ins and each call
 * with its arguments, what was printed at each call, the instances of the
 * process in the order of its list, and the fields of an instance that
 * the commands write (struct shot). An expected instance is a pointer
 * taken before the command, and an instance that a command makes is
 * looked up behind it.
 *
 * A command that can end an instance (every form of `no router bgp`) is
 * compared by identities: the number of the QOBJ node of an instance,
 * taken while the instance is there. The stand-in of bgp_delete() records
 * that number before the function runs. The instances that are due to
 * stay are compared by it in the list of the process behind every line
 * the program gives (the runner, run(), says exactly what that covers).
 * When it does not hold, the case is printed and the program ends with
 * it: every pointer of the cases behind it may be of an instance that
 * ended. A pointer to an instance that was due to end is not compared and
 * not read afterwards.
 *
 * State that the lines of these cases do not make is set by hand and
 * named "by hand" where it is: the mark of an instance that EVPN made
 * (BGP_VRF_AUTO), an L3VNI, the flags of the VPN and EVPN configuration
 * of a VRF (commands of an address family set those, and the cases give
 * one of them, `import vrf GREEN`, in one setup), a flag of a deletion in
 * progress, and a node in the VPN
 * table of the default instance. The process listens on no socket
 * (BGP_OPT_NO_LISTEN), so bgp_handle_socket() itself does nothing here:
 * the attempt and the flag in front of it are seen, a socket is not. The
 * listener that an attempt leaves in the list of the process when it
 * listens is put there by hand, for the instance and for another one.
 * The answer that a case selects for the stand-in of the socket is
 * compared by asking the stand-in itself: the command drops it.
 *
 * Not seen here: a call of a function without a stand-in, what the five
 * functions do when they run (routes, zebra, peers, timers), a second
 * session inside an instance that ends, and what a session writes to its
 * socket.
 */

#include <zebra.h>

#include "buffer.h"
#include "command.h"
#include "defaults.h"
#include "linklist.h"
#include "memory.h"
#include "prefix.h"
#include "printfrr.h"
#include "qobj.h"
#include "vrf.h"
#include "vty.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_aspath.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_network.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"

#include "tests/bgpd/test_bgp_cli_process.h"
#include "tests/bgpd/test_bgp_instance_cli_lifecycle.h"

#define NO_PROCESS "% No BGP process is configured\n"
#define SPECIFY	   "% Please specify ASN and VRF\n"
#define MISMATCH   "BGP instance name and AS number mismatch\n"
#define RUNNING	   "BGP instance is already running; AS is "
#define CANT_FIND  "% Can't find BGP instance\n"
#define L3VNI	   "% Please unconfigure l3vni 4711\n"
#define DEPENDENT  "% Cannot delete default BGP instance. Dependent VRF instances exist\n"
/* BGP_PRIVATE_AS_MAX and BGP_AS4_MAX */
#define RESERVED "Reserved AS used (65535|4294967295); AS is "

static int failed;

/* One case: its name, and what was not as due. */
static const char *case_name;
static char case_bad[8192];

/* The case that ended last, for what is found between two cases. */
static const char *last_name = "the start of the program";
/* What is found between two cases is a case of its own, printed only when it failed. */
static char between_name[256];
static bool between;

static void end(void)
{
	if (!case_bad[0]) {
		printf("%s: OK\n", case_name);
	} else {
		printf("%s: failed\n%s", case_name, case_bad);
		failed = 1;
	}
	/* a whole line at once: the log lines of the library come in between */
	fflush(stdout);
	/* the case is over: what is found from here on is not its own */
	if (!between)
		last_name = case_name;
	case_name = NULL;
	case_bad[0] = '\0';
	between = false;
}

static void begin(const char *name)
{
	/* what was found since the last case ended is printed under its own name */
	if (between && case_bad[0])
		end();
	between = false;
	case_name = name;
	case_bad[0] = '\0';
}

/*
 * A line about something that is not as due goes to the case that runs.
 * Between two cases (a setup or a snapshot in front of the next begin())
 * it goes to a case of its own, named for the case behind which it was
 * found, so that it neither fails a case that had ended nor is lost.
 */
static void bad(const char *line)
{
	if (!case_name) {
		snprintfrr(between_name, sizeof(between_name), "between the cases, behind \"%s\"",
			   last_name);
		case_name = between_name;
		case_bad[0] = '\0';
		between = true;
	}
	strlcat(case_bad, line, sizeof(case_bad));
}

static void due(const char *what, uint64_t got, uint64_t want)
{
	char line[256];

	if (got == want)
		return;
	snprintfrr(line, sizeof(line), "  %s is 0x%" PRIx64 " where 0x%" PRIx64 " was due\n", what,
		   got, want);
	bad(line);
}

/* A text on one line: a line feed inside it is shown as a bar. */
static void text_due(const char *what, const char *got, const char *want)
{
	char line[1024];
	char *c;

	if (!strcmp(got, want))
		return;
	snprintfrr(line, sizeof(line), "  %s is \"%s\" where \"%s\" was due", what, got, want);
	for (c = line; *c; c++)
		if (*c == '\n')
			*c = '|';
	bad(line);
	bad("\n");
}

/* The session of the command under test while it runs, and what it left. */
static bool armed;
static struct vty *life_vty;
static char answer[2048];
static int node_after;
static struct bgp *context_after;

/*
 * What the session has printed so far. The session is one of a terminal:
 * it puts a carriage return in front of every line feed a command gives.
 * Exactly that one is taken out again.
 */
static void answer_now(char *to, size_t size)
{
	char *all = buffer_getstr(life_vty->obuf);
	char *from, *at;

	for (from = at = all; *from; from++) {
		if (from[0] == '\r' && from[1] == '\n')
			continue;
		*at++ = *from;
	}
	*at = '\0';
	if (strlcpy(to, all, size) >= size)
		due("a text that does not fit its record", true, false);
	XFREE(MTYPE_TMP, all);
}

/* The log of the calls of all five stand-ins during the last command. */
enum callee { CALL_LOOKUP, CALL_SOCKET, CALL_EXPORT, CALL_DELETE, CALL_POSTCHANGE };

struct life_call {
	enum callee callee;
	/* the instance of the call, NULL for the lookup */
	struct bgp *bgp;
	/* the number of its QOBJ node, read before the function runs */
	uint64_t id;
	/* of that instance, at the call */
	as_t as;
	char name[32];
	char as_pretty[32];
	uint64_t flags;
	uint32_t vrf_flags;
	enum asnotation_mode notation;
	uint16_t config;
	bool has_peer;
	as_t peer_local_as;
	/* the arguments of the lookup */
	bool has_result;
	as_t as_arg;
	bool has_as_text;
	char as_text[32];
	enum asnotation_mode asnotation;
	bool has_name_arg;
	char name_arg[32];
	enum bgp_instance_type inst_type;
	bool force_config;
	/* the arguments of the socket */
	struct vrf *vrf;
	vrf_id_t old_vrf_id;
	bool create;
	/* the process at the call */
	unsigned int instances;
	struct bgp *evpn;
	char printed[512];
};

#define CALLS_KEPT 16
static struct life_call calls[CALLS_KEPT];
static int ncalls;
/* not 0: what the stand-in of bgp_handle_socket() answers in its place */
static int socket_answer;

/*
 * A text into its record. One that does not fit may come from the code
 * under test: it fails the case that is running, or the case of what is
 * found between two cases (the record holds the cut text, which then
 * compares as another).
 */
static void record_text(char *to, size_t size, const char *from)
{
	if (strlcpy(to, from ? from : "", size) < size)
		return;
	due("a text of a call that does not fit its record", true, false);
}

static struct life_call *note(enum callee callee, struct bgp *bgp)
{
	struct life_call *call;

	if (!armed)
		return NULL;
	if (ncalls >= CALLS_KEPT) {
		ncalls++;
		return NULL;
	}
	call = &calls[ncalls++];
	memset(call, 0, sizeof(*call));
	call->callee = callee;
	call->bgp = bgp;
	if (bgp) {
		call->id = bgp->qobj_node.nid;
		call->as = bgp->as;
		record_text(call->name, sizeof(call->name), bgp->name);
		record_text(call->as_pretty, sizeof(call->as_pretty), bgp->as_pretty);
		call->flags = bgp->flags;
		call->vrf_flags = bgp->vrf_flags;
		call->notation = bgp->asnotation;
		call->config = bgp->config;
		if (bgp->peer && listcount(bgp->peer)) {
			const struct peer *peer = listgetdata(listhead(bgp->peer));

			call->has_peer = true;
			call->peer_local_as = peer->local_as;
		}
	}
	call->instances = listcount(bm->bgp);
	call->evpn = bm->bgp_evpn;
	answer_now(call->printed, sizeof(call->printed));
	return call;
}

int __wrap_bgp_lookup_by_as_name_type(struct bgp **bgp_val, as_t *as, const char *as_pretty,
				      enum asnotation_mode asnotation, const char *name,
				      enum bgp_instance_type inst_type, bool force_config)
{
	struct life_call *call = note(CALL_LOOKUP, NULL);

	if (call) {
		call->has_result = bgp_val != NULL;
		call->as_arg = as ? *as : 0;
		call->has_as_text = as_pretty != NULL;
		record_text(call->as_text, sizeof(call->as_text), as_pretty);
		call->asnotation = asnotation;
		call->has_name_arg = name != NULL;
		record_text(call->name_arg, sizeof(call->name_arg), name);
		call->inst_type = inst_type;
		call->force_config = force_config;
	}
	return __real_bgp_lookup_by_as_name_type(bgp_val, as, as_pretty, asnotation, name,
						 inst_type, force_config);
}

int __wrap_bgp_handle_socket(struct bgp *bgp, struct vrf *vrf, vrf_id_t old_vrf_id, bool create)
{
	struct life_call *call = note(CALL_SOCKET, bgp);

	if (call) {
		call->vrf = vrf;
		call->old_vrf_id = old_vrf_id;
		call->create = create;
	}
	if (armed && socket_answer)
		return socket_answer;
	return __real_bgp_handle_socket(bgp, vrf, old_vrf_id, create);
}

void __wrap_bgp_vpn_leak_export(struct bgp *from_bgp)
{
	note(CALL_EXPORT, from_bgp);
	__real_bgp_vpn_leak_export(from_bgp);
}

int __wrap_bgp_delete(struct bgp *bgp)
{
	note(CALL_DELETE, bgp);
	return __real_bgp_delete(bgp);
}

void __wrap_vpn_leak_postchange_all(void)
{
	note(CALL_POSTCHANGE, NULL);
	__real_vpn_leak_postchange_all();
}

#define ROSTER_MAX 8

/* The identity of an instance that is there: the number of its QOBJ node. */
static uint64_t ident(const struct bgp *bgp)
{
	return bgp->qobj_node.nid;
}

/*
 * The case is printed as it stands and the program ends with it, without
 * any cleanup: what the cases behind it and the cleanup would read may be
 * an instance that ended.
 */
static void stop(void)
{
	bad("  the cases behind this one did not run\n");
	end();
	_exit(1);
}

/*
 * The instances that are due to be there behind the next command, in the
 * order of the list, by their identities. They are taken now, while every
 * one of them is there.
 */
static struct {
	int n;
	uint64_t id[ROSTER_MAX];
} kept;

/* The case named them for the next lines it gives: exactly these are due behind them. */
static bool kept_named;

static void keep_list(int n, struct bgp *const *stay)
{
	int i;

	assert(n <= ROSTER_MAX);
	kept.n = n;
	for (i = 0; i < n; i++)
		kept.id[i] = ident(stay[i]);
	kept_named = true;
}

/*
 * No case named them: every instance that is there now is due to be there
 * behind the next lines. A command that makes one is fine, one that ends
 * one is not.
 */
static void keep_all(void)
{
	struct listnode *node;
	struct bgp *bgp;

	kept.n = 0;
	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp)) {
		assert(kept.n < ROSTER_MAX);
		kept.id[kept.n++] = ident(bgp);
	}
}

/*
 * Behind a line: every instance that is due to stay (the ones the case
 * named, or every instance from before the lines) is in the list, in its
 * order, among whatever else is there. Read from the members of the list
 * only. Else the program ends with this case.
 */
static void survivors_or_stop(void)
{
	struct listnode *node = listhead(bm->bgp);
	char what[96];
	int i;

	for (i = 0; i < kept.n; i++) {
		while (node && ident(listgetdata(node)) != kept.id[i])
			node = listnextnode(node);
		if (node) {
			node = listnextnode(node);
			continue;
		}
		snprintfrr(what, sizeof(what),
			   "behind the lines, instance %d from before them being gone", i);
		due(what, true, false);
		stop();
	}
}

static void keep(int n, ...)
{
	struct bgp *stay[ROSTER_MAX];
	va_list ap;
	int i;

	assert(n <= ROSTER_MAX);
	va_start(ap, n);
	for (i = 0; i < n; i++)
		stay[i] = va_arg(ap, struct bgp *);
	va_end(ap);
	keep_list(n, stay);
}

/*
 * Behind a command that can end an instance: the instances of the process
 * are the kept ones. The identities are read from the members of the list,
 * which are there, and from nothing else. Where they are others the
 * program ends with this case (stop()), so what follows a call of this
 * function may read the instances that were kept.
 */
static void kept_or_stop(const char *when)
{
	struct listnode *node = listhead(bm->bgp);
	bool same = listcount(bm->bgp) == (unsigned int)kept.n;
	char what[128];
	int i;

	snprintfrr(what, sizeof(what), "%s, the number of instances", when);
	due(what, listcount(bm->bgp), kept.n);
	for (i = 0; i < kept.n; i++) {
		bool other = !node || ident(listgetdata(node)) != kept.id[i];

		snprintfrr(what, sizeof(what), "%s, instance %d of the list being another", when,
			   i);
		due(what, other, false);
		if (other)
			same = false;
		if (node)
			node = listnextnode(node);
	}
	if (!same)
		stop();
}

/*
 * The lines one after the other in ONE new session that starts in the
 * configuration node. record: the lines are under test, the stand-ins
 * record and the answer, the node and the instance of the session are
 * kept. The result of the last line.
 *
 * Behind EVERY line, also inside a session of several, before anything
 * else is read: no instance that is due to stay is gone. Those are the ones
 * on the list the case handed over (with keep(), or through setup_ends()
 * or removal(), and the list can be empty), or, when it handed over none,
 * every instance from before the FIRST line. Behind the last line, before
 * the session ends, the instances are exactly the ones on a list that was
 * handed over, an empty one included. Else the program ends with the case.
 *
 * What this guard does not see, said once: an instance that a line of a
 * session makes and a later line of the same session ends (it was in no
 * list from before), on which line an instance that was due to end went
 * (only that the ones due to stay are there behind each line), and the
 * peers and the records of an instance. Covered, for ONE call of this
 * function: the instances of the list the case handed over
 * (which can be an empty list: no instance is due to stay), or, when the
 * case handed over no list, every instance from before the first line. An
 * instance that was there and is not on a list that was handed over is
 * not covered (it may go on an earlier line than the case means), nor is
 * one that a command makes and the case looks up behind it: it is read as
 * it is found.
 */
static int run(const char *const *lines, int n, int *results, bool record)
{
	struct vty *vty = vty_new();
	int ret = CMD_SUCCESS;
	int i;

	bool named = kept_named;

	kept_named = false;
	if (!named)
		keep_all();
	vty->type = VTY_TERM;
	vty->node = CONFIG_NODE;
	if (record) {
		ncalls = 0;
		life_vty = vty;
		armed = true;
	}
	for (i = 0; i < n; i++) {
		vector vline = cmd_make_strvec(lines[i]);

		ret = cmd_execute_command(vline, vty, NULL, 0);
		cmd_free_strvec(vline);
		if (results)
			results[i] = ret;
		/*
		 * behind every line, also inside a session of several: no
		 * instance that is due to stay is gone (the instances that
		 * the case named are all that is left only behind the last
		 * line)
		 */
		survivors_or_stop();
		/* behind the last line: exactly the named ones, before the session ends */
		if (named && i == n - 1)
			kept_or_stop("behind the lines");
	}
	if (record) {
		armed = false;
		answer_now(answer, sizeof(answer));
		node_after = vty->node;
		context_after = vty->node == BGP_NODE ? QOBJ_GET_TYPESAFE(vty->qobj_index, bgp)
						      : NULL;
		life_vty = NULL;
	}
	vty_close(vty);
	return ret;
}

/* One line under test in a session of its own. */
static int command(const char *line)
{
	return run(&line, 1, NULL, true);
}

/* What a case needs before its command: every line has to succeed. */
static void setup_lines(const char *const *lines, int n)
{
	int results[8];
	char line[256];
	int i;

	assert(n <= (int)array_size(results));
	run(lines, n, results, false);
	for (i = 0; i < n; i++) {
		if (results[i] == CMD_SUCCESS)
			continue;
		/*
		 * a line of the case that runs, or of the case of what is
		 * found between two cases: not of the case that ended last
		 */
		snprintfrr(line, sizeof(line), "  a line of the setup, %s: no success (%d)\n",
			   lines[i], results[i]);
		bad(line);
		stop();
	}
}

static void setup(const char *line)
{
	setup_lines(&line, 1);
}

/* A setup line that ends this one instance and no other. */
static void setup_ends(const char *line, const struct bgp *ends)
{
	struct bgp *stay[ROSTER_MAX];
	struct listnode *node;
	struct bgp *bgp;
	int n = 0;

	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp)) {
		if (bgp == ends)
			continue;
		assert(n < ROSTER_MAX);
		stay[n++] = bgp;
	}
	keep_list(n, stay);
	setup(line);
}

static struct bgp *instance(const char *name)
{
	struct bgp *bgp = name ? bgp_lookup_by_name_filter(name, false) : bgp_get_default();

	if (!bgp) {
		char line[128];

		snprintfrr(line, sizeof(line), "  %s of a setup is not there\n",
			   name ? name : "the default one");
		bad(line);
		stop();
	}
	return bgp;
}

/*
 * End every instance that is left, the default one last. A default
 * instance that a deletion leaves hidden goes as it does when the process
 * ends.
 */
static void wipe(void)
{
	struct listnode *node, *nnode;
	struct bgp *bgp;

	for (ALL_LIST_ELEMENTS(bm->bgp, node, nnode, bgp))
		if (bgp->inst_type != BGP_INSTANCE_TYPE_DEFAULT)
			__real_bgp_delete(bgp);
	bgp = bgp_get_default();
	if (bgp)
		__real_bgp_delete(bgp);
	if (bgp_get_default()) {
		bm->terminating = true;
		__real_bgp_delete(bgp_get_default());
		bm->terminating = false;
	}
	if (listcount(bm->bgp)) {
		due("the number of instances left behind the cases of a function",
		    listcount(bm->bgp), 0);
		stop();
	}
}

/*
 * The instances of the process are these n, in this order: for a moment
 * at which every one of them is there (before a command, or behind one
 * that ends none). Only the pointers are compared. Whether they are.
 */
static bool roster_is(const char *when, int n, struct bgp *const *want)
{
	struct listnode *node = listhead(bm->bgp);
	bool same = listcount(bm->bgp) == (unsigned int)n;
	char what[128];
	int i;

	snprintfrr(what, sizeof(what), "%s, the number of instances", when);
	due(what, listcount(bm->bgp), n);
	for (i = 0; i < n; i++) {
		bool other = !node || listgetdata(node) != want[i];

		snprintfrr(what, sizeof(what), "%s, instance %d of the list being another", when,
			   i);
		due(what, other, false);
		if (other)
			same = false;
		if (node)
			node = listnextnode(node);
	}
	return same;
}

static void roster_due(const char *when, int n, ...)
{
	struct bgp *want[ROSTER_MAX];
	va_list ap;
	int i;

	assert(n <= ROSTER_MAX);
	va_start(ap, n);
	for (i = 0; i < n; i++)
		want[i] = va_arg(ap, struct bgp *);
	va_end(ap);
	roster_is(when, n, want);
}

/* What the two commands write in an instance. */
struct shot {
	as_t as;
	char as_pretty[32];
	char name[32];
	enum asnotation_mode asnotation;
	uint16_t config;
	uint64_t flags;
	uint32_t vrf_flags;
	enum bgp_instance_type inst_type;
};

static struct shot shot_of(const struct bgp *bgp)
{
	struct shot shot = {
		.as = bgp->as,
		.asnotation = bgp->asnotation,
		.config = bgp->config,
		.flags = bgp->flags,
		.vrf_flags = bgp->vrf_flags,
		.inst_type = bgp->inst_type,
	};

	record_text(shot.as_pretty, sizeof(shot.as_pretty), bgp->as_pretty);
	record_text(shot.name, sizeof(shot.name), bgp->name);
	return shot;
}

static void shot_due(const char *who, const struct bgp *bgp, const struct shot *want)
{
	struct shot got = shot_of(bgp);
	char what[128];

	snprintfrr(what, sizeof(what), "the number of %s", who);
	due(what, got.as, want->as);
	snprintfrr(what, sizeof(what), "the number of %s as it was given", who);
	text_due(what, got.as_pretty, want->as_pretty);
	snprintfrr(what, sizeof(what), "the name of %s", who);
	text_due(what, got.name, want->name);
	snprintfrr(what, sizeof(what), "the notation of %s", who);
	due(what, got.asnotation, want->asnotation);
	snprintfrr(what, sizeof(what), "the configured marks of %s", who);
	due(what, got.config, want->config);
	snprintfrr(what, sizeof(what), "the flags of %s", who);
	due(what, got.flags, want->flags);
	snprintfrr(what, sizeof(what), "the flags of the VRF of %s", who);
	due(what, got.vrf_flags, want->vrf_flags);
	snprintfrr(what, sizeof(what), "the kind of %s", who);
	due(what, got.inst_type, want->inst_type);
}

/*
 * What a command left: its result, every byte it printed, the number of
 * calls of all stand-ins, the node of its session and the instance the
 * session is in (NULL outside an instance).
 */
static void outcome(int ret, int want_ret, const char *want_answer, int want_calls, int want_node,
		    const struct bgp *want_context)
{
	due("the result", ret, want_ret);
	text_due("what the command printed", answer, want_answer);
	due("the number of calls of all stand-ins", ncalls, want_calls);
	due("the node of the session", node_after, want_node);
	due("the instance of the session being another", context_after != want_context, false);
}

/* A refusal: the configuration node, no instance, the text. */
static void refused(int ret, const char *want_answer, int want_calls)
{
	outcome(ret, CMD_WARNING_CONFIG_FAILED, want_answer, want_calls, CONFIG_NODE, NULL);
}

/*
 * Call i of the log: it is there, it is of callee, and the command had
 * printed `printed` when it was made. NULL when it is not there or is of
 * another function.
 */
static const struct life_call *call_there(int i, enum callee callee, const char *printed)
{
	char what[64];

	snprintfrr(what, sizeof(what), "call %d being there", i);
	due(what, i < ncalls && i < CALLS_KEPT, true);
	if (i >= ncalls || i >= CALLS_KEPT)
		return NULL;
	snprintfrr(what, sizeof(what), "the function of call %d", i);
	due(what, calls[i].callee, callee);
	/* a record of another function is not read as one of this function */
	if (calls[i].callee != callee)
		return NULL;
	snprintfrr(what, sizeof(what), "what was printed at call %d", i);
	text_due(what, calls[i].printed, printed);
	return &calls[i];
}

/* Call i is of callee for bgp, an instance that is there behind the command. */
static const struct life_call *call_due(int i, enum callee callee, const struct bgp *bgp,
					const char *printed)
{
	const struct life_call *call = call_there(i, callee, printed);
	char what[64];

	if (!call)
		return NULL;
	snprintfrr(what, sizeof(what), "the instance of call %d being another", i);
	due(what, call->bgp != bgp, false);
	return call;
}

/*
 * Call i is the end of the instance with this identity, which was taken
 * before the command. The pointer of the record is not compared: its
 * instance may be gone.
 */
static const struct life_call *delete_due(int i, uint64_t id, const char *printed)
{
	const struct life_call *call = call_there(i, CALL_DELETE, printed);
	char what[64];

	if (!call)
		return NULL;
	snprintfrr(what, sizeof(what), "the instance of call %d being another", i);
	due(what, call->id != id, false);
	return call;
}

/* Call i is the lookup with these arguments (NULL: no such argument). */
static const struct life_call *lookup_due(int i, as_t as, const char *as_text,
					  enum asnotation_mode asnotation, const char *name,
					  enum bgp_instance_type inst_type, const char *printed)
{
	const struct life_call *call = call_due(i, CALL_LOOKUP, NULL, printed);
	char what[64];

	if (!call)
		return NULL;
	snprintfrr(what, sizeof(what), "the lookup of call %d", i);
	due(what, call->has_result, true);
	due(what, call->as_arg, as);
	due(what, call->has_as_text, true);
	text_due(what, call->as_text, as_text);
	due(what, call->asnotation, asnotation);
	due(what, call->has_name_arg, name != NULL);
	text_due(what, call->name_arg, name ? name : "");
	due(what, call->inst_type, inst_type);
	/* the command asks for an instance that EVPN made too */
	due(what, call->force_config, true);
	return call;
}

/*
 * Call i is the attempt at a listening socket for bgp, with the flag that
 * allows a listener set in front of it.
 */
static const struct life_call *socket_due(int i, const struct bgp *bgp, const struct vrf *vrf)
{
	const struct life_call *call = call_due(i, CALL_SOCKET, bgp, "");
	char what[64];

	if (!call)
		return NULL;
	snprintfrr(what, sizeof(what), "the socket of call %d", i);
	due(what, call->vrf != vrf, false);
	due(what, call->old_vrf_id, VRF_UNKNOWN);
	due(what, call->create, true);
	snprintfrr(what, sizeof(what), "the flag of a listener at call %d", i);
	due(what, CHECK_FLAG(call->flags, BGP_FLAG_VRF_MAY_LISTEN), BGP_FLAG_VRF_MAY_LISTEN);
	return call;
}

#define HIDDEN_FLAGS (BGP_FLAG_INSTANCE_HIDDEN | BGP_FLAG_DELETE_IN_PROGRESS)

/* The process without any instance: every form that names one is refused. */
static void no_instance_cases(void)
{
	static const struct {
		const char *line;
		const char *text;
	} lines[] = {
		{ "router bgp", NO_PROCESS },
		{ "no router bgp", NO_PROCESS },
		{ "no router bgp 65001", CANT_FIND },
		{ "no router bgp 65001 vrf BLUE", CANT_FIND },
		{ "no router bgp 65001 view V1 as-notation dot", CANT_FIND },
	};
	char name[128];
	struct bgp *blue;
	size_t i;

	for (i = 0; i < array_size(lines); i++) {
		snprintfrr(name, sizeof(name), "%s, no instance", lines[i].line);
		begin(name);
		refused(command(lines[i].line), lines[i].text, 0);
		roster_due("after it", 0);
		end();
	}

	/* an instance of a VRF alone is no process for the forms without a number */
	begin("router bgp and no router bgp, the instance of a VRF and no default instance");
	setup("router bgp 65001 vrf BLUE");
	blue = instance("BLUE");
	keep(1, blue);
	refused(command("router bgp"), NO_PROCESS, 0);
	refused(command("no router bgp"), NO_PROCESS, 0);
	kept_or_stop("after both");
	wipe();
	end();
}

/*
 * The stand-in of the socket is asked itself, as a command calls it: it
 * answers the error that a case selects, and what the function answers
 * where none is selected (0: the process does not listen). That the
 * function is not run behind a selected answer is not seen: it does
 * nothing in this process.
 */
static void socket_stand_in_case(struct bgp *bgp, struct vrf *vrf)
{
	struct vty *vty = vty_new();
	int selected, plain;

	begin("the stand-in of the socket, asked for the answer a case selects");
	vty->type = VTY_TERM;
	life_vty = vty;
	ncalls = 0;
	armed = true;
	socket_answer = BGP_ERR_INVALID_VALUE;
	selected = __wrap_bgp_handle_socket(bgp, vrf, VRF_UNKNOWN, true);
	socket_answer = 0;
	plain = __wrap_bgp_handle_socket(bgp, vrf, VRF_UNKNOWN, true);
	armed = false;
	life_vty = NULL;
	vty_close(vty);
	due("the answer that was selected", selected, BGP_ERR_INVALID_VALUE);
	due("the answer of the function itself", plain, 0);
	due("the number of calls of all stand-ins", ncalls, 2);
	socket_due(0, bgp, vrf);
	socket_due(1, bgp, vrf);
	end();
}

/*
 * The default instance is made, entered again, entered while the attempt
 * at a socket answers an error, and entered while the process has a
 * listener of it or of another instance.
 */
static void default_made_cases(void)
{
	/* by hand: what an attempt at a socket leaves when the process listens */
	static struct bgp_listener listener = { .fd = -1 };
	struct vrf *vrf = vrf_lookup_by_id(VRF_DEFAULT);
	const struct life_call *call;
	struct bgp *bgp, *view;
	struct shot want;
	int ret;

	/*
	 * The instance that appears runs the leaks that
	 * waited for it, behind the setter: the instances that import from
	 * it, then the exports and imports of every VRF.
	 */
	begin("router bgp 65001, no instance");
	ret = command("router bgp 65001");
	bgp = bgp_get_default();
	outcome(ret, CMD_SUCCESS, "", 4, BGP_NODE, bgp);
	due("a default instance being there", bgp != NULL, true);
	if (!bgp) {
		end();
		return;
	}
	roster_due("after it", 1, bgp);
	call = lookup_due(0, 65001, "65001", ASNOTATION_UNDEFINED, NULL, BGP_INSTANCE_TYPE_DEFAULT,
			  "");
	if (call) {
		due("the number of instances at the lookup", call->instances, 0);
		due("the EVPN instance of the process being there at the lookup",
		    call->evpn != NULL, false);
	}
	call = socket_due(1, bgp, vrf);
	if (call) {
		due("the number of instances at the socket", call->instances, 1);
		due("the flags of a hidden instance at the socket",
		    CHECK_FLAG(call->flags, HIDDEN_FLAGS), 0);
		/* the making is done at the attempt: the default of the release and the owner */
		due("the default of suppressed duplicates at the socket",
		    CHECK_FLAG(call->flags, BGP_FLAG_SUPPRESS_DUPLICATES),
		    BGP_FLAG_SUPPRESS_DUPLICATES);
		due("the EVPN instance of the process at the socket being another",
		    call->evpn != bgp, false);
	}
	call = call_due(2, CALL_EXPORT, bgp, "");
	if (call)
		due("the flags of a hidden instance at the export",
		    CHECK_FLAG(call->flags, HIDDEN_FLAGS), 0);
	call_due(3, CALL_POSTCHANGE, NULL, "");
	due("the VRF of the process being there", vrf != NULL, true);
	due("the number of the instance", bgp->as, 65001);
	text_due("the number as it was given", bgp->as_pretty, "65001");
	due("the name of the instance being there", bgp->name != NULL, false);
	due("the kind of the instance", bgp->inst_type, BGP_INSTANCE_TYPE_DEFAULT);
	due("the notation", bgp->asnotation, ASNOTATION_PLAIN);
	due("the mark of a configured notation", CHECK_FLAG(bgp->config, BGP_CONFIG_ASNOTATION), 0);
	due("the mark of an instance that EVPN made", CHECK_FLAG(bgp->vrf_flags, BGP_VRF_AUTO), 0);
	due("the flags of a hidden instance", CHECK_FLAG(bgp->flags, HIDDEN_FLAGS), 0);
	/* a default of the release, which only an instance that is made gets */
	due("the default of suppressed duplicates",
	    CHECK_FLAG(bgp->flags, BGP_FLAG_SUPPRESS_DUPLICATES), BGP_FLAG_SUPPRESS_DUPLICATES);
	due("the EVPN instance of the process being another", bm->bgp_evpn != bgp, false);
	end();

	/*
	 * Again: the instance is there. The flag of a listener and a
	 * default of the release are cleared by hand before: the flag is
	 * set again in front of the attempt, the default is not given again.
	 */
	begin("router bgp 65001, the default instance is there");
	UNSET_FLAG(bgp->flags, BGP_FLAG_VRF_MAY_LISTEN);
	UNSET_FLAG(bgp->flags, BGP_FLAG_SUPPRESS_DUPLICATES);
	want = shot_of(bgp);
	SET_FLAG(want.flags, BGP_FLAG_VRF_MAY_LISTEN);
	outcome(command("router bgp 65001"), CMD_SUCCESS, "", 2, BGP_NODE, bgp);
	call = lookup_due(0, 65001, "65001", ASNOTATION_UNDEFINED, NULL, BGP_INSTANCE_TYPE_DEFAULT,
			  "");
	if (call)
		due("the number of instances at the lookup", call->instances, 1);
	socket_due(1, bgp, vrf);
	roster_due("after it", 1, bgp);
	shot_due("the default instance", bgp, &want);
	end();

	begin("router bgp 65001, the attempt at a socket answers an error");
	socket_answer = BGP_ERR_INVALID_VALUE;
	outcome(command("router bgp 65001"), CMD_SUCCESS, "", 2, BGP_NODE, bgp);
	socket_answer = 0;
	lookup_due(0, 65001, "65001", ASNOTATION_UNDEFINED, NULL, BGP_INSTANCE_TYPE_DEFAULT, "");
	socket_due(1, bgp, vrf);
	shot_due("the default instance", bgp, &want);
	end();

	socket_stand_in_case(bgp, vrf);

	/*
	 * A listener of this instance: the entry neither sets the flag nor
	 * tries the socket. The flag is cleared by hand before, so that
	 * setting it would show.
	 */
	begin("router bgp 65001, a listener of the default instance by hand");
	listener.bgp = bgp;
	listnode_add(bm->listen_sockets, &listener);
	UNSET_FLAG(bgp->flags, BGP_FLAG_VRF_MAY_LISTEN);
	want = shot_of(bgp);
	outcome(command("router bgp 65001"), CMD_SUCCESS, "", 1, BGP_NODE, bgp);
	lookup_due(0, 65001, "65001", ASNOTATION_UNDEFINED, NULL, BGP_INSTANCE_TYPE_DEFAULT, "");
	shot_due("the default instance", bgp, &want);
	listnode_delete(bm->listen_sockets, &listener);
	end();

	/* the one listener of the process is of another instance: the socket is tried */
	begin("router bgp 65001, a listener of another instance by hand");
	setup("router bgp 65010 view V1");
	view = instance("V1");
	listener.bgp = view;
	listnode_add(bm->listen_sockets, &listener);
	SET_FLAG(want.flags, BGP_FLAG_VRF_MAY_LISTEN);
	outcome(command("router bgp 65001"), CMD_SUCCESS, "", 2, BGP_NODE, bgp);
	lookup_due(0, 65001, "65001", ASNOTATION_UNDEFINED, NULL, BGP_INSTANCE_TYPE_DEFAULT, "");
	socket_due(1, bgp, vrf);
	shot_due("the default instance", bgp, &want);
	/* out of the list before its instance ends: the end of an instance walks the list */
	listnode_delete(bm->listen_sockets, &listener);
	due("the number of listeners left", listcount(bm->listen_sockets), 0);
	end();

	wipe();
}

/* The forms without a number: one instance, two, and an L3VNI. */
static void sole_cases(void)
{
	const struct life_call *call;
	struct bgp *bgp, *view;
	struct shot want;
	uint64_t id;

	begin("router bgp, the default instance alone");
	setup("router bgp 65001");
	bgp = instance(NULL);
	want = shot_of(bgp);
	outcome(command("router bgp"), CMD_SUCCESS, "", 0, BGP_NODE, bgp);
	shot_due("the default instance", bgp, &want);
	roster_due("after it", 1, bgp);
	end();

	/*
	 * By hand: the mark of an instance that EVPN made and the flags of
	 * a hidden instance. The mark goes, the flags stay: the form without
	 * a number enters a hidden instance and leaves it hidden.
	 */
	begin("router bgp, the default instance alone, marked and hidden by hand");
	SET_FLAG(bgp->vrf_flags, BGP_VRF_AUTO);
	SET_FLAG(bgp->flags, HIDDEN_FLAGS);
	want = shot_of(bgp);
	UNSET_FLAG(want.vrf_flags, BGP_VRF_AUTO);
	outcome(command("router bgp"), CMD_SUCCESS, "", 0, BGP_NODE, bgp);
	shot_due("the default instance", bgp, &want);
	UNSET_FLAG(bgp->flags, HIDDEN_FLAGS);
	end();

	begin("router bgp, two instances");
	setup("router bgp 65010 view V1");
	view = instance("V1");
	/* by hand: a refusal leaves the mark */
	SET_FLAG(bgp->vrf_flags, BGP_VRF_AUTO);
	want = shot_of(bgp);
	refused(command("router bgp"), SPECIFY, 0);
	shot_due("the default instance", bgp, &want);
	UNSET_FLAG(bgp->vrf_flags, BGP_VRF_AUTO);
	roster_due("after it", 2, bgp, view);
	end();

	begin("no router bgp, two instances");
	want = shot_of(bgp);
	keep(2, bgp, view);
	refused(command("no router bgp"), SPECIFY, 0);
	kept_or_stop("after it");
	shot_due("the default instance", bgp, &want);
	end();

	begin("no router bgp, the default instance alone with an L3VNI by hand");
	setup_ends("no router bgp 65010 view V1", view);
	bgp->l3vni = 4711;
	want = shot_of(bgp);
	keep(1, bgp);
	refused(command("no router bgp"), L3VNI, 0);
	kept_or_stop("after it");
	due("the L3VNI", bgp->l3vni, 4711);
	bgp->l3vni = 0;
	shot_due("the default instance", bgp, &want);
	end();

	begin("no router bgp, the default instance alone");
	id = ident(bgp);
	/* no instance stays */
	keep(0);
	outcome(command("no router bgp"), CMD_SUCCESS, "", 1, CONFIG_NODE, NULL);
	call = delete_due(0, id, "");
	if (call)
		due("the number of instances at the deletion", call->instances, 1);
	roster_due("after it", 0);
	end();

	wipe();
}

/*
 * A default instance, a view and the instance of a VRF: every refusal of
 * the entry, with what it printed at the lookup, and nothing changed.
 */
static void entry_refused_cases(void)
{
	static const struct {
		const char *line;
		as_t as;
		const char *as_text;
		const char *name;
		enum bgp_instance_type inst_type;
		enum asnotation_mode asked;
		/* in front of the lookup */
		const char *note;
		/* the number the second line names */
		const char *running;
	} lines[] = {
		{ "router bgp 65009", 65009, "65009", NULL, BGP_INSTANCE_TYPE_DEFAULT,
		  ASNOTATION_UNDEFINED, "", "65001" },
		{ "router bgp 65011 view V1", 65011, "65011", "V1", BGP_INSTANCE_TYPE_VIEW,
		  ASNOTATION_UNDEFINED, "", "65010" },
		{ "router bgp 65009 vrf BLUE as-notation dot", 65009, "65009", "BLUE",
		  BGP_INSTANCE_TYPE_VRF, ASNOTATION_DOT, "", "65001" },
		{ "router bgp 65010 vrf V1", 65010, "65010", "V1", BGP_INSTANCE_TYPE_VRF,
		  ASNOTATION_UNDEFINED, "", "unknown" },
		{ "router bgp 65001 view BLUE", 65001, "65001", "BLUE", BGP_INSTANCE_TYPE_VIEW,
		  ASNOTATION_UNDEFINED, "", "unknown" },
		{ "router bgp 65535", 65535, "65535", NULL, BGP_INSTANCE_TYPE_DEFAULT,
		  ASNOTATION_UNDEFINED, RESERVED "65535\n", "65001" },
		{ "router bgp 4294967295 vrf BLUE", 4294967295, "4294967295", "BLUE",
		  BGP_INSTANCE_TYPE_VRF, ASNOTATION_UNDEFINED, RESERVED "4294967295\n", "65001" },
		{ "router bgp 65040 vrf default", 65040, "65040", NULL, BGP_INSTANCE_TYPE_DEFAULT,
		  ASNOTATION_UNDEFINED, "", "65001" },
	};
	static const char *const inside[] = { "router bgp 65001", "router bgp 65009",
					      "bgp router-id 10.9.9.9" };
	struct vrf *vrf = vrf_lookup_by_id(VRF_DEFAULT);
	struct bgp *bgp, *view, *blue;
	struct shot want[3];
	int results[3] = { -1, -1, -1 };
	char name[128], text[512];
	size_t i;

	begin("the setup of the refusals of router bgp");
	setup("router bgp 65001");
	setup("router bgp 65010 view V1");
	setup("router bgp 65001 vrf BLUE");
	bgp = instance(NULL);
	view = instance("V1");
	blue = instance("BLUE");
	roster_due("after the setup", 3, bgp, view, blue);
	end();

	for (i = 0; i < array_size(lines); i++) {
		snprintfrr(name, sizeof(name), "%s, refused", lines[i].line);
		begin(name);
		want[0] = shot_of(bgp);
		want[1] = shot_of(view);
		want[2] = shot_of(blue);
		snprintfrr(text, sizeof(text), "%s" MISMATCH RUNNING "%s\n", lines[i].note,
			   lines[i].running);
		refused(command(lines[i].line), text, 1);
		lookup_due(0, lines[i].as, lines[i].as_text, lines[i].asked, lines[i].name,
			   lines[i].inst_type, lines[i].note);
		shot_due("the default instance", bgp, &want[0]);
		shot_due("the view", view, &want[1]);
		shot_due("the instance of the VRF", blue, &want[2]);
		roster_due("after it", 3, bgp, view, blue);
		end();
	}

	/*
	 * From inside an instance: the command is found in the node above,
	 * and a refusal leaves the session there. The line behind it is
	 * one of an instance and finds no command.
	 */
	begin("router bgp 65009 from inside the default instance, and a command behind it");
	want[0] = shot_of(bgp);
	SET_FLAG(want[0].flags, BGP_FLAG_VRF_MAY_LISTEN);
	due("the result of the last line", run(inside, 3, results, true), CMD_ERR_NO_MATCH);
	due("the result of the entry", results[0], CMD_SUCCESS);
	due("the result of the refused entry", results[1], CMD_WARNING_CONFIG_FAILED);
	due("the node of the session", node_after, CONFIG_NODE);
	text_due("what the lines printed", answer, MISMATCH RUNNING "65001\n");
	due("the number of calls of all stand-ins", ncalls, 3);
	lookup_due(0, 65001, "65001", ASNOTATION_UNDEFINED, NULL, BGP_INSTANCE_TYPE_DEFAULT, "");
	socket_due(1, bgp, vrf);
	lookup_due(2, 65009, "65009", ASNOTATION_UNDEFINED, NULL, BGP_INSTANCE_TYPE_DEFAULT, "");
	due("the router ID of the default instance", bgp->router_id_static.s_addr, 0);
	due("the router ID of the view", view->router_id_static.s_addr, 0);
	due("the router ID of the instance of the VRF", blue->router_id_static.s_addr, 0);
	shot_due("the default instance", bgp, &want[0]);
	end();

	wipe();
}

/*
 * The same three instances: the forms that enter one that is there. What
 * is given behind the number does not change it.
 */
static void entry_cases(void)
{
	static const char *const inside[] = { "router bgp 65001", "router bgp 65001 vrf BLUE",
					      "bgp router-id 10.9.9.9" };
	struct vrf *vrf = vrf_lookup_by_id(VRF_DEFAULT);
	struct bgp *bgp, *view, *blue, *other;
	struct shot want[3];
	int results[3] = { -1, -1, -1 };
	const struct life_call *call;
	int ret;

	begin("the setup of the entries of router bgp");
	setup("router bgp 65001");
	setup("router bgp 65010 view V1");
	setup("router bgp 65001 vrf BLUE");
	bgp = instance(NULL);
	view = instance("V1");
	blue = instance("BLUE");
	roster_due("after the setup", 3, bgp, view, blue);
	end();
	want[0] = shot_of(bgp);
	want[1] = shot_of(view);
	want[2] = shot_of(blue);

	begin("router bgp 65001 as-notation dot, the default instance is there");
	outcome(command("router bgp 65001 as-notation dot"), CMD_SUCCESS, "", 2, BGP_NODE, bgp);
	lookup_due(0, 65001, "65001", ASNOTATION_DOT, NULL, BGP_INSTANCE_TYPE_DEFAULT, "");
	socket_due(1, bgp, vrf);
	shot_due("the default instance", bgp, &want[0]);
	end();

	begin("router bgp 0.65001 vrf default, the default instance is there");
	outcome(command("router bgp 0.65001 vrf default"), CMD_SUCCESS, "", 2, BGP_NODE, bgp);
	lookup_due(0, 65001, "0.65001", ASNOTATION_UNDEFINED, NULL, BGP_INSTANCE_TYPE_DEFAULT, "");
	socket_due(1, bgp, vrf);
	shot_due("the default instance", bgp, &want[0]);
	end();

	begin("router bgp 65010 view V1 as-notation dot+, the view is there");
	outcome(command("router bgp 65010 view V1 as-notation dot+"), CMD_SUCCESS, "", 1, BGP_NODE,
		view);
	lookup_due(0, 65010, "65010", ASNOTATION_DOTPLUS, "V1", BGP_INSTANCE_TYPE_VIEW, "");
	shot_due("the view", view, &want[1]);
	end();

	/*
	 * by hand: the flag of a deletion in progress, which the entry of a
	 * VRF clears. The export runs behind the setter, the flag
	 * is clear at it.
	 */
	begin("router bgp 65001 vr BLUE, the instance of the VRF is there");
	SET_FLAG(blue->flags, BGP_FLAG_DELETE_IN_PROGRESS);
	outcome(command("router bgp 65001 vr BLUE"), CMD_SUCCESS, "", 2, BGP_NODE, blue);
	lookup_due(0, 65001, "65001", ASNOTATION_UNDEFINED, "BLUE", BGP_INSTANCE_TYPE_VRF, "");
	call = call_due(1, CALL_EXPORT, blue, "");
	if (call) {
		due("the flag of a deletion in progress at the export",
		    CHECK_FLAG(call->flags, BGP_FLAG_DELETE_IN_PROGRESS), 0);
		due("the number of instances at the export", call->instances, 3);
	}
	shot_due("the instance of the VRF", blue, &want[2]);
	end();

	begin("router bgp 65001 view default, a view with the name of the default VRF is made");
	ret = command("router bgp 65001 view default");
	other = bgp_lookup_by_name_filter("default", false);
	outcome(ret, CMD_SUCCESS, "", 1, BGP_NODE, other);
	lookup_due(0, 65001, "65001", ASNOTATION_UNDEFINED, "default", BGP_INSTANCE_TYPE_VIEW, "");
	due("a view of that name being there", other != NULL, true);
	due("the view being the default instance", other == bgp, false);
	shot_due("the default instance", bgp, &want[0]);
	if (other)
		setup_ends("no router bgp 65001 view default", other);
	roster_due("after its removal", 3, bgp, view, blue);
	end();

	/*
	 * From inside an instance into another one: the line behind it
	 * works on the second.
	 */
	begin("router bgp 65001 vrf BLUE from inside the default instance, and a command behind it");
	outcome(run(inside, 3, results, true), CMD_SUCCESS, "", 4, BGP_NODE, blue);
	due("the result of the first entry", results[0], CMD_SUCCESS);
	due("the result of the second entry", results[1], CMD_SUCCESS);
	lookup_due(0, 65001, "65001", ASNOTATION_UNDEFINED, NULL, BGP_INSTANCE_TYPE_DEFAULT, "");
	socket_due(1, bgp, vrf);
	lookup_due(2, 65001, "65001", ASNOTATION_UNDEFINED, "BLUE", BGP_INSTANCE_TYPE_VRF, "");
	call_due(3, CALL_EXPORT, blue, "");
	due("the router ID of the instance of the VRF", ntohl(blue->router_id_static.s_addr),
	    0x0a090909);
	due("the router ID of the default instance", bgp->router_id_static.s_addr, 0);
	due("the router ID of the view", view->router_id_static.s_addr, 0);
	end();

	wipe();
}

/* Instances that are made, beside a default instance. */
static void made_cases(void)
{
	static const struct {
		const char *line;
		as_t as;
		const char *as_text;
		enum asnotation_mode asked;
		const char *name;
		enum bgp_instance_type inst_type;
		const char *note;
		/* the notation the instance has, and whether it is a configured one */
		enum asnotation_mode asnotation;
		bool configured;
	} lines[] = {
		{ "router bgp 65010 view V1", 65010, "65010", ASNOTATION_UNDEFINED, "V1",
		  BGP_INSTANCE_TYPE_VIEW, "", ASNOTATION_PLAIN, false },
		{ "router bgp 65001 vrf BLUE", 65001, "65001", ASNOTATION_UNDEFINED, "BLUE",
		  BGP_INSTANCE_TYPE_VRF, "", ASNOTATION_PLAIN, false },
		{ "router bgp 1.5 view V3", 65541, "1.5", ASNOTATION_UNDEFINED, "V3",
		  BGP_INSTANCE_TYPE_VIEW, "", ASNOTATION_DOT, false },
		{ "router bgp 65541 view V4 as-notation dot+", 65541, "65541", ASNOTATION_DOTPLUS,
		  "V4", BGP_INSTANCE_TYPE_VIEW, "", ASNOTATION_DOTPLUS, true },
		{ "router bgp 65535 view V5", 65535, "65535", ASNOTATION_UNDEFINED, "V5",
		  BGP_INSTANCE_TYPE_VIEW, RESERVED "65535\n", ASNOTATION_PLAIN, false },
		{ "router bgp 4294967295 vrf V6 as-notation plain", 4294967295, "4294967295",
		  ASNOTATION_PLAIN, "V6", BGP_INSTANCE_TYPE_VRF, RESERVED "4294967295\n",
		  ASNOTATION_PLAIN, true },
		{ "router bgp 65030abc view V7", 65030, "65030abc", ASNOTATION_UNDEFINED, "V7",
		  BGP_INSTANCE_TYPE_VIEW, "", ASNOTATION_PLAIN, false },
	};
	struct bgp *bgp, *made;
	struct bgp *all[1 + array_size(lines)];
	struct shot want;
	const struct life_call *call;
	char name[128];
	size_t i;
	int ret;

	begin("the setup of the instances that are made");
	setup("router bgp 65001");
	bgp = instance(NULL);
	all[0] = bgp;
	end();
	want = shot_of(bgp);

	for (i = 0; i < array_size(lines); i++) {
		bool vrf = lines[i].inst_type == BGP_INSTANCE_TYPE_VRF;

		snprintfrr(name, sizeof(name), "%s, no instance of that name", lines[i].line);
		begin(name);
		due("an instance of that name being there before",
		    bgp_lookup_by_name_filter(lines[i].name, false) != NULL, false);
		ret = command(lines[i].line);
		made = bgp_lookup_by_name_filter(lines[i].name, false);
		all[i + 1] = made;
		due("the instance being there", made != NULL, true);
		outcome(ret, CMD_SUCCESS, lines[i].note, vrf ? 2 : 1, BGP_NODE, made);
		call = lookup_due(0, lines[i].as, lines[i].as_text, lines[i].asked, lines[i].name,
				  lines[i].inst_type, lines[i].note);
		if (call)
			due("the number of instances at the lookup", call->instances, i + 1);
		if (vrf) {
			call = call_due(1, CALL_EXPORT, made, lines[i].note);
			if (call) {
				due("the number of instances at the export", call->instances,
				    i + 2);
				due("the flag of a deletion in progress at the export",
				    CHECK_FLAG(call->flags, BGP_FLAG_DELETE_IN_PROGRESS), 0);
				due("the default of suppressed duplicates at the export",
				    CHECK_FLAG(call->flags, BGP_FLAG_SUPPRESS_DUPLICATES),
				    BGP_FLAG_SUPPRESS_DUPLICATES);
				due("the EVPN instance of the process at the export being another",
				    call->evpn != bgp, false);
			}
		}
		/* behind the instances that were there, in the order of their making */
		roster_is("after it", i + 2, all);
		if (made) {
			due("the number", made->as, lines[i].as);
			text_due("the number as it was given", made->as_pretty, lines[i].as_text);
			text_due("the name", made->name ? made->name : "", lines[i].name);
			due("the kind", made->inst_type, lines[i].inst_type);
			due("the notation", made->asnotation, lines[i].asnotation);
			due("the mark of a configured notation",
			    !!CHECK_FLAG(made->config, BGP_CONFIG_ASNOTATION), lines[i].configured);
			due("the mark of an instance that EVPN made",
			    CHECK_FLAG(made->vrf_flags, BGP_VRF_AUTO), 0);
			due("the flags of a hidden instance",
			    CHECK_FLAG(made->flags, HIDDEN_FLAGS), 0);
			due("the default of suppressed duplicates",
			    CHECK_FLAG(made->flags, BGP_FLAG_SUPPRESS_DUPLICATES),
			    BGP_FLAG_SUPPRESS_DUPLICATES);
		}
		shot_due("the default instance", bgp, &want);
		end();
	}

	wipe();
}

/*
 * An instance with the mark of one that EVPN made (by hand: EVPN makes
 * such an instance for the L3VNI of a VRF that has none): the entry takes
 * it over. The number as it was given replaces the one it had, also the
 * same number in another spelling, a notation is taken only while none is
 * configured, and the mark goes. Another number is taken without a look
 * at the kind that was asked for.
 */
static void marked_cases(void)
{
	static const char *const peer[] = { "router bgp 65001 vrf GREEN",
					    "neighbor 192.0.2.9 remote-as 65002" };
	struct bgp *bgp, *green;
	struct peer *neighbor;
	struct shot want, want_default;
	const struct life_call *call;

	begin("the setup of an instance with the mark of one that EVPN made");
	setup("router bgp 65001");
	setup_lines(peer, 2);
	bgp = instance(NULL);
	green = instance("GREEN");
	due("the number of peers", listcount(green->peer), 1);
	if (list_isempty(green->peer))
		stop();
	neighbor = listgetdata(listhead(green->peer));
	due("the local number of the peer", neighbor->local_as, 65001);
	end();
	want_default = shot_of(bgp);

	begin("router bgp 65077 vrf GREEN as-notation dot, marked, another number");
	SET_FLAG(green->vrf_flags, BGP_VRF_AUTO);
	want = shot_of(green);
	outcome(command("router bgp 65077 vrf GREEN as-notation dot"), CMD_SUCCESS, "", 2,
		BGP_NODE, green);
	lookup_due(0, 65077, "65077", ASNOTATION_DOT, "GREEN", BGP_INSTANCE_TYPE_VRF, "");
	want.as = 65077;
	strlcpy(want.as_pretty, "65077", sizeof(want.as_pretty));
	want.asnotation = ASNOTATION_DOT;
	SET_FLAG(want.config, BGP_CONFIG_ASNOTATION);
	UNSET_FLAG(want.vrf_flags, BGP_VRF_AUTO);
	/* the export runs behind the setter, which has written all */
	call = call_due(1, CALL_EXPORT, green, "");
	if (call) {
		due("the number at the export", call->as, 65077);
		text_due("the number as it was given, at the export", call->as_pretty, "65077");
		due("the mark at the export", CHECK_FLAG(call->vrf_flags, BGP_VRF_AUTO), 0);
		due("a peer being there at the export", call->has_peer, true);
		due("the local number of the peer at the export", call->peer_local_as, 65077);
		due("the notation at the export", call->notation, want.asnotation);
		due("the configured marks at the export", call->config, want.config);
	}
	shot_due("the instance of the VRF", green, &want);
	due("the local number of the peer", neighbor->local_as, 65077);
	shot_due("the default instance", bgp, &want_default);
	roster_due("after it", 2, bgp, green);
	end();

	begin("router bgp 0.65077 vrf GREEN as-notation plain, marked, the same number");
	SET_FLAG(green->vrf_flags, BGP_VRF_AUTO);
	outcome(command("router bgp 0.65077 vrf GREEN as-notation plain"), CMD_SUCCESS, "", 2,
		BGP_NODE, green);
	lookup_due(0, 65077, "0.65077", ASNOTATION_PLAIN, "GREEN", BGP_INSTANCE_TYPE_VRF, "");
	call = call_due(1, CALL_EXPORT, green, "");
	if (call) {
		/* behind the setter, the spelling is taken at the export */
		text_due("the number as it was given, at the export", call->as_pretty, "0.65077");
		due("the notation at the export", call->notation, want.asnotation);
		due("the configured marks at the export", call->config, want.config);
		due("the local number of the peer at the export", call->peer_local_as, 65077);
	}
	/* the spelling is taken, the notation is not: one is configured */
	strlcpy(want.as_pretty, "0.65077", sizeof(want.as_pretty));
	shot_due("the instance of the VRF", green, &want);
	due("the local number of the peer", neighbor->local_as, 65077);
	end();

	begin("router bgp 65078 view GREEN, marked, another number and another kind");
	SET_FLAG(green->vrf_flags, BGP_VRF_AUTO);
	outcome(command("router bgp 65078 view GREEN"), CMD_SUCCESS, "", 1, BGP_NODE, green);
	lookup_due(0, 65078, "65078", ASNOTATION_UNDEFINED, "GREEN", BGP_INSTANCE_TYPE_VIEW, "");
	want.as = 65078;
	strlcpy(want.as_pretty, "65078", sizeof(want.as_pretty));
	shot_due("the instance of the VRF", green, &want);
	due("the local number of the peer", neighbor->local_as, 65078);
	end();

	begin("router bgp 65078 view GREEN, marked, the same number and another kind");
	SET_FLAG(green->vrf_flags, BGP_VRF_AUTO);
	want = shot_of(green);
	refused(command("router bgp 65078 view GREEN"), MISMATCH RUNNING "unknown\n", 1);
	lookup_due(0, 65078, "65078", ASNOTATION_UNDEFINED, "GREEN", BGP_INSTANCE_TYPE_VIEW, "");
	shot_due("the instance of the VRF", green, &want);
	shot_due("the default instance", bgp, &want_default);
	roster_due("after it", 2, bgp, green);
	end();

	wipe();
}

/*
 * One removal: the n instances of the process before it, in the order of
 * the list, the line, what it prints and which of the instances it ends
 * (NULL: none, the line is refused). The others stay, which is compared
 * by their identities: behind this function the case may read them.
 */
static void removal(const char *line, const char *text, struct bgp *ends, int n, ...)
{
	const struct life_call *call;
	struct bgp *before[ROSTER_MAX], *left[ROSTER_MAX];
	uint64_t id;
	va_list ap;
	int i, k = 0;

	assert(n <= ROSTER_MAX);
	va_start(ap, n);
	for (i = 0; i < n; i++) {
		before[i] = va_arg(ap, struct bgp *);
		if (before[i] != ends)
			left[k++] = before[i];
	}
	va_end(ap);
	/* the identities are read from instances that are there */
	if (!roster_is("before it", n, before))
		stop();
	keep_list(k, left);
	if (ends) {
		id = ident(ends);
		outcome(command(line), CMD_SUCCESS, text, 1, CONFIG_NODE, NULL);
		call = delete_due(0, id, "");
		if (call)
			due("the number of instances at the deletion", call->instances, n);
	} else {
		refused(command(line), text, 0);
	}
	kept_or_stop("after it");
}

/*
 * The removal looks at the number and the name alone: the kind and the
 * notation it is given are not looked at, a keyword that is not written
 * out leaves it without a name, and a reserved number gets no note.
 */
static void removal_cases(void)
{
	static const char *const inside[] = { "router bgp 65010 view V1",
					      "no router bgp 65010 view V1",
					      "bgp router-id 10.9.9.9" };
	static const char *const refused_inside[] = { "router bgp 65001", "no router bgp 65009",
						      "bgp router-id 10.9.9.9" };
	struct vrf *vrf = vrf_lookup_by_id(VRF_DEFAULT);
	struct bgp *bgp, *blue, *view, *other;
	int results[3] = { -1, -1, -1 };
	uint64_t id;

	setup("router bgp 65001");
	setup("router bgp 65001 vrf BLUE");
	setup("router bgp 65010 view V1");
	setup("router bgp 65001 view default");
	bgp = instance(NULL);
	blue = instance("BLUE");
	view = instance("V1");
	other = instance("default");

	begin("no router bgp 65009, no instance with that number");
	removal("no router bgp 65009", CANT_FIND, NULL, 4, bgp, blue, view, other);
	end();
	begin("no router bgp 65001 vrf NONE, no instance of that name");
	removal("no router bgp 65001 vrf NONE", CANT_FIND, NULL, 4, bgp, blue, view, other);
	end();
	begin("no router bgp 65011 view V1, the view has another number");
	removal("no router bgp 65011 view V1", CANT_FIND, NULL, 4, bgp, blue, view, other);
	end();
	begin("no router bgp 65535, a reserved number");
	removal("no router bgp 65535", CANT_FIND, NULL, 4, bgp, blue, view, other);
	end();
	begin("no router bgp 65010 vi V1, the keyword not written out");
	removal("no router bgp 65010 vi V1", CANT_FIND, NULL, 4, bgp, blue, view, other);
	end();

	/* by hand: an L3VNI, of each kind of instance */
	begin("no router bgp 65010 view V1, an L3VNI by hand");
	view->l3vni = 4711;
	removal("no router bgp 65010 view V1", L3VNI, NULL, 4, bgp, blue, view, other);
	due("the L3VNI of the view", view->l3vni, 4711);
	view->l3vni = 0;
	end();
	begin("no router bgp 65001 vrf BLUE, an L3VNI by hand");
	blue->l3vni = 4711;
	removal("no router bgp 65001 vrf BLUE", L3VNI, NULL, 4, bgp, blue, view, other);
	due("the L3VNI of the instance of the VRF", blue->l3vni, 4711);
	blue->l3vni = 0;
	end();
	/* the instance of the VRF carries the mark by hand: it is not reached */
	begin("no router bgp 65001, an L3VNI by hand, the instance of the VRF marked");
	bgp->l3vni = 4711;
	SET_FLAG(blue->vrf_flags, BGP_VRF_AUTO);
	removal("no router bgp 65001", L3VNI, NULL, 4, bgp, blue, view, other);
	due("the L3VNI of the default instance", bgp->l3vni, 4711);
	due("the mark of the instance of the VRF", CHECK_FLAG(blue->vrf_flags, BGP_VRF_AUTO),
	    BGP_VRF_AUTO);
	UNSET_FLAG(blue->vrf_flags, BGP_VRF_AUTO);
	bgp->l3vni = 0;
	end();

	begin("no router bgp 65001 view default, the view with the name of the default VRF");
	removal("no router bgp 65001 view default", "", other, 4, bgp, blue, view, other);
	end();
	begin("no router bgp 65010 vrf V1 as-notation dot, the view under the other keyword");
	removal("no router bgp 65010 vrf V1 as-notation dot", "", view, 3, bgp, blue, view);
	end();
	begin("no router bgp 65001 view BLUE, the instance of the VRF under the other keyword");
	removal("no router bgp 65001 view BLUE", "", blue, 2, bgp, blue);
	end();

	/* the keyword not written out: no name, so the default instance ends */
	begin("no router bgp 65001 vr BLUE, the keyword not written out");
	setup("router bgp 65001 vrf BLUE");
	blue = instance("BLUE");
	removal("no router bgp 65001 vr BLUE", "", bgp, 2, bgp, blue);
	end();

	begin("no router bgp 65001 vrf default, the instance of a VRF stays");
	setup("router bgp 65001");
	bgp = instance(NULL);
	removal("no router bgp 65001 vrf default", "", bgp, 2, blue, bgp);
	end();

	/*
	 * From inside the instance that ends, and from inside another one
	 * with a refusal: the command is found in the node above and the
	 * session stays there. The line behind it finds no command.
	 */
	begin("no router bgp 65010 view V1 from inside that view, and a command behind it");
	setup("router bgp 65010 view V1");
	view = instance("V1");
	id = ident(view);
	keep(1, blue);
	due("the result of the last line", run(inside, 3, results, true), CMD_ERR_NO_MATCH);
	due("the result of the entry", results[0], CMD_SUCCESS);
	due("the result of the removal", results[1], CMD_SUCCESS);
	due("the node of the session", node_after, CONFIG_NODE);
	text_due("what the lines printed", answer, "");
	due("the number of calls of all stand-ins", ncalls, 2);
	lookup_due(0, 65010, "65010", ASNOTATION_UNDEFINED, "V1", BGP_INSTANCE_TYPE_VIEW, "");
	delete_due(1, id, "");
	kept_or_stop("after it");
	end();

	begin("no router bgp 65009 from inside the default instance, and a command behind it");
	setup("router bgp 65001");
	bgp = instance(NULL);
	keep(2, blue, bgp);
	due("the result of the last line", run(refused_inside, 3, results, true), CMD_ERR_NO_MATCH);
	due("the result of the entry", results[0], CMD_SUCCESS);
	due("the result of the removal", results[1], CMD_WARNING_CONFIG_FAILED);
	due("the node of the session", node_after, CONFIG_NODE);
	text_due("what the lines printed", answer, CANT_FIND);
	due("the number of calls of all stand-ins", ncalls, 2);
	lookup_due(0, 65001, "65001", ASNOTATION_UNDEFINED, NULL, BGP_INSTANCE_TYPE_DEFAULT, "");
	kept_or_stop("after it");
	socket_due(1, bgp, vrf);
	due("the router ID of the default instance", bgp->router_id_static.s_addr, 0);
	end();

	wipe();
}

/*
 * The removal of a default instance walks the instances of VRFs in the
 * order of the list. Each fact of a VRF that holds the default instance,
 * set by hand, one at a time.
 */
static void dependent_cases(void)
{
	static const struct {
		const char *what;
		afi_t afi;
		safi_t safi;
		uint64_t flag;
		/* only while the default instance is the EVPN instance */
		bool evpn;
	} facts[] = {
		{ "imports IPv4 from the VPN table", AFI_IP, SAFI_UNICAST,
		  BGP_CONFIG_MPLSVPN_TO_VRF_IMPORT, false },
		{ "imports IPv6 from the VPN table", AFI_IP6, SAFI_UNICAST,
		  BGP_CONFIG_MPLSVPN_TO_VRF_IMPORT, false },
		{ "exports IPv4 to the VPN table", AFI_IP, SAFI_UNICAST,
		  BGP_CONFIG_VRF_TO_MPLSVPN_EXPORT, false },
		{ "exports IPv6 to the VPN table", AFI_IP6, SAFI_UNICAST,
		  BGP_CONFIG_VRF_TO_MPLSVPN_EXPORT, false },
		{ "exports IPv4 to a VRF", AFI_IP, SAFI_UNICAST, BGP_CONFIG_VRF_TO_VRF_EXPORT,
		  false },
		{ "exports IPv6 to a VRF", AFI_IP6, SAFI_UNICAST, BGP_CONFIG_VRF_TO_VRF_EXPORT,
		  false },
		{ "advertises IPv4 unicast in EVPN", AFI_L2VPN, SAFI_EVPN,
		  BGP_L2VPN_EVPN_ADV_IPV4_UNICAST, true },
		{ "advertises IPv4 unicast in EVPN with a gateway", AFI_L2VPN, SAFI_EVPN,
		  BGP_L2VPN_EVPN_ADV_IPV4_UNICAST_GW_IP, true },
		{ "advertises IPv6 unicast in EVPN", AFI_L2VPN, SAFI_EVPN,
		  BGP_L2VPN_EVPN_ADV_IPV6_UNICAST, true },
		{ "advertises IPv6 unicast in EVPN with a gateway", AFI_L2VPN, SAFI_EVPN,
		  BGP_L2VPN_EVPN_ADV_IPV6_UNICAST_GW_IP, true },
	};
	struct bgp *bgp, *view, *blue;
	struct shot want[2];
	char name[160];
	size_t i;

	setup("router bgp 65001");
	setup("router bgp 65010 view V1");
	setup("router bgp 65001 vrf BLUE");
	bgp = instance(NULL);
	view = instance("V1");
	blue = instance("BLUE");

	begin("the setup of the VRF that holds the default instance");
	due("the default instance being the EVPN instance", bm->bgp_evpn == bgp, true);
	end();

	for (i = 0; i < array_size(facts); i++) {
		snprintfrr(name, sizeof(name), "no router bgp 65001, the VRF %s", facts[i].what);
		begin(name);
		SET_FLAG(blue->af_flags[facts[i].afi][facts[i].safi], facts[i].flag);
		want[0] = shot_of(bgp);
		want[1] = shot_of(blue);
		removal("no router bgp 65001", DEPENDENT, NULL, 3, bgp, view, blue);
		shot_due("the default instance", bgp, &want[0]);
		shot_due("the instance of the VRF", blue, &want[1]);
		due("the fact of the VRF",
		    CHECK_FLAG(blue->af_flags[facts[i].afi][facts[i].safi], facts[i].flag),
		    facts[i].flag);
		UNSET_FLAG(blue->af_flags[facts[i].afi][facts[i].safi], facts[i].flag);
		end();
	}

	begin("no router bgp 65001, the VRF has an L3VNI");
	blue->l3vni = 4711;
	want[0] = shot_of(bgp);
	removal("no router bgp 65001 vrf default", DEPENDENT, NULL, 3, bgp, view, blue);
	shot_due("the default instance", bgp, &want[0]);
	due("the L3VNI of the VRF", blue->l3vni, 4711);
	blue->l3vni = 0;
	end();

	/*
	 * What does not hold the default instance: a view with an L3VNI and
	 * three facts of IPv4 that hold it in a VRF (import from the VPN
	 * table, export to it, export to a VRF), and a VRF that advertises in
	 * EVPN while the default instance is not the EVPN instance (by
	 * hand: the process has none). A VRF that imports from another VRF
	 * does not hold it either, and keeps it hidden:
	 * hidden_cases().
	 */
	begin("no router bgp 65001, a view with an L3VNI and VPN facts, a VRF without one that holds");
	view->l3vni = 4711;
	SET_FLAG(view->af_flags[AFI_IP][SAFI_UNICAST], BGP_CONFIG_MPLSVPN_TO_VRF_IMPORT |
							       BGP_CONFIG_VRF_TO_MPLSVPN_EXPORT |
							       BGP_CONFIG_VRF_TO_VRF_EXPORT);
	SET_FLAG(blue->af_flags[AFI_L2VPN][SAFI_EVPN], BGP_L2VPN_EVPN_ADV_IPV4_UNICAST);
	bgp_set_evpn(NULL);
	want[1] = shot_of(blue);
	removal("no router bgp 65001", "", bgp, 3, bgp, view, blue);
	shot_due("the instance of the VRF", blue, &want[1]);
	due("the fact of the VRF",
	    CHECK_FLAG(blue->af_flags[AFI_L2VPN][SAFI_EVPN], BGP_L2VPN_EVPN_ADV_IPV4_UNICAST),
	    BGP_L2VPN_EVPN_ADV_IPV4_UNICAST);
	view->l3vni = 0;
	UNSET_FLAG(view->af_flags[AFI_IP][SAFI_UNICAST], BGP_CONFIG_MPLSVPN_TO_VRF_IMPORT |
								 BGP_CONFIG_VRF_TO_MPLSVPN_EXPORT |
								 BGP_CONFIG_VRF_TO_VRF_EXPORT);
	UNSET_FLAG(blue->af_flags[AFI_L2VPN][SAFI_EVPN], BGP_L2VPN_EVPN_ADV_IPV4_UNICAST);
	end();

	wipe();
}

/*
 * The walk ends an instance with the mark of one that EVPN made (by hand)
 * when it meets it, whatever that instance holds, and stops at the first
 * instance that holds the default one: what stood behind it is not ended
 * and keeps what a shot holds. That the walk does not look at those
 * instances at all is not seen here (a visit that only reads leaves no
 * mark): that is from reading the walk. The refusal is not in what the
 * command had printed at the deletion in front of it and is in the answer
 * afterwards. When it is handed to the session behind that deletion is
 * from reading too: nothing is sampled when bgp_delete() comes back.
 */
static void walk_cases(void)
{
	struct bgp *bgp, *first, *holder, *second, *plain;
	const struct life_call *call;
	struct shot want[4];
	uint64_t id, id_default;

	setup("router bgp 65001");
	setup("router bgp 65001 vrf A1");
	setup("router bgp 65001 vrf HOLDER");
	setup("router bgp 65001 vrf A2");
	setup("router bgp 65001 vrf PLAIN");
	bgp = instance(NULL);
	first = instance("A1");
	holder = instance("HOLDER");
	second = instance("A2");
	plain = instance("PLAIN");
	SET_FLAG(first->vrf_flags, BGP_VRF_AUTO);
	SET_FLAG(second->vrf_flags, BGP_VRF_AUTO);
	/* a marked instance is ended before any of this is looked at */
	SET_FLAG(first->af_flags[AFI_IP6][SAFI_UNICAST], BGP_CONFIG_MPLSVPN_TO_VRF_IMPORT);
	SET_FLAG(holder->af_flags[AFI_IP][SAFI_UNICAST], BGP_CONFIG_MPLSVPN_TO_VRF_IMPORT);

	begin("no router bgp 65001, a marked VRF, a VRF that holds, a marked VRF, a plain VRF");
	want[0] = shot_of(bgp);
	want[1] = shot_of(holder);
	want[2] = shot_of(second);
	want[3] = shot_of(plain);
	roster_due("before it", 5, bgp, first, holder, second, plain);
	id = ident(first);
	keep(4, bgp, holder, second, plain);
	refused(command("no router bgp 65001"), DEPENDENT, 1);
	call = delete_due(0, id, "");
	if (call) {
		due("the number of instances at the deletion", call->instances, 5);
		text_due("the name of the instance at the deletion", call->name, "A1");
		due("its mark at the deletion", CHECK_FLAG(call->vrf_flags, BGP_VRF_AUTO),
		    BGP_VRF_AUTO);
	}
	/* the first one is gone: what was due to stay is there before it is read */
	kept_or_stop("after it");
	if (call)
		due("the EVPN instance of the process at the deletion being another",
		    call->evpn != bgp, false);
	shot_due("the default instance", bgp, &want[0]);
	shot_due("the VRF that holds", holder, &want[1]);
	shot_due("the marked VRF behind it", second, &want[2]);
	shot_due("the plain VRF", plain, &want[3]);
	end();

	begin("no router bgp 65001 again, a VRF that holds, a marked VRF, a plain VRF");
	keep(4, bgp, holder, second, plain);
	refused(command("no router bgp 65001"), DEPENDENT, 0);
	kept_or_stop("after it");
	shot_due("the default instance", bgp, &want[0]);
	shot_due("the VRF that holds", holder, &want[1]);
	shot_due("the marked VRF behind it", second, &want[2]);
	shot_due("the plain VRF", plain, &want[3]);
	end();

	begin("no router bgp 65001, a VRF that holds no longer, a marked VRF, a plain VRF");
	UNSET_FLAG(holder->af_flags[AFI_IP][SAFI_UNICAST], BGP_CONFIG_MPLSVPN_TO_VRF_IMPORT);
	want[1] = shot_of(holder);
	id = ident(second);
	id_default = ident(bgp);
	keep(2, holder, plain);
	outcome(command("no router bgp 65001"), CMD_SUCCESS, "", 2, CONFIG_NODE, NULL);
	call = delete_due(0, id, "");
	if (call)
		due("the number of instances at the first deletion", call->instances, 4);
	call = delete_due(1, id_default, "");
	if (call)
		due("the number of instances at the second deletion", call->instances, 3);
	kept_or_stop("after it");
	shot_due("the VRF that held", holder, &want[1]);
	shot_due("the plain VRF", plain, &want[3]);
	end();

	wipe();
}

/* By hand: a node in the IPv4 VPN table of bgp, which holds no route. */
static void vpn_node(struct bgp *bgp)
{
	struct prefix_rd prd = { .family = AF_UNSPEC, .prefixlen = 64 };
	struct prefix p;
	struct bgp_dest *dest;

	prd.val[1] = 2;
	prd.val[7] = 1;
	assert(str2prefix("10.9.9.0/24", &p));
	dest = bgp_afi_node_get(bgp->rib[AFI_IP][SAFI_MPLS_VPN], AFI_IP, SAFI_MPLS_VPN, &p, &prd);
	bgp_dest_unlock_node(dest);
}

/*
 * The hidden default instance and its ways in. It comes about in two
 * ways, and not every way in runs on both. A VRF that imports from
 * another VRF while there is no default instance makes one without a
 * number: on that one the form without a number is refused (there are two
 * instances) and a number takes it over. The deletion of a default
 * instance while an instance of a VRF imports from another VRF through its
 * VPN tables leaves it in the list (what the other
 * instances hold, not what its VPN table holds): on that one, once it is
 * alone, the form without a number enters it, the same number takes it
 * back, and behind a second such deletion another number takes it back.
 * A default instance whose VPN table holds a node (by hand) and from
 * which nothing imports ends. Every way back runs the leaks that waited
 * for the instance. The removal of a default instance
 * that is alone and still hidden is in no case.
 * The cases of this function are the last of the program, and what they
 * leave is ended as the end of the process does it.
 */
static void hidden_cases(void)
{
	static const char *const import[] = { "router bgp 65001 vrf BLUE",
					      "address-family ipv4 unicast", "import vrf GREEN" };
	struct vrf *vrf = vrf_lookup_by_id(VRF_DEFAULT);
	struct bgp *bgp, *blue;
	const struct life_call *call;
	uint64_t id;

	begin("the setup of a default instance without a number");
	setup_lines(import, 3);
	blue = instance("BLUE");
	bgp = instance(NULL);
	due("the number of the default instance", bgp->as, BGP_AS_ZERO);
	due("its flag of a hidden instance", CHECK_FLAG(bgp->flags, HIDDEN_FLAGS),
	    BGP_FLAG_INSTANCE_HIDDEN);
	roster_due("after the setup", 2, blue, bgp);
	end();

	begin("router bgp, a hidden default instance and the instance of a VRF");
	refused(command("router bgp"), SPECIFY, 0);
	due("the flags of the hidden instance", CHECK_FLAG(bgp->flags, HIDDEN_FLAGS),
	    BGP_FLAG_INSTANCE_HIDDEN);
	end();

	/*
	 * the lookup itself takes the instance back: the flags are clear at
	 * the socket. It appears: its leaks run behind the setter.
	 */
	begin("router bgp 65001, a hidden default instance without a number");
	outcome(command("router bgp 65001"), CMD_SUCCESS, "", 4, BGP_NODE, bgp);
	lookup_due(0, 65001, "65001", ASNOTATION_UNDEFINED, NULL, BGP_INSTANCE_TYPE_DEFAULT, "");
	call = socket_due(1, bgp, vrf);
	if (call) {
		due("the flags of a hidden instance at the socket",
		    CHECK_FLAG(call->flags, HIDDEN_FLAGS), 0);
		due("the number at the socket", call->as, 65001);
	}
	call_due(2, CALL_EXPORT, bgp, "");
	call_due(3, CALL_POSTCHANGE, NULL, "");
	due("the number", bgp->as, 65001);
	text_due("the number as it was given", bgp->as_pretty, "65001");
	due("the flags of a hidden instance", CHECK_FLAG(bgp->flags, HIDDEN_FLAGS), 0);
	roster_due("after it", 2, blue, bgp);
	end();

	/* BLUE imports from GREEN through the VPN tables of the default instance */
	begin("no router bgp 65001, the instance of a VRF imports from another VRF");
	id = ident(bgp);
	keep(2, blue, bgp);
	outcome(command("no router bgp 65001"), CMD_SUCCESS, "", 1, CONFIG_NODE, NULL);
	call = delete_due(0, id, "");
	if (call)
		due("the flags of a hidden instance at the deletion",
		    CHECK_FLAG(call->flags, HIDDEN_FLAGS), 0);
	/* the instance stays in the list, with the identity it had */
	kept_or_stop("after it");
	due("the flags of a hidden instance", CHECK_FLAG(bgp->flags, HIDDEN_FLAGS), HIDDEN_FLAGS);
	due("the EVPN instance of the process being there", bm->bgp_evpn != NULL, false);
	end();

	begin("router bgp, the hidden default instance alone");
	setup_ends("no router bgp 65001 vrf BLUE", blue);
	outcome(command("router bgp"), CMD_SUCCESS, "", 0, BGP_NODE, bgp);
	due("the flags of a hidden instance", CHECK_FLAG(bgp->flags, HIDDEN_FLAGS), HIDDEN_FLAGS);
	roster_due("after it", 1, bgp);
	end();

	/*
	 * the setter takes the instance back before the attempt at the
	 * socket: the flags are clear there, so that the instance it takes
	 * back needs the listener (bgp_check_main_socket()). They are clear at
	 * the export too, which runs behind the setter.
	 */
	begin("router bgp 65001, the hidden default instance has that number");
	outcome(command("router bgp 65001"), CMD_SUCCESS, "", 4, BGP_NODE, bgp);
	lookup_due(0, 65001, "65001", ASNOTATION_UNDEFINED, NULL, BGP_INSTANCE_TYPE_DEFAULT, "");
	call = socket_due(1, bgp, vrf);
	if (call) {
		due("the flags of a hidden instance at the socket",
		    CHECK_FLAG(call->flags, HIDDEN_FLAGS), 0);
		due("the number at the socket", call->as, 65001);
	}
	call = call_due(2, CALL_EXPORT, bgp, "");
	if (call)
		due("the flags of a hidden instance at the export",
		    CHECK_FLAG(call->flags, HIDDEN_FLAGS), 0);
	call_due(3, CALL_POSTCHANGE, NULL, "");
	due("the flags of a hidden instance", CHECK_FLAG(bgp->flags, HIDDEN_FLAGS), 0);
	due("the number", bgp->as, 65001);
	due("the EVPN instance of the process being another", bm->bgp_evpn != bgp, false);
	roster_due("after it", 1, bgp);
	end();

	/* a node in its VPN table, and nothing imports: the instance ends */
	begin("no router bgp, the default instance alone, a node in the VPN table by hand");
	vpn_node(bgp);
	id = ident(bgp);
	keep(0);
	outcome(command("no router bgp"), CMD_SUCCESS, "", 1, CONFIG_NODE, NULL);
	call = delete_due(0, id, "");
	if (call)
		due("the number of instances at the deletion", call->instances, 1);
	roster_due("after it", 0);
	end();

	begin("the setup of a default instance hidden a second time");
	setup("router bgp 65001");
	setup_lines(import, 3);
	/* every instance stays: the default one hidden */
	setup("no router bgp 65001");
	bgp = instance(NULL);
	blue = instance("BLUE");
	due("the flags of a hidden instance", CHECK_FLAG(bgp->flags, HIDDEN_FLAGS), HIDDEN_FLAGS);
	setup_ends("no router bgp 65001 vrf BLUE", blue);
	roster_due("after the setup", 1, bgp);
	end();

	begin("router bgp 65002, the hidden default instance has another number");
	outcome(command("router bgp 65002"), CMD_SUCCESS, "", 4, BGP_NODE, bgp);
	lookup_due(0, 65002, "65002", ASNOTATION_UNDEFINED, NULL, BGP_INSTANCE_TYPE_DEFAULT, "");
	call = socket_due(1, bgp, vrf);
	if (call) {
		due("the flags of a hidden instance at the socket",
		    CHECK_FLAG(call->flags, HIDDEN_FLAGS), 0);
		due("the number at the socket", call->as, 65002);
	}
	call_due(2, CALL_EXPORT, bgp, "");
	call_due(3, CALL_POSTCHANGE, NULL, "");
	due("the flags of a hidden instance", CHECK_FLAG(bgp->flags, HIDDEN_FLAGS), 0);
	due("the number", bgp->as, 65002);
	text_due("the number as it was given", bgp->as_pretty, "65002");
	roster_due("after it", 1, bgp);
	end();

	wipe();
}

int main(void)
{
	cli_process_startup();
	/* the defaults of the release, as the start of a daemon applies them */
	frr_defaults_apply();

	no_instance_cases();
	default_made_cases();
	sole_cases();
	entry_refused_cases();
	entry_cases();
	made_cases();
	marked_cases();
	removal_cases();
	dependent_cases();
	walk_cases();
	hidden_cases();
	/* what was found behind the last case */
	if (between && case_bad[0])
		end();

	cli_process_shutdown();
	return failed;
}
