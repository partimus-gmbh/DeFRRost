// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The make and the end of a BGP instance in a PROGRAM that owns every
 * instance it has, in two parts that each run in a process of their own.
 *
 * The model part: a model bgpd (test_bgp_model_process.h) whose
 * instances are made and ended by commits of the tree, as the backend of
 * mgmtd runs them: the default instance (l3vpn default with BGP), the
 * instances of VRFs (the other l3vpns) and the views. Each case function
 * starts without any instance, and what it leaves is ended by the commit
 * of the empty tree and, for what no commit ends, by bgp_delete() itself
 * (wipe()).
 *
 * The classic part: the cases of what only the classic commands reach,
 * `router bgp` and `no router bgp` run by cmd_execute_command() in a
 * session of a terminal that starts in the configuration node: the form
 * without a number (bgp_global_sole_instance_set()) and the hidden default
 * instance, which `import vrf` makes and the end of a default instance
 * that a VRF imports through leaves. The model makes neither: it writes
 * the leaks of every instance before an instance ends.
 *
 * Five functions the setters call have a stand-in (linker option --wrap,
 * see tests/bgpd/subdir.am). Each records its call into ONE log, in the
 * order of the calls, and then runs the function itself:
 * - bgp_lookup_by_as_name_type(): all seven arguments, the texts copied,
 * - bgp_handle_socket(): its arguments,
 * - bgp_vpn_leak_export() and bgp_delete(): the instance,
 * - vpn_leak_postchange_all(): nothing of its own, the leaks
 *   that waited for a default instance that appears.
 * Every record also holds, in the classic part, what the command had
 * printed at the call, and in both the number of instances of the
 * process, its EVPN instance and, of the instance of the call, the
 * number, the number as it was given, the name, the notation, the
 * configured marks, the flags, the flags of the VRF and the local number
 * of its first peer as they were at the call. A text that does not fit
 * its record fails the case that runs.
 *
 * What the linker cannot give: a call inside the object file that defines
 * the callee is not sent to a stand-in. bgp_get() and bgp_delete() call
 * bgp_handle_socket() from bgpd.c, bgp_get() calls
 * bgp_lookup_by_as_name_type() from bgpd.c: those calls are not in the
 * log. bgp_get_vty() has no stand-in.
 *
 * An instance that can end is compared by its identity: the number of its
 * QOBJ node, taken while the instance is there. The stand-in of
 * bgp_delete() records that number before the function runs. The
 * instances that are due to stay are compared by it in the list of the
 * process behind every line or commit (run() and commit() say exactly what
 * that covers). When it does not hold, the case is printed and the program
 * ends with it: every pointer of the cases behind it may be of an instance
 * that ended.
 *
 * State that the cases do not make is set by hand and named "by hand"
 * where it is: the mark of an instance that EVPN made (BGP_VRF_AUTO), the
 * flags of a hidden instance and a node in the VPN table of the default
 * instance. The process listens on no socket (BGP_OPT_NO_LISTEN), so
 * bgp_handle_socket() itself does nothing here: the attempt and the flag
 * in front of it are seen, a socket is not.
 *
 * Not seen here: a call of a function without a stand-in, and what the
 * five functions do when they run (routes, zebra, peers, timers).
 */

#include <zebra.h>

#include <sys/wait.h>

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
#include "tests/bgpd/test_bgp_model_process.h"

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
	/* a commit has no session: nothing printed */
	if (life_vty)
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
 * on the list the case handed over (with keep() or through setup_ends(),
 * and the list can be empty), or, when it handed over none,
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

/*
 * By hand: the mark of an instance that EVPN made and the flags of a
 * hidden instance. The form without a number takes the mark away and
 * leaves the flags: it enters a hidden instance and leaves it hidden.
 */
static void sole_cases(void)
{
	struct bgp *bgp;
	struct shot want;

	begin("router bgp, the default instance alone, marked and hidden by hand");
	setup("router bgp 65001");
	bgp = instance(NULL);
	SET_FLAG(bgp->vrf_flags, BGP_VRF_AUTO);
	SET_FLAG(bgp->flags, HIDDEN_FLAGS);
	want = shot_of(bgp);
	UNSET_FLAG(want.vrf_flags, BGP_VRF_AUTO);
	outcome(command("router bgp"), CMD_SUCCESS, "", 0, BGP_NODE, bgp);
	shot_due("the default instance", bgp, &want);
	UNSET_FLAG(bgp->flags, HIDDEN_FLAGS);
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
 * ways. A VRF that imports from another VRF while there is no default
 * instance makes one without a number, and a number takes it over. The
 * deletion of a default instance while an instance of a VRF imports from
 * another VRF through its VPN tables leaves it in the list (what the other
 * instances hold, not what its VPN table holds): the same number takes it
 * back, and behind a second such deletion another number takes it back.
 * Every way back runs the leaks that waited for the instance. The removal
 * of a default instance that is alone and still hidden is in no case.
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

	/*
	 * the setter takes the instance back before the attempt at the
	 * socket: the flags are clear there, so that the instance it takes
	 * back needs the listener (bgp_check_main_socket()). They are clear at
	 * the export too, which runs behind the setter.
	 */
	begin("router bgp 65001, the hidden default instance has that number");
	setup_ends("no router bgp 65001 vrf BLUE", blue);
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

	begin("the setup of a default instance hidden a second time");
	setup_ends("no router bgp 65001", bgp);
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

/*
 * The model part: every instance is made and ended by a commit of the
 * tree, as the backend of mgmtd runs it.
 */

/* l3vpn default with the BGP of AS as. */
#define DEFAULT_BGP(as) "{\"name\":\"default\",\"frr-bgp:bgp\":{\"autonomous-system\":" as "}}"
/* The l3vpn name on the VRF of that name, with the BGP of AS as and more. */
#define TENANT(name, as, more)                                                                    \
	"{\"name\":\"" name "\",\"vrf\":\"" name                                                  \
	"\",\"frr-bgp:bgp\":{\"autonomous-system\":" as more "}}"
/* The view name of AS as, with more. */
#define VIEW(name, as, more) "{\"name\":\"" name "\",\"autonomous-system\":" as more "}"
#define NOTATION(n)	     ",\"as-notation\":\"" n "\""
#define NEIGHBOR(address, remote)                                                                 \
	",\"neighbor\":[{\"address\":\"" address "\",\"remote-as\":" remote "}]"

static char tree_text[8192];

/* The tree of these l3vpns and these views (each NULL: none). */
static const char *tree(const char *l3vpns, const char *views)
{
	char part[4096];

	strlcpy(tree_text, "{", sizeof(tree_text));
	if (views) {
		snprintfrr(part, sizeof(part), "\"frr-bgp:bgp\":{\"view\":[%s]}", views);
		strlcat(tree_text, part, sizeof(tree_text));
	}
	if (l3vpns) {
		snprintfrr(part, sizeof(part), "%s\"frr-services:services\":{\"l3vpn\":[%s]}",
			   views ? "," : "", l3vpns);
		strlcat(tree_text, part, sizeof(tree_text));
	}
	strlcat(tree_text, "}", sizeof(tree_text));
	return tree_text;
}

/*
 * Commit the tree of l3vpns and views. record: the commit is under test,
 * the stand-ins record. Behind it the instances due to stay are there
 * (run() says which), else the program ends with the case. Whether the
 * commit was taken.
 */
static bool commit(const char *l3vpns, const char *views, bool record)
{
	bool named = kept_named;
	char line[1200];
	bool taken;

	kept_named = false;
	if (!named)
		keep_all();
	if (record) {
		ncalls = 0;
		armed = true;
	}
	taken = model_committed(tree(l3vpns, views));
	armed = false;
	if (!taken) {
		snprintfrr(line, sizeof(line), "  the commit refused: %s\n", model_refusal());
		bad(line);
	}
	survivors_or_stop();
	if (named)
		kept_or_stop("behind the commit");
	return taken;
}

/* What a case needs before its commit: it has to be taken. */
static void prepare(const char *l3vpns, const char *views)
{
	if (!commit(l3vpns, views, false))
		stop();
}

/* The empty tree, then by hand whatever no commit ends (marked instances). */
static void model_wipe(void)
{
	if (!model_committed(NULL)) {
		due("the commit of the empty tree being taken", false, true);
		stop();
	}
	wipe();
}

/* The number of calls of the stand-in of callee during the commit. */
static void calls_due(enum callee callee, int n)
{
	static const char *const names[] = {
		[CALL_LOOKUP] = "the lookup",
		[CALL_SOCKET] = "the attempt at a socket",
		[CALL_EXPORT] = "the export",
		[CALL_DELETE] = "the deletion",
		[CALL_POSTCHANGE] = "the leaks of every VRF",
	};
	char what[96];
	int i, got = 0;

	due("the number of calls beyond the log", ncalls > CALLS_KEPT, false);
	for (i = 0; i < ncalls && i < CALLS_KEPT; i++)
		if (calls[i].callee == callee)
			got++;
	snprintfrr(what, sizeof(what), "the number of calls of %s", names[callee]);
	due(what, got, n);
}

/*
 * What a commit that makes instances calls of the setters: one lookup per
 * instance it makes, first, and nothing exported, ended or leaked by
 * them. The settings that every commit applies to every instance try the
 * socket of each one that listens: those attempts are not counted.
 */
static void makes_due(int lookups)
{
	calls_due(CALL_LOOKUP, lookups);
	calls_due(CALL_EXPORT, 0);
	calls_due(CALL_DELETE, 0);
	calls_due(CALL_POSTCHANGE, 0);
}

/* What a commit that only ends instances calls: n deletions and nothing else of the setters. */
static void ends_due(int n)
{
	calls_due(CALL_DELETE, n);
	calls_due(CALL_LOOKUP, 0);
	calls_due(CALL_EXPORT, 0);
	calls_due(CALL_POSTCHANGE, 0);
}

/*
 * A made instance: what the setters wrote in it, and the default of the
 * release that only an instance that is made gets.
 */
static void made_due(const struct bgp *bgp, as_t as, const char *as_text, const char *name,
		     enum bgp_instance_type inst_type, enum asnotation_mode notation,
		     bool configured)
{
	due("the instance being there", bgp != NULL, true);
	if (!bgp)
		return;
	due("the number", bgp->as, as);
	text_due("the number as it was given", bgp->as_pretty, as_text);
	text_due("the name", bgp->name ? bgp->name : "", name ? name : "");
	due("the kind", bgp->inst_type, inst_type);
	due("the notation", bgp->asnotation, notation);
	due("the mark of a configured notation", !!CHECK_FLAG(bgp->config, BGP_CONFIG_ASNOTATION),
	    configured);
	due("the mark of an instance that EVPN made", CHECK_FLAG(bgp->vrf_flags, BGP_VRF_AUTO), 0);
	due("the flags of a hidden instance", CHECK_FLAG(bgp->flags, HIDDEN_FLAGS), 0);
	due("the default of suppressed duplicates",
	    CHECK_FLAG(bgp->flags, BGP_FLAG_SUPPRESS_DUPLICATES), BGP_FLAG_SUPPRESS_DUPLICATES);
}

/* The default instance, then views and instances of VRFs beside it. */
static void model_made_cases(void)
{
	static const struct {
		const char *what;
		/* the l3vpns and views of the tree with it, each behind the ones before */
		const char *l3vpn;
		const char *view;
		as_t as;
		const char *as_text;
		const char *name;
		enum bgp_instance_type inst_type;
		/* asked for at the lookup */
		enum asnotation_mode asked;
		/* the notation the instance has, and whether it is a configured one */
		enum asnotation_mode asnotation;
		bool configured;
	} made[] = {
		{ "the view V1 of AS 65010", NULL, VIEW("V1", "65010", ""), 65010, "65010", "V1",
		  BGP_INSTANCE_TYPE_VIEW, ASNOTATION_UNDEFINED, ASNOTATION_PLAIN, false },
		{ "the l3vpn BLUE of AS 65001", TENANT("BLUE", "65001", ""), NULL, 65001, "65001",
		  "BLUE", BGP_INSTANCE_TYPE_VRF, ASNOTATION_UNDEFINED, ASNOTATION_PLAIN, false },
		{ "the view V3 of AS 65541 in dot notation", NULL,
		  VIEW("V3", "65541", NOTATION("dot")), 65541, "1.5", "V3", BGP_INSTANCE_TYPE_VIEW,
		  ASNOTATION_DOT, ASNOTATION_DOT, true },
		{ "the view V4 of AS 65541 in dot+ notation", NULL,
		  VIEW("V4", "65541", NOTATION("dot-plus")), 65541, "1.5", "V4",
		  BGP_INSTANCE_TYPE_VIEW, ASNOTATION_DOTPLUS, ASNOTATION_DOTPLUS, true },
		{ "the view V5 of the reserved AS 65535", NULL, VIEW("V5", "65535", ""), 65535,
		  "65535", "V5", BGP_INSTANCE_TYPE_VIEW, ASNOTATION_UNDEFINED, ASNOTATION_PLAIN,
		  false },
		{ "the l3vpn V6 of the reserved AS 4294967295 in plain notation",
		  TENANT("V6", "4294967295", NOTATION("plain")), NULL, 4294967295, "4294967295",
		  "V6", BGP_INSTANCE_TYPE_VRF, ASNOTATION_UNDEFINED, ASNOTATION_PLAIN, false },
	};
	struct vrf *vrf = vrf_lookup_by_id(VRF_DEFAULT);
	struct bgp *all[1 + array_size(made)];
	char l3vpns[2048] = DEFAULT_BGP("65001"), views[2048] = "";
	const struct life_call *call;
	struct bgp *bgp, *one;
	char name[160];
	struct shot want;
	size_t i;

	/* a default instance listens: the attempt at a socket behind the lookup */
	begin("a commit makes the default instance, no instance");
	commit(l3vpns, NULL, true);
	bgp = bgp_get_default();
	all[0] = bgp;
	made_due(bgp, 65001, "65001", NULL, BGP_INSTANCE_TYPE_DEFAULT, ASNOTATION_PLAIN, false);
	if (!bgp)
		stop();
	roster_due("after it", 1, bgp);
	makes_due(1);
	calls_due(CALL_SOCKET, 1);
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
	due("the EVPN instance of the process being another", bm->bgp_evpn != bgp, false);
	end();
	want = shot_of(bgp);

	for (i = 0; i < array_size(made); i++) {
		snprintfrr(name, sizeof(name), "a commit makes %s beside the default instance",
			   made[i].what);
		begin(name);
		if (made[i].l3vpn) {
			strlcat(l3vpns, ",", sizeof(l3vpns));
			strlcat(l3vpns, made[i].l3vpn, sizeof(l3vpns));
		} else {
			if (views[0])
				strlcat(views, ",", sizeof(views));
			strlcat(views, made[i].view, sizeof(views));
		}
		due("an instance of that name being there before",
		    bgp_lookup_by_name_filter(made[i].name, false) != NULL, false);
		commit(l3vpns, views[0] ? views : NULL, true);
		one = bgp_lookup_by_name_filter(made[i].name, false);
		all[i + 1] = one;
		made_due(one, made[i].as, made[i].as_text, made[i].name, made[i].inst_type,
			 made[i].asnotation, made[i].configured);
		makes_due(1);
		call = lookup_due(0, made[i].as, made[i].as_text, made[i].asked, made[i].name,
				  made[i].inst_type, "");
		if (call)
			due("the number of instances at the lookup", call->instances, i + 1);
		/* behind the instances that were there, in the order of their making */
		roster_is("after it", i + 2, all);
		shot_due("the default instance", bgp, &want);
		end();
	}

	model_wipe();
}

/*
 * An instance with the mark of one that EVPN made (by hand: EVPN makes
 * such an instance for the L3VNI of a VRF that has none, and a commit
 * leaves it): an l3vpn on its VRF takes it over. Its number becomes the
 * one of the l3vpn, the notation is taken while none is configured, the
 * mark goes, and its peers take the number as their local one.
 */
static void model_marked_cases(void)
{
	struct bgp *bgp, *green;
	struct peer *neighbor;
	struct shot want_default;
	const struct life_call *call;

	begin("the setup of an instance with the mark of one that EVPN made");
	prepare(DEFAULT_BGP("65001") "," TENANT("GREEN", "65001", NEIGHBOR("192.0.2.9", "65002")),
		NULL);
	bgp = instance(NULL);
	green = instance("GREEN");
	due("the number of peers", listcount(green->peer), 1);
	if (list_isempty(green->peer))
		stop();
	neighbor = listgetdata(listhead(green->peer));
	due("the local number of the peer", neighbor->local_as, 65001);
	SET_FLAG(green->vrf_flags, BGP_VRF_AUTO);
	/* the marked instance is no l3vpn's: the commit without it leaves it */
	keep(2, bgp, green);
	prepare(DEFAULT_BGP("65001"), NULL);
	due("the number of peers left", listcount(green->peer), 1);
	end();
	want_default = shot_of(bgp);

	begin("a commit of the l3vpn GREEN of AS 65077 in dot notation, the VRF has a marked instance");
	keep(2, bgp, green);
	commit(DEFAULT_BGP("65001") "," TENANT("GREEN", "65077",
					       NOTATION("dot") NEIGHBOR("192.0.2.9", "65002")),
	       NULL, true);
	makes_due(1);
	call = lookup_due(0, 65077, "65077", ASNOTATION_DOT, "GREEN", BGP_INSTANCE_TYPE_VRF, "");
	if (call)
		due("the number of instances at the lookup", call->instances, 2);
	due("the number", green->as, 65077);
	text_due("the number as it was given", green->as_pretty, "65077");
	due("the notation", green->asnotation, ASNOTATION_DOT);
	due("the mark of a configured notation", CHECK_FLAG(green->config, BGP_CONFIG_ASNOTATION),
	    BGP_CONFIG_ASNOTATION);
	due("the mark of an instance that EVPN made", CHECK_FLAG(green->vrf_flags, BGP_VRF_AUTO),
	    0);
	due("the local number of the peer", neighbor->local_as, 65077);
	shot_due("the default instance", bgp, &want_default);
	end();

	model_wipe();
}

/*
 * The ends: a view and the instance of a VRF that a commit removes, the
 * default instance with marked instances of VRFs (by hand) around a plain
 * one, and the default instance alone, also with a node in its VPN table.
 */
static void model_end_cases(void)
{
	struct bgp *bgp, *view, *blue, *first, *plain, *second;
	const struct life_call *call;
	struct shot want;
	uint64_t id, id_second, id_default;

	prepare(DEFAULT_BGP("65001") "," TENANT("BLUE", "65001", ""), VIEW("V1", "65010", ""));
	bgp = instance(NULL);
	blue = instance("BLUE");
	view = instance("V1");

	begin("a commit without the view V1 ends it");
	id = ident(view);
	keep(2, bgp, blue);
	commit(DEFAULT_BGP("65001") "," TENANT("BLUE", "65001", ""), NULL, true);
	ends_due(1);
	call = delete_due(0, id, "");
	if (call)
		due("the number of instances at the deletion", call->instances, 3);
	end();

	begin("a commit without the l3vpn BLUE ends its instance");
	id = ident(blue);
	keep(1, bgp);
	commit(DEFAULT_BGP("65001"), NULL, true);
	ends_due(1);
	call = delete_due(0, id, "");
	if (call)
		due("the number of instances at the deletion", call->instances, 2);
	end();

	/*
	 * The end of the default instance walks the instances of VRFs in the
	 * order of the list: one with the mark of an instance that EVPN made
	 * ends, a plain one stays and keeps what a shot holds.
	 */
	begin("a commit without the default instance, a marked VRF, a plain VRF, a marked VRF");
	prepare(DEFAULT_BGP("65001") "," TENANT("A1", "65001",
						"") "," TENANT("B1", "65020",
							       "") "," TENANT("C1", "65001", ""),
		NULL);
	first = instance("A1");
	plain = instance("B1");
	second = instance("C1");
	roster_due("before it", 4, bgp, first, plain, second);
	SET_FLAG(first->vrf_flags, BGP_VRF_AUTO);
	SET_FLAG(second->vrf_flags, BGP_VRF_AUTO);
	want = shot_of(plain);
	id = ident(first);
	id_second = ident(second);
	id_default = ident(bgp);
	keep(1, plain);
	commit(TENANT("B1", "65020", ""), NULL, true);
	ends_due(3);
	call = delete_due(0, id, "");
	if (call) {
		due("the number of instances at the first deletion", call->instances, 4);
		text_due("the name of the instance at the first deletion", call->name, "A1");
		due("its mark at the deletion", CHECK_FLAG(call->vrf_flags, BGP_VRF_AUTO),
		    BGP_VRF_AUTO);
	}
	call = delete_due(1, id_second, "");
	if (call)
		due("the number of instances at the second deletion", call->instances, 3);
	call = delete_due(2, id_default, "");
	if (call)
		due("the number of instances at the third deletion", call->instances, 2);
	shot_due("the plain VRF", plain, &want);
	end();
	model_wipe();

	begin("a commit without the default instance, the default instance alone");
	prepare(DEFAULT_BGP("65001"), NULL);
	bgp = instance(NULL);
	id = ident(bgp);
	keep(0);
	commit(NULL, NULL, true);
	ends_due(1);
	call = delete_due(0, id, "");
	if (call)
		due("the number of instances at the deletion", call->instances, 1);
	roster_due("after it", 0);
	end();

	/* a node in its VPN table, and nothing imports: the instance ends */
	begin("a commit without the default instance, alone, a node in the VPN table by hand");
	prepare(DEFAULT_BGP("65001"), NULL);
	bgp = instance(NULL);
	vpn_node(bgp);
	id = ident(bgp);
	keep(0);
	commit(NULL, NULL, true);
	ends_due(1);
	call = delete_due(0, id, "");
	if (call)
		due("the number of instances at the deletion", call->instances, 1);
	roster_due("after it", 0);
	end();

	model_wipe();
}

/*
 * The classic part runs in a process of its own, before the model one:
 * each starts bgpd once.
 */
static int classic_part(void)
{
	cli_process_startup();
	/* the defaults of the release, as the start of a daemon applies them */
	frr_defaults_apply();

	sole_cases();
	hidden_cases();
	/* what was found behind the last case */
	if (between && case_bad[0])
		end();

	cli_process_shutdown();
	return failed;
}

int main(void)
{
	int status;
	pid_t pid;

	fflush(stdout);
	pid = fork();
	assert(pid >= 0);
	if (pid == 0)
		exit(classic_part());
	assert(waitpid(pid, &status, 0) == pid);
	if (!WIFEXITED(status) || WEXITSTATUS(status))
		failed = 1;

	model_process_startup();
	frr_defaults_apply();

	model_made_cases();
	model_marked_cases();
	model_end_cases();
	if (between && case_bad[0])
		end();

	model_process_shutdown();
	return failed;
}
