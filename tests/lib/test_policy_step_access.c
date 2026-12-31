// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * A daemon with one step for its policies and hooks for its access lists.
 *
 * An access list that changed is told to the hooks, once in a commit and
 * before the step, and is in no set of the step, also when a hook takes the
 * hooks away while it is told. What /policy has is the step's, in a commit that
 * changed nothing else too. Without such hooks an access list is the step's as
 * well. A daemon that dispatches the hold in its applied hook has all of it there.
 *
 * And what the module frr-policy asks the daemon before a commit, and which path
 * of mgmtd it refuses.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <sys/resource.h>
#include <sys/wait.h>

#include "command.h"
#include "debug.h"
#include "filter.h"
#include "frrevent.h"
#include "lib_vty.h"
#include "northbound.h"
#include "policy_config.h"
#include "policy_hold.h"
#include "policy_module.h"
#include "policy_release.h"
#include "policy_render.h"
#include "vrf.h"
#include "vty.h"
#include "yang.h"

#include "tests/helpers/c/fork_alone.h"

static struct event_loop *master;

static const struct frr_yang_module_info *const modules[] = {
	&frr_filter_info,
	&frr_vrf_info,
	&frr_policy_info,
};

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* What a daemon can hold: the bits of the set that a step saw. */
enum { A4 = 1, A6 = 2, LIST = 4, STATEMENT = 8 };
static struct policy_object *held[4];

/* The calls in their order: + add hook, - delete hook, s step. */
static char calls[32];
static char last_name[64];
static bool last_found;
static unsigned int set;

static void called(char what)
{
	size_t len = strlen(calls);

	if (len + 1 < sizeof(calls))
		calls[len] = what;
}

static void access_hook(struct access_list *access, char what)
{
	called(what);
	strlcpy(last_name, access->name, sizeof(last_name));
	last_found = access_list_lookup(access->obj.afi, access->name) != NULL;
}

static void access_add(struct access_list *access)
{
	access_hook(access, '+');
}

static void access_delete(struct access_list *access)
{
	access_hook(access, '-');
}

static void step(void)
{
	called('s');
	for (unsigned int i = 0; i < array_size(held); i++)
		if (policy_release_touched(held[i]))
			set |= 1 << i;
}

/* A hook that is the last one: it takes both away. */
static void access_last(struct access_list *access)
{
	access_hook(access, '+');
	access_list_add_hook(NULL);
	access_list_delete_hook(NULL);
}

static void hooks_set(void)
{
	access_list_add_hook(access_add);
	access_list_delete_hook(access_delete);
}

static void hooks_none(void)
{
	access_list_add_hook(NULL);
	access_list_delete_hook(NULL);
}

static void step_behind_hooks(void)
{
	hooks_set();
	policy_hold_step_set(step);
}

static void hooks_behind_step(void)
{
	policy_hold_step_set(step);
	hooks_set();
}

/* The process ends at an assertion when it does what. */
static bool ends(void (*what)(void))
{
	int status = 0;
	pid_t child;

	fflush(stdout);
	child = fork_alone();
	if (child == 0) {
		/* no output and no core file of the end that is asked for */
		freopen("/dev/null", "w", stdout);
		freopen("/dev/null", "w", stderr);
		signal(SIGABRT, SIG_DFL);
		setrlimit(RLIMIT_CORE, &(struct rlimit){});
		what();
		_exit(0);
	}
	return child > 0 && waitpid(child, &status, 0) == child && WIFSIGNALED(status) &&
	       WTERMSIG(status) == SIGABRT;
}

static void reset(void)
{
	memset(calls, 0, sizeof(calls));
	last_name[0] = '\0';
	last_found = false;
	set = 0;
}

static struct nb_config *candidate;

static void edit(enum nb_operation op, const char *xpath, const char *value)
{
	if (!candidate)
		candidate = nb_config_dup(running_config);
	if (nb_candidate_edit_config_change(candidate, op, xpath, value, false) != NB_CHANGE_OK)
		printf("   failed: %s\n", xpath);
}

/* The commit of what was edited gives these calls, and a step with this set. */
static bool gives(const char *want_calls, unsigned int want_set)
{
	struct nb_context context = { .client = NB_CLIENT_NONE };
	char errmsg[BUFSIZ] = "";
	int ret;

	reset();
	ret = nb_candidate_commit(context, candidate, errmsg, sizeof(errmsg));
	if (ret != NB_OK)
		printf("   refused (%d): %s\n", ret, errmsg);
	nb_config_free(candidate);
	candidate = NULL;
	printf("   calls \"%s\", set 0x%x\n", calls, set);
	return ret == NB_OK && !strcmp(calls, want_calls) && set == want_set;
}

#define ACCESS(type, name) "/frr-filter:lib/access-list[type='" type "'][name='" name "']"
#define ENTRY(seq)	   "/entry[sequence='" seq "']"
#define PREFIX_P                                                                                  \
	"/frr-policy:policy/prefix-list[name='P']/prefix[ip-prefix='10.0.5.0/24'][type='exact']"
#define STATEMENT_S "/frr-policy:policy/policy-statement[name='S']"

/* a daemon that applies no clause of its own */
static void *value_new(size_t size)
{
	return XCALLOC(MTYPE_TMP, size);
}

static const struct policy_daemon test_daemon = {
	.rows = (const struct policy_render_row[]){ {} },
	.value_new = value_new,
};

static void beside_cases(void)
{
	/* the hook sees the list as the commit leaves it, however many entries it wrote */
	edit(NB_OP_MODIFY, ACCESS("ipv4", "A") ENTRY("5") "/action", "permit");
	edit(NB_OP_MODIFY, ACCESS("ipv4", "A") ENTRY("5") "/ipv4-prefix", "10.0.5.0/24");
	edit(NB_OP_MODIFY, ACCESS("ipv4", "A") ENTRY("10") "/action", "permit");
	edit(NB_OP_MODIFY, ACCESS("ipv4", "A") ENTRY("10") "/ipv4-prefix", "10.0.10.0/24");
	check("beside: an access list is told to its hook once, with no step",
	      gives("+", 0) && !strcmp(last_name, "A") && last_found);

	edit(NB_OP_CREATE, PREFIX_P, NULL);
	check("beside: a commit of a prefix list alone is one step and no hook", gives("s", LIST));

	edit(NB_OP_MODIFY, STATEMENT_S "/default-action/type", "accept");
	check("beside: a commit of a policy alone is one step and no hook", gives("s", STATEMENT));

	edit(NB_OP_MODIFY, STATEMENT_S "/default-action/type", "reject");
	edit(NB_OP_MODIFY, ACCESS("ipv4", "A") ENTRY("5") "/action", "deny");
	edit(NB_OP_MODIFY, ACCESS("ipv6", "A") ENTRY("5") "/action", "permit");
	edit(NB_OP_MODIFY, ACCESS("ipv6", "A") ENTRY("5") "/ipv6-prefix", "2001:db8::/32");
	check("beside: the hooks are before the step, whose set has no access list",
	      gives("++s", STATEMENT));

	/* no commit is open: a change is a commit of its own */
	reset();
	access_list_delete(access_list_lookup(AFI_IP6, "A"));
	check("beside: a change outside of a commit is told at once",
	      !strcmp(calls, "-") && !strcmp(last_name, "A") && !last_found);

	edit(NB_OP_DESTROY, STATEMENT_S, NULL);
	edit(NB_OP_DESTROY, ACCESS("ipv4", "A"), NULL);
	check("beside: an access list that goes is told by its name and is not found",
	      gives("-s", STATEMENT) && !strcmp(last_name, "A") && !last_found);

	access_list_add_hook(access_last);
	edit(NB_OP_MODIFY, ACCESS("ipv4", "A") ENTRY("5") "/action", "permit");
	edit(NB_OP_MODIFY, ACCESS("ipv4", "A") ENTRY("5") "/ipv4-prefix", "10.0.5.0/24");
	check("beside: a list that a hook was told is not the step's when the hook takes the hooks away",
	      gives("+", 0));
	hooks_set();
	edit(NB_OP_DESTROY, ACCESS("ipv4", "A"), NULL);
	check("beside: the hooks are back", gives("-", 0));
}

/* The applied hook of a daemon: a, the dispatch, d. */
static bool dispatches;
static unsigned int set_behind;

static int applied(const struct nb_transaction_applied_args *args)
{
	if (!dispatches)
		return 0;
	called('a');
	policy_hold_dispatch(args->changes);
	called('d');
	set_behind = policy_release_touched(held[3]) ? STATEMENT : 0;
	return 0;
}

static void hold_cases(void)
{
	struct nb_context context = { .client = NB_CLIENT_NONE };
	struct nb_transaction *transaction = NULL;
	char errmsg[BUFSIZ] = "";
	int ret;

	dispatches = true;
	edit(NB_OP_MODIFY, STATEMENT_S "/default-action/type", "accept");
	edit(NB_OP_MODIFY, ACCESS("ipv4", "A") ENTRY("5") "/action", "permit");
	edit(NB_OP_MODIFY, ACCESS("ipv4", "A") ENTRY("5") "/ipv4-prefix", "10.0.5.0/24");
	check("hold: a dispatch calls the hooks and the step, and the end calls nothing again",
	      gives("a+sd", STATEMENT));
	check("hold: the set of the step stays open behind the dispatch", set_behind == STATEMENT);
	dispatches = false;

	edit(NB_OP_MODIFY, STATEMENT_S "/default-action/type", "reject");
	edit(NB_OP_MODIFY, ACCESS("ipv4", "A") ENTRY("5") "/action", "deny");
	reset();
	ret = nb_candidate_commit_prepare(context, candidate, &transaction, false, false, errmsg,
					  sizeof(errmsg));
	if (transaction)
		nb_candidate_commit_abort(transaction, errmsg, sizeof(errmsg));
	else
		printf("   refused (%d): %s\n", ret, errmsg);
	nb_config_free(candidate);
	candidate = NULL;
	check("hold: a commit that is aborted calls nothing", ret == NB_OK && !calls[0]);

	edit(NB_OP_CREATE, "/frr-vrf:vrf[name='red']", NULL);
	check("hold: a commit that changes neither calls nothing", gives("", 0));

	edit(NB_OP_DESTROY, STATEMENT_S, NULL);
	edit(NB_OP_DESTROY, ACCESS("ipv4", "A"), NULL);
	check("hold: both go", gives("-s", STATEMENT));
}

static unsigned int votes;
static bool vote_allows;

static bool vote(const struct lyd_node *tree, char *errmsg, size_t errmsg_len)
{
	votes++;
	vote_allows = yang_dnode_exists(tree, "/frr-system:system/allow-reserved-ranges") &&
		      yang_dnode_get_bool(tree, "/frr-system:system/allow-reserved-ranges");
	return true;
}

static bool votes_on(const char *xpath, const char *value, unsigned int want)
{
	votes = 0;
	edit(NB_OP_MODIFY, xpath, value);
	return gives("", 0) && votes == want;
}

static void vote_cases(void)
{
	check("vote: the daemon is asked when the name of a VRF in Linux changes",
	      votes_on("/frr-vrf:vrf[name='red']/linux-vrf", "crimson", 1));
	/* 127/8 and 224/4 as the source address of a policy hang on it */
	check("vote: the daemon is asked when the reserved ranges are allowed",
	      votes_on("/frr-system:system/allow-reserved-ranges", "true", 1) && vote_allows);
	check("vote: the daemon is asked when they are not any more",
	      votes_on("/frr-system:system/allow-reserved-ranges", "false", 1) && !vote_allows);
	check("vote: it is not asked for another change",
	      votes_on("/frr-system:system/domain-name", "example.net", 0));
}

/* What mgmtd sends: below a root of the policies it is this process that has every module. */
static void sent_cases(void)
{
	enum nb_change_result policy, filter, other;

	candidate = nb_config_dup(running_config);
	policy = nb_candidate_edit_config_change(candidate, NB_OP_MODIFY,
						 STATEMENT_S "/no-such-leaf", "1", true);
	filter = nb_candidate_edit_config_change(candidate, NB_OP_MODIFY,
						 ACCESS("ipv4", "A") "/no-such-leaf", "1", true);
	other = nb_candidate_edit_config_change(candidate, NB_OP_MODIFY,
						"/frr-no-such-module:lib/name", "1", true);
	nb_config_free(candidate);
	candidate = NULL;
	check("sent: a path of the policies or the access lists that is no node is refused",
	      policy != NB_CHANGE_OK && filter != NB_CHANGE_OK);
	check("sent: a path of another daemon that is no node is ignored", other == NB_CHANGE_OK);
}

/* One of the two hooks is enough: the access lists are not the step's then. */
static void one_hook_cases(void)
{
	hooks_none();
	access_list_delete_hook(access_delete);
	edit(NB_OP_MODIFY, ACCESS("ipv4", "A") ENTRY("5") "/action", "permit");
	edit(NB_OP_MODIFY, ACCESS("ipv4", "A") ENTRY("5") "/ipv4-prefix", "10.0.5.0/24");
	check("one hook: what the other one would tell goes nowhere", gives("", 0));

	edit(NB_OP_DESTROY, ACCESS("ipv4", "A"), NULL);
	check("one hook: it is called and no step is", gives("-", 0));
}

static void step_alone_cases(void)
{
	hooks_none();
	edit(NB_OP_MODIFY, ACCESS("ipv4", "A") ENTRY("5") "/action", "permit");
	edit(NB_OP_MODIFY, ACCESS("ipv4", "A") ENTRY("5") "/ipv4-prefix", "10.0.5.0/24");
	check("alone: without a hook an access list is the step's", gives("s", A4));

	edit(NB_OP_DESTROY, ACCESS("ipv4", "A"), NULL);
	check("alone: an access list that goes is in the set of whoever holds it", gives("s", A4));
}

int main(int argc, char **argv)
{
	bool either;

	master = event_master_create(NULL);
	cmd_init(1);
	cmd_hostname_set("test");
	vty_init(master, false);
	lib_cmd_init();
	debug_init();
	policy_module_start(&test_daemon, vote);
	nb_init(master, modules, array_size(modules), false);
	access_list_init();
	hook_register(nb_transaction_applied, applied);

	held[0] = policy_object_hold_name(POLICY_ACCESS_LIST, AFI_IP, POLICY_SPACE_CONFIG, "A");
	held[1] = policy_object_hold_name(POLICY_ACCESS_LIST, AFI_IP6, POLICY_SPACE_CONFIG, "A");
	held[2] = policy_object_hold_name(POLICY_PREFIXES, 0, POLICY_SPACE_CONFIG, "P");
	held[3] = policy_object_hold_name(POLICY_STATEMENT, 0, POLICY_SPACE_CONFIG, "S");

	either = !ends(step_behind_hooks);
	check("beside: a daemon sets the step behind the hooks", either);
	check("beside: a daemon sets the hooks behind the step", !ends(hooks_behind_step));
	if (either) {
		step_behind_hooks();
		beside_cases();
		hold_cases();
		vote_cases();
		sent_cases();
		one_hook_cases();
		step_alone_cases();
		policy_hold_step_set(NULL);
	}

	for (unsigned int i = 0; i < array_size(held); i++)
		policy_object_release(held[i]);
	printf("end.\n");

	policy_config_end();
	cmd_terminate();
	vty_terminate();
	nb_terminate();
	yang_terminate();
	event_master_free(master);
	return failed;
}
