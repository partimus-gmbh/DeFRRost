// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * A daemon with one step for its policies and hooks for its access lists.
 *
 * An IPv4 or IPv6 access list that changed is told to the hooks, once in a
 * commit and before the step. It is in no set of the step, only the maps that
 * name it are. Every other list and every map is the step's, a list of MAC
 * addresses too. Without such hooks an access list is the step's as well.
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
#include "plist.h"
#include "policy_hold.h"
#include "policy_release.h"
#include "routemap.h"
#include "routemap_clauses.h"
#include "vty.h"
#include "yang.h"

static struct event_loop *master;

static const struct frr_yang_module_info *const modules[] = {
	&frr_filter_info,
	&frr_route_map_info,
};

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* What a daemon can hold: the bits of the set that a step saw. */
enum { A4 = 1, A6 = 2, MAC = 4, PLIST = 8, MAP = 16 };
static struct policy_object *held[5];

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
	child = fork();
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
#define PREFIX(name)	   "/frr-filter:lib/prefix-list[type='ipv4'][name='" name "']"
#define ENTRY(seq)	   "/entry[sequence='" seq "']"
#define MAP_X		   "/frr-route-map:lib/route-map[name='MAP']"
#define MAP_NAMES                                                                                 \
	MAP_X ENTRY("10") "/match-condition[condition='frr-route-map:ipv4-address-list']"         \
			  "/rmap-match-condition/list-name"

static enum route_map_cmd_result_t access_match(void *rule, const struct prefix *prefix,
						void *object)
{
	return RMAP_MATCH;
}

static void *access_compile(const char *arg)
{
	return XSTRDUP(MTYPE_TMP, arg);
}

static void access_free(void *rule)
{
	XFREE(MTYPE_TMP, rule);
}

/* the rule of a map that names an access list */
static const struct route_map_rule_cmd access_match_cmd = {
	"ip address",
	access_match,
	access_compile,
	access_free,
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

	edit(NB_OP_MODIFY, PREFIX("P") ENTRY("5") "/action", "permit");
	edit(NB_OP_MODIFY, PREFIX("P") ENTRY("5") "/ipv4-prefix", "10.0.5.0/24");
	check("beside: a prefix list is one step and no hook", gives("s", PLIST));

	edit(NB_OP_MODIFY, PREFIX("P") ENTRY("5") "/action", "deny");
	edit(NB_OP_MODIFY, ACCESS("ipv4", "A") ENTRY("5") "/action", "deny");
	edit(NB_OP_MODIFY, ACCESS("ipv6", "A") ENTRY("5") "/action", "permit");
	edit(NB_OP_MODIFY, ACCESS("ipv6", "A") ENTRY("5") "/ipv6-prefix", "2001:db8::/32");
	check("beside: the hooks are before the step, whose set has no access list",
	      gives("++s", PLIST));

	edit(NB_OP_MODIFY, ACCESS("mac", "A") ENTRY("5") "/action", "permit");
	edit(NB_OP_MODIFY, ACCESS("mac", "A") ENTRY("5") "/mac", "00:00:5e:00:53:01");
	check("beside: a list of MAC addresses is the step's", gives("s", MAC));

	/* no commit is open: a change is a commit of its own */
	reset();
	access_list_delete(access_list_lookup(AFI_IP6, "A"));
	check("beside: a change outside of a commit is told at once",
	      !strcmp(calls, "-") && !strcmp(last_name, "A") && !last_found);

	edit(NB_OP_MODIFY, MAP_X ENTRY("10") "/action", "permit");
	edit(NB_OP_MODIFY, MAP_NAMES, "A");
	check("beside: a map is one step and no hook", gives("s", MAP));

	edit(NB_OP_MODIFY, ACCESS("ipv4", "A") ENTRY("5") "/action", "permit");
	check("beside: a map that names the access list is in the step's set, the list is not",
	      gives("+s", MAP));

	edit(NB_OP_DESTROY, MAP_X, NULL);
	edit(NB_OP_DESTROY, ACCESS("ipv4", "A"), NULL);
	check("beside: an access list that goes is told by its name and is not found",
	      gives("-s", MAP) && !strcmp(last_name, "A") && !last_found);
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
	nb_init(master, modules, array_size(modules), false);
	route_map_init();
	route_map_install_match(&access_match_cmd);
	routemap_clauses_daemon_set(ROUTEMAP_DAEMON_OSPFD);
	access_list_init();
	prefix_list_init();

	held[0] = policy_object_hold_name(POLICY_ACCESS_LIST, AFI_IP, POLICY_SPACE_CONFIG, "A");
	held[1] = policy_object_hold_name(POLICY_ACCESS_LIST, AFI_IP6, POLICY_SPACE_CONFIG, "A");
	held[2] = policy_object_hold_name(POLICY_ACCESS_LIST, AFI_L2VPN, POLICY_SPACE_CONFIG, "A");
	held[3] = policy_object_hold_name(POLICY_PREFIX_LIST, AFI_IP, POLICY_SPACE_CONFIG, "P");
	held[4] = policy_object_hold_name(POLICY_ROUTE_MAP, 0, POLICY_SPACE_CONFIG, "MAP");

	either = !ends(step_behind_hooks);
	check("beside: a daemon sets the step behind the hooks", either);
	check("beside: a daemon sets the hooks behind the step", !ends(hooks_behind_step));
	if (either) {
		step_behind_hooks();
		beside_cases();
		one_hook_cases();
		step_alone_cases();
		policy_hold_step_set(NULL);
	}

	for (unsigned int i = 0; i < array_size(held); i++)
		policy_object_release(held[i]);
	printf("end.\n");

	route_map_finish();
	cmd_terminate();
	vty_terminate();
	nb_terminate();
	yang_terminate();
	event_master_free(master);
	return failed;
}
