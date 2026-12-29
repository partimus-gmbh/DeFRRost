// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The access- and prefix-lists of a commit: whoever is called by the commit
 * finds them as it leaves them, and an entry it does not change stays.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "debug.h"
#include "filter.h"
#include "frrevent.h"
#include "lib_vty.h"
#include "northbound.h"
#include "plist.h"
#include "plist_int.h"
#include "prefix.h"
#include "printfrr.h"
#include "vty.h"
#include "yang.h"

static struct event_loop *master;
static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* A module beside the lists: what its callbacks see of the lists L. */
static bool probe_plist, probe_access;
/* The next callback that applies reports an error. */
static bool probe_fails;

static bool list_permits(afi_t afi, const char *name, const char *pfx)
{
	struct prefix p;

	str2prefix(pfx, &p);
	return prefix_list_apply(prefix_list_lookup(afi, name), &p) == PREFIX_PERMIT;
}

static bool access_permits(afi_t afi, const char *name, const char *pfx)
{
	struct prefix p;

	str2prefix(pfx, &p);
	return access_list_apply(access_list_lookup(afi, name), &p) == FILTER_PERMIT;
}

static void probe(void)
{
	probe_plist = list_permits(AFI_IP, "L", "10.2.0.0/16");
	probe_access = access_permits(AFI_IP, "L", "10.2.0.0/16");
}

static int probe_modify(struct nb_cb_modify_args *args)
{
	if (args->event != NB_EV_APPLY)
		return NB_OK;
	probe();
	if (probe_fails) {
		probe_fails = false;
		snprintfrr(args->errmsg, args->errmsg_len, "the probe fails");
		return NB_ERR;
	}
	return NB_OK;
}

static int probe_destroy(struct nb_cb_destroy_args *args)
{
	if (args->event == NB_EV_APPLY)
		probe();
	return NB_OK;
}

static int probe_create(struct nb_cb_create_args *args)
{
	return NB_OK;
}

static const struct frr_yang_module_info test_probe_info = {
	.name = "frr-affinity-map",
	.nodes = {
		{
			.xpath = "/frr-affinity-map:lib/affinity-maps/affinity-map",
			.cbs = {
				.create = probe_create,
				.destroy = probe_destroy,
			}
		},
		{
			.xpath = "/frr-affinity-map:lib/affinity-maps/affinity-map/value",
			.cbs = {
				.modify = probe_modify,
			}
		},
		{
			.xpath = NULL,
		},
	}
};

static const struct frr_yang_module_info *const modules[] = {
	&frr_filter_info,
	&test_probe_info,
};

static void edit(struct nb_config *candidate, enum nb_operation op, const char *xpath,
		 const char *value)
{
	if (nb_candidate_edit_config_change(candidate, op, xpath, value, false) != NB_CHANGE_OK) {
		printf("   failed: %s\n", xpath);
		failed = 1;
	}
}

static int commit(struct nb_config *candidate)
{
	struct nb_context context = { .client = NB_CLIENT_NONE };
	char errmsg[BUFSIZ] = "";
	int ret;

	ret = nb_candidate_commit(context, candidate, errmsg, sizeof(errmsg));
	if (ret != NB_OK)
		printf("   refused (%d): %s\n", ret, errmsg);
	nb_config_free(candidate);
	return ret;
}

#define PLIST4(name)   "/frr-filter:lib/prefix-list[type='ipv4'][name='" name "']"
#define ACCESS4(name)  "/frr-filter:lib/access-list[type='ipv4'][name='" name "']"
#define AFFINITY(name) "/frr-affinity-map:lib/affinity-maps/affinity-map[name='" name "']"

static void entry4(struct nb_config *candidate, const char *list, unsigned int seq,
		   const char *action, const char *prefix)
{
	char xpath[XPATH_MAXLEN];

	snprintfrr(xpath, sizeof(xpath), "%s/entry[sequence='%u']/action", list, seq);
	edit(candidate, NB_OP_MODIFY, xpath, action);
	snprintfrr(xpath, sizeof(xpath), "%s/entry[sequence='%u']/ipv4-prefix", list, seq);
	edit(candidate, NB_OP_MODIFY, xpath, prefix);
}

/* A callback of the commit that runs before the list's own changes. */
static void ahead_cases(void)
{
	struct nb_config *candidate;

	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_MODIFY, AFFINITY("a") "/value", "1");
	commit(candidate);

	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_DESTROY, AFFINITY("a"), NULL);
	edit(candidate, NB_OP_MODIFY, AFFINITY("b") "/value", "2");
	entry4(candidate, PLIST4("L"), 5, "permit", "10.2.0.0/16");
	entry4(candidate, ACCESS4("L"), 5, "permit", "10.2.0.0/16");
	probe_plist = probe_access = false;
	commit(candidate);
	check("ahead: a callback finds a prefix list the same commit makes", probe_plist);
	check("ahead: a callback finds an access list the same commit makes", probe_access);

	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_MODIFY, AFFINITY("b") "/value", "3");
	edit(candidate, NB_OP_MODIFY, PLIST4("L") "/entry[sequence='5']/action", "deny");
	edit(candidate, NB_OP_MODIFY, ACCESS4("L") "/entry[sequence='5']/action", "deny");
	entry4(candidate, PLIST4("L"), 3, "permit", "10.3.0.0/16");
	entry4(candidate, ACCESS4("L"), 3, "permit", "10.3.0.0/16");
	probe_plist = probe_access = true;
	commit(candidate);
	check("ahead: a callback finds a prefix list as the commit changes it", !probe_plist);
	check("ahead: a callback finds an access list as the commit changes it", !probe_access);
	check("ahead: the entry of the same commit stands before the one it had",
	      list_permits(AFI_IP, "L", "10.3.0.0/16") &&
		      access_permits(AFI_IP, "L", "10.3.0.0/16"));

	candidate = nb_config_dup(running_config);
	entry4(candidate, PLIST4("L"), 5, "permit", "10.2.0.0/16");
	entry4(candidate, ACCESS4("L"), 5, "permit", "10.2.0.0/16");
	commit(candidate);
	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_DESTROY, AFFINITY("b"), NULL);
	edit(candidate, NB_OP_DESTROY, PLIST4("L"), NULL);
	edit(candidate, NB_OP_DESTROY, ACCESS4("L"), NULL);
	probe_plist = probe_access = true;
	commit(candidate);
	check("ahead: a callback does not find a prefix list the same commit deletes",
	      !probe_plist);
	check("ahead: a callback does not find an access list the same commit deletes",
	      !probe_access);
}

static void entry_cases(void)
{
	struct nb_config *candidate;
	struct prefix_list_entry *kept, *changed;
	struct prefix_list *plist;
	struct access_list *access;
	struct filter *filter;
	unsigned int i;
	bool order = true;

	candidate = nb_config_dup(running_config);
	entry4(candidate, PLIST4("E"), 10, "permit", "10.1.0.0/16");
	entry4(candidate, PLIST4("E"), 20, "permit", "10.2.0.0/16");
	entry4(candidate, ACCESS4("E"), 10, "permit", "10.1.0.0/16");
	entry4(candidate, ACCESS4("E"), 20, "permit", "10.2.0.0/16");
	edit(candidate, NB_OP_MODIFY, PLIST4("E") "/remark", "one");
	edit(candidate, NB_OP_MODIFY, ACCESS4("E") "/remark", "one");
	commit(candidate);
	plist = prefix_list_lookup(AFI_IP, "E");
	access = access_list_lookup(AFI_IP, "E");
	check("entry: a list has its remark",
	      plist->obj.remark && !strcmp(plist->obj.remark, "one") && access->obj.remark &&
		      !strcmp(access->obj.remark, "one"));

	for (i = 0; i < 3; i++)
		list_permits(AFI_IP, "E", "10.2.0.0/16");
	list_permits(AFI_IP, "E", "10.1.0.0/16");
	kept = plist->head;
	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_MODIFY, PLIST4("E") "/entry[sequence='20']/action", "deny");
	commit(candidate);
	changed = plist->tail;
	check("entry: a changed entry keeps its counters",
	      changed->type == PREFIX_DENY && changed->hitcnt == 3);
	check("entry: the other entries are not touched", plist->head == kept && kept->hitcnt == 1);

	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_DESTROY, PLIST4("E") "/entry[sequence='10']", NULL);
	edit(candidate, NB_OP_DESTROY, ACCESS4("E") "/entry[sequence='10']", NULL);
	edit(candidate, NB_OP_DESTROY, PLIST4("E") "/remark", NULL);
	edit(candidate, NB_OP_DESTROY, ACCESS4("E") "/remark", NULL);
	for (i = 50; i >= 25; i -= 5) {
		entry4(candidate, PLIST4("E"), i, "permit", "10.3.0.0/16");
		entry4(candidate, ACCESS4("E"), i, i % 10 ? "permit" : "deny",
		       i > 40	? "10.3.0.0/16"
		       : i > 30 ? "10.4.0.0/16"
				: "10.5.0.0/16");
	}
	commit(candidate);
	check("entry: a remark goes", !plist->obj.remark && !access->obj.remark);
	i = 20;
	for (changed = plist->head; changed; changed = changed->next, i += 5)
		order &= changed->seq == i;
	order &= i == 55 && plist->count == 7;
	i = 20;
	for (filter = access->head; filter; filter = filter->next, i += 5)
		order &= filter->seq == i;
	order &= i == 55;
	check("entry: the entries stand in the order of their sequences", order);

	candidate = nb_config_dup(running_config);
	for (i = 20; i <= 50; i += 5) {
		char xpath[XPATH_MAXLEN];

		snprintfrr(xpath, sizeof(xpath), PLIST4("E") "/entry[sequence='%u']", i);
		edit(candidate, NB_OP_DESTROY, xpath, NULL);
	}
	commit(candidate);
	check("entry: a list without entries is there and permits",
	      prefix_list_lookup(AFI_IP, "E") == plist && plist->count == 0 &&
		      list_permits(AFI_IP, "E", "192.0.2.0/24"));
	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_DESTROY, PLIST4("E"), NULL);
	edit(candidate, NB_OP_DESTROY, ACCESS4("E"), NULL);
	commit(candidate);
	check("entry: a deleted list is gone",
	      !prefix_list_lookup(AFI_IP, "E") && !access_list_lookup(AFI_IP, "E"));
}

static void refused_cases(void)
{
	struct nb_config *candidate = nb_config_dup(running_config);

	edit(candidate, NB_OP_MODIFY, PLIST4("F") "/entry[sequence='5']/action", "permit");
	edit(candidate, NB_OP_MODIFY, PLIST4("F") "/entry[sequence='5']/ipv6-prefix",
	     "2001:db8::/32");
	check("refused: an IPv6 prefix in an IPv4 prefix list", commit(candidate) != NB_OK);
	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_MODIFY,
	     "/frr-filter:lib/prefix-list[type='ipv6'][name='F']/entry[sequence='5']/action",
	     "permit");
	edit(candidate, NB_OP_MODIFY,
	     "/frr-filter:lib/prefix-list[type='ipv6'][name='F']/entry[sequence='5']/ipv4-prefix",
	     "10.0.0.0/8");
	check("refused: an IPv4 prefix in an IPv6 prefix list", commit(candidate) != NB_OK);
	check("refused: neither list is there",
	      !prefix_list_lookup(AFI_IP, "F") && !prefix_list_lookup(AFI_IP6, "F"));
}

/*
 * An apply can not be refused: a callback that reports an error is logged,
 * the other callbacks run and the new tree is the running one. The lists are
 * those of that tree, and the transaction is over.
 */
static void fails_cases(void)
{
	struct nb_config *candidate = nb_config_dup(running_config);
	uint64_t version = running_config->version;

	edit(candidate, NB_OP_MODIFY, AFFINITY("f") "/value", "4");
	entry4(candidate, PLIST4("G"), 5, "permit", "10.2.0.0/16");
	entry4(candidate, ACCESS4("G"), 5, "permit", "10.2.0.0/16");
	probe_fails = true;
	commit(candidate);
	check("fails: the callback ran", !probe_fails);
	check("fails: the new tree is the running one",
	      running_config->version > version &&
		      yang_dnode_exists(running_config->dnode, AFFINITY("f")) &&
		      yang_dnode_exists(running_config->dnode, PLIST4("G")));
	check("fails: the lists are those of the running tree",
	      prefix_list_lookup(AFI_IP, "G") && access_list_lookup(AFI_IP, "G") &&
		      list_permits(AFI_IP, "G", "10.2.0.0/16") &&
		      access_permits(AFI_IP, "G", "10.2.0.0/16"));
	check("fails: no transaction is open", !nb_transaction_open());

	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_DESTROY, AFFINITY("f"), NULL);
	edit(candidate, NB_OP_DESTROY, PLIST4("G"), NULL);
	edit(candidate, NB_OP_DESTROY, ACCESS4("G"), NULL);
	check("fails: the next commit is taken", commit(candidate) == NB_OK);
	check("fails: the next commit has its effect",
	      !prefix_list_lookup(AFI_IP, "G") && !access_list_lookup(AFI_IP, "G"));
}

int main(int argc, char **argv)
{
	master = event_master_create(NULL);
	cmd_init(1);
	cmd_hostname_set("test");
	vty_init(master, false);
	lib_cmd_init();
	debug_init();
	nb_init(master, modules, array_size(modules), false);
	access_list_init();
	prefix_list_init();

	ahead_cases();
	entry_cases();
	refused_cases();
	fails_cases();
	printf("end.\n");

	cmd_terminate();
	vty_terminate();
	nb_terminate();
	yang_terminate();
	event_master_free(master);
	return failed;
}
