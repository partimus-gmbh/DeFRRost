// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * An entry of an access- or prefix-list that changes from any of its forms
 * into any other one, in one commit and in two: it decides as an entry that
 * was made in the new form.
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
#include "prefix.h"
#include "printfrr.h"
#include "vty.h"
#include "yang.h"

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* One form of an entry: up to four nodes below it. */
struct form {
	struct {
		const char *node;
		const char *value;
	} nodes[4];
	/*
	 * What the entry decides, one character for each probe of its type: P
	 * when it matches. The prefixes first, after the blank the pairs of a
	 * source and a destination.
	 */
	const char *decides;
};

static const char *const probes4[] = {
	"10.1.0.0/16", "10.1.2.0/24", "10.1.2.3/32", "10.2.0.0/16", "0.0.0.0/0", "192.0.2.1/32",
};
static const char *const probes6[] = {
	"2001:db8:1::/48", "2001:db8:1:2::/64", "2001:db8:1:2::3/128", "2001:db8:2::/48", "::/0",
	"fd00::1/128",
};
static const char *const probes_mac[] = { "02:00:00:00:00:01", "02:00:00:00:00:02" };

static const struct form access4[] = {
	{ { { "ipv4-prefix", "10.1.0.0/16" } }, "PPP... PPP..." },
	{ { { "ipv4-prefix", "10.1.0.0/16" }, { "ipv4-exact-match", "true" } }, "P..... P....." },
	{ { { "host", "10.1.2.3" } }, "..P... ..P..." },
	{ { { "network/address", "10.1.0.0" }, { "network/mask", "0.0.255.255" } },
	  "PPP... PPP..." },
	{ { { "source-any", NULL } }, "PPPPPP PPPPPP" },
	{ { { "host", "10.1.2.3" }, { "destination-host", "255.255.255.255" } }, "..P... ......" },
	{ { { "host", "10.1.2.3" },
	    { "destination-network/address", "10.1.0.0" },
	    { "destination-network/mask", "0.0.255.255" } },
	  "...... PPP..." },
	{ { { "host", "10.1.2.3" }, { "destination-any", NULL } }, "..P... PPPPPP" },
	{ { { "network/address", "10.1.0.0" },
	    { "network/mask", "0.0.255.255" },
	    { "destination-host", "255.255.0.0" } },
	  "P..... ......" },
	{ { { "network/address", "10.1.0.0" },
	    { "network/mask", "0.0.255.255" },
	    { "destination-any", NULL } },
	  "PPP... PPPPPP" },
	{ { { "source-any", NULL }, { "destination-host", "255.255.255.0" } }, ".P.... ......" },
	{ { { "source-any", NULL },
	    { "destination-network/address", "10.1.0.0" },
	    { "destination-network/mask", "0.0.255.255" } },
	  "...... PPP..." },
	{ { { "source-any", NULL }, { "destination-any", NULL } }, "PPPPPP PPPPPP" },
	/* a destination without a source names nothing */
	{ { { "destination-host", "10.1.2.3" } }, "...... ......" },
	{ { { "destination-any", NULL } }, "...... ......" },
	{ { { "any", NULL } }, "PPPPPP PPPPPP" },
};

static const struct form access6[] = {
	{ { { "ipv6-prefix", "2001:db8:1::/48" } }, "PPP... PPP..." },
	{ { { "ipv6-prefix", "2001:db8:1::/48" }, { "ipv6-exact-match", "true" } },
	  "P..... P....." },
	{ { { "ipv6-host", "2001:db8:1:2::3" } }, "..P... ..P..." },
	{ { { "ipv6-network/address", "2001:db8:1::" },
	    { "ipv6-network/mask", "::ffff:ffff:ffff:ffff:ffff" } },
	  "PPP... PPP..." },
	{ { { "ipv6-source-any", NULL } }, "PPPPPP PPPPPP" },
	{ { { "ipv6-host", "2001:db8:1:2::3" },
	    { "ipv6-destination-network/address", "2001:db8:1::" },
	    { "ipv6-destination-network/mask", "::ffff:ffff:ffff:ffff:ffff" } },
	  "...... PPP..." },
	{ { { "ipv6-host", "2001:db8:1:2::3" }, { "ipv6-destination-any", NULL } },
	  "..P... PPPPPP" },
	{ { { "ipv6-source-any", NULL }, { "ipv6-destination-host", "2001:db8:1:2::3" } },
	  "...... ..P..." },
	{ { { "ipv6-source-any", NULL }, { "ipv6-destination-any", NULL } }, "PPPPPP PPPPPP" },
	{ { { "ipv6-destination-host", "2001:db8:1:2::3" } }, "...... ......" },
	{ { { "ipv6-destination-any", NULL } }, "...... ......" },
	{ { { "any", NULL } }, "PPPPPP PPPPPP" },
};

static const struct form access_mac[] = {
	{ { { "mac", "02:00:00:00:00:01" } }, "P." },
	{ { { "any", NULL } }, "PP" },
};

static const struct form plist4[] = {
	{ { { "ipv4-prefix", "10.1.0.0/16" } }, "P....." },
	{ { { "ipv4-prefix", "10.1.0.0/16" }, { "ipv4-prefix-length-lesser-or-equal", "24" } },
	  "PP...." },
	{ { { "ipv4-prefix", "10.1.0.0/16" }, { "ipv4-prefix-length-greater-or-equal", "24" } },
	  ".PP..." },
	{ { { "ipv4-prefix", "10.1.0.0/16" },
	    { "ipv4-prefix-length-greater-or-equal", "20" },
	    { "ipv4-prefix-length-lesser-or-equal", "28" } },
	  ".P...." },
	{ { { "ipv4-prefix", "0.0.0.0/0" } }, "....P." },
	{ { { "any", NULL } }, "PPPPPP" },
};

static const struct form plist6[] = {
	{ { { "ipv6-prefix", "2001:db8:1::/48" } }, "P....." },
	{ { { "ipv6-prefix", "2001:db8:1::/48" }, { "ipv6-prefix-length-lesser-or-equal", "64" } },
	  "PP...." },
	{ { { "ipv6-prefix", "2001:db8:1::/48" }, { "ipv6-prefix-length-greater-or-equal", "64" } },
	  ".PP..." },
	{ { { "any", NULL } }, "PPPPPP" },
};

static const struct family {
	const char *list;
	const char *type;
	afi_t afi;
	const struct form *forms;
	size_t count;
	const char *const *probes;
	size_t probes_count;
} families[] = {
	{ "access-list", "ipv4", AFI_IP, access4, array_size(access4), probes4,
	  array_size(probes4) },
	{ "access-list", "ipv6", AFI_IP6, access6, array_size(access6), probes6,
	  array_size(probes6) },
	{ "access-list", "mac", AFI_L2VPN, access_mac, array_size(access_mac), probes_mac,
	  array_size(probes_mac) },
	{ "prefix-list", "ipv4", AFI_IP, plist4, array_size(plist4), probes4, array_size(probes4) },
	{ "prefix-list", "ipv6", AFI_IP6, plist6, array_size(plist6), probes6,
	  array_size(probes6) },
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

static void entry_path(char *buf, size_t size, const struct family *fam, const char *name)
{
	snprintfrr(buf, size, "/frr-filter:lib/%s[type=%pSX][name=%pSX]/entry[sequence='5']",
		   fam->list, fam->type, name);
}

/* Entry 5 of the list gets the form, in place of what it has. */
static void edit_form(struct nb_config *candidate, const struct family *fam, const char *name,
		      const struct form *form)
{
	char entry[XPATH_MAXLEN], xpath[XPATH_MAXLEN + 128];
	size_t i;

	entry_path(entry, sizeof(entry), fam, name);
	if (yang_dnode_exists(candidate->dnode, entry))
		edit(candidate, NB_OP_DESTROY, entry, NULL);
	snprintfrr(xpath, sizeof(xpath), "%s/action", entry);
	edit(candidate, NB_OP_MODIFY, xpath, "permit");
	for (i = 0; i < array_size(form->nodes) && form->nodes[i].node; i++) {
		snprintfrr(xpath, sizeof(xpath), "%s/%s", entry, form->nodes[i].node);
		edit(candidate, form->nodes[i].value ? NB_OP_MODIFY : NB_OP_CREATE_EXCL, xpath,
		     form->nodes[i].value);
	}
}

static void decided(const struct family *fam, const char *name, char *buf)
{
	bool access = !strcmp(fam->list, "access-list");
	struct prefix p, src;
	size_t i;

	for (i = 0; i < fam->probes_count; i++) {
		str2prefix(fam->probes[i], &p);
		if (access)
			*buf++ = access_list_apply(access_list_lookup(fam->afi, name), &p) ==
						 FILTER_PERMIT
					 ? 'P'
					 : '.';
		else
			*buf++ = prefix_list_apply(prefix_list_lookup(fam->afi, name), &p) ==
						 PREFIX_PERMIT
					 ? 'P'
					 : '.';
	}
	if (access && fam->afi != AFI_L2VPN) {
		*buf++ = ' ';
		str2prefix(fam->afi == AFI_IP ? "10.1.2.3/32" : "2001:db8:1:2::3/128", &src);
		for (i = 0; i < fam->probes_count; i++) {
			str2prefix(fam->probes[i], &p);
			*buf++ = access_list_apply_sadr(access_list_lookup(fam->afi, name), &src,
							&p, NULL) == FILTER_PERMIT
					 ? 'P'
					 : '.';
		}
	}
	*buf = '\0';
}

/* the hooks of a daemon: how often they ran, and what the list decided then */
static const struct family *watched;
static unsigned int notices;
static char at_notice[64];

static void notice(void)
{
	notices++;
	if (watched)
		decided(watched, "C", at_notice);
}

static void access_notice(struct access_list *access)
{
	notice();
}

static void plist_notice(struct prefix_list *plist)
{
	notice();
}

/* The nodes of the form are in the running configuration, those only the other one has are not. */
static bool as_typed(const struct family *fam, const struct form *form, const struct form *other)
{
	char entry[XPATH_MAXLEN], xpath[XPATH_MAXLEN + 128];
	size_t i, j;

	entry_path(entry, sizeof(entry), fam, "C");
	for (i = 0; i < array_size(form->nodes) && form->nodes[i].node; i++) {
		snprintfrr(xpath, sizeof(xpath), "%s/%s", entry, form->nodes[i].node);
		if (!yang_dnode_exists(running_config->dnode, xpath))
			return false;
		if (form->nodes[i].value &&
		    strcmp(yang_dnode_get_string(running_config->dnode, "%s", xpath),
			   form->nodes[i].value))
			return false;
	}
	for (i = 0; i < array_size(other->nodes) && other->nodes[i].node; i++) {
		for (j = 0; j < array_size(form->nodes) && form->nodes[j].node; j++)
			if (!strcmp(form->nodes[j].node, other->nodes[i].node))
				break;
		if (j < array_size(form->nodes) && form->nodes[j].node)
			continue;
		snprintfrr(xpath, sizeof(xpath), "%s/%s", entry, other->nodes[i].node);
		/* the exact match has a default beside each prefix */
		if (yang_dnode_exists(running_config->dnode, xpath) &&
		    !strstr(other->nodes[i].node, "exact-match"))
			return false;
	}
	return true;
}

static void list_drop(const struct family *fam)
{
	struct nb_config *candidate = nb_config_dup(running_config);
	char list[XPATH_MAXLEN];

	snprintfrr(list, sizeof(list), "/frr-filter:lib/%s[type=%pSX][name='C']", fam->list,
		   fam->type);
	edit(candidate, NB_OP_DESTROY, list, NULL);
	commit(candidate);
}

/* What was wrong of a family, one line of output each. */
struct result {
	bool made;
	bool one;
	bool two;
	bool notice;
	bool typed;
};

static void pair(const struct family *fam, size_t from, size_t to, struct result *result)
{
	const char *want = fam->forms[to].decides;
	struct nb_config *candidate;
	char entry[XPATH_MAXLEN], buf[64];

	/* in one commit */
	candidate = nb_config_dup(running_config);
	edit_form(candidate, fam, "C", &fam->forms[from]);
	commit(candidate);
	candidate = nb_config_dup(running_config);
	edit_form(candidate, fam, "C", &fam->forms[to]);
	notices = 0;
	at_notice[0] = '\0';
	watched = fam;
	commit(candidate);
	watched = NULL;
	decided(fam, "C", buf);
	if (strcmp(buf, want)) {
		printf("   %s %s form %zu after %zu: %s, not %s\n", fam->type, fam->list, to, from,
		       buf, want);
		result->one = false;
	}
	if (notices != 1 || strcmp(at_notice, buf)) {
		printf("   %s %s form %zu after %zu: %u notices, %s at the last, then %s\n",
		       fam->type, fam->list, to, from, notices, at_notice, buf);
		result->notice = false;
	}
	if (!as_typed(fam, &fam->forms[to], &fam->forms[from]))
		result->typed = false;
	list_drop(fam);

	/* in two: the entry goes, then it is made again */
	candidate = nb_config_dup(running_config);
	edit_form(candidate, fam, "C", &fam->forms[from]);
	commit(candidate);
	candidate = nb_config_dup(running_config);
	entry_path(entry, sizeof(entry), fam, "C");
	edit(candidate, NB_OP_DESTROY, entry, NULL);
	commit(candidate);
	candidate = nb_config_dup(running_config);
	edit_form(candidate, fam, "C", &fam->forms[to]);
	commit(candidate);
	decided(fam, "C", buf);
	if (strcmp(buf, want))
		result->two = false;
	list_drop(fam);
}

static void family_line(const struct family *fam, const char *what, bool ok)
{
	char name[128];

	snprintfrr(name, sizeof(name), "%s %s: %s", fam->type, fam->list, what);
	check(name, ok);
}

static void family_cases(const struct family *fam)
{
	struct result result = { true, true, true, true, true };
	struct nb_config *candidate;
	size_t from, to;
	char buf[64];

	for (to = 0; to < fam->count; to++) {
		candidate = nb_config_dup(running_config);
		edit_form(candidate, fam, "C", &fam->forms[to]);
		commit(candidate);
		decided(fam, "C", buf);
		if (strcmp(buf, fam->forms[to].decides)) {
			printf("   %s %s form %zu: %s, not %s\n", fam->type, fam->list, to, buf,
			       fam->forms[to].decides);
			result.made = false;
		}
		list_drop(fam);
		for (from = 0; from < fam->count; from++)
			if (from != to)
				pair(fam, from, to, &result);
	}
	family_line(fam, "each form of an entry decides as it says", result.made);
	family_line(fam, "each form after every other one in one commit", result.one);
	family_line(fam, "each form after every other one in two commits", result.two);
	family_line(fam, "a change is one notice, behind the whole entry", result.notice);
	family_line(fam, "the running configuration has the entry as it was typed", result.typed);
}

int main(int argc, char **argv)
{
	static const struct frr_yang_module_info *const modules[] = { &frr_filter_info };
	struct event_loop *master;
	size_t i;

	master = event_master_create(NULL);
	cmd_init(1);
	cmd_hostname_set("test");
	vty_init(master, false);
	lib_cmd_init();
	debug_init();
	nb_init(master, modules, array_size(modules), false);
	access_list_init();
	prefix_list_init();
	access_list_add_hook(access_notice);
	access_list_delete_hook(access_notice);
	prefix_list_add_hook(plist_notice);
	prefix_list_delete_hook(plist_notice);

	for (i = 0; i < array_size(families); i++)
		family_cases(&families[i]);
	printf("end.\n");

	cmd_terminate();
	vty_terminate();
	nb_terminate();
	yang_terminate();
	event_master_free(master);
	return failed;
}
