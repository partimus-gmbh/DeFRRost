// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * For the programs of a daemon that reads its lines itself: commits of /policy
 * and lines that name a policy of it, and why one of them is refused.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _TESTS_OSPFD_POLICY_BIND_TEST_H
#define _TESTS_OSPFD_POLICY_BIND_TEST_H

#include "tests/lib/policy_render_test.h"

static int failed;
static struct vty *vty;
static struct nb_config *candidate;

static inline void check(const char *what, bool ok)
{
	printf("%s: %s\n", what, ok ? "OK" : "failed!");
	if (!ok)
		failed++;
}

/* more: another module that the program edits, NULL for none */
static inline void bind_begin(struct event_loop *loop, const struct policy_daemon *daemon,
			      policy_module_vote vote, const struct frr_yang_module_info *more)
{
	render_begin(loop, daemon, more);
	policy_module_start(daemon, vote);
}

static inline void bind_edit(enum nb_operation op, const char *xpath, const char *value)
{
	if (!candidate)
		candidate = nb_config_dup(running_config);
	if (nb_candidate_edit_config_change(candidate, op, xpath, value, false) != NB_CHANGE_OK) {
		printf("   not edited: %s\n", xpath);
		failed++;
	}
}

/* A leaf of an entry of a policy that accepts. */
static inline void policy_edit(const char *policy, const char *entry, const char *leaf,
			       const char *value)
{
	char xpath[XPATH_MAXLEN];

	snprintfrr(xpath, sizeof(xpath),
		   "/frr-policy:policy/policy-statement[name=%pSX]/entry[name=%pSX]/action/type",
		   policy, entry);
	bind_edit(NB_OP_MODIFY, xpath, "accept");
	snprintfrr(xpath, sizeof(xpath),
		   "/frr-policy:policy/policy-statement[name=%pSX]/entry[name=%pSX]/%s", policy,
		   entry, leaf);
	bind_edit(NB_OP_MODIFY, xpath, value);
}

static inline void policy_remove(const char *policy)
{
	char xpath[XPATH_MAXLEN];

	snprintfrr(xpath, sizeof(xpath), "/frr-policy:policy/policy-statement[name=%pSX]", policy);
	bind_edit(NB_OP_DESTROY, xpath, NULL);
}

/* A prefix list that has this prefix alone, with every longer one. NULL: an empty one. */
static inline void prefixes_edit(const char *list, const char *prefix)
{
	char xpath[XPATH_MAXLEN];

	snprintfrr(xpath, sizeof(xpath), "/frr-policy:policy/prefix-list[name=%pSX]", list);
	if (yang_dnode_exists(candidate ? candidate->dnode : running_config->dnode, xpath))
		bind_edit(NB_OP_DESTROY, xpath, NULL);
	if (prefix)
		snprintfrr(xpath, sizeof(xpath),
			   "/frr-policy:policy/prefix-list[name=%pSX]/prefix[ip-prefix=%pSX][type='orlonger']",
			   list, prefix);
	bind_edit(NB_OP_CREATE, xpath, NULL);
}

static inline void prefixes_remove(const char *list)
{
	char xpath[XPATH_MAXLEN];

	snprintfrr(xpath, sizeof(xpath), "/frr-policy:policy/prefix-list[name=%pSX]", list);
	bind_edit(NB_OP_DESTROY, xpath, NULL);
}

/* An entry of an access list, "ipv4" or "ipv6". */
static inline void access_edit(const char *family, const char *list, const char *prefix,
			       const char *action)
{
	char xpath[XPATH_MAXLEN];

	snprintfrr(xpath, sizeof(xpath),
		   "/frr-filter:lib/access-list[type=%pSX][name=%pSX]/entry[sequence='5']/action",
		   family, list);
	bind_edit(NB_OP_MODIFY, xpath, action);
	snprintfrr(xpath, sizeof(xpath),
		   "/frr-filter:lib/access-list[type=%pSX][name=%pSX]/entry[sequence='5']/%s-prefix",
		   family, list, family);
	bind_edit(NB_OP_MODIFY, xpath, prefix);
}

/* Commit what was edited, which is over with it. The reason of a refusal is in errmsg. */
static inline bool bind_commit(char *errmsg, size_t len)
{
	struct nb_context context = { .client = NB_CLIENT_NONE };
	int ret;

	errmsg[0] = '\0';
	ret = nb_candidate_commit(context, candidate, errmsg, len);
	nb_config_free(candidate);
	candidate = NULL;
	return ret == NB_OK;
}

static inline bool commits(void)
{
	char errmsg[BUFSIZ];

	if (bind_commit(errmsg, sizeof(errmsg)))
		return true;
	printf("   refused: %s\n", errmsg);
	return false;
}

static inline bool commit_refused(const char *reason)
{
	char errmsg[BUFSIZ];

	if (bind_commit(errmsg, sizeof(errmsg))) {
		printf("   taken\n");
		return false;
	}
	printf("   %s\n", errmsg);
	return strstr(errmsg, reason) != NULL;
}

static inline bool line_taken(const char *line)
{
	int ret = cmd_execute(vty, line, NULL, 0);

	if (ret != CMD_SUCCESS)
		printf("   \"%s\": %d\n", line, ret);
	return ret == CMD_SUCCESS;
}

static inline bool line_refused(const char *line, const char *reason)
{
	char *said;
	bool found;
	int ret;

	buffer_reset(vty->obuf);
	ret = cmd_execute(vty, line, NULL, 0);
	said = buffer_getstr(vty->obuf);
	printf("   \"%s\": %d, %s", line, ret, said);
	found = strstr(said, reason) != NULL;
	XFREE(MTYPE_TMP, said);
	buffer_reset(vty->obuf);
	return ret == CMD_WARNING_CONFIG_FAILED && found;
}

#endif /* _TESTS_OSPFD_POLICY_BIND_TEST_H */
