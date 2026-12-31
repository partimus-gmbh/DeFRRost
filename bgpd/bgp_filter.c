// SPDX-License-Identifier: GPL-2.0-or-later
/* AS path filter list.
 * Copyright (C) 1999 Kunihiro Ishiguro
 */

#include <zebra.h>

#include "command.h"
#include "log.h"
#include "memory.h"
#include "buffer.h"
#include "queue.h"
#include "filter.h"
#include "frregex_real.h"
#include "policy_release.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_aspath.h"
#include "bgpd/bgp_regex.h"
#include "bgpd/bgp_vty.h"

/* Allocate new AS filter. */
static struct as_filter *as_filter_new(void)
{
	return XCALLOC(MTYPE_AS_FILTER, sizeof(struct as_filter));
}

/* Free allocated AS filter. */
static void as_filter_free(struct as_filter *asfilter)
{
	if (asfilter->reg)
		bgp_regex_free(asfilter->reg);
	XFREE(MTYPE_AS_FILTER_STR, asfilter->reg_str);
	XFREE(MTYPE_AS_FILTER_STR, asfilter->name);
	XFREE(MTYPE_AS_FILTER, asfilter);
}

/* Make new AS filter. */
static struct as_filter *as_filter_make(struct frregex *reg, const char *reg_str,
					enum as_filter_type type)
{
	struct as_filter *asfilter;

	asfilter = as_filter_new();
	asfilter->reg = reg;
	asfilter->type = type;
	asfilter->reg_str = XSTRDUP(MTYPE_AS_FILTER_STR, reg_str);

	return asfilter;
}

static struct as_list *as_list_of(struct policy_object *obj)
{
	return obj ? container_of(obj, struct as_list, obj) : NULL;
}

static struct policy_object *as_list_object_new(const char *name)
{
	struct as_list *aslist = XCALLOC(MTYPE_AS_LIST, sizeof(struct as_list));

	aslist->name = XSTRDUP(MTYPE_AS_STR, name);
	aslist->obj.name = aslist->name;
	return &aslist->obj;
}

static void as_list_object_free(struct policy_object *obj)
{
	struct as_list *aslist = as_list_of(obj);

	XFREE(MTYPE_AS_STR, aslist->name);
	XFREE(MTYPE_AS_LIST, aslist);
}

static void as_list_entries_exchange(struct policy_object *obj, void *out, void *in)
{
	as_list_of(obj)->head = in;
}

static void as_list_entries_free(struct policy_object *obj, void *part)
{
	struct as_filter *filter, *next;

	for (filter = part; filter; filter = next) {
		next = filter->next;
		as_filter_free(filter);
	}
}

/* The part of a list is all its entries, by the first one. */
static const struct policy_object_ops as_list_object_ops = {
	.object_new = as_list_object_new,
	.object_free = as_list_object_free,
	.exchange = as_list_entries_exchange,
	.part_free = as_list_entries_free,
};

void as_list_release(struct as_list *aslist)
{
	if (aslist)
		policy_object_release(&aslist->obj);
}

/* The list behind aslist in the order of the names, the first one for NULL. */
static struct as_list *as_list_next(struct as_list *aslist)
{
	struct policy_object *obj = aslist ? &aslist->obj : NULL;

	do
		obj = policy_object_next(POLICY_AS_PATH_LIST, 0, POLICY_SPACE_POLICY, obj);
	while (obj && !obj->present);
	return as_list_of(obj);
}

static void __attribute__((_CONSTRUCTOR(1000))) as_list_object_setup(void)
{
	policy_object_ops_set(POLICY_AS_PATH_LIST, &as_list_object_ops);
}

static const char *filter_type_str(enum as_filter_type type)
{
	switch (type) {
	case AS_FILTER_PERMIT:
		return "permit";
	case AS_FILTER_DENY:
		return "deny";
	default:
		return "";
	}
}

/* Nothing defines the list any more. The object stays for whoever holds it. */
static void as_list_delete(struct as_list *aslist)
{
	policy_object_hold(&aslist->obj);
	policy_object_edit(&aslist->obj, aslist->head, NULL);
	policy_object_undefine(&aslist->obj);
	policy_object_release(&aslist->obj);
}

static bool as_filter_match(struct as_filter *asfilter, struct aspath *aspath)
{
	return bgp_regexec(asfilter->reg, aspath) != REG_NOMATCH;
}

/* Apply AS path filter to AS. */
enum as_filter_type as_list_apply(struct as_list *aslist, void *object)
{
	struct as_filter *asfilter;
	struct aspath *aspath;

	aspath = (struct aspath *)object;

	if (aslist == NULL)
		return AS_FILTER_DENY;

	for (asfilter = aslist->head; asfilter; asfilter = asfilter->next) {
		if (as_filter_match(asfilter, aspath))
			return asfilter->type;
	}
	return AS_FILTER_DENY;
}

static void as_list_show(struct vty *vty, struct as_list *aslist,
			 json_object *json)
{
	struct as_filter *asfilter;
	json_object *json_aslist = NULL;

	if (json) {
		json_aslist = json_object_new_array();
		json_object_object_add(json, aslist->name, json_aslist);
	} else
		vty_out(vty, "AS path access list %s\n", aslist->name);

	for (asfilter = aslist->head; asfilter; asfilter = asfilter->next) {
		if (json) {
			json_object *json_asfilter = json_object_new_object();

			json_object_int_add(json_asfilter, "sequenceNumber",
					    asfilter->seq);
			if (asfilter->name)
				json_object_string_add(json_asfilter, "name", asfilter->name);
			json_object_string_add(json_asfilter, "type",
					       filter_type_str(asfilter->type));
			json_object_string_add(json_asfilter, "regExp",
					       asfilter->reg_str);

			json_object_array_add(json_aslist, json_asfilter);
		} else
			vty_out(vty, "    %s, sequence %" PRId64 ", entry %s %s\n",
				filter_type_str(asfilter->type), asfilter->seq,
				asfilter->name ? asfilter->name : "", asfilter->reg_str);
	}
}

static void as_list_show_all(struct vty *vty, json_object *json)
{
	struct as_list *aslist;

	for (aslist = as_list_next(NULL); aslist; aslist = as_list_next(aslist))
		as_list_show(vty, aslist, json);
}

DEFUN (show_as_path_access_list,
       show_bgp_as_path_access_list_cmd,
       "show bgp as-path-access-list AS_PATH_FILTER_NAME [json]",
       SHOW_STR
       BGP_STR
       "List AS path access lists\n"
       "AS path access list name\n"
       JSON_STR)
{
	int idx_word = 3;
	struct as_list *aslist;
	bool uj = use_json(argc, argv);
	json_object *json = NULL;

	if (uj)
		json = json_object_new_object();

	aslist = as_list_live(
		as_list_of(policy_object_find(POLICY_AS_PATH_LIST, 0, POLICY_SPACE_POLICY,
					      argv[idx_word]->arg)));
	if (aslist)
		as_list_show(vty, aslist, json);

	if (uj)
		vty_json(vty, json);

	return CMD_SUCCESS;
}

ALIAS (show_as_path_access_list,
       show_ip_as_path_access_list_cmd,
       "show ip as-path-access-list AS_PATH_FILTER_NAME [json]",
       SHOW_STR
       IP_STR
       "List AS path access lists\n"
       "AS path access list name\n"
       JSON_STR)

DEFUN (show_as_path_access_list_all,
       show_bgp_as_path_access_list_all_cmd,
       "show bgp as-path-access-list [json]",
       SHOW_STR
       BGP_STR
       "List AS path access lists\n"
       JSON_STR)
{
	bool uj = use_json(argc, argv);
	json_object *json = NULL;

	if (uj)
		json = json_object_new_object();

	as_list_show_all(vty, json);

	if (uj)
		vty_json(vty, json);

	return CMD_SUCCESS;
}

ALIAS (show_as_path_access_list_all,
       show_ip_as_path_access_list_all_cmd,
       "show ip as-path-access-list [json]",
       SHOW_STR
       IP_STR
       "List AS path access lists\n"
       JSON_STR)

struct as_list *bgp_policy_as_path_list_hold(const char *name)
{
	return as_list_of(
		policy_object_hold_name(POLICY_AS_PATH_LIST, 0, POLICY_SPACE_POLICY, name));
}

void bgp_policy_as_path_list_set(const char *name, const struct bgp_as_path_entry *entries,
				 size_t count)
{
	struct as_filter *head = NULL, **end = &head, *asfilter;
	struct policy_object *obj;
	struct frregex *reg;

	for (size_t i = 0; i < count; i++) {
		reg = bgp_regcomp(entries[i].regstr);
		if (!reg) {
			zlog_err("policy: as-path-list %s: %s is no regular expression", name,
				 entries[i].regstr);
			continue;
		}
		asfilter = as_filter_make(reg, entries[i].regstr, entries[i].type);
		asfilter->seq = i + 1;
		if (entries[i].name)
			asfilter->name = XSTRDUP(MTYPE_AS_FILTER_STR, entries[i].name);
		*end = asfilter;
		end = &asfilter->next;
	}
	obj = policy_object_define(POLICY_AS_PATH_LIST, 0, POLICY_SPACE_POLICY, name);
	policy_release_add(obj);
	policy_object_edit(obj, as_list_of(obj)->head, head);
}

void bgp_policy_as_path_list_unset(const char *name)
{
	struct policy_object *obj = policy_object_find(POLICY_AS_PATH_LIST, 0, POLICY_SPACE_POLICY,
						       name);

	if (!obj || !obj->present)
		return;
	policy_release_add(obj);
	as_list_delete(as_list_of(obj));
}

static void bgp_aspath_filter_cmd_completion(vector comps,
					     struct cmd_token *token)
{
	struct as_list *aslist;

	for (aslist = as_list_next(NULL); aslist; aslist = as_list_next(aslist))
		vector_set(comps, XSTRDUP(MTYPE_COMPLETION, aslist->name));
}

static const struct cmd_variable_handler aspath_filter_handlers[] = {
	{.tokenname = "AS_PATH_FILTER_NAME",
	 .completions = bgp_aspath_filter_cmd_completion},
	{.completions = NULL}};

/* Register functions. */
void bgp_filter_init(void)
{
	install_element(VIEW_NODE, &show_bgp_as_path_access_list_cmd);
	install_element(VIEW_NODE, &show_ip_as_path_access_list_cmd);
	install_element(VIEW_NODE, &show_bgp_as_path_access_list_all_cmd);
	install_element(VIEW_NODE, &show_ip_as_path_access_list_all_cmd);

	cmd_variable_handler_register(aspath_filter_handlers);
}

void bgp_filter_reset(void)
{
	struct as_list *aslist;

	while ((aslist = as_list_next(NULL)))
		as_list_delete(aslist);
}
