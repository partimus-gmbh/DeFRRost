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
#include "policy_hold.h"
#include "policy_hold_engines.h"
#include "policy_release.h"
#include "routemap.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_aspath.h"
#include "bgpd/bgp_regex.h"
#include "bgpd/bgp_vty.h"

/* Told when a list was made or changed, and when it went. */
static void (*as_list_added)(char *name);
static void (*as_list_deleted)(const char *name);

/* The entries of a list that is being made. */
struct as_filter_chain {
	struct as_filter *head;
	struct as_filter *tail;
};

/* Calculate new sequential number. */
static int64_t bgp_alist_new_seq_get(const struct as_filter_chain *list)
{
	int64_t maxseq;
	int64_t newseq;
	struct as_filter *entry;

	maxseq = 0;

	for (entry = list->head; entry; entry = entry->next) {
		if (maxseq < entry->seq)
			maxseq = entry->seq;
	}

	newseq = ((maxseq / 5) * 5) + 5;

	return (newseq > UINT_MAX) ? UINT_MAX : newseq;
}

/* Return as-list entry which has same seq number. */
static struct as_filter *bgp_aslist_seq_check(const struct as_filter_chain *list, int64_t seq)
{
	struct as_filter *entry;

	for (entry = list->head; entry; entry = entry->next)
		if (entry->seq == seq)
			return entry;

	return NULL;
}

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

static void as_filter_entry_replace(struct as_filter_chain *list, struct as_filter *replace,
				    struct as_filter *entry)
{
	if (replace->next) {
		entry->next = replace->next;
		replace->next->prev = entry;
	} else {
		entry->next = NULL;
		list->tail = entry;
	}

	if (replace->prev) {
		entry->prev = replace->prev;
		replace->prev->next = entry;
	} else {
		entry->prev = NULL;
		list->head = entry;
	}

	as_filter_free(replace);
}

/* The filter goes into the entries at its sequence, in the place of one that has it. */
static void as_list_filter_add(struct as_filter_chain *aslist, struct as_filter *asfilter)
{
	struct as_filter *point;
	struct as_filter *replace;

	if (aslist->tail && asfilter->seq > aslist->tail->seq)
		point = NULL;
	else {
		replace = bgp_aslist_seq_check(aslist, asfilter->seq);
		if (replace) {
			as_filter_entry_replace(aslist, replace, asfilter);
			return;
		}

		/* Check insert point. */
		for (point = aslist->head; point; point = point->next)
			if (point->seq >= asfilter->seq)
				break;
	}

	asfilter->next = point;

	if (point) {
		if (point->prev)
			point->prev->next = asfilter;
		else
			aslist->head = asfilter;

		asfilter->prev = point->prev;
		point->prev = asfilter;
	} else {
		if (aslist->tail)
			aslist->tail->next = asfilter;
		else
			aslist->head = asfilter;

		asfilter->prev = aslist->tail;
		aslist->tail = asfilter;
	}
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

struct as_list *as_list_lookup(const char *name)
{
	if (!name)
		return NULL;
	return as_list_live(
		as_list_of(policy_object_find(POLICY_AS_PATH_LIST, 0, POLICY_SPACE_CONFIG, name)));
}

struct as_list *as_list_hold(const char *name)
{
	return as_list_of(
		policy_object_hold_name(POLICY_AS_PATH_LIST, 0, POLICY_SPACE_CONFIG, name));
}

void as_list_release(struct as_list *aslist)
{
	if (aslist)
		policy_object_release(&aslist->obj);
}

void as_list_bind(struct as_list **held, const char *name)
{
	struct as_list *old = *held;

	/* name can be the one in old */
	*held = name && *name ? as_list_hold(name) : NULL;
	as_list_release(old);
}

/* The list behind aslist in the order of the names of the space, the first one for NULL. */
static struct as_list *as_list_next_in(unsigned int space, struct as_list *aslist)
{
	struct policy_object *obj = aslist ? &aslist->obj : NULL;

	do
		obj = policy_object_next(POLICY_AS_PATH_LIST, 0, space, obj);
	while (obj && !obj->present);
	return as_list_of(obj);
}

static struct as_list *as_list_next(struct as_list *aslist)
{
	return as_list_next_in(POLICY_SPACE_CONFIG, aslist);
}

static void __attribute__((_CONSTRUCTOR(1000))) as_list_object_setup(void)
{
	policy_object_ops_set(POLICY_AS_PATH_LIST, &as_list_object_ops);
}

/* The release step has the list and the route-maps that name it. */
static void as_list_changed(const char *name)
{
	if (policy_hold_tell(POLICY_AS_PATH_LIST, 0, name))
		return;
	route_map_notify_dependencies(name, as_list_lookup(name) ? RMAP_EVENT_ASLIST_ADDED
								 : RMAP_EVENT_ASLIST_DELETED);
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

static bool as_list_dup_check(const struct as_filter_chain *aslist, const struct as_filter *new)
{
	struct as_filter *asfilter;

	for (asfilter = aslist->head; asfilter; asfilter = asfilter->next) {
		if (asfilter->type == new->type
		    && strcmp(asfilter->reg_str, new->reg_str) == 0)
			return true;
	}
	return false;
}

enum bgp_cfg_result bgp_as_path_regex_check(const char *regstr, struct bgp_cfg_out *out)
{
	const char *refusal = bgp_as_path_regex_refusal(regstr);

	if (refusal) {
		bgp_cfg_out_add(out, "%s %s\n", refusal, regstr);
		return BGP_CFG_REFUSED;
	}
	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_as_path_list_replace(const char *name,
					     const struct bgp_as_path_entry *entries, size_t count,
					     struct bgp_cfg_out *out)
{
	struct as_filter_chain entered = {};
	struct as_filter *asfilter;
	struct as_list *aslist;
	int64_t seq;
	size_t i;

	for (i = 0; i < count; i++)
		if (bgp_as_path_regex_check(entries[i].regstr, out) != BGP_CFG_OK)
			return BGP_CFG_REFUSED;

	if (!count) {
		if (as_list_lookup(name))
			return bgp_as_path_list_unset(name, out);
		return BGP_CFG_OK;
	}

	for (i = 0; i < count; i++) {
		asfilter = as_filter_make(bgp_regcomp(entries[i].regstr), entries[i].regstr,
					  entries[i].type);
		seq = entries[i].seq;
		if (seq == ASPATH_SEQ_NUMBER_AUTO)
			seq = bgp_alist_new_seq_get(&entered);
		asfilter->seq = seq;
		if (as_list_dup_check(&entered, asfilter))
			as_filter_free(asfilter);
		else
			as_list_filter_add(&entered, asfilter);
	}
	aslist = as_list_of(
		policy_object_define(POLICY_AS_PATH_LIST, 0, POLICY_SPACE_CONFIG, name));
	policy_object_edit(&aslist->obj, aslist->head, entered.head);
	as_list_changed(name);

	return BGP_CFG_OK;
}

enum bgp_cfg_result bgp_as_path_list_unset(const char *name, struct bgp_cfg_out *out)
{
	struct as_list *aslist;

	aslist = as_list_lookup(name);
	if (aslist == NULL) {
		bgp_cfg_out_add(out, "bgp as-path access-list %s doesn't exist\n", name);
		return BGP_CFG_REFUSED;
	}

	as_list_delete(aslist);
	as_list_changed(name);

	return BGP_CFG_OK;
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

	for (aslist = as_list_next_in(POLICY_SPACE_POLICY, NULL); aslist;
	     aslist = as_list_next_in(POLICY_SPACE_POLICY, aslist))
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

int bgp_as_path_lists_text(struct vty *vty)
{
	struct as_list *aslist;
	struct as_filter *asfilter;
	int write = 0;

	for (aslist = as_list_next(NULL); aslist; aslist = as_list_next(aslist))
		for (asfilter = aslist->head; asfilter;
		     asfilter = asfilter->next) {
			vty_out(vty,
				"bgp as-path access-list %s seq %" PRId64
				" %s %s\n",
				aslist->name, asfilter->seq,
				filter_type_str(asfilter->type),
				asfilter->reg_str);
			write++;
		}
	return write;
}

struct as_list *bgp_policy_as_path_list_hold(const char *name)
{
	return as_list_of(
		policy_object_hold_name(POLICY_AS_PATH_LIST, 0, POLICY_SPACE_POLICY, name));
}

void bgp_policy_as_path_list_set(const char *name, const struct bgp_as_path_entry *entries,
				 size_t count)
{
	struct as_filter_chain entered = {};
	struct as_filter *asfilter;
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
		as_list_filter_add(&entered, asfilter);
	}
	obj = policy_object_define(POLICY_AS_PATH_LIST, 0, POLICY_SPACE_POLICY, name);
	policy_release_add(obj);
	policy_object_edit(obj, as_list_of(obj)->head, entered.head);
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

	for (aslist = as_list_next_in(POLICY_SPACE_POLICY, NULL); aslist;
	     aslist = as_list_next_in(POLICY_SPACE_POLICY, aslist))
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
	while ((aslist = as_list_next_in(POLICY_SPACE_POLICY, NULL)))
		as_list_delete(aslist);
}
