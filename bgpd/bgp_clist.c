// SPDX-License-Identifier: GPL-2.0-or-later
/* BGP community-list and extcommunity-list.
 * Copyright (C) 1999 Kunihiro Ishiguro
 */

#include <zebra.h>

#include "command.h"
#include "darr.h"
#include "policy_hold.h"
#include "prefix.h"
#include "memory.h"
#include "queue.h"
#include "filter.h"
#include "routemap.h"
#include "stream.h"
#include "frrstr.h"
#include "frregex_real.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_community.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_lcommunity.h"
#include "bgpd/bgp_aspath.h"
#include "bgpd/bgp_regex.h"
#include "bgpd/bgp_clist.h"

/* The entries of a list that is being made. */
struct community_chain {
	struct community_entry *head;
	struct community_entry *tail;
};

/* Calculate new sequential number. */
static int64_t bgp_clist_new_seq_get(const struct community_chain *list)
{
	int64_t maxseq;
	int64_t newseq;
	struct community_entry *entry;

	maxseq = 0;

	for (entry = list->head; entry; entry = entry->next) {
		if (maxseq < entry->seq)
			maxseq = entry->seq;
	}

	newseq = ((maxseq / 5) * 5) + 5;

	return (newseq > UINT_MAX) ? UINT_MAX : newseq;
}

/* Return community-list entry which has same seq number. */
static struct community_entry *bgp_clist_seq_check(const struct community_chain *list, int64_t seq)
{
	struct community_entry *entry;

	for (entry = list->head; entry; entry = entry->next)
		if (entry->seq == seq)
			return entry;
	return NULL;
}

/* Allocate a new community list entry.  */
static struct community_entry *community_entry_new(void)
{
	return XCALLOC(MTYPE_COMMUNITY_LIST_ENTRY,
		       sizeof(struct community_entry));
}

/* Free community list entry.  */
static void community_entry_free(struct community_entry *entry)
{
	switch (entry->style) {
	case COMMUNITY_LIST_STANDARD:
		if (entry->u.com)
			community_free(&entry->u.com);
		break;
	case LARGE_COMMUNITY_LIST_STANDARD:
		if (entry->u.lcom)
			lcommunity_free(&entry->u.lcom);
		break;
	case EXTCOMMUNITY_LIST_STANDARD:
		/* In case of standard extcommunity-list, configuration string
		   is made by ecommunity_ecom2str().  */
		XFREE(MTYPE_ECOMMUNITY_STR, entry->config);
		if (entry->u.ecom)
			ecommunity_free(&entry->u.ecom);
		break;
	case COMMUNITY_LIST_EXPANDED:
	case EXTCOMMUNITY_LIST_EXPANDED:
	case LARGE_COMMUNITY_LIST_EXPANDED:
		XFREE(MTYPE_COMMUNITY_LIST_CONFIG, entry->config);
		if (entry->reg)
			bgp_regex_free(entry->reg);
		break;
	default:
		break;
	}
	XFREE(MTYPE_COMMUNITY_LIST_ENTRY, entry);
}

static const enum policy_kind community_list_kinds[] = {
	[COMMUNITY_LIST_MASTER] = POLICY_COMMUNITY_LIST,
	[EXTCOMMUNITY_LIST_MASTER] = POLICY_EXT_COMMUNITY_LIST,
	[LARGE_COMMUNITY_LIST_MASTER] = POLICY_LARGE_COMMUNITY_LIST,
};

static struct community_list *community_list_of(struct policy_object *obj)
{
	return obj ? container_of(obj, struct community_list, obj) : NULL;
}

static struct policy_object *community_list_object_new(const char *name)
{
	struct community_list *list = XCALLOC(MTYPE_COMMUNITY_LIST, sizeof(struct community_list));

	list->name = XSTRDUP(MTYPE_COMMUNITY_LIST_NAME, name);
	list->obj.name = list->name;
	return &list->obj;
}

static void community_list_object_free(struct policy_object *obj)
{
	struct community_list *list = community_list_of(obj);

	XFREE(MTYPE_COMMUNITY_LIST_NAME, list->name);
	XFREE(MTYPE_COMMUNITY_LIST, list);
}

static void community_list_entries_exchange(struct policy_object *obj, void *out, void *in)
{
	community_list_of(obj)->head = in;
}

static void community_list_entries_free(struct policy_object *obj, void *part)
{
	struct community_entry *entry, *next;

	for (entry = part; entry; entry = next) {
		next = entry->next;
		community_entry_free(entry);
	}
}

/* The part of a list is all its entries, by the first one. */
static const struct policy_object_ops community_list_object_ops = {
	.object_new = community_list_object_new,
	.object_free = community_list_object_free,
	.exchange = community_list_entries_exchange,
	.part_free = community_list_entries_free,
};

static void __attribute__((_CONSTRUCTOR(1000))) community_list_object_setup(void)
{
	for (unsigned int i = 0; i < array_size(community_list_kinds); i++)
		policy_object_ops_set(community_list_kinds[i], &community_list_object_ops);
}

struct community_list *community_list_lookup(int master, const char *name)
{
	if (!name)
		return NULL;
	return community_list_live(community_list_of(
		policy_object_find(community_list_kinds[master], 0, POLICY_SPACE_CONFIG, name)));
}

struct community_list *community_list_hold(int master, const char *name)
{
	return community_list_of(policy_object_hold_name(community_list_kinds[master], 0,
							 POLICY_SPACE_CONFIG, name));
}

void community_list_release(struct community_list *list)
{
	if (list)
		policy_object_release(&list->obj);
}

/* The list of master behind list in the order of the names, the first one for NULL. */
static struct community_list *community_list_next(int master, struct community_list *list)
{
	struct policy_object *obj = list ? &list->obj : NULL;

	do
		obj = policy_object_next(community_list_kinds[master], 0, POLICY_SPACE_CONFIG, obj);
	while (obj && !obj->present);
	return community_list_of(obj);
}

bool community_list_numbered(const struct community_list *list)
{
	return all_digit(list->name) && atol(list->name) <= COMMUNITY_LIST_NUMBER_MAX;
}

static int community_list_order(const void *a, const void *b)
{
	const struct community_list *one = *(const struct community_list *const *)a;
	const struct community_list *two = *(const struct community_list *const *)b;
	bool number = community_list_numbered(one);

	if (number != community_list_numbered(two))
		return number ? -1 : 1;
	if (number && atol(one->name) != atol(two->name))
		return numcmp(atol(one->name), atol(two->name));
	return strcmp(one->name, two->name);
}

struct community_list **community_lists(int master)
{
	struct community_list **lists = NULL, *list;

	for (list = community_list_next(master, NULL); list;
	     list = community_list_next(master, list))
		*darr_append(lists) = list;
	if (lists)
		qsort(lists, darr_len(lists), sizeof(*lists), community_list_order);
	return lists;
}

/* Nothing defines the list any more. The object stays for whoever holds it. */
static void community_list_delete(struct community_list *list)
{
	policy_object_hold(&list->obj);
	policy_object_edit(&list->obj, list->head, NULL);
	policy_object_undefine(&list->obj);
	policy_object_release(&list->obj);
}

/*
 * Replace community-list entry in the list. Note that entry is the new one
 * and replace is one one being replaced.
 */
static void community_list_entry_replace(struct community_chain *list,
					 struct community_entry *replace,
					 struct community_entry *entry)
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

	community_entry_free(replace);
}

/* Add community-list entry to the list.  */
static void community_list_entry_add(struct community_chain *list, struct community_entry *entry)
{
	struct community_entry *replace;
	struct community_entry *point;

	/* Automatic assignment of seq no. */
	if (entry->seq == COMMUNITY_SEQ_NUMBER_AUTO)
		entry->seq = bgp_clist_new_seq_get(list);

	if (list->tail && entry->seq > list->tail->seq)
		point = NULL;
	else {
		replace = bgp_clist_seq_check(list, entry->seq);
		if (replace) {
			community_list_entry_replace(list, replace, entry);
			return;
		}

		/* Check insert point. */
		for (point = list->head; point; point = point->next)
			if (point->seq >= entry->seq)
				break;
	}

	/* In case of this is the first element of the list. */
	entry->next = point;

	if (point) {
		if (point->prev)
			point->prev->next = entry;
		else
			list->head = entry;

		entry->prev = point->prev;
		point->prev = entry;
	} else {
		if (list->tail)
			list->tail->next = entry;
		else
			list->head = entry;

		entry->prev = list->tail;
		list->tail = entry;
	}
}

static char *community_str_get(struct community *com, int i)
{
	uint32_t comval;
	uint16_t as;
	uint16_t val;
	char *str;

	memcpy(&comval, com_nthval(com, i), sizeof(uint32_t));
	comval = ntohl(comval);

	switch (comval) {
	case COMMUNITY_GSHUT:
		str = XSTRDUP(MTYPE_COMMUNITY_STR, "graceful-shutdown");
		break;
	case COMMUNITY_ACCEPT_OWN:
		str = XSTRDUP(MTYPE_COMMUNITY_STR, "accept-own");
		break;
	case COMMUNITY_ROUTE_FILTER_TRANSLATED_v4:
		str = XSTRDUP(MTYPE_COMMUNITY_STR,
			      "route-filter-translated-v4");
		break;
	case COMMUNITY_ROUTE_FILTER_v4:
		str = XSTRDUP(MTYPE_COMMUNITY_STR, "route-filter-v4");
		break;
	case COMMUNITY_ROUTE_FILTER_TRANSLATED_v6:
		str = XSTRDUP(MTYPE_COMMUNITY_STR,
			      "route-filter-translated-v6");
		break;
	case COMMUNITY_ROUTE_FILTER_v6:
		str = XSTRDUP(MTYPE_COMMUNITY_STR, "route-filter-v6");
		break;
	case COMMUNITY_LLGR_STALE:
		str = XSTRDUP(MTYPE_COMMUNITY_STR, "llgr-stale");
		break;
	case COMMUNITY_NO_LLGR:
		str = XSTRDUP(MTYPE_COMMUNITY_STR, "no-llgr");
		break;
	case COMMUNITY_ACCEPT_OWN_NEXTHOP:
		str = XSTRDUP(MTYPE_COMMUNITY_STR, "accept-own-nexthop");
		break;
	case COMMUNITY_BLACKHOLE:
		str = XSTRDUP(MTYPE_COMMUNITY_STR, "blackhole");
		break;
	case COMMUNITY_NO_EXPORT:
		str = XSTRDUP(MTYPE_COMMUNITY_STR, "no-export");
		break;
	case COMMUNITY_NO_ADVERTISE:
		str = XSTRDUP(MTYPE_COMMUNITY_STR, "no-advertise");
		break;
	case COMMUNITY_LOCAL_AS:
		str = XSTRDUP(MTYPE_COMMUNITY_STR, "local-AS");
		break;
	case COMMUNITY_NO_PEER:
		str = XSTRDUP(MTYPE_COMMUNITY_STR, "no-peer");
		break;
	default:
		str = XSTRDUP(MTYPE_COMMUNITY_STR, "65536:65535");
		as = CHECK_FLAG((comval >> 16), 0xFFFF);
		val = CHECK_FLAG(comval, 0xFFFF);
		snprintf(str, strlen(str), "%u:%d", as, val);
		break;
	}

	return str;
}

/* Internal function to perform regular expression match for
 * a single community. */
static bool community_regexp_include(struct frregex *reg, struct community *com, int i)
{
	char *str;
	int rv;

	/* When there is no communities attribute it is treated as empty string.
	 */
	if (com == NULL || com->size == 0)
		str = XSTRDUP(MTYPE_COMMUNITY_STR, "");
	else
		str = community_str_get(com, i);

	/* Regular expression match.  */
	rv = regexec(&reg->real, str, 0, NULL, 0);

	XFREE(MTYPE_COMMUNITY_STR, str);

	return rv == 0;
}

/* Internal function to perform regular expression match for community
   attribute.  */
static bool community_regexp_match(struct community *com, struct frregex *reg)
{
	const char *str;

	/* When there is no communities attribute it is treated as empty
	   string.  */
	if (com == NULL || com->size == 0)
		return false;

	str = community_str(com, false);

	/* Regular expression match.  */
	return regexec(&reg->real, str, 0, NULL, 0) == 0;
}

static char *ecommunity_str_get(struct ecommunity *ecom, int i)
{
	return ecommunity_ecom2str_one(ecom, ECOMMUNITY_FORMAT_DISPLAY, i);
}

static char *lcommunity_str_get(struct lcommunity *lcom, int i)
{
	struct lcommunity_val lcomval;
	uint32_t globaladmin;
	uint32_t localdata1;
	uint32_t localdata2;
	char *str;
	const uint8_t *ptr;

	ptr = lcom->val + (i * LCOMMUNITY_SIZE);

	memcpy(&lcomval, ptr, LCOMMUNITY_SIZE);

	/* Allocate memory.  48 bytes taken off bgp_lcommunity.c */
	ptr = (uint8_t *)lcomval.val;
	ptr = ptr_get_be32(ptr, &globaladmin);
	ptr = ptr_get_be32(ptr, &localdata1);
	ptr = ptr_get_be32(ptr, &localdata2);
	(void)ptr; /* consume value */

	str = XMALLOC(MTYPE_LCOMMUNITY_STR, 48);
	snprintf(str, 48, "%u:%u:%u", globaladmin, localdata1, localdata2);

	return str;
}

/* Internal function to perform regular expression match for
 * a single community. */
static bool lcommunity_regexp_include(struct frregex *reg, struct lcommunity *lcom, int i)
{
	char *str;

	/* When there is no communities attribute it is treated as empty string.
	 */
	if (lcom == NULL || lcom->size == 0)
		str = XSTRDUP(MTYPE_LCOMMUNITY_STR, "");
	else
		str = lcommunity_str_get(lcom, i);

	/* Regular expression match.  */
	if (regexec(&reg->real, str, 0, NULL, 0) == 0) {
		XFREE(MTYPE_LCOMMUNITY_STR, str);
		return true;
	}

	XFREE(MTYPE_LCOMMUNITY_STR, str);
	/* No match.  */
	return false;
}

/* Internal function to perform regular expression match for a single ecommunity. */
static bool ecommunity_regexp_include(struct frregex *reg, struct ecommunity *ecom, int i)
{
	char *str;

	/* When there is no communities attribute it is treated as empty string.
	 */
	if (ecom == NULL || ecom->size == 0)
		str = XSTRDUP(MTYPE_ECOMMUNITY_STR, "");
	else
		str = ecommunity_str_get(ecom, i);

	/* Regular expression match.  */
	if (regexec(&reg->real, str, 0, NULL, 0) == 0) {
		XFREE(MTYPE_ECOMMUNITY_STR, str);
		return true;
	}

	XFREE(MTYPE_ECOMMUNITY_STR, str);
	/* No match.  */
	return false;
}

static bool lcommunity_regexp_match(struct lcommunity *com, struct frregex *reg)
{
	const char *str;

	/* When there is no communities attribute it is treated as empty
	   string.  */
	if (com == NULL || com->size == 0)
		return false;

	str = lcommunity_str(com, false);

	/* Regular expression match.  */
	return regexec(&reg->real, str, 0, NULL, 0) == 0;
}


static bool ecommunity_regexp_match(struct ecommunity *ecom, struct frregex *reg)
{
	const char *str;

	/* When there is no communities attribute it is treated as empty
	   string.  */
	if (ecom == NULL || ecom->size == 0)
		str = "";
	else
		str = ecommunity_str(ecom);

	/* Regular expression match.  */
	if (regexec(&reg->real, str, 0, NULL, 0) == 0)
		return true;

	/* No match.  */
	return false;
}

/* Like ecommunity_regexp_match(), but recomputes the display string on every
 * call instead of using the cached ecom->str.  Required when matching a reused
 * ecommunity whose ->val is repointed per iteration (e.g. the delete path),
 * where a stale cached ->str would match the wrong community.
 */
static bool ecommunity_regexp_match_uncached(struct ecommunity *ecom, struct frregex *reg)
{
	char *str;
	bool match;

	if (ecom == NULL || ecom->size == 0)
		return regexec(&reg->real, "", 0, NULL, 0) == 0;

	str = ecommunity_ecom2str(ecom, ECOMMUNITY_FORMAT_DISPLAY, 0);
	match = regexec(&reg->real, str, 0, NULL, 0) == 0;
	XFREE(MTYPE_ECOMMUNITY_STR, str);

	return match;
}

/* When given community attribute matches to the community-list return
   1 else return 0.  */
bool community_list_match(struct community *com, struct community_list *list)
{
	struct community_entry *entry;

	for (entry = list->head; entry; entry = entry->next) {
		if (entry->style == COMMUNITY_LIST_STANDARD) {
			if (community_match(com, entry->u.com))
				return entry->direct == COMMUNITY_PERMIT;
		} else if (entry->style == COMMUNITY_LIST_EXPANDED) {
			if (community_regexp_match(com, entry->reg))
				return entry->direct == COMMUNITY_PERMIT;
		}
	}
	return false;
}

bool lcommunity_list_match(struct lcommunity *lcom, struct community_list *list)
{
	struct community_entry *entry;

	for (entry = list->head; entry; entry = entry->next) {
		if (entry->style == LARGE_COMMUNITY_LIST_STANDARD) {
			if (lcommunity_match(lcom, entry->u.lcom))
				return entry->direct == COMMUNITY_PERMIT;
		} else if (entry->style == LARGE_COMMUNITY_LIST_EXPANDED) {
			if (lcommunity_regexp_match(lcom, entry->reg))
				return entry->direct == COMMUNITY_PERMIT;
		}
	}
	return false;
}

/* Perform exact matching. In case of expanded extended-community-list, do
 * same thing as ecommunity_list_match().
 */
bool ecommunity_list_exact_match(struct ecommunity *ecom, struct community_list *list)
{
	struct community_entry *entry;

	for (entry = list->head; entry; entry = entry->next) {
		if (entry->style == EXTCOMMUNITY_LIST_STANDARD) {
			if (ecommunity_cmp(ecom, entry->u.lcom))
				return entry->direct == COMMUNITY_PERMIT;
		} else if (entry->style == EXTCOMMUNITY_LIST_EXPANDED) {
			if (ecommunity_regexp_match(ecom, entry->reg))
				return entry->direct == COMMUNITY_PERMIT;
		}
	}
	return false;
}

/* Perform exact matching.  In case of expanded large-community-list, do
 * same thing as lcommunity_list_match().
 */
bool lcommunity_list_exact_match(struct lcommunity *lcom,
				 struct community_list *list)
{
	struct community_entry *entry;

	for (entry = list->head; entry; entry = entry->next) {
		if (entry->style == LARGE_COMMUNITY_LIST_STANDARD) {
			if (lcommunity_cmp(lcom, entry->u.lcom))
				return entry->direct == COMMUNITY_PERMIT;
		} else if (entry->style == LARGE_COMMUNITY_LIST_EXPANDED) {
			if (lcommunity_regexp_match(lcom, entry->reg))
				return entry->direct == COMMUNITY_PERMIT;
		}
	}
	return false;
}

bool ecommunity_list_match(struct ecommunity *ecom, struct community_list *list)
{
	struct community_entry *entry;

	for (entry = list->head; entry; entry = entry->next) {
		if (entry->style == EXTCOMMUNITY_LIST_STANDARD) {
			if (ecommunity_match(ecom, entry->u.ecom))
				return entry->direct == COMMUNITY_PERMIT;
		} else if (entry->style == EXTCOMMUNITY_LIST_EXPANDED) {
			if (ecommunity_regexp_match(ecom, entry->reg))
				return entry->direct == COMMUNITY_PERMIT;
		}
	}
	return false;
}

/* Perform exact matching.  In case of expanded community-list, do
   same thing as community_list_match().  */
bool community_list_exact_match(struct community *com,
				struct community_list *list)
{
	struct community_entry *entry;

	for (entry = list->head; entry; entry = entry->next) {
		if (entry->style == COMMUNITY_LIST_STANDARD) {
			if (community_cmp(com, entry->u.com))
				return entry->direct == COMMUNITY_PERMIT;
		} else if (entry->style == COMMUNITY_LIST_EXPANDED) {
			if (community_regexp_match(com, entry->reg))
				return entry->direct == COMMUNITY_PERMIT;
		}
	}
	return false;
}

bool community_list_any_match(struct community *com, struct community_list *list)
{
	struct community_entry *entry;
	uint32_t val;
	int i;

	for (i = 0; i < com->size; i++) {
		val = community_val_get(com, i);

		for (entry = list->head; entry; entry = entry->next) {
			if (entry->style == COMMUNITY_LIST_STANDARD &&
			    community_include(entry->u.com, val))
				return entry->direct == COMMUNITY_PERMIT;
			if ((entry->style == COMMUNITY_LIST_EXPANDED) &&
			    community_regexp_include(entry->reg, com, i))
				return entry->direct == COMMUNITY_PERMIT;
		}
	}
	return false;
}

/* Delete all permitted communities in the list from com.  */
struct community *community_list_match_delete(struct community *com,
					      struct community_list *list)
{
	struct community_entry *entry;
	uint32_t val;
	uint32_t com_index_to_delete[com->size];
	int delete_index = 0;
	int i;

	/* Loop over each community value and evaluate each against the
	 * community-list.  If we need to delete a community value add its index
	 * to com_index_to_delete.
	 */
	for (i = 0; i < com->size; i++) {
		val = community_val_get(com, i);

		for (entry = list->head; entry; entry = entry->next) {
			if ((entry->style == COMMUNITY_LIST_STANDARD) &&
			    community_include(entry->u.com, val)) {
				if (entry->direct == COMMUNITY_PERMIT) {
					com_index_to_delete[delete_index] = i;
					delete_index++;
				}
				break;
			} else if ((entry->style == COMMUNITY_LIST_EXPANDED) &&
				   community_regexp_include(entry->reg, com, i)) {
				if (entry->direct == COMMUNITY_PERMIT) {
					com_index_to_delete[delete_index] = i;
					delete_index++;
				}
				break;
			}
		}
	}

	/* Delete all of the communities we flagged for deletion */
	for (i = delete_index - 1; i >= 0; i--) {
		val = community_val_get(com, com_index_to_delete[i]);
		val = htonl(val);
		community_del_val(com, &val);
	}

	return com;
}

/*
 * Adds the communities defined in a community_list to an existing community structure.
 * @param com   The initial community structure of the route (can be NULL).
 * @param list  The configured community list (containing permit/deny rules).
 * @return      A pointer to the NEW allocated community structure.
 */
struct community *community_list_add(struct community *com, struct community_list *list)
{
	struct community_entry *entry;

	if (!list)
		return com;

	/*  Iterate over all entries in the community list */
	for (entry = list->head; entry; entry = entry->next) {
		/* Ignore "deny" clauses, we only want to add "permit" entries */
		if (entry->direct == COMMUNITY_DENY)
			continue;

		/* Ensure it's a standard list (no regex) and the community
		 * attribute exists within the entry.
		 */
		if (entry->style == COMMUNITY_LIST_STANDARD && entry->u.com) {
			if (com)
				com = community_merge(com, entry->u.com);
			else
				com = community_dup(entry->u.com);
		}
	}

	return com;
}

/* To avoid duplicated entry in the community-list, this function
   compares specified entry to existing entry.  */
static bool community_list_dup_check(const struct community_chain *list,
				     const struct community_entry *new)
{
	struct community_entry *entry;

	for (entry = list->head; entry; entry = entry->next) {
		if (entry->style != new->style)
			continue;

		if (entry->direct != new->direct)
			continue;

		switch (entry->style) {
		case COMMUNITY_LIST_STANDARD:
			if (community_cmp(entry->u.com, new->u.com))
				return true;
			break;
		case LARGE_COMMUNITY_LIST_STANDARD:
			if (lcommunity_cmp(entry->u.lcom, new->u.lcom))
				return true;
			break;
		case EXTCOMMUNITY_LIST_STANDARD:
			if (ecommunity_cmp(entry->u.ecom, new->u.ecom))
				return true;
			break;
		case COMMUNITY_LIST_EXPANDED:
		case EXTCOMMUNITY_LIST_EXPANDED:
		case LARGE_COMMUNITY_LIST_EXPANDED:
			if (new->config && (strcmp(entry->config, new->config) == 0))
				return true;
			break;
		default:
			break;
		}
	}
	return false;
}

/*
 * The route-maps that name the list are told what became of it, in a commit by
 * the hold at its end.
 */
static void community_list_changed(int master, const char *name)
{
	static const struct {
		route_map_event_t added, deleted;
	} events[] = {
		[COMMUNITY_LIST_MASTER] = { RMAP_EVENT_CLIST_ADDED, RMAP_EVENT_CLIST_DELETED },
		[EXTCOMMUNITY_LIST_MASTER] = { RMAP_EVENT_ECLIST_ADDED, RMAP_EVENT_ECLIST_DELETED },
		[LARGE_COMMUNITY_LIST_MASTER] = { RMAP_EVENT_LLIST_ADDED,
						  RMAP_EVENT_LLIST_DELETED },
	};

	if (!policy_hold_tell(community_list_kinds[master], 0, name))
		route_map_notify_dependencies(name, community_list_lookup(master, name)
							    ? events[master].added
							    : events[master].deleted);
}

const char *community_list_error_text(int ret)
{
	switch (ret) {
	case COMMUNITY_LIST_ERR_MALFORMED_VAL:
		return "% Malformed community-list value\n";
	}
	return NULL;
}

bool lcommunity_list_any_match(struct lcommunity *lcom,
			       struct community_list *list)
{
	struct community_entry *entry;
	uint8_t *ptr;
	int i;

	for (i = 0; i < lcom->size; i++) {
		ptr = lcom->val + (i * LCOMMUNITY_SIZE);

		for (entry = list->head; entry; entry = entry->next) {
			if ((entry->style == LARGE_COMMUNITY_LIST_STANDARD) &&
			    lcommunity_include(entry->u.lcom, ptr))
				return entry->direct == COMMUNITY_PERMIT;
			if ((entry->style == LARGE_COMMUNITY_LIST_EXPANDED) &&
			    lcommunity_regexp_include(entry->reg, lcom, i))
				return entry->direct == COMMUNITY_PERMIT;
		}
	}
	return false;
}

bool ecommunity_list_any_match(struct ecommunity *ecom, struct community_list *list)
{
	struct community_entry *entry;
	uint8_t *ptr;
	uint32_t i;

	for (i = 0; i < ecom->size; i++) {
		ptr = ecom->val + (i * ecom->unit_size);

		for (entry = list->head; entry; entry = entry->next) {
			if ((entry->style == EXTCOMMUNITY_LIST_STANDARD) &&
			    ecommunity_include_one(entry->u.ecom, ptr))
				return entry->direct == COMMUNITY_PERMIT;
			if ((entry->style == EXTCOMMUNITY_LIST_EXPANDED) &&
			    ecommunity_regexp_include(entry->reg, ecom, i))
				return entry->direct == COMMUNITY_PERMIT;
		}
	}
	return false;
}

/* Delete all permitted large communities in the list from com.  */
struct lcommunity *lcommunity_list_match_delete(struct lcommunity *lcom,
						struct community_list *list)
{
	struct community_entry *entry;
	uint32_t com_index_to_delete[lcom->size];
	uint8_t *ptr;
	int delete_index = 0;
	int i;

	/* Loop over each lcommunity value and evaluate each against the
	 * community-list.  If we need to delete a community value add its index
	 * to com_index_to_delete.
	 */
	for (i = 0; i < lcom->size; i++) {
		ptr = lcom->val + (i * LCOMMUNITY_SIZE);
		for (entry = list->head; entry; entry = entry->next) {
			if ((entry->style == LARGE_COMMUNITY_LIST_STANDARD) &&
			    lcommunity_include(entry->u.lcom, ptr)) {
				if (entry->direct == COMMUNITY_PERMIT) {
					com_index_to_delete[delete_index] = i;
					delete_index++;
				}
				break;
			}

			else if ((entry->style ==
				  LARGE_COMMUNITY_LIST_EXPANDED) &&
				 lcommunity_regexp_include(entry->reg, lcom,
							   i)) {
				if (entry->direct == COMMUNITY_PERMIT) {
					com_index_to_delete[delete_index] = i;
					delete_index++;
				}
				break;
			}
		}
	}

	/* Delete all of the communities we flagged for deletion */
	for (i = delete_index - 1; i >= 0; i--) {
		ptr = lcom->val + (com_index_to_delete[i] * LCOMMUNITY_SIZE);
		lcommunity_del_val(lcom, ptr);
	}

	return lcom;
}

/* Delete all permitted extended communities in the list from ecom.*/
struct ecommunity *ecommunity_list_match_delete(struct ecommunity *ecom,
						struct community_list *list)
{
	struct community_entry *entry;
	uint32_t com_index_to_delete[ecom->size];
	uint8_t *ptr;
	uint32_t delete_index = 0;
	uint32_t i;
	struct ecommunity local_ecom = { .size = 1, .unit_size = ECOMMUNITY_SIZE };
	struct ecommunity_val local_eval = {0};

	local_ecom.unit_size = ecom->unit_size;
	local_ecom.disable_ieee_floating = ecom->disable_ieee_floating;
	for (i = 0; i < ecom->size; i++) {
		local_ecom.val = ecom->val + (i * ECOMMUNITY_SIZE);
		for (entry = list->head; entry; entry = entry->next) {
			if (((entry->style == EXTCOMMUNITY_LIST_STANDARD) &&
			     ecommunity_include(entry->u.ecom, &local_ecom)) ||
			    ((entry->style == EXTCOMMUNITY_LIST_EXPANDED) &&
			     ecommunity_regexp_match_uncached(&local_ecom, entry->reg))) {
				if (entry->direct == COMMUNITY_PERMIT) {
					com_index_to_delete[delete_index] = i;
					delete_index++;
				}
				break;
			}
		}
		ecommunity_strfree(&local_ecom.str);
	}

	/* Delete all of the extended communities we flagged for deletion */
	for (i = delete_index; i > 0; i--) {
		ptr = ecom->val + (com_index_to_delete[i-1] * ECOMMUNITY_SIZE);
		memcpy(&local_eval.val, ptr, sizeof(local_eval.val));
		ecommunity_del_val(ecom, &local_eval);
	}

	return ecom;
}

/* Helper to check if every octet do not exceed UINT_MAX */
bool lcommunity_list_valid(const char *community, int style)
{
	int octets;
	char **splits, **communities;
	char *endptr;
	int num, num_communities;
	struct frregex *regres;
	int invalid = 0;

	frrstr_split(community, " ", &communities, &num_communities);

	for (int j = 0; j < num_communities; j++) {
		octets = 0;
		frrstr_split(communities[j], ":", &splits, &num);

		for (int i = 0; i < num; i++) {
			if (strlen(splits[i]) == 0)
				/* There is no digit to check */
				invalid++;

			if (style == LARGE_COMMUNITY_LIST_STANDARD) {
				if (!isdigit((unsigned char)*splits[i]))
					/* strtoul() takes white space and a sign */
					invalid++;
				else if (strtoul(splits[i], &endptr, 10)
					 > UINT_MAX)
					/* Larger than 4 octets */
					invalid++;
				else if (*endptr)
					/* Not all characters were digits */
					invalid++;
			} else {
				regres = bgp_regcomp(communities[j]);
				if (!regres)
					/* malformed regex */
					invalid++;
				else
					bgp_regex_free(regres);
			}

			octets++;
			XFREE(MTYPE_TMP, splits[i]);
		}
		XFREE(MTYPE_TMP, splits);

		if (octets != 3)
			invalid++;

		XFREE(MTYPE_TMP, communities[j]);
	}
	XFREE(MTYPE_TMP, communities);

	return (invalid > 0) ? false : true;
}

/* The standard style of the lists of master. */
static int community_list_standard_style(int master)
{
	switch (master) {
	case EXTCOMMUNITY_LIST_MASTER:
		return EXTCOMMUNITY_LIST_STANDARD;
	case LARGE_COMMUNITY_LIST_MASTER:
		return LARGE_COMMUNITY_LIST_STANDARD;
	}
	return COMMUNITY_LIST_STANDARD;
}

/* A built value of a standard entry of a list of master goes. */
static void community_list_value_free(int master, void *value)
{
	struct community *com = value;
	struct ecommunity *ecom = value;
	struct lcommunity *lcom = value;

	if (!value)
		return;
	switch (master) {
	case COMMUNITY_LIST_MASTER:
		community_free(&com);
		break;
	case EXTCOMMUNITY_LIST_MASTER:
		ecommunity_free(&ecom);
		break;
	case LARGE_COMMUNITY_LIST_MASTER:
		lcommunity_free(&lcom);
		break;
	}
}

/*
 * An entry of a built value (standard style, taken over) or of the text of an
 * expression (expanded style) goes into the entries of a list of master,
 * unless it repeats one of them.
 */
static int community_chain_value_set(struct community_chain *chain, int master, int64_t seq,
				     int direct, int style, void *value, const char *regex_str)
{
	int standard = community_list_standard_style(master);
	struct community_entry *entry;
	struct ecommunity *ecom;
	struct frregex *regex = NULL;

	if (style != standard) {
		community_list_value_free(master, value);
		value = NULL;
		regex = regex_str ? bgp_regcomp(regex_str) : NULL;
		if (!regex)
			return COMMUNITY_LIST_ERR_MALFORMED_VAL;
	} else if (!value) {
		return COMMUNITY_LIST_ERR_MALFORMED_VAL;
	}

	entry = community_entry_new();
	entry->direct = direct;
	entry->style = style;
	entry->seq = seq;
	entry->reg = regex;
	if (regex)
		entry->config = XSTRDUP(MTYPE_COMMUNITY_LIST_CONFIG, regex_str);
	switch (master) {
	case COMMUNITY_LIST_MASTER:
		entry->u.com = value;
		break;
	case LARGE_COMMUNITY_LIST_MASTER:
		entry->u.lcom = value;
		break;
	case EXTCOMMUNITY_LIST_MASTER:
		ecom = value;
		entry->u.ecom = ecom;
		if (ecom) {
			/* the display text and the text of the list, made from the value */
			ecom->str = ecommunity_ecom2str(ecom, ECOMMUNITY_FORMAT_DISPLAY, 0);
			entry->config = ecommunity_ecom2str(ecom, ECOMMUNITY_FORMAT_COMMUNITY_LIST,
							    0);
		}
		break;
	}
	if (community_list_dup_check(chain, entry))
		community_entry_free(entry);
	else
		community_list_entry_add(chain, entry);
	return 0;
}

void community_list_replace(int master, const char *name, int style,
			    struct community_list_value *values, size_t count)
{
	struct community_list *list = community_list_lookup(master, name);
	struct community_chain chain = {};
	size_t i;

	for (i = 0; i < count; i++) {
		values[i].ret = community_chain_value_set(&chain, master, values[i].seq,
							  values[i].direct, style, values[i].value,
							  values[i].regex);
		values[i].value = NULL;
	}

	if (chain.head) {
		list = community_list_of(policy_object_define(community_list_kinds[master], 0,
							      POLICY_SPACE_CONFIG, name));
		policy_object_edit(&list->obj, list->head, chain.head);
	} else if (list) {
		community_list_delete(list);
	} else {
		return;
	}
	community_list_changed(master, name);
}

void community_list_terminate(void)
{
	struct community_list *list;

	for (unsigned int master = 0; master < array_size(community_list_kinds); master++)
		while ((list = community_list_next(master, NULL)))
			community_list_delete(list);
}

/* The names of the lists of master. */
static void community_list_names(vector comps, int master)
{
	struct community_list *list;

	for (list = community_list_next(master, NULL); list;
	     list = community_list_next(master, list))
		vector_set(comps, XSTRDUP(MTYPE_COMPLETION, list->name));
}

static void bgp_community_list_cmd_completion(vector comps, struct cmd_token *token)
{
	community_list_names(comps, COMMUNITY_LIST_MASTER);
}

static void bgp_lcommunity_list_cmd_completion(vector comps, struct cmd_token *token)
{
	community_list_names(comps, LARGE_COMMUNITY_LIST_MASTER);
}

static void bgp_extcommunity_list_cmd_completion(vector comps, struct cmd_token *token)
{
	community_list_names(comps, EXTCOMMUNITY_LIST_MASTER);
}

static const struct cmd_variable_handler community_list_handlers[] = {
	{.tokenname = "COMMUNITY_LIST_NAME",
	 .completions = bgp_community_list_cmd_completion},
	{.completions = NULL}};

static const struct cmd_variable_handler lcommunity_list_handlers[] = {
	{.tokenname = "LCOMMUNITY_LIST_NAME",
	 .completions = bgp_lcommunity_list_cmd_completion},
	{.completions = NULL}};

static const struct cmd_variable_handler extcommunity_list_handlers[] = {
	{.tokenname = "EXTCOMMUNITY_LIST_NAME",
	 .completions = bgp_extcommunity_list_cmd_completion},
	{.completions = NULL}};

void bgp_community_list_command_completion_setup(void)
{
	cmd_variable_handler_register(community_list_handlers);
	cmd_variable_handler_register(lcommunity_list_handlers);
	cmd_variable_handler_register(extcommunity_list_handlers);
}
