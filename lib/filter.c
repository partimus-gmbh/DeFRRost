// SPDX-License-Identifier: GPL-2.0-or-later
/* Route filtering function.
 * Copyright (C) 1998, 1999 Kunihiro Ishiguro
 */

#include <zebra.h>

#include "prefix.h"
#include "filter.h"
#include "memory.h"
#include "command.h"
#include "sockunion.h"
#include "buffer.h"
#include "log.h"
#include "darr.h"
#include "policy_hold.h"
#include "policy_hold_engines.h"
#include "routemap.h"
#include "libfrr.h"
#include "northbound_cli.h"
#include "json.h"

DEFINE_MTYPE_STATIC(LIB, ACCESS_LIST, "Access List");
DEFINE_MTYPE_STATIC(LIB, ACCESS_LIST_STR, "Access List Str");
DEFINE_MTYPE_STATIC(LIB, ACCESS_FILTER, "Access Filter");

/* Static structure for mac access_list's master. */
static struct access_master access_master_mac = {
	NULL,
	NULL,
};

/* Static structure for IPv4 access_list's master. */
static struct access_master access_master_ipv4 = {
	NULL,
	NULL,
};

/* Static structure for IPv6 access_list's master. */
static struct access_master access_master_ipv6 = {
	NULL,
	NULL,
};

/* clang-format off */
static const struct in6_addr in6_mask_all = {
	.s6_addr32 = {
		0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF,
	}
};
/* clang-format on */

static struct access_master *access_master_get(afi_t afi)
{
	if (afi == AFI_IP)
		return &access_master_ipv4;
	else if (afi == AFI_IP6)
		return &access_master_ipv6;
	else if (afi == AFI_L2VPN)
		return &access_master_mac;
	return NULL;
}

/*
 * The daemon's hooks of a list. Under the policy hold they record the
 * list instead: the hold calls them once per list when it ends.
 */
static void access_hook_add(struct access_list *access)
{
	if (policy_hold_active())
		policy_hold_record(POLICY_ACCESS_LIST, access->obj.afi, access->name);
	else if (access_master_get(access->obj.afi)->add_hook)
		access_master_get(access->obj.afi)->add_hook(access);
}

static void access_hook_delete(struct access_list *access)
{
	if (policy_hold_active())
		policy_hold_record(POLICY_ACCESS_LIST, access->obj.afi, access->name);
	else if (access_master_get(access->obj.afi)->delete_hook)
		access_master_get(access->obj.afi)->delete_hook(access);
}

/* Allocate new filter structure. */
struct filter *filter_new(void)
{
	return XCALLOC(MTYPE_ACCESS_FILTER, sizeof(struct filter));
}

static void filter_free(struct filter *filter)
{
	XFREE(MTYPE_ACCESS_FILTER, filter);
}

/* Return string of filter_type. */
static const char *filter_type_str(struct filter *filter)
{
	switch (filter->type) {
	case FILTER_PERMIT:
		return "permit";
	case FILTER_DENY:
		return "deny";
	case FILTER_DYNAMIC:
		return "dynamic";
	default:
		return "";
	}
}

static int filter_match_cisco_ipv4(struct filter *mfilter, const struct prefix *p)
{
	struct filter_cisco *filter;
	struct in_addr mask;
	uint32_t check_addr;
	uint32_t check_mask;

	filter = &mfilter->u.cfilter;
	check_addr = p->u.prefix4.s_addr & ~filter->addr_mask.s_addr;

	if (filter->extended) {
		masklen2ip(p->prefixlen, &mask);
		check_mask = mask.s_addr & ~filter->wtf.mask_mask.s_addr;

		if (memcmp(&check_addr, &filter->addr.s_addr, IPV4_MAX_BYTELEN) == 0 &&
		    memcmp(&check_mask, &filter->wtf.mask.s_addr, IPV4_MAX_BYTELEN) == 0)
			return 1;
	} else if (memcmp(&check_addr, &filter->addr.s_addr, IPV4_MAX_BYTELEN)
		   == 0)
		return 1;

	return 0;
}

static int filter_match_cisco_ipv6(struct filter *mfilter, const struct prefix *p)
{
	struct filter_cisco *filter;
	struct in6_addr mask;
	struct in6_addr check_addr;
	struct in6_addr check_mask;
	size_t i;

	filter = &mfilter->u.cfilter;
	for (i = 0; i < sizeof(check_addr) / 4; i++)
		check_addr.s6_addr32[i] = p->u.prefix6.s6_addr32[i] &
					  ~filter->sadr6.src_mask.s6_addr32[i];

	if (filter->extended) {
		masklen2ip6(p->prefixlen, &mask);
		for (i = 0; i < sizeof(check_mask) / 4; i++)
			check_mask.s6_addr32[i] = mask.s6_addr32[i] &
						  ~filter->sadr6.dst_mask.s6_addr32[i];

		if (memcmp(&check_addr, &filter->sadr6.src, IPV6_MAX_BYTELEN) == 0 &&
		    memcmp(&check_mask, &filter->sadr6.dst, IPV6_MAX_BYTELEN) == 0)
			return 1;
	} else if (memcmp(&check_addr, &filter->sadr6.src, IPV6_MAX_BYTELEN) == 0)
		return 1;

	return 0;
}

/* If filter match to the prefix then return 1. */
static inline int filter_match_cisco(struct filter *mfilter, const struct prefix *p)
{
	/* the bytes of another family are no address of this one */
	if (p->family != (mfilter->u.cfilter.ipv6 ? AF_INET6 : AF_INET))
		return 0;
	return (mfilter->u.cfilter.ipv6) ? filter_match_cisco_ipv6(mfilter, p)
					 : filter_match_cisco_ipv4(mfilter, p);
}

/* If filter match to the prefix then return 1. */
static int filter_match_zebra(struct filter *mfilter, const struct prefix *p)
{
	struct filter_zebra *filter = NULL;

	filter = &mfilter->u.zfilter;

	if (filter->prefix.family == p->family) {
		if (filter->exact) {
			if (filter->prefix.prefixlen == p->prefixlen)
				return prefix_match(&filter->prefix, p);
			else
				return 0;
		} else
			return prefix_match(&filter->prefix, p);
	} else
		return 0;
}

static int filter_match_cisco_sadr4(struct filter *mfilter, const struct prefix *src,
				    const struct prefix *dst)
{
	struct filter_cisco *filter;

	filter = &mfilter->u.cfilter;

	if (filter->extended) {
		in_addr_t src_m = src->u.prefix4.s_addr;
		in_addr_t dst_m = dst->u.prefix4.s_addr;

		src_m &= ~filter->sadr.src_mask.s_addr;
		dst_m &= ~filter->sadr.dst_mask.s_addr;

		if (src_m == filter->sadr.src.s_addr && dst_m == filter->sadr.dst.s_addr)
			return 1;
	} else {
		in_addr_t check_addr;

		check_addr = dst->u.prefix4.s_addr & ~filter->addr_mask.s_addr;
		if (check_addr == filter->addr.s_addr)
			return 1;
	}

	return 0;
}

static int filter_match_cisco_sadr6(struct filter *mfilter, const struct prefix *src,
				    const struct prefix *dst)
{
	struct filter_cisco *filter;
	size_t i;

	filter = &mfilter->u.cfilter;

	if (filter->extended) {
		struct in6_addr src_m = src->u.prefix6;
		struct in6_addr dst_m = dst->u.prefix6;
		struct in6_addr fsrc_m = filter->sadr6.src;
		struct in6_addr fdst_m = filter->sadr6.dst;

		for (i = 0; i < sizeof(src_m) / 4; i++) {
			src_m.s6_addr32[i] &= ~filter->sadr6.src_mask.s6_addr32[i];
			dst_m.s6_addr32[i] &= ~filter->sadr6.dst_mask.s6_addr32[i];
			fsrc_m.s6_addr32[i] &= ~filter->sadr6.src_mask.s6_addr32[i];
			fdst_m.s6_addr32[i] &= ~filter->sadr6.dst_mask.s6_addr32[i];
		}

		if (memcmp(&src_m, &fsrc_m, sizeof(src_m)) == 0 &&
		    memcmp(&dst_m, &fdst_m, sizeof(dst_m)) == 0)
			return 1;
	} else {
		struct in6_addr check_addr = dst->u.prefix6;
		struct in6_addr filter_addr = filter->sadr6.src;

		for (i = 0; i < sizeof(check_addr) / 4; i++) {
			check_addr.s6_addr32[i] &= ~filter->sadr6.src_mask.s6_addr32[i];
			filter_addr.s6_addr32[i] &= ~filter->sadr6.src_mask.s6_addr32[i];
		}

		if (memcmp(&check_addr, &filter_addr, sizeof(check_addr)) == 0)
			return 1;
	}

	return 0;
}

/* If filter match to the prefix then return 1. */
static inline int filter_match_cisco_sadr(struct filter *mfilter, const struct prefix *src,
					  const struct prefix *dst)
{
	uint8_t family = mfilter->u.cfilter.ipv6 ? AF_INET6 : AF_INET;

	if (src->family != family || dst->family != family)
		return 0;
	return mfilter->u.cfilter.ipv6 ? filter_match_cisco_sadr6(mfilter, src, dst)
				       : filter_match_cisco_sadr4(mfilter, src, dst);
}

/* If filter match to the prefix then return 1. */
static int filter_match_zebra_sadr(struct filter *mfilter, const struct prefix *src,
				   const struct prefix *dst)
{
	struct filter_zebra *filter = NULL;
	/* src ignored here */
	const struct prefix *p = dst;

	filter = &mfilter->u.zfilter;

	if (filter->prefix.family == p->family) {
		if (filter->exact) {
			if (filter->prefix.prefixlen == p->prefixlen)
				return prefix_match(&filter->prefix, p);
			else
				return 0;
		} else
			return prefix_match(&filter->prefix, p);
	} else
		return 0;
}

static struct access_list *access_list_of(struct policy_object *obj)
{
	return obj ? container_of(obj, struct access_list, obj) : NULL;
}

static struct policy_object *access_list_object_new(const char *name)
{
	struct access_list *access = XCALLOC(MTYPE_ACCESS_LIST, sizeof(struct access_list));

	access->name = XSTRDUP(MTYPE_ACCESS_LIST_STR, name);
	access->obj.name = access->name;
	return &access->obj;
}

static void access_list_object_free(struct policy_object *obj)
{
	struct access_list *access = access_list_of(obj);

	XFREE(MTYPE_TMP, access->remark);
	XFREE(MTYPE_ACCESS_LIST_STR, access->name);
	XFREE(MTYPE_ACCESS_LIST, access);
}

/* The place of an entry is its sequence. */
static void access_list_filter_exchange(struct policy_object *obj, void *out, void *in)
{
	struct access_list *access = access_list_of(obj);
	struct filter *filter = out, *prev;

	if (filter) {
		if (filter->next)
			filter->next->prev = filter->prev;
		else
			access->tail = filter->prev;
		if (filter->prev)
			filter->prev->next = filter->next;
		else
			access->head = filter->next;
		filter->next = filter->prev = NULL;
	}

	filter = in;
	if (filter) {
		prev = access->tail;
		while (prev && prev->seq >= filter->seq)
			prev = prev->prev;
		filter->prev = prev;
		filter->next = prev ? prev->next : access->head;
		if (filter->next)
			filter->next->prev = filter;
		else
			access->tail = filter;
		if (prev)
			prev->next = filter;
		else
			access->head = filter;
	}
}

static void access_list_part_free(struct policy_object *obj, void *part)
{
	filter_free(part);
}

/* A part of a list is one entry (struct filter). */
static const struct policy_object_ops access_list_object_ops = {
	.object_new = access_list_object_new,
	.object_free = access_list_object_free,
	.exchange = access_list_filter_exchange,
	.part_free = access_list_part_free,
};

static void __attribute__((_CONSTRUCTOR(1000))) access_list_object_setup(void)
{
	policy_object_ops_set(POLICY_ACCESS_LIST, &access_list_object_ops);
}

/* Nothing defines the list any more. The object stays for whoever holds it. */
void access_list_delete(struct access_list *access)
{
	policy_object_hold(&access->obj);
	while (access->head)
		policy_object_edit(&access->obj, access->head, NULL);
	XFREE(MTYPE_TMP, access->remark);
	policy_object_undefine(&access->obj);

	route_map_notify_dependencies(access->name, RMAP_EVENT_FILTER_DELETED);
	access_hook_delete(access);
	policy_object_release(&access->obj);
}

void access_list_hold_release(int afi, const char *name)
{
	struct access_master *master = access_master_get(afi);
	struct access_list *access = access_list_of(
		policy_object_find(POLICY_ACCESS_LIST, afi, POLICY_SPACE_CONFIG, name));

	/* the commit has a list in hand that went in it, so the hook reads its name */
	if (!access)
		return;
	if (access->obj.present) {
		if (master->add_hook)
			master->add_hook(access);
	} else if (master->delete_hook)
		master->delete_hook(access);
}

/* Lookup access_list by name. */
struct access_list *access_list_lookup(afi_t afi, const char *name)
{
	struct policy_object *obj;

	if (!name)
		return NULL;
	obj = policy_object_find(POLICY_ACCESS_LIST, afi, POLICY_SPACE_CONFIG, name);
	return obj && obj->present ? access_list_of(obj) : NULL;
}

/* The list behind access in the order of the names, the first one for NULL. */
static struct access_list *access_list_next(afi_t afi, struct access_list *access)
{
	struct policy_object *obj = access ? &access->obj : NULL;

	do
		obj = policy_object_next(POLICY_ACCESS_LIST, afi, POLICY_SPACE_CONFIG, obj);
	while (obj && !obj->present);
	return access_list_of(obj);
}

/* Get access list from list of access_list.  If there isn't matched
   access_list create new one and return it. */
struct access_list *access_list_get(afi_t afi, const char *name)
{
	struct access_list *access = access_list_lookup(afi, name);

	if (access || !access_master_get(afi))
		return access;
	return access_list_of(
		policy_object_define(POLICY_ACCESS_LIST, afi, POLICY_SPACE_CONFIG, name));
}

/* Apply access list to object (which should be struct prefix *). */
enum filter_type access_list_apply(struct access_list *access,
				   const void *object)
{
	struct filter *filter;
	const struct prefix *p = (const struct prefix *)object;

	if (access == NULL || !access->obj.present)
		return FILTER_DENY;

	for (filter = access->head; filter; filter = filter->next) {
		if (filter->cisco) {
			if (filter_match_cisco(filter, p))
				return filter->type;
		} else {
			if (filter_match_zebra(filter, p))
				return filter->type;
		}
	}

	return FILTER_DENY;
}

enum filter_type access_list_apply_sadr(struct access_list *access, union prefixconstptr src,
					union prefixconstptr dst, struct filter **match)
{
	struct filter *filter;

	if (access == NULL || !access->obj.present)
		return FILTER_DENY;

	for (filter = access->head; filter; filter = filter->next) {
		if (filter->cisco) {
			if (filter_match_cisco_sadr(filter, src.p, dst.p)) {
				if (match)
					*match = filter;

				return filter->type;
			}
		} else {
			if (filter_match_zebra_sadr(filter, src.p, dst.p)) {
				if (match)
					*match = filter;

				return filter->type;
			}
		}
	}

	return FILTER_DENY;
}

/* Add hook function. */
void access_list_add_hook(void (*func)(struct access_list *access))
{
	access_master_ipv4.add_hook = func;
	access_master_ipv6.add_hook = func;
	access_master_mac.add_hook = func;
}

/* Delete hook function. */
void access_list_delete_hook(void (*func)(struct access_list *access))
{
	access_master_ipv4.delete_hook = func;
	access_master_ipv6.delete_hook = func;
	access_master_mac.delete_hook = func;
}

/* Calculate new sequential number. */
int64_t filter_new_seq_get(struct access_list *access)
{
	int64_t maxseq;
	int64_t newseq;
	struct filter *filter;

	maxseq = 0;

	for (filter = access->head; filter; filter = filter->next) {
		if (maxseq < filter->seq)
			maxseq = filter->seq;
	}

	newseq = ((maxseq / 5) * 5) + 5;

	return (newseq > UINT_MAX) ? UINT_MAX : newseq;
}

/* Return access list entry which has same seq number. */
static struct filter *filter_seq_check(struct access_list *access,
						  int64_t seq)
{
	struct filter *filter;

	for (filter = access->head; filter; filter = filter->next)
		if (filter->seq == seq)
			return filter;
	return NULL;
}

/* Delete filter from specified access_list.  If there is hook
   function execute it. */
void access_list_filter_delete(struct access_list *access,
			       struct filter *filter)
{
	policy_object_edit(&access->obj, filter, NULL);

	route_map_notify_dependencies(access->name, RMAP_EVENT_FILTER_DELETED);
	/* Run hook function. */
	access_hook_delete(access);
}

/* Add new filter to the end of specified access_list. */
void access_list_filter_add(struct access_list *access,
			    struct filter *filter)
{
	struct filter *replace = NULL;

	/* Automatic assignment of seq no. */
	if (filter->seq == -1)
		filter->seq = filter_new_seq_get(access);

	/* Is there any same seq access list filter? */
	if (access->tail && filter->seq <= access->tail->seq)
		replace = filter_seq_check(access, filter->seq);
	policy_object_edit(&access->obj, replace, filter);
}

void access_list_filter_update(struct access_list *access)
{
	/* Run hook function. */
	access_hook_add(access);
	route_map_notify_dependencies(access->name, RMAP_EVENT_FILTER_ADDED);
}

/*
  deny    Specify packets to reject
  permit  Specify packets to forward
  dynamic ?
*/

/*
  Hostname or A.B.C.D  Address to match
  any                  Any source host
  host                 A single host address
*/

static void config_write_access_zebra(struct vty *, struct filter *,
				      json_object *);
static void config_write_access_cisco(struct vty *, struct filter *,
				      json_object *);

static const char *filter_type2str(struct filter *filter)
{
	if (filter->cisco) {
		if (filter->u.cfilter.extended)
			return "Extended";
		else
			return "Standard";
	} else
		return "Zebra";
}

/* show access-list command. */
static int filter_show(struct vty *vty, const char *name, afi_t afi,
		       bool use_json)
{
	struct access_list *access;
	struct filter *mfilter;
	struct filter_cisco *filter;
	bool first;
	json_object *json = NULL;

	if (!access_master_get(afi)) {
		if (use_json)
			vty_out(vty, "{}\n");
		return 0;
	}

	if (use_json)
		json = json_object_new_object();
	else
		vty_out(vty, "%s:\n", frr_protoname);

	for (access = access_list_next(afi, NULL); access; access = access_list_next(afi, access)) {
		json_object *json_acl = NULL;
		json_object *json_rules = NULL;

		if (name && strcmp(access->name, name) != 0)
			continue;

		first = true;

		for (mfilter = access->head; mfilter; mfilter = mfilter->next) {
			json_object *json_rule = NULL;

			filter = &mfilter->u.cfilter;

			if (first) {
				const char *type = filter_type2str(mfilter);

				if (json) {
					json_acl = json_object_new_object();
					json_object_object_add(json,
							       access->name,
							       json_acl);

					json_object_string_add(json_acl, "type",
							       type);
					json_object_string_add(json_acl,
							       "addressFamily",
							       afi2str(afi));
					json_rules = json_object_new_array();
					json_object_object_add(
						json_acl, "rules", json_rules);
				} else {
					vty_out(vty, "%s %s access list %s\n",
						type,
						(afi == AFI_IP)
							? ("IP")
							: ((afi == AFI_IP6)
								   ? ("IPv6 ")
								   : ("MAC ")),
						access->name);
				}

				first = false;
			}

			if (json) {
				json_rule = json_object_new_object();
				json_object_array_add(json_rules, json_rule);

				json_object_int_add(json_rule, "sequenceNumber",
						    mfilter->seq);
				json_object_string_add(
					json_rule, "filterType",
					filter_type_str(mfilter));
			} else {
				vty_out(vty, "    seq %" PRId64, mfilter->seq);
				vty_out(vty, " %s%s", filter_type_str(mfilter),
					mfilter->type == FILTER_DENY ? "  "
								     : "");
			}

			if (!mfilter->cisco)
				config_write_access_zebra(vty, mfilter,
							  json_rule);
			else if (filter->extended)
				config_write_access_cisco(vty, mfilter,
							  json_rule);
			else {
				if (json) {
					json_object_string_addf(
						json_rule, "address", "%pI4",
						&filter->addr);
					json_object_string_addf(
						json_rule, "mask", "%pI4",
						&filter->addr_mask);
				} else {
					if (filter->addr_mask.s_addr
					    == 0xffffffff)
						vty_out(vty, " any\n");
					else {
						vty_out(vty, " %pI4",
							&filter->addr);
						if (filter->addr_mask.s_addr
						    != INADDR_ANY)
							vty_out(vty,
								", wildcard bits %pI4",
								&filter->addr_mask);
						vty_out(vty, "\n");
					}
				}
			}
		}
	}

	return vty_json(vty, json);
}

/* show MAC access list - this only has MAC filters for now*/
DEFUN (show_mac_access_list,
       show_mac_access_list_cmd,
       "show mac access-list",
       SHOW_STR
       "mac access lists\n"
       "List mac access lists\n")
{
	return filter_show(vty, NULL, AFI_L2VPN, false);
}

DEFUN (show_mac_access_list_name,
       show_mac_access_list_name_cmd,
       "show mac access-list ACCESSLIST_MAC_NAME",
       SHOW_STR
       "mac access lists\n"
       "List mac access lists\n"
       "mac address\n")
{
	return filter_show(vty, argv[3]->arg, AFI_L2VPN, false);
}

DEFUN_NOSH (show_ip_access_list,
       show_ip_access_list_cmd,
       "show ip access-list [json]",
       SHOW_STR
       IP_STR
       "List IP access lists\n"
       JSON_STR)
{
	bool uj = use_json(argc, argv);
	return filter_show(vty, NULL, AFI_IP, uj);
}

DEFUN_NOSH (show_ip_access_list_name,
       show_ip_access_list_name_cmd,
       "show ip access-list ACCESSLIST4_NAME [json]",
       SHOW_STR
       IP_STR
       "List IP access lists\n"
       "IP access-list name\n"
       JSON_STR)
{
	bool uj = use_json(argc, argv);
	int idx_acl = 3;
	return filter_show(vty, argv[idx_acl]->arg, AFI_IP, uj);
}

DEFUN_NOSH (show_ipv6_access_list,
       show_ipv6_access_list_cmd,
       "show ipv6 access-list [json]",
       SHOW_STR
       IPV6_STR
       "List IPv6 access lists\n"
       JSON_STR)
{
	bool uj = use_json(argc, argv);
	return filter_show(vty, NULL, AFI_IP6, uj);
}

DEFUN_NOSH (show_ipv6_access_list_name,
       show_ipv6_access_list_name_cmd,
       "show ipv6 access-list ACCESSLIST6_NAME [json]",
       SHOW_STR
       IPV6_STR
       "List IPv6 access lists\n"
       "IPv6 access-list name\n"
       JSON_STR)
{
	bool uj = use_json(argc, argv);
	int idx_word = 3;
	return filter_show(vty, argv[idx_word]->arg, AFI_IP6, uj);
}

static void config_write_access_cisco(struct vty *vty, struct filter *mfilter,
				      json_object *json)
{
	struct filter_cisco *filter;

	filter = &mfilter->u.cfilter;

	if (json) {
		json_object_boolean_add(json, "extended", !!filter->extended);
		if (filter->ipv6) {
			json_object_string_addf(json, "sourceAddress", "%pI6", &filter->sadr6.src);
			json_object_string_addf(json, "sourceMask", "%pI6",
						&filter->sadr6.src_mask);
			json_object_string_addf(json, "destinationAddress", "%pI6",
						&filter->sadr6.dst);
			json_object_string_addf(json, "destinationMask", "%pI6",
						&filter->sadr6.dst_mask);
		} else {
			json_object_string_addf(json, "sourceAddress", "%pI4", &filter->addr);
			json_object_string_addf(json, "sourceMask", "%pI4", &filter->addr_mask);
			json_object_string_addf(json, "destinationAddress", "%pI4",
						&filter->wtf.mask);
			json_object_string_addf(json, "destinationMask", "%pI4",
						&filter->wtf.mask_mask);
		}
	} else {
		if (filter->ipv6) {
			vty_out(vty, " ipv6");
			if (memcmp(&filter->sadr6.src, &in6_mask_all, sizeof(filter->sadr6.src)) ==
			    0)
				vty_out(vty, " any");
			else if (memcmp(&filter->sadr6.src_mask, &in6addr_any,
					sizeof(filter->sadr6.src_mask)) == 0)
				vty_out(vty, " host %pI6", &filter->sadr6.src);
			else {
				vty_out(vty, " %pI6", &filter->sadr6.src);
				vty_out(vty, " %pI6", &filter->sadr6.src_mask);
			}

			if (memcmp(&filter->sadr6.dst_mask, &in6_mask_all,
				   sizeof(filter->sadr6.dst_mask)) == 0)
				vty_out(vty, " any");
			else if (memcmp(&filter->sadr6.dst_mask, &in6addr_any,
					sizeof(filter->sadr6.dst_mask)) == 0)
				vty_out(vty, " host %pI6", &filter->sadr6.dst);
			else {
				vty_out(vty, " %pI6", &filter->sadr6.dst);
				vty_out(vty, " %pI6", &filter->sadr6.dst_mask);
			}
		} else {
			vty_out(vty, " ip");
			if (filter->wtf.addr_mask.s_addr == 0xffffffff)
				vty_out(vty, " any");
			else if (filter->wtf.addr_mask.s_addr == INADDR_ANY)
				vty_out(vty, " host %pI4", &filter->wtf.addr);
			else {
				vty_out(vty, " %pI4", &filter->wtf.addr);
				vty_out(vty, " %pI4", &filter->wtf.addr_mask);
			}

			if (filter->wtf.mask_mask.s_addr == 0xffffffff)
				vty_out(vty, " any");
			else if (filter->wtf.mask_mask.s_addr == INADDR_ANY)
				vty_out(vty, " host %pI4", &filter->wtf.mask);
			else {
				vty_out(vty, " %pI4", &filter->wtf.mask);
				vty_out(vty, " %pI4", &filter->wtf.mask_mask);
			}
		}
		vty_out(vty, "\n");
	}
}

static void config_write_access_zebra(struct vty *vty, struct filter *mfilter,
				      json_object *json)
{
	struct filter_zebra *filter;
	struct prefix *p;
	char buf[BUFSIZ];

	filter = &mfilter->u.zfilter;
	p = &filter->prefix;

	if (json) {
		json_object_string_addf(json, "prefix", "%pFX", p);
		json_object_boolean_add(json, "exact-match", !!filter->exact);
	} else {
		if (p->prefixlen == 0 && !filter->exact)
			vty_out(vty, " any");
		else if (p->family == AF_INET6 || p->family == AF_INET)
			vty_out(vty, " %pFX%s", p,
				filter->exact ? " exact-match" : "");
		else if (p->family == AF_ETHERNET) {
			if (p->prefixlen == 0)
				vty_out(vty, " any");
			else
				vty_out(vty, " %s",
					prefix_mac2str(&(p->u.prefix_eth), buf,
						       sizeof(buf)));
		}

		vty_out(vty, "\n");
	}
}

static void access_list_reset_mac(void)
{
	struct access_list *access;

	while ((access = access_list_next(AFI_L2VPN, NULL)))
		access_list_delete(access);
}

/* Install vty related command. */
static void access_list_init_mac(void)
{
	install_element(ENABLE_NODE, &show_mac_access_list_cmd);
	install_element(ENABLE_NODE, &show_mac_access_list_name_cmd);
}

static void access_list_reset_ipv4(void)
{
	struct access_list *access;

	while ((access = access_list_next(AFI_IP, NULL)))
		access_list_delete(access);
}

/* Install vty related command. */
static void access_list_init_ipv4(void)
{
	install_element(ENABLE_NODE, &show_ip_access_list_cmd);
	install_element(ENABLE_NODE, &show_ip_access_list_name_cmd);
}

static void access_list_autocomplete_afi(afi_t afi, vector comps,
					 struct cmd_token *token)
{
	struct access_list *access;

	for (access = access_list_next(afi, NULL); access; access = access_list_next(afi, access))
		vector_set(comps, XSTRDUP(MTYPE_COMPLETION, access->name));
}

static void access_list_autocomplete(vector comps, struct cmd_token *token)
{
	access_list_autocomplete_afi(AFI_IP, comps, token);
	access_list_autocomplete_afi(AFI_IP6, comps, token);
	access_list_autocomplete_afi(AFI_L2VPN, comps, token);
}

static void access_list4_autocomplete(vector comps, struct cmd_token *token)
{
	access_list_autocomplete_afi(AFI_IP, comps, token);
}

static void access_list6_autocomplete(vector comps, struct cmd_token *token)
{
	access_list_autocomplete_afi(AFI_IP6, comps, token);
}

static void access_list_mac_autocomplete(vector comps, struct cmd_token *token)
{
	access_list_autocomplete_afi(AFI_L2VPN, comps, token);
}

static const struct cmd_variable_handler access_list_handlers[] = {
	{.tokenname = "ACCESSLIST_NAME",
	 .completions = access_list_autocomplete},
	{.tokenname = "ACCESSLIST4_NAME",
	 .completions = access_list4_autocomplete},
	{.tokenname = "ACCESSLIST6_NAME",
	 .completions = access_list6_autocomplete},
	{.tokenname = "ACCESSLIST_MAC_NAME",
	 .completions = access_list_mac_autocomplete},
	{.completions = NULL}};

static void access_list_reset_ipv6(void)
{
	struct access_list *access;

	while ((access = access_list_next(AFI_IP6, NULL)))
		access_list_delete(access);
}

static void access_list_init_ipv6(void)
{
	install_element(ENABLE_NODE, &show_ipv6_access_list_cmd);
	install_element(ENABLE_NODE, &show_ipv6_access_list_name_cmd);
}

void access_list_init_new(bool in_backend)
{
	cmd_variable_handler_register(access_list_handlers);

	access_list_init_ipv4();
	access_list_init_ipv6();
	access_list_init_mac();
	policy_hold_engine_set(POLICY_ACCESS_LIST, true);
}

void access_list_init(void)
{
	access_list_init_new(false);
}

void access_list_reset(void)
{
	access_list_reset_ipv4();
	access_list_reset_ipv6();
	access_list_reset_mac();
}

void access_list_terminate(void)
{
	access_list_add_hook(NULL);
	access_list_delete_hook(NULL);
	access_list_reset();
}
