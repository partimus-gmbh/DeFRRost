// SPDX-License-Identifier: GPL-2.0-or-later
/* The outbound route filters that a BGP neighbor sends (RFC 5292), as prefix lists.
 * Copyright (C) 1999 Kunihiro Ishiguro
 */

#include <zebra.h>

#include "prefix.h"
#include "command.h"
#include "memory.h"
#include "orf_prefix_list.h"
#include "policy_object.h"
#include "lib/json.h"


DEFINE_MTYPE_STATIC(LIB, PREFIX_LIST, "Prefix List");
DEFINE_MTYPE_STATIC(LIB, MPREFIX_LIST_STR, "Prefix List Str");
DEFINE_MTYPE_STATIC(LIB, PREFIX_LIST_ENTRY, "Prefix List Entry");
DEFINE_MTYPE_STATIC(LIB, PREFIX_LIST_TRIE, "Prefix List Trie Table");

/* not currently changeable, code assumes bytes further down */
#define PLC_BITS	8
#define PLC_LEN		(1 << PLC_BITS)
#define PLC_MAXLEVELV4	2	/* /24 for IPv4 */
#define PLC_MAXLEVELV6	4	/* /48 for IPv6 */
#define PLC_MAXLEVEL	4	/* max(v4,v6) */

struct pltrie_entry {
	union {
		struct pltrie_table *next_table;
		struct prefix_list_entry *final_chain;
	};

	struct prefix_list_entry *up_chain;
};

struct pltrie_table {
	struct pltrie_entry entries[PLC_LEN];
};

/* The list of a name (lib/policy_object.h). */
struct prefix_list {
	struct policy_object obj;
	char *name;

	int count;

	struct prefix_list_entry *head;
	struct prefix_list_entry *tail;

	struct pltrie_table *trie;
};

struct prefix_list_entry {
	int64_t seq;

	int le;
	int ge;

	enum prefix_list_type type;

	struct prefix prefix;

	struct prefix_list_entry *next;
	struct prefix_list_entry *prev;

	/* up the chain for best match search */
	struct prefix_list_entry *next_best;
};

/* The number of bytes that have a trie level. */
static size_t trie_depth(const struct prefix_list *plist)
{
	return plist->obj.afi == AFI_IP ? PLC_MAXLEVELV4 : PLC_MAXLEVELV6;
}

static struct prefix_list *prefix_list_of(struct policy_object *obj)
{
	return obj ? container_of(obj, struct prefix_list, obj) : NULL;
}

static struct policy_object *prefix_list_object_new(const char *name)
{
	struct prefix_list *plist = XCALLOC(MTYPE_PREFIX_LIST, sizeof(struct prefix_list));

	plist->name = XSTRDUP(MTYPE_MPREFIX_LIST_STR, name);
	plist->obj.name = plist->name;
	plist->trie = XCALLOC(MTYPE_PREFIX_LIST_TRIE, sizeof(struct pltrie_table));
	return &plist->obj;
}

static void prefix_list_object_free(struct policy_object *obj)
{
	struct prefix_list *plist = prefix_list_of(obj);

	XFREE(MTYPE_PREFIX_LIST_TRIE, plist->trie);
	XFREE(MTYPE_MPREFIX_LIST_STR, plist->name);
	XFREE(MTYPE_PREFIX_LIST, plist);
}

static void prefix_list_trie_add(struct prefix_list *plist, struct prefix_list_entry *pentry);
static void prefix_list_trie_del(struct prefix_list *plist, struct prefix_list_entry *pentry);

static void prefix_list_entry_unlink(struct prefix_list *plist, struct prefix_list_entry *pentry)
{
	prefix_list_trie_del(plist, pentry);

	if (pentry->prev)
		pentry->prev->next = pentry->next;
	else
		plist->head = pentry->next;
	if (pentry->next)
		pentry->next->prev = pentry->prev;
	else
		plist->tail = pentry->prev;
	pentry->next = pentry->prev = NULL;
	pentry->next_best = NULL;
	plist->count--;
}

/* The place of an entry is its sequence. Behind is an entry with a higher one, or NULL. */
static void prefix_list_entry_link(struct prefix_list *plist, struct prefix_list_entry *pentry,
				   struct prefix_list_entry *behind)
{
	struct prefix_list_entry *prev = behind ? behind->prev : plist->tail;

	while (prev && prev->seq >= pentry->seq)
		prev = prev->prev;
	pentry->prev = prev;
	pentry->next = prev ? prev->next : plist->head;
	if (pentry->next)
		pentry->next->prev = pentry;
	else
		plist->tail = pentry;
	if (prev)
		prev->next = pentry;
	else
		plist->head = pentry;

	prefix_list_trie_add(plist, pentry);
	plist->count++;
}

static void prefix_list_entry_exchange(struct policy_object *obj, void *out, void *in)
{
	struct prefix_list *plist = prefix_list_of(obj);
	struct prefix_list_entry *old = out, *new = in, *behind = NULL;

	if (old && new && old->seq == new->seq)
		behind = old->next;
	if (old)
		prefix_list_entry_unlink(plist, old);
	if (new)
		prefix_list_entry_link(plist, new, behind);
}

static void prefix_list_part_free(struct policy_object *obj, void *part)
{
	struct prefix_list_entry *pentry = part;

	XFREE(MTYPE_PREFIX_LIST_ENTRY, pentry);
}

/* A part of a list is one entry (struct prefix_list_entry). */
static const struct policy_object_ops prefix_list_object_ops = {
	.object_new = prefix_list_object_new,
	.object_free = prefix_list_object_free,
	.exchange = prefix_list_entry_exchange,
	.part_free = prefix_list_part_free,
};

static void __attribute__((_CONSTRUCTOR(1000))) prefix_list_object_setup(void)
{
	policy_object_ops_set(POLICY_PREFIX_LIST, &prefix_list_object_ops);
}

struct prefix_list *prefix_bgp_orf_lookup(afi_t afi, const char *name)
{
	struct policy_object *obj;

	if (!name)
		return NULL;
	obj = policy_object_find(POLICY_PREFIX_LIST, afi, POLICY_SPACE_CONFIG, name);
	return obj && obj->present ? prefix_list_of(obj) : NULL;
}

/* The first list of afi in the order of the names. */
static struct prefix_list *prefix_list_first(afi_t afi)
{
	struct policy_object *obj = NULL;

	do
		obj = policy_object_next(POLICY_PREFIX_LIST, afi, POLICY_SPACE_CONFIG, obj);
	while (obj && !obj->present);
	return prefix_list_of(obj);
}

static struct prefix_list_entry *prefix_list_entry_new(void)
{
	struct prefix_list_entry *new;

	new = XCALLOC(MTYPE_PREFIX_LIST_ENTRY, sizeof(struct prefix_list_entry));
	return new;
}

static void prefix_list_entry_free(struct prefix_list_entry *pentry)
{
	XFREE(MTYPE_PREFIX_LIST_ENTRY, pentry);
}

static struct prefix_list *prefix_list_get(afi_t afi, const char *name)
{
	struct prefix_list *plist = prefix_bgp_orf_lookup(afi, name);

	if (plist || (afi != AFI_IP && afi != AFI_IP6))
		return plist;
	return prefix_list_of(
		policy_object_define(POLICY_PREFIX_LIST, afi, POLICY_SPACE_CONFIG, name));
}

/* Nothing defines the list any more. */
static void prefix_list_delete(struct prefix_list *plist)
{
	policy_object_hold(&plist->obj);
	while (plist->head)
		policy_object_edit(&plist->obj, plist->head, NULL);
	policy_object_undefine(&plist->obj);
	policy_object_release(&plist->obj);
}

static struct prefix_list_entry *prefix_list_entry_make(struct prefix *prefix,
							enum prefix_list_type type, int64_t seq,
							int le, int ge)
{
	struct prefix_list_entry *pentry;

	pentry = prefix_list_entry_new();

	prefix_copy(&pentry->prefix, prefix);
	pentry->type = type;
	pentry->seq = seq;
	pentry->le = le;
	pentry->ge = ge;

	return pentry;
}

/* Calculate new sequential number. */
static int64_t prefix_new_seq_get(struct prefix_list *plist)
{
	int64_t maxseq;
	int64_t newseq;
	struct prefix_list_entry *pentry;

	maxseq = 0;

	for (pentry = plist->head; pentry; pentry = pentry->next) {
		if (maxseq < pentry->seq)
			maxseq = pentry->seq;
	}

	newseq = ((maxseq / 5) * 5) + 5;

	return (newseq > UINT_MAX) ? UINT_MAX : newseq;
}

static struct prefix_list_entry *prefix_list_entry_lookup(struct prefix_list *plist,
							  struct prefix *prefix,
							  enum prefix_list_type type, int64_t seq,
							  int le, int ge)
{
	struct prefix_list_entry *pentry;

	for (pentry = plist->head; pentry; pentry = pentry->next)
		if (prefix_same(&pentry->prefix, prefix)
		    && pentry->type == type) {
			if (seq >= 0 && pentry->seq != seq)
				continue;

			if (pentry->le != le)
				continue;
			if (pentry->ge != ge)
				continue;

			return pentry;
		}

	return NULL;
}

static void trie_walk_affected(size_t validbits, struct pltrie_table *table,
			       uint8_t byte, struct prefix_list_entry *object,
			       void (*fn)(struct prefix_list_entry *object,
					  struct prefix_list_entry **updptr))
{
	uint8_t mask;
	uint16_t bwalk;

	if (validbits > PLC_BITS) {
		fn(object, &table->entries[byte].final_chain);
		return;
	}

	mask = (1 << (8 - validbits)) - 1;
	for (bwalk = byte & ~mask; bwalk <= byte + mask; bwalk++)
		fn(object, &table->entries[bwalk].up_chain);
}

static void trie_uninstall_fn(struct prefix_list_entry *object,
			      struct prefix_list_entry **updptr)
{
	for (; *updptr; updptr = &(*updptr)->next_best)
		if (*updptr == object) {
			*updptr = object->next_best;
			break;
		}
}

static int trie_table_empty(struct pltrie_table *table)
{
	size_t i;

	for (i = 0; i < PLC_LEN; i++)
		if (table->entries[i].next_table || table->entries[i].up_chain)
			return 0;
	return 1;
}

static void prefix_list_trie_del(struct prefix_list *plist,
				 struct prefix_list_entry *pentry)
{
	size_t depth, maxdepth = trie_depth(plist);
	uint8_t *bytes = pentry->prefix.u.val;
	size_t validbits = pentry->prefix.prefixlen;
	struct pltrie_table *table, **tables[PLC_MAXLEVEL];

	table = plist->trie;
	for (depth = 0; validbits > PLC_BITS && depth < maxdepth - 1; depth++) {
		uint8_t byte = bytes[depth];

		assert(table->entries[byte].next_table);

		tables[depth + 1] = &table->entries[byte].next_table;
		table = table->entries[byte].next_table;

		validbits -= PLC_BITS;
	}

	trie_walk_affected(validbits, table, bytes[depth], pentry,
			   trie_uninstall_fn);

	for (; depth > 0; depth--)
		if (trie_table_empty(*tables[depth]))
			XFREE(MTYPE_PREFIX_LIST_TRIE, *tables[depth]);
}

static void trie_install_fn(struct prefix_list_entry *object,
			    struct prefix_list_entry **updptr)
{
	while (*updptr) {
		if (*updptr == object)
			return;
		if ((*updptr)->prefix.prefixlen < object->prefix.prefixlen)
			break;
		if ((*updptr)->prefix.prefixlen == object->prefix.prefixlen
		    && (*updptr)->seq > object->seq)
			break;
		updptr = &(*updptr)->next_best;
	}

	if (!object->next_best)
		object->next_best = *updptr;
	else
		assert(object->next_best == *updptr || !*updptr);

	*updptr = object;
}

static void prefix_list_trie_add(struct prefix_list *plist,
				 struct prefix_list_entry *pentry)
{
	size_t depth = trie_depth(plist);
	uint8_t *bytes = pentry->prefix.u.val;
	size_t validbits = pentry->prefix.prefixlen;
	struct pltrie_table *table;

	table = plist->trie;
	while (validbits > PLC_BITS && depth > 1) {
		if (!table->entries[*bytes].next_table)
			table->entries[*bytes].next_table =
				XCALLOC(MTYPE_PREFIX_LIST_TRIE,
					sizeof(struct pltrie_table));
		table = table->entries[*bytes].next_table;
		bytes++;
		depth--;
		validbits -= PLC_BITS;
	}

	trie_walk_affected(validbits, table, *bytes, pentry, trie_install_fn);
}

static struct prefix_list_entry *prefix_list_entry_find(const struct prefix_list *plist,
							struct prefix_list_entry *from, int64_t seq)
{
	struct prefix_list_entry *pentry = from && from->seq <= seq ? from : plist->head;

	if (!plist->tail || plist->tail->seq < seq)
		return NULL;
	while (pentry && pentry->seq < seq)
		pentry = pentry->next;
	return pentry && pentry->seq == seq ? pentry : NULL;
}

static void prefix_list_entry_add(struct prefix_list *plist, struct prefix_list_entry *pentry)
{
	struct prefix_list_entry *replace;

	/* Automatic assignment of seq no. */
	if (pentry->seq == -1)
		pentry->seq = prefix_new_seq_get(plist);

	/* Is there any same seq prefix list entry? */
	replace = prefix_list_entry_find(plist, NULL, pentry->seq);
	policy_object_edit(&plist->obj, replace, pentry);
}


static const char *prefix_list_type_str(struct prefix_list_entry *pentry)
{
	switch (pentry->type) {
	case PREFIX_PERMIT:
		return "permit";
	case PREFIX_DENY:
		return "deny";
	default:
		return "";
	}
}

static int prefix_list_entry_match(struct prefix_list_entry *pentry, const struct prefix *p)
{
	int ret;

	if (pentry->prefix.family != p->family)
		return 0;

	ret = prefix_match(&pentry->prefix, p);
	if (!ret)
		return 0;

	/* In case of le nor ge is specified, exact match is performed. */
	if (!pentry->le && !pentry->ge) {
		if (pentry->prefix.prefixlen != p->prefixlen)
			return 0;
	} else {
		if (pentry->le)
			if (p->prefixlen > pentry->le)
				return 0;

		if (pentry->ge)
			if (p->prefixlen < pentry->ge)
				return 0;
	}
	return 1;
}

enum prefix_list_type prefix_list_apply(struct prefix_list *plist, union prefixconstptr object)
{
	struct prefix_list_entry *pentry, *pbest = NULL;

	const struct prefix *p = object.p;
	const uint8_t *byte = p->u.val;
	size_t depth;
	size_t validbits = p->prefixlen;
	struct pltrie_table *table;

	if (plist == NULL || !plist->obj.present)
		return PREFIX_DENY;

	if (plist->count == 0)
		return PREFIX_PERMIT;

	depth = trie_depth(plist);
	table = plist->trie;
	while (1) {
		for (pentry = table->entries[*byte].up_chain; pentry;
		     pentry = pentry->next_best) {
			if (pbest && pbest->seq < pentry->seq)
				continue;
			if (prefix_list_entry_match(pentry, p))
				pbest = pentry;
		}

		if (validbits <= PLC_BITS)
			break;
		validbits -= PLC_BITS;

		if (--depth) {
			if (!table->entries[*byte].next_table)
				break;

			table = table->entries[*byte].next_table;
			byte++;
			continue;
		}

		for (pentry = table->entries[*byte].final_chain; pentry;
		     pentry = pentry->next_best) {
			if (pbest && pbest->seq < pentry->seq)
				continue;
			if (prefix_list_entry_match(pentry, p))
				pbest = pentry;
		}
		break;
	}

	return pbest ? pbest->type : PREFIX_DENY;
}

/* Return 1 when plist already include pentry policy. */
static struct prefix_list_entry *
prefix_entry_dup_check(struct prefix_list *plist, struct prefix_list_entry *new)
{
	size_t depth, maxdepth = trie_depth(plist);
	uint8_t byte, *bytes = new->prefix.u.val;
	size_t validbits = new->prefix.prefixlen;
	struct pltrie_table *table;
	struct prefix_list_entry *pentry;
	int64_t seq = 0;

	if (new->seq == -1)
		seq = prefix_new_seq_get(plist);
	else
		seq = new->seq;

	table = plist->trie;
	for (depth = 0; validbits > PLC_BITS && depth < maxdepth - 1; depth++) {
		byte = bytes[depth];
		if (!table->entries[byte].next_table)
			return NULL;

		table = table->entries[byte].next_table;
		validbits -= PLC_BITS;
	}

	byte = bytes[depth];
	if (validbits > PLC_BITS)
		pentry = table->entries[byte].final_chain;
	else
		pentry = table->entries[byte].up_chain;

	for (; pentry; pentry = pentry->next_best) {
		if (prefix_same(&pentry->prefix, &new->prefix)
		    && pentry->type == new->type && pentry->le == new->le
		    && pentry->ge == new->ge && pentry->seq != seq)
			return pentry;
	}
	return NULL;
}

int prefix_bgp_orf_set(char *name, afi_t afi, struct orf_prefix *orfp,
		       int permit, int set)
{
	struct prefix_list *plist;
	struct prefix_list_entry *pentry;

	/* ge and le value check */
	if (orfp->ge && orfp->ge < orfp->p.prefixlen)
		return CMD_WARNING_CONFIG_FAILED;
	if (orfp->le && orfp->le < orfp->p.prefixlen)
		return CMD_WARNING_CONFIG_FAILED;
	if (orfp->le && orfp->ge > orfp->le)
		return CMD_WARNING_CONFIG_FAILED;

	if (orfp->ge && orfp->le == (afi == AFI_IP ? 32 : 128))
		orfp->le = 0;

	plist = prefix_list_get(afi, name);
	if (!plist)
		return CMD_WARNING_CONFIG_FAILED;

	apply_mask(&orfp->p);

	if (set) {
		pentry = prefix_list_entry_make(&orfp->p, (permit ? PREFIX_PERMIT : PREFIX_DENY),
						orfp->seq, orfp->le, orfp->ge);

		if (prefix_entry_dup_check(plist, pentry)) {
			prefix_list_entry_free(pentry);
			return CMD_WARNING_CONFIG_FAILED;
		}

		prefix_list_entry_add(plist, pentry);
	} else {
		pentry = prefix_list_entry_lookup(
			plist, &orfp->p, (permit ? PREFIX_PERMIT : PREFIX_DENY),
			orfp->seq, orfp->le, orfp->ge);

		if (!pentry)
			return CMD_WARNING_CONFIG_FAILED;

		policy_object_edit(&plist->obj, pentry, NULL);
		/* a filter without entries is none */
		if (!plist->head)
			prefix_list_delete(plist);
	}

	return CMD_SUCCESS;
}

void prefix_bgp_orf_remove_all(afi_t afi, char *name)
{
	struct prefix_list *plist;

	plist = prefix_bgp_orf_lookup(afi, name);
	if (plist)
		prefix_list_delete(plist);
}

/* return prefix count */
int prefix_bgp_show_prefix_list(struct vty *vty, afi_t afi, char *name,
				bool use_json)
{
	struct prefix_list *plist;
	struct prefix_list_entry *pentry;
	json_object *json = NULL;
	json_object *json_prefix = NULL;
	json_object *json_list = NULL;

	plist = prefix_bgp_orf_lookup(afi, name);
	if (!plist)
		return 0;

	if (!vty)
		return plist->count;

	if (use_json) {
		json = json_object_new_object();
		json_prefix = json_object_new_object();

		json_object_int_add(json_prefix, "prefixListCounter",
				    plist->count);
		json_object_string_add(json_prefix, "prefixListName",
				       plist->name);

		for (pentry = plist->head; pentry; pentry = pentry->next) {
			json_list = json_object_new_object();

			json_object_int_add(json_list, "seq", pentry->seq);
			json_object_string_add(json_list, "seqPrefixListType",
					       prefix_list_type_str(pentry));

			if (pentry->ge)
				json_object_int_add(json_list, "ge",
						    pentry->ge);
			if (pentry->le)
				json_object_int_add(json_list, "le",
						    pentry->le);

			json_object_object_addf(json_prefix, json_list, "%pFX", &pentry->prefix);
		}
		if (afi == AFI_IP)
			json_object_object_add(json, "ipPrefixList",
					       json_prefix);
		else
			json_object_object_add(json, "ipv6PrefixList",
					       json_prefix);

		vty_json(vty, json);
	} else {
		vty_out(vty, "ip%s prefix-list %s: %d entries\n",
			afi == AFI_IP ? "" : "v6", plist->name, plist->count);

		for (pentry = plist->head; pentry; pentry = pentry->next) {
			struct prefix *p = &pentry->prefix;

			vty_out(vty, "   seq %" PRId64 " %s %pFX", pentry->seq,
				prefix_list_type_str(pentry), p);

			if (pentry->ge)
				vty_out(vty, " ge %d", pentry->ge);
			if (pentry->le)
				vty_out(vty, " le %d", pentry->le);

			vty_out(vty, "\n");
		}
	}
	return plist->count;
}

void prefix_list_reset(void)
{
	struct prefix_list *plist;

	while ((plist = prefix_list_first(AFI_IP)) || (plist = prefix_list_first(AFI_IP6)))
		prefix_list_delete(plist);
}
