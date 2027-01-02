// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * A kernel device's record by its index, without I/O.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/zebra_evpn_device.h"

int64_t zevpn_dev_next(int64_t *counter)
{
	if (*counter == INT64_MAX)
		return 0;
	return ++*counter;
}

static bool kind_has_typed_link(enum zebra_iftype kind)
{
	switch (kind) {
	case ZEBRA_IF_VXLAN:
	case ZEBRA_IF_GRE:
	case ZEBRA_IF_GRETAP:
	case ZEBRA_IF_IP6GRE:
	case ZEBRA_IF_IP6GRETAP:
		return true;
	case ZEBRA_IF_OTHER:
	case ZEBRA_IF_VRF:
	case ZEBRA_IF_BRIDGE:
	case ZEBRA_IF_VLAN:
	case ZEBRA_IF_MACVLAN:
	case ZEBRA_IF_VETH:
	case ZEBRA_IF_BOND:
	case ZEBRA_IF_DUMMY:
		break;
	}
	return false;
}

void zevpn_dev_lower_link(const struct zevpn_dev_event *event, enum zevpn_link_state *state,
			  ifindex_t *link)
{
	ifindex_t index;

	*link = 0;
	if (event->link_other_ns) {
		*state = ZEVPN_LINK_OTHER_NS;
		return;
	}
	if (kind_has_typed_link(event->kind)) {
		if (!event->typed_link_read) {
			*state = ZEVPN_LINK_UNKNOWN;
			return;
		}
		index = event->typed_link;
	} else
		index = event->generic_link;
	if (index == 0) {
		*state = ZEVPN_LINK_NONE;
		return;
	}
	*state = ZEVPN_LINK_INDEX;
	*link = index;
}

/* The attachment a NEW names, its number not yet given */
static struct zevpn_dev_attachment candidate(ifindex_t master, int64_t master_incarnation)
{
	struct zevpn_dev_attachment a = { .master = master };

	if (master == 0)
		a.state = ZEVPN_MASTER_NONE;
	else if (master_incarnation) {
		a.state = ZEVPN_MASTER_BOUND;
		a.incarnation = master_incarnation;
	} else
		a.state = ZEVPN_MASTER_UNSEEN;
	return a;
}

static bool attachment_same(const struct zevpn_dev_attachment *a,
			    const struct zevpn_dev_attachment *b)
{
	return a->master == b->master && a->state == b->state && a->incarnation == b->incarnation;
}

/* The facts an install replaces; identity, startup mark and attachment are the caller's */
static void take_facts(struct zevpn_dev_record *r, const struct zevpn_dev_event *event)
{
	strlcpy(r->name, event->name, sizeof(r->name));
	r->kind = event->kind;
	r->slave_type = event->slave_type;
	r->flags = event->flags;
	zevpn_dev_lower_link(event, &r->link_state, &r->link);
	r->facts = event->facts;
}

static uint32_t fact_changes(const struct zevpn_link_facts *a, const struct zevpn_link_facts *b)
{
	uint32_t changes = 0;

	if (a->mac_fact != b->mac_fact || memcmp(&a->mac, &b->mac, sizeof(a->mac)))
		changes |= ZEVPN_DEV_CHG_MAC;
	if (a->vlan_id_fact != b->vlan_id_fact || a->vlan_id != b->vlan_id)
		changes |= ZEVPN_DEV_CHG_VLAN_ID;
	if (a->filtering != b->filtering)
		changes |= ZEVPN_DEV_CHG_FILTERING;
	if (a->vxlan_mode != b->vxlan_mode)
		changes |= ZEVPN_DEV_CHG_VXLAN_MODE;
	if (a->vni_fact != b->vni_fact || a->vni != b->vni)
		changes |= ZEVPN_DEV_CHG_VNI;
	if (a->source_fact != b->source_fact || !ipaddr_is_same(&a->source, &b->source))
		changes |= ZEVPN_DEV_CHG_SOURCE;
	if (a->udp_port_fact != b->udp_port_fact || a->udp_port != b->udp_port)
		changes |= ZEVPN_DEV_CHG_UDP_PORT;
	if (a->remote_fact != b->remote_fact || a->remote.s_addr != b->remote.s_addr)
		changes |= ZEVPN_DEV_CHG_REMOTE;
	return changes;
}

static uint32_t changes_of(const struct zevpn_dev_record *before,
			   const struct zevpn_dev_record *after)
{
	uint32_t changes = fact_changes(&before->facts, &after->facts);

	if (!attachment_same(&before->attachment, &after->attachment))
		changes |= ZEVPN_DEV_CHG_ATTACHMENT;
	if (before->kind != after->kind)
		changes |= ZEVPN_DEV_CHG_KIND;
	if (strcmp(before->name, after->name))
		changes |= ZEVPN_DEV_CHG_NAME;
	if (before->slave_type != after->slave_type)
		changes |= ZEVPN_DEV_CHG_SLAVE_TYPE;
	if (before->flags != after->flags)
		changes |= ZEVPN_DEV_CHG_FLAGS;
	if (before->link_state != after->link_state || before->link != after->link)
		changes |= ZEVPN_DEV_CHG_LINK;
	return changes;
}

static enum zevpn_dev_class class_of(uint32_t changes)
{
	if (changes & ZEVPN_DEV_CHG_ATTACHMENT)
		return ZEVPN_DEV_ATTACHMENT;
	if (changes & ZEVPN_DEV_CHG_KIND)
		return ZEVPN_DEV_KIND;
	if (changes & ZEVPN_DEV_CHG_NAME)
		return ZEVPN_DEV_RENAMED;
	if (changes)
		return ZEVPN_DEV_UPDATED;
	return ZEVPN_DEV_UNCHANGED;
}

static void make(struct zevpn_dev_out *out, int64_t master_incarnation,
		 const struct zevpn_dev_event *event)
{
	struct zevpn_dev_record *r = &out->record;

	/* both counters are checked before either gives a value */
	if (out->counters.incarnation == INT64_MAX || out->counters.attachment == INT64_MAX) {
		out->dev_class = ZEVPN_DEV_EXHAUSTED;
		return;
	}
	memset(r, 0, sizeof(*r));
	r->ifindex = event->ifindex;
	r->incarnation = zevpn_dev_next(&out->counters.incarnation);
	r->made_at_startup = event->startup;
	take_facts(r, event);
	r->attachment = candidate(event->master, master_incarnation);
	r->attachment.number = zevpn_dev_next(&out->counters.attachment);
	out->has_record = true;
	out->dev_class = ZEVPN_DEV_MADE;
	out->action = ZEVPN_DEV_ACT_RESOLVE;
	out->action_ifindex = r->ifindex;
	out->action_incarnation = r->incarnation;
}

static void renew(struct zevpn_dev_out *out, const struct zevpn_dev_record *record,
		  int64_t master_incarnation, const struct zevpn_dev_event *event)
{
	struct zevpn_dev_record next = *record;
	struct zevpn_dev_attachment a = candidate(event->master, master_incarnation);
	bool same = attachment_same(&a, &record->attachment);

	if (!same && out->counters.attachment == INT64_MAX) {
		/* the record stays as it was, every field of it */
		out->dev_class = ZEVPN_DEV_EXHAUSTED;
		return;
	}
	a.number = same ? record->attachment.number : zevpn_dev_next(&out->counters.attachment);
	take_facts(&next, event);
	next.attachment = a;
	out->changes = changes_of(record, &next);
	out->dev_class = class_of(out->changes);
	out->record = next;
}

struct zevpn_dev_out zevpn_dev_step(bool terminated, const struct zevpn_dev_record *record,
				    int64_t master_incarnation, struct zevpn_dev_counters counters,
				    const struct zevpn_dev_event *event)
{
	struct zevpn_dev_out out = { .counters = counters };
	bool authoritative = event->family == AF_UNSPEC && event->op != ZEVPN_DEV_OP_UPDATE;

	if (record) {
		out.has_record = true;
		out.record = *record;
	}

	if (terminated) {
		out.dev_class = ZEVPN_DEV_REFUSED;
		return out;
	}
	if (event->ifindex <= 0) {
		out.dev_class = ZEVPN_DEV_INVALID;
		return out;
	}
	if (!authoritative) {
		out.dev_class = ZEVPN_DEV_IGNORED;
		return out;
	}

	if (event->op == ZEVPN_DEV_OP_DELETE) {
		out.dev_class = record ? ZEVPN_DEV_ENDED : ZEVPN_DEV_UNKNOWN_DELETE;
		out.has_record = false;
		memset(&out.record, 0, sizeof(out.record));
		out.action = ZEVPN_DEV_ACT_INVALIDATE;
		out.action_ifindex = event->ifindex;
		return out;
	}

	if (event->master < 0 || event->master == event->ifindex) {
		out.dev_class = ZEVPN_DEV_INVALID;
		return out;
	}
	if (record)
		renew(&out, record, master_incarnation, event);
	else
		make(&out, master_incarnation, event);
	return out;
}

enum zevpn_dev_action zevpn_dev_terminate(bool terminated)
{
	return terminated ? ZEVPN_DEV_ACT_NONE : ZEVPN_DEV_ACT_CLEAR_TABLE;
}

struct zevpn_dev_attachment zevpn_dev_resolve(struct zevpn_dev_attachment attachment,
					      int64_t incarnation)
{
	if (attachment.state == ZEVPN_MASTER_UNSEEN) {
		attachment.state = ZEVPN_MASTER_BOUND;
		attachment.incarnation = incarnation;
	}
	return attachment;
}

struct zevpn_dev_attachment zevpn_dev_invalidate(struct zevpn_dev_attachment attachment)
{
	if (attachment.state == ZEVPN_MASTER_UNSEEN)
		attachment.state = ZEVPN_MASTER_LOST;
	return attachment;
}

const char *zevpn_dev_class_name(enum zevpn_dev_class dev_class)
{
	switch (dev_class) {
	case ZEVPN_DEV_MADE:
		return "made";
	case ZEVPN_DEV_ENDED:
		return "ended";
	case ZEVPN_DEV_ATTACHMENT:
		return "attachment";
	case ZEVPN_DEV_KIND:
		return "kind";
	case ZEVPN_DEV_RENAMED:
		return "renamed";
	case ZEVPN_DEV_UPDATED:
		return "updated";
	case ZEVPN_DEV_UNCHANGED:
		return "unchanged";
	case ZEVPN_DEV_UNKNOWN_DELETE:
		return "unknownDelete";
	case ZEVPN_DEV_IGNORED:
		return "ignored";
	case ZEVPN_DEV_INVALID:
		return "invalid";
	case ZEVPN_DEV_EXHAUSTED:
		return "exhausted";
	case ZEVPN_DEV_REFUSED:
		return "refused";
	}
	return "unknown";
}
