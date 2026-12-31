// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The administrative state of a link in the kernel: the one writer of it
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <linux/if.h>
#include <linux/if_bonding.h>
#include <linux/if_link.h>
#include <linux/rtnetlink.h>

#include "json.h"
#include "monotime.h"
#include "vty.h"
#include "lib/netlink_parser.h"

#include "zebra/debug.h"
#include "zebra/interface.h"
#include "zebra/kernel_netlink.h"
#include "zebra/zebra_admin_if.h"
#include "zebra/zebra_evpn_mh.h"
#include "zebra/zebra_evpn_mh_dp.h"
#include "zebra/zebra_evpn_mh_hold_if.h"
#include "zebra/zebra_evpn_mh_rise.h"
#include "zebra/zebra_ns.h"
#include "zebra/zebra_router.h"

/* The mark: a second name of the device. ip link shows it as an altname. */
#define ADMIN_MARK "frr-held-"
/* That the port of a segment has served, zebra/zebra_evpn_mh_hold.h */
#define SERVED_MARK "frr-served-"

static bool admin_started;

struct admin_link {
	const struct interface *ifp;
	struct zebra_admin_reading reading;
	bool served;  /* it has SERVED_MARK */
	bool partner; /* it is in a bond with LACP and hears one */
	bool host_takes;  /* and the bond gives it frames, which that one takes */
	bool host_sends;  /* and that one sends by it */
	bool hear_each_other; /* and that one hears it too, by what was said on this link */
	bool hear_unread;     /* the answer does not say that */
	bool host_unread; /* the answer does not say whether there is one, or whether it sends */
	bool carrier;
};

struct admin_msg {
	struct nlmsghdr n;
	struct ifinfomsg ifi;
	char buf[256];
};

static int64_t admin_now(void)
{
	struct timeval tv;

	monotime(&tv);
	return (int64_t)tv.tv_sec * 1000 + tv.tv_usec / 1000;
}

/* 0, or the errno. */
static int admin_talk(const struct interface *ifp, struct admin_msg *msg, uint16_t type,
		      netlink_parse_filter_t filter, void *arg)
{
	struct zebra_ns *zns = zebra_ns_get();
	int err = 0;

	if (zns->netlink_cmd.sock < 0)
		return ENOTCONN;
	msg->n.nlmsg_type = type;
	msg->n.nlmsg_flags |= NLM_F_REQUEST;
	msg->n.nlmsg_pid = zns->netlink_cmd.snl.nl_pid;
	msg->ifi.ifi_index = ifp->ifindex;
	if (netlink_talk(filter, &msg->n, NETLINK_EXPECT_ONE, &zns->netlink_cmd, zns, false, arg,
			 &err) < 0 ||
	    err)
		return err ? abs(err) : EIO;
	return 0;
}

/* The kind of a device or of its master, in what the kernel said of it. */
static bool admin_is_kind(const struct rtattr *a, const char *kind)
{
	size_t size = strlen(kind) + 1;

	return a && RTA_PAYLOAD(a) >= size && !memcmp(RTA_DATA(a), kind, size);
}

static bool admin_read_u32(const struct rtattr *a, uint32_t *value)
{
	if (!a || RTA_PAYLOAD(a) < sizeof(*value))
		return false;
	memcpy(value, RTA_DATA(a), sizeof(*value));
	return true;
}

static void admin_mark_name(const struct interface *ifp, const char *kind, char *name, size_t size)
{
	snprintfrr(name, size, "%s%d", kind, ifp->ifindex);
}

/* A name like it with another number is somebody else's. */
static bool admin_read_mark(const struct interface *ifp, struct rtattr *names, const char *kind)
{
	char mark[ALTIFNAMSIZ];
	struct rtattr *a = RTA_DATA(names);
	int len = RTA_PAYLOAD(names);

	admin_mark_name(ifp, kind, mark, sizeof(mark));
	for (; RTA_OK(a, len); a = RTA_NEXT(a, len)) {
		if ((a->rta_type & NLA_TYPE_MASK) == IFLA_ALT_IFNAME &&
		    RTA_PAYLOAD(a) == strlen(mark) + 1 &&
		    !memcmp(RTA_DATA(a), mark, strlen(mark) + 1))
			return true;
	}
	return false;
}

/*
 * zebra has the link in the bond or the bridge that the kernel has it in. For as
 * long as it has not, a message is on its way, or the bond is not read yet.
 */
static bool admin_read_placed(const struct interface *ifp, struct rtattr *const *tb,
			      struct rtattr *const *info)
{
	const struct zebra_if *zif = ifp->info;
	const struct interface *bond_if = zif->bondslave_info.bond_if;
	ifindex_t bond = IFINDEX_INTERNAL, bridge = IFINDEX_INTERNAL;
	uint32_t master;

	if (admin_read_u32(tb[IFLA_MASTER], &master)) {
		if (admin_is_kind(info[IFLA_INFO_SLAVE_KIND], "bond"))
			bond = master;
		else if (admin_is_kind(info[IFLA_INFO_SLAVE_KIND], "bridge"))
			bridge = master;
	}
	return bond == (bond_if ? bond_if->ifindex : IFINDEX_INTERNAL) &&
	       bridge == zif->brslave_info.bridge_ifindex;
}

/* What the bond has seen of a member that is down. Only LACP tells of its port's state. */
static enum zebra_admin_loss admin_read_loss(struct rtattr *const *info)
{
	struct rtattr *slave[IFLA_BOND_SLAVE_MAX + 1] = {};

	if (!admin_is_kind(info[IFLA_INFO_SLAVE_KIND], "bond") || !info[IFLA_INFO_SLAVE_DATA])
		return ZEBRA_ADMIN_LOSS_SEEN;
	netlink_parse_rtattr_nested(slave, IFLA_BOND_SLAVE_MAX, info[IFLA_INFO_SLAVE_DATA]);
	if (!slave[IFLA_BOND_SLAVE_AD_ACTOR_OPER_PORT_STATE] ||
	    !slave[IFLA_BOND_SLAVE_MII_STATUS] ||
	    RTA_PAYLOAD(slave[IFLA_BOND_SLAVE_MII_STATUS]) < sizeof(uint8_t))
		return ZEBRA_ADMIN_LOSS_SEEN;
	/* the kernel's BOND_LINK_UP and BOND_LINK_FAIL, then come DOWN and BACK */
	switch (*(uint8_t *)RTA_DATA(slave[IFLA_BOND_SLAVE_MII_STATUS])) {
	case 0:
		return ZEBRA_ADMIN_LOSS_UNSEEN;
	case 1:
		return ZEBRA_ADMIN_LOSS_DELAYED;
	}
	return ZEBRA_ADMIN_LOSS_SEEN;
}

/* The LACP state of a member that has a carrier. */
static void admin_read_lacp(struct rtattr *const *info, struct admin_link *link)
{
	struct rtattr *slave[IFLA_BOND_SLAVE_MAX + 1] = {};
	const struct rtattr *a;
	uint8_t state, host = 0;

	if (!admin_is_kind(info[IFLA_INFO_SLAVE_KIND], "bond"))
		return;
	link->host_unread = link->hear_unread = true;
	if (!info[IFLA_INFO_SLAVE_DATA])
		return;
	netlink_parse_rtattr_nested(slave, IFLA_BOND_SLAVE_MAX, info[IFLA_INFO_SLAVE_DATA]);
	a = slave[IFLA_BOND_SLAVE_AD_ACTOR_OPER_PORT_STATE];
	if (!a || RTA_PAYLOAD(a) < sizeof(state))
		return;
	state = *(uint8_t *)RTA_DATA(a);
	/* the bonding driver speaks for itself while it hears nobody, and says so with these */
	link->partner = !CHECK_FLAG(state, LACP_STATE_DEFAULTED | LACP_STATE_EXPIRED);
	a = slave[IFLA_BOND_SLAVE_AD_PARTNER_OPER_PORT_STATE];
	link->host_unread = link->partner && (!a || RTA_PAYLOAD(a) < sizeof(uint16_t));
	if (a && RTA_PAYLOAD(a) >= sizeof(uint16_t))
		host = *(uint16_t *)RTA_DATA(a);
	link->host_takes = CHECK_FLAG(state, LACP_STATE_DISTRIBUTING) &&
			   CHECK_FLAG(host, LACP_STATE_COLLECTING);
	link->host_sends = link->partner && CHECK_FLAG(host, LACP_STATE_DISTRIBUTING);
	/* until the bond uses the link (updelay) its states are those of the last time that it did */
	a = slave[IFLA_BOND_SLAVE_MII_STATUS];
	link->hear_unread = link->host_unread || !a || RTA_PAYLOAD(a) < sizeof(uint8_t);
	link->hear_each_other = !link->hear_unread && *(uint8_t *)RTA_DATA(a) == 0 &&
				zevpn_rise_hear_each_other(state, host);
}

static int admin_look_answer(struct nlmsghdr *h, int startup, void *arg)
{
	struct admin_link *link = arg;
	struct ifinfomsg *ifi = NLMSG_DATA(h);
	struct rtattr *tb[IFLA_MAX + 1], *info[IFLA_INFO_MAX + 1] = {};
	int len = h->nlmsg_len - NLMSG_LENGTH(sizeof(*ifi));

	if (h->nlmsg_type != RTM_NEWLINK || len < 0 || ifi->ifi_index != link->ifp->ifindex)
		return 0;
	netlink_parse_rtattr(tb, IFLA_MAX, IFLA_RTA(ifi), len);
	if (tb[IFLA_LINKINFO])
		netlink_parse_rtattr_nested(info, IFLA_INFO_MAX, tb[IFLA_LINKINFO]);
	link->reading.ok = true;
	link->reading.up = !!(ifi->ifi_flags & IFF_UP);
	if (tb[IFLA_PROP_LIST]) {
		link->reading.mark = admin_read_mark(link->ifp, tb[IFLA_PROP_LIST], ADMIN_MARK);
		link->served = admin_read_mark(link->ifp, tb[IFLA_PROP_LIST], SERVED_MARK);
	}
	link->reading.placed = admin_read_placed(link->ifp, tb, info);
	link->reading.loss = admin_read_loss(info);
	link->carrier = CHECK_FLAG(ifi->ifi_flags, IFF_LOWER_UP);
	link->reading.carrier = link->carrier;
	if (link->carrier)
		admin_read_lacp(info, link);
	return 0;
}

static struct admin_link admin_look(const struct interface *ifp)
{
	struct admin_link link = { .ifp = ifp };
	struct admin_msg msg = { .n.nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg)) };

	if (admin_talk(ifp, &msg, RTM_GETLINK, admin_look_answer, &link))
		return (struct admin_link){ .ifp = ifp };
	if (link.reading.ok) {
		zebra_evpn_mh_dp_trace_seen(ifp->ifindex, ZEVPN_TRACE_HELD, link.reading.mark);
		zebra_evpn_mh_dp_trace_seen(ifp->ifindex, ZEVPN_TRACE_SERVED, link.served);
	}
	return link;
}

struct admin_bond {
	bool carrier;
	bool monitors; /* it looks at the links of its members, by itself or with ARP */
	bool lacp;
};

static int admin_bond_answer(struct nlmsghdr *h, int startup, void *arg)
{
	struct admin_bond *bond = arg;
	struct ifinfomsg *ifi = NLMSG_DATA(h);
	struct rtattr *tb[IFLA_MAX + 1], *info[IFLA_INFO_MAX + 1] = {};
	struct rtattr *data[IFLA_BOND_MAX + 1] = {};
	int len = h->nlmsg_len - NLMSG_LENGTH(sizeof(*ifi));
	uint32_t miimon, arp_interval;

	if (h->nlmsg_type != RTM_NEWLINK || len < 0)
		return 0;
	netlink_parse_rtattr(tb, IFLA_MAX, IFLA_RTA(ifi), len);
	if (tb[IFLA_LINKINFO])
		netlink_parse_rtattr_nested(info, IFLA_INFO_MAX, tb[IFLA_LINKINFO]);
	if (!admin_is_kind(info[IFLA_INFO_KIND], "bond") || !info[IFLA_INFO_DATA])
		return 0;
	netlink_parse_rtattr_nested(data, IFLA_BOND_MAX, info[IFLA_INFO_DATA]);
	bond->carrier = CHECK_FLAG(ifi->ifi_flags, IFF_LOWER_UP);
	bond->lacp = data[IFLA_BOND_MODE] &&
		     RTA_PAYLOAD(data[IFLA_BOND_MODE]) >= sizeof(uint8_t) &&
		     *(uint8_t *)RTA_DATA(data[IFLA_BOND_MODE]) == BOND_MODE_8023AD;
	if (admin_read_u32(data[IFLA_BOND_MIIMON], &miimon) &&
	    admin_read_u32(data[IFLA_BOND_ARP_INTERVAL], &arp_interval))
		bond->monitors = miimon || arp_interval;
	return 0;
}

bool zebra_if_bond_can_pass(const struct interface *ifp, bool members)
{
	struct admin_msg msg = { .n.nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg)) };
	struct admin_bond bond = { .carrier = true, .monitors = true };

	(void)admin_talk(ifp, &msg, RTM_GETLINK, admin_bond_answer, &bond);
	return members ? bond.monitors : bond.carrier;
}

struct zebra_if_lacp zebra_if_bond_speaks_lacp(const struct zebra_if *port)
{
	struct admin_msg msg = { .n.nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg)) };
	struct zebra_if_lacp lacp = {};
	struct admin_bond bond = {};

	lacp.unknown = admin_talk(port->ifp, &msg, RTM_GETLINK, admin_bond_answer, &bond);
	lacp.speaks = !lacp.unknown && bond.lacp;
	return lacp;
}

struct zebra_if_lacp zebra_if_bond_lacp(const struct zebra_if *port)
{
	struct zebra_if_lacp lacp = zebra_if_bond_speaks_lacp(port);
	const struct zebra_if *link = NULL;
	struct admin_link now;
	bool unread;

	if (!lacp.speaks)
		return lacp;
	while ((link = zebra_evpn_port_link_next(port, link))) {
		now = admin_look(link->ifp);
		unread = !now.reading.ok || now.host_unread;
		lacp.partner |= now.partner || unread;
		lacp.partner_said |= now.partner;
		lacp.partner_unread |= unread && !now.partner;
		lacp.host_takes |= now.host_takes;
		lacp.host_sends |= now.host_sends || unread;
		lacp.hear_each_other |= now.hear_each_other;
		lacp.hear_unread |= !now.reading.ok || now.hear_unread;
	}
	return lacp;
}

void zebra_if_links_down(const struct zebra_if *port, bool *down, bool *no_link)
{
	const struct zebra_if *link = NULL;
	struct admin_link now;

	*down = *no_link = true;
	while ((link = zebra_evpn_port_link_next(port, link))) {
		now = admin_look(link->ifp);
		*down &= now.reading.ok && !now.reading.up;
		*no_link &= now.reading.ok && !(now.reading.up && now.carrier);
	}
}

static int admin_write_mark(const struct interface *ifp, bool on, enum zevpn_trace what)
{
	struct admin_msg msg = { .n.nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg)) };
	char name[ALTIFNAMSIZ];
	struct rtattr *names;

	admin_mark_name(ifp, what == ZEVPN_TRACE_SERVED ? SERVED_MARK : ADMIN_MARK, name,
			sizeof(name));
	msg.n.nlmsg_flags = NLM_F_ACK | (on ? NLM_F_CREATE | NLM_F_EXCL | NLM_F_APPEND : 0);
	names = nl_attr_nest(&msg.n, sizeof(msg), IFLA_PROP_LIST | NLA_F_NESTED);
	if (!names || !nl_attr_put(&msg.n, sizeof(msg), IFLA_ALT_IFNAME, name, strlen(name) + 1))
		return EMSGSIZE;
	nl_attr_nest_end(&msg.n, names);
	if (on)
		zebra_evpn_mh_dp_trace_written(ifp->ifindex, what);
	return admin_talk(ifp, &msg, on ? RTM_NEWLINKPROP : RTM_DELLINKPROP, netlink_talk_filter,
			  NULL);
}

struct zebra_if_marks zebra_if_marks(const struct zebra_if *port)
{
	const struct zebra_if *link = zebra_evpn_port_link_next(port, NULL);
	struct zebra_if_marks marks = { .down = link };
	struct admin_link now = admin_look(port->ifp);

	marks.served = now.served;
	for (; link; link = zebra_evpn_port_link_next(port, link)) {
		if (link != port)
			now = admin_look(link->ifp);
		marks.held |= now.reading.mark;
		marks.carrier |= now.carrier;
		marks.down &= now.reading.ok && !now.reading.up;
	}
	return marks;
}

int zebra_if_served_set(const struct interface *ifp, bool on)
{
	struct admin_link link;

	/* a device that is gone took it along */
	if (ifp->ifindex == IFINDEX_INTERNAL)
		return 0;
	link = admin_look(ifp);
	if (!link.reading.ok)
		return EIO;
	if (link.served == on)
		return 0;
	return admin_write_mark(ifp, on, ZEVPN_TRACE_SERVED);
}

/* The one flag alone: what zebra has of the others can be old. */
static int admin_write_link(const struct interface *ifp, bool up)
{
	struct admin_msg msg = {
		.n.nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg)),
		.n.nlmsg_flags = NLM_F_ACK,
		.ifi.ifi_flags = up ? IFF_UP : 0,
		.ifi.ifi_change = IFF_UP,
	};

	return admin_talk(ifp, &msg, RTM_SETLINK, netlink_talk_filter, NULL);
}

static const char *admin_op_str(enum zebra_admin_op op)
{
	switch (op) {
	case ZEBRA_ADMIN_MARK:
		return "mark the link as held";
	case ZEBRA_ADMIN_UNMARK:
		return "take the mark off the link";
	case ZEBRA_ADMIN_DOWN:
		return "set the link down";
	case ZEBRA_ADMIN_UP:
		return "set the link up";
	case ZEBRA_ADMIN_NOTHING:
	case ZEBRA_ADMIN_LOOK:
		break;
	}
	return "do nothing";
}

static int admin_write(const struct interface *ifp, enum zebra_admin_op op)
{
	const struct zebra_if *zif = ifp->info;
	int err;

	if (op == ZEBRA_ADMIN_MARK || op == ZEBRA_ADMIN_UNMARK)
		err = admin_write_mark(ifp, op == ZEBRA_ADMIN_MARK, ZEVPN_TRACE_HELD);
	else
		err = admin_write_link(ifp, op == ZEBRA_ADMIN_UP);
	/* a try that fails again says no more than the one before */
	if (err && err != zif->admin.error)
		zlog_warn("interface %s(%u): cannot %s: %s", ifp->name, ifp->ifindex,
			  admin_op_str(op), safe_strerror(err));
	else if (IS_ZEBRA_DEBUG_KERNEL)
		zlog_debug("interface %s(%u): %s: %s", ifp->name, ifp->ifindex, admin_op_str(op),
			   err ? safe_strerror(err) : "done");
	return err;
}

static void admin_event(struct interface *ifp, const struct zebra_admin_event *event);

static void admin_timer(struct event *t)
{
	const struct zebra_admin_event ev = { .type = ZEBRA_ADMIN_EV_TIMER };

	admin_event(EVENT_ARG(t), &ev);
}

static bool admin_starts_or_ends(void)
{
	return !admin_started || zebra_router_in_shutdown();
}

/* A port of a segment can have to stay down, and zebra may not know that yet. */
static bool admin_open_question(struct interface *ifp, enum zebra_admin_event_type type)
{
	if (type == ZEBRA_ADMIN_EV_LEFT)
		return false;
	return (IS_ZEBRA_IF_BOND_SLAVE(ifp) && admin_starts_or_ends()) ||
	       zebra_evpn_link_unjudged(ifp);
}

/* One event of ifp's record: what follows from it is carried out. */
static void admin_event(struct interface *ifp, const struct zebra_admin_event *event)
{
	struct zebra_if *zif = ifp->info;
	const struct zebra_admin_env env = {
		.device = ifp->ifindex != IFINDEX_INTERNAL,
		.open_question = admin_open_question(ifp, event->type),
		.starts_or_ends = admin_starts_or_ends(),
	};
	const bool beside = zebra_admin_holds_beside(&zif->admin, ZEBRA_ADMIN_SIGNAL);
	struct zebra_admin_event ev = *event;
	enum zebra_admin_op op;
	int64_t now;

	while ((op = zebra_admin_step(&zif->admin, &ev, &env, admin_now())) != ZEBRA_ADMIN_NOTHING) {
		if (op == ZEBRA_ADMIN_LOOK) {
			ev = (struct zebra_admin_event){ .type = ZEBRA_ADMIN_EV_READING,
							 .reading = admin_look(ifp).reading };
		} else {
			ev = (struct zebra_admin_event){ .type = ZEBRA_ADMIN_EV_DONE,
							 .error = admin_write(ifp, op) };
		}
	}

	event_cancel(&zif->admin_timer);
	now = admin_now();
	if (zif->admin.timer_at)
		event_add_timer_msec(zrouter.master, admin_timer, ifp,
				     MAX(zif->admin.timer_at - now, 0), &zif->admin_timer);
	/* whether its segment can serve the port stands on that */
	if (beside != zebra_admin_holds_beside(&zif->admin, ZEBRA_ADMIN_SIGNAL))
		zebra_evpn_link_held(ifp);
}

void zebra_if_admin_event(struct interface *ifp, enum zebra_admin_event_type type)
{
	const struct zebra_admin_event ev = { .type = type };

	/* its bond says nothing of it if it does not look at links */
	if (type == ZEBRA_ADMIN_EV_LINK) {
		zebra_l2_bond_member_told(ifp);
		/* protodown can have begun or ended */
		zebra_evpn_link_held(ifp);
	}
	/* every link is looked at when the start is over */
	if (type != ZEBRA_ADMIN_EV_FOUND || admin_started)
		admin_event(ifp, &ev);
}

static const char *admin_reason_str(enum zebra_admin_reason reason)
{
	switch (reason) {
	case ZEBRA_ADMIN_OPERATOR:
		return "shutdown";
	case ZEBRA_ADMIN_UNCOVERED:
		return "evpn-segment-not-covered";
	case ZEBRA_ADMIN_NO_BOND:
		return "evpn-segment-not-a-bond";
	case ZEBRA_ADMIN_START_DELAY:
		return "startup-delay";
	case ZEBRA_ADMIN_STOP:
		return "stop";
	case ZEBRA_ADMIN_UPLINKS:
		return "uplinks-down";
	case ZEBRA_ADMIN_SIGNAL:
		return "other-node-serves";
	case ZEBRA_ADMIN_REASONS:
		break;
	}
	return "unknown";
}

void zebra_if_admin_want(struct interface *ifp, enum zebra_admin_reason reason, bool on)
{
	const struct zebra_admin_event ev = { .type = ZEBRA_ADMIN_EV_WANT,
					      .reason = reason,
					      .on = on };
	const struct zebra_if *zif = ifp->info;
	bool before = zebra_admin_holds(&zif->admin);

	admin_event(ifp, &ev);
	if (before != zebra_admin_holds(&zif->admin))
		zlog_info("interface %s(%u): the link is %s (%s)", ifp->name, ifp->ifindex,
			  before ? "not held down any more" : "held down",
			  admin_reason_str(reason));
}

void zebra_if_admin_raise(struct interface *ifp)
{
	const struct zebra_if *zif = ifp->info;

	if (zif->shutdown != IF_ZEBRA_DATA_ON)
		zebra_if_admin_want(ifp, ZEBRA_ADMIN_OPERATOR, false);
}

static int admin_found(struct interface *ifp, void *arg)
{
	if (ifp->info)
		zebra_if_admin_event(ifp, ZEBRA_ADMIN_EV_FOUND);
	return ZNS_WALK_CONTINUE;
}

void zebra_if_admin_start(void)
{
	admin_started = true;
	/* before a link that the last zebra held goes up */
	zebra_evpn_mh_uplinks_judge();
	zebra_evpn_mh_hold_look();
	zebra_ns_ifp_walk_all(admin_found, NULL);
}

bool zebra_if_admin_started(void)
{
	return admin_started;
}

void zebra_if_admin_fini(struct interface *ifp)
{
	struct zebra_if *zif = ifp->info;

	event_cancel(&zif->admin_timer);
}

/* A hold took the link down that is over, and the filters of the port's segment are not seen */
static bool admin_waits(const struct interface *ifp)
{
	const struct zebra_if *zif = ifp->info;

	return zif->admin.held && !zif->admin.reasons && zebra_evpn_link_unjudged(ifp);
}

static const char admin_waits_str[] = "evpn-segment-not-closed-yet";

/* A segment closes the port from now on, so the hold is one that waits for its filters */
static const char *admin_reason_shown(const struct interface *ifp, enum zebra_admin_reason reason)
{
	return reason == ZEBRA_ADMIN_NO_BOND && zebra_evpn_link_unjudged(ifp)
		       ? admin_waits_str
		       : admin_reason_str(reason);
}

void zebra_if_admin_show(struct vty *vty, const struct interface *ifp)
{
	const struct zebra_if *zif = ifp->info;
	const char *sep = "";

	if (admin_waits(ifp))
		vty_out(vty, "  link held down: %s\n", admin_waits_str);
	if (!zebra_admin_holds(&zif->admin))
		return;
	vty_out(vty, "  link held down: ");
	for (enum zebra_admin_reason r = 0; r < ZEBRA_ADMIN_REASONS; r++) {
		if (!CHECK_FLAG(zif->admin.reasons, ZEBRA_ADMIN_BIT(r)))
			continue;
		vty_out(vty, "%s%s", sep, admin_reason_shown(ifp, r));
		sep = ", ";
	}
	if (zif->admin.error)
		vty_out(vty, " (last write failed: %s)", safe_strerror(zif->admin.error));
	vty_out(vty, "\n");
}

void zebra_if_admin_show_json(struct json_object *json, const struct interface *ifp)
{
	const struct zebra_if *zif = ifp->info;
	const bool waits = admin_waits(ifp);
	struct json_object *reasons;

	if (!waits && !zebra_admin_holds(&zif->admin))
		return;
	reasons = json_object_new_array();
	if (waits)
		json_object_array_add(reasons, json_object_new_string(admin_waits_str));
	for (enum zebra_admin_reason r = 0; r < ZEBRA_ADMIN_REASONS; r++)
		if (CHECK_FLAG(zif->admin.reasons, ZEBRA_ADMIN_BIT(r)))
			json_object_array_add(reasons,
					      json_object_new_string(admin_reason_shown(ifp, r)));
	json_object_object_add(json, "linkHeldDown", reasons);
	if (zif->admin.error)
		json_object_string_add(json, "linkHeldDownError", safe_strerror(zif->admin.error));
}
