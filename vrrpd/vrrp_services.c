// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * vrrpd as a backend of frr-services: the redundancy-mode vrrp sets.
 *
 * mgmtd sends the sets (their key, group-id, options and addresses), zebra
 * sends where each VRRP instance of a set runs (ZEBRA_SVC_VRRP_BINDING:
 * the SVI and the macvlan by ifindex, and for an IPv6 instance that elects
 * for the IPv4 addresses too, with ipv4/advertisement-family ipv6, the
 * macvlan of those). A set with a binding has a virtual
 * router on the SVI, marked as the set's (vr->services). Its instances
 * report every state to zebra (ZEBRA_SVC_VRRP_STATE) instead of asking
 * for protodown and router advertisements: zebra holds the set's devices
 * protodown unless the instance is master.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "darr.h"
#include "frrevent.h"
#include "if.h"
#include "memory.h"
#include "northbound.h"
#include "vrf.h"
#include "yang.h"
#include "zclient.h"

#include "vrrp.h"
#include "vrrp_debug.h"
#include "vrrp_services.h"
#include "vrrp_zebra.h"


DEFINE_MTYPE_STATIC(VRRPD, VRRP_SVC_SET, "frr-services vrrp set");

/* index of an instance family into the per-family arrays */
#define FAM_IDX(family) ((family) == AF_INET6)

/* What mgmtd configured of a vrrp set. */
struct vrrp_svc_config {
	uint8_t vrid;
	uint8_t version; /* of the IPv4 instance, after inheritance */
	uint8_t priority;
	bool preempt;
	uint16_t interval; /* centiseconds */
	bool checksum;
	bool enabled;
	bool v4_on_v6;		 /* ipv4/advertisement-family ipv6 */
	struct ipaddr *addrs[2]; /* darr per address family, the link-local first */
};

/*
 * A set of a bridge domain with its tenant: the bridge domain names its
 * tenant as a fixed value, one that names another is another bridge domain
 * with other sets. zebra's bindings and vrrpd's state reports carry the
 * whole key, so neither side takes the other's message for another set.
 */
struct vrrp_svc_set {
	struct zapi_svc_vrrp_key key; /* key.family unused */
	bool configured;
	bool seen; /* in the bridge domain entry being applied */
	struct vrrp_svc_config cfg;
	bool bound[2];
	struct zapi_svc_vrrp_binding bind[2];
	struct vrrp_vrouter *vr;
	/* why the set has no virtual router, "" with one */
	char why[ZAPI_SVC_REASON_SIZE];
	/* the state last sent to zebra, per instance family */
	bool sent[2];
	struct zapi_svc_vrrp_state state[2];
};

static struct vrrp_svc_set **vrrp_svc_sets; /* darr */
/* the devices zebra let go since vrrp_svc_wake() ran last, darr */
static ifindex_t *vrrp_svc_released;
/* vrrp_svc_wake(), after a virtual router went or zebra let a device go */
static struct event *vrrp_svc_t_wake;
static void vrrp_svc_wake(struct event *event);

/* a and b name the same set: bridge domain, tenant and set */
static bool vrrp_svc_same_set(const struct zapi_svc_vrrp_key *a, const struct zapi_svc_vrrp_key *b)
{
	return !strcmp(a->vpls, b->vpls) && !strcmp(a->tenant, b->tenant) &&
	       !strcmp(a->set, b->set);
}

struct vrrp_svc_set *vrrp_services_set_find(const char *vpls, const char *tenant, const char *set)
{
	struct vrrp_svc_set **i;

	darr_foreach_p (vrrp_svc_sets, i)
		if (!strcmp((*i)->key.vpls, vpls) && !strcmp((*i)->key.tenant, tenant) &&
		    !strcmp((*i)->key.set, set))
			return *i;
	return NULL;
}

static struct vrrp_svc_set *vrrp_svc_get(const char *vpls, const char *tenant, const char *set)
{
	struct vrrp_svc_set *s = vrrp_services_set_find(vpls, tenant, set);

	if (s)
		return s;
	s = XCALLOC(MTYPE_VRRP_SVC_SET, sizeof(*s));
	strlcpy(s->key.vpls, vpls, sizeof(s->key.vpls));
	strlcpy(s->key.tenant, tenant, sizeof(s->key.tenant));
	strlcpy(s->key.set, set, sizeof(s->key.set));
	*darr_append(vrrp_svc_sets) = s;
	return s;
}

static void vrrp_svc_config_clear(struct vrrp_svc_config *cfg)
{
	darr_free(cfg->addrs[0]);
	darr_free(cfg->addrs[1]);
	memset(cfg, 0, sizeof(*cfg));
}

static struct interface *vrrp_svc_if(ifindex_t ifindex)
{
	struct vrf *vrf;
	struct interface *ifp;

	if (!ifindex)
		return NULL;
	RB_FOREACH (vrf, vrf_name_head, &vrfs_by_name) {
		ifp = if_lookup_by_index(ifindex, vrf->vrf_id);
		if (ifp)
			return ifp;
	}
	return NULL;
}

/* A set has the device of ifindex: zebra named it as held, bound or not. */
static bool vrrp_svc_held(ifindex_t ifindex)
{
	struct vrrp_svc_set **s;

	darr_foreach_p (vrrp_svc_sets, s)
		for (int idx = 0; idx < 2; idx++)
			for (uint i = 0; i < (*s)->bind[idx].n_held; i++)
				if ((*s)->bind[idx].held[i] == ifindex)
					return true;
	return false;
}

bool vrrp_services_holds(const struct interface *ifp)
{
	return vrrp_svc_held(ifp->ifindex) && vrrp_svc_if(ifp->ifindex) == ifp;
}

/* ------------------------------------------------------------------ */
/* the state reports                                                  */
/* ------------------------------------------------------------------ */

static void vrrp_svc_report(struct vrrp_svc_set *s, int family)
{
	struct zapi_svc_vrrp_state st = {};
	const struct vrrp_router *r = NULL;
	int idx = FAM_IDX(family);

	st.key = s->key;
	st.key.family = family;
	/* the state is of the binding zebra sent last: zebra takes no other */
	st.generation = s->bind[idx].generation;
	if (s->vr)
		r = family == AF_INET6 ? s->vr->v6 : s->vr->v4;
	if (r && r->fsm.state == VRRP_STATE_MASTER)
		st.state = ZAPI_SVC_VRRP_MASTER;
	else if (r && r->fsm.state == VRRP_STATE_BACKUP)
		st.state = ZAPI_SVC_VRRP_BACKUP;
	else {
		st.state = ZAPI_SVC_VRRP_INITIALIZE;
		if (!s->configured)
			strlcpy(st.reason, "vrrpd has no configuration of the set",
				sizeof(st.reason));
		else if (!s->bound[idx])
			snprintfrr(st.reason, sizeof(st.reason), "not bound: %s",
				   s->bind[idx].reason);
		else if (s->why[0])
			strlcpy(st.reason, s->why, sizeof(st.reason));
		else if (!s->cfg.enabled)
			strlcpy(st.reason, "admin-state disable", sizeof(st.reason));
		else if (r && r->idle_reason)
			strlcpy(st.reason, r->idle_reason, sizeof(st.reason));
		else
			strlcpy(st.reason, "not started", sizeof(st.reason));
	}
	if (s->sent[idx] && s->state[idx].state == st.state &&
	    s->state[idx].generation == st.generation && !strcmp(s->state[idx].reason, st.reason))
		return;
	if (vrrp_zebra_svc_state_send(&st) != 0)
		return;
	s->state[idx] = st;
	s->sent[idx] = true;
}

/* Report both families of a set whose instance zebra bound or had bound. */
static void vrrp_svc_report_all(struct vrrp_svc_set *s)
{
	for (int idx = 0; idx < 2; idx++)
		if (s->bound[idx] || s->sent[idx] || s->bind[idx].key.family)
			vrrp_svc_report(s, idx ? AF_INET6 : AF_INET);
}

void vrrp_services_state_changed(struct vrrp_router *r)
{
	struct vrrp_svc_set *s = r->vr->services;

	/* a router on its way out reports nothing: its set reports itself */
	if (s && s->vr == r->vr)
		vrrp_svc_report(s, r->family);
}

/* ------------------------------------------------------------------ */
/* the virtual router of a set                                        */
/* ------------------------------------------------------------------ */

static void vrrp_svc_vr_destroy(struct vrrp_svc_set *s)
{
	struct vrrp_vrouter *vr = s->vr;

	if (!vr)
		return;
	DEBUGD(&vrrp_dbg_proto, "[services] %s/%s/%s: virtual router %u on %s goes", s->key.vpls,
	       s->key.tenant, s->key.set, vr->vrid, vr->ifp ? vr->ifp->name : "-");
	/* vr->services stays: its shutdown asks zebra for no protodown */
	s->vr = NULL;
	vrrp_vrouter_destroy(vr);
}

/* r's addresses become want (a darr): a running instance restarts on a change */
static void vrrp_svc_addrs(struct vrrp_vrouter *vr, struct vrrp_router *r, struct ipaddr *want)
{
	struct listnode *ln;
	struct ipaddr *ip;
	bool same = listcount(r->addrs) == darr_len(want);
	uint i = 0;

	for (ALL_LIST_ELEMENTS_RO(r->addrs, ln, ip))
		same = same && !ipaddr_cmp(ip, &want[i++]);
	if (same)
		return;
	if (r->is_active)
		vrrp_event(r, VRRP_EVENT_SHUTDOWN);
	while (listcount(r->addrs)) {
		struct ipaddr gone = *(struct ipaddr *)listnode_head(r->addrs);

		vrrp_del_ip(vr, &gone);
	}
	for (i = 0; i < darr_len(want); i++)
		vrrp_add_ip(vr, &want[i]);
}

/* the version of the IPv4 instance becomes version: it restarts on a change */
static void vrrp_svc_version(struct vrrp_vrouter *vr, uint8_t version)
{
	if (vr->v4->version == version)
		return;
	if (vr->v4->is_active)
		vrrp_event(vr->v4, VRRP_EVENT_SHUTDOWN);
	vr->version = version;
	vr->v4->version = version;
}

/*
 * The macvlans of the instances and their virtual MACs become those of the
 * bindings: devs per family and dev4, the IPv4 addresses' device of an IPv6
 * instance that elects for them. The MACs are the ones zebra bound with,
 * not those of vrrpd's copies of the devices: zebra tells its clients the
 * new MAC of a device only with the next up or down of it. A running
 * instance restarts on a change of either: hosts learn a MAC only from the
 * announcements of a router that becomes master.
 */
static void vrrp_svc_devices(struct vrrp_svc_set *s, struct interface *devs[2],
			     struct interface *dev4)
{
	static const struct ethaddr none;
	struct vrrp_router *v4 = s->vr->v4, *v6 = s->vr->v6;
	const struct ethaddr *mac4 = &none, *mac6 = &none;
	bool other4, other6;

	if (dev4)
		mac4 = &s->bind[1].mac4;
	else if (devs[0])
		mac4 = &s->bind[0].mac;
	if (devs[1])
		mac6 = &s->bind[1].mac;
	other4 = memcmp(&v4->vmac, mac4, sizeof(*mac4)) != 0;
	other6 = memcmp(&v6->vmac, mac6, sizeof(*mac6)) != 0;

	if (v4->is_active && (v4->mvl_ifp != devs[0] || other4))
		vrrp_event(v4, VRRP_EVENT_SHUTDOWN);
	if (v6->is_active &&
	    (v6->mvl_ifp != devs[1] || v6->mvl_ifp4 != dev4 || other6 || (dev4 && other4)))
		vrrp_event(v6, VRRP_EVENT_SHUTDOWN);
	v4->mvl_ifp = devs[0];
	v4->vmac = *mac4;
	v6->mvl_ifp = devs[1];
	v6->mvl_ifp4 = dev4;
	v6->vmac = *mac6;
}

/*
 * Whether the IPv6 instance elects for the IPv4 addresses becomes on: both
 * instances restart on a change.
 */
static void vrrp_svc_v4_on_v6(struct vrrp_vrouter *vr, bool on)
{
	if (vr->v4_on_v6 == on)
		return;
	vrrp_event(vr->v4, VRRP_EVENT_SHUTDOWN);
	vrrp_event(vr->v6, VRRP_EVENT_SHUTDOWN);
	vr->v4_on_v6 = on;
}

/*
 * The bindings agree with the configured group-id vrid and with v4_on_v6,
 * whether the IPv6 instance elects for the IPv4 addresses: each binding is
 * of that group-id, both name the same SVI, and the IPv6 one has the IPv4
 * addresses' device exactly when its instance elects for them. b4, b6:
 * NULL while the family is not bound. Else why says what differs. zebra
 * and mgmtd reach vrrpd in either order: until both agree the set runs
 * nothing, so a state reported under a binding is of a router made from
 * that binding and the configuration.
 */
static bool vrrp_svc_agree(uint8_t vrid, bool v4_on_v6, const struct zapi_svc_vrrp_binding *b4,
			   const struct zapi_svc_vrrp_binding *b6, char *why, size_t len)
{
	if ((b4 && b4->vrid != vrid) || (b6 && b6->vrid != vrid)) {
		snprintfrr(why, len, "the binding is of group-id %u, not %u",
			   b4 && b4->vrid != vrid ? b4->vrid : b6->vrid, vrid);
		return false;
	}
	if (b4 && b6 && b4->parent != b6->parent) {
		snprintfrr(why, len, "the IPv4 and IPv6 bindings name different SVIs (%u, %u)",
			   b4->parent, b6->parent);
		return false;
	}
	if (b6 && !!b6->device4 != v4_on_v6) {
		snprintfrr(why, len, "the IPv6 binding %s the IPv4 addresses' device",
			   v4_on_v6 ? "lacks" : "has");
		return false;
	}
	return true;
}

/* The binding zebra sent for this very set, NULL while the family is not bound. */
static const struct zapi_svc_vrrp_binding *vrrp_svc_bound(const struct vrrp_svc_set *s, int idx)
{
	const struct zapi_svc_vrrp_binding *b = &s->bind[idx];

	return s->bound[idx] && b->bound && vrrp_svc_same_set(&b->key, &s->key) ? b : NULL;
}

const struct zapi_svc_vrrp_binding *vrrp_services_runs_on(const struct vrrp_svc_set *s, int idx)
{
	char why[ZAPI_SVC_REASON_SIZE];

	if (!s->configured || !vrrp_svc_agree(s->cfg.vrid, s->cfg.v4_on_v6, vrrp_svc_bound(s, 0),
					      vrrp_svc_bound(s, 1), why, sizeof(why)))
		return NULL;
	return vrrp_svc_bound(s, idx);
}

/*
 * The interfaces the set's bindings name: the SVI, returned, the device of
 * each bound family and the IPv4 addresses' device of an IPv6 instance
 * that elects for them. NULL with s->why saying what is missing, or what
 * keeps the bindings from running (vrrp_svc_agree()).
 */
static struct interface *vrrp_svc_resolve(struct vrrp_svc_set *s, struct interface *devs[2],
					  struct interface **dev4)
{
	struct interface *parent = NULL;

	s->why[0] = '\0';
	devs[0] = devs[1] = *dev4 = NULL;
	if (s->configured && !vrrp_svc_agree(s->cfg.vrid, s->cfg.v4_on_v6, vrrp_svc_bound(s, 0),
					     vrrp_svc_bound(s, 1), s->why, sizeof(s->why)))
		return NULL;
	for (int idx = 0; idx < 2; idx++) {
		const struct zapi_svc_vrrp_binding *b = vrrp_services_runs_on(s, idx);
		struct interface *p, *d4 = NULL;

		if (!b)
			continue;
		p = vrrp_svc_if(b->parent);
		devs[idx] = vrrp_svc_if(b->device);
		/* the IPv4 addresses' macvlan, of an IPv6 instance that elects for them */
		if (b->device4)
			d4 = vrrp_svc_if(b->device4);
		if (!p || !devs[idx] || (b->device4 && !d4)) {
			snprintfrr(s->why, sizeof(s->why), "vrrpd does not know interface %u yet",
				   !p		? b->parent
				   : !devs[idx] ? b->device
						: b->device4);
			devs[idx] = NULL;
			continue;
		}
		if (idx)
			*dev4 = d4;
		if (!parent)
			parent = p;
	}
	return parent;
}

/*
 * The set's virtual router goes when it no longer fits the configuration
 * and the bindings. Returns the SVI the set runs on, NULL when it does not
 * run.
 */
static struct interface *vrrp_svc_release(struct vrrp_svc_set *s, struct interface *devs[2],
					  struct interface **dev4)
{
	struct interface *parent = vrrp_svc_resolve(s, devs, dev4);

	if (!s->configured || !parent ||
	    (s->vr && (s->vr->ifp != parent || s->vr->vrid != s->cfg.vrid)))
		vrrp_svc_vr_destroy(s);
	return s->configured ? parent : NULL;
}

/*
 * Bring the set's virtual router in line with its configuration and its
 * bindings: none without a configuration, without a binding or while
 * another set's virtual router holds the VRID on the SVI. A classic one
 * there waits for the set (vrrp_vrid.h). The set lets go of what it no
 * longer holds before it takes anything.
 */
static void vrrp_svc_apply(struct vrrp_svc_set *s)
{
	struct interface *parent, *devs[2], *dev4;
	struct vrrp_vrouter *other;

	parent = vrrp_svc_release(s, devs, &dev4);
	if (!parent) {
		vrrp_svc_report_all(s);
		return;
	}

	if (!s->vr) {
		/* a classic router there waits for the set, another set's does not */
		other = vrrp_lookup(parent, s->cfg.vrid);
		if (other && other->services) {
			snprintfrr(s->why, sizeof(s->why), "group-id %u in use on %s", s->cfg.vrid,
				   parent->name);
			vrrp_svc_report_all(s);
			return;
		}
		s->vr = vrrp_vrouter_create_services(parent, s->cfg.vrid, s->cfg.version, s);
		if (!s->vr) {
			snprintfrr(s->why, sizeof(s->why), "VRRP version %u is not supported",
				   s->cfg.version);
			vrrp_svc_report_all(s);
			return;
		}
		DEBUGD(&vrrp_dbg_proto, "[services] %s/%s/%s: virtual router %u on %s",
		       s->key.vpls, s->key.tenant, s->key.set, s->cfg.vrid, parent->name);
	}

	/*
	 * A change of the version, the device, its MAC or the addresses
	 * restarts the instance it concerns, the other options apply in place.
	 */
	vrrp_svc_version(s->vr, s->cfg.version);
	vrrp_set_priority(s->vr, s->cfg.priority);
	vrrp_set_advertisement_interval(s->vr, s->cfg.interval);
	s->vr->preempt_mode = s->cfg.preempt;
	s->vr->checksum_with_ipv4_pseudoheader = s->cfg.checksum;
	vrrp_svc_v4_on_v6(s->vr, s->cfg.v4_on_v6);
	vrrp_svc_devices(s, devs, dev4);
	vrrp_svc_addrs(s->vr, s->vr->v4, s->cfg.addrs[0]);
	vrrp_svc_addrs(s->vr, s->vr->v6, s->cfg.addrs[1]);

	if (!s->cfg.enabled) {
		s->vr->shutdown = true;
		vrrp_event(s->vr->v4, VRRP_EVENT_SHUTDOWN);
		vrrp_event(s->vr->v6, VRRP_EVENT_SHUTDOWN);
	} else {
		s->vr->shutdown = false;
		vrrp_check_start(s->vr);
	}
	vrrp_svc_report_all(s);
}

/* A set goes that has no configuration, no binding and no device. */
static void vrrp_svc_gc(void)
{
	for (uint i = 0; i < darr_len(vrrp_svc_sets);) {
		struct vrrp_svc_set *s = vrrp_svc_sets[i];

		if (s->configured || s->bound[0] || s->bound[1] || s->bind[0].n_held ||
		    s->bind[1].n_held || s->vr) {
			i++;
			continue;
		}
		vrrp_svc_config_clear(&s->cfg);
		XFREE(MTYPE_VRRP_SVC_SET, s);
		darr_remove(vrrp_svc_sets, i);
	}
}

const struct zapi_svc_vrrp_key *vrrp_svc_set_key(const struct vrrp_svc_set *s)
{
	return &s->key;
}

bool vrrp_svc_set_configured(const struct vrrp_svc_set *s)
{
	return s->configured;
}

/* ------------------------------------------------------------------ */
/* zebra                                                              */
/* ------------------------------------------------------------------ */

/*
 * zebra says which devices it holds for the set, bound or not. That alone
 * decides which devices are no classic router's: the classic routers leave
 * those before the set's router takes anything, and are offered what no set
 * has any longer from the event loop, after the bindings of the same pass.
 */
void vrrp_services_binding(const struct zapi_svc_vrrp_binding *b)
{
	struct vrrp_svc_set *s = vrrp_svc_get(b->key.vpls, b->key.tenant, b->key.set);
	int idx = FAM_IDX(b->key.family);
	const struct zapi_svc_vrrp_binding was = s->bind[idx];
	bool taken[ZAPI_SVC_HELD_MAX];

	DEBUGD(&vrrp_dbg_zebra, "[services] %s/%s/%s %s: %s %u %u%s%s", b->key.vpls, b->key.tenant,
	       b->key.set, family2str(b->key.family), b->bound ? "bound to" : "not bound",
	       b->parent, b->device, b->bound ? "" : ": ", b->reason);
	for (uint i = 0; i < b->n_held; i++)
		taken[i] = !vrrp_svc_held(b->held[i]);
	s->bind[idx] = *b;
	s->bound[idx] = b->bound;
	for (uint i = 0; i < b->n_held; i++) {
		struct interface *dev = taken[i] ? vrrp_svc_if(b->held[i]) : NULL;

		if (dev)
			vrrp_device_taken(dev);
	}
	vrrp_svc_apply(s);
	for (uint i = 0; i < was.n_held; i++) {
		if (vrrp_svc_held(was.held[i]))
			continue;
		*darr_append(vrrp_svc_released) = was.held[i];
		event_add_event(master, vrrp_svc_wake, NULL, 0, &vrrp_svc_t_wake);
	}
	vrrp_svc_gc();
}

/*
 * A zebra session came up: the bindings of an earlier one end here. zebra
 * counts generations anew in every run and sends its bindings once its
 * configuration is in, so the sets' virtual routers go now (a master says
 * so with priority 0) and are made anew at the new zebra's bindings, from
 * the interfaces it names. While zebra was away they ran on: the kernel
 * kept serving with what zebra had put there.
 */
void vrrp_services_zebra_connected(void)
{
	struct vrrp_svc_set **i;

	darr_foreach_p (vrrp_svc_sets, i) {
		struct vrrp_svc_set *s = *i;

		vrrp_svc_vr_destroy(s);
		s->why[0] = '\0';
		for (int idx = 0; idx < 2; idx++) {
			s->bound[idx] = false;
			s->bind[idx].bound = false;
			s->bind[idx].generation = 0;
			s->bind[idx].parent = s->bind[idx].device = s->bind[idx].device4 = 0;
			/* the new zebra says anew what it holds */
			s->bind[idx].n_held = 0;
			strlcpy(s->bind[idx].reason, "zebra connected anew",
				sizeof(s->bind[idx].reason));
			/* the new zebra knows no state of this node */
			s->sent[idx] = false;
		}
	}
	/* a set mgmtd removed while zebra was away goes */
	vrrp_svc_gc();
	vrrp_zebra_svc_subscribe();
}

/* An interface came, went or changed: a binding may name it. */
void vrrp_services_if_change(void)
{
	struct vrrp_svc_set **i;

	darr_foreach_p (vrrp_svc_sets, i)
		if ((*i)->why[0] && strstr((*i)->why, "does not know"))
			vrrp_svc_apply(*i);
}

/*
 * ifp is deleted: a set's virtual router on it goes now, while ifp is
 * still there to leave. ifp is no configured interface that lives on: a
 * set's parent is the SVI zebra bound it to. The set runs again once zebra
 * binds it to an interface vrrpd knows.
 */
void vrrp_services_if_deleted(struct interface *ifp)
{
	struct vrrp_svc_set **i;

	darr_foreach_p (vrrp_svc_sets, i) {
		struct vrrp_svc_set *s = *i;

		if (!s->vr || s->vr->ifp != ifp)
			continue;
		vrrp_svc_vr_destroy(s);
		snprintfrr(s->why, sizeof(s->why), "vrrpd does not know interface %u yet",
			   ifp->ifindex);
		vrrp_svc_report_all(s);
	}
}

const struct zapi_svc_vrrp_key *vrrp_services_key(const struct vrrp_vrouter *vr)
{
	return vr->services ? &vr->services->key : NULL;
}

/*
 * The classic routers are offered the devices zebra let go, unless a set
 * has one again, and the sets without a virtual router try again.
 */
static void vrrp_svc_wake(struct event *event)
{
	ifindex_t *released = vrrp_svc_released, *dev;
	struct vrrp_svc_set **i;

	vrrp_svc_released = NULL;
	darr_foreach_p (released, dev) {
		struct interface *ifp = vrrp_svc_if(*dev);

		if (ifp && !vrrp_svc_held(*dev))
			vrrp_device_released(ifp);
	}
	darr_free(released);

	darr_foreach_p (vrrp_svc_sets, i)
		if (!(*i)->vr && (*i)->why[0])
			vrrp_svc_apply(*i);
}

/*
 * A virtual router went: a set waiting for its VRID, held by another
 * set's, may run. It tries from the event loop, never inside the
 * destruction, while an interface on its way out may still be found.
 */
void vrrp_services_vrid_released(void)
{
	/* no set, none waits: also the classic routers' end at vrrp_fini() */
	if (darr_len(vrrp_svc_sets))
		event_add_event(master, vrrp_svc_wake, NULL, 0, &vrrp_svc_t_wake);
}

/* ------------------------------------------------------------------ */
/* mgmtd                                                              */
/* ------------------------------------------------------------------ */

static void vrrp_svc_read(struct vrrp_svc_config *cfg, const struct lyd_node *set)
{
	const struct lyd_node *vrrp = yang_dnode_get(set, "vrrp");
	const struct lyd_node *n;
	struct ipaddr ip;

	cfg->vrid = yang_dnode_get_uint8(vrrp, "group-id");
	/* the enum names are the version numbers */
	cfg->version = strtoul(yang_dnode_exists(vrrp, "ipv4/version")
				       ? yang_dnode_get_string(vrrp, "ipv4/version")
				       : yang_dnode_get_string(vrrp, "version"),
			       NULL, 10);
	cfg->priority = yang_dnode_get_uint8(vrrp, "priority");
	cfg->preempt = yang_dnode_get_bool(vrrp, "preempt");
	cfg->interval = yang_dnode_get_uint16(vrrp, "advertisement-interval");
	cfg->checksum = yang_dnode_get_bool(vrrp, "checksum-ipv4-pseudo-header");
	cfg->enabled = strmatch(yang_dnode_get_string(vrrp, "admin-state"), "enable");
	cfg->v4_on_v6 = strmatch(yang_dnode_get_string(vrrp, "ipv4/advertisement-family"), "ipv6");

	LY_LIST_FOR (lyd_child(set), n) {
		if (strcmp(n->schema->name, "ipv4"))
			continue;
		ip.ipa_type = IPADDR_V4;
		yang_dnode_get_ipv4(&ip.ipaddr_v4, n, NULL);
		*darr_append(cfg->addrs[0]) = ip;
	}
	/* RFC 5798 section 5.2.9: the first IPv6 address is the link-local */
	if (yang_dnode_exists(set, "ipv6")) {
		const char *ll = yang_dnode_get_string(set, "ipv6/link-local");

		if (strcmp(ll, "auto") && strcmp(ll, "none")) {
			ip.ipa_type = IPADDR_V6;
			inet_pton(AF_INET6, ll, &ip.ipaddr_v6);
			*darr_append(cfg->addrs[1]) = ip;
		}
		LY_LIST_FOR (lyd_child(yang_dnode_get(set, "ipv6")), n) {
			if (strcmp(n->schema->name, "address"))
				continue;
			ip.ipa_type = IPADDR_V6;
			yang_dnode_get_ipv6(&ip.ipaddr_v6, n, NULL);
			*darr_append(cfg->addrs[1]) = ip;
		}
	}
}

static bool vrrp_svc_config_same(const struct vrrp_svc_config *a, const struct vrrp_svc_config *b)
{
	if (a->vrid != b->vrid || a->version != b->version || a->priority != b->priority ||
	    a->preempt != b->preempt || a->interval != b->interval || a->checksum != b->checksum ||
	    a->enabled != b->enabled || a->v4_on_v6 != b->v4_on_v6)
		return false;
	for (int idx = 0; idx < 2; idx++) {
		if (darr_len(a->addrs[idx]) != darr_len(b->addrs[idx]))
			return false;
		for (uint i = 0; i < darr_len(a->addrs[idx]); i++)
			if (ipaddr_cmp(&a->addrs[idx][i], &b->addrs[idx][i]))
				return false;
	}
	return true;
}

/* The tenant a bridge domain entry names, NULL for none or no entry. */
static const char *vrrp_svc_tenant(const struct lyd_node *vpls)
{
	return vpls && yang_dnode_exists(vpls, "vrf") ? yang_dnode_get_string(vpls, "vrf") : NULL;
}

/*
 * The sets of the bridge domain vpls after a commit: those of cur (NULL
 * when the entry is gone) with their configuration, under cur's tenant,
 * each other set of the bridge domain unconfigured. A bridge domain that
 * changed its tenant is a new one: its sets are other sets, the old
 * tenant's go. The sets whose configuration changed are appended to
 * *changed.
 */
void vrrp_services_vpls_sets(const char *vpls, const struct lyd_node *cur,
			     struct vrrp_svc_set ***changed)
{
	const char *tenant = vrrp_svc_tenant(cur) ?: "";
	const struct lyd_node *set;
	struct vrrp_svc_set **i;

	darr_foreach_p (vrrp_svc_sets, i)
		(*i)->seen = false;

	LY_LIST_FOR (cur ? lyd_child(yang_dnode_get(cur, "irb")) : NULL, set) {
		struct vrrp_svc_config cfg = {};
		struct vrrp_svc_set *s;

		if (strcmp(set->schema->name, "anycast") ||
		    strcmp(yang_dnode_get_string(set, "redundancy-mode"), "vrrp"))
			continue;
		s = vrrp_svc_get(vpls, tenant, yang_dnode_get_string(set, "name"));
		s->seen = true;
		vrrp_svc_read(&cfg, set);
		if (s->configured && vrrp_svc_config_same(&cfg, &s->cfg)) {
			vrrp_svc_config_clear(&cfg);
			continue;
		}
		vrrp_svc_config_clear(&s->cfg);
		s->cfg = cfg;
		s->configured = true;
		*darr_append(*changed) = s;
	}

	darr_foreach_p (vrrp_svc_sets, i) {
		if ((*i)->seen || !(*i)->configured || strcmp((*i)->key.vpls, vpls))
			continue;
		(*i)->configured = false;
		vrrp_svc_config_clear(&(*i)->cfg);
		*darr_append(*changed) = *i;
	}
}

void vrrp_services_vpls_apply(const char *vpls, const struct lyd_node *cur)
{
	struct vrrp_svc_set **i, **changed = NULL;

	vrrp_services_vpls_sets(vpls, cur, &changed);

	/*
	 * Every changed set lets go of what it no longer holds before any
	 * takes: sets that exchange their group-ids find them free.
	 */
	darr_foreach_p (changed, i) {
		struct interface *devs[2], *dev4;

		vrrp_svc_release(*i, devs, &dev4);
	}
	darr_foreach_p (changed, i)
		vrrp_svc_apply(*i);
	darr_free(changed);
	vrrp_svc_gc();
}

/*
 * A bridge domain entry was applied: its vrrp sets are the ones of the new
 * configuration, the others of the entry go.
 */
static void vrrp_services_vpls_finish(struct nb_cb_apply_finish_args *args)
{
	const char *vpls = yang_dnode_get_string(args->dnode, "name");

	DEBUGD(&vrrp_dbg_proto, "[services] vpls %s %s", vpls,
	       args->deleted ? "deleted" : "applied");
	vrrp_services_vpls_apply(vpls, args->deleted ? NULL : args->dnode);
}

void vrrp_services_fini(void)
{
	struct vrrp_svc_set **i;

	darr_foreach_p (vrrp_svc_sets, i) {
		vrrp_svc_vr_destroy(*i);
		vrrp_svc_config_clear(&(*i)->cfg);
		XFREE(MTYPE_VRRP_SVC_SET, *i);
	}
	darr_free(vrrp_svc_sets);
	event_cancel(&vrrp_svc_t_wake);
	darr_free(vrrp_svc_released);
}

/*
 * frr-services is zebra's module: vrrpd implements only the bridge domain
 * entries, as objects. A change below an entry, its IRB included, is the
 * entry's.
 */
const struct frr_yang_module_info frr_services_vrrpd_info = {
	.name = "frr-services",
	.ignore_cfg_cbs = true,
	.nodes = {
		{
			.xpath = VRRP_SERVICES_VPLS,
			.cbs.apply_finish = vrrp_services_vpls_finish,
			.cbs.flags = F_NB_CB_FINISH_OBJECT,
		},
		{
			.xpath = NULL,
		},
	},
};
