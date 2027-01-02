// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The one owner of the devices with a virtual router's MAC: its requests and messages
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <linux/if.h>

#include "lib/darr.h"
#include "lib/frrevent.h"
#include "lib/json.h"
#include "lib/memory.h"
#include "lib/printfrr.h"
#include "lib/typesafe.h"
#include "lib/vrf.h"
#include "lib/vty.h"

#include "zebra/debug.h"
#include "zebra/interface.h"
#include "zebra/zebra_dplane.h"
#include "zebra/zebra_evpn_fdb_wire.h"
#include "zebra/zebra_ns.h"
#include "zebra/zebra_req_clock.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_services.h"
#include "zebra/zebra_tc.h"
#include "zebra/zebra_vown_wire.h"

DEFINE_MTYPE_STATIC(ZEBRA, ZVOWN, "Virtual router parent");
DEFINE_MTYPE_STATIC(ZEBRA, ZVOWN_ARRAY, "Virtual router elections and devices");
DEFINE_MTYPE_STATIC(ZEBRA, ZVOWN_LINK, "Virtual router macvlan");

DEFINE_HOOK(zvown_word, (const struct zvown_word *word), (word));

/* what was refused is asked for again after this, doubling up to the second */
#define RETRY_MIN_MS 200
#define RETRY_MAX_MS 10000
#define AGAIN_MS     1000
/* vrrpd connects again within 10 s */
#define ABSENT_MS 30000
/* so long zebra's end waits for the kernel and for vrrpd */
#define END_MS 3000
/*
 * A master that hangs is closed before a backup takes over: that one waits for three intervals
 * and up to one more. zebra's own work can take a while, so never less than a second
 */
#define RENEW_MIN_MS	1000
#define RENEW_MS(centi) MAX((centi) * 10 * 5 / 2, RENEW_MIN_MS)

/* ---- the macvlans that the kernel has ---- */

PREDECL_RBTREE_UNIQ(zvown_links);
PREDECL_RBTREE_UNIQ(zvown_macs);

struct zvown_link {
	struct zvown_links_item item;
	struct zvown_macs_item mac_item;
	ifindex_t ifindex;
	ifindex_t parent;
	struct ethaddr mac;
	char name[IFNAMSIZ];
	bool up;
	vrf_id_t vrf;
	bool made;    /* by zebra, which sees to its settings and deletes it */
	bool waits;   /* the kernel's answer says whether it is that, nobody uses it before */
	bool surplus; /* another one is the one with the MAC: it is on its way out */
	bool doubt;   /* made, with another MAC before zebra knew it: no line says that it is */
};

static int link_cmp(const struct zvown_link *a, const struct zvown_link *b)
{
	return numcmp(a->ifindex, b->ifindex);
}

static int link_mac_cmp(const struct zvown_link *a, const struct zvown_link *b)
{
	return numcmp(a->parent, b->parent) ?: memcmp(&a->mac, &b->mac, ETH_ALEN)
						?: numcmp(a->ifindex, b->ifindex);
}

DECLARE_RBTREE_UNIQ(zvown_links, struct zvown_link, item, link_cmp);
DECLARE_RBTREE_UNIQ(zvown_macs, struct zvown_link, mac_item, link_mac_cmp);

/* ---- what is out ---- */

/* An address that is asked for: deleted, added, or one behind the other */
struct addr_op {
	struct prefix p;
	bool del, add;
	struct zreq req;
	struct zreq_track *track;
	int error;
};

/* The request for one object of a device, as vown_step() knows one at a time */
struct ask {
	enum vown_obj obj;
	ifindex_t ifindex;
	struct ethaddr mac;
	uint32_t value;
	/* HOLD: the number of the look behind the write. LINK: that of the request */
	uint32_t look;
	bool up; /* HOLD: the device was asked to be up, behind the look that showed the rest */
	struct zreq req;
	struct zreq_track *track;
	/* a filter in the way was refused to change and goes first */
	bool again;
	/* refused by a device that the step has no longer: zebra tries again by itself */
	bool waits;
	bool surplus;	     /* LINK: the device is not the one with its MAC */
	struct addr_op *ops; /* darr */
};

/*
 * For the operator: the last errno of the kernel, 0: none. The step gives up what is refused
 * and closes the device. What it asked for is done only once the same is done
 */
struct refusal {
	int error;
	bool on;
};

/*
 * What the owner knows of a device beside its record in the step. An ifindex alone is no
 * device: the kernel gives it to another one. A request that was on its way when the device
 * went can have come to the next one with its ifindex, so what it did is taken back there
 */
struct dev_more {
	ifindex_t ifindex;
	struct ethaddr mac;   /* of the record */
	char name[IFNAMSIZ];  /* that it had last */
	struct ethaddr now;   /* that the device has by now, zero: of the next one */
	uint32_t up;	      /* the request to set it up that is out, 0: none */
	int up_error;	      /* the kernel's answer to the last one */
	uint32_t reasons;     /* the bits of the protodown reason that can be zebra's */
	struct prefix *addrs; /* darr: what zebra has put on it, or has asked for */
	struct prefix *had;   /* darr: each address that was on it once, with its last length */
	struct refusal refused[VOWN_OBJS];
};

struct place {
	ifindex_t bridge;
	vlanid_t vlan;
};

/* The bridge's own entry for a MAC */
struct mac_more {
	struct ethaddr mac;
	enum zfdb_gw_event_kind word; /* ZFDB_GW_EV_WAIT: none was said yet */
	bool out;		      /* the step waits for its answer */
	struct vname made;	      /* the device with it that zebra asks for */
	struct place *left;	      /* darr: where it was before, and has to go */
	uint32_t handle;	      /* of the filter, 0: none was chosen yet */
	struct refusal refused[VOWN_OBJS];
};

/* A list of addresses has a number, the same one has the same */
struct addr_list {
	uint32_t number;
	struct prefix *addrs; /* darr, sorted */
};

PREDECL_RBTREE_UNIQ(zvowns);

struct zvown {
	struct zvowns_item item;
	ifindex_t parent;
	struct place place;
	struct vown u;
	struct zvown_want *wants; /* one for each election of u */
	struct vrrpd_says {
		uint32_t run;
		int64_t renew_by; /* 0: it need not */
		char why[ZAPI_SVC_REASON_SIZE];
	} *says;		 /* darr, of each election */
	bool named;		 /* since the last zvown_configured() */
	struct addr_list *lists; /* darr */
	struct dev_more *devs;	 /* darr */
	struct mac_more *macs;	 /* darr */
	struct ask *asks;	 /* darr */
	/* what came in while a step was carried out */
	bool busy;
	struct vown_ev *next; /* darr */
	char *written;	      /* darr: the file as it is, the last one that could be written */
	bool starts;	      /* the records of the file are taken, it stays as it is */
	int file_error;
	struct event *t_retry, *t_again, *t_look, *t_tidy, *t_renew;
	uint32_t backoff;
	bool ended, closed;
};

static int zvown_cmp(const struct zvown *a, const struct zvown *b)
{
	return numcmp(a->parent, b->parent);
}

DECLARE_RBTREE_UNIQ(zvowns, struct zvown, item, zvown_cmp);

static struct {
	struct zvowns_head parents;
	struct zvown_links_head links;
	struct zvown_macs_head macs;
	uint32_t run_last, list_last, soft_last;
	uint32_t name_last; /* the number in the name of the last device that was asked for */
	/* elections without a parent, a darr */
	struct zvown_want *unplaced;
	bool config, session, vrrpd_ends, absent, ends, late;
	void (*then)(bool closed);
	struct event *t_absent, *t_end, *t_then;
} zo = {
	.parents = INIT_RBTREE_UNIQ(zo.parents),
	.links = INIT_RBTREE_UNIQ(zo.links),
	.macs = INIT_RBTREE_UNIQ(zo.macs),
};

static void zvown_feed(struct zvown *z, const struct vown_ev *ev);
static void again_run(struct event *event);

static bool mac_same(const struct ethaddr *a, const struct ethaddr *b)
{
	return !memcmp(a, b, ETH_ALEN);
}

static struct interface *if_of(ifindex_t ifindex)
{
	return ifindex ? if_lookup_by_index_per_ns(zebra_ns_get(), ifindex) : NULL;
}

static struct zvown *zvown_find(ifindex_t parent)
{
	return zvowns_find(&zo.parents, &(struct zvown){ .parent = parent });
}

static struct zvown_link *link_find(ifindex_t ifindex)
{
	return zvown_links_find(&zo.links, &(struct zvown_link){ .ifindex = ifindex });
}

static struct dev_more *dev_find(const struct zvown *z, ifindex_t ifindex,
				 const struct ethaddr *mac)
{
	for (unsigned int i = 0; i < darr_len(z->devs); i++)
		if (z->devs[i].ifindex == ifindex && mac_same(&z->devs[i].mac, mac))
			return &z->devs[i];
	return NULL;
}

static struct dev_more *dev_get(struct zvown *z, ifindex_t ifindex, const struct ethaddr *mac)
{
	struct dev_more *d = dev_find(z, ifindex, mac);

	if (!d) {
		d = darr_appendz(z->devs);
		d->ifindex = ifindex;
		d->mac = d->now = *mac;
	}
	return d;
}

/*
 * The macvlan below the parent that the record of the ifindex and the MAC is about. Another
 * one with the ifindex is none
 */
static struct interface *zvown_if(const struct zvown *z, ifindex_t ifindex,
				  const struct ethaddr *mac)
{
	const struct zvown_link *l = link_find(ifindex);
	const struct dev_more *d = dev_find(z, ifindex, mac);

	return l && l->parent == z->parent && mac_same(&l->mac, d ? &d->now : mac) ? if_of(ifindex)
										   : NULL;
}

static struct mac_more *mac_find(const struct zvown *z, const struct ethaddr *mac)
{
	for (unsigned int i = 0; i < darr_len(z->macs); i++)
		if (mac_same(&z->macs[i].mac, mac))
			return &z->macs[i];
	return NULL;
}

static struct mac_more *mac_get(struct zvown *z, const struct ethaddr *mac)
{
	struct mac_more *m = mac_find(z, mac);

	if (!m) {
		m = darr_appendz(z->macs);
		m->mac = *mac;
		m->word = ZFDB_GW_EV_WAIT;
	}
	return m;
}

static bool dev_made(ifindex_t ifindex)
{
	const struct zvown_link *l = link_find(ifindex);

	return l && l->made;
}

static struct vname_dev link_dev(const struct zvown_link *l)
{
	struct vname_dev d = { .ifindex = l->ifindex, .parent = l->parent, .mac = l->mac };

	strlcpy(d.name, l->name, sizeof(d.name));
	return d;
}

/* A device with the MAC is on its way, or the kernel has said that it made one */
static bool rec_is_made(const struct vown_dev *d)
{
	return d->used && !d->there &&
	       (d->obj[VOWN_LINK].asked == 1 || d->obj[VOWN_LINK].shown == 1);
}

/* The macvlans on the parent with the MAC, l NULL: the first one */
static struct zvown_link *mac_next(ifindex_t parent, const struct ethaddr *mac,
				   struct zvown_link *l)
{
	l = l ? zvown_macs_next(&zo.macs, l)
	      : zvown_macs_find_gteq(&zo.macs,
				     &(struct zvown_link){ .parent = parent, .mac = *mac });
	return l && l->parent == parent && mac_same(&l->mac, mac) ? l : NULL;
}

static vrf_id_t link_vrf(ifindex_t ifindex)
{
	const struct zvown_link *l = link_find(ifindex);

	return l ? l->vrf : VRF_DEFAULT;
}

/* The record of the step for the device that is there */
static const struct vown_dev *rec_there(const struct zvown *z, ifindex_t ifindex)
{
	for (unsigned int i = 0; i < z->u.n_dev; i++)
		if (z->u.dev[i].used && z->u.dev[i].there && !z->u.dev[i].surplus &&
		    z->u.dev[i].ifindex == (uint32_t)ifindex)
			return &z->u.dev[i];
	return NULL;
}

/*
 * The record with the entry and the filter of the MAC. Beside it there can be one of a device
 * that had the MAC before, which waits for its last answers
 */
static const struct vown_dev *rec_mac(const struct zvown *z, const struct ethaddr *mac)
{
	const struct vown_dev *last = NULL;

	for (unsigned int i = 0; i < z->u.n_dev; i++) {
		const struct vown_dev *d = &z->u.dev[i];

		if (!d->used || d->surplus || !mac_same(&d->mac, mac))
			continue;
		if (d->there)
			return d;
		if (!last || d->obj[VOWN_FILTER].shown || d->obj[VOWN_FILTER].asked != VOWN_NONE)
			last = d;
	}
	return last;
}

/* The device that the step has with the MAC, 0: none */
static ifindex_t mac_shown(const struct zvown *z, const struct ethaddr *mac)
{
	for (unsigned int i = 0; i < z->u.n_dev; i++)
		if (z->u.dev[i].used && z->u.dev[i].there && !z->u.dev[i].surplus &&
		    mac_same(&z->u.dev[i].mac, mac))
			return z->u.dev[i].ifindex;
	return 0;
}

/*
 * The device for the MAC. The kernel lets several with one MAC be made and one be up: the
 * one that is up, or the one that it was.
 */
static ifindex_t mac_pick(ifindex_t parent, const struct ethaddr *mac, ifindex_t was)
{
	struct zvown_link *l = NULL;
	ifindex_t up = 0, first = 0;
	bool had = false;

	while ((l = mac_next(parent, mac, l))) {
		if (l->surplus || l->waits)
			continue;
		if (l->ifindex == was && l->up)
			return was;
		had = had || l->ifindex == was;
		first = first ?: l->ifindex;
		if (l->up)
			up = up ?: l->ifindex;
	}
	return up ?: had ? was : first;
}

ifindex_t zvown_dev(ifindex_t parent, const struct ethaddr *mac)
{
	struct zvown_link *l = mac_next(parent, mac, NULL);
	const struct zvown *z;

	/* what the step has counts between two alone */
	if (!l || !mac_next(parent, mac, l))
		return !l || l->surplus || l->waits ? 0 : l->ifindex;
	z = zvown_find(parent);
	return mac_pick(parent, mac, z ? mac_shown(z, mac) : 0);
}

/* What is wanted of the object, NONE: nothing is asked and nothing is known */
static uint32_t obj_as(const struct vown_dev *d, enum vown_obj obj)
{
	if (!d)
		return VOWN_NONE;
	return d->obj[obj].asked != VOWN_NONE ? d->obj[obj].asked : d->obj[obj].shown;
}

/* ---- the lists of addresses ---- */

static int addr_cmp(const void *a, const void *b)
{
	return prefix_cmp(a, b);
}

static bool addrs_have(const struct prefix *addrs, const struct prefix *p)
{
	for (unsigned int i = 0; i < darr_len(addrs); i++)
		if (prefix_same(&addrs[i], p))
			return true;
	return false;
}

static void addrs_add(struct prefix **addrs, const struct prefix *p)
{
	if (!addrs_have(*addrs, p))
		*darr_append(*addrs) = *p;
}

static void addrs_del(struct prefix *addrs, const struct prefix *p)
{
	for (unsigned int i = 0; i < darr_len(addrs); i++)
		if (prefix_same(&addrs[i], p)) {
			darr_remove(addrs, i);
			return;
		}
}

static const struct prefix *list_of(const struct zvown *z, uint32_t number)
{
	for (unsigned int i = 0; i < darr_len(z->lists); i++)
		if (z->lists[i].number == number)
			return z->lists[i].addrs;
	return NULL;
}

/* prefix_copy() leaves the bytes behind an address as they are */
static uint32_t list_number(struct zvown *z, const struct prefix *addrs)
{
	struct prefix *sorted = NULL;
	struct addr_list *list;

	for (unsigned int i = 0; i < darr_len(addrs); i++)
		addrs_add(&sorted, &addrs[i]);
	if (sorted)
		qsort(sorted, darr_len(sorted), sizeof(*sorted), addr_cmp);
	for (unsigned int i = 0; i < darr_len(z->lists); i++) {
		bool same = darr_len(z->lists[i].addrs) == darr_len(sorted);

		for (unsigned int a = 0; same && a < darr_len(sorted); a++)
			same = prefix_same(&sorted[a], &z->lists[i].addrs[a]);
		if (same) {
			darr_free(sorted);
			return z->lists[i].number;
		}
	}
	list = darr_append(z->lists);
	list->addrs = sorted;
	do
		list->number = ++zo.list_last;
	while (!list->number || list->number == VOWN_NONE);
	return list->number;
}

static bool want_has_list(const struct vown_want *w, uint32_t number)
{
	for (unsigned int l = 0; l < w->n; l++)
		if (w->leg[l].addrs == number)
			return true;
	return false;
}

static bool list_used(const struct zvown *z, uint32_t number)
{
	for (unsigned int e = 0; e < z->u.n_elect; e++)
		if (z->u.elect[e].used && (want_has_list(&z->u.elect[e].want, number) ||
					   want_has_list(&z->u.elect[e].runs, number)))
			return true;
	for (unsigned int i = 0; i < z->u.n_dev; i++) {
		const struct vown_known *k = &z->u.dev[i].obj[VOWN_ADDR];

		if (z->u.dev[i].used &&
		    (k->asked == number || k->shown == number || k->no == number))
			return true;
	}
	return false;
}

static bool addrs_have_host(const struct prefix *addrs, const struct prefix *p)
{
	for (unsigned int i = 0; i < darr_len(addrs); i++)
		if (addrs[i].family == p->family &&
		    !memcmp(&addrs[i].u.prefix, &p->u.prefix, prefix_blen(p)))
			return true;
	return false;
}

static bool want_has_mac(const struct vown_want *w, const struct ethaddr *mac)
{
	for (unsigned int l = 0; l < w->n; l++)
		if (mac_same(&w->leg[l].mac, mac))
			return true;
	return false;
}

static bool want_has_host(const struct zvown *z, const struct vown_want *w, const struct prefix *p)
{
	for (unsigned int l = 0; l < w->n; l++)
		if (addrs_have_host(list_of(z, w->leg[l].addrs), p))
			return true;
	return false;
}

/* The election is for the device with the MAC, or for another one of the same gateway */
static bool elect_of_mac(const struct zvown *z, unsigned int e, const struct ethaddr *mac)
{
	const struct zvown_want *w = &z->wants[e];

	for (unsigned int i = 0; i < z->u.n_elect; i++) {
		const struct vown_elect *o = &z->u.elect[i];
		const struct zvown_want *v = &z->wants[i];

		if (!o->used || (!want_has_mac(&o->want, mac) && !want_has_mac(&o->runs, mac)))
			continue;
		if (i == e || (w->group && v->group == w->group) ||
		    (w->set[0] && strmatch(v->set, w->set) && strmatch(v->vpls, w->vpls) &&
		     strmatch(v->tenant, w->tenant)))
			return true;
	}
	return false;
}

/*
 * The address is zebra's on this device: one that zebra has put there, or one of the gateway
 * that the device is for, with whatever length somebody has put it there. A gateway has each
 * of its addresses on one of its devices. That of another gateway is the operator's here
 */
static bool addr_zebras(const struct zvown *z, ifindex_t ifindex, const struct ethaddr *mac,
			const struct prefix *p)
{
	const struct dev_more *d = dev_find(z, ifindex, mac);

	if (d && addrs_have(d->addrs, p))
		return true;
	if (d && !mac_same(&d->mac, &d->now))
		return false;
	for (unsigned int e = 0; e < z->u.n_elect; e++)
		if (z->u.elect[e].used && elect_of_mac(z, e, mac) &&
		    (want_has_host(z, &z->u.elect[e].want, p) ||
		     want_has_host(z, &z->u.elect[e].runs, p)))
			return true;
	for (unsigned int i = 0; i < z->u.n_dev; i++) {
		const struct vown_dev *r = &z->u.dev[i];
		const struct vown_known *k = &r->obj[VOWN_ADDR];

		if (r->used && r->ifindex == (uint32_t)ifindex && mac_same(&r->mac, mac) &&
		    (addrs_have_host(list_of(z, k->asked), p) ||
		     addrs_have_host(list_of(z, k->shown), p) ||
		     addrs_have_host(list_of(z, k->no), p)))
			return true;
	}
	return false;
}

/*
 * The kernel uses it, and goes on when the link comes up: an IPv6 address that was added
 * with duplicate address detection has it again then
 */
static bool addr_usable(const struct prefix *p, uint32_t flags)
{
	return !CHECK_FLAG(flags, ZEBRA_IFA_TENTATIVE | ZEBRA_IFA_DADFAILED) &&
	       (p->family != AF_INET6 || CHECK_FLAG(flags, ZEBRA_IFA_NODAD));
}

static struct connected *addr_on(struct interface *ifp, const struct prefix *p)
{
	struct connected *c;

	frr_each (if_connected, ifp->connected, c)
		if (CHECK_FLAG(c->conf, ZEBRA_IFC_REAL) && prefix_same(c->address, p))
			return c;
	return NULL;
}

/* The same address, whatever its length */
static struct prefix *addr_like(struct prefix *addrs, const struct prefix *p)
{
	for (unsigned int i = 0; i < darr_len(addrs); i++)
		if (addrs[i].family == p->family &&
		    !memcmp(&addrs[i].u.prefix, &p->u.prefix, prefix_blen(p)))
			return &addrs[i];
	return NULL;
}

static void addr_was_there(struct dev_more *d, const struct prefix *p)
{
	struct prefix *had = d ? addr_like(d->had, p) : NULL;

	if (had)
		had->prefixlen = p->prefixlen;
	else if (d)
		*darr_append(d->had) = *p;
}

/* ---- the requests ---- */

/* The ifindex counts for the hold and the addresses alone */
static struct ask *ask_find(const struct zvown *z, enum vown_obj obj, ifindex_t ifindex,
			    const struct ethaddr *mac)
{
	for (unsigned int i = 0; i < darr_len(z->asks); i++) {
		struct ask *a = &z->asks[i];

		if (a->obj == obj && mac_same(&a->mac, mac) &&
		    (obj > VOWN_ADDR || a->ifindex == ifindex))
			return a;
	}
	return NULL;
}

/* The request for a hold or an address that the kernel has answered */
struct answered {
	struct zvown *z;
	struct ask *a;
	struct addr_op *op;
};

static bool answered_in(struct zvown *z, enum vown_obj obj, ifindex_t ifindex, uint32_t number,
			struct answered *is)
{
	for (unsigned int i = 0; i < darr_len(z->asks); i++) {
		struct ask *a = &z->asks[i];

		if (a->obj != obj || a->ifindex != ifindex)
			continue;
		*is = (struct answered){ .z = z, .a = a };
		if (obj == VOWN_HOLD && a->look == number)
			return true;
		for (unsigned int o = 0; o < darr_len(a->ops); o++)
			if (a->ops[o].req.op && a->ops[o].req.op == number) {
				is->op = &a->ops[o];
				return true;
			}
	}
	return false;
}

/* The device can be gone, and who asked has the answer all the same */
static bool answered_by(enum vown_obj obj, ifindex_t ifindex, uint32_t number, struct answered *is)
{
	const struct zvown_link *l = link_find(ifindex);
	struct zvown *z = l ? zvown_find(l->parent) : NULL;

	if (z && answered_in(z, obj, ifindex, number, is))
		return true;
	frr_each (zvowns, &zo.parents, z)
		if (answered_in(z, obj, ifindex, number, is))
			return true;
	return false;
}

static void ask_free(struct ask *a)
{
	zreq_track_leave(&a->track);
	for (unsigned int i = 0; i < darr_len(a->ops); i++)
		zreq_track_leave(&a->ops[i].track);
	darr_free(a->ops);
}

static const char *const obj_str[VOWN_OBJS] = {
	[VOWN_HOLD] = "protodown",
	[VOWN_ADDR] = "addresses",
	[VOWN_ENTRY] = "bridge's own entry",
	[VOWN_FILTER] = "drop filter",
	[VOWN_LINK] = "device",
};

/*
 * What the next zebra has to find is in the file before it is in the kernel. Where that can
 * not be written nothing is put in, and the device is held
 */
#define NOT_WRITTEN -2

static bool file_has(const struct zvown *z, const char *line)
{
	return z->written && strstr(z->written, line);
}

static bool file_has_addr(const struct zvown *z, const struct ask *a, const struct prefix *p)
{
	char line[128];

	snprintfrr(line, sizeof(line), "\naddress %u %pEA %pFX\n", a->ifindex, &a->mac, p);
	return file_has(z, line);
}

static bool file_has_made(const struct zvown *z, const struct mac_more *m)
{
	char line[96];

	snprintfrr(line, sizeof(line), "\ndevice 0 %pEA made 0x0 %s\n", &m->mac, m->made.dev.name);
	return file_has(z, line);
}

static bool file_has_entry(const struct zvown *z, const struct ethaddr *mac, const struct place *at)
{
	char line[64];

	snprintfrr(line, sizeof(line), "\nentry %pEA %u %u\n", mac, at->bridge, at->vlan);
	return file_has(z, line);
}

static bool file_has_filter(const struct zvown *z, const struct ethaddr *mac, uint32_t handle)
{
	char line[64];

	snprintfrr(line, sizeof(line), "\nfilter %pEA %u\n", mac, handle);
	return file_has(z, line);
}

/* Why, for the operator */
static const char *refusal_str(const struct zvown *z, int error, char *buf, size_t len)
{
	if (error == NOT_WRITTEN)
		snprintfrr(buf, len, "it can not be written down: %s",
			   safe_strerror(z->file_error));
	else
		strlcpy(buf, safe_strerror(error), len);
	return buf;
}

/*
 * The request is over. clear false: what the kernel has is not known, the answer counts as
 * one that something has crossed
 */
static void ask_answered(struct zvown *z, struct ask *a, bool ok, bool clear, int error)
{
	struct vown_ev ev = {
		.type = VOWN_EV_ANSWER,
		.obj = a->obj,
		.ifindex = a->ifindex,
		.mac = a->mac,
		.ok = ok,
		.surplus = a->surplus,
	};
	struct dev_more *d = dev_find(z, a->ifindex, &a->mac);
	struct mac_more *m = mac_find(z, &a->mac);
	struct refusal *r = a->obj <= VOWN_ADDR ? (d ? &d->refused[a->obj] : NULL)
						: (m ? &m->refused[a->obj] : NULL);
	bool on = a->value;
	char why[128];

	/* a device that is not there refuses nothing */
	if (r && !ok && error && error != ENODEV) {
		if (r->error != error || r->on != on)
			zlog_warn("virtual router: %pEA (device %u) below %u: %s the %s %s (%s), trying again",
				  &a->mac, a->ifindex, z->parent,
				  error == NOT_WRITTEN ? "zebra does not ask for"
						       : "the kernel refused",
				  obj_str[a->obj], on ? "on" : "off",
				  refusal_str(z, error, why, sizeof(why)));
		*r = (struct refusal){ error, on };
	} else if (r && ok && r->on == on)
		r->error = 0;
	/*
	 * To the step a device ends also when another one with its MAC takes its place. A
	 * refusal would tell it that nothing is there, and what is zebra's would stay on it
	 */
	if (!ok && a->obj <= VOWN_ADDR && zvown_if(z, a->ifindex, &a->mac) &&
	    !rec_there(z, a->ifindex)) {
		ask_free(a);
		a->ops = NULL;
		a->look = 0;
		a->waits = true;
		event_add_timer_msec(zrouter.master, again_run, z, AGAIN_MS, &z->t_again);
		return;
	}
	ask_free(a);
	darr_remove(z->asks, a - z->asks);
	if (!clear) {
		struct vown_ev news = ev;

		news.type = VOWN_EV_NEWS;
		zvown_feed(z, &news);
	}
	zvown_feed(z, &ev);
}

/* ---- the hold ---- */

static uint32_t reason_now(void)
{
	return 1u << if_netlink_get_frr_protodown_r_bit();
}

/*
 * Which bits of the reason a request is about. Before the configuration is in, zebra does
 * not know yet which one is its own: the one that the zebra before has used.
 */
static uint32_t hold_mask(const struct dev_more *d, bool on)
{
	uint32_t had = d ? d->reasons : 0;

	return on || !had ? had | reason_now() : had;
}

static uint32_t hold_value(const struct dev_more *d)
{
	uint32_t had = d ? d->reasons : 0;

	return zo.config || !had || (had & reason_now()) ? reason_now() : had & -had;
}

/*
 * One that zebra made is down at first, and somebody can set it down. It is set up once the
 * hold is shown to be as wanted, and looked at again
 */
static bool up_ask(struct zvown *z, struct ask *a)
{
	const struct interface *ifp = zvown_if(z, a->ifindex, &a->mac);
	struct dev_more *d = dev_get(z, a->ifindex, &a->mac);
	struct dplane_macvlan_ask ask = { .act = DPLANE_MACVLAN_UP, .ifindex = a->ifindex };
	const struct zvown_link *l = link_find(a->ifindex);

	if (a->up || !ifp || !l->made)
		return false;
	a->up = true;
	d->up_error = 0;
	d->up = ask.number = zreq_number();
	strlcpy(ask.name, l->name, sizeof(ask.name));
	if (dplane_macvlan_ask(&ask) != ZEBRA_DPLANE_REQUEST_QUEUED)
		return false;
	a->look = zebra_if_pd_look_next();
	return dplane_intf_protodown_read(ifp, a->look) == ZEBRA_DPLANE_REQUEST_QUEUED;
}

/* The setting of the kernel, which takes the higher one of the device's and that of all */
static int setting(const char *ifname, const char *knob, int *value, int *own)
{
	int all, error = zvown_sysctl_get("all", knob, &all) ?: zvown_sysctl_get(ifname, knob, own);

	*value = error ? 0 : MAX(all, *own);
	return error;
}

static int setting_put(const char *ifname, const char *knob, int value)
{
	int error = zvown_sysctl_set(ifname, knob, value);

	if (error)
		zlog_warn("virtual router: net.ipv4.conf.%s.%s can not be set to %d: %s", ifname,
			  knob, value, safe_strerror(error));
	return error;
}

/*
 * The kernel answers an ARP request on each device that it reaches, for any address of the
 * node: not so where the interface or "all" has a value of arp_ignore already.
 */
static int arp_quiet(const struct interface *ifp)
{
	int value, own, error = setting(ifp->name, "arp_ignore", &value, &own);

	return !error && !value ? setting_put(ifp->name, "arp_ignore", 1) : error;
}

/* Before an IPv4 address of a group is anywhere: its interface does not answer for it */
static int parent_put(const struct zvown *z, const struct prefix *list)
{
	const struct interface *parent = if_of(z->parent);

	for (unsigned int i = 0; parent && i < darr_len(list); i++)
		if (list[i].family == AF_INET)
			return arp_quiet(parent);
	return 0;
}

/*
 * Before a group's device is open: it does not answer for the address of another one. One that
 * zebra made takes what comes in for its own, too, whose way back is through the interface
 */
static int open_put(const struct interface *ifp)
{
	int value, own, error = arp_quiet(ifp);

	if (error || !dev_made(ifp->ifindex))
		return error;
	error = setting(ifp->name, "rp_filter", &value, &own);
	return !error && value == 1 ? setting_put(ifp->name, "rp_filter", 2) : error;
}

static bool mac_of_group(const struct zvown *z, const struct ethaddr *mac)
{
	for (unsigned int e = 0; e < z->u.n_elect; e++)
		if (z->u.elect[e].used && z->wants[e].group &&
		    (want_has_mac(&z->u.elect[e].want, mac) ||
		     want_has_mac(&z->u.elect[e].runs, mac)))
			return true;
	return false;
}

/* The answer is the look behind the write: that one can do nothing and tell of no error */
static void hold_ask(struct zvown *z, struct ask *a)
{
	const struct dev_more *d = dev_get(z, a->ifindex, &a->mac);
	const uint32_t mask = hold_mask(d, a->value);
	struct interface *ifp = zvown_if(z, a->ifindex, &a->mac);
	int error;

	a->look = zebra_if_pd_look_next();
	a->up = false;
	if (!ifp) {
		ask_answered(z, a, false, true, ENODEV);
		return;
	}
	error = !a->value && mac_of_group(z, &a->mac) ? open_put(ifp) : 0;
	if (error) {
		ask_answered(z, a, false, true, error);
		return;
	}
	if (!zebra_if_pd_write(ifp, a->value, mask, a->value ? hold_value(d) : 0) ||
	    dplane_intf_protodown_read(ifp, a->look) != ZEBRA_DPLANE_REQUEST_QUEUED)
		ask_answered(z, a, false, true, EIO);
}

/*
 * 1: held, 0: not by zebra, NONE: zebra's reason is on and the device has its carrier. Or it is
 * one that zebra made, and is not up
 */
static uint32_t hold_read(bool made, bool down, uint32_t reasons, uint32_t flags, uint32_t mask)
{
	if (made && !CHECK_FLAG(flags, IFF_UP))
		return VOWN_NONE;
	if (!(reasons & mask))
		return 0;
	return down && !CHECK_FLAG(flags, IFF_LOWER_UP) ? 1 : VOWN_NONE;
}

bool zvown_look_answer(const struct zebra_dplane_ctx *ctx)
{
	uint32_t is, flags = dplane_ctx_get_ifp_flags(ctx);
	const struct interface *ifp;
	const struct vown_dev *rec;
	struct answered by;
	struct dev_more *d;
	struct ask *a;
	bool down;

	if (!answered_by(VOWN_HOLD, dplane_ctx_get_ifindex(ctx), dplane_ctx_get_intf_pd_seq(ctx),
			 &by))
		return false;
	a = by.a;
	d = dev_get(by.z, a->ifindex, &a->mac);
	if (!dplane_ctx_get_ifp_protodown_set(ctx)) {
		ask_answered(by.z, a, false, true,
			     zvown_if(by.z, a->ifindex, &a->mac) ? EIO : ENODEV);
		return true;
	}
	rec = rec_there(by.z, a->ifindex);
	ifp = rec && rec->made ? if_of(a->ifindex) : NULL;
	down = ifp && !CHECK_FLAG(flags, IFF_UP);
	is = hold_read(!!ifp, dplane_ctx_get_ifp_protodown(ctx),
		       dplane_ctx_get_ifp_rc_bitfield(ctx), down ? flags | IFF_UP : flags,
		       hold_mask(d, a->value));
	/* somebody has set it down behind the look, or the message about IFF_UP is on its way */
	if (is == a->value && !down && ifp && !CHECK_FLAG(ifp->flags, IFF_UP)) {
		ask_answered(by.z, a, true, false, 0);
		return true;
	}
	if (is == a->value && down) {
		if (up_ask(by.z, a))
			return true;
		is = VOWN_NONE;
	}
	if (is == a->value)
		d->reasons &= dplane_ctx_get_ifp_rc_bitfield(ctx);
	ask_answered(by.z, a, is == a->value, true, down && d->up_error ? d->up_error : EBUSY);
	return true;
}

/* Each request is told of as well, also one that changes nothing: that is no news */
void zvown_hold_told(const struct zebra_dplane_ctx *ctx)
{
	const ifindex_t ifindex = dplane_ctx_get_ifindex(ctx);
	const struct zvown_link *l = link_find(ifindex);
	struct zvown *z = l ? zvown_find(l->parent) : NULL;
	const struct vown_dev *d = z ? rec_there(z, ifindex) : NULL;
	const struct vown_ev ev = {
		.type = VOWN_EV_NEWS,
		.obj = VOWN_HOLD,
		.ifindex = ifindex,
	};
	const struct dev_more *more = d ? dev_find(z, ifindex, &d->mac) : NULL;
	uint32_t as = obj_as(d, VOWN_HOLD), flags = dplane_ctx_get_ifp_flags(ctx);
	const struct ask *a;

	if (as == VOWN_NONE || !dplane_ctx_get_ifp_protodown_set(ctx))
		return;
	/* it is down until the request for that is done, which tells no news */
	a = d->made ? ask_find(z, VOWN_HOLD, ifindex, &d->mac) : NULL;
	if (a && (!a->up || more->up))
		SET_FLAG(flags, IFF_UP);
	if (hold_read(d->made, dplane_ctx_get_ifp_protodown(ctx),
		      dplane_ctx_get_ifp_rc_bitfield(ctx), flags, hold_mask(more, as)) != as)
		zvown_feed(z, &ev);
}

/* ---- the addresses ---- */

static struct addr_op *op_get(struct ask *a, const struct prefix *p)
{
	struct addr_op *op;

	for (unsigned int i = 0; i < darr_len(a->ops); i++)
		if (prefix_same(&a->ops[i].p, p))
			return &a->ops[i];
	op = darr_appendz(a->ops);
	op->p = *p;
	return op;
}

static void op_send(struct interface *ifp, struct addr_op *op)
{
	struct connected tmp = { .address = &op->p };
	/* the kernel's own, its peer included, is deleted */
	struct connected *c = op->del ? addr_on(ifp, &op->p) : NULL;

	(void)zreq_step(&op->req, &(struct zreq_event){
					  .kind = ZREQ_EV_ASK,
					  .now = zreq_now_ms(),
					  .op = zreq_number(),
				  });
	op->track = zreq_track_new();
	(void)dplane_intf_addr_request(ifp, c ? c : &tmp, !op->del, op->p.family == AF_INET6,
				       op->req.op, op->track);
}

/* What is to go goes first: the same address with another length can be in the way */
static void addr_push(struct zvown *z, struct ask *a)
{
	struct interface *ifp = zvown_if(z, a->ifindex, &a->mac);
	bool dels = false, sent = false;
	int error = 0;

	for (unsigned int i = 0; i < darr_len(a->ops); i++) {
		if (a->ops[i].req.op)
			return;
		dels = dels || a->ops[i].del;
		error = error ?: a->ops[i].error;
	}
	for (unsigned int i = 0; i < darr_len(a->ops) && ifp; i++) {
		if (dels ? !a->ops[i].del : !a->ops[i].add)
			continue;
		op_send(ifp, &a->ops[i]);
		sent = true;
	}
	if (!sent)
		ask_answered(z, a, ifp && !error, true, ifp ? error : ENODEV);
}

/* The device has exactly the addresses of the list, of those that are zebra's */
static void addr_ask(struct zvown *z, struct ask *a)
{
	const struct prefix *list = list_of(z, a->value);
	struct interface *ifp = zvown_if(z, a->ifindex, &a->mac);
	struct dev_more *d = dev_get(z, a->ifindex, &a->mac);
	struct connected *c;
	int error;

	if (!ifp) {
		ask_answered(z, a, false, true, ENODEV);
		return;
	}
	error = list && mac_of_group(z, &a->mac) ? parent_put(z, list) : 0;
	if (error) {
		ask_answered(z, a, false, true, error);
		return;
	}
	frr_each (if_connected, ifp->connected, c)
		if (CHECK_FLAG(c->conf, ZEBRA_IFC_REAL) &&
		    addr_zebras(z, a->ifindex, &a->mac, c->address) &&
		    (!addrs_have(list, c->address) || !addr_usable(c->address, c->flags))) {
			op_get(a, c->address)->del = true;
			if (!addrs_have_host(list, c->address))
				addr_was_there(d, c->address);
		}
	/* and what the kernel has not told of yet */
	for (unsigned int i = 0; i < darr_len(d->addrs); i++)
		if (!addrs_have(list, &d->addrs[i]))
			op_get(a, &d->addrs[i])->del = true;
	for (unsigned int i = 0; i < darr_len(list); i++) {
		c = addr_on(ifp, &list[i]);
		if (c && addr_usable(&list[i], c->flags))
			continue;
		if (!file_has_addr(z, a, &list[i])) {
			darr_free(a->ops);
			ask_answered(z, a, false, true, NOT_WRITTEN);
			return;
		}
		op_get(a, &list[i])->add = true;
	}
	addr_push(z, a);
}

static void op_answered(struct zvown *z, struct ask *a, struct addr_op *op, int error)
{
	struct interface *ifp = zvown_if(z, a->ifindex, &a->mac);
	const struct connected *c = ifp ? addr_on(ifp, &op->p) : NULL;
	struct dev_more *d = dev_get(z, a->ifindex, &a->mac);

	op->req.op = 0;
	zreq_track_leave(&op->track);
	if (op->del) {
		op->del = false;
		if (error == EADDRNOTAVAIL || error == ENODEV || error == ENOENT || error == ESRCH)
			error = 0;
		if (error)
			op->add = false;
		else if (!op->add)
			addrs_del(d->addrs, &op->p);
	} else {
		op->add = false;
		/* it is there already. As the kernel does not use it: once more without detection */
		if (error == EEXIST) {
			error = 0;
			op->del = op->add = c && !addr_usable(&op->p, c->flags);
		}
	}
	op->error = error;
	addr_push(z, a);
}

bool zvown_addr_answer(const struct zebra_dplane_ctx *ctx)
{
	struct answered by;

	if (!answered_by(VOWN_ADDR, dplane_ctx_get_ifindex(ctx), dplane_ctx_get_req_id(ctx), &by) ||
	    !prefix_same(&by.op->p, dplane_ctx_get_intf_addr(ctx)))
		return false;
	op_answered(by.z, by.a, by.op,
		    dplane_ctx_get_status(ctx) == ZEBRA_DPLANE_REQUEST_SUCCESS
			    ? 0
			    : (dplane_ctx_get_errno(ctx) ?: EIO));
	return true;
}

void zvown_addr_told(ifindex_t ifindex, const struct prefix *p, bool present, uint32_t flags)
{
	const struct zvown_link *l = link_find(ifindex);
	struct zvown *z = l ? zvown_find(l->parent) : NULL;
	const struct vown_dev *d = z ? rec_there(z, ifindex) : NULL;
	uint32_t as = obj_as(d, VOWN_ADDR);
	const struct vown_ev ev = {
		.type = VOWN_EV_NEWS,
		.obj = VOWN_ADDR,
		.ifindex = ifindex,
	};
	const struct ask *a;

	/* beside zebra's own another length is one too many, else it is the operator's word */
	if (d && present && !addrs_have_host(list_of(z, as), p))
		addr_was_there(dev_find(z, ifindex, &d->mac), p);
	if (as == VOWN_NONE)
		return;
	if (addrs_have(list_of(z, as), p)) {
		if (present && addr_usable(p, flags))
			return;
		/* zebra takes it off itself, to put it on again */
		a = ask_find(z, VOWN_ADDR, ifindex, &d->mac);
		for (unsigned int i = 0; a && !present && i < darr_len(a->ops); i++)
			if (prefix_same(&a->ops[i].p, p) && a->ops[i].del)
				return;
	} else if (!present || !addr_zebras(z, ifindex, &d->mac, p))
		return;
	zvown_feed(z, &ev);
}

/* ---- the device itself ---- */

static vrf_id_t mac_vrf(const struct zvown *z, const struct ethaddr *mac)
{
	for (unsigned int e = 0; e < z->u.n_elect; e++) {
		const struct vown_want *w = &z->wants[e].want;

		if (w->on && w->make && want_has_mac(w, mac))
			return w->vrf;
	}
	return VRF_DEFAULT;
}

static bool name_taken(const char *name)
{
	return !!if_lookup_by_name_per_ns(zebra_ns_get(), name);
}

/* The name of the device that is to be made: from here on it is in the file */
static void name_pick(const struct zvown *z, struct mac_more *m)
{
	char name[IFNAMSIZ];

	if (!vname_pick(&zo.name_last, name_taken, name, sizeof(name)))
		name[0] = '\0';
	vname_ask(&m->made, z->parent, &m->mac, name);
}

static void mac_settle(struct zvown *z, const struct ethaddr *mac);

/* The one of the parent's that the kernel has made, if zebra knows it already */
static struct zvown_link *made_find(const struct zvown *z, struct vname *n)
{
	struct zvown_link *l = zvown_macs_find_gteq(&zo.macs,
						    &(struct zvown_link){ .parent = z->parent });

	for (; l && l->parent == z->parent; l = zvown_macs_next(&zo.macs, l)) {
		const struct vname_dev is = link_dev(l);

		if (!l->made && vname_told(n, &is) == VNAME_ZEBRAS)
			return l;
	}
	return NULL;
}

/* The device that was made for the MAC is no longer there: the step asks for another one */
static void made_is_gone(struct zvown *z, const struct ethaddr *mac)
{
	struct vown_ev gone = { .type = VOWN_EV_LINK, .mac = *mac };

	for (unsigned int i = 0; i < z->u.n_dev; i++) {
		const struct vown_dev *d = &z->u.dev[i];

		if (!rec_is_made(d) || !mac_same(&d->mac, mac))
			continue;
		gone.ifindex = d->ifindex;
		zvown_feed(z, &gone);
		return;
	}
}

/*
 * Somebody has given another MAC to the device that was made for asked: it goes. Where the
 * request goes on until then, the step asks for another one behind that
 */
static void made_is_astray(struct zvown *z, struct zvown_link *l, const struct ethaddr *asked)
{
	const struct vown_ev surplus = {
		.type = VOWN_EV_SURPLUS,
		.ifindex = l->ifindex,
		.mac = l->mac,
	};

	l->surplus = true;
	/* before the answer the step can have had it as one of the operator's */
	mac_settle(z, &surplus.mac);
	zvown_feed(z, &surplus);
	if (!l->doubt)
		made_is_gone(z, asked);
}

/* The name was in the request of a deletion */
static void name_deleted(struct zvown *z, const char *name)
{
	for (unsigned int i = 0; i < darr_len(z->macs); i++) {
		const struct ethaddr mac = z->macs[i].mac;

		if (!vname_deleted(&z->macs[i].made, name))
			continue;
		made_is_gone(z, &mac);
		return;
	}
}

/*
 * The kernel has made the device or it has not. One that was heard of meanwhile is zebra's or
 * somebody else's from now on, and the step is told of it
 */
static void make_answered(struct zvown *z, struct ask *a, int error)
{
	const struct ethaddr mac = a->mac;
	struct vname *n = &mac_get(z, &mac)->made;
	struct zvown_link *l;
	uint32_t ifindex;
	bool again;

	const bool ours = vname_answer(n, !error, &ifindex, &again) == VNAME_ZEBRAS;

	l = link_find(ifindex);
	if (l) {
		l->waits = false;
		l->made = ours;
	} else if (n->state == VNAME_DONE) {
		l = made_find(z, n);
		if (l) {
			l->made = true;
			l->doubt = n->state == VNAME_DONE;
		}
	}
	ask_answered(z, a, !error, true, error);
	if (again)
		made_is_gone(z, &mac);
	if (l && l->made && !mac_same(&l->mac, &mac))
		made_is_astray(z, l, &mac);
	else if (l)
		mac_settle(z, &l->mac);
}

/* Its ifindex the kernel tells: that is a message as any other */
static void link_ask(struct zvown *z, struct ask *a)
{
	struct dplane_macvlan_ask ask = {
		.act = a->value ? DPLANE_MACVLAN_MAKE : DPLANE_MACVLAN_DELETE,
		.mac = a->mac,
	};
	const struct zvown_link *l = link_find(a->ifindex);
	struct mac_more *m = mac_get(z, &a->mac);

	if (a->value) {
		const vrf_id_t vrf = mac_vrf(z, &a->mac);

		/* the kernel has made one, and zebra is about to read of it */
		if (m->made.state != VNAME_OUT) {
			ask_answered(z, a, false, true, EBUSY);
			return;
		}
		if (!file_has_made(z, m)) {
			make_answered(z, a, m->made.dev.name[0] ? NOT_WRITTEN : ENFILE);
			return;
		}
		strlcpy(ask.name, m->made.dev.name, sizeof(ask.name));
		ask.parent = z->parent;
		/* a VRF has the number of its device */
		ask.master = vrf == VRF_DEFAULT ? 0 : vrf;
	} else {
		l = l && l->parent == z->parent ? l : NULL;
		if (!l || !l->made) {
			ask_answered(z, a, !l, true, l ? EPERM : 0);
			return;
		}
		strlcpy(ask.name, l->name, sizeof(ask.name));
		ask.ifindex = a->ifindex;
	}
	a->look = ask.number = zreq_number();
	if (dplane_macvlan_ask(&ask) == ZEBRA_DPLANE_REQUEST_QUEUED)
		return;
	if (a->value)
		make_answered(z, a, EIO);
	else
		ask_answered(z, a, false, true, EIO);
}

void zvown_link_answer(const struct zebra_dplane_ctx *ctx)
{
	const struct dplane_macvlan_ask *ask = dplane_ctx_get_macvlan(ctx);
	int error = dplane_ctx_get_status(ctx) == ZEBRA_DPLANE_REQUEST_SUCCESS
			    ? 0
			    : (dplane_ctx_get_errno(ctx) ?: EIO);
	struct zvown *z;

	if (ask->act == DPLANE_MACVLAN_DELETE && error == ENODEV)
		error = 0;
	frr_each (zvowns, &zo.parents, z) {
		for (unsigned int i = 0; i < darr_len(z->devs); i++) {
			if (ask->act != DPLANE_MACVLAN_UP || z->devs[i].up != ask->number)
				continue;
			z->devs[i].up = 0;
			z->devs[i].up_error = error;
			return;
		}
		for (unsigned int i = 0; i < darr_len(z->asks); i++) {
			struct ask *a = &z->asks[i];

			if (a->obj != VOWN_LINK || a->look != ask->number)
				continue;
			if (a->value) {
				make_answered(z, a, error);
				return;
			}
			ask_answered(z, a, !error, true, error);
			if (!error)
				name_deleted(z, ask->name);
			return;
		}
	}
}

/* ---- the drop filter ---- */

/* The handle of the filter for the MAC on the parent, 0: none was chosen yet */
static uint32_t filter_handle(const struct zvown *z, const struct ethaddr *mac)
{
	const struct mac_more *m = zsvc_mac_vrrp(mac) ? NULL : mac_find(z, mac);

	if (zsvc_mac_vrrp(mac))
		return ZEBRA_TC_SVC_HANDLE_MIN | (mac->octet[4] << 8) | mac->octet[5];
	return m ? m->handle : 0;
}

static void filter_send(struct zvown *z, struct ask *a, bool in)
{
	(void)zreq_step(&a->req, &(struct zreq_event){
					 .kind = ZREQ_EV_ASK,
					 .now = zreq_now_ms(),
					 .op = zreq_number(),
				 });
	zreq_track_leave(&a->track);
	a->track = zreq_track_new();
	if (in)
		zsvc_tc_filter_in(z->parent, filter_handle(z, &a->mac), &a->mac, a->req.op,
				  a->track);
	else
		zsvc_tc_filter_out(z->parent, filter_handle(z, &a->mac), a->req.op, a->track);
}

static void filter_ask(struct zvown *z, struct ask *a)
{
	/* it goes with the parent */
	if (!if_of(z->parent))
		ask_answered(z, a, !a->value, true, ENODEV);
	else if (!filter_handle(z, &a->mac))
		/* it can be chosen once the filters of the parent are read. None was put in yet */
		ask_answered(z, a, !a->value, true, EAGAIN);
	else if (!a->value && zsvc_mac_taken(z->parent, &a->mac))
		/* it is that set's as it stands: no frame passes in between */
		ask_answered(z, a, true, true, 0);
	else if (a->value && !file_has_filter(z, &a->mac, filter_handle(z, &a->mac)))
		ask_answered(z, a, false, true, NOT_WRITTEN);
	else
		filter_send(z, a, a->value);
}

int zvown_filter_answer(const struct zebra_tc_result *r)
{
	bool del = r->op == DPLANE_OP_TC_FILTER_DELETE;
	struct zvown *z = zvown_find(r->ifindex);
	struct ask *a = NULL;
	int error;

	if (!z || r->sock != ZEBRA_TC_OWNER_ZEBRA || (!del && r->op != DPLANE_OP_TC_FILTER_ADD))
		return 0;
	for (unsigned int i = 0; i < darr_len(z->asks) && !a; i++)
		if (z->asks[i].obj == VOWN_FILTER && z->asks[i].req.op &&
		    z->asks[i].req.op == r->req_id &&
		    filter_handle(z, &z->asks[i].mac) == r->filter->handle)
			a = &z->asks[i];
	if (!a)
		return 0;
	error = r->done ? 0 : (r->error ?: EIO);
	/* EINVAL: the device has no qdisc that a filter could be in */
	if (del && (error == ENOENT || error == EINVAL || error == ENODEV))
		error = 0;
	if (!del && !a->again && (error == EINVAL || error == EEXIST)) {
		/*
		 * One with other keys can be there, which the kernel does not change in place.
		 * What stands at a preference and a handle of zebra's is zebra's to replace
		 */
		a->again = true;
		filter_send(z, a, false);
	} else if (del && a->value && !error)
		filter_send(z, a, true);
	else
		ask_answered(z, a, !error, true, error);
	return 0;
}

static void filter_news(struct zvown *z, const struct ethaddr *mac)
{
	const struct vown_ev ev = { .type = VOWN_EV_NEWS, .obj = VOWN_FILTER, .mac = *mac };

	zvown_feed(z, &ev);
}

/* The filters of the parent are gone, handle 0: all of them */
static void filters_gone(struct zvown *z, uint32_t handle)
{
	struct ethaddr *macs = NULL;

	for (unsigned int i = 0; i < z->u.n_dev; i++) {
		const struct vown_dev *d = &z->u.dev[i];
		const struct ask *a;

		if (!d->used || rec_mac(z, &d->mac) != d || obj_as(d, VOWN_FILTER) != 1 ||
		    (handle && filter_handle(z, &d->mac) != handle))
			continue;
		a = ask_find(z, VOWN_FILTER, 0, &d->mac);
		/* zebra takes it out itself, to put it in anew */
		if (!a || !a->again)
			*darr_append(macs) = d->mac;
	}
	for (unsigned int i = 0; i < darr_len(macs); i++)
		filter_news(z, &macs[i]);
	darr_free(macs);
}

int zvown_filter_told(const struct zebra_tc_filter_event *ev)
{
	const struct tc_filter *f = ev->filter;
	struct zvown *z = zvown_find(f->ifindex);
	const struct vown_dev *d = NULL;
	uint32_t as;

	if (!z || f->parent != TC_FILTER_PARENT_CLSACT_INGRESS ||
	    f->priority != ZEBRA_TC_SVC_PREF || ev->chain)
		return 0;
	if (ev->deleted) {
		filters_gone(z, f->handle);
		return 0;
	}
	for (unsigned int i = 0; i < z->u.n_dev && !d; i++)
		if (z->u.dev[i].used && filter_handle(z, &z->u.dev[i].mac) == f->handle)
			d = rec_mac(z, &z->u.dev[i].mac);
	as = obj_as(d, VOWN_FILTER);
	if (as == VOWN_NONE)
		return 0;
	if (as == 1 && f->kind == TC_FILTER_FLOWER && f->protocol == TC_PROTOCOL_ALL &&
	    f->u.flower.action == TC_FLOWER_ACTION_DROP &&
	    f->u.flower.filter_bm == TC_FLOWER_DST_MAC && mac_same(&f->u.flower.dst_mac, &d->mac))
		return 0;
	filter_news(z, &d->mac);
	return 0;
}

int zvown_filters_deleted(ifindex_t ifindex)
{
	struct zvown *z = zvown_find(ifindex);

	if (z)
		filters_gone(z, 0);
	return 0;
}

/* ---- the bridge's own entry ---- */

/*
 * The row of the bridge has one writer, which is told in each pass whether the entry is to
 * stand (zebra_evpn_fdb_gw.h). An old parent and the one in its place can have the same
 * bridge, VLAN and MAC: the one that is there has the say.
 */
static bool entry_others(const struct zvown *z, const struct place *at, const struct ethaddr *mac,
			 bool left)
{
	const struct zvown *o;

	if (!left && if_of(z->parent))
		return false;
	frr_each (zvowns_const, &zo.parents, o) {
		const struct mac_more *m = o != z && o->place.bridge == at->bridge &&
							   o->place.vlan == at->vlan &&
							   if_of(o->parent)
						   ? mac_find(o, mac)
						   : NULL;

		if (m && m->word != ZFDB_GW_EV_WAIT)
			return true;
	}
	return false;
}

#define ENTRY_NOT_KNOWN -1

/* 0: it is so, else the errno, or that it is not known yet */
static int entry_say(const struct zvown *z, const struct mac_more *m, const struct place *at,
		     bool left)
{
	const enum zfdb_gw_event_kind word = left ? ZFDB_GW_EV_OFF : m->word;
	const struct zfdb_gw *gw;

	/* a parent that is no bridge's: what is sent to the MAC gets to it without an entry */
	if (!at->bridge)
		return 0;
	if (!if_of(at->bridge))
		return word == ZFDB_GW_EV_OFF ? 0 : ENODEV;
	if (word == ZFDB_GW_EV_OFF && entry_others(z, at, &m->mac, left))
		return 0;
	if (word == ZFDB_GW_EV_ON && !file_has_entry(z, &m->mac, at))
		return NOT_WRITTEN;
	if (zfdb_gw_ask(at->bridge, at->vlan, &m->mac, word))
		return 0;
	gw = zfdb_gw_find(at->bridge, at->vlan, &m->mac);
	if (gw && gw->err && gw->word == (word == ZFDB_GW_EV_ON ? ZFDB_GW_ON : ZFDB_GW_OFF))
		return gw->err;
	return ENTRY_NOT_KNOWN;
}

static void entry_pass(struct zvown *z)
{
	struct entry_is {
		struct ethaddr mac;
		int error;
	} *is = NULL;

	for (unsigned int i = 0; i < darr_len(z->macs); i++) {
		struct mac_more *m = &z->macs[i];
		int error;

		if (m->word == ZFDB_GW_EV_WAIT)
			continue;
		error = entry_say(z, m, &z->place, false);
		for (unsigned int p = 0; p < darr_len(m->left);) {
			int left = entry_say(z, m, &m->left[p], true);

			if (left) {
				error = error ?: left;
				p++;
			} else
				darr_remove(m->left, p);
		}
		*darr_append(is) = (struct entry_is){ m->mac, error };
	}
	/* a step changes the words, and those go out in the next pass */
	for (unsigned int i = 0; i < darr_len(is); i++) {
		struct mac_more *m = mac_find(z, &is[i].mac);
		struct ask *a = ask_find(z, VOWN_ENTRY, 0, &is[i].mac);

		if (m && m->out && a) {
			if (is[i].error == ENTRY_NOT_KNOWN)
				continue;
			m->out = false;
			ask_answered(z, a, !is[i].error, true, is[i].error);
		} else if (m && !a && is[i].error &&
			   obj_as(rec_mac(z, &is[i].mac), VOWN_ENTRY) != VOWN_NONE) {
			const struct vown_ev ev = {
				.type = VOWN_EV_NEWS,
				.obj = VOWN_ENTRY,
				.mac = is[i].mac,
			};

			zvown_feed(z, &ev);
		}
	}
	darr_free(is);
}

void zvown_pass(void)
{
	struct zvown *z;

	frr_each (zvowns, &zo.parents, z)
		entry_pass(z);
}

static void entry_ask(struct zvown *z, struct ask *a)
{
	struct mac_more *m = mac_get(z, &a->mac);

	m->word = a->value ? ZFDB_GW_EV_ON : ZFDB_GW_EV_OFF;
	m->out = true;
	zsvc_irb_devices_schedule();
}

/* ---- what the step says ---- */

/* What is about to be asked goes into the file before it */
static void act_noted(struct zvown *z, const struct vown_act *act)
{
	const struct vown_dev *d = &z->u.dev[act->dev];

	if (act->type != VOWN_ACT_ASK)
		return;
	if (act->obj == VOWN_HOLD && act->value) {
		struct dev_more *more = dev_get(z, d->ifindex, &d->mac);

		more->reasons |= hold_value(more);
	} else if (act->obj == VOWN_ADDR) {
		const struct prefix *list = list_of(z, act->value);
		struct dev_more *more = dev_get(z, d->ifindex, &d->mac);

		for (unsigned int i = 0; i < darr_len(list); i++)
			addrs_add(&more->addrs, &list[i]);
	} else if (act->obj > VOWN_ADDR) {
		struct mac_more *m = mac_get(z, &d->mac);

		if (act->obj == VOWN_LINK && act->value && m->made.state == VNAME_IDLE)
			name_pick(z, m);
		if (act->obj == VOWN_FILTER && !m->handle)
			m->handle = filter_handle(z, &m->mac) ?: zsvc_tc_handle(z->parent, &m->mac);
	}
}

/* The file can be written again: what waited for that is asked for with the next step */
static void file_is_written(struct zvown *z)
{
	z->file_error = 0;
	for (unsigned int o = 0; o < VOWN_OBJS; o++) {
		for (unsigned int i = 0; i < darr_len(z->devs); i++)
			if (z->devs[i].refused[o].error == NOT_WRITTEN)
				z->devs[i].refused[o].error = 0;
		for (unsigned int i = 0; i < darr_len(z->macs); i++)
			if (z->macs[i].refused[o].error == NOT_WRITTEN)
				z->macs[i].refused[o].error = 0;
	}
}

/*
 * What zebra has asked for and what it has made, also where the step has no record of it: beside
 * a device of the operator's with the MAC, or not yet
 */
static void made_keep(const struct zvown *z, struct zvown_file_dev **devs)
{
	const unsigned int n = darr_len(*devs);
	const struct zvown_link from = { .parent = z->parent };
	const struct zvown_link *l;

	for (unsigned int i = 0; i < darr_len(z->macs); i++) {
		const struct mac_more *m = &z->macs[i];
		struct zvown_file_dev *line;

		if (m->made.state == VNAME_IDLE)
			continue;
		line = darr_appendz(*devs);
		line->mac = m->mac;
		line->made = true;
		strlcpy(line->name, m->made.dev.name, sizeof(line->name));
	}
	for (l = zvown_macs_const_find_gteq(&zo.macs, &from); l && l->parent == z->parent;
	     l = zvown_macs_const_next(&zo.macs, l)) {
		struct zvown_file_dev *line;
		bool there = !l->made || l->doubt;

		for (unsigned int i = 0; i < n && !there; i++)
			there = (*devs)[i].ifindex == l->ifindex && (*devs)[i].made;
		if (there)
			continue;
		line = darr_appendz(*devs);
		line->ifindex = l->ifindex;
		line->mac = l->mac;
		line->made = true;
		strlcpy(line->name, l->name, sizeof(line->name));
	}
}

static void file_keep(struct zvown *z)
{
	struct zvown_file file = { .parent = z->parent };
	char *text = NULL;
	int error;

	if (z->starts)
		return;
	for (unsigned int i = 0; i < z->u.n_dev; i++) {
		const struct vown_dev *d = &z->u.dev[i];
		struct dev_more *more = d->used ? dev_find(z, d->ifindex, &d->mac) : NULL;
		const struct zvown_link *l = d->used ? link_find(d->ifindex) : NULL;
		struct zvown_file_dev *line;

		if (!d->used)
			continue;
		/* that one has its name alone */
		if (rec_is_made(d) || (d->surplus && l && l->doubt))
			continue;
		line = darr_append(file.devs);
		l = l && l->parent == z->parent ? l : NULL;
		*line = (struct zvown_file_dev){
			.ifindex = d->ifindex,
			.mac = d->mac,
			/* one with another name by now is the operator's before the step has it */
			.made = l ? d->made && l->made : d->made,
			.reasons = more ? more->reasons : 0,
			/* only read here */
			.addrs = more ? more->addrs : NULL,
		};
		if (l && more)
			strlcpy(more->name, l->name, sizeof(more->name));
		if (l || more)
			strlcpy(line->name, l ? l->name : more->name, sizeof(line->name));
	}
	made_keep(z, &file.devs);
	for (unsigned int i = 0; i < darr_len(z->macs); i++) {
		const struct mac_more *m = &z->macs[i];

		if (z->place.bridge)
			*darr_append(file.entries) =
				(struct zvown_file_entry){ m->mac, z->place.bridge, z->place.vlan };
		if (m->handle)
			*darr_append(file.filters) = (struct zvown_file_filter){ m->mac,
										 m->handle };
		for (unsigned int p = 0; p < darr_len(m->left); p++)
			*darr_append(file.entries) = (struct zvown_file_entry){ m->mac,
										m->left[p].bridge,
										m->left[p].vlan };
	}
	if (darr_len(file.devs))
		text = zvown_file_text(&file);
	darr_free(file.devs);
	darr_free(file.entries);
	darr_free(file.filters);
	if (text && z->written ? strmatch(text, z->written) : text == z->written) {
		file_is_written(z);
		darr_free(text);
		return;
	}
	error = zvown_file_write(z->parent, text);
	if (error) {
		if (error != z->file_error)
			zlog_warn("virtual router: what zebra has below %u can not be written down (%s), nothing more is put there",
				  z->parent, safe_strerror(error));
		z->file_error = error;
		darr_free(text);
		return;
	}
	file_is_written(z);
	darr_free(z->written);
	z->written = text;
}

static void act_ask(struct zvown *z, const struct vown_act *act)
{
	const struct vown_dev *d = &z->u.dev[act->dev];
	struct ask *a = darr_appendz(z->asks);

	a->obj = act->obj;
	a->ifindex = d->ifindex;
	a->mac = d->mac;
	a->value = act->value;
	a->surplus = d->surplus;
	switch (a->obj) {
	case VOWN_HOLD:
		hold_ask(z, a);
		break;
	case VOWN_ADDR:
		addr_ask(z, a);
		break;
	case VOWN_ENTRY:
		entry_ask(z, a);
		break;
	case VOWN_FILTER:
		filter_ask(z, a);
		break;
	case VOWN_LINK:
		link_ask(z, a);
		break;
	case VOWN_OBJS:
		break;
	}
}

static void ends_look(void);

/* What the run is of: a device can have come, or be another one, since it was configured */
static const struct zvown_want *run_want(struct zvown *z, unsigned int elect)
{
	struct zvown_want *w = &z->wants[elect];

	for (unsigned int l = 0; l < w->want.n; l++)
		w->want.leg[l].ifindex = z->u.elect[elect].want.leg[l].ifindex;
	return w;
}

static void act_do(struct zvown *z, const struct vown_act *act)
{
	const struct zvown_word word = {
		.type = act->type,
		.parent = z->parent,
		.run = act->run,
		.ends = act->ends,
		.want = act->type == VOWN_ACT_RUN ? run_want(z, act->elect) : NULL,
	};

	switch (act->type) {
	case VOWN_ACT_ASK:
		act_ask(z, act);
		break;
	case VOWN_ACT_RUN:
	case VOWN_ACT_OPEN:
	case VOWN_ACT_HELD:
	case VOWN_ACT_SHUT:
		hook_call(zvown_word, &word);
		break;
	case VOWN_ACT_END:
		z->ended = true;
		z->closed = act->ok;
		ends_look();
		break;
	}
}

static void room_make(struct zvown *z)
{
	unsigned int room = 0, need = VOWN_LEGS * z->u.n_elect + 1;

	for (unsigned int i = 0; i < z->u.n_dev; i++)
		room += !z->u.dev[i].used;
	if (room >= need)
		return;
	z->u.dev = XREALLOC(MTYPE_ZVOWN_ARRAY, z->u.dev, (z->u.n_dev + need) * sizeof(*z->u.dev));
	memset(z->u.dev + z->u.n_dev, 0, need * sizeof(*z->u.dev));
	z->u.n_dev += need;
}

static void feed_one(struct zvown *z, const struct vown_ev *ev)
{
	struct vown_act *acts;
	unsigned int n;

	room_make(z);
	acts = XCALLOC(MTYPE_ZVOWN_ARRAY, VOWN_ACTS(&z->u) * sizeof(*acts));
	z->ended = false;
	z->u.run_last = zo.run_last;
	n = vown_step(&z->u, ev, acts);
	if (z->u.run_last == UINT32_MAX && zo.run_last != UINT32_MAX)
		zlog_err(
			"virtual router: the numbers of the runs are used up, no election begins until zebra is started again");
	zo.run_last = z->u.run_last;
	for (unsigned int i = 0; i < n; i++)
		act_noted(z, &acts[i]);
	file_keep(z);
	for (unsigned int i = 0; i < n; i++)
		act_do(z, &acts[i]);
	XFREE(MTYPE_ZVOWN_ARRAY, acts);
}

static void want_free(struct zvown_want *w)
{
	for (unsigned int l = 0; l < VOWN_LEGS; l++)
		darr_free(w->addrs[l]);
	memset(w, 0, sizeof(*w));
}

static void zvown_free(struct zvown *z)
{
	zvowns_del(&zo.parents, z);
	event_cancel(&z->t_retry);
	event_cancel(&z->t_again);
	event_cancel(&z->t_look);
	event_cancel(&z->t_tidy);
	event_cancel(&z->t_renew);
	for (unsigned int i = 0; i < darr_len(z->asks); i++)
		ask_free(&z->asks[i]);
	for (unsigned int i = 0; i < z->u.n_elect; i++)
		want_free(&z->wants[i]);
	for (unsigned int i = 0; i < darr_len(z->lists); i++)
		darr_free(z->lists[i].addrs);
	for (unsigned int i = 0; i < darr_len(z->devs); i++) {
		darr_free(z->devs[i].addrs);
		darr_free(z->devs[i].had);
	}
	for (unsigned int i = 0; i < darr_len(z->macs); i++)
		darr_free(z->macs[i].left);
	darr_free(z->says);
	darr_free(z->asks);
	darr_free(z->lists);
	darr_free(z->devs);
	darr_free(z->macs);
	darr_free(z->next);
	darr_free(z->written);
	XFREE(MTYPE_ZVOWN_ARRAY, z->u.dev);
	XFREE(MTYPE_ZVOWN_ARRAY, z->u.elect);
	XFREE(MTYPE_ZVOWN_ARRAY, z->wants);
	XFREE(MTYPE_ZVOWN, z);
}

static bool zvown_empty(const struct zvown *z)
{
	for (unsigned int i = 0; i < z->u.n_dev; i++)
		if (z->u.dev[i].used)
			return false;
	for (unsigned int i = 0; i < z->u.n_elect; i++)
		if (z->u.elect[i].used)
			return false;
	for (unsigned int i = 0; i < darr_len(z->macs); i++)
		if (z->macs[i].made.state != VNAME_IDLE)
			return false;
	return !darr_len(z->asks);
}

static void tidy_run(struct event *event)
{
	struct zvown *z = EVENT_ARG(event);

	if (!zvown_empty(z))
		return;
	zvown_free(z);
	ends_look();
}

/* What nothing refers to any longer goes */
static void tidy(struct zvown *z)
{
	for (unsigned int e = 0; e < z->u.n_elect; e++) {
		struct vown_elect *el = &z->u.elect[e];

		if (!el->used || el->run || el->want.on)
			continue;
		memset(el, 0, sizeof(*el));
		want_free(&z->wants[e]);
	}
	for (unsigned int i = 0; i < darr_len(z->devs);) {
		const struct ethaddr *mac = &z->devs[i].mac;
		bool used = !!ask_find(z, VOWN_HOLD, z->devs[i].ifindex, mac) ||
			    !!ask_find(z, VOWN_ADDR, z->devs[i].ifindex, mac);

		for (unsigned int d = 0; d < z->u.n_dev && !used; d++)
			used = z->u.dev[d].used && mac_same(&z->u.dev[d].mac, mac) &&
			       z->u.dev[d].ifindex == (uint32_t)z->devs[i].ifindex;
		if (used) {
			i++;
			continue;
		}
		darr_free(z->devs[i].addrs);
		darr_free(z->devs[i].had);
		darr_remove(z->devs, i);
	}
	for (unsigned int i = 0; i < darr_len(z->macs);) {
		bool used = false;

		for (unsigned int d = 0; d < z->u.n_dev && !used; d++)
			used = z->u.dev[d].used && mac_same(&z->u.dev[d].mac, &z->macs[i].mac);
		if (used || z->macs[i].made.state != VNAME_IDLE) {
			i++;
			continue;
		}
		darr_free(z->macs[i].left);
		darr_remove(z->macs, i);
	}
	for (unsigned int i = 0; i < darr_len(z->lists);) {
		if (list_used(z, z->lists[i].number)) {
			i++;
			continue;
		}
		darr_free(z->lists[i].addrs);
		darr_remove(z->lists, i);
	}
	if (zvown_empty(z))
		event_add_event(zrouter.master, tidy_run, z, 0, &z->t_tidy);
}

static void retry_run(struct event *event)
{
	const struct vown_ev ev = { .type = VOWN_EV_RETRY };

	zvown_feed(EVENT_ARG(event), &ev);
}

static void again_run(struct event *event)
{
	struct zvown *z = EVENT_ARG(event);
	struct again {
		enum vown_obj obj;
		ifindex_t ifindex;
		struct ethaddr mac;
	} *again = NULL;

	for (unsigned int i = 0; i < darr_len(z->asks); i++) {
		const struct ask *a = &z->asks[i];

		if (a->waits)
			*darr_append(again) = (struct again){ a->obj, a->ifindex, a->mac };
	}
	for (unsigned int i = 0; i < darr_len(again); i++) {
		struct ask *a = ask_find(z, again[i].obj, again[i].ifindex, &again[i].mac);

		if (!a || !a->waits)
			continue;
		a->waits = false;
		if (a->obj == VOWN_HOLD)
			hold_ask(z, a);
		else
			addr_ask(z, a);
	}
	darr_free(again);
}

/* No limit ends a request. One that the dataplane has dropped has no answer, that one ends */
static void look_run(struct event *event)
{
	struct zvown *z = EVENT_ARG(event);
	int64_t now = zreq_now_ms();

	for (unsigned int i = 0; i < darr_len(z->asks); i++) {
		struct ask *a = &z->asks[i];

		if (a->req.op && zreq_track_look(a->track).place == ZREQ_DROPPED) {
			ask_answered(z, a, true, false, 0);
			break;
		}
		for (unsigned int o = 0; o < darr_len(a->ops); o++)
			if (a->ops[o].req.op &&
			    zreq_track_look(a->ops[o].track).place == ZREQ_DROPPED) {
				ask_answered(z, a, true, false, 0);
				a = NULL;
				break;
			}
		if (!a)
			break;
	}
	for (unsigned int i = 0; i < darr_len(z->asks); i++) {
		struct ask *a = &z->asks[i];
		const struct zreq_event ev = {
			.kind = ZREQ_EV_LOOK,
			.now = now,
			.look = a->req.op ? zreq_track_look(a->track) : (struct zreq_look){},
		};

		if (a->req.op && zreq_step(&a->req, &ev) == ZREQ_IS_LATE)
			zlog_warn("virtual router: %pEA below %u: no answer for %d s about the drop filter, still waiting for it",
				  &a->mac, z->parent, ZREQ_LATE_MS / 1000);
		for (unsigned int o = 0; o < darr_len(a->ops); o++) {
			struct addr_op *op = &a->ops[o];
			const struct zreq_event op_ev = {
				.kind = ZREQ_EV_LOOK,
				.now = now,
				.look = op->req.op ? zreq_track_look(op->track)
						   : (struct zreq_look){},
			};

			if (op->req.op && zreq_step(&op->req, &op_ev) == ZREQ_IS_LATE)
				zlog_warn("virtual router: device %u below %u: no answer for %d s about %pFX, still waiting for it",
					  a->ifindex, z->parent, ZREQ_LATE_MS / 1000, &op->p);
		}
	}
	if (darr_len(z->asks))
		event_add_timer_msec(zrouter.master, look_run, z, ZREQ_LATE_MS / 4, &z->t_look);
}

static void renew_run(struct event *event);

/* A master renews its word from OPEN on, in the time of its interval */
static void renew_arm(struct zvown *z)
{
	int64_t now = zreq_now_ms(), first = 0;

	while (darr_len(z->says) < z->u.n_elect)
		(void)darr_appendz(z->says);
	for (unsigned int e = 0; e < z->u.n_elect; e++) {
		const struct vown_elect *el = &z->u.elect[e];
		struct vrrpd_says *s = &z->says[e];

		if (s->run != el->run)
			*s = (struct vrrpd_says){ .run = el->run };
		if (!el->run || el->role != VOWN_MASTER || !el->open_told || el->end_told)
			s->renew_by = 0;
		else if (!s->renew_by)
			s->renew_by = now + RENEW_MS(z->wants[e].interval);
		if (s->renew_by && (!first || s->renew_by < first))
			first = s->renew_by;
	}
	event_cancel(&z->t_renew);
	if (first)
		event_add_timer_msec(zrouter.master, renew_run, z, MAX(first - now, 0),
				     &z->t_renew);
}

static void renew_run(struct event *event)
{
	struct zvown *z = EVENT_ARG(event);
	int64_t now = zreq_now_ms();

	for (unsigned int e = 0; e < z->u.n_elect && e < darr_len(z->says); e++) {
		const struct vown_ev ev = { .type = VOWN_EV_SILENT, .elect = e };

		if (!z->says[e].renew_by || z->says[e].renew_by > now)
			continue;
		z->says[e].renew_by = 0;
		zlog_warn("virtual router: %s: vrrpd is master and has sent nothing for %d ms, its devices are closed",
			  z->wants[e].name, RENEW_MS(z->wants[e].interval));
		zvown_feed(z, &ev);
	}
	renew_arm(z);
}

static void zvown_feed(struct zvown *z, const struct vown_ev *ev)
{
	struct vown_ev now = *ev;

	if (z->busy) {
		*darr_append(z->next) = *ev;
		return;
	}
	z->busy = true;
	feed_one(z, &now);
	for (unsigned int i = 0; i < darr_len(z->next); i++) {
		now = z->next[i];
		feed_one(z, &now);
	}
	darr_free(z->next);
	z->busy = false;
	tidy(z);
	if (vown_waits(&z->u) || z->file_error) {
		if (!z->t_retry) {
			z->backoff = z->backoff ? MIN(z->backoff * 2, RETRY_MAX_MS) : RETRY_MIN_MS;
			event_add_timer_msec(zrouter.master, retry_run, z, z->backoff, &z->t_retry);
		}
	} else if (!darr_len(z->asks))
		z->backoff = 0;
	if (darr_len(z->asks) && !z->t_look)
		event_add_timer_msec(zrouter.master, look_run, z, ZREQ_LATE_MS / 4, &z->t_look);
	renew_arm(z);
	/* what is advertised for a gateway goes by what is shown here */
	zsvc_irb_devices_schedule();
}

static void feed_all(enum vown_ev_type type)
{
	const struct vown_ev ev = { .type = type };
	struct zvown *z;

	frr_each (zvowns, &zo.parents, z)
		zvown_feed(z, &ev);
}

/* ---- the devices ---- */

static struct zvown *zvown_get(ifindex_t parent)
{
	struct zvown *z = zvown_find(parent);

	if (z)
		return z;
	z = XCALLOC(MTYPE_ZVOWN, sizeof(*z));
	z->parent = parent;
	z->u.session = zo.session;
	z->u.vrrpd_ends = zo.vrrpd_ends;
	z->u.absent = zo.absent;
	z->u.ends = zo.ends;
	zvowns_add(&zo.parents, z);
	return z;
}

/* The addresses that are on their way to a device that has just gone, no others */
static void addrs_on_their_way(const struct ask *a, struct prefix **addrs)
{
	darr_free(*addrs);
	for (unsigned int i = 0; a && i < darr_len(a->ops); i++)
		if (a->ops[i].req.op && !a->ops[i].del)
			*darr_append(*addrs) = a->ops[i].p;
}

/*
 * The device with the ifindex had the MAC had and has another one now, or it is gone, or, with
 * had NULL, a new one came. l is what is there
 */
static void devs_changed(struct zvown *z, ifindex_t ifindex, const struct ethaddr *had,
			 const struct zvown_link *l)
{
	static const struct ethaddr next = {};

	for (unsigned int i = 0; i < darr_len(z->devs); i++) {
		struct dev_more *d = &z->devs[i];
		const struct ask *hold, *addr;

		if (d->ifindex != ifindex || !mac_same(&d->now, had ?: &next))
			continue;
		if (l) {
			d->now = l->mac;
			continue;
		}
		hold = ask_find(z, VOWN_HOLD, ifindex, &d->mac);
		addr = ask_find(z, VOWN_ADDR, ifindex, &d->mac);
		addrs_on_their_way(addr, &d->addrs);
		darr_free(d->had);
		if (!hold)
			d->reasons = 0;
		if (hold || darr_len(d->addrs))
			d->now = next;
	}
}

/* The step has what it knew of the device under the MAC that it has now */
static void devs_hand_over(struct zvown *z, ifindex_t ifindex, const struct ethaddr *mac)
{
	for (unsigned int i = 0; i < darr_len(z->devs);) {
		struct dev_more was = z->devs[i], *d;

		if (was.ifindex != ifindex || mac_same(&was.mac, mac) || !mac_same(&was.now, mac)) {
			i++;
			continue;
		}
		darr_remove(z->devs, i);
		d = dev_get(z, ifindex, mac);
		d->reasons |= was.reasons;
		for (unsigned int a = 0; a < darr_len(was.addrs); a++)
			addrs_add(&d->addrs, &was.addrs[a]);
		for (unsigned int a = 0; a < darr_len(was.had); a++)
			addr_was_there(d, &was.had[a]);
		for (unsigned int a = 0; a < darr_len(z->asks); a++)
			if (z->asks[a].obj <= VOWN_ADDR && z->asks[a].ifindex == ifindex &&
			    mac_same(&z->asks[a].mac, &was.mac))
				z->asks[a].mac = *mac;
		darr_free(was.addrs);
		darr_free(was.had);
	}
}

/* Those that zebra made, but for the one that the step is shown with the MAC */
static void surplus_told(struct zvown *z, const struct ethaddr *mac, ifindex_t is)
{
	struct zvown_link *l = NULL;

	while ((l = mac_next(z->parent, mac, l))) {
		const struct vown_ev ev = {
			.type = VOWN_EV_SURPLUS,
			.ifindex = l->ifindex,
			.mac = *mac,
		};

		if (!l->made || l->surplus || l->ifindex == is)
			continue;
		l->surplus = true;
		zvown_feed(z, &ev);
	}
}

/*
 * The device that was asked for has come, if the link is it: the kernel's answer says so.
 * True: it has, and with another MAC than asked
 */
static bool link_is_made(const struct zvown *z, struct zvown_link *l, struct ethaddr *asked)
{
	const struct vname_dev is = link_dev(l);

	l->waits = false;
	for (unsigned int i = 0; i < darr_len(z->macs) && !l->made; i++) {
		const enum vname_whose whose = vname_told(&z->macs[i].made, &is);

		l->made = whose == VNAME_ZEBRAS;
		l->waits = l->waits || whose == VNAME_WAITS;
		if (l->made) {
			*asked = z->macs[i].mac;
			l->doubt = z->macs[i].made.state == VNAME_DONE;
			return !mac_same(asked, &l->mac);
		}
	}
	return false;
}

/* The step is shown one device for each MAC. A changed MAC is told of as such, not as an end */
static void mac_settle(struct zvown *z, const struct ethaddr *mac)
{
	ifindex_t was = mac_shown(z, mac), is = mac_pick(z->parent, mac, was);
	struct vown_ev ev = { .type = VOWN_EV_LINK, .ifindex = was, .mac = *mac };
	const struct vown_dev *d = is ? rec_there(z, is) : NULL;

	/* the VRF counts for one that zebra made alone, and one with another name is none */
	const bool moved = d && (d->made != dev_made(is) || (d->made && d->vrf != link_vrf(is)));

	if (was && was != is)
		zvown_feed(z, &ev);
	surplus_told(z, mac, is);
	if (!is || (was == is && !moved))
		return;
	devs_hand_over(z, is, mac);
	/* also when one with its ifindex and MAC was there before, and had another MAC last */
	dev_get(z, is, mac)->now = *mac;
	ev.ifindex = is;
	ev.there = true;
	ev.made = dev_made(is);
	ev.vrf = link_vrf(is);
	zvown_feed(z, &ev);
}

void zvown_link_told(ifindex_t ifindex)
{
	struct interface *ifp = if_of(ifindex);
	const struct zebra_if *zif = ifp ? ifp->info : NULL;
	struct zvown_link *l = link_find(ifindex);
	const struct zvown_link had = l ? *l : (struct zvown_link){};
	struct vname_dev was, is;
	struct ethaddr asked;
	struct zvown *z;
	bool stays, left;

	/* what was on a parent went with it */
	z = ifp ? NULL : zvown_find(ifindex);
	if (z)
		filters_gone(z, 0);
	if (!zif || !IS_ZEBRA_IF_MACVLAN(ifp) || ifp->hw_addr_len != ETH_ALEN || !zif->link_ifindex)
		zif = NULL;
	if (l && zif && l->parent == zif->link_ifindex &&
	    !memcmp(&l->mac, ifp->hw_addr, ETH_ALEN) && l->up == !!CHECK_FLAG(ifp->flags, IFF_UP) &&
	    l->vrf == ifp->vrf->vrf_id && strmatch(l->name, ifp->name))
		return;
	if (l) {
		zvown_links_del(&zo.links, l);
		zvown_macs_del(&zo.macs, l);
	} else if (zif)
		l = XCALLOC(MTYPE_ZVOWN_LINK, sizeof(*l));
	if (zif) {
		l->ifindex = ifindex;
		l->parent = zif->link_ifindex;
		memcpy(&l->mac, ifp->hw_addr, ETH_ALEN);
		l->up = CHECK_FLAG(ifp->flags, IFF_UP);
		l->vrf = ifp->vrf->vrf_id;
		strlcpy(l->name, ifp->name, sizeof(l->name));
		zvown_links_add(&zo.links, l);
		zvown_macs_add(&zo.macs, l);
	} else if (l)
		XFREE(MTYPE_ZVOWN_LINK, l);
	stays = l && had.ifindex && had.parent == l->parent;
	/* somebody has given it another name: it is the operator's from now on */
	was = link_dev(&had);
	is = l ? link_dev(l) : (struct vname_dev){};
	left = l && l->made && !vname_stays(&was, &is);
	if (left)
		l->made = l->surplus = l->doubt = false;
	z = had.ifindex ? zvown_find(had.parent) : NULL;
	for (unsigned int i = 0; z && !stays && i < darr_len(z->macs); i++)
		vname_gone(&z->macs[i].made, ifindex);
	if (z)
		devs_changed(z, ifindex, &had.mac, stays ? l : NULL);
	z = l ? zvown_find(l->parent) : NULL;
	if (z && !stays)
		devs_changed(z, ifindex, NULL, l);
	if (z && link_is_made(z, l, &asked))
		made_is_astray(z, l, &asked);
	else if (z)
		mac_settle(z, &l->mac);
	z = had.ifindex ? zvown_find(had.parent) : NULL;
	if (z && had.surplus && (!stays || left)) {
		const struct vown_ev gone = {
			.type = VOWN_EV_LINK,
			.ifindex = ifindex,
			.mac = had.mac,
			.surplus = true,
		};

		zvown_feed(z, &gone);
	}
	if (z)
		mac_settle(z, &had.mac);
}

bool zvown_has(ifindex_t ifindex)
{
	const struct zvown_link *l = link_find(ifindex);
	const struct zvown *z = l ? zvown_find(l->parent) : NULL;

	return z && rec_there(z, ifindex);
}

bool zvown_has_addr(ifindex_t ifindex, const struct prefix *p)
{
	const struct zvown_link *l = link_find(ifindex);
	const struct zvown *z = l ? zvown_find(l->parent) : NULL;

	const struct vown_dev *d = z ? rec_there(z, ifindex) : NULL;

	return d && addr_zebras(z, ifindex, &d->mac, p);
}

uint8_t zvown_addr_length(ifindex_t parent, const struct ethaddr *mac, const struct prefix *p)
{
	const struct zvown *z = zvown_find(parent);
	const struct vown_dev *rec = z ? rec_mac(z, mac) : NULL;
	const struct dev_more *d = rec ? dev_find(z, rec->ifindex, mac) : NULL;
	const struct prefix *had = d ? addr_like(d->had, p) : NULL;

	if (!had && d)
		had = addr_like(d->addrs, p);
	return had ? had->prefixlen : 0;
}

bool zvown_hold(ifindex_t ifindex, bool *down, bool *so)
{
	const struct zvown_link *l = link_find(ifindex);
	const struct zvown *z = l ? zvown_find(l->parent) : NULL;
	const struct vown_dev *d = z ? rec_there(z, ifindex) : NULL;

	if (!d)
		return false;
	/* what is not known is about to be asked for: a device opens only by an answer */
	*down = obj_as(d, VOWN_HOLD) != 0;
	*so = d->obj[VOWN_HOLD].asked == VOWN_NONE && d->obj[VOWN_HOLD].shown != VOWN_NONE;
	return true;
}

bool zvown_made(ifindex_t ifindex)
{
	const struct zvown_link *l = link_find(ifindex);

	return l && (l->made || l->waits);
}

/*
 * The device has the addresses that the run with the MAC is of, and the MAC its entry. A run can
 * be of none: such a device has no entry, no host sends to it
 */
static bool run_whole(const struct zvown *z, const struct vown_dev *d)
{
	for (unsigned int i = 0; i < z->u.n_elect; i++) {
		const struct vown_elect *e = &z->u.elect[i];

		for (unsigned int l = 0; e->used && e->run && l < e->runs.n; l++)
			if (mac_same(&e->runs.leg[l].mac, &d->mac))
				return d->obj[VOWN_ADDR].shown == e->runs.leg[l].addrs &&
				       (e->runs.leg[l].bare || d->obj[VOWN_ENTRY].shown == 1);
	}
	return false;
}

/* One MAC can be configured twice: the one that runs, or can run */
static const char *elect_with(const struct zvown *z, const struct ethaddr *mac)
{
	const char *name = NULL;

	for (unsigned int e = 0; e < z->u.n_elect; e++) {
		const struct vown_elect *el = &z->u.elect[e];

		if (el->used && el->run && want_has_mac(&el->runs, mac))
			return z->wants[e].name;
		if (el->used && el->want.on && el->want.able && want_has_mac(&el->want, mac))
			name = name ?: z->wants[e].name;
	}
	return name;
}

bool zvown_shown(ifindex_t parent, const struct ethaddr *mac, struct zvown_shown *shown)
{
	const struct zvown *z = zvown_find(parent);
	const struct vown_dev *d = z ? rec_mac(z, mac) : NULL;

	*shown = (struct zvown_shown){};
	if (!d)
		return false;
	shown->elect = elect_with(z, mac);
	if (d->there) {
		shown->ifindex = d->ifindex;
		shown->held = d->obj[VOWN_HOLD].shown == 1;
		shown->whole = run_whole(z, d) && !d->obj[VOWN_FILTER].shown;
	}
	return true;
}

bool zvown_has_mac(ifindex_t parent, const struct ethaddr *mac)
{
	const struct zvown *z = zvown_find(parent);

	return z && rec_mac(z, mac);
}

bool zvown_has_filter(ifindex_t parent, uint32_t handle)
{
	const struct zvown *z = zvown_find(parent);

	for (unsigned int i = 0; z && i < z->u.n_dev; i++)
		if (z->u.dev[i].used && filter_handle(z, &z->u.dev[i].mac) == handle)
			return true;
	return false;
}

/* ---- what the gateways ask ---- */

static const struct zvown *elect_find(ifindex_t parent, const char *name, unsigned int *at)
{
	const struct zvown *z = zvown_find(parent);

	for (unsigned int e = 0; z && e < z->u.n_elect; e++)
		if (z->u.elect[e].used && strmatch(z->wants[e].name, name)) {
			*at = e;
			return z;
		}
	return NULL;
}

const struct vown_elect *zvown_elect(ifindex_t parent, const char *name)
{
	unsigned int e;
	const struct zvown *z = elect_find(parent, name, &e);

	return z ? &z->u.elect[e] : NULL;
}

const char *zvown_elect_why(ifindex_t parent, const char *name)
{
	unsigned int e;
	const struct zvown *z = elect_find(parent, name, &e);

	return z && e < darr_len(z->says) && z->says[e].run == z->u.elect[e].run ? z->says[e].why
										 : "";
}

enum zvown_frames zvown_frames(ifindex_t parent, const struct ethaddr *mac)
{
	const struct zvown *z = zvown_find(parent);
	const struct vown_dev *d = z ? rec_mac(z, mac) : NULL;

	if (!d)
		return ZVOWN_NONE;
	if (obj_as(d, VOWN_ENTRY) != 1 || d->obj[VOWN_FILTER].shown == 1)
		return ZVOWN_CLOSED;
	if (d->obj[VOWN_ENTRY].shown != 1 || d->obj[VOWN_FILTER].shown != 0)
		return ZVOWN_OPENING;
	return d->there && !d->obj[VOWN_HOLD].shown ? ZVOWN_SERVES : ZVOWN_ROUTES;
}

bool zvown_trouble(ifindex_t parent, const struct ethaddr *mac, char *buf, size_t len)
{
	static const char *const what[VOWN_OBJS] = {
		[VOWN_HOLD] = "protodown",
		[VOWN_ADDR] = "an address",
		[VOWN_ENTRY] = "the bridge's own entry",
		[VOWN_FILTER] = "the drop filter",
		[VOWN_LINK] = "the device",
	};
	const struct zvown *z = zvown_find(parent);
	const struct vown_dev *d = z ? rec_mac(z, mac) : NULL;
	const struct dev_more *more = d ? dev_find(z, d->ifindex, mac) : NULL;
	const struct mac_more *m = d ? mac_find(z, mac) : NULL;
	char why[128];

	for (unsigned int o = 0; o < VOWN_OBJS; o++) {
		const struct refusal *r = o <= VOWN_ADDR ? (more ? &more->refused[o] : NULL)
							 : (m ? &m->refused[o] : NULL);

		if (!r || !r->error)
			continue;
		snprintfrr(buf, len, "%s %s%s for %pEA (%s), retrying",
			   r->error == NOT_WRITTEN ? "zebra does not ask for"
						   : "the kernel refused",
			   r->on ? "" : "to take off ", what[o], mac,
			   refusal_str(z, r->error, why, sizeof(why)));
		return true;
	}
	return false;
}

/* ---- the configuration ---- */

static bool soft_same(const struct zvown_want *a, const struct zvown_want *b)
{
	return a->version == b->version && a->priority == b->priority &&
	       a->interval == b->interval && a->preempt == b->preempt &&
	       a->checksum_pseudo == b->checksum_pseudo;
}

static unsigned int elect_get(struct zvown *z, const char *name)
{
	unsigned int e, room = z->u.n_elect;

	for (e = 0; e < z->u.n_elect; e++) {
		if (z->wants[e].name[0] && strmatch(z->wants[e].name, name))
			return e;
		if (!z->wants[e].name[0] && !z->u.elect[e].used && room == z->u.n_elect)
			room = e;
	}
	if (room == z->u.n_elect) {
		z->u.n_elect++;
		z->u.elect = XREALLOC(MTYPE_ZVOWN_ARRAY, z->u.elect,
				      z->u.n_elect * sizeof(*z->u.elect));
		z->wants = XREALLOC(MTYPE_ZVOWN_ARRAY, z->wants, z->u.n_elect * sizeof(*z->wants));
		memset(&z->u.elect[room], 0, sizeof(*z->u.elect));
		memset(&z->wants[room], 0, sizeof(*z->wants));
	}
	strlcpy(z->wants[room].name, name, sizeof(z->wants[room].name));
	return room;
}

static void elect_want(struct zvown *z, const struct zvown_want *w)
{
	unsigned int e = elect_get(z, w->name);
	struct zvown_want *now = &z->wants[e];
	const uint32_t soft = soft_same(now, w) && now->want.soft ? now->want.soft : ++zo.soft_last;

	want_free(now);
	*now = *w;
	now->want.on = true;
	now->want.soft = soft;
	for (unsigned int l = 0; l < VOWN_LEGS; l++)
		now->addrs[l] = NULL;
	for (unsigned int l = 0; l < w->want.n; l++) {
		const struct ethaddr *mac = &w->want.leg[l].mac;

		for (unsigned int i = 0; i < darr_len(w->addrs[l]); i++)
			*darr_append(now->addrs[l]) = w->addrs[l][i];
		now->want.leg[l].addrs = list_number(z, w->addrs[l]);
		now->want.leg[l].bare = !darr_len(w->addrs[l]);
		now->want.leg[l].ifindex = zvown_dev(z->parent, mac);
	}
}

/* The wants of all elections, to the step if they are other ones than before */
static void wants_feed(struct zvown *z, struct vown_want *before, unsigned int n_before)
{
	struct vown_want *wants = NULL;
	const struct vown_ev ev = { .type = VOWN_EV_WANT };
	struct vown_ev now = ev;
	bool same = z->u.config && n_before == z->u.n_elect;

	if (z->u.n_elect)
		darr_append_nz(wants, z->u.n_elect);
	for (unsigned int e = 0; e < z->u.n_elect; e++) {
		wants[e] = z->wants[e].want;
		same = same && !memcmp(&wants[e], &before[e], sizeof(*wants));
	}
	now.want = wants;
	if (!same)
		zvown_feed(z, &now);
	darr_free(wants);
	darr_free(before);
}

static struct vown_want *wants_off(struct zvown *z)
{
	struct vown_want *before = NULL;

	for (unsigned int e = 0; e < z->u.n_elect; e++) {
		*darr_append(before) = z->wants[e].want;
		z->wants[e].want.on = false;
	}
	return before;
}

/*
 * The bridge's own entry has another place from now on. In the old one it can be also when
 * this zebra has not asked for it yet: the one before did
 */
static void mac_moved(struct mac_more *m, const struct place *had, const struct place *place)
{
	for (unsigned int p = 0; p < darr_len(m->left);) {
		if (m->left[p].bridge == place->bridge && m->left[p].vlan == place->vlan)
			darr_remove(m->left, p);
		else
			p++;
	}
	if (had->bridge)
		*darr_append(m->left) = *had;
}

/* An address that somebody has put on a device became one of the lists' */
static void addrs_look(struct zvown *z)
{
	for (unsigned int i = 0; i < z->u.n_dev; i++) {
		const struct vown_dev *d = &z->u.dev[i];
		const struct prefix *list = list_of(z, obj_as(d, VOWN_ADDR));
		const struct vown_ev ev = {
			.type = VOWN_EV_NEWS,
			.obj = VOWN_ADDR,
			.ifindex = d->ifindex,
		};
		struct interface *ifp;
		struct connected *c;
		bool other = false;

		ifp = d->used && d->there && obj_as(d, VOWN_ADDR) != VOWN_NONE
			      ? zvown_if(z, d->ifindex, &d->mac)
			      : NULL;
		if (!ifp)
			continue;
		frr_each (if_connected, ifp->connected, c)
			other = other || (CHECK_FLAG(c->conf, ZEBRA_IFC_REAL) &&
					  !addrs_have(list, c->address) &&
					  addr_zebras(z, d->ifindex, &d->mac, c->address));
		if (other)
			zvown_feed(z, &ev);
	}
}

/*
 * An earlier zebra has left something here for the MAC of an election whose parent is not known:
 * it waits for that one, closed, as long as nothing else on this parent has the MAC
 */
static void unplaced_want(struct zvown *z)
{
	for (unsigned int i = 0; i < darr_len(zo.unplaced); i++) {
		const struct zvown_want *u = &zo.unplaced[i];

		for (unsigned int l = 0; l < u->want.n; l++) {
			const struct ethaddr *mac = &u->want.leg[l].mac;
			const struct vown_dev *d = rec_mac(z, mac);
			struct zvown_want w = *u;
			/* one that zebra made is no set's */
			bool had = d && !d->made && !rec_is_made(d);

			for (unsigned int e = 0; e < z->u.n_elect && had; e++)
				had = !z->wants[e].want.on || !want_has_mac(&z->wants[e].want, mac);
			if (!had)
				continue;
			snprintfrr(w.name, sizeof(w.name), "%pEA of %s", mac, u->name);
			w.want.able = w.want.make = false;
			w.want.n = 1;
			w.want.leg[0] = u->want.leg[l];
			for (unsigned int a = 0; a < VOWN_LEGS; a++)
				w.addrs[a] = NULL;
			elect_want(z, &w);
			/* without an address, and hosts can send to it all the same */
			z->wants[elect_get(z, w.name)].want.leg[0].bare = false;
		}
	}
}

void zvown_unplaced(const struct zvown_want *wants)
{
	darr_free(zo.unplaced);
	for (unsigned int i = 0; i < darr_len(wants); i++)
		*darr_append(zo.unplaced) = wants[i];
}

void zvown_configure(ifindex_t parent, ifindex_t bridge, vlanid_t vlan,
		     const struct zvown_want *wants)
{
	struct zvown *z = darr_len(wants) ? zvown_get(parent) : zvown_find(parent);
	const struct place place = { bridge, vlan }, had = z ? z->place : place;
	struct vown_want *before;
	unsigned int n_before;

	if (!z)
		return;
	assert(!z->busy);
	z->named = true;
	if (had.bridge != bridge || had.vlan != vlan) {
		z->place = place;
		for (unsigned int i = 0; i < darr_len(z->macs); i++)
			mac_moved(&z->macs[i], &had, &place);
		for (unsigned int i = 0; i < z->u.n_dev; i++) {
			const struct vown_ev ev = {
				.type = VOWN_EV_NEWS,
				.obj = VOWN_ENTRY,
				.mac = z->u.dev[i].mac,
			};

			if (z->u.dev[i].used)
				zvown_feed(z, &ev);
		}
	}
	n_before = z->u.n_elect;
	before = wants_off(z);
	for (unsigned int i = 0; i < darr_len(wants); i++)
		elect_want(z, &wants[i]);
	unplaced_want(z);
	wants_feed(z, before, n_before);
	addrs_look(z);
}

void zvown_configured(void)
{
	struct zvown *z;

	zo.config = true;
	frr_each (zvowns, &zo.parents, z) {
		if (!z->named) {
			unsigned int n_before = z->u.n_elect;
			struct vown_want *before = wants_off(z);

			unplaced_want(z);
			wants_feed(z, before, n_before);
		}
		z->named = false;
	}
}

unsigned int zvown_count(void)
{
	return zvowns_count(&zo.parents);
}

/* ---- vrrpd ---- */

static void absent_run(struct event *event)
{
	zo.absent = true;
	feed_all(VOWN_EV_ABSENT);
}

void zvown_session(void)
{
	event_cancel(&zo.t_absent);
	zo.session = true;
	zo.absent = zo.vrrpd_ends = false;
	feed_all(VOWN_EV_SESSION);
}

void zvown_session_lost(void)
{
	zo.session = zo.vrrpd_ends = false;
	event_add_timer_msec(zrouter.master, absent_run, NULL, ABSENT_MS, &zo.t_absent);
	feed_all(VOWN_EV_LOST);
}

void zvown_vrrpd_ends(void)
{
	zo.vrrpd_ends = true;
	feed_all(VOWN_EV_VRRPD_ENDS);
}

/* What vrrpd says of a run that is over already is not told */
static void run_told(ifindex_t parent, struct vown_ev *ev)
{
	struct zvown *z = ev->run ? zvown_find(parent) : NULL;

	for (unsigned int e = 0; z && e < z->u.n_elect; e++)
		if (z->u.elect[e].used && z->u.elect[e].run == ev->run) {
			ev->elect = e;
			zvown_feed(z, ev);
			return;
		}
}

static struct vrrpd_says *says_of(ifindex_t parent, uint32_t run)
{
	struct zvown *z = zvown_find(parent);

	for (unsigned int e = 0; z && run && e < darr_len(z->says) && e < z->u.n_elect; e++)
		if (z->says[e].run == run && z->u.elect[e].run == run)
			return &z->says[e];
	return NULL;
}

void zvown_role(ifindex_t parent, uint32_t run, enum vown_role role, const char *why)
{
	struct vrrpd_says *s = says_of(parent, run);

	if (s)
		strlcpy(s->why, why, sizeof(s->why));
	run_told(parent, &(struct vown_ev){ .type = VOWN_EV_ROLE, .run = run, .role = role });
}

void zvown_renewed(ifindex_t parent, uint32_t run)
{
	struct vrrpd_says *s = says_of(parent, run);
	struct zvown *z = zvown_find(parent);

	/* the timer finds that it has more time */
	if (s && s->renew_by)
		s->renew_by = zreq_now_ms() + RENEW_MS(z->wants[s - z->says].interval);
}

/*
 * What a vrrpd still runs of the zebra before. Its devices are the owner's from then on, also
 * one that no file has named
 */
void zvown_runs(ifindex_t parent, uint32_t run, enum vown_role role, const struct zvown_want *what)
{
	struct zvown *z = zvown_get(parent);
	unsigned int e = elect_get(z, what->name);
	struct vown_want runs = what->want;

	for (unsigned int l = 0; l < runs.n; l++) {
		const struct zvown_link *k = link_find(runs.leg[l].ifindex);
		struct vown_ev found = {
			.type = VOWN_EV_FOUND,
			.ifindex = runs.leg[l].ifindex,
			.mac = runs.leg[l].mac,
			.there = k && k->parent == parent && mac_same(&k->mac, &runs.leg[l].mac),
			.made = dev_made(runs.leg[l].ifindex),
			.vrf = link_vrf(runs.leg[l].ifindex),
		};
		struct dev_more *more;
		bool known = false;

		runs.leg[l].addrs = list_number(z, what->addrs[l]);
		runs.leg[l].bare = !darr_len(what->addrs[l]);
		for (unsigned int i = 0; i < z->u.n_dev && !known; i++)
			known = z->u.dev[i].used && z->u.dev[i].ifindex == found.ifindex &&
				mac_same(&z->u.dev[i].mac, &found.mac);
		if (known)
			continue;
		more = dev_get(z, found.ifindex, &found.mac);
		for (unsigned int a = 0; a < darr_len(what->addrs[l]); a++)
			addrs_add(&more->addrs, &what->addrs[l][a]);
		zvown_feed(z, &found);
	}
	zvown_feed(z, &(struct vown_ev){ .type = VOWN_EV_RUNS,
					 .elect = e,
					 .run = run,
					 .role = role,
					 .want = &runs });
}

void zvown_ended(ifindex_t parent, uint32_t run)
{
	run_told(parent, &(struct vown_ev){ .type = VOWN_EV_ENDED, .run = run });
}

void zvown_silent(ifindex_t parent, uint32_t run)
{
	run_told(parent, &(struct vown_ev){ .type = VOWN_EV_SILENT, .run = run });
}

/* ---- the start and the end of zebra ---- */

/*
 * The device that a line of the file is about. One that zebra made has the name that zebra gave
 * it. An operator's has its ifindex, and its name or its MAC. NULL: there is none
 */
static struct zvown_link *found_link(const struct zvown_file *file, const struct zvown_file_dev *d)
{
	struct vname_dev line = { .ifindex = d->ifindex, .parent = file->parent, .mac = d->mac };
	struct zvown_link *l;

	strlcpy(line.name, d->name, sizeof(line.name));
	if (!d->made) {
		l = link_find(d->ifindex);
		return l && l->parent == file->parent &&
				       (mac_same(&l->mac, &d->mac) || strmatch(l->name, d->name))
			       ? l
			       : NULL;
	}
	frr_each (zvown_links, &zo.links, l) {
		const struct vname_dev is = link_dev(l);

		if (vname_found(&line, &is))
			return l;
	}
	return NULL;
}

/* Another device has something of the one that the line is about */
static void found_other(const struct zvown_file *file, const struct zvown_file_dev *d)
{
	const struct zvown_link *l = link_find(d->ifindex);
	const struct interface *ifp = d->made ? if_lookup_by_name_per_ns(zebra_ns_get(), d->name)
					      : NULL;

	if (l)
		zlog_warn("virtual router: %s (device %u) is not the one with the name %s and the MAC %pEA below %u any more: it is let be",
			  l->name, l->ifindex, d->name, &d->mac, file->parent);
	else if (ifp && ifp->ifindex != IFINDEX_INTERNAL)
		zlog_warn("virtual router: %s (device %u) has the name of a device that zebra made below %u, and is another one: it is let be",
			  ifp->name, ifp->ifindex, file->parent);
}

static void file_found(const struct zvown_file *file)
{
	struct zvown *z = zvown_get(file->parent);

	/* all of it is known before the first request goes */
	for (unsigned int i = 0; i < darr_len(file->devs); i++) {
		const struct zvown_file_dev *f = &file->devs[i];
		struct zvown_link *l = found_link(file, f);
		struct dev_more *d;

		zo.name_last = MAX(zo.name_last, f->made ? vname_number(f->name) : 0);
		if (!l)
			found_other(file, f);
		else if (f->made)
			l->made = true;
		/* nothing is taken off a device that is not there, or another one */
		if (!l && f->made)
			continue;
		d = dev_get(z, l ? l->ifindex : f->ifindex, l ? &l->mac : &f->mac);
		strlcpy(d->name, f->name, sizeof(d->name));
		d->reasons |= f->reasons;
		for (unsigned int a = 0; a < darr_len(f->addrs); a++)
			addrs_add(&d->addrs, &f->addrs[a]);
	}
	for (unsigned int i = 0; i < darr_len(file->entries); i++) {
		const struct zvown_file_entry *e = &file->entries[i];
		struct mac_more *m = mac_get(z, &e->mac);

		if (!z->place.bridge)
			z->place = (struct place){ e->bridge, e->vlan };
		else if (z->place.bridge != e->bridge || z->place.vlan != e->vlan)
			*darr_append(m->left) = (struct place){ e->bridge, e->vlan };
	}
	for (unsigned int i = 0; i < darr_len(file->filters); i++)
		mac_get(z, &file->filters[i].mac)->handle = file->filters[i].handle;
	z->written = zvown_file_text(file);
	z->starts = z->busy = true;
	for (unsigned int i = 0; i < darr_len(file->devs); i++) {
		const struct zvown_file_dev *f = &file->devs[i];
		struct zvown_link *l = found_link(file, f);
		const struct vown_ev old = { .type = VOWN_EV_FOUND, .mac = f->mac };
		struct vown_ev ev = {
			.type = VOWN_EV_FOUND,
			.ifindex = l	     ? l->ifindex
				   : f->made ? 0
					     : f->ifindex,
			.mac = l ? l->mac : f->mac,
			.vrf = l ? l->vrf : VRF_DEFAULT,
		};

		/* of two with one MAC one alone is there to the step */
		if (l && mac_pick(z->parent, &l->mac, 0) == l->ifindex) {
			ev.there = true;
			ev.made = l->made;
		} else if (l && l->made) {
			/* and what the MAC has beside it */
			ev.type = VOWN_EV_SURPLUS;
			l->surplus = true;
			zvown_feed(z, &ev);
			ev = (struct vown_ev){ .type = VOWN_EV_FOUND, .mac = l->mac };
		}
		zvown_feed(z, &ev);
		/* the entry and the filter of the MAC that it had */
		if (!mac_same(&ev.mac, &f->mac))
			zvown_feed(z, &old);
	}
	z->busy = false;
	if (darr_len(z->next)) {
		struct vown_ev first = z->next[0];

		darr_remove(z->next, 0);
		zvown_feed(z, &first);
	}
	z->starts = false;
	file_keep(z);
}

void zvown_start(void)
{
	const struct zvown_link *l;

	/* the first name that is picked is behind all that are there, and behind those of the files */
	frr_each (zvown_links_const, &zo.links, l)
		zo.name_last = MAX(zo.name_last, vname_number(l->name));
	zvown_file_each(file_found);
	event_add_timer_msec(zrouter.master, absent_run, NULL, ABSENT_MS, &zo.t_absent);
}

static void then_run(struct event *event)
{
	const struct zvown *z;
	bool closed = true;

	frr_each (zvowns_const, &zo.parents, z) {
		if (!z->ended && !zvown_empty(z) && !zo.late)
			return;
		closed = closed && (zvown_empty(z) || (z->ended && z->closed));
	}
	event_cancel(&zo.t_end);
	if (!closed)
		zlog_warn("virtual router: zebra ends, and not each device is closed");
	if (zo.then)
		zo.then(closed);
	zo.then = NULL;
}

static void ends_look(void)
{
	const struct zvown *z;

	if (!zo.ends || !zo.then)
		return;
	frr_each (zvowns_const, &zo.parents, z)
		if (!z->ended && !zvown_empty(z))
			return;
	event_add_event(zrouter.master, then_run, NULL, 0, &zo.t_then);
}

static void end_late(struct event *event)
{
	zo.late = true;
	feed_all(VOWN_EV_LATE);
	event_add_event(zrouter.master, then_run, NULL, 0, &zo.t_then);
}

void zvown_ends(void (*then)(bool closed))
{
	zo.ends = true;
	zo.then = then;
	event_add_timer_msec(zrouter.master, end_late, NULL, END_MS, &zo.t_end);
	feed_all(VOWN_EV_ENDS);
	ends_look();
}

void zvown_init(void)
{
	hook_register(zebra_tc_result, zvown_filter_answer);
	hook_register(zebra_tc_filter_event, zvown_filter_told);
	hook_register(zebra_tc_ingress_deleted, zvown_filters_deleted);
}

/* The files stay: they are for the next zebra */
void zvown_terminate(void)
{
	struct zvown_link *l;
	struct zvown *z;

	hook_unregister(zebra_tc_result, zvown_filter_answer);
	hook_unregister(zebra_tc_filter_event, zvown_filter_told);
	hook_unregister(zebra_tc_ingress_deleted, zvown_filters_deleted);
	event_cancel(&zo.t_absent);
	event_cancel(&zo.t_end);
	event_cancel(&zo.t_then);
	zo.config = zo.session = zo.vrrpd_ends = zo.absent = zo.ends = zo.late = false;
	zo.then = NULL;
	zo.name_last = 0;
	darr_free(zo.unplaced);
	while ((z = zvowns_first(&zo.parents)))
		zvown_free(z);
	while ((l = zvown_links_pop(&zo.links))) {
		zvown_macs_del(&zo.macs, l);
		XFREE(MTYPE_ZVOWN_LINK, l);
	}
}

/* ---- for the operator ---- */

static const char *const obj_name[VOWN_OBJS] = {
	[VOWN_HOLD] = "hold",	  [VOWN_ADDR] = "addresses",  [VOWN_ENTRY] = "bridgeEntry",
	[VOWN_FILTER] = "filter", [VOWN_LINK] = "deviceMade",
};

static const char *known_str(const struct vown_known *k, enum vown_obj obj)
{
	if (k->asked != VOWN_NONE)
		return "asked";
	if (k->shown == VOWN_NONE)
		return k->no != VOWN_NONE ? "refused" : "unknown";
	if (obj == VOWN_LINK)
		return k->shown ? "yes" : "no";
	return k->shown ? "on" : "off";
}

static const char *role_str(enum vown_role role)
{
	switch (role) {
	case VOWN_INITIALIZE:
		return "initialize";
	case VOWN_BACKUP:
		return "backup";
	case VOWN_MASTER:
		return "master";
	}
	return "unknown";
}

static struct json_object *dev_json(const struct zvown *z, const struct vown_dev *d)
{
	const struct dev_more *more = dev_find(z, d->ifindex, &d->mac);
	const struct mac_more *m = mac_find(z, &d->mac);
	const struct interface *ifp = d->there ? if_of(d->ifindex) : NULL;
	struct json_object *js = json_object_new_object();
	char why[128];

	json_object_string_addf(js, "mac", "%pEA", &d->mac);
	if (ifp)
		json_object_string_add(js, "interface", ifp->name);
	json_object_int_add(js, "ifindex", d->ifindex);
	json_object_boolean_add(js, "present", d->there);
	json_object_boolean_add(js, "made", d->made || rec_is_made(d));
	for (unsigned int o = VOWN_HOLD; o < VOWN_LINK; o++)
		json_object_string_add(js, obj_name[o], known_str(&d->obj[o], o));
	for (unsigned int o = 0; o < VOWN_OBJS; o++) {
		const struct refusal *r = o <= VOWN_ADDR ? (more ? &more->refused[o] : NULL)
							 : (m ? &m->refused[o] : NULL);

		if (!r || !r->error)
			continue;
		json_object_string_add(js, "refused", obj_name[o]);
		json_object_string_add(js, "refusedReason",
				       refusal_str(z, r->error, why, sizeof(why)));
		break;
	}
	if (more && darr_len(more->addrs)) {
		struct json_object *list = json_object_new_array();

		for (unsigned int a = 0; a < darr_len(more->addrs); a++)
			json_object_array_add(list,
					      json_object_new_stringf("%pFX", &more->addrs[a]));
		json_object_object_add(js, "addressList", list);
	}
	return js;
}

void zvown_show(struct vty *vty, struct json_object *json)
{
	const struct zvown *z;

	frr_each (zvowns_const, &zo.parents, z) {
		const struct interface *parent = if_of(z->parent);
		struct json_object *js = json_object_new_object();
		struct json_object *elects = json_object_new_object();
		struct json_object *devs = json_object_new_array();
		char name[IFNAMSIZ + 16];

		if (parent)
			strlcpy(name, parent->name, sizeof(name));
		else
			snprintfrr(name, sizeof(name), "ifindex-%u", z->parent);
		for (unsigned int e = 0; e < z->u.n_elect; e++) {
			const struct vown_elect *el = &z->u.elect[e];
			struct json_object *one;

			if (!el->used)
				continue;
			one = json_object_new_object();
			json_object_int_add(one, "vrid", el->want.vrid);
			json_object_string_add(one, "family", el->want.ipv6 ? "ipv6" : "ipv4");
			json_object_boolean_add(one, "ready", el->want.on && el->want.able);
			json_object_int_add(one, "run", el->run);
			json_object_string_add(one, "role", role_str(el->role));
			json_object_boolean_add(one, "serves", el->open_told);
			json_object_object_add(elects, z->wants[e].name, one);
		}
		for (unsigned int i = 0; i < z->u.n_dev; i++)
			if (z->u.dev[i].used)
				json_object_array_add(devs, dev_json(z, &z->u.dev[i]));
		json_object_object_add(js, "elections", elects);
		json_object_object_add(js, "devices", devs);
		if (z->file_error)
			json_object_string_add(js, "fileError", safe_strerror(z->file_error));
		if (json) {
			json_object_object_add(json, name, js);
			continue;
		}
		vty_out(vty, "%s\n", name);
		json_object_object_foreach(elects, key, one)
		{
			vty_out(vty, "  %s:", key);
			json_object_object_foreach(one, leaf, value)
				vty_out(vty, " %s %s", leaf, json_object_get_string(value));
			vty_out(vty, "\n");
		}
		for (size_t i = 0; i < json_object_array_length(devs); i++) {
			vty_out(vty, " ");
			json_object_object_foreach(json_object_array_get_idx(devs, i), leaf, value)
				vty_out(vty, " %s %s", leaf, json_object_get_string(value));
			vty_out(vty, "\n");
		}
		json_object_free(js);
	}
}
