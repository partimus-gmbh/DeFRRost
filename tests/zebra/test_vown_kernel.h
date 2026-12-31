// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * A kernel for the programs about the owner of a virtual router's devices, before all of
 * zebra but its main(). It tells of each request, also of one that changes nothing, and its
 * answers can come late.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _TEST_VOWN_KERNEL_H
#define _TEST_VOWN_KERNEL_H

__typeof__(dplane_tagged_enqueue) __wrap_dplane_tagged_enqueue;
__typeof__(dplane_intf_protodown) __wrap_dplane_intf_protodown;
__typeof__(dplane_intf_protodown_bits) __wrap_dplane_intf_protodown_bits;
__typeof__(dplane_intf_protodown_read) __wrap_dplane_intf_protodown_read;
__typeof__(dplane_intf_addr_request) __wrap_dplane_intf_addr_request;
__typeof__(dplane_tc_qdisc_install) __wrap_dplane_tc_qdisc_install;
__typeof__(dplane_tc_filter_add) __wrap_dplane_tc_filter_add;
__typeof__(dplane_tc_filter_delete) __wrap_dplane_tc_filter_delete;
__typeof__(zebra_tc_filters_known_on) __wrap_zebra_tc_filters_known_on;
__typeof__(dplane_ctx_get_req_id) __wrap_dplane_ctx_get_req_id;
__typeof__(dplane_ctx_get_intf_pd_seq) __wrap_dplane_ctx_get_intf_pd_seq;
__typeof__(zfdb_gw_ask) __wrap_zfdb_gw_ask;
__typeof__(zfdb_gw_find) __wrap_zfdb_gw_find;
__typeof__(zfdb_gw_pass_ends) __wrap_zfdb_gw_pass_ends;
__typeof__(zfdb_gw_count) __wrap_zfdb_gw_count;
__typeof__(dplane_macvlan_ask) __wrap_dplane_macvlan_ask;
__typeof__(zvown_sysctl_get) __wrap_zvown_sysctl_get;
__typeof__(zvown_sysctl_set) __wrap_zvown_sysctl_set;

static int no_results(struct dplane_ctx_list_head *ctxs)
{
	return 0;
}

/* ---- the kernel ---- */

/* zebra hears of a filter, and the answer to a request for one. Of the program */
static void filter_event(const struct zebra_tc_filter_event *ev);
static void filter_result(const struct zebra_tc_result *res);

#define DEVS 64
/* the devices that zebra makes have the ifindexes from here on, and no other one */
#define MADE 12
#define BIT  (1u << FRR_PROTODOWN_REASON_DEFAULT_BIT)

struct kaddr {
	struct prefix p;
	bool used;
};

/* a device, macvlans have a parent */
static struct kdev {
	bool there;
	ifindex_t parent;
	struct ethaddr mac;
	bool up, down, carrier;
	bool made;	/* by zebra: from MADE on */
	bool either;	/* by zebra, and a line of the file can not tell */
	bool no_bridge; /* no entry belongs to what is stacked on it */
	bool let_go;	/* its hold was asked to go last */
	vrf_id_t vrf;
	uint32_t reasons;
	char name[IFNAMSIZ]; /* that zebra has not read of yet, or empty */
	/* of net.ipv4.conf, those of "all" are the ones of the device 0 */
	int arp_ignore, rp_filter;
	struct kaddr addrs[4];
	struct interface *ifp;
} kdev[DEVS];

/* the filters of a device, by their number */
static struct kfilter {
	uint32_t handle;
	struct ethaddr mac;
	bool foreign; /* with other keys: the kernel does not change it in place */
} *filters_of[DEVS];  /* darr */

/* the bridge's own entries, by the VLAN and the last byte of the MAC */
static struct {
	bool in[256];
	enum zfdb_gw_event_kind word[256];
	bool asked[256];
	struct zfdb_gw gw[256];
} entries[3];

enum rkind { R_HOLD, R_LOOK, R_ADDR, R_FILTER, R_LINK };

struct request {
	enum rkind kind;
	ifindex_t ifindex;
	bool on;
	uint32_t mask, value, number;
	struct prefix p;
	uint32_t handle;
	struct ethaddr mac;
	struct dplane_macvlan_ask link;
};

/* the queue to the kernel, and what it says: a message or an answer */
static struct request *queue; /* darr */

struct says {
	struct request r;
	bool answer;
	bool ok, down, carrier, up;
	int error;
	uint32_t reasons;
	/* of a message about an address or a filter: it is there */
	bool there;
};
static struct says *said; /* darr */

/* faults: the next so many of a kind are refused, with that */
static int refuse[R_LINK + 1], refuse_errno;
/* a sysctl can not be set */
static bool sysctls_refused;
/* the kernel makes devices with the MAC all the same, one of them can be up */
static unsigned int n_made, n_deleted, n_up, n_link;
/* one of the operator's was asked to go, or one was set up without a hold */
static bool foreign_deleted, up_was_open;
/* the entries that are to come are refused */
static bool entry_refused;
/* the entries of BRIDGE are the owner's alone, so each has its line */
static bool entries_filed;
/* the answers wait until this is off, the messages do not */
static bool answers_wait;
/* they come in front of the messages: each has a socket of its own */
static bool answers_first;
static unsigned int n_hold[DEVS], n_addr, n_filter, n_foreign, n_entry;
static bool file_was_late, open_was_not_whole;
/* what was put into the kernel without its line in the file */
static bool file_was_silent;
/* the numbers of the requests for a filter: an answer is told by its number */
static uint32_t *numbers; /* darr */
static bool number_twice;

static const struct ethaddr mac_a = { { 0, 0, 0x5e, 0, 1, 1 } };
static const struct ethaddr mac_b = { { 0, 0, 0x5e, 0, 2, 2 } };
#define SVI	 1
#define DEV	 2
#define OTHER	 3
#define NEXT_SVI 4
#define BRIDGE	 5

/* where the files are, which a program can move out of zebra's reach */
static const char *files_dir = "zebra-virtual-routers";

static char *file_now(ifindex_t parent)
{
	static char text[4096];
	char path[MAXPATHLEN];
	ssize_t len = 0;
	int fd;

	snprintfrr(path, sizeof(path), "%s/%s/%u", frr_runstatedir, files_dir, parent);
	fd = open(path, O_RDONLY);
	if (fd >= 0) {
		len = read(fd, text, sizeof(text) - 1);
		close(fd);
	}
	text[MAX(len, 0)] = '\0';
	return text;
}

/* A request leaves zebra: the file names the device, or the MAC of a filter, already */
static void ask_kernel(const struct request *r)
{
	ifindex_t parent = r->kind == R_FILTER ? r->ifindex : kdev[r->ifindex].parent;
	char name[128];

	if (r->kind == R_LINK) {
		n_link += r->link.act == DPLANE_MACVLAN_MAKE;
		snprintfrr(name, sizeof(name), "\ndevice 0 %pEA made 0x0 %s\n", &r->mac,
			   r->link.name);
		if (r->link.act == DPLANE_MACVLAN_MAKE && !strstr(file_now(r->link.parent), name))
			file_was_silent = true;
		*darr_append(queue) = *r;
		return;
	}

	if (r->kind == R_FILTER) {
		for (unsigned int i = 0; i < darr_len(numbers); i++)
			number_twice = number_twice || numbers[i] == r->number;
		*darr_append(numbers) = r->number;
	}

	if (r->kind == R_FILTER && !r->on)
		snprintfrr(name, sizeof(name), ":%02x ", r->handle & 0xff);
	else if (r->kind == R_FILTER)
		snprintfrr(name, sizeof(name), "%pEA", &r->mac);
	else
		snprintfrr(name, sizeof(name), "device %u ", r->ifindex);
	if (!parent)
		n_foreign++;
	else if (!strstr(file_now(parent), name) && (r->kind != R_HOLD || !r->on) &&
		 r->kind != R_LOOK && ((r->kind != R_ADDR && r->kind != R_FILTER) || r->on))
		file_was_late = true;
	if (parent && r->on && r->kind == R_ADDR) {
		const struct ethaddr *mac = &kdev[r->ifindex].mac;

		snprintfrr(name, sizeof(name), "\naddress %u %pEA %pFX\n", r->ifindex, mac, &r->p);
	} else if (r->on && r->kind == R_FILTER)
		snprintfrr(name, sizeof(name), "\nfilter %pEA %u\n", &r->mac, r->handle);
	else
		name[0] = '\0';
	if (parent && !strstr(file_now(parent), name))
		file_was_silent = true;
	*darr_append(queue) = *r;
}

/* of the next device that is made, NULL: by its ifindex */
static const char *next_name;

static struct interface *if_new(ifindex_t ifindex, enum zebra_iftype type)
{
	char name[IFNAMSIZ];
	struct interface *ifp;
	struct zebra_if *zif;

	snprintfrr(name, sizeof(name), "dev%u", ifindex);
	if (next_name)
		strlcpy(name, next_name, sizeof(name));
	ifp = if_get_by_name(name, VRF_DEFAULT, VRF_DEFAULT_NAME);
	zif = ifp->info;
	if_set_index(ifp, ifindex);
	zebra_ns_link_ifp(zebra_ns_get(), ifp);
	zif->zif_type = type;
	SET_FLAG(ifp->status, ZEBRA_INTERFACE_ACTIVE);
	kdev[ifindex].ifp = ifp;
	return ifp;
}

static struct zebra_dplane_ctx *reading(ifindex_t ifindex, bool ok, bool down, uint32_t reasons,
					bool carrier, bool up)
{
	struct zebra_dplane_ctx *ctx = dplane_ctx_alloc();

	dplane_ctx_set_op(ctx, DPLANE_OP_INTF_INSTALL);
	dplane_ctx_set_ifindex(ctx, ifindex);
	dplane_ctx_set_ifp_protodown_set(ctx, ok);
	dplane_ctx_set_ifp_protodown(ctx, down);
	dplane_ctx_set_ifp_rc_bitfield(ctx, reasons);
	dplane_ctx_set_ifp_flags(ctx, (up ? IFF_UP : 0) | (carrier ? IFF_LOWER_UP : 0));
	return ctx;
}

/* zebra's record of the device, as each message about the link brings it */
static void record(ifindex_t ifindex)
{
	const struct kdev *k = &kdev[ifindex];
	struct zebra_if *zif = k->ifp->info;

	k->ifp->flags = (k->up ? IFF_UP : 0) | (k->carrier ? IFF_LOWER_UP | IFF_RUNNING : 0);
	if (k->down)
		SET_FLAG(zif->flags, ZIF_FLAG_PROTODOWN);
	else
		UNSET_FLAG(zif->flags, ZIF_FLAG_PROTODOWN);
}

/* A link message: it is about the device as it is now */
static void tell_link(ifindex_t ifindex)
{
	const struct kdev *k = &kdev[ifindex];
	struct interface *ifp = k->ifp;
	struct zebra_dplane_ctx *ctx;
	struct connected *c;

	if (!k->there) {
		if (!ifp || ifp->ifindex != ifindex)
			return;
		while ((c = if_connected_first(ifp->connected))) {
			if_connected_del(ifp->connected, c);
			connected_free(&c);
		}
		zebra_ns_unlink_ifp(ifp);
		if_set_index(ifp, IFINDEX_INTERNAL);
		zvown_link_told(ifindex);
		return;
	}
	if (ifp->ifindex != ifindex) {
		if_set_index(ifp, ifindex);
		zebra_ns_link_ifp(zebra_ns_get(), ifp);
	}
	((struct zebra_if *)ifp->info)->link_ifindex = k->parent;
	if (k->made)
		((struct zebra_if *)ifp->info)->link = kdev[k->parent].ifp;
	memcpy(ifp->hw_addr, &k->mac, ETH_ALEN);
	ifp->hw_addr_len = ETH_ALEN;
	record(ifindex);
	if (ifp->vrf->vrf_id != k->vrf)
		if_update_to_new_vrf(ifp, k->vrf);
	zvown_link_told(ifindex);
	ctx = reading(ifindex, true, k->down, k->reasons, k->carrier, k->up);
	zvown_hold_told(ctx);
	dplane_ctx_fini(&ctx);
}

static void tell_addr(ifindex_t ifindex, const struct prefix *p, bool there)
{
	struct interface *ifp = kdev[ifindex].ifp;
	uint32_t flags = p->family == AF_INET6 ? ZEBRA_IFA_NODAD : 0;
	struct connected *c, *found = NULL;

	if (ifp->ifindex != ifindex)
		return;
	frr_each (if_connected, ifp->connected, c)
		if (prefix_same(c->address, p))
			found = c;
	if (there && !found) {
		c = connected_new();
		c->ifp = ifp;
		c->address = prefix_new();
		prefix_copy(c->address, p);
		c->flags = flags;
		SET_FLAG(c->conf, ZEBRA_IFC_REAL);
		if_connected_add_tail(ifp->connected, c);
	} else if (!there && found) {
		if_connected_del(ifp->connected, found);
		connected_free(&found);
	}
	zvown_addr_told(ifindex, p, there, flags);
}

static void tell_filter(ifindex_t parent, uint32_t handle, const struct ethaddr *mac, bool there)
{
	struct tc_filter f = {
		.ifindex = parent,
		.parent = TC_FILTER_PARENT_CLSACT_INGRESS,
		.handle = handle,
		.priority = ZEBRA_TC_SVC_PREF,
		.protocol = TC_PROTOCOL_ALL,
		.kind = TC_FILTER_FLOWER,
	};
	const struct zebra_tc_filter_event ev = { .deleted = !there, .filter = &f };

	f.u.flower.action = TC_FLOWER_ACTION_DROP;
	f.u.flower.filter_bm = TC_FLOWER_DST_MAC;
	if (mac)
		f.u.flower.dst_mac = *mac;
	filter_event(&ev);
}

static struct kfilter *filter_find(ifindex_t parent, uint32_t handle)
{
	struct kfilter *f;

	darr_foreach_p (filters_of[parent], f)
		if (f->handle == handle)
			return f;
	return NULL;
}

static void filter_put(ifindex_t parent, uint32_t handle, const struct ethaddr *mac)
{
	struct kfilter *f = filter_find(parent, handle) ?: darr_append(filters_of[parent]);

	*f = (struct kfilter){ handle, *mac, false };
}

static void filter_off(ifindex_t parent, uint32_t handle)
{
	struct kfilter *f = filter_find(parent, handle);

	if (f)
		darr_remove(filters_of[parent], f - filters_of[parent]);
}

/* Whether frames to the MAC with that last byte are dropped there */
static bool filter_in(ifindex_t parent, uint8_t m)
{
	struct kfilter *f;

	darr_foreach_p (filters_of[parent], f)
		if (f->mac.octet[5] == m)
			return true;
	return false;
}

static struct kaddr *kaddr_find(struct kdev *k, const struct prefix *p)
{
	for (unsigned int i = 0; i < array_size(k->addrs); i++)
		if (k->addrs[i].used && prefix_same(&k->addrs[i].p, p))
			return &k->addrs[i];
	return NULL;
}

static void kaddr_off(struct kdev *k, const struct prefix *p)
{
	struct kaddr *ka = kaddr_find(k, p);

	if (ka)
		ka->used = false;
}

static struct prefix addr(const char *s)
{
	struct prefix p;

	assert(str2prefix(s, &p));
	return p;
}

static bool has(ifindex_t ifindex, const char *a)
{
	struct prefix p = addr(a);

	return kaddr_find(&kdev[ifindex], &p);
}

static bool kaddr_put(struct kdev *k, const struct prefix *p)
{
	if (kaddr_find(k, p))
		return false;
	for (unsigned int i = 0; i < array_size(k->addrs); i++)
		if (!k->addrs[i].used) {
			k->addrs[i] = (struct kaddr){ *p, true };
			return true;
		}
	return false;
}

/* A device that is let go of with an address on it has its entry and no filter */
static void whole_check(const struct request *r)
{
	const struct kdev *k = &kdev[r->ifindex];
	uint8_t m = k->mac.octet[5];

	if (r->kind == R_HOLD && !r->on && has(r->ifindex, "10.0.0.1/24") &&
	    (filter_in(k->parent, m) || (!kdev[k->parent].no_bridge && !entries[0].in[m] &&
					 !entries[1].in[m] && !entries[2].in[m])))
		open_was_not_whole = true;
}

static ifindex_t kernel_name(const char *name)
{
	for (unsigned int i = 0; i < DEVS; i++)
		if (kdev[i].there &&
		    strmatch(kdev[i].name[0] || !kdev[i].ifp ? kdev[i].name : kdev[i].ifp->name,
			     name))
			return i;
	return 0;
}

static void kernel_makes(const struct request *r, struct says *s)
{
	char name[IFNAMSIZ];
	/* as the kernel does: an ifindex is not given again before all others were */
	static ifindex_t last = MADE - 1;
	unsigned int n = 0;
	ifindex_t i = last;

	/* it takes the next free number for a %d */
	strlcpy(name, r->link.name, sizeof(name));
	while (strmatch(r->link.name, "frr-v%d") && (!n || kernel_name(name)))
		snprintfrr(name, sizeof(name), "frr-v%u", n++);
	if (kernel_name(name)) {
		s->ok = false;
		s->error = EEXIST;
		return;
	}
	do {
		i = i + 1 < DEVS ? i + 1 : MADE;
		assert(i != last);
	} while (kdev[i].there);
	last = i;
	kdev[i] = (struct kdev){
		.there = true,
		.made = true,
		.parent = r->link.parent,
		.mac = r->link.mac,
		.vrf = r->link.master,
	};
	next_name = name;
	if_new(i, ZEBRA_IF_MACVLAN);
	next_name = NULL;
	/* zebra does not know of it before it reads the message */
	zebra_ns_unlink_ifp(kdev[i].ifp);
	if_set_index(kdev[i].ifp, IFINDEX_INTERNAL);
	s->r.ifindex = i;
	n_made++;
}

/* One with the MAC is up on the parent already */
static bool mac_in_use(ifindex_t ifindex)
{
	for (unsigned int i = 0; i < DEVS; i++)
		if (i != (unsigned int)ifindex && kdev[i].there && kdev[i].up &&
		    kdev[i].parent == kdev[ifindex].parent &&
		    !memcmp(&kdev[i].mac, &kdev[ifindex].mac, ETH_ALEN))
			return true;
	return false;
}

/* A device that is there is told by its name, an ifindex can be another one's by now */
static void kernel_link(const struct request *r, struct says *s)
{
	const ifindex_t ifindex = kernel_name(r->link.name);
	struct kdev *k = &kdev[ifindex];

	if (r->link.act == DPLANE_MACVLAN_MAKE) {
		kernel_makes(r, s);
		return;
	}
	if (!ifindex) {
		s->ok = false;
		s->error = ENODEV;
		return;
	}
	s->r.ifindex = ifindex;
	if (r->link.act == DPLANE_MACVLAN_UP) {
		n_up++;
		s->ok = !mac_in_use(ifindex);
		s->error = s->ok ? 0 : EADDRINUSE;
		k->up = s->ok;
		k->carrier = k->up && !k->down;
		up_was_open = up_was_open ||
			      (k->carrier && !k->let_go && filter_in(k->parent, k->mac.octet[5]));
		return;
	}
	foreign_deleted = foreign_deleted || !(k->made || k->either);
	n_deleted++;
	*k = (struct kdev){ .ifp = k->ifp };
}

/* The kernel does the next request, tells everybody of it and answers */
static void kernel_does(void)
{
	struct request r = queue[0];
	struct says s = { .r = r, .ok = true }, a;
	struct kdev *k = &kdev[r.ifindex];

	darr_remove(queue, 0);
	if (refuse[r.kind]) {
		refuse[r.kind]--;
		s.ok = false;
		s.error = refuse_errno;
	} else if (r.kind == R_LINK) {
		kernel_link(&r, &s);
		k = &kdev[s.r.ifindex];
	} else if (!k->there) {
		s.ok = false;
		s.error = ENODEV;
	} else if (r.kind == R_HOLD) {
		k->reasons = (k->reasons & ~r.mask) | (r.value & r.mask);
		k->let_go = !r.on;
		k->down = r.on || k->reasons;
		k->carrier = !k->down && (k->up || !k->made);
	} else if (r.kind == R_ADDR) {
		struct kaddr *ka = kaddr_find(k, &r.p);

		if (r.on ? !kaddr_put(k, &r.p) : !ka) {
			s.ok = false;
			s.error = r.on ? EEXIST : EADDRNOTAVAIL;
		} else if (!r.on)
			ka->used = false;
	} else if (r.kind == R_FILTER) {
		struct kfilter *f = filter_find(r.ifindex, r.handle);

		if (r.on && f && f->foreign) {
			s.ok = false;
			s.error = EINVAL;
		} else if (r.on)
			filter_put(r.ifindex, r.handle, &r.mac);
		else if (!filter_find(r.ifindex, r.handle)) {
			s.ok = false;
			s.error = ENOENT;
		} else
			filter_off(r.ifindex, r.handle);
	}
	whole_check(&r);
	s.there = r.on;
	s.down = k->down;
	s.carrier = k->carrier;
	s.up = k->up;
	s.reasons = k->reasons;
	a = s;
	a.answer = true;
	if (r.kind != R_LOOK && s.ok)
		*darr_append(said) = s;
	if (r.kind != R_HOLD)
		*darr_append(said) = a;
}

static uint32_t number_said;

uint32_t __wrap_dplane_ctx_get_req_id(const struct zebra_dplane_ctx *ctx)
{
	return number_said;
}

uint32_t __wrap_dplane_ctx_get_intf_pd_seq(const struct zebra_dplane_ctx *ctx)
{
	return number_said;
}

static void answer(const struct says *s)
{
	const struct request *r = &s->r;
	struct zebra_dplane_ctx *ctx;

	number_said = r->number;
	if (r->kind == R_LOOK) {
		ctx = reading(r->ifindex, s->ok, s->down, s->reasons, s->carrier, s->up);
		(void)zvown_look_answer(ctx);
		dplane_ctx_fini(&ctx);
	} else if (r->kind == R_LINK) {
		ctx = dplane_ctx_alloc();
		dplane_ctx_set_op(ctx, DPLANE_OP_MACVLAN);
		dplane_ctx_set_status(ctx, s->ok ? ZEBRA_DPLANE_REQUEST_SUCCESS
						 : ZEBRA_DPLANE_REQUEST_FAILURE);
		dplane_ctx_set_errno(ctx, s->error);
		*(struct dplane_macvlan_ask *)dplane_ctx_get_macvlan(ctx) = r->link;
		zvown_link_answer(ctx);
		dplane_ctx_fini(&ctx);
	} else if (r->kind == R_ADDR) {
		ctx = dplane_ctx_alloc();
		dplane_ctx_set_op(ctx, r->on ? DPLANE_OP_ADDR_INSTALL : DPLANE_OP_ADDR_UNINSTALL);
		dplane_ctx_set_status(ctx, s->ok ? ZEBRA_DPLANE_REQUEST_SUCCESS
						 : ZEBRA_DPLANE_REQUEST_FAILURE);
		dplane_ctx_set_errno(ctx, s->error);
		dplane_ctx_set_ifindex(ctx, r->ifindex);
		dplane_ctx_set_intf_addr(ctx, &r->p);
		(void)zvown_addr_answer(ctx);
		dplane_ctx_fini(&ctx);
	} else {
		const struct tc_filter f = { .ifindex = r->ifindex, .handle = r->handle };
		const struct zebra_tc_result res = {
			.op = r->on ? DPLANE_OP_TC_FILTER_ADD : DPLANE_OP_TC_FILTER_DELETE,
			.sock = ZEBRA_TC_OWNER_ZEBRA,
			.req_id = r->number,
			.done = s->ok,
			.error = s->error,
			.ifindex = r->ifindex,
			.filter = &f,
		};

		filter_result(&res);
	}
}

static void message(const struct says *s)
{
	const struct request *r = &s->r;

	if (r->kind == R_HOLD) {
		struct zebra_dplane_ctx *ctx;

		record(r->ifindex);
		zvown_link_told(r->ifindex);
		ctx = reading(r->ifindex, true, s->down, s->reasons, s->carrier, s->up);
		zvown_hold_told(ctx);
		dplane_ctx_fini(&ctx);
	} else if (r->kind == R_LINK)
		tell_link(r->ifindex);
	else if (r->kind == R_ADDR)
		tell_addr(r->ifindex, &r->p, s->there);
	else
		tell_filter(r->ifindex, r->handle, r->on ? &r->mac : NULL, s->there);
}

/* ---- what zebra asks ---- */

enum zebra_dplane_result __wrap_dplane_intf_protodown(const struct interface *ifp, bool down,
						      bool frr_reason, uint32_t seq)
{
	return ZEBRA_DPLANE_REQUEST_QUEUED;
}

enum zebra_dplane_result __wrap_dplane_intf_protodown_bits(const struct interface *ifp, bool down,
							   uint32_t mask, uint32_t value,
							   uint32_t seq)
{
	n_hold[ifp->ifindex]++;
	ask_kernel(&(struct request){
		.kind = R_HOLD, .ifindex = ifp->ifindex, .on = down, .mask = mask, .value = value });
	return ZEBRA_DPLANE_REQUEST_QUEUED;
}

enum zebra_dplane_result __wrap_dplane_intf_protodown_read(const struct interface *ifp,
							   uint32_t number)
{
	ask_kernel(&(struct request){ .kind = R_LOOK, .ifindex = ifp->ifindex, .number = number });
	return ZEBRA_DPLANE_REQUEST_QUEUED;
}

enum zebra_dplane_result __wrap_dplane_intf_addr_request(const struct interface *ifp,
							 const struct connected *ifc, bool install,
							 bool nodad, uint32_t req_id,
							 struct zreq_track *track)
{
	n_addr++;
	ask_kernel(&(struct request){ .kind = R_ADDR,
				      .ifindex = ifp->ifindex,
				      .on = install,
				      .number = req_id,
				      .p = *ifc->address });
	return ZEBRA_DPLANE_REQUEST_QUEUED;
}

enum zebra_dplane_result __wrap_dplane_macvlan_ask(const struct dplane_macvlan_ask *ask)
{
	ask_kernel(&(struct request){ .kind = R_LINK,
				      .ifindex = ask->ifindex,
				      .number = ask->number,
				      .mac = ask->mac,
				      .link = *ask });
	return ZEBRA_DPLANE_REQUEST_QUEUED;
}

static int *sysctl_of(const char *ifname, const char *knob)
{
	unsigned int i = 0;

	while (i < DEVS && !strmatch(ifname, "all") &&
	       !(kdev[i].there && kdev[i].ifp && strmatch(kdev[i].ifp->name, ifname)))
		i++;
	if (i == DEVS)
		return NULL;
	return strmatch(knob, "arp_ignore") ? &kdev[i].arp_ignore : &kdev[i].rp_filter;
}

int __wrap_zvown_sysctl_get(const char *ifname, const char *knob, int *value)
{
	const int *is = sysctl_of(ifname, knob);

	if (!is)
		return ENOENT;
	*value = *is;
	return 0;
}

int __wrap_zvown_sysctl_set(const char *ifname, const char *knob, int value)
{
	int *is = sysctl_of(ifname, knob);

	if (!is || sysctls_refused)
		return is ? EROFS : ENOENT;
	*is = value;
	return 0;
}

bool __wrap_zebra_tc_filters_known_on(ifindex_t ifindex)
{
	return true;
}

enum zebra_dplane_result __wrap_dplane_tc_qdisc_install(struct zebra_tc_qdisc *qdisc)
{
	return ZEBRA_DPLANE_REQUEST_QUEUED;
}

static void filter_asked(const struct zebra_tc_filter *f, bool on)
{
	n_filter++;
	ask_kernel(&(struct request){ .kind = R_FILTER,
				      .ifindex = f->filter.ifindex,
				      .on = on,
				      .number = f->req_id,
				      .handle = f->filter.handle,
				      .mac = f->filter.u.flower.dst_mac });
}

enum zebra_dplane_result __wrap_dplane_tc_filter_add(struct zebra_tc_filter *f)
{
	filter_asked(f, true);
	return ZEBRA_DPLANE_REQUEST_QUEUED;
}

enum zebra_dplane_result __wrap_dplane_tc_filter_delete(struct zebra_tc_filter *f)
{
	filter_asked(f, false);
	return ZEBRA_DPLANE_REQUEST_QUEUED;
}

/* An entry that is to be there has its line, in the file of whichever parent */
static void entry_put(vlanid_t vlan, const struct ethaddr *mac, bool on)
{
	char line[64];
	bool so = !on || !entries_filed;

	snprintfrr(line, sizeof(line), "\nentry %pEA %u %u\n", mac, BRIDGE, vlan);
	for (unsigned int i = 0; i < DEVS && !so; i++)
		so = strstr(file_now(i), line);
	if (!so)
		file_was_silent = true;
}

/* The object of the row does it at once, and the pass after that has the answer */
bool __wrap_zfdb_gw_ask(ifindex_t bridge, vlanid_t vlan, const struct ethaddr *mac,
			enum zfdb_gw_event_kind word)
{
	uint8_t m = mac->octet[5];
	bool same = entries[vlan].word[m] == word;

	n_entry++;
	/* the first one to ask in a pass decides */
	if (entries[vlan].asked[m] && !same)
		return false;
	entries[vlan].asked[m] = true;
	entries[vlan].word[m] = word;
	entry_put(vlan, mac, word == ZFDB_GW_EV_ON);
	if (word == ZFDB_GW_EV_ON && entry_refused) {
		entries[vlan].in[m] = false;
		entries[vlan].gw[m] = (struct zfdb_gw){
			.there = true, .word = ZFDB_GW_ON, .known = ZFDB_GW_OUT, .err = EBUSY
		};
		/* asked anew in each pass until it is taken */
		entries[vlan].word[m] = ZFDB_GW_EV_WAIT;
		return false;
	}
	if (word == ZFDB_GW_EV_ON || word == ZFDB_GW_EV_OFF) {
		bool on = word == ZFDB_GW_EV_ON;

		entries[vlan].in[m] = on;
		entries[vlan].gw[m] = (struct zfdb_gw){ .there = true,
							.word = on ? ZFDB_GW_ON : ZFDB_GW_OFF,
							.known = on ? ZFDB_GW_IN : ZFDB_GW_OUT };
	}
	if (!same)
		zsvc_irb_devices_schedule();
	return same;
}

void __wrap_zfdb_gw_pass_ends(void)
{
	for (unsigned int i = 0; i < array_size(entries); i++) {
		/* one that nobody asks for any more goes with the pass */
		for (unsigned int m = 0; m < 256; m++)
			if (entries[i].in[m] && !entries[i].asked[m]) {
				entries[i].in[m] = entries[i].gw[m].there = false;
				entries[i].word[m] = ZFDB_GW_EV_WAIT;
			}
		memset(entries[i].asked, 0, sizeof(entries[i].asked));
	}
}

const struct zfdb_gw *__wrap_zfdb_gw_find(ifindex_t bridge, vlanid_t vlan,
					  const struct ethaddr *mac)
{
	struct zfdb_gw *gw = &entries[vlan].gw[mac->octet[5]];

	return gw->there ? gw : NULL;
}

unsigned int __wrap_zfdb_gw_count(void)
{
	return 0;
}

void __wrap_dplane_tagged_enqueue(struct zebra_dplane_ctx **ctx)
{
	dplane_ctx_fini(ctx);
}

/* ---- the course of things ---- */

/* vrrpd says what it has to, once the kernel has nothing to say. Of the program */
static void vrrpd_answers(void);

static void work_done(struct event *event)
{
	*(bool *)EVENT_ARG(event) = true;
}

static void events(void)
{
	struct event *t = NULL;
	struct event event;
	bool done = false;

	event_add_event(zrouter.master, work_done, &done, 0, &t);
	while (!done && event_fetch(zrouter.master, &event))
		event_call(&event);
}

/* what holds at each moment, if a case has something to say about that */
static void (*each_step)(void);

/* So many steps of the kernel, or until nothing is on its way. False: something is */
static bool goes_on(unsigned int steps)
{
	unsigned int quiet = 0;

	for (unsigned int i = 0; i < steps; i++) {
		unsigned int s = 0;

		if (each_step)
			each_step();
		events();
		while (s < darr_len(said) && said[s].answer && answers_wait)
			s++;
		for (unsigned int first = 0; answers_first && first < darr_len(said); first++)
			if (said[first].answer) {
				s = first;
				break;
			}
		if (s < darr_len(said)) {
			struct says one = said[s];

			darr_remove(said, s);
			if (one.answer)
				answer(&one);
			else
				message(&one);
		} else if (darr_len(queue)) {
			kernel_does();
		} else {
			vrrpd_answers();
			if (++quiet > 4)
				return true;
			continue;
		}
		quiet = 0;
	}
	return false;
}

/* Until nothing is on its way. False: it never comes to rest */
static bool rest(void)
{
	return goes_on(2000);
}

static void macvlan_new(ifindex_t ifindex, ifindex_t parent, struct ethaddr mac, bool up)
{
	struct interface *ifp = kdev[ifindex].ifp;

	kdev[ifindex] = (struct kdev){
		.there = true,
		.parent = parent,
		.mac = mac,
		.up = up,
		.carrier = up,
		.ifp = ifp,
	};
	if (!ifp)
		if_new(ifindex, ZEBRA_IF_MACVLAN);
	tell_link(ifindex);
}

static void macvlan_gone(ifindex_t ifindex)
{
	struct interface *ifp = kdev[ifindex].ifp;

	kdev[ifindex] = (struct kdev){ .ifp = ifp };
	tell_link(ifindex);
}

#endif /* _TEST_VOWN_KERNEL_H */
