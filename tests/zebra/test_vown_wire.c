// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What the owner of a virtual router's devices asks of the kernel and hears from it. All of
 * zebra but its main(), before a kernel that is made here: it tells of each request, also of
 * one that changes nothing, and its answers can come late.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <fcntl.h>

#include <linux/if.h>
#include <linux/rtnetlink.h>

#include "lib/command.h"
#include "lib/darr.h"
#include "lib/debug.h"
#include "lib/frrevent.h"
#include "lib/if.h"
#include "lib/json.h"
#include "lib/lib_vty.h"
#include "lib/libfrr.h"
#include "lib/northbound.h"
#include "lib/printfrr.h"
#include "lib/privs.h"
#include "lib/vrf.h"
#include "lib/vty.h"

#include "tests/zebra/test_evpn_l3_place.h"
#include "zebra/interface.h"
#include "zebra/rib.h"
#include "zebra/table_manager.h"
#include "zebra/zebra_backend.h"
#include "zebra/zebra_dplane.h"
#include "zebra/zebra_evpn_fdb_wire.h"
#include "zebra/zebra_neigh.h"
#include "zebra/zebra_ns.h"
#include "zebra/zebra_req_clock.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_services.h"
#include "zebra/zebra_tc.h"
#include "zebra/zebra_vown_wire.h"
#include "zebra/zebra_vrf.h"
#include "zebra/zebra_vxlan.h"
#include "zebra/zserv.h"

/* what zebra/main.c has for the rest of zebra */
struct zebra_privs_t zserv_privs;
uint32_t rt_table_main_id = RT_TABLE_MAIN;
uint32_t rcvbufsize = 128 * 1024;

void zebra_main_router_started(void)
{
}

void zebra_finalize(struct event *event)
{
	_exit(1);
}

__typeof__(dplane_tagged_enqueue) __wrap_dplane_tagged_enqueue;
__typeof__(dplane_intf_protodown) __wrap_dplane_intf_protodown;
__typeof__(dplane_intf_protodown_bits) __wrap_dplane_intf_protodown_bits;
__typeof__(dplane_intf_protodown_read) __wrap_dplane_intf_protodown_read;
__typeof__(dplane_intf_addr_request) __wrap_dplane_intf_addr_request;
__typeof__(dplane_tc_qdisc_install) __wrap_dplane_tc_qdisc_install;
__typeof__(dplane_tc_filter_add) __wrap_dplane_tc_filter_add;
__typeof__(dplane_tc_filter_delete) __wrap_dplane_tc_filter_delete;
__typeof__(dplane_ctx_get_req_id) __wrap_dplane_ctx_get_req_id;
__typeof__(dplane_ctx_get_intf_pd_seq) __wrap_dplane_ctx_get_intf_pd_seq;
__typeof__(zfdb_gw_ask) __wrap_zfdb_gw_ask;
__typeof__(zfdb_gw_find) __wrap_zfdb_gw_find;
__typeof__(zfdb_gw_pass_ends) __wrap_zfdb_gw_pass_ends;
__typeof__(zfdb_gw_count) __wrap_zfdb_gw_count;

static int no_results(struct dplane_ctx_list_head *ctxs)
{
	return 0;
}

static int failed;
static unsigned int n_run, n_open, n_held, n_shut;

static void result(const char *name, bool ok)
{
	struct json_object *json;

	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (ok)
		return;
	failed = 1;
	json = json_object_new_object();
	zvown_show(NULL, json);
	printf("  %u runs, %u open, %u held, %u shut %s\n", n_run, n_open, n_held, n_shut,
	       json_object_to_json_string_ext(json, JSON_C_TO_STRING_PLAIN));
	json_object_free(json);
}

/* ---- the kernel ---- */

#define DEVS 8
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
	uint32_t reasons;
	struct kaddr addrs[4];
	struct interface *ifp;
} kdev[DEVS];

/* the filters and the bridge's entries, by the last byte of the MAC */
static bool filter_in[DEVS][256];
static struct {
	bool in[256];
	enum zfdb_gw_event_kind word[256];
	bool asked[256];
	struct zfdb_gw gw[256];
} entries[3];

enum rkind { R_HOLD, R_LOOK, R_ADDR, R_FILTER };

struct request {
	enum rkind kind;
	ifindex_t ifindex;
	bool on;
	uint32_t mask, value, number;
	struct prefix p;
	uint32_t handle;
	struct ethaddr mac;
};

/* the queue to the kernel, and what it says: a message or an answer */
static struct request *queue; /* darr */

struct says {
	struct request r;
	bool answer;
	bool ok, down, carrier;
	int error;
	uint32_t reasons;
	/* of a message about an address or a filter: it is there */
	bool there;
};
static struct says *said; /* darr */

/* faults: the next so many of a kind are refused, with that */
static int refuse[R_FILTER + 1], refuse_errno;
/* the answers wait until this is off, the messages do not */
static bool answers_wait;
static unsigned int n_hold[DEVS], n_addr, n_filter, n_foreign;
static bool file_was_late, open_was_not_whole;

static const struct ethaddr mac_a = { { 0, 0, 0x5e, 0, 1, 1 } };
static const struct ethaddr mac_b = { { 0, 0, 0x5e, 0, 2, 2 } };
#define SVI	 1
#define DEV	 2
#define OTHER	 3
#define NEXT_SVI 4
#define BRIDGE	 5

static char *file_now(ifindex_t parent)
{
	static char text[4096];
	char path[MAXPATHLEN];
	ssize_t len = 0;
	int fd;

	snprintfrr(path, sizeof(path), "%s/zebra-virtual-routers/%u", frr_runstatedir, parent);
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
	char name[64];

	if (r->kind == R_FILTER && !r->on)
		snprintfrr(name, sizeof(name), ":%02x ", r->handle & 0xff);
	else if (r->kind == R_FILTER)
		snprintfrr(name, sizeof(name), "%pEA", &r->mac);
	else
		snprintfrr(name, sizeof(name), "device %u ", r->ifindex);
	if (!parent)
		n_foreign++;
	else if (!strstr(file_now(parent), name))
		file_was_late = true;
	*darr_append(queue) = *r;
}

static struct interface *if_new(ifindex_t ifindex, enum zebra_iftype type)
{
	char name[IFNAMSIZ];
	struct interface *ifp;
	struct zebra_if *zif;

	snprintfrr(name, sizeof(name), "dev%u", ifindex);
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
					bool carrier)
{
	struct zebra_dplane_ctx *ctx = dplane_ctx_alloc();

	dplane_ctx_set_op(ctx, DPLANE_OP_INTF_INSTALL);
	dplane_ctx_set_ifindex(ctx, ifindex);
	dplane_ctx_set_ifp_protodown_set(ctx, ok);
	dplane_ctx_set_ifp_protodown(ctx, down);
	dplane_ctx_set_ifp_rc_bitfield(ctx, reasons);
	dplane_ctx_set_ifp_flags(ctx, IFF_UP | (carrier ? IFF_LOWER_UP : 0));
	return ctx;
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
	memcpy(ifp->hw_addr, &k->mac, ETH_ALEN);
	ifp->hw_addr_len = ETH_ALEN;
	ifp->flags = (k->up ? IFF_UP : 0) | (k->carrier ? IFF_LOWER_UP : 0);
	zvown_link_told(ifindex);
	ctx = reading(ifindex, true, k->down, k->reasons, k->carrier);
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
	(void)zvown_filter_told(&ev);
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
	    (filter_in[k->parent][m] || (!entries[1].in[m] && !entries[2].in[m])))
		open_was_not_whole = true;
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
	} else if (!k->there) {
		s.ok = false;
		s.error = ENODEV;
	} else if (r.kind == R_HOLD) {
		k->reasons = (k->reasons & ~r.mask) | (r.value & r.mask);
		k->down = r.on || k->reasons;
		k->carrier = !k->down;
	} else if (r.kind == R_ADDR) {
		struct kaddr *ka = kaddr_find(k, &r.p);

		if (r.on ? !kaddr_put(k, &r.p) : !ka) {
			s.ok = false;
			s.error = r.on ? EEXIST : EADDRNOTAVAIL;
		} else if (!r.on)
			ka->used = false;
	} else if (r.kind == R_FILTER) {
		uint8_t m = r.handle & 0xff;

		if (!r.on && !filter_in[r.ifindex][m]) {
			s.ok = false;
			s.error = ENOENT;
		} else
			filter_in[r.ifindex][m] = r.on;
	}
	whole_check(&r);
	s.there = r.on;
	s.down = k->down;
	s.carrier = k->carrier;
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
		ctx = reading(r->ifindex, s->ok, s->down, s->reasons, s->carrier);
		(void)zvown_look_answer(ctx);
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

		(void)zvown_filter_answer(&res);
	}
}

static void message(const struct says *s)
{
	const struct request *r = &s->r;

	if (r->kind == R_HOLD) {
		struct zebra_dplane_ctx *ctx;

		zvown_link_told(r->ifindex);
		ctx = reading(r->ifindex, true, s->down, s->reasons, s->carrier);
		zvown_hold_told(ctx);
		dplane_ctx_fini(&ctx);
	} else if (r->kind == R_ADDR)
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

/* The object of the row does it at once, and the pass after that has the answer */
bool __wrap_zfdb_gw_ask(ifindex_t bridge, vlanid_t vlan, const struct ethaddr *mac,
			enum zfdb_gw_event_kind word)
{
	uint8_t m = mac->octet[5];
	bool same = entries[vlan].word[m] == word;

	/* the first one to ask in a pass decides */
	if (entries[vlan].asked[m] && !same)
		return false;
	entries[vlan].asked[m] = true;
	entries[vlan].word[m] = word;
	entries[vlan].in[m] = word == ZFDB_GW_EV_ON;
	if (!same)
		zsvc_irb_devices_schedule();
	return same;
}

void __wrap_zfdb_gw_pass_ends(void)
{
	for (unsigned int i = 0; i < array_size(entries); i++)
		memset(entries[i].asked, 0, sizeof(entries[i].asked));
}

const struct zfdb_gw *__wrap_zfdb_gw_find(ifindex_t bridge, vlanid_t vlan,
					  const struct ethaddr *mac)
{
	return NULL;
}

unsigned int __wrap_zfdb_gw_count(void)
{
	return 0;
}

void __wrap_dplane_tagged_enqueue(struct zebra_dplane_ctx **ctx)
{
	dplane_ctx_fini(ctx);
}

/* ---- vrrpd ---- */

static uint32_t run_now;
static bool vrrpd_hangs;
static bool held_was_open;

/* the runs that vrrpd was told to end */
static struct run_told {
	ifindex_t parent;
	uint32_t run;
} *to_end; /* darr */

static int word_said(const struct zvown_word *w)
{
	if (w->ends && (w->type == VOWN_ACT_HELD || w->type == VOWN_ACT_SHUT))
		*darr_append(to_end) = (struct run_told){ w->parent, w->run };
	switch (w->type) {
	case VOWN_ACT_RUN:
		run_now = w->run;
		n_run++;
		break;
	case VOWN_ACT_OPEN:
		n_open++;
		break;
	case VOWN_ACT_HELD:
		n_held++;
		for (unsigned int i = 0; i < DEVS; i++)
			if (kdev[i].there && kdev[i].parent && kdev[i].up && kdev[i].carrier &&
			    kdev[i].addrs[0].used)
				held_was_open = true;
		break;
	case VOWN_ACT_SHUT:
		n_shut++;
		break;
	case VOWN_ACT_ASK:
	case VOWN_ACT_END:
		break;
	}
	return 0;
}

static ifindex_t run_parent = SVI;

static void vrrpd_answers(void)
{
	struct run_told *told = to_end;

	if (vrrpd_hangs)
		return;
	to_end = NULL;
	for (unsigned int i = 0; i < darr_len(told); i++)
		zvown_ended(told[i].parent, told[i].run);
	darr_free(told);
}

/* ---- the course of things ---- */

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

/* Until nothing is on its way. False: it never comes to rest */
static bool rest(void)
{
	unsigned int quiet = 0;

	for (unsigned int i = 0; i < 2000; i++) {
		unsigned int s = 0;

		events();
		while (s < darr_len(said) && said[s].answer && answers_wait)
			s++;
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

/* The retry of a refusal, by the clock */
static bool rest_until(bool (*so)(void), int64_t ms)
{
	int64_t end = zreq_now_ms() + ms;

	do {
		if (!rest())
			return false;
		if (so())
			return true;
		usleep(10000);
	} while (zreq_now_ms() < end);
	return false;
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

static void configure(ifindex_t parent, vlanid_t vlan, const struct ethaddr *mac, const char *a1,
		      const char *a2)
{
	struct zvown_want *wants = NULL, *w;

	if (mac) {
		w = darr_appendz(wants);
		strlcpy(w->name, "gw", sizeof(w->name));
		w->want.able = true;
		w->want.vrid = mac->octet[5];
		w->want.ipv6 = mac->octet[4] == 2;
		w->want.n = 1;
		w->want.leg[0].mac = *mac;
		*darr_append(w->addrs[0]) = addr(a1);
		if (a2)
			*darr_append(w->addrs[0]) = addr(a2);
		w->priority = 100;
	}
	if (parent)
		zvown_configure(parent, BRIDGE, vlan, wants);
	zvown_configured();
	if (mac)
		darr_free(wants[0].addrs[0]);
	darr_free(wants);
}

static void gateway(void)
{
	configure(SVI, 1, &mac_a, "10.0.0.1/24", "2001:db8::1/64");
}

static bool held(ifindex_t ifindex)
{
	return kdev[ifindex].down && !kdev[ifindex].carrier && (kdev[ifindex].reasons & BIT);
}

static bool serves(ifindex_t ifindex, const char *a)
{
	uint8_t m = kdev[ifindex].mac.octet[5];

	return kdev[ifindex].carrier && !kdev[ifindex].reasons && has(ifindex, a) &&
	       entries[1].in[m] && !filter_in[kdev[ifindex].parent][m];
}

static bool closed(ifindex_t ifindex, const char *a)
{
	uint8_t m = kdev[ifindex].mac.octet[5];

	return held(ifindex) && !has(ifindex, a) && !entries[1].in[m] &&
	       filter_in[kdev[ifindex].parent][m];
}

static bool nothing_left(ifindex_t parent, uint8_t m)
{
	return !filter_in[parent][m] && !entries[1].in[m] && !entries[2].in[m];
}

static bool no_file(ifindex_t parent)
{
	return !file_now(parent)[0];
}

/* The world anew, and with it zebra. The kernel can keep what it has */
static void zebra_again(bool kernel_too)
{
	(void)rest();
	zvown_terminate();
	darr_free(queue);
	darr_free(said);
	darr_free(to_end);
	run_now = n_run = n_open = n_held = n_shut = 0;
	n_addr = n_filter = n_foreign = 0;
	memset(n_hold, 0, sizeof(n_hold));
	memset(refuse, 0, sizeof(refuse));
	answers_wait = vrrpd_hangs = false;
	run_parent = SVI;
	for (unsigned int i = 0; i < array_size(entries); i++)
		for (unsigned int m = 0; m < 256; m++)
			entries[i].word[m] = ZFDB_GW_EV_WAIT;
	if (kernel_too) {
		char cmd[MAXPATHLEN + 64];

		for (unsigned int i = 0; i < DEVS; i++)
			if (kdev[i].there && kdev[i].parent)
				macvlan_gone(i);
		memset(filter_in, 0, sizeof(filter_in));
		memset(entries, 0, sizeof(entries));
		snprintfrr(cmd, sizeof(cmd), "%s/zebra-virtual-routers", frr_runstatedir);
		for (unsigned int i = 0; i < DEVS; i++) {
			char path[MAXPATHLEN + 80];

			snprintfrr(path, sizeof(path), "%s/%u", cmd, i);
			unlink(path);
		}
	}
	zvown_init();
	for (unsigned int i = 0; i < DEVS; i++)
		if (kdev[i].there && kdev[i].parent)
			tell_link(i);
}

static bool master(void)
{
	zvown_session();
	if (!rest() || !run_now)
		return false;
	zvown_role(run_parent, run_now, VOWN_BACKUP);
	if (!rest())
		return false;
	zvown_role(run_parent, run_now, VOWN_MASTER);
	return rest();
}

/* a gateway on a device of its own that serves */
static bool begin(void)
{
	zebra_again(true);
	macvlan_new(DEV, SVI, mac_a, true);
	zvown_start();
	gateway();
	return master();
}

/* ---- the cases ---- */

static void takes_over(void)
{
	unsigned int asked;

	zebra_again(true);
	macvlan_new(DEV, SVI, mac_a, true);
	zvown_start();
	gateway();
	result("a device is closed before anybody runs on it",
	       rest() && closed(DEV, "10.0.0.1/24") && !n_run);
	asked = n_hold[DEV] + n_addr + n_filter;
	result("what the kernel tells of a request is no news: one of each", asked == 2 && rest());
	result("a master serves: address, entry, filter, and the hold as the last",
	       master() && n_run == 1 && n_open == 1 && serves(DEV, "10.0.0.1/24") &&
		       has(DEV, "2001:db8::1/64"));
	result("and that took one request each", n_hold[DEV] == 2 && n_addr == 2 && n_filter == 2);
	zvown_role(SVI, run_now, VOWN_BACKUP);
	result("a backup is closed", rest() && closed(DEV, "10.0.0.1/24"));
	zvown_role(SVI, run_now, VOWN_MASTER);
	result("and serves again", rest() && serves(DEV, "10.0.0.1/24") && n_open == 2);
	configure(0, 0, NULL, NULL, NULL);
	result("a gateway that is removed: goodbye behind the hold, and nothing is left",
	       rest() && n_held == 1 && !has(DEV, "10.0.0.1/24") && nothing_left(SVI, 1) &&
		       !kdev[DEV].reasons && no_file(SVI) && !zvown_count());
}

static void by_hand(void)
{
	struct prefix p = addr("10.0.0.1/24"), other = addr("192.0.2.9/24");
	unsigned int asked;

	(void)begin();
	kaddr_put(&kdev[DEV], &other);
	tell_addr(DEV, &other, true);
	asked = n_addr;
	result("an address that is not zebra's is let be", rest() && n_addr == asked);
	kaddr_off(&kdev[DEV], &p);
	tell_addr(DEV, &p, false);
	result("an address that is taken off by hand comes back",
	       rest() && serves(DEV, "10.0.0.1/24") && n_addr == asked + 1);
	filter_in[SVI][1] = true;
	tell_filter(SVI, ZEBRA_TC_SVC_HANDLE_MIN | 0x101, &mac_a, true);
	result("a filter that is put in by hand goes", rest() && serves(DEV, "10.0.0.1/24"));
	zvown_role(SVI, run_now, VOWN_BACKUP);
	(void)rest();
	kdev[DEV].carrier = true;
	tell_link(DEV);
	result("a parent that flaps gives a held device its carrier: held again",
	       rest() && closed(DEV, "10.0.0.1/24"));
	result("the other address stays through all of it", has(DEV, "192.0.2.9/24"));
	result("and has its device to itself",
	       !zvown_has_addr(DEV, &other) && zvown_has_addr(DEV, &p));
}

static void no_interface(void)
{
	(void)begin();
	answers_wait = true;
	zvown_role(SVI, run_now, VOWN_BACKUP);
	(void)rest();
	/* the kernel has the requests, and the device goes before their answers are read */
	macvlan_gone(DEV);
	(void)rest();
	answers_wait = false;
	result("the answers for a device that is gone arrive all the same", rest() && n_held == 1);
	result("the filter and the entry outlive it, and go", nothing_left(SVI, 1));
	macvlan_new(DEV, SVI, mac_a, true);
	result("made again with its ifindex: closed, and a new run",
	       rest() && n_run == 2 && closed(DEV, "10.0.0.1/24"));
	/* a request is on its way when the device is made anew */
	zvown_role(SVI, run_now, VOWN_MASTER);
	events();
	macvlan_gone(DEV);
	macvlan_new(DEV, SVI, mac_a, true);
	result("a request that hits the next device with the ifindex: closed too",
	       rest() && closed(DEV, "10.0.0.1/24") && n_run == 3);
	macvlan_gone(DEV);
	configure(0, 0, NULL, NULL, NULL);
	result("a gateway removed without its device",
	       rest() && nothing_left(SVI, 1) && no_file(SVI) && !zvown_count());
}

static bool first_is_free(void)
{
	return !has(DEV, "10.0.0.1/24") && !kdev[DEV].reasons;
}

static void two_with_one_mac(void)
{
	(void)begin();
	macvlan_new(OTHER, SVI, mac_a, false);
	result("a second device with the MAC that is down is nobody's",
	       rest() && serves(DEV, "10.0.0.1/24") && !n_hold[OTHER] && !zvown_has(OTHER));
	kdev[DEV].up = kdev[DEV].carrier = false;
	tell_link(DEV);
	kdev[OTHER].up = kdev[OTHER].carrier = true;
	tell_link(OTHER);
	result("the other one is up now: a new run on it",
	       rest() && zvown_has(OTHER) && n_run == 2 && closed(OTHER, "10.0.0.1/24"));
	result("and the first one is given back",
	       !has(DEV, "10.0.0.1/24") && !kdev[DEV].reasons && !zvown_has(DEV));

	(void)begin();
	macvlan_new(OTHER, SVI, mac_a, false);
	kdev[DEV].up = kdev[DEV].carrier = false;
	tell_link(DEV);
	refuse_errno = ENOMEM;
	refuse[R_ADDR] = 1;
	kdev[OTHER].up = kdev[OTHER].carrier = true;
	tell_link(OTHER);
	result("the first one refuses to let go: the other one is closed all the same",
	       rest() && closed(OTHER, "10.0.0.1/24") && has(DEV, "10.0.0.1/24"));
	result("and it is given back a while later", rest_until(first_is_free, 3000));
}

static void crossed(void)
{
	struct prefix p = addr("10.0.0.1/24");

	(void)begin();
	answers_wait = true;
	zvown_role(SVI, run_now, VOWN_BACKUP);
	(void)rest();
	/* the look saw the hold, and it is taken off before its answer is read */
	kdev[DEV].down = false;
	kdev[DEV].reasons = 0;
	kdev[DEV].carrier = true;
	tell_link(DEV);
	answers_wait = false;
	result("a message that crosses the answer: held again",
	       rest() && closed(DEV, "10.0.0.1/24"));
	answers_wait = true;
	zvown_role(SVI, run_now, VOWN_MASTER);
	(void)rest();
	kaddr_off(&kdev[DEV], &p);
	tell_addr(DEV, &p, false);
	answers_wait = false;
	result("the same with an address", rest() && serves(DEV, "10.0.0.1/24"));
}

static void already_so(void)
{
	struct prefix p = addr("10.0.0.1/24"), q = addr("2001:db8::1/64");

	zebra_again(true);
	macvlan_new(DEV, SVI, mac_a, true);
	zvown_start();
	gateway();
	(void)rest();
	/* the kernel has them and has not told */
	kaddr_put(&kdev[DEV], &p);
	kaddr_put(&kdev[DEV], &q);
	result("an address that is there already is no refusal",
	       master() && serves(DEV, "10.0.0.1/24") && has(DEV, "2001:db8::1/64"));
	kaddr_off(&kdev[DEV], &p);
	kaddr_off(&kdev[DEV], &q);
	zvown_role(SVI, run_now, VOWN_BACKUP);
	result("nor is one that is gone already", rest() && closed(DEV, "10.0.0.1/24"));
}

static bool now_serves(void)
{
	return serves(DEV, "10.0.0.1/24");
}

static bool now_closed(void)
{
	return closed(DEV, "10.0.0.1/24");
}

static bool shown_refused(const char *what)
{
	struct json_object *json = json_object_new_object();
	bool is;

	zvown_show(NULL, json);
	is = strstr(json_object_to_json_string_ext(json, JSON_C_TO_STRING_PLAIN), what);
	json_object_free(json);
	return is;
}

static void refusals(void)
{
	zebra_again(true);
	macvlan_new(DEV, SVI, mac_a, true);
	zvown_start();
	gateway();
	(void)rest();
	refuse_errno = ENOMEM;
	refuse[R_ADDR] = 2;
	(void)master();
	result("an address that is refused: closed, and it is shown",
	       closed(DEV, "2001:db8::1/64") && !n_open &&
		       shown_refused("\"refused\":\"addresses\""));
	result("and asked for again after a while", rest_until(now_serves, 3000) && n_open == 1);
	result("then nothing is refused", !shown_refused("refused"));
	/* a filter with other keys at the handle: the add, and not the delete, is refused */
	refuse[R_FILTER] = 1;
	refuse_errno = EINVAL;
	zvown_role(SVI, run_now, VOWN_BACKUP);
	result("a filter in the way goes first", rest() && closed(DEV, "10.0.0.1/24"));
	zvown_role(SVI, run_now, VOWN_MASTER);
	(void)rest();
	refuse[R_LOOK] = 1;
	zvown_role(SVI, run_now, VOWN_BACKUP);
	(void)rest();
	result("a hold that can not be read is no hold",
	       shown_refused("\"refused\":\"hold\"") && rest_until(now_closed, 3000));
}

static void other_mac(void)
{
	(void)begin();
	kdev[DEV].mac = mac_b;
	tell_link(DEV);
	result("another MAC on the device: its run ends, and what the old MAC had goes",
	       rest() && n_held + n_shut == 1 && !has(DEV, "10.0.0.1/24") && nothing_left(SVI, 1));
	configure(SVI, 1, &mac_b, "2001:db8::1/64", NULL);
	result("the gateway of that MAC serves on it",
	       rest() && master() && serves(DEV, "2001:db8::1/64"));
}

static void start_again(void)
{
	(void)begin();
	zebra_again(false);
	result("a zebra that goes leaves the device as it is", serves(DEV, "10.0.0.1/24"));
	zvown_start();
	result("the next one closes it before it has a configuration",
	       rest() && closed(DEV, "10.0.0.1/24") && !file_was_late);
	gateway();
	result("and goes on", master() && serves(DEV, "10.0.0.1/24"));
	zebra_again(false);
	zvown_start();
	configure(0, 0, NULL, NULL, NULL);
	zvown_session();
	result("the gateway was removed meanwhile: nothing is left",
	       rest() && !has(DEV, "10.0.0.1/24") && !kdev[DEV].reasons && nothing_left(SVI, 1) &&
		       no_file(SVI) && !zvown_count());

	(void)begin();
	zebra_again(false);
	macvlan_gone(DEV);
	/* its ifindex is another device's by now */
	kdev[DEV] = (struct kdev){
		.there = true, .up = true, .carrier = true, .down = false, .ifp = kdev[DEV].ifp
	};
	((struct zebra_if *)kdev[DEV].ifp->info)->zif_type = ZEBRA_IF_OTHER;
	tell_link(DEV);
	zvown_start();
	configure(0, 0, NULL, NULL, NULL);
	zvown_session();
	result("another device has the ifindex: it is asked nothing",
	       rest() && !n_foreign && !n_hold[DEV] && nothing_left(SVI, 1) && no_file(SVI));
	((struct zebra_if *)kdev[DEV].ifp->info)->zif_type = ZEBRA_IF_MACVLAN;
	macvlan_gone(DEV);
}

static void other_reason(void)
{
	if_netlink_set_frr_protodown_r_bit(3);
	(void)begin();
	zvown_role(SVI, run_now, VOWN_BACKUP);
	(void)rest();
	result("the hold has the bit that is configured", kdev[DEV].reasons == 1u << 3);
	zebra_again(false);
	if_netlink_unset_frr_protodown_r_bit();
	kdev[DEV].down = false;
	kdev[DEV].carrier = true;
	kdev[DEV].reasons = 0;
	tell_link(DEV);
	zvown_start();
	result("before the configuration it is the bit of the zebra before",
	       rest() && kdev[DEV].reasons == 1u << 3);
	gateway();
	result("a bit that is configured no longer does not stay",
	       master() && serves(DEV, "10.0.0.1/24") && !kdev[DEV].reasons);
}

static void other_place(void)
{
	(void)begin();
	configure(SVI, 2, &mac_a, "10.0.0.1/24", "2001:db8::1/64");
	result("the bridge domain has another VLAN: the entry is there, and no longer here",
	       rest() && entries[2].in[1] && !entries[1].in[1]);
	configure(SVI, 1, &mac_a, "10.0.0.1/24", "2001:db8::1/64");
	configure(SVI, 2, &mac_a, "10.0.0.1/24", "2001:db8::1/64");
	configure(SVI, 1, &mac_a, "10.0.0.1/24", "2001:db8::1/64");
	result("there and back before the bridge has answered",
	       rest() && serves(DEV, "10.0.0.1/24") && !entries[2].in[1]);
	zebra_again(false);
	zvown_start();
	configure(SVI, 2, &mac_a, "10.0.0.1/24", "2001:db8::1/64");
	result("another VLAN since zebra was away: the entry of before goes",
	       master() && entries[2].in[1] && !entries[1].in[1]);
	configure(SVI, 1, &mac_a, "10.0.0.1/24", "2001:db8::1/64");
	(void)rest();
	/* the parent is made anew, with another ifindex */
	macvlan_gone(DEV);
	kdev[SVI].there = false;
	tell_link(SVI);
	memset(filter_in[SVI], 0, sizeof(filter_in[SVI]));
	kdev[NEXT_SVI].there = true;
	if (!kdev[NEXT_SVI].ifp)
		if_new(NEXT_SVI, ZEBRA_IF_VLAN);
	tell_link(NEXT_SVI);
	macvlan_new(DEV, NEXT_SVI, mac_a, true);
	run_parent = NEXT_SVI;
	/* the old one's run goes on for a while */
	vrrpd_hangs = true;
	configure(NEXT_SVI, 1, &mac_a, "10.0.0.1/24", "2001:db8::1/64");
	result("another parent, the same bridge, VLAN and MAC: the entry is the new one's",
	       master() && serves(DEV, "10.0.0.1/24") && zvown_count() == 2);
	vrrpd_hangs = false;
	result("and stays its own when the old one goes",
	       rest() && serves(DEV, "10.0.0.1/24") && no_file(SVI) && zvown_count() == 1);
	kdev[SVI].there = true;
	tell_link(SVI);
}

static bool ended, ended_closed;

static void zebra_ended(bool closed_all)
{
	ended = true;
	ended_closed = closed_all;
}

static bool has_ended(void)
{
	return ended;
}

static void zebra_ends_now(void)
{
	(void)begin();
	ended = false;
	zvown_ends(zebra_ended);
	result("zebra waits for the hold and the goodbye", !ended);
	result("and ends behind them", rest() && ended && ended_closed && n_held == 1 &&
					       closed(DEV, "10.0.0.1/24") &&
					       strstr(file_now(SVI), "device 2 "));
	(void)begin();
	ended = false;
	vrrpd_hangs = true;
	zvown_ends(zebra_ended);
	result("a vrrpd that hangs is not waited for without an end",
	       rest_until(has_ended, 6000) && ended_closed && closed(DEV, "10.0.0.1/24"));
	zebra_again(true);
	zvown_start();
	ended = false;
	zvown_ends(zebra_ended);
	result("without a virtual router zebra ends at once", rest() && ended && ended_closed);
}

static void vrrpd_goes(void)
{
	(void)begin();
	zvown_session_lost();
	result("vrrpd goes: closed", rest() && closed(DEV, "10.0.0.1/24"));
	zvown_role(SVI, run_now, VOWN_MASTER);
	result("a word of a run that is over opens nothing", rest() && closed(DEV, "10.0.0.1/24"));
	result("the next vrrpd has a new run", master() && serves(DEV, "10.0.0.1/24"));
}

static const struct frr_yang_module_info *const modules[] = { ZEBRA_YANG_MODULES };

int main(int argc, char **argv)
{
	char dir[] = "/tmp/test_vown_wire.XXXXXX", cmd[64];
	struct zebra_vrf *zvrf;
	struct vrf *vrf;

	setvbuf(stdout, NULL, _IOLBF, 0);
	if (!mkdtemp(dir))
		return 1;
	strlcpy(frr_runstatedir, dir, sizeof(frr_runstatedir));
	zrouter.master = event_master_create("test");
	zserv_client_list_init(&zrouter.client_list);
	zserv_stale_client_list_init(&zrouter.stale_client_list);
	cmd_init(1);
	cmd_hostname_set("test");
	vty_init(zrouter.master, false);
	lib_cmd_init();
	debug_init();
	nb_init(zrouter.master, modules, array_size(modules), false);
	zebra_if_init();
	zebra_dplane_init(no_results);
	zebra_rib_init();
	zebra_vxlan_init();
	zebra_neigh_init();
	zebra_services_init();
	vrf = vrf_get(VRF_DEFAULT, VRF_DEFAULT_NAME);
	zvrf = zebra_vrf_alloc(vrf);
	table_manager_enable(zvrf);
	vrf_enable(vrf);
	if_netlink_unset_frr_protodown_r_bit();

	hook_register(zvown_word, word_said);
	kdev[SVI].there = kdev[BRIDGE].there = true;
	if_new(SVI, ZEBRA_IF_VLAN);
	if_new(BRIDGE, ZEBRA_IF_BRIDGE);

	takes_over();
	by_hand();
	no_interface();
	two_with_one_mac();
	crossed();
	already_so();
	refusals();
	other_mac();
	start_again();
	other_reason();
	other_place();
	zebra_ends_now();
	vrrpd_goes();

	result("each device was in the file before the first request about it", !file_was_late);
	result("no device was open that was not whole", !open_was_not_whole);
	result("no goodbye went before the hold", !held_was_open);

	snprintfrr(cmd, sizeof(cmd), "rm -r %s", dir);
	if (system(cmd))
		failed = 1;
	printf("end.\n");
	/* the dataplane's provider and what it queued stay: no thread runs it */
	_exit(failed);
}
