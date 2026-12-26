// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * How many deliveries a question for a MAC of an EVPN instance looks at.
 *
 * Each route of a peer asks whether this node delivers the route's MAC for a
 * gateway set. A node can hold thousands of deliveries and receive a hundred
 * thousand routes, so a question may look at the deliveries with its key and
 * at no others.
 *
 * A look is counted, not timed: each delivery lives on a page of its own that
 * no question can read without a fault. The count holds for any way to find a
 * delivery, a walk or an index.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <signal.h>
#include <sys/mman.h>

#include <linux/if.h>
#include <linux/rtnetlink.h>

#include "zebra/zebra_services.c"

#include "lib/command.h"
#include "lib/debug.h"
#include "lib/lib_vty.h"
#include "lib/printfrr.h"
#include "lib/vty.h"

#include "zebra/zebra_backend.h"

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

#define VNIS	   4000
#define DELIVERIES (2 * VNIS) /* an IPv4 and an IPv6 gateway MAC each */
#define QUESTIONS  100000
/* the delivery of the key, and what may share a place of an index with it */
#define LOOKS_MAX (4UL * QUESTIONS)

/* the memory of the deliveries */
static uint8_t *pages;
static size_t page_size;
static unsigned int n_pages;

/* the pages a question has read, and the looks of all questions */
static unsigned int read_pages[DELIVERIES];
static _Atomic unsigned int n_read;
static unsigned long looks;

void *__real_qcalloc(struct memtype *mt, size_t size);
void *__wrap_qcalloc(struct memtype *mt, size_t size);

/* A delivery gets a page of its own, every other allocation runs as it is */
void *__wrap_qcalloc(struct memtype *mt, size_t size)
{
	if (mt != MTYPE_ZSVC_DELIVERY)
		return __real_qcalloc(mt, size);
	assert(size <= page_size && n_pages < DELIVERIES);
	return pages + page_size * n_pages++;
}

/* A question reads a delivery: count it, and let it be read from here on */
static void delivery_read(int sig, siginfo_t *info, void *context)
{
	uintptr_t at = (uintptr_t)info->si_addr, first = (uintptr_t)pages;
	unsigned int page;

	if (at < first || at >= first + page_size * n_pages) {
		signal(sig, SIG_DFL);
		return;
	}
	page = (at - first) / page_size;
	if (mprotect(pages + page_size * page, page_size, PROT_READ))
		_exit(1);
	read_pages[n_read++] = page;
}

/* The question for one MAC. False: the answer is wrong. */
static bool question(vni_t vni, const struct ethaddr *mac, enum zsvc_mac_delivery want)
{
	enum zsvc_mac_delivery got = zsvc_vni_mac_delivery(vni, mac);

	looks += n_read;
	while (n_read)
		if (mprotect(pages + page_size * read_pages[--n_read], page_size, PROT_NONE))
			_exit(1);
	if (got != want)
		printfrr("  VNI %u MAC %pEA: got %d, want %d\n", vni, mac, got, want);
	return got == want;
}

/* The gateway MACs of an instance: 00:00:5e:00:01:VRID and 00:00:5e:00:02:VRID */
static struct ethaddr gateway_mac(vni_t vni, uint8_t family)
{
	return (struct ethaddr){ { 0x00, 0x00, 0x5e, 0x00, family, vni % 255 + 1 } };
}

/* The MAC of host n behind a peer */
static struct ethaddr host_mac(unsigned int n)
{
	return (struct ethaddr){ { 0x02, 0xaa, 0x00, n >> 16, n >> 8, n } };
}

/* The delivery of mac in bd, on its way: made and bound as a pass does it */
static void deliver(struct zsvc_vpls *bd, struct ethaddr mac)
{
	struct zsvc_delivery *d = zsvc_delivery_get(bd, &mac);

	d->seen = true;
	d->pass_routes = true;
	zsvc_delivery_bind(d, bd);
}

static void deliveries_new(void)
{
	struct zsvc_vpls *bds = XCALLOC(MTYPE_TMP, VNIS * sizeof(*bds));

	for (vni_t vni = 1; vni <= VNIS; vni++) {
		struct zsvc_vpls *bd = &bds[vni - 1];

		snprintfrr(bd->name, sizeof(bd->name), "bd%u", vni);
		bd->svi_anycast = -1;
		darr_appendz(bd->domains)->vni = vni;
		deliver(bd, gateway_mac(vni, 1));
		deliver(bd, gateway_mac(vni, 2));
	}
}

/* ---- who else has a gateway's address ---- */

#define SETS 1000
/* the names that a question compares and the devices that it looks up, with some room */
#define CALLS_MAX (32UL * SETS)

static unsigned long calls;

int __real_strcmp(const char *a, const char *b);
int __wrap_strcmp(const char *a, const char *b);
int __wrap_strcmp(const char *a, const char *b)
{
	calls++;
	return __real_strcmp(a, b);
}

struct interface *__real_if_lookup_by_index_per_ns(struct zebra_ns *zns, uint32_t ifindex);
struct interface *__wrap_if_lookup_by_index_per_ns(struct zebra_ns *zns, uint32_t ifindex);
struct interface *__wrap_if_lookup_by_index_per_ns(struct zebra_ns *zns, uint32_t ifindex)
{
	calls++;
	return __real_if_lookup_by_index_per_ns(zns, ifindex);
}

static struct interface *dev_new(const char *kind, unsigned int n, enum zebra_iftype type,
				 struct interface *link)
{
	static ifindex_t next_index = 20;
	struct interface *ifp;
	struct zebra_if *zif;
	char name[IFNAMSIZ];

	snprintfrr(name, sizeof(name), "%s%u", kind, n);
	ifp = if_get_by_name(name, VRF_DEFAULT, VRF_DEFAULT_NAME);
	zif = ifp->info;
	if_set_index(ifp, next_index++);
	zebra_ns_link_ifp(zebra_ns_get(), ifp);
	zif->zif_type = type;
	zif->link = link;
	zif->link_ifindex = link ? link->ifindex : IFINDEX_INTERNAL;
	zebra_l2_upper_set(zif);
	SET_FLAG(ifp->status, ZEBRA_INTERFACE_ACTIVE);
	return ifp;
}

/* The kernel has a set's address on dev, by zebra */
static struct zsvc_kobj *address_on(const struct interface *dev)
{
	struct zsvc_kobj key = { .kind = ZSVC_KA, .ifindex = dev->ifindex };
	struct zsvc_kobj *o;

	key.addr.family = AF_INET;
	key.addr.prefixlen = IPV4_MAX_BITLEN;
	key.addr.u.prefix4.s_addr = htonl(0x0a000001);
	o = zsvc_kobj_get(&key);
	o->claimed = true;
	o->seen = ZSVC_K_IN;
	return o;
}

/*
 * Each tenant has the same gateway address on a device of its own. Whether another
 * device of the bridge domain has it is asked about the devices of that bridge
 * domain, so the names and devices of the other tenants cost nothing.
 */
static bool same_address_everywhere(void)
{
	static struct zsvc_kobj *objects[SETS];
	static struct zsvc_real before[SETS];
	static struct zsvc_delivery *of[SETS];
	static bool bound[SETS];
	struct zsvc_delivery *d;
	struct interface *last = NULL;
	unsigned int asked = 0;
	bool right = true, found, ok;

	/* the first of each bridge domain */
	d = zsvc_deliveries_first(&zsvc_deliveries);
	for (unsigned int i = 0; i < SETS; i++) {
		of[i] = d;
		d = zsvc_deliveries_next(&zsvc_deliveries,
					 zsvc_deliveries_next(&zsvc_deliveries, d));
	}
	for (unsigned int i = 0; i < SETS; i++) {
		struct zsvc_real *cur = &of[i]->cur;
		struct interface *svi = dev_new("svi", i, ZEBRA_IF_VLAN, NULL);
		struct interface *dev = dev_new("gw", i, ZEBRA_IF_MACVLAN, svi);

		before[i] = *cur;
		bound[i] = of[i]->bound;
		zsvc_real_leave(cur);
		*cur = (struct zsvc_real){ .dev = dev->ifindex, .svi = svi->ifindex, .vrrp = true };
		of[i]->bound = true;
		zsvc_real_place(of[i], cur);
		objects[i] = address_on(dev);
		last = svi;
	}

	calls = 0;
	for (; asked < SETS && right && calls <= CALLS_MAX; asked++)
		right = !zsvc_addr_elsewhere(of[asked], objects[asked]);
	ok = right && asked == SETS && calls <= CALLS_MAX;
	printf("no other device of the bridge domain has the address: %s\n",
	       right ? "OK" : "failed");
	printf("  %u questions made %lu calls, %lu are allowed for %u\n", asked, calls, CALLS_MAX,
	       SETS);
	printf("1,000 tenants with one address ask about their own devices: %s\n",
	       ok ? "OK" : "failed");

	(void)address_on(dev_new("other", SETS, ZEBRA_IF_MACVLAN, last));
	found = zsvc_addr_elsewhere(of[SETS - 1], objects[SETS - 1]);
	printf("another device of the bridge domain has the address: %s\n",
	       found ? "OK" : "failed");

	while (zsvc_kobjs_count(&zsvc_kobjs))
		zsvc_kobj_free(zsvc_kobjs_first(&zsvc_kobjs));
	for (unsigned int i = 0; i < SETS; i++) {
		zsvc_real_leave(&of[i]->cur);
		of[i]->cur = before[i];
		of[i]->bound = bound[i];
		zsvc_real_place(of[i], &of[i]->cur);
	}
	return ok && found;
}

/* zebra's modules with its callbacks, as zebra/main.c has them */
static const struct frr_yang_module_info *const modules[] = { ZEBRA_YANG_MODULES };

int main(int argc, char **argv)
{
	struct sigaction act = { .sa_sigaction = delivery_read, .sa_flags = SA_SIGINFO };
	unsigned int asked = 0;
	bool right = true, addresses;
	struct vrf *vrf;

	setvbuf(stdout, NULL, _IOLBF, 0);
	zrouter.master = event_master_create("test");
	cmd_init(1);
	cmd_hostname_set("test");
	vty_init(zrouter.master, false);
	lib_cmd_init();
	debug_init();
	nb_init(zrouter.master, modules, array_size(modules), false);
	zebra_if_init();
	vrf = vrf_get(VRF_DEFAULT, VRF_DEFAULT_NAME);
	(void)zebra_vrf_alloc(vrf);

	page_size = sysconf(_SC_PAGESIZE);
	pages = mmap(NULL, page_size * DELIVERIES, PROT_READ | PROT_WRITE,
		     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (pages == MAP_FAILED) {
		printf("no memory for the deliveries\n");
		return 1;
	}
	deliveries_new();
	printf("8,000 deliveries: %s\n",
	       n_pages == DELIVERIES && zsvc_delivery_count() == DELIVERIES ? "OK" : "failed");

	addresses = same_address_everywhere();

	sigaction(SIGSEGV, &act, NULL);
	if (mprotect(pages, page_size * DELIVERIES, PROT_NONE))
		return 1;

	/* 25 routes for each instance: two gateway MACs, and hosts */
	for (; asked < QUESTIONS && right && looks <= LOOKS_MAX; asked++) {
		unsigned int turn = asked / VNIS;
		vni_t vni = asked % VNIS + 1;
		struct ethaddr mac = turn < 2 ? gateway_mac(vni, turn + 1) : host_mac(asked);

		right = question(vni, &mac, turn < 2 ? ZSVC_MAC_PENDING : ZSVC_MAC_NOT_DELIVERED);
	}
	printf("the answers: %s\n", right ? "OK" : "failed");
	printf("  %u questions looked at %lu deliveries, %lu are allowed for %u\n", asked, looks,
	       LOOKS_MAX, QUESTIONS);
	printf("100,000 questions look at the deliveries of their key: %s\n",
	       asked == QUESTIONS && looks <= LOOKS_MAX ? "OK" : "failed");
	/* the deliveries and what the interfaces queued stay */
	_exit(!addresses || !right || asked != QUESTIONS || looks > LOOKS_MAX);
}
