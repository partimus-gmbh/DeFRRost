// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What zebra does with an L3 instance when a message about one of its
 * devices or a request of bgpd is through: what it tells bgpd, in order, and
 * where the kernel has the router MAC and the next hop of a route. Every
 * change comes the way the kernel or bgpd tells it, no handler is called by
 * name.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <sys/wait.h>
#include <linux/if.h>
#include <linux/if_bridge.h>
#include <linux/neighbour.h>
#include <linux/rtnetlink.h>

#include "lib/buffer.h"
#include "lib/command.h"
#include "lib/darr.h"
#include "lib/debug.h"
#include "lib/frrevent.h"
#include "lib/json.h"
#include "lib/lib_vty.h"
#include "lib/memory.h"
#include "lib/monotime.h"
#include "lib/netlink_parser.h"
#include "lib/northbound.h"
#include "lib/printfrr.h"
#include "lib/privs.h"
#include "lib/wheel.h"

#include "zebra/interface.h"
#include "zebra/rib.h"
#include "zebra/table_manager.h"
#include "zebra/zebra_backend.h"
#include "zebra/zebra_evpn.h"
#include "zebra/zebra_evpn_adapter.h"
#include "zebra/zebra_evpn_adapter_dev.h"
#include "zebra/zebra_evpn_domain.h"
#include "zebra/zebra_evpn_fdb_wire.h"
#include "zebra/zebra_evpn_flood_wire.h"
#include "zebra/zebra_evpn_l2.h"
#include "zebra/zebra_evpn_look.h"
#include "zebra/zebra_evpn_place.h"
#include "zebra/zebra_evpn_mh.h"
#include "zebra/zebra_l2.h"
#include "zebra/zebra_l2_bridge_if.h"
#include "zebra/zebra_mpls.h"
#include "zebra/zebra_neigh.h"
#include "zebra/zebra_ns.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_vrf.h"
#include "zebra/zebra_vxlan.h"
#include "zebra/zebra_vxlan_if.h"
#include "zebra/zebra_vxlan_private.h"
#include "zebra/zebra_evpn_vxlan.h"
#include "zebra/zserv.h"
#include "zebra/zebra_ptm.h"
#include "zebra/zebra_dplane.h"
#include "zebra/zebra_nhg.h"
#include "zebra/zebra_pbr.h"
#include "zebra/zebra_tc.h"

#include "tests/zebra/test_evpn_fdb_answer.h"
#include "tests/zebra/test_zebra_evpn_bgpd.h"
#include "tests/helpers/c/fork_alone.h"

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

static int failed;

static void check(const char *name, const char *got, const char *want)
{
	bool ok = strmatch(got, want);

	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok) {
		fprintf(stderr, "%s\n  got:  %s\n  want: %s\n", name, got, want);
		failed = 1;
	}
}

#define RED_ID	  10
#define BLUE_ID	  20
#define L3VNI	  4001
#define OTHER_L3  4002
#define BR	  100
#define SVI	  101
#define VX	  102
#define VX2	  103
#define SVI2	  104
#define VX_AGAIN  105
#define LOWER	  106
#define ABOVE	  107
#define STRANGER  108
/* from here on, and below 256: devices of others */
#define L2VNI	  101
#define OTHER_L2  102
#define HOST_PORT 80
#define BR_TWO	  81
#define SVI_TWO	  82
#define VX_L3	  83
#define BOND	  84
#define CROWD	  110
#define VLAN	  99
#define OTHER_VID 98
#define VTEP	  "192.0.2.2"

/* What zebra told bgpd since the last start_over(), joined by "; " */
static char done[1024];

static PRINTFRR(1, 2) void did(const char *fmt, ...)
{
	size_t n = strlen(done);
	va_list ap;

	if (n)
		n += snprintfrr(done + n, sizeof(done) - n, "; ");
	va_start(ap, fmt);
	vsnprintfrr(done + n, sizeof(done) - n, fmt, ap);
	va_end(ap);
}

/* How many next hops the instance had when bgpd was told of its end */
static unsigned int hops_at_end;

/* "add 101 SVI routed", with the word that bgpd is told */
static void told_l2(const struct sent *m)
{
	const char *svi = strstr(m->text, " svi ");

	assert(svi);
	did("add %u SVI %s", m->vni, svi + 5);
}

/* An end of L2VNI was told: what bgpd had given is gone until it gives it again */
static bool l2_ended;

static void told(const struct sent *m)
{
	const struct zebra_l3vni *zl3vni = zl3vni_lookup(m->vni);

	if (m->command == ZEBRA_VNI_ADD) {
		told_l2(m);
	} else if (m->command == ZEBRA_VNI_DEL) {
		did("del %u", m->vni);
		l2_ended |= m->vni == L2VNI;
	}

	if (m->command == ZEBRA_L3VNI_DEL)
		hops_at_end = zebra_neigh_db_count(zl3vni->nh_table);

	if (m->command == ZEBRA_L3VNI_ADD)
		did("add %u on %s", m->vni, zl3vni->binding->svi_if->name);
	else if (m->command == ZEBRA_L3VNI_DEL)
		did("del %u", m->vni);
	else if (m->command == ZEBRA_EVPN_REPLAY_DONE)
		did("done");
	else if (m->command == ZEBRA_LOCAL_ES_ADD)
		did("segment");
	else if (m->command == ZEBRA_LOCAL_ES_DEL)
		did("no segment");
	else if (m->command == ZEBRA_LOCAL_ES_EVI_ADD)
		did("segment in %u", m->vni);
	else if (m->command == ZEBRA_LOCAL_ES_EVI_DEL)
		did("no segment in %u", m->vni);
}

/*
 * What the kernel has of the route: the VLANs in which the bridge has its
 * router MAC behind a VXLAN device, and the devices with its next hop
 */
static bool mac_in[IF_VLAN_BITMAP_MAX];
static bool br_filters;
static ifindex_t hops[8];

static struct dplane_ctx_list_head asked;

/* The rows zebra has written: of a host's MAC in a bridge's VLAN, of its address on an SVI */
static struct row {
	ifindex_t index;
	vlanid_t vlan;
	/* the last byte of the MAC, or of the address */
	uint8_t host;
} mac_rows[16], neigh_rows[16];

static void row_set(struct row *rows, const struct row *row, bool there)
{
	size_t at = 0;

	while (at < 16 && memcmp(&rows[at], row, sizeof(*row)))
		at++;
	if (at < 16) {
		if (!there)
			memset(&rows[at], 0, sizeof(rows[at]));
		return;
	}
	if (!there)
		return;
	for (at = 0; rows[at].index; at++)
		assert(at < 15);
	rows[at] = *row;
}

/* What was asked for of flood entries since the last check */
static char floods[64];

static void flood_write(const struct zebra_dplane_ctx *ctx)
{
	size_t len = strlen(floods);

	snprintfrr(floods + len, sizeof(floods) - len, "%c%pIA",
		   dplane_ctx_get_op(ctx) == DPLANE_OP_VTEP_ADD ? '+' : '-',
		   dplane_ctx_neigh_get_ipaddr(ctx));
}

__typeof__(dplane_tagged_enqueue) __real_dplane_tagged_enqueue;
__typeof__(dplane_tagged_enqueue) __wrap_dplane_tagged_enqueue;
__typeof__(dplane_rem_neigh_delete) __wrap_dplane_rem_neigh_delete;

static void hop_off(ifindex_t index)
{
	for (size_t i = 0; i < array_size(hops); i++)
		if (hops[i] == index)
			hops[i] = 0;
}

static void hop_on(ifindex_t index)
{
	size_t at = 0;

	hop_off(index);
	while (hops[at])
		at++;
	hops[at] = index;
}

void __wrap_dplane_tagged_enqueue(struct zebra_dplane_ctx **ctx)
{
	const struct dplane_neigh_set *neigh;
	const struct dplane_fdb_br *row;
	struct row it;

	memset(&it, 0, sizeof(it));
	if (flood_asked(*ctx)) {
		flood_write(*ctx);
	} else if (!fdb_asked(*ctx)) {
		__real_dplane_tagged_enqueue(ctx);
		return;
	}
	if (dplane_ctx_get_op(*ctx) == DPLANE_OP_FDB_BR_SET) {
		row = dplane_ctx_get_fdb_br(*ctx);
		mac_in[row->key.vlan] = row->op.wish.want == ZFDB_BR_NET;
		it.index = row->key.ifindex;
		it.vlan = row->key.vlan;
		it.host = row->key.mac.octet[5];
		row_set(mac_rows, &it, fdb_br_has_row(&row->op.wish));
	} else if (dplane_ctx_get_op(*ctx) == DPLANE_OP_NEIGH_SET) {
		neigh = dplane_ctx_get_neigh_set(*ctx);
		if (neigh_has_row(&neigh->wish))
			hop_on(neigh->key.ifindex);
		else
			hop_off(neigh->key.ifindex);
		it.index = neigh->key.ifindex;
		it.host = ntohl(neigh->key.ip.ipaddr_v4.s_addr) & 0xff;
		row_set(neigh_rows, &it, neigh_has_row(&neigh->wish));
	}
	dplane_ctx_enqueue_tail(&asked, *ctx);
	*ctx = NULL;
}

enum zebra_dplane_result __wrap_dplane_rem_neigh_delete(const struct interface *ifp,
							const struct ipaddr *ip)
{
	hop_off(ifp->ifindex);
	return ZEBRA_DPLANE_REQUEST_QUEUED;
}

/*
 * zebra's clock, by which two instances share a VLAN and an SVI may be outside of
 * its tenant's VRF: it stands still and goes on by hand in a case that asks for it.
 * The timers that zebra sets for the end of these times run then, and not by
 * themselves.
 */
static bool clock_stands;
static struct timespec clock_now;
static struct {
	const char *name;
	struct event **ref;
	void (*ends)(struct event *);
	/* when it is due, by the clock */
	time_t due;
} timers[] = { { "time_run" }, { "svi_wait_over" } };

__typeof__(clock_gettime) __real_clock_gettime;
__typeof__(clock_gettime) __wrap_clock_gettime;
__typeof__(_event_add_timer_msec) __real__event_add_timer_msec;
__typeof__(_event_add_timer_msec) __wrap__event_add_timer_msec;

int __wrap_clock_gettime(clockid_t id, struct timespec *now)
{
	if (!clock_stands || id != CLOCK_MONOTONIC)
		return __real_clock_gettime(id, now);
	*now = clock_now;
	return 0;
}

void __wrap__event_add_timer_msec(const struct xref_eventsched *xref, struct event_loop *master,
				  void (*fn)(struct event *), void *arg, long t,
				  struct event **tref)
{
	for (size_t i = 0; clock_stands && i < array_size(timers); i++) {
		if (!strmatch(xref->funcname, timers[i].name))
			continue;
		timers[i].ref = tref;
		timers[i].ends = fn;
		timers[i].due = clock_now.tv_sec + t / 1000;
		t = 3600 * 1000;
		break;
	}
	__real__event_add_timer_msec(xref, master, fn, arg, t, tref);
}

/* How often zebra has decided where RED's L3VNI stands, and where any instance does */
static unsigned int looks, all_looks;
/* a round asks which VLAN an instance claims: that is in front of its look */
static bool claiming;

__typeof__(zevpn_claim_now) __real_zevpn_claim_now;
__typeof__(zevpn_claim_now) __wrap_zevpn_claim_now;

struct zevpn_vlan *__wrap_zevpn_claim_now(const struct zevpn_binding *b)
{
	struct zevpn_vlan *vlan;

	claiming = true;
	vlan = __real_zevpn_claim_now(b);
	claiming = false;
	return vlan;
}

__typeof__(zevpn_place_decide) __real_zevpn_place_decide;
__typeof__(zevpn_place_decide) __wrap_zevpn_place_decide;

struct zevpn_place __wrap_zevpn_place_decide(const struct zevpn_place_facts *facts)
{
	if (!claiming)
		all_looks++;
	if (!claiming && facts->tenant && facts->tenant->vrf_id == RED_ID)
		looks++;
	return __real_zevpn_place_decide(facts);
}

/* How often zebra went on to the next one of a sorted table, the interfaces are one */
static unsigned int steps;
/* how often the devices of an instance were written */
static unsigned int binds;

__typeof__(zevpn_bind) __real_zevpn_bind, __wrap_zevpn_bind;

void __wrap_zevpn_bind(const struct zevpn_binding *binding, const struct zevpn_devices *to,
		       bool other_device)
{
	binds++;
	__real_zevpn_bind(binding, to, other_device);
}

__typeof__(typed_rb_next) __real_typed_rb_next, __wrap_typed_rb_next;

struct typed_rb_entry *__wrap_typed_rb_next(const struct typed_rb_entry *entry)
{
	steps++;
	return __real_typed_rb_next(entry);
}

static void place_text(char *text, size_t len, vni_t vni, const struct zevpn_place *p,
		       const struct zevpn_told *told, const struct zevpn_ep_pair *pair)
{
	size_t at = strlen(text);

	snprintfrr(text + at, len - at,
		   "%u: word %d, on %d/%" PRId64 ", %d/%" PRId64
		   "%s, stay %u, VLAN %u, SVI %d/%" PRId64
		   "%s, MAC-VLAN %d, told %d %u %d %pEA %pEA, pair %d %pIA %pI4\n",
		   vni, p->word, p->vxlan.ifindex, p->vxlan.incarnation, p->bridge.ifindex,
		   p->bridge.incarnation, p->filters ? " filters" : "", p->stay, p->vlan,
		   p->svi.ifindex, p->svi.incarnation, p->svi_up ? " up" : "", p->macvlan,
		   told->there, told->content.vrf_id, told->content.l2.svi, &told->content.l3.own,
		   &told->content.l3.shared, pair->held, &pair->source, &pair->group);
}

/* Where each instance stands, and what bgpd has of it */
static void stands(char *text, size_t len)
{
	static const vni_t vnis[] = { L2VNI, OTHER_L2, L3VNI, OTHER_L3 };
	const struct zebra_l3vni *l3;
	const struct zebra_evpn *l2;

	text[0] = '\0';
	for (size_t i = 0; i < array_size(vnis); i++) {
		l2 = zebra_evpn_lookup(vnis[i]);
		l3 = zl3vni_lookup(vnis[i]);
		if (l2)
			place_text(text, len, vnis[i], zevpn_place_of(l2->binding), &l2->told,
				   &l2->pair);
		if (l3)
			place_text(text, len, vnis[i], zevpn_place_of(l3->binding), &l3->told,
				   &l3->pair);
	}
}

/*
 * Each declared VNI has its instance or a reason for having none, and no instance is
 * there that is not that of an entry.
 */
static void each_entry_stands(void)
{
	static const enum zevpn_inst_kind kinds[] = { ZEVPN_INST_L2, ZEVPN_INST_L3 };
	unsigned int l2 = 0, l3 = 0;

	for (size_t i = 0; i < array_size(kinds); i++) {
		const struct zevpn_inst_entry *const *entries = zevpn_entries_declared(kinds[i]);
		const struct zevpn_inst_entry *const *e;

		darr_foreach_p (entries, e) {
			const struct zevpn_entry_look look = zevpn_entry_look(*e);

			l2 += look.l2 != NULL;
			l3 += look.l3 != NULL;
			if (look.word == ZEVPN_PLACE_NO_INSTANCE ||
			    (look.l2 && look.word != zevpn_place_of(look.l2->binding)->word) ||
			    (look.l3 && look.word != zevpn_place_of(look.l3->binding)->word)) {
				failed = 1;
				printf("VNI %u: %s\n", (*e)->vni, zevpn_word_name(look.word));
			}
		}
	}
	if (l2 != zevpn_domain_l2_count() || l3 != hashcount(zrouter.l3vni_table)) {
		failed = 1;
		printf("%u of %u L2 instances and %u of %lu L3 instances are of an entry\n", l2,
		       zevpn_domain_l2_count(), l3, hashcount(zrouter.l3vni_table));
	}
}

/*
 * Who changes a device marks the instances that a look can find elsewhere for
 * it, and no other one. So a look at all of them finds nothing that is new.
 */
static void nothing_missed(void)
{
	const unsigned int counts[] = { looks, all_looks, steps, binds };
	char before[2048], now[2048], said[sizeof(done)];

	stands(before, sizeof(before));
	strlcpy(said, done, sizeof(said));
	zevpn_due_all(false);
	zevpn_look_due();
	stands(now, sizeof(now));
	if (!strmatch(before, now) || !strmatch(said, done)) {
		failed = 1;
		printf("an instance was not marked, it stood at\n%sand stands at\n%stold \"%s\" and \"%s\"\n",
		       before, now, said, done);
	}
	each_entry_stands();
	looks = counts[0];
	all_looks = counts[1];
	steps = counts[2];
	binds = counts[3];
}

/* zebra runs until nothing is due, the kernel takes each row it is asked for */
static void settle(void)
{
	struct zebra_dplane_ctx *ctx;

	zebra_settle();
	while ((ctx = dplane_ctx_dequeue(&asked))) {
		fdb_answer(&ctx);
		zebra_settle();
	}
	nothing_missed();
	zebra_settle();
}

static void start_over(void)
{
	settle();
	done[0] = '\0';
	looks = 0;
}

static void check_told(const char *name, const char *want)
{
	settle();
	check(name, *done ? done : "nothing", want);
}

/*
 * "99 svi": the VLANs of the router MAC, then the next hop's devices by index,
 * "-" for none. A row without a VLAN is left out while the bridge filters: it
 * stays, and no frame finds it.
 */
/* The next hops on a single device that nobody uses go, as behind their time */
static void unused_hops_end(const char *device)
{
	settle();
	zebra_vxlan_svd_nh_device_ends(if_lookup_by_name_per_ns(zebra_ns_get(), device));
}

static void check_rows(const char *name, const char *want)
{
	struct interface *ifp;
	char got[128] = "";
	size_t n = 0;

	settle();
	for (vlanid_t vlan = br_filters ? 1 : 0; vlan < IF_VLAN_BITMAP_MAX; vlan++)
		if (mac_in[vlan])
			n += snprintfrr(got + n, sizeof(got) - n, "%s%u", n ? "," : "", vlan);
	if (!n)
		n = strlcpy(got, "-", sizeof(got));
	strlcat(got, " ", sizeof(got));
	n = strlen(got);
	for (ifindex_t index = 1; index < 1000; index++)
		for (size_t i = 0; i < array_size(hops); i++) {
			if (hops[i] != index)
				continue;
			ifp = if_lookup_by_index_per_ns(zebra_ns_get(), index);
			strlcat(got, got[n] ? "," : "", sizeof(got));
			strlcat(got, ifp ? ifp->name : "gone", sizeof(got));
		}
	if (!got[n])
		strlcat(got, "-", sizeof(got));
	check(name, got, want);
}

/* A link message of the kernel */
struct says {
	const char *name;
	ifindex_t index;
	enum zebra_iftype kind;
	/* the bridge it is a port of, or its VRF */
	ifindex_t in;
	vrf_id_t vrf;
	/* of a VLAN device, and the lower link of a VXLAN device */
	ifindex_t link;
	vlanid_t vlan;
	/* of a bridge */
	bool filtering;
	/* of a VXLAN device: 0 on a single one */
	vni_t vni;
	/* the last byte of the MAC, 0: its index */
	uint8_t mac;
	/* its lower link is in another namespace */
	bool link_away;
	bool down;
	/* its local address, NULL: 192.0.2.1, "": it has none, "?": it cannot be read */
	const char *source;
	/* its port, 0: 4789 */
	uint16_t port;
};

static void vxlan_facts(const struct says *s, struct zevpn_link_facts *f)
{
	f->vxlan_mode = s->vni ? ZEVPN_VXLAN_MODE_PER_VNI : ZEVPN_VXLAN_MODE_SINGLE;
	f->vni_fact = s->vni ? ZEVPN_FACT_VALUE : ZEVPN_FACT_NONE;
	f->remote_fact = ZEVPN_FACT_NONE;
	f->udp_port_fact = ZEVPN_FACT_VALUE;
	f->udp_port = s->port ? s->port : 4789;
	if (s->source && !s->source[0]) {
		f->source_fact = ZEVPN_FACT_NONE;
	} else if (!s->source || !strmatch(s->source, "?")) {
		f->source_fact = ZEVPN_FACT_VALUE;
		assert(!str2ipaddr(s->source ? s->source : "192.0.2.1", &f->source));
	}
}

/* the last byte of the MAC each device has */
static uint8_t mac_of[256];

/* The kernel drops a device's neighbors with its old MAC, and says so of an SVI's */
static void hops_drop(const struct says *s)
{
	struct interface *ifp = if_lookup_by_index_per_ns(zebra_ns_get(), s->index);
	bool had = false;
	struct ipaddr ip;

	for (size_t i = 0; i < array_size(hops); i++)
		had |= hops[i] == s->index;
	if (!had)
		return;
	hop_off(s->index);
	assert(str2ipaddr(VTEP, &ip) == 0);
	if (s->kind != ZEBRA_IF_VXLAN)
		neigh_row_gone(ifp, &ip);
}

static void says(const struct says *s)
{
	struct zebra_dplane_ctx *ctx = dplane_ctx_alloc();
	uint8_t mac[ETH_ALEN] = { 0x02, 0, 0, 0, 0, s->mac ? s->mac : s->index };
	struct zebra_l2info_bridge bridge = { .bridge.vlan_aware = s->filtering };
	struct zebra_l2info_vlan vlan = { .vid = s->vlan };
	struct zebra_l2info_vxlan vxlan = {
		.vni_info.iftype = s->vni ? ZEBRA_VXLAN_IF_VNI : ZEBRA_VXLAN_IF_SVD,
	};
	struct zevpn_link_facts f = {
		.mac_fact = ZEVPN_FACT_VALUE,
		.vlan_id = s->vlan,
		.vni = s->vni,
		.udp_port = 4789,
	};

	memcpy(&f.mac, mac, ETH_ALEN);
	if (mac_of[s->index] != mac[5])
		hops_drop(s);
	mac_of[s->index] = mac[5];
	dplane_ctx_set_op(ctx, DPLANE_OP_INTF_INSTALL);
	dplane_ctx_set_status(ctx, ZEBRA_DPLANE_REQUEST_QUEUED);
	dplane_ctx_set_ifname(ctx, s->name);
	dplane_ctx_set_ifindex(ctx, s->index);
	dplane_ctx_set_ifp_vrf_id(ctx, s->vrf);
	dplane_ctx_set_ifp_family(ctx, AF_UNSPEC);
	dplane_ctx_set_ifp_hw_addr(ctx, ETH_ALEN, mac);
	dplane_ctx_set_ifp_flags(ctx, s->down ? 0 : IFF_UP | IFF_RUNNING | IFF_LOWER_UP);
	dplane_ctx_set_ifp_master_ifindex(ctx, s->in ? s->in : (ifindex_t)s->vrf);
	dplane_ctx_set_ifp_zif_slave_type(ctx, s->in	? ZEBRA_IF_SLAVE_BRIDGE
					       : s->vrf ? ZEBRA_IF_SLAVE_VRF
							: ZEBRA_IF_SLAVE_NONE);
	dplane_ctx_set_ifp_bridge_ifindex(ctx, s->in);
	dplane_ctx_set_ifp_zif_type(ctx, s->kind);
	if (s->kind == ZEBRA_IF_BRIDGE) {
		br_filters = s->filtering;
		f.filtering = s->filtering ? ZEVPN_FILTERING_ON : ZEVPN_FILTERING_OFF;
		dplane_ctx_set_ifp_bridge_info(ctx, &bridge);
	} else if (s->kind == ZEBRA_IF_VLAN) {
		f.vlan_id_fact = ZEVPN_FACT_VALUE;
		dplane_ctx_set_ifp_vlan_info(ctx, &vlan);
		dplane_ctx_set_ifp_typed_link_read(ctx, true);
		dplane_ctx_set_ifp_link_ifindex(ctx, s->link);
	} else if (s->kind == ZEBRA_IF_VXLAN) {
		vxlan_facts(s, &f);
		vxlan.vtep_ip = f.source;
		vxlan.ifindex_link = s->link;
		vxlan.vni_info.vni.vni = s->vni;
		dplane_ctx_set_ifp_vxlan_info(ctx, &vxlan);
		dplane_ctx_set_ifp_typed_link_read(ctx, true);
		dplane_ctx_set_ifp_link_other_ns(ctx, s->link_away);
	}
	dplane_ctx_set_ifp_link_facts(ctx, &f);
	zebra_if_dplane_result(ctx);
	dplane_ctx_fini(&ctx);
}

/* The interface is deleted, the kernel sets it down in front of that */
static void gone(const struct says *s)
{
	struct zebra_dplane_ctx *ctx = dplane_ctx_alloc();
	struct says last = *s;

	last.down = true;
	says(&last);
	dplane_ctx_set_op(ctx, DPLANE_OP_INTF_DELETE);
	dplane_ctx_set_status(ctx, ZEBRA_DPLANE_REQUEST_QUEUED);
	dplane_ctx_set_ifname(ctx, s->name);
	dplane_ctx_set_ifindex(ctx, s->index);
	dplane_ctx_set_ifp_family(ctx, AF_UNSPEC);
	zebra_if_dplane_result(ctx);
	dplane_ctx_fini(&ctx);
	hop_off(s->index);
	for (size_t i = 0; i < array_size(neigh_rows); i++)
		if (neigh_rows[i].index == s->index)
			memset(&neigh_rows[i], 0, sizeof(neigh_rows[i]));
	mac_of[s->index] = 0;
}

struct port_vlan {
	vlanid_t vlan;
	vni_t vni;
};

/*
 * The kernel has these VLANs on the port and tells them, all in one link
 * message of the bridge family. vni 0: the port's PVID.
 */
static void vlans_say(const struct says *port, const struct port_vlan *vlans, int count)
{
	struct zebra_dplane_ctx *ctx = dplane_ctx_alloc();
	struct zebra_dplane_bridge_vlan_info_array *bv;
	struct zebra_vxlan_vni_array *map;

	bv = XCALLOC(MTYPE_TMP, sizeof(*bv) + count * sizeof(bv->array[0]));
	map = XCALLOC(MTYPE_TMP, sizeof(*map) + count * sizeof(map->vnis[0]));
	for (int i = 0; i < count; i++) {
		bv->array[bv->count].vid = vlans[i].vlan;
		bv->array[bv->count++].flags = vlans[i].vni ? 0 : DPLANE_BRIDGE_VLAN_INFO_PVID;
		if (!vlans[i].vni)
			continue;
		map->vnis[map->count].vni = vlans[i].vni;
		map->vnis[map->count++].access_vlan = vlans[i].vlan;
	}
	dplane_ctx_set_op(ctx, DPLANE_OP_INTF_INSTALL);
	dplane_ctx_set_status(ctx, ZEBRA_DPLANE_REQUEST_QUEUED);
	dplane_ctx_set_ifname(ctx, port->name);
	dplane_ctx_set_ifindex(ctx, port->index);
	dplane_ctx_set_ifp_family(ctx, AF_BRIDGE);
	dplane_ctx_set_ifp_zif_type(ctx, port->kind);
	dplane_ctx_set_ifp_zif_slave_type(ctx, ZEBRA_IF_SLAVE_BRIDGE);
	dplane_ctx_set_ifp_master_ifindex(ctx, port->in);
	dplane_ctx_set_ifp_bridge_ifindex(ctx, port->in);
	dplane_ctx_set_ifp_flags(ctx, IFF_UP | IFF_RUNNING | IFF_LOWER_UP);
	dplane_ctx_set_ifp_bridge_vlan_info_array(ctx, bv);
	dplane_ctx_set_ifp_vxlan_vni_array(ctx, map);
	zebra_if_dplane_result(ctx);
	dplane_ctx_fini(&ctx);
}

/* The devices of RED's L3VNI, and what the cases change of them */
static struct says br = { "br", BR, ZEBRA_IF_BRIDGE, .vrf = RED_ID, .filtering = true };
static struct says svi = { "svi", SVI, ZEBRA_IF_VLAN, .vrf = RED_ID, .link = BR, .vlan = VLAN };
static struct says vx = { "vx", VX, ZEBRA_IF_VXLAN, .in = BR, .vni = L3VNI };
static struct says vx2 = { "vx2", VX2, ZEBRA_IF_VXLAN, .in = BR, .vni = OTHER_L3 };
/* a second SVI: of the same VLAN with another VLAN protocol, or of another one */
static struct says svi2 = { "svi2", SVI2, ZEBRA_IF_VLAN, .vrf = RED_ID, .link = BR, .vlan = VLAN };

static void one_vlan(const struct says *port, vlanid_t vlan, vni_t vni)
{
	vlans_say(port, &(struct port_vlan){ .vlan = vlan, .vni = vni }, 1);
}

static bool up(vni_t vni)
{
	const struct zebra_l3vni *zl3vni = zl3vni_lookup(vni);

	return zl3vni && zl3vni_oper_up(zl3vni);
}

/* "Up" or the reason why it is down, as zebra shows it */
static const char *reason(vni_t vni)
{
	static char said[64];
	char cmd[64], *out;
	json_object *json, *value = NULL;
	struct vty *vty = vty_new();

	vty->type = VTY_TERM;
	vty->node = VIEW_NODE;
	snprintfrr(cmd, sizeof(cmd), "show evpn vni %u json", vni);
	assert(cmd_execute(vty, cmd, NULL, 0) == CMD_SUCCESS);
	out = buffer_getstr(vty->obuf);
	json = json_tokener_parse(out);
	XFREE(MTYPE_TMP, out);
	strlcpy(said, "none", sizeof(said));
	if (json && json_object_object_get_ex(json, "downReason", &value))
		strlcpy(said, json_object_get_string(value), sizeof(said));
	else if (json && json_object_object_get_ex(json, "state", &value))
		strlcpy(said, json_object_get_string(value), sizeof(said));
	json_object_put(json);
	vty_close(vty);
	return said;
}

static void serves(vni_t vni)
{
	settle();
	if (up(vni))
		return;
	printf("VNI %u does not serve: %s\n", vni, reason(vni));
	fflush(NULL);
	/* the case is over, and not well */
	_exit(1);
}

/* bgpd's session */
static struct zserv *bgpd;

static const struct ethaddr vtep_mac = { .octet = { 0x02, 0, 0, 0, 0x02, 0x0a } };

/* bgpd's route over VTEP: a next hop and its router MAC */
static void route(void)
{
	struct evpn_nh_holder holder = { .vrf_id = RED_ID, .table_id = 1010 };
	struct ipaddr vtep;

	assert(str2ipaddr(VTEP, &vtep) == 0);
	assert(str2prefix("203.0.113.0/24", &holder.p));
	zebra_vxlan_evpn_vrf_route_add(RED_ID, &vtep_mac, &vtep, &holder, bgpd->number);
}

/* RED's L3VNI is up on a device for one VNI, or on a single one, with a route */
static void red_is_up(bool single)
{
	if (single)
		vx.vni = 0;
	says(&br);
	says(&svi);
	says(&vx);
	one_vlan(&vx, VLAN, single ? L3VNI : 0);
	serves(L3VNI);
	route();
	start_over();
}

/* ------------------------------------------------------------------ */

static void message_without_change(void)
{
	red_is_up(false);
	says(&vx);
	check_told("again: the VXLAN device's message tells nothing", "nothing");
	start_over();
	says(&svi);
	check_told("again: nor the SVI's", "nothing");
	start_over();
	says(&br);
	check_told("again: nor the bridge's", "nothing");
	check_rows("again: the rows stay", "99 svi");
}

static void new_mac_of_svi(void)
{
	red_is_up(false);
	svi.mac = 0x77;
	says(&svi);
	check_told("MAC of the SVI: told once, no end", "add 4001 on svi");
	check_rows("MAC of the SVI: the next hop is written again", "99 svi");
}

/* the bridge is the SVI, and takes a MAC from a port that joins */
static void new_mac_of_bridge(void)
{
	br.filtering = false;
	says(&br);
	says(&vx);
	serves(L3VNI);
	route();
	start_over();
	br.mac = 0x01;
	says(&br);
	check_told("MAC of the bridge: told once, no end", "add 4001 on br");
	check_rows("MAC of the bridge: the next hop is written again", "0 br");
}

static void new_mac_of_single(void)
{
	red_is_up(true);
	check_rows("MAC of a single device: a next hop on it and on the SVI before", "99 svi,vx");
	vx.mac = 0x77;
	says(&vx);
	check_told("MAC of a single device: bgpd is told nothing", "nothing");
	check_rows("MAC of a single device: its next hop is written again", "99 svi,vx");
}

static void request_of_a_tenant(void)
{
	red_is_up(false);
	bgpd_ask_ipvrf("RED", L3VNI);
	/* what the handler did, before zebra gets to any other event */
	check("request: the L3VNI goes out in front of the end of the answer", done,
	      "add 4001 on svi; done");
}

static void filtering_switched(void)
{
	red_is_up(false);
	br.filtering = false;
	says(&br);
	check_told("filtering off: told once with the bridge as SVI, no end", "add 4001 on br");
	check_rows("filtering off: the rows are on the bridge", "0 br");
	start_over();
	br.filtering = true;
	says(&br);
	check_told("filtering on: told once with the VLAN device, no end", "add 4001 on svi");
	check_rows("filtering on: the rows are at the VLAN again", "99 svi");
}

static void single_without_filtering(void)
{
	red_is_up(true);
	br.filtering = false;
	says(&br);
	check_told("filtering off below a single device: the end is told", "del 4001");
	check("filtering off below a single device: no VLAN names the VNI", reason(L3VNI),
	      "no-vlan");
}

static void device_deleted(void)
{
	red_is_up(false);
	gone(&vx);
	check_told("device deleted: the end is told", "del 4001");
	check_rows("device deleted: no row is left", "- -");
	start_over();
	/* the kernel gives an index once */
	vx.index = VX_AGAIN;
	says(&vx);
	one_vlan(&vx, VLAN, 0);
	check_told("device made again: told again", "add 4001 on svi");
	check_rows("device made again: what the route holds is at it", "99 svi");
}

/* bgpd's route is in front of the device */
static void route_without_a_device(void)
{
	says(&br);
	says(&svi);
	settle();
	route();
	start_over();
	says(&vx);
	one_vlan(&vx, VLAN, 0);
	check_told("route before the device: told once it serves", "add 4001 on svi");
	check_rows("route before the device: its rows come with it", "99 svi");
}

static void moved_to_another_vlan(bool alone)
{
	red_is_up(false);
	svi2.vlan = OTHER_VID;
	says(&svi2);
	start_over();
	if (alone)
		bgpd_close(bgpd, true);
	one_vlan(&vx, OTHER_VID, 0);
	if (alone) {
		check_rows("other VLAN without bgpd: the rows follow", "98 svi2");
		return;
	}
	check_told("other VLAN: told once, no end", "add 4001 on svi2");
	check_rows("other VLAN: the rows follow", "98 svi2");
}

static void moved(void)
{
	moved_to_another_vlan(false);
}

static void moved_without_bgpd(void)
{
	moved_to_another_vlan(true);
}

static void svi_renamed(void)
{
	red_is_up(false);
	svi.name = "svi-new";
	says(&svi);
	check_told("SVI renamed: bgpd is told nothing", "nothing");
	check_rows("SVI renamed: the next hop is on it", "99 svi-new");
}

static void device_renamed(void)
{
	red_is_up(false);
	vx.name = "vx-new";
	says(&vx);
	one_vlan(&vx, VLAN, 0);
	check_told("device renamed: the end and the start are told", "del 4001; add 4001 on svi");
	check("device renamed: it serves on the device of the new name",
	      up(L3VNI) ? zl3vni_lookup(L3VNI)->binding->vxlan_if->name : reason(L3VNI), "vx-new");
	check_rows("device renamed: the rows are there", "99 svi");
}

static void link_in_another_namespace(void)
{
	red_is_up(false);
	vx.link_away = true;
	says(&vx);
	check_told("link in another namespace: the end is told", "del 4001");
	check("link in another namespace: that is the reason", reason(L3VNI),
	      "link-other-namespace");
	start_over();
	vx.link_away = false;
	says(&vx);
	check_told("link in another namespace: it is back", "add 4001 on svi");
}

static void ptm_fails_without_link_detection(void)
{
	struct interface *ifp;

	red_is_up(false);
	ifp = if_lookup_by_index_per_ns(zebra_ns_get(), VX);
	UNSET_FLAG(ifp->status, ZEBRA_INTERFACE_LINKDETECTION);
	ifp->ptm_enable = ZEBRA_IF_PTM_ENABLE_ON;
	ifp->ptm_status = ZEBRA_PTM_STATUS_DOWN;
	if_down(ifp);
	check_told("PTM without link detection: bgpd is told no end", "nothing");
	check("PTM without link detection: and it is shown as up", reason(L3VNI), "Up");
}

static void svi_of_another_tenant(void)
{
	struct zebra_l3vni *zl3vni;

	red_is_up(false);
	zl3vni = zl3vni_lookup(L3VNI);
	svi.vrf = BLUE_ID;
	says(&svi);
	settle();
	check("SVI of another tenant: down with that reason", reason(L3VNI), "vrf-mismatch");
	check("SVI of another tenant: the operator is warned of it",
	      zl3vni->misplaced_svi == SVI ? "yes" : "no", "yes");
	svi.vrf = RED_ID;
	says(&svi);
	settle();
	check("SVI of its tenant again: up, and the next misplaced one is warned of",
	      up(L3VNI) && zl3vni->misplaced_svi == IFINDEX_INTERNAL ? "yes" : "no", "yes");
}

/* the VLAN has a second SVI, which came up behind the one the instance has */
static void second_svi(void)
{
	red_is_up(false);
	says(&svi2);
	check_told("second SVI: bgpd is told nothing when it comes", "nothing");
	start_over();
	svi2.down = true;
	says(&svi2);
	check_told("second SVI: nor when it goes down", "nothing");
	check("second SVI: the instance is up all the time", reason(L3VNI), "Up");
	svi2.down = false;
	says(&svi2);
	start_over();
	svi.down = true;
	says(&svi);
	check_told("second SVI: it takes over from the first one, no end", "add 4001 on svi2");
	check_rows("second SVI: the next hop is on it", "99 svi2");
}

static struct interface *bridge_now(void)
{
	return if_lookup_by_index_per_ns(zebra_ns_get(), BR);
}

static void ask_carriers(void)
{
	struct zebra_vni_carriers found;

	zebra_vxlan_vni_carriers(L3VNI, NULL, &found);
	assert(found.count == 1 && strmatch(found.ifp[0]->name, "vx"));
}

static void ask_svi(void)
{
	const struct interface *found = zvni_map_to_svi(VLAN, bridge_now());

	assert(found && strmatch(found->name, "svi"));
	/* a VLAN without one, which is what a VLAN of an L2 instance alone is */
	assert(!zvni_map_to_svi(VLAN + 1, bridge_now()));
}

static void ask_rows(void)
{
	zneigh_kick_vlan(bridge_now(), VLAN);
	zneigh_kick_vlan(bridge_now(), VLAN + 1);
}

static void ask_look(void)
{
	looks = 0;
	zevpn_due_vni(L3VNI);
	zevpn_look_due();
	assert(looks == 1);
}

/*
 * What zebra asks for each message about a device of an instance: it looks at
 * the devices of that instance, however many others there are.
 */
static void one_of_many(void)
{
	static const struct {
		const char *name;
		void (*ask)(void);
	} questions[] = {
		{ "one of many: who has the VNI", ask_carriers },
		{ "one of many: what is the SVI of the VLAN", ask_svi },
		{ "one of many: the rows on the SVI", ask_rows },
		{ "one of many: a look of the instance", ask_look },
	};
	unsigned int alone[array_size(questions)];
	char name[IFNAMSIZ], got[64];
	struct says other;

	red_is_up(false);
	for (size_t i = 0; i < array_size(questions); i++) {
		steps = 0;
		questions[i].ask();
		alone[i] = steps;
	}
	for (ifindex_t index = CROWD; index < 250; index += 2) {
		snprintfrr(name, sizeof(name), "svi%d", index);
		other = (struct says){ name, index, ZEBRA_IF_VLAN, .link = BR,
				       .vlan = 1000 + index };
		says(&other);
		snprintfrr(name, sizeof(name), "vx%d", index);
		other = (struct says){ name, index + 1, ZEBRA_IF_VXLAN, .in = BR,
				       .vni = 6000 + index };
		says(&other);
	}
	settle();
	for (size_t i = 0; i < array_size(questions); i++) {
		steps = 0;
		questions[i].ask();
		snprintfrr(got, sizeof(got), "%u for %u", steps, alone[i]);
		check(questions[i].name, steps <= alone[i] ? "as many steps as alone" : got,
		      "as many steps as alone");
	}
}

static void bds_declared(void);
static const char *shown(const char *cmd, const char *key);

static void check_looks(const char *name, unsigned int want)
{
	char got[32], wanted[32];

	snprintfrr(got, sizeof(got), "%u looks", all_looks);
	snprintfrr(wanted, sizeof(wanted), "%u looks", want);
	check(name, got, wanted);
	settle();
	all_looks = 0;
}

/*
 * The kernel tells of the bridge too when a port enters or leaves, or a VLAN of
 * a port changes, and of all VLANs of a port in one message. An instance has a
 * look only if something is another one that a look reads.
 */
static void messages_for_others(void)
{
	static struct says port = { "port", HOST_PORT, ZEBRA_IF_OTHER, .in = BR };
	struct port_vlan vlans[] = { { .vlan = VLAN, .vni = L3VNI },
				     { .vlan = OTHER_VID, .vni = OTHER_L3 },
				     { .vlan = OTHER_VID - 1, .vni = L2VNI },
				     { .vlan = OTHER_VID - 2, .vni = OTHER_L2 } };

	bds_declared();
	vx.vni = 0;
	svi2.vrf = BLUE_ID;
	svi2.vlan = OTHER_VID;
	says(&br);
	says(&svi);
	says(&svi2);
	says(&vx);
	vlans_say(&vx, vlans, 4);
	serves(L3VNI);
	serves(OTHER_L3);
	settle();
	assert(zebra_evpn_lookup(L2VNI) && zebra_evpn_lookup(OTHER_L2));
	all_looks = 0;

	says(&port);
	says(&br);
	one_vlan(&port, VLAN, 0);
	one_vlan(&br, VLAN, 0);
	check_looks("for others: a port enters the bridge", 0);
	port.in = 0;
	says(&port);
	says(&br);
	check_looks("for others: it leaves", 0);
	says(&vx);
	vlans_say(&vx, vlans, 4);
	check_looks("for others: the VXLAN device is told of again", 0);
	vlans[3].vlan--;
	vlans_say(&vx, vlans, 4);
	check_looks("for others: another VLAN for one VNI of its four", 1);
	says(&svi);
	check_looks("for others: an SVI is told of again", 0);
	svi.mac = 0x77;
	says(&svi);
	check_looks("for others: the SVI has another MAC", 1);
	br.down = true;
	says(&br);
	check_looks("for others: the bridge goes down, which each of the four reads", 4);
}

/* Two VNIs on one VLAN of a bridge, each with a device of its own */
static void two_on_a_vlan(bool other_first)
{
	const char *name = other_first
				   ? "two VNIs of a VLAN, the other one first: both have the SVI"
				   : "two VNIs of a VLAN: both have the SVI";
	const struct zebra_l3vni *red, *blue;
	char got[64];

	says(&br);
	says(&svi);
	says(other_first ? &vx2 : &vx);
	one_vlan(other_first ? &vx2 : &vx, VLAN, 0);
	says(other_first ? &vx : &vx2);
	one_vlan(other_first ? &vx : &vx2, VLAN, 0);
	svi.down = true;
	says(&svi);
	svi.down = false;
	says(&svi);
	settle();
	red = zl3vni_lookup(L3VNI);
	blue = zl3vni_lookup(OTHER_L3);
	snprintfrr(got, sizeof(got), "%s, %s", red->binding->svi_if ? "svi" : "none",
		   blue->binding->svi_if ? "svi" : "none");
	check(name, got, "svi, svi");
}

static void two_on_a_vlan_in_order(void)
{
	two_on_a_vlan(false);
}

static void two_on_a_vlan_other_first(void)
{
	two_on_a_vlan(true);
}

/* RED's L3VNI and BLUE's exchange their VLANs on a single device in one message */
static void two_vnis_change_places(void)
{
	const struct port_vlan straight[] = { { .vlan = OTHER_VID, .vni = OTHER_L3 },
					      { .vlan = VLAN, .vni = L3VNI } };
	const struct port_vlan crossed[] = { { .vlan = OTHER_VID, .vni = L3VNI },
					     { .vlan = VLAN, .vni = OTHER_L3 } };

	vx.vni = 0;
	svi2.vrf = BLUE_ID;
	svi2.vlan = OTHER_VID;
	says(&br);
	says(&svi);
	says(&svi2);
	says(&vx);
	vlans_say(&vx, straight, 2);
	serves(L3VNI);
	serves(OTHER_L3);
	route();
	start_over();
	vlans_say(&vx, crossed, 2);
	check_told("exchange: each VLAN has the SVI of the other tenant, both ends are told",
		   "del 4001; del 4002");
	start_over();
	svi.vrf = BLUE_ID;
	svi2.vrf = RED_ID;
	says(&svi);
	says(&svi2);
	check_told("exchange: with the SVIs exchanged too both serve",
		   "add 4002 on svi; add 4001 on svi2");
	check_rows("exchange: RED's rows are at its new VLAN", "98 vx,svi2");
}

static void bridge_renamed(void)
{
	red_is_up(false);
	br.name = "br-new";
	says(&br);
	check_told("bridge renamed: bgpd is told nothing", "nothing");
	check("bridge renamed: it serves", reason(L3VNI), "Up");
	check_rows("bridge renamed: the rows are there", "99 svi");
}

static void check_looked(const char *name, bool want)
{
	check(name, looks ? "looked" : "not looked", want ? "looked" : "not looked");
	start_over();
}

/* The VRF that the tunnels start in follows from a link that is no device of the instance */
static void link_below(void)
{
	struct says lower = { "lower", LOWER, ZEBRA_IF_OTHER };
	struct says above = { "above", ABOVE, ZEBRA_IF_BRIDGE };
	struct says stranger = { "stranger", STRANGER, ZEBRA_IF_OTHER };

	says(&lower);
	says(&above);
	vx.link = LOWER;
	red_is_up(false);
	/* the bridge that the harness asks about is RED's */
	br_filters = true;
	stranger.mac = 0x11;
	says(&stranger);
	check_looked("link below: another device is none of the instance's business", false);
	says(&above);
	check_looked("link below: nor a bridge that it is no port of", false);
	lower.vrf = BLUE_ID;
	says(&lower);
	check_looked("link below: it goes to another VRF", true);
	lower.vrf = VRF_DEFAULT;
	lower.in = ABOVE;
	says(&lower);
	check_looked("link below: it becomes a port of a bridge", true);
	above.vrf = BLUE_ID;
	says(&above);
	check_looked("link below: the bridge above it goes to another VRF", true);
	lower.in = 0;
	says(&lower);
	check_looked("link below: it leaves the bridge", true);
	above.vrf = VRF_DEFAULT;
	says(&above);
	check_looked("link below: the bridge that it left is asked no more", false);
	gone(&lower);
	check_looked("link below: it is deleted", true);
	lower.index = LOWER;
	says(&lower);
	check_looked("link below: a link of its index comes", true);
	br_filters = true;
	check("link below: it serves all the time", reason(L3VNI), "Up");
}

static void tenants_declared(bool red);

/* A device goes down without a message, and before zebra has looked the instance is gone */
static void mark_without_instance(void)
{
	red_is_up(false);
	if_down(if_lookup_by_index_per_ns(zebra_ns_get(), SVI));
	tenants_declared(false);
	check_told("instance ends behind a mark: its end is told once", "del 4001");
	check("instance ends behind a mark: it is no more",
	      zl3vni_lookup(L3VNI) ? "there" : "gone", "gone");
	start_over();
	tenants_declared(true);
	check_told("instance ends behind a mark: one with its VNI is another one",
		   "add 4001 on svi");
}

/* bgpd names a next hop for its segments while RED is not there */
static void segment_without_tenant(void)
{
	struct evpn_nh_holder holder = { .vrf_id = VRF_UNKNOWN };
	struct vrf *vrf = vrf_lookup_by_id(RED_ID);
	struct zebra_l3vni *zl3vni;
	struct ipaddr vtep;

	red_is_up(false);
	zl3vni = zl3vni_lookup(L3VNI);
	vrf_disable(vrf);
	check_told("next hop without a tenant: the end is told", "del 4001");
	check("next hop without a tenant: that is the reason", reason(L3VNI), "no-vrf");
	check("next hop without a tenant: the end is told in front of what the routes hold",
	      hops_at_end ? "there" : "gone", "there");
	assert(str2ipaddr(VTEP, &vtep) == 0);
	assert(str2prefix("203.0.113.0/24", &holder.p));
	zebra_vxlan_evpn_l3vni_nh_add(L3VNI, zl3vni->tenancy, &vtep_mac, &vtep, &holder,
				      bgpd->number);
	check("next hop without a tenant: it is not taken",
	      zebra_neigh_db_count(zl3vni->nh_table) ? "taken" : "none", "none");
}

/* ------------------------------------------------------------------ */

/* a tenant with an L3VNI, and the domain over the default VRF */
#define TENANT_JSON(name, vni)                                                                    \
	"{\"name\":\"" name                                                                       \
	"\",\"type\":\"tenant\",\"frr-services:l3vpn\":{\"domain\":[{\"name\":"                   \
	"\"dc\",\"evpn\":{\"l3vni\":" vni "}}]}}"
#define DEFAULT_JSON "{\"name\":\"default\",\"type\":\"shared\"}"
#define DOMAIN_JSON  "{\"name\":\"dc\",\"underlay-vrf\":\"default\",\"transport\":{\"vxlan\":{}}}"

static void declared(const char *json)
{
	const struct nb_node *node = nb_node_find("/frr-services:services/evpn");
	struct nb_cb_apply_finish_args args = { .deleted = true };
	struct lyd_node *tree = NULL;

	assert(!lyd_parse_data_mem(ly_native_ctx, json, LYD_JSON,
				   LYD_PARSE_ONLY | LYD_PARSE_STRICT, 0, &tree));
	assert(!lyd_new_implicit_all(&tree, ly_native_ctx, LYD_IMPLICIT_NO_STATE, NULL));
	args.tree = tree;
	node->cbs.apply_finish(&args);
	lyd_free_all(tree);
	kernel_reads_end();
}

static void tenants_declared(bool red)
{
	static const char blue_alone[] =
		"{\"frr-vrf:vrf\":[" DEFAULT_JSON
		"," TENANT_JSON("BLUE",
				"4002") "],\"frr-services:services\":{\"domain\":[" DOMAIN_JSON
					"]}}";
	static const char both[] =
		"{\"frr-vrf:vrf\":[" DEFAULT_JSON
		"," TENANT_JSON("RED",
				"4001") "," TENANT_JSON("BLUE",
							"4002") "],\"frr-services:services\":{\"domain\":[" DOMAIN_JSON
								"]}}";

	declared(red ? both : blue_alone);
}

/* ---- the L2 instances ---- */

#define BD_OF_JSON(vni, tenant)                                                                   \
	"{\"name\":\"bd" vni "\",\"vrf\":\"" tenant                                               \
	"\",\"domain\":[{\"name\":\"dc\",\"evpn\":{\"vni\":" vni "}}]}"
#define BD_JSON(vni) BD_OF_JSON(vni, "RED")

static struct says host = { "host", HOST_PORT, ZEBRA_IF_OTHER, .in = BR };
static struct says br_two = { "br2", BR_TWO, ZEBRA_IF_BRIDGE, .vrf = RED_ID, .filtering = true };
static struct says svi_two = { "svi-two",     SVI_TWO,	      ZEBRA_IF_VLAN,
			       .vrf = RED_ID, .link = BR_TWO, .vlan = VLAN };
static struct says vx_l3 = { "vx-l3", VX_L3, ZEBRA_IF_VXLAN, .in = BR, .vni = L3VNI };

static struct interface *if_now(ifindex_t index)
{
	return if_lookup_by_index_per_ns(zebra_ns_get(), index);
}

static struct ethaddr host_mac(uint8_t last)
{
	return (struct ethaddr){ .octet = { 0x02, 0, 0, 0, 0x03, last } };
}

static struct ipaddr host_ip(uint8_t last)
{
	struct ipaddr ip = { .ipa_type = IPADDR_V4 };

	ip.ipaddr_v4.s_addr = htonl(0x0a010000 | last);
	return ip;
}

/* bgpd has a host behind VTEP, its MAC and its address */
static void remote_host(vni_t vni, uint8_t last)
{
	const struct ethaddr mac = host_mac(last);
	const struct ipaddr ip = host_ip(last);
	struct ipaddr vtep;
	esi_t esi = {};

	assert(str2ipaddr(VTEP, &vtep) == 0);
	zebra_evpn_rem_macip_add(vni, &mac, 0, NULL, 0, 0, 0, &vtep, &esi, &vtep, bgpd->number);
	zebra_evpn_rem_macip_add(vni, &mac, IPV4_MAX_BYTELEN, &ip, 0, 0, 0, &vtep, &esi, &vtep,
				 bgpd->number);
}

/* The kernel tells of a host behind the port, and of its neighbor on an SVI */
static void local_mac(vlanid_t vlan, uint8_t last)
{
	const struct ethaddr mac = host_mac(last);
	const struct zfdb_br_about about = zfdb_br_about(if_now(BR), vlan, &mac);

	zebra_vxlan_local_mac_add_update(&about, if_now(HOST_PORT), false, false, false);
}

static void local_neigh(ifindex_t svi_index, uint8_t last)
{
	const struct ethaddr mac = host_mac(last);
	const struct ipaddr ip = host_ip(last);

	neigh_row_told(if_now(svi_index), &ip, ZNEIGH_HOSTS, &mac);
}

static const char *mac_kind(vni_t vni, uint8_t last)
{
	struct zebra_evpn *zevpn = zebra_evpn_lookup(vni);
	const struct ethaddr addr = host_mac(last);
	const struct zebra_mac *mac = zevpn ? zebra_evpn_mac_lookup(zevpn, &addr) : NULL;

	if (!mac)
		return "none";
	if (zevpn_mac_at_node(&mac->own))
		return "local";
	return mac->own.remote != ZEVPN_MAC_REMOTE_NONE ? "remote" : "neither";
}

static const char *neigh_kind(vni_t vni, uint8_t last)
{
	struct zebra_evpn *zevpn = zebra_evpn_lookup(vni);
	const struct ipaddr ip = host_ip(last);
	const struct zebra_neigh *n = zevpn ? zebra_evpn_neigh_lookup(zevpn, &ip) : NULL;

	if (!n)
		return "none";
	if (zebra_evpn_neigh_is_local(n))
		return "local";
	if (!zebra_evpn_neigh_is_remote(n))
		return "neither";
	return IS_ZEBRA_NEIGH_ACTIVE(n) ? "remote" : "remote, inactive";
}

/* "br 99, svi": the bridges and VLANs with the host's MAC, then the SVIs with its address */
static const char *rows_of(uint8_t last)
{
	static char text[128];
	const struct interface *ifp;

	settle();
	text[0] = '\0';
	for (size_t i = 0; i < 2 * array_size(mac_rows); i++) {
		bool neigh = i >= array_size(mac_rows);
		const struct row *row = neigh ? &neigh_rows[i - array_size(mac_rows)]
					      : &mac_rows[i];

		/* a row without a VLAN stays while the bridge filters, no frame finds it */
		if (!row->index || row->host != last || (!neigh && !row->vlan && br_filters))
			continue;
		ifp = if_now(row->index);
		if (text[0])
			strlcat(text, ", ", sizeof(text));
		strlcat(text, ifp ? ifp->name : "gone", sizeof(text));
		if (!neigh)
			snprintfrr(text + strlen(text), sizeof(text) - strlen(text), " %u",
				   row->vlan);
	}
	return text[0] ? text : "none";
}

/* "101 of 2": the L2 instance whose hosts those of the bridge's VLAN are, and how many VNIs it has */
static const char *vlan_named(const char *bridge, vlanid_t vlan)
{
	static char said[64];
	json_object *json, *vni = NULL, *count = NULL;
	struct vty *vty = vty_new();
	char cmd[64], *out;

	settle();
	vty->type = VTY_TERM;
	vty->node = VIEW_NODE;
	snprintfrr(cmd, sizeof(cmd), "show evpn access-vlan %s %u json", bridge, vlan);
	assert(cmd_execute(vty, cmd, NULL, 0) == CMD_SUCCESS);
	out = buffer_getstr(vty->obuf);
	json = json_tokener_parse(out);
	XFREE(MTYPE_TMP, out);
	json_object_object_get_ex(json, "vni", &vni);
	json_object_object_get_ex(json, "vniCount", &count);
	snprintfrr(said, sizeof(said), "%d of %d", vni ? json_object_get_int(vni) : 0,
		   count ? json_object_get_int(count) : 0);
	json_object_put(json);
	vty_close(vty);
	return said;
}

/* The reads of hosts that zebra has asked for since the last question */
static void check_reads(const char *name, unsigned int bridges, unsigned int svis)
{
	unsigned int of_bridges, all;
	char got[64], want[64];

	settle();
	of_bridges = bridge_reads_out();
	all = host_reads_end(0);
	snprintfrr(got, sizeof(got), "%u of a bridge, %u of an SVI", of_bridges, all - of_bridges);
	snprintfrr(want, sizeof(want), "%u of a bridge, %u of an SVI", bridges, svis);
	check(name, got, want);
}

static void l2_start_over(void)
{
	settle();
	host_reads_end(0);
	start_over();
}

static void bds_declared(void)
{
	static const char json[] =
		"{\"frr-vrf:vrf\":[" DEFAULT_JSON "," TENANT_JSON("RED", "4001") "," TENANT_JSON(
			"BLUE", "4002") "],\"frr-services:services\":{\"domain\":[" DOMAIN_JSON
					"],\"vpls\":[" BD_JSON("101") "," BD_JSON("102") "]}}";

	declared(json);
}

/* bgpd has the instance with its SVI, or the case is over */
static void l2_serves(vni_t vni)
{
	const struct zebra_evpn *zevpn;

	settle();
	zevpn = zebra_evpn_lookup(vni);
	if (zevpn && CHECK_FLAG(zevpn->flags, ZEVPN_READY_FOR_BGP) && zevpn->binding->svi_if)
		return;
	printf("VNI %u does not serve\n", vni);
	fflush(NULL);
	_exit(1);
}

/* It is so when the case starts, or the case is over */
static void at_start(const char *got, const char *want)
{
	if (strmatch(got, want))
		return;
	printf("at the start: %s, not %s\n", got, want);
	fflush(NULL);
	_exit(1);
}

/* the hosts: behind VTEP, and behind a port of the VLAN */
#define FAR  0x51
#define NEAR 0x61

/* The instance of L2VNI is up on a device for one VNI, or on a single one, with a host at each end */
static void l2_is_up(bool single)
{
	bds_declared();
	vx.vni = single ? 0 : L2VNI;
	says(&br);
	says(&svi);
	says(&host);
	one_vlan(&host, VLAN, 0);
	says(&vx);
	one_vlan(&vx, VLAN, single ? L2VNI : 0);
	l2_serves(L2VNI);
	host_reads_end(0);
	remote_host(L2VNI, FAR);
	local_mac(VLAN, NEAR);
	local_neigh(SVI, NEAR);
	at_start(rows_of(FAR), "br 99, svi");
	at_start(mac_kind(L2VNI, NEAR), "local");
	at_start(neigh_kind(L2VNI, NEAR), "local");
	l2_start_over();
}

static void l2_message_without_change(void)
{
	l2_is_up(false);
	says(&vx);
	check_told("L2 again: the VXLAN device's message tells nothing", "nothing");
	check_reads("L2 again: nor is the kernel read", 0, 0);
	l2_start_over();
	says(&svi);
	check_told("L2 again: the SVI's tells nothing", "nothing");
	check_reads("L2 again: nor is the kernel read for it", 0, 0);
	l2_start_over();
	says(&br);
	check_told("L2 again: nor does the bridge's", "nothing");
	check("L2 again: the rows stay", rows_of(FAR), "br 99, svi");
}

static void l2_filtering_switched(void)
{
	l2_is_up(false);
	br.filtering = false;
	says(&br);
	check_told("L2 filtering off: the bridge is the SVI, bgpd is told nothing", "nothing");
	check("L2 filtering off: the rows are on the bridge", rows_of(FAR), "br 0, br");
	check("L2 filtering off: a neighbor of the VLAN device is none of it",
	      neigh_kind(L2VNI, NEAR), "none");
	check_reads("L2 filtering off: the hosts and the bridge's neighbors are read", 1, 1);
	l2_start_over();
	br.filtering = true;
	says(&br);
	check_told("L2 filtering on: the VLAN device is it, bgpd is told nothing", "nothing");
	check("L2 filtering on: the rows are at the VLAN again", rows_of(FAR), "br 99, svi");
	check_reads("L2 filtering on: the hosts and the VLAN device's neighbors are read", 1, 1);
}

static void l2_single_without_filtering(void)
{
	l2_is_up(true);
	br.filtering = false;
	says(&br);
	check_told("L2 filtering off below a single device: the end is told", "del 101");
	check("L2 filtering off below a single device: no VLAN names the VNI", reason(L2VNI),
	      "no-vlan");
	start_over();
	br.filtering = true;
	says(&br);
	check_told("L2 filtering on below a single device: it is back", "add 101 SVI routed");
}

static void l2_moved(bool single)
{
	const char *of = single ? "L2 other VLAN of a single device" : "L2 other VLAN";
	char name[96];

	l2_is_up(single);
	svi2.vlan = OTHER_VID;
	says(&svi2);
	l2_start_over();
	one_vlan(&vx, OTHER_VID, single ? L2VNI : 0);
	snprintfrr(name, sizeof(name), "%s: bgpd is told nothing", of);
	check_told(name, "nothing");
	snprintfrr(name, sizeof(name), "%s: the host behind the VTEP stays", of);
	check(name, rows_of(FAR), "br 98, svi2");
	snprintfrr(name, sizeof(name), "%s: the old VLAN's host is gone", of);
	check(name, mac_kind(L2VNI, NEAR), "none");
	snprintfrr(name, sizeof(name), "%s: its hosts are read", of);
	check_reads(name, 1, 1);
}

static void l2_other_vlan(void)
{
	l2_moved(false);
}

static void l2_other_vlan_single(void)
{
	l2_moved(true);
}

static void l2_other_vlan_without_bgpd(void)
{
	l2_is_up(false);
	svi2.vlan = OTHER_VID;
	says(&svi2);
	l2_start_over();
	bgpd_close(bgpd, true);
	one_vlan(&vx, OTHER_VID, 0);
	check("L2 other VLAN without bgpd: the rows follow", rows_of(FAR), "br 98, svi2");
	check("L2 other VLAN without bgpd: the old VLAN's host is gone", mac_kind(L2VNI, NEAR),
	      "none");
}

/* The kernel tells the port without a bridge, then in the other one, then its VLANs there */
static void l2_other_bridge(void)
{
	l2_is_up(false);
	says(&br_two);
	says(&svi_two);
	check("L2 other bridge: the VLAN of the first one is the instance's",
	      vlan_named("br", VLAN), "101 of 1");
	l2_start_over();
	vx.in = 0;
	says(&vx);
	check_told("L2 other bridge: without one the end is told", "del 101");
	check("L2 other bridge: that is the reason", reason(L2VNI), "no-bridge");
	vx.in = BR_TWO;
	says(&vx);
	one_vlan(&vx, VLAN, 0);
	l2_serves(L2VNI);
	check("L2 other bridge: its VLAN is the instance's", vlan_named("br2", VLAN), "101 of 1");
	check("L2 other bridge: the one of before is nobody's", vlan_named("br", VLAN), "0 of 0");
	remote_host(L2VNI, FAR);
	check("L2 other bridge: the rows are there", rows_of(FAR), "br2 99, svi-two");
	local_mac(VLAN, NEAR);
	check("L2 other bridge: a host in the first one is none of it", mac_kind(L2VNI, NEAR),
	      "none");
}

/* The port's message has another bridge, as the first one behind messages that were lost */
static void l2_other_bridge_at_once(void)
{
	l2_is_up(false);
	says(&br_two);
	says(&svi_two);
	l2_start_over();
	vx.in = BR_TWO;
	says(&vx);
	one_vlan(&vx, VLAN, 0);
	l2_serves(L2VNI);
	check("L2 other bridge at once: the VLAN of before is nobody's", vlan_named("br", VLAN),
	      "0 of 0");
	check("L2 other bridge at once: the new one is the instance's", vlan_named("br2", VLAN),
	      "101 of 1");
	check("L2 other bridge at once: the old VLAN's host is gone", mac_kind(L2VNI, NEAR),
	      "none");
}

/* zebra's record of the devices is told, and no handler of the interface has run yet */
static void record_told(const struct says *s, enum dplane_op_e op)
{
	struct zebra_dplane_ctx *ctx = dplane_ctx_alloc();
	struct zevpn_link_facts f = { .filtering = ZEVPN_FILTERING_ON };

	if (s->kind == ZEBRA_IF_VXLAN)
		vxlan_facts(s, &f);
	dplane_ctx_set_op(ctx, op);
	dplane_ctx_set_status(ctx, ZEBRA_DPLANE_REQUEST_QUEUED);
	dplane_ctx_set_ifname(ctx, s->name);
	dplane_ctx_set_ifindex(ctx, s->index);
	dplane_ctx_set_ifp_family(ctx, AF_UNSPEC);
	dplane_ctx_set_ifp_zif_type(ctx, s->kind);
	dplane_ctx_set_ifp_flags(ctx, IFF_UP | IFF_RUNNING | IFF_LOWER_UP);
	dplane_ctx_set_ifp_master_ifindex(ctx, s->in);
	dplane_ctx_set_ifp_zif_slave_type(ctx, s->in ? ZEBRA_IF_SLAVE_BRIDGE : ZEBRA_IF_SLAVE_NONE);
	dplane_ctx_set_ifp_link_facts(ctx, &f);
	zevpn_dev_intake(ctx);
	dplane_ctx_fini(&ctx);
}

/*
 * Another bridge has the index and the interface of the one the instance is on, and
 * the instance had no look since: it is not on that one, although the VLAN names it.
 */
static void l2_bridge_made_anew(void)
{
	l2_is_up(false);
	check("L2 bridge made anew: the instance speaks for the VLAN",
	      zfdb_br_listener(if_now(BR), VLAN) ? "it" : "nobody", "it");
	record_told(&br, DPLANE_OP_INTF_DELETE);
	record_told(&br, DPLANE_OP_INTF_INSTALL);
	check("L2 bridge made anew: nobody does before the look",
	      zfdb_br_listener(if_now(BR), VLAN) ? "it" : "nobody", "nobody");
	check("L2 bridge made anew: also for a row",
	      zfdb_br_speakers(if_now(BR), VLAN).l2 ? "it" : "nobody", "nobody");
}

/* What "show evpn domain" gives as key of the VNI's entry, "none": nothing */
static const char *domain_said(vni_t vni, const char *key)
{
	json_object *json, *list = NULL, *value;
	struct vty *vty = vty_new();
	static char said[128];
	char *out;

	vty->type = VTY_TERM;
	zebra_evpn_domain_show(vty, true);
	out = buffer_getstr(vty->obuf);
	json = json_tokener_parse(out);
	XFREE(MTYPE_TMP, out);
	strlcpy(said, "none", sizeof(said));
	json_object_object_get_ex(json, "instances", &list);
	for (size_t i = 0; list && i < json_object_array_length(list); i++) {
		json_object *e = json_object_array_get_idx(list, i);

		if (json_object_object_get_ex(e, "vni", &value) &&
		    json_object_get_int64(value) == vni &&
		    json_object_object_get_ex(e, key, &value))
			strlcpy(said,
				json_object_is_type(value, json_type_string)
					? json_object_get_string(value)
					: json_object_to_json_string_ext(value,
									 JSON_C_TO_STRING_PLAIN),
				sizeof(said));
	}
	json_object_put(json);
	vty_close(vty);
	return said;
}

static const char *domain_reason(vni_t vni)
{
	return domain_said(vni, "reason");
}

/* A second device gets the VNI, and the instance had no look since: both shows have the word of the last one */
static void l2_one_reason(void)
{
	struct zebra_vxlan_vni *vnip;

	l2_is_up(false);
	vx2.vni = OTHER_L2;
	says(&vx2);
	settle();
	check("L2 one reason: it serves", domain_reason(L2VNI), "none");
	vnip = zebra_vxlan_if_vni_find(if_now(VX2)->info, 0);
	vnip->vni = L2VNI;
	zebra_vxlan_if_vni_written(if_now(VX2)->info, vnip);
	check("L2 one reason: a second carrier, the VNI's show", reason(L2VNI), "Up");
	check("L2 one reason: and the domain's", domain_reason(L2VNI), "none");
}

/* A bridge domain without an instance: the VNI's show and the domain say why */
static void l2_without_instance(void)
{
	bds_declared();
	settle();
	check("L2 without instance: no device has the VNI, its show", reason(L2VNI),
	      "no-vxlan-device");
	check("L2 without instance: and the domain's", domain_reason(L2VNI), "no-vxlan-device");
	says(&br);
	vx.vni = L2VNI;
	says(&vx);
	settle();
	check("L2 without instance: a device comes, the VNI's show",
	      shown("show evpn vni 101 json", "instance"), "true");
	gone(&vx);
	settle();
	check("L2 without instance: it goes", shown("show evpn vni 101 json", "instance"), "false");
	check("L2 without instance: and the domain says so", domain_reason(L2VNI),
	      "no-vxlan-device");
}

/* zebra's record of the device has another bridge than the interface: the endpoint has no pair */
static void l2_unsettled(void)
{
	struct says other = vx;

	other.in = BR_TWO;
	vx.vni = L2VNI;
	says(&br);
	says(&svi);
	says(&vx);
	one_vlan(&vx, VLAN, 0);
	record_told(&other, DPLANE_OP_INTF_INSTALL);
	bds_declared();
	settle();
	check("L2 unsettled: that is the reason", reason(L2VNI), "bridge-unsettled");
	binds = 0;
	zevpn_due(zebra_evpn_lookup(L2VNI)->binding);
	zevpn_look_due();
	check("L2 unsettled: another look writes nothing", binds ? "again" : "nothing", "nothing");
}

/* ---- the endpoints ---- */

#define ENDPOINT_JSON(name, address) "{\"name\":\"" name "\",\"source-address\":\"" address "\"}"
#define HERE_JSON		     ENDPOINT_JSON("default", "192.0.2.1")
#define ELSEWHERE_JSON		     ENDPOINT_JSON("default", "192.0.2.9")
#define NAMES_B_JSON		     ",\"endpoint\":\"b\""

#define VXLAN_OF_JSON "{\"vxlan\":{\"endpoint\":[%s]}}"
#define DOMAIN_OF_JSON                                                                            \
	"{\"name\":\"dc\",\"underlay-vrf\":\"default\",\"transport\":" VXLAN_OF_JSON "}"
#define L3_OF_JSON    "{\"domain\":[{\"name\":\"dc\"%s,\"evpn\":{\"l3vni\":4001}}]}"
#define RED_OF_JSON   "{\"name\":\"RED\",\"type\":\"tenant\",\"frr-services:l3vpn\":" L3_OF_JSON "}"
#define L2_OF_JSON    "[{\"name\":\"dc\"%s,\"evpn\":{\"vni\":101}}]"
#define BD101_OF_JSON "{\"name\":\"bd101\",\"vrf\":\"RED\",\"domain\":" L2_OF_JSON "}"
#define VRFS_OF_JSON  DEFAULT_JSON "," RED_OF_JSON "," TENANT_JSON("BLUE", "4002")
#define BDS_OF_JSON   BD101_OF_JSON "," BD_JSON("102")
#define SVC_OF_JSON   "{\"domain\":[" DOMAIN_OF_JSON "],\"vpls\":[" BDS_OF_JSON "]}"

/* The endpoints of the domain, and what RED's L3VNI and the bridge domain of L2VNI name */
static void endpoints_declared(const char *endpoints, const char *l3, const char *l2)
{
	static const char form[] = "{\"frr-vrf:vrf\":[" VRFS_OF_JSON
				   "],\"frr-services:services\":" SVC_OF_JSON "}";
	char json[2048];

	snprintfrr(json, sizeof(json), form, l3, endpoints, l2);
	declared(json);
}

/* What is told, and the reason or "Up" */
static void check_endpoint(const char *form, const char *text, vni_t vni, const char *told_want,
			   const char *reason_want)
{
	char name[128];

	snprintfrr(name, sizeof(name), "endpoint, %s: %s: told", form, text);
	check_told(name, told_want);
	snprintfrr(name, sizeof(name), "endpoint, %s: %s: the reason", form, text);
	check(name, reason(vni), reason_want);
	l2_start_over();
}

static void endpoint_of(const char *form, bool l2, bool single)
{
	const vni_t vni = l2 ? L2VNI : L3VNI;
	const char *end = l2 ? "del 101" : "del 4001";
	const char *start = l2 ? "add 101 SVI routed" : "add 4001 on svi";

	if (l2)
		l2_is_up(single);
	else
		red_is_up(single);
	endpoints_declared(HERE_JSON, "", "");
	check_endpoint(form, "the device has it", vni, "nothing", "Up");

	vx.source = "192.0.2.9";
	says(&vx);
	check_endpoint(form, "the device gets another address", vni, end, "endpoint-address");
	says(&vx);
	check_endpoint(form, "the same message again", vni, "nothing", "endpoint-address");
	vx.source = NULL;
	says(&vx);
	check_endpoint(form, "the device gets it back", vni, start, "Up");
	vx.source = "";
	says(&vx);
	check_endpoint(form, "the device has no address", vni, end, "endpoint-address");
	vx.source = "?";
	says(&vx);
	check_endpoint(form, "its address cannot be read", vni, "nothing", "endpoint-unread");
	vx.source = NULL;
	says(&vx);
	check_endpoint(form, "it is read again", vni, start, "Up");
	vx.port = 8472;
	says(&vx);
	check_endpoint(form, "the device has another port", vni, end, "endpoint-port");
	vx.port = 0;
	says(&vx);
	check_endpoint(form, "it has the port again", vni, start, "Up");

	endpoints_declared(ELSEWHERE_JSON, "", "");
	check_endpoint(form, "the endpoint gets another address", vni, end, "endpoint-address");
	endpoints_declared("", "", "");
	check_endpoint(form, "the endpoint is deleted", vni, start, "Up");
	endpoints_declared(ELSEWHERE_JSON, "", "");
	check_endpoint(form, "one comes that the device does not have", vni, end,
		       "endpoint-address");
	endpoints_declared(HERE_JSON, "", "");
	check_endpoint(form, "the endpoint gets the device's address", vni, start, "Up");
	endpoints_declared(ELSEWHERE_JSON "," ENDPOINT_JSON("b", "192.0.2.1"), NAMES_B_JSON,
			   NAMES_B_JSON);
	check_endpoint(form, "another name with the same address", vni, "nothing", "Up");
}

static void endpoint_of_l3(void)
{
	endpoint_of("L3", false, false);
}

static void endpoint_of_l3_single(void)
{
	endpoint_of("L3 single", false, true);
}

static void endpoint_of_l2(void)
{
	endpoint_of("L2", true, false);
}

static void endpoint_of_l2_single(void)
{
	endpoint_of("L2 single", true, true);
}

/* ---- the link in another namespace ---- */

/* The device that the instance has, and whether the endpoint has a pair on it */
static const char *had_by(vni_t vni)
{
	const struct zebra_evpn *zevpn = zebra_evpn_lookup(vni);
	const struct zebra_l3vni *zl3vni = zl3vni_lookup(vni);
	const struct zevpn_binding *b = zevpn ? zevpn->binding : zl3vni ? zl3vni->binding : NULL;
	const struct zevpn_ep_pair *pair = zevpn ? &zevpn->pair : zl3vni ? &zl3vni->pair : NULL;
	static char said[64];

	if (!b)
		return "no instance";
	snprintfrr(said, sizeof(said), "%s, %s pair%s", b->vxlan_if ? b->vxlan_if->name : "none",
		   pair->held ? "a" : "no", b->held.place.has ? ", the VLAN" : "");
	return said;
}

static void check_away(const char *form, const char *text, vni_t vni, const char *told_want,
		       const char *had)
{
	char name[160];

	snprintfrr(name, sizeof(name), "away, %s: %s: told", form, text);
	check_told(name, told_want);
	snprintfrr(name, sizeof(name), "away, %s: %s: the reason", form, text);
	check(name, reason(vni), "link-other-namespace");
	snprintfrr(name, sizeof(name), "away, %s: %s: the device", form, text);
	check(name, had_by(vni), had);
	start_over();
}

/*
 * The device is the instance's as one that is down, and zebra has nothing there. No
 * event makes a difference before the link is back.
 */
static void away_of(const char *form, bool l2, bool single)
{
	const vni_t vni = l2 ? L2VNI : L3VNI;
	const char *end = l2 ? "del 101" : "del 4001";
	const char *start = l2 ? "add 101 SVI routed" : "add 4001 on svi";
	const char *had = "vx, no pair";
	char name[160];

	if (l2)
		l2_is_up(single);
	else
		red_is_up(single);
	vx.link_away = true;
	says(&vx);
	check_away(form, "the link goes", vni, end, had);
	says(&vx);
	check_away(form, "the same message again", vni, "nothing", had);

	vx.source = "192.0.2.9";
	says(&vx);
	check_away(form, "another address", vni, "nothing", had);
	vx.source = NULL;
	vx.port = 8472;
	says(&vx);
	check_away(form, "another port", vni, "nothing", had);
	vx.port = 0;
	vx.down = true;
	says(&vx);
	check_away(form, "the device is down", vni, "nothing", had);
	vx.down = false;
	says(&vx);
	check_away(form, "it is up", vni, "nothing", had);

	one_vlan(&vx, VLAN + 1, single ? vni : 0);
	check_away(form, "another VLAN", vni, "nothing", had);
	one_vlan(&vx, VLAN, single ? vni : 0);
	check_away(form, "the VLAN of before", vni, "nothing", had);
	svi.down = true;
	says(&svi);
	check_away(form, "the SVI is down", vni, "nothing", had);
	svi.down = false;
	says(&svi);
	check_away(form, "the SVI is up", vni, "nothing", had);

	endpoints_declared(ELSEWHERE_JSON, "", "");
	check_away(form, "an endpoint that it does not have", vni, "nothing", had);
	endpoints_declared(HERE_JSON, "", "");
	check_away(form, "one that it has", vni, "nothing", had);
	endpoints_declared("", "", "");
	check_away(form, "none", vni, "nothing", had);

	vx2.vni = vni;
	says(&vx2);
	settle();
	snprintfrr(name, sizeof(name), "away, %s: a second device: the reason", form);
	check(name, reason(vni), "ambiguous");
	gone(&vx2);
	check_away(form, "the second one goes", vni, "nothing", had);

	vx.link_away = false;
	says(&vx);
	snprintfrr(name, sizeof(name), "away, %s: the link is back: told", form);
	check_told(name, start);
	snprintfrr(name, sizeof(name), "away, %s: the link is back: the device", form);
	check(name, had_by(vni), "vx, a pair, the VLAN");
}

static void away_of_l3(void)
{
	away_of("L3", false, false);
}

static void away_of_l3_single(void)
{
	away_of("L3 single", false, true);
}

static void away_of_l2(void)
{
	away_of("L2", true, false);
}

static void away_of_l2_single(void)
{
	away_of("L2 single", true, true);
}

static void away_rows(void)
{
	red_is_up(false);
	vx.link_away = true;
	says(&vx);
	check_rows("away rows: none is there", "- -");
	route();
	check_rows("away rows: a route writes none", "- -");
	vx.link_away = false;
	says(&vx);
	check_rows("away rows: the link is back", "99 svi");
}

static void away_rows_l2(void)
{
	l2_is_up(false);
	vx.link_away = true;
	says(&vx);
	check("away rows, L2: the remote host has none", rows_of(FAR), "none");
	check("away rows, L2: nor is the local one known", mac_kind(L2VNI, NEAR), "none");
	check_reads("away rows, L2: nothing is read of the hosts", 0, 0);
	local_mac(VLAN, NEAR);
	check("away rows, L2: a host that comes is not known", mac_kind(L2VNI, NEAR), "none");
	l2_start_over();
	vx.link_away = false;
	says(&vx);
	check_reads("away rows, L2: the hosts are read when the link is back", 1, 1);
}

/* The configuration is there first, then the device, whose link is elsewhere from the start */
static void away_before_the_link(void)
{
	bds_declared();
	says(&br);
	says(&svi);
	start_over();
	vx.vni = L2VNI;
	vx.link_away = true;
	says(&vx);
	one_vlan(&vx, VLAN, 0);
	check_away("a new device", "it comes", L2VNI, "nothing", "vx, no pair");
	check("away, a new device: the domain's reason", domain_reason(L2VNI),
	      "link-other-namespace");
	gone(&vx);
	check_told("away, a new device: it goes", "nothing");
	check("away, a new device: and the instance with it", had_by(L2VNI), "no instance");
	vx.link_away = false;
	says(&vx);
	one_vlan(&vx, VLAN, 0);
	check_told("away, a new device: one with its link here", "add 101 SVI routed");
}

/* ---- the flood entries of an earlier zebra ---- */

#define OLD_VTEP "192.0.2.7"

enum { GONE = 0, THERE = 1, PERMANENT = 2, MARKED = 4, READ = 8 };

#define ZEBRAS (THERE | PERMANENT | MARKED)

/* A flood entry of vx to OLD_VTEP, of a read or as the kernel tells it */
static void flood_entry(unsigned int how)
{
	struct zebra_dplane_ctx *ctx = dplane_ctx_alloc();
	const struct ethaddr zero = {};
	struct ipaddr vtep;

	assert(str2ipaddr(OLD_VTEP, &vtep) == 0);
	dplane_ctx_set_op(ctx, how & THERE ? DPLANE_OP_NEIGH_INSTALL : DPLANE_OP_NEIGH_DELETE);
	dplane_ctx_set_status(ctx, ZEBRA_DPLANE_REQUEST_QUEUED);
	dplane_ctx_set_ifindex(ctx, VX);
	dplane_ctx_mac_set_vni(ctx, L2VNI);
	dplane_ctx_mac_set_addr(ctx, &zero);
	dplane_ctx_mac_set_ndm_state(ctx, how & PERMANENT ? NUD_PERMANENT : 0);
	dplane_ctx_mac_set_ndm_flags(ctx, NTF_SELF | (how & MARKED ? NTF_STICKY | NTF_ROUTER : 0));
	dplane_ctx_mac_set_dst_present(ctx, true);
	dplane_ctx_mac_set_vtep_ip(ctx, &vtep);
	dplane_ctx_mac_set_of_read(ctx, how & READ);
	zebra_neigh_dplane_update(ctx);
	dplane_ctx_fini(&ctx);
}

/* bgpd names no VTEP here: what zebra does with the entry follows from the entry alone */
static void check_flood(const char *form, const char *text, unsigned int how, const char *want)
{
	const struct zebra_evpn *zevpn = zebra_evpn_lookup(L2VNI);
	struct ipaddr vtep;
	char name[160];

	settle();
	floods[0] = '\0';
	flood_entry(how);
	settle();
	snprintfrr(name, sizeof(name), "flood, %s: %s", form, text);
	check(name, floods, want);
	assert(str2ipaddr(OLD_VTEP, &vtep) == 0);
	snprintfrr(name, sizeof(name), "flood, %s: %s: no word is made of it", form, text);
	check(name, zevpn && zebra_evpn_vtep_find(zevpn, &vtep) ? "a VTEP" : "none", "none");
}

static void flood_start_over(void)
{
	zflood_configured();
	zflood_start_time_over();
	settle();
}

/* unmarked: what becomes of an entry without zebra's mark */
static void flood_of(const char *form, const char *unmarked)
{
	check_flood(form, "one with the mark, in zebra's start", ZEBRAS | READ, "");
	check_flood(form, "one without it, in zebra's start", THERE | PERMANENT | READ, "");
	flood_start_over();
	check_flood(form, "one of a read, with the mark", ZEBRAS | READ, "-" OLD_VTEP);
	check_flood(form, "one that the kernel tells of, with the mark", ZEBRAS, "-" OLD_VTEP);
	check_flood(form, "one of a read, without the mark", THERE | PERMANENT | READ, unmarked);
	check_flood(form, "one that the kernel tells of, without the mark", THERE | PERMANENT,
		    unmarked);
	check_flood(form, "one that is not permanent", THERE | MARKED | READ, "");
	check_flood(form, "one goes", GONE, "");
}

/* bgpd says the VTEP, and what zebra asks for by that */
static void check_flood_said(const char *form, const char *text, const char *want)
{
	struct ipaddr vtep;
	char name[160];

	assert(str2ipaddr(OLD_VTEP, &vtep) == 0);
	zebra_vxlan_remote_vtep_add(VRF_DEFAULT, L2VNI, &vtep, VXLAN_FLOOD_HEAD_END_REPL, 1);
	settle();
	snprintfrr(name, sizeof(name), "flood, %s: %s", form, text);
	check(name, floods, want);
	floods[0] = '\0';
}

/* zebra had the device in this run, and may use it no more. refuse: how it is refused, or not */
static void flood_refused(const char *form, void (*refuse)(bool on))
{
	char name[160];

	l2_is_up(false);
	refuse(true);
	flood_of(form, "");
	floods[0] = '\0';
	check_flood_said(form, "bgpd says the VTEP, the device gets no entry", "-" OLD_VTEP);
	refuse(false);
	settle();
	snprintfrr(name, sizeof(name), "flood, %s: zebra may use it again", form);
	check(name, floods, "+" OLD_VTEP);
	floods[0] = '\0';
	refuse(true);
	settle();
	snprintfrr(name, sizeof(name), "flood, %s: and no more", form);
	check(name, floods, "-" OLD_VTEP);
}

static void refuse_away(bool on)
{
	vx.link_away = on;
	says(&vx);
}

static void refuse_endpoint(bool on)
{
	endpoints_declared(on ? ELSEWHERE_JSON : HERE_JSON, "", "");
}

static void flood_serves(void)
{
	l2_is_up(false);
	flood_of("it serves", "-" OLD_VTEP);
}

static void flood_away(void)
{
	flood_refused("away", refuse_away);
}

static void flood_endpoint(void)
{
	flood_refused("not the endpoint's", refuse_endpoint);
}

/* The VNI is in no configuration: the mark alone says whose the entry is */
static void flood_no_domain(void)
{
	bds_declared();
	vx.vni = 4444;
	says(&br);
	says(&vx);
	flood_of("no domain", "");
}

static void flood_evpn_off(void)
{
	declared("{\"frr-vrf:vrf\":[" DEFAULT_JSON "]}");
	vx.vni = L2VNI;
	says(&br);
	says(&vx);
	check("flood: without a bridge domain", is_evpn_enabled() ? "EVPN is on" : "off", "off");
	flood_of("EVPN is off", "");
}

/* The rows of the hosts and of the next hops go with the endpoint, those of a route come back */
static void endpoint_rows(void)
{
	red_is_up(false);
	endpoints_declared(ELSEWHERE_JSON, "", "");
	check_rows("endpoint rows: a device that is not the endpoint's has none", "- -");
	endpoints_declared(HERE_JSON, "", "");
	check_rows("endpoint rows: it is the endpoint's again", "99 svi");
}

static void endpoint_rows_l2(void)
{
	l2_is_up(false);
	endpoints_declared(ELSEWHERE_JSON, "", "");
	check("endpoint rows, L2: the remote host has none", rows_of(FAR), "none");
	check("endpoint rows, L2: nor is the local one known", mac_kind(L2VNI, NEAR), "none");
	l2_start_over();
	endpoints_declared(HERE_JSON, "", "");
	check_reads("endpoint rows, L2: the hosts are read when it serves again", 1, 1);
}

/* One message has the endpoint's address and another bridge */
static void endpoint_and_bridge(void)
{
	l2_is_up(false);
	says(&br_two);
	says(&svi_two);
	endpoints_declared(ELSEWHERE_JSON, "", "");
	l2_start_over();
	vx.source = "192.0.2.9";
	vx.in = BR_TWO;
	says(&vx);
	one_vlan(&vx, VLAN, 0);
	check_told("endpoint and bridge: one start, in the new bridge", "add 101 SVI routed");
	check("endpoint and bridge: the VLAN of before is nobody's", vlan_named("br", VLAN),
	      "0 of 0");
}

/* The record has the endpoint's address and a bridge that the interface does not have yet */
static void endpoint_before_the_bridge(void)
{
	struct says other;

	l2_is_up(false);
	other = vx;
	other.in = BR_TWO;
	other.source = "192.0.2.9";
	record_told(&other, DPLANE_OP_INTF_INSTALL);
	endpoints_declared(ELSEWHERE_JSON, "", "");
	check_told("endpoint before the bridge: the old address is told no more", "del 101");
	check("endpoint before the bridge: that is the reason", reason(L2VNI), "bridge-unsettled");
}

/* A second device with the VNI has the endpoint's address, then it is alone */
static void endpoint_second_device(void)
{
	l2_is_up(false);
	vx.source = "192.0.2.9";
	endpoints_declared(HERE_JSON, "", "");
	says(&vx);
	l2_start_over();
	vx2.vni = L2VNI;
	says(&vx2);
	one_vlan(&vx2, VLAN, 0);
	check_told("endpoint, two devices: none is chosen", "nothing");
	l2_start_over();
	gone(&vx);
	check_told("endpoint, two devices: the one that is left has it", "add 101 SVI routed");
}

/* The endpoint is there first, a device that does not have it comes and goes */
static void endpoint_before_the_device(void)
{
	endpoints_declared(HERE_JSON, "", "");
	says(&br);
	says(&svi);
	l2_start_over();
	vx.vni = L2VNI;
	vx.source = "192.0.2.9";
	says(&vx);
	one_vlan(&vx, VLAN, 0);
	check_endpoint("the device last", "it has another address", L2VNI, "nothing",
		       "endpoint-address");
	gone(&vx);
	check_told("endpoint, the device last: it goes", "nothing");
	vx.source = NULL;
	says(&vx);
	one_vlan(&vx, VLAN, 0);
	l2_serves(L2VNI);
	check("endpoint, the device last: it comes with the address", reason(L2VNI), "Up");
}

/* A bridge domain and its tenant on one device, each with an endpoint of its own */
static void endpoint_of_each(void)
{
	const struct port_vlan vlans[] = { { VLAN, L2VNI }, { OTHER_VID, L3VNI } };

	bds_declared();
	vx.vni = 0;
	svi2.vlan = OTHER_VID;
	says(&br);
	says(&svi);
	says(&svi2);
	says(&vx);
	vlans_say(&vx, vlans, array_size(vlans));
	serves(L3VNI);
	l2_serves(L2VNI);
	l2_start_over();
	endpoints_declared(HERE_JSON "," ENDPOINT_JSON("b", "192.0.2.9"), NAMES_B_JSON, "");
	check("endpoint of each: the tenant does not serve", reason(L3VNI), "endpoint-address");
	check("endpoint of each: the bridge domain does", reason(L2VNI), "Up");
	endpoints_declared(HERE_JSON "," ENDPOINT_JSON("b", "192.0.2.9"), "", NAMES_B_JSON);
	check("endpoint of each: now the tenant does", reason(L3VNI), "Up");
	check("endpoint of each: the domain shows that of the tenant",
	      domain_said(L3VNI, "endpoint"),
	      "{\"name\":\"default\",\"sourceAddress\":\"192.0.2.1\",\"udpPort\":4789}");
	check("endpoint of each: and that of the bridge domain", domain_said(L2VNI, "endpoint"),
	      "{\"name\":\"b\",\"sourceAddress\":\"192.0.2.9\",\"udpPort\":4789}");
	check("endpoint of each: with the reason of it", domain_reason(L2VNI), "endpoint-address");
	check("endpoint of each: and not the bridge domain", reason(L2VNI), "endpoint-address");
	endpoints_declared("", "", "");
	check("endpoint of each: without one nothing is shown", domain_said(L2VNI, "endpoint"),
	      "none");
}

/* A commit writes the endpoint default alone: who names none follows, who names b does not */
static void endpoint_default(bool l2_follows)
{
	const struct port_vlan vlans[] = { { VLAN, L2VNI }, { OTHER_VID, L3VNI } };
	const char *l3 = l2_follows ? NAMES_B_JSON : "", *l2 = l2_follows ? "" : NAMES_B_JSON;
	const char *form = l2_follows ? "default, L2 follows" : "default, L3 follows";
	const vni_t follows = l2_follows ? L2VNI : L3VNI, own = l2_follows ? L3VNI : L2VNI;
	const char *end = l2_follows ? "del 101" : "del 4001";
	const char *start = l2_follows ? "add 101 SVI routed" : "add 4001 on svi2";
	static const struct {
		const char *text;
		const char *endpoints;
		bool serves;
	} changes[] = {
		{ "there is none", "", true },
		{ "it comes with another address", "," ELSEWHERE_JSON, false },
		{ "it gets the device's", "," HERE_JSON, true },
		{ "it gets another one again", "," ELSEWHERE_JSON, false },
		{ "it is deleted", "", true },
	};
	bool served = true;

	bds_declared();
	vx.vni = 0;
	svi2.vlan = OTHER_VID;
	says(&br);
	says(&svi);
	says(&svi2);
	says(&vx);
	vlans_say(&vx, vlans, array_size(vlans));
	serves(L3VNI);
	l2_serves(L2VNI);
	l2_start_over();
	for (size_t i = 0; i < array_size(changes); i++) {
		char endpoints[256], name[128];

		snprintfrr(endpoints, sizeof(endpoints), "%s%s", ENDPOINT_JSON("b", "192.0.2.1"),
			   changes[i].endpoints);
		endpoints_declared(endpoints, l3, l2);
		snprintfrr(name, sizeof(name), "endpoint, %s: %s: the other one", form,
			   changes[i].text);
		check(name, reason(own), "Up");
		check_endpoint(form, changes[i].text, follows,
			       changes[i].serves == served ? "nothing"
			       : changes[i].serves	   ? start
							   : end,
			       changes[i].serves ? "Up" : "endpoint-address");
		served = changes[i].serves;
	}
}

static void endpoint_default_l3(void)
{
	endpoint_default(false);
}

static void endpoint_default_l2(void)
{
	endpoint_default(true);
}

/* The VRF of the tenant comes last, the instance and the SVI are there */
static void l2_tenant_comes_last(void)
{
	struct vrf *vrf = vrf_lookup_by_id(RED_ID);
	const struct zebra_l3vni *zl3vni;

	l2_is_up(false);
	vrf_disable(vrf);
	zebra_evpn_vrf_changed(vrf);
	settle();
	vrf_enable(vrf);
	zebra_evpn_vrf_changed(vrf);
	settle();
	zl3vni = zl3vni_lookup(L3VNI);
	check("L2 tenant comes last: its L3VNI has the instance",
	      zl3vni && listnode_lookup(zl3vni->l2vnis, zebra_evpn_lookup(L2VNI)) ? "there"
										  : "missing",
	      "there");
}

/* The single device's map with both VNIs, VLAN 0 leaves one out */
static void l2_map(vlanid_t of_l2, vlanid_t of_other)
{
	struct port_vlan vlans[2];
	int count = 0;

	if (of_l2)
		vlans[count++] = (struct port_vlan){ .vlan = of_l2, .vni = L2VNI };
	if (of_other)
		vlans[count++] = (struct port_vlan){ .vlan = of_other, .vni = OTHER_L2 };
	vlans_say(&vx, vlans, count);
	settle();
}

/* What bgpd was told of the VNI last, and whether an end was told in front of it */
static const char *last_word(vni_t vni)
{
	static char text[128];
	char all[sizeof(done)], add[24], del[24], *part, *rest = all;
	bool ended = false;

	snprintfrr(add, sizeof(add), "add %u ", vni);
	snprintfrr(del, sizeof(del), "del %u", vni);
	strlcpy(all, done, sizeof(all));
	strlcpy(text, "nothing", sizeof(text));
	while ((part = strsep(&rest, ";"))) {
		part += strspn(part, " ");
		if (strmatch(part, del))
			ended = true;
		else if (strncmp(part, add, strlen(add)))
			continue;
		strlcpy(text, part, sizeof(text));
	}
	if (ended && !strmatch(text, del))
		strlcat(text, ", an end before", sizeof(text));
	return text;
}

struct two_vnis {
	const char *what;
	/* the VLANs they go to, 0: the VNI leaves the map */
	vlanid_t to, other_to;
	/* the last word to bgpd and the rows of the host behind the VTEP, of each */
	const char *told, *rows;
	const char *other_told, *other_rows;
};

/* Both VNIs of a single device change their VLANs in one map */
static void l2_two_vnis(const struct two_vnis *t)
{
	char name[128];

	bds_declared();
	vx.vni = 0;
	svi2.vlan = OTHER_VID;
	says(&br);
	says(&svi);
	says(&svi2);
	says(&vx);
	l2_map(VLAN, OTHER_VID);
	l2_serves(L2VNI);
	l2_serves(OTHER_L2);
	remote_host(L2VNI, FAR);
	remote_host(OTHER_L2, FAR + 1);
	l2_start_over();
	l2_map(t->to, t->other_to);
	snprintfrr(name, sizeof(name), "L2 %s: what bgpd is told of the one", t->what);
	check(name, last_word(L2VNI), t->told);
	snprintfrr(name, sizeof(name), "L2 %s: and of the other one", t->what);
	check(name, last_word(OTHER_L2), t->other_told);
	snprintfrr(name, sizeof(name), "L2 %s: the rows of the one", t->what);
	check(name, rows_of(FAR), t->rows);
	snprintfrr(name, sizeof(name), "L2 %s: the rows of the other one", t->what);
	check(name, rows_of(FAR + 1), t->other_rows);
}

static void l2_exchange(void)
{
	l2_two_vnis(&(struct two_vnis){ .what = "exchange",
					.to = OTHER_VID,
					.other_to = VLAN,
					.told = "nothing",
					.other_told = "nothing",
					.rows = "br 98, svi2",
					.other_rows = "br 99, svi" });
	check("L2 exchange: the VLAN is the other one's", vlan_named("br", VLAN), "102 of 1");
}

static void l2_takes_the_vlan_left(void)
{
	l2_two_vnis(&(struct two_vnis){ .what = "takes the VLAN another one leaves",
					.to = OTHER_VID,
					.other_to = 97,
					.told = "nothing",
					.other_told = "add 102 SVI none",
					.rows = "br 98, svi2",
					.other_rows = "br 97" });
}

static void l2_takes_the_vlan_of_an_end(void)
{
	l2_two_vnis(&(struct two_vnis){ .what = "takes the VLAN of a VNI that goes",
					.to = OTHER_VID,
					.told = "nothing",
					.other_told = "del 102",
					.rows = "br 98, svi2",
					.other_rows = "none" });
}

/* zebra lets the instance go, the device stays: a zebra that starts now has it at its VLAN */
static void l2_undeclared(void)
{
	l2_is_up(false);
	at_start(vlan_named("br", VLAN), "101 of 1");
	tenants_declared(true);
	check("L2 undeclared: its device claims no VLAN", vlan_named("br", VLAN), "0 of 0");
	bds_declared();
	l2_serves(L2VNI);
	vx.down = true;
	says(&vx);
	settle();
	tenants_declared(true);
	check("L2 undeclared while the device is down: nor then", vlan_named("br", VLAN), "0 of 0");
}

static void l2_svi_down(void)
{
	l2_is_up(false);
	svi.down = true;
	says(&svi);
	check_told("L2 SVI down: told once, no end", "add 101 SVI none");
	check("L2 SVI down: the neighbor on it is none of the instance", neigh_kind(L2VNI, NEAR),
	      "none");
	check("L2 SVI down: the one behind the VTEP is not active", neigh_kind(L2VNI, FAR),
	      "remote, inactive");
	remote_host(L2VNI, FAR + 1);
	settle();
	check("L2 SVI down: nor is one that bgpd gives then", neigh_kind(L2VNI, FAR + 1),
	      "remote, inactive");
	local_neigh(SVI, NEAR + 1);
	settle();
	check("L2 SVI down: nor is one the kernel tells of then", neigh_kind(L2VNI, NEAR + 1),
	      "none");
	l2_start_over();
	svi.down = false;
	says(&svi);
	check_told("L2 SVI up again: told once", "add 101 SVI routed");
	check_reads("L2 SVI up again: its neighbors are read, and no more", 0, 1);
	check("L2 SVI up again: the one behind the VTEP is active", neigh_kind(L2VNI, FAR),
	      "remote");
	check("L2 SVI up again: with its rows", rows_of(FAR), "br 99, svi");
}

/*
 * Another device has the name of the SVI before anything is said of the SVI: it
 * is an interface without a name until then, and the instance has none.
 */
static void l2_svi_loses_its_name(void)
{
	const struct says other = { .name = svi.name, .index = 40, .kind = ZEBRA_IF_OTHER };

	l2_is_up(false);
	says(&other);
	check_told("L2 name of the SVI taken: told once, no end", "add 101 SVI none");
	check("L2 name of the SVI taken: the address on it goes at once", neigh_kind(L2VNI, NEAR),
	      "none");
	check("L2 name of the SVI taken: its host stays", mac_kind(L2VNI, NEAR), "local");
	check("L2 name of the SVI taken: the one behind the VTEP has its MAC", rows_of(FAR),
	      "br 99");
	l2_start_over();
	svi.name = "svi-old";
	says(&svi);
	check_told("L2 SVI under its new name: told once", "add 101 SVI routed");
	check_reads("L2 SVI under its new name: its neighbors are read, and no more", 0, 1);
	local_neigh(SVI, NEAR);
	settle();
	check("L2 SVI under its new name: the address is back", neigh_kind(L2VNI, NEAR), "local");
	check("L2 SVI under its new name: the rows are on it", rows_of(FAR), "br 99, svi-old");
}

static void l2_second_svi(void)
{
	const struct ipaddr ip = host_ip(NEAR);

	l2_is_up(false);
	says(&svi2);
	check_told("L2 second SVI: bgpd is told nothing when it comes", "nothing");
	l2_start_over();
	local_neigh(SVI2, NEAR + 1);
	settle();
	check("L2 second SVI: a neighbor on it is none of the instance",
	      neigh_kind(L2VNI, NEAR + 1), "none");
	svi2.down = true;
	says(&svi2);
	check_told("L2 second SVI: nothing is told when it goes down", "nothing");
	check("L2 second SVI: the neighbors stay", neigh_kind(L2VNI, NEAR), "local");
	svi2.down = false;
	says(&svi2);
	l2_start_over();
	svi.down = true;
	says(&svi);
	check_told("L2 second SVI: it takes over from the first one, bgpd is told nothing",
		   "nothing");
	check("L2 second SVI: the rows are on it", rows_of(FAR), "br 99, svi2");
	check_reads("L2 second SVI: its neighbors are read", 0, 1);
	local_neigh(SVI2, NEAR);
	settle();
	check("L2 second SVI: they are the instance's", neigh_kind(L2VNI, NEAR), "local");
	neigh_row_gone(if_now(SVI), &ip);
	settle();
	check("L2 second SVI: a late word of the first one ends none", neigh_kind(L2VNI, NEAR),
	      "local");
}

static void l2_svi_of_another_tenant(void)
{
	l2_is_up(false);
	svi.vrf = BLUE_ID;
	says(&svi);
	check_told("L2 SVI of another tenant: the end is told", "del 101");
	check("L2 SVI of another tenant: that is the reason", reason(L2VNI), "vrf-mismatch");
	check("L2 SVI of another tenant: no row is left", rows_of(FAR), "none");
	l2_start_over();
	svi.vrf = RED_ID;
	says(&svi);
	check_told("L2 SVI of its tenant again: it is back", "add 101 SVI routed");
	check("L2 SVI of its tenant again: it serves", reason(L2VNI), "Up");
	l2_start_over();
	svi.vrf = VRF_DEFAULT;
	says(&svi);
	check_told("L2 SVI of no tenant: told once, no end",
		   "add 101 SVI outside of the tenant VRF");
}

/* The bridge domain of L2VNI belongs to the tenant, no other one is there */
static void bd_declared(const char *tenant)
{
	char json[1024];

	snprintfrr(json, sizeof(json),
		   "{\"frr-vrf:vrf\":[" DEFAULT_JSON "," TENANT_JSON("RED", "4001") "," TENANT_JSON(
			   "BLUE", "4002") "],\"frr-services:services\":{\"domain\":[" DOMAIN_JSON
					   "],\"vpls\":[" BD_OF_JSON("101", "%s") "]}}",
		   tenant);
	declared(json);
}

/* What the segment of the bond is to the instance of L2VNI */
static const char *segment_in(void)
{
	struct zebra_evpn_es *es = ((struct zebra_if *)if_now(BOND)->info)->es_info.es;
	struct zebra_evpn *zevpn = zebra_evpn_lookup(L2VNI);

	return es && zevpn && zebra_evpn_es_evi_find(es, zevpn) ? "in" : "out";
}

/* A segment is the node's: what bgpd has of it does not come and go with one bridge domain */
static void l2_segment(void)
{
	static const struct says bond = { "bond", BOND, ZEBRA_IF_BOND, .in = BR };
	esi_t esi = { { 0x00, 1, 2, 3, 4, 5, 6, 7, 8, 9 } };
	struct zebra_if *zif;

	l2_is_up(false);
	bd_declared("RED");
	says(&bond);
	one_vlan(&bond, VLAN, 0);
	l2_start_over();
	zif = if_now(BOND)->info;
	zebra_evpn_es_attach(zif, &esi);
	check_told("L2 segment: told with its instance", "segment; segment in 101");
	l2_start_over();

	svi.vrf = BLUE_ID;
	says(&svi);
	check_told("L2 segment: the SVI goes to another tenant, the segment stays",
		   "no segment in 101; del 101");
	l2_start_over();
	one_vlan(&bond, OTHER_VID, 0);
	settle();
	check("L2 segment: its port leaves the VLAN meanwhile", segment_in(), "out");
	one_vlan(&bond, VLAN, 0);
	settle();
	check("L2 segment: and joins it again", segment_in(), "in");
	check_told("L2 segment: of which nobody is told", "nothing");
	svi.vrf = RED_ID;
	says(&svi);
	check_told("L2 segment: the SVI is back, and the segment in the instance",
		   "add 101 SVI routed; segment in 101");
	l2_start_over();

	svi.vrf = BLUE_ID;
	says(&svi);
	l2_start_over();
	bd_declared("BLUE");
	check_told("L2 segment: the bridge domain follows its SVI to the tenant",
		   "add 101 SVI routed; segment in 101");
	l2_start_over();
	bd_declared("RED");
	check_told("L2 segment: the bridge domain goes first, the segment stays",
		   "no segment in 101; del 101");
	l2_start_over();
	svi.vrf = RED_ID;
	says(&svi);
	check_told("L2 segment: its SVI follows", "add 101 SVI routed; segment in 101");
	l2_start_over();

	/* without a tunnel's end that works there is no address to tell a segment with */
	vx.down = true;
	says(&vx);
	check_told("L2 segment: the last VXLAN device goes down, the segment with it",
		   "no segment in 101; del 101; no segment");
	l2_start_over();
	vx.down = false;
	says(&vx);
	check_told("L2 segment: the device is up again, the segment too",
		   "segment; add 101 SVI routed; segment in 101");
}

static void l2_device_ends(bool single)
{
	const char *of = single ? "L2 single device deleted" : "L2 device deleted";
	char name[96];

	l2_is_up(single);
	gone(&vx);
	snprintfrr(name, sizeof(name), "%s: the end is told", of);
	check_told(name, "del 101");
	snprintfrr(name, sizeof(name), "%s: no row is left", of);
	check(name, rows_of(FAR), "none");
	snprintfrr(name, sizeof(name), "%s: its VLAN is nobody's", of);
	check(name, vlan_named("br", VLAN), "0 of 0");
	l2_start_over();
	/* the kernel gives an index once */
	vx.index = VX_AGAIN;
	says(&vx);
	one_vlan(&vx, VLAN, single ? L2VNI : 0);
	settle();
	snprintfrr(name, sizeof(name), "%s: a new one brings the instance back", of);
	check(name, last_word(L2VNI), "add 101 SVI routed");
	snprintfrr(name, sizeof(name), "%s: and it has the VLAN", of);
	check(name, vlan_named("br", VLAN), "101 of 1");
}

static void l2_device_deleted(void)
{
	l2_device_ends(false);
}

static void l2_single_device_deleted(void)
{
	l2_device_ends(true);
}

/* A device is one of another kind from now on, under the name and the index it has */
static void l2_device_of_another_kind(void)
{
	l2_is_up(false);
	vx.kind = ZEBRA_IF_OTHER;
	says(&vx);
	check_told("L2 VXLAN device of another kind: the end is told", "del 101");
	check("L2 VXLAN device of another kind: no row is left", rows_of(FAR), "none");
	check("L2 VXLAN device of another kind: its VLAN is nobody's", vlan_named("br", VLAN),
	      "0 of 0");
}

static void l2_bridge_of_another_kind(void)
{
	l2_is_up(false);
	br.kind = ZEBRA_IF_OTHER;
	says(&br);
	check_told("L2 bridge of another kind: the end is told", "del 101");
	check("L2 bridge of another kind: that is the reason", reason(L2VNI), "no-bridge");
	check("L2 bridge of another kind: no row is left", rows_of(FAR), "none");
}

static void l2_svi_of_another_kind(void)
{
	l2_is_up(false);
	svi.kind = ZEBRA_IF_OTHER;
	says(&svi);
	check_told("L2 SVI of another kind: told once, no end", "add 101 SVI none");
	check("L2 SVI of another kind: the neighbor on it is none of the instance",
	      neigh_kind(L2VNI, NEAR), "none");
}

static void bridge_of_another_kind(void)
{
	red_is_up(false);
	br.kind = ZEBRA_IF_OTHER;
	says(&br);
	check_told("bridge of another kind: the end is told", "del 4001");
	check("bridge of another kind: that is the reason", reason(L3VNI), "no-bridge");
}

/* The devices of an L3 and of an L2 instance are in one VLAN, both have the SVI */
static void l3_on_the_vlan(bool l3_first)
{
	const char *of = l3_first ? "L2 behind L3 on a VLAN" : "L3 behind L2 on a VLAN";
	char name[96];

	bds_declared();
	vx.vni = L2VNI;
	says(&br);
	says(&svi);
	says(&host);
	one_vlan(&host, VLAN, 0);
	for (int i = 0; i < 2; i++) {
		const struct says *dev = (i == 0) == l3_first ? &vx_l3 : &vx;

		says(dev);
		one_vlan(dev, VLAN, 0);
		settle();
	}
	serves(L3VNI);
	l2_serves(L2VNI);
	snprintfrr(name, sizeof(name), "%s: it names the L2 one", of);
	check(name, vlan_named("br", VLAN), "101 of 2");
	local_mac(VLAN, NEAR);
	local_neigh(SVI, NEAR);
	settle();
	snprintfrr(name, sizeof(name), "%s: whose hosts are heard", of);
	check(name, mac_kind(L2VNI, NEAR), "local");
	snprintfrr(name, sizeof(name), "%s: and their neighbors", of);
	check(name, neigh_kind(L2VNI, NEAR), "local");
	l2_start_over();
	gone(&vx_l3);
	snprintfrr(name, sizeof(name), "%s: the L3 one goes alone", of);
	check_told(name, "del 4001");
	snprintfrr(name, sizeof(name), "%s: the VLAN is the L2 one's", of);
	check(name, vlan_named("br", VLAN), "101 of 1");
	gone(&vx);
	snprintfrr(name, sizeof(name), "%s: and nobody's behind it", of);
	check(name, vlan_named("br", VLAN), "0 of 0");
}

static void l2_behind_l3(void)
{
	l3_on_the_vlan(true);
}

static void l3_behind_l2(void)
{
	l3_on_the_vlan(false);
}

/* Two L2 instances on one VLAN: it goes on naming the one it names until that leaves */
static void l2_vlan_names_the_next(void)
{
	l2_is_up(false);
	vx2.vni = OTHER_L2;
	says(&vx2);
	one_vlan(&vx2, VLAN, 0);
	check("L2 two on a VLAN: it names the first one", vlan_named("br", VLAN), "101 of 2");
	vx.down = true;
	says(&vx);
	check("L2 two on a VLAN: the first one goes down, it names the other one",
	      vlan_named("br", VLAN), "102 of 1");
	local_mac(VLAN, NEAR);
	settle();
	check("L2 two on a VLAN: whose hosts are heard", mac_kind(OTHER_L2, NEAR), "local");
	vx.down = false;
	says(&vx);
	check("L2 two on a VLAN: the first one is back, it goes on naming the other one",
	      vlan_named("br", VLAN), "102 of 2");
}

/*
 * Two L3 instances are on one VLAN. The one that came first has the SVI in its VRF
 * and a route: its router MAC keeps its row when the other one comes, also beside an
 * L2 instance, whose name the VLAN has then.
 */
static void two_l3_on_a_vlan(bool lower_first, const char *l2)
{
	const vni_t first = lower_first ? L3VNI : OTHER_L3;
	const vrf_id_t tenant = lower_first ? RED_ID : BLUE_ID;
	struct evpn_nh_holder holder = { .vrf_id = tenant, .table_id = lower_first ? 1010 : 1020 };
	static struct says vx_l2 = { "vx-l2", VX_L3, ZEBRA_IF_VXLAN, .in = BR, .vni = L2VNI };
	const uint8_t router_mac = vtep_mac.octet[5];
	struct ipaddr vtep;
	char name[128];

	bds_declared();
	svi.vrf = tenant;
	vx.vni = first;
	vx2.vni = lower_first ? OTHER_L3 : L3VNI;
	says(&br);
	says(&svi);
	if (strmatch(l2, "in front")) {
		says(&vx_l2);
		one_vlan(&vx_l2, VLAN, 0);
	}
	says(&vx);
	one_vlan(&vx, VLAN, 0);
	serves(first);
	assert(str2ipaddr(VTEP, &vtep) == 0);
	assert(str2prefix("203.0.113.0/24", &holder.p));
	zebra_vxlan_evpn_vrf_route_add(tenant, &vtep_mac, &vtep, &holder, bgpd->number);
	at_start(rows_of(router_mac), "br 99");
	if (strmatch(l2, "between")) {
		says(&vx_l2);
		one_vlan(&vx_l2, VLAN, 0);
	}
	says(&vx2);
	one_vlan(&vx2, VLAN, 0);
	settle();
	zfdb_br_kick_vlan_rows(if_now(BR), VLAN);
	snprintfrr(name, sizeof(name), "two L3VNIs, the %s one first, an L2VNI %s: %s",
		   lower_first ? "lower" : "higher", l2, "the router MAC keeps its row");
	check(name, rows_of(router_mac), "br 99");
	snprintfrr(name, sizeof(name), "two L3VNIs, the %s one first, an L2VNI %s: %s",
		   lower_first ? "lower" : "higher", l2, "the first one serves");
	check(name, reason(first), "Up");
}

static void two_l3_lower_first(void)
{
	two_l3_on_a_vlan(true, "nowhere");
}

static void two_l3_lower_first_behind_l2(void)
{
	two_l3_on_a_vlan(true, "in front");
}

static void two_l3_lower_first_l2_between(void)
{
	two_l3_on_a_vlan(true, "between");
}

static void two_l3_higher_first(void)
{
	two_l3_on_a_vlan(false, "nowhere");
}

static void two_l3_higher_first_behind_l2(void)
{
	two_l3_on_a_vlan(false, "in front");
}

static void two_l3_higher_first_l2_between(void)
{
	two_l3_on_a_vlan(false, "between");
}

/* ---- two of a kind on one VLAN ---- */

static void clock_stops(void)
{
	settle();
	assert(!__real_clock_gettime(CLOCK_MONOTONIC, &clock_now));
	clock_stands = true;
}

/* The clock goes on, and the timers end that are due by then */
static void time_passes(unsigned int seconds)
{
	settle();
	clock_now.tv_sec += seconds;
	for (size_t i = 0; i < array_size(timers); i++) {
		if (!timers[i].ref || !*timers[i].ref || timers[i].due > clock_now.tv_sec)
			continue;
		event_cancel(timers[i].ref);
		event_add_event(zrouter.master, timers[i].ends, NULL, 0, timers[i].ref);
	}
	settle();
}

/* What a JSON show has for the key, "none" for nothing */
static const char *shown(const char *cmd, const char *key)
{
	static char said[256];
	struct vty *vty = vty_new();
	json_object *json, *value = NULL;
	char *out;

	settle();
	vty->type = VTY_TERM;
	vty->node = VIEW_NODE;
	assert(cmd_execute(vty, cmd, NULL, 0) == CMD_SUCCESS);
	out = buffer_getstr(vty->obuf);
	json = json_tokener_parse(out);
	XFREE(MTYPE_TMP, out);
	json_object_object_get_ex(json, key, &value);
	strlcpy(said,
		value ? json_object_to_json_string_ext(value, JSON_C_TO_STRING_PLAIN) : "none",
		sizeof(said));
	json_object_put(json);
	vty_close(vty);
	return said;
}

/* The lines of the log about places that nobody has any more: how many, and the last one */
static unsigned int loss_lines;
static char loss_line[256];

static void loss_heard(struct zlog_target *zt, struct zlog_msg *msgs[], size_t nmsgs)
{
	const char *text;
	size_t len;

	for (size_t i = 0; i < nmsgs; i++) {
		text = zlog_msg_text(msgs[i], &len);
		if (!memmem(text, len, " claimed by ", 12))
			continue;
		loss_lines++;
		snprintfrr(loss_line, sizeof(loss_line), "%.*s", (int)len, text);
	}
}

static struct zlog_target loss_target = { .prio_min = LOG_DEBUG, .logfn = loss_heard };

static bool time_runs(void)
{
	settle();
	return timers[0].ref && *timers[0].ref;
}

/* The device comes to its bridge, in the VLAN: the port has VLAN 1 in front, as the kernel has it */
static void joins(const struct says *port, vlanid_t vlan)
{
	says(port);
	one_vlan(port, vlan, 0);
}

/* OTHER_L2 comes to the VLAN of L2VNI. Both are there for less than 10 s, for 10 s, one leaves */
static void claim_l2(void)
{
	l2_is_up(false);
	clock_stops();
	vx2.vni = OTHER_L2;
	joins(&vx2, VLAN);
	check_told("two L2: bgpd hears nothing when the second one comes", "nothing");
	check("two L2: the first one has the VLAN", vlan_named("br", VLAN), "101 of 2");
	check("two L2: the second one says why it is down", reason(OTHER_L2), "vlan-claimed-twice");
	time_passes(9);
	check_told("two L2: nothing for less than 10 s", "nothing");
	check("two L2: the first one's rows are there", rows_of(FAR), "br 99, svi");
	time_passes(1);
	check_told("two L2: then the first one ends", "del 101");
	check("two L2: for the same reason", reason(L2VNI), "vlan-claimed-twice");
	check("two L2: the VLAN is nobody's", vlan_named("br", VLAN), "0 of 2");
	check("two L2: no row is left", rows_of(FAR), "none");
	check("two L2: no host either", mac_kind(L2VNI, NEAR), "none");
	check("two L2: no time runs any more", time_runs() ? "yes" : "no", "no");
	time_passes(60);
	check_told("two L2: it stays so", "del 101");
	host_reads_end(0);
	l2_start_over();
	local_mac(VLAN, NEAR);
	settle();
	check("two L2: a host that speaks is nobody's",
	      strmatch(mac_kind(L2VNI, NEAR), "none") ? mac_kind(OTHER_L2, NEAR) : "of 101",
	      "none");

	/* the one that is left hears the hosts, and its port was never told of in between */
	gone(&vx);
	check_told("two L2: the first one's device goes, the second one is announced",
		   "add 102 SVI routed");
	check("two L2: the VLAN is the second one's", vlan_named("br", VLAN), "102 of 1");
	check_reads("two L2: the second one reads the hosts", 1, 1);
	l2_start_over();
	vx.index = VX_AGAIN;
	joins(&vx, VLAN);
	check_told("two L2: the first one is back, the second one goes on", "nothing");
	check("two L2: now the first one waits", reason(L2VNI), "vlan-claimed-twice");
	one_vlan(&vx2, OTHER_VID, 0);
	check_told("two L2: the second one leaves in time, the first one is announced",
		   "add 102 SVI none; add 101 SVI routed");
}

/* The time belongs to the VLAN, not to the pair that began it */
static void claim_l2_three(void)
{
	static struct says vx3 = { "vx3", VX_L3, ZEBRA_IF_VXLAN, .in = BR, .vni = 103 };

	zlog_target_replace(NULL, &loss_target);
	l2_is_up(false);
	declared("{\"frr-vrf:vrf\":[" DEFAULT_JSON
		 "," TENANT_JSON("RED",
				 "4001") "],\"frr-services:services\":{\"domain\":[" DOMAIN_JSON
					 "],\"vpls\":[" BD_JSON("101") "," BD_JSON(
						 "102") "," BD_JSON("103") "]}}");
	l2_start_over();
	clock_stops();
	vx2.vni = OTHER_L2;
	joins(&vx2, VLAN);
	time_passes(5);
	joins(&vx3, VLAN);
	time_passes(1);
	vx2.down = true;
	says(&vx2);
	time_passes(3);
	check_told("three L2: the third one comes and the second one goes, the time runs on",
		   "nothing");
	time_passes(1);
	check_told("three L2: 10 s from the second one on", "del 101");
	l2_start_over();
	vx2.down = false;
	says(&vx2);
	vx.down = true;
	says(&vx);
	check_told("three L2: the one that had it leaves two, neither gets it", "nothing");
	check("three L2: both say why", reason(103), "vlan-claimed-twice");
	check("three L2: the log has the loss, not who comes and goes behind it",
	      loss_lines == 1 ? "yes" : "no", "yes");
	vx2.down = true;
	says(&vx2);
	check_told("three L2: the last one gets it", "add 103 SVI routed");
	l2_start_over();

	/* a new time for a new conflict */
	joins(&vx2, VLAN);
	time_passes(1);
	vx2.down = false;
	says(&vx2);
	time_passes(6);
	vx2.down = true;
	says(&vx2);
	time_passes(1);
	vx.down = false;
	says(&vx);
	time_passes(9);
	check_told("three L2: alone in between, the time begins anew", "nothing");
	time_passes(1);
	check_told("three L2: and is 10 s long", "del 103");
}

/* The holder leaves while two others wait */
static void claim_l2_holder_leaves(void)
{
	static struct says vx3 = { "vx3", VX_L3, ZEBRA_IF_VXLAN, .in = BR, .vni = 103 };

	l2_is_up(false);
	declared("{\"frr-vrf:vrf\":[" DEFAULT_JSON
		 "," TENANT_JSON("RED",
				 "4001") "],\"frr-services:services\":{\"domain\":[" DOMAIN_JSON
					 "],\"vpls\":[" BD_JSON("101") "," BD_JSON(
						 "102") "," BD_JSON("103") "]}}");
	clock_stops();
	vx2.vni = OTHER_L2;
	joins(&vx2, VLAN);
	joins(&vx3, VLAN);
	l2_start_over();
	one_vlan(&vx, OTHER_VID, 0);
	check_told("the one that has it leaves two behind: neither is announced",
		   "add 101 SVI none");
	check("the one that has it leaves two behind: no time runs", time_runs() ? "yes" : "no",
	      "no");
	gone(&vx2);
	check_told("the one that has it leaves two behind: one of them goes, the other one has it",
		   "add 101 SVI none; add 103 SVI routed");
}

/* Two that come in one round get no 10 s, and one that is renamed is the same holder */
static void claim_l2_at_once(void)
{
	zlog_target_replace(NULL, &loss_target);
	clock_stops();
	vx.vni = L2VNI;
	vx2.vni = OTHER_L2;
	says(&br);
	says(&svi);
	joins(&vx, VLAN);
	joins(&vx2, VLAN);
	l2_start_over();
	bds_declared();
	check_told("two L2 in one round: one commit makes both, none is announced", "nothing");
	check("two L2 in one round: no time runs", time_runs() ? "yes" : "no", "no");
	check("two L2 in one round: the log names them", loss_line,
	      "VLAN 99 of bridge br is claimed by VNI 101 (vx) and VNI 102 (vx2): none of them is served");
	time_passes(60);
	check("two L2 in one round: once", loss_lines == 1 ? "yes" : "no", "yes");
	one_vlan(&vx2, OTHER_VID, 0);
	check_told("two L2 in one round: one goes to its own VLAN, both are announced",
		   "add 102 SVI none; add 101 SVI routed");
	l2_start_over();
	br.filtering = false;
	says(&br);
	check_told("two L2 in one round: the bridge stops to filter, both end", "del 101; del 102");
	check("two L2 in one round: that is another place, the log has it too", loss_line,
	      "Bridge br, which does not filter, is claimed by VNI 101 (vx) and VNI 102 (vx2): none of them is served");
	br.filtering = true;
	says(&br);
	l2_start_over();
	one_vlan(&vx2, VLAN, 0);
	time_passes(6);
	vx.name = "vx-new";
	says(&vx);
	check("the one that has it is renamed: it has it", vlan_named("br", VLAN), "101 of 2");
	time_passes(4);
	check("the one that has it is renamed: the time runs on", vlan_named("br", VLAN), "0 of 2");
}

/* An L3 instance without its place has no rows, whether a bgpd is there or not, and all of them with it */
static void claim_l3(bool single)
{
	const char *rows = single ? "99 svi,vx" : "99 svi";
	char name[128];

	red_is_up(single);
	clock_stops();
	snprintfrr(name, sizeof(name), "two L3, %s: the rows of the route",
		   single ? "single" : "own");
	check_rows(name, rows);
	bgpd_close(bgpd, true);
	joins(&vx2, VLAN);
	snprintfrr(name, sizeof(name), "two L3, %s: for less than 10 s they stay",
		   single ? "single" : "own");
	time_passes(9);
	check_rows(name, rows);
	time_passes(1);
	snprintfrr(name, sizeof(name), "two L3, %s: then no row is left, without a bgpd",
		   single ? "single" : "own");
	if (single)
		unused_hops_end("vx");
	check_rows(name, "- -");
	snprintfrr(name, sizeof(name), "two L3, %s: the first one says why",
		   single ? "single" : "own");
	check(name, reason(L3VNI), "vlan-claimed-twice");
	snprintfrr(name, sizeof(name), "two L3, %s: the second one too", single ? "single" : "own");
	check(name, reason(OTHER_L3), "vlan-claimed-twice");
	gone(&vx2);
	snprintfrr(name, sizeof(name), "two L3, %s: one is left, its rows are back without a bgpd",
		   single ? "single" : "own");
	check_rows(name, rows);
}

/* One of those that claim a VLAN, as "show evpn access-vlan" has it */
#define SHARE_JSON(vni, kind, vxlan, holds)                                                       \
	"{\"vni\":" vni ",\"type\":\"" kind "\",\"vxlanIf\":\"" vxlan "\",\"holds\":" holds "}"

/* Who claims a VLAN is shown on the VLAN and on each of those, and a loss is in the log */
static void claim_shown(void)
{
	static struct says vx4 = { "vx4", STRANGER, ZEBRA_IF_VXLAN, .in = BR, .vni = L3VNI };
	static const struct says bond = { "bond", BOND, ZEBRA_IF_BOND, .in = BR };

	zlog_target_replace(NULL, &loss_target);
	l2_is_up(false);
	joins(&vx4, VLAN);
	check("shown: alone of its kind, nobody else",
	      shown("show evpn vni 101 json", "claimedBy"), "none");
	check("shown: the VLAN has one of each kind",
	      shown("show evpn access-vlan br 99 json", "vnis"),
	      "[" SHARE_JSON("101", "L2", "vx", "true") "," SHARE_JSON("4001", "L3", "vx4",
								       "true") "]");
	clock_stops();
	vx2.vni = OTHER_L2;
	joins(&vx2, VLAN);
	time_passes(4);
	check("shown: the one that has it names the other one",
	      shown("show evpn vni 101 json", "claimedBy"), "[{\"vni\":102,\"vxlanIf\":\"vx2\"}]");
	check("shown: and for how long", shown("show evpn vni 101 json", "contestedSeconds"), "4");
	check("shown: the other one names it", shown("show evpn vni 102 json", "claimedBy"),
	      "[{\"vni\":101,\"vxlanIf\":\"vx\"}]");
	check("shown: it has no time", shown("show evpn vni 102 json", "contestedSeconds"), "none");
	check("shown: the L3 one is not concerned", shown("show evpn vni 4001 json", "claimedBy"),
	      "none");
	check("shown: no line in the log yet", loss_lines ? loss_line : "none", "none");
	time_passes(6);
	check("shown: the VLAN is nobody's of the L2 ones",
	      shown("show evpn access-vlan br 99 json", "vnis"),
	      "[" SHARE_JSON("101", "L2", "vx",
			     "false") "," SHARE_JSON("102", "L2", "vx2",
						     "false") "," SHARE_JSON("4001", "L3", "vx4",
									     "true") "]");
	check("shown: the count is of all", shown("show evpn access-vlan br 99 json", "vniCount"),
	      "3");
	check("shown: the log names them", loss_line,
	      "VLAN 99 of bridge br is claimed by VNI 101 (vx) and VNI 102 (vx2): none of them is served");
	time_passes(60);
	check("shown: once", loss_lines == 1 ? "yes" : "no", "yes");

	/* the bridge is one place then, a VLAN that has a port shows those of its own */
	says(&bond);
	one_vlan(&bond, VLAN, 0);
	one_vlan(&vx2, OTHER_VID, 0);
	settle();
	br.filtering = false;
	says(&br);
	check("shown: without filtering the VLAN has its own ones",
	      shown("show evpn access-vlan br 99 json", "vniCount"), "2");
	check("shown: and the others are named all the same",
	      shown("show evpn vni 101 json", "claimedBy"), "[{\"vni\":102,\"vxlanIf\":\"vx2\"}]");
}

static void claim_l3_own(void)
{
	claim_l3(false);
}

static void claim_l3_single(void)
{
	claim_l3(true);
}

/* It moves to a VLAN that another one has, and gets it when that one goes */
static void claim_l3_moves(void)
{
	red_is_up(false);
	svi2.vlan = OTHER_VID;
	says(&svi2);
	joins(&vx2, OTHER_VID);
	clock_stops();
	bgpd_close(bgpd, true);
	one_vlan(&vx, OTHER_VID, 0);
	check_rows("L3 moves to a VLAN that another one has: no row there nor here", "- -");
	check("L3 moves to a VLAN that another one has: that is the reason", reason(L3VNI),
	      "vlan-claimed-twice");
	gone(&vx2);
	check_rows("L3 moves to a VLAN that another one has: it gets it, and its rows", "98 svi2");
}

/* The bridge ends under a single device, which stays: no next hop is on that without a bgpd either */
static void l3_single_bridge_ends(void)
{
	red_is_up(true);
	bgpd_close(bgpd, true);
	gone(&svi);
	unused_hops_end("vx");
	check_rows("L3 single, the bridge ends: the SVI went first, the next hop with it", "99 -");
	gone(&br);
	check_rows("L3 single, the bridge ends: no row is left", "- -");
	says(&br);
	says(&svi);
	says(&vx);
	one_vlan(&vx, VLAN, L3VNI);
	check_rows("L3 single, the bridge ends: another one comes, the rows are back", "99 svi,vx");
}

/* The two kinds on one VLAN have a time each */
static void claim_both_kinds(void)
{
	static struct says vx4 = { "vx4", STRANGER, ZEBRA_IF_VXLAN, .in = BR, .vni = OTHER_L3 };

	l2_is_up(false);
	joins(&vx_l3, VLAN);
	serves(L3VNI);
	l2_start_over();
	clock_stops();
	vx2.vni = OTHER_L2;
	joins(&vx2, VLAN);
	time_passes(5);
	joins(&vx4, VLAN);
	time_passes(5);
	check_told("both kinds: the L2 one ends after its 10 s", "del 101");
	check("both kinds: the L3 one serves", reason(L3VNI), "Up");
	time_passes(4);
	check_told("both kinds: the L3 one has its own time", "del 101");
	time_passes(1);
	check_told("both kinds: which ends 5 s behind", "del 101; del 4001");
	gone(&vx2);
	check_told("both kinds: the L2 one is back alone", "del 101; del 4001; add 101 SVI routed");
	gone(&vx4);
	check_told("both kinds: and the L3 one behind it",
		   "del 101; del 4001; add 101 SVI routed; add 4001 on svi");
}

/* A bridge that does not filter is one place. It goes while the time runs */
static void claim_bridge_ends(bool other_kind)
{
	const char *how = other_kind ? "becomes another kind" : "is deleted";
	char name[128];

	l2_is_up(false);
	br.filtering = false;
	says(&br);
	clock_stops();
	vx2.vni = OTHER_L2;
	joins(&vx2, OTHER_VID);
	time_passes(4);
	snprintfrr(name, sizeof(name), "the bridge %s: 10 s run on it", how);
	check(name, time_runs() ? "yes" : "no", "yes");
	l2_start_over();
	if (other_kind) {
		br.kind = ZEBRA_IF_OTHER;
		says(&br);
	} else {
		gone(&br);
	}
	snprintfrr(name, sizeof(name), "the bridge %s: they end with it", how);
	check(name, time_runs() ? "yes" : "no", "no");
	time_passes(10);
	snprintfrr(name, sizeof(name), "the bridge %s: one end is told", how);
	/* it is the SVI too, and goes down in front of its end */
	check_told(name, other_kind ? "del 101" : "add 101 SVI none; del 101");
	snprintfrr(name, sizeof(name), "the bridge %s: no row is left", how);
	check(name, rows_of(FAR), "none");
	snprintfrr(name, sizeof(name), "the bridge %s: that is the reason", how);
	check(name, reason(OTHER_L2), "no-bridge");
}

static void claim_bridge_deleted(void)
{
	claim_bridge_ends(false);
}

static void claim_bridge_of_another_kind(void)
{
	claim_bridge_ends(true);
}

/* A bridge that filters ends in front of all that is on it: no VLAN keeps a word of it */
static void vlans_bridge_first(bool freed)
{
	static struct says vx4 = { "vx4", STRANGER, ZEBRA_IF_VXLAN, .in = BR, .vni = L3VNI };
	static const struct says bond = { "bond", BOND, ZEBRA_IF_BOND, .in = BR };
	const char *how = freed ? "freed" : "deleted";
	struct interface *ifp;
	char name[128];

	l2_is_up(false);
	joins(&vx4, VLAN);
	says(&bond);
	one_vlan(&bond, VLAN, 0);
	one_vlan(&bond, OTHER_VID, 0);
	snprintfrr(name, sizeof(name), "the bridge %s first: a VLAN has one of each kind", how);
	check(name, shown("show evpn access-vlan br 99 json", "vniCount"), "2");
	snprintfrr(name, sizeof(name), "the bridge %s first: and one has the port alone", how);
	check(name, zebra_evpn_acc_vl_find_index(OTHER_VID, BR) ? "there" : "none", "there");

	/* the end of zebra frees an interface that the kernel still has */
	ifp = if_now(BR);
	if (freed)
		if_delete(&ifp);
	else
		gone(&br);
	snprintfrr(name, sizeof(name), "the bridge %s first: no VLAN of it is left", how);
	check(name,
	      zebra_evpn_acc_vl_find_index(VLAN, BR) || zebra_evpn_acc_vl_find_index(OTHER_VID, BR)
		      ? "there"
		      : "none",
	      "none");
	settle();
	snprintfrr(name, sizeof(name), "the bridge %s first: the show has none", how);
	check(name, shown("show evpn access-vlan json", "vlan"), "none");
	gone(&bond);
	gone(&vx4);
	gone(&vx);
	settle();
	snprintfrr(name, sizeof(name), "the bridge %s first: nor behind the others", how);
	check(name, shown("show evpn access-vlan json", "vlan"), "none");
}

static void vlans_bridge_deleted(void)
{
	vlans_bridge_first(false);
}

static void vlans_bridge_freed(void)
{
	vlans_bridge_first(true);
}

static const char *segments_in(void)
{
	static const struct {
		ifindex_t bond;
		vni_t vni;
	} pairs[] = {
		{ BOND, L2VNI }, { BOND, OTHER_L2 }, { STRANGER, L2VNI }, { STRANGER, OTHER_L2 }
	};
	static char text[64];
	struct zebra_evpn_es *es;
	struct zebra_evpn *zevpn;

	settle();
	text[0] = '\0';
	for (size_t i = 0; i < array_size(pairs); i++) {
		es = ((struct zebra_if *)if_now(pairs[i].bond)->info)->es_info.es;
		zevpn = zebra_evpn_lookup(pairs[i].vni);
		if (es && zevpn && zebra_evpn_es_evi_find(es, zevpn))
			snprintfrr(text + strlen(text), sizeof(text) - strlen(text), "%s%s in %u",
				   text[0] ? ", " : "", pairs[i].bond == BOND ? "bond" : "bond2",
				   pairs[i].vni);
	}
	return text[0] ? text : "none";
}

/* The ports hang on their VLANs also while the bridge does not filter, and that is one place */
static void claim_segments(bool filtering)
{
	static const struct says bond = { "bond", BOND, ZEBRA_IF_BOND, .in = BR };
	static const struct says bond2 = { "bond2", STRANGER, ZEBRA_IF_BOND, .in = BR };
	const char *how = filtering ? "filters" : "does not filter";
	const vlanid_t other = filtering ? VLAN : OTHER_VID;
	esi_t esi = { { 0x00, 1, 2, 3, 4, 5, 6, 7, 8, 9 } };
	char name[128];

	l2_is_up(false);
	br.filtering = filtering;
	says(&br);
	says(&bond);
	one_vlan(&bond, VLAN, 0);
	says(&bond2);
	one_vlan(&bond2, other, 0);
	settle();
	zebra_evpn_es_attach(if_now(BOND)->info, &esi);
	esi.val[9]++;
	zebra_evpn_es_attach(if_now(STRANGER)->info, &esi);
	clock_stops();
	snprintfrr(name, sizeof(name), "segments, the bridge %s: of the one that is alone", how);
	check(name, segments_in(), filtering ? "bond in 101, bond2 in 101" : "bond in 101");
	vx2.vni = OTHER_L2;
	joins(&vx2, other);
	time_passes(9);
	snprintfrr(name, sizeof(name), "segments, the bridge %s: they stay for less than 10 s",
		   how);
	check(name, segments_in(), filtering ? "bond in 101, bond2 in 101" : "bond in 101");
	time_passes(1);
	snprintfrr(name, sizeof(name), "segments, the bridge %s: then nobody has one", how);
	check(name, segments_in(), "none");
	gone(&vx);
	snprintfrr(name, sizeof(name), "segments, the bridge %s: of the one that is left", how);
	check(name, segments_in(), filtering ? "bond in 102, bond2 in 102" : "bond2 in 102");
}

/* Two VNIs of a single device change their VLANs in one message, a segment's port is in each */
static void claim_segments_exchange(void)
{
	static const struct says bond = { "bond", BOND, ZEBRA_IF_BOND, .in = BR };
	static const struct says bond2 = { "bond2", STRANGER, ZEBRA_IF_BOND, .in = BR };
	esi_t esi = { { 0x00, 1, 2, 3, 4, 5, 6, 7, 8, 9 } };

	bds_declared();
	vx.vni = 0;
	says(&br);
	says(&vx);
	l2_map(VLAN, OTHER_VID);
	says(&bond);
	one_vlan(&bond, VLAN, 0);
	says(&bond2);
	one_vlan(&bond2, OTHER_VID, 0);
	settle();
	zebra_evpn_es_attach(if_now(BOND)->info, &esi);
	esi.val[9]++;
	zebra_evpn_es_attach(if_now(STRANGER)->info, &esi);
	check("segments, two VNIs: each has that of its VLAN", segments_in(),
	      "bond in 101, bond2 in 102");
	l2_map(OTHER_VID, VLAN);
	check("segments, two VNIs change places: each has that of the other one", segments_in(),
	      "bond in 102, bond2 in 101");
	l2_map(0, OTHER_VID);
	check("segments, one leaves and the other one takes its VLAN: it has that one alone",
	      segments_in(), "bond2 in 102");
}

static void claim_segments_filtering(void)
{
	claim_segments(true);
}

static void claim_segments_plain(void)
{
	claim_segments(false);
}

/* ---- any order of the events ---- */

/*
 * The kernel of a walk: the devices are the says of the cases, their hosts are
 * known by where they are. A host's MAC is behind the port of "br" in each of its
 * two VLANs, or in none while the bridges do not filter, and a neighbor is on each
 * device that can be the SVI.
 */
static struct {
	uint64_t random;
	/* of the VXLAN device, 0: none */
	vlanid_t vlan;
	bool svi2;
	ifindex_t next_index;
	/* the last word of bgpd was an add, and with what */
	char told[64];
	/*
	 * It serves. Its SVI is in the default VRF, though RED is there: it goes on since
	 * then, or that is over.
	 */
	bool serves, waits, over;
	time_t since;
	/* all_looks when that was followed */
	unsigned int looks;
} walk;

static unsigned int draw(unsigned int below)
{
	walk.random = walk.random * 6364136223846793005ULL + 1442695040888963407ULL;
	return (walk.random >> 33) % below;
}

static const struct {
	const struct says *on;
	uint8_t host;
} walk_neighbors[] = {
	{ &svi, NEAR },		{ &svi2, NEAR + 1 },   { &br, NEAR + 2 },
	{ &svi_two, NEAR + 3 }, { &br_two, NEAR + 4 },
};

static bool walk_there(const struct says *s)
{
	return s != &svi2 || walk.svi2;
}

/* The kernel answers a read of the hosts, with more than was asked for */
static void walk_answers(void)
{
	if (br.filtering) {
		local_mac(VLAN, NEAR);
		local_mac(OTHER_VID, NEAR + 1);
	} else {
		local_mac(0, NEAR + 2);
	}
	for (size_t i = 0; i < array_size(walk_neighbors); i++)
		if (walk_there(walk_neighbors[i].on) && !walk_neighbors[i].on->down)
			local_neigh(walk_neighbors[i].on->index, walk_neighbors[i].host);
}

static void walk_neighbor(const struct says *on, bool there)
{
	struct ipaddr ip;

	for (size_t i = 0; i < array_size(walk_neighbors); i++) {
		if (walk_neighbors[i].on != on)
			continue;
		ip = host_ip(walk_neighbors[i].host);
		if (there)
			local_neigh(on->index, walk_neighbors[i].host);
		else
			neigh_row_gone(if_now(on->index), &ip);
	}
}

/* Down and up. The kernel keeps a neighbor that is permanent over a lost carrier without a word */
static void walk_link(struct says *s)
{
	s->down = !s->down;
	if (s->down && draw(2))
		walk_neighbor(s, false);
	says(s);
}

static void walk_vlan(void)
{
	static const vlanid_t vlans[] = { VLAN, VLAN, OTHER_VID, 0 };

	walk.vlan = vlans[draw(array_size(vlans))];
	if (walk.vlan)
		one_vlan(&vx, walk.vlan, 0);
	else
		vlans_say(&vx, NULL, 0);
}

static const vrf_id_t walk_vrfs[] = { RED_ID, RED_ID, BLUE_ID, VRF_DEFAULT };

static void walk_settle(void);
static void walk_follows(void);
static void walk_looked(void);

static const char *walk_event(void)
{
	switch (draw(13)) {
	case 0:
		vx.down = !vx.down;
		says(&vx);
		return "the VXLAN device's link";
	case 1:
		if (vx.in && draw(2)) {
			vx.in = 0;
			says(&vx);
			if (draw(2))
				return "the VXLAN device leaves its bridge";
		}
		vx.in = draw(3) ? BR : BR_TWO;
		says(&vx);
		walk_vlan();
		return "the VXLAN device comes to a bridge";
	case 2:
	case 3:
		if (vx.in)
			walk_vlan();
		return "the VXLAN device's VLAN";
	case 4:
		walk_link(&svi);
		return "the SVI's link";
	case 5:
		if (walk.svi2)
			walk_link(&svi2);
		return "the second SVI's link";
	case 6:
		walk_link(&svi_two);
		return "the link of the other bridge's SVI";
	case 7:
		walk_neighbor(&svi, false);
		svi.vrf = walk_vrfs[draw(array_size(walk_vrfs))];
		says(&svi);
		if (!svi.down)
			walk_neighbor(&svi, true);
		return "the SVI's VRF";
	case 8:
		walk.svi2 = !walk.svi2;
		if (!walk.svi2) {
			gone(&svi2);
			return "the second SVI goes";
		}
		svi2.index = walk.next_index++;
		svi2.vlan = draw(2) ? VLAN : OTHER_VID;
		svi2.vrf = walk_vrfs[draw(array_size(walk_vrfs))];
		svi2.down = false;
		says(&svi2);
		return "a second SVI comes";
	case 9:
		br.filtering = br_two.filtering = !br.filtering;
		says(&br);
		says(&br_two);
		return "the bridges' filtering";
	case 10:
		walk_link(&br);
		return "the bridge's link";
	case 11:
		/* what was not looked at yet is, before any time goes by */
		walk_settle();
		walk_follows();
		time_passes(1 + draw(12));
		return "time";
	default:
		/* the instance ends with it, and the next one is a new one */
		gone(&vx);
		walk.serves = walk.waits = walk.over = false;
		vx.index = walk.next_index++;
		vx.down = false;
		walk.vlan = 0;
		says(&vx);
		walk_looked();
		if (vx.in)
			walk_vlan();
		return "the VXLAN device is made again";
	}
}

/* The SVI of the place: up and in the tenant's VRF, else up, else any, of each the lowest */
static const struct says *walk_svi(const struct says *bridge)
{
	static const struct says *const svis[] = { &svi_two, &svi, &svi2 };
	const struct says *best = NULL;
	int rank, best_rank = 3;

	if (!bridge || !bridge->filtering)
		return bridge;
	for (size_t i = 0; i < array_size(svis); i++) {
		if (!walk_there(svis[i]) || svis[i]->link != bridge->index || !walk.vlan ||
		    svis[i]->vlan != walk.vlan)
			continue;
		rank = svis[i]->down ? 2 : svis[i]->vrf == RED_ID ? 0 : 1;
		if (rank < best_rank) {
			best = svis[i];
			best_rank = rank;
		}
	}
	return best;
}

static bool walk_is(unsigned int seed, unsigned int step, const char *event, const char *what,
		    const char *got, const char *want)
{
	if (strmatch(got, want))
		return true;
	printf("  walk %u, event %u, %s: %s is %s, not %s\n", seed, step, event, what, got, want);
	return false;
}

static const struct says *walk_bridge(void)
{
	return vx.in == BR ? &br : vx.in == BR_TWO ? &br_two : NULL;
}

/* The word for the devices alone */
static const char *walk_word(const struct says *bridge, const struct says *on)
{
	return vx.down				       ? "vxlan-device-down"
	       : !bridge			       ? "no-bridge"
	       : bridge->filtering && !walk.vlan       ? "no-vlan"
	       : on && !on->down && on->vrf == BLUE_ID ? "vrf-mismatch"
						       : "Up";
}

/* zebra has looked: an SVI in the default VRF ends an instance that serves after 10 seconds */
static void walk_follows(void)
{
	const struct says *bridge = walk_bridge(), *on = walk_svi(bridge);

	if (!on || on->down || on->vrf != VRF_DEFAULT) {
		walk.waits = walk.over = false;
	} else if (walk.waits) {
		walk.over = clock_now.tv_sec - walk.since >= 10;
		walk.waits = !walk.over;
	} else if (!walk.over) {
		walk.waits = walk.serves;
		walk.over = !walk.serves;
		walk.since = clock_now.tv_sec;
	}
	walk.serves = !walk.over && strmatch(walk_word(bridge, on), "Up");
	walk.looks = all_looks;
}

/* Some messages make zebra look at once, before it has read the next one */
static void walk_looked(void)
{
	if (walk.looks != all_looks)
		walk_follows();
}

/* zebra has the instance as it follows from the devices and that time, whatever was before */
static bool walk_right(unsigned int seed, unsigned int step, const char *event)
{
	const struct says *bridge = walk_bridge();
	const struct says *on = walk_svi(bridge);
	const char *word = walk_word(bridge, on);
	bool serves = walk.serves, here = serves && bridge == &br;
	uint8_t mac = !bridge || !bridge->filtering ? NEAR + 2
		      : walk.vlan == VLAN	    ? NEAR
						    : NEAR + 1;
	char want[64] = "none", what[32];

	if (walk.over && strmatch(word, "Up"))
		word = "vrf-mismatch";
	if (on && on->down)
		on = NULL;
	if (!walk_is(seed, step, event, "the state", reason(L2VNI), word))
		return false;
	if (serves)
		snprintfrr(want, sizeof(want), "add %u SVI %s", L2VNI,
			   !on		       ? "none"
			   : on->vrf == RED_ID ? "routed"
					       : "outside of the tenant VRF");
	if (!walk_is(seed, step, event, "what bgpd has", walk.told, want))
		return false;
	if (serves)
		snprintfrr(want, sizeof(want), "%s %u%s%s", bridge->name,
			   bridge->filtering ? walk.vlan : 0, on ? ", " : "", on ? on->name : "");
	if (!walk_is(seed, step, event, "the far host's rows", rows_of(FAR), want) ||
	    !walk_is(seed, step, event, "the far neighbor", neigh_kind(L2VNI, FAR),
		     !serves ? "none"
		     : on    ? "remote"
			     : "remote, inactive"))
		return false;
	for (uint8_t last = NEAR; last < NEAR + array_size(walk_neighbors); last++) {
		snprintfrr(what, sizeof(what), "the MAC of host %#x", last);
		if (!walk_is(seed, step, event, what,
			     strmatch(mac_kind(L2VNI, last), "local") ? "local" : "none",
			     here && last == mac ? "local" : "none"))
			return false;
	}
	for (size_t i = 0; i < array_size(walk_neighbors); i++) {
		snprintfrr(what, sizeof(what), "the neighbor on %s", walk_neighbors[i].on->name);
		if (!walk_is(seed, step, event, what, neigh_kind(L2VNI, walk_neighbors[i].host),
			     serves && on == walk_neighbors[i].on ? "local" : "none"))
			return false;
	}
	return true;
}

/* zebra runs until it asks the kernel for nothing more */
static void walk_settle(void)
{
	const char *last;

	settle();
	while (host_reads_end(0)) {
		walk_answers();
		settle();
	}
	last = last_word(L2VNI);
	if (!strmatch(last, "nothing"))
		snprintfrr(walk.told, sizeof(walk.told), "%.*s", (int)strcspn(last, ","),
			   strncmp(last, "del", 3) ? last : "none");
	start_over();
	if (l2_ended && zevpn_place_of(zebra_evpn_lookup(L2VNI)->binding)->word == ZEVPN_PLACE_UP) {
		/* bgpd sends its routes again */
		l2_ended = false;
		remote_host(L2VNI, FAR);
		settle();
	}
}

static unsigned int walk_seed;

static void one_walk(void)
{
	const char *event;

	walk.random = walk_seed;
	walk.vlan = VLAN;
	walk.next_index = 120;
	l2_is_up(false);
	says(&br_two);
	says(&svi_two);
	walk_answers();
	walk_settle();
	clock_stops();
	walk_follows();
	snprintfrr(walk.told, sizeof(walk.told), "add %u SVI routed", L2VNI);
	for (unsigned int step = 1; step <= 80; step++) {
		event = walk_event();
		walk_looked();
		/* some come before zebra has written or read anything for the one before */
		if (!draw(4))
			continue;
		walk_settle();
		walk_follows();
		if (!walk_right(walk_seed, step, event)) {
			fflush(NULL);
			_exit(3);
		}
	}
}

/* ---- the state of a VLAN on the port ---- */

/* zebra's question about the VLANs of its ports: nobody answers it but a case */
static struct {
	unsigned int count;
	struct dplane_port_vlan_ask asks[DPLANE_PORT_VLAN_PORTS];
} port_question;
static struct dplane_port_vlan port_replies[DPLANE_PORT_VLAN_PORTS];

__typeof__(dplane_port_vlan_read) __wrap_dplane_port_vlan_read;
__typeof__(dplane_ctx_get_port_vlans) __wrap_dplane_ctx_get_port_vlans;
__typeof__(dplane_ctx_get_port_vlan_read_usec) __wrap_dplane_ctx_get_port_vlan_read_usec;

enum zebra_dplane_result __wrap_dplane_port_vlan_read(const struct dplane_port_vlan_ask *asks,
						      unsigned int count)
{
	port_question.count = count;
	memcpy(port_question.asks, asks, count * sizeof(*asks));
	return ZEBRA_DPLANE_REQUEST_QUEUED;
}

struct dplane_port_vlan *__wrap_dplane_ctx_get_port_vlans(struct zebra_dplane_ctx *ctx,
							  unsigned int *count)
{
	*count = port_question.count;
	return port_replies;
}

int64_t __wrap_dplane_ctx_get_port_vlan_read_usec(const struct zebra_dplane_ctx *ctx)
{
	return 100;
}

struct vlan_state {
	vlanid_t vlan;
	/* BR_STATE_... */
	uint8_t state;
};

/* The kernel's answer to the open question, that has these VLANs on the port */
static void port_replies_to(ifindex_t port, const struct vlan_state *vlans, int count)
{
	struct zebra_dplane_ctx *ctx = dplane_ctx_alloc();
	static char msgs[512];
	struct nlmsghdr *h = (struct nlmsghdr *)msgs;
	struct br_vlan_msg *bvm = NLMSG_DATA(h);
	struct rtattr *entry;

	memset(msgs, 0, sizeof(msgs));
	h->nlmsg_len = NLMSG_LENGTH(sizeof(*bvm));
	h->nlmsg_type = RTM_NEWVLAN;
	bvm->family = AF_BRIDGE;
	bvm->ifindex = port;
	for (int i = 0; i < count; i++) {
		struct bridge_vlan_info info = { .vid = vlans[i].vlan };

		entry = nl_attr_nest(h, sizeof(msgs), BRIDGE_VLANDB_ENTRY);
		nl_attr_put(h, sizeof(msgs), BRIDGE_VLANDB_ENTRY_INFO, &info, sizeof(info));
		nl_attr_put8(h, sizeof(msgs), BRIDGE_VLANDB_ENTRY_STATE, vlans[i].state);
		nl_attr_nest_end(h, entry);
	}
	memset(port_replies, 0, sizeof(port_replies));
	for (unsigned int i = 0; i < port_question.count; i++) {
		port_replies[i].ask = port_question.asks[i];
		monotime(&port_replies[i].began);
		for (int j = 0; j < DPLANE_PORT_VLAN_READS; j++)
			if (port_question.asks[i].ifindex == port)
				port_replies[i].reads[j] = (struct dplane_port_vlan_dump){
					.asked = true,
					.answered = true,
					.msgs = msgs,
					.len = NLMSG_ALIGN(h->nlmsg_len),
				};
	}
	dplane_ctx_set_op(ctx, DPLANE_OP_PORT_VLAN_READ);
	zevpn_port_answer(ctx);
	dplane_ctx_fini(&ctx);
	port_question.count = 0;
}

static bool port_is_asked_for(ifindex_t port)
{
	for (unsigned int i = 0; i < port_question.count; i++)
		if (port_question.asks[i].ifindex == port)
			return true;
	return false;
}

/* The kernel has these VLANs on the port from now on and says that something changed. zebra asks */
static void port_states(const struct says *port, const struct vlan_state *vlans, int count)
{
	/* a question that was sent before may have read what was there then */
	settle();
	if (port_question.count)
		port_replies_to(0, NULL, 0);
	zevpn_port_bell(port->index);
	for (int i = 0; i < 400 && !port_is_asked_for(port->index); i++) {
		zebra_settle();
		if (port_question.count && !port_is_asked_for(port->index))
			port_replies_to(0, NULL, 0);
	}
	assert(port_is_asked_for(port->index));
	port_replies_to(port->index, vlans, count);
	settle();
}

static void port_state(const struct says *port, uint8_t state)
{
	port_states(port, &(struct vlan_state){ .vlan = VLAN, .state = state }, 1);
}

/* The VLAN of an instance goes through every state at the VXLAN device's port */
static void vlan_goes_through_its_states(bool l3, bool single)
{
	static const struct {
		uint8_t state;
		const char *what;
		bool serves;
	} events[] = {
		{ BR_STATE_FORWARDING, "forwarding, as it was", true },
		{ BR_STATE_BLOCKING, "blocking", false },
		{ BR_STATE_LISTENING, "then listening", false },
		{ BR_STATE_LEARNING, "then learning", false },
		{ BR_STATE_FORWARDING, "then forwarding", true },
		{ BR_STATE_LEARNING, "learning", false },
		{ BR_STATE_FORWARDING, "forwarding again", true },
		{ BR_STATE_DISABLED, "disabled", false },
		{ BR_STATE_FORWARDING, "forwarding behind that", true },
	};
	const char *of = l3 ? (single ? "L3 single" : "L3 own") : (single ? "L2 single" : "L2 own");
	const vni_t vni = l3 ? L3VNI : L2VNI;
	char name[128], want[64];
	bool served = true;

	if (l3)
		red_is_up(single);
	else
		l2_is_up(single);
	for (size_t i = 0; i < array_size(events); i++) {
		start_over();
		port_state(&vx, events[i].state);
		snprintfrr(name, sizeof(name), "VLAN state, %s: %s: what bgpd hears", of,
			   events[i].what);
		snprintfrr(want, sizeof(want),
			   events[i].serves == served ? "nothing"
			   : served		      ? "del %u"
			   : l3			      ? "add %u on svi"
						      : "add %u SVI routed",
			   vni);
		check_told(name, want);
		snprintfrr(name, sizeof(name), "VLAN state, %s: %s: the reason", of,
			   events[i].what);
		check(name, reason(vni), events[i].serves ? "Up" : "vlan-blocked");
		served = events[i].serves;
		if (l3 && !served) {
			snprintfrr(name, sizeof(name), "VLAN state, %s: %s: no row", of,
				   events[i].what);
			if (single)
				unused_hops_end("vx");
			check_rows(name, "- -");
		}
	}
	if (l3) {
		snprintfrr(name, sizeof(name), "VLAN state, %s: the rows are back", of);
		check_rows(name, single ? "99 svi,vx" : "99 svi");
	}
}

static void vlan_state_l3_own(void)
{
	vlan_goes_through_its_states(true, false);
}

static void vlan_state_l3_single(void)
{
	vlan_goes_through_its_states(true, true);
}

static void vlan_state_l2_own(void)
{
	vlan_goes_through_its_states(false, false);
}

static void vlan_state_l2_single(void)
{
	vlan_goes_through_its_states(false, true);
}

/* The state is the port's, in the bridge it is in now, and counts while that filters */
static void vlan_state_of_the_port(void)
{
	l2_is_up(false);
	port_state(&vx, BR_STATE_BLOCKING);
	check("VLAN state: blocked", reason(L2VNI), "vlan-blocked");
	br.filtering = false;
	says(&br);
	settle();
	check("VLAN state: a bridge that does not filter asks for none", reason(L2VNI), "Up");
	br.filtering = true;
	says(&br);
	settle();
	check("VLAN state: it filters again", reason(L2VNI), "vlan-blocked");
	one_vlan(&vx, OTHER_VID, 0);
	settle();
	check("VLAN state: another VLAN has its own", reason(L2VNI), "Up");
	one_vlan(&vx, VLAN, 0);
	settle();
	check("VLAN state: the VLAN of before as it was seen last", reason(L2VNI), "vlan-blocked");
	port_states(&vx, NULL, 0);
	check("VLAN state: the answer has it no more", reason(L2VNI), "Up");
	port_state(&vx, BR_STATE_BLOCKING);
	gone(&vx);
	vx.index = VX_AGAIN;
	joins(&vx, VLAN);
	settle();
	check("VLAN state: a device made again has none", reason(L2VNI), "Up");
	port_state(&vx, BR_STATE_BLOCKING);
	check("VLAN state: until its answer is there", reason(L2VNI), "vlan-blocked");
	vx.in = 0;
	says(&vx);
	vx.in = BR;
	joins(&vx, VLAN);
	settle();
	check("VLAN state: a port that came anew has none", reason(L2VNI), "Up");
}

/* Of four VNIs of a port the one whose VLAN has another state has a look */
static void vlan_state_of_one(void)
{
	struct port_vlan vlans[] = { { .vlan = VLAN, .vni = L3VNI },
				     { .vlan = OTHER_VID, .vni = OTHER_L3 },
				     { .vlan = OTHER_VID - 1, .vni = L2VNI },
				     { .vlan = OTHER_VID - 2, .vni = OTHER_L2 } };
	struct vlan_state states[] = { { OTHER_VID - 2, BR_STATE_FORWARDING },
				       { OTHER_VID - 1, BR_STATE_FORWARDING },
				       { OTHER_VID, BR_STATE_FORWARDING },
				       { VLAN, BR_STATE_FORWARDING } };

	bds_declared();
	vx.vni = 0;
	says(&br);
	says(&svi);
	says(&vx);
	vlans_say(&vx, vlans, 4);
	serves(L3VNI);
	all_looks = 0;
	port_states(&vx, states, 4);
	check_looks("VLAN state of one: all forward, as they were taken to", 0);
	states[1].state = BR_STATE_BLOCKING;
	port_states(&vx, states, 4);
	check_looks("VLAN state of one: one is blocked", 1);
	check("VLAN state of one: that one is down", reason(L2VNI), "vlan-blocked");
	states[1].state = BR_STATE_LISTENING;
	port_states(&vx, states, 4);
	check_looks("VLAN state of one: listening is no news", 0);
	states[1].state = BR_STATE_FORWARDING;
	states[3].state = BR_STATE_BLOCKING;
	port_states(&vx, states, 4);
	check_looks("VLAN state of one: another one is blocked in its place", 2);
}

/* A VLAN that is blocked at its port is claimed by nobody there */
static void vlan_state_ends_a_claim(void)
{
	l2_is_up(false);
	vx2.vni = OTHER_L2;
	joins(&vx2, VLAN);
	settle();
	check("VLAN state ends a claim: two are there", vlan_named("br", VLAN), "101 of 2");
	port_state(&vx, BR_STATE_BLOCKING);
	check("VLAN state ends a claim: the one that had it is blocked", vlan_named("br", VLAN),
	      "102 of 1");
	check("VLAN state ends a claim: the other one serves", reason(OTHER_L2), "Up");
}

/* ---- any order of the claims ---- */

/*
 * Four devices with a VNI each, two of each kind, on one bridge. What each
 * instance says is computed from the devices, the time and who had a place.
 */
static struct says shared[] = {
	{ "vx-a", 120, ZEBRA_IF_VXLAN, .in = BR, .vni = L2VNI },
	{ "vx-b", 121, ZEBRA_IF_VXLAN, .in = BR, .vni = OTHER_L2 },
	{ "vx-c", 122, ZEBRA_IF_VXLAN, .in = BR, .vni = 103 },
	{ "vx-d", 123, ZEBRA_IF_VXLAN, .in = BR, .vni = L3VNI },
	{ "vx-e", 124, ZEBRA_IF_VXLAN, .in = BR, .vni = OTHER_L3 },
};
static vlanid_t shared_vlan[array_size(shared)];
/* of each VLAN, 0: the bridge without filtering, and kind */
static struct {
	/* the device + 1 */
	size_t holder;
	bool runs;
	time_t since;
} shared_places[3][2];

static bool shared_is_l3(size_t i)
{
	return shared[i].vni >= L3VNI;
}

/* The place it claims, -1: none */
static int shared_place(size_t i)
{
	if (shared[i].down || !shared[i].in || (br.filtering && !shared_vlan[i]))
		return -1;
	return !br.filtering ? 0 : shared_vlan[i] == VLAN ? 1 : 2;
}

/* A round: who has each place now */
static void shared_round(void)
{
	for (int place = 0; place < 3; place++)
		for (int l3 = 0; l3 < 2; l3++) {
			__typeof__(&shared_places[0][0]) p = &shared_places[place][l3];
			size_t last = 0, count = 0;
			bool still = false;

			for (size_t i = 0; i < array_size(shared); i++) {
				if (shared_is_l3(i) != l3 || shared_place(i) != place)
					continue;
				count++;
				last = i + 1;
				still |= p->holder == i + 1;
			}
			if (count < 2) {
				p->holder = last;
				p->runs = false;
			} else if (!still) {
				p->holder = 0;
				p->runs = false;
			} else if (!p->runs) {
				p->runs = true;
				p->since = clock_now.tv_sec;
			} else if (clock_now.tv_sec - p->since >= 10) {
				p->holder = 0;
				p->runs = false;
			}
		}
}

static const char *shared_event(void)
{
	size_t i = draw(array_size(shared));
	static const vlanid_t vlans[] = { VLAN, VLAN, OTHER_VID, 0 };
	unsigned int seconds;

	switch (draw(8)) {
	case 0:
	case 1:
		shared[i].down = !shared[i].down;
		says(&shared[i]);
		return "a link";
	case 2:
	case 3:
	case 4:
		if (!shared[i].in)
			return "nothing";
		shared_vlan[i] = vlans[draw(array_size(vlans))];
		if (shared_vlan[i])
			one_vlan(&shared[i], shared_vlan[i], 0);
		else
			vlans_say(&shared[i], NULL, 0);
		return "a VLAN";
	case 5:
		if (draw(3))
			return "nothing";
		br.filtering = !br.filtering;
		says(&br);
		return "the filtering";
	default:
		seconds = 1 + draw(6);
		for (unsigned int s = 0; s < seconds; s++) {
			time_passes(1);
			shared_round();
		}
		return "time";
	}
}

static void one_shared_walk(void)
{
	char what[32];

	walk.random = walk_seed;
	declared("{\"frr-vrf:vrf\":[" DEFAULT_JSON "," TENANT_JSON("RED", "4001") "," TENANT_JSON(
		"BLUE",
		"4002") "],\"frr-services:services\":{\"domain\":[" DOMAIN_JSON
			"],\"vpls\":[" BD_JSON("101") "," BD_JSON("102") "," BD_JSON("103") "]}}");
	says(&br);
	clock_stops();
	for (size_t i = 0; i < array_size(shared); i++) {
		shared[i].down = true;
		says(&shared[i]);
	}
	settle();
	for (unsigned int step = 1; step <= 80; step++) {
		const char *event = shared_event();

		settle();
		shared_round();
		for (size_t i = 0; i < array_size(shared); i++) {
			const int place = shared_place(i);
			const bool l3 = shared_is_l3(i);
			const char *want = shared[i].down ? "vxlan-device-down"
					   : place < 0	  ? "no-vlan"
					   : shared_places[place][l3].holder != i + 1
						   ? "vlan-claimed-twice"
					   : l3 ? "no-svi"
						: "Up";

			/* the bridge is its own SVI while it does not filter */
			if (l3 && !br.filtering && strmatch(want, "no-svi"))
				want = shared[i].vni == L3VNI ? "Up" : "vrf-mismatch";
			snprintfrr(what, sizeof(what), "VNI %u", shared[i].vni);
			if (!walk_is(walk_seed, step, event, what, reason(shared[i].vni), want)) {
				fflush(NULL);
				_exit(3);
			}
		}
	}
}

#define WALKS 40

static void (*walk_one)(void);

static bool walk_nr(unsigned int i)
{
	walk_seed = i + 1;
	failed = 0;
	walk_one();
	return !failed;
}

/*
 * How many of all went wrong, each in a child of its own. Most of their time they wait for zebra
 * to settle, so some run beside each other.
 */
static unsigned int walk_all(void (*one)(void))
{
	unsigned int wrong = 0;
	bool right[WALKS];

	walk_one = one;
	each_in_a_child(WALKS, 8, walk_nr, right);
	for (unsigned int i = 0; i < WALKS; i++)
		wrong += !right[i];
	printf("  %u of %u walks went wrong\n", wrong, WALKS);
	return wrong;
}

static void l2_walks(void)
{
	check("L2 walks: after each event it stands as the devices and the time say",
	      walk_all(one_walk) ? "no" : "yes", "yes");
}

static void shared_walks(void)
{
	check("shared walks: after each event at most one of a kind has a VLAN, by the time",
	      walk_all(one_shared_walk) ? "no" : "yes", "yes");
}

/* Each case changes the devices as it likes: it runs in a child of its own. */

static void in_child(const char *name, void (*rows)(void))
{
	int status = 0;
	pid_t pid;

	fflush(NULL);
	pid = fork_alone();
	assert(pid >= 0);
	if (!pid) {
		rows();
		fflush(NULL);
		/* a status of its own for failed cases: a sanitizer's end has 1 */
		_exit(failed ? 3 : 0);
	}
	waitpid(pid, &status, 0);
	if (!WIFEXITED(status) || WEXITSTATUS(status))
		failed = 1;
	check(name, WIFEXITED(status) && WEXITSTATUS(status) != 1 ? "ended" : "died", "ended");
}

static int no_results(struct dplane_ctx_list_head *ctxs)
{
	return 0;
}

/* the router advertisement wheel an interface's down stops, never run */
static unsigned int ra_key(const void *arg)
{
	return 0;
}

static void ra_run(void *arg)
{
}

static void vrf_device(const char *name, vrf_id_t vrf_id, uint32_t table)
{
	struct vrf *vrf = vrf_update(vrf_id, name);

	assert(vrf);
	zebra_vrf_device_table(vrf, table);
	vrf_enable(vrf);
}

/* zebra's modules with its callbacks, as zebra/main.c has them */
static const struct frr_yang_module_info *const modules[] = { ZEBRA_YANG_MODULES };

int main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	zrouter.master = event_master_create("test");
	/* zebra has no next-hop group */
	zrouter.nhgs_id = hash_create(zebra_nhg_id_key, zebra_nhg_hash_id_equal, "test");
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
	dplane_ctx_q_init(&asked);
	zrouter.ra_wheel = wheel_init(zrouter.master, 1000, 1, ra_key, ra_run, NULL);
	zebra_rib_init();
	zebra_pbr_init();
	zebra_tc_init();
	zebra_vxlan_init();
	zebra_neigh_init();
	{
		struct vrf *vrf = vrf_get(VRF_DEFAULT, VRF_DEFAULT_NAME);

		table_manager_enable(zebra_vrf_alloc(vrf));
		vrf_enable(vrf);
		zebra_vrf_init();
	}
	vrf_device("RED", RED_ID, 1010);
	vrf_device("BLUE", BLUE_ID, 1020);
	zebra_vty_init();
	sent_hook = told;
	bgpd = bgpd_connect();
	zebra_vxlan_evpn_declared_set(false, VRF_DEFAULT_NAME);
	zrouter.mgmt_config_ready = true;
	tenants_declared(true);
	settle();

	in_child("again: the case ran to its end", message_without_change);
	in_child("MAC of the SVI: the case ran to its end", new_mac_of_svi);
	in_child("MAC of the bridge: the case ran to its end", new_mac_of_bridge);
	in_child("MAC of a single device: the case ran to its end", new_mac_of_single);
	in_child("request: the case ran to its end", request_of_a_tenant);
	in_child("filtering switched: the case ran to its end", filtering_switched);
	in_child("filtering off below a single device: the case ran to its end",
		 single_without_filtering);
	in_child("device deleted: the case ran to its end", device_deleted);
	in_child("route before the device: the case ran to its end", route_without_a_device);
	in_child("other VLAN: the case ran to its end", moved);
	in_child("other VLAN without bgpd: the case ran to its end", moved_without_bgpd);
	in_child("SVI renamed: the case ran to its end", svi_renamed);
	in_child("device renamed: the case ran to its end", device_renamed);
	in_child("link in another namespace: the case ran to its end", link_in_another_namespace);
	in_child("PTM without link detection: the case ran to its end",
		 ptm_fails_without_link_detection);
	in_child("SVI of another tenant: the case ran to its end", svi_of_another_tenant);
	in_child("second SVI: the case ran to its end", second_svi);
	in_child("one of many: the case ran to its end", one_of_many);
	in_child("for others: the case ran to its end", messages_for_others);
	in_child("two VNIs of a VLAN: the case ran to its end", two_on_a_vlan_in_order);
	in_child("two VNIs of a VLAN, the other one first: the case ran to its end",
		 two_on_a_vlan_other_first);
	in_child("exchange: the case ran to its end", two_vnis_change_places);
	in_child("bridge renamed: the case ran to its end", bridge_renamed);
	in_child("link below: the case ran to its end", link_below);
	in_child("instance ends behind a mark: the case ran to its end", mark_without_instance);
	in_child("next hop without a tenant: the case ran to its end", segment_without_tenant);
	in_child("bridge of another kind: the case ran to its end", bridge_of_another_kind);

	in_child("two L3VNIs, the lower one first: the case ran to its end", two_l3_lower_first);
	in_child("two L3VNIs, the lower one first, behind an L2VNI: the case ran to its end",
		 two_l3_lower_first_behind_l2);
	in_child("two L3VNIs, the lower one first, an L2VNI between: the case ran to its end",
		 two_l3_lower_first_l2_between);
	in_child("two L3VNIs, the higher one first: the case ran to its end", two_l3_higher_first);
	in_child("two L3VNIs, the higher one first, behind an L2VNI: the case ran to its end",
		 two_l3_higher_first_behind_l2);
	in_child("two L3VNIs, the higher one first, an L2VNI between: the case ran to its end",
		 two_l3_higher_first_l2_between);

	in_child("L2 again: the case ran to its end", l2_message_without_change);
	in_child("L2 filtering switched: the case ran to its end", l2_filtering_switched);
	in_child("L2 filtering off below a single device: the case ran to its end",
		 l2_single_without_filtering);
	in_child("L2 other VLAN: the case ran to its end", l2_other_vlan);
	in_child("L2 other VLAN of a single device: the case ran to its end", l2_other_vlan_single);
	in_child("L2 other VLAN without bgpd: the case ran to its end", l2_other_vlan_without_bgpd);
	in_child("L2 other bridge: the case ran to its end", l2_other_bridge);
	in_child("L2 other bridge at once: the case ran to its end", l2_other_bridge_at_once);
	in_child("L2 bridge made anew: the case ran to its end", l2_bridge_made_anew);
	in_child("L2 one reason: the case ran to its end", l2_one_reason);
	in_child("L2 without instance: the case ran to its end", l2_without_instance);
	in_child("L2 unsettled: the case ran to its end", l2_unsettled);
	in_child("endpoint, L3: the case ran to its end", endpoint_of_l3);
	in_child("endpoint, L3 single: the case ran to its end", endpoint_of_l3_single);
	in_child("endpoint, L2: the case ran to its end", endpoint_of_l2);
	in_child("endpoint, L2 single: the case ran to its end", endpoint_of_l2_single);
	in_child("away, L3: the case ran to its end", away_of_l3);
	in_child("away, L3 single: the case ran to its end", away_of_l3_single);
	in_child("away, L2: the case ran to its end", away_of_l2);
	in_child("away, L2 single: the case ran to its end", away_of_l2_single);
	in_child("away rows: the case ran to its end", away_rows);
	in_child("away rows, L2: the case ran to its end", away_rows_l2);
	in_child("away, a new device: the case ran to its end", away_before_the_link);
	in_child("flood, it serves: the case ran to its end", flood_serves);
	in_child("flood, away: the case ran to its end", flood_away);
	in_child("flood, not the endpoint's: the case ran to its end", flood_endpoint);
	in_child("flood, no domain: the case ran to its end", flood_no_domain);
	in_child("flood, EVPN is off: the case ran to its end", flood_evpn_off);
	in_child("endpoint rows: the case ran to its end", endpoint_rows);
	in_child("endpoint rows, L2: the case ran to its end", endpoint_rows_l2);
	in_child("endpoint and bridge: the case ran to its end", endpoint_and_bridge);
	in_child("endpoint before the bridge: the case ran to its end", endpoint_before_the_bridge);
	in_child("endpoint, two devices: the case ran to its end", endpoint_second_device);
	in_child("endpoint, the device last: the case ran to its end", endpoint_before_the_device);
	in_child("endpoint of each: the case ran to its end", endpoint_of_each);
	in_child("endpoint, default, L3 follows: the case ran to its end", endpoint_default_l3);
	in_child("endpoint, default, L2 follows: the case ran to its end", endpoint_default_l2);
	in_child("L2 tenant comes last: the case ran to its end", l2_tenant_comes_last);
	in_child("L2 exchange: the case ran to its end", l2_exchange);
	in_child("L2 takes the VLAN another one leaves: the case ran to its end",
		 l2_takes_the_vlan_left);
	in_child("L2 takes the VLAN of a VNI that goes: the case ran to its end",
		 l2_takes_the_vlan_of_an_end);
	in_child("L2 undeclared: the case ran to its end", l2_undeclared);
	in_child("L2 SVI down: the case ran to its end", l2_svi_down);
	in_child("L2 name of the SVI taken: the case ran to its end", l2_svi_loses_its_name);
	in_child("L2 second SVI: the case ran to its end", l2_second_svi);
	in_child("L2 SVI of another tenant: the case ran to its end", l2_svi_of_another_tenant);
	in_child("L2 segment: the case ran to its end", l2_segment);
	in_child("L2 device deleted: the case ran to its end", l2_device_deleted);
	in_child("L2 single device deleted: the case ran to its end", l2_single_device_deleted);
	in_child("L2 VXLAN device of another kind: the case ran to its end",
		 l2_device_of_another_kind);
	in_child("L2 bridge of another kind: the case ran to its end", l2_bridge_of_another_kind);
	in_child("L2 SVI of another kind: the case ran to its end", l2_svi_of_another_kind);
	in_child("L2 behind L3 on a VLAN: the case ran to its end", l2_behind_l3);
	in_child("L3 behind L2 on a VLAN: the case ran to its end", l3_behind_l2);
	in_child("L2 two on a VLAN: the case ran to its end", l2_vlan_names_the_next);
	in_child("L2 walks: the case ran to its end", l2_walks);
	in_child("two L2: the case ran to its end", claim_l2);
	in_child("three L2: the case ran to its end", claim_l2_three);
	in_child("the one that has it leaves two behind: the case ran to its end",
		 claim_l2_holder_leaves);
	in_child("two L2 in one round: the case ran to its end", claim_l2_at_once);
	in_child("shown: the case ran to its end", claim_shown);
	in_child("two L3, own: the case ran to its end", claim_l3_own);
	in_child("two L3, single: the case ran to its end", claim_l3_single);
	in_child("L3 single, the bridge ends: the case ran to its end", l3_single_bridge_ends);
	in_child("L3 moves to a VLAN that another one has: the case ran to its end",
		 claim_l3_moves);
	in_child("both kinds: the case ran to its end", claim_both_kinds);
	in_child("the bridge is deleted: the case ran to its end", claim_bridge_deleted);
	in_child("the bridge becomes another kind: the case ran to its end",
		 claim_bridge_of_another_kind);
	in_child("the bridge deleted first: the case ran to its end", vlans_bridge_deleted);
	in_child("the bridge freed first: the case ran to its end", vlans_bridge_freed);
	in_child("segments, the bridge filters: the case ran to its end", claim_segments_filtering);
	in_child("segments, the bridge does not filter: the case ran to its end",
		 claim_segments_plain);
	in_child("segments, two VNIs: the case ran to its end", claim_segments_exchange);
	in_child("shared walks: the case ran to its end", shared_walks);
	in_child("VLAN state, L3 own: the case ran to its end", vlan_state_l3_own);
	in_child("VLAN state, L3 single: the case ran to its end", vlan_state_l3_single);
	in_child("VLAN state, L2 own: the case ran to its end", vlan_state_l2_own);
	in_child("VLAN state, L2 single: the case ran to its end", vlan_state_l2_single);
	in_child("VLAN state: the case ran to its end", vlan_state_of_the_port);
	in_child("VLAN state of one: the case ran to its end", vlan_state_of_one);
	in_child("VLAN state ends a claim: the case ran to its end", vlan_state_ends_a_claim);

	printf("end.\n");
	/* the dataplane's provider and the requests it queued stay: no thread runs it */
	_exit(failed);
}
