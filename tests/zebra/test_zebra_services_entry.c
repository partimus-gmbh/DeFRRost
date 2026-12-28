// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What the gateway of a set with a standby has in the kernel.
 *
 * The bridge's own entry, which the services ask for and the bridge's row of
 * its MAC writes: what the node announces while the entry is on its way, is
 * refused, is deleted by somebody else or is there, and what becomes of it when
 * its set goes, also while zebra was away.
 *
 * The drop filter of a node that stands by: who judges one that an earlier
 * zebra left, and what becomes of it when its bridge begins to filter by VLAN.
 * The bridge was the SVI, then each bridge domain has one above it, and all
 * their frames still pass the ingress of the bridge. The same the other way
 * back, and for vrrp sets, whose addresses and devices are zebra's too.
 *
 * The kernel is a stand-in, the interfaces and the table of the bridge's rows
 * are zebra's.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <sys/syscall.h>
#include <linux/if.h>
#include <linux/rtnetlink.h>

#include "lib/printfrr.h"

/* the kernel's reverse path filter of all devices, -1: it cannot be read */
static int kernel_rp_filter;

/* No other setting of the kernel can be read */
static FILE *kernel_file(const char *path, const char *mode)
{
	static char value[16];

	if (!strstr(path, "/ipv4/conf/") || !strstr(path, "/rp_filter") || kernel_rp_filter < 0) {
		errno = ENOENT;
		return NULL;
	}
	snprintfrr(value, sizeof(value), "%d\n", strstr(path, "/all/") ? kernel_rp_filter : 0);
	return fmemopen(value, strlen(value), mode);
}

#define fopen kernel_file
#include "zebra/zebra_services.c"
#undef fopen

#include "lib/command.h"
#include "lib/debug.h"
#include "lib/lib_vty.h"
#include "lib/vty.h"

#include "zebra/debug.h"
#include "zebra/zebra_backend.h"
#include "zebra/zebra_evpn_fdb_wire.h"
#include "zebra/zebra_l2_bridge_if.h"
#include "zebra/zebra_vxlan_if.h"

/* what zebra/main.c has for the rest of zebra */
struct zebra_privs_t zserv_privs;
uint32_t rt_table_main_id = RT_TABLE_MAIN;
uint32_t rcvbufsize = 128 * 1024;

static int failed;
static const struct ethaddr addr = { { 0x00, 0x00, 0x5e, 0x00, 0x01, 0x0a } };

void zebra_main_router_started(void)
{
}

void zebra_finalize(struct event *event)
{
	_exit(1);
}

__typeof__(dplane_tagged_enqueue) __wrap_dplane_tagged_enqueue;
__typeof__(zebra_evpn_lookup) __wrap_zebra_evpn_lookup;
__typeof__(zebra_evpn_rcv_owner_changed) __wrap_zebra_evpn_rcv_owner_changed;
__typeof__(dplane_tc_qdisc_install) __wrap_dplane_tc_qdisc_install;
__typeof__(dplane_tc_filter_add) __wrap_dplane_tc_filter_add;
__typeof__(dplane_tc_filter_delete) __wrap_dplane_tc_filter_delete;
__typeof__(zebra_tc_filters_known) __wrap_zebra_tc_filters_known;
__typeof__(zebra_tc_filters_known_on) __wrap_zebra_tc_filters_known_on;
__typeof__(dplane_tc_filter_read) __wrap_dplane_tc_filter_read;
__typeof__(dplane_intf_addr_request) __wrap_dplane_intf_addr_request;
__typeof__(dplane_ctx_get_req_id) __real_dplane_ctx_get_req_id, __wrap_dplane_ctx_get_req_id;
__typeof__(zebra_if_pd_set) __wrap_zebra_if_pd_set;
__typeof__(zebra_evpn_adv_vni_ready) __wrap_zebra_evpn_adv_vni_ready;
__typeof__(zserv_find_client) __wrap_zserv_find_client;
__typeof__(zserv_send_message) __wrap_zserv_send_message;

/* zebra's clock is so many seconds ahead of the system's */
static time_t clock_ahead;

int clock_gettime(clockid_t id, struct timespec *ts)
{
	int ret = syscall(SYS_clock_gettime, id, ts);

	if (id == CLOCK_MONOTONIC)
		ts->tv_sec += clock_ahead;
	return ret;
}

/* the kernel's filters are read */
static bool filters_known;

bool __wrap_zebra_tc_filters_known(void)
{
	return filters_known;
}

bool __wrap_zebra_tc_filters_known_on(ifindex_t ifindex)
{
	return filters_known;
}

enum zebra_dplane_result __wrap_dplane_tc_qdisc_install(struct zebra_tc_qdisc *qdisc)
{
	return ZEBRA_DPLANE_REQUEST_QUEUED;
}

/* what the dataplane has of the last request for a filter, for a case that wants to have it */
static bool carry;
static struct zreq_track *carried;

static enum zebra_dplane_result filter_queued(const struct zebra_tc_filter *filter)
{
	if (carry) {
		assert(!carried);
		carried = zreq_track_carry(filter->track);
	}
	return ZEBRA_DPLANE_REQUEST_QUEUED;
}

enum zebra_dplane_result __wrap_dplane_tc_filter_add(struct zebra_tc_filter *filter)
{
	return filter_queued(filter);
}

enum zebra_dplane_result __wrap_dplane_tc_filter_delete(struct zebra_tc_filter *filter)
{
	return filter_queued(filter);
}

/* how often zebra has asked for the filters of a device, which it does when it lost track */
static unsigned int filter_reads;

enum zebra_dplane_result __wrap_dplane_tc_filter_read(ifindex_t ifindex)
{
	filter_reads++;
	return ZEBRA_DPLANE_REQUEST_QUEUED;
}

/*
 * One address of a set in the kernel, for the cases that take each request for it,
 * its answer and the kernel's messages apart
 */
enum writer {
	NOT_THERE,
	/* zebra's add, done while the set was a vrrp set */
	ZEBRAS,
	/* zebra's add, done when it was none any more */
	ZEBRAS_LATE,
	ANOTHERS,
};

static struct {
	bool on;
	struct connected *c;
	enum writer writer;
	/* what the kernel has told of it and zebra has not read: there, or gone */
	bool told[32];
	unsigned int n_told;
	/* the request that is out, and its answer once the kernel has got to it */
	uint32_t req;
	bool install, answered;
	/* what it was asked about, and with which length */
	struct prefix addr;
	uint8_t len;
	int error;
	struct zreq_track *track;
	/* the set is a vrrp set. If not, zebra may take the address off */
	bool vrrp, may_take;
	/* once a walk */
	bool renamed;
	const char *wrong;
} hand;

enum zebra_dplane_result __wrap_dplane_intf_addr_request(const struct interface *ifp,
							 const struct connected *ifc, bool install,
							 bool nodad, uint32_t req_id,
							 struct zreq_track *track)
{
	if (!hand.on)
		return ZEBRA_DPLANE_REQUEST_QUEUED;
	assert(ifp == hand.c->ifp && !hand.req);
	if (install && !hand.vrrp)
		hand.wrong = "zebra adds the address of a set that is no vrrp set";
	if (!install && !hand.vrrp && !hand.may_take)
		hand.wrong = "zebra takes off what it has not put there late";
	hand.req = req_id;
	hand.install = install;
	hand.addr = *ifc->address;
	hand.len = ifc->address->prefixlen;
	hand.answered = false;
	hand.track = zreq_track_carry(track);
	return ZEBRA_DPLANE_REQUEST_QUEUED;
}

uint32_t __wrap_dplane_ctx_get_req_id(const struct zebra_dplane_ctx *ctx)
{
	return hand.on ? hand.req : __real_dplane_ctx_get_req_id(ctx);
}

/* The kernel does it at once */
void __wrap_zebra_if_pd_set(struct interface *ifp, enum zebra_pd_set set)
{
	struct zebra_if *zif = ifp->info;

	if (set == ZEBRA_PD_SET_HOLD)
		SET_FLAG(zif->flags, ZIF_FLAG_PROTODOWN);
	else if (set != ZEBRA_PD_SET_KEEP)
		UNSET_FLAG(zif->flags, ZIF_FLAG_PROTODOWN);
}

bool __wrap_zebra_evpn_adv_vni_ready(vni_t vni)
{
	return true;
}

/* bgpd and vrrpd are connected */
static struct zserv client;

struct zserv *__wrap_zserv_find_client(uint8_t proto, unsigned short instance)
{
	return &client;
}

int __wrap_zserv_send_message(struct zserv *to, struct stream *msg)
{
	stream_free(msg);
	return 0;
}

/* the instances of bridge domains, for the case that needs some */
static struct zebra_evpn instances[2];
/* a bit for each that was told that the owner of a MAC is another one */
static unsigned int instances_told;
/* and what the delivery of the MAC in it was when it was told */
static enum zsvc_mac_delivery instances_delivery[2];

struct zebra_evpn *__wrap_zebra_evpn_lookup(vni_t vni)
{
	for (unsigned int i = 0; i < array_size(instances); i++)
		if (vni && instances[i].vni == vni)
			return &instances[i];
	return NULL;
}

void __wrap_zebra_evpn_rcv_owner_changed(struct zebra_evpn *zevpn, const struct ethaddr *mac,
					 const struct ipaddr *ip)
{
	instances_told |= 1u << (zevpn - instances);
	instances_delivery[zevpn - instances] = zsvc_vni_mac_delivery(zevpn->vni, mac);
}

/* ---- bridge domains on a bridge ---- */

#define HANDLE	(ZEBRA_TC_SVC_HANDLE_MIN | 0x10a)
#define HANDLE6 (ZEBRA_TC_SVC_HANDLE_MIN | 0x20a)
#define VNI	1010
#define VLAN	10

static struct interface *bridge, *svi;
static struct zsvc_vpls *vpls;

static void say(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	failed |= !ok;
}

static struct interface *dev_new(const char *name, enum zebra_iftype type, struct interface *link)
{
	static ifindex_t next_index = 20;
	struct interface *ifp = if_get_by_name(name, VRF_DEFAULT, VRF_DEFAULT_NAME);
	struct zebra_if *zif = ifp->info;

	if_set_index(ifp, next_index++);
	zebra_ns_link_ifp(zebra_ns_get(), ifp);
	zif->zif_type = type;
	zif->link = link;
	zif->link_ifindex = link ? link->ifindex : IFINDEX_INTERNAL;
	zebra_l2_upper_set(zif);
	SET_FLAG(ifp->status, ZEBRA_INTERFACE_ACTIVE);
	ifp->flags = IFF_UP | IFF_RUNNING | IFF_LOWER_UP;
	return ifp;
}

/* The kernel tells of the device: only its record hears it */
static void dev_told(struct interface *ifp)
{
	struct zebra_dplane_ctx *ctx = dplane_ctx_alloc();

	dplane_ctx_set_op(ctx, DPLANE_OP_INTF_INSTALL);
	dplane_ctx_set_status(ctx, ZEBRA_DPLANE_REQUEST_QUEUED);
	dplane_ctx_set_ifname(ctx, ifp->name);
	dplane_ctx_set_ifindex(ctx, ifp->ifindex);
	dplane_ctx_set_ifp_vrf_id(ctx, VRF_DEFAULT);
	dplane_ctx_set_ifp_family(ctx, AF_UNSPEC);
	dplane_ctx_set_ifp_zif_type(ctx, ((struct zebra_if *)ifp->info)->zif_type);
	dplane_ctx_set_ifp_flags(ctx, ifp->flags);
	zevpn_dev_intake(ctx);
	dplane_ctx_fini(&ctx);
}

static struct interface *svi_new(const char *name, vlanid_t vid)
{
	struct interface *ifp = dev_new(name, ZEBRA_IF_VLAN, bridge);

	((struct zebra_if *)ifp->info)->l2info.vl.vid = vid;
	zebra_l2_upper_set(ifp->info);
	return ifp;
}

/* A bridge domain without an IRB, on the bridge by a VXLAN device of its own */
static struct zsvc_vpls *vpls_new(const char *name, const char *vxlan, vni_t vni, vlanid_t vid)
{
	struct interface *ifp = dev_new(vxlan, ZEBRA_IF_VXLAN, NULL);
	struct zebra_if *zif = ifp->info;
	struct zsvc_vpls *bd = XCALLOC(MTYPE_ZSVC_VPLS, sizeof(*bd));

	zif->l2info.vxl.vni_info.iftype = ZEBRA_VXLAN_IF_VNI;
	zif->l2info.vxl.vni_info.vni.vni = vni;
	zif->l2info.vxl.vni_info.vni.access_vlan = vid;
	zebra_vxlan_if_vni_written(zif, &zif->l2info.vxl.vni_info.vni);
	zif->zif_slave_type = ZEBRA_IF_SLAVE_BRIDGE;
	zif->brslave_info.bridge_ifindex = bridge->ifindex;
	zif->brslave_info.br_if = bridge;

	strlcpy(bd->name, name, sizeof(bd->name));
	bd->svi_anycast = -1;
	darr_appendz(bd->domains)->vni = vni;
	zsvc_vni_ref(vni, bd);
	zsvc_vplss_add(&zsvc_vplss, bd);
	return bd;
}

static void filtering(bool on)
{
	((struct zebra_if *)bridge->info)->l2info.br.bridge.vlan_aware = on;
	zfdb_br_filtering_switched(bridge);
}

/* The time that the table of the bridge's rows has, in us */
static int64_t rows_now = 1000000;

static int64_t rows_clock(void *arg)
{
	return rows_now;
}

static void rows_new(void)
{
	static struct zfdb_br_calls calls;
	struct zfdb_table *table = zfdb_br_table();

	calls = *container_of(table->calls, struct zfdb_br_calls, base);
	calls.now = rows_clock;
	table->calls = &calls.base;
}

/* What zebra has asked of them, and the last request for another object before that */
static struct {
	struct zebra_dplane_ctx *ctx;
	uint32_t after;
} rows[16];
static unsigned int n_rows;
/* a row was asked for that no frame finds */
static bool rows_wrong;

void __wrap_dplane_tagged_enqueue(struct zebra_dplane_ctx **ctx)
{
	const struct zebra_if *zif = bridge->info;

	/* nobody waits for the others here */
	if (dplane_ctx_get_op(*ctx) != DPLANE_OP_FDB_BR_SET) {
		dplane_ctx_fini(ctx);
		return;
	}
	if (!dplane_ctx_get_fdb_br(*ctx)->key.vlan && zif->l2info.br.bridge.vlan_aware)
		rows_wrong = true;
	assert(n_rows < array_size(rows));
	rows[n_rows].ctx = *ctx;
	rows[n_rows++].after = zsvc_req_last;
	*ctx = NULL;
}

static void rows_reset(void)
{
	zfdb_br_device_ended(bridge->ifindex, zevpn_dev_live_incarnation(bridge->ifindex));
	while (n_rows)
		dplane_ctx_fini(&rows[--n_rows].ctx);
	rows_wrong = false;
}

/* The kernel tells of a filter of zebra's that drops the MAC */
static void filter_found(const struct interface *ifp, uint32_t handle, const struct ethaddr *mac)
{
	struct zebra_tc_filter f;
	struct zebra_tc_filter_event ev = { .read = true, .filter = &f.filter };

	zsvc_tc_filter_init(&f, ifp->ifindex, handle, mac, 0, NULL);
	(void)zsvc_tc_filter_event(&ev);
}

static struct zsvc_kobj *filter_at(const struct interface *ifp, uint32_t handle)
{
	struct zsvc_kobj key = { .kind = ZSVC_KF, .ifindex = ifp->ifindex, .handle = handle };

	return zsvc_kobj_find(&key);
}

/* Whether zebra has asked the kernel to take the filter out, and has no answer yet */
static bool filter_goes(const struct interface *ifp, uint32_t handle)
{
	const struct zsvc_kobj *o = filter_at(ifp, handle);

	return o && o->req.op && !o->op_want;
}

/* What is found by where it is, against a look at all of them */
static const char *missed;

static const char *not_found(void)
{
	size_t reals = 0, bound = 0, insts = 0;
	const struct zsvc_vrrp_inst *v;
	struct zsvc_real *r, *at;
	struct zsvc_delivery *d;
	struct zsvc_vpls *bd, *on;

	frr_each (zsvc_deliveries, &zsvc_deliveries, d)
		for (r = zsvc_real_next(d, NULL); r; r = zsvc_real_next(d, r), reals++) {
			for (at = zsvc_svi_real_next(r->svi, NULL); at && at != r;)
				at = zsvc_svi_real_next(r->svi, at);
			if (!at)
				return "a delivery by its SVI";
			for (at = zsvc_vlan_real_next(r->br, r->vid, NULL); at && at != r;)
				at = zsvc_vlan_real_next(r->br, r->vid, at);
			if (!at)
				return "a delivery by its bridge and VLAN";
			for (at = zsvc_dev_real_next(r->dev, NULL); at && at != r;)
				at = zsvc_dev_real_next(r->dev, at);
			if (!at || r->d != d || zsvc_real_is_cur(r) != (r == &d->cur))
				return "a delivery by its device";
		}
	frr_each (zsvc_vplss, &zsvc_vplss, bd) {
		if (bd->binding.state != ZSVC_SVI_RESOLVED || !bd->binding.svi_ifindex)
			continue;
		bound++;
		for (on = zsvc_svi_vpls_next(bd->binding.svi_ifindex, NULL); on && on != bd;)
			on = zsvc_svi_vpls_next(bd->binding.svi_ifindex, on);
		if (!on)
			return "a bridge domain by its SVI";
		for (on = zsvc_br_vpls_next(bd->binding.br_ifindex, NULL); on && on != bd;)
			on = zsvc_br_vpls_next(bd->binding.br_ifindex, on);
		if (!on)
			return "a bridge domain by its bridge";
	}
	/* an instance is told of the end of a device by the deliveries that have it */
	frr_each (zsvc_vrrp_insts_const, &zsvc_vrrp_insts, v) {
		if (!v->bind.bound || v->stale)
			continue;
		insts++;
		for (r = zsvc_dev_real_next(v->bind.device, NULL);
		     r && !(strmatch(r->d->vpls, v->key.vpls) && r->svi == v->bind.parent);)
			r = zsvc_dev_real_next(v->bind.device, r);
		if (!r)
			return "the delivery of an instance by its device";
	}
	if (zsvc_svi_reals_count(&zsvc_svi_reals) != reals ||
	    zsvc_br_reals_count(&zsvc_br_reals) != reals ||
	    zsvc_dev_reals_count(&zsvc_dev_reals) != reals || insts > reals)
		return "as many deliveries as there are";
	if (zsvc_svi_vplss_count(&zsvc_svi_vplss) != bound ||
	    zsvc_br_vplss_count(&zsvc_br_vplss) != bound)
		return "as many bridge domains as are bound";
	return NULL;
}

static void pass(void)
{
	missed = missed ?: not_found();
	zsvc_irb_devices_run(NULL);
	missed = missed ?: not_found();
}

static void services_reset(void)
{
	struct zsvc_delivery *d;
	struct zsvc_vrrp_inst *v;
	struct zsvc_dev_wish *w;
	struct zsvc_kobj *o;

	while ((d = zsvc_deliveries_first(&zsvc_deliveries)))
		zsvc_delivery_free(d);
	while ((o = zsvc_kobjs_first(&zsvc_kobjs)))
		zsvc_kobj_free(o);
	while ((v = zsvc_vrrp_insts_first(&zsvc_vrrp_insts)))
		zsvc_vrrp_inst_free(v);
	while ((w = zsvc_dev_wishes_first(&zsvc_dev_wishes)))
		zsvc_dev_wish_free(w);
	rows_reset();
	zsvc_vpls_bind(vpls, &(struct zsvc_binding){ .state = ZSVC_SVI_NO_VXLAN });
	zrouter.mgmt_config_ready = false;
	filters_known = false;
}

/* ---- the bridge begins to filter by VLAN ---- */

#define N_BDS	    2
#define FILTERS_MAX 8
/* the steps of a walk */
#define STEPS 6

/* The gateway's MAC on the bridge, and on the SVI that a bridge domain gets */
static struct interface *on_bridge;
static struct {
	struct zsvc_vpls *vpls;
	struct interface *svi;
	struct interface *dev;
	/* its set's address on either device, of the family of the case and of both */
	struct connected *addrs[2];
	struct connected *addrs4[2], *addrs6[2];
} bds[N_BDS];
static const struct ethaddr plain_mac = { { 0x02, 0x00, 0x00, 0x00, 0x20, 0x0a } };
static const struct ethaddr vrrp_mac6 = { { 0x00, 0x00, 0x5e, 0x00, 0x02, 0x0a } };

/* a case, and what the kernel has in it */
static struct {
	struct ethaddr mac;
	unsigned int n;
	/* the sets are vrrp sets, not external-vrrp ones */
	bool vrrp;
	int family;
	/* the filter on the bridge is one of an earlier zebra */
	bool left;
	/* the SVI of the second bridge domain comes later */
	bool late;

	bool serves[N_BDS];
	/* its set lets a backup route for the MAC */
	bool standby[N_BDS];
	/* its set was taken away */
	bool gone[N_BDS];
	/* it stands by or serves as it did before the switch */
	bool constant[N_BDS];
	/* it stood by before the switch, and the frames were dropped since */
	bool guarded[N_BDS];
	/* it announces the MAC at the new place, after it did not */
	bool withdrawn[N_BDS], anew[N_BDS];
	/* the kernel has refused something */
	bool refused;
	/* what it goes on refusing (REFUSES_*) */
	unsigned int mood;
	/* what a pass has asked for too early */
	const char *early;

	struct {
		ifindex_t ifindex;
		uint32_t handle;
		struct ethaddr mac;
	} filters[FILTERS_MAX];
	unsigned int n_filters;
	/* the bridge's own entry of the MAC, without a VLAN and in each */
	bool entries[1 + N_BDS];
} kernel;

static void kernel_filter(ifindex_t ifindex, uint32_t handle, const struct ethaddr *mac)
{
	unsigned int i;

	for (i = 0; i < kernel.n_filters; i++)
		if (kernel.filters[i].ifindex == ifindex && kernel.filters[i].handle == handle)
			break;
	if (mac) {
		assert(i < FILTERS_MAX);
		kernel.filters[i].ifindex = ifindex;
		kernel.filters[i].handle = handle;
		kernel.filters[i].mac = *mac;
		kernel.n_filters = MAX(kernel.n_filters, i + 1);
	} else if (i < kernel.n_filters)
		kernel.filters[i] = kernel.filters[--kernel.n_filters];
}

static bool kernel_drops(const struct interface *ifp)
{
	for (unsigned int i = 0; i < kernel.n_filters; i++)
		if (kernel.filters[i].ifindex == ifp->ifindex &&
		    !memcmp(&kernel.filters[i].mac, &kernel.mac, ETH_ALEN))
			return true;
	return false;
}

static unsigned int entry_at(vlanid_t vid)
{
	return vid ? vid - VLAN + 1 : 0;
}

static void entry_becomes(unsigned int at, bool in)
{
	if (kernel.entries[at] == in)
		return;
	kernel.entries[at] = in;
	/* its message is read before the answer to the request */
	zfdb_gw_entry_heard(bridge, at ? VLAN + at - 1 : 0, &kernel.mac, in);
}

/* Without a VLAN it is one more in each of the bridge */
static void kernel_entry(vlanid_t vid, bool in)
{
	entry_becomes(entry_at(vid), in);
	for (unsigned int i = 0; !vid && i < N_BDS; i++)
		entry_becomes(1 + i, in);
}

/* The oldest operation on a row of the bridge. lost: what came of it is not known */
static void row_answers(int error, bool lost)
{
	struct zebra_dplane_ctx *ctx = rows[0].ctx;
	struct dplane_fdb_br *row = dplane_ctx_get_fdb_br(ctx);
	const bool *entry = &kernel.entries[entry_at(row->key.vlan)];
	struct zfdb_br_result result = { .outcome = ZFDB_BR_NO_ROW };

	assert(row->key.ifindex == bridge->ifindex &&
	       !memcmp(&row->key.mac, &kernel.mac, ETH_ALEN));
	memmove(rows, rows + 1, --n_rows * sizeof(rows[0]));
	switch (row->op.gateway) {
	case ZFDB_GW_ASK_ON:
		if (!error)
			kernel_entry(row->key.vlan, true);
		else if (!*entry)
			result.own_err = error;
		break;
	case ZFDB_GW_ASK_OFF:
		if (*entry && error)
			result.own_err = error;
		else if (*entry || !row->key.vlan)
			kernel_entry(row->key.vlan, false);
		break;
	case ZFDB_GW_ASK_LEAVE:
	case ZFDB_GW_ASK_NOTHING:
		break;
	}
	if (lost) {
		result = (struct zfdb_br_result){
			.outcome = ZFDB_BR_NOT_KNOWN,
			.err = error ?: EIO,
		};
	} else if (*entry)
		result.outcome = row->op.gateway == ZFDB_GW_ASK_NOTHING ? ZFDB_BR_LEFT
									: ZFDB_BR_OWN_ENTRY;
	row->op.result = result;
	zevpn_req_route(ctx);
	dplane_ctx_fini(&ctx);
}

static void kernel_address(const struct zsvc_kobj *o)
{
	for (unsigned int i = 0; i < N_BDS; i++)
		for (unsigned int k = 0; k < 2; k++) {
			struct connected *c = bds[i].addrs[k];

			if (c->ifp->ifindex != o->ifindex || !prefix_same(c->address, &o->addr))
				continue;
			if (o->op_want)
				SET_FLAG(c->conf, ZEBRA_IFC_REAL);
			else
				UNSET_FLAG(c->conf, ZEBRA_IFC_REAL);
		}
}

/* The kernel does what it was asked first, or refuses it. False: it is asked nothing */
enum refuses {
	REFUSES_ENTRY_IN = 1,
	REFUSES_ENTRY_OUT = 2,
	REFUSES_FILTER_IN = 4,
	REFUSES_FILTER_OUT = 8,
	/* the filter on the bridge under the SVIs */
	REFUSES_OLD_FILTER_OUT = 16,
	REFUSES_ALL = 32,
	/* that an address goes: no walk has it */
	REFUSES_ADDRESS_OUT = 64,
};
/* the answer goes by kernel.mood */
#define BY_MOOD -1

/* o: a filter or an address. NULL: the oldest operation on a row of the bridge */
static int mood_error(const struct zsvc_kobj *o)
{
	unsigned int bit = 0;

	if (!o) {
		enum zfdb_gw_ask ask = dplane_ctx_get_fdb_br(rows[0].ctx)->op.gateway;

		bit = ask == ZFDB_GW_ASK_ON    ? REFUSES_ENTRY_IN
		      : ask == ZFDB_GW_ASK_OFF ? REFUSES_ENTRY_OUT
					       : 0;
	} else if (o->kind == ZSVC_KF && o->op_want)
		bit = REFUSES_FILTER_IN;
	else if (o->kind == ZSVC_KF && kernel_drops(zsvc_if_lookup(o->ifindex)))
		bit = o->ifindex == bridge->ifindex ? REFUSES_OLD_FILTER_OUT : REFUSES_FILTER_OUT;
	else if (o->kind == ZSVC_KA && !o->op_want)
		bit = REFUSES_ADDRESS_OUT;
	return kernel.mood & bit ? EBUSY : 0;
}

static bool kernel_answers(int error)
{
	struct zsvc_kobj *first = NULL, *o;

	frr_each (zsvc_kobjs, &zsvc_kobjs, o)
		if (o->req.op && (!first || o->req.op < first->req.op) &&
		    !(hand.on && o->kind == ZSVC_KA))
			first = o;
	if (!first && !n_rows)
		return false;
	if (n_rows && (!first || rows[0].after < first->req.op))
		first = NULL;
	if (error == BY_MOOD)
		error = mood_error(first);
	kernel.refused = kernel.refused || error;
	if (!first) {
		row_answers(error, false);
		return true;
	}
	if (!error && first->kind == ZSVC_KF)
		kernel_filter(first->ifindex, first->handle,
			      first->op_want ? &first->op_mac : NULL);
	if (!error && first->kind == ZSVC_KA)
		kernel_address(first);
	zsvc_kobj_result(first, error);
	return true;
}

static const struct zsvc_delivery *delivery_of(unsigned int bd);

static bool bridge_filters(void)
{
	return ((const struct zebra_if *)bridge->info)->l2info.br.bridge.vlan_aware;
}

/* On one SVI the sets of one MAC have one device: whether one of them serves on it */
static bool device_serves(ifindex_t dev)
{
	for (unsigned int i = 0; i < kernel.n; i++) {
		const struct zsvc_delivery *d = delivery_of(i);

		if (d && d->bound && d->cur.dev == dev && d->goal == ZSVC_GOAL_SERVING)
			return true;
	}
	return false;
}

/* What a pass may not ask for behind the request before, where a backup may route */
static const char *standby_early(uint32_t before)
{
	const struct zsvc_kobj *o;

	for (unsigned int i = 0; i < kernel.n; i++) {
		const struct zsvc_delivery *d = delivery_of(i);
		const struct zfdb_gw *e = d ? zsvc_real_e(&d->cur, &d->mac) : NULL;

		if (!kernel.standby[i] || !d || !d->bound)
			continue;
		frr_each (zsvc_kobjs_const, &zsvc_kobjs, o) {
			if (o->req.op <= before)
				continue;
			if (o->kind == ZSVC_KA && o->ifindex == d->cur.dev && o->op_want &&
			    d->goal != ZSVC_GOAL_SERVING &&
			    prefix_same(&o->addr, bds[i].addrs[0]->address))
				return "a backup asks for an address of the set";
			if (o->kind != ZSVC_KF || o->op_want)
				continue;
			if (o->ifindex == bridge->ifindex && bridge_filters() && !d->filter_due)
				return "the old filter goes before each has its own";
			if (o == zsvc_real_f(&d->cur) && d->goal == ZSVC_GOAL_FORWARDING &&
			    !(o->error && !o->error_want) && (!e || e->known != ZFDB_GW_IN))
				return "the filter goes before the entry is in";
		}
		if (d->goal != ZSVC_GOAL_SERVING && d->cur.dev && !device_serves(d->cur.dev) &&
		    !ZEBRA_IF_IS_PROTODOWN((struct zebra_if *)zsvc_if_lookup(d->cur.dev)->info))
			return "the device of a backup is let go";
	}
	return NULL;
}

/* A pass, and the pause of what was refused is over */
static void pass_later(void)
{
	uint32_t before = zsvc_req_last;
	struct zsvc_kobj *o;

	frr_each (zsvc_kobjs, &zsvc_kobjs, o)
		o->retry_at = 0;
	rows_now += 60 * 1000000;
	zfdb_table_turn(zfdb_br_table());
	zfdb_table_send_due(zfdb_br_table());
	pass();
	kernel.early = kernel.early ?: standby_early(before);
}

/* vrrpd tells of the binding it has. False: it has none now */
static bool elects(unsigned int bd, bool master)
{
	const struct zsvc_anycast *set = &bds[bd].vpls->anycasts[0];
	struct zapi_svc_vrrp_state st = {
		.state = master ? ZAPI_SVC_VRRP_MASTER : ZAPI_SVC_VRRP_BACKUP,
	};
	const struct zsvc_vrrp_inst *inst;

	zsvc_vrrp_key(&st.key, set, kernel.family);
	inst = zsvc_vrrp_inst_find(&st.key);
	if (!inst || !inst->bind.bound)
		return false;
	st.generation = inst->bind.generation;
	zsvc_vrrp_state_report(&client, &st);
	return true;
}

static void serves(unsigned int bd, bool on)
{
	kernel.serves[bd] = on;
	for (unsigned int i = 0; i < 2; i++)
		if (on)
			SET_FLAG(bds[bd].addrs[i]->conf, ZEBRA_IFC_REAL);
		else
			UNSET_FLAG(bds[bd].addrs[i]->conf, ZEBRA_IFC_REAL);
}

static const struct zsvc_delivery *delivery_of(unsigned int bd)
{
	return zsvc_delivery_find(bds[bd].vpls, &kernel.mac);
}

/*
 * Whether the node routes what the bridge domain sends to the MAC: it is the
 * master, or a backup that may and can, and vrrpd has said so
 */
static bool routes(unsigned int bd)
{
	char why[160];

	return kernel.serves[bd] ||
	       (kernel.standby[bd] && !(kernel_rp_filter && kernel.family == AF_INET) &&
		zsvc_vrrp_state(&bds[bd].vpls->anycasts[0], kernel.family, why, sizeof(why)) ==
			ZSVC_VRRP_BACKUP);
}

/* Whether a filter drops the frames of the bridge domain on their way */
static bool drops(unsigned int bd)
{
	return kernel_drops(bridge) || (bridge_filters() && kernel_drops(bds[bd].svi));
}

static bool announces(unsigned int bd)
{
	const struct zsvc_delivery *d = delivery_of(bd);

	return d && zsvc_delivery_state(d) == ZSVC_MAC_READY;
}

/* Whether zebra waits for an answer about a filter on ifp. in: only one that comes */
static bool filter_asked(const struct interface *ifp, bool in)
{
	const struct zsvc_kobj *o;

	frr_each (zsvc_kobjs_const, &zsvc_kobjs, o)
		if (o->kind == ZSVC_KF && o->ifindex == ifp->ifindex && o->req.op &&
		    (!in || o->op_want))
			return true;
	return false;
}

/*
 * The bridge domain of a vrrp set has another SVI: its virtual router begins
 * anew there, and the node stands by until vrrpd says that it is the master.
 */
static void vrrp_serves(void)
{
	char why[160];

	for (unsigned int i = 0; i < kernel.n && kernel.vrrp; i++) {
		bool on = zsvc_vrrp_master(&bds[i].vpls->anycasts[0], kernel.family, why,
					   sizeof(why));

		if (on != kernel.serves[i])
			kernel.constant[i] = false;
		kernel.serves[i] = on;
	}
}

/*
 * A node that stood by drops the frames until it can take them: what it has on
 * its device and the bridge's own entry come first, whatever place the filter
 * is at. And one that serves all the time announces the MAC anew once.
 */
static const char *order_wrong(unsigned int bd)
{
	bool in = kernel.entries[bridge_filters() ? 1 + bd : 0] &&
		  CHECK_FLAG(bds[bd].addrs[bridge_filters()]->conf, ZEBRA_IFC_REAL);

	/*
	 * An earlier zebra's goes with the first request where the node serves. The
	 * entry is asked for before it, a refused one comes later: until then the
	 * device takes the frames and the bridge floods them too.
	 */
	if (kernel.left && kernel.refused)
		kernel.guarded[bd] = false;
	if (kernel.guarded[bd] && !drops(bd)) {
		if (!in)
			return "a filter goes before the addresses and the own entry are in";
		kernel.guarded[bd] = false;
	}
	if (!kernel.constant[bd] || !kernel.serves[bd] || kernel.refused)
		return NULL;
	if (announces(bd)) {
		kernel.anew[bd] = kernel.withdrawn[bd];
		return NULL;
	}
	kernel.withdrawn[bd] = true;
	return kernel.anew[bd] ? "a node that serves withdraws the MAC once more" : NULL;
}

/* What holds at each moment behind the switch */
static const char *moment_wrong(void)
{
	bool all_serve = true;

	vrrp_serves();
	if (rows_wrong)
		return "a row is asked for that no frame finds";
	if (kernel.early)
		return kernel.early;

	for (unsigned int i = 0; i < kernel.n; i++) {
		const char *why;

		if (kernel.gone[i])
			continue;
		if (kernel.standby[i] && announces(i) && delivery_of(i)->goal != ZSVC_GOAL_SERVING)
			return "a backup announces the MAC";
		why = order_wrong(i);
		if (why)
			return why;
		all_serve = all_serve && kernel.serves[i] && kernel.constant[i];
		if (announces(i) && drops(i))
			return "a node announces the MAC and drops its frames";
		if (announces(i) && (filter_asked(bridge, false) ||
				     (bridge_filters() && filter_asked(bds[i].svi, false))))
			return "a node announces the MAC and has no answer about a filter";
		/* an SVI that comes later has no filter before zebra hears of it */
		if (!kernel.serves[i] && kernel.constant[i] && !(kernel.late && i == 1) &&
		    !drops(i))
			return "a node that stands by takes the frames for the MAC";
	}
	if (all_serve && !kernel.left && (kernel_drops(bridge) || filter_asked(bridge, true)))
		return "a node that serves drops the frames on the bridge";
	return NULL;
}

/* The same where the bridge is the SVI. Of two sets with one MAC the first decides */
static const char *one_svi_wrong(void)
{
	bool on = kernel.serves[0];
	/* a backup leaves it to the master where two bridge domains have the MAC */
	bool takes = kernel.n > 1 ? on : routes(0);

	for (unsigned int i = 1; i < kernel.n; i++)
		if (kernel.serves[i] != on)
			return NULL;
	for (unsigned int i = 0; i < kernel.n; i++) {
		if (announces(i) != on)
			return on ? "a node that serves announces nothing"
				  : "a node that stands by announces the MAC";
		if (kernel.vrrp && !!CHECK_FLAG(bds[i].addrs[0]->conf, ZEBRA_IFC_REAL) != on)
			return "the addresses on the device are not as the node";
		if (kernel.vrrp && !ZEBRA_IF_IS_PROTODOWN((struct zebra_if *)bds[i].dev->info))
			return "the device above the bridge is not held down";
	}
	if (kernel_drops(bridge) == takes)
		return "the filter of the SVI is not as the node";
	if (kernel.entries[0] != takes)
		return "the bridge's own entry is not as the node";
	if (kernel.vrrp && !ZEBRA_IF_IS_PROTODOWN((struct zebra_if *)on_bridge->info) != on)
		return "the device is not as the node";
	return NULL;
}

/* What is there once nothing happens any more */
static const char *end_wrong(void)
{
	bool quiet = false;

	for (unsigned int n = 0; n < 16 && !quiet; n++) {
		const char *why;

		pass_later();
		quiet = true;
		do {
			why = moment_wrong();
			if (why)
				return why;
		} while (kernel_answers(0) && !(quiet = false));
	}
	if (!quiet)
		return "zebra asks the kernel without an end";
	if (!bridge_filters())
		return one_svi_wrong();
	if (kernel_drops(bridge))
		return "a filter stays on the bridge";
	for (unsigned int i = 0; i < kernel.n; i++) {
		if (!if_is_operative(bds[i].svi))
			continue;
		if (kernel.gone[i]) {
			if (kernel_drops(bds[i].svi) || kernel.entries[1 + i])
				return "something stays of a set that has gone";
			continue;
		}
		if (announces(i) != kernel.serves[i])
			return kernel.serves[i] ? "a node that serves announces nothing"
						: "a node that stands by announces the MAC";
		if (kernel_drops(bds[i].svi) == routes(i))
			return "the filter of the SVI is not as the node";
		if (kernel.entries[1 + i] != routes(i))
			return "the bridge's own entry is not as the node";
		if (kernel.vrrp) {
			/* the old place stays for its device, if zebra has seen that there */
			if (!kernel.left &&
			    !ZEBRA_IF_IS_PROTODOWN((struct zebra_if *)on_bridge->info))
				return "the device on the bridge is not held down";
			if (CHECK_FLAG(bds[i].addrs[0]->conf, ZEBRA_IFC_REAL))
				return "the device on the bridge has an address of the set";
			if (!!CHECK_FLAG(bds[i].addrs[1]->conf, ZEBRA_IFC_REAL) != kernel.serves[i])
				return "the addresses on the device are not as the node";
		} else if (darr_len(delivery_of(i)->retired))
			return "the old place is never forgotten";
	}
	return NULL;
}

/*
 * What is there while the kernel goes on refusing the same. A bridge domain that
 * may route as a backup draws no frames that it drops, and keeps one of the two
 * places where they do not get lost.
 */
static const char *refused_wrong(void)
{
	const char *why = NULL;

	for (unsigned int n = 0; n < 12; n++) {
		pass_later();
		while (!kernel.early && kernel_answers(BY_MOOD))
			;
		if (kernel.early)
			return kernel.early;
	}
	vrrp_serves();
	for (unsigned int i = 0; i < kernel.n && !why; i++) {
		const struct zsvc_delivery *d = delivery_of(i);
		bool entry = kernel.entries[bridge_filters() ? 1 + i : 0];

		if (!kernel.standby[i] || kernel.serves[i] || !d || !d->bound || kernel.gone[i] ||
		    !if_is_operative(bds[i].svi) || (!bridge_filters() && kernel.n > 1))
			continue;
		if (entry && !(kernel.mood & REFUSES_ENTRY_OUT) &&
		    (drops(i) || d->goal == ZSVC_GOAL_CLOSED))
			why = "a node draws frames that it does not route";
		else if (!entry && !drops(i) && !(kernel.mood & REFUSES_FILTER_IN))
			why = "a node has neither the entry nor the filter";
	}
	return why;
}

enum step {
	S_PASS,
	S_ANSWER,
	S_REFUSE,
	/* a node that serves stands by, or the other way round */
	S_TURN,
	S_TURN_SECOND,
	S_SVI_COMES,
	S_FIRST_GOES,
	S_RP_FILTER,
	STEP_MAX,
};

static const char *const step_names[] = {
	"pass",
	"answer",
	"refusal",
	"the first turns",
	"the second turns",
	"the second SVI comes",
	"the first set goes",
	"the reverse path filter changes",
};

/* False: it cannot be now */
static bool step_do(enum step step)
{
	unsigned int bd = step == S_TURN_SECOND;

	switch (step) {
	case S_PASS:
		pass_later();
		return true;
	case S_ANSWER:
		return kernel_answers(0);
	case S_REFUSE:
		return kernel_answers(EBUSY);
	case S_TURN:
	case S_TURN_SECOND:
		if (bd >= kernel.n || kernel.gone[bd])
			return false;
		/* its filter goes, asked for while it served */
		if (kernel.serves[bd])
			kernel.guarded[bd] = false;
		if (kernel.vrrp)
			/* a virtual router that began anew says "backup" first */
			return elects(bd,
				      !kernel.serves[bd] && (!kernel.standby[bd] || routes(bd)));
		/* on one SVI the filter of one is in the way of the other */
		for (unsigned int i = 0; i < kernel.n; i++)
			if (i == bd || !bridge_filters())
				kernel.constant[i] = false;
		serves(bd, !kernel.serves[bd]);
		return true;
	case S_SVI_COMES:
		if (if_is_operative(bds[1].svi))
			return false;
		SET_FLAG(bds[1].svi->flags, IFF_UP | IFF_RUNNING);
		return true;
	case S_FIRST_GOES:
		/* where a set has the setting, the other bridge domain has to be looked after */
		if (kernel.gone[0] || kernel.n < N_BDS ||
		    !(kernel.standby[0] || kernel.standby[1]) || !bridge_filters())
			return false;
		kernel.gone[0] = true;
		bds[0].vpls->vrrp_sets = 0;
		return true;
	case S_RP_FILTER:
		if (!kernel.standby[0] && !kernel.standby[1])
			return false;
		kernel_rp_filter = !kernel_rp_filter;
		return true;
	case STEP_MAX:
		break;
	}
	return false;
}

/* serving: a bit for each bridge domain */
struct start {
	const struct ethaddr *mac;
	unsigned int n;
	unsigned int serving;
	bool left;
	bool late;
	bool vrrp;
	/* it has filtered, now it ends that */
	bool back;
	bool ipv6;
	/* a bit for each bridge domain whose set lets a backup route */
	unsigned int standby;
};

/* The kernel and zebra as they are when the bridge begins to filter */
static void begin(const struct start *s)
{
	uint32_t handle = !zsvc_mac_vrrp(s->mac) ? ZSVC_TC_HANDLE_OTHER
			  : s->ipv6		 ? HANDLE6
						 : HANDLE;

	services_reset();
	memset(&kernel, 0, sizeof(kernel));
	kernel_rp_filter = 0;
	kernel.mac = *s->mac;
	kernel.n = s->n;
	kernel.left = s->left;
	kernel.late = s->late;
	kernel.vrrp = s->vrrp;
	kernel.family = s->ipv6 ? AF_INET6 : AF_INET;
	UNSET_FLAG(((struct zebra_if *)on_bridge->info)->flags, ZIF_FLAG_PROTODOWN);
	memcpy(on_bridge->hw_addr, s->mac, ETH_ALEN);
	for (unsigned int i = 0; i < N_BDS; i++) {
		memcpy(bds[i].dev->hw_addr, s->mac, ETH_ALEN);
		bds[i].addrs[0] = s->ipv6 ? bds[i].addrs6[0] : bds[i].addrs4[0];
		bds[i].addrs[1] = s->ipv6 ? bds[i].addrs6[1] : bds[i].addrs4[1];
		bds[i].vpls->anycasts[0].has4 = !s->ipv6;
		bds[i].vpls->anycasts[0].has6 = s->ipv6;
		bds[i].vpls->anycasts[0].mac4 = *s->mac;
		bds[i].vpls->anycasts[0].mac6 = *s->mac;
		bds[i].vpls->anycasts[0].redundancy = s->vrrp ? ZSVC_VRRP : ZSVC_EXTERNAL_VRRP;
		kernel.standby[i] = s->standby & (1 << i);
		bds[i].vpls->anycasts[0].standby_forwarding = kernel.standby[i];
		bds[i].vpls->external_sets = i < s->n && !s->vrrp;
		bds[i].vpls->vrrp_sets = i < s->n && s->vrrp;
		UNSET_FLAG(((struct zebra_if *)bds[i].dev->info)->flags, ZIF_FLAG_PROTODOWN);
		serves(i, !s->vrrp && s->serving & (1 << i));
	}
	if (s->late)
		UNSET_FLAG(bds[1].svi->flags, IFF_UP | IFF_RUNNING);
	else
		SET_FLAG(bds[1].svi->flags, IFF_UP | IFF_RUNNING);
	zrouter.mgmt_config_ready = true;
	filters_known = true;

	filtering(s->left);
	if (s->left) {
		kernel_filter(bridge->ifindex, handle, s->mac);
		filter_found(bridge, handle, s->mac);
	}
}

/* zebra does what it has to on the bridge without filtering. Else what is wrong */
static const char *settle(const struct start *s)
{
	bool elected = !s->vrrp;

	while (true) {
		pass();
		vrrp_serves();
		for (unsigned int i = 0; i < s->n; i++) {
			if (!announces(i))
				continue;
			if (kernel_drops(bridge))
				return "a node announces the MAC and drops its frames";
			if (filter_asked(bridge, false))
				return "a node announces the MAC and has no answer about a filter";
		}
		if (kernel_answers(0))
			continue;
		if (elected)
			return NULL;
		for (unsigned int i = 0; i < s->n; i++)
			(void)elects(i, s->serving & (1 << i));
		elected = true;
	}
}

/* What a backup of the first bridge domain shows, NULL: no reason */
/* The show's one text on the first set, "" if it has none */
static const char *detail_shown(void)
{
	static char text[1300];
	struct nb_cb_get_elem_args args = {
		.xpath = "/state-detail",
		.list_entry = &bds[0].vpls->anycasts[0],
	};
	struct yang_data *data = zsvc_anycast_vrrp_state_detail_get_elem(&args);

	strlcpy(text, data ? data->value : "", sizeof(text));
	if (data)
		yang_data_free(data);
	return text;
}

static bool standby_shows(const char *state, const char *reason)
{
	const struct zsvc_anycast *set = &bds[0].vpls->anycasts[0];
	const char *text = detail_shown();
	enum zsvc_standby is;
	char buf[640];
	bool ok;

	is = zsvc_standby_state(bds[0].vpls, set, false, buf, sizeof(buf));
	ok = !strcmp(zsvc_standby_names[is], state) && !!text[0] == !!reason &&
	     (!reason || (strstr(text, reason) && !strncmp(text, "IPv4: ", 6)));
	if (!ok)
		printf("shown: %s, %s, not %s, %s\n", zsvc_standby_names[is], text, state,
		       reason ?: "-");
	return ok;
}

/* Passes and answers until there is nothing more to it. The kernel goes on refusing mood */
static void standby_goes_on(unsigned int mood)
{
	kernel.mood = mood;
	for (unsigned int i = 0; i < 6; i++) {
		pass_later();
		while (kernel_answers(BY_MOOD))
			;
	}
}

static void standby_shown(void)
{
	static const struct start s = { .mac = &addr, .n = 1, .vrrp = true, .standby = 1 };
	struct zsvc_anycast *set = &bds[0].vpls->anycasts[0];
	/* the bridge is the SVI here */
	const unsigned int filter_stays = REFUSES_OLD_FILTER_OUT;

	begin(&s);
	say("a backup that routes", !settle(&s) && standby_shows("forwarding", NULL) &&
					    kernel.entries[0] && !kernel_drops(bridge));
	set->standby_forwarding = false;
	standby_goes_on(0);
	say("a backup without the setting",
	    standby_shows("closed", NULL) && !kernel.entries[0] && kernel_drops(bridge));
	set->standby_forwarding = true;
	pass_later();
	say("a backup on its way", standby_shows("opening", NULL));
	standby_goes_on(0);

	kernel_rp_filter = 2;
	standby_goes_on(0);
	say("a backup behind a reverse path filter",
	    standby_shows("blocked", "net.ipv4.conf.all.rp_filter is 2") && kernel_drops(bridge));
	kernel_rp_filter = -1;
	event_cancel(&zsvc_retry_ev);
	zsvc_retry_at = 0;
	standby_goes_on(0);
	say("a reverse path filter that cannot be read",
	    standby_shows("blocked", "net.ipv4.conf.all.rp_filter cannot be read") &&
		    zsvc_retry_ev);
	kernel_rp_filter = 0;

	standby_goes_on(REFUSES_ENTRY_IN);
	say("a backup whose entry is refused",
	    standby_shows("blocked", "refused the bridge's own entry") && kernel_drops(bridge));
	standby_goes_on(filter_stays);
	say("a backup whose filter does not go",
	    standby_shows("blocked", "the kernel refused the drop filter") && !kernel.entries[0]);
	standby_goes_on(0);
	say("a backup that is let", standby_shows("forwarding", NULL));

	kernel_rp_filter = 1;
	standby_goes_on(REFUSES_FILTER_IN);
	say("a backup that cannot route and gets no filter",
	    standby_shows("blocked", "; the kernel refused the drop filter") && !kernel.entries[0]);
	kernel_rp_filter = 0;
	kernel.mood = 0;
}

/* ---- one set ---- */

/* Whether the show's one text on the set has each of these, and not the other */
static bool detail_has(const char *const want[2], const char *other)
{
	const char *text = detail_shown();
	bool ok = strstr(text, want[0]) && strstr(text, want[1]) && !(other && strstr(text, other));

	if (!ok)
		printf("shown: %s\n", text);
	return ok;
}

/* Whether a message about the reverse path filter of all devices starts a pass */
static bool rp_filter_starts_pass(void)
{
	bool starts;

	event_cancel(&zsvc_irb_devices_ev);
	zebra_services_rp_filter_told(DPLANE_NETCONF_IFINDEX_ALL);
	starts = zsvc_irb_devices_ev != NULL;
	event_cancel(&zsvc_irb_devices_ev);
	return starts;
}

/* Whether the show names the IPv4 address under IPv4 alone, the IPv6 one under IPv6 */
static bool families_told_apart(void)
{
	char text[1300];
	char *ipv6;
	bool ok = false;

	strlcpy(text, detail_shown(), sizeof(text));
	ipv6 = strstr(text, "; IPv6: ");
	if (ipv6) {
		*ipv6++ = '\0';
		ok = strstr(text, "10.0.0.1/") && !strstr(text, "2001:db8::1/") &&
		     strstr(ipv6, "2001:db8::1/") && !strstr(ipv6, "10.0.0.1/");
	}
	if (!ok)
		printf("shown: %s, %s\n", text, ipv6 ?: "-");
	return ok;
}

/* What is shown where more than one thing is to be told */
static void standby_shown_together(void)
{
	static const struct start one = { .mac = &addr, .n = 1, .vrrp = true, .standby = 1 };
	static const struct start two = { .mac = &addr, .n = 2, .vrrp = true, .standby = 3 };
	struct zsvc_anycast *set = &bds[0].vpls->anycasts[0];
	struct zsvc_delivery *other;
	ifindex_t svi_of_other;

	begin(&one);
	(void)settle(&one);
	say("a backup goes by the reverse path filter", rp_filter_starts_pass());
	(void)elects(0, true);
	standby_goes_on(0);
	say("a master does not go by the reverse path filter",
	    announces(0) && !rp_filter_starts_pass());

	/* the address stays on the device of a backup that cannot route either */
	(void)elects(0, false);
	kernel_rp_filter = 2;
	standby_goes_on(REFUSES_ADDRESS_OUT);
	say("a blocked backup with an address that stays",
	    detail_has((const char *const[]){ "rp_filter is 2", "10.0.0.1/32" }, NULL));
	/* no device has the MAC of the other family, so that one is in initialize */
	set->has6 = true;
	set->mac6 = vrrp_mac6;
	say("a blocked family beside one in initialize",
	    detail_has((const char *const[]){ "IPv4: net.ipv4.conf.all.rp_filter is 2",
					      "IPv6: no device with MAC" },
		       NULL));
	set->standby_forwarding = false;
	say("without the setting the family in initialize is told of alone",
	    detail_has((const char *const[]){ "no device with MAC", "" }, "IPv"));
	kernel_rp_filter = 0;

	/* one MAC for both families, IPv6 elects */
	begin(&one);
	set->has6 = set->vrrp_ipv4_over_ipv6 = true;
	kernel.family = AF_INET6;
	(void)settle(&one);
	(void)elects(0, true);
	standby_goes_on(0);
	(void)elects(0, false);
	standby_goes_on(REFUSES_ADDRESS_OUT);
	say("one MAC, each family with its own address that stays",
	    detail_has((const char *const[]){ "IPv4: the kernel refused", "; IPv6: the kernel" },
		       NULL) &&
		    families_told_apart());
	set->vrrp_ipv4_over_ipv6 = false;

	begin(&two);
	(void)settle(&two);
	say("two bridge domains with one MAC on one SVI",
	    detail_has((const char *const[]){ "another bridge domain has", "on the same SVI" },
		       NULL));
	other = (struct zsvc_delivery *)delivery_of(1);
	svi_of_other = other->cur.svi;
	other->cur.svi = bds[1].svi->ifindex;
	say("two bridge domains with one MAC in one VLAN of the bridge",
	    detail_has((const char *const[]){ "another bridge domain has",
					      "on the same bridge and VLAN" },
		       "same SVI"));
	other->cur.svi = svi_of_other;
	kernel.mood = 0;
}

static const struct start one_serves = { &addr, 1, 1 };
static const struct start one_stands_by = { &addr, 1, 0 };

static void state_is(const char *name, enum zsvc_mac_delivery want)
{
	static const char *const names[] = {
		[ZSVC_MAC_NOT_DELIVERED] = "none", [ZSVC_MAC_PENDING] = "pending",
		[ZSVC_MAC_HELD] = "held",	   [ZSVC_MAC_ENTRY] = "entry",
		[ZSVC_MAC_READY] = "ready",
	};
	const struct zsvc_delivery *d = delivery_of(0);
	enum zsvc_mac_delivery now = d ? zsvc_delivery_state(d) : ZSVC_MAC_NOT_DELIVERED;

	say(name, now == want);
	if (now != want)
		printf("  got: %s, want: %s\n", names[now], names[want]);
}

/* Passes and answers until nothing is asked any more */
static void work(void)
{
	do
		pass_later();
	while (kernel_answers(0));
}

static bool refusal_shown(void)
{
	char why[256] = "";

	return zsvc_delivery_detail(bds[0].vpls, &bds[0].vpls->anycasts[0], why, sizeof(why)) &&
	       strstr(why, "the kernel refused the bridge's own entry");
}

/* Since when the kernel has had a request about the entry without a clear answer, 0: not */
static int64_t entry_had(void)
{
	return zfdb_gw_look(bridge->ifindex, 0, &kernel.mac).sent;
}

/* What the node announces by what the kernel has said of the entry */
static void entry_steps(void)
{
	struct zsvc_delivery *d;

	begin(&one_serves);
	pass();
	while (!n_rows && kernel_answers(0))
		pass();
	state_is("the put of the entry is out", ZSVC_MAC_ENTRY);
	row_answers(0, false);
	state_is("the entry is in, the filter was not judged yet", ZSVC_MAC_ENTRY);
	work();
	state_is("the filter is out", ZSVC_MAC_READY);

	entry_becomes(0, false);
	pass();
	state_is("somebody deletes the entry", ZSVC_MAC_READY);
	say("it is put again", n_rows == 1);
	row_answers(ENOSPC, false);
	pass();
	state_is("that is refused", ZSVC_MAC_HELD);
	say("the refusal is shown", refusal_shown());
	pass();
	say("it is not tried again at once", !n_rows);
	work();
	state_is("the pause is over", ZSVC_MAC_READY);
	say("no refusal is shown", !refusal_shown());

	/* another set of the bridge domain takes over the address, or none */
	serves(0, false);
	pass();
	say("the filter is on its way in, the entry stays", filter_asked(bridge, true) && !n_rows);
	kernel_answers(0);
	pass();
	say("the filter is in, the entry goes", n_rows == 1 && kernel.entries[0]);
	row_answers(0, true);
	pass();
	state_is("no clear answer", ZSVC_MAC_HELD);
	work();
	say("the entry has gone", !kernel.entries[0]);

	/* taken over, and there is no answer for long */
	serves(0, true);
	pass();
	d = (struct zsvc_delivery *)delivery_of(0);
	dplane_ctx_to_kernel(rows[0].ctx);
	pass();
	say("a new put is out", n_rows == 1 && entry_had() && !d->cur.entry_late);
	clock_ahead += ZREQ_LATE_MS / 1000;
	pass();
	say("it is late, and that is said", n_rows == 1 && d->cur.entry_late);
	state_is("it is still waited for", ZSVC_MAC_ENTRY);
	work();
	state_is("the late answer counts", ZSVC_MAC_READY);
	say("nothing is waited for", !entry_had());
}

static void count_entry(const struct zsvc_adv_entry *e, void *arg)
{
	(*(unsigned int *)arg)++;
}

/* Whether zebra has bgpd advertise the set of the bridge domain: its real answer */
static bool advertised(unsigned int bd)
{
	char why[256] = "";
	unsigned int n = 0;

	return zsvc_set_eval(bds[bd].vpls, 0, count_entry, &n, why, sizeof(why)) ==
		       ZSVC_ADV_ADVERTISED &&
	       n;
}

/*
 * A set of which another program elects the master: its device is up all the
 * time, so nothing but the state of the delivery keeps its routes back.
 */
static void advertised_last(void)
{
	bool early;

	begin(&one_serves);
	pass();
	early = advertised(0);
	while (!n_rows && kernel_answers(0)) {
		early = early || advertised(0);
		pass();
	}
	say("routes: none before the entry is asked for", !early);
	say("routes: none while the put of the entry is out", n_rows == 1 && !advertised(0));
	row_answers(0, false);
	pass();
	say("routes: none while the filter's delete is out",
	    filter_asked(bridge, false) && !advertised(0));
	kernel_answers(ENOSPC);
	pass();
	say("routes: none when that is refused", !advertised(0));
	pass_later();
	say("routes: none while it is tried again", filter_asked(bridge, false) && !advertised(0));
	kernel_answers(0);
	pass();
	say("routes: the filter is out", advertised(0));
	services_reset();
}

/* The object of the services that has a request out, NULL if none has */
static const struct zsvc_kobj *request_out(void)
{
	const struct zsvc_kobj *o;

	frr_each (zsvc_kobjs_const, &zsvc_kobjs, o)
		if (o->req.op)
			return o;
	return NULL;
}

/*
 * What is asked of the kernel waits in zebra's own queue behind 11 s of other
 * work. The kernel has not seen it: it is neither late nor refused, the same
 * request goes on waiting, and its answer counts.
 */
static void queue_is_long(void)
{
	const struct zsvc_kobj *o;
	uint32_t request;

	begin(&one_serves);
	filter_reads = 0;
	pass();
	while (!n_rows && kernel_answers(0))
		pass();
	say("a long queue: the put of the entry is out", n_rows == 1);
	clock_ahead += 11;
	pass();
	say("a long queue: the put waits, it is not late",
	    n_rows == 1 && !delivery_of(0)->cur.entry_late);
	row_answers(0, false);
	pass();

	o = request_out();
	request = o ? o->req.op : 0;
	say("a long queue: the filter's delete is out", o && o->kind == ZSVC_KF && !o->op_want);
	for (int i = 0; i < 3; i++) {
		clock_ahead += 11;
		pass();
	}
	o = request_out();
	say("a long queue: the same request waits", o && o->req.op == request);
	say("a long queue: nothing is said to be refused", o && !o->error);
	state_is("a long queue: the step behind it waits", ZSVC_MAC_ENTRY);
	if (o)
		kernel_answers(0);
	pass();
	state_is("a long queue: the answer counts", ZSVC_MAC_READY);
	say("a long queue: nothing is asked again", !request_out() && !filter_reads);
	services_reset();
}

static bool shows(const char *what)
{
	char why[256] = "";

	return zsvc_delivery_detail(bds[0].vpls, &bds[0].vpls->anycasts[0], why, sizeof(why)) &&
	       strstr(why, what);
}

/* A set serves but for its filter, whose delete the dataplane has */
static const struct zsvc_kobj *delete_out(void)
{
	begin(&one_serves);
	filter_reads = 0;
	pass();
	while (!n_rows && kernel_answers(0))
		pass();
	carry = true;
	row_answers(0, false);
	pass();
	carry = false;
	assert(carried && request_out() && request_out()->kind == ZSVC_KF);
	return request_out();
}

/*
 * The kernel has a request, and there is no answer for long. That is told of
 * from the time on that it got it, and the answer counts all the same.
 */
static void answer_is_late(void)
{
	const struct zsvc_kobj *o = delete_out();
	uint32_t request = o->req.op;

	clock_ahead += 11;
	pass();
	say("an answer is late: the queue is shown", shows("is queued behind other work"));
	zreq_track_sent(carried);
	pass();
	say("an answer is late: nothing is shown at first", !shows("queued") && !shows("answered"));
	clock_ahead += 9;
	pass();
	say("an answer is late: the kernel had 9 s", !o->req.late && !shows("answered"));
	clock_ahead += 2;
	pass();
	say("an answer is late: it is shown",
	    o->req.late && shows("the kernel has not answered for 11 s about the drop filter"));
	clock_ahead += 100;
	pass();
	say("an answer is late: the same request is waited for",
	    o->req.op == request && !o->error && !filter_reads && !advertised(0));
	kernel_answers(0);
	zreq_track_dropped(&carried);
	pass();
	say("an answer is late: it counts", advertised(0) && !shows("answered"));
	services_reset();
}

/* The dataplane ends a request without an answer: it is asked again */
static void request_is_lost(void)
{
	const struct zsvc_kobj *o = delete_out();

	zreq_track_dropped(&carried);
	pass();
	say("a request is lost: what the kernel has is read", !o->req.op && filter_reads == 1);
	say("a request is lost: nothing is announced", !advertised(0));
	pass_later();
	say("a request is lost: it is sent again", o->req.op && filter_reads == 1);
	kernel_answers(0);
	pass();
	say("a request is lost: the answer counts", advertised(0));
	services_reset();
}

/* The oldest operation on a row goes to the kernel, and the next pass sees it */
static void row_sent(void)
{
	assert(n_rows == 1);
	dplane_ctx_to_kernel(rows[0].ctx);
	pass();
}

/*
 * The set stood by with its filter in and is on its way to serve, the put of
 * its entry has been out for 11 s
 */
static const struct zsvc_delivery *entry_late(void)
{
	const struct start stands_by = { &addr, 1, 0 };

	begin(&stands_by);
	(void)settle(&stands_by);
	serves(0, true);
	pass();
	row_sent();
	clock_ahead += 11;
	pass();
	return delivery_of(0);
}

/*
 * The filter's device ends while its delete waits. The next device can have the
 * same number, so nobody sends the delete any more
 */
static void device_ends_behind_request(void)
{
	(void)delete_out();
	say("a device ends behind a request: it was asked for", !zreq_track_withdrawn(carried));
	zebra_services_if_gone(bridge);
	say("a device ends behind a request: it is taken back", zreq_track_withdrawn(carried));
	zreq_track_dropped(&carried);
	services_reset();
}

/*
 * The time for the bridge's own entry runs from the first request that the
 * kernel gets about it, over answers that are not clear. No pass need see the
 * first one: here the second is out when the next pass runs.
 */
static void entry_unclear(void)
{
	const struct zsvc_delivery *d;

	begin(&one_serves);
	pass();
	while (!n_rows && kernel_answers(0))
		pass();
	dplane_ctx_to_kernel(rows[0].ctx);
	clock_ahead += 4;
	row_answers(0, true);
	rows_now += 60 * 1000000;
	zfdb_table_turn(zfdb_br_table());
	zfdb_table_send_due(zfdb_br_table());
	row_sent();
	d = delivery_of(0);
	say("no clear answer about the entry: not late after 4 s", !d->cur.entry_late);
	clock_ahead += 7;
	pass();
	say("no clear answer about the entry: late 11 s after the first request",
	    d->cur.entry_late);
	row_answers(0, false);
	pass();
	say("no clear answer about the entry: a clear one ends the wait",
	    !d->cur.entry_late && !entry_had());
	services_reset();
}

/*
 * The kernel is late with the put of the entry, and the set does not serve any
 * more. What was said of the put says nothing of the delete behind it.
 */
static void entry_other_way(void)
{
	const struct zsvc_delivery *d = entry_late();

	say("the entry is to go while its put is late: that was said", d->cur.entry_late);
	serves(0, false);
	pass();
	say("the entry is to go while its put is late: the delete is not out",
	    n_rows == 1 && !d->cur.entry_late && !entry_had());
	row_answers(0, false);
	zfdb_table_send_due(zfdb_br_table());
	pass();
	row_sent();
	clock_ahead += 9;
	pass();
	say("the entry is to go while its put is late: the kernel had the delete for 9 s",
	    !d->cur.entry_late);
	clock_ahead += 2;
	pass();
	say("the entry is to go while its put is late: the delete is late too", d->cur.entry_late);
	row_answers(0, false);
	pass();
	state_is("the entry is to go while its put is late: it has gone", ZSVC_MAC_HELD);
	services_reset();
}

/*
 * The kernel tells that the filter is there. What it told before it had the
 * delete is older than that, and what it tells then can be newer.
 */
static void message_beside_request(void)
{
	const struct zsvc_kobj *o = delete_out();

	filter_found(bridge, o->handle, &kernel.mac);
	kernel_answers(0);
	zreq_track_dropped(&carried);
	say("a message from before the request: the answer counts", o->seen == ZSVC_K_OUT);
	services_reset();

	o = delete_out();
	zreq_track_sent(carried);
	filter_found(bridge, o->handle, &kernel.mac);
	kernel_answers(0);
	zreq_track_dropped(&carried);
	say("a message beside the request: nothing is known", o->seen == ZSVC_K_UNKNOWN);
	pass();
	say("a message beside the request: it is asked again", o->req.op && !advertised(0));
	services_reset();
}

/*
 * The kernel tells of a filter at a key of zebra's that is not one that zebra
 * writes: another version or somebody else did, and it may drop frames. mac:
 * the one it matches, NULL if it does not match one MAC whole
 */
static void filter_found_other(const struct interface *ifp, uint32_t handle,
			       const struct ethaddr *mac, enum tc_flower_action action)
{
	struct zebra_tc_filter f;
	struct zebra_tc_filter_event ev = { .read = true, .filter = &f.filter };

	zsvc_tc_filter_init(&f, ifp->ifindex, handle, mac, 0, NULL);
	f.filter.u.flower.action = action;
	f.filter.u.flower.filter_bm = TC_FLOWER_OTHER | (mac ? TC_FLOWER_DST_MAC : 0);
	(void)zsvc_tc_filter_event(&ev);
}

/*
 * Somebody puts another filter at the key while the kernel has the delete: what
 * that brought is not known then, as with one of zebra's own shape
 */
static void other_filter_beside_delete(void)
{
	const struct zsvc_kobj *o = delete_out();

	zreq_track_sent(carried);
	filter_found_other(bridge, o->handle, &kernel.mac, TC_FLOWER_ACTION_DROP);
	kernel_answers(0);
	zreq_track_dropped(&carried);
	say("another filter beside a delete: nothing is known", o->seen == ZSVC_K_UNKNOWN);
	pass();
	say("another filter beside a delete: it is asked again", o->req.op && !advertised(0));
	services_reset();
}

/* The kernel tells of an address of the first device, that is there or has gone */
static void address_heard(struct connected *c, bool there)
{
	if (there)
		SET_FLAG(c->conf, ZEBRA_IFC_REAL);
	else
		UNSET_FLAG(c->conf, ZEBRA_IFC_REAL);
	c->flags = c->address->family == AF_INET6 ? ZEBRA_IFA_NODAD : 0;
	zebra_services_addr_seen(c->ifp, c->address, there, c->flags);
}

/*
 * Somebody takes the address of a vrrp set that serves off its device. The node
 * goes on taking the frames for the MAC, there is nobody else who does. That
 * the address is not advertised meanwhile goes by the address itself.
 */
static void address_is_repaired(void)
{
	const struct start s = { &addr, 1, 1, .vrrp = true };

	begin(&s);
	(void)settle(&s);
	work();
	state_is("an address is taken off: the node was ready", ZSVC_MAC_READY);
	say("an address is taken off: it was advertised", advertised(0));
	address_heard(bds[0].addrs[0], false);
	pass();
	state_is("an address is taken off: the node still serves", ZSVC_MAC_READY);
	say("an address is taken off: it is not advertised", !advertised(0));
	kernel_answers(EBUSY);
	pass();
	state_is("an address is taken off: the kernel refuses it", ZSVC_MAC_READY);
	work();
	say("an address is taken off: it is back", advertised(0));
	services_reset();
}

/* The interface configuration asks for no address that a vrrp set has on its device */
static void address_of_the_set(void)
{
	struct start s = { &addr, 1, 1, .vrrp = true };
	struct prefix other = { .family = AF_INET, .prefixlen = IPV4_MAX_BITLEN };
	const struct connected *c;

	begin(&s);
	c = bds[0].addrs[0];
	(void)settle(&s);
	work();
	say("a vrrp set decides its address on its device",
	    zebra_services_has_addr(c->ifp, c->address));
	say("a vrrp set decides no other address", !zebra_services_has_addr(c->ifp, &other));
	say("a vrrp set decides nothing on another device",
	    !zebra_services_has_addr(bds[0].svi, c->address));
	services_reset();
	say("nobody decides an address without a set",
	    !zebra_services_has_addr(c->ifp, c->address));
	s.vrrp = false;
	begin(&s);
	(void)settle(&s);
	work();
	c = bds[0].addrs[0];
	say("a set of another kind decides no address",
	    !zebra_services_has_addr(c->ifp, c->address));
	services_reset();
}

/* What is said of the frames behind a refusal is what is known of the key */
static void refusal_text(void)
{
	static const char routes[] = "retrying: this node routes for the MAC",
			  drops[] = "retrying: this node drops the frames for the MAC",
			  may[] = "retrying: this node may drop the frames for the MAC";
	static const struct {
		int want;
		int error;
		enum zsvc_kstate seen;
		bool other_mac;
		bool read;
		const char *text;
	} cases[] = {
		{ 1, EBUSY, ZSVC_K_OUT, false, true, routes },
		{ 1, EBUSY, ZSVC_K_UNKNOWN, false, true, routes },
		{ 1, EBUSY, ZSVC_K_UNKNOWN, false, false, may },
		{ 1, ECANCELED, ZSVC_K_UNKNOWN, false, true, may },
		{ 1, EBUSY, ZSVC_K_OTHER, false, true, may },
		{ 1, EBUSY, ZSVC_K_IN, true, true, routes },
		{ 0, EBUSY, ZSVC_K_IN, false, true, drops },
		{ 0, EBUSY, ZSVC_K_IN, true, true, routes },
		{ 0, EBUSY, ZSVC_K_OUT, false, true, routes },
		{ 0, EBUSY, ZSVC_K_UNKNOWN, false, true, may },
		{ 0, ECANCELED, ZSVC_K_UNKNOWN, false, true, may },
		{ 0, EBUSY, ZSVC_K_OTHER, false, true, may },
	};
	bool ok = true;

	for (unsigned int i = 0; i < array_size(cases); i++) {
		struct zsvc_kobj o = {
			.kind = ZSVC_KF,
			.ifindex = bridge->ifindex,
			.handle = HANDLE,
			.mac = addr,
			.seen = cases[i].seen,
			.seen_mac = addr,
			.error = cases[i].error,
			.error_want = cases[i].want,
			.unclear = cases[i].error == ECANCELED,
		};
		char buf[256];

		if (cases[i].other_mac)
			o.seen_mac = plain_mac;
		filters_known = cases[i].read;
		zsvc_kobj_refusal(&o, buf, sizeof(buf));
		if (!strstr(buf, cases[i].text)) {
			printf("  case %u: %s\n", i, buf);
			ok = false;
		}
	}
	filters_known = false;
	say("a refusal: what becomes of the frames", ok);
}

/* A node that serves, and a filter in front of its gateway that zebra cannot judge */
static void filter_of_unknown_match(bool filters)
{
	static const struct {
		const char *name;
		const struct ethaddr *mac;
		enum tc_flower_action action;
		bool may_drop;
	} cases[] = {
		{ "a filter that drops some frames", NULL, TC_FLOWER_ACTION_DROP, true },
		{ "a filter that drops some frames to the MAC", &addr, TC_FLOWER_ACTION_DROP,
		  true },
		{ "a filter with another action", &addr, TC_FLOWER_ACTION_OTHER, true },
		{ "a filter for another MAC", &plain_mac, TC_FLOWER_ACTION_DROP, false },
	};
	const uint32_t handle = HANDLE + 1;
	char what[128];

	for (unsigned int i = 0; i < array_size(cases); i++) {
		enum zsvc_mac_delivery now = ZSVC_MAC_READY;
		const char *at = filters ? " under the SVI" : "";

		if (cases[i].may_drop)
			now = ZSVC_MAC_ENTRY;

		begin(&one_serves);
		filtering(filters);
		work();
		snprintfrr(what, sizeof(what), "%s%s: the node was ready", cases[i].name, at);
		state_is(what, ZSVC_MAC_READY);
		filter_found_other(bridge, handle, cases[i].mac, cases[i].action);
		pass();
		snprintfrr(what, sizeof(what), "%s%s: the node waits if it may drop",
			   cases[i].name, at);
		state_is(what, now);
		snprintfrr(what, sizeof(what), "%s%s: it is taken out", cases[i].name, at);
		say(what, filter_goes(bridge, handle));
		zsvc_kobj_result(filter_at(bridge, handle), EBUSY);
		pass();
		snprintfrr(what, sizeof(what), "%s%s: that is refused", cases[i].name, at);
		state_is(what, now);
		work();
		snprintfrr(what, sizeof(what), "%s%s: it is out", cases[i].name, at);
		state_is(what, ZSVC_MAC_READY);
	}
	filtering(false);
}

/* A filter drops the frames beside the one with the handle */
static bool own_filter_in(uint32_t handle)
{
	for (unsigned int i = 0; i < kernel.n_filters; i++)
		if (kernel.filters[i].handle != handle)
			return true;
	return false;
}

/*
 * zebra starts again on a node that serves, and finds a filter that nobody
 * wants: it goes behind the same steps as one that zebra has put itself, or
 * once that one is in. A vrrp set stands by until vrrpd says otherwise
 */
static void filter_left_and_served(const char *name, bool vrrp, bool filters)
{
	const struct start s = { &addr, 1, 1, .vrrp = vrrp };
	const uint32_t handle = HANDLE + 1;
	bool early = false, asked = false;
	char what[128];

	begin(&s);
	filtering(filters);
	kernel_filter(bridge->ifindex, handle, &addr);
	filter_found(bridge, handle, &addr);
	for (bool elected = !vrrp;;) {
		const struct connected *c = bds[0].addrs[filters];

		pass();
		vrrp_serves();
		if (filter_goes(bridge, handle)) {
			asked = true;
			early = early || (!own_filter_in(handle) &&
					  (!kernel.serves[0] || !kernel.entries[filters] ||
					   !CHECK_FLAG(c->conf, ZEBRA_IFC_REAL)));
		}
		if (kernel_answers(0))
			continue;
		if (elected)
			break;
		(void)elects(0, true);
		elected = true;
	}
	snprintfrr(what, sizeof(what), "%s: it stays until the gateway is there", name);
	say(what, !early);
	snprintfrr(what, sizeof(what), "%s: then it goes", name);
	say(what, asked && !kernel_drops(bridge));
	snprintfrr(what, sizeof(what), "%s: the node is ready", name);
	state_is(what, ZSVC_MAC_READY);
	filtering(false);
}

/* The set goes: nobody asks for the entry any more */
/* Whether zebra still looks at the devices when no set is configured any more */
static bool sets_gone_used(void)
{
	const uint external = zsvc_external_count, vrrp = zsvc_vrrp_count;
	bool used;

	zsvc_external_count = zsvc_vrrp_count = 0;
	used = zsvc_irb_devices_used();
	zsvc_external_count = external;
	zsvc_vrrp_count = vrrp;
	return used == (zfdb_gw_count() || zsvc_kobjs_count(&zsvc_kobjs) || zsvc_delivery_count());
}

static void set_goes(const char *name, bool serving, bool own_address)
{
	const struct start s = { &addr, 1, serving };
	char what[128];

	begin(&s);
	if (own_address) {
		memcpy(bridge->hw_addr, &addr, ETH_ALEN);
		bridge->hw_addr_len = ETH_ALEN;
	}
	(void)settle(&s);
	snprintfrr(what, sizeof(what), "%s: the entry is as the node", name);
	say(what, kernel.entries[0] == serving && zfdb_gw_count() == 1);
	bds[0].vpls->external_sets = 0;
	pass();
	snprintfrr(what, sizeof(what), "%s: its entry is still looked after", name);
	say(what, zfdb_gw_count() == (serving != own_address) && sets_gone_used());
	work();
	work();
	snprintfrr(what, sizeof(what), "%s: %s", name,
		   own_address ? "the bridge has the entry of its address" : "no entry is left");
	say(what, kernel.entries[0] == own_address);
	snprintfrr(what, sizeof(what), "%s: nothing is left to know", name);
	say(what, !zfdb_gw_count() && !filter_at(bridge, HANDLE) && !kernel_drops(bridge));
	bridge->hw_addr_len = 0;
}

/* A bridge domain gets another VNI: the routes of both instances are looked at again */
static void vni_changes(void)
{
	struct zsvc_vpls *bd = bds[0].vpls;
	struct zebra_if *vxlan = if_lookup_by_name("vx10", VRF_DEFAULT)->info;
	vni_t *vni = &vxlan->l2info.vxl.vni_info.vni.vni;

	instances[0].vni = VNI;
	instances[1].vni = VNI + 5;
	begin(&one_serves);
	(void)settle(&one_serves);
	instances_told = 0;
	pass();
	say("nothing changes, no instance is told", !instances_told);
	*vni = VNI + 5;
	zebra_vxlan_if_vni_written(vxlan, &vxlan->l2info.vxl.vni_info.vni);
	bd->domains[0].vni = VNI + 5;
	zsvc_vni_ref(VNI + 5, bd);
	pass();
	say("another VNI, the old and the new instance are told", instances_told == 3);
	say("the MAC is the gateway's in the new one alone",
	    zsvc_vni_mac_delivery(VNI, &addr) == ZSVC_MAC_NOT_DELIVERED &&
		    zsvc_vni_mac_delivery(VNI + 5, &addr) == ZSVC_MAC_READY);
	say("the old one is asked when it does not have the MAC any more",
	    instances_delivery[0] == ZSVC_MAC_NOT_DELIVERED &&
		    instances_delivery[1] == ZSVC_MAC_READY);
	instances_told = 0;
	/* as zsvc_vpls_free() */
	zsvc_vplss_del(&zsvc_vplss, bd);
	zsvc_vpls_bind(bd, &(struct zsvc_binding){ .state = ZSVC_SVI_NO_VXLAN });
	pass();
	zsvc_vplss_add(&zsvc_vplss, bd);
	say("the set goes, its instance is asked when it does not have the MAC any more",
	    instances_told == 2 && instances_delivery[1] == ZSVC_MAC_NOT_DELIVERED);
	*vni = VNI;
	bd->domains[0].vni = VNI;
	zsvc_vni_unref(VNI + 5, bd);
	services_reset();
	memset(instances, 0, sizeof(instances));
}

/* The first delivery of the MAC in the instance that has a state, by the order they were made */
static enum zsvc_mac_delivery first_of(vni_t vni, const struct ethaddr *mac)
{
	const struct zsvc_delivery *d;

	frr_each (zsvc_deliveries_const, &zsvc_deliveries, d)
		if (d->vni == vni && !memcmp(&d->mac, mac, ETH_ALEN) &&
		    zsvc_delivery_state(d) != ZSVC_MAC_NOT_DELIVERED)
			return zsvc_delivery_state(d);
	return ZSVC_MAC_NOT_DELIVERED;
}

#define KEYS 3

/* bd's delivery in the instance, on its way, held off or not wanted (2, 1, 0) */
static void key_put(struct zsvc_vpls *bd, struct zsvc_delivery *d, vni_t vni, int state)
{
	bd->domains[0].vni = vni;
	d->pass_routes = d->cur.routes = true;
	d->cur.handle = 0;
	zsvc_delivery_bind(d, bd);
	d->cur.routes = state != 0;
	d->cur.handle = state == 1 ? HANDLE : 0;
}

static bool keys_right(void)
{
	for (vni_t vni = 1; vni <= KEYS; vni++)
		if (zsvc_vni_mac_delivery(vni, &addr) != first_of(vni, &addr))
			return false;
	return true;
}

/*
 * Three bridge domains with one MAC, at every three of three instances and in
 * every three states. Each goes to each instance, and each goes and is made anew.
 */
static void every_key(void)
{
	struct zsvc_vpls *bd = XCALLOC(MTYPE_TMP, KEYS * sizeof(*bd));
	const size_t keys = zsvc_vni_macs_count(&zsvc_vni_macs);
	bool right = true;
	int asked = 0;

	for (int i = 0; i < KEYS; i++) {
		snprintfrr(bd[i].name, sizeof(bd[i].name), "key%d", i);
		bd[i].svi_anycast = -1;
		(void)darr_appendz(bd[i].domains);
	}
	/* two digits to the base of three for each: its instance and its state */
	for (int start = 0; start < 729; start++) {
		for (int to = 0; to < KEYS * (KEYS + 1); to++, asked++) {
			struct zsvc_delivery *d[KEYS];
			int moves = to / (KEYS + 1), vni = to % (KEYS + 1);

			for (int i = 0, rest = start; i < KEYS; i++, rest /= 9) {
				d[i] = zsvc_delivery_get(&bd[i], &addr);
				key_put(&bd[i], d[i], rest % 3 + 1, rest / 3 % 3);
			}
			right = right && keys_right();
			if (vni) {
				key_put(&bd[moves], d[moves], vni, start % 3);
			} else {
				zsvc_delivery_free(d[moves]);
				right = right && keys_right();
				key_put(&bd[moves], zsvc_delivery_get(&bd[moves], &addr), 1, 2);
			}
			right = right && keys_right();
			while (zsvc_delivery_count())
				zsvc_delivery_free(zsvc_deliveries_first(&zsvc_deliveries));
		}
	}
	say("the first delivery of a MAC answers, wherever they go", right && asked == 8748);
	say("without a delivery nobody answers",
	    zsvc_vni_mac_delivery(1, &addr) == ZSVC_MAC_NOT_DELIVERED);
	say("and no element is kept for its key", zsvc_vni_macs_count(&zsvc_vni_macs) == keys);
	for (int i = 0; i < KEYS; i++)
		darr_free(bd[i].domains);
	XFREE(MTYPE_TMP, bd);
}

/*
 * A filter that an earlier zebra left, and no set is there that could want it.
 * The filter is all that is left to see of the set, whose node stood by: the
 * bridge has no entry for the MAC, or one that somebody has put.
 */
struct left {
	const char *name;
	bool filters;
	bool own_address;
	bool entry;
	unsigned int refusals;
};

static void filter_left_case(const struct left *l)
{
	struct interface *at = l->filters ? svi : bridge;
	const bool *entry = &kernel.entries[l->filters];
	const struct start s = { &addr };
	unsigned int asked = 0;
	char what[128];

	begin(&s);
	zrouter.mgmt_config_ready = false;
	filters_known = false;
	filtering(l->filters);
	kernel.entries[l->filters] = l->entry;
	if (l->own_address) {
		memcpy(bridge->hw_addr, &addr, ETH_ALEN);
		bridge->hw_addr_len = ETH_ALEN;
	}
	kernel_filter(at->ifindex, HANDLE, &addr);
	filter_found(at, HANDLE, &addr);
	pass();
	snprintfrr(what, sizeof(what), "%s: it stays until the configuration is there", l->name);
	say(what, filter_at(at, HANDLE) && !filter_at(at, HANDLE)->req.op);

	zrouter.mgmt_config_ready = true;
	pass();
	snprintfrr(what, sizeof(what), "%s: it stays until all filters are read", l->name);
	say(what, filter_at(at, HANDLE) && !filter_at(at, HANDLE)->req.op);

	filters_known = true;
	pass();
	snprintfrr(what, sizeof(what), "%s: then it goes, and the entry is judged", l->name);
	say(what, filter_goes(at, HANDLE) && n_rows == 1);
	for (unsigned int i = 0; i < l->refusals; i++) {
		if (filter_goes(at, HANDLE))
			zsvc_kobj_result(filter_at(at, HANDLE), EBUSY);
		while (n_rows) {
			row_answers(0, false);
			asked++;
		}
		pass_later();
	}
	snprintfrr(what, sizeof(what), "%s: the entry is judged once", l->name);
	say(what, asked == !!l->refusals && (!l->refusals || !zfdb_gw_count()));
	work();
	work();
	snprintfrr(what, sizeof(what), "%s: %s", l->name,
		   l->own_address ? "the bridge has the entry of its address" : "no entry is left");
	say(what, *entry == l->own_address);
	snprintfrr(what, sizeof(what), "%s: nothing of it is left to know", l->name);
	say(what, !filter_at(at, HANDLE) && !kernel_drops(at) && !zfdb_gw_count());
	bridge->hw_addr_len = 0;
}

static void filter_left(void)
{
	static const struct left cases[] = {
		{ "a left filter, the bridge is the SVI", false },
		{ "a left filter, the SVI is above the bridge", true },
		{ "a left filter and an entry", false, false, true },
		{ "a left filter and an entry in the VLAN", true, false, true },
		{ "a left filter for the bridge's address", false, true },
		{ "a left filter for the bridge's address in the VLAN", true, true },
		{ "a left filter that does not go at once", false, true, false, 3 },
		{ "a left filter in the VLAN that does not go at once", true, false, true, 3 },
	};
	struct interface *other = dev_new("other0", ZEBRA_IF_OTHER, NULL);

	for (unsigned int i = 0; i < array_size(cases); i++)
		filter_left_case(&cases[i]);

	services_reset();
	filter_found(other, HANDLE, &addr);
	zrouter.mgmt_config_ready = true;
	filters_known = true;
	pass();
	say("a left filter on no SVI: it stays",
	    filter_at(other, HANDLE) && !filter_at(other, HANDLE)->req.op);
	say("a left filter on no SVI: nothing is asked of the bridge", !n_rows && !zfdb_gw_count());
}

/*
 * The bridge is the SVI of two bridge domains whose sets have one MAC. The
 * node serves both, one or none: it announces the MAC only if no filter of
 * the other one drops the frames.
 */
static void one_svi(void)
{
	const struct ethaddr *const macs[] = { &addr, &plain_mac };
	bool ok = true;

	for (unsigned int m = 0; m < array_size(macs); m++)
		for (unsigned int serving = 0; serving < 4; serving++) {
			const struct start s = { macs[m], 2, serving };
			const char *why;

			begin(&s);
			why = settle(&s);
			if (!why && serving == 3 && (!announces(0) || !announces(1)))
				why = "a node that serves announces nothing";
			/* the bridge has one entry of the MAC, and the first set decides */
			for (unsigned int i = 0; !why && i < N_BDS; i++)
				if (kernel.serves[i] && delivery_of(i)->filter_due &&
				    !kernel.entries[0])
					why = "a set goes on by the answer to the other one";
			if (why)
				printfrr("%s: %pEA, serving 0x%x\n", why, s.mac, serving);
			ok = ok && !why;
		}
	say("two sets with one MAC on one SVI", ok);
}

/*
 * A set goes together with the switch of the bridge, passes before zebra has seen
 * its new place there or behind it, and then the bridge filters once more. The
 * kernel had put the entry of the bridge into each VLAN, and one of a VLAN stays
 * there while the bridge does not filter
 */
static bool gone_at_switch(const struct start *s, unsigned int passes, unsigned int answers)
{
	begin(s);
	(void)settle(s);
	if (s->back) {
		filtering(true);
		for (unsigned int n = 0; n < 8; n++) {
			pass_later();
			while (kernel_answers(0))
				;
		}
	}
	filtering(!s->back);
	for (unsigned int n = 0; n < passes; n++) {
		pass_later();
		for (unsigned int i = 0; i < answers; i++)
			(void)kernel_answers(0);
	}
	bds[0].vpls->external_sets = bds[0].vpls->vrrp_sets = 0;
	for (unsigned int n = 0; n < 24; n++) {
		if (n == 12)
			filtering(true);
		pass_later();
		while (kernel_answers(0))
			;
	}
	vrrp_serves();
	return !kernel.entries[1] && !kernel_drops(bds[0].svi) && !kernel_drops(bridge) &&
	       (s->n < N_BDS || kernel.entries[2] == kernel.serves[1]);
}

static void sets_gone_at_switch(bool vrrp, bool back, const char *name)
{
	bool ok = true;

	for (unsigned int n = 1; n <= N_BDS; n++)
		for (unsigned int serving = 0; serving < 1u << n; serving++)
			for (unsigned int k = 0; k < 9; k++) {
				const struct start s = {
					.mac = &addr,
					.n = n,
					.serving = serving,
					.vrrp = vrrp,
					.back = back,
				};

				if (gone_at_switch(&s, k / 3, k % 3))
					continue;
				printf("%u bridge domains, serving 0x%x, %u passes of %u answers: left\n",
				       n, serving, k / 3, k % 3);
				ok = false;
			}
	say(name, ok);
}

/* Every order of steps from there, and to the end, with a kernel that refuses mood. False if something is wrong */
static bool walk(const struct start *s, unsigned int mood, unsigned long *n_walks)
{
	const unsigned int n_steps = mood	  ? STEPS - 3
				     : s->standby ? STEPS - 2
				     : s->back	  ? STEPS - 1
						  : STEPS;
	enum step steps[STEPS] = {};

	while (true) {
		const char *why;
		unsigned int at;

		begin(s);
		if (!s->left) {
			/* what is on the bridge at first is for one_svi() to say */
			(void)settle(s);
			filtering(true);
		}
		if (s->back) {
			(void)settle(s);
			filtering(false);
		}
		for (unsigned int i = 0; i < N_BDS; i++) {
			/*
			 * Two sets with one MAC on one SVI: the first one decides.
			 * The bridge has no filter before zebra hears of the change,
			 * nor does an SVI that comes later.
			 */
			kernel.constant[i] = (!s->serving && !s->back) ||
					     s->serving == (1u << s->n) - 1;
			kernel.guarded[i] = !s->serving && !s->back && !(s->late && i == 1);
			/* a backup that routes begins to and ends it */
			if (s->standby)
				kernel.constant[i] = kernel.guarded[i] = false;
		}
		kernel.mood = mood;
		why = moment_wrong();
		for (at = 0; at < n_steps && !why; at++) {
			if (!step_do(steps[at]))
				break;
			why = moment_wrong();
		}
		if (!why && at == n_steps)
			why = mood ? refused_wrong() : end_wrong();
		(*n_walks)++;
		if (why) {
			printfrr("%s: %pEA, %u bridge domains, %s, serving 0x%x, standby 0x%x, refused 0x%x%s%s:",
				 why, s->mac, s->n, s->vrrp ? "vrrp" : "external-vrrp", s->serving,
				 s->standby, mood, s->left ? ", a filter is left" : "",
				 s->late   ? ", one SVI is late"
				 : s->back ? ", back"
					   : "");
			for (unsigned int i = 0; i < at; i++)
				printf(" %s,", step_names[steps[i]]);
			printf(" and to the end\n");
			return false;
		}
		/* the next order. None goes on behind a step that cannot be */
		if (at == n_steps)
			at--;
		while (++steps[at] == STEP_MAX) {
			if (!at)
				return true;
			at--;
		}
		for (unsigned int i = at + 1; i < n_steps; i++)
			steps[i] = 0;
	}
}

static void filtering_changes(bool left, bool vrrp, bool back, bool ipv6, const char *name)
{
	const struct ethaddr *const macs[] = { ipv6 ? &vrrp_mac6 : &addr, &plain_mac };
	unsigned long n_walks = 0;
	bool ok = true;

	for (unsigned int m = 0; m < array_size(macs); m++)
		for (unsigned int n = 1; n <= N_BDS; n++)
			for (unsigned int serving = 0; serving < 1u << n; serving++)
				for (unsigned int late = 0; late < (back ? 1 : n); late++) {
					const struct start s = {
						macs[m], n, serving, left, late, vrrp, back, ipv6,
					};

					/* no virtual router outlives zebra */
					if (left && vrrp && serving)
						continue;

					ok = walk(&s, 0, &n_walks) && ok;
				}
	printf("%lu walks\n", n_walks);
	say(name, ok);
}

/* The walks from s, and then while the kernel refuses one thing or two for good */
static bool walk_refused(const struct start *s, unsigned long *n_walks)
{
	bool ok = true;

	for (unsigned int mood = 0; mood < REFUSES_ALL; mood++)
		if (__builtin_popcount(mood) <= 2)
			ok = walk(s, mood, n_walks) && ok;
	return ok;
}

/* The same with sets that let a backup route for the MAC, each of the two and both */
static void filtering_changes_standby(bool left, bool back, const char *name)
{
	const struct ethaddr *const macs[] = { &addr, &plain_mac };
	unsigned long n_walks = 0;
	bool ok = true;

	for (unsigned int m = 0; m < array_size(macs); m++)
		for (unsigned int n = 1; n <= N_BDS; n++)
			for (unsigned int standby = 1; standby < 1u << n; standby++)
				for (unsigned int serving = 0; serving < (left ? 1 : 1u << n);
				     serving++) {
					const struct start s = {
						.mac = macs[m],
						.n = n,
						.serving = serving,
						.left = left,
						.vrrp = true,
						.back = back,
						.standby = standby,
					};

					ok = walk_refused(&s, &n_walks) && ok;
				}
	printf("%lu walks\n", n_walks);
	say(name, ok);
}

static struct connected *address_new(struct interface *ifp, uint8_t last)
{
	struct prefix p = { .family = AF_INET, .prefixlen = IPV4_MAX_BITLEN };

	p.u.prefix4.s_addr = htonl(0x0a000000 | last);
	return connected_add_by_prefix(ifp, &p, NULL);
}

static struct connected *address6_new(struct interface *ifp, uint8_t last)
{
	struct prefix p = { .family = AF_INET6, .prefixlen = IPV6_MAX_BITLEN };

	inet_pton(AF_INET6, "2001:db8::", &p.u.prefix6);
	p.u.prefix6.s6_addr[15] = last;
	return connected_add_by_prefix(ifp, &p, NULL);
}

/* the domain of the bridge domains, as a commit declares it */
static void domain_declare(void)
{
	const struct zsvc_settings settings = {};
	struct lyd_node *tree = NULL;

	if (lyd_parse_data_mem(ly_native_ctx,
			       "{\"frr-services:services\":{\"domain\":[{\"name\":\"fabric\"}]}}",
			       LYD_JSON, LYD_PARSE_ONLY | LYD_PARSE_STRICT, 0, &tree) ||
	    lyd_new_implicit_all(&tree, NULL, LYD_IMPLICIT_NO_STATE, NULL))
		exit(1);
	zevpn_domain_declare(tree, yang_dnode_get(tree, "/frr-services:services/domain"), true,
			     &settings);
	yang_dnode_free(tree);
}

static void bds_new(void)
{
	domain_declare();
	zsvc_vrrp_client = &client;

	bds[0].vpls = vpls;
	bds[0].svi = svi;
	bds[1].vpls = vpls_new("two", "vx11", VNI + 1, VLAN + 1);
	bds[1].svi = svi_new("br1.11", VLAN + 1);
	on_bridge = dev_new("gw", ZEBRA_IF_MACVLAN, bridge);
	on_bridge->hw_addr_len = ETH_ALEN;
	for (unsigned int i = 0; i < N_BDS; i++) {
		struct zsvc_anycast *set = darr_appendz(bds[i].vpls->anycasts);
		char name[16];

		snprintfrr(name, sizeof(name), "gw1%u", i);
		bds[i].dev = dev_new(name, ZEBRA_IF_MACVLAN, bds[i].svi);
		bds[i].dev->hw_addr_len = ETH_ALEN;
		bds[i].addrs4[0] = address_new(on_bridge, 1 + i);
		bds[i].addrs4[1] = address_new(bds[i].dev, 1 + i);
		bds[i].addrs6[0] = address6_new(on_bridge, 1 + i);
		bds[i].addrs6[1] = address6_new(bds[i].dev, 1 + i);

		set->vpls = bds[i].vpls;
		strlcpy(set->name, "own", sizeof(set->name));
		set->redundancy = ZSVC_EXTERNAL_VRRP;
		*darr_append(set->addr4) = bds[i].addrs4[0]->address->u.prefix4;
		*darr_append(set->addr6) = bds[i].addrs6[0]->address->u.prefix6;
		strlcpy(bds[i].vpls->domains[0].name, "fabric",
			sizeof(bds[i].vpls->domains[0].name));
		zsvc_external_count++;
		zsvc_vrrp_count++;
	}
}

enum leaves {
	/* the address is out of the set, which goes on */
	ADDRESS_LEAVES,
	/* the set goes */
	SET_LEAVES,
	/* it has the same address on, and needs no standby any more */
	SET_LEAVES_VRRP,
};

/*
 * zebra has put the address of a vrrp set on its device, because the node
 * serves. What it no longer wants there goes, but for an address that the
 * device has to have for another set. What somebody puts there later is theirs.
 */
static void address_leaves(const char *name, enum leaves how, bool ipv6, bool refused)
{
	const struct start s = { ipv6 ? &vrrp_mac6 : &addr, 1, 1, .vrrp = true, .ipv6 = ipv6 };
	struct zsvc_anycast *set = &bds[0].vpls->anycasts[0];
	const struct in6_addr old6 = set->addr6[0];
	const struct in_addr old4 = set->addr4[0];
	struct connected *c;
	char what[128];

	begin(&s);
	(void)settle(&s);
	work();
	c = bds[0].addrs[0];
	snprintfrr(what, sizeof(what), "%s: the device has it", name);
	say(what, CHECK_FLAG(c->conf, ZEBRA_IFC_REAL));

	switch (how) {
	case ADDRESS_LEAVES:
		darr_reset(set->addr4);
		darr_reset(set->addr6);
		break;
	case SET_LEAVES:
		set->has4 = set->has6 = false;
		bds[0].vpls->vrrp_sets = 0;
		break;
	case SET_LEAVES_VRRP:
		set->redundancy = ZSVC_ALL_ACTIVE;
		bds[0].vpls->vrrp_sets = 0;
		break;
	}
	pass();
	if (refused) {
		kernel_answers(EBUSY);
		pass();
	}
	work();
	snprintfrr(what, sizeof(what), "%s: %s", name,
		   how == SET_LEAVES_VRRP ? "it stays" : "it goes");
	say(what, CHECK_FLAG(c->conf, ZEBRA_IFC_REAL) == (how == SET_LEAVES_VRRP));

	address_heard(c, false);
	pass();
	address_heard(c, true);
	work();
	snprintfrr(what, sizeof(what), "%s: one that somebody puts there stays", name);
	say(what, CHECK_FLAG(c->conf, ZEBRA_IFC_REAL));

	if (!darr_len(set->addr4))
		*darr_append(set->addr4) = old4;
	if (!darr_len(set->addr6))
		*darr_append(set->addr6) = old6;
	services_reset();
}

static void addresses_leave(void)
{
	for (int ipv6 = 0; ipv6 < 2; ipv6++) {
		address_leaves(ipv6 ? "an IPv6 address leaves a set" : "an address leaves a set",
			       ADDRESS_LEAVES, ipv6, false);
		address_leaves(ipv6 ? "a set with an IPv6 address goes" : "a set goes", SET_LEAVES,
			       ipv6, false);
		address_leaves(ipv6 ? "a set with an IPv6 address leaves vrrp"
				    : "a set leaves vrrp",
			       SET_LEAVES_VRRP, ipv6, false);
	}
	address_leaves("an address leaves a set, refused once", ADDRESS_LEAVES, false, true);
}

/* ---- an address changes hands ---- */

/* what becomes of the vrrp set whose address zebra holds */
enum change {
	TO_EXTERNAL,
	TO_ALL_ACTIVE,
	/* nobody has the device any more */
	SET_GONE,
	MAC_MOVED,
	CHANGE_MAX,
};

static const char *const change_names[] = {
	[TO_EXTERNAL] = "to external-vrrp",
	[TO_ALL_ACTIVE] = "to all-active",
	[SET_GONE] = "the set goes",
	[MAC_MOVED] = "the set has another MAC",
};

/* zebra's request for the address that is out at the change */
enum out {
	NOTHING_OUT,
	ADD_OUT,
	DELETE_OUT,
	OUT_MAX,
};

static const char *const out_names[] = { "the address is in", "an add is out", "a delete is out" };

enum hand_step {
	/* the kernel gets to the request: does it, or refuses it */
	H_DONE,
	H_REFUSED,
	/* its answer comes, or never does */
	H_ANSWER,
	H_LOST,
	/* zebra reads the kernel's next message */
	H_TOLD,
	/* somebody else, who does what the kernel lets him */
	H_OTHER_ADDS,
	H_OTHER_TAKES,
	H_PASS,
	/* the set is a vrrp set again, or none again */
	H_TURN,
	/* the device gets another name */
	H_RENAMED,
	HAND_STEP_MAX,
};

static const char *const hand_step_names[] = {
	[H_DONE] = "done",
	[H_REFUSED] = "refused",
	[H_ANSWER] = "answer",
	[H_LOST] = "lost",
	[H_TOLD] = "told",
	[H_OTHER_ADDS] = "another adds",
	[H_OTHER_TAKES] = "another takes",
	[H_PASS] = "pass",
	[H_TURN] = "turn",
	[H_RENAMED] = "renamed",
};

static void hand_tell(bool there)
{
	assert(hand.n_told < array_size(hand.told));
	hand.told[hand.n_told++] = there;
}

static void hand_pass(void)
{
	pass_later();
	while (kernel_answers(0))
		pass();
}

/* The set is a vrrp set, or what comes of it */
static void hand_set(enum change change, bool vrrp)
{
	struct zsvc_anycast *set = &bds[0].vpls->anycasts[0];
	bool ipv6 = hand.c->address->family == AF_INET6;

	hand.vrrp = vrrp;
	/* an add that is out can still come in, whatever the kernel says of others */
	hand.may_take = change >= SET_GONE || (hand.req && hand.install);
	if (vrrp && hand.writer == ZEBRAS_LATE)
		hand.writer = ZEBRAS;
	set->redundancy = vrrp || change >= SET_GONE ? ZSVC_VRRP
			  : change == TO_EXTERNAL    ? ZSVC_EXTERNAL_VRRP
						     : ZSVC_ALL_ACTIVE;
	bds[0].vpls->vrrp_sets = set->redundancy == ZSVC_VRRP;
	bds[0].vpls->external_sets = set->redundancy == ZSVC_EXTERNAL_VRRP;
	set->has4 = !ipv6 && (vrrp || change != SET_GONE);
	set->has6 = ipv6 && (vrrp || change != SET_GONE);
	set->mac4 = set->mac6 = !vrrp && change == MAC_MOVED ? plain_mac : kernel.mac;
}

/* False: there is nothing for the step to do */
static bool hand_do(enum change change, enum hand_step step)
{
	struct zebra_dplane_ctx *ctx;

	switch (step) {
	case H_DONE:
		if (!hand.req || hand.answered)
			return false;
		zreq_track_sent(hand.track);
		hand.answered = true;
		hand.error = 0;
		if (hand.install && hand.writer != NOT_THERE) {
			hand.error = EEXIST;
		} else if (hand.install) {
			hand.writer = hand.vrrp ? ZEBRAS : ZEBRAS_LATE;
			hand_tell(true);
		} else if (hand.writer != NOT_THERE) {
			hand.writer = NOT_THERE;
			hand_tell(false);
		} else {
			hand.error = EADDRNOTAVAIL;
		}
		return true;
	case H_REFUSED:
		if (!hand.req || hand.answered)
			return false;
		zreq_track_sent(hand.track);
		hand.answered = true;
		hand.error = EBUSY;
		return true;
	case H_ANSWER:
		if (!hand.answered)
			return false;
		ctx = dplane_ctx_alloc();
		dplane_ctx_set_op(ctx, hand.install ? DPLANE_OP_ADDR_INSTALL
						    : DPLANE_OP_ADDR_UNINSTALL);
		dplane_ctx_set_status(ctx, hand.error ? ZEBRA_DPLANE_REQUEST_FAILURE
						      : ZEBRA_DPLANE_REQUEST_SUCCESS);
		dplane_ctx_set_errno(ctx, hand.error);
		dplane_ctx_set_ifindex(ctx, hand.c->ifp->ifindex);
		dplane_ctx_set_intf_addr(ctx, &hand.addr);
		zebra_services_addr_result(ctx);
		dplane_ctx_fini(&ctx);
		zreq_track_dropped(&hand.track);
		hand.req = 0;
		hand.answered = false;
		/* it did not come in, or it is off again */
		if (change < SET_GONE && (hand.install ? hand.error : hand.error != EBUSY))
			hand.may_take = false;
		return true;
	case H_LOST:
		if (!hand.req)
			return false;
		zreq_track_dropped(&hand.track);
		hand.req = 0;
		hand.answered = false;
		/* zebra looks after it when its time comes, before anything else happens */
		hand_pass();
		return true;
	case H_TOLD:
		if (!hand.n_told)
			return false;
		address_heard(hand.c, hand.told[0]);
		memmove(&hand.told[0], &hand.told[1], sizeof(hand.told) - sizeof(hand.told[0]));
		hand.n_told--;
		return true;
	case H_OTHER_ADDS:
		if (hand.writer != NOT_THERE)
			return false;
		hand.writer = ANOTHERS;
		hand_tell(true);
		return true;
	case H_OTHER_TAKES:
		if (hand.writer == NOT_THERE)
			return false;
		hand.writer = NOT_THERE;
		hand_tell(false);
		return true;
	case H_PASS:
		hand_pass();
		return true;
	case H_TURN:
		hand_set(change, !hand.vrrp);
		hand_pass();
		return true;
	case H_RENAMED:
		if (hand.renamed)
			return false;
		hand.renamed = true;
		zebra_services_if_renamed(hand.c->ifp);
		return true;
	case HAND_STEP_MAX:
		break;
	}
	return false;
}

/* The kernel does what it is asked and tells of it, until nothing is asked any more */
static void hand_quiet(enum change change)
{
	bool more;

	do {
		more = hand_do(change, H_DONE);
		more = hand_do(change, H_ANSWER) || more;
		while (hand_do(change, H_TOLD))
			more = true;
		hand_pass();
	} while (more || hand.req);
}

/* A node that serves a vrrp set or begins to, with out what is asked about its address */
static void hand_begin(enum out out, bool ipv6)
{
	const struct start s = { ipv6 ? &vrrp_mac6 : &addr, 1, .vrrp = true, .ipv6 = ipv6 };

	memset(&hand, 0, sizeof(hand));
	begin(&s);
	hand.on = true;
	hand.vrrp = true;
	hand.c = bds[0].addrs[0];
	hand_quiet(TO_EXTERNAL);
	assert(hand.writer == NOT_THERE && elects(0, true));
	hand_pass();
	assert(hand.req && hand.install);
	if (out == ADD_OUT)
		return;
	hand_quiet(TO_EXTERNAL);
	assert(hand.writer == ZEBRAS && advertised(0));
	if (out == NOTHING_OUT)
		return;
	assert(elects(0, false));
	hand_pass();
	hand_pass();
	assert(hand.req && !hand.install);
}

static bool hand_counts(void)
{
	return zsvc_if_has_addr(hand.c->ifp, hand.c->address->family, &hand.c->address->u.prefix,
				0, false);
}

/* What is wrong at any time, NULL: nothing */
static const char *hand_moment_wrong(enum change change)
{
	if (hand.wrong)
		return hand.wrong;
	if (change < SET_GONE && !hand.vrrp && hand.writer == ZEBRAS_LATE && hand_counts())
		return "the set serves with an address that zebra added late";
	return NULL;
}

/* The same when all is answered and told */
static const char *hand_end_wrong(enum change change)
{
	struct zsvc_kobj key = {
		.kind = ZSVC_KA,
		.ifindex = hand.c->ifp->ifindex,
		.addr = *hand.c->address,
	};
	const struct zsvc_kobj *o = zsvc_kobj_find(&key);
	const char *wrong = hand_moment_wrong(change);

	if (wrong)
		return wrong;
	if (o && o->req.op)
		return "a request is out";
	if (hand.vrrp)
		return hand.writer == NOT_THERE ? "the vrrp set has no address" : NULL;
	if (o && o->claimed)
		return "zebra holds the address still";
	if (hand.writer == ZEBRAS_LATE)
		return "what zebra added late is there";
	if (change >= SET_GONE && hand.writer == ZEBRAS)
		return "what zebra added is there and no set has it";
	if (change < SET_GONE && hand_counts() != (hand.writer != NOT_THERE))
		return "zebra does not know whether the address is there";
	return NULL;
}

/*
 * The set changes, and then each sequence of steps_max steps happens, after which
 * the kernel answers and tells all that is left
 */
static void changes_hands(enum change change, enum out out, bool ipv6, unsigned int steps_max)
{
	unsigned long walks = 1, done = 0;
	const char *wrong = NULL;
	char what[128];

	for (unsigned int i = 0; i < steps_max; i++)
		walks *= HAND_STEP_MAX;
	for (unsigned long w = 0; !wrong && w < walks;) {
		/* the walks that share the steps up to here, the first step weighs most */
		unsigned long share = walks;
		bool idle = false;

		hand_begin(out, ipv6);
		hand_set(change, false);
		hand_pass();
		while (!wrong && !idle && share > 1) {
			share /= HAND_STEP_MAX;
			/* other walks have the same steps without it */
			idle = !hand_do(change, w / share % HAND_STEP_MAX);
			wrong = hand_moment_wrong(change);
		}
		if (!idle && !wrong) {
			done++;
			hand_quiet(change);
			if (hand.vrrp && elects(0, true))
				hand_quiet(change);
			wrong = hand_end_wrong(change);
		}
		if (wrong) {
			printf("  %s, behind", wrong);
			for (unsigned long s = walks / HAND_STEP_MAX; s >= share;
			     s /= HAND_STEP_MAX)
				printf(" %s,", hand_step_names[w / s % HAND_STEP_MAX]);
			printf(" writer %d\n", hand.writer);
		}
		if (hand.track)
			zreq_track_dropped(&hand.track);
		hand_set(change, true);
		services_reset();
		/* on to the first one that differs in a step that was done */
		w += share;
	}
	hand.on = false;
	printf("%lu sequences\n", done);
	snprintfrr(what, sizeof(what), "an %s changes hands, %s, %s",
		   ipv6 ? "IPv6 address" : "address", change_names[change], out_names[out]);
	say(what, !wrong && done);
}

/*
 * A set of another bridge domain has the same MAC and the same address. It stands
 * on a device of its own, so it keeps nothing on this one.
 */
static void same_mac_elsewhere(enum zsvc_redundancy redundancy, const char *name)
{
	const struct start s = { &addr, 2, 3, .vrrp = true };
	struct zsvc_anycast *here = &bds[0].vpls->anycasts[0], *there = &bds[1].vpls->anycasts[0];
	const struct connected *c;
	char what[128];

	begin(&s);
	filtering(true);
	bds[1].vpls->vrrp_sets = 0;
	bds[1].vpls->external_sets = redundancy == ZSVC_EXTERNAL_VRRP;
	there->redundancy = redundancy;
	*darr_append(there->addr4) = here->addr4[0];
	work();
	(void)elects(0, true);
	work();
	c = bds[0].addrs[1];
	snprintfrr(what, sizeof(what), "%s: the device has the address", name);
	say(what, CHECK_FLAG(c->conf, ZEBRA_IFC_REAL));

	here->has4 = false;
	bds[0].vpls->vrrp_sets = 0;
	work();
	snprintfrr(what, sizeof(what), "%s: it goes with its own set", name);
	say(what, !CHECK_FLAG(c->conf, ZEBRA_IFC_REAL));
	darr_pop(there->addr4);
	services_reset();
}

/*
 * The device has an address of the set with a length that no subnet gives. It
 * leaves, by itself or with its set, all is answered, and it comes back: with the
 * same length. The end of the device ends that.
 */
static void length_is_kept(bool set_leaves, bool ipv6, const char *name)
{
	const struct start s = { ipv6 ? &vrrp_mac6 : &addr, 1, .vrrp = true, .ipv6 = ipv6 };
	struct zsvc_anycast *set = &bds[0].vpls->anycasts[0];
	const struct in6_addr old6 = set->addr6[0];
	const struct in_addr old4 = set->addr4[0];
	const uint8_t len = ipv6 ? 64 : 24;
	uint8_t old_len;
	char what[128];

	memset(&hand, 0, sizeof(hand));
	begin(&s);
	hand.on = true;
	hand.vrrp = true;
	hand.c = bds[0].addrs[0];
	old_len = hand.c->address->prefixlen;
	hand.c->address->prefixlen = len;
	hand_quiet(TO_EXTERNAL);
	hand_do(TO_EXTERNAL, H_OTHER_ADDS);
	hand_do(TO_EXTERNAL, H_TOLD);
	assert(elects(0, true));
	hand_quiet(TO_EXTERNAL);
	assert(hand.writer == ANOTHERS && advertised(0));

	if (set_leaves) {
		hand_set(SET_GONE, false);
	} else {
		darr_reset(set->addr4);
		darr_reset(set->addr6);
	}
	hand_pass();
	snprintfrr(what, sizeof(what), "%s: it goes with the length it has", name);
	say(what, hand.req && !hand.install && hand.len == len);
	hand_quiet(SET_GONE);
	assert(hand.writer == NOT_THERE);

	if (set_leaves) {
		hand_set(SET_GONE, true);
	} else {
		*darr_append(set->addr4) = old4;
		*darr_append(set->addr6) = old6;
	}
	hand_pass();
	(void)elects(0, true);
	for (unsigned int i = 0; !hand.req && i < 4; i++)
		hand_pass();
	snprintfrr(what, sizeof(what), "%s: it comes back with it", name);
	say(what, hand.req && hand.install && hand.len == len);
	hand_quiet(TO_EXTERNAL);

	hand_set(SET_GONE, false);
	hand_quiet(SET_GONE);
	zebra_services_if_gone(hand.c->ifp);
	snprintfrr(what, sizeof(what), "%s: nothing is known of a device that ended", name);
	say(what, !zsvc_kobj_find(&(struct zsvc_kobj){
			  .kind = ZSVC_KA,
			  .ifindex = hand.c->ifp->ifindex,
			  .addr = *hand.c->address,
		  }));
	hand_set(SET_GONE, true);
	hand.c->address->prefixlen = old_len;
	hand.on = false;
	services_reset();
}

static void addresses_change_hands(void)
{
	for (enum change change = 0; change < CHANGE_MAX; change++)
		for (enum out out = 0; out < OUT_MAX; out++) {
			changes_hands(change, out, false, 5);
			changes_hands(change, out, true, 3);
		}
	length_is_kept(false, false, "an address of another length leaves and comes back");
	length_is_kept(false, true, "an IPv6 address of another length leaves and comes back");
	length_is_kept(true, false, "a set with an address of another length goes and comes back");
	same_mac_elsewhere(ZSVC_EXTERNAL_VRRP, "an external-vrrp set elsewhere");
	same_mac_elsewhere(ZSVC_ALL_ACTIVE, "an all-active set elsewhere");
}

/*
 * The answer to an add is not clear, and the next one is refused: nobody knows
 * what filter is there
 */
static void refusal_behind_unclear(void)
{
	struct zsvc_kobj *o = NULL, *i;
	char buf[256] = "";

	begin(&one_stands_by);
	pass();
	frr_each (zsvc_kobjs, &zsvc_kobjs, i)
		if (i->kind == ZSVC_KF && i->req.op && i->op_want)
			o = i;
	if (o) {
		zreq_track_sent(o->track);
		zsvc_kobj_seen(o, ZSVC_K_OUT, NULL);
		zsvc_kobj_result(o, 0);
		pass();
		if (o->req.op && o->op_want) {
			zsvc_kobj_result(o, EBUSY);
			zsvc_kobj_refusal(o, buf, sizeof(buf));
		}
	}
	say("a refusal behind an answer that was not clear",
	    strstr(buf, "this node may drop the frames for the MAC"));
	services_reset();
}

static const struct frr_yang_module_info *const modules[] = { ZEBRA_YANG_MODULES };

int main(int argc, char **argv)
{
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
	bridge = dev_new("br1", ZEBRA_IF_BRIDGE, NULL);
	(void)zebra_l2_bridge_if_add(bridge);
	dev_told(bridge);
	rows_new();
	svi = svi_new("br1.10", VLAN);
	vpls = vpls_new("one", "vx10", VNI, VLAN);
	bds_new();
	filter_left();
	entry_steps();
	advertised_last();
	queue_is_long();
	answer_is_late();
	request_is_lost();
	message_beside_request();
	device_ends_behind_request();
	other_filter_beside_delete();
	address_is_repaired();
	address_of_the_set();
	refusal_text();
	entry_unclear();
	entry_other_way();
	addresses_leave();
	refusal_behind_unclear();
	filter_of_unknown_match(false);
	filter_of_unknown_match(true);
	filter_left_and_served("a left filter and a set that serves", false, false);
	filter_left_and_served("a left filter under the SVI and a set that serves", false, true);
	filter_left_and_served("a left filter and a vrrp set that serves", true, false);
	filter_left_and_served("a left filter under the SVI and a vrrp set that serves", true,
			       true);
	set_goes("a set that serves goes", true, false);
	set_goes("a set that stands by goes", false, false);
	set_goes("a set that stands by goes, the bridge's address", false, true);
	set_goes("a set that serves goes, the bridge's address", true, true);
	vni_changes();
	every_key();
	/* each refusal of the many below is a warning */
	zlog_startup_end();
	addresses_change_hands();
	one_svi();
	sets_gone_at_switch(false, false, "a set goes as the bridge begins to filter by VLAN");
	sets_gone_at_switch(true, false, "a vrrp set goes as the bridge begins to filter by VLAN");
	sets_gone_at_switch(false, true, "a set goes as the bridge ends to filter by VLAN");
	sets_gone_at_switch(true, true, "a vrrp set goes as the bridge ends to filter by VLAN");
	filtering_changes(false, false, false, false, "the bridge begins to filter by VLAN");
	filtering_changes(true, false, false, false,
			  "the bridge began to filter while zebra was away");
	filtering_changes(false, false, true, false, "the bridge no longer filters by VLAN");
	filtering_changes(false, true, false, false,
			  "the bridge begins to filter by VLAN, vrrp sets");
	filtering_changes(true, true, false, false,
			  "the bridge began to filter while zebra was away, vrrp sets");
	filtering_changes(false, true, true, false,
			  "the bridge no longer filters by VLAN, vrrp sets");
	filtering_changes(false, true, false, true,
			  "the bridge begins to filter by VLAN, IPv6 vrrp sets");
	filtering_changes(true, true, false, true,
			  "the bridge began to filter while zebra was away, IPv6 vrrp sets");
	filtering_changes(false, true, true, true,
			  "the bridge no longer filters by VLAN, IPv6 vrrp sets");
	standby_shown();
	standby_shown_together();
	filtering_changes_standby(false, false,
				  "the bridge begins to filter by VLAN, backups that route");
	filtering_changes_standby(true, false,
				  "the bridge began to filter while zebra was away, backups that route");
	filtering_changes_standby(false, true,
				  "the bridge no longer filters by VLAN, backups that route");
	if (missed)
		printf("  not found: %s\n", missed);
	say("what has a place is found there, before and behind each pass", !missed);
	/* the interfaces and what the services queued stay */
	_exit(failed);
}
