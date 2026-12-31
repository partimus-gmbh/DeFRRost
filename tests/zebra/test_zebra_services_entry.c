// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What the gateway of an external-vrrp set has in the kernel. That of a vrrp set has an
 * owner of its own, test_zebra_services_vrrp.c.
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
 * back.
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

#include "zebra/zebra_services.c"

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

bool __wrap_zebra_evpn_adv_vni_ready(vni_t vni)
{
	return true;
}

/* bgpd is connected */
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
	rows[n_rows++].after = zreq_number();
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
	struct zsvc_kobj key = { .ifindex = ifp->ifindex, .handle = handle };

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
	size_t reals = 0, bound = 0;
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
	if (zsvc_svi_reals_count(&zsvc_svi_reals) != reals ||
	    zsvc_br_reals_count(&zsvc_br_reals) != reals ||
	    zsvc_dev_reals_count(&zsvc_dev_reals) != reals)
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
	struct zsvc_kobj *o;

	while ((d = zsvc_deliveries_first(&zsvc_deliveries)))
		zsvc_delivery_free(d);
	while ((o = zsvc_kobjs_first(&zsvc_kobjs)))
		zsvc_kobj_free(o);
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
	/* its set's address on either device */
	struct connected *addrs[2];
} bds[N_BDS];
static const struct ethaddr plain_mac = { { 0x02, 0x00, 0x00, 0x00, 0x20, 0x0a } };

/* a case, and what the kernel has in it */
static struct {
	struct ethaddr mac;
	unsigned int n;
	/* the filter on the bridge is one of an earlier zebra */
	bool left;
	/* the SVI of the second bridge domain comes later */
	bool late;

	bool serves[N_BDS];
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

static bool kernel_answers(int error)
{
	struct zsvc_kobj *first = NULL, *o;

	frr_each (zsvc_kobjs, &zsvc_kobjs, o)
		if (o->req.op && (!first || o->req.op < first->req.op))
			first = o;
	if (!first && !n_rows)
		return false;
	if (n_rows && (!first || rows[0].after < first->req.op))
		first = NULL;
	kernel.refused = kernel.refused || error;
	if (!first) {
		row_answers(error, false);
		return true;
	}
	if (!error)
		kernel_filter(first->ifindex, first->handle,
			      first->op_want ? &first->op_mac : NULL);
	zsvc_kobj_result(first, error);
	return true;
}

static const struct zsvc_delivery *delivery_of(unsigned int bd);

static bool bridge_filters(void)
{
	return ((const struct zebra_if *)bridge->info)->l2info.br.bridge.vlan_aware;
}

/* A pass, and the pause of what was refused is over */
static void pass_later(void)
{
	struct zsvc_kobj *o;

	frr_each (zsvc_kobjs, &zsvc_kobjs, o)
		o->retry_at = 0;
	rows_now += 60 * 1000000;
	zfdb_table_turn(zfdb_br_table());
	zfdb_table_send_due(zfdb_br_table());
	pass();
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
		if (o->ifindex == ifp->ifindex && o->req.op && (!in || o->op_want))
			return true;
	return false;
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

	if (rows_wrong)
		return "a row is asked for that no frame finds";

	for (unsigned int i = 0; i < kernel.n; i++) {
		const char *why;

		if (kernel.gone[i])
			continue;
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

	for (unsigned int i = 1; i < kernel.n; i++)
		if (kernel.serves[i] != on)
			return NULL;
	for (unsigned int i = 0; i < kernel.n; i++) {
		if (announces(i) != on)
			return on ? "a node that serves announces nothing"
				  : "a node that stands by announces the MAC";
	}
	if (kernel_drops(bridge) == on)
		return "the filter of the SVI is not as the node";
	if (kernel.entries[0] != on)
		return "the bridge's own entry is not as the node";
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
		if (kernel_drops(bds[i].svi) == kernel.serves[i])
			return "the filter of the SVI is not as the node";
		if (kernel.entries[1 + i] != kernel.serves[i])
			return "the bridge's own entry is not as the node";
		if (darr_len(delivery_of(i)->retired))
			return "the old place is never forgotten";
	}
	return NULL;
}

enum step {
	S_PASS,
	S_ANSWER,
	S_REFUSE,
	/* a node that serves stands by, or the other way round */
	S_TURN,
	S_TURN_SECOND,
	S_SVI_COMES,
	STEP_MAX,
};

static const char *const step_names[] = {
	"pass", "answer", "refusal", "the first turns", "the second turns", "the second SVI comes",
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
	/* it has filtered, now it ends that */
	bool back;
};

/* The kernel and zebra as they are when the bridge begins to filter */
static void begin(const struct start *s)
{
	uint32_t handle = zsvc_mac_vrrp(s->mac) ? HANDLE : ZSVC_TC_HANDLE_OTHER;

	services_reset();
	memset(&kernel, 0, sizeof(kernel));
	kernel.mac = *s->mac;
	kernel.n = s->n;
	kernel.left = s->left;
	kernel.late = s->late;
	UNSET_FLAG(((struct zebra_if *)on_bridge->info)->flags, ZIF_FLAG_PROTODOWN);
	memcpy(on_bridge->hw_addr, s->mac, ETH_ALEN);
	for (unsigned int i = 0; i < N_BDS; i++) {
		memcpy(bds[i].dev->hw_addr, s->mac, ETH_ALEN);
		bds[i].vpls->anycasts[0].mac4 = *s->mac;
		bds[i].vpls->external_sets = i < s->n;
		UNSET_FLAG(((struct zebra_if *)bds[i].dev->info)->flags, ZIF_FLAG_PROTODOWN);
		serves(i, s->serving & (1 << i));
		zvown_link_told(bds[i].dev->ifindex);
	}
	zvown_link_told(on_bridge->ifindex);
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
	while (true) {
		pass();
		for (unsigned int i = 0; i < s->n; i++) {
			if (!announces(i))
				continue;
			if (kernel_drops(bridge))
				return "a node announces the MAC and drops its frames";
			if (filter_asked(bridge, false))
				return "a node announces the MAC and has no answer about a filter";
		}
		if (!kernel_answers(0))
			return NULL;
	}
}

/* ---- one set ---- */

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
	say("a long queue: the filter's delete is out", o && !o->op_want);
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
	assert(carried && request_out());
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
 * once that one is in
 */
static void filter_left_and_served(const char *name, bool filters)
{
	const struct start s = { &addr, 1, 1 };
	const uint32_t handle = HANDLE + 1;
	bool early = false, asked = false;
	char what[128];

	begin(&s);
	filtering(filters);
	kernel_filter(bridge->ifindex, handle, &addr);
	filter_found(bridge, handle, &addr);
	while (true) {
		const struct connected *c = bds[0].addrs[filters];

		pass();
		if (filter_goes(bridge, handle)) {
			asked = true;
			early = early || (!own_filter_in(handle) &&
					  (!kernel.serves[0] || !kernel.entries[filters] ||
					   !CHECK_FLAG(c->conf, ZEBRA_IFC_REAL)));
		}
		if (!kernel_answers(0))
			break;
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
	const uint external = zsvc_external_count;
	bool used;

	zsvc_external_count = 0;
	used = zsvc_irb_devices_used();
	zsvc_external_count = external;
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
	bds[0].vpls->external_sets = 0;
	for (unsigned int n = 0; n < 24; n++) {
		if (n == 12)
			filtering(true);
		pass_later();
		while (kernel_answers(0))
			;
	}
	return !kernel.entries[1] && !kernel_drops(bds[0].svi) && !kernel_drops(bridge) &&
	       (s->n < N_BDS || kernel.entries[2] == kernel.serves[1]);
}

static void sets_gone_at_switch(bool back, const char *name)
{
	bool ok = true;

	for (unsigned int n = 1; n <= N_BDS; n++)
		for (unsigned int serving = 0; serving < 1u << n; serving++)
			for (unsigned int k = 0; k < 9; k++) {
				const struct start s = {
					.mac = &addr,
					.n = n,
					.serving = serving,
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

/* Every order of steps from there, and to the end. False if something is wrong */
static bool walk(const struct start *s, unsigned long *n_walks)
{
	const unsigned int n_steps = s->back ? STEPS - 1 : STEPS;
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
		}
		why = moment_wrong();
		for (at = 0; at < n_steps && !why; at++) {
			if (!step_do(steps[at]))
				break;
			why = moment_wrong();
		}
		if (!why && at == n_steps)
			why = end_wrong();
		(*n_walks)++;
		if (why) {
			printfrr("%s: %pEA, %u bridge domains, serving 0x%x%s%s:", why, s->mac,
				 s->n, s->serving, s->left ? ", a filter is left" : "",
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

static void filtering_changes(bool left, bool back, const char *name)
{
	const struct ethaddr *const macs[] = { &addr, &plain_mac };
	unsigned long n_walks = 0;
	bool ok = true;

	for (unsigned int m = 0; m < array_size(macs); m++)
		for (unsigned int n = 1; n <= N_BDS; n++)
			for (unsigned int serving = 0; serving < 1u << n; serving++)
				for (unsigned int late = 0; late < (back ? 1 : n); late++) {
					const struct start s = {
						macs[m], n, serving, left, late, back,
					};

					ok = walk(&s, &n_walks) && ok;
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
		bds[i].addrs[0] = address_new(on_bridge, 1 + i);
		bds[i].addrs[1] = address_new(bds[i].dev, 1 + i);

		set->vpls = bds[i].vpls;
		strlcpy(set->name, "own", sizeof(set->name));
		set->redundancy = ZSVC_EXTERNAL_VRRP;
		set->has4 = true;
		*darr_append(set->addr4) = bds[i].addrs[0]->address->u.prefix4;
		strlcpy(bds[i].vpls->domains[0].name, "fabric",
			sizeof(bds[i].vpls->domains[0].name));
		zsvc_external_count++;
	}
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
		if (i->req.op && i->op_want)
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
	refusal_text();
	entry_unclear();
	entry_other_way();
	refusal_behind_unclear();
	filter_of_unknown_match(false);
	filter_of_unknown_match(true);
	filter_left_and_served("a left filter and a set that serves", false);
	filter_left_and_served("a left filter under the SVI and a set that serves", true);
	set_goes("a set that serves goes", true, false);
	set_goes("a set that stands by goes", false, false);
	set_goes("a set that stands by goes, the bridge's address", false, true);
	set_goes("a set that serves goes, the bridge's address", true, true);
	vni_changes();
	every_key();
	/* each refusal of the many below is a warning */
	zlog_startup_end();
	one_svi();
	sets_gone_at_switch(false, "a set goes as the bridge begins to filter by VLAN");
	sets_gone_at_switch(true, "a set goes as the bridge ends to filter by VLAN");
	filtering_changes(false, false, "the bridge begins to filter by VLAN");
	filtering_changes(true, false, "the bridge began to filter while zebra was away");
	filtering_changes(false, true, "the bridge no longer filters by VLAN");
	if (missed)
		printf("  not found: %s\n", missed);
	say("what has a place is found there, before and behind each pass", !missed);
	/* the interfaces and what the services queued stay */
	_exit(failed);
}
