// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What zebra writes to the VXLAN device for a MAC, for each change of its
 * tables: all of zebra but its main(), with a dataplane that answers what the
 * test says.
 *
 * Each step has the writes in their order, the device's row behind them and
 * the state of the row's object, written down by hand. The device's writes
 * are "dev .7" for the VTEP 192.0.2.7, "dev group" and "dev none", with
 * "static" for a row that does not move. "br net" and "" are the bridge's.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <fcntl.h>

#include <linux/if.h>
#include <linux/rtnetlink.h>

#include "lib/command.h"
#include "lib/debug.h"
#include "lib/frr_pthread.h"
#include "lib/frrevent.h"
#include "lib/if.h"
#include "lib/lib_vty.h"
#include "lib/memory.h"
#include "lib/mpls.h"
#include "lib/northbound.h"
#include "lib/printfrr.h"
#include "lib/privs.h"
#include "lib/vrf.h"
#include "lib/vty.h"
#include "lib/yang.h"
#include "lib/zapi_evpn.h"

#include "zebra/debug.h"
#include "zebra/interface.h"
#include "zebra/rib.h"
#include "zebra/table_manager.h"
#include "zebra/zebra_admin_if.h"
#include "zebra/zebra_backend.h"
#include "zebra/zebra_dplane.h"
#include "zebra/zebra_evpn.h"
#include "zebra/zebra_evpn_adapter_dev.h"
#include "zebra/zebra_evpn_adv.h"
#include "zebra/zebra_evpn_domain.h"
#include "zebra/zebra_evpn_fdb_wire.h"
#include "zebra/zebra_evpn_mac.h"
#include "zebra/zebra_evpn_mh.h"
#include "zebra/zebra_evpn_neigh.h"
#include "zebra/zebra_evpn_own_wire.h"
#include "zebra/zebra_evpn_rcv.h"
#include "zebra/zebra_evpn_vxlan.h"
#include "zebra/zebra_l2.h"
#include "zebra/zebra_l2_bridge_if.h"
#include "zebra/zebra_mpls.h"
#include "zebra/zebra_neigh.h"
#include "zebra/zebra_ns.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_services.h"
#include "zebra/zebra_vrf.h"
#include "zebra/zebra_vxlan.h"
#include "zebra/zebra_vxlan_if.h"
#include "zebra/zebra_vxlan_private.h"
#include "zebra/zserv.h"

#include "tests/zebra/test_evpn_fdb_answer.h"
#include "tests/zebra/test_evpn_l3_place.h"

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

/* the writes since the last check, the device's row, and what is unanswered */
static char ops[1024];
/* too many to write down */
static bool ops_uncounted;
static char row[64] = "none";
static struct zebra_dplane_ctx *asked[4 * ZFDB_OUT_MAX];
static unsigned int n_asked;
/* the errno the kernel has for a write of the device's row, 0: it takes it */
static int refuses;
/* the errno the kernel has for a write of the bridge's row, 0: it takes it */
static int br_refuses;
/* the kernel's word about a write of the bridge's row, if it is another one */
static enum zfdb_br_outcome br_word;
/* no row can be on the port, or a local one is in the way */
static bool no_place, local_row;
/* the bridge filters */
static bool filters;
/* the VLAN of the VNI's rows in the bridge */
static vlanid_t br_vlan;
/* what the domain says of a default gateway's MAC */
static bool gateway_static;

/* more than one MAC is there: each operation has the last octet of its own in front */
static bool names_macs;
/* the operations have the members a group is given */
static bool names_groups;
/* the group that the device's row was last asked for, 0: none */
static uint32_t row_group;

/* The nexthops and groups that the kernel has for the FDB */
static struct {
	uint32_t id;
	/* a nexthop's address */
	uint8_t last;
	/* a group's nexthops */
	unsigned int n;
	uint32_t members[4];
} fdb_nhs[16];

static unsigned int fdb_nh_of(uint32_t id)
{
	unsigned int i;

	for (i = 0; i < array_size(fdb_nhs) - 1 && fdb_nhs[i].id != id; i++)
		;
	return i;
}

/* The addresses the group leads to */
static const char *group_text(uint32_t id)
{
	static char buf[64];
	unsigned int at = fdb_nh_of(id);

	buf[0] = '\0';
	for (unsigned int i = 0; i < fdb_nhs[at].n; i++)
		snprintfrr(buf + strlen(buf), sizeof(buf) - strlen(buf), "%s.%u", i ? " " : "",
			   fdb_nhs[fdb_nh_of(fdb_nhs[at].members[i])].last);
	return buf;
}

static void op(const char *fmt, ...) PRINTFRR(1, 2);

static void op(const char *fmt, ...)
{
	size_t used = strlen(ops);
	va_list ap;

	if (ops_uncounted)
		return;
	if (used)
		used += snprintfrr(ops + used, sizeof(ops) - used, ", ");
	va_start(ap, fmt);
	vsnprintfrr(ops + used, sizeof(ops) - used, fmt, ap);
	va_end(ap);
}

static const char *wish_text(const struct zfdb_dev_wish *wish)
{
	static char buf[64];

	if (wish->to == ZFDB_DEV_TO_NONE)
		return "none";
	if (wish->to == ZFDB_DEV_TO_GROUP)
		snprintfrr(buf, sizeof(buf), "group");
	else if (IS_IPADDR_V6(&wish->vtep))
		snprintfrr(buf, sizeof(buf), "mapped .%u", wish->vtep.ipaddr_v6.s6_addr[15]);
	else
		snprintfrr(buf, sizeof(buf), ".%u", ntohl(wish->vtep.ipaddr_v4.s_addr) & 0xff);
	if (wish->is_static)
		strlcat(buf, " static", sizeof(buf));
	return buf;
}

/* What the bridge is asked for: "net", or a port of it with what is wished there */
static const char *br_text(const struct zfdb_br_operation *br)
{
	static const char *const wants[] = { "none", "", "access ", "host ", "release" };
	static const char *const asks[] = { "", ", own entry left", ", own entry",
					    ", no own entry" };
	static char buf[128];

	strlcpy(buf, wants[br->wish.want], sizeof(buf));
	if (br->wish.want == ZFDB_BR_NET)
		strlcat(buf, "net", sizeof(buf));
	else if (br->wish.want == ZFDB_BR_ACCESS || br->wish.want == ZFDB_BR_HOST)
		strlcat(buf, ifindex2ifname(br->wish.port, VRF_DEFAULT), sizeof(buf));
	if (br->wish.sticky)
		strlcat(buf, " static", sizeof(buf));
	if (br->wish.inactive)
		strlcat(buf, " inactive", sizeof(buf));
	if (br->local_goes)
		strlcat(buf, " over a local one", sizeof(buf));
	strlcat(buf, asks[br->gateway], sizeof(buf));
	if (br->unlearn) {
		strlcat(buf, " not on ", sizeof(buf));
		strlcat(buf, ifindex2ifname(br->unlearn, VRF_DEFAULT), sizeof(buf));
	}
	return buf;
}

/* The last operation on the bridge's row, and what a remote FIB was told with all of them */
static struct zfdb_br_operation last_op;
static uint8_t last_class;
static char words[512];

/*
 * A remote FIB that does what it is told: where the MAC goes in the device, in
 * the bridge without a VLAN and at a VLAN. That is a group's number, 1 for a
 * VTEP or 0. cut: a group has ended that it still names.
 */
static struct listener {
	uint32_t device;
	uint32_t no_vlan;
	uint32_t vlan;
	bool cut;
} listener;

static void listener_hears(const struct zfdb_key *key, const struct zfdb_br_say *say)
{
	uint32_t *bridge = key->vlan ? &listener.vlan : &listener.no_vlan;
	uint32_t to = 0;

	if (say->row.what == ZFDB_BR_NET && say->install)
		to = say->row.to.to == ZFDB_DEV_TO_GROUP ? say->row.to.group : 1;
	if (say->device)
		listener.device = to;
	if (say->bridge)
		*bridge = to;
}

static void words_of(const struct dplane_fdb_br *br)
{
	for (unsigned int i = 0; i < br->n_say; i++)
		listener_hears(&br->key, &br->say[i]);

	for (unsigned int i = 0; i < br->n_say; i++) {
		const struct zfdb_br_say *say = &br->say[i];
		size_t used = strlen(words);

		/* nobody looks at them in this case */
		if (used > sizeof(words) - 64)
			return;
		if (used)
			used += snprintfrr(words + used, sizeof(words) - used, ", ");
		if (say->row.what == ZFDB_BR_NET)
			snprintfrr(words + used, sizeof(words) - used, "%s %s%s%s VLAN %u",
				   say->install ? "add" : "delete", wish_text(&say->row.to),
				   say->device ? " device" : "", say->bridge ? " bridge" : "",
				   br->key.vlan);
		else
			snprintfrr(words + used, sizeof(words) - used, "%s %s%s VLAN %u",
				   say->install ? "add" : "delete",
				   ifindex2ifname(say->row.port, VRF_DEFAULT),
				   say->is_static ? " static" : "", br->key.vlan);
	}
}

static const char *mac_text(const struct zfdb_key *key)
{
	static char buf[8];

	buf[0] = '\0';
	if (names_macs)
		snprintfrr(buf, sizeof(buf), "%u ", key->mac.octet[ETH_ALEN - 1]);
	return buf;
}

__typeof__(dplane_tagged_enqueue) __wrap_dplane_tagged_enqueue;

/* What is asked for the rows of neighbors is no matter of the cases here */
static struct dplane_ctx_list_head neighbors_asked;
/* Nor is each request for a next hop or a group one of a row */
static struct dplane_ctx_list_head things_asked;

static void thing_asked(const struct dplane_nh_fdb_set *set);

void __wrap_dplane_tagged_enqueue(struct zebra_dplane_ctx **ctx)
{
	if (dplane_ctx_get_op(*ctx) == DPLANE_OP_NEIGH_SET) {
		dplane_ctx_enqueue_tail(&neighbors_asked, *ctx);
		*ctx = NULL;
		return;
	}
	if (dplane_ctx_get_op(*ctx) == DPLANE_OP_NH_FDB_SET) {
		thing_asked(dplane_ctx_get_nh_fdb_set(*ctx));
		dplane_ctx_enqueue_tail(&things_asked, *ctx);
		*ctx = NULL;
		return;
	}
	assert(n_asked < array_size(asked));
	if (dplane_ctx_get_op(*ctx) == DPLANE_OP_FDB_BR_SET) {
		last_op = dplane_ctx_get_fdb_br(*ctx)->op;
		last_class = dplane_ctx_get_tag_class(*ctx);
		words_of(dplane_ctx_get_fdb_br(*ctx));
		op("%sbr %s", mac_text(&dplane_ctx_get_fdb_br(*ctx)->key), br_text(&last_op));
	} else {
		assert(dplane_ctx_get_op(*ctx) == DPLANE_OP_FDB_DEV_SET);
		row_group = dplane_ctx_get_fdb_dev(*ctx)->wish.group;
		op("%sdev %s", mac_text(&dplane_ctx_get_fdb_dev(*ctx)->key),
		   wish_text(&dplane_ctx_get_fdb_dev(*ctx)->wish));
	}
	asked[n_asked++] = *ctx;
	*ctx = NULL;
}

/* The kernel ends a group with its last nexthop, and the rows that name it */
static void fdb_nh_ends(uint32_t nh_id)
{
	unsigned int at = fdb_nh_of(nh_id);

	if (names_groups && row_group == nh_id)
		op("a row loses its group");
	if (listener.device == nh_id || listener.no_vlan == nh_id || listener.vlan == nh_id)
		listener.cut = true;
	for (unsigned int i = 0; i < array_size(fdb_nhs); i++)
		if (names_groups && fdb_nhs[i].n == 1 && fdb_nhs[i].members[0] == nh_id)
			op("a group loses its nexthop");
	if (fdb_nhs[at].id == nh_id)
		memset(&fdb_nhs[at], 0, sizeof(fdb_nhs[at]));
}

static void thing_asked(const struct dplane_nh_fdb_set *set)
{
	const struct znh_wish *wish = &set->op.wish;
	unsigned int at = fdb_nh_of(set->number);

	if (wish->what == ZNH_NONE) {
		fdb_nh_ends(set->number);
		if (set->op.kind == ZNH_GROUP)
			op("group ends");
		return;
	}
	if (fdb_nhs[at].id != set->number)
		at = fdb_nh_of(0);
	fdb_nhs[at].id = set->number;
	fdb_nhs[at].last = ntohl(wish->gateway.ipaddr_v4.s_addr) & 0xff;
	fdb_nhs[at].n = wish->n;
	memcpy(fdb_nhs[at].members, wish->members, wish->n * sizeof(wish->members[0]));
	if (names_groups && wish->what == ZNH_GROUP)
		op("group to %s", group_text(set->number));
}

static void things_answered(void)
{
	size_t n = dplane_ctx_queue_count(&things_asked);

	while (n--) {
		struct zebra_dplane_ctx *ctx = dplane_ctx_dequeue(&things_asked);
		struct znh_operation *op = &dplane_ctx_get_nh_fdb_set(ctx)->op;

		op->result.outcome = op->wish.what == ZNH_NONE ? ZNH_ENDED : ZNH_STANDS;
		zevpn_req_route(ctx);
		dplane_ctx_fini(&ctx);
	}
}

/* Something waits for its answer */
static bool open_asked(void)
{
	return n_asked || dplane_ctx_queue_count(&things_asked);
}

/* There is no kernel to ask for the bond: it speaks no LACP */
__typeof__(zebra_if_bond_lacp) __wrap_zebra_if_bond_lacp;

struct zebra_if_lacp __wrap_zebra_if_bond_lacp(const struct zebra_if *bond_port)
{
	return (struct zebra_if_lacp){};
}

__typeof__(zsvc_vni_default_gateway_as_static) __wrap_zsvc_vni_default_gateway_as_static;

bool __wrap_zsvc_vni_default_gateway_as_static(vni_t vni)
{
	return gateway_static;
}

__typeof__(zsvc_adv_begin) __wrap_zsvc_adv_begin, __real_zsvc_adv_begin;
__typeof__(zsvc_adv_warn_delay) __wrap_zsvc_adv_warn_delay;

/* a disagreement of the services waits for its warning, and one was looked for */
static bool warning_waits, warning_due;

void __wrap_zsvc_adv_begin(bool all, bool commit)
{
	if (all)
		warning_due = true;
	__real_zsvc_adv_begin(all, commit);
}

long __wrap_zsvc_adv_warn_delay(void)
{
	return warning_waits ? 0 : -1;
}

static int count_objects(void *arg, struct memgroup *mg, struct memtype *mt)
{
	if (mt && strmatch(mt->name, "EVPN FDB row of a VXLAN device"))
		*(size_t *)arg = mt->n_alloc;
	return 0;
}

/* The objects of all devices, also of one that is gone */
static size_t objects(void)
{
	size_t n = 0;

	qmem_walk(count_objects, &n);
	return n;
}

static struct interface *br, *vx, *vx2, *access_port, *bond;
static struct zebra_evpn *evpn;

static int no_results(struct dplane_ctx_list_head *ctxs)
{
	return 0;
}

/* What zebra has queued for itself so far is done */
static void work_done(struct event *event)
{
	*(bool *)EVENT_ARG(event) = true;
}

static void work(void)
{
	struct event *t = NULL;
	struct event event;
	bool done = false;

	event_add_event(zrouter.master, work_done, &done, 0, &t);
	while (!done && event_fetch(zrouter.master, &event))
		event_call(&event);
}

/* the bridge's own entry of a gateway stands at the MAC's place, or its put is refused */
static bool own_entry;
static int own_refuses;

static void answer_br(struct zfdb_br_operation *asks)
{
	bool has = asks->wish.want == ZFDB_BR_NET || asks->wish.want == ZFDB_BR_ACCESS ||
		   asks->wish.want == ZFDB_BR_HOST;

	asks->result = (struct zfdb_br_result){
		.outcome = !has						      ? ZFDB_BR_NO_ROW
			   : no_place					      ? ZFDB_BR_NO_PLACE
			   : (br_refuses || (local_row && !asks->local_goes)) ? ZFDB_BR_REFUSED
									      : ZFDB_BR_STANDS,
		.err = has ? br_refuses : 0,
		.inactive = asks->wish.inactive,
	};
	if (asks->gateway == ZFDB_GW_ASK_ON) {
		own_entry = !own_refuses;
		asks->result.own_err = own_refuses;
	} else if (asks->gateway == ZFDB_GW_ASK_OFF)
		own_entry = false;
	if (own_entry && asks->gateway != ZFDB_GW_ASK_NOTHING)
		asks->result = (struct zfdb_br_result){ .outcome = ZFDB_BR_OWN_ENTRY };
	if (br_word)
		asks->result.outcome = br_word;
}

/* The kernel answers all it was asked, as the operation's result says */
static void answer(void)
{
	struct zebra_dplane_ctx *now[array_size(asked)], *neighbor;
	unsigned int i, n = n_asked;

	while ((neighbor = dplane_ctx_dequeue(&neighbors_asked)))
		fdb_answer(&neighbor);
	things_answered();
	n = n_asked;
	/* an answer can bring the next operation at once */
	memcpy(now, asked, n * sizeof(now[0]));
	n_asked = 0;
	for (i = 0; i < n; i++) {
		bool bridge = dplane_ctx_get_op(now[i]) == DPLANE_OP_FDB_BR_SET;
		struct dplane_fdb_dev *set;
		bool wished;

		if (bridge) {
			answer_br(&dplane_ctx_get_fdb_br(now[i])->op);
			assert(zevpn_req_route(now[i]));
			dplane_ctx_fini(&now[i]);
			continue;
		}
		set = dplane_ctx_get_fdb_dev(now[i]);
		wished = set->wish.to != ZFDB_DEV_TO_NONE;
		set->result.outcome = refuses && wished ? ZFDB_DEV_REFUSED
				      : wished		? ZFDB_DEV_STANDS
							: ZFDB_DEV_NO_ROW;
		set->result.err = wished ? refuses : 0;
		/* a device that the VNI has left loses its row behind that */
		if (!evpn->binding->vxlan_if ||
		    set->key.ifindex == evpn->binding->vxlan_if->ifindex)
			strlcpy(row, refuses ? "none" : wish_text(&set->wish), sizeof(row));
		assert(zevpn_req_route(now[i]));
		dplane_ctx_fini(&now[i]);
	}
}

static const struct ethaddr addr = { { 0x00, 0x00, 0x5e, 0x00, 0x53, 0x01 } };

static void result(const char *name, bool ok);

static void check(const char *name, const char *want_ops, const char *want_row,
		  const char *want_object)
{
	static const char *const states[] = { "none", "due", "out", "settled", "hold", "stopped" };
	const struct zfdb_dev_obj *obj;
	const char *state;
	unsigned int i;
	bool ok;

	/* a refusal of the device's row sends the bridge's once more */
	work();
	for (i = 0; i < 4 && open_asked(); i++) {
		answer();
		work();
	}
	obj = zfdb_dev_find(evpn->binding->vxlan_if, evpn->vni, &addr);
	state = states[obj ? obj->state : ZFDB_NONE];
	ok = strmatch(ops, want_ops) && strmatch(row, want_row) && strmatch(state, want_object) &&
	     !n_asked;
	printf("%s%s: %s\n", filters ? "a bridge that filters, " : "", name, ok ? "OK" : "failed");
	if (!ok) {
		printf("  got:  %s | %s | %s\n  want: %s | %s | %s\n", ops, row, state, want_ops,
		       want_row, want_object);
		failed = 1;
	}
	ops[0] = '\0';
}

static struct interface *dev_new(const char *name, enum zebra_iftype type)
{
	static ifindex_t next_index = 100;
	struct interface *ifp = if_get_by_name(name, VRF_DEFAULT, VRF_DEFAULT_NAME);
	struct zebra_if *zif = ifp->info;

	if_set_index(ifp, next_index++);
	zebra_ns_link_ifp(zebra_ns_get(), ifp);
	zif->zif_type = type;
	SET_FLAG(ifp->status, ZEBRA_INTERFACE_ACTIVE);
	ifp->flags = IFF_UP | IFF_RUNNING | IFF_LOWER_UP;
	return ifp;
}

/* The kernel says something about the device: only its record hears it */
static void says(struct interface *ifp, bool lives)
{
	struct zebra_dplane_ctx *ctx = dplane_ctx_alloc();

	dplane_ctx_set_op(ctx, lives ? DPLANE_OP_INTF_INSTALL : DPLANE_OP_INTF_DELETE);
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

static struct interface *vxlan_new(const char *name, vni_t vni)
{
	struct interface *ifp = dev_new(name, ZEBRA_IF_VXLAN);
	struct zebra_if *zif = ifp->info;

	zif->l2info.vxl.vni_info.iftype = ZEBRA_VXLAN_IF_VNI;
	zif->l2info.vxl.vni_info.vni.vni = vni;
	zif->l2info.vxl.vni_info.vni.access_vlan = 10;
	zebra_vxlan_if_vni_written(zif, &zif->l2info.vxl.vni_info.vni);
	zif->zif_slave_type = ZEBRA_IF_SLAVE_BRIDGE;
	zif->brslave_info.bridge_ifindex = br->ifindex;
	zebra_l2_port_bridge_set(zif, br);
	says(ifp, true);
	return ifp;
}

/* The port is one of the bridge */
static void port_in(struct interface *port)
{
	struct zebra_if *zif = port->info;

	zif->zif_slave_type = ZEBRA_IF_SLAVE_BRIDGE;
	zif->brslave_info.bridge_ifindex = br->ifindex;
	zebra_l2_port_bridge_set(zif, br);
	says(port, true);
}

static struct ipaddr vtep(uint8_t last)
{
	struct ipaddr ip = { .ipa_type = IPADDR_V4 };

	ip.ipaddr_v4.s_addr = htonl(0xc0000200 | last);
	return ip;
}

static const esi_t far = { { 0x00, 1, 2, 3, 4, 5, 6, 7, 8, 9 } };
static const esi_t own = { { 0x00, 9, 8, 7, 6, 5, 4, 3, 2, 1 } };

static uint32_t sequence;

/* A route of the MAC from 192.0.2.last, or for a segment */
static void route(uint8_t last, uint8_t flags, const esi_t *esi)
{
	struct ipaddr ip = vtep(last);

	zebra_evpn_mac_remote_macip_add(evpn, &addr, &ip, &ip, flags, ++sequence, esi);
}

static struct zebra_mac *mac(void)
{
	return zebra_evpn_mac_lookup(evpn, &addr);
}

static void route_goes(void)
{
	zebra_evpn_rem_mac_del(evpn, mac());
}

/* The bridge has learned it on the port */
static void learned(struct interface *ifp)
{
	zebra_evpn_add_update_local_mac(evpn, ifp, &addr, 10, false, false, false, mac());
}

static void segment_vtep(const esi_t *esi, uint8_t last, bool there)
{
	struct ipaddr ip = vtep(last);

	if (there)
		zebra_evpn_remote_es_add(esi, &ip, ZAPI_ES_VTEP_FLAG_NEXT_HOP, 1);
	else
		zebra_evpn_remote_es_del(esi, &ip, 1);
}

static void places(void)
{
	route(7, 0, zero_esi);
	check("a route comes", "dev .7, br net", ".7", "settled");
	route(8, 0, zero_esi);
	check("from another VTEP", "dev .8, br net", ".8", "settled");
	route(8, ZEBRA_MACIP_TYPE_STICKY, zero_esi);
	check("it is static now", "dev .8 static, br net static", ".8 static", "settled");
	route(8, 0, zero_esi);
	check("and not any more", "dev .8, br net", ".8", "settled");

	learned(access_port);
	check("a host has it here", "br host p1, dev none", "none", "none");
	learned(access_port);
	check("it speaks again", "", "none", "none");
	route(7, 0, zero_esi);
	check("it is behind the VTEP again", "dev .7, br net", ".7", "settled");

	segment_vtep(&far, 7, true);
	route(7, 0, &far);
	check("a route with a segment", "dev group, br net", "group", "settled");
	learned(access_port);
	check("a host of a segment is here", "br host p1, dev none", "none", "none");
	route(7, 0, &far);
	check("on the segment again", "dev group, br net", "group", "settled");
	segment_vtep(&far, 7, false);
	check("the segment's last VTEP goes", "br none, dev none, group ends", "none", "none");
	segment_vtep(&far, 7, true);
	check("the VTEP is back", "dev group, br net", "group", "settled");
	route(7, 0, zero_esi);
	check("the route has no segment any more", "dev .7, br net", ".7", "settled");
	route_goes();
	check("the route goes", "br none, dev none", "none", "none");
	check("nothing happens", "", "none", "none");
}

static void frozen(void)
{
	zebra_vrf_get_evpn()->dad_freeze = true;
	route(7, 0, zero_esi);
	check("a MAC before it is a duplicate", "dev .7, br net", ".7", "settled");
	mac()->dad_duplicate = true;
	zebra_evpn_mac_dad_policy(evpn, mac(), false);
	check("duplicates are held still", "br none, dev none", "none", "none");
	route(8, 0, zero_esi);
	check("its route changes", "br none, dev none", "none", "none");
	zebra_evpn_mac_dad_release(evpn, mac());
	check("it is a duplicate no more", "dev .8, br net", ".8", "settled");
	route_goes();
	check("the route goes behind it", "br none, dev none", "none", "none");
	zebra_vrf_get_evpn()->dad_freeze = false;
}

static void own_segment(void)
{
	struct zebra_if *zif = bond->info;
	esi_t mine = own;

	zebra_evpn_if_init(zif);
	zebra_evpn_es_attach(zif, &mine);
	segment_vtep(&own, 7, true);
	route(7, 0, zero_esi);
	check("a MAC of a VTEP", "dev .7, br net", ".7", "settled");
	zebra_evpn_proc_sync_mac_update(evpn, &addr, 0, NULL, ZEBRA_MACIP_TYPE_SYNC_PATH,
					++sequence, &own);
	check("it is on the own segment", "dev group, br net", "group", "settled");
	zebra_evpn_es_if_oper_state_change(zif, false);
	check("the segment's link goes", "dev group, br net", "group", "settled");
	zebra_evpn_es_if_oper_state_change(zif, true);
	/* the bond is in no bridge, so the MAC cannot be on it */
	check("the link is back", "dev group, br net", "group", "settled");
	zebra_evpn_es_if_oper_state_change(zif, false);
	check("it goes again", "dev group, br net", "group", "settled");
	segment_vtep(&own, 7, false);
	check("the peer leaves the segment", "br none, dev none, group ends", "none", "none");
	segment_vtep(&own, 7, true);
	check("and is on it again", "dev group, br net", "group", "settled");
	zebra_evpn_del_local_mac(evpn, mac(), true);
	check("the MAC of the segment goes", "br none, dev none", "none", "none");
	zebra_evpn_es_if_oper_state_change(zif, true);
	check("nobody has it", "", "none", "none");
}

static struct ipaddr host(uint8_t last)
{
	struct ipaddr ip = { .ipa_type = IPADDR_V4 };

	ip.ipaddr_v4.s_addr = htonl(0xc6336400 | last);
	return ip;
}

static struct zebra_neigh *neighbor(uint8_t last)
{
	struct ipaddr ip = host(last);

	return zebra_evpn_neigh_lookup(evpn, &ip);
}

/* A peer of the segment says that it has the MAC, or an address of it */
static void peer_has_mac(uint8_t flags)
{
	zebra_evpn_proc_sync_mac_update(evpn, &addr, 0, NULL, ZEBRA_MACIP_TYPE_SYNC_PATH | flags,
					++sequence, &own);
}

static void peer_has_address(uint8_t last, uint8_t flags)
{
	struct ipaddr ip = host(last), peer = vtep(7), none = {};
	const struct zebra_if *zif = bond->info;

	SET_FLAG(zif->es_info.es->flags, ZEBRA_EVPNES_READY_FOR_BGP);
	zebra_evpn_rcv_remote_add(evpn, &addr, &ip, ZEBRA_MACIP_TYPE_SYNC_PATH | flags, 0,
				  ++sequence, &none, &own, &peer, 1);
}

static void peer_address_ends(uint8_t last)
{
	struct ipaddr ip = host(last), none = {};

	zebra_evpn_rcv_remote_del(evpn, &addr, &ip, &none, 1);
}

/* The MAC of a host on the own segment, whose port is in no bridge: static by a peer or not */
static void static_by_a_peer(void)
{
	struct zebra_if *zif = bond->info;
	esi_t mine = own;

	port_in(bond);
	zebra_evpn_mh_mac_holdtime_update(NULL, 0, false);
	zebra_evpn_es_if_oper_state_change(zif, false);
	peer_has_mac(0);
	check("a peer has a MAC of the segment that is down", "dev group, br net", "group",
	      "settled");
	zebra_evpn_sync_mac_del(mac());
	while (event_is_scheduled(mac()->hold_timer))
		work();
	check("the peer has it no more, and the hold ends",
	      "dev group, br net, br host bond1 inactive, dev none", "none", "none");
	peer_has_mac(ZEBRA_MACIP_TYPE_PROXY_ADVERT);
	check("a peer speaks for it", "dev group, br net", "group", "settled");
	/* the port's entry is changed to one that does not move, and back */
	zebra_evpn_add_update_local_mac(evpn, bond, &addr, 10, true, true, true, mac());
	check("its port's entry is sticky", "dev group static, br net static", "group static",
	      "settled");
	zebra_evpn_add_update_local_mac(evpn, bond, &addr, 10, false, true, true, mac());
	check("its port's entry is not sticky", "dev group, br net", "group", "settled");
	zebra_evpn_sync_mac_del(mac());
	check("and does not any more", "br host bond1 inactive, dev none", "none", "none");

	peer_has_address(1, ZEBRA_MACIP_TYPE_PROXY_ADVERT);
	check("a peer has an address of it", "dev group, br net", "group", "settled");
	peer_address_ends(1);
	check("the address is not the peer's any more", "br host bond1 inactive, dev none", "none",
	      "none");
	peer_has_address(1, ZEBRA_MACIP_TYPE_PROXY_ADVERT);
	check("it is again", "dev group, br net", "group", "settled");
	zebra_evpn_neigh_del(evpn, neighbor(1));
	check("the neighbor goes", "br host bond1 inactive, dev none", "none", "none");

	peer_has_mac(0);
	peer_has_address(1, 0);
	check("a peer has the MAC with an address", "dev group, br net", "group", "settled");
	zebra_evpn_del_local_mac(evpn, mac(), true);
	/* a peer's word on an address is about the segment, and the MAC has left that */
	check("the host is not here any more", "br none, dev none", "none", "none");
	peer_address_ends(1);
	check("its neighbor goes", "", "none", "none");
	peer_has_mac(0);
	check("the peer has the MAC again", "dev group, br net", "group", "settled");
	zebra_evpn_sync_mac_del(mac());
	while (event_is_scheduled(mac()->hold_timer))
		work();
	check("what the peers said is forgotten",
	      "dev group, br net, br host bond1 inactive, dev none", "none", "none");
	zebra_evpn_del_local_mac(evpn, mac(), true);
	check("the MAC goes too", "", "none", "none");

	zebra_l2_port_bridge_set(zif, NULL);
	zebra_evpn_es_if_oper_state_change(zif, true);
	peer_has_mac(0);
	check("a peer has a MAC of the segment that is up", "dev group, br net", "group",
	      "settled");
	/* the port is in no bridge: nobody flushes the MAC */
	zebra_evpn_es_detach(zif->es_info.es);
	check("the segment has no port any more", "dev group, br net", "group", "settled");
	zebra_evpn_es_attach(zif, &mine);
	check("the segment has a port that is up", "dev group, br net", "group", "settled");
	zebra_evpn_del_local_mac(evpn, mac(), true);
	check("the segment is empty", "br none, dev none", "none", "none");
}

/* ---- the form of the segment's port ---- */

/* what a peer of the segment has: a route of the MAC, or one with an address of it */
#define PEER_MAC	   0x1
#define PEER_MAC_PROXY	   0x2
#define PEER_ADDRESS	   0x4
#define PEER_ADDRESS_PROXY 0x8

static void peer_route(const struct ipaddr *ip, bool proxy, bool there)
{
	const uint8_t flags = ZEBRA_MACIP_TYPE_SYNC_PATH |
			      (proxy ? ZEBRA_MACIP_TYPE_PROXY_ADVERT : 0);
	const struct ipaddr none = {}, peer = vtep(7);

	if (there)
		zebra_evpn_rcv_remote_add(evpn, &addr, ip, flags, 0, 5, &none, &own, &peer, 1);
	else
		zebra_evpn_rcv_remote_del(evpn, &addr, ip, &none, 1);
}

static void peer_routes(unsigned int peer, bool there)
{
	const struct ipaddr ip = host(1);

	if (peer & (PEER_MAC | PEER_MAC_PROXY))
		peer_route(NULL, peer & PEER_MAC_PROXY, there);
	if (peer & (PEER_ADDRESS | PEER_ADDRESS_PROXY))
		peer_route(&ip, peer & PEER_ADDRESS_PROXY, there);
}

/* The peers of the segment have the part in the MAC that their routes say */
static bool peers_part(unsigned int peer)
{
	const struct zebra_neigh *n = neighbor(1);
	const bool address = peer & (PEER_ADDRESS | PEER_ADDRESS_PROXY);

	return mac() && mac()->es && mac()->own.peer_active == !!(peer & PEER_MAC) &&
	       mac()->own.peer_proxy == !!(peer & PEER_MAC_PROXY) &&
	       mac()->sync_neigh_cnt == address && !!n == address &&
	       (!n || (n->now.peer_active == !!(peer & PEER_ADDRESS) &&
		       n->now.peer_proxy == !!(peer & PEER_ADDRESS_PROXY)));
}

/* A host that was heard here, static or not, has the MAC as it was, and nobody else has a part */
static bool own_part_alone(bool heard, bool is_static)
{
	if (neighbor(1))
		return false;
	if (!heard)
		return !mac();
	return mac() && mac()->es && mac()->own.host == ZEVPN_MAC_HOST_HEARD &&
	       mac()->own.host_static == is_static && !zebra_evpn_mac_is_static(mac()) &&
	       !event_is_scheduled(mac()->hold_timer);
}

static void form_is(struct zebra_evpn_es *es, bool closed)
{
	es->port_lock.locked = closed;
	zevpn_hosts_form_changed(es);
	work();
}

/* held: the peer's routes have gone in front of the change, and the hold runs */
static bool form_there_and_back(struct zebra_evpn_es *es, unsigned int peer, bool heard,
				bool is_static, bool held)
{
	const char *bad = NULL;

	if (heard)
		zebra_evpn_add_update_local_mac(evpn, bond, &addr, 10, is_static, false, false,
						mac());
	peer_routes(peer, true);
	if (peer && (!peers_part(peer) || (mac()->own.host == ZEVPN_MAC_HOST_HEARD) != heard))
		bad = "before the change";
	if (held)
		peer_routes(peer, false);
	form_is(es, true);
	if (!bad && !own_part_alone(heard, is_static))
		bad = "closed";
	/* one that comes to a closed form is kept and has no part */
	if (!held) {
		peer_routes(peer, true);
		if (!bad && !own_part_alone(heard, is_static))
			bad = "a route comes to the closed form";
	}
	form_is(es, false);
	if (!peer || held) {
		if (!bad && !own_part_alone(heard, is_static))
			bad = "open again, without a route";
	} else if (!bad &&
		   (!peers_part(peer) || (mac()->own.host == ZEVPN_MAC_HOST_HEARD) != heard ||
		    mac()->own.host_static != is_static)) {
		bad = "open again";
	}
	/* nothing is left for the next one */
	form_is(es, true);
	peer_routes(peer, false);
	if (mac())
		zebra_evpn_del_local_mac(evpn, mac(), true);
	form_is(es, false);
	if (!bad && (mac() || neighbor(1)))
		bad = "the end";
	if (bad)
		printf("  peer 0x%x, host %s%s%s: %s, %s\n", peer, heard ? "heard" : "not here",
		       is_static ? ", static" : "", held ? ", held" : "", bad,
		       neighbor(1) ? "with an address" : "");
	return !bad;
}

static void form_of_the_port(void)
{
	struct zebra_evpn_es *es = ((struct zebra_if *)bond->info)->es_info.es;
	const uint32_t flags = es->flags;
	bool ok = true;

	port_in(bond);
	zebra_evpn_vl_mbr_ref(10, bond->info);
	SET_FLAG(es->flags, ZEBRA_EVPNES_READY_FOR_BGP);
	for (unsigned int peer = 0; peer < 16; peer++) {
		if ((peer & 3) == 3 || (peer & 12) == 12)
			continue;
		for (unsigned int i = 0; i < 6; i++)
			if (i % 3 != 2)
				ok = form_there_and_back(es, peer, i % 3, false, i / 3) && ok;
			else
				ok = form_there_and_back(es, peer, true, true, i / 3) && ok;
	}
	es->flags = flags;
	zebra_evpn_vl_mbr_deref(10, bond->info);
	zebra_l2_port_bridge_set(bond->info, NULL);
	result(filters ? "a bridge that filters, the form of the port changes and back, with each host and each part of a peer"
		       : "the form of the port changes and back, with each host and each part of a peer",
	       ok);
}

/* The MAC stays for a neighbor when its route goes */
static void kept_by_a_neighbor(void)
{
	struct ipaddr near_ip = host(1), far_ip = host(2), ip = vtep(7);

	route(7, 0, zero_esi);
	zebra_evpn_local_neigh_update(evpn, br, &near_ip, &addr, false, ZADDR_HOST_ANSWERED,
				      ZADDR_SPOKE);
	check("a neighbor here has the MAC of a VTEP", "dev .7, br net", ".7", "settled");
	route_goes();
	check("its route goes, the MAC stays", "br none, dev none", "none", "none");
	route(7, 0, zero_esi);
	zebra_evpn_neigh_remote_macip_add(evpn, &far_ip, mac(), &ip, 0, 0, sequence);
	route_goes();
	check("a neighbor of the VTEP has it too", "dev .7, br net", ".7", "settled");
	zebra_evpn_neigh_del(evpn, neighbor(2));
	zebra_evpn_deref_ip2mac(evpn, mac());
	check("the VTEP's neighbor goes", "br none, dev none", "none", "none");
	zebra_evpn_neigh_del(evpn, neighbor(1));
	zebra_evpn_mac_del(evpn, mac());
	check("the MAC goes with the last neighbor", "", "none", "none");
}

/* One change of a MAC alone, without the ones its callers have around it */
static void one_change(void)
{
	struct zebra_evpn_es *es;

	route(7, 0, zero_esi);
	check("a route for one change", "dev .7, br net", ".7", "settled");
	zebra_evpn_mac_del(evpn, mac());
	check("the MAC is deleted without its removal", "br none, dev none", "none", "none");
	route(7, 0, zero_esi);
	check("a route before a device here has the MAC", "dev .7, br net", ".7", "settled");
	zebra_evpn_mac_gateway_takes(mac(), false);
	zebra_evpn_mac_gateway_gives(mac());
	check("a device here takes the MAC over", "br none, dev none", "none", "none");

	route(7, 0, &far);
	check("a route with a segment for one change", "dev group, br net", "group", "settled");
	es = mac()->es;
	zebra_evpn_es_mac_deref_entry(mac());
	check("the MAC leaves the segment", "dev .7, br net", ".7", "settled");
	zebra_evpn_es_mac_ref_entry(mac(), es);
	check("the MAC is on the segment", "dev group, br net", "group", "settled");
	route_goes();
	check("its route goes", "br none, dev none", "none", "none");

	zebra_vrf_get_evpn()->dad_freeze = true;
	route(7, 0, zero_esi);
	check("a route before the detection", "dev .7, br net", ".7", "settled");
	mac()->dad_duplicate = true;
	zebra_evpn_mac_dad_policy(evpn, mac(), false);
	check("a duplicate for one change", "br none, dev none", "none", "none");
	zebra_evpn_mac_dad_clear(mac());
	check("the detection forgets it", "dev .7, br net", ".7", "settled");
	zebra_vrf_get_evpn()->dad_freeze = false;
	route_goes();
	check("the route of it goes", "br none, dev none", "none", "none");

	route(7, 0, &far);
	check("the segment's last MAC", "dev group, br net", "group", "settled");
	/* no VTEP counts for it any more, the group is there */
	UNSET_FLAG(mac()->es->flags, ZEBRA_EVPNES_REMOTE);
	route(7, 0, zero_esi);
	check("the row leaves the group before it ends", "dev .7, br net, group ends", ".7",
	      "settled");
	route_goes();
	check("the last route goes", "br none, dev none", "none", "none");

	segment_vtep(&far, 7, true);
	route(7, 0, &far);
	check("a segment with one MAC", "dev group, br net", "group", "settled");
	UNSET_FLAG(mac()->es->flags, ZEBRA_EVPNES_REMOTE);
	/* all that is due is sent in the middle, when it has no segment and still an address */
	zebra_evpn_mac_del(evpn, mac());
	check("the segment ends with the MAC", "br none, dev none, group ends", "none", "none");
}

static void default_gateway(void)
{
	struct ipaddr ip = vtep(7);

	route(7, ZEBRA_MACIP_TYPE_GW, zero_esi);
	check("a default gateway's MAC", "dev .7, br net", ".7", "settled");
	gateway_static = true;
	zebra_evpn_rcv_settings_reconcile();
	check("gateways are static, zebra has no route of it", "dev .7 static, br net static",
	      ".7 static", "settled");
	gateway_static = false;
	zebra_evpn_rcv_settings_reconcile();
	check("gateways are not static", "dev .7, br net", ".7", "settled");
	route_goes();
	check("the gateway goes", "br none, dev none", "none", "none");

	zebra_evpn_rcv_remote_add(evpn, &addr, NULL, ZEBRA_MACIP_TYPE_GW, 0, ++sequence, &ip,
				  zero_esi, &ip, 1);
	check("a default gateway with its route", "dev .7, br net", ".7", "settled");
	gateway_static = true;
	zebra_evpn_rcv_settings_reconcile();
	check("gateways are static, one write for its route", "dev .7 static, br net static",
	      ".7 static", "settled");
	gateway_static = false;
	zebra_evpn_rcv_settings_reconcile();
	check("gateways are not static, one write again", "dev .7, br net", ".7", "settled");
	zebra_evpn_rcv_remote_del(evpn, &addr, NULL, &ip, 1);
	check("the gateway goes with its route", "br none, dev none", "none", "none");
}

static void bridge_filters(bool yes)
{
	struct zebra_if *zif = br->info;

	zif->l2info.br.bridge.vlan_aware = yes;
	filters = yes;
	device_moved(vx);
}

static void vlan_is(vlanid_t vlan)
{
	struct zebra_vxlan_vni *vni = &((struct zebra_if *)vx->info)->l2info.vxl.vni_info.vni;

	vni->access_vlan = vlan;
	zebra_vxlan_if_vni_written(vx->info, vni);
	device_moved(vx);
}

/* The instance gets the place on its device or loses it */
static void place_is(const struct zevpn_binding *b, bool has)
{
	struct zevpn_devices to = {
		.at = b->held,
		.vxlan = b->vxlan_if,
		.bridge = b->bridge_if,
		.svi = b->svi_if,
		.macvlan = b->mac_vlan_if,
	};

	to.at.place.has = has;
	zevpn_bind(b, &to, false);
}

/* Another VNI of its kind is on the VLAN of the instance too, or on its bridge without filtering */
static void vlan_shared(const struct zevpn_binding *b, bool shared)
{
	place_is(b, !shared);
}

static void device_changes(void)
{
	struct zebra_if *zif = vx->info;

	route(7, 0, zero_esi);
	check("a route before the device changes", "dev .7, br net", ".7", "settled");
	says(vx, true);
	zebra_vxlan_if_up(vx);
	check("an ordinary message", "", ".7", "settled");
	UNSET_FLAG(vx->flags, IFF_UP | IFF_RUNNING);
	says(vx, true);
	strlcpy(row, "none", sizeof(row));
	SET_FLAG(vx->flags, IFF_UP | IFF_RUNNING);
	says(vx, true);
	zebra_vxlan_if_up(vx);
	check("the device was down and is up", "dev .7, br net", ".7", "settled");
	zebra_vxlan_if_up(vx);
	check("another message of it", "", ".7", "settled");

	zebra_l2_port_bridge_set(zif, NULL);
	device_moved(vx);
	check("the device's bridge ends alone", "br release, dev none", "none", "none");
	zebra_l2_port_bridge_set(zif, br);
	device_moved(vx);
	check("it has a bridge again", "dev .7, br net", ".7", "settled");

	bridge_filters(true);
	check("the rows are at the VLAN", "dev .7, br net", ".7", "settled");
	vlan_is(0);
	check("its VNI has no VLAN any more", "br release, dev none", "none", "none");
	vlan_is(10);
	check("the VNI has its VLAN again", "dev .7, br net", ".7", "settled");
	vlan_shared(evpn->binding, true);
	check("no VNI has the VLAN, there are two", "br release, dev none", "none", "none");
	vlan_shared(evpn->binding, false);
	check("one alone is left on the VLAN", "dev .7, br net", ".7", "settled");
	bridge_filters(false);
	check("the rows are at the bridge again", "br release, dev .7, br net", ".7", "settled");

	l2_on_vxlan(evpn, NULL);
	check("the instance has no device", "br release, dev none", "none", "none");
	l2_on_vxlan(evpn, vx);
	check("it has the device again", "dev .7, br net", ".7", "settled");
	l2_on_vxlan(evpn, vx2);
	check("it has another device", "dev .7, br net, dev none", ".7", "settled");
	l2_on_vxlan(evpn, vx);
	check("and the first one", "dev .7, br net, dev none", ".7", "settled");

	refuses = ENOSPC;
	route(8, 0, zero_esi);
	check("the kernel refuses", "dev .8, br net, br none", "none", "hold");
	route(8, 0, zero_esi);
	check("the same row is wished within the pause", "br none", "none", "hold");
	refuses = 0;
	route(7, 0, zero_esi);
	check("another row is wished", "br none, dev .7, br net", ".7", "settled");

	route(8, 0, zero_esi);
	says(vx, false);
	if (objects())
		op("%zu objects", objects());
	check("the device ends while a write is out", "dev .8, br net", ".8", "none");
	route(7, 0, zero_esi);
	check("a device without a record", "br none", ".8", "none");
	says(vx, true);
	route_goes();
	check("the route goes, a new device has the index", "br none, dev none", "none", "none");
}

/* A route of the VTEP's gives its router MAC to the L3 instance, or takes it back */
static void router_mac_at(struct zebra_l3vni *zl3vni, const struct ethaddr *rmac,
			  const struct ipaddr *ip, bool there)
{
	struct zebra_vrf *zvrf = zebra_vrf_lookup_by_id(VRF_DEFAULT);
	struct evpn_nh_holder holder = { .vrf_id = VRF_DEFAULT };

	str2prefix("10.9.0.0/24", &holder.p);
	zvrf->l3vni = zl3vni->vni;
	if (there)
		zebra_vxlan_evpn_vrf_route_add(VRF_DEFAULT, rmac, ip, &holder, 1);
	else
		zebra_vxlan_evpn_vrf_route_del(VRF_DEFAULT, ip, &holder);
	zvrf->l3vni = 0;
}

static void router_mac_told(struct zebra_l3vni *zl3vni, const struct ethaddr *rmac, uint8_t last,
			    bool there)
{
	const struct ipaddr ip = vtep(last);

	router_mac_at(zl3vni, rmac, &ip, there);
}

static void router_mac(void)
{
	struct zebra_l3vni *zl3vni = zl3vni_add(&(struct zevpn_inst_key){ .kind = ZEVPN_INST_L3 },
						evpn->vni);

	zl3vni->vrf_id = VRF_DEFAULT;
	l2_on_vxlan(evpn, NULL);
	l3_on_vxlan(zl3vni, vx);
	check("an L3 instance without a router MAC", "", "none", "none");
	router_mac_told(zl3vni, &addr, 7, true);
	check("a route gives a router MAC", "dev .7, br net", ".7", "none");
	router_mac_told(zl3vni, &addr, 7, false);
	check("the route takes it back", "br release, dev none", "none", "none");
	router_mac_told(zl3vni, &addr, 7, true);
	check("a route gives one again", "dev .7, br net", ".7", "none");
	vlan_shared(zl3vni->binding, true);
	check("no L3VNI has the VLAN, there are two", "br release, dev none", "none", "none");
	vlan_shared(zl3vni->binding, false);
	check("one L3VNI alone is left on it", "dev .7, br net", ".7", "none");
	zl3vni_remote_flush(zl3vni);
	check("the L3 instance forgets its router MACs", "br release, dev none", "none", "none");
	router_mac_told(zl3vni, &addr, 7, true);
	check("a route gives one once more", "dev .7, br net", ".7", "none");
	l3_on_vxlan(zl3vni, NULL);
	l2_on_vxlan(evpn, vx);
	check("its device ends with its instance", "br none, dev none", "none", "none");
	zl3vni_remote_flush(zl3vni);
	zl3vni->vrf_id = VRF_UNKNOWN;
	zl3vni_del(zl3vni);
}

/* ---- turns beside other work ---- */

static const struct ethaddr other = { { 0x00, 0x00, 0x5e, 0x00, 0x53, 0x02 } };
static struct timeval busy_since;
static bool busy;

static int64_t busy_msec(void)
{
	return monotime_since(&busy_since, NULL) / 1000;
}

static void result(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok) {
		printf("  after %" PRId64 " ms\n", busy_msec());
		failed = 1;
	}
	ops[0] = '\0';
}

static const struct zfdb_dev_obj *object(const struct ethaddr *macaddr)
{
	return zfdb_dev_find(vx, evpn->vni, macaddr);
}

static bool settled(const struct ethaddr *macaddr)
{
	return object(macaddr) && object(macaddr)->state == ZFDB_SETTLED;
}

/* The rest of zebra's work goes on: event each time the loop comes round */
static void busy_with(void (*event)(struct event *event))
{
	struct event next;

	monotime(&busy_since);
	busy = true;
	event_add_event(zrouter.master, event, NULL, 0, NULL);
	while (busy && event_fetch(zrouter.master, &next))
		event_call(&next);
}

static void other_mac_answered(struct event *event)
{
	busy = !settled(&addr) && busy_msec() < 1500;
	if (!busy)
		return;
	zfdb_dev_write(vx, evpn->vni, &other);
	answer();
	ops[0] = '\0';
	event_add_event(zrouter.master, other_mac_answered, NULL, 0, NULL);
}

static void vni_advertised(struct event *event)
{
	busy = !warning_due && busy_msec() < 2500;
	if (!busy)
		return;
	zebra_evpn_adv_schedule(evpn, false);
	event_add_event(zrouter.master, vni_advertised, NULL, 0, NULL);
}

/* zebra's loop puts what is ready in front of timers that are due */
static void turns(void)
{
	struct ipaddr ip = vtep(8);
	struct event next;

	zebra_evpn_mac_remote_macip_add(evpn, &other, &ip, &ip, 0, ++sequence, zero_esi);
	refuses = ENOSPC;
	route(7, 0, zero_esi);
	work();
	answer();
	refuses = 0;
	busy_with(other_mac_answered);
	result("a refused MAC has its turn while others are answered",
	       settled(&addr) && busy_msec() >= 200 && busy_msec() < 1000);

	/* it waits for longer than another one that is refused after it */
	refuses = ENOSPC;
	route(9, 0, zero_esi);
	answer();
	while (object(&addr)->pause < 800000 && event_fetch(zrouter.master, &next)) {
		event_call(&next);
		answer();
	}
	zfdb_dev_write(vx, evpn->vni, &other);
	answer();
	refuses = 0;
	monotime(&busy_since);
	while (!settled(&other) && event_fetch(zrouter.master, &next)) {
		event_call(&next);
		answer();
	}
	result("an earlier turn does not wait for a later one",
	       busy_msec() < 600 && object(&addr)->state == ZFDB_HOLD);

	zebra_evpn_rem_mac_del(evpn, zebra_evpn_mac_lookup(evpn, &other));
	route_goes();
	work();
	answer();
	ops[0] = '\0';
	check("the two MACs go", "br none", "none", "none");

	warning_waits = true;
	busy_with(vni_advertised);
	warning_waits = false;
	result("a warning is due while VNIs are advertised again", warning_due);
}

/* The bridge's row of each host has the device's row in front of it */
static void many_hosts(uint8_t last, bool there)
{
	struct ethaddr host_mac = { { 0x00, 0x00, 0x5e, 0x00, 0x60 } };
	struct ipaddr ip = vtep(last);
	struct zebra_mac *known;

	for (unsigned int i = 0; i < ZFDB_OUT_MAX; i++) {
		host_mac.octet[4] = 0x60 + (i >> 8);
		host_mac.octet[5] = i;
		if (there) {
			zebra_evpn_mac_remote_macip_add(evpn, &host_mac, &ip, &ip, 0, ++sequence,
							zero_esi);
			continue;
		}
		known = zebra_evpn_mac_lookup(evpn, &host_mac);
		zebra_evpn_rem_mac_del(evpn, known);
	}
}

/* The kernel answers the first operation that is out */
static void answer_first(void)
{
	struct zebra_dplane_ctx *first = asked[0];

	memmove(&asked[0], &asked[1], --n_asked * sizeof(asked[0]));
	fdb_answer(&first);
}

static void both_in_turns(void)
{
	const struct zfdb_dev_obj *last;
	struct ethaddr last_mac = { { 0x00, 0x00, 0x5e, 0x00, 0x60 + ((ZFDB_OUT_MAX - 1) >> 8),
				      (ZFDB_OUT_MAX - 1) & 0xff } };
	unsigned int out;

	work();
	answer();
	ops_uncounted = true;
	/* a route has both rows written at once, whatever is out */
	many_hosts(7, true);
	result("turns: a route does not wait for one", n_asked == 2 * ZFDB_OUT_MAX);
	answer();
	work();
	zfdb_br_kick_bridge(br);
	zfdb_dev_kick_device(vx);
	work();
	out = n_asked;
	/* a bridge's row takes the device's along in front of it */
	result("turns: the rows of both kinds have one bound", out == ZFDB_OUT_MAX);
	zfdb_dev_kick_device(vx);
	work();
	result("turns: what nobody waits for is out all the same", n_asked == out);
	while (n_asked > ZFDB_OUT_MAX - ZFDB_OUT_EACH)
		answer_first();
	work();
	result("turns: such an answer makes room", n_asked == ZFDB_OUT_MAX);
	for (unsigned int i = 0; i < 10 && n_asked; i++) {
		answer();
		work();
	}
	last = object(&last_mac);
	result("turns: all rows are there at the end",
	       !n_asked && last && last->state == ZFDB_SETTLED && last->stands);

	segment_vtep(&far, 7, true);
	route(7, 0, &far);
	work();
	answer();
	many_hosts(0, false);
	segment_vtep(&far, 7, false);
	work();
	result("turns: a group whose rows wait for their turn does not end",
	       !dplane_ctx_queue_count(&things_asked));
	result("turns: the others wait for their turn",
	       n_asked > ZFDB_OUT_MAX - ZFDB_OUT_EACH && n_asked <= ZFDB_OUT_MAX);
	route_goes();
	for (unsigned int i = 0; i < 10 && n_asked; i++) {
		answer();
		work();
	}
	result("turns: no object is left", !object(&last_mac) && !n_asked);
	ops_uncounted = false;
	ops[0] = '\0';
}

static void zebra_stops(void)
{
	route(7, 0, zero_esi);
	check("a route before the stop", "dev .7, br net", ".7", "settled");
	route_goes();
	zfdb_dev_stop();
	check("the stop sends what is due", "br none, dev none", "none", "stopped");
	route(8, 0, zero_esi);
	check("a change behind the stop", "", "none", "stopped");
	zfdb_dev_terminate();
	route(7, 0, zero_esi);
	check("a change behind the end", "", "none", "none");
}

/* ---- the bridge's row ---- */

/* what the services say of a gateway set with the MAC */
static enum zsvc_mac_delivery delivery;
/* a pass of the services was asked for */
static bool pass_due;
static struct interface *p2, *vx3, *br2, *br3, *bond2;

__typeof__(zsvc_vni_mac_delivery) __wrap_zsvc_vni_mac_delivery;
__typeof__(zsvc_irb_devices_schedule) __wrap_zsvc_irb_devices_schedule;
__typeof__(dplane_fdb_read_specific_mac) __wrap_dplane_fdb_read_specific_mac;

enum zsvc_mac_delivery __wrap_zsvc_vni_mac_delivery(vni_t vni, const struct ethaddr *mac)
{
	return delivery;
}

void __wrap_zsvc_irb_devices_schedule(void)
{
	pass_due = true;
}

enum zebra_dplane_result __wrap_dplane_fdb_read_specific_mac(struct zebra_ns *zns,
							     const struct interface *br_ifp,
							     const struct ethaddr *mac,
							     vlanid_t vid)
{
	op("read");
	return ZEBRA_DPLANE_REQUEST_QUEUED;
}

/* What a remote FIB was told since the last look, in its order */
static void check_words(const char *name, const char *want)
{
	bool ok = strmatch(words, want);

	printf("bridge, a remote FIB, %s: %s\n", name, ok ? "OK" : "failed");
	if (!ok) {
		printf("  got:  %s\n  want: %s\n", words, want);
		failed = 1;
	}
	words[0] = '\0';
}

/* The VXLAN ports on which the operation takes a row for zebra's */
static void check_ports(const char *name, const struct interface *l2, const struct interface *l3)
{
	result(name, last_op.vxlan[0] == (l2 ? l2->ifindex : 0) &&
			     last_op.vxlan[1] == (l3 ? l3->ifindex : 0));
}

/* A set of the services has the MAC in the VNI */
static bool set_has_mac;

__typeof__(zsvc_adv_desired) __wrap_zsvc_adv_desired;

bool __wrap_zsvc_adv_desired(vni_t vni, zsvc_adv_cb cb, void *arg)
{
	const struct zsvc_adv_entry of_set = {
		.ifindex = br->ifindex,
		.mac = addr,
		.mac_only = true,
		.export = true,
		.unique = true,
	};

	if (set_has_mac)
		cb(&of_set, arg);
	return true;
}

static void set_takes_mac(bool takes)
{
	set_has_mac = takes;
	zebra_evpn_adv_schedule(evpn, false);
	work();
	work();
}

/* A pass of the services over the one set with the MAC. True: its step is confirmed */
static bool set_asks(enum zfdb_gw_event_kind word)
{
	bool confirmed = zfdb_gw_ask(br->ifindex, br_vlan, &addr, word);

	pass_due = false;
	zfdb_gw_pass_ends();
	return confirmed;
}

/* The set delivers the MAC in another way now, for which its routes are looked at again */
static void delivery_is(enum zsvc_mac_delivery now)
{
	delivery = now;
	zebra_evpn_rcv_owner_changed(evpn, &addr, NULL);
}

static void holds(const char *name, bool ok)
{
	printf("bridge, %s: %s\n", name, ok ? "OK" : "failed");
	failed |= !ok;
}

/* What the kernel says of a row on an access port: "gone", or its marks */
static void row_told(struct interface *port, const char *marks)
{
	const struct zebra_if *zif = port->info;
	const struct dplane_fdb_row of = { .bridge = zif->brslave_info.bridge_ifindex };
	struct zebra_dplane_ctx *ctx = dplane_ctx_alloc();
	/* "bare": without the watch that zebra's static rows have */
	bool bare = strstr(marks, "bare"), is_static = strstr(marks, "static");

	dplane_ctx_set_op(ctx, strstr(marks, "gone") ? DPLANE_OP_NEIGH_DELETE
						     : DPLANE_OP_NEIGH_INSTALL);
	dplane_ctx_set_status(ctx, ZEBRA_DPLANE_REQUEST_QUEUED);
	dplane_ctx_set_ifindex(ctx, port->ifindex);
	dplane_ctx_mac_set_addr(ctx, &addr);
	dplane_ctx_mac_set_vid(ctx, br_vlan);
	dplane_ctx_mac_set_dp_static(ctx, is_static);
	dplane_ctx_mac_set_dp_watched(ctx, is_static || strstr(marks, "watched"));
	dplane_ctx_mac_set_local_inactive(ctx, strstr(marks, "inactive"));
	dplane_ctx_mac_set_of_read(ctx, strstr(marks, "read"));
	dplane_ctx_mac_set_ndm_state(ctx, strstr(marks, "permanent") ? NUD_PERMANENT
					  : is_static || bare	     ? NUD_NOARP | NUD_REACHABLE
								     : NUD_REACHABLE);
	if (strstr(marks, "self"))
		dplane_ctx_mac_set_ndm_flags(ctx, NTF_SELF);
	dplane_ctx_mac_set_row(ctx, &of);
	zebra_neigh_dplane_update(ctx);
	dplane_ctx_fini(&ctx);
}

/* Where zebra has the MAC */
static const char *place(void)
{
	static char buf[64];
	struct zebra_mac *m = mac();
	const struct interface *port;

	if (!m)
		return "none";
	if (m->own.remote != ZEVPN_MAC_REMOTE_NONE)
		return "remote";
	if (!zevpn_mac_at_node(&m->own))
		return "auto";
	port = zebra_evpn_mac_access_port(m);
	snprintfrr(buf, sizeof(buf), "%s%s%s", port ? port->name : "no port",
		   zebra_evpn_mac_is_static(m) ? " static" : "",
		   m->own.host == ZEVPN_MAC_HOST_SILENT ? " inactive" : "");
	return buf;
}

/* The kernel has a row of the MAC on the VXLAN device, to a group */
static void device_row_told(uint32_t group, uint8_t marks, uint16_t state)
{
	const struct dplane_fdb_row told = {
		.of = DPLANE_FDB_ROW_OF_DEVICE,
		.dev = {
			.extern_learn = marks & NTF_EXT_LEARNED,
			.sticky = marks & NTF_STICKY,
			.state = state & NUD_PERMANENT ? ZFDB_DEV_ROW_OTHER
				 : state & NUD_NOARP   ? ZFDB_DEV_ROW_STATIC
						       : ZFDB_DEV_ROW_DYNAMIC,
			.to = ZFDB_DEV_TO_GROUP,
			.group = group,
		},
	};
	struct zebra_dplane_ctx *ctx = dplane_ctx_alloc();

	dplane_ctx_set_op(ctx, DPLANE_OP_NEIGH_INSTALL);
	dplane_ctx_set_status(ctx, ZEBRA_DPLANE_REQUEST_QUEUED);
	dplane_ctx_set_ifindex(ctx, vx->ifindex);
	dplane_ctx_mac_set_addr(ctx, &addr);
	dplane_ctx_mac_set_vni(ctx, evpn->vni);
	dplane_ctx_mac_set_nhg_id(ctx, group);
	dplane_ctx_mac_set_is_sticky(ctx, marks & NTF_STICKY);
	dplane_ctx_mac_set_ndm_flags(ctx, NTF_SELF | marks);
	dplane_ctx_mac_set_ndm_state(ctx, state);
	dplane_ctx_mac_set_row(ctx, &told);
	zebra_neigh_dplane_update(ctx);
	dplane_ctx_fini(&ctx);
}

/* The operations, where zebra has the MAC then, and the object of the bridge's row */
static void check_br(const char *name, const char *want_ops, const char *want_place,
		     const char *want_object)
{
	static const char *const states[] = { "none", "due", "out", "settled", "hold", "stopped" };
	struct zfdb_br_known known;
	const struct zfdb_br_obj *obj;
	const char *state;
	unsigned int i;
	bool ok;

	work();
	for (i = 0; i < 4 && n_asked; i++) {
		answer();
		work();
	}
	known = zfdb_br_known(br, br_vlan, &addr);
	obj = zfdb_br_find(evpn->binding, &addr);
	state = obj ? states[obj->state] : known.object ? "of a VLAN alone" : "none";
	if (obj && obj->asleep)
		state = "asleep";
	ok = strmatch(ops, want_ops) && strmatch(place(), want_place) &&
	     strmatch(state, want_object) && !n_asked;
	printf("bridge, %s: %s\n", name, ok ? "OK" : "failed");
	if (!ok) {
		printf("  got:  %s | %s | %s\n  want: %s | %s | %s\n", ops, place(), state,
		       want_ops, want_place, want_object);
		failed = 1;
	}
	ops[0] = '\0';
}

static void br_ends(void)
{
	if (mac() && zevpn_mac_at_node(&mac()->own))
		zebra_evpn_del_local_mac(evpn, mac(), true);
	else if (mac())
		route_goes();
	work();
	answer();
	work();
	answer();
	work();
	ops[0] = '\0';
	check_br("nothing is left", "", "none", "none");
}

/* Hosts of ports without a segment */
static void br_hosts(void)
{
	row_told(access_port, "learned");
	check_br("a host is learned", "", "p1", "none");
	row_told(access_port, "gone");
	check_br("it ages", "", "none", "none");
	row_told(access_port, "static read");
	check_br("the start finds a static row that no peer explains", "br host p1", "p1", "none");
	row_told(access_port, "watched");
	check_br("that is made ageing", "", "p1", "none");

	route(7, 0, zero_esi);
	check_br("a peer has it", "dev .7, br net", "remote", "settled");
	row_told(access_port, "learned");
	check_br("it speaks here", "br host p1, dev none", "p1", "none");
	row_told(p2, "learned");
	check_br("it speaks on another port", "", "p2", "none");
	route(7, 0, zero_esi);
	check_br("a peer has it again", "dev .7, br net", "remote", "settled");
	row_told(p2, "gone");
	check_br("the old row's end is told late", "br net", "remote", "settled");
	br_ends();

	route(7, ZEBRA_MACIP_TYPE_STICKY, zero_esi);
	check_br("a peer's static MAC", "dev .7 static, br net static", "remote", "settled");
	row_told(access_port, "learned");
	check_br("a host here does not get it", "br net static", "remote", "settled");
	br_ends();

	row_told(access_port, "learned");
	zebra_evpn_mac_unlearn(mac(), access_port);
	zebra_evpn_del_local_mac(evpn, mac(), true);
	check_br("the port is flushed", "br none not on p1", "none", "none");

	row_told(access_port, "static read");
	no_place = true;
	check_br("no row can be on its port", "br host p1", "none", "none");
	no_place = false;
	row_told(access_port, "static read");
	br_refuses = ENOMEM;
	check_br("its row is refused", "br host p1", "p1", "hold");
	br_refuses = 0;
	br_ends();
}

/* A port leaves the bridge: what is still to be written there is not, its index may be another's */
static void br_places(void)
{
	br3 = dev_new("br3", ZEBRA_IF_BRIDGE);
	zebra_l2_bridge_if_add(br3);
	says(br3, true);
	row_told(access_port, "learned");
	zebra_l2_port_bridge_set(access_port->info, NULL);
	check_br("the port of a learned host leaves the bridge", "br release, br none", "none",
		 "none");
	zebra_l2_port_bridge_set(access_port->info, br);

	row_told(access_port, "static read");
	zebra_l2_port_bridge_set(access_port->info, br3);
	check_br("a host's port goes to another bridge before the row is written",
		 "br release, br none", "none", "none");
	zebra_l2_port_bridge_set(access_port->info, br);

	row_told(access_port, "learned");
	zebra_evpn_mac_unlearn(mac(), access_port);
	zebra_evpn_del_local_mac(evpn, mac(), true);
	zebra_l2_port_bridge_set(access_port->info, NULL);
	zebra_l2_port_bridge_set(access_port->info, br);
	check_br("a flushed port leaves and another one has its index", "br none", "none", "none");
	br_ends();
}

/* What the kernel says of a MAC whose operation is out */
static void br_out(void)
{
	row_told(access_port, "static read");
	work();
	row_told(access_port, "watched");
	check_br("its own write is told", "br host p1", "p1", "none");
	br_ends();
}

/* The host ends while its row is written, and the kernel tells of the write without the watch */
static void br_segment_out(void)
{
	peer_has_mac(0);
	check_br("a peer of the segment has a host", "br access bond1 inactive",
		 "bond1 static inactive", "settled");
	row_told(bond, "static");
	work();
	zebra_evpn_del_local_mac(evpn, mac(), true);
	row_told(bond, "bare");
	check_br("a write without the watch is told, and its host has gone",
		 "br access bond1, br release, read", "none", "none");
	br_ends();
}

/* The MAC of a host on the own segment, whose port is in the bridge */
static void br_segment(void)
{
	esi_t second = { { 0x00, 8, 8, 8, 8, 8, 8, 8, 8, 8 } };
	struct zebra_if *zif = bond->info;

	peer_has_mac(0);
	check_br("a peer of the segment has it", "br access bond1 inactive",
		 "bond1 static inactive", "settled");
	row_told(bond, "static");
	check_br("it speaks here too", "br access bond1", "bond1 static", "settled");
	row_told(bond, "gone");
	check_br("its row goes", "br access bond1 inactive", "bond1 static inactive", "settled");
	row_told(bond, "static");
	work();
	answer();
	ops[0] = '\0';

	mac()->dad_duplicate = true;
	zebra_vrf_get_evpn()->dad_freeze = true;
	zebra_evpn_mac_dad_policy(evpn, mac(), false);
	check_br("duplicates are held still", "br release", "bond1 static", "none");
	zebra_evpn_mac_dad_clear(mac());
	zebra_vrf_get_evpn()->dad_freeze = false;
	check_br("it is none any more", "br access bond1", "bond1 static", "settled");

	zebra_evpn_vl_mbr_deref(10, zif);
	check_br("the VLAN leaves the port", "dev group, br net", "bond1 static inactive",
		 "settled");
	zebra_evpn_vl_mbr_ref(10, zif);
	check_br("the VLAN is back", "br access bond1 inactive, dev none", "bond1 static inactive",
		 "settled");

	zebra_l2_port_bridge_set(zif, NULL);
	check_br("the port leaves the bridge", "dev group, br net", "bond1 static inactive",
		 "settled");
	zebra_l2_port_bridge_set(zif, br);
	check_br("the port is back", "br access bond1 inactive, dev none", "bond1 static inactive",
		 "settled");

	zebra_evpn_es_if_oper_state_change(zif, false);
	check_br("the segment's link goes", "dev group, br net", "bond1 static inactive",
		 "settled");
	row_told(bond, "gone");
	check_br("the port's row is told to be gone", "br net", "bond1 static inactive", "settled");
	device_row_told(mac()->es->nhg_id, NTF_EXT_LEARNED, NUD_REACHABLE);
	check_br("the row to the group is told", "", "bond1 static inactive", "settled");
	device_row_told(mac()->es->nhg_id + 1, NTF_EXT_LEARNED, NUD_REACHABLE);
	check_br("a row to another group is told", "dev group", "bond1 static inactive", "settled");
	device_row_told(mac()->es->nhg_id, NTF_STICKY, NUD_NOARP);
	check_br("a static row to the group is told", "dev group", "bond1 static inactive",
		 "settled");
	device_row_told(mac()->es->nhg_id, NTF_EXT_LEARNED, NUD_NOARP);
	check_br("a row to the group that does not age is told", "dev group",
		 "bond1 static inactive", "settled");
	device_row_told(mac()->es->nhg_id, 0, NUD_REACHABLE);
	check_br("a row to the group without a mark is told", "dev group", "bond1 static inactive",
		 "settled");
	device_row_told(mac()->es->nhg_id, 0, NUD_PERMANENT);
	check_br("a permanent row to the group is told", "dev group", "bond1 static inactive",
		 "settled");
	mac()->own.gateway = true;
	zebra_evpn_mac_fwd_changed(mac());
	check_br("a gateway here has the MAC meanwhile", "br release, dev none",
		 "bond1 static inactive", "none");
	mac()->own.gateway = false;
	zebra_evpn_mac_fwd_changed(mac());
	check_br("the gateway has gone again", "dev group, br net", "bond1 static inactive",
		 "settled");
	refuses = ENOSPC;
	zebra_evpn_es_if_oper_state_change(zif, true);
	check_br("the link is back", "br access bond1 inactive, dev none", "bond1 static inactive",
		 "settled");
	zebra_evpn_es_if_oper_state_change(zif, false);
	check_br("the device takes no row of the group", "dev group, br net, br none",
		 "bond1 static inactive", "none");
	refuses = 0;
	zebra_evpn_es_if_oper_state_change(zif, true);
	/* the device's row is refused no more: the bridge's is looked at once more */
	check_br("the link is back again",
		 "br access bond1 inactive, dev none, br access bond1 inactive",
		 "bond1 static inactive", "settled");

	route(7, 0, zero_esi);
	check_br("a route takes it to a VTEP", "dev .7, br net not on bond1", "remote", "settled");
	peer_has_mac(0);
	check_br("and back to the segment", "br access bond1 inactive, dev none",
		 "bond1 static inactive", "settled");
	row_told(bond, "static");
	zebra_evpn_mh_mac_holdtime_update(NULL, 0, false);
	zebra_evpn_sync_mac_del(mac());
	while (event_is_scheduled(mac()->hold_timer))
		work();
	check_br("the peer has it no more", "br access bond1, br host bond1", "bond1", "none");
	peer_has_mac(0);
	check_br("the peer has it again", "br access bond1", "bond1 static", "settled");
	mac()->own.gateway = true;
	zebra_evpn_mac_fwd_changed(mac());
	check_br("a gateway here has the MAC", "br release", "bond1 static", "none");
	mac()->own.gateway = false;
	zebra_evpn_mac_fwd_changed(mac());
	check_br("the gateway has gone", "br access bond1", "bond1 static", "settled");
	zebra_evpn_mac_gateway_takes(mac(), false);
	check_br("a gateway takes it, the port has to forget it", "br release not on bond1",
		 "no port", "none");
	zebra_evpn_mac_del(evpn, mac());
	check_br("the segment has no MAC", "", "none", "none");

	/* a peer's route moves it between two segments of this node */
	bond2 = dev_new("bond2", ZEBRA_IF_BOND);
	port_in(bond2);
	zebra_evpn_if_init(bond2->info);
	zebra_evpn_es_attach(bond2->info, &second);
	zebra_evpn_vl_mbr_ref(10, bond2->info);
	row_told(bond, "learned");
	peer_has_mac(0);
	check_br("a host of the first segment", "br access bond1", "bond1 static", "settled");
	zebra_evpn_proc_sync_mac_update(evpn, &addr, 0, NULL, ZEBRA_MACIP_TYPE_SYNC_PATH,
					++sequence, &second);
	check_br("a peer has it on the second one", "br access bond2 inactive",
		 "bond2 static inactive", "settled");
	zebra_evpn_del_local_mac(evpn, mac(), true);
	check_br("the second segment has no MAC", "br none", "none", "none");
	zebra_evpn_vl_mbr_deref(10, bond2->info);
	zebra_evpn_es_detach(((struct zebra_if *)bond2->info)->es_info.es);

	/* a neighbor alone makes a MAC of a port without a segment static */
	row_told(access_port, "learned");
	mac()->own.peer_proxy = true;
	zebra_evpn_mac_fwd_changed(mac());
	check_br("a peer has a MAC of a port", "br access p1", "p1 static", "settled");
	zebra_l2_port_bridge_set(access_port->info, NULL);
	check_br("that port leaves the bridge", "br release", "p1 static", "none");
	zebra_l2_port_bridge_set(access_port->info, br);
	check_br("that port is back", "br access p1", "p1 static", "settled");
	br2 = dev_new("br2", ZEBRA_IF_BRIDGE);
	zebra_l2_bridge_if_add(br2);
	says(br2, true);
	zebra_l2_port_bridge_set(access_port->info, br2);
	check_br("that port is in another bridge", "br release", "p1 static", "none");
	zebra_l2_port_bridge_set(access_port->info, br);
	check_br("that port is back from there", "br access p1", "p1 static", "settled");
	br_ends();
}

/* What zebra has told bgpd since the last check. Its thread runs no event: the messages stay */
static struct zserv *bgpd_new(void)
{
	static struct frr_pthread thread;
	static struct zserv bgpd;

	thread.master = event_master_create("bgpd");
	bgpd.proto = ZEBRA_ROUTE_BGP;
	bgpd.sock = open("/dev/null", O_WRONLY);
	bgpd.pthread = &thread;
	bgpd.obuf_fifo = stream_fifo_new();
	pthread_mutex_init(&bgpd.obuf_mtx, NULL);
	TAILQ_INIT(&bgpd.gr_info_queue);
	zserv_client_list_add_tail(&zrouter.client_list, &bgpd);
	return &bgpd;
}

/* the last MAC or address told was told as a static one */
static bool told_static;

static const char *told_text(struct stream *s)
{
	struct zapi_evpn_name name;
	struct ipaddr ip;
	struct zmsghdr hdr;
	uint32_t ip_len;
	uint8_t flags;
	esi_t esi;

	zapi_parse_header(s, &hdr);
	switch (hdr.command) {
	case ZEBRA_LOCAL_ES_ADD:
		stream_get(&esi, s, sizeof(esi));
		stream_get_ipaddr(s, &ip);
		return stream_getc(s) ? "segment up" : "segment down";
	case ZEBRA_LOCAL_ES_EVI_DEL:
		return "segment not in the VNI";
	case ZEBRA_LOCAL_ES_EVI_ADD:
		return "segment in the VNI";
	case ZEBRA_MACIP_DEL:
	case ZEBRA_MACIP_ADD:
		if (!zapi_evpn_name_decode(s, &name))
			break;
		stream_forward_getp(s, ETH_ALEN);
		ip_len = stream_getl(s);
		stream_forward_getp(s, ip_len);
		if (hdr.command == ZEBRA_MACIP_DEL) {
			/* a state behind these two: a peer's route has it now */
			if (stream_getl(s) > ZEBRA_NEIGH_ACTIVE)
				return ip_len ? "address taken" : "MAC taken";
			return ip_len ? "no address" : "no MAC";
		}
		flags = stream_getc(s);
		told_static = CHECK_FLAG(flags, ZEBRA_MACIP_TYPE_STICKY);
		if (CHECK_FLAG(flags, ZEBRA_MACIP_TYPE_PROXY_ADVERT))
			return ip_len ? "proxy for the address" : "proxy";
		return ip_len ? "address" : "MAC";
	}
	return "?";
}

/* zebra does what it has to, and hears of it */
static void all_done(void)
{
	unsigned int i;

	work();
	for (i = 0; i < 4 && n_asked; i++) {
		answer();
		work();
	}
}

/* What bgpd was told, in its order, and where zebra has the MAC then */
static void check_told(struct zserv *bgpd, const char *name, const char *want,
		       const char *want_place)
{
	char told[256] = "";
	struct stream *s;
	bool ok;

	all_done();
	while ((s = stream_fifo_pop(bgpd->obuf_fifo))) {
		snprintfrr(told + strlen(told), sizeof(told) - strlen(told), "%s%s",
			   told[0] ? ", " : "", told_text(s));
		stream_free(s);
	}
	ok = strmatch(told, want) && strmatch(place(), want_place) && !n_asked;
	printf("active, %s: %s\n", name, ok ? "OK" : "failed");
	if (!ok) {
		printf("  got:  %s | %s\n  want: %s | %s\n", told, place(), want, want_place);
		failed = 1;
	}
	ops[0] = '\0';
}

/* A route of the peer on the segment comes in as bgpd's message does */
static void route_told(const struct ipaddr *ip, uint8_t flags)
{
	struct ipaddr from = vtep(7);

	if (ip) {
		peer_has_address(1, flags);
		return;
	}
	zebra_evpn_rem_macip_install(evpn, &addr, ip ? IPADDRSZ(ip) : 0, ip,
				     ZEBRA_MACIP_TYPE_SYNC_PATH | flags, 0, ++sequence, &from,
				     &from, &own, 1);
}

/* The segment's port here gets the VLAN's frames or not, as each of three things says */
static void port_link(bool there)
{
	zebra_evpn_es_if_oper_state_change(bond->info, there);
}

static void port_vlan(bool there)
{
	if (there)
		zebra_evpn_vl_mbr_ref(10, bond->info);
	else
		zebra_evpn_vl_mbr_deref(10, bond->info);
}

static void port_bridge(bool there)
{
	zebra_l2_port_bridge_set(bond->info, there ? br : NULL);
}

/* The device's row goes behind the bridge's also if one that leads to it is out */
static void br_passed(void)
{
	route(7, 0, zero_esi);
	work();
	route_goes();
	check_br("the route goes while its row is on its way", "dev .7, br net, br none, dev none",
		 "none", "none");
	route(7, 0, zero_esi);
	work();
	row_told(access_port, "learned");
	check_br("a host speaks while the row is on its way",
		 "dev .7, br net, br host p1, dev none", "p1", "none");
	row_told(access_port, "static read");
	work();
	row_told(access_port, "static read");
	check_br("an operation on an access port keeps its answer", "br host p1, br host p1, read",
		 "p1", "none");
	br_ends();
}

/* No MAC of a segment is active here while the segment has no port for it */
static void no_port_no_activity(void)
{
	static const struct {
		const char *name;
		void (*port)(bool there);
		const char *goes, *back;
		/* the port has the rows of its hosts no more, and zebra knows it */
		bool ends;
	} ways[] = {
		{ "the link", port_link, "segment down", "segment up" },
		{ "the VLAN", port_vlan, "segment not in the VNI", "segment in the VNI" },
		{ "the bridge", port_bridge, "", "", true },
	};
	struct zebra_evpn_es *es = zebra_evpn_es_find(&own);
	struct zserv *bgpd = bgpd_new();
	struct ipaddr ip = host(1);
	char name[96], want[96], gone[64];
	unsigned int i;

	/* nothing holds the port: no kernel has it, so no read of its rows would say that */
	es->hold.wish.known = true;
	es->hold.wish.says = ZAPI_EVPN_ES_UP;
	/* the node has an address: bgpd hears of the segment and names its peers' routes so */
	SET_FLAG(es->flags, ZEBRA_EVPNES_READY_FOR_BGP);
	SET_FLAG(evpn->flags, ZEVPN_READY_FOR_BGP);
	port_vlan(false);
	port_vlan(true);
	check_told(bgpd, "the segment is ready", "segment in the VNI", "none");
	for (i = 0; i < array_size(ways); i++) {
		const char *sep = ways[i].goes[0] ? ", " : "";

		route_told(NULL, 0);
		row_told(bond, "static");
		snprintfrr(name, sizeof(name), "%s: a host that a peer has too", ways[i].name);
		check_told(bgpd, name, "proxy, MAC", "bond1 static");
		ways[i].port(false);
		snprintfrr(name, sizeof(name), "%s goes", ways[i].name);
		snprintfrr(want, sizeof(want), "%s%sproxy", ways[i].goes, sep);
		check_told(bgpd, name, want, "bond1 static inactive");
		/* the same route, not a newer one */
		sequence--;
		route_told(NULL, 0);
		snprintfrr(name, sizeof(name), "%s is away: the route comes again", ways[i].name);
		check_told(bgpd, name, "", "bond1 static inactive");
		ways[i].port(true);
		snprintfrr(name, sizeof(name), "%s is back", ways[i].name);
		check_told(bgpd, name, ways[i].back, "bond1 static inactive");
		row_told(bond, "static");
		snprintfrr(name, sizeof(name), "%s is back and the host speaks", ways[i].name);
		check_told(bgpd, name, "MAC", "bond1 static");
		zebra_evpn_del_local_mac(evpn, mac(), true);
		check_told(bgpd, "the host is forgotten", "no MAC", "none");

		route_told(NULL, ZEBRA_MACIP_TYPE_PROXY_ADVERT);
		row_told(bond, "static");
		snprintfrr(name, sizeof(name), "%s: a host that no peer hears", ways[i].name);
		check_told(bgpd, name, "MAC", "bond1 static");
		ways[i].port(false);
		snprintfrr(name, sizeof(name), "%s goes: nobody hears the host", ways[i].name);
		snprintfrr(want, sizeof(want), "%s%sno MAC", ways[i].goes, sep);
		check_told(bgpd, name, want, "bond1 static inactive");
		snprintfrr(gone, sizeof(gone), "no MAC%s%s", ways[i].back[0] ? ", " : "",
			   ways[i].back);
		zebra_evpn_del_local_mac(evpn, mac(), true);
		ways[i].port(true);
		check_told(bgpd, "the host is forgotten", ways[i].back, "none");

		row_told(bond, "learned");
		snprintfrr(name, sizeof(name), "%s: a host that no peer has", ways[i].name);
		check_told(bgpd, name, "MAC", "bond1");
		ways[i].port(false);
		snprintfrr(name, sizeof(name), "%s goes: %s", ways[i].name,
			   ways[i].ends ? "the host ends" : "the kernel ends the host");
		check_told(bgpd, name, ways[i].ends ? "no MAC" : ways[i].goes,
			   ways[i].ends ? "none" : "bond1");
		route_told(NULL, 0);
		snprintfrr(name, sizeof(name), "%s is away: a peer has it meanwhile", ways[i].name);
		/* with the newer route's sequence number */
		check_told(bgpd, name, "proxy", "bond1 static inactive");
		zebra_evpn_del_local_mac(evpn, mac(), true);
		ways[i].port(true);
		row_told(bond, "learned");
		ways[i].port(false);
		snprintfrr(want, sizeof(want), "%s, MAC%s%s", gone, sep,
			   ways[i].ends ? ", no MAC" : ways[i].goes);
		check_told(bgpd, "the host of nobody else once more", want,
			   ways[i].ends ? "none" : "bond1");
		route_told(&ip, 0);
		snprintfrr(name, sizeof(name), "%s is away: a peer has an address of it",
			   ways[i].name);
		check_told(bgpd, name,
			   ways[i].ends ? "proxy for the address" : "proxy for the address, no MAC",
			   "bond1 static inactive");
		snprintfrr(want, sizeof(want), "no address%s%s", ways[i].back[0] ? ", " : "",
			   ways[i].back);
		/* it is believed for a while */
		peer_address_ends(1);
		zebra_evpn_neigh_del(evpn, neighbor(1));
		zebra_evpn_del_local_mac(evpn, mac(), true);
		ways[i].port(true);
		check_told(bgpd, "the host is forgotten", want, "none");

		zebra_evpn_add_update_local_mac(evpn, bond, &addr, 10, true, false, false, mac());
		snprintfrr(name, sizeof(name), "%s: an operator's row", ways[i].name);
		check_told(bgpd, name, "MAC", "bond1");
		ways[i].port(false);
		snprintfrr(name, sizeof(name), "%s goes: the operator's row %s", ways[i].name,
			   ways[i].ends ? "ends" : "stays");
		check_told(bgpd, name, ways[i].ends ? "no MAC" : ways[i].goes,
			   ways[i].ends ? "none" : "bond1");
		if (mac())
			zebra_evpn_del_local_mac(evpn, mac(), true);
		ways[i].port(true);
		check_told(bgpd, "the operator's row is forgotten",
			   ways[i].ends ? ways[i].back : gone, "none");

		route_told(NULL, 0);
		row_told(bond, "static");
		mac()->own.gateway = true;
		check_told(bgpd, "a gateway here has the MAC of a peer", "proxy, MAC",
			   "bond1 static");
		ways[i].port(false);
		snprintfrr(name, sizeof(name), "%s goes: the gateway's MAC stays", ways[i].name);
		check_told(bgpd, name, ways[i].goes, "bond1 static");
		mac()->own.gateway = false;
		zebra_evpn_del_local_mac(evpn, mac(), true);
		ways[i].port(true);
		check_told(bgpd, "the gateway's MAC is forgotten", gone, "none");
	}
	/* bgpd names no other node of the segment: nobody has a row of the MAC */
	segment_vtep(&own, 7, false);
	route_told(NULL, 0);
	row_told(bond, "static");
	check_told(bgpd, "a host, and the segment has no group", "proxy, MAC", "bond1 static");
	port_link(false);
	check_told(bgpd, "the link goes, and the segment has no group", "segment down, proxy",
		   "bond1 static inactive");
	zebra_evpn_del_local_mac(evpn, mac(), true);
	port_link(true);
	segment_vtep(&own, 7, true);
	check_told(bgpd, "the segment has a group again", "no MAC, segment up", "none");
	UNSET_FLAG(evpn->flags, ZEVPN_READY_FOR_BGP);
	UNSET_FLAG(es->flags, ZEBRA_EVPNES_READY_FOR_BGP);
	zserv_client_list_del(&zrouter.client_list, bgpd);
}

/* The operations in their order, answered as they come */
static void check_order(const char *name, const char *want)
{
	unsigned int i;
	bool ok;

	work();
	for (i = 0; i < 4 && n_asked; i++) {
		answer();
		work();
	}
	ok = strmatch(ops, want) && !n_asked;
	printf("order, %s: %s\n", name, ok ? "OK" : "failed");
	if (!ok) {
		printf("  got:  %s\n  want: %s\n", ops, want);
		failed = 1;
	}
	ops[0] = '\0';
}

/*
 * Two hosts of the own segment. The bridge sends no frame to the VXLAN device
 * while that has no row for it, and no host waits for the rows of another.
 */
static void order_of_rows(void)
{
	static const struct ethaddr addr2 = { { 0x00, 0x00, 0x5e, 0x00, 0x53, 0x02 } };
	struct zebra_if *zif = bond->info;

	names_macs = true;
	peer_has_mac(0);
	zebra_evpn_proc_sync_mac_update(evpn, &addr2, 0, NULL, ZEBRA_MACIP_TYPE_SYNC_PATH,
					++sequence, &own);
	check_order("two hosts on the port",
		    "1 br access bond1 inactive, 2 br access bond1 inactive");
	zebra_evpn_es_if_oper_state_change(zif, false);
	check_order("the port goes", "1 dev group, 1 br net, 2 dev group, 2 br net");
	zebra_evpn_es_if_oper_state_change(zif, true);
	check_order("the port is back",
		    "1 br access bond1 inactive, 2 br access bond1 inactive, 1 dev none, 2 dev none");
	zebra_evpn_es_if_oper_state_change(zif, false);
	work();
	/* the device's rows are on their way, the bridge's are asked for anew */
	zfdb_br_kick_mac(evpn->binding, &addr, 0, true);
	zfdb_br_kick_mac(evpn->binding, &addr2, 0, true);
	check_order("the port goes, and more of it is heard",
		    "1 dev group, 1 br net, 2 dev group, 2 br net, 1 br net, 2 br net");
	segment_vtep(&own, 7, false);
	check_order("the last peer goes",
		    "1 br none, 2 br none, 1 dev none, 2 dev none, group ends");
	segment_vtep(&own, 7, true);
	check_order("a peer is back", "1 dev group, 1 br net, 2 dev group, 2 br net");
	refuses = ENOSPC;
	zebra_evpn_es_if_oper_state_change(zif, true);
	zebra_evpn_es_if_oper_state_change(zif, false);
	check_order("the device has no room",
		    "1 dev group, 1 br net, 2 dev group, 2 br net, 1 br none, 2 br none");
	/* still on hold: neither the device's row nor the bridge's is tried */
	zfdb_br_kick_mac(evpn->binding, &addr, 0, true);
	check_order("a row on hold is not asked for by the other", "1 br none");
	refuses = 0;
	zebra_evpn_es_if_oper_state_change(zif, true);
	check_order("the port takes both",
		    "1 br access bond1 inactive, 2 br access bond1 inactive, 1 dev none, 2 dev none, 1 br access bond1 inactive, 2 br access bond1 inactive");
	zebra_evpn_del_local_mac(evpn, zebra_evpn_mac_lookup(evpn, &addr2), true);
	zebra_evpn_del_local_mac(evpn, mac(), true);
	check_order("both hosts go", "2 br none, 1 br none");
	names_macs = false;
}

/* ---- the hosts of a remote segment with one active node ---- */

/* The node 192.0.2.last is a next hop of the segment, and says that it is single-active or not */
static void member(const esi_t *esi, uint8_t last, bool single)
{
	struct ipaddr ip = vtep(last);
	uint32_t flags = ZAPI_ES_VTEP_FLAG_NEXT_HOP;

	if (single)
		SET_FLAG(flags, ZAPI_ES_VTEP_FLAG_SINGLE_ACTIVE);
	zebra_evpn_remote_es_add(esi, &ip, flags, 1);
}

/* Where the device's row sends the host's frames */
static const char *row_goes(void)
{
	return strmatch(row, "group") ? group_text(row_group) : row;
}

static unsigned int fdb_nh_count(bool groups)
{
	unsigned int n = 0;

	for (unsigned int i = 0; i < array_size(fdb_nhs); i++)
		if (fdb_nhs[i].id && !!CHECK_FLAG(fdb_nhs[i].id, EVPN_NHG_ID_TYPE_BIT) == groups)
			n++;
	return n;
}

static void settle(void)
{
	work();
	for (unsigned int i = 0; i < 5 && open_asked(); i++) {
		answer();
		work();
	}
}

static void check_goes(const char *name, const char *want_ops, const char *want_goes)
{
	bool ok;

	settle();
	ok = strmatch(ops, want_ops) && strmatch(row_goes(), want_goes) && !n_asked;
	printf("one node forwards, %s: %s\n", name, ok ? "OK" : "failed");
	if (!ok) {
		printf("  got:  %s | %s\n", ops, row_goes());
		printf("  want: %s | %s\n", want_ops, want_goes);
		failed = 1;
	}
	ops[0] = '\0';
}

/*
 * What bgpd says of the host for a route of the node 192.0.2.last. The next hop
 * of a host on a segment is the segment, so the message has none and names the
 * node beside it. A host has the same sequence number at all nodes of a segment.
 */
static void said(uint8_t last, const esi_t *esi)
{
	struct ipaddr node = vtep(last), none = { .ipa_type = IPADDR_V4 };
	bool on_segment = memcmp(esi, zero_esi, sizeof(*esi));

	zebra_evpn_rem_macip_add(100, &addr, 0, NULL, 0, 0, sequence, on_segment ? &none : &node,
				 esi, &node, 1);
}

static void withdrawn(uint8_t last)
{
	struct ipaddr node = vtep(last);

	zebra_evpn_rem_macip_del(100, &addr, 0, NULL, &node, 1);
}

static void one_node_forwards(void)
{
	names_groups = true;
	member(&far, 7, true);
	member(&far, 8, true);
	said(7, &far);
	check_goes("a node reports a host", "group to .7 .8, group to .7, dev group, br net", ".7");
	said(8, &far);
	check_goes("the other node reports it", "group to .8, dev group, br net, group ends", ".8");
	segment_vtep(&far, 8, false);
	check_goes("the reporter leaves the segment", "group to .7, group to .7", ".7");
	member(&far, 8, true);
	check_goes("it is back", "group to .7 .8, group to .8", ".8");
	member(&far, 9, true);
	check_goes("a third node comes", "group to .7 .8 .9", ".8");
	segment_vtep(&far, 8, false);
	check_goes("the reporter leaves two others",
		   "group to .7 .9, br none, dev none, group ends", "none");
	segment_vtep(&far, 9, false);
	check_goes("one of them leaves too", "group to .7, group to .7, dev group, br net", ".7");
	member(&far, 8, true);
	check_goes("the reporter is back again", "group to .7 .8, group to .8", ".8");
	member(&far, 7, false);
	check_goes("the other one says it no more", "", ".8");
	member(&far, 8, false);
	check_goes("nobody says it", "dev group, br net, group ends", ".7 .8");
	member(&far, 7, true);
	check_goes("the other one says it", "group to .8, dev group, br net", ".8");
	learned(access_port);
	withdrawn(8);
	sequence += 2;
	check_goes("the host is here", "br host p1, dev none, group ends", "none");
	said(8, &far);
	check_goes("it is there again", "group to .8, dev group, br net", ".8");
	said(8, zero_esi);
	check_goes("it is on no segment", "dev .8, br net, group ends", ".8");
	said(8, &far);
	check_goes("it is on the segment again", "group to .8, dev group, br net", ".8");
	withdrawn(8);
	check_goes("its route goes", "br none, dev none, group ends", "none");
	segment_vtep(&far, 7, false);
	segment_vtep(&far, 8, false);
	check_goes("the segment goes", "group ends", "none");

	said(7, &far);
	check_goes("a host before the nodes", "br none, dev none", "none");
	member(&far, 8, true);
	check_goes("the other node comes first", "group to .8, group to .8, dev group, br net",
		   ".8");
	member(&far, 7, true);
	check_goes("the reporter comes", "group to .7 .8, group to .7", ".7");
	segment_vtep(&far, 7, false);
	segment_vtep(&far, 8, false);
	check_goes("both nodes leave", "group ends, br none, dev none, group ends", "none");
	withdrawn(7);
	settle();
	ops[0] = '\0';

	printf("one node forwards, no group and no nexthop is left: %s\n",
	       fdb_nh_count(true) || fdb_nh_count(false) ? "failed" : "OK");
	if (fdb_nh_count(true) || fdb_nh_count(false))
		failed = 1;
	names_groups = false;
}

/* This node takes part in its own segments as in an all-active one */
static void own_segment_all_active(void)
{
	struct ipaddr peer = vtep(7);

	names_groups = true;
	segment_vtep(&own, 7, false);
	settle();
	ops[0] = '\0';
	zebra_evpn_remote_es_add(&own, &peer, ZAPI_ES_VTEP_FLAG_ESR_RXED, 1);
	peer_has_mac(0);
	zebra_evpn_es_if_oper_state_change(bond->info, false);
	check_goes("a host of the own segment, its port is down and no peer is a next hop",
		   "br none, dev none", "none");
	member(&own, 7, true);
	member(&own, 8, true);
	check_goes("the peers are next hops", "group to .7 .8, dev group, br net", ".7 .8");
	zebra_evpn_del_local_mac(evpn, mac(), true);
	zebra_evpn_es_if_oper_state_change(bond->info, true);
	segment_vtep(&own, 7, false);
	segment_vtep(&own, 8, false);
	settle();
	ops[0] = '\0';
	names_groups = false;
	segment_vtep(&own, 7, true);
	settle();
	ops[0] = '\0';
}

/*
 * What happens to three nodes of a segment and a host, in every order. The
 * answer is written down here once more: with a node that says single-active the
 * host is reached through the node that reports it, through the one other if that
 * is no next hop, and else not at all.
 */
enum happens {
	SINGLE,
	NOT_SINGLE = SINGLE + 3,
	LEAVES = NOT_SINGLE + 3,
	REPORTS = LEAVES + 3,
	/* by a node that has it on no segment */
	MOVES_AWAY = REPORTS + 2,
	ROUTE_GOES,
	HOST_HERE,
	EVENTS,
};

static struct {
	/* 0: no next hop, 1: one, 2: one that says single-active */
	uint8_t node[3];
	/* the one that reports the host, 0: none */
	uint8_t reporter;
	bool on_segment;
} world;

static void happens(unsigned int event)
{
	if (event < LEAVES) {
		world.node[event % 3] = event < NOT_SINGLE ? 2 : 1;
		member(&far, 7 + event % 3, event < NOT_SINGLE);
	} else if (event < REPORTS) {
		world.node[event - LEAVES] = 0;
		segment_vtep(&far, 7 + event - LEAVES, false);
	} else if (event < ROUTE_GOES) {
		world.on_segment = event < MOVES_AWAY;
		world.reporter = 7 + event - REPORTS;
		said(world.reporter, world.on_segment ? &far : zero_esi);
	} else if (event == ROUTE_GOES) {
		if (world.reporter)
			withdrawn(world.reporter);
		world.reporter = 0;
	} else {
		/* it is a host of no segment then, and its entry stays without a row of zebra's */
		learned(access_port);
		if (world.reporter)
			withdrawn(world.reporter);
		sequence += 2;
		zebra_evpn_del_local_mac(evpn, mac(), true);
		world.reporter = 0;
	}
}

static bool world_holds(void)
{
	unsigned int nodes = 0, groups;
	bool single = false;
	char want[32] = "";

	for (unsigned int i = 0; i < 3; i++) {
		nodes += !!world.node[i];
		single = single || world.node[i] == 2;
	}
	groups = !!nodes;
	if (world.reporter && !world.on_segment) {
		snprintfrr(want, sizeof(want), ".%u", world.reporter);
	} else if (world.reporter && single) {
		bool there = world.node[world.reporter - 7];

		if (there)
			snprintfrr(want, sizeof(want), ".%u", world.reporter);
		for (unsigned int i = 0; i < 3 && nodes == 1; i++)
			if (world.node[i])
				snprintfrr(want, sizeof(want), ".%u", 7 + i);
		groups += !!want[0];
	} else if (world.reporter) {
		for (unsigned int i = 0; i < 3; i++)
			if (world.node[i])
				snprintfrr(want + strlen(want), sizeof(want) - strlen(want),
					   "%s.%u", want[0] ? " " : "", 7 + i);
	}
	if (strmatch(row_goes(), want[0] ? want : "none") && fdb_nh_count(true) == groups &&
	    fdb_nh_count(false) == nodes && !n_asked && !strstr(ops, " loses its "))
		return true;
	printf("  got: %s, %u groups, %u nexthops (%s)\n  want: %s, %u groups, %u nexthops\n",
	       row_goes(), fdb_nh_count(true), fdb_nh_count(false), ops, want[0] ? want : "none",
	       groups, nodes);
	return false;
}

/* A world is looked at after each event, or when all are done: nothing was sent before, or not answered */
enum looks { EACH_ALONE, ALL_AT_ONCE, NONE_ANSWERED };

/*
 * Every order of n events. With NONE_ANSWERED what an event asks for is sent,
 * and the kernel answers when all are done: a group can end and its number be
 * another group's while operations on rows are out. No row loses its group then:
 * a row of the device that changes while its operation is out is due at once, so
 * zfdb_rows_group_ends() sends it too, and the dataplane has ended both operations
 * before it ends the group (fdb_dev_group_ends() of test_netlink_dplane).
 */
static void every_order(const char *name, unsigned int n, enum looks looks)
{
	unsigned int total = 1, wrong = 0;

	for (unsigned int i = 0; i < n; i++)
		total *= EVENTS;
	names_groups = true;
	for (unsigned int order = 0; order < total && wrong < 3; order++) {
		for (unsigned int i = 0, rest = order; i < n; i++, rest /= EVENTS) {
			happens(rest % EVENTS);
			if (looks == NONE_ANSWERED)
				work();
			if (looks != EACH_ALONE && i + 1 < n)
				continue;
			settle();
			if (!world_holds()) {
				printf("  at event %u of order %u\n", i, order);
				wrong++;
				break;
			}
			ops[0] = '\0';
		}
		happens(ROUTE_GOES);
		for (unsigned int i = 0; i < 3; i++)
			if (world.node[i])
				happens(LEAVES + i);
		settle();
		if (!world_holds()) {
			printf("  behind order %u\n", order);
			wrong++;
		}
		ops[0] = '\0';
	}
	names_groups = false;
	printf("one node forwards, %s: %s\n", name, wrong ? "failed" : "OK");
	if (wrong)
		failed = 1;
}

static void vni_has_vlan(vlanid_t vlan)
{
	struct zebra_if *zif = vx->info;

	zif->l2info.vxl.vni_info.vni.access_vlan = vlan;
	zebra_vxlan_if_vni_written(zif, &zif->l2info.vxl.vni_info.vni);
	device_moved(vx);
	zfdb_dev_kick_instance(evpn->binding, vx);
	br_vlan = vlan;
}

/* What a remote FIB hears: its row of the device has no VLAN, that of a port ages or goes */
static void br_words(void)
{
	words[0] = '\0';
	row_told(access_port, "learned");
	mac()->own.peer_proxy = true;
	zebra_evpn_mac_fwd_changed(mac());
	check_br("a peer has a MAC of a port too", "br access p1", "p1 static", "settled");
	check_words("a row on a port", "add p1 static VLAN 10");
	mac()->dad_duplicate = true;
	zebra_vrf_get_evpn()->dad_freeze = true;
	zebra_evpn_mac_fwd_changed(mac());
	check_br("it is held still there", "br release", "p1 static", "none");
	check_words("the row ages on its port", "add p1 VLAN 10");
	mac()->dad_duplicate = false;
	zebra_vrf_get_evpn()->dad_freeze = false;
	zebra_evpn_mac_fwd_changed(mac());
	check_br("it is held still no more", "br access p1", "p1 static", "settled");
	words[0] = '\0';
	zebra_l2_port_bridge_set(access_port->info, NULL);
	check_br("its port leaves the bridge", "br release", "p1 static", "none");
	check_words("a port that left has no row that ages", "delete p1 static VLAN 10");
	zebra_l2_port_bridge_set(access_port->info, br);
	br_ends();
	words[0] = '\0';

	route(7, 0, zero_esi);
	check_br("a peer has it before the VLAN changes", "dev .7, br net", "remote", "settled");
	check_words("a destination", "add .7 device bridge VLAN 10");
	route(7, ZEBRA_MACIP_TYPE_STICKY, zero_esi);
	vni_has_vlan(20);
	check_br("the VLAN changes while the old row is written",
		 "dev .7 static, br net static, dev .7 static, br net static, br release",
		 "remote", "settled");
	check_words("the old VLAN leaves the device's row to the new one",
		    "add .7 static device bridge VLAN 10, add .7 static device bridge VLAN 20, delete .7 static bridge VLAN 10");
	check_ports("bridge, the old VLAN is no place of an instance", NULL, NULL);
	vni_has_vlan(10);
	br_ends();
	words[0] = '\0';
}

/* bgpd tells a route of the MAC, or of one of its addresses, in a session */
static void told(uint32_t session, const struct ipaddr *ip, uint8_t flags, const esi_t *esi)
{
	struct ipaddr from = vtep(7);

	zebra_evpn_rem_macip_add(100, &addr, ip ? IPADDRSZ(ip) : 0, ip, flags, 0, ++sequence,
				 &from, esi, &from, session);
}

/* bgpd says that what it told of the VNI is over, each kind of MAC lets its row go */
static void br_told_end(void)
{
	const struct ipaddr ip = host(3);

	told(5, NULL, 0, zero_esi);
	check_br("bgpd tells of a peer's MAC", "dev .7, br net", "remote", "settled");
	zebra_evpn_remote_end_vni(100, 4);
	check_br("an older session ends", "", "remote", "settled");
	zebra_evpn_remote_end_vni(100, 5);
	check_br("the VNI's routes end", "br none, dev none", "none", "none");

	told(5, NULL, 0, zero_esi);
	told(5, &ip, 0, zero_esi);
	check_br("bgpd tells of an address too", "dev .7, br net", "remote", "settled");
	zebra_evpn_remote_end_vni(100, 5);
	check_br("both routes end", "br none, dev none", "none", "none");

	route(7, 0, zero_esi);
	check_br("a MAC without a route", "dev .7, br net", "remote", "settled");
	zebra_evpn_remote_end_vni(100, 5);
	check_br("it ends with the VNI's routes", "br none, dev none", "none", "none");

	SET_FLAG(zebra_evpn_es_find(&own)->flags, ZEBRA_EVPNES_READY_FOR_BGP);
	row_told(bond, "learned");
	told(5, NULL, ZEBRA_MACIP_TYPE_SYNC_PATH, &own);
	check_br("bgpd tells of a peer of the segment", "br access bond1", "bond1 static",
		 "settled");
	zebra_evpn_remote_end_vni(100, 5);
	while (event_is_scheduled(mac()->hold_timer))
		work();
	check_br("its route ends, the host is here", "br access bond1, br host bond1", "bond1",
		 "none");
	UNSET_FLAG(zebra_evpn_es_find(&own)->flags, ZEBRA_EVPNES_READY_FOR_BGP);
	br_ends();
}

/* The host's row here is one that an operator made, and bgpd was told so last */
static void check_static(const char *name)
{
	const struct zebra_mac *here = mac();

	result(name, here && zevpn_mac_at_node(&here->own) && zevpn_mac_is_sticky(&here->own) &&
			     told_static);
}

/* The hold of a host that no peer has any more is over: it takes no time here */
static void hold_over(void)
{
	while (mac() && event_is_scheduled(mac()->hold_timer))
		work();
}

/*
 * bgpd has a host of the segment from zebra, and a peer says that it has the
 * MAC, or an address of it, or no more. bgpd hears of each host that this node
 * gives up, also of one it had by the peer's word alone.
 */
static void own_and_peers(void)
{
	struct zebra_evpn_es *es = zebra_evpn_es_find(&own);
	struct zserv *bgpd = bgpd_new();
	struct ipaddr ip = host(1);

	SET_FLAG(es->flags, ZEBRA_EVPNES_READY_FOR_BGP);
	SET_FLAG(evpn->flags, ZEVPN_READY_FOR_BGP);

	/* a peer's word about an operator's row, with this row's number, then with a higher one */
	zebra_evpn_add_update_local_mac(evpn, bond, &addr, 10, true, false, false, mac());
	check_told(bgpd, "an operator's row on the segment", "MAC", "bond1");
	check_static("an operator's row on the segment is told as static");
	sequence = UINT32_MAX;
	told(6, NULL, ZEBRA_MACIP_TYPE_SYNC_PATH, &own);
	check_told(bgpd, "a peer has the MAC of an operator's row too", "", "bond1 static");
	check_static("an operator's row stays static beside a peer's word");
	told(6, NULL, ZEBRA_MACIP_TYPE_SYNC_PATH, &own);
	check_told(bgpd, "a peer has the MAC with a higher number", "MAC", "bond1 static");
	check_static("an operator's row stays static with a peer's higher number");
	zebra_evpn_remote_end_vni(100, 6);
	check_told(bgpd, "the peer's word on the operator's MAC ends", "", "bond1");
	check_static("an operator's row stays static when the peer's word ends");
	zebra_evpn_del_local_mac(evpn, mac(), true);
	check_told(bgpd, "the operator's row goes", "no MAC", "none");

	/* the operator's row goes while a peer has the MAC: the peer's stays, and is not static */
	told(6, NULL, ZEBRA_MACIP_TYPE_SYNC_PATH, &own);
	check_told(bgpd, "a peer has a MAC before the operator writes it", "proxy",
		   "bond1 static inactive");
	zebra_evpn_add_update_local_mac(evpn, bond, &addr, 10, true, false, false, mac());
	check_told(bgpd, "the operator writes the peer's MAC", "MAC", "bond1 static");
	check_static("the operator's row on a peer's MAC is told as static");
	zebra_evpn_del_local_mac(evpn, mac(), false);
	check_told(bgpd, "the operator's row on a peer's MAC goes", "proxy",
		   "bond1 static inactive");
	result("the peer's MAC is told without the operator's mark", !told_static);
	/* with the number it had */
	sequence--;
	told(6, NULL, ZEBRA_MACIP_TYPE_SYNC_PATH | ZEBRA_MACIP_TYPE_PROXY_ADVERT, &own);
	hold_over();
	check_told(bgpd, "the peer has the MAC no more and proxies for it", "no MAC",
		   "bond1 static inactive");
	zebra_evpn_remote_end_vni(100, 6);
	zebra_evpn_del_local_mac(evpn, mac(), true);
	check_told(bgpd, "the peer's word on the MAC ends", "", "none");

	/* a peer's static route changes nothing about a host of the segment */
	row_told(bond, "learned");
	check_told(bgpd, "a host on the segment", "MAC", "bond1");
	told(6, NULL, ZEBRA_MACIP_TYPE_SYNC_PATH | ZEBRA_MACIP_TYPE_STICKY, &own);
	check_told(bgpd, "a peer of the segment has the MAC as static", "", "bond1");
	zebra_evpn_remote_end_vni(100, 6);
	check_told(bgpd, "the peer's static route ends", "", "bond1");
	told(6, NULL, 0, zero_esi);
	check_told(bgpd, "the host moves elsewhere", "MAC taken", "remote");
	zebra_evpn_remote_end_vni(100, 6);
	check_told(bgpd, "the host elsewhere is gone", "", "none");

	/* a host that a peer of the segment has, and that is held when the peer's word ends */
	told(6, NULL, ZEBRA_MACIP_TYPE_SYNC_PATH, &own);
	check_told(bgpd, "a peer of the segment has a MAC", "proxy", "bond1 static inactive");
	zebra_evpn_remote_end_vni(100, 6);
	hold_over();
	check_told(bgpd, "the peer's word on a MAC ends, and so does the hold", "no MAC",
		   "bond1 inactive");
	zebra_evpn_del_local_mac(evpn, mac(), true);
	check_told(bgpd, "the kernel ends the row", "", "none");

	/* the peer's next word is that the host is elsewhere: nobody said before that it went */
	told(6, NULL, ZEBRA_MACIP_TYPE_SYNC_PATH, &own);
	check_told(bgpd, "a peer of the segment has the MAC again", "proxy",
		   "bond1 static inactive");
	told(6, NULL, 0, zero_esi);
	check_told(bgpd, "the MAC a peer had on the segment is elsewhere", "MAC taken", "remote");
	zebra_evpn_remote_end_vni(100, 6);
	check_told(bgpd, "it is gone there", "", "none");
	told(6, &ip, ZEBRA_MACIP_TYPE_SYNC_PATH, &own);
	check_told(bgpd, "a peer of the segment has an address", "proxy for the address",
		   "bond1 static inactive");
	told(6, &ip, 0, zero_esi);
	/* bgpd tells of the MAC by itself */
	check_told(bgpd, "the address a peer had on the segment is elsewhere", "address taken",
		   "bond1 inactive");
	zebra_evpn_remote_end_vni(100, 6);
	zebra_evpn_del_local_mac(evpn, mac(), true);
	check_told(bgpd, "the address is gone there", "", "none");
	UNSET_FLAG(evpn->flags, ZEVPN_READY_FOR_BGP);
	UNSET_FLAG(es->flags, ZEBRA_EVPNES_READY_FOR_BGP);
	zserv_client_list_del(&zrouter.client_list, bgpd);
}

/* bgpd says the MAC with this number, in its session */
static void said_with(uint32_t number, uint8_t flags, const esi_t *esi)
{
	sequence = number - 1;
	told(6, NULL, flags, esi);
}

/* The MAC is a duplicate and held, or no more */
static void duplicate(bool freeze)
{
	zebra_vrf_get_evpn()->dad_freeze = freeze;
	if (!mac())
		return;
	mac()->dad_duplicate = freeze;
	if (freeze)
		zebra_evpn_mac_dad_policy(evpn, mac(), false);
}

static void bgpd_takes_back(void)
{
	withdrawn(7);
}

static void session_ends(void)
{
	zebra_evpn_remote_end_vni(100, 6);
}

static void instance_ends(void)
{
	zebra_evpn_rcv_flush(evpn);
}

/*
 * Who speaks for a MAC takes its own word back and nothing else: what the
 * others say is in force in the same moment, and bgpd hears once of a host that
 * is gone. The route that bgpd says is kept while a host here stands against it.
 */
static void each_takes_its_own(void)
{
	static const struct {
		const char *name;
		void (*end)(void);
	} ends[] = {
		{ "bgpd takes it back", bgpd_takes_back },
		{ "its session ends", session_ends },
		{ "the instance's routes end", instance_ends },
	};
	struct zebra_evpn_es *es = zebra_evpn_es_find(&own);
	struct zserv *bgpd = bgpd_new();
	struct ipaddr ip = host(1), behind = host(2), node = vtep(7);
	uint32_t number;
	char name[128];
	unsigned int i;

	SET_FLAG(es->flags, ZEBRA_EVPNES_READY_FOR_BGP);
	SET_FLAG(evpn->flags, ZEVPN_READY_FOR_BGP);
	bgpd->number = 6;

	/* a remote route that lost against a host */
	said_with(1000, 0, zero_esi);
	check_told(bgpd, "a route says a host elsewhere", "", "remote");
	row_told(access_port, "learned");
	check_told(bgpd, "it is heard here, the route is kept", "MAC", "p1");
	row_told(access_port, "gone");
	check_told(bgpd, "it ages, the route has it at once", "no MAC", "remote");
	row_told(access_port, "learned");
	check_told(bgpd, "it is heard here again", "MAC", "p1");
	duplicate(true);
	check_told(bgpd, "it is a duplicate and held", "no MAC", "p1");
	row_told(access_port, "gone");
	check_told(bgpd, "a held host ages, bgpd was not told of it", "", "remote");
	result("what ages takes its hold with it", mac() && !zebra_evpn_mac_frozen(mac()));
	duplicate(false);
	for (i = 0; i < array_size(ends); i++) {
		said_with(1000, 0, zero_esi);
		row_told(access_port, "learned");
		snprintfrr(name, sizeof(name), "a host, and a route behind it: %s", ends[i].name);
		check_told(bgpd, name, "MAC", "p1");
		ends[i].end();
		row_told(access_port, "gone");
		snprintfrr(name, sizeof(name), "%s, the host ages and nothing is left",
			   ends[i].name);
		check_told(bgpd, name, "no MAC", "none");
	}
	said_with(1000, 0, zero_esi);
	row_told(access_port, "learned");
	check_told(bgpd, "a host, and bgpd is about to start again", "MAC", "p1");
	bgpd->number = 7;
	row_told(access_port, "gone");
	check_told(bgpd, "what the last bgpd said is not put in force", "no MAC", "none");
	bgpd->number = 6;
	zebra_evpn_remote_end_vni(100, 6);
	check_told(bgpd, "and ends with its session", "", "none");

	/* a peer of the segment, and what stands against its word */
	said_with(2000, ZEBRA_MACIP_TYPE_SYNC_PATH, &own);
	check_told(bgpd, "a peer of the segment says a host", "proxy", "bond1 static inactive");
	row_told(access_port, "learned");
	check_told(bgpd, "it is heard at another port", "MAC", "p1");
	row_told(access_port, "gone");
	check_told(bgpd, "it ages there, the peer has it still", "no MAC, proxy",
		   "bond1 static inactive");
	row_told(bond, "static");
	check_told(bgpd, "it is heard on the segment", "MAC", "bond1 static");
	/* a hold takes no time here: it is over when the messages are read */
	said_with(1000, 0, zero_esi);
	zebra_evpn_del_local_mac(evpn, mac(), false);
	hold_over();
	check_told(bgpd, "it ages in the hold of the peer, an older route has it then",
		   "proxy, no MAC", "remote");
	session_ends();
	check_told(bgpd, "nobody has it", "", "none");

	/* the peer's next word has a lower number than this node */
	said_with(3000, ZEBRA_MACIP_TYPE_SYNC_PATH, &own);
	check_told(bgpd, "a peer says a host with a high number", "proxy", "bond1 static inactive");
	said_with(2500, ZEBRA_MACIP_TYPE_SYNC_PATH | ZEBRA_MACIP_TYPE_PROXY_ADVERT, &own);
	hold_over();
	check_told(bgpd, "it proxies with a lower one, nobody hears the host then", "no MAC",
		   "bond1 static inactive");
	session_ends();
	zebra_evpn_del_local_mac(evpn, mac(), false);
	check_told(bgpd, "the kernel ends the row that is left", "", "none");

	/* the mark of a peer's gateway goes with the peer */
	said_with(4000, ZEBRA_MACIP_TYPE_GW, zero_esi);
	row_told(bond, "learned");
	check_told(bgpd, "a gateway's MAC is a host here", "MAC", "bond1");
	session_ends();
	gateway_static = true;
	zebra_evpn_rcv_settings_reconcile();
	result("a host has nothing of the gateway it was",
	       mac() && !zebra_evpn_rcv_mac_is_remote_static(evpn, mac()));
	gateway_static = false;
	zebra_evpn_rcv_settings_reconcile();
	if (mac())
		zebra_evpn_del_local_mac(evpn, mac(), true);
	check_told(bgpd, "the last host is forgotten", "no MAC", "none");

	/* an address says nothing about a MAC that somebody has */
	said_with(5000, 0, zero_esi);
	check_told(bgpd, "a remote MAC", "", "remote");
	told(6, &ip, ZEBRA_MACIP_TYPE_SYNC_PATH, &own);
	check_told(bgpd, "a peer of the segment says an address of it", "", "remote");
	zebra_evpn_rem_macip_del(100, &addr, IPADDRSZ(&ip), &ip, &node, 6);
	told(6, &behind, 0, zero_esi);
	withdrawn(7);
	check_told(bgpd, "its route is gone, a neighbor needs its row", "", "remote");
	told(6, &ip, ZEBRA_MACIP_TYPE_SYNC_PATH, &own);
	check_told(bgpd, "a peer of the segment says an address of what is left", "", "remote");
	session_ends();
	/* the MAC is not there, so nobody has the address and the MAC goes */
	check_told(bgpd, "all of it ends", "", "none");
	row_told(access_port, "learned");
	check_told(bgpd, "a host at a port of no segment", "MAC", "p1");
	told(6, &ip, ZEBRA_MACIP_TYPE_SYNC_PATH, &own);
	check_told(bgpd, "a peer of a segment says an address of it", "", "p1");
	session_ends();
	row_told(access_port, "gone");
	check_told(bgpd, "that host is gone", "no MAC", "none");
	row_told(bond, "learned");
	check_told(bgpd, "a host of the segment", "MAC", "bond1");
	number = mac()->own.seq;
	told(6, &ip, ZEBRA_MACIP_TYPE_SYNC_PATH, &own);
	check_told(bgpd, "a peer says an address of it with a higher number",
		   "proxy for the address", "bond1 static");
	result("the MAC keeps its own number", mac()->own.seq == number);
	session_ends();
	zebra_evpn_neigh_del(evpn, neighbor(1));
	zebra_evpn_del_local_mac(evpn, mac(), true);
	check_told(bgpd, "that host is gone too", "no address, no MAC", "none");

	UNSET_FLAG(evpn->flags, ZEVPN_READY_FOR_BGP);
	UNSET_FLAG(es->flags, ZEBRA_EVPNES_READY_FOR_BGP);
	zserv_client_list_del(&zrouter.client_list, bgpd);
	sequence = 5000;
}

static void br_filters(bool on)
{
	struct zebra_l2info_bridge info = { .bridge = { .vlan_aware = on } };

	/* the handler alone: two devices carry the VNI here, a look would find the instance on none */
	(zebra_l2_bridge_add_update)(br, &info);
	device_moved(vx);
	br_vlan = on ? 10 : 0;
}

static uint32_t group_of(const esi_t *esi)
{
	const struct zebra_evpn_es *es = zebra_evpn_es_find(esi);

	return es ? es->nhg_id : 0;
}

/* The bridge's row is asked for once more, and the kernel does not answer yet */
static void row_is_out(void)
{
	settle();
	zfdb_br_kick_mac(evpn->binding, &addr, 0, true);
	work();
	assert(n_asked == 1);
}

/* The remote FIB has the MAC there, once all is answered, and has named no group that ended */
static void check_listener(const char *name, uint32_t to, bool vlan)
{
	const struct listener want = {
		.device = to,
		.no_vlan = vlan ? 0 : to,
		.vlan = vlan ? to : 0,
	};
	bool ok;

	settle();
	ok = listener.device == want.device && listener.no_vlan == want.no_vlan &&
	     listener.vlan == want.vlan && !listener.cut;
	printf("a listener, %s: %s\n", name, ok ? "OK" : "failed");
	if (!ok) {
		printf("  got:  device %u, no VLAN %u, VLAN %u%s\n", listener.device,
		       listener.no_vlan, listener.vlan,
		       listener.cut ? ", it named an ended group" : "");
		printf("  want: device %u, no VLAN %u, VLAN %u\n", want.device, want.no_vlan,
		       want.vlan);
		failed = 1;
	}
	listener = want;
	ops[0] = '\0';
	words[0] = '\0';
}

/* What a remote FIB names while groups end and the bridge begins or stops to filter */
static void br_listener(void)
{
	static const esi_t second = { { 0x00, 8, 8, 8, 8, 8, 8, 8, 8, 8 } };
	uint32_t group;

	settle();
	listener = (struct listener){};
	member(&far, 7, false);
	route(7, 0, &far);
	check_listener("a MAC behind a segment", group_of(&far), true);

	row_is_out();
	member(&second, 8, false);
	route(8, 0, &second);
	segment_vtep(&far, 7, false);
	group = group_of(&second);
	check_listener("the MAC moves while its row is written, and the old segment ends", group,
		       true);

	br_filters(false);
	check_listener("the bridge stops to filter", group, false);
	br_filters(true);
	check_listener("it begins to filter", group, true);
	br_filters(false);
	row_is_out();
	br_filters(true);
	check_listener("it begins to filter while the row is written", group, true);

	member(&far, 7, false);
	row_is_out();
	br_filters(false);
	route(7, 0, &far);
	work();
	br_filters(true);
	route(8, 0, &second);
	check_listener("two switches and two moves while the row is written", group, true);

	br_filters(false);
	settle();
	br_filters(true);
	route_goes();
	segment_vtep(&far, 7, false);
	segment_vtep(&second, 8, false);
	check_listener("it begins to filter, the route goes and the segments end", 0, true);
}

/* A row on an access port is told while an operation is out, or late */
static void br_says(void)
{
	row_told(bond, "learned");
	peer_has_mac(0);
	work();
	route(7, 0, zero_esi);
	row_told(bond, "static");
	check_br("a route moves a MAC whose static row is on its way",
		 "br access bond1, dev .7, br net not on bond1", "remote", "settled");
	br_ends();

	/* the peer of the segment goes, then another one's route takes the MAC away */
	zebra_evpn_mh_mac_holdtime_update(NULL, 0, false);
	row_told(bond, "learned");
	peer_has_mac(0);
	check_br("a host that a peer of the segment has too", "br access bond1", "bond1 static",
		 "settled");
	zebra_evpn_sync_mac_del(mac());
	while (event_is_scheduled(mac()->hold_timer))
		work();
	work();
	answer();
	work();
	result("bridge, its row is written once more, not static",
	       n_asked == 1 && last_op.wish.want == ZFDB_BR_HOST);
	ops[0] = '\0';
	route(7, 0, zero_esi);
	row_told(bond, "watched");
	check_br("a route moves it, then zebra's own write is told", "dev .7, br net not on bond1",
		 "remote", "settled");
	br_ends();

	row_told(access_port, "learned");
	row_told(p2, "watched inactive");
	check_br("nobody has spoken on another port", "br host p1", "p1", "none");
	row_told(p2, "watched");
	check_br("the host has spoken there", "", "p2", "none");
	row_told(access_port, "gone");
	check_br("a row goes that is not the MAC's", "br host p2", "p2", "none");
	br_ends();
	row_told(p2, "watched inactive");
	check_br("nobody has the MAC of such a row", "br none", "none", "none");

	row_told(access_port, "static read");
	work();
	row_told(access_port, "gone");
	check_br("the row goes while it is written", "br host p1, br host p1", "p1", "none");
	row_told(access_port, "learned");
	mac()->own.peer_proxy = true;
	zebra_evpn_mac_fwd_changed(mac());
	check_br("a peer has the MAC of the port", "br access p1", "p1 static", "settled");
	mac()->dad_duplicate = true;
	zebra_vrf_get_evpn()->dad_freeze = true;
	zebra_evpn_mac_fwd_changed(mac());
	work();
	row_told(p2, "watched");
	check_br("a row told while another is let go", "br release, br release, read", "p1 static",
		 "none");
	mac()->dad_duplicate = false;
	zebra_vrf_get_evpn()->dad_freeze = false;
	br_ends();

	route(7, 0, zero_esi);
	work();
	row_told(access_port, "learned read");
	check_br("a read finds a host while the row is written", "dev .7, br net, br net, read",
		 "remote", "settled");
	row_told(access_port, "watched read");
	check_br("a read finds zebra's own late row", "br net", "remote", "settled");
	row_told(access_port, "learned read");
	check_br("the read behind it finds the host", "br host p1, dev none", "p1", "none");
	br_ends();

	/* without filtering a row that names a VLAN is a copy: no frame finds it */
	br_filters(false);
	row_told(access_port, "learned");
	br_vlan = 10;
	row_told(p2, "learned");
	row_told(access_port, "gone");
	br_vlan = 0;
	check_br("a copy says nothing", "", "p1", "none");
	br_ends();
	br_filters(true);
}

static struct zebra_l3vni *l3_new(vni_t vni, struct interface *ifp)
{
	struct zebra_l3vni *zl3vni = zl3vni_add(&(struct zevpn_inst_key){ .kind = ZEVPN_INST_L3 },
						vni);

	zl3vni->vrf_id = VRF_DEFAULT;
	l3_on_vxlan(zl3vni, ifp);
	return zl3vni;
}

/* The VLAN of an L2 and of an L3 instance has the name of the L3 one */
static void br_named_by_l3(void)
{
	struct zebra_l3vni *zl3vni;

	zl3vni = l3_new(301, vxlan_new("vx4", 301));
	row_told(access_port, "learned");
	check_br("a host in a VLAN that has an L3 instance's name", "", "p1", "none");
	row_told(access_port, "gone");
	check_br("it ages there", "", "none", "none");
	zebra_l2_port_bridge_set(zl3vni->binding->vxlan_if->info, NULL);
	l3_on_vxlan(zl3vni, NULL);
}

/* How often all instances were looked through */
static unsigned int walks;

__typeof__(hash_iterate) __real_hash_iterate, __wrap_hash_iterate;

void __wrap_hash_iterate(struct hash *hash, void (*fn)(struct hash_bucket *bucket, void *arg),
			 void *arg)
{
	if (hash == zrouter.l3vni_table)
		walks++;
	__real_hash_iterate(hash, fn, arg);
}

static void br_second_vni(void)
{
	zfdb_dev_kick_instance(evpn->binding, vx);
	walks = 0;
	row_told(access_port, "learned");
	check_br("a host in a VLAN that another VNI has left", "", "p1", "none");
	row_told(access_port, "gone");
	check_br("it ages where another VNI has left", "", "none", "none");
	row_told(access_port, "learned");
	holds("no host there is looked for in all instances", !walks);
	br_ends();

	/* most VLANs without a VNI have no instance, and many hosts */
	br_vlan = 40;
	walks = 0;
	row_told(access_port, "learned");
	row_told(access_port, "gone");
	row_told(access_port, "learned");
	holds("nor one in a VLAN without an instance", !walks);
	br_vlan = 10;
	vni_has_vlan(40);
	row_told(access_port, "learned");
	check_br("a host in a VLAN that has an instance now", "", "p1", "none");
	br_ends();
	vni_has_vlan(10);
	row_told(access_port, "learned");
	check_br("a host in the VLAN it had before", "", "p1", "none");
	br_ends();
}

/* The same as bgpd tells it: zebra keeps the route while it is refused */
static void kept_route(uint8_t last, uint8_t flags)
{
	struct ipaddr ip = vtep(last);

	zebra_evpn_rcv_remote_add(evpn, &addr, NULL, flags, 0, ++sequence, &ip, zero_esi, &ip, 1);
}

/* A gateway set with a standby has the MAC too, and says whether the bridge's own entry stands */
static void br_gateway(void)
{
	struct ipaddr last;

	kept_route(7, 0);
	check_br("a MAC before a gateway has it", "dev .7, br net", "remote", "settled");
	delivery_is(ZSVC_MAC_PENDING);
	(void)set_asks(ZFDB_GW_EV_WAIT);
	check_br("the set waits for a step before", "", "remote", "settled");

	delivery_is(ZSVC_MAC_ENTRY);
	holds("the entry is asked for and not confirmed", !set_asks(ZFDB_GW_EV_ON));
	holds("its put goes at once", n_asked == 1);
	kept_route(8, 0);
	work();
	holds("no other one before the answer", !strstr(ops, "br net, own entry, br"));
	check_br("the route changes meanwhile", "br net, own entry, dev .8, br net, own entry",
		 "remote", "settled");
	holds("the services hear of the answer", pass_due);
	holds("the entry is confirmed", set_asks(ZFDB_GW_EV_ON));
	delivery_is(ZSVC_MAC_HELD);
	kept_route(7, 0);
	check_br("the route changes, the MAC is not announced", "dev .7, br net, own entry",
		 "remote", "settled");
	holds("that is nothing to the set", !pass_due);
	delivery_is(ZSVC_MAC_READY);
	check_br("the node announces the MAC", "br none, own entry, dev none", "none", "settled");
	holds("nor is that", !pass_due);
	kept_route(8, 0);
	check_br("a route comes while it does", "", "none", "settled");
	delivery_is(ZSVC_MAC_HELD);
	check_br("the node announces it no more", "dev .8, br net, own entry", "remote", "settled");

	holds("the entry is to go", !set_asks(ZFDB_GW_EV_OFF));
	holds("the set takes over again before the answer",
	      !set_asks(ZFDB_GW_EV_ON) && n_asked == 1);
	answer();
	holds("its next word goes behind the answer", n_asked == 1);
	check_br("the entry stands", "br net, no own entry, br net, own entry", "remote",
		 "settled");
	row_told(br, "gone permanent self");
	check_br("the MAC leaves the bridge's list of addresses", "", "remote", "settled");
	own_refuses = ENOSPC;
	own_entry = false;
	row_told(br, "gone permanent");
	check_br("somebody deletes it and it is refused", "br net, own entry", "remote", "hold");
	own_refuses = 0;
	kept_route(7, ZEBRA_MACIP_TYPE_STICKY);
	check_br("another row beneath, the refused put waits",
		 "dev .7 static, br net static, own entry left", "remote", "hold");
	holds("the entry is to go once more", set_asks(ZFDB_GW_EV_OFF));
	while (!strstr(ops, "br"))
		work();
	check_br("the pause is over", "br net static, no own entry", "remote", "settled");
	delivery_is(ZSVC_MAC_NOT_DELIVERED);
	zfdb_gw_pass_ends();
	holds("nothing is left to know of the set", !zfdb_gw_count());
	last = vtep(7);
	zebra_evpn_rcv_remote_del(evpn, &addr, NULL, &last, 1);
	br_ends();

	local_row = true;
	route(7, 0, zero_esi);
	check_br("a local row is in the way", "dev .7, br net", "remote", "hold");
	memcpy(br->hw_addr, &addr, ETH_ALEN);
	br->hw_addr_len = ETH_ALEN;
	zevpn_own_look(br->ifindex);
	route(8, 0, zero_esi);
	zfdb_br_kick_mac(evpn->binding, &addr, 0, true);
	while (!strstr(ops, "br"))
		work();
	check_br("it is the bridge's own", "dev .8, br net", "remote", "hold");
	br->hw_addr_len = 0;
	zevpn_own_look(br->ifindex);
	while (!strstr(ops, "br"))
		work();
	local_row = false;
	check_br("no device explains it", "br net over a local one", "remote", "settled");
	br_ends();
}

/* From the moment zebra stops, not from its last sending on */
static void br_stopping(void)
{
	route(7, 0, zero_esi);
	check_br("a MAC before zebra stops", "dev .7, br net", "remote", "settled");
	atomic_store_explicit(&zrouter.in_shutdown, true, memory_order_relaxed);
	zfdb_br_kick_mac(evpn->binding, &addr, 0, true);
	check_br("zebra stops", "br release", "remote", "none");
	atomic_store_explicit(&zrouter.in_shutdown, false, memory_order_relaxed);
	br_ends();
}

/* A router MAC of an L3 instance in the VLAN of the L2 one */
static void br_router_mac(void)
{
	struct zebra_l3vni *zl3vni;
	struct ipaddr near_ip;

	vx3 = vxlan_new("vx3", 300);
	zl3vni = l3_new(300, vx3);
	router_mac_told(zl3vni, &addr, 9, true);
	check_br("a route gives a router MAC", "dev .9, br net", "none", "settled");
	check_ports("bridge, a place of two instances", vx, vx3);
	set_takes_mac(true);
	check_br("a set has the router MAC", "br release", "br", "settled");
	set_takes_mac(false);
	check_br("the set lets it go", "br net", "none", "settled");
	row_told(access_port, "learned");
	check_br("a host here has it too", "br host p1", "p1", "settled");
	row_told(access_port, "gone");
	check_br("the host ages", "br net", "none", "settled");
	row_told(access_port, "learned");
	check_br("a host is back", "br host p1", "p1", "settled");
	l2_on_vxlan(evpn, NULL);
	check_br("the L2 instance has no device", "br net", "p1", "of a VLAN alone");
	l2_on_vxlan(evpn, vx);
	check_br("the L2 instance has one again", "br host p1", "p1", "settled");
	near_ip = host(1);
	zebra_evpn_local_neigh_update(evpn, br, &near_ip, &addr, false, ZADDR_HOST_ANSWERED,
				      ZADDR_SPOKE);
	zebra_evpn_del_local_mac(evpn, mac(), true);
	check_br("a neighbor alone keeps its MAC", "br net", "auto", "settled");
	zebra_evpn_neigh_del(evpn, neighbor(1));
	zebra_evpn_mac_del(evpn, mac());
	check_br("the neighbor goes too", "br net", "none", "settled");
	route(7, 0, zero_esi);
	check_br("a peer's host has it", "dev .7, br net", "remote", "settled");
	route_goes();
	check_br("the peer's host goes", "br net, dev none", "none", "settled");
	l3_on_vxlan(zl3vni, NULL);
	check_br("the L3 instance has no device", "br none, dev none", "none", "none");
	check_ports("bridge, a place of one instance", vx, NULL);
	l3_on_vxlan(zl3vni, vx3);
	check_br("it has one again", "dev .9, br net", "none", "settled");
	zl3vni_remote_flush(zl3vni);
	check_br("the router MAC goes", "br none, dev none", "none", "none");
	l3_on_vxlan(zl3vni, NULL);
	zebra_l2_port_bridge_set(vx3->info, NULL);
}

/* The bridge begins to filter, and stops: other keys, other rows */
static void br_filtering(bool on)
{
	const char *was = on ? "filtering on" : "filtering off";
	char name[128];

	br_filters(!on);
	route(7, 0, zero_esi);
	check_br("a peer's MAC before a switch", "dev .7, br net", "remote", "settled");
	br_filters(on);
	snprintfrr(name, sizeof(name), "%s: a peer's MAC", was);
	/*
	 * What a key without a VLAN has told is taken back when the bridge begins to
	 * filter: that is for a remote FIB alone. The key with the VLAN lets go.
	 */
	check_br(name, "br release, dev .7, br net", "remote", "settled");
	br_ends();
	if (!on)
		return;
	br_filters(false);
	check_br("the row without a VLAN is let go", "br none", "none", "none");
	br_filters(true);
}

/* What the show says of a row: its state, its errno, and whether there is a next try */
static void shown(char *buf, size_t size, struct json_object *json, const char *name)
{
	struct json_object *json_mac = NULL, *json_row = NULL, *value = NULL;
	char key[ETHER_ADDR_STRLEN];
	bool answered, next;

	buf[0] = '\0';
	prefix_mac2str(&addr, key, sizeof(key));
	if (!json_object_object_get_ex(json, key, &json_mac) ||
	    !json_object_object_get_ex(json_mac, name, &json_row))
		return;
	json_object_object_get_ex(json_row, "state", &value);
	answered = json_object_object_get_ex(json_row, "answeredSecondsAgo", NULL);
	next = json_object_object_get_ex(json_row, "nextTryMsecs", NULL);
	snprintfrr(buf, size, "%s%s%s", json_object_get_string(value), answered ? "" : " unasked",
		   next ? ", again" : "");
	if (json_object_object_get_ex(json_row, "errno", &value))
		snprintfrr(buf + strlen(buf), size - strlen(buf), " %d",
			   json_object_get_int(value));
}

static void check_shown(const char *name, const char *want_dev, const char *want_br)
{
	struct json_object *json = json_object_new_object();
	char dev[64], bridge[64];
	bool ok;

	if (mac())
		zebra_evpn_print_mac(mac(), NULL, json);
	shown(dev, sizeof(dev), json, "vxlanRow");
	shown(bridge, sizeof(bridge), json, "bridgeRow");
	json_object_free(json);
	ok = strmatch(dev, want_dev) && strmatch(bridge, want_br);
	printf("the show, %s: %s\n", name, ok ? "OK" : "failed");
	if (!ok) {
		printf("  got:  %s | %s\n  want: %s | %s\n", dev, bridge, want_dev, want_br);
		failed = 1;
	}
}

/* One route, and what the kernel says of the bridge's row it leads to */
/* what a gateway asks of the row, and what the kernel has: "-" without one */
static void check_gateway_shown(const char *name, const char *want)
{
	struct json_object *json = json_object_new_object();
	struct json_object *json_mac = NULL, *json_gw = NULL, *word = NULL, *kernel = NULL;
	struct json_object *waits = NULL, *err = NULL;
	char key[ETHER_ADDR_STRLEN], got[64] = "-";
	bool ok;

	prefix_mac2str(&addr, key, sizeof(key));
	if (mac())
		zebra_evpn_print_mac(mac(), NULL, json);
	if (json_object_object_get_ex(json, key, &json_mac) &&
	    json_object_object_get_ex(json_mac, "gatewayEntry", &json_gw)) {
		json_object_object_get_ex(json_gw, "asked", &word);
		json_object_object_get_ex(json_gw, "waiting", &waits);
		json_object_object_get_ex(json_gw, "kernel", &kernel);
		json_object_object_get_ex(json_gw, "errno", &err);
		snprintfrr(got, sizeof(got), "%s%s, %s", json_object_get_string(word),
			   json_object_get_boolean(waits) ? " waiting" : "",
			   json_object_get_string(kernel));
		if (err)
			snprintfrr(got + strlen(got), sizeof(got) - strlen(got), " %d",
				   json_object_get_int(err));
		if (!json_object_object_get_ex(json_gw, "askedSecondsAgo", NULL))
			strlcat(got, " never", sizeof(got));
	}
	json_object_free(json);
	ok = strmatch(got, want);
	printf("the show, %s: %s\n", name, ok ? "OK" : "failed");
	if (!ok) {
		printf("  got:  %s\n  want: %s\n", got, want);
		failed = 1;
	}
}

static void gateway_shown(void)
{
	route(7, 0, zero_esi);
	work();
	answer();
	check_gateway_shown("no gateway asks for the row", "-");
	(void)set_asks(ZFDB_GW_EV_WAIT);
	check_gateway_shown("a gateway waits for its filter", "nothing waiting, unknown");
	(void)set_asks(ZFDB_GW_EV_ON);
	check_gateway_shown("a gateway asks for its entry", "on, unknown");
	work();
	answer();
	check_gateway_shown("the kernel has the entry", "on, in");
	(void)set_asks(ZFDB_GW_EV_WAIT);
	check_gateway_shown("a gateway is about to give it up", "on waiting, in");
	(void)set_asks(ZFDB_GW_EV_OFF);
	work();
	answer();
	check_gateway_shown("a gateway gave it up", "off, out");
	own_refuses = ENOSPC;
	(void)set_asks(ZFDB_GW_EV_ON);
	work();
	answer();
	check_gateway_shown("the kernel refuses the entry", "on, out 28");
	own_refuses = 0;
	(void)set_asks(ZFDB_GW_EV_OFF);
	work();
	answer();
	zfdb_gw_pass_ends();
	work();
	answer();
	zfdb_gw_pass_ends();
	check_gateway_shown("no gateway asks any more", "-");
	br_ends();
}

/* The route that bgpd has for the MAC: who sent it, and why it is not in force. "-" without one */
static void check_route_shown(const char *name, const char *want)
{
	struct json_object *json = json_object_new_object();
	struct json_object *json_mac = NULL, *json_route = NULL, *value = NULL;
	char key[ETHER_ADDR_STRLEN], got[128] = "-";
	bool ok;

	all_done();
	prefix_mac2str(&addr, key, sizeof(key));
	if (mac())
		zebra_evpn_print_mac(mac(), NULL, json);
	if (json_object_object_get_ex(json, key, &json_mac) &&
	    json_object_object_get_ex(json_mac, "bgpRoute", &json_route)) {
		json_object_object_get_ex(json_route, "vtep", &value);
		snprintfrr(got, sizeof(got), "%s", json_object_get_string(value));
		if (json_object_object_get_ex(json_route, "esi", &value))
			strlcat(got, " segment", sizeof(got));
		if (!json_object_object_get_ex(json_route, "mmSeqNum", &value) ||
		    (uint32_t)json_object_get_int64(value) != sequence)
			strlcat(got, " wrong sequence", sizeof(got));
		json_object_object_get_ex(json_route, "inForce", &value);
		strlcat(got, json_object_get_boolean(value) ? " in force" : " not", sizeof(got));
		if (json_object_object_get_ex(json_route, "reason", &value))
			snprintfrr(got + strlen(got), sizeof(got) - strlen(got), ", %s",
				   json_object_get_string(value));
	}
	json_object_free(json);
	ok = strmatch(got, want);
	printf("the show, %s: %s\n", name, ok ? "OK" : "failed");
	if (!ok) {
		printf("  got:  %s\n  want: %s\n", got, want);
		failed = 1;
	}
}

/* The route is kept while something stands against it, the show says what */
static void route_shown(void)
{
	static const esi_t third = { { 0x00, 7, 7, 7, 7, 7, 7, 7, 7, 7 } };
	struct zebra_evpn_es *es = zebra_evpn_es_find(&own);
	struct zserv *bgpd = bgpd_new();
	struct ipaddr from = vtep(7);
	struct interface *port;

	SET_FLAG(evpn->flags, ZEVPN_READY_FOR_BGP);
	bgpd->number = 6;

	row_told(access_port, "learned");
	check_route_shown("a host that no peer has", "-");
	said_with(6000, 0, zero_esi);
	check_route_shown("a route takes the MAC", "192.0.2.7 in force");
	row_told(access_port, "learned");
	check_route_shown("a host here stands against it", "192.0.2.7 not, host");
	row_told(access_port, "gone");
	check_route_shown("the host is gone", "192.0.2.7 in force");
	session_ends();

	/* a gateway set has the MAC, its entry comes from the services */
	delivery_is(ZSVC_MAC_READY);
	said_with(6200, 0, zero_esi);
	zebra_evpn_mac_add(evpn, &addr);
	check_route_shown("this node's own MAC", "192.0.2.7 not, ownMac");
	zebra_evpn_mac_del(evpn, mac());
	delivery_is(ZSVC_MAC_NOT_DELIVERED);
	check_route_shown("it is no MAC of this node any more", "192.0.2.7 in force");
	session_ends();

	row_told(bond, "learned");
	said_with(6300, ZEBRA_MACIP_TYPE_SYNC_PATH, &own);
	check_route_shown("the segment is not ready", "192.0.2.7 segment not, segmentNotReady");
	SET_FLAG(es->flags, ZEBRA_EVPNES_READY_FOR_BGP);
	said_with(6400, ZEBRA_MACIP_TYPE_SYNC_PATH, &own);
	check_route_shown("a peer of the segment has the host too", "192.0.2.7 segment in force");
	row_told(access_port, "learned");
	check_route_shown("the host is at another port", "192.0.2.7 segment not, host");
	said_with(6500, ZEBRA_MACIP_TYPE_SYNC_PATH | ZEBRA_MACIP_TYPE_STICKY, &own);
	check_route_shown("a peer's static host of the segment",
			  "192.0.2.7 segment not, staticOnSegment");
	session_ends();
	hold_over();
	if (mac())
		zebra_evpn_del_local_mac(evpn, mac(), true);

	/* the route of a bgpd that is gone waits for the next one */
	said_with(6600, 0, zero_esi);
	row_told(access_port, "learned");
	check_route_shown("a host stands against the route of this bgpd", "192.0.2.7 not, host");
	bgpd->number = 7;
	row_told(access_port, "gone");
	all_done();
	zebra_evpn_mac_add(evpn, &addr);
	check_route_shown("bgpd has not said it again", "192.0.2.7 not, waiting");
	zebra_evpn_mac_del(evpn, mac());
	bgpd->number = 6;
	session_ends();
	work();
	holds("nothing is left of the route", !mac());

	/*
	 * A peer that had the host active is believed for a while when its route is
	 * over. A route of another segment that loses in that time is not in force.
	 */
	zebra_evpn_mh_mac_holdtime_update(NULL, 60, false);
	port = dev_new("bond4", ZEBRA_IF_BOND);
	port_in(port);
	zebra_evpn_if_init(port->info);
	zebra_evpn_es_attach(port->info, &third);
	zebra_evpn_vl_mbr_ref(10, port->info);
	SET_FLAG(zebra_evpn_es_find(&third)->flags, ZEBRA_EVPNES_READY_FOR_BGP);
	row_told(bond, "learned");
	said_with(6800, ZEBRA_MACIP_TYPE_SYNC_PATH, &own);
	check_route_shown("a peer has the host active", "192.0.2.7 segment in force");
	zebra_evpn_rem_macip_del(100, &addr, 0, NULL, &from, 6);
	check_route_shown("its route is over, it is believed for a while", "-");
	said_with(6700, ZEBRA_MACIP_TYPE_SYNC_PATH, &third);
	check_route_shown("an older route of another segment comes then",
			  "192.0.2.7 segment not, host");
	said_with(6810, ZEBRA_MACIP_TYPE_SYNC_PATH, &own);
	check_route_shown("the peer has the host again", "192.0.2.7 segment in force");
	said_with(6710, ZEBRA_MACIP_TYPE_SYNC_PATH, &third);
	check_route_shown("the older one comes in its place", "192.0.2.7 segment not, host");
	said_with(6820, ZEBRA_MACIP_TYPE_SYNC_PATH, &own);
	said_with(6820, ZEBRA_MACIP_TYPE_SYNC_PATH | ZEBRA_MACIP_TYPE_PROXY_ADVERT, &own);
	check_route_shown("the peer has it from another node", "192.0.2.7 segment in force");
	session_ends();
	zebra_evpn_del_local_mac(evpn, mac(), true);
	all_done();
	zebra_evpn_vl_mbr_deref(10, port->info);
	zebra_evpn_es_detach(((struct zebra_if *)port->info)->es_info.es);
	zebra_evpn_mh_mac_holdtime_update(NULL, 0, false);
	holds("nothing is left of the two routes", !mac());

	UNSET_FLAG(evpn->flags, ZEVPN_READY_FOR_BGP);
	UNSET_FLAG(es->flags, ZEBRA_EVPNES_READY_FOR_BGP);
	zserv_client_list_del(&zrouter.client_list, bgpd);
	ops[0] = '\0';
	sequence = 7000;
}

static void answer_shown(const char *name, enum zfdb_br_outcome word, int err, const char *want_br)
{
	br_word = word;
	br_refuses = err;
	route(7, 0, zero_esi);
	work();
	answer();
	check_shown(name, "stands", want_br);
	br_word = ZFDB_BR_OUTCOME_NONE;
	br_refuses = 0;
	br_ends();
}

static void br_shown(void)
{
	route(7, 0, zero_esi);
	check_shown("a route before its writes", "waiting unasked", "waiting unasked");
	work();
	check_shown("nothing is answered", "waiting unasked", "waiting unasked");
	answer();
	check_shown("both rows stand", "stands", "stands");
	zfdb_dev_kick(vx, evpn->vni, &addr);
	zfdb_br_kick_mac(evpn->binding, &addr, 0, true);
	check_shown("they are looked at once more", "waiting", "waiting");
	work();
	answer();
	(void)set_asks(ZFDB_GW_EV_ON);
	check_shown("a gateway is about to take the MAC", "stands", "waiting");
	answer();
	check_shown("a gateway has the MAC", "stands", "ownEntry");
	zfdb_gw_pass_ends();
	work();
	answer();
	zfdb_gw_pass_ends();
	br_ends();

	refuses = ENOSPC;
	route(7, 0, zero_esi);
	work();
	answer();
	work();
	answer();
	refuses = 0;
	check_shown("the device takes no row", "refused, again 28", "none unasked");
	br_ends();

	answer_shown("the bridge takes no row", ZFDB_BR_REFUSED, ENOMEM, "refused, again 12");
	answer_shown("a local row stays", ZFDB_BR_REFUSED, 0, "localRow, again");
	answer_shown("no clear answer", ZFDB_BR_NOT_KNOWN, EIO, "notKnown, again 5");
	answer_shown("the port takes no row", ZFDB_BR_NO_PLACE, EPERM, "noSuchPlace 1");
	answer_shown("a row that is not zebra's", ZFDB_BR_LEFT, 0, "left");
	answer_shown("another dataplane", ZFDB_BR_NO_KERNEL, 0, "noKernel");

	row_told(access_port, "learned");
	work();
	check_shown("a host that the bridge has learned", "none unasked", "none unasked");
	br_ends();
	row_told(bond, "learned");
	peer_has_mac(0);
	work();
	answer();
	check_shown("a host that a peer of its segment has too", "none unasked", "stands");
	br_ends();
}

/* The bridge ends: nobody has a row there, and a remote FIB hears of each */
static void br_goes(void)
{
	uint64_t discarded;
	bool forgotten;

	route(7, 0, zero_esi);
	check_br("a MAC before the bridge ends", "dev .7, br net", "remote", "settled");
	says(br, false);
	if (zfdb_br_find(evpn->binding, &addr))
		op("the object is there");
	work();
	discarded = zevpn_req_discarded(last_class);
	answer();
	forgotten = zevpn_req_discarded(last_class) == discarded + 1;
	says(br, true);
	device_moved(vx);
	zfdb_br_kick_mac(evpn->binding, &addr, 0, true);
	check_br("the bridge is there anew", "br release, dev .7, br net", "remote", "settled");
	result("bridge, the last request for a row of it is forgotten", forgotten);
	br_ends();

	route(7, 0, zero_esi);
	work();
	answer();
	ops[0] = '\0';
	zfdb_br_kick_bridge(br);
	says(br3, false);
	result("bridge, the end of another one sends nothing for it", !n_asked);
	says(br3, true);
	check_br("its rows are sent in their turn", "br net", "remote", "settled");
	br_ends();

	words[0] = '\0';
	route(7, 0, zero_esi);
	work();
	says(br, false);
	check_words("the bridge ends while a write is out",
		    "add .7 device bridge VLAN 0, delete .7 device bridge VLAN 0");
	answer();
	says(br, true);
	device_moved(vx);
	br_ends();

	br_refuses = ENOMEM;
	route(7, 0, zero_esi);
	check_br("a row is refused", "dev .7, br net", "remote", "hold");
	words[0] = '\0';
	says(br, false);
	check_words("the bridge ends while a row is on hold", "delete .7 device bridge VLAN 0");
	br_refuses = 0;
	answer();
	says(br, true);
	device_moved(vx);
	br_ends();
	words[0] = '\0';
}

/* ---- rows of a VXLAN device that the kernel tells of ---- */

__typeof__(zebra_evpn_vni_admitted) __wrap_zebra_evpn_vni_admitted;

/* The bridge domain of VNI 502 is configured */
static bool has_502;

/* The VNIs that the model has here, for what is asked about a row of nobody */
bool __wrap_zebra_evpn_vni_admitted(vni_t vni)
{
	return vni == 100 || vni == 500 || vni == 501 || vni == 503 || vni == 504 ||
	       (vni == 502 && has_502);
}

__typeof__(zebra_evpn_on) __real_zebra_evpn_on;
__typeof__(zebra_evpn_on) __wrap_zebra_evpn_on;

/* The domain is configured */
static bool has_domain = true;

bool __wrap_zebra_evpn_on(void)
{
	return has_domain && __real_zebra_evpn_on();
}

/* The device's row to a VTEP, and the bridge's on a port, as zebra writes them */
static struct dplane_fdb_row to_vtep(uint8_t last)
{
	return (struct dplane_fdb_row){
		.of = DPLANE_FDB_ROW_OF_DEVICE,
		.dev = { .extern_learn = true, .to = ZFDB_DEV_TO_ADDRESS, .vtep = vtep(last) },
	};
}

static struct dplane_fdb_row on_port(const struct interface *port)
{
	const struct zebra_if *zif = port->info;

	return (struct dplane_fdb_row){
		.of = DPLANE_FDB_ROW_OF_BRIDGE,
		.bridge = zif->brslave_info.bridge_ifindex,
		.br = { .port = port->ifindex, .extern_learn = true },
	};
}

/* The kernel tells of a row of the MAC, that it is there or that it has gone */
static void told_in(const struct interface *vxlan_if, vni_t vni, vlanid_t vlan,
		    const struct dplane_fdb_row *of, bool there)
{
	bool device = of->of == DPLANE_FDB_ROW_OF_DEVICE;
	bool sticky = device ? of->dev.sticky : of->br.sticky;
	bool learned = device ? of->dev.extern_learn : of->br.extern_learn;
	struct zebra_dplane_ctx *ctx = dplane_ctx_alloc();

	dplane_ctx_set_op(ctx, there ? DPLANE_OP_NEIGH_INSTALL : DPLANE_OP_NEIGH_DELETE);
	dplane_ctx_set_status(ctx, ZEBRA_DPLANE_REQUEST_QUEUED);
	dplane_ctx_set_ifindex(ctx, vxlan_if->ifindex);
	dplane_ctx_mac_set_addr(ctx, &addr);
	dplane_ctx_mac_set_vni(ctx, device ? vni : 0);
	dplane_ctx_mac_set_vid(ctx, device ? 0 : vlan);
	dplane_ctx_mac_set_ndm_state(ctx, sticky ? NUD_NOARP : NUD_REACHABLE);
	dplane_ctx_mac_set_ndm_flags(ctx, (device ? NTF_SELF : 0) |
						  (learned ? NTF_EXT_LEARNED : 0) |
						  (sticky ? NTF_STICKY : 0));
	dplane_ctx_mac_set_is_sticky(ctx, sticky);
	if (device && of->dev.to == ZFDB_DEV_TO_ADDRESS) {
		dplane_ctx_mac_set_dst_present(ctx, true);
		dplane_ctx_mac_set_vtep_ip(ctx, &of->dev.vtep);
	} else if (device)
		dplane_ctx_mac_set_nhg_id(ctx, of->dev.group);
	dplane_ctx_mac_set_row(ctx, of);
	zebra_neigh_dplane_update(ctx);
	dplane_ctx_fini(&ctx);
}

static void told_of(struct dplane_fdb_row of)
{
	told_in(vx, evpn->vni, br_vlan, &of, true);
}

static void told_gone(struct dplane_fdb_row of)
{
	told_in(vx, evpn->vni, br_vlan, &of, false);
}

/* Whoever wrote it: no MAC comes, moves or goes by it, and zebra's row is put back */
static void br_net_told(void)
{
	bool was = zrouter.graceful_restart;
	struct dplane_fdb_row of;

	zrouter.graceful_restart = true;
	route(7, 0, zero_esi);
	check_br("a peer's MAC, its rows are told", "dev .7, br net", "remote", "settled");
	told_of(to_vtep(7));
	told_of(on_port(vx));
	check_br("both as zebra wrote them", "", "remote", "settled");
	told_of(to_vtep(8));
	check_br("the device's leads to another VTEP", "dev .7", "remote", "settled");
	of = to_vtep(7);
	of.dev.own_path = true;
	told_of(of);
	check_br("the device's has a path of its own", "dev .7", "remote", "settled");
	of = to_vtep(7);
	of.dev.extern_learn = false;
	told_of(of);
	check_br("the device's has no mark", "dev .7", "remote", "settled");
	told_gone(to_vtep(7));
	check_br("the device's is deleted", "dev .7", "remote", "settled");
	told_gone(to_vtep(7));
	told_of(to_vtep(8));
	check_br("the device's goes and another one comes", "dev .7", "remote", "settled");
	told_of(on_port(vx2));
	check_br("the bridge's is on another VXLAN port", "br net", "remote", "settled");
	of = on_port(vx);
	of.br.sticky = true;
	of.br.state = ZFDB_BR_ROW_STATIC;
	told_of(of);
	check_br("the bridge's is static", "br net", "remote", "settled");
	told_gone(on_port(vx));
	check_br("the bridge's is deleted", "br net", "remote", "settled");
	br_ends();

	row_told(access_port, "learned");
	of = to_vtep(7);
	of.dev.extern_learn = false;
	told_of(of);
	of = on_port(vx);
	of.br.extern_learn = false;
	told_of(of);
	check_br("a host is here, rows without a mark are told", "", "p1", "none");
	told_gone(on_port(vx));
	check_br("a host is here, such a row goes", "", "p1", "none");
	told_of(to_vtep(7));
	check_br("a host is here, the device has a leftover", "br host p1, dev none", "p1", "none");
	br_ends();

	route(7, 0, zero_esi);
	work();
	answer();
	route_goes();
	told_of(to_vtep(7));
	told_of(on_port(vx));
	check_br("zebra's own write is told late", "dev .7, br net, br none, dev none", "none",
		 "none");

	told_of(to_vtep(7));
	check_br("nobody has the MAC of a device's row", "", "none", "none");
	told_of(on_port(vx));
	check_br("nobody has the MAC of a bridge's row", "", "none", "none");
	zrouter.graceful_restart = was;
}

/* ---- the look for rows of nobody ---- */

/* the timer of the look, once there is one */
static struct event **look_timer;
/* the next read cannot be queued */
static bool no_read;

__typeof__(dplane_fdb_read) __wrap_dplane_fdb_read;
__typeof__(_event_add_timer) __real__event_add_timer;
__typeof__(_event_add_timer) __wrap__event_add_timer;

enum zebra_dplane_result __wrap_dplane_fdb_read(struct zebra_ns *zns, uint32_t read)
{
	bool refused = no_read;

	no_read = false;
	op("read all%s", read ? " with a number" : "");
	return refused ? ZEBRA_DPLANE_REQUEST_FAILURE : ZEBRA_DPLANE_REQUEST_QUEUED;
}

/* A time of the look is written down, and over at once or not at all */
static bool time_stands;

void __wrap__event_add_timer(const struct xref_eventsched *xref, struct event_loop *master,
			     void (*fn)(struct event *), void *arg, long t, struct event **tref)
{
	bool start = strmatch(xref->funcname, "look_start_ends");

	if (start || strmatch(xref->funcname, "look_pause_ends")) {
		op("%s %ld", start ? "start" : "pause", t);
		look_timer = tref;
		if (!time_stands)
			t = 0;
	}
	__real__event_add_timer(xref, master, fn, arg, t, tref);
}

static void time_is_over(void)
{
	while (event_is_scheduled(*look_timer))
		work();
}

static uint32_t read_number;

__typeof__(dplane_ctx_get_evpn_replay_read) __wrap_dplane_ctx_get_evpn_replay_read;

uint32_t __wrap_dplane_ctx_get_evpn_replay_read(const struct zebra_dplane_ctx *ctx)
{
	return read_number;
}

/* The end of a read of all rows */
static void read_ends(uint32_t number, bool whole)
{
	struct zebra_dplane_ctx *ctx = dplane_ctx_alloc();

	dplane_ctx_set_op(ctx, DPLANE_OP_FDB_READ);
	dplane_ctx_set_status(ctx,
			      whole ? ZEBRA_DPLANE_REQUEST_SUCCESS : ZEBRA_DPLANE_REQUEST_FAILURE);
	read_number = number;
	zebra_vxlan_evpn_replay_read_done(ctx);
	read_number = 0;
	dplane_ctx_fini(&ctx);
}

/* Somebody has asked, and nothing is found */
static void look_ends(void)
{
	time_is_over();
	read_ends(0, true);
	time_is_over();
	read_ends(0, true);
	ops[0] = '\0';
}

/* What the operator sees of it */
#define UNKNOWN_NONE "\"floodUnknown\":{\"count\":0,\"rows\":[]}"

static void look_shown(const char *name, const char *want)
{
	struct json_object *json = json_object_new_object(), *look = NULL;
	const char *got;

	zfdb_look_show(NULL, json);
	json_object_object_get_ex(json, "leftoverRows", &look);
	got = json_object_to_json_string_ext(look, JSON_C_TO_STRING_PLAIN);
	if (!strmatch(got, want))
		printf("%s: got %s\n", name, got);
	result(name, strmatch(got, want));
	json_object_free(json);
}

static void look_runs(const char *who)
{
	char name[128];

	time_is_over();
	read_ends(0, true);
	time_is_over();
	read_ends(0, true);
	snprintfrr(name, sizeof(name), "the look: %s", who);
	check_br(name, "pause 1, read all, pause 2, read all", "none", "none");
}

/* One device with two VNIs */
static struct interface *single_new(const char *name, struct zebra_vxlan_vni a,
				    struct zebra_vxlan_vni b)
{
	struct zebra_vxlan_vni vnis[] = { a, b };
	struct interface *ifp = dev_new(name, ZEBRA_IF_VXLAN);
	struct zebra_if *zif = ifp->info;
	struct hash *table = zebra_vxlan_vni_table_create();

	for (unsigned int i = 0; i < array_size(vnis); i++) {
		(void)hash_get(table, &vnis[i], zebra_vxlan_vni_alloc);
		zebra_vxlan_if_vni_written(zif, &vnis[i]);
	}
	zif->l2info.vxl.vni_info.iftype = ZEBRA_VXLAN_IF_SVD;
	zif->l2info.vxl.vni_info.vni_table = table;
	zif->zif_slave_type = ZEBRA_IF_SLAVE_BRIDGE;
	zif->brslave_info.bridge_ifindex = br->ifindex;
	zebra_l2_port_bridge_set(zif, br);
	says(ifp, true);
	return ifp;
}

/* Which rows of nobody are zebra's to take away, once the start is over */
static void leftovers(void)
{
	struct interface *single =
		single_new("vxs", (struct zebra_vxlan_vni){ .vni = 500, .access_vlan = 50 },
			   (struct zebra_vxlan_vni){ .vni = 666, .access_vlan = 66 });
	struct interface *alone = vxlan_new("vxa", 501);
	const struct dplane_fdb_row dev = to_vtep(7), bridge = on_port(single);
	const struct dplane_fdb_row unfiltered = on_port(vx);
	struct dplane_fdb_row of;

	told_in(single, 500, 0, &dev, true);
	check_br("the look: a device's row of nobody", "br release, dev none", "none", "none");
	told_in(single, 0, 50, &bridge, true);
	check_br("the look: a bridge's row of nobody", "br release, dev none", "none", "none");
	told_in(single, 666, 0, &dev, true);
	told_in(single, 0, 66, &bridge, true);
	told_in(single, 0, 77, &bridge, true);
	check_br("the look: rows of a VNI that is not EVPN's", "", "none", "none");
	told_in(single, 500, 0, &dev, false);
	told_in(single, 0, 50, &bridge, false);
	check_br("the look: nobody's rows go by themselves", "", "none", "none");
	of = dev;
	of.dev.extern_learn = false;
	told_in(single, 500, 0, &of, true);
	of = bridge;
	of.br.extern_learn = false;
	told_in(single, 0, 50, &of, true);
	check_br("the look: nobody's rows without a mark", "", "none", "none");
	of.br.sticky = true;
	told_in(single, 0, 50, &of, true);
	check_br("the look: a static row without the other mark", "br release, dev none", "none",
		 "none");
	zebra_l2_port_bridge_set(alone->info, NULL);
	told_in(alone, 0, 0, &dev, true);
	check_br("the look: a device without a bridge has one row", "dev none", "none", "none");

	br_filters(false);
	look_ends();
	told_in(vx, 0, 10, &unfiltered, true);
	check_br("the look: without filtering a row with a VLAN is a copy", "", "none", "none");
	told_in(vx, 0, 0, &unfiltered, true);
	check_br("the look: and the one without is the key's", "br none, dev none", "none", "none");
	br_filters(true);
	look_ends();
	zebra_l2_port_bridge_set(single->info, NULL);
}

/*
 * An earlier zebra has left rows for two bridge domains. While this one starts, and
 * before a route names a MAC, that of VNI 502 leaves the configuration, and that of
 * VNI 503 goes from VLAN 53 to 63. Nobody else knows of the rows then.
 */
static struct interface *left_on;

static void left_for_vlan(vlanid_t vlan)
{
	struct zebra_vxlan_vni *vni = zebra_vxlan_if_vni_find(left_on->info, 503);

	vni->access_vlan = vlan;
	zebra_vxlan_if_vni_written(left_on->info, vni);
	device_moved(left_on);
}

static void left_in_the_start(void)
{
	struct zebra_evpn *ends, *moves;

	left_on = single_new("vxe", (struct zebra_vxlan_vni){ .vni = 502, .access_vlan = 52 },
			     (struct zebra_vxlan_vni){ .vni = 503, .access_vlan = 53 });
	has_502 = true;
	ends = zebra_evpn_add(502);
	ends->key = (struct zevpn_inst_key){ ZEVPN_INST_L2, "dc", "bd502" };
	l2_on_vxlan(ends, left_on);
	moves = zebra_evpn_add(503);
	moves->key = (struct zevpn_inst_key){ ZEVPN_INST_L2, "dc", "bd503" };
	l2_on_vxlan(moves, left_on);
	left_for_vlan(63);
	l2_freed(ends);
	has_502 = false;
}

static void left_is_found(void)
{
	const struct dplane_fdb_row dev = to_vtep(7), bridge = on_port(left_on);

	told_in(left_on, 502, 0, &dev, true);
	check_br("the look: a device's row of the one that ended", "br release, dev none", "none",
		 "none");
	told_in(left_on, 0, 52, &bridge, true);
	check_br("the look: a bridge's row of the one that ended", "br release, dev none", "none",
		 "none");
	told_in(left_on, 0, 53, &bridge, true);
	check_br("the look: a bridge's row where the other one was", "br release", "none", "none");
	/* the rows of a read come behind its request */
	left_for_vlan(73);
	told_in(left_on, 0, 63, &bridge, true);
	check_br("the look: a bridge's row where it was until the read", "br release", "none",
		 "none");
}

/* Behind the look the place is anybody's */
static void left_is_over(void)
{
	const struct dplane_fdb_row dev = to_vtep(7), bridge = on_port(left_on);

	told_in(left_on, 502, 0, &dev, true);
	told_in(left_on, 0, 52, &bridge, true);
	told_in(left_on, 0, 53, &bridge, true);
	told_in(left_on, 0, 63, &bridge, true);
	check_br("the look: rows at such a place behind it", "", "none", "none");
	l2_freed(zebra_evpn_lookup(503));
	zebra_l2_port_bridge_set(left_on->info, NULL);
}

/*
 * An earlier zebra has left rows for a VNI that nobody serves for now: it is on
 * two devices, or another one has its VLAN too. bgpd names the MAC, but that says
 * nothing of the row: it waits for the end of the start like one of nobody.
 */
static struct interface *undecided_on;
static struct zebra_l3vni *undecided;

static void undecided_told(void)
{
	const struct dplane_fdb_row dev = to_vtep(7), bridge = on_port(undecided_on);

	told_in(undecided_on, 504, 0, &dev, true);
	told_in(undecided_on, 0, br_vlan, &bridge, true);
}

static void source_is(struct zebra_l3vni *zl3vni, const struct ipaddr *source)
{
	const struct ipaddr before = zl3vni->pair.source;

	zl3vni->pair.source = *source;
	zl3vni_rmacs_source_changed(zl3vni, &before);
}

/*
 * The source of the endpoint decides how the kernel is told of a next hop that is
 * an IPv4 address in an IPv6 one: a change writes the rows of its router MACs.
 */
static void undecided_source_changes(void)
{
	const struct ipaddr none = undecided->pair.source;
	const struct in_addr there = vtep(7).ipaddr_v4;
	struct ipaddr mapped = { .ipa_type = IPADDR_V6 }, source;

	ipv4_to_ipv4_mapped_ipv6(&mapped.ipaddr_v6, there);
	str2ipaddr("2001:db8::1", &source);
	vlan_shared(undecided->binding, true);
	router_mac_at(undecided, &addr, &mapped, true);
	undecided_told();
	source_is(undecided, &source);
	check_br("the look: another source, and the instance has no place", "", "none", "none");
	vlan_shared(undecided->binding, false);
	check_br("the look: it has the place", "dev mapped .7, br net", "none", "settled");
	source_is(undecided, &none);
	check_br("the look: another source, and it has the place", "dev .7, br net", "none",
		 "settled");
	place_is(undecided->binding, false);
	source_is(undecided, &source);
	check_br("the look: another source, and rows of this zebra without a place",
		 "br none, dev none, br none", "none", "none");
	router_mac_at(undecided, &addr, &mapped, false);
	source_is(undecided, &none);
	vlan_shared(undecided->binding, false);
	check_br("the look: nothing is left of the sources", "", "none", "none");
}

/* The next hop that a router MAC's row is for goes, another one has the router MAC too */
static void undecided_next_hop_leaves(void)
{
	vlan_shared(undecided->binding, true);
	router_mac_told(undecided, &addr, 7, true);
	router_mac_told(undecided, &addr, 8, true);
	undecided_told();
	router_mac_told(undecided, &addr, 8, false);
	check_br("the look: a next hop leaves, and the instance has no place", "", "none", "none");
	vlan_shared(undecided->binding, false);
	check_br("the look: the next hop that is left has the place", "dev .7, br net", "none",
		 "settled");
	router_mac_told(undecided, &addr, 7, false);
	check_br("the look: the last next hop leaves", "br none, dev none", "none", "none");
}

static void undecided_in_the_start(void)
{
	undecided_on = vxlan_new("vxu", 504);
	undecided = l3_new(504, NULL);
	router_mac_told(undecided, &addr, 7, true);
	undecided_told();
	check_br("the look: rows of a router MAC whose VNI has two devices", "", "none", "none");
	l3_on_vxlan(undecided, undecided_on);
	check_br("the look: one device is left", "dev .7, br net", "none", "settled");
	router_mac_told(undecided, &addr, 7, false);
	check_br("the look: bgpd takes the router MAC back", "br none, dev none", "none", "none");

	vlan_shared(undecided->binding, true);
	router_mac_told(undecided, &addr, 7, true);
	undecided_told();
	check_br("the look: rows of a router MAC whose VLAN two instances have", "", "none",
		 "none");
	vlan_shared(undecided->binding, false);
	check_br("the look: one instance is left", "dev .7, br net", "none", "settled");
	router_mac_told(undecided, &addr, 7, false);
	check_br("the look: bgpd takes it back again", "br none, dev none", "none", "none");
	undecided_source_changes();
	undecided_next_hop_leaves();
	l3_on_vxlan(undecided, NULL);

	l2_on_vxlan(evpn, NULL);
	route(7, 0, zero_esi);
	told_of(to_vtep(7));
	told_of(on_port(vx));
	check_br("the look: rows of a peer's host whose VNI has two devices", "", "remote", "none");
	route_goes();
	l2_on_vxlan(evpn, vx);
	check_br("the look: bgpd takes the host back", "", "none", "none");

	vlan_shared(evpn->binding, true);
	route(7, 0, zero_esi);
	told_of(to_vtep(7));
	told_of(on_port(vx));
	check_br("the look: rows of a peer's host whose VLAN two instances have", "", "remote",
		 "none");
	vlan_shared(evpn->binding, false);
	check_br("the look: the host's instance is left", "dev .7, br net", "remote", "settled");
	route_goes();
	check_br("the look: the peer's host goes", "br none, dev none", "none", "none");

	row_told(access_port, "learned");
	told_of(to_vtep(7));
	check_br("the look: a device's row of a host here", "br host p1, dev none", "p1", "none");
	row_told(access_port, "gone");
	check_br("the look: the host here goes", "", "none", "none");
	router_mac_told(undecided, &addr, 7, true);
}

static void undecided_is_found(void)
{
	undecided_told();
	check_br("the look: rows of a router MAC on two devices, behind the start",
		 "br none, dev none", "none", "none");
	zl3vni_remote_flush(undecided);
	undecided->vrf_id = VRF_UNKNOWN;
	zl3vni_del(undecided);
	zebra_l2_port_bridge_set(undecided_on->info, NULL);
	ops[0] = '\0';
}

static void looks(void)
{
	struct zebra_l3vni *zl3vni;
	struct interface *vxl3;

	br_filters(true);
	told_of(to_vtep(7));
	told_of(on_port(vx));
	l2_on_vxlan(evpn, NULL);
	l2_on_vxlan(evpn, vx);
	read_ends(0, true);
	check_br("the look: nothing within the start", "", "none", "none");
	undecided_in_the_start();
	zfdb_look_start(ZFDB_START_SEC);
	check_br("the look: the start has its time", "start 120", "none", "none");
	look_shown("the look: shown in the start",
		   "{\"startOver\":false,\"startEndsInSeconds\":0,\"look\":\"waits\","
		   "\"wholeReads\":0,\"found\":2," UNKNOWN_NONE "}");
	/* the start's time runs out with the next work, all of this is before it */
	left_in_the_start();
	has_domain = false;
	time_is_over();
	check_br("the look: the start is over", "read all", "none", "none");
	left_is_found();
	has_domain = true;
	undecided_is_found();
	told_of(to_vtep(7));
	told_of(to_vtep(7));
	check_br("the look: a row that it finds", "br none, dev none", "none", "none");
	read_ends(77, true);
	check_br("the look: another read ends", "", "none", "none");
	look_shown("the look: shown while it reads",
		   "{\"startOver\":true,\"look\":\"reads\",\"wholeReads\":0,\"found\":8," UNKNOWN_NONE
		   "}");
	read_ends(0, false);
	check_br("the look: the read fails", "pause 1", "none", "none");
	look_shown("the look: shown in a pause",
		   "{\"startOver\":true,\"look\":\"pauses\",\"wholeReads\":0,\"found\":8," UNKNOWN_NONE
		   "}");
	time_is_over();
	told_of(on_port(vx));
	read_ends(0, true);
	check_br("the look: the other half is found by the next one",
		 "read all, pause 2, br none, dev none, read all", "none", "none");
	time_is_over();
	told_of(on_port(vx));
	read_ends(0, true);
	time_is_over();
	/* the read may have told of the rows at the old place before the instance left it */
	zebra_l2_port_bridge_set(left_on->info, br3);
	device_moved(left_on);
	read_ends(0, true);
	check_br("the look: a port moves to another bridge in the last read",
		 "pause 4, br none, dev none, read all, pause 8, read all, br none", "none",
		 "none");
	time_is_over();
	read_ends(0, true);
	time_is_over();
	read_ends(0, true);
	check_br("the look: it reads until nothing is found", "pause 10, read all", "none", "none");
	read_ends(0, true);
	check_br("the look: it is over", "", "none", "none");
	look_shown("the look: shown when it is over",
		   "{\"startOver\":true,\"look\":\"over\",\"wholeReads\":2,\"found\":10," UNKNOWN_NONE
		   "}");
	left_is_over();
	look_ends();

	no_read = true;
	l2_on_vxlan(evpn, NULL);
	check_br("the look: an instance loses its device", "", "none", "none");
	l2_on_vxlan(evpn, vx);
	time_is_over();
	check_br("the look: a read cannot be queued", "pause 1, read all, pause 2, read all",
		 "none", "none");
	read_ends(0, true);
	time_is_over();
	read_ends(0, true);
	check_br("the look: two others are whole", "pause 4, read all", "none", "none");
	l2_on_vxlan(evpn, vx);
	check_br("the look: the device it has", "", "none", "none");
	l2_on_vlan(evpn, 20);
	time_is_over();
	read_ends(0, false);
	time_is_over();
	read_ends(0, true);
	time_is_over();
	check_br("the look: a read that failed is none of the two",
		 "pause 1, read all, pause 2, read all, pause 4, read all", "none", "none");
	read_ends(0, true);
	l2_on_vlan(evpn, 10);
	look_ends();
	l2_on_vlan(evpn, 20);
	look_runs("an instance has another VLAN");
	l2_on_vlan(evpn, 10);
	look_runs("and its own again");
	vxl3 = vxlan_new("vxl3", 302);
	zl3vni = l3_new(302, vxl3);
	look_runs("an L3 instance has a device");
	l3_on_vxlan(zl3vni, NULL);
	zebra_l2_port_bridge_set(vxl3->info, NULL);
	br_filters(false);
	look_runs("the bridge filters no more");
	br_filters(true);
	look_runs("the bridge filters");
	leftovers();

	time_stands = true;
	l2_on_vxlan(evpn, NULL);
	l2_on_vxlan(evpn, vx);
	check_br("the look: zebra stops in a pause", "pause 1", "none", "none");
}

/* Behind the stop: neither the pause nor who asks leads to a read */
static void looks_no_more(void)
{
	result("the look: no pause is left", !event_is_scheduled(*look_timer));
	atomic_store_explicit(&zrouter.in_shutdown, true, memory_order_relaxed);
	l2_on_vxlan(evpn, NULL);
	l2_on_vxlan(evpn, vx);
	result("the look: nobody is heard any more", !event_is_scheduled(*look_timer));
	atomic_store_explicit(&zrouter.in_shutdown, false, memory_order_relaxed);
}

static void bridge_rows(void)
{
	struct zebra_if *zif = bond->info;

	p2 = dev_new("p2", ZEBRA_IF_OTHER);
	port_in(p2);
	port_in(bond);
	br_filters(true);
	device_moved(vx);
	zebra_evpn_vl_mbr_ref(10, zif);
	br_hosts();
	br_places();
	br_passed();
	br_out();
	br_segment_out();
	br_segment();
	no_port_no_activity();
	order_of_rows();
	br_words();
	br_told_end();
	own_and_peers();
	each_takes_its_own();
	br_says();
	br_net_told();
	br_gateway();
	br_stopping();
	br_shown();
	gateway_shown();
	route_shown();
	br_router_mac();
	br_named_by_l3();
	br_second_vni();
	br_listener();
	br_filters(false);
	br_filtering(true);
	br_filtering(false);
	br_filters(false);
	br_hosts();
	br_goes();
	zebra_evpn_vl_mbr_deref(10, zif);
}

static void tables(void)
{
	places();
	frozen();
	own_segment();
	static_by_a_peer();
	form_of_the_port();
	kept_by_a_neighbor();
	one_change();
	default_gateway();
}

static const struct frr_yang_module_info *const modules[] = { ZEBRA_YANG_MODULES };

int main(int argc, char **argv)
{
	struct zebra_vrf *zvrf;
	struct vrf *vrf;

	setvbuf(stdout, NULL, _IOLBF, 0);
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
	dplane_ctx_q_init(&neighbors_asked);
	dplane_ctx_q_init(&things_asked);
	zebra_dplane_init(no_results);
	zebra_rib_init();
	dplane_set_in_queue_limit(UINT32_MAX, true);
	zebra_evpn_init();
	zebra_vxlan_init();
	zebra_neigh_init();
	vrf = vrf_get(VRF_DEFAULT, VRF_DEFAULT_NAME);
	zvrf = zebra_vrf_alloc(vrf);
	table_manager_enable(zvrf);
	vrf_enable(vrf);

	zebra_vxlan_evpn_declared_set(true, VRF_DEFAULT_NAME);
	zevpn_domain_select(zvrf);
	br = dev_new("br", ZEBRA_IF_BRIDGE);
	zebra_l2_bridge_if_add(br);
	access_port = dev_new("p1", ZEBRA_IF_OTHER);
	bond = dev_new("bond1", ZEBRA_IF_BOND);
	says(br, true);
	port_in(access_port);
	vx = vxlan_new("vx", 100);
	vx2 = vxlan_new("vx2", 100);
	evpn = zebra_evpn_add(100);
	evpn->key = (struct zevpn_inst_key){ ZEVPN_INST_L2, "dc", "bd100" };
	l2_on_vxlan(evpn, vx);

	zfdb_rows_take();
	result("nothing is sent before there is a row", !open_asked());

	one_node_forwards();
	every_order("every order of four events", 4, EACH_ALONE);
	every_order("every order of four events at once", 4, ALL_AT_ONCE);
	every_order("every order of four events, none answered before the last", 4, NONE_ANSWERED);

	tables();
	bridge_filters(true);
	tables();
	bridge_filters(false);
	device_changes();
	router_mac();
	turns();
	own_segment_all_active();
	bridge_rows();
	both_in_turns();
	looks();
	zebra_stops();
	looks_no_more();

	/* the dataplane's provider and the requests it queued stay: no thread runs it */
	_exit(failed);
}
