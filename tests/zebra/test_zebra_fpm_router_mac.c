// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What an FPM listener is told of a router MAC: when zebra writes it, and
 * when the listener connects later. All of zebra but its main(), with the
 * module in the program's own file and nobody at the other end.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <linux/if.h>
#include <linux/neighbour.h>
#include <linux/rtnetlink.h>

#include "lib/command.h"
#include "lib/debug.h"
#include "lib/frrevent.h"
#include "lib/if.h"
#include "lib/lib_vty.h"
#include "lib/memory.h"
#include "lib/northbound.h"
#include "lib/privs.h"
#include "lib/vrf.h"
#include "lib/vty.h"
#include "lib/yang.h"

/* its functions are static */
#include "zebra/dplane_fpm_nl.c"

#include "zebra/rib.h"
#include "zebra/table_manager.h"
#include "zebra/zebra_backend.h"
#include "zebra/zebra_evpn_adapter.h"
#include "zebra/zebra_evpn_domain.h"
#include "zebra/zebra_evpn_fdb_wire.h"
#include "zebra/zebra_evpn_mh.h"
#include "zebra/zebra_evpn_vxlan.h"
#include "zebra/zebra_l2.h"
#include "zebra/zebra_l2_bridge_if.h"
#include "zebra/zebra_neigh.h"
#include "zebra/zebra_ns.h"
#include "zebra/zebra_vrf.h"
#include "zebra/zebra_vxlan.h"
#include "zebra/zebra_vxlan_if.h"
#include "zebra/zserv.h"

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

/* The listener that is there from the start, and one that connects later */
static struct fpm_nl_ctx live, late;
static struct zebra_dplane_ctx *asked[16];
static unsigned int n_asked;

__typeof__(dplane_tagged_enqueue) __wrap_dplane_tagged_enqueue;

void __wrap_dplane_tagged_enqueue(struct zebra_dplane_ctx **ctx)
{
	assert(n_asked < array_size(asked));
	assert(fpm_nl_enqueue(&live, *ctx) == 0);
	asked[n_asked++] = *ctx;
	*ctx = NULL;
}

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

/* The kernel takes everything */
static void answer(void)
{
	unsigned int n = n_asked;

	n_asked = 0;
	for (unsigned int i = 0; i < n; i++) {
		if (dplane_ctx_get_op(asked[i]) == DPLANE_OP_FDB_BR_SET) {
			struct zfdb_br_operation *br = &dplane_ctx_get_fdb_br(asked[i])->op;

			br->result = (struct zfdb_br_result){
				.outcome = br->wish.want == ZFDB_BR_NET ? ZFDB_BR_STANDS
									: ZFDB_BR_NO_ROW,
			};
		} else {
			struct dplane_fdb_dev *dev = dplane_ctx_get_fdb_dev(asked[i]);

			dev->result.outcome = dev->wish.to == ZFDB_DEV_TO_NONE ? ZFDB_DEV_NO_ROW
									       : ZFDB_DEV_STANDS;
		}
		assert(zevpn_req_route(asked[i]));
		dplane_ctx_fini(&asked[i]);
	}
}

static void settle(void)
{
	work();
	for (unsigned int i = 0; i < 3 && n_asked; i++) {
		answer();
		work();
	}
	assert(!n_asked);
}

static void listener_init(struct fpm_nl_ctx *fnc)
{
	int pair[2];

	assert(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
	fnc->socket = pair[0];
	fnc->obuf = stream_new(DPLANE_FPM_NL_BUF_SIZE);
	pthread_mutex_init(&fnc->obuf_mutex, NULL);
	fnc->fthread = XCALLOC(MTYPE_TMP, sizeof(*fnc->fthread));
	fnc->fthread->master = event_master_create("listener");
}

/* The listener connects: the walks of zebra's tables, from the one of the router MACs on */
static void connects(struct fpm_nl_ctx *fnc)
{
	stream_reset(fnc->obuf);
	event_add_event(zrouter.master, fpm_rmac_reset, fnc, 0, &fnc->t_rmacreset);
	work();
	work();
	assert(!fnc->t_rmacreset && !fnc->t_rmacwalk);
}

/* One message in words, as a listener reads it */
static void in_words(const struct nlmsghdr *h, char *buf, size_t size)
{
	const struct ndmsg *ndm = NLMSG_DATA(h);
	struct rtattr *tb[NDA_MAX + 1] = {};
	struct ipaddr dst = {};

	assert(ndm->ndm_family == AF_BRIDGE);
	netlink_parse_rtattr_flags(tb, NDA_MAX,
				   (struct rtattr *)((char *)ndm + NLMSG_ALIGN(sizeof(*ndm))),
				   h->nlmsg_len - NLMSG_LENGTH(sizeof(*ndm)), NLA_F_NESTED);
	assert(tb[NDA_DST] && tb[NDA_LLADDR] && tb[NDA_SRC_VNI]);
	dst.ipa_type = RTA_PAYLOAD(tb[NDA_DST]) == IPV4_MAX_BYTELEN ? IPADDR_V4 : IPADDR_V6;
	memcpy(&dst.ip.addr, RTA_DATA(tb[NDA_DST]), RTA_PAYLOAD(tb[NDA_DST]));
	snprintfrr(buf, size, "%s %pEA %s %pIA%s%s%s state %#x VLAN %u VNI %u",
		   h->nlmsg_type == RTM_NEWNEIGH ? "add" : "delete",
		   (struct ethaddr *)RTA_DATA(tb[NDA_LLADDR]),
		   ifindex2ifname(ndm->ndm_ifindex, VRF_DEFAULT), &dst,
		   ndm->ndm_flags & NTF_MASTER ? " bridge" : "",
		   ndm->ndm_flags & NTF_SELF ? " device" : "",
		   ndm->ndm_flags & NTF_EXT_LEARNED ? " external" : "", ndm->ndm_state,
		   tb[NDA_VLAN] ? *(uint16_t *)RTA_DATA(tb[NDA_VLAN]) : 0,
		   *(uint32_t *)RTA_DATA(tb[NDA_SRC_VNI]));
}

/* The message as it is, but for the bytes behind an attribute, which nobody sets */
static void copy_message(uint8_t to[256], const struct nlmsghdr *h)
{
	const uint8_t *data = (const uint8_t *)h;
	const struct rtattr *rta;

	memset(to, 0, 256);
	assert(h->nlmsg_len <= 256);
	memcpy(to, h, NLMSG_LENGTH(sizeof(struct ndmsg)));
	for (size_t at = NLMSG_SPACE(sizeof(struct ndmsg)); at < h->nlmsg_len;
	     at += RTA_ALIGN(rta->rta_len)) {
		rta = (const struct rtattr *)&data[at];
		assert(rta->rta_len >= sizeof(*rta) && at + rta->rta_len <= h->nlmsg_len);
		memcpy(&to[at], rta, rta->rta_len);
	}
}

/* All that is in the listener's buffer, last: its last message */
static void heard(const struct fpm_nl_ctx *fnc, char *buf, size_t size, uint8_t last[256])
{
	const uint8_t *data = STREAM_DATA(fnc->obuf);
	size_t end = stream_get_endp(fnc->obuf);

	buf[0] = '\0';
	memset(last, 0, 256);
	for (size_t at = 0; at < end;) {
		size_t frame = (data[at + 2] << 8) | data[at + 3];
		const struct nlmsghdr *h;
		char text[256];

		assert(frame > FPM_HEADER_SIZE);
		for (size_t in = FPM_HEADER_SIZE; in < frame; in += NLMSG_ALIGN(h->nlmsg_len)) {
			h = (const struct nlmsghdr *)&data[at + in];
			copy_message(last, h);
			in_words(h, text, sizeof(text));
			if (buf[0])
				strlcat(buf, ", ", size);
			strlcat(buf, text, size);
		}
		at += frame;
	}
}

/*
 * Zebra has done what the change asks for: the listener that was there heard
 * want, and one that connects now hears want_late, the same message.
 */
static void check(const char *name, const char *want, const char *want_late)
{
	uint8_t last[256], last_late[256];
	char got[1024], got_late[1024];
	bool ok;

	settle();
	heard(&live, got, sizeof(got), last);
	stream_reset(live.obuf);
	connects(&late);
	heard(&late, got_late, sizeof(got_late), last_late);
	ok = strmatch(got, want) && strmatch(got_late, want_late) &&
	     (!want[0] || !want_late[0] || memcmp(last, last_late, sizeof(last)) == 0);
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (ok)
		return;
	fprintf(stderr, "  got:  %s | %s\n  want: %s | %s\n", got, got_late, want, want_late);
	failed = 1;
}

static struct interface *br, *vx;
static struct zebra_l3vni *zl3vni;
static const struct ethaddr rmac = { { 0x00, 0x00, 0x5e, 0x00, 0x53, 0x01 } };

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

/* The kernel says that the device is there: only its record hears it */
static void lives(struct interface *ifp)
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

/* The VXLAN device is a port of the bridge, or of none */
static void in_bridge(bool in)
{
	struct zebra_if *zif = vx->info;

	zif->zif_slave_type = in ? ZEBRA_IF_SLAVE_BRIDGE : ZEBRA_IF_SLAVE_NONE;
	zif->brslave_info.bridge_ifindex = in ? br->ifindex : IFINDEX_INTERNAL;
	zebra_l2_port_bridge_set(zif, in ? br : NULL);
	device_moved(vx);
}

static void has_vlan(bool has)
{
	struct zebra_if *zif = br->info;

	zif->l2info.br.bridge.vlan_aware = has;
	zif = vx->info;
	zif->l2info.vxl.vni_info.vni.access_vlan = has ? 10 : 0;
	zebra_vxlan_if_vni_written(zif, &zif->l2info.vxl.vni_info.vni);
	device_moved(vx);
}

/* The routes of a peer give its router MAC, behind the VTEP */
static void routes(const char *vtep)
{
	struct zebra_vrf *zvrf = zebra_vrf_lookup_by_id(VRF_DEFAULT);
	struct evpn_nh_holder holder = { .vrf_id = VRF_DEFAULT };
	struct ipaddr ip;

	assert(str2ipaddr(vtep, &ip) == 0);
	str2prefix("10.9.0.0/24", &holder.p);
	zvrf->l3vni = zl3vni->vni;
	zebra_vxlan_evpn_vrf_route_add(VRF_DEFAULT, &rmac, &ip, &holder, 1);
	zvrf->l3vni = 0;
}

#define ROW(vtep, vlan)                                                                           \
	"00:00:5e:00:53:01 vx " vtep " bridge device external state 0x2 VLAN " vlan " VNI 300"
#define GONE(vtep, vlan)                                                                          \
	"delete 00:00:5e:00:53:01 vx " vtep " bridge device external state 0x2 VLAN " vlan        \
	" VNI 300"

static void router_mac(void)
{
	check("an L3 VNI without a router MAC", "", "");
	routes("192.0.2.9");
	check("a route gives a router MAC", "add " ROW("192.0.2.9", "10"),
	      "add " ROW("192.0.2.9", "10"));
	check("nothing happens", "", "add " ROW("192.0.2.9", "10"));
	routes("192.0.2.8");
	check("it is behind another VTEP", "add " ROW("192.0.2.8", "10"),
	      "add " ROW("192.0.2.8", "10"));
	routes("2001:db8::9");
	check("behind an IPv6 VTEP", "add " ROW("2001:db8::9", "10"),
	      "add " ROW("2001:db8::9", "10"));

	/* the router MAC stays in zebra's table each time */
	l3_on_vxlan(zl3vni, NULL);
	check("the L3 VNI has no device", GONE("2001:db8::9", "10"), "");
	l3_on_vxlan(zl3vni, vx);
	check("it has one again", "add " ROW("2001:db8::9", "10"), "add " ROW("2001:db8::9", "10"));
	in_bridge(false);
	settle();
	stream_reset(live.obuf);
	check("the device is in no bridge", "", "");
	in_bridge(true);
	routes("192.0.2.9");
	settle();
	stream_reset(live.obuf);
	check("it is back in the bridge", "", "add " ROW("192.0.2.9", "10"));

	zl3vni_remote_flush(zl3vni);
	check("the router MAC goes", GONE("192.0.2.9", "10"), "");

	has_vlan(false);
	routes("192.0.2.9");
	check("a router MAC without a VLAN", "add " ROW("192.0.2.9", "0"),
	      "add " ROW("192.0.2.9", "0"));
	routes("192.0.2.8");
	check("without a VLAN behind another VTEP", "add " ROW("192.0.2.8", "0"),
	      "add " ROW("192.0.2.8", "0"));
	zl3vni_remote_flush(zl3vni);
	check("it goes too", GONE("192.0.2.8", "0"), "");
}

static const struct frr_yang_module_info *const modules[] = { ZEBRA_YANG_MODULES };

int main(int argc, char **argv)
{
	struct zebra_vrf *zvrf;
	struct zebra_if *zif;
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
	lives(br);
	vx = dev_new("vx", ZEBRA_IF_VXLAN);
	zif = vx->info;
	zif->l2info.vxl.vni_info.iftype = ZEBRA_VXLAN_IF_VNI;
	zif->l2info.vxl.vni_info.vni.vni = 300;
	zebra_vxlan_if_vni_written(zif, &zif->l2info.vxl.vni_info.vni);
	in_bridge(true);
	has_vlan(true);
	lives(vx);
	zl3vni = zl3vni_add(&(struct zevpn_inst_key){ .kind = ZEVPN_INST_L3 }, 300);
	zl3vni->vrf_id = VRF_DEFAULT;
	l3_on_vxlan(zl3vni, vx);

	listener_init(&live);
	listener_init(&late);
	router_mac();

	/* the dataplane's provider stays: no thread runs it */
	_exit(failed);
}
