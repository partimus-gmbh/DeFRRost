// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What zebra makes of the rows of its bridges: all of zebra but its main(), and
 * a kernel that is played here. A row goes the whole way from the kernel's
 * message, through zebra's parser, to the hosts of the bridge domains. A link
 * changes by a message of its own, the way zebra takes it from the kernel.
 *
 * Two bridges, br1 with the bridge domain of VNI 100 and br2 with that of VNI
 * 200, both without a VLAN. The host "h" sits behind the bonds p1 or p2.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <sys/wait.h>
#include <linux/if.h>
#include <linux/neighbour.h>
#include <linux/rtnetlink.h>

#include "lib/command.h"
#include "lib/debug.h"
#include "lib/frrevent.h"
#include "lib/lib_vty.h"
#include "lib/memory.h"
#include "lib/netlink_parser.h"
#include "lib/northbound.h"
#include "lib/printfrr.h"
#include "lib/privs.h"
#include "lib/vrf.h"
#include "lib/vty.h"
#include "lib/wheel.h"

#include "zebra/debug.h"
#include "zebra/interface.h"
#include "zebra/kernel_netlink.h"
#include "zebra/rib.h"
#include "zebra/rt_netlink.h"
#include "zebra/table_manager.h"
#include "zebra/zebra_backend.h"
#include "zebra/zebra_dplane.h"
#include "zebra/zebra_evpn.h"
#include "zebra/zebra_evpn_adapter_dev.h"
#include "zebra/zebra_evpn_claim.h"
#include "zebra/zebra_evpn_domain.h"
#include "zebra/zebra_evpn_fdb_wire.h"
#include "zebra/zebra_evpn_mac.h"
#include "zebra/zebra_evpn_mh.h"
#include "zebra/zebra_evpn_vxlan.h"
#include "zebra/zebra_l2.h"
#include "zebra/zebra_l2_bridge_if.h"
#include "zebra/zebra_neigh.h"
#include "zebra/zebra_pbr.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_tc.h"
#include "zebra/zebra_vrf.h"
#include "zebra/zebra_vxlan.h"
#include "zebra/zebra_vxlan_if.h"
#include "zebra/zebra_vxlan_private.h"
#include "zebra/zserv.h"

#include "tests/zebra/test_evpn_l3_place.h"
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
		printf("  got:  %s\n  want: %s\n", got, want);
		failed = 1;
	}
}

enum { BR1 = 11, BR2 = 12, VX1 = 21, VX2 = 22, P1 = 31, P2 = 32, SVD = 41, UNKNOWN = 99 };

static const struct ethaddr h = { { 0x02, 0, 0, 0, 0, 0xa } };
static struct zebra_evpn *bd100, *bd200;

/* both VNIs are of the configuration */
__typeof__(zebra_evpn_vni_admitted) __wrap_zebra_evpn_vni_admitted;

bool __wrap_zebra_evpn_vni_admitted(vni_t vni)
{
	return vni == 100 || vni == 200;
}

/* and the domain they are in serves */
__typeof__(zevpn_domain_transport) __wrap_zevpn_domain_transport;

bool __wrap_zevpn_domain_transport(void)
{
	return true;
}

/* ---- what is counted ---- */

static unsigned int domains_asked, macs_asked;

__typeof__(zevpn_vlan_at) __real_zevpn_vlan_at, __wrap_zevpn_vlan_at;
__typeof__(zebra_evpn_mac_lookup) __real_zebra_evpn_mac_lookup, __wrap_zebra_evpn_mac_lookup;

struct zevpn_vlan *__wrap_zevpn_vlan_at(const struct interface *br_if, vlanid_t vid)
{
	domains_asked++;
	return __real_zevpn_vlan_at(br_if, vid);
}

struct zebra_mac *__wrap_zebra_evpn_mac_lookup(struct zebra_evpn *zevpn, const struct ethaddr *mac)
{
	macs_asked++;
	return __real_zebra_evpn_mac_lookup(zevpn, mac);
}

/* ---- the kernel's bridges ---- */

/* the port of the host's row in br1 and in br2, 0: there is none */
static ifindex_t kernel_row[2];
/* the bridges whose row of the host zebra has asked for, looked at or written */
static char asked_for[256];

__typeof__(dplane_tagged_enqueue) __wrap_dplane_tagged_enqueue;
static struct dplane_ctx_list_head asked;

void __wrap_dplane_tagged_enqueue(struct zebra_dplane_ctx **ctx)
{
	static const char *const wants[] = { "none", "net", "access", "host", "release", "own" };
	const struct dplane_fdb_br *br;

	if (dplane_ctx_get_op(*ctx) == DPLANE_OP_FDB_BR_SET) {
		br = dplane_ctx_get_fdb_br(*ctx);
		snprintfrr(asked_for + strlen(asked_for), sizeof(asked_for) - strlen(asked_for),
			   "%s%s %s", asked_for[0] ? ", " : "",
			   br->key.ifindex == BR1 ? "br1" : "br2", wants[br->op.wish.want]);
	}
	dplane_ctx_enqueue_tail(&asked, *ctx);
	*ctx = NULL;
}

/* zebra runs until nothing is due. The kernel answers by the rows it has */
static void settle(void)
{
	struct zebra_dplane_ctx *ctx;
	struct zfdb_br_operation *op;
	ifindex_t *row;

	zebra_settle();
	while ((ctx = dplane_ctx_dequeue(&asked))) {
		if (dplane_ctx_get_op(ctx) == DPLANE_OP_FDB_BR_SET) {
			op = &dplane_ctx_get_fdb_br(ctx)->op;
			row = &kernel_row[dplane_ctx_get_fdb_br(ctx)->key.ifindex == BR2];
			if (op->wish.want == ZFDB_BR_NET || op->wish.want == ZFDB_BR_ACCESS)
				*row = op->wish.port;
			op->result.outcome = !*row ? ZFDB_BR_NO_ROW
					     : op->wish.want == ZFDB_BR_RELEASE ||
							     op->wish.want == ZFDB_BR_NONE
						     ? ZFDB_BR_LEFT
						     : ZFDB_BR_STANDS;
		} else if (dplane_ctx_get_op(ctx) == DPLANE_OP_FDB_DEV_SET) {
			struct dplane_fdb_dev *dev = dplane_ctx_get_fdb_dev(ctx);

			dev->result.outcome = dev->wish.to == ZFDB_DEV_TO_NONE ? ZFDB_DEV_NO_ROW
									       : ZFDB_DEV_STANDS;
		}
		zevpn_req_route(ctx);
		dplane_ctx_fini(&ctx);
		zebra_settle();
	}
}

/* ---- a row, from its message on ---- */

/* the row that is told now is one of a read */
static bool of_read;

__typeof__(dplane_ctx_mac_get_of_read) __wrap_dplane_ctx_mac_get_of_read;

bool __wrap_dplane_ctx_mac_get_of_read(const struct zebra_dplane_ctx *ctx)
{
	return of_read;
}

/* zebra's own is there once its tables are */
static int no_results(struct dplane_ctx_list_head *ctxs)
{
	return 0;
}

struct row {
	/* 0: the row names no bridge */
	ifindex_t bridge;
	ifindex_t port;
	bool gone;
	bool read;
	/* zebra has put it for a host of a segment: static, and its activity is told */
	bool watched;
	vlanid_t vlan;
};

/* The message goes to zebra's own pthread, which takes it. The kernel answers nothing yet */
static void row_told(const struct row *row)
{
	struct {
		struct nlmsghdr h;
		struct ndmsg ndm;
		char attributes[128];
	} msg = {
		.h = { .nlmsg_len = NLMSG_LENGTH(sizeof(struct ndmsg)),
		       .nlmsg_type = row->gone ? RTM_DELNEIGH : RTM_NEWNEIGH },
		.ndm = { .ndm_family = AF_BRIDGE,
			 .ndm_ifindex = row->port,
			 .ndm_state = row->watched ? NUD_NOARP | NUD_REACHABLE : NUD_REACHABLE },
	};
	uint8_t notify = FDB_NOTIFY_BIT;
	struct rtattr *nest;
	uint32_t bridge = row->bridge;

	nl_attr_put(&msg.h, sizeof(msg), NDA_LLADDR, &h, ETH_ALEN);
	if (bridge)
		nl_attr_put(&msg.h, sizeof(msg), NDA_MASTER, &bridge, sizeof(bridge));
	if (row->vlan)
		nl_attr_put16(&msg.h, sizeof(msg), NDA_VLAN, row->vlan);
	if (row->watched) {
		nest = nl_attr_nest(&msg.h, sizeof(msg), NDA_FDB_EXT_ATTRS);
		nl_attr_put(&msg.h, sizeof(msg), NFEA_ACTIVITY_NOTIFY, &notify, sizeof(notify));
		nl_attr_nest_end(&msg.h, nest);
	}
	of_read = row->read;
	netlink_neigh_change(&msg.h);
	zebra_settle();
	of_read = false;
}

/* The kernel has the row, or has it no more, and zebra is told so */
static void row_is(ifindex_t bridge, ifindex_t port, bool there)
{
	kernel_row[bridge == BR2] = there ? port : 0;
	row_told(&(struct row){ .bridge = bridge, .port = port, .gone = !there });
}

/* ---- the links ---- */

static void port_says(const char *name, ifindex_t ifindex, ifindex_t in)
{
	link_message(
		&(struct link_says){ .name = name, .ifindex = ifindex, .bond = true, .in = in });
}

static void port_ends(const char *name, ifindex_t ifindex)
{
	link_message(&(struct link_says){
		.name = name, .ifindex = ifindex, .bond = true, .gone = true });
}

static void bridge_says(const char *name, ifindex_t ifindex, bool filters)
{
	link_message(&(struct link_says){ .name = name, .ifindex = ifindex, .filters = filters });
}

static void vxlan_says(const char *name, ifindex_t ifindex, vni_t vni, ifindex_t in)
{
	link_message(&(struct link_says){
		.name = name, .ifindex = ifindex, .vni = vni, .source = "192.0.2.1", .in = in });
}

/* Where zebra has the host: "100 on p1, 200 -" */
static const char *hosts(void)
{
	static char buf[128];
	struct zebra_evpn *const domains[] = { bd100, bd200 };

	buf[0] = '\0';
	for (size_t i = 0; i < array_size(domains); i++) {
		struct zebra_mac *mac = __real_zebra_evpn_mac_lookup(domains[i], &h);
		const struct interface *port = mac ? zebra_evpn_mac_access_port(mac) : NULL;

		snprintfrr(buf + strlen(buf), sizeof(buf) - strlen(buf), "%s%u %s%s",
			   i ? ", " : "", domains[i]->vni,
			   !mac					      ? "-"
			   : zevpn_mac_at_node(&mac->own)	      ? "on "
			   : mac->own.remote != ZEVPN_MAC_REMOTE_NONE ? "remote"
								      : "other",
			   mac && zevpn_mac_at_node(&mac->own) ? port ? port->name : "no port"
							       : "");
	}
	return buf;
}

static void remote_host(struct zebra_evpn *zevpn)
{
	struct ipaddr vtep;

	assert(str2ipaddr("192.0.2.7", &vtep) == 0);
	zebra_evpn_mac_remote_macip_add(zevpn, &h, &vtep, &vtep, 0, 1, zero_esi);
	settle();
}

/* ---- the cases, each from the same start: p1 in br1, p2 in none ---- */

static void port_moves(void)
{
	row_is(BR1, P1, true);
	settle();
	check("move: the host is where its row is", hosts(), "100 on p1, 200 -");
	row_is(BR1, P1, false);
	port_says("p1", P1, 0);
	port_says("p1", P1, BR2);
	settle();
	check("move: it goes with its row", hosts(), "100 -, 200 -");
	row_is(BR2, P1, true);
	settle();
	check("move: it is in the other bridge when it speaks there", hosts(), "100 -, 200 on p1");
}

/* A row of a read names a bridge that zebra does not have the port in */
static void row_of_another_bridge(void)
{
	row_told(&(struct row){ .bridge = BR2, .port = P1, .read = true });
	settle();
	check("other bridge: a row of br2 is no host of br1", hosts(), "100 -, 200 -");
	port_says("p1", P1, 0);
	port_says("p1", P1, BR2);
	row_is(BR2, P1, true);
	settle();
	check("other bridge: the row's own message has it", hosts(), "100 -, 200 on p1");
	row_told(&(struct row){ .bridge = BR1, .port = P1, .gone = true });
	check("other bridge: a row of br1 that goes ends no host of br2", hosts(),
	      "100 -, 200 on p1");
}

static void row_of_a_port_without_bridge(void)
{
	row_is(BR1, P1, true);
	row_told(&(struct row){ .bridge = BR1, .port = P2, .read = true });
	settle();
	check("no bridge yet: a row on such a port is no host", hosts(), "100 on p1, 200 -");
	port_says("p2", P2, BR1);
	row_is(BR1, P2, true);
	settle();
	check("no bridge yet: the row's own message has it", hosts(), "100 on p2, 200 -");
}

/* A port's own table has rows too. They say nothing of a bridge */
static void row_without_bridge(void)
{
	row_told(&(struct row){ .port = P1 });
	settle();
	check("no bridge named: it is no host", hosts(), "100 -, 200 -");
	row_is(BR1, P1, true);
	row_told(&(struct row){ .port = P1, .gone = true });
	check("no bridge named: its end ends no host", hosts(), "100 on p1, 200 -");
}

/* The end of a port, with the end of the host's row in front of it, or none told */
static void port_ends_first(void)
{
	row_is(BR1, P1, true);
	settle();
	port_ends("p1", P1);
	check("end of a port: its host ends with it", hosts(), "100 -, 200 -");
	row_told(&(struct row){ .bridge = BR1, .port = P1, .gone = true });
	row_told(&(struct row){ .bridge = BR1, .port = P1, .read = true });
	check("end of a port: no row brings it back", hosts(), "100 -, 200 -");
}

/* A new device has the number of the port */
static void number_used_again(void)
{
	row_is(BR1, P1, true);
	settle();
	row_is(BR1, P1, false);
	port_ends("p1", P1);
	port_says("new", P1, BR2);
	settle();
	check("same number: the new device has no host", hosts(), "100 -, 200 -");
	row_told(&(struct row){ .bridge = BR1, .port = P1, .read = true });
	check("same number: a row of the old one is no host of it", hosts(), "100 -, 200 -");
	row_is(BR2, P1, true);
	settle();
	check("same number: a host that speaks there is", hosts(), "100 -, 200 on new");
}

/* The host moves to another port of the bridge, and the end of the old row is told late */
static void gone_on_another_port(void)
{
	port_says("p2", P2, BR1);
	row_is(BR1, P2, true);
	settle();
	row_told(&(struct row){ .bridge = BR1, .port = P1, .gone = true });
	check("other port: a row that goes there ends no host here", hosts(), "100 on p2, 200 -");
	/* zebra asks the kernel, which has the row */
	settle();
	row_is(BR1, P2, false);
	check("other port: its own row that goes does", hosts(), "100 -, 200 -");
}

/* The port has another name, and the row of its host ends before zebra has read it again */
static void port_renamed(void)
{
	row_is(BR1, P1, true);
	settle();
	port_says("q1", P1, BR1);
	row_is(BR1, P1, false);
	check("new name: a host whose row ends goes at once", hosts(), "100 -, 200 -");
	settle();
	check("new name: and it stays away", hosts(), "100 -, 200 -");
	row_is(BR1, P1, true);
	settle();
	check("new name: it is back under this name", hosts(), "100 on q1, 200 -");
}

/*
 * A row that a write of zebra left on a port, for a MAC that another node has:
 * it is no host's word, and the owner of the row clears it up.
 */
static void left_by_a_write(void)
{
	remote_host(bd100);
	asked_for[0] = '\0';
	row_told(&(struct row){ .bridge = BR1, .port = P1, .read = true, .watched = true });
	check("left row: the MAC stays with the other node", hosts(), "100 remote, 200 -");
	settle();
	check("left row: its owner is asked", asked_for, "br1 net");
}

/* The row of a VXLAN port is about the bridge it names */
static void row_of_a_vxlan_port(void)
{
	remote_host(bd100);
	asked_for[0] = '\0';
	row_told(&(struct row){ .bridge = BR1, .port = VX2, .read = true });
	settle();
	check("VXLAN port: a row of br1 on the port of br2 is looked at in br1", asked_for,
	      "br1 net");
}

/* A row is about one bridge domain and one MAC of it */
static void asked_once(void)
{
	char buf[64];

	bridge_says("br1", BR1, true);
	zebra_l2_vxlanif_update_access_vlan(if_lookup_by_index_per_ns(zebra_ns_get(), VX1), 10);
	settle();
	row_told(&(struct row){ .bridge = BR1, .port = P1, .vlan = 10 });
	settle();
	check("work: the host is there", hosts(), "100 on p1, 200 -");
	domains_asked = macs_asked = 0;
	row_told(&(struct row){ .bridge = BR1, .port = P1, .vlan = 10 });
	snprintfrr(buf, sizeof(buf), "%u domain, %u MAC", domains_asked, macs_asked);
	check("work: a row asks for one domain and one MAC", buf, "1 domain, 1 MAC");
	domains_asked = macs_asked = 0;
	row_told(&(struct row){ .bridge = BR1, .port = P1, .vlan = 10, .gone = true });
	snprintfrr(buf, sizeof(buf), "%u domain, %u MAC", domains_asked, macs_asked);
	check("work: one that goes too", buf, "1 domain, 1 MAC");
}

/* ---- the group of a VNI, a row of the device's own table ---- */

static void group_told(const char *group, bool there)
{
	struct {
		struct nlmsghdr h;
		struct ndmsg ndm;
		char attributes[128];
	} msg = {
		.h = { .nlmsg_len = NLMSG_LENGTH(sizeof(struct ndmsg)),
		       .nlmsg_type = there ? RTM_NEWNEIGH : RTM_DELNEIGH },
		.ndm = { .ndm_family = AF_BRIDGE,
			 .ndm_ifindex = SVD,
			 .ndm_flags = NTF_SELF,
			 .ndm_state = NUD_PERMANENT },
	};
	static const struct ethaddr zero;
	struct in_addr to;

	assert(inet_pton(AF_INET, group, &to) == 1);
	nl_attr_put(&msg.h, sizeof(msg), NDA_LLADDR, &zero, ETH_ALEN);
	nl_attr_put(&msg.h, sizeof(msg), NDA_DST, &to, sizeof(to));
	nl_attr_put32(&msg.h, sizeof(msg), NDA_SRC_VNI, 300);
	netlink_neigh_change(&msg.h);
	zebra_settle();
}

static const char *group_known(void)
{
	static char buf[INET_ADDRSTRLEN];
	struct interface *svd = if_lookup_by_index_per_ns(zebra_ns_get(), SVD);

	snprintfrr(buf, sizeof(buf), "%pI4", &zebra_vxlan_if_vni_find(svd->info, 300)->mcast_grp);
	return buf;
}

static void svd_says(ifindex_t in)
{
	link_message(&(struct link_says){ .name = "svd",
					  .ifindex = SVD,
					  .vni = 300,
					  .single = true,
					  .source = "192.0.2.1",
					  .in = in });
}

/* The record of the device follows the rows, in a bridge or not */
static void group_of_a_vni(void)
{
	struct zebra_vxlan_vni vni = { .vni = 300, .access_vlan = 30 };
	struct hash *vnis = zebra_vxlan_vni_table_create();

	svd_says(BR1);
	(void)hash_get(vnis, &vni, zebra_vxlan_vni_alloc);
	zebra_vxlan_if_vni_table_add_update(if_lookup_by_index_per_ns(zebra_ns_get(), SVD), vnis);
	settle();
	group_told("239.1.1.5", true);
	check("group: the device has it", group_known(), "239.1.1.5");
	group_told("239.1.1.6", false);
	check("group: another one that goes is not its", group_known(), "239.1.1.5");
	group_told("239.1.1.5", false);
	check("group: it goes with its row", group_known(), "0.0.0.0");
	group_told("239.1.1.5", true);
	svd_says(0);
	settle();
	check("group: it stays when the device leaves its bridge", group_known(), "239.1.1.5");
	group_told("239.1.1.5", false);
	check("group: it goes with its row outside of a bridge", group_known(), "0.0.0.0");
	group_told("239.1.1.6", true);
	check("group: one that comes outside of a bridge is there", group_known(), "239.1.1.6");
	svd_says(BR1);
	settle();
	check("group: and in the bridge again", group_known(), "239.1.1.6");
	/* its next bridge, which zebra has not heard of */
	svd_says(0);
	svd_says(UNKNOWN);
	settle();
	group_told("239.1.1.6", false);
	check("group: it goes in a bridge that is not known yet", group_known(), "0.0.0.0");
	group_told("239.1.1.5", true);
	check("group: one that comes there is there", group_known(), "239.1.1.5");
}

/* ---- the program ---- */

static struct zebra_evpn *domain_new(vni_t vni, const char *name, ifindex_t vxlan)
{
	struct zebra_evpn *zevpn = zebra_evpn_add(vni);

	zevpn->key = (struct zevpn_inst_key){ ZEVPN_INST_L2, "dc" };
	strlcpy(zevpn->key.entry, name, sizeof(zevpn->key.entry));
	l2_on_vxlan(zevpn, if_lookup_by_index_per_ns(zebra_ns_get(), vxlan));
	return zevpn;
}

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
	printf("%s: the case ran to its end: %s\n", name,
	       WIFEXITED(status) && WEXITSTATUS(status) != 1 ? "OK" : "failed");
}

/* the router advertisement wheel an interface's down stops, never run */
static unsigned int ra_key(const void *arg)
{
	return 0;
}

static void ra_run(void *arg)
{
}

/* zebra's modules with its callbacks, as zebra/main.c has them */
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
	dplane_ctx_q_init(&asked);
	zebra_dplane_init(no_results);
	zrouter.ra_wheel = wheel_init(zrouter.master, 1000, 1, ra_key, ra_run, NULL);
	zebra_rib_init();
	zebra_pbr_init();
	zebra_tc_init();
	dplane_set_in_queue_limit(UINT32_MAX, true);
	zebra_vxlan_init();
	zebra_neigh_init();
	vrf = vrf_get(VRF_DEFAULT, VRF_DEFAULT_NAME);
	zvrf = zebra_vrf_alloc(vrf);
	table_manager_enable(zvrf);
	vrf_enable(vrf);
	zebra_vrf_init();

	zebra_vxlan_evpn_declared_set(true, VRF_DEFAULT_NAME);
	zevpn_domain_select(zvrf);
	bridge_says("br1", BR1, false);
	bridge_says("br2", BR2, false);
	vxlan_says("vx1", VX1, 100, BR1);
	vxlan_says("vx2", VX2, 200, BR2);
	port_says("p1", P1, BR1);
	port_says("p2", P2, 0);
	settle();
	bd100 = zebra_evpn_lookup(100) ?: domain_new(100, "bd100", VX1);
	bd200 = zebra_evpn_lookup(200) ?: domain_new(200, "bd200", VX2);
	settle();
	check("start: no host", hosts(), "100 -, 200 -");

	in_child("move", port_moves);
	in_child("other bridge", row_of_another_bridge);
	in_child("no bridge yet", row_of_a_port_without_bridge);
	in_child("no bridge named", row_without_bridge);
	in_child("end of a port", port_ends_first);
	in_child("same number", number_used_again);
	in_child("other port", gone_on_another_port);
	in_child("new name", port_renamed);
	in_child("left row", left_by_a_write);
	in_child("VXLAN port", row_of_a_vxlan_port);
	in_child("work", asked_once);
	in_child("group", group_of_a_vni);

	printf("end.\n");
	/* the dataplane's provider and the requests it queued stay: no thread runs it */
	_exit(failed);
}
