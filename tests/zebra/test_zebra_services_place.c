// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Which bridge, VLAN and SVI a bridge domain of the services has, against those
 * that an EVPN instance of its VNI has on the same devices.
 *
 * Two VLAN devices can be on one VLAN of a bridge, one for each protocol of the
 * tag. Each is there or not, up or down, in the VRF of the tenant, in another
 * one or in the default VRF: every arrangement of the two is looked at.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <linux/if.h>
#include <linux/rtnetlink.h>

#include "zebra/zebra_services.c"

#include "lib/command.h"
#include "lib/debug.h"
#include "lib/lib_vty.h"
#include "lib/printfrr.h"
#include "lib/vty.h"

#include "zebra/zebra_backend.h"
#include "zebra/zebra_evpn_adapter_dev.h"
#include "zebra/zebra_evpn_look.h"
#include "zebra/zebra_l2_bridge_if.h"
#include "zebra/zebra_vxlan_if.h"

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

#define VNI  100
#define VLAN 10

static bool failed;

static void say(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	failed = failed || !ok;
}

/* ---- what the instance goes by ---- */

/* the entry of the VNI, as the configuration declares it */
static struct zevpn_inst_entry entry = { .vni = VNI, .linux_vrf = "RED" };

const struct zevpn_inst_entry *__wrap_zevpn_l2_entry_applied(vni_t vni);
const struct zevpn_inst_entry *__wrap_zevpn_l2_entry_applied(vni_t vni)
{
	return vni == VNI ? &entry : NULL;
}

/* The devices that an instance of the VNI gets by a look now */
static struct zevpn_devices instance_now(void)
{
	static struct zebra_evpn zevpn = { .vni = VNI };
	const struct zevpn_binding binding = { .kind = ZEVPN_INST_L2, .inst.l2 = &zevpn };
	struct zevpn_devices devs;

	(void)zevpn_stand_now(&binding, &devs);
	return devs;
}

/* ---- the devices ---- */

static struct vrf *red, *blue;
static struct interface *bridge, *other_bridge, *vxlan, *vxlan2;
/* on the VLAN, low has the lower number */
static struct interface *low, *high;
static struct zsvc_vpls *vpls;

static struct interface *dev_new(const char *name, enum zebra_iftype type)
{
	static ifindex_t next_index = 20;
	struct interface *ifp = if_get_by_name(name, VRF_DEFAULT, VRF_DEFAULT_NAME);
	struct zebra_if *zif = ifp->info;

	if_set_index(ifp, next_index++);
	zebra_ns_link_ifp(zebra_ns_get(), ifp);
	zif->zif_type = type;
	SET_FLAG(ifp->status, ZEBRA_INTERFACE_ACTIVE);
	ifp->flags = IFF_UP | IFF_RUNNING | IFF_LOWER_UP;
	return ifp;
}

static struct interface *bridge_new(const char *name)
{
	struct interface *ifp = dev_new(name, ZEBRA_IF_BRIDGE);

	((struct zebra_if *)ifp->info)->l2info.br.bridge.vlan_aware = true;
	zebra_l2_bridge_if_add(ifp);
	return ifp;
}

static void port_of(struct interface *port, struct interface *br)
{
	struct zebra_if *zif = port->info;

	zif->zif_slave_type = br ? ZEBRA_IF_SLAVE_BRIDGE : ZEBRA_IF_SLAVE_NONE;
	zif->brslave_info.bridge_ifindex = br ? br->ifindex : IFINDEX_INTERNAL;
	zif->brslave_info.br_if = br;
}

static struct interface *vxlan_new(const char *name, vni_t vni)
{
	struct interface *ifp = dev_new(name, ZEBRA_IF_VXLAN);
	struct zebra_if *zif = ifp->info;

	zif->l2info.vxl.vni_info.iftype = ZEBRA_VXLAN_IF_VNI;
	zif->l2info.vxl.vni_info.vni.vni = vni;
	zif->l2info.vxl.vni_info.vni.access_vlan = VLAN;
	port_of(ifp, bridge);
	if (vni)
		zebra_vxlan_if_vni_written(zif, &zif->l2info.vxl.vni_info.vni);
	return ifp;
}

static void svi_on(struct interface *ifp, struct interface *br)
{
	struct zebra_if *zif = ifp->info;

	zif->l2info.vl.vid = VLAN;
	zif->link = br;
	zif->link_ifindex = br ? br->ifindex : IFINDEX_INTERNAL;
	zebra_l2_upper_set(zif);
}

static void link_up(struct interface *ifp, bool up)
{
	ifp->flags = up ? IFF_UP | IFF_RUNNING | IFF_LOWER_UP : 0;
}

/* The kernel tells of the link: only the record of the device hears it */
static void link_told(struct interface *ifp, bool other_ns)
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
	dplane_ctx_set_ifp_link_other_ns(ctx, other_ns);
	zevpn_dev_intake(ctx);
	dplane_ctx_fini(&ctx);
}

/* ---- the arrangements of the two VLAN devices ---- */

struct stand {
	bool there;
	bool up;
	struct vrf **vrf;
};

static struct vrf *dflt;
static const struct stand stands[] = {
	{ false },
	{ true, true, &red },
	{ true, false, &red },
	{ true, true, &blue },
	{ true, false, &blue },
	{ true, true, &dflt },
	{ true, false, &dflt },
};

static void arrange(struct interface *ifp, const struct stand *s)
{
	svi_on(ifp, s->there ? bridge : NULL);
	link_up(ifp, s->up);
	ifp->vrf = s->vrf ? *s->vrf : dflt;
}

static const struct zsvc_binding *services_now(void)
{
	zsvc_snapshot_refresh("a test");
	zsvc_vpls_resolve(vpls);
	return &vpls->binding;
}

static const char *text_of(const struct stand *s)
{
	static char text[4][32];
	static unsigned int turn;
	char *t = text[turn++ % 4];

	if (!s->there)
		return "none";
	snprintfrr(t, sizeof(text[0]), "%s in %s", s->up ? "up" : "down", (*s->vrf)->name);
	return t;
}

/*
 * Written out by hand: one that is up in the tenant's VRF, else one that is up
 * elsewhere, which is no SVI for the tenant, else none. Of two alike the lower one.
 */
static enum zsvc_svi_state state_due(const struct stand *a, const struct stand *b, ifindex_t *svi,
				     ifindex_t *link)
{
	const struct stand *s[] = { a, b };
	const struct interface *ifps[] = { low, high };

	*svi = *link = 0;
	for (unsigned int i = 0; i < 2 && !*svi; i++)
		if (s[i]->there && s[i]->up && s[i]->vrf == &red)
			*svi = *link = ifps[i]->ifindex;
	if (*svi)
		return ZSVC_SVI_RESOLVED;
	if ((a->there && a->up) || (b->there && b->up))
		return ZSVC_SVI_VRF_MISMATCH;
	for (unsigned int i = 0; i < 2 && !*link; i++)
		if (s[i]->there && s[i]->vrf == &red)
			*link = ifps[i]->ifindex;
	return ZSVC_SVI_NO_SVI;
}

static void two_svis(void)
{
	bool state = true, svi = true, link = true, same = true;
	const struct zsvc_binding *b;
	struct zevpn_devices devs;
	ifindex_t svi_due, link_due;

	for (unsigned int i = 0; i < array_size(stands) * array_size(stands); i++) {
		const struct stand *s = &stands[i / array_size(stands)];
		const struct stand *t = &stands[i % array_size(stands)];
		enum zsvc_svi_state due = state_due(s, t, &svi_due, &link_due);

		arrange(low, s);
		arrange(high, t);
		b = services_now();
		devs = instance_now();
		if (b->state != due || b->svi_ifindex != svi_due || b->link_ifindex != link_due)
			printf("  %s, %s: %s, SVI %d, link %d, due are %s, %d, %d\n", text_of(s),
			       text_of(t), zsvc_svi_state_names[b->state], b->svi_ifindex,
			       b->link_ifindex, zsvc_svi_state_names[due], svi_due, link_due);
		state = state && b->state == due;
		svi = svi && b->svi_ifindex == svi_due;
		link = link && b->link_ifindex == link_due;
		if (b->state == ZSVC_SVI_RESOLVED)
			same = same && devs.svi && b->svi_ifindex == devs.svi->ifindex &&
			       b->br_ifindex == devs.bridge->ifindex && b->vid == devs.vlan;
		else
			same = same &&
			       (!devs.svi || !if_is_operative(devs.svi) || devs.svi->vrf != red);
	}
	say("two VLAN devices on a VLAN: the state", state);
	say("two VLAN devices on a VLAN: the SVI", svi);
	say("two VLAN devices on a VLAN: the link of router advertisements", link);
	say("two VLAN devices on a VLAN: the instance has the same", same);
}

/* ---- the VXLAN device ---- */

static bool resolved(const struct interface *svi)
{
	const struct zsvc_binding *b = services_now();

	return b->state == ZSVC_SVI_RESOLVED && b->svi_ifindex == svi->ifindex &&
	       b->link_ifindex == svi->ifindex;
}

static bool nothing(enum zsvc_svi_state state)
{
	const struct zsvc_binding *b = services_now();

	if (b->state != state || b->svi_ifindex || b->link_ifindex || b->br_ifindex)
		printf("  %s, SVI %d, link %d, bridge %d\n", zsvc_svi_state_names[b->state],
		       b->svi_ifindex, b->link_ifindex, b->br_ifindex);
	return b->state == state && !b->svi_ifindex && !b->link_ifindex && !b->br_ifindex;
}

static void the_device(void)
{
	struct zebra_if *zif = vxlan->info, *zbr = bridge->info;
	struct zebra_vxlan_vni *vni = &zif->l2info.vxl.vni_info.vni;

	arrange(low, &stands[1]);
	arrange(high, &stands[0]);
	say("one of each", resolved(low));

	/* the instance does not serve there, and has the device as before */
	link_told(vxlan, true);
	say("the link of the VXLAN device is in another namespace",
	    resolved(low) && instance_now().svi == low);
	link_told(vxlan, false);

	vni->leaving = true;
	say("the device is leaving the VNI", nothing(ZSVC_SVI_NO_VXLAN));
	vni->leaving = false;

	/* it names a bridge that zebra does not know yet, and has left this one */
	zif->brslave_info.bridge_ifindex = 9999;
	say("the device has gone to a bridge that zebra does not know", nothing(ZSVC_SVI_NO_SVI));
	port_of(vxlan, other_bridge);
	say("it is on a bridge without an SVI", nothing(ZSVC_SVI_NO_SVI));
	port_of(vxlan, NULL);
	say("it is on no bridge", nothing(ZSVC_SVI_NO_SVI));
	port_of(vxlan, bridge);

	vni->access_vlan = 0;
	say("it has no VLAN", nothing(ZSVC_SVI_NO_SVI));
	vni->access_vlan = VLAN;

	/* without filtering the bridge is the SVI, and its rows have no VLAN */
	zbr->l2info.br.bridge.vlan_aware = false;
	bridge->vrf = red;
	say("the bridge does not filter", resolved(bridge) && !vpls->binding.vid);
	link_up(bridge, false);
	say("and is down", services_now()->state == ZSVC_SVI_NO_SVI &&
				   vpls->binding.link_ifindex == bridge->ifindex);
	link_up(bridge, true);
	bridge->vrf = blue;
	say("and is in another VRF", nothing(ZSVC_SVI_VRF_MISMATCH));
	bridge->vrf = dflt;
	zbr->l2info.br.bridge.vlan_aware = true;

	vpls->vrf->declared = false;
	say("the tenant is not configured", nothing(ZSVC_SVI_VRF_MISMATCH));
	vpls->vrf->declared = true;

	vxlan2 = vxlan_new("vx2", VNI);
	say("two devices have the VNI", nothing(ZSVC_SVI_AMBIGUOUS));
	((struct zebra_if *)vxlan2->info)->l2info.vxl.vni_info.vni.leaving = true;
	say("one of them is leaving it", resolved(low));
}

/* zebra's modules with its callbacks, as zebra/main.c has them */
static const struct frr_yang_module_info *const modules[] = { ZEBRA_YANG_MODULES };

int main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	zrouter.master = event_master_create("test");
	cmd_init(1);
	cmd_hostname_set("test");
	vty_init(zrouter.master, false);
	lib_cmd_init();
	debug_init();
	nb_init(zrouter.master, modules, array_size(modules), false);
	zebra_if_init();
	dflt = vrf_get(VRF_DEFAULT, VRF_DEFAULT_NAME);
	(void)zebra_vrf_alloc(dflt);
	red = vrf_get(101, "RED");
	blue = vrf_get(102, "BLUE");

	bridge = bridge_new("br1");
	other_bridge = bridge_new("br2");
	low = dev_new("low", ZEBRA_IF_VLAN);
	high = dev_new("high", ZEBRA_IF_VLAN);
	vxlan = vxlan_new("vx1", VNI);

	vpls = XCALLOC(MTYPE_ZSVC_VPLS, sizeof(*vpls));
	strlcpy(vpls->name, "bd", sizeof(vpls->name));
	vpls->svi_anycast = -1;
	darr_appendz(vpls->domains)->vni = VNI;
	vpls->vrf = zsvc_vrf_get("red");
	vpls->vrf->declared = true;
	strlcpy(vpls->vrf->vrf, "RED", sizeof(vpls->vrf->vrf));
	zsvc_vni_ref(VNI, vpls);
	zsvc_vplss_add(&zsvc_vplss, vpls);

	two_svis();
	the_device();
	/* the interfaces and what the services queued stay */
	_exit(failed);
}
