// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * EVPN of a model bgpd, see bgp_model_evpn.h: the predicates of the drops,
 * the end of an object's replay, the hidden replay command, and the domain
 * and the L2VNI objects of the tree.
 */

#include <zebra.h>

#include "command.h"
#include "darr.h"
#include "frrevent.h"
#include "ipaddr.h"
#include "jhash.h"
#include "json.h"
#include "log.h"
#include "memory.h"
#include "northbound.h"
#include "prefix.h"
#include "typesafe.h"
#include "vrf.h"
#include "vxlan.h"
#include "yang.h"
#include "zapi_evpn.h"
#include "zclient.h"

#include "zebra/zebra_services_resolve.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_cfg.h"
#include "bgpd/bgp_commit_hold.h"
#include "bgpd/bgp_debug.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_domain.h"
#include "bgpd/bgp_evpn_cfg.h"
#include "bgpd/bgp_evpn_mh.h"
#include "bgpd/bgp_evpn_base_fate.h"
#include "bgpd/bgp_evpn_bd_bind.h"
#include "bgpd/bgp_evpn_bd_link.h"
#include "bgpd/bgp_evpn_link_bind.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_model.h"
#include "bgpd/bgp_rd.h"
#include "bgpd/bgp_rd_index.h"
#include "bgpd/bgp_zebra.h"
#include "bgpd/bgp_model_evpn.h"

DEFINE_MTYPE_STATIC(BGPD, BGP_MODEL_EVPN_BD, "BGP model EVPN bridge domain");

/* the length of a name of frr-services (name-type) and its end */
#define MEVPN_NAMSIZ 65

/* Why a declared object is not live. */
enum mevpn_reason {
	MEVPN_OK = 0,
	/* zebra's SVI of the VNI is in another VRF than the tenant's */
	MEVPN_WRONG_VRF,
	/* the SVI is outside of the tenant's VRF, the object live for as long as that is in doubt */
	MEVPN_SVI_OUTSIDE,
	/* the tenant's VRF is missing: the object is live and routes nothing */
	MEVPN_NO_TENANT_VRF,
	/*
	 * another holder has the index of the object's RD: the object is
	 * live and imports, and originates nothing (evpn_bd_held_rd(),
	 * bgp_evpn_vrf_held_rd()) until it claims the index
	 */
	MEVPN_RD_CONFLICT,
};

PREDECL_HASH(mevpn_bds);
PREDECL_SKIPLIST_UNIQ(mevpn_bds_tenant);

/* A subnet of a bridge domain that zebra told (advertise-subnet-prefix-route). */
struct mevpn_subnet {
	struct prefix p;
	/* an earlier zebra told it, the one of now did not yet */
	bool stale;
};

/* The object of one bridge domain in the domain: an L2VNI (MAC-VRF). */
struct mevpn_bd {
	struct mevpn_bds_item item;
	/* by tenant and VNI, only with a tenant: both are fixed for the object's life */
	struct mevpn_bds_tenant_item tenant_item;
	vni_t vni;

	/*
	 * declared: the domain, the service, the vrf entry its vpls names
	 * (empty for a pure layer 2 bridge domain), the name of the VRF its
	 * SVI is in
	 */
	char domain[MEVPN_NAMSIZ];
	char tenant[MEVPN_NAMSIZ];
	char vpls[MEVPN_NAMSIZ];
	char vrf[VRF_NAMSIZ];
	/* the RD: auto (router-id:want_index) or configured (prd, rd_pretty) */
	bool rd_auto;
	struct prefix_rd prd;
	char rd_pretty[RD_ADDRSTRLEN];
	/*
	 * The index the RD uses: the auto RD's, or the number of a configured
	 * type-1 RD whose administrator is the router-id; 0: none.
	 */
	uint16_t want_index;
	/* the index the object holds (bgp_rd_index, kind TREE), 0: none */
	uint16_t claim;
	/*
	 * The VNI originated under its RD at the last settle of the claim
	 * (mevpn_rd_leave(), mevpn_rd_enter()): its routes are in the global
	 * table under it while the VNI is live.
	 */
	bool rd_held;

	/*
	 * What zebra binds of the VNI, changed only through the step of
	 * bgp_evpn_bd_bind.h, and the incarnation of the VNI of the EVPN
	 * instance it describes (0: none). zebra's last add (its observation:
	 * VTEP, tenant VRF, group, SVI) holds while the binding is present,
	 * held or incompatible. The time of a held one runs exactly while it is
	 * held (mevpn_bind_store()).
	 */
	struct bgp_evpn_bd_bind_state bind;
	uint64_t incarnation;
	struct ipaddr vtep;
	vrf_id_t tenant_vrf_id;
	struct in_addr mcast_grp;
	ifindex_t svi_ifindex;
	struct event *t_held;

	/*
	 * why it is not live, or live without all it is for, as shown last
	 * (mevpn_reason_of()), with the text, and as logged last
	 */
	enum mevpn_reason reason;
	enum mevpn_reason logged;
	char detail[160];
	/* the RD whose index another holder has, and who */
	char conflict_rd[RD_ADDRSTRLEN];
	char conflict_holder[80];

	/*
	 * The subnets it announces into its tenant (darr), published or not:
	 * the SVI has them while the VXLAN device is down. They end with the
	 * object. The IP-VRF of the tenant announces a prefix while one
	 * bridge domain of the tenant has it.
	 */
	struct mevpn_subnet *subnets;

	/* a replay of the object is to be asked */
	bool replay_wanted;
	/* the id of the request of the object's replay asked and not done, 0: none */
	uint32_t replay_pending;
};

static int mevpn_bd_cmp(const struct mevpn_bd *a, const struct mevpn_bd *b)
{
	return numcmp(a->vni, b->vni);
}

static uint32_t mevpn_bd_hash(const struct mevpn_bd *bd)
{
	return jhash_1word(bd->vni, 0x4d455650);
}

DECLARE_HASH(mevpn_bds, struct mevpn_bd, item, mevpn_bd_cmp, mevpn_bd_hash);

static int mevpn_bd_tenant_cmp(const struct mevpn_bd *a, const struct mevpn_bd *b)
{
	int ret = strcmp(a->tenant, b->tenant);

	return ret ? ret : numcmp(a->vni, b->vni);
}

DECLARE_SKIPLIST_UNIQ(mevpn_bds_tenant, struct mevpn_bd, tenant_item, mevpn_bd_tenant_cmp);

/* One bridge domain the tree declares in the domain. */
struct mevpn_decl {
	vni_t vni;
	const char *domain;
	/* the vrf entry its vpls names, "" for none */
	const char *tenant;
	const char *vpls;
	const char *vrf;
	const struct lyd_node *entry;
};

DEFINE_MTYPE_STATIC(BGPD, BGP_MODEL_EVPN_IPVRF, "BGP model EVPN IP-VRF");

PREDECL_HASH(mevpn_ipvrfs);
PREDECL_SKIPLIST_UNIQ(mevpn_ipvrfs_l3vni);

/*
 * The object of the IP-VRF of one vrf entry in the domain (RFC 9135), by its
 * VRF name; its instance (mevpn_ipvrf_instance()) is the default one for vrf
 * default, the one of its VRF for a tenant.
 */
struct mevpn_ipvrf {
	struct mevpn_ipvrfs_item item;
	/* by L3VNI and VRF name: the L3VNI is fixed for the object's life */
	struct mevpn_ipvrfs_l3vni_item l3vni_item;
	char vrf[VRF_NAMSIZ];

	/* declared: the domain, the service (the vrf entry), its L3VNI, its RD as a bridge domain's */
	char domain[MEVPN_NAMSIZ];
	char tenant[MEVPN_NAMSIZ];
	vni_t l3vni;
	bool rd_auto;
	struct prefix_rd prd;
	char rd_pretty[RD_ADDRSTRLEN];
	uint16_t want_index;
	uint16_t claim;
	/*
	 * The index the tenant instance's auto RD is derived from
	 * (bgp_model_evpn_vrf_rd_index()): the claim, taken where the
	 * instance follows it (mevpn_ipvrf_rd_follow()), as a bridge
	 * domain's VNI takes it as its rd_id. A grant sets the claim at once
	 * and this at the retry, so no RD is held before it is derived.
	 */
	uint16_t rd_index;
	/* as a bridge domain's rd_held: the IP prefix routes under the RD */
	bool rd_held;
	/* rt2-irb-model send resolved: asymmetric-only, the tree's, not zebra's filter */
	bool asymmetric;

	/*
	 * The binding to zebra, changed only through the step of
	 * bgp_evpn_link_bind.h: whether zebra's last add of the L3VNI holds
	 * and whether the tenant instance has the L3VNI from it. The
	 * generation of the instance it is published in (0: none). zebra's
	 * last add (its observation: VRF, MACs, originator, SVI), read only
	 * to publish it.
	 */
	struct bgp_evpn_link_bind_state bind;
	uint64_t incarnation;
	vrf_id_t vrf_id;
	struct ethaddr svi_rmac;
	struct ethaddr vrr_rmac;
	struct ipaddr originator;
	ifindex_t svi_ifindex;
	bool is_anycast_mac;

	/* why it is not published */
	enum mevpn_reason reason;
	char detail[160];
	char conflict_rd[RD_ADDRSTRLEN];
	char conflict_holder[80];

	bool replay_wanted;
	/* the id of the request of the IP-VRF's replay asked and not done, 0: none */
	uint32_t replay_pending;
};

static int mevpn_ipvrf_cmp(const struct mevpn_ipvrf *a, const struct mevpn_ipvrf *b)
{
	return strcmp(a->vrf, b->vrf);
}

static uint32_t mevpn_ipvrf_hash(const struct mevpn_ipvrf *ip)
{
	return jhash(ip->vrf, strlen(ip->vrf), 0x4d495056);
}

DECLARE_HASH(mevpn_ipvrfs, struct mevpn_ipvrf, item, mevpn_ipvrf_cmp, mevpn_ipvrf_hash);

static int mevpn_ipvrf_l3vni_cmp(const struct mevpn_ipvrf *a, const struct mevpn_ipvrf *b)
{
	if (a->l3vni != b->l3vni)
		return a->l3vni < b->l3vni ? -1 : 1;
	return strcmp(a->vrf, b->vrf);
}

DECLARE_SKIPLIST_UNIQ(mevpn_ipvrfs_l3vni, struct mevpn_ipvrf, l3vni_item, mevpn_ipvrf_l3vni_cmp);

/* One IP-VRF the tree declares: a tenant's domain entry with an l3vni. */
struct mevpn_ipdecl {
	vni_t l3vni;
	const char *domain;
	/* the name of the vrf entry */
	const char *tenant;
	const char *vrf;
	/* the vrf entry */
	const struct lyd_node *vrf_node;
	const struct lyd_node *entry;
};

static struct mevpn_ipvrfs_head mevpn_ipvrfs_list;
static struct mevpn_ipvrfs_l3vni_head mevpn_ipvrfs_by_l3vni;

/* An RD of the tree as the reservations read it: auto with its index, or configured. */
struct mevpn_tree_rd {
	bool rd_auto;
	uint16_t want_index;
	struct prefix_rd prd;
};

static struct {
	bool inited;
	struct mevpn_bds_head bds;
	/* the ones with a tenant: an IP-VRF finds its bridge domains without a walk of all */
	struct mevpn_bds_tenant_head bds_by_tenant;
	/*
	 * An apply runs, from bgp_model_evpn_reserve() to the end of
	 * bgp_model_evpn_apply(): the reservations are set from the RDs of
	 * its final tree (tree_rds), whoever sets them, also a router-id
	 * change inside it, before the objects are made and read. Else from
	 * the objects, which are the tree's then.
	 */
	bool applying;
	struct mevpn_tree_rd *tree_rds;
	/*
	 * The VRF of the tree's underlay vrf entry at the last apply (empty: the
	 * default VRF, as before the first): its instance is the EVPN instance.
	 */
	char underlay_vrf[VRF_NAMSIZ];
	/* EVPN on in bgpd: the EVPN instance's evpn_model_domain */
	bool on;
	/* the apply of this commit turned it on: the full replay follows */
	bool went_on;
	/* the id of the last request to zebra */
	uint32_t replay_id;
	/*
	 * the id of the last full replay asked and not answered, or kept by
	 * zebra; 0: none. Only its DONE ends the full replay: an earlier one
	 * answers a request it replaced.
	 */
	uint32_t replay_all;
	/*
	 * zebra answered replay_all for an underlay bgpd left: the next full
	 * read of the underlay began after the request, its DONE (id 0)
	 * answers it.
	 */
	bool replay_all_moved;
	/* the retry of blocked objects after one got the index it waited for */
	struct event *t_retry;
	/*
	 * The full replay asked again after one whose kernel reads failed,
	 * and the interval before it. From the DONE of the incomplete one to
	 * that of a complete one it is not 0: what zebra owes is open while
	 * the retry waits, and while it is asked.
	 */
	struct event *t_replay_again;
	uint32_t replay_again_ms;
} mevpn;

/* The interval before a full replay follows an incomplete one: doubled up to the last. */
#define MEVPN_REPLAY_AGAIN_FIRST_MS 1000
#define MEVPN_REPLAY_AGAIN_MAX_MS   30000

/*
 * The instance of the VRF vrf that the model makes: the default instance
 * for the default VRF (vrf default), else the tenant's; NULL while none
 * runs. One that ends (bgp_delete()) runs no longer: what it held goes
 * with it, nothing is published into it or read from it as running.
 */
static struct bgp *mevpn_instance_of_vrf(const char *vrf)
{
	struct bgp *bgp;

	if (!strcmp(vrf, VRF_DEFAULT_NAME)) {
		bgp = bgp_get_default();
	} else {
		bgp = bgp_lookup_vrf_instance(vrf, true);
		if (bgp && CHECK_FLAG(bgp->vrf_flags, BGP_VRF_AUTO))
			bgp = NULL;
	}
	return bgp && !CHECK_FLAG(bgp->flags, BGP_FLAG_DELETE_IN_PROGRESS) ? bgp : NULL;
}

/* The VRF of the underlay at the last apply. */
static const char *mevpn_underlay_vrf(void)
{
	return mevpn.underlay_vrf[0] ? mevpn.underlay_vrf : VRF_DEFAULT_NAME;
}

/* The VRF of the underlay vrf of new (bgp_model_underlay()), the default VRF without one. */
static const char *mevpn_tree_underlay_vrf(const struct lyd_node *new)
{
	const struct lyd_node *vrf = new ? bgp_model_underlay(new) : NULL;

	return vrf ? bgp_model_tenant_vrf(vrf) : VRF_DEFAULT_NAME;
}

/*
 * The EVPN instance of a model bgpd: the instance of the underlay's VRF,
 * while it holds the EVPN role (bgp_get_evpn(), which the apply gives it).
 */
static struct bgp *mevpn_base(void)
{
	struct bgp *bgp = mevpn_instance_of_vrf(mevpn_underlay_vrf());

	return bgp && bgp == bgp_get_evpn() ? bgp : NULL;
}

static struct mevpn_bd *mevpn_find(vni_t vni)
{
	struct mevpn_bd key = { .vni = vni };

	if (!mevpn.inited)
		return NULL;
	return mevpn_bds_find(&mevpn.bds, &key);
}

/* The name bd has in every message about it. */
static void mevpn_bd_name(const struct mevpn_bd *bd, struct zapi_evpn_name *name)
{
	zapi_evpn_name_l2(name, bd->domain, bd->vpls, bd->tenant, bd->vni);
}

/*
 * The object name names, NULL for none. The object that has the VNI now is
 * another one where a part of its name differs: the message is of an
 * instance that ended, or of one this daemon's commit has not made yet.
 */
static struct mevpn_bd *mevpn_of_name(const struct zapi_evpn_name *name)
{
	struct mevpn_bd *bd = name->kind == ZAPI_EVPN_L2 ? mevpn_find(name->wire.vni) : NULL;
	struct zapi_evpn_name own;

	if (!bd)
		return NULL;
	mevpn_bd_name(bd, &own);
	return zapi_evpn_name_same(&own, name) ? bd : NULL;
}

/* The VNI of the EVPN instance that bd's object publishes through, NULL if none. */
static struct evpn_bd *mevpn_vpn(const struct mevpn_bd *bd, struct bgp **bgpp)
{
	struct bgp *bgp = mevpn_base();

	*bgpp = bgp;
	return bgp ? evpn_bd_lookup(bgp, bd->vni) : NULL;
}

/*
 * Where bd's binding acts: the EVPN instance (mevpn_base()) and bd's VNI
 * in it, each NULL where there is none. An entry of the binding resolves
 * it once, or takes it from a caller that holds both.
 */
struct mevpn_at {
	struct bgp *bgp;
	struct evpn_bd *vpn;
};

/* bd's VNI in the EVPN instance base. */
static struct mevpn_at mevpn_at_of(struct bgp *base, const struct mevpn_bd *bd)
{
	return (struct mevpn_at){
		.bgp = base,
		.vpn = base ? evpn_bd_lookup(base, bd->vni) : NULL,
	};
}

static bool mevpn_live(const struct mevpn_bd *bd)
{
	struct bgp *bgp;
	struct evpn_bd *vpn = mevpn_vpn(bd, &bgp);

	return vpn && evpn_bd_is_live(vpn);
}

/*
 * bd's VNI deleted: every local route withdrawn and every import
 * uninstalled, not live, still declared. For an object whose binding
 * ends, or that zebra binds wrongly; an object without its RD stays live
 * (mevpn_rd_leave()).
 */
static void mevpn_unpublish(struct mevpn_bd *bd, struct mevpn_at *at)
{
	if (!at->vpn || !evpn_bd_is_live(at->vpn))
		return;
	bgp_evpn_local_vni_del(at->bgp, bd->vni);
	/* a configured VNI stays, one the publish made goes (bgp_evpn_vni_zebra_gone()) */
	at->vpn = evpn_bd_lookup(at->bgp, bd->vni);
}

/*
 * A request that covers bd went out: it changes only dropped. It
 * compares no incarnation (mevpn_bind_current()): the request an entry
 * sends among its actions leaves the binding that entry changes.
 */
static void mevpn_bind_request(struct mevpn_bd *bd, enum bgp_evpn_bd_bind_input input)
{
	bd->bind.dropped = bgp_evpn_bd_bind_step(bd->bind, input).next.dropped;
}

/* the replay ids from here up are the test hook's, bgpd's own stay below */
#define MEVPN_REPLAY_ID_TEST 0xf0000000U

static uint32_t mevpn_next_id(void)
{
	if (++mevpn.replay_id >= MEVPN_REPLAY_ID_TEST)
		mevpn.replay_id = 1;
	return mevpn.replay_id;
}

/*
 * Ask for the full replay, where EVPN is on. It is asked even while an
 * earlier one is outstanding: zebra may have sent that one's adds before
 * the objects that hold them now were made (an earlier life of the default
 * instance dropped them), and zebra answers this one with a read that
 * begins after it came. So it covers every object held now: none is asked
 * alone, and what bgpd dropped of them before comes with it.
 */
static void mevpn_request_all(void)
{
	struct mevpn_ipvrf *ip;
	struct mevpn_bd *bd;

	/* this one replaces a full replay asked again after an incomplete one */
	event_cancel(&mevpn.t_replay_again);
	if (!mevpn.on || !bgp_zebra_evpn_connected())
		return;
	frr_each (mevpn_bds, &mevpn.bds, bd) {
		bd->replay_wanted = false;
		mevpn_bind_request(bd, BGP_EVPN_BD_IN_COVERED);
	}
	frr_each (mevpn_ipvrfs, &mevpn_ipvrfs_list, ip)
		ip->replay_wanted = false;
	/* what the replay before this one left out is this one's to say */
	if (mevpn_base())
		bgp_evpn_zebra_sync_forget(mevpn_base());
	mevpn.replay_all = mevpn_next_id();
	mevpn.replay_all_moved = false;
	bgp_zebra_evpn_replay_request(ZAPI_EVPN_REPLAY_ALL, NULL, mevpn.replay_all);
}

/*
 * Ask for the replay of bd: zebra answers with its add, MACs and
 * neighbors after every message it sent before, so what bgpd dropped of it
 * until now comes.
 */
static void mevpn_request_object(struct mevpn_bd *bd)
{
	struct zapi_evpn_name name;

	bd->replay_wanted = false;
	if (!mevpn.on || !bgp_zebra_evpn_connected())
		return;
	mevpn_bind_request(bd, BGP_EVPN_BD_IN_SENT);
	bd->replay_pending = mevpn_next_id();
	mevpn_bd_name(bd, &name);
	bgp_zebra_evpn_replay_request(ZAPI_EVPN_REPLAY_INSTANCE, &name, bd->replay_pending);
}

static const char *mevpn_reason_text(enum mevpn_reason reason)
{
	switch (reason) {
	case MEVPN_OK:
		break;
	case MEVPN_WRONG_VRF:
		return "wrong VRF";
	case MEVPN_SVI_OUTSIDE:
		return "SVI outside its VRF";
	case MEVPN_NO_TENANT_VRF:
		return "no tenant VRF";
	case MEVPN_RD_CONFLICT:
		return "RD conflict";
	}
	return "none";
}

/*
 * bd is kept apart for reason (MEVPN_OK: no longer): one warning per change.
 * An SVI outside of the VRF passes on the way of the VRF and its SVIs, the log
 * says what comes of it.
 */
static void mevpn_reason_set(struct mevpn_bd *bd, enum mevpn_reason reason)
{
	bd->reason = reason;
	if (reason == MEVPN_SVI_OUTSIDE || bd->logged == reason)
		return;
	if (reason == MEVPN_OK && bd->logged == MEVPN_NO_TENANT_VRF)
		zlog_info("EVPN: vpls %s VNI %u is not published without its tenant any more",
			  bd->vpls, bd->vni);
	else if (reason == MEVPN_OK)
		zlog_info("EVPN: vpls %s VNI %u: %s is gone, it may go live", bd->vpls, bd->vni,
			  mevpn_reason_text(bd->logged));
	else if (reason == MEVPN_NO_TENANT_VRF)
		zlog_warn("EVPN: vpls %s VNI %u is published without its tenant: %s", bd->vpls,
			  bd->vni, bd->detail);
	else
		zlog_warn("EVPN: vpls %s VNI %u is not published: %s", bd->vpls, bd->vni,
			  bd->detail);
	bd->logged = reason;
}

/* bd holds the index its RD uses, or its RD uses none. */
static bool mevpn_rd_holds(const struct mevpn_bd *bd)
{
	return !bd->want_index || bd->claim == bd->want_index;
}

/* zebra's last add of bd's VNI holds: the binding is present, held or incompatible. */
static bool mevpn_observed(const struct mevpn_bd *bd)
{
	return bd->bind.bind == BGP_EVPN_BD_PRESENT || bd->bind.bind == BGP_EVPN_BD_HELD ||
	       bd->bind.bind == BGP_EVPN_BD_INCOMPATIBLE;
}

/*
 * The VRF zebra has under the number vrf_id now, NULL: none. One that
 * zebra took back is none, also while lib still has it.
 */
static const struct vrf *mevpn_vrf_of(vrf_id_t vrf_id)
{
	struct vrf *vrf = vrf_lookup_by_id(vrf_id);

	return vrf_is_enabled(vrf) ? vrf : NULL;
}

/* vrf_id is the number of bd's VRF now. */
static bool mevpn_vrf_is_own(const struct mevpn_bd *bd, vrf_id_t vrf_id)
{
	const struct vrf *vrf = mevpn_vrf_of(vrf_id);

	return vrf && !strcmp(vrf->name, bd->vrf);
}

/*
 * The verdict on the SVI of zebra's last add of bd, from the VRFs zebra has
 * now. The name of a configured VRF is known without the VRF: it is not
 * asked.
 */
static enum bgp_evpn_bd_svi mevpn_svi(const struct mevpn_bd *bd)
{
	const struct vrf *vrf = mevpn_vrf_of(bd->tenant_vrf_id);
	struct bgp_evpn_bd_svi_in in = {
		.svi = bd->svi_ifindex,
		.vrf_id = bd->tenant_vrf_id,
		.vrf = vrf ? vrf->name : NULL,
		.own = bd->vrf,
		.own_there = vrf_is_enabled(vrf_lookup_by_name(bd->vrf)),
	};

	return bgp_evpn_bd_svi_judge(&in);
}

/*
 * The reason shown of bd: the binding first (an object zebra binds into
 * another VRF is not live), then the RD (an object without it is live and
 * originates nothing), then the tenant's VRF (an object without it is live
 * and linked to no IP-VRF). With its detail.
 */
static enum mevpn_reason mevpn_reason_of(struct mevpn_bd *bd)
{
	const struct vrf *vrf;

	if (bd->bind.bind == BGP_EVPN_BD_INCOMPATIBLE || bd->bind.bind == BGP_EVPN_BD_HELD) {
		vrf = mevpn_vrf_of(bd->tenant_vrf_id);
		snprintfrr(bd->detail, sizeof(bd->detail),
			   "its SVI is in VRF %s, the tenant's VRF is %s",
			   vrf ? vrf->name : "unknown", bd->vrf);
		return bd->bind.bind == BGP_EVPN_BD_HELD ? MEVPN_SVI_OUTSIDE : MEVPN_WRONG_VRF;
	}
	if (!mevpn_rd_holds(bd)) {
		snprintfrr(bd->detail, sizeof(bd->detail), "its RD %s is held by %s",
			   bd->conflict_rd, bd->conflict_holder);
		return MEVPN_RD_CONFLICT;
	}
	if (bgp_evpn_bd_bind_published(bd->bind.bind) && mevpn_svi(bd) == BGP_EVPN_BD_SVI_AWAY) {
		snprintfrr(bd->detail, sizeof(bd->detail), "the tenant's VRF %s is missing",
			   bd->vrf);
		return MEVPN_NO_TENANT_VRF;
	}
	bd->detail[0] = '\0';
	return MEVPN_OK;
}

/* the incarnation of the VNI at, 0: none */
static uint64_t mevpn_incarnation(const struct mevpn_at *at)
{
	return at->vpn ? at->vpn->incarnation : 0;
}

/* The time of bd's held binding is over, see mevpn_bind_do(). */
static void mevpn_held_over(struct event *event);

/*
 * The one place that stores the value of bd's binding, so that the time of
 * a held one starts on the way in and stops on every way out.
 */
static void mevpn_bind_store(struct mevpn_bd *bd, struct bgp_evpn_bd_bind_state next)
{
	switch (bgp_evpn_bd_bind_time(bd->bind.bind, next.bind)) {
	case BGP_EVPN_BD_TIME_KEEP:
		break;
	case BGP_EVPN_BD_TIME_START:
		event_add_timer(bm->master, mevpn_held_over, bd, BGP_EVPN_BD_HELD_SECS,
				&bd->t_held);
		break;
	case BGP_EVPN_BD_TIME_STOP:
		event_cancel(&bd->t_held);
		break;
	}
	bd->bind = next;
}

/* What bgpd told zebra of bd so far is over, under the name bd was told by. */
static void mevpn_recall(const struct mevpn_bd *bd)
{
	struct zapi_evpn_name name;

	mevpn_bd_name(bd, &name);
	bgp_zebra_evpn_remote_end(&name);
}

/*
 * The first part of every entry of bd's binding: a VNI of the EVPN
 * instance that is not the one the binding describes (that one ended
 * with its instance, a new one was made) makes it absent, with nothing
 * to withdraw. What zebra was told from the one that ended is recalled,
 * before anything is published from the new one. Returns the binding
 * before.
 */
static enum bgp_evpn_bd_bind mevpn_bind_current(struct mevpn_bd *bd, const struct mevpn_at *at)
{
	enum bgp_evpn_bd_bind was = bd->bind.bind;
	uint64_t now = mevpn_incarnation(at);

	if (bd->incarnation != now) {
		struct bgp_evpn_bd_bind_out out =
			bgp_evpn_bd_bind_step(bd->bind, BGP_EVPN_BD_IN_NEW_INCARNATION);

		mevpn_bind_store(bd, out.next);
		bd->incarnation = now;
		/* the one action it can have */
		if (out.n) {
			assert(out.actions[0] == BGP_EVPN_BD_DO_RECALL);
			mevpn_recall(bd);
		}
	}
	return was;
}

/* Whether the shown reason follows input: where it follows zebra's messages and the evaluations. */
static bool mevpn_bind_shows(enum bgp_evpn_bd_bind_input input, enum bgp_evpn_bd_bind was,
			     enum bgp_evpn_bd_bind now)
{
	switch (input) {
	case BGP_EVPN_BD_IN_ADD_COMPATIBLE:
	case BGP_EVPN_BD_IN_ADD_DOUBT:
	case BGP_EVPN_BD_IN_ADD_INCOMPATIBLE:
	case BGP_EVPN_BD_IN_DEL:
	case BGP_EVPN_BD_IN_REVALIDATE_COMPATIBLE:
	case BGP_EVPN_BD_IN_REVALIDATE_DOUBT:
	case BGP_EVPN_BD_IN_REVALIDATE_INCOMPATIBLE:
	case BGP_EVPN_BD_IN_TIME_OVER:
		return true;
	case BGP_EVPN_BD_IN_SYNC_COMPLETE:
	case BGP_EVPN_BD_IN_SYNC_INCOMPLETE:
		/* the VNI is gone with the old zebra, as at zebra's delete */
		if (was == BGP_EVPN_BD_STALE && now == BGP_EVPN_BD_ABSENT)
			return true;
		break;
	case BGP_EVPN_BD_IN_RETIRE:
		/* the object ends: it shows nothing more */
		return false;
	case BGP_EVPN_BD_IN_MADE:
	case BGP_EVPN_BD_IN_ZEBRA_UP:
	case BGP_EVPN_BD_IN_SENT:
	case BGP_EVPN_BD_IN_COVERED:
	case BGP_EVPN_BD_IN_NEW_INCARNATION:
		break;
	}
	/* an observation that went also takes the word about its SVI */
	return (was == BGP_EVPN_BD_INCOMPATIBLE || was == BGP_EVPN_BD_HELD) && now != was;
}

/* bd freed with its VNI, see mevpn_retire() */
static void mevpn_free(struct mevpn_bd *bd, const struct mevpn_at *at);

/*
 * One input of bd's binding after mevpn_bind_current() (was: the binding
 * before it), where at says: the step, the reason shown, then the actions
 * in their order, which read the new binding. The return value is the
 * publish's.
 */
static int mevpn_bind_do(struct mevpn_bd *bd, enum bgp_evpn_bd_bind_input input,
			 enum bgp_evpn_bd_bind was, struct mevpn_at *at)
{
	struct bgp_evpn_bd_bind_out out = bgp_evpn_bd_bind_step(bd->bind, input);
	int ret = 0;

	assert(!out.refused);
	mevpn_bind_store(bd, out.next);
	if (mevpn_bind_shows(input, was, bd->bind.bind))
		mevpn_reason_set(bd, mevpn_reason_of(bd));
	for (int k = 0; k < out.n; k++) {
		switch (out.actions[k]) {
		case BGP_EVPN_BD_DO_PUBLISH:
			ret = bgp_evpn_local_vni_add(at->bgp, bd->vni, &bd->vtep, bd->tenant_vrf_id,
						     bd->mcast_grp, bd->svi_ifindex);
			/* a publish without a VNI makes it */
			if (!at->vpn && at->bgp)
				at->vpn = evpn_bd_lookup(at->bgp, bd->vni);
			/* the VNI the publish made is the one the binding describes */
			bd->incarnation = mevpn_incarnation(at);
			break;
		case BGP_EVPN_BD_DO_REINSTALL:
			if (at->vpn && evpn_bd_is_live(at->vpn))
				bgp_evpn_vni_zebra_replay(at->bgp, at->vpn);
			break;
		case BGP_EVPN_BD_DO_UNPUBLISH:
			mevpn_unpublish(bd, at);
			break;
		case BGP_EVPN_BD_DO_RECALL:
			mevpn_recall(bd);
			break;
		case BGP_EVPN_BD_DO_ASK:
			mevpn_request_object(bd);
			break;
		case BGP_EVPN_BD_DO_WANT:
			bd->replay_wanted = true;
			break;
		case BGP_EVPN_BD_DO_SWEEP_COMPLETE:
		case BGP_EVPN_BD_DO_SWEEP_INCOMPLETE:
			if (at->vpn)
				bgp_evpn_vni_zebra_sweep(at->bgp, at->vpn,
							 out.actions[k] ==
								 BGP_EVPN_BD_DO_SWEEP_COMPLETE);
			break;
		case BGP_EVPN_BD_DO_FREE:
			mevpn_free(bd, at);
			return ret;
		}
	}
	bd->incarnation = mevpn_incarnation(at);
	return ret;
}

/* One input of bd's binding that carries no observation, where at says. */
static int mevpn_bind(struct mevpn_bd *bd, enum bgp_evpn_bd_bind_input input, struct mevpn_at *at)
{
	enum bgp_evpn_bd_bind was = mevpn_bind_current(bd, at);

	return mevpn_bind_do(bd, input, was, at);
}

static void mevpn_held_over(struct event *event)
{
	struct mevpn_bd *bd = EVENT_ARG(event);
	struct mevpn_at at;

	/*
	 * Without zebra nobody can say that the SVI is back. The time does not
	 * run again: the next connection makes the binding stale.
	 */
	if (!bgp_zebra_evpn_connected())
		return;
	at = mevpn_at_of(mevpn_base(), bd);
	mevpn_bind(bd, BGP_EVPN_BD_IN_TIME_OVER, &at);
}

/*
 * bd's observation checked again where what it names may have changed (a
 * commit, a VRF there or gone, the retry, the router-id): a binding
 * present, held or incompatible follows it. An incompatible one that fits
 * now wants its replay, so that zebra's add comes again. An RD conflict
 * keeps the object live (mevpn_rd_leave()). It acts where at says.
 */
static void mevpn_evaluate(struct mevpn_bd *bd, struct mevpn_at *at)
{
	enum bgp_evpn_bd_bind was = mevpn_bind_current(bd, at);

	mevpn_bind_do(bd,
		      bgp_evpn_bd_svi_input(mevpn_observed(bd) ? mevpn_svi(bd)
							       : BGP_EVPN_BD_SVI_FITS,
					    false),
		      was, at);
}

/* ------------------------------------------------------------------ */
/* the RD indexes                                                     */
/* ------------------------------------------------------------------ */

static const char *mevpn_holder_text(const struct bgp_rd_index_holder *h, char *buf, size_t size)
{
	const struct mevpn_ipvrf *ip;
	const struct mevpn_bd *other;

	switch (h->kind) {
	case BGP_RD_INDEX_INSTANCE:
		snprintfrr(buf, size, "the instance %s",
			   ((const struct bgp *)h->object)->name_pretty);
		break;
	case BGP_RD_INDEX_VNI:
		snprintfrr(buf, size, "VNI %u", ((const struct evpn_bd *)h->object)->vni);
		break;
	case BGP_RD_INDEX_ES_FRAG:
		snprintfrr(buf, size, "an ES fragment");
		break;
	case BGP_RD_INDEX_TREE:
		other = h->object;
		snprintfrr(buf, size, "vpls %s", other->vpls);
		break;
	case BGP_RD_INDEX_TREE_IPVRF:
		ip = h->object;
		snprintfrr(buf, size, "the IP-VRF of vrf %s", ip->tenant);
		break;
	case BGP_RD_INDEX_TEST:
		snprintfrr(buf, size, "a test holder");
		break;
	case BGP_RD_INDEX_KIND_MAX:
		snprintfrr(buf, size, "an unknown holder");
		break;
	}
	return buf;
}

/*
 * The index an RD uses with the router-id router_id, 0: none: an auto
 * RD's want_index, or the number of a configured type-1 RD that is
 * router-id:index. A bridge domain and an IP-VRF alike.
 */
static uint16_t mevpn_rd_index_of(bool rd_auto, uint16_t want_index, const struct prefix_rd *prd,
				  struct in_addr router_id)
{
	if (rd_auto)
		return want_index;
	/* a configured type-1 RD that is router-id:index reserves the index */
	if (prd->val[0] == 0 && prd->val[1] == RD_TYPE_IP && router_id.s_addr &&
	    !memcmp(&prd->val[2], &router_id, sizeof(router_id)))
		return (prd->val[6] << 8) | prd->val[7];
	return 0;
}

/* The index bd's RD uses with the router-id router_id, 0: none. */
static uint16_t mevpn_index_of(const struct mevpn_bd *bd, struct in_addr router_id)
{
	return mevpn_rd_index_of(bd->rd_auto, bd->want_index, &bd->prd, router_id);
}

/* bd gives its index back, and waits for none. */
static void mevpn_claim_release(struct mevpn_bd *bd)
{
	uint16_t index = bd->claim;

	bd->claim = 0;
	bgp_rd_index_release(index, bd);
}

/* ip gives its index back, and waits for none. */
static void mevpn_ipvrf_claim_release(struct mevpn_ipvrf *ip)
{
	uint16_t index = ip->claim;

	ip->claim = 0;
	bgp_rd_index_release(index, ip);
}

/*
 * object claims want for its claim; false: another holder has it, its RD
 * and the holder written into crd and holder_text, and object waits for
 * it in the index owner (its grant: mevpn_bd_index_granted(),
 * mevpn_ipvrf_index_granted()). A bridge domain and an IP-VRF alike.
 */
static bool mevpn_claim_take_of(void *object, enum bgp_rd_index_kind kind, uint16_t want,
				uint16_t *claim, struct in_addr router_id, char *crd,
				size_t crd_size, char *holder_text, size_t holder_size)
{
	const struct bgp_rd_index_holder *holder;
	struct prefix_rd prd;

	if (!want || *claim == want)
		return true;
	holder = bgp_rd_index_claim(want, kind, object);
	if (!holder) {
		*claim = want;
		crd[0] = '\0';
		holder_text[0] = '\0';
		return true;
	}
	form_auto_rd(router_id, want, &prd);
	prefix_rd2str(&prd, crd, crd_size, ASNOTATION_PLAIN);
	mevpn_holder_text(holder, holder_text, holder_size);
	return false;
}

/* bd claims want_index; false: another holder has it (shown). */
static bool mevpn_claim_take(struct mevpn_bd *bd, struct in_addr router_id)
{
	return mevpn_claim_take_of(bd, BGP_RD_INDEX_TREE, bd->want_index, &bd->claim, router_id,
				   bd->conflict_rd, sizeof(bd->conflict_rd), bd->conflict_holder,
				   sizeof(bd->conflict_holder));
}

/* ip claims its want_index; false: another holder has it (shown). */
static bool mevpn_ipvrf_claim_take(struct mevpn_ipvrf *ip, struct in_addr router_id)
{
	return mevpn_claim_take_of(ip, BGP_RD_INDEX_TREE_IPVRF, ip->want_index, &ip->claim,
				   router_id, ip->conflict_rd, sizeof(ip->conflict_rd),
				   ip->conflict_holder, sizeof(ip->conflict_holder));
}

/*
 * The object of the tree with a configured RD that holds index gives it
 * back: an automatic RD of the tree wants it. Any other holder keeps it.
 */
static void mevpn_configured_rd_yields(uint16_t index)
{
	const struct bgp_rd_index_holder *holder = bgp_rd_index_holder(index);
	struct mevpn_ipvrf *ip;
	struct mevpn_bd *bd;

	if (!holder)
		return;
	if (holder->kind == BGP_RD_INDEX_TREE) {
		frr_each (mevpn_bds, &mevpn.bds, bd)
			if (bd == holder->object) {
				if (!bd->rd_auto)
					mevpn_claim_release(bd);
				return;
			}
	} else if (holder->kind == BGP_RD_INDEX_TREE_IPVRF) {
		frr_each (mevpn_ipvrfs, &mevpn_ipvrfs_list, ip)
			if (ip == holder->object) {
				if (!ip->rd_auto)
					mevpn_ipvrf_claim_release(ip);
				return;
			}
	}
}

/*
 * The reservations set whole, the waiters not served yet
 * (bgp_rd_index_reserve_end()): the indexes the RDs of the final tree use
 * with the router-id router_id. While an apply runs, the RDs of its tree;
 * else the objects', whose configured RDs' want_index follows router_id.
 */
static void mevpn_reserve_begin(struct in_addr router_id)
{
	const struct mevpn_tree_rd *t;
	struct mevpn_ipvrf *ip;
	struct mevpn_bd *bd;

	bgp_rd_index_reserve_begin();
	if (mevpn.applying) {
		darr_foreach_p (mevpn.tree_rds, t)
			bgp_rd_index_reserve(
				mevpn_rd_index_of(t->rd_auto, t->want_index, &t->prd, router_id));
		return;
	}
	frr_each (mevpn_bds, &mevpn.bds, bd)
		bgp_rd_index_reserve(mevpn_index_of(bd, router_id));
	frr_each (mevpn_ipvrfs, &mevpn_ipvrfs_list, ip)
		bgp_rd_index_reserve(
			mevpn_rd_index_of(ip->rd_auto, ip->want_index, &ip->prd, router_id));
}

/* The apply ends: its objects are made and read, the reservations' source again. */
static void mevpn_apply_end(void)
{
	mevpn.applying = false;
	darr_free(mevpn.tree_rds);
}

/*
 * The claims of every object to the indexes their RDs use now: first
 * every claim that changes is given back (a swap of indexes between two
 * objects never meets itself), then each object claims (an object whose
 * index another holder has is blocked, and waits for it). An auto RD's
 * VNI takes the claim as its rd_id, from which bgp_evpn_derive_auto_rd()
 * derives it. The IP-VRFs in the same two rounds: an index that moves
 * between a bridge domain and an IP-VRF is released first. An IP-VRF's
 * auto RD reads its claim (bgp_model_evpn_vrf_rd_index()). A blocked
 * object's wait is given up and taken again, for the index it wants now.
 *
 * Two objects of the tree want one index only where a configured RD is
 * router-id:index of an automatic RD with the router ID of zebra (the
 * commit rules refuse every other case). The automatic RD has the index
 * and the configured one is in RD conflict, whichever came first: the
 * automatic RDs claim before the configured ones and take the index from
 * a configured RD that holds it. So which object is in conflict follows
 * from the tree and the router ID alone, the same after a restart of
 * bgpd, whether it heard the router ID before the tree or after.
 *
 * The reservations are set again here, from the final tree
 * (mevpn_reserve_begin()): a configured RD that stops being
 * router-id:index (a router-id change) reserves its index no longer, so a
 * waiter for any index may get it.
 */
static void mevpn_claims(struct bgp *base)
{
	struct in_addr router_id = base->router_id;
	struct mevpn_ipvrf *ip;
	struct mevpn_bd *bd;

	/* a configured RD wants its index while it is router-id:index */
	frr_each (mevpn_bds, &mevpn.bds, bd)
		if (!bd->rd_auto)
			bd->want_index = mevpn_index_of(bd, router_id);
	frr_each (mevpn_ipvrfs, &mevpn_ipvrfs_list, ip)
		if (!ip->rd_auto)
			ip->want_index = mevpn_rd_index_of(false, 0, &ip->prd, router_id);
	/* the reservations whole before any index is given back */
	mevpn_reserve_begin(router_id);
	/* one that wants no index holds none and waits for none */
	frr_each (mevpn_bds, &mevpn.bds, bd)
		if (bd->claim != bd->want_index || !bd->want_index)
			mevpn_claim_release(bd);
	frr_each (mevpn_ipvrfs, &mevpn_ipvrfs_list, ip)
		if (ip->claim != ip->want_index || !ip->want_index)
			mevpn_ipvrf_claim_release(ip);
	frr_each (mevpn_bds, &mevpn.bds, bd) {
		if (!bd->rd_auto)
			continue;
		if (bd->want_index && bd->claim != bd->want_index)
			mevpn_configured_rd_yields(bd->want_index);
		mevpn_claim_take(bd, router_id);
	}
	frr_each (mevpn_ipvrfs, &mevpn_ipvrfs_list, ip) {
		if (!ip->rd_auto)
			continue;
		if (ip->want_index && ip->claim != ip->want_index)
			mevpn_configured_rd_yields(ip->want_index);
		mevpn_ipvrf_claim_take(ip, router_id);
	}
	frr_each (mevpn_bds, &mevpn.bds, bd)
		if (!bd->rd_auto)
			mevpn_claim_take(bd, router_id);
	frr_each (mevpn_ipvrfs, &mevpn_ipvrfs_list, ip)
		if (!ip->rd_auto)
			mevpn_ipvrf_claim_take(ip, router_id);
	bgp_rd_index_reserve_end();
}

/*
 * Before bd's VNI takes the RD its claim gives: a live VNI that loses its
 * RD stops originating, every route it originates (MAC/IP, IMET, EAD per
 * EVI) withdrawn under the RD it had. It stays live: it keeps what it
 * imported and goes on importing, and keeps its local routes in its own
 * tables. Then an auto RD's VNI takes the claim as its index. prd_was is
 * the VNI's RD before, for mevpn_rd_enter().
 */
static void mevpn_rd_leave(struct bgp *base, struct mevpn_bd *bd, struct evpn_bd *vpn,
			   struct prefix_rd *prd_was)
{
	*prd_was = vpn->evi->prd;
	if (bd->rd_held && !mevpn_rd_holds(bd) && evpn_bd_is_live(vpn))
		bgp_evpn_handle_rd_change(base, vpn, 1);
	if (bd->rd_auto)
		vpn->evi->rd_id = bd->claim;
}

/*
 * After bd's VNI took its RD (the policy apply derives an auto RD and
 * moves the routes of a live VNI to a changed RD): a live VNI that gets
 * its RD back under the same value advertises its local routes under it.
 */
static void mevpn_rd_enter(struct bgp *base, struct mevpn_bd *bd, struct evpn_bd *vpn,
			   const struct prefix_rd *prd_was)
{
	bool holds = mevpn_rd_holds(bd);

	if (!bd->rd_held && holds && evpn_bd_is_live(vpn) &&
	    !memcmp(prd_was->val, vpn->evi->prd.val, sizeof(prd_was->val)))
		bgp_evpn_handle_rd_change(base, vpn, 0);
	bd->rd_held = holds;
}

/*
 * bd's VNI follows its claim outside of a commit (a grant of its index, a
 * router-id change): the RD it originates under left, derived and moved
 * with the VNI's own settings, entered.
 */
static void mevpn_rd_bind(struct bgp *base, struct mevpn_bd *bd)
{
	struct evpn_bd *vpn = evpn_bd_lookup(base, bd->vni);
	struct bgp_evpn_vni_want want;
	struct prefix_rd prd_was;

	if (!vpn) {
		bd->rd_held = mevpn_rd_holds(bd);
		return;
	}
	mevpn_rd_leave(base, bd, vpn, &prd_was);
	bgp_evpn_vni_want_get(vpn, &want);
	bgp_evpn_vni_policy_apply(base, vpn, &want);
	bgp_evpn_vni_want_fini(&want);
	mevpn_rd_enter(base, bd, vpn, &prd_was);
}

/* ------------------------------------------------------------------ */
/* the IP-VRFs: identities and publication                            */
/* ------------------------------------------------------------------ */

static struct mevpn_ipvrf *mevpn_ipvrf_find(const char *vrf)
{
	struct mevpn_ipvrf key = {};

	if (!mevpn.inited || !vrf)
		return NULL;
	strlcpy(key.vrf, vrf, sizeof(key.vrf));
	return mevpn_ipvrfs_find(&mevpn_ipvrfs_list, &key);
}

/* The name ip has in every message about it: its entry is the vrf entry. */
static void mevpn_ipvrf_name(const struct mevpn_ipvrf *ip, struct zapi_evpn_name *name)
{
	zapi_evpn_name_l3(name, ip->domain, ip->tenant, ip->l3vni);
}

/* The IP-VRF name names, NULL for none, as mevpn_of_name(). */
static struct mevpn_ipvrf *mevpn_ipvrf_of_name(const struct zapi_evpn_name *name)
{
	struct mevpn_ipvrf key = { .l3vni = name->wire.vni }, *ip;
	struct zapi_evpn_name own;

	if (!mevpn.inited || name->kind != ZAPI_EVPN_L3)
		return NULL;
	for (ip = mevpn_ipvrfs_l3vni_find_gteq(&mevpn_ipvrfs_by_l3vni, &key);
	     ip && ip->l3vni == key.l3vni;
	     ip = mevpn_ipvrfs_l3vni_next(&mevpn_ipvrfs_by_l3vni, ip)) {
		mevpn_ipvrf_name(ip, &own);
		if (zapi_evpn_name_same(&own, name))
			return ip;
	}
	return NULL;
}

/*
 * The instance of ip's VRF, which the model makes: the default instance
 * for the default VRF (vrf default), else the tenant's; NULL while none
 * runs. The inverse of mevpn_ipvrf_of().
 */
static struct bgp *mevpn_ipvrf_instance(const struct mevpn_ipvrf *ip)
{
	return mevpn_instance_of_vrf(ip->vrf);
}

/*
 * The IP-VRF of the instance bgp: the one of the default VRF's name for
 * the default instance, the one of its VRF's name for a tenant's, none
 * for a view; NULL where the tree declares none. Every lookup of an
 * instance's IP-VRF goes through here: the default instance has no name.
 */
static struct mevpn_ipvrf *mevpn_ipvrf_of(const struct bgp *bgp)
{
	if (bgp->inst_type == BGP_INSTANCE_TYPE_DEFAULT)
		return mevpn_ipvrf_find(VRF_DEFAULT_NAME);
	if (bgp->inst_type == BGP_INSTANCE_TYPE_VRF)
		return mevpn_ipvrf_find(bgp->name);
	return NULL;
}

/*
 * bgp_vrf runs as its IP-VRF's instance: mevpn_instance_of_vrf() of its
 * VRF's name for an instance at hand, without a walk of the instances.
 */
static bool mevpn_ipvrf_instance_runs(const struct bgp *bgp_vrf)
{
	return !CHECK_FLAG(bgp_vrf->vrf_flags, BGP_VRF_AUTO) &&
	       !CHECK_FLAG(bgp_vrf->flags, BGP_FLAG_DELETE_IN_PROGRESS);
}

/*
 * Where an IP-VRF's binding acts: its tenant instance
 * (mevpn_ipvrf_instance()), NULL while none runs. An entry of the binding
 * resolves it once, or takes it from a caller that holds it.
 */
struct mevpn_ipvrf_at {
	struct bgp *bgp_vrf;
};

/* ip holds the index its RD uses, or its RD uses none. */
static bool mevpn_ipvrf_rd_holds(const struct mevpn_ipvrf *ip)
{
	return !ip->want_index || ip->claim == ip->want_index;
}

/* ip's tenant instance takes the claim as the index its auto RD is derived from. */
static void mevpn_ipvrf_rd_follow(struct mevpn_ipvrf *ip)
{
	ip->rd_index = ip->claim;
}

/* ip holds the index its RD uses and its auto RD is derived from it. */
static bool mevpn_ipvrf_rd_derived(const struct mevpn_ipvrf *ip)
{
	return mevpn_ipvrf_rd_holds(ip) && (!ip->rd_auto || ip->rd_index == ip->claim);
}

/*
 * Before the tenant instance of ip takes the RD the claim gives: a live
 * L3VNI whose IP-VRF loses its RD stops originating, its IP prefix routes
 * withdrawn under the RD it had. It stays published: it keeps what it
 * imported and goes on importing. Then the instance follows the claim.
 * A VRF without an L3VNI has no route under its RD: its auto RD is derived
 * from the claim here, the policy apply moves only the routes of a VRF
 * with one. prd_was is the VRF's RD before, for mevpn_ipvrf_rd_enter().
 */
static void mevpn_ipvrf_rd_leave(struct mevpn_ipvrf *ip, struct bgp *bgp_vrf,
				 struct prefix_rd *prd_was)
{
	*prd_was = bgp_vrf->vrf_prd;
	if (ip->rd_held && !mevpn_ipvrf_rd_holds(ip) && is_l3vni_live(bgp_vrf))
		bgp_evpn_handle_vrf_rd_change(bgp_vrf, 1);
	mevpn_ipvrf_rd_follow(ip);
	if (!bgp_vrf->l3vni)
		bgp_evpn_derive_auto_rd_for_vrf(bgp_vrf);
}

/*
 * After the instance took its RD (the policy apply derives an auto RD and
 * moves the routes of a VRF with an L3VNI to a changed RD): a live L3VNI
 * whose IP-VRF gets its RD back under the same value originates its IP
 * prefix routes under it.
 */
static void mevpn_ipvrf_rd_enter(struct mevpn_ipvrf *ip, struct bgp *bgp_vrf,
				 const struct prefix_rd *prd_was)
{
	bool holds = mevpn_ipvrf_rd_holds(ip);

	if (!ip->rd_held && holds && is_l3vni_live(bgp_vrf) &&
	    !memcmp(prd_was->val, bgp_vrf->vrf_prd.val, sizeof(prd_was->val)))
		bgp_evpn_handle_vrf_rd_change(bgp_vrf, 0);
	ip->rd_held = holds;
}

/* What ip shows as the reason it originates nothing, of what bgpd holds: its RD's index. */
static enum mevpn_reason mevpn_ipvrf_check(struct mevpn_ipvrf *ip)
{
	if (!mevpn_ipvrf_rd_holds(ip)) {
		snprintfrr(ip->detail, sizeof(ip->detail), "its RD %s is held by %s",
			   ip->conflict_rd, ip->conflict_holder);
		return MEVPN_RD_CONFLICT;
	}
	ip->detail[0] = '\0';
	return MEVPN_OK;
}

/* ip is kept apart for reason (MEVPN_OK: no longer): one log line per change. */
static void mevpn_ipvrf_reason_set(struct mevpn_ipvrf *ip, enum mevpn_reason reason)
{
	if (ip->reason == reason)
		return;
	if (reason == MEVPN_OK)
		zlog_info("EVPN: the IP-VRF of vrf %s (L3VNI %u): %s is gone, it may be published",
			  ip->tenant, ip->l3vni, mevpn_reason_text(ip->reason));
	else
		zlog_warn("EVPN: the IP-VRF of vrf %s (L3VNI %u) is not published: %s", ip->tenant,
			  ip->l3vni, ip->detail);
	ip->reason = reason;
}

/* zebra's observation names the VRF of ip's instance: it can be published there. */
static bool mevpn_ipvrf_fits(const struct mevpn_ipvrf *ip, const struct mevpn_ipvrf_at *at)
{
	return at->bgp_vrf && at->bgp_vrf->vrf_id != VRF_UNKNOWN &&
	       at->bgp_vrf->vrf_id == ip->vrf_id;
}

/*
 * ip published from zebra's observation, which fits: the tenant instance
 * takes the L3VNI, its RD is derived, its routes are originated (none
 * while it has no RD, bgp_evpn_vrf_held_rd()) and its imports installed.
 * The L3 attributes of the RT-2 follow rt2-irb-model send of the tree, so
 * the tree's value goes where zebra's filter went.
 * The add finds its instance by the VRF id and makes one where it finds
 * none: it is called only where that id leads to ip's instance. Whether
 * the instance has the L3VNI from it.
 */
static bool mevpn_ipvrf_publish(struct mevpn_ipvrf *ip, const struct mevpn_ipvrf_at *at)
{
	if (bgp_lookup_by_vrf_id(ip->vrf_id) != at->bgp_vrf)
		return false;
	return bgp_evpn_local_l3vni_add(ip->l3vni, ip->vrf_id, &ip->svi_rmac, &ip->vrr_rmac,
					&ip->originator, ip->asymmetric, ip->svi_ifindex,
					ip->is_anycast_mac) == 0;
}

/* The debug line of an L3VNI that the echo of the full replay ends. */
static void mevpn_l3vni_gone_log(const struct bgp *bgp_vrf)
{
	if (bgp_debug_zebra(NULL))
		zlog_debug("L3VNI %u of %s gone with the old zebra", bgp_vrf->l3vni,
			   bgp_vrf->name_pretty);
}

/* One step of ip's binding, its actions the caller's. */
static struct bgp_evpn_link_bind_out mevpn_ipvrf_bind_step(struct mevpn_ipvrf *ip,
							   enum bgp_evpn_link_bind_input input)
{
	struct bgp_evpn_link_bind_out out = bgp_evpn_link_bind_step(ip->bind, input);

	assert(!out.refused);
	ip->bind = out.next;
	return out;
}

/* the generation of the instance at, 0: none */
static uint64_t mevpn_ipvrf_incarnation(const struct mevpn_ipvrf_at *at)
{
	return at->bgp_vrf ? at->bgp_vrf->generation : 0;
}

/*
 * The first part of every entry of ip's binding that has its instance: an
 * instance that is not the one the binding is published in (that one
 * ended) holds nothing of it. zebra's observation stays, it names a VRF.
 * zebra's connect and the end of a replay do without: they change nothing
 * the instance has, and the next entry finds the same.
 */
static void mevpn_ipvrf_bind_current(struct mevpn_ipvrf *ip, const struct mevpn_ipvrf_at *at)
{
	uint64_t now = mevpn_ipvrf_incarnation(at);

	if (ip->incarnation == now)
		return;
	mevpn_ipvrf_bind_step(ip, BGP_EVPN_LINK_IN_NEW_INCARNATION);
	ip->incarnation = now;
}

/* ip freed, see mevpn_ipvrf_retire() */
static void mevpn_ipvrf_free(struct mevpn_ipvrf *ip, const struct mevpn_ipvrf_at *at);

/*
 * One input of ip's binding after mevpn_ipvrf_bind_current(), where at
 * says: the step, then its actions in their order. The outcome of an add
 * or a delete is stepped at once: the binding is a publication exactly
 * while the instance holds the L3VNI. The return value is the delete's, 0
 * without one.
 */
static int mevpn_ipvrf_bind_do(struct mevpn_ipvrf *ip, enum bgp_evpn_link_bind_input input,
			       const struct mevpn_ipvrf_at *at)
{
	struct bgp_evpn_link_bind_out out = mevpn_ipvrf_bind_step(ip, input);
	int ret = 0;

	for (int k = 0; k < out.n; k++) {
		switch (out.actions[k]) {
		case BGP_EVPN_LINK_DO_PUBLISH:
			if (mevpn_ipvrf_publish(ip, at))
				mevpn_ipvrf_bind_step(ip, BGP_EVPN_LINK_IN_PUBLISHED);
			break;
		case BGP_EVPN_LINK_DO_UNPUBLISH:
			ret = bgp_evpn_local_l3vni_del_bgp(at->bgp_vrf, ip->l3vni);
			/* a binding that ended takes no outcome */
			if (input != BGP_EVPN_LINK_IN_RETIRE && at->bgp_vrf->l3vni != ip->l3vni)
				mevpn_ipvrf_bind_step(ip, BGP_EVPN_LINK_IN_WITHDRAWN);
			break;
		case BGP_EVPN_LINK_DO_WANT:
			ip->replay_wanted = true;
			break;
		case BGP_EVPN_LINK_DO_NO_DEVICE:
			/* only of the end of a replay, mevpn_ipvrf_replay_ended() */
			break;
		case BGP_EVPN_LINK_DO_GONE:
			mevpn_l3vni_gone_log(at->bgp_vrf);
			break;
		case BGP_EVPN_LINK_DO_FREE:
			mevpn_ipvrf_free(ip, at);
			return ret;
		}
	}
	ip->incarnation = mevpn_ipvrf_incarnation(at);
	return ret;
}

/* One input of ip's binding that carries no observation, where at says. */
static int mevpn_ipvrf_bind(struct mevpn_ipvrf *ip, enum bgp_evpn_link_bind_input input,
			    const struct mevpn_ipvrf_at *at)
{
	mevpn_ipvrf_bind_current(ip, at);
	return mevpn_ipvrf_bind_do(ip, input, at);
}

/*
 * ip as its identities allow, with its reason shown: where it is not
 * published, published from zebra's observation, or a replay of it asked
 * where that does not serve. An RD conflict keeps it published, without
 * IP prefix routes (mevpn_ipvrf_rd_leave()). It acts where at says.
 */
static void mevpn_ipvrf_evaluate(struct mevpn_ipvrf *ip, const struct mevpn_ipvrf_at *at)
{
	mevpn_ipvrf_bind_current(ip, at);
	mevpn_ipvrf_reason_set(ip, mevpn_ipvrf_check(ip));
	mevpn_ipvrf_bind_do(ip,
			    bgp_evpn_link_bind_observed(ip->bind.bind) && mevpn_ipvrf_fits(ip, at)
				    ? BGP_EVPN_LINK_IN_REVALIDATE_FIT
				    : BGP_EVPN_LINK_IN_REVALIDATE_UNFIT,
			    at);
}

/*
 * A replay of ip ended (its own, or a full one that ip asked nothing
 * beside): its add precedes the DONE, so without an observation zebra has
 * no device of the declared L3VNI. Not asked again: zebra sends the add by
 * itself when the device comes.
 */
static void mevpn_ipvrf_replay_ended(struct mevpn_ipvrf *ip, const char *what, uint32_t id)
{
	struct bgp_evpn_link_bind_out out = mevpn_ipvrf_bind_step(ip, BGP_EVPN_LINK_IN_NONE);

	/* its one action is BGP_EVPN_LINK_DO_NO_DEVICE */
	if (out.n && BGP_DEBUG(zebra, ZEBRA))
		zlog_debug("EVPN %s %u: IP-VRF VNI %u done, zebra has no device of it", what, id,
			   ip->l3vni);
}

/* A full replay ended: the IP-VRFs without a request of their own out. */
static void mevpn_ipvrfs_absent_mark(uint32_t id)
{
	struct mevpn_ipvrf *ip;

	frr_each (mevpn_ipvrfs, &mevpn_ipvrfs_list, ip)
		if (!ip->replay_pending && !ip->replay_wanted)
			mevpn_ipvrf_replay_ended(ip, "full replay", id);
}

/* Ask zebra for the replay of ip: its L3VNI add. The subnets come with their bridge domains. */
static void mevpn_ipvrf_request(struct mevpn_ipvrf *ip)
{
	struct zapi_evpn_name name;

	ip->replay_wanted = false;
	if (!mevpn.on || !bgp_zebra_evpn_connected())
		return;
	ip->replay_pending = mevpn_next_id();
	mevpn_ipvrf_name(ip, &name);
	bgp_zebra_evpn_replay_request(ZAPI_EVPN_REPLAY_INSTANCE, &name, ip->replay_pending);
}

/*
 * The IP-VRF's tenant instance follows its claim outside of a commit (a
 * grant of its index): the RD left, the auto RD derived and moved with
 * the instance's own settings, entered.
 */
static void mevpn_ipvrf_rd_bind(struct mevpn_ipvrf *ip, struct bgp *bgp_vrf)
{
	struct bgp_evpn_vrf_want want;
	struct prefix_rd prd_was;

	if (!bgp_vrf) {
		mevpn_ipvrf_rd_follow(ip);
		ip->rd_held = mevpn_ipvrf_rd_holds(ip);
		return;
	}
	mevpn_ipvrf_rd_leave(ip, bgp_vrf, &prd_was);
	bgp_evpn_vrf_want_get(bgp_vrf, &want);
	bgp_evpn_vrf_policy_apply(bgp_vrf, &want);
	mevpn_ipvrf_rd_enter(ip, bgp_vrf, &prd_was);
}

/*
 * The blocked objects try their claims again, follow them with their RDs
 * and ask the replays they need: an object that got its index originates
 * again without a commit.
 */
static void mevpn_retry(struct event *event)
{
	struct bgp *base = mevpn_base();
	struct mevpn_ipvrf_at ip_at;
	struct mevpn_ipvrf *ip;
	struct mevpn_at at;
	struct mevpn_bd *bd;

	if (!base || !mevpn.on)
		return;
	mevpn_claims(base);
	frr_each (mevpn_bds, &mevpn.bds, bd) {
		mevpn_rd_bind(base, bd);
		at = mevpn_at_of(base, bd);
		mevpn_evaluate(bd, &at);
	}
	frr_each (mevpn_ipvrfs, &mevpn_ipvrfs_list, ip) {
		ip_at.bgp_vrf = mevpn_ipvrf_instance(ip);
		mevpn_ipvrf_rd_bind(ip, ip_at.bgp_vrf);
		mevpn_ipvrf_evaluate(ip, &ip_at);
	}
	frr_each (mevpn_bds, &mevpn.bds, bd)
		if (bd->replay_wanted)
			mevpn_request_object(bd);
	frr_each (mevpn_ipvrfs, &mevpn_ipvrfs_list, ip)
		if (ip->replay_wanted)
			mevpn_ipvrf_request(ip);
}

/*
 * A bridge domain or an IP-VRF that waited got the index it claimed
 * (bgp_rd_index.h): it holds it from now, so an end of the object before
 * the retry gives it back; the retry, an event, publishes it. A grant of
 * an index the object no longer wants is given back at the retry's claims.
 */
static void mevpn_bd_index_granted(void *object, uint16_t index)
{
	struct mevpn_bd *bd = object;

	bd->claim = index;
	if (bm && bm->master)
		event_add_event(bm->master, mevpn_retry, NULL, 0, &mevpn.t_retry);
}

static void mevpn_ipvrf_index_granted(void *object, uint16_t index)
{
	struct mevpn_ipvrf *ip = object;

	ip->claim = index;
	if (bm && bm->master)
		event_add_event(bm->master, mevpn_retry, NULL, 0, &mevpn.t_retry);
}

static void mevpn_init(void)
{
	if (mevpn.inited)
		return;
	mevpn_bds_init(&mevpn.bds);
	mevpn_bds_tenant_init(&mevpn.bds_by_tenant);
	mevpn_ipvrfs_init(&mevpn_ipvrfs_list);
	mevpn_ipvrfs_l3vni_init(&mevpn_ipvrfs_by_l3vni);
	bgp_rd_index_on_grant(BGP_RD_INDEX_TREE, mevpn_bd_index_granted);
	bgp_rd_index_on_grant(BGP_RD_INDEX_TREE_IPVRF, mevpn_ipvrf_index_granted);
	mevpn.inited = true;
}

/* ------------------------------------------------------------------ */
/* the tree                                                           */
/* ------------------------------------------------------------------ */

static bool mevpn_named(const struct lyd_node *node, const char *name)
{
	return node && !strcmp(node->schema->name, name);
}

/* The domain entry of new, NULL if it declares none (the rules allow one). */
static const struct lyd_node *mevpn_domain(const struct lyd_node *new)
{
	const struct lyd_node *services = new ? yang_dnode_get(new, BGP_MODEL_SERVICES) : NULL;
	const struct lyd_node *child;

	if (!services)
		return NULL;
	LY_LIST_FOR (lyd_child(services), child)
		if (mevpn_named(child, "domain"))
			return child;
	return NULL;
}

/*
 * EVPN is on in new: a domain whose VXLAN transport is not shut down
 * (transport/vxlan/admin-state, enable where unset), and the BGP of its
 * underlay vrf entry (bgp_model_underlay_bgp()) with an AS. bgpd reads the
 * admin state from the tree itself, as zebra does: with zebra away no
 * delete of zebra withdraws what a disabled domain holds.
 */
static bool mevpn_tree_on(const struct lyd_node *new)
{
	const struct lyd_node *domain = mevpn_domain(new);
	const struct lyd_node *inst;

	if (!domain || bgp_model_value_is(domain, "transport/vxlan/admin-state", "disable"))
		return false;
	inst = bgp_model_underlay_bgp(new);
	return inst && bgp_model_instance_as(inst);
}

/* The walks of a tree for its declarations, for bgp_model_evpn_decl_walks(). */
static size_t mevpn_decl_walks, mevpn_ipdecl_walks;

void bgp_model_evpn_decl_walks(size_t *bds, size_t *ipvrfs)
{
	*bds = mevpn_decl_walks;
	*ipvrfs = mevpn_ipdecl_walks;
}

/*
 * The bridge domains new declares (darr), in the order of the tree. The
 * tenant is the vpls's vrf leaf, the VRF the one of the entry it is routed
 * in (bgp_model_bd_tenant()), the default one for a layer 2 only bridge
 * domain, whose SVI if any belongs there. A change of the EVPN domain, of
 * the tenant or of its VRF is a new declaration for the VNI: its object is
 * retired and made again (bgp_model_evpn_release()).
 */
static struct mevpn_decl *mevpn_decls(const struct lyd_node *new)
{
	const struct lyd_node *services = new ? yang_dnode_get(new, BGP_MODEL_SERVICES) : NULL;
	const struct lyd_node *vpls, *entry, *tenant, *vrf;
	struct mevpn_decl *decls = NULL, *d;

	mevpn_decl_walks++;
	if (!services)
		return NULL;
	LY_LIST_FOR (lyd_child(services), vpls) {
		if (!mevpn_named(vpls, "vpls"))
			continue;
		tenant = yang_dnode_get(vpls, "vrf");
		vrf = bgp_model_bd_tenant(vpls);
		LY_LIST_FOR (lyd_child(vpls), entry) {
			if (!mevpn_named(entry, "domain") || !yang_dnode_exists(entry, "evpn/vni"))
				continue;
			d = darr_appendz(decls);
			d->vni = yang_dnode_get_uint32(entry, "evpn/vni");
			d->domain = yang_dnode_get_string(entry, "name");
			d->tenant = tenant ? yang_dnode_get_string(tenant, NULL) : "";
			d->vpls = yang_dnode_get_string(vpls, "name");
			d->vrf = vrf ? bgp_model_tenant_vrf(vrf) : VRF_DEFAULT_NAME;
			d->entry = entry;
		}
	}
	return decls;
}

static int mevpn_decl_cmp(const void *a, const void *b)
{
	const struct mevpn_decl *x = a, *y = b;

	return numcmp(x->vni, y->vni);
}

/* decls (darr) sorted by VNI, for mevpn_decl_find() */
static void mevpn_decls_sort(struct mevpn_decl *decls)
{
	if (darr_len(decls))
		qsort(decls, darr_len(decls), sizeof(*decls), mevpn_decl_cmp);
}

/* The declaration of vni in decls sorted by mevpn_decls_sort(), NULL if none. */
static const struct mevpn_decl *mevpn_decl_find(struct mevpn_decl *decls, vni_t vni)
{
	struct mevpn_decl key = { .vni = vni };

	if (!darr_len(decls))
		return NULL;
	return bsearch(&key, decls, darr_len(decls), sizeof(*decls), mevpn_decl_cmp);
}

static void mevpn_put_u16(uint8_t *pnt, uint16_t value)
{
	pnt[0] = value >> 8;
	pnt[1] = value;
}

static void mevpn_put_u32(uint8_t *pnt, uint32_t value)
{
	mevpn_put_u16(pnt, value >> 16);
	mevpn_put_u16(pnt + 2, value);
}

/*
 * The RD of the EVPN instance entry (a bridge domain's or an IP-VRF's
 * domain entry) whose VNI is vni: auto (rd/auto-index, else the VNI; a VNI
 * above 65535 is refused by the rules) or configured, encoded as
 * str2prefix_rd() encodes its type and printed as bgpd prints it.
 */
static void mevpn_rd_parse(const struct lyd_node *entry, vni_t vni,
			   enum asnotation_mode asnotation, bool *rd_auto, struct prefix_rd *prdp,
			   char *pretty, size_t pretty_size, uint16_t *want_index)
{
	const struct lyd_node *rd = yang_dnode_get(entry, "evpn/rd");
	const struct lyd_node *kind;
	uint8_t *pnt = prdp->val;
	struct in_addr ip;

	memset(prdp, 0, sizeof(*prdp));
	prdp->family = AF_UNSPEC;
	prdp->prefixlen = 64;
	pretty[0] = '\0';
	*rd_auto = true;
	*want_index = vni <= UINT16_MAX ? vni : 0;
	if (!rd)
		return;
	/* the cases of the choice are the children of the container */
	LY_LIST_FOR (lyd_child(rd), kind) {
		if (mevpn_named(kind, "auto-index")) {
			*want_index = yang_dnode_get_uint16(kind, NULL);
			return;
		}
		if (mevpn_named(kind, "as2")) {
			mevpn_put_u16(pnt, RD_TYPE_AS);
			mevpn_put_u16(pnt + 2, yang_dnode_get_uint16(kind, "administrator"));
			mevpn_put_u32(pnt + 4, yang_dnode_get_uint32(kind, "assigned-number"));
		} else if (mevpn_named(kind, "ipv4")) {
			yang_dnode_get_ipv4(&ip, kind, "administrator");
			mevpn_put_u16(pnt, RD_TYPE_IP);
			memcpy(pnt + 2, &ip, sizeof(ip));
			mevpn_put_u16(pnt + 6, yang_dnode_get_uint16(kind, "assigned-number"));
		} else if (mevpn_named(kind, "as4")) {
			mevpn_put_u16(pnt, RD_TYPE_AS4);
			mevpn_put_u32(pnt + 2, yang_dnode_get_uint32(kind, "administrator"));
			mevpn_put_u16(pnt + 6, yang_dnode_get_uint16(kind, "assigned-number"));
		} else {
			continue;
		}
		*rd_auto = false;
		*want_index = 0;
		prefix_rd2str(prdp, pretty, pretty_size, asnotation);
		return;
	}
}

/* The RD of a BD entry into bd. */
static void mevpn_rd_read(struct mevpn_bd *bd, const struct lyd_node *entry,
			  enum asnotation_mode asnotation)
{
	mevpn_rd_parse(entry, bd->vni, asnotation, &bd->rd_auto, &bd->prd, bd->rd_pretty,
		       sizeof(bd->rd_pretty), &bd->want_index);
}

/* The route target entry of one list entry value (as2, ipv4, as4, any-global-admin). */
static struct bgp_evpn_cfgd_rt *mevpn_rt(const struct lyd_node *value)
{
	struct bgp_evpn_cfgd_rt rt = {};

	if (mevpn_named(value, "as2")) {
		rt.type = BGP_EVPN_CFGD_RT_TYPE_AS2;
		rt.payload.as2_rt.as = yang_dnode_get_uint16(value, "global-admin");
		rt.payload.as2_rt.local_admin = yang_dnode_get_uint32(value, "local-admin");
	} else if (mevpn_named(value, "ipv4")) {
		rt.type = BGP_EVPN_CFGD_RT_TYPE_IP4;
		yang_dnode_get_ipv4(&rt.payload.ip4_rt.ip, value, "global-admin");
		rt.payload.ip4_rt.local_admin = yang_dnode_get_uint16(value, "local-admin");
	} else if (mevpn_named(value, "as4")) {
		rt.type = BGP_EVPN_CFGD_RT_TYPE_AS4;
		rt.payload.as4_rt.as = yang_dnode_get_uint32(value, "global-admin");
		rt.payload.as4_rt.local_admin = yang_dnode_get_uint16(value, "local-admin");
	} else if (mevpn_named(value, "any-global-admin")) {
		rt.type = BGP_EVPN_CFGD_RT_TYPE_WILDCARD;
		rt.payload.wildcard_rt.local_admin = yang_dnode_get_uint32(value, "local-admin");
	} else {
		return NULL;
	}
	return bgp_evpn_cfgd_rt_dup(&rt);
}

/* The manual route targets of route-target/<dir> of entry into list. */
static void mevpn_rts_read(const struct lyd_node *entry, const char *dir,
			   struct bgp_evpn_cfgd_rt_slu_head *list)
{
	char path[64];
	const struct lyd_node *set, *value;
	struct bgp_evpn_cfgd_rt *rt;

	snprintfrr(path, sizeof(path), "evpn/route-target/%s", dir);
	set = yang_dnode_get(entry, path);
	if (!set)
		return;
	LY_LIST_FOR (lyd_child(set), value) {
		rt = mevpn_rt(value);
		if (rt && bgp_evpn_cfgd_rt_slu_add(list, rt))
			bgp_evpn_cfgd_rt_free(rt); /* the same value twice */
	}
}

static enum bgp_evpn_autort_cfgd mevpn_autort(const struct lyd_node *entry, enum zsvc_rt_dir dir)
{
	switch (zsvc_resolve_autort(entry, dir)) {
	case ZSVC_AUTORT_ALWAYS:
		return BGP_EVPN_AUTORT_ADD_ALWAYS;
	case ZSVC_AUTORT_NEVER:
		return BGP_EVPN_AUTORT_ADD_NEVER;
	case ZSVC_AUTORT_IF_NO_MANUAL:
		return BGP_EVPN_AUTORT_ADD_IF_NO_MANUAL;
	case ZSVC_AUTORT_UNSET:
		break;
	}
	return BGP_EVPN_AUTORT_NOT_CFGD;
}

/*
 * The want of bd from its entry: configured, its RD, its route targets
 * with the auto modes and the formats per direction, its flooding
 * (disable, else the device decides), no subnet (zebra's).
 */
static void mevpn_want(struct bgp *base, struct mevpn_bd *bd, const struct lyd_node *entry,
		       struct bgp_evpn_vni_want *want)
{
	bgp_evpn_vni_want_empty(base, want);
	want->configured = true;
	want->rd_cfgd = !bd->rd_auto;
	if (want->rd_cfgd) {
		want->prd = bd->prd;
		want->rd_pretty = bd->rd_pretty;
	}
	want->rt.autort_cfgd_import = mevpn_autort(entry, ZSVC_RT_IMPORT);
	want->rt.autort_cfgd_export = mevpn_autort(entry, ZSVC_RT_EXPORT);
	mevpn_rts_read(entry, "import", &want->rt.cfgd_import);
	mevpn_rts_read(entry, "export", &want->rt.cfgd_export);
	want->rfc8365_import = zsvc_resolve_autort_format(entry, ZSVC_RT_IMPORT) ==
			       ZSVC_AUTORT_FORMAT_RFC8365;
	want->rfc8365_export = zsvc_resolve_autort_format(entry, ZSVC_RT_EXPORT) ==
			       ZSVC_AUTORT_FORMAT_RFC8365;
	want->flood = zsvc_resolve_flooding(entry) == ZSVC_FLOOD_DISABLE
			      ? VXLAN_FLOOD_DISABLED
			      : VXLAN_FLOOD_INHERIT_GLOBAL;
	want->advertise_subnet = false;
}

/* ------------------------------------------------------------------ */
/* the settings of an IP-VRF                                          */
/* ------------------------------------------------------------------ */

/* Frees the entries of the manual route target lists of rts. */
static void mevpn_rt_config_fini(struct bgp_evpn_rt_config *rts)
{
	struct bgp_evpn_cfgd_rt *rt;

	while ((rt = bgp_evpn_cfgd_rt_slu_pop(&rts->cfgd_import)))
		bgp_evpn_cfgd_rt_free(rt);
	while ((rt = bgp_evpn_cfgd_rt_slu_pop(&rts->cfgd_export)))
		bgp_evpn_cfgd_rt_free(rt);
	bgp_evpn_cfgd_rt_slu_fini(&rts->cfgd_import);
	bgp_evpn_cfgd_rt_slu_fini(&rts->cfgd_export);
}

/*
 * The route targets of bgp_vrf from the domain entry entry (NULL: none,
 * the auto modes unset, the plain format): the manual lists, the auto
 * modes and the formats per direction, one transition per direction.
 */
static void mevpn_vrf_rts_apply(struct bgp *bgp_vrf, const struct lyd_node *entry)
{
	struct bgp_evpn_rt_config rts = {
		.autort_cfgd_import = BGP_EVPN_AUTORT_NOT_CFGD,
		.autort_cfgd_export = BGP_EVPN_AUTORT_NOT_CFGD,
	};
	bool rfc_import = false, rfc_export = false;

	bgp_evpn_cfgd_rt_slu_init(&rts.cfgd_import);
	bgp_evpn_cfgd_rt_slu_init(&rts.cfgd_export);
	if (entry) {
		mevpn_rts_read(entry, "import", &rts.cfgd_import);
		mevpn_rts_read(entry, "export", &rts.cfgd_export);
		rts.autort_cfgd_import = mevpn_autort(entry, ZSVC_RT_IMPORT);
		rts.autort_cfgd_export = mevpn_autort(entry, ZSVC_RT_EXPORT);
		rfc_import = zsvc_resolve_autort_format(entry, ZSVC_RT_IMPORT) ==
			     ZSVC_AUTORT_FORMAT_RFC8365;
		rfc_export = zsvc_resolve_autort_format(entry, ZSVC_RT_EXPORT) ==
			     ZSVC_AUTORT_FORMAT_RFC8365;
	}
	bgp_evpn_vrf_rt_policy_apply(bgp_vrf, &rts, rfc_import, rfc_export);
	mevpn_rt_config_fini(&rts);
}

/* The RD and the primary IP and MAC of bgp_vrf from ip and its entry (NULL: none). */
static void mevpn_vrf_rd_pip_apply(struct bgp *bgp_vrf, const struct mevpn_ipvrf *ip,
				   const struct lyd_node *entry)
{
	const struct lyd_node *pip = entry ? yang_dnode_get(entry, "evpn/advertise-primary-ip")
					   : NULL;
	struct bgp_evpn_vrf_want want;

	bgp_evpn_vrf_want_get(bgp_vrf, &want);
	want.rd_cfgd = ip && !ip->rd_auto;
	if (want.rd_cfgd) {
		want.prd = ip->prd;
		want.rd_pretty = ip->rd_pretty;
	}
	/* advertise unset: enable; address unset: derived; mac unset: the SVI's */
	want.advertise_pip = !(pip && bgp_model_value_is(pip, "advertise", "disable"));
	memset(&want.pip_ip, 0, sizeof(want.pip_ip));
	memset(&want.pip_mac, 0, sizeof(want.pip_mac));
	/* either family: bgpd applies it while the tunnel source has its family */
	if (pip && yang_dnode_exists(pip, "address"))
		yang_dnode_get_ip(&want.pip_ip, pip, "address");
	if (pip && yang_dnode_exists(pip, "mac"))
		yang_dnode_get_mac(&want.pip_mac, pip, "mac");
	bgp_evpn_vrf_policy_apply(bgp_vrf, &want);
}

/*
 * rt2-irb-model send of the tenant: asymmetric-only sends the RT-2 of the
 * tenant's bridge domains without the L3 attributes. While the L3VNI is
 * held, a change updates those routes; else it is passed when the IP-VRF
 * is published.
 */
static void mevpn_vrf_rt2_apply(struct bgp *bgp_vrf, bool asymmetric)
{
	struct bgp *bgp_evpn = bgp_get_evpn();
	struct listnode *node;
	struct evpn_bd *vpn;

	if (!bgp_vrf->l3vni ||
	    !!CHECK_FLAG(bgp_vrf->vrf_flags, BGP_VRF_L3VNI_PREFIX_ROUTES_ONLY) == asymmetric)
		return;
	if (asymmetric)
		SET_FLAG(bgp_vrf->vrf_flags, BGP_VRF_L3VNI_PREFIX_ROUTES_ONLY);
	else
		UNSET_FLAG(bgp_vrf->vrf_flags, BGP_VRF_L3VNI_PREFIX_ROUTES_ONLY);
	if (!bgp_evpn)
		return;
	for (ALL_LIST_ELEMENTS_RO(bgp_vrf->l2vnis, node, vpn))
		update_routes_for_vni(bgp_evpn, vpn);
}

/*
 * The IP prefix routes of one family of bgp_vrf (fam: ip-prefix-routes/
 * <family> of the entry, NULL: none), each change through the setter of
 * that change: advertise off withdraws the family's routes; on advertises
 * them; a move to or from the gateway IP overlay index derives each route
 * again in the new form (one UPDATE replaces a route whose source has a
 * next hop, a route without one stays as it is); readvertise-evpn-routes disable
 * withdraws the routes leaked in from EVPN only, enable advertises them;
 * a new, changed or removed export-route-map derives each route again
 * through the map that holds now (a map's edit reaches the routes through
 * the update of the map, bgp_route_map_process_update()). Inside the hold of the commit every announcement waits for its release,
 * which derives each route from the final sources: a route the commit adds
 * while it turns the family off is never announced.
 */
static void mevpn_vrf_family_apply(struct bgp *bgp_vrf, afi_t afi, const struct lyd_node *fam)
{
	uint16_t flags = bgp_vrf->af_flags[AFI_L2VPN][SAFI_EVPN];
	uint16_t oi_none = afi == AFI_IP ? BGP_L2VPN_EVPN_ADV_IPV4_UNICAST
					 : BGP_L2VPN_EVPN_ADV_IPV6_UNICAST;
	uint16_t oi_gw = afi == AFI_IP ? BGP_L2VPN_EVPN_ADV_IPV4_UNICAST_GW_IP
				       : BGP_L2VPN_EVPN_ADV_IPV6_UNICAST_GW_IP;
	uint16_t skip_flag = afi == AFI_IP ? BGP_L2VPN_EVPN_SUPPRESS_IPV4_IMPORT_FROM_EVPN
					   : BGP_L2VPN_EVPN_SUPPRESS_IPV6_IMPORT_FROM_EVPN;
	bool adv = fam && bgp_model_value_is(fam, "advertise", "enable");
	/* the rules refuse gateway-ip and readvertise-evpn-routes without advertise */
	bool gw = adv && bgp_model_value_is(fam, "gateway-ip", "enable");
	bool skip = adv && bgp_model_value_is(fam, "readvertise-evpn-routes", "disable");
	bool dflt = fam && bgp_model_value_is(fam, "originate-default-route", "enable");
	/* the rules refuse export-route-map without advertise */
	const char *rmap = adv && yang_dnode_exists(fam, "export-route-map")
				   ? yang_dnode_get_string(fam, "export-route-map")
				   : NULL;
	const char *held = bgp_vrf->adv_cmd_rmap[afi][SAFI_UNICAST].name;
	bool has_adv = CHECK_FLAG(flags, oi_none | oi_gw);

	if (!adv) {
		if (has_adv)
			bgp_evpn_advertise_type5_unset(bgp_vrf, afi, SAFI_UNICAST, false, NULL,
						       false);
	} else if (has_adv) {
		/* the setters of a removal: back to no overlay index, readvertise */
		if (!gw && CHECK_FLAG(flags, oi_gw))
			bgp_evpn_advertise_type5_unset(bgp_vrf, afi, SAFI_UNICAST, true, NULL,
						       false);
		if (!skip && CHECK_FLAG(flags, skip_flag))
			bgp_evpn_advertise_type5_unset(bgp_vrf, afi, SAFI_UNICAST, false, NULL,
						       true);
		/* the map removed: its own unset, the routes go out without it */
		if (!rmap && held)
			bgp_evpn_advertise_type5_unset(bgp_vrf, afi, SAFI_UNICAST, false, held,
						       false);
	}
	/*
	 * On, to the gateway IP, skip-evpn-imported, a new or changed map: the
	 * setter does nothing where equal.
	 */
	if (adv)
		bgp_evpn_advertise_type5_set(bgp_vrf, afi, SAFI_UNICAST, gw, rmap, skip);
	if (!dflt && evpn_default_originate_set(bgp_vrf, afi, SAFI_UNICAST))
		bgp_evpn_default_originate_unset(bgp_vrf, afi);
	if (dflt && !evpn_default_originate_set(bgp_vrf, afi, SAFI_UNICAST))
		bgp_evpn_default_originate_set(bgp_vrf, afi);
}

/*
 * The settings of the IP-VRF on its tenant instance bgp_vrf, from ip with
 * its tenant (a vrf entry) and its domain entry (NULL, NULL: every
 * setting back to none, the IP-VRF gone and the instance staying). Every
 * part compares with what the instance holds and acts only where it
 * differs, each in one transition: a withdrawal at once under what the
 * routes went out with, the announcement under the final settings at the
 * release of the commit's hold. Called once per commit, in its pass I,
 * after the RD indexes are claimed and the tenants' rows are written.
 */
static void mevpn_ipvrf_settings_apply(struct bgp *bgp_vrf, struct mevpn_ipvrf *ip,
				       const struct lyd_node *tenant, const struct lyd_node *entry)
{
	bool asymmetric = false, strip = false;

	mevpn_vrf_rd_pip_apply(bgp_vrf, ip, entry);
	/* the format of the IP-VRF's auto route targets is the instance's */
	mevpn_vrf_rts_apply(bgp_vrf, entry);

	if (tenant && entry) {
		const char *domain = yang_dnode_get_string(entry, "name");

		asymmetric = zsvc_resolve_rt2_send(tenant, domain) == ZSVC_RT2_ASYMMETRIC_ONLY;
		strip = zsvc_resolve_rt2_receive(tenant, domain) == ZSVC_RT2_STRIP_SYMMETRIC;
	}
	bgp_evpn_vrf_rt2_strip_symmetric_set(bgp_vrf, strip);
	if (ip)
		ip->asymmetric = asymmetric;
	mevpn_vrf_rt2_apply(bgp_vrf, asymmetric);

	mevpn_vrf_family_apply(bgp_vrf, AFI_IP,
			       entry ? yang_dnode_get(entry, "evpn/ip-prefix-routes/ipv4") : NULL);
	mevpn_vrf_family_apply(bgp_vrf, AFI_IP6,
			       entry ? yang_dnode_get(entry, "evpn/ip-prefix-routes/ipv6") : NULL);
}

/* ------------------------------------------------------------------ */
/* the domain                                                         */
/* ------------------------------------------------------------------ */

/* The route origin of mac-vrf-site-of-origin (soo, NULL: unset), NULL if none. */
static struct ecommunity *mevpn_soo(const struct lyd_node *soo)
{
	const struct lyd_node *kind;
	struct ecommunity_val eval;
	struct ecommunity *ecom;
	struct in_addr ip;

	if (!soo)
		return NULL;
	LY_LIST_FOR (lyd_child(soo), kind) {
		memset(&eval, 0, sizeof(eval));
		if (mevpn_named(kind, "as2"))
			encode_route_target_as(yang_dnode_get_uint16(kind, "global-admin"),
					       yang_dnode_get_uint32(kind, "local-admin"), &eval,
					       true);
		else if (mevpn_named(kind, "ipv4")) {
			yang_dnode_get_ipv4(&ip, kind, "global-admin");
			encode_route_target_ip(&ip, yang_dnode_get_uint16(kind, "local-admin"),
					       &eval, true);
		} else if (mevpn_named(kind, "as4"))
			encode_route_target_as4(yang_dnode_get_uint32(kind, "global-admin"),
						yang_dnode_get_uint16(kind, "local-admin"), &eval,
						true);
		else
			continue;
		/* a route origin, not a route target (RFC 4360 subtype 0x03) */
		eval.val[1] = ECOMMUNITY_SITE_ORIGIN;
		ecom = ecommunity_new();
		ecommunity_add_val(ecom, &eval, false, false);
		return ecom;
	}
	return NULL;
}

/* The route targets of multihoming/ead-es-route-target, one ecommunity each (darr). */
static struct ecommunity **mevpn_ead_es_rts(const struct lyd_node *domain)
{
	const struct lyd_node *set =
		domain ? yang_dnode_get(domain, "evpn/multihoming/ead-es-route-target") : NULL;
	const struct lyd_node *value;
	struct ecommunity **rts = NULL;
	struct ecommunity_val eval;
	struct ecommunity *ecom;
	struct in_addr ip;

	if (!set)
		return NULL;
	LY_LIST_FOR (lyd_child(set), value) {
		memset(&eval, 0, sizeof(eval));
		if (mevpn_named(value, "as2"))
			encode_route_target_as(yang_dnode_get_uint16(value, "global-admin"),
					       yang_dnode_get_uint32(value, "local-admin"), &eval,
					       true);
		else if (mevpn_named(value, "ipv4")) {
			yang_dnode_get_ipv4(&ip, value, "global-admin");
			encode_route_target_ip(&ip, yang_dnode_get_uint16(value, "local-admin"),
					       &eval, true);
		} else if (mevpn_named(value, "as4"))
			encode_route_target_as4(yang_dnode_get_uint32(value, "global-admin"),
						yang_dnode_get_uint16(value, "local-admin"), &eval,
						true);
		else
			continue;
		ecom = ecommunity_new();
		ecommunity_add_val(ecom, &eval, false, false);
		*darr_append(rts) = ecom;
	}
	return rts;
}

/* The EAD-ES route targets of the process become those of domain (NULL: none). */
static void mevpn_ead_es_rts_apply(struct bgp *base, const struct lyd_node *domain)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	struct ecommunity **want = mevpn_ead_es_rts(domain), **ecomp, **gone = NULL;
	struct listnode *node;
	struct ecommunity *ecom;
	bool kept;

	/* the ones the domain no longer has go, each by a copy of its value */
	for (ALL_LIST_ELEMENTS_RO(bgp_mh_info->ead_es_export_rtl, node, ecom)) {
		kept = false;
		darr_foreach_p (want, ecomp)
			if (ecommunity_match(ecom, *ecomp))
				kept = true;
		if (!kept)
			*darr_append(gone) = ecommunity_dup(ecom);
	}
	darr_foreach_p (gone, ecomp) {
		bgp_evpn_ead_es_rt_unset(base, *ecomp, &out);
		ecommunity_free(ecomp);
	}
	darr_free(gone);
	/* the setter takes each (freed where it is there already) */
	darr_foreach_p (want, ecomp)
		bgp_evpn_ead_es_rt_set(base, *ecomp);
	darr_free(want);
	bgp_cfg_out_fini(&out);
}

/*
 * The settings of domain (NULL: the defaults, the domain gone with the
 * default instance staying) on the default instance and the process: DAD
 * (zebra applies the tree's; bgpd holds it for its shows), the
 * multihoming knobs, the SoO, the EAD-ES route targets. The flooding of
 * the instance stays head-end replication: a bridge domain's
 * resolved flooding is its own.
 */
static void mevpn_domain_apply(struct bgp *base, const struct lyd_node *domain)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	struct bgp_evpn_domain_want want;
	struct ecommunity *soo;
	struct zsvc_dad dad;
	struct zsvc_mh mh;

	zsvc_resolve_dad(domain, &dad);
	zsvc_resolve_mh(domain, &mh);
	bgp_evpn_domain_want_get(base, &want);
	want.flood = VXLAN_FLOOD_HEAD_END_REPL;
	want.dad = dad.detect;
	want.dad_max_moves = dad.max_moves;
	want.dad_time = dad.detection_time;
	want.dad_freeze = dad.freeze;
	want.dad_freeze_time = dad.freeze && !dad.freeze_permanent ? dad.freeze_time : 0;
	want.use_l3nhg = mh.es_host_routes_use_nhg;
	want.ead_evi_rx = mh.ead_evi_receive;
	want.ead_evi_tx = mh.ead_evi_send;
	want.evi_per_es_frag = mh.ead_es_route_evi_limit;
	bgp_evpn_domain_apply(base, &want);

	/* the setter takes soo, and frees it where it is the one in place */
	soo = mevpn_soo(zsvc_resolve_macvrf_soo(domain));
	if (soo)
		bgp_evpn_macvrf_soo_set(base, soo);
	else if (base->evpn_info->soo)
		bgp_evpn_macvrf_soo_unset(base, NULL, &out);
	bgp_cfg_out_fini(&out);

	mevpn_ead_es_rts_apply(base, domain);

	/* resolve-gateway-ip: the overlay index of received IP prefix routes */
	if (zsvc_resolve_gateway_ip(domain))
		bgp_evpn_resolve_overlay_index_set(base);
	else
		bgp_evpn_resolve_overlay_index_unset(base);
}

/* The IP-VRFs new declares (darr), in the order of the tree. */
static struct mevpn_ipdecl *mevpn_ipdecls(const struct lyd_node *new)
{
	const struct lyd_node *vrf, *entry;
	struct mevpn_ipdecl *decls = NULL, *d;

	mevpn_ipdecl_walks++;
	for (vrf = bgp_model_tenant_next(new, NULL); vrf; vrf = bgp_model_tenant_next(new, vrf))
		for (entry = bgp_model_ipvrf_next(vrf, NULL); entry;
		     entry = bgp_model_ipvrf_next(vrf, entry)) {
			if (!yang_dnode_exists(entry, "evpn/l3vni"))
				continue;
			d = darr_appendz(decls);
			d->l3vni = yang_dnode_get_uint32(entry, "evpn/l3vni");
			d->domain = yang_dnode_get_string(entry, "name");
			d->tenant = yang_dnode_get_string(vrf, "name");
			d->vrf = bgp_model_tenant_vrf(vrf);
			d->vrf_node = vrf;
			d->entry = entry;
		}
	return decls;
}

static int mevpn_ipdecl_cmp(const void *a, const void *b)
{
	const struct mevpn_ipdecl *x = a, *y = b;

	return strcmp(x->vrf, y->vrf);
}

/* The declaration of the IP-VRF of vrf in decls sorted by VRF name, NULL if none. */
static const struct mevpn_ipdecl *mevpn_ipdecl_find(struct mevpn_ipdecl *decls, const char *vrf)
{
	struct mevpn_ipdecl key = { .vrf = vrf };

	if (!darr_len(decls))
		return NULL;
	return bsearch(&key, decls, darr_len(decls), sizeof(*decls), mevpn_ipdecl_cmp);
}

/*
 * The registry of the domains (bgp_evpn_domain.h) from new: every domain it
 * declares, with the bridge domains (decls, mevpn_decls() of new) and
 * IP-VRF links (ipdecls, mevpn_ipdecls() of new) that name it, whether EVPN
 * runs for it or not. A domain new does not declare is freed. decls and
 * ipdecls stay the caller's.
 */
static void mevpn_registry_update(const struct lyd_node *new, struct mevpn_decl *decls,
				  struct mevpn_ipdecl *ipdecls)
{
	const struct lyd_node *services = new ? yang_dnode_get(new, BGP_MODEL_SERVICES) : NULL;
	const struct lyd_node *child, *vrf;
	struct mevpn_ipdecl *ipd;
	struct mevpn_decl *d;
	struct bgp_evpn_domain *dom;
	const char *underlay;

	bgp_evpn_domain_update_begin();
	if (services)
		LY_LIST_FOR (lyd_child(services), child) {
			if (!mevpn_named(child, "domain"))
				continue;
			underlay = yang_dnode_exists(child, "underlay-vrf")
					   ? yang_dnode_get_string(child, "underlay-vrf")
					   : VRF_DEFAULT_NAME;
			vrf = bgp_model_vrf_named(new, underlay);
			bgp_evpn_domain_declare(yang_dnode_get_string(child, "name"), underlay,
						vrf ? bgp_model_tenant_vrf(vrf) : VRF_DEFAULT_NAME,
						bgp_model_value_is(child,
								   "transport/vxlan/admin-state",
								   "disable"));
		}
	darr_foreach_p (decls, d) {
		dom = bgp_evpn_domain_find(yang_dnode_get_string(d->entry, "name"));
		if (dom)
			bgp_evpn_domain_add_bd(dom, d->vni, d->vpls, d->tenant, d->vrf);
	}
	darr_foreach_p (ipdecls, ipd) {
		dom = bgp_evpn_domain_find(yang_dnode_get_string(ipd->entry, "name"));
		if (dom)
			bgp_evpn_domain_add_link(dom, ipd->l3vni, ipd->tenant, ipd->vrf);
	}
	bgp_evpn_domain_update_end();
}

struct evpn_domain_status bgp_model_evpn_domain_status(const struct bgp_evpn_domain *dom,
						       const struct bgp **instance)
{
	struct evpn_domain_facts facts = { .transport_disabled = dom->transport_disabled };
	struct bgp *bgp = mevpn_instance_of_vrf(dom->underlay_vrf);
	struct vrf *vrf = vrf_lookup_by_name(dom->underlay_vrf);
	struct evpn_domain_status status;

	facts.underlay_bgp_runs = bgp != NULL;
	/* the role alone is not EVPN: off, the default instance keeps it without the flag */
	facts.on_in_bgp = bgp && bgp == bgp_get_evpn() && bgp->evpn_model_domain;
	facts.vrf_active = vrf && vrf_is_enabled(vrf);
	status = evpn_domain_status(&facts);
	*instance = status.on ? bgp : NULL;
	return status;
}

/*
 * ip ends: unpublished, its index given back, freed; its tenant instance,
 * where it stays, gets every IP-VRF setting back to none.
 */
static void mevpn_ipvrf_retire(struct mevpn_ipvrf *ip)
{
	struct mevpn_ipvrf_at at = { .bgp_vrf = mevpn_ipvrf_instance(ip) };

	mevpn_ipvrf_bind(ip, BGP_EVPN_LINK_IN_RETIRE, &at);
}

static void mevpn_ipvrf_free(struct mevpn_ipvrf *ip, const struct mevpn_ipvrf_at *at)
{
	mevpn_ipvrf_claim_release(ip);
	mevpn_ipvrfs_del(&mevpn_ipvrfs_list, ip);
	mevpn_ipvrfs_l3vni_del(&mevpn_ipvrfs_by_l3vni, ip);
	if (at->bgp_vrf)
		mevpn_ipvrf_settings_apply(at->bgp_vrf, NULL, NULL, NULL);
	XFREE(MTYPE_BGP_MODEL_EVPN_IPVRF, ip);
}

/*
 * Before the instances end: the IP-VRFs the final tree no longer declares,
 * or declares in another EVPN domain, for another service or for another
 * L3VNI, end (that is a new binding: the object is made again and
 * published at zebra's add of it). The others keep what they published until the apply writes their
 * settings: their RD, route targets and IP prefix route families change
 * there, each in one transition under the hold of the commit.
 */
static void mevpn_ipvrfs_release(const struct lyd_node *new, bool keep)
{
	struct mevpn_ipdecl *decls = keep ? mevpn_ipdecls(new) : NULL;
	const struct mevpn_ipdecl *d;
	struct mevpn_ipvrf *ip;

	if (darr_len(decls))
		qsort(decls, darr_len(decls), sizeof(*decls), mevpn_ipdecl_cmp);
	frr_each_safe (mevpn_ipvrfs, &mevpn_ipvrfs_list, ip) {
		d = mevpn_ipdecl_find(decls, ip->vrf);
		if (d && !strcmp(d->domain, ip->domain) && !strcmp(d->tenant, ip->tenant) &&
		    d->l3vni == ip->l3vni)
			continue;
		mevpn_ipvrf_retire(ip);
	}
	darr_free(decls);
}

/* ------------------------------------------------------------------ */
/* the passes of one apply                                            */
/* ------------------------------------------------------------------ */

/* The RD of entry, a domain entry of vni, appended to the RDs of the tree. */
static void mevpn_tree_rd_add(const struct lyd_node *entry, vni_t vni,
			      enum asnotation_mode asnotation)
{
	struct mevpn_tree_rd *t = darr_append(mevpn.tree_rds);
	char pretty[RD_ADDRSTRLEN];

	mevpn_rd_parse(entry, vni, asnotation, &t->rd_auto, &t->prd, pretty, sizeof(pretty),
		       &t->want_index);
}

/*
 * The router-id the apply of new ends with of the EVPN instance: the one
 * the tree writes; else zebra's where the tree drops a written one (the
 * instance's rows set it so), the base's own where it keeps none, zebra's
 * for a base the apply makes.
 */
static struct in_addr mevpn_final_router_id(const struct lyd_node *new, const struct bgp *base)
{
	const struct lyd_node *base_node = bgp_model_underlay_bgp(new);
	struct in_addr router_id = {};

	if (base_node && bgp_model_written_itself(base_node, "router-id"))
		yang_dnode_get_ipv4(&router_id, base_node, "router-id");
	else if (!base)
		router_id = bm->router_id_zebra;
	else if (base->router_id_static.s_addr != INADDR_ANY)
		router_id = base->router_id_zebra;
	else
		router_id = base->router_id;
	return router_id;
}

void bgp_model_evpn_reserve(const struct lyd_node *new)
{
	/* the instance of the final tree's underlay, the RDs' router-id */
	struct bgp *base = mevpn_instance_of_vrf(mevpn_tree_underlay_vrf(new));
	enum asnotation_mode asnotation = base ? base->asnotation : ASNOTATION_PLAIN;
	struct mevpn_ipdecl *ipdecls, *ipd;
	struct mevpn_decl *decls, *d;

	mevpn_init();
	/* the RDs of the final tree, the reservations' source until the apply ends */
	darr_reset(mevpn.tree_rds);
	mevpn.applying = true;
	if (mevpn_tree_on(new)) {
		decls = mevpn_decls(new);
		darr_foreach_p (decls, d)
			mevpn_tree_rd_add(d->entry, d->vni, asnotation);
		darr_free(decls);
		ipdecls = mevpn_ipdecls(new);
		darr_foreach_p (ipdecls, ipd)
			mevpn_tree_rd_add(ipd->entry, ipd->l3vni, asnotation);
		darr_free(ipdecls);
	}
	mevpn_reserve_begin(mevpn_final_router_id(new, base));
	bgp_rd_index_reserve_end();
}

/* The running instance of the IP-VRF bd announces its subnets into, NULL for none. */
static struct bgp *mevpn_subnets_instance(const struct mevpn_bd *bd)
{
	const struct mevpn_ipvrf *ip = bd->tenant[0] ? mevpn_ipvrf_find(bd->vrf) : NULL;

	return ip && !strcmp(ip->tenant, bd->tenant) ? mevpn_ipvrf_instance(ip) : NULL;
}

static int mevpn_subnet_idx(const struct mevpn_bd *bd, const struct prefix *p)
{
	for (unsigned int i = 0; i < darr_len(bd->subnets); i++)
		if (prefix_same(&bd->subnets[i].p, p))
			return i;
	return -1;
}

/*
 * bd has the subnet i no more. It leaves the set first: the route goes
 * unless another bridge domain of the tenant or default-originate has it.
 */
static void mevpn_subnet_end(struct mevpn_bd *bd, unsigned int i, struct bgp *bgp_vrf)
{
	struct prefix p = bd->subnets[i].p;

	darr_remove(bd->subnets, i);
	if (bgp_vrf)
		bgp_evpn_type5_unsourced_withdraw(bgp_vrf, &p);
}

/*
 * bd ends with its subnets, while its tenant still has the L3VNI and the RD
 * their routes are withdrawn under.
 */
static void mevpn_subnets_end(struct mevpn_bd *bd)
{
	struct bgp *bgp_vrf = darr_len(bd->subnets) ? mevpn_subnets_instance(bd) : NULL;

	while (darr_len(bd->subnets))
		mevpn_subnet_end(bd, darr_len(bd->subnets) - 1, bgp_vrf);
	darr_free(bd->subnets);
}

static void mevpn_free(struct mevpn_bd *bd, const struct mevpn_at *at)
{
	/* not live now: freed */
	if (at->vpn)
		bgp_evpn_vni_unset(at->bgp, at->vpn);
	mevpn_claim_release(bd);
	mevpn_bds_del(&mevpn.bds, bd);
	if (bd->tenant[0])
		mevpn_bds_tenant_del(&mevpn.bds_by_tenant, bd);
	XFREE(MTYPE_BGP_MODEL_EVPN_BD, bd);
}

/* bd ends: unpublished, its VNI in the EVPN instance base freed, its index given back. */
static void mevpn_retire(struct mevpn_bd *bd, struct bgp *base)
{
	struct mevpn_at at = mevpn_at_of(base, bd);

	mevpn_subnets_end(bd);
	mevpn_bind(bd, BGP_EVPN_BD_IN_RETIRE, &at);
}

/*
 * Whether d declares the object of the service vpls in the EVPN domain,
 * with the tenant and the VRF it was made for. A change of any is a new
 * owner, as zebra ends its instance and makes another.
 */
static bool mevpn_decl_owns(const struct mevpn_decl *d, const char *domain, const char *tenant,
			    const char *vpls, const char *vrf)
{
	return !strcmp(d->domain, domain) && !strcmp(d->tenant, tenant) &&
	       !strcmp(d->vpls, vpls) && !strcmp(d->vrf, vrf);
}

bool bgp_model_evpn_bd_kept(const struct lyd_node *old, const struct lyd_node *new, vni_t vni)
{
	struct mevpn_decl *was = mevpn_decls(old), *is = mevpn_decls(new);
	const struct mevpn_decl *o, *n;
	bool kept;

	mevpn_decls_sort(was);
	mevpn_decls_sort(is);
	o = mevpn_decl_find(was, vni);
	n = mevpn_decl_find(is, vni);
	kept = o && n && mevpn_decl_owns(n, o->domain, o->tenant, o->vpls, o->vrf);
	darr_free(was);
	darr_free(is);
	return kept;
}

void bgp_model_evpn_release(const struct lyd_node *new, const struct bgp_model_change *change)
{
	struct bgp *base = mevpn_base();
	const struct bgp_evpn_base_facts facts = {
		.runs = base != NULL,
		.ends = base && bgp_model_instance_ends(change, base),
		.moves = strcmp(mevpn_tree_underlay_vrf(new), mevpn_underlay_vrf()) != 0,
		.on = mevpn_tree_on(new),
	};
	enum bgp_evpn_base_fate fate = bgp_evpn_base_fate_decide(&facts);
	bool keep = fate == BGP_EVPN_BASE_KEEP;
	struct mevpn_decl *decls = keep ? mevpn_decls(new) : NULL;
	const struct mevpn_decl *d;
	struct mevpn_bd *bd;

	mevpn_init();
	/* one lookup per object: the declarations by VNI */
	mevpn_decls_sort(decls);
	/*
	 * An object the final tree no longer declares, or declares for
	 * another domain, service or VRF (a new owner: retired and made
	 * again), ends here, before the tenants and the default instance
	 * end. So does every object where the EVPN instance does not go
	 * on: it was published there, and the withdrawal needs that
	 * instance.
	 */
	frr_each_safe (mevpn_bds, &mevpn.bds, bd) {
		d = mevpn_decl_find(decls, bd->vni);
		if (d && mevpn_decl_owns(d, bd->domain, bd->tenant, bd->vpls, bd->vrf))
			continue;
		mevpn_retire(bd, base);
	}
	darr_free(decls);
	/* the IP-VRFs after the L2VNIs, which link to them */
	mevpn_ipvrfs_release(new, keep);
	if (keep)
		return;
	/* EVPN is off until the apply finds an instance for it */
	mevpn.on = false;
	mevpn.went_on = false;
	if (!base || !base->evpn_model_domain)
		return;
	base->evpn_model_domain = false;
	/* it runs on: the domain's settings back to their defaults */
	if (fate == BGP_EVPN_BASE_LEAVE_STAYING)
		mevpn_domain_apply(base, NULL);
}

void bgp_model_evpn_apply(const struct lyd_node *new)
{
	struct bgp *base;
	const struct lyd_node *domain = mevpn_domain(new);
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	struct bgp_evpn_vni_want want;
	struct mevpn_decl *decls, *d;
	struct mevpn_ipdecl *ipdecls, *ipd;
	struct mevpn_ipvrf_at ip_at;
	struct mevpn_ipvrf *ip;
	struct prefix_rd prd_was;
	struct bgp *bgp_vrf;
	struct evpn_bd *vpn;
	struct mevpn_at at;
	struct mevpn_bd *bd;
	bool made;

	/* the underlay of the final tree, its instance made by now */
	strlcpy(mevpn.underlay_vrf, mevpn_tree_underlay_vrf(new), sizeof(mevpn.underlay_vrf));
	base = mevpn_instance_of_vrf(mevpn.underlay_vrf);
	mevpn_init();
	/*
	 * The declarations, read once: the registry holds them whether EVPN
	 * runs or not, the apply below makes and sets their objects.
	 */
	decls = mevpn_decls(new);
	ipdecls = mevpn_ipdecls(new);
	mevpn_registry_update(new, decls, ipdecls);
	if (!base || !mevpn_tree_on(new)) {
		darr_free(decls);
		darr_free(ipdecls);
		mevpn.on = false;
		/*
		 * EVPN off: the role goes where bgpd keeps it without EVPN, to
		 * the default instance (none without one), as at the end of
		 * the instance that held it.
		 */
		bgp_set_evpn(bgp_get_default());
		mevpn_apply_end();
		return;
	}
	/* the instance of the underlay takes the role, its MH settings start from the defaults */
	bgp_set_evpn(base);
	if (!base->evpn_model_domain) {
		base->evpn_model_domain = true;
		mevpn.went_on = true;
	}
	mevpn.on = true;
	mevpn_domain_apply(base, domain);

	darr_foreach_p (decls, d) {
		bd = mevpn_find(d->vni);
		made = !bd;
		if (made) {
			bd = XCALLOC(MTYPE_BGP_MODEL_EVPN_BD, sizeof(*bd));
			bd->vni = d->vni;
			strlcpy(bd->domain, d->domain, sizeof(bd->domain));
			strlcpy(bd->tenant, d->tenant, sizeof(bd->tenant));
			strlcpy(bd->vpls, d->vpls, sizeof(bd->vpls));
			strlcpy(bd->vrf, d->vrf, sizeof(bd->vrf));
			mevpn_bds_add(&mevpn.bds, bd);
			if (bd->tenant[0])
				mevpn_bds_tenant_add(&mevpn.bds_by_tenant, bd);
			/* zebra's add came before it, dropped: asked again */
			at = mevpn_at_of(base, bd);
			mevpn_bind_do(bd, BGP_EVPN_BD_IN_MADE, bd->bind.bind, &at);
			/* nothing originated yet: nothing to withdraw at its first settle */
			bd->rd_held = true;
		}
		mevpn_rd_read(bd, d->entry, base->asnotation);
	}
	/*
	 * The IP-VRFs the commit declares are made here, after their tenant
	 * instances (the model makes a tenant with an l3vni, never zebra). A
	 * new one asks zebra for its L3VNI add, which came before it and was
	 * dropped.
	 */
	darr_foreach_p (ipdecls, ipd) {
		ip = mevpn_ipvrf_find(ipd->vrf);
		if (!ip) {
			ip = XCALLOC(MTYPE_BGP_MODEL_EVPN_IPVRF, sizeof(*ip));
			strlcpy(ip->vrf, ipd->vrf, sizeof(ip->vrf));
			strlcpy(ip->domain, ipd->domain, sizeof(ip->domain));
			strlcpy(ip->tenant, ipd->tenant, sizeof(ip->tenant));
			ip->l3vni = ipd->l3vni;
			ip->vrf_id = VRF_UNKNOWN;
			/* nothing originated yet: nothing to withdraw at its first settle */
			ip->rd_held = true;
			mevpn_ipvrfs_add(&mevpn_ipvrfs_list, ip);
			mevpn_ipvrfs_l3vni_add(&mevpn_ipvrfs_by_l3vni, ip);
			/* published in no instance yet: its first evaluation finds one */
			ip_at.bgp_vrf = NULL;
			mevpn_ipvrf_bind_do(ip, BGP_EVPN_LINK_IN_MADE, &ip_at);
		}
		mevpn_rd_parse(ipd->entry, ipd->l3vni, base->asnotation, &ip->rd_auto, &ip->prd,
			       ip->rd_pretty, sizeof(ip->rd_pretty), &ip->want_index);
	}
	/* every changed claim given back before any is taken (swaps of indexes) */
	mevpn_claims(base);

	darr_foreach_p (decls, d) {
		bd = mevpn_find(d->vni);
		vpn = evpn_bd_lookup(base, d->vni);
		if (!vpn && bgp_evpn_vni_set(base, d->vni, &vpn, &out) != BGP_CFG_OK) {
			/* the rules keep a VNI of an L3VNI out of a bridge domain */
			zlog_err("EVPN: vpls %s VNI %u: no VNI made", bd->vpls, bd->vni);
			continue;
		}
		/* an object that lost its index withdraws under its RD first, and stays live */
		mevpn_rd_leave(base, bd, vpn, &prd_was);
		mevpn_want(base, bd, d->entry, &want);
		bgp_evpn_vni_policy_apply(base, vpn, &want);
		bgp_evpn_vni_want_fini(&want);
		mevpn_rd_enter(base, bd, vpn, &prd_was);
		at = (struct mevpn_at){ .bgp = base, .vpn = vpn };
		mevpn_evaluate(bd, &at);
	}
	bgp_cfg_out_fini(&out);
	darr_free(decls);

	/*
	 * The IP-VRFs' settings, after the tenants' rows and the claims. One
	 * that lost its RD index withdraws its IP prefix routes before
	 * anything else and stays published; one that is not published is
	 * published from zebra's binding, or its replay asked.
	 */
	darr_foreach_p (ipdecls, ipd) {
		ip = mevpn_ipvrf_find(ipd->vrf);
		bgp_vrf = ip ? mevpn_ipvrf_instance(ip) : NULL;
		if (ip && !bgp_vrf)
			mevpn_ipvrf_rd_follow(ip);
		if (!bgp_vrf)
			continue;
		mevpn_ipvrf_rd_leave(ip, bgp_vrf, &prd_was);
		mevpn_ipvrf_settings_apply(bgp_vrf, ip, ipd->vrf_node, ipd->entry);
		mevpn_ipvrf_rd_enter(ip, bgp_vrf, &prd_was);
		ip_at.bgp_vrf = bgp_vrf;
		mevpn_ipvrf_evaluate(ip, &ip_at);
	}
	darr_free(ipdecls);
	mevpn_apply_end();
}

void bgp_model_evpn_requests(void)
{
	struct mevpn_ipvrf *ip;
	struct mevpn_bd *bd;

	if (!mevpn.inited || !mevpn.on)
		return;
	if (mevpn.went_on) {
		mevpn.went_on = false;
		/* the full replay brings every object: none is asked alone */
		mevpn_request_all();
		return;
	}
	/* the IP-VRFs first: an L2VNI links to its tenant's L3VNI */
	frr_each (mevpn_ipvrfs, &mevpn_ipvrfs_list, ip)
		if (ip->replay_wanted)
			mevpn_ipvrf_request(ip);
	frr_each (mevpn_bds, &mevpn.bds, bd)
		if (bd->replay_wanted)
			mevpn_request_object(bd);
}

void bgp_model_evpn_router_id_changed(struct bgp *bgp)
{
	struct mevpn_ipvrf *ip;
	struct prefix_rd prd_was;
	struct mevpn_bd *bd;

	if (!mevpn.inited || !mevpn.on || bgp != mevpn_base())
		return;
	mevpn_claims(bgp);
	/*
	 * An object that lost its index withdraws under the RD it had (the
	 * caller withdrew the auto RDs already, a configured one is withdrawn
	 * here) and stays live; the caller derives the RDs from rd_id and the
	 * claims and originates what holds one.
	 */
	frr_each (mevpn_bds, &mevpn.bds, bd) {
		struct mevpn_at at = mevpn_at_of(bgp, bd);

		if (at.vpn)
			mevpn_rd_leave(bgp, bd, at.vpn, &prd_was);
		bd->rd_held = mevpn_rd_holds(bd);
		mevpn_evaluate(bd, &at);
	}
	frr_each (mevpn_ipvrfs, &mevpn_ipvrfs_list, ip) {
		struct mevpn_ipvrf_at at = { .bgp_vrf = mevpn_ipvrf_instance(ip) };

		if (at.bgp_vrf)
			mevpn_ipvrf_rd_leave(ip, at.bgp_vrf, &prd_was);
		else
			mevpn_ipvrf_rd_follow(ip);
		ip->rd_held = mevpn_ipvrf_rd_holds(ip);
		mevpn_ipvrf_evaluate(ip, &at);
	}
	/*
	 * The replays of the objects that may go live: inside a commit after
	 * the release of its hold (bgp_model_evpn_requests()), as every
	 * request of a commit; a router-id zebra gives outside of one asks now.
	 */
	if (!bgp_commit_held())
		bgp_model_evpn_requests();
}

void bgp_model_evpn_terminate(void)
{
	struct mevpn_ipvrf *ip;
	struct mevpn_bd *bd;

	bgp_evpn_domain_terminate();
	if (!mevpn.inited)
		return;
	event_cancel(&mevpn.t_retry);
	event_cancel(&mevpn.t_replay_again);
	mevpn_apply_end();
	bgp_rd_index_on_grant(BGP_RD_INDEX_TREE, NULL);
	bgp_rd_index_on_grant(BGP_RD_INDEX_TREE_IPVRF, NULL);
	while ((bd = mevpn_bds_pop(&mevpn.bds))) {
		event_cancel(&bd->t_held);
		mevpn_claim_release(bd);
		darr_free(bd->subnets);
		if (bd->tenant[0])
			mevpn_bds_tenant_del(&mevpn.bds_by_tenant, bd);
		XFREE(MTYPE_BGP_MODEL_EVPN_BD, bd);
	}
	mevpn_bds_fini(&mevpn.bds);
	mevpn_bds_tenant_fini(&mevpn.bds_by_tenant);
	while ((ip = mevpn_ipvrfs_pop(&mevpn_ipvrfs_list))) {
		mevpn_ipvrfs_l3vni_del(&mevpn_ipvrfs_by_l3vni, ip);
		mevpn_ipvrf_claim_release(ip);
		XFREE(MTYPE_BGP_MODEL_EVPN_IPVRF, ip);
	}
	mevpn_ipvrfs_fini(&mevpn_ipvrfs_list);
	mevpn_ipvrfs_l3vni_fini(&mevpn_ipvrfs_by_l3vni);
	mevpn.inited = false;
}

/* ------------------------------------------------------------------ */
/* zebra's messages                                                   */
/* ------------------------------------------------------------------ */

bool bgp_model_evpn_live(const struct zapi_evpn_name *name)
{
	struct mevpn_bd *bd = mevpn_of_name(name);

	return bd && mevpn_live(bd);
}

bool bgp_model_evpn_vni_stale(vni_t vni)
{
	struct mevpn_bd *bd = mevpn_find(vni);

	return bd && bd->bind.bind == BGP_EVPN_BD_STALE;
}

bool bgp_model_evpn_vni_name(vni_t vni, struct zapi_evpn_name *name)
{
	struct mevpn_bd *bd = mevpn_find(vni);

	if (bd)
		mevpn_bd_name(bd, name);
	return bd != NULL;
}

bool bgp_model_evpn_l3vni_name(const struct bgp *bgp_vrf, struct zapi_evpn_name *name)
{
	const struct mevpn_ipvrf *ip = mevpn.inited && bgp_vrf->l3vni ? mevpn_ipvrf_of(bgp_vrf)
								      : NULL;

	if (!ip || ip->l3vni != bgp_vrf->l3vni)
		return false;
	mevpn_ipvrf_name(ip, name);
	return true;
}

/*
 * The object a VNI message of zebra is of: the one of its name, where the
 * header's instance is the EVPN instance; an add also needs EVPN on.
 * zebra names the underlay in the header of every VNI message, the SVI's
 * VRF decides whether the add fits the object, not whose it is. NULL: the
 * message is dropped. at is where the object's binding acts.
 */
static struct mevpn_bd *mevpn_of_message(struct bgp *bgp, const struct zapi_evpn_name *name,
					 bool add, struct mevpn_at *at)
{
	struct bgp *base = mevpn_base();
	struct mevpn_bd *bd;

	if (!bgp || !base || bgp != base || (add && !mevpn.on))
		return NULL;
	bd = mevpn_of_name(name);
	if (bd)
		*at = mevpn_at_of(base, bd);
	return bd;
}

/* zebra's message what of the instance name finds no object of that name. */
static void mevpn_dropped_log(const char *what, const struct zapi_evpn_name *name)
{
	char buf[ZAPI_EVPN_NAME_STRLEN];

	if (BGP_DEBUG(zebra, ZEBRA))
		zlog_debug("Rx %s of %s dropped, it is not declared", what,
			   zapi_evpn_name_str(name, buf, sizeof(buf)));
}

/*
 * zebra's add: the object takes the observation and is published from it
 * where it fits, live or live again with what changed, the one way an
 * object becomes live. One that goes live from not being published asks
 * for its replay where bgpd may have dropped what zebra sent of it since
 * the last request that covers it: zebra sends its MACs and neighbors
 * once, so a silent host comes back only with the replay. A request asked
 * since (by the object, or the full replay) is answered after this add,
 * with them. Without its RD it goes live and imports, it originates
 * nothing.
 */
int bgp_model_evpn_vni_add(struct bgp *bgp, const struct zapi_evpn_name *name, struct ipaddr *vtep,
			   vrf_id_t tenant_vrf_id, struct in_addr mcast_grp, ifindex_t svi_ifindex)
{
	struct mevpn_at at;
	struct mevpn_bd *bd = mevpn_of_message(bgp, name, true, &at);
	enum bgp_evpn_bd_bind was;

	if (!bd) {
		mevpn_dropped_log("VNI ADD", name);
		return 0;
	}
	was = mevpn_bind_current(bd, &at);
	bd->vtep = *vtep;
	bd->tenant_vrf_id = tenant_vrf_id;
	bd->mcast_grp = mcast_grp;
	bd->svi_ifindex = svi_ifindex;
	return mevpn_bind_do(bd, bgp_evpn_bd_svi_input(mevpn_svi(bd), true), was, &at);
}

/*
 * zebra's delete: what zebra bound is gone with it, the RD conflict stays.
 * What may have been dropped of it stays so: zebra sends nothing of a VNI
 * it does not have, and what it learns after its next add follows that
 * add.
 */
int bgp_model_evpn_vni_del(struct bgp *bgp, const struct zapi_evpn_name *name)
{
	struct mevpn_at at;
	struct mevpn_bd *bd = mevpn_of_message(bgp, name, false, &at);

	if (!bd) {
		mevpn_dropped_log("VNI DEL", name);
		return 0;
	}
	return mevpn_bind(bd, BGP_EVPN_BD_IN_DEL, &at);
}

void bgp_model_evpn_vnis_synced(struct bgp *bgp, struct evpn_bd **vpns, bool complete)
{
	struct mevpn_at at = { .bgp = bgp };
	enum bgp_evpn_bd_bind was;
	struct evpn_bd **vpnp;
	struct mevpn_bd *bd;

	if (!bgp || bgp != mevpn_base())
		return;
	darr_foreach_p (vpns, vpnp) {
		bd = mevpn_find((*vpnp)->vni);
		if (!bd)
			continue;
		at.vpn = *vpnp;
		was = mevpn_bind_current(bd, &at);
		if (bd->bind.bind == BGP_EVPN_BD_STALE && bgp_debug_zebra(NULL))
			zlog_debug("VNI %u gone with the old zebra", bd->vni);
		mevpn_bind_do(bd,
			      complete ? BGP_EVPN_BD_IN_SYNC_COMPLETE
				       : BGP_EVPN_BD_IN_SYNC_INCOMPLETE,
			      was, &at);
	}
}

/* the replay of an object asked and not done yet */
static bool mevpn_object_replay_out(void)
{
	struct mevpn_ipvrf *ip;
	struct mevpn_bd *bd;

	frr_each (mevpn_bds, &mevpn.bds, bd)
		if (bd->replay_pending)
			return true;
	frr_each (mevpn_ipvrfs, &mevpn_ipvrfs_list, ip)
		if (ip->replay_pending)
			return true;
	return false;
}

/* the full replay again after an incomplete one, once no object replay is out */
static void mevpn_replay_again(struct event *event)
{
	if (mevpn_object_replay_out()) {
		event_add_timer_msec(bm->master, mevpn_replay_again, NULL, mevpn.replay_again_ms,
				     &mevpn.t_replay_again);
		return;
	}
	mevpn_request_all();
}

bool bgp_model_evpn_replay_all_done(vrf_id_t vrf_id, uint8_t ready, bool complete, uint32_t id)
{
	struct bgp *base = mevpn.inited && mevpn.on ? mevpn_base() : NULL;

	/*
	 * The answer of a read of an underlay bgpd left (zebra moved after
	 * bgpd): what it brought is not the underlay's, the request stays out
	 * for the read zebra makes in the underlay when it moves.
	 */
	if (base && vrf_id != base->vrf_id) {
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug("EVPN full replay %u done for VRF %u, the underlay is VRF %u: ignored",
				   id, vrf_id, base->vrf_id);
		if (ready && id && id == mevpn.replay_all)
			mevpn.replay_all_moved = true;
		return false;
	}
	if (!ready) {
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug("EVPN full replay %u: zebra has EVPN off, it keeps the request",
				   id);
		return false;
	}
	/*
	 * Only the DONE of the full replay asked last ends it: one of a
	 * request it replaced, or one of a read nobody asked for (id 0, EVPN
	 * went on at zebra), answers a read that began before that request,
	 * whose adds bgpd may have dropped. Its own DONE follows, after a
	 * read that began after it: the sweep waits for that one.
	 */
	if (id != mevpn.replay_all && (id || !mevpn.replay_all_moved)) {
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug("EVPN full replay %u done, the replay %u asked since follows",
				   id, mevpn.replay_all);
		return false;
	}
	mevpn.replay_all = 0;
	mevpn.replay_all_moved = false;
	mevpn_ipvrfs_absent_mark(id);
	/*
	 * Its kernel reads failed: the local MACs and neighbors it did not
	 * bring stay until a complete one leaves them out. Nothing else may
	 * ask for one, so ask again, later each time.
	 */
	if (complete) {
		event_cancel(&mevpn.t_replay_again);
		mevpn.replay_again_ms = 0;
		return true;
	}
	mevpn.replay_again_ms = mevpn.replay_again_ms
					? MIN(mevpn.replay_again_ms * 2, MEVPN_REPLAY_AGAIN_MAX_MS)
					: MEVPN_REPLAY_AGAIN_FIRST_MS;
	if (BGP_DEBUG(zebra, ZEBRA))
		zlog_debug("EVPN full replay %u incomplete, asked again in %u ms", id,
			   mevpn.replay_again_ms);
	event_add_timer_msec(bm->master, mevpn_replay_again, NULL, mevpn.replay_again_ms,
			     &mevpn.t_replay_again);
	return true;
}

void bgp_model_evpn_subnet(const struct zapi_evpn_name *name, const struct prefix *p, bool add)
{
	struct mevpn_bd *bd = mevpn_of_name(name);
	struct bgp *bgp_vrf;
	int i;

	if (!bd) {
		mevpn_dropped_log(add ? "subnet ADD" : "subnet DEL", name);
		return;
	}
	bgp_vrf = mevpn_subnets_instance(bd);
	i = mevpn_subnet_idx(bd, p);
	if (!add) {
		if (i >= 0)
			mevpn_subnet_end(bd, i, bgp_vrf);
		return;
	}
	if (i >= 0)
		bd->subnets[i].stale = false;
	else
		*darr_append(bd->subnets) = (struct mevpn_subnet){ .p = *p };
	/* its L3VNI's add announces it where that comes later */
	if (bgp_vrf)
		bgp_evpn_advertise_type5_route(bgp_vrf, NULL, p, NULL, family2afi(p->family),
					       SAFI_UNICAST, 0);
}

void bgp_model_evpn_subnets_synced(void)
{
	struct bgp *bgp_vrf;
	struct mevpn_bd *bd;
	unsigned int i;

	if (!mevpn.inited)
		return;
	frr_each (mevpn_bds, &mevpn.bds, bd) {
		if (!darr_len(bd->subnets))
			continue;
		bgp_vrf = mevpn_subnets_instance(bd);
		for (i = darr_len(bd->subnets); i > 0; i--) {
			if (!bd->subnets[i - 1].stale)
				continue;
			if (bgp_debug_zebra(NULL))
				zlog_debug("vpls %s: subnet %pFX gone with the old zebra",
					   bd->vpls, &bd->subnets[i - 1].p);
			mevpn_subnet_end(bd, i - 1, bgp_vrf);
		}
	}
}

/* The first bridge domain of the tenant of ip, and the one behind bd. */
static struct mevpn_bd *mevpn_tenant_first(const struct mevpn_ipvrf *ip)
{
	struct mevpn_bd key = {}, *bd;

	strlcpy(key.tenant, ip->tenant, sizeof(key.tenant));
	bd = mevpn_bds_tenant_find_gteq(&mevpn.bds_by_tenant, &key);
	return bd && !strcmp(bd->tenant, ip->tenant) ? bd : NULL;
}

static struct mevpn_bd *mevpn_tenant_next(const struct mevpn_ipvrf *ip, struct mevpn_bd *bd)
{
	bd = mevpn_bds_tenant_next(&mevpn.bds_by_tenant, bd);
	return bd && !strcmp(bd->tenant, ip->tenant) ? bd : NULL;
}

bool bgp_model_evpn_ipvrf_has_subnet(const struct bgp *bgp_vrf, const struct prefix *p)
{
	const struct mevpn_ipvrf *ip = mevpn_ipvrf_of(bgp_vrf);
	struct mevpn_bd *bd;

	if (!ip)
		return false;
	for (bd = mevpn_tenant_first(ip); bd; bd = mevpn_tenant_next(ip, bd))
		if (mevpn_subnet_idx(bd, p) >= 0)
			return true;
	return false;
}

void bgp_model_evpn_ipvrf_subnets(struct bgp *bgp_vrf,
				  void (*func)(struct bgp *bgp_vrf, const struct prefix *p,
					       void *arg),
				  void *arg)
{
	const struct mevpn_ipvrf *ip = mevpn_ipvrf_of(bgp_vrf);
	const struct mevpn_subnet *subnet;
	struct mevpn_bd *bd;

	if (!ip)
		return;
	for (bd = mevpn_tenant_first(ip); bd; bd = mevpn_tenant_next(ip, bd))
		darr_foreach_p (bd->subnets, subnet)
			func(bgp_vrf, &subnet->p, arg);
}

void bgp_model_evpn_zebra_connected(void)
{
	struct mevpn_subnet *subnet;
	struct mevpn_ipvrf *ip;
	struct mevpn_bd *bd;
	struct mevpn_at at;
	struct bgp *base;

	mevpn_init();
	base = mevpn_base();
	/* the requests of a zebra that went away went with it */
	mevpn.replay_all = 0;
	mevpn.replay_all_moved = false;
	mevpn.replay_again_ms = 0;
	/*
	 * A binding is the word of the zebra that gave it: what the new zebra
	 * holds comes with the full replay and binds again. Kept, a binding
	 * of a device that went while zebra was away would publish its
	 * object again at the next evaluation; an
	 * object that is not live until the replay's add asks for its replay
	 * (mevpn_ipvrf_evaluate()), and the full replay answers it.
	 */
	frr_each (mevpn_bds, &mevpn.bds, bd) {
		bd->replay_wanted = false;
		bd->replay_pending = 0;
		/*
		 * A published object stays until the new zebra's add or the
		 * echo of its full replay, without it, ends it; what the new
		 * zebra holds comes with the full replay.
		 */
		at = mevpn_at_of(base, bd);
		mevpn_bind(bd, BGP_EVPN_BD_IN_ZEBRA_UP, &at);
		/* every object's, also of one that is not published */
		darr_foreach_p (bd->subnets, subnet)
			subnet->stale = true;
	}
	frr_each (mevpn_ipvrfs, &mevpn_ipvrfs_list, ip) {
		ip->replay_wanted = false;
		ip->replay_pending = 0;
		mevpn_ipvrf_bind_step(ip, BGP_EVPN_LINK_IN_ZEBRA_UP);
	}
	/* EVPN off: asked when it goes on */
	mevpn_request_all();
}

void bgp_model_evpn_vrf_json(const struct bgp *bgp_vrf, json_object *json)
{
	const struct mevpn_ipvrf *ip = mevpn_ipvrf_of(bgp_vrf);
	json_object *conflict;

	if (!ip)
		return;
	json_object_string_add(json, "modelL3vpn", ip->tenant);
	json_object_string_add(json, "modelReason", mevpn_reason_text(ip->reason));
	if (ip->reason != MEVPN_OK)
		json_object_string_add(json, "modelReasonDetail", ip->detail);
	if (ip->reason == MEVPN_RD_CONFLICT) {
		conflict = json_object_new_object();
		json_object_string_add(conflict, "rd", ip->conflict_rd);
		json_object_string_add(conflict, "heldBy", ip->conflict_holder);
		json_object_object_add(json, "rdConflict", conflict);
	}
	json_object_boolean_add(json, "replayPending", ip->replay_pending != 0);
}

const char *bgp_model_evpn_vni_ipvrf(const struct evpn_bd *vpn, const char **reason)
{
	const struct mevpn_ipvrf *ip = vpn->bgp_vrf ? mevpn_ipvrf_of(vpn->bgp_vrf) : NULL;
	struct bgp *bgp_vrf;

	*reason = bgp_evpn_bd_link_reason_text(bgp_model_evpn_bd_link(vpn, NULL, &bgp_vrf));
	return ip ? ip->tenant : "";
}

void bgp_model_evpn_vni_json(vni_t vni, json_object *json)
{
	struct mevpn_bd *bd = mevpn_find(vni);
	json_object *conflict;

	if (!bd)
		return;
	json_object_string_add(json, "modelL3vpn", bd->tenant);
	json_object_string_add(json, "modelVpls", bd->vpls);
	json_object_string_add(json, "modelReason", mevpn_reason_text(bd->reason));
	if (bd->reason != MEVPN_OK)
		json_object_string_add(json, "modelReasonDetail", bd->detail);
	if (bd->reason == MEVPN_RD_CONFLICT) {
		conflict = json_object_new_object();
		json_object_string_add(conflict, "rd", bd->conflict_rd);
		json_object_string_add(conflict, "heldBy", bd->conflict_holder);
		json_object_object_add(json, "rdConflict", conflict);
	}
	json_object_boolean_add(json, "replayPending", bd->replay_pending != 0);
}

bool bgp_model_evpn_ipvrf_declared(const struct bgp *bgp)
{
	const char *vrf = bgp->inst_type == BGP_INSTANCE_TYPE_DEFAULT ? VRF_DEFAULT_NAME
								      : bgp->name;
	const struct bgp_evpn_domain_link *link;
	const struct bgp_evpn_domain *dom;

	for (dom = bgp_evpn_domain_first(); dom; dom = bgp_evpn_domain_next(dom))
		darr_foreach_p (dom->links, link)
			if (vrf && strmatch(link->vrf, vrf))
				return true;
	return false;
}

int bgp_model_evpn_l3vni_add(const struct zapi_evpn_name *name, vrf_id_t vrf_id,
			     struct ethaddr *svi_rmac, struct ethaddr *vrr_rmac,
			     struct ipaddr *originator, ifindex_t svi_ifindex, bool is_anycast_mac)
{
	struct mevpn_ipvrf *ip = mevpn.on ? mevpn_ipvrf_of_name(name) : NULL;
	struct mevpn_ipvrf_at at;

	if (!ip) {
		mevpn_dropped_log("L3VNI ADD", name);
		return 0;
	}
	at.bgp_vrf = mevpn_ipvrf_instance(ip);
	mevpn_ipvrf_bind_current(ip, &at);
	ip->vrf_id = vrf_id;
	ip->svi_rmac = *svi_rmac;
	ip->vrr_rmac = *vrr_rmac;
	ip->originator = *originator;
	ip->svi_ifindex = svi_ifindex;
	ip->is_anycast_mac = is_anycast_mac;
	mevpn_ipvrf_reason_set(ip, mevpn_ipvrf_check(ip));
	/*
	 * Published, or published again with what changed (the Router's MAC,
	 * the SVI); without its RD it imports and originates nothing. Without
	 * its tenant instance (the commit that makes it is not applied yet)
	 * the apply publishes it from this observation.
	 */
	mevpn_ipvrf_bind_do(ip,
			    mevpn_ipvrf_fits(ip, &at) ? BGP_EVPN_LINK_IN_ADD_FIT
						      : BGP_EVPN_LINK_IN_ADD_UNFIT,
			    &at);
	return 0;
}

/*
 * zebra has ip's L3VNI no more, which it had in the VRF vrf_id: the
 * observation ends, and the publication where that is the VRF of ip's
 * instance.
 */
static int mevpn_ipvrf_gone(struct mevpn_ipvrf *ip, vrf_id_t vrf_id)
{
	struct bgp *bgp = bgp_lookup_by_vrf_id(vrf_id);
	struct mevpn_ipvrf_at at;

	/* the instance at hand, where it is ip's, saves the search of the instances */
	at.bgp_vrf = bgp && mevpn_ipvrf_instance_runs(bgp) && mevpn_ipvrf_of(bgp) == ip
			     ? bgp
			     : mevpn_ipvrf_instance(ip);
	return mevpn_ipvrf_bind(ip,
				bgp && at.bgp_vrf == bgp ? BGP_EVPN_LINK_IN_DEL_FIT
							 : BGP_EVPN_LINK_IN_DEL_UNFIT,
				&at);
}

int bgp_model_evpn_l3vni_del(const struct zapi_evpn_name *name, vrf_id_t vrf_id)
{
	struct mevpn_ipvrf *ip = mevpn_ipvrf_of_name(name);

	if (!ip) {
		mevpn_dropped_log("L3VNI DEL", name);
		return 0;
	}
	return mevpn_ipvrf_gone(ip, vrf_id);
}

void bgp_model_evpn_vrf_away(struct bgp *bgp_vrf)
{
	struct mevpn_ipvrf *ip = mevpn_ipvrf_instance_runs(bgp_vrf) ? mevpn_ipvrf_of(bgp_vrf)
								    : NULL;
	struct mevpn_ipvrf_at at = { .bgp_vrf = bgp_vrf };

	/* zebra's observation names the VRF's id: it goes with it */
	if (ip)
		mevpn_ipvrf_bind(ip, BGP_EVPN_LINK_IN_AWAY, &at);
	else if (bgp_vrf->l3vni)
		bgp_evpn_local_l3vni_del_bgp(bgp_vrf, bgp_vrf->l3vni);
}

void bgp_model_evpn_ipvrf_synced(struct bgp *bgp_vrf)
{
	struct mevpn_ipvrf *ip = mevpn_ipvrf_instance_runs(bgp_vrf) ? mevpn_ipvrf_of(bgp_vrf)
								    : NULL;
	struct mevpn_ipvrf_at at = { .bgp_vrf = bgp_vrf };
	vrf_id_t vrf_id = bgp_vrf->vrf_id;
	vni_t l3vni = bgp_vrf->l3vni;

	/* the withdrawal acts on the instance, whatever its VRF id leads to */
	if (ip)
		mevpn_ipvrf_bind(ip, BGP_EVPN_LINK_IN_SYNC, &at);
	else
		mevpn_l3vni_gone_log(bgp_vrf);
	/*
	 * then as zebra's delete of the L3VNI, where the instance's id leads
	 * to it: an add since that names another VRF is the new zebra's word.
	 * An L3VNI of no IP-VRF goes too.
	 */
	if (!ip)
		bgp_evpn_local_l3vni_del_bgp(bgp_vrf, l3vni);
	else if (bgp_lookup_by_vrf_id(vrf_id) == bgp_vrf)
		mevpn_ipvrf_gone(ip, vrf_id);
}

void bgp_model_evpn_vrf_back(struct bgp *bgp_vrf)
{
	struct mevpn_ipvrf *ip = mevpn_ipvrf_of(bgp_vrf);

	if (ip)
		mevpn_ipvrf_request(ip);
}

void bgp_model_evpn_vrf_changed(const struct vrf *vrf)
{
	struct mevpn_bd *bd;
	struct mevpn_at at;
	struct bgp *base;

	if (!mevpn.inited || !mevpn.on)
		return;
	base = mevpn_base();
	frr_each (mevpn_bds, &mevpn.bds, bd) {
		/* the verdict on its SVI asks the tenant's VRF and the one with the SVI's number */
		if (!mevpn_observed(bd) ||
		    (strcmp(bd->vrf, vrf->name) && bd->tenant_vrf_id != vrf->vrf_id))
			continue;
		at = mevpn_at_of(base, bd);
		mevpn_evaluate(bd, &at);
		if (bd->replay_wanted)
			mevpn_request_object(bd);
	}
}

bool bgp_model_evpn_vni_rd_held(vni_t vni)
{
	struct mevpn_bd *bd = mevpn_find(vni);
	struct evpn_bd *vpn;
	struct bgp *bgp;

	/* a VNI no bridge domain declares has nothing claimed to lose */
	if (!bd)
		return true;
	if (!mevpn_rd_holds(bd))
		return false;
	/* an auto RD is derived from the VNI's rd_id (mevpn_rd_leave()) */
	vpn = bd->rd_auto ? mevpn_vpn(bd, &bgp) : NULL;
	return !vpn || vpn->evi->rd_id == bd->claim;
}

bool bgp_model_evpn_vni_rd_none(vni_t vni, char *buf, size_t size)
{
	struct mevpn_bd *bd = mevpn_find(vni);

	if (!bd)
		return false;
	if (!mevpn_rd_holds(bd))
		snprintfrr(buf, size, "its RD %s is held by %s", bd->conflict_rd,
			   bd->conflict_holder);
	else
		strlcpy(buf, "its RD index is granted, the RD is not derived yet", size);
	return true;
}

bool bgp_model_evpn_vrf_rd_none(const struct bgp *bgp_vrf, char *buf, size_t size)
{
	const struct mevpn_ipvrf *ip = mevpn_ipvrf_of(bgp_vrf);

	/* a model instance holds no index of its own: no IP-VRF, no RD */
	if (!ip) {
		strlcpy(buf, "no IP-VRF is declared for it", size);
		return true;
	}
	if (!mevpn_ipvrf_rd_holds(ip))
		snprintfrr(buf, size, "its RD %s is held by %s", ip->conflict_rd,
			   ip->conflict_holder);
	else
		strlcpy(buf, "its RD index is granted, the RD is not derived yet", size);
	return true;
}

bool bgp_model_evpn_vrf_rd_held(const struct bgp *bgp_vrf)
{
	const struct mevpn_ipvrf *ip = mevpn_ipvrf_of(bgp_vrf);

	return ip && mevpn_ipvrf_rd_derived(ip);
}

uint16_t bgp_model_evpn_vrf_rd_index(const struct bgp *bgp_vrf)
{
	const struct mevpn_ipvrf *ip;

	/* the default instance's IP-VRF too: its claim, from the tree's index space */
	ip = mevpn_ipvrf_of(bgp_vrf);
	return ip ? ip->rd_index : 0;
}

enum bgp_evpn_bd_link_reason bgp_model_evpn_bd_link(const struct evpn_bd *vpn, struct bgp *at_hand,
						    struct bgp **bgp_vrf)
{
	const struct mevpn_bd *bd = mevpn_find(vpn->vni);
	/* an IP-VRF is found by its VRF, its vrf entry says whose it is */
	const struct mevpn_ipvrf *ip = bd && bd->tenant[0] ? mevpn_ipvrf_find(bd->vrf) : NULL;
	/*
	 * Routed is the SVI of bgpd's own VNI: zebra's last add outlives the
	 * VNI it was about. The SVI was seen in a VRF by its number: it counts
	 * while that is the number of the tenant's VRF, which can go and be
	 * back under another one before zebra adds the VNI again. The L3VNI is the one the instance holds: the
	 * IP-VRF's binding takes the outcome of an add only after it.
	 */
	struct bgp_evpn_bd_link_in in = {
		.bind = bd ? bd->bind.bind : BGP_EVPN_BD_ABSENT,
		.tenant = bd ? bd->tenant : "",
		.routed = bd && vpn->svi_ifindex && mevpn_vrf_is_own(bd, vpn->tenant_vrf_id),
		.linked = vpn->bgp_vrf,
	};

	if (ip) {
		/* a guess that saves the search of the instances, checked */
		if (!at_hand)
			at_hand = vpn->bgp_vrf ? vpn->bgp_vrf
					       : bgp_lookup_by_vrf_id(vpn->tenant_vrf_id);
		in.instance = at_hand && mevpn_ipvrf_instance_runs(at_hand) &&
					      mevpn_ipvrf_of(at_hand) == ip
				      ? at_hand
				      : mevpn_ipvrf_instance(ip);
		in.ipvrf_tenant = ip->tenant;
		in.l3vni = ip->l3vni;
		in.instance_l3vni = in.instance ? in.instance->l3vni : 0;
	}
	*bgp_vrf = in.instance;
	return bgp_evpn_bd_link_decide(&in);
}

void bgp_model_evpn_ipvrf_bds(struct bgp *bgp_vrf,
			      void (*func)(struct evpn_bd *vpn, struct bgp *bgp_vrf))
{
	const struct mevpn_ipvrf *ip = mevpn_ipvrf_of(bgp_vrf);
	struct bgp *base = mevpn_base();
	struct mevpn_bd *bd;
	struct evpn_bd *vpn;

	if (!ip || !base)
		return;
	for (bd = mevpn_tenant_first(ip); bd; bd = mevpn_tenant_next(ip, bd)) {
		/* one the commit has not made yet gets its link with its SVI */
		vpn = evpn_bd_lookup(base, bd->vni);
		if (vpn)
			func(vpn, bgp_vrf);
	}
}

void bgp_model_evpn_replay_done(const struct zapi_evpn_name *name, bool ready, uint32_t id)
{
	/*
	 * The object's replay is no longer pending where the DONE answers its
	 * last request: a DONE of a request of an earlier object of the name,
	 * or of an earlier request of this one, leaves it pending.
	 */
	struct mevpn_bd *bd = mevpn_of_name(name);
	struct mevpn_ipvrf *ip = mevpn_ipvrf_of_name(name);
	char buf[ZAPI_EVPN_NAME_STRLEN];

	if (BGP_DEBUG(zebra, ZEBRA))
		zlog_debug("EVPN replay %u of %s done", id,
			   zapi_evpn_name_str(name, buf, sizeof(buf)));
	if (!id)
		return;
	if (bd && bd->replay_pending == id)
		bd->replay_pending = 0;
	if (ip && ip->replay_pending == id) {
		ip->replay_pending = 0;
		if (ready)
			mevpn_ipvrf_replay_ended(ip, "replay", id);
	}
}

#ifdef DEV_BUILD
/*
 * A test hook, in a development build: ask zebra for a replay, as bgpd
 * does for an object a commit declares. Its answer shows in zebra's client
 * counters (show zebra client json) and in zebra's debug log, its DONE with
 * the id given (0 without one): a test's ids are MEVPN_REPLAY_ID_TEST and
 * up, which no request of bgpd's own carries, and it finds the DONE of its
 * request. An instance bgpd does not have is asked for under a name of the
 * domain "-": zebra ends that request at its place among bgpd's messages,
 * as it ends each request.
 */
DEFUN_HIDDEN (test_bgp_evpn_zebra_replay,
	      test_bgp_evpn_zebra_replay_cmd,
	      "test bgp evpn zebra-replay <all|vni (1-16777215)|vrf NAME> [id (4026531840-4294967295)]",
	      "Test\n"
	      BGP_STR
	      "EVPN\n"
	      "Ask zebra to replay its EVPN state\n"
	      "Everything\n"
	      "One L2VNI\n"
	      "VNI number\n"
	      "One IP-VRF\n"
	      "VRF name\n"
	      "The request's id, in zebra's DONE\n"
	      "Request id\n")
{
	/* test bgp evpn zebra-replay WHAT [VALUE] [id ID]: the keyword is argv[4] */
	const char *what = argv[4]->text;
	const struct mevpn_ipvrf *ip;
	struct zapi_evpn_name name;
	uint32_t id = 0;
	vni_t vni;
	int idx = 0;

	if (argv_find(argv, argc, "id", &idx))
		id = strtoul(argv[idx + 1]->arg, NULL, 10);
	if (strmatch(what, "all")) {
		bgp_zebra_evpn_replay_request(ZAPI_EVPN_REPLAY_ALL, NULL, id);
		return CMD_SUCCESS;
	}
	if (strmatch(what, "vni")) {
		vni = strtoul(argv[5]->arg, NULL, 10);
		if (!bgp_model_evpn_vni_name(vni, &name))
			zapi_evpn_name_l2(&name, "-", "-", "", vni);
	} else {
		ip = mevpn_ipvrf_find(argv[5]->arg);
		if (ip)
			mevpn_ipvrf_name(ip, &name);
		else
			zapi_evpn_name_l3(&name, "-", "-", 0);
	}
	bgp_zebra_evpn_replay_request(ZAPI_EVPN_REPLAY_INSTANCE, &name, id);
	return CMD_SUCCESS;
}
#endif /* DEV_BUILD */

void bgp_model_evpn_vty_init(void)
{
#ifdef DEV_BUILD
	install_element(ENABLE_NODE, &test_bgp_evpn_zebra_replay_cmd);
#endif
	/* the RD index space filled and given back, both modes */
	bgp_rd_index_vty_init();
}

bool bgp_model_evpn_replay_open(void)
{
	const struct bgp *base = mevpn.on ? mevpn_base() : NULL;

	return base && (mevpn.replay_all || mevpn.replay_again_ms ||
			(base->evpn_info && base->evpn_info->zebra_sync_id));
}
