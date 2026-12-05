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
#include "zclient.h"

#include "zebra/zebra_services_resolve.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_cfg.h"
#include "bgpd/bgp_debug.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_cfg.h"
#include "bgpd/bgp_evpn_mh.h"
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
	/* another holder has the index of the object's RD */
	MEVPN_RD_CONFLICT,
};

PREDECL_HASH(mevpn_bds);

/* The object of one bridge domain in the domain: an L2VNI (MAC-VRF). */
struct mevpn_bd {
	struct mevpn_bds_item item;
	vni_t vni;

	/* declared: the service, the tenant's VRF name */
	char l3vpn[MEVPN_NAMSIZ];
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

	/* bound: zebra's last add, while zebra has the VNI */
	bool bound;
	struct ipaddr vtep;
	vrf_id_t tenant_vrf_id;
	struct in_addr mcast_grp;
	ifindex_t svi_ifindex;

	/* why it is not live, with the text shown */
	enum mevpn_reason reason;
	char detail[160];
	/* the RD whose index another holder has, and who */
	char conflict_rd[RD_ADDRSTRLEN];
	char conflict_holder[80];

	/* a replay of the object is to be asked, or asked and not done */
	bool replay_wanted;
	bool replay_pending;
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

/* One bridge domain the tree declares in the domain. */
struct mevpn_decl {
	vni_t vni;
	const char *l3vpn;
	const char *vpls;
	const char *vrf;
	const struct lyd_node *entry;
};

static struct {
	bool inited;
	struct mevpn_bds_head bds;
	/* EVPN on in bgpd: the base instance's evpn_model_domain */
	bool on;
	/* the apply of this commit turned it on: the full replay follows */
	bool went_on;
	/* the id of the last request to zebra */
	uint32_t replay_id;
	/* the full replay asked and not answered, or kept by zebra; 0: none */
	uint32_t replay_all;
	/* the retry of blocked objects after a release of an index */
	struct event *t_retry;
} mevpn;

/* The EVPN instance of a model bgpd is the base instance. */
static struct bgp *mevpn_base(void)
{
	struct bgp *bgp = bgp_get_evpn();

	return bgp && bgp->inst_type == BGP_INSTANCE_TYPE_DEFAULT ? bgp : NULL;
}

static struct mevpn_bd *mevpn_find(vni_t vni)
{
	struct mevpn_bd key = { .vni = vni };

	if (!mevpn.inited)
		return NULL;
	return mevpn_bds_find(&mevpn.bds, &key);
}

/* The VNI of the base instance that bd's object publishes through, NULL if none. */
static struct bgpevpn *mevpn_vpn(const struct mevpn_bd *bd, struct bgp **bgpp)
{
	struct bgp *bgp = mevpn_base();

	*bgpp = bgp;
	return bgp ? bgp_evpn_lookup_vni(bgp, bd->vni) : NULL;
}

static bool mevpn_live(const struct mevpn_bd *bd)
{
	struct bgp *bgp;
	struct bgpevpn *vpn = mevpn_vpn(bd, &bgp);

	return vpn && is_vni_live(vpn);
}

/* Every local route of bd's VNI withdrawn: not live, still declared. */
static void mevpn_unpublish(const struct mevpn_bd *bd)
{
	struct bgp *bgp;
	struct bgpevpn *vpn = mevpn_vpn(bd, &bgp);

	/* a configured VNI stays (bgp_evpn_local_vni_del()) */
	if (vpn && is_vni_live(vpn))
		bgp_evpn_local_vni_del(bgp, bd->vni);
}

static uint32_t mevpn_next_id(void)
{
	if (++mevpn.replay_id == 0)
		mevpn.replay_id = 1;
	return mevpn.replay_id;
}

/* Ask for the full replay, where EVPN is on and none is outstanding. */
static void mevpn_request_all(void)
{
	if (!mevpn.on || mevpn.replay_all || !bgp_zebra_evpn_connected())
		return;
	mevpn.replay_all = mevpn_next_id();
	bgp_zebra_evpn_replay_request(ZAPI_EVPN_REPLAY_ALL, 0, NULL, mevpn.replay_all);
}

static void mevpn_request_object(struct mevpn_bd *bd)
{
	bd->replay_wanted = false;
	if (!mevpn.on || !bgp_zebra_evpn_connected())
		return;
	bd->replay_pending = true;
	bgp_zebra_evpn_replay_request(ZAPI_EVPN_REPLAY_L2VNI, bd->vni, NULL, mevpn_next_id());
}

static const char *mevpn_reason_text(enum mevpn_reason reason)
{
	switch (reason) {
	case MEVPN_OK:
		break;
	case MEVPN_WRONG_VRF:
		return "wrong VRF";
	case MEVPN_RD_CONFLICT:
		return "RD conflict";
	}
	return "none";
}

/* bd is kept apart for reason (MEVPN_OK: no longer): one warning per change. */
static void mevpn_reason_set(struct mevpn_bd *bd, enum mevpn_reason reason)
{
	if (bd->reason == reason)
		return;
	if (reason == MEVPN_OK)
		zlog_info("EVPN: l3vpn %s vpls %s VNI %u: %s is gone, it may go live", bd->l3vpn,
			  bd->vpls, bd->vni, mevpn_reason_text(bd->reason));
	else
		zlog_warn("EVPN: l3vpn %s vpls %s VNI %u is not published: %s", bd->l3vpn,
			  bd->vpls, bd->vni, bd->detail);
	bd->reason = reason;
}

/* The checks on what bd holds and zebra bound, the RD first. */
static enum mevpn_reason mevpn_check(struct mevpn_bd *bd)
{
	struct vrf *vrf;

	if (bd->want_index && !bd->claim) {
		snprintfrr(bd->detail, sizeof(bd->detail), "its RD %s is held by %s",
			   bd->conflict_rd, bd->conflict_holder);
		return MEVPN_RD_CONFLICT;
	}
	/* no SVI: L2 only, any VRF */
	if (bd->bound && bd->svi_ifindex) {
		vrf = vrf_lookup_by_id(bd->tenant_vrf_id);
		if (!vrf || strcmp(vrf->name, bd->vrf)) {
			snprintfrr(bd->detail, sizeof(bd->detail),
				   "its SVI is in VRF %s, the tenant's VRF is %s",
				   vrf ? vrf->name : "unknown", bd->vrf);
			return MEVPN_WRONG_VRF;
		}
	}
	bd->detail[0] = '\0';
	return MEVPN_OK;
}

/*
 * bd as its identities allow: unpublished with its reason, or, where
 * nothing holds it back and it is not live, a replay of it asked (retry:
 * whatever held it back may have changed) so zebra's add comes again.
 */
static void mevpn_evaluate(struct mevpn_bd *bd, bool retry)
{
	enum mevpn_reason was = bd->reason;
	enum mevpn_reason reason = mevpn_check(bd);

	mevpn_reason_set(bd, reason);
	if (reason != MEVPN_OK) {
		mevpn_unpublish(bd);
		return;
	}
	if (!mevpn_live(bd) && (retry || was != MEVPN_OK))
		bd->replay_wanted = true;
}

/* ------------------------------------------------------------------ */
/* the RD indexes                                                     */
/* ------------------------------------------------------------------ */

static const char *mevpn_holder_text(const struct bgp_rd_index_holder *h, char *buf, size_t size)
{
	const struct mevpn_bd *other;

	switch (h->kind) {
	case BGP_RD_INDEX_INSTANCE:
		snprintfrr(buf, size, "the instance %s",
			   ((const struct bgp *)h->object)->name_pretty);
		break;
	case BGP_RD_INDEX_VNI:
		snprintfrr(buf, size, "VNI %u", ((const struct bgpevpn *)h->object)->vni);
		break;
	case BGP_RD_INDEX_ES_FRAG:
		snprintfrr(buf, size, "an ES fragment");
		break;
	case BGP_RD_INDEX_TREE:
		other = h->object;
		snprintfrr(buf, size, "l3vpn %s vpls %s", other->l3vpn, other->vpls);
		break;
	}
	return buf;
}

/* The index bd's RD uses with the router-id router_id, 0: none. */
static uint16_t mevpn_index_of(const struct mevpn_bd *bd, struct in_addr router_id)
{
	if (bd->rd_auto)
		return bd->want_index;
	/* a configured type-1 RD that is router-id:index reserves the index */
	if (bd->prd.val[0] == 0 && bd->prd.val[1] == RD_TYPE_IP && router_id.s_addr &&
	    !memcmp(&bd->prd.val[2], &router_id, sizeof(router_id)))
		return (bd->prd.val[6] << 8) | bd->prd.val[7];
	return 0;
}

/* bd gives its index back. */
static void mevpn_claim_release(struct mevpn_bd *bd)
{
	uint16_t index = bd->claim;

	if (!index)
		return;
	bd->claim = 0;
	bgp_rd_index_release(index, bd);
}

/* bd claims want_index; false: another holder has it (shown). */
static bool mevpn_claim_take(struct mevpn_bd *bd, struct in_addr router_id)
{
	const struct bgp_rd_index_holder *holder;
	struct prefix_rd prd;

	if (!bd->want_index || bd->claim == bd->want_index)
		return true;
	holder = bgp_rd_index_claim(bd->want_index, BGP_RD_INDEX_TREE, bd);
	if (!holder) {
		bd->claim = bd->want_index;
		bd->conflict_rd[0] = '\0';
		bd->conflict_holder[0] = '\0';
		return true;
	}
	form_auto_rd(router_id, bd->want_index, &prd);
	prefix_rd2str(&prd, bd->conflict_rd, sizeof(bd->conflict_rd), ASNOTATION_PLAIN);
	mevpn_holder_text(holder, bd->conflict_holder, sizeof(bd->conflict_holder));
	return false;
}

/*
 * The claims of every object to the indexes their RDs use now: first
 * every claim that changes is given back (a swap of indexes between two
 * objects never meets itself), then each object claims (an object whose
 * index another holder has is blocked). An auto RD's VNI takes the claim
 * as its rd_id, from which bgp_evpn_derive_auto_rd() derives it.
 */
static void mevpn_claims(struct bgp *base)
{
	struct in_addr router_id = base->router_id;
	struct mevpn_bd *bd;

	frr_each (mevpn_bds, &mevpn.bds, bd) {
		/* a configured RD reserves its index while it is router-id:index */
		if (!bd->rd_auto)
			bd->want_index = mevpn_index_of(bd, router_id);
		if (bd->claim && bd->claim != bd->want_index)
			mevpn_claim_release(bd);
	}
	frr_each (mevpn_bds, &mevpn.bds, bd)
		mevpn_claim_take(bd, router_id);
}

/*
 * The VNI of bd takes the claim as the index of its auto RD, the RD
 * derived again where it changes: under the old RD withdrawn first, so an
 * object that lost its index withdraws and derives no RD.
 */
static void mevpn_rd_bind(struct bgp *base, struct mevpn_bd *bd)
{
	struct bgpevpn *vpn = bgp_evpn_lookup_vni(base, bd->vni);
	struct bgp_evpn_vni_want want;

	if (!vpn || !bd->rd_auto || vpn->rd_id == bd->claim)
		return;
	if (!bd->claim)
		mevpn_unpublish(bd);
	vpn->rd_id = bd->claim;
	bgp_evpn_vni_want_get(vpn, &want);
	bgp_evpn_vni_policy_apply(base, vpn, &want);
	bgp_evpn_vni_want_fini(&want);
}

/* The blocked objects try their claims again, the RDs derived, the replays asked. */
static void mevpn_retry(struct event *event)
{
	struct bgp *base = mevpn_base();
	struct mevpn_bd *bd;

	if (!base || !mevpn.on)
		return;
	mevpn_claims(base);
	frr_each (mevpn_bds, &mevpn.bds, bd) {
		mevpn_rd_bind(base, bd);
		mevpn_evaluate(bd, false);
	}
	frr_each (mevpn_bds, &mevpn.bds, bd)
		if (bd->replay_wanted)
			mevpn_request_object(bd);
}

/* A reserved index was released (bgp_rd_index_on_release()): retry, as an event. */
static void mevpn_index_released(uint16_t index)
{
	if (!mevpn.on || !bm || !bm->master)
		return;
	event_add_event(bm->master, mevpn_retry, NULL, 0, &mevpn.t_retry);
}

static void mevpn_init(void)
{
	if (mevpn.inited)
		return;
	mevpn_bds_init(&mevpn.bds);
	bgp_rd_index_on_release(mevpn_index_released);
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

/* EVPN is on in new: a domain, and the base instance with its AS. */
static bool mevpn_tree_on(const struct lyd_node *new)
{
	return mevpn_domain(new) && new && yang_dnode_exists(new, "/frr-bgp:bgp/autonomous-system");
}

/* The bridge domains new declares (darr), in the order of the tree. */
static struct mevpn_decl *mevpn_decls(const struct lyd_node *new)
{
	const struct lyd_node *services = new ? yang_dnode_get(new, BGP_MODEL_SERVICES) : NULL;
	const struct lyd_node *l3vpn, *vpls, *entry;
	struct mevpn_decl *decls = NULL, *d;

	if (!services)
		return NULL;
	LY_LIST_FOR (lyd_child(services), l3vpn) {
		if (!mevpn_named(l3vpn, "l3vpn"))
			continue;
		LY_LIST_FOR (lyd_child(l3vpn), vpls) {
			if (!mevpn_named(vpls, "vpls"))
				continue;
			LY_LIST_FOR (lyd_child(vpls), entry) {
				if (!mevpn_named(entry, "domain") ||
				    !yang_dnode_exists(entry, "evpn/vni"))
					continue;
				d = darr_appendz(decls);
				d->vni = yang_dnode_get_uint32(entry, "evpn/vni");
				d->l3vpn = yang_dnode_get_string(l3vpn, "name");
				d->vpls = yang_dnode_get_string(vpls, "name");
				d->vrf = bgp_model_tenant_vrf(l3vpn);
				d->entry = entry;
			}
		}
	}
	return decls;
}

static const struct mevpn_decl *mevpn_decl_find(struct mevpn_decl *decls, vni_t vni)
{
	struct mevpn_decl *d;

	darr_foreach_p (decls, d)
		if (d->vni == vni)
			return d;
	return NULL;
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
 * The RD of a BD entry into bd: auto (rd/auto-index, else the VNI, the
 * rules refuse one above 65535) or configured, encoded as str2prefix_rd()
 * encodes its type and printed as bgpd prints it.
 */
static void mevpn_rd_read(struct mevpn_bd *bd, const struct lyd_node *entry,
			  enum asnotation_mode asnotation)
{
	const struct lyd_node *rd = yang_dnode_get(entry, "evpn/rd");
	const struct lyd_node *kind;
	uint8_t *pnt = bd->prd.val;
	struct in_addr ip;

	memset(&bd->prd, 0, sizeof(bd->prd));
	bd->prd.family = AF_UNSPEC;
	bd->prd.prefixlen = 64;
	bd->rd_pretty[0] = '\0';
	bd->rd_auto = true;
	bd->want_index = bd->vni <= UINT16_MAX ? bd->vni : 0;
	if (!rd)
		return;
	/* the cases of the choice are the children of the container */
	LY_LIST_FOR (lyd_child(rd), kind) {
		if (mevpn_named(kind, "auto-index")) {
			bd->want_index = yang_dnode_get_uint16(kind, NULL);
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
		bd->rd_auto = false;
		bd->want_index = 0;
		prefix_rd2str(&bd->prd, bd->rd_pretty, sizeof(bd->rd_pretty), asnotation);
		return;
	}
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
		break;
	}
	/* unset and if-no-manual are the default mode */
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
 * base instance staying) on the base instance and the process: DAD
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
}

/* ------------------------------------------------------------------ */
/* the passes of one apply                                            */
/* ------------------------------------------------------------------ */

void bgp_model_evpn_reserve(const struct lyd_node *new)
{
	const struct lyd_node *base_node = new ? yang_dnode_get(new, "/frr-bgp:bgp") : NULL;
	struct mevpn_decl *decls, *d;
	struct in_addr router_id = {};
	struct bgp *base = mevpn_base();
	struct mevpn_bd tmp;
	uint16_t index;

	mevpn_init();
	bgp_rd_index_reserve_begin();
	if (!mevpn_tree_on(new))
		return;
	/* the router-id the final tree writes, else the one the base runs with */
	if (base_node && bgp_model_written_itself(base_node, "router-id"))
		yang_dnode_get_ipv4(&router_id, base_node, "router-id");
	else if (base)
		router_id = base->router_id;
	decls = mevpn_decls(new);
	darr_foreach_p (decls, d) {
		memset(&tmp, 0, sizeof(tmp));
		tmp.vni = d->vni;
		mevpn_rd_read(&tmp, d->entry, base ? base->asnotation : ASNOTATION_PLAIN);
		index = mevpn_index_of(&tmp, router_id);
		if (index)
			bgp_rd_index_reserve(index);
	}
	darr_free(decls);
}

/* bd ends: unpublished, its VNI freed, its index given back. */
static void mevpn_retire(struct mevpn_bd *bd)
{
	struct bgp *bgp;
	struct bgpevpn *vpn = mevpn_vpn(bd, &bgp);

	if (vpn) {
		mevpn_unpublish(bd);
		vpn = bgp_evpn_lookup_vni(bgp, bd->vni);
		/* not live now: freed */
		if (vpn)
			bgp_evpn_vni_unset(bgp, vpn);
	}
	mevpn_claim_release(bd);
	mevpn_bds_del(&mevpn.bds, bd);
	XFREE(MTYPE_BGP_MODEL_EVPN_BD, bd);
}

void bgp_model_evpn_release(const struct lyd_node *new)
{
	struct bgp *base = mevpn_base();
	bool on = mevpn_tree_on(new);
	struct mevpn_decl *decls = on ? mevpn_decls(new) : NULL;
	const struct mevpn_decl *d;
	struct mevpn_bd *bd;

	mevpn_init();
	/*
	 * An object the final tree no longer declares, or declares for
	 * another service or VRF (a new owner: retired and made again),
	 * ends here, before the tenants and the base instance end.
	 */
	frr_each_safe (mevpn_bds, &mevpn.bds, bd) {
		d = mevpn_decl_find(decls, bd->vni);
		if (d && !strcmp(d->l3vpn, bd->l3vpn) && !strcmp(d->vpls, bd->vpls) &&
		    !strcmp(d->vrf, bd->vrf))
			continue;
		mevpn_retire(bd);
	}
	darr_free(decls);
	if (on)
		return;
	/* EVPN off: the domain or the base instance goes */
	mevpn.on = false;
	mevpn.went_on = false;
	if (!base || !base->evpn_model_domain)
		return;
	base->evpn_model_domain = false;
	/* the base stays: the domain's settings back to their defaults */
	if (new && yang_dnode_exists(new, "/frr-bgp:bgp/autonomous-system"))
		mevpn_domain_apply(base, NULL);
}

void bgp_model_evpn_apply(const struct lyd_node *new)
{
	struct bgp *base = mevpn_base();
	const struct lyd_node *domain = mevpn_domain(new);
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	struct bgp_evpn_vni_want want;
	struct mevpn_decl *decls, *d;
	struct bgpevpn *vpn;
	struct mevpn_bd *bd;
	bool made;

	mevpn_init();
	if (!base || !mevpn_tree_on(new)) {
		mevpn.on = false;
		return;
	}
	if (!base->evpn_model_domain) {
		base->evpn_model_domain = true;
		mevpn.went_on = true;
	}
	mevpn.on = true;
	mevpn_domain_apply(base, domain);

	decls = mevpn_decls(new);
	darr_foreach_p (decls, d) {
		bd = mevpn_find(d->vni);
		made = !bd;
		if (made) {
			bd = XCALLOC(MTYPE_BGP_MODEL_EVPN_BD, sizeof(*bd));
			bd->vni = d->vni;
			strlcpy(bd->l3vpn, d->l3vpn, sizeof(bd->l3vpn));
			strlcpy(bd->vpls, d->vpls, sizeof(bd->vpls));
			strlcpy(bd->vrf, d->vrf, sizeof(bd->vrf));
			mevpn_bds_add(&mevpn.bds, bd);
			/* zebra's add came before it, dropped: asked again */
			bd->replay_wanted = true;
		}
		mevpn_rd_read(bd, d->entry, base->asnotation);
	}
	/* every changed claim given back before any is taken (swaps of indexes) */
	mevpn_claims(base);

	darr_foreach_p (decls, d) {
		bd = mevpn_find(d->vni);
		vpn = bgp_evpn_lookup_vni(base, d->vni);
		if (!vpn && bgp_evpn_vni_set(base, d->vni, &vpn, &out) != BGP_CFG_OK) {
			/* the rules keep a VNI of an L3VNI out of a bridge domain */
			zlog_err("EVPN: l3vpn %s vpls %s VNI %u: no VNI made", bd->l3vpn, bd->vpls,
				 bd->vni);
			continue;
		}
		/* an object that lost its index withdraws under its RD first */
		if (bd->want_index && !bd->claim)
			mevpn_unpublish(bd);
		if (bd->rd_auto)
			vpn->rd_id = bd->claim;
		mevpn_want(base, bd, d->entry, &want);
		bgp_evpn_vni_policy_apply(base, vpn, &want);
		bgp_evpn_vni_want_fini(&want);
		mevpn_evaluate(bd, false);
	}
	bgp_cfg_out_fini(&out);
	darr_free(decls);
}

void bgp_model_evpn_requests(void)
{
	struct mevpn_bd *bd;

	if (!mevpn.inited || !mevpn.on)
		return;
	if (mevpn.went_on) {
		mevpn.went_on = false;
		/* the full replay brings every object: none is asked alone */
		frr_each (mevpn_bds, &mevpn.bds, bd)
			bd->replay_wanted = false;
		mevpn_request_all();
		return;
	}
	frr_each (mevpn_bds, &mevpn.bds, bd)
		if (bd->replay_wanted)
			mevpn_request_object(bd);
}

void bgp_model_evpn_router_id_changed(struct bgp *bgp)
{
	struct mevpn_bd *bd;

	if (!mevpn.inited || !mevpn.on || bgp != mevpn_base())
		return;
	mevpn_claims(bgp);
	frr_each (mevpn_bds, &mevpn.bds, bd) {
		/* the RD itself is derived by the caller, from rd_id */
		struct bgpevpn *vpn = bgp_evpn_lookup_vni(bgp, bd->vni);

		if (bd->want_index && !bd->claim)
			mevpn_unpublish(bd);
		if (vpn && bd->rd_auto)
			vpn->rd_id = bd->claim;
		mevpn_evaluate(bd, false);
	}
	frr_each (mevpn_bds, &mevpn.bds, bd)
		if (bd->replay_wanted)
			mevpn_request_object(bd);
}

void bgp_model_evpn_terminate(void)
{
	struct mevpn_bd *bd;

	if (!mevpn.inited)
		return;
	event_cancel(&mevpn.t_retry);
	bgp_rd_index_on_release(NULL);
	while ((bd = mevpn_bds_pop(&mevpn.bds))) {
		mevpn_claim_release(bd);
		XFREE(MTYPE_BGP_MODEL_EVPN_BD, bd);
	}
	mevpn_bds_fini(&mevpn.bds);
	mevpn.inited = false;
}

/* ------------------------------------------------------------------ */
/* zebra's messages                                                   */
/* ------------------------------------------------------------------ */

bool bgp_model_evpn_vni_live(vni_t vni)
{
	struct mevpn_bd *bd = mevpn_find(vni);

	return bd && mevpn_live(bd);
}

int bgp_model_evpn_vni_add(struct bgp *bgp, vni_t vni, struct ipaddr *vtep, vrf_id_t tenant_vrf_id,
			   struct in_addr mcast_grp, ifindex_t svi_ifindex)
{
	struct mevpn_bd *bd = mevpn_find(vni);
	enum mevpn_reason reason;

	if (!bd || !mevpn.on || bgp != mevpn_base()) {
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug("Rx VNI ADD of VNI %u dropped, no bridge domain declares it",
				   vni);
		return 0;
	}
	bd->bound = true;
	bd->vtep = *vtep;
	bd->tenant_vrf_id = tenant_vrf_id;
	bd->mcast_grp = mcast_grp;
	bd->svi_ifindex = svi_ifindex;
	reason = mevpn_check(bd);
	mevpn_reason_set(bd, reason);
	if (reason != MEVPN_OK) {
		mevpn_unpublish(bd);
		return 0;
	}
	return bgp_evpn_local_vni_add(bgp, vni, vtep, tenant_vrf_id, mcast_grp, svi_ifindex);
}

int bgp_model_evpn_vni_del(struct bgp *bgp, vni_t vni)
{
	struct mevpn_bd *bd = mevpn_find(vni);

	if (!bd || bgp != mevpn_base()) {
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug("Rx VNI DEL of VNI %u dropped, no bridge domain declares it",
				   vni);
		return 0;
	}
	bd->bound = false;
	/* what zebra bound is gone with it, the RD conflict stays */
	mevpn_reason_set(bd, mevpn_check(bd));
	if (!mevpn_live(bd))
		return 0;
	return bgp_evpn_local_vni_del(bgp, vni);
}

bool bgp_model_evpn_replay_all_done(uint8_t ready, uint32_t id)
{
	if (!ready) {
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug("EVPN full replay %u: zebra has EVPN off, it keeps the request",
				   id);
		return false;
	}
	if (id && id == mevpn.replay_all)
		mevpn.replay_all = 0;
	return true;
}

void bgp_model_evpn_zebra_connected(void)
{
	struct mevpn_bd *bd;

	mevpn_init();
	/* the requests of a zebra that went away went with it */
	mevpn.replay_all = 0;
	frr_each (mevpn_bds, &mevpn.bds, bd) {
		bd->replay_wanted = false;
		bd->replay_pending = false;
	}
	/* EVPN off: asked when it goes on */
	mevpn_request_all();
}

void bgp_model_evpn_vni_json(vni_t vni, json_object *json)
{
	struct mevpn_bd *bd = mevpn_find(vni);
	json_object *conflict;

	if (!bd)
		return;
	json_object_string_add(json, "modelL3vpn", bd->l3vpn);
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
	json_object_boolean_add(json, "replayPending", bd->replay_pending);
}

bool bgp_model_evpn_ipvrf_declared(vrf_id_t vrf_id)
{
	/* the IP-VRF objects of l3vpn/domain/evpn are not built: none is declared */
	return false;
}

void bgp_model_evpn_replay_done(uint8_t scope, vni_t vni, uint32_t id)
{
	/* the object's "replay pending" */
	struct mevpn_bd *bd = scope == ZAPI_EVPN_REPLAY_L2VNI ? mevpn_find(vni) : NULL;

	if (bd)
		bd->replay_pending = false;
	if (BGP_DEBUG(zebra, ZEBRA))
		zlog_debug("EVPN replay %u of %s VNI %u done", id,
			   scope == ZAPI_EVPN_REPLAY_IPVRF ? "IP-VRF" : "L2VNI", vni);
}

/*
 * A test hook: ask zebra for a replay, as bgpd does for an object a commit
 * declares. Its answer shows in zebra's client counters
 * (show zebra client json) and in zebra's debug log.
 */
DEFUN_HIDDEN (test_bgp_evpn_zebra_replay,
	      test_bgp_evpn_zebra_replay_cmd,
	      "test bgp evpn zebra-replay <all|vni (1-16777215)|vrf NAME>",
	      "Test\n"
	      BGP_STR
	      "EVPN\n"
	      "Ask zebra to replay its EVPN state\n"
	      "Everything\n"
	      "One L2VNI\n"
	      "VNI number\n"
	      "One IP-VRF\n"
	      "VRF name\n")
{
	/* test bgp evpn zebra-replay WHAT [VALUE]: the keyword is argv[4] */
	const char *what = argv[4]->text;

	/* the hook's requests carry no id (0) */
	if (strmatch(what, "vni"))
		bgp_zebra_evpn_replay_request(ZAPI_EVPN_REPLAY_L2VNI,
					      strtoul(argv[5]->arg, NULL, 10), NULL, 0);
	else if (strmatch(what, "vrf"))
		bgp_zebra_evpn_replay_request(ZAPI_EVPN_REPLAY_IPVRF, 0, argv[5]->arg, 0);
	else
		bgp_zebra_evpn_replay_request(ZAPI_EVPN_REPLAY_ALL, 0, NULL, 0);
	return CMD_SUCCESS;
}

void bgp_model_evpn_vty_init(void)
{
	install_element(ENABLE_NODE, &test_bgp_evpn_zebra_replay_cmd);
}
