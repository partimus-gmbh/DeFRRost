// SPDX-License-Identifier: GPL-2.0-or-later
/*********************************************************************
 * Copyright 2013 Cumulus Networks, LLC.  All rights reserved.
 * Copyright 2014,2015,2016,2017 Cumulus Networks, Inc.  All rights reserved.
 *
 * bfd.c: implements the BFD protocol.
 *
 * Authors
 * -------
 * Shrijeet Mukherjee [shm@cumulusnetworks.com]
 * Kanna Rajagopal [kanna@cumulusnetworks.com]
 * Radhika Mahankali [Radhika@cumulusnetworks.com]
 */

#include <zebra.h>

#include "lib/jhash.h"
#include "lib/network.h"

#include "lib/darr.h"

#include "bfd.h"
#include "bfd_model.h"
#include "bfd_trace.h"

DEFINE_MTYPE_STATIC(BFDD, BFDD_CONFIG, "long-lived configuration memory");
DEFINE_MTYPE_STATIC(BFDD, BFDD_PROFILE, "long-lived profile memory");
DEFINE_MTYPE_STATIC(BFDD, BFDD_SESSION_OBSERVER, "Session observer");
DEFINE_MTYPE_STATIC(BFDD, BFDD_VRF, "BFD VRF");
DEFINE_MTYPE_STATIC(BFDD, SBFD_REFLECTOR, "SBFD REFLECTOR");
DEFINE_MTYPE_STATIC(BFDD, BFD_PERM_VRF, "BFD perm vrf data");
DEFINE_MTYPE_STATIC(BFDD, BFDD_KEY_CHAIN_NAME, "BFD key chain name");

/*
 * Prototypes
 */
static uint32_t ptm_bfd_gen_ID(void);
static void ptm_bfd_echo_xmt_TO(struct bfd_session *bfd);
static struct bfd_session *bfd_find_disc(struct sockaddr_any *sa, uint32_t ldisc);
static const char *get_diag_str(int diag);

static void bs_admin_down_handler(struct bfd_session *bs, int nstate);
static void bs_down_handler(struct bfd_session *bs, int nstate);
static void bs_init_handler(struct bfd_session *bs, int nstate);
static void bs_up_handler(struct bfd_session *bs, int nstate);

static void ptm_sbfd_echo_xmt_TO(struct bfd_session *bfd);
static void sbfd_down_handler(struct bfd_session *bs, int nstate);
static void sbfd_up_handler(struct bfd_session *bs, int nstate);

static bool bfd_vrf_is_perm(const char *vrf_name);

/**
 * Remove BFD profile from all BFD sessions so we don't leave dangling
 * pointers.
 */

/* Zeroed array with the size of an IPv6 address. */
struct in6_addr zero_addr;

/** BFD profiles list. */
struct bfdproflist bplist;

/*
 * Data structures and functions for managing
 * permitted VRFs for BFD sessions.
 */
static unsigned int bfd_perm_vrfs_hash_do(const struct bfd_perm_vrf *vrf);
static bool bfd_perm_vrfs_hash_cmp(const struct bfd_perm_vrf *vrf1,
				   const struct bfd_perm_vrf *vrf2);
static void destroy_bfd_perm_vrfs_data(void);

DECLARE_HASH(bfd_perm_vrfs, struct bfd_perm_vrf, itm, bfd_perm_vrfs_hash_cmp,
	     bfd_perm_vrfs_hash_do);
struct bfd_perm_vrfs_head bfd_perm_vrfs;

/*
 * Functions
 */
struct bfd_profile *bfd_profile_lookup(const char *name)
{
	struct bfd_profile *bp;

	TAILQ_FOREACH (bp, &bplist, entry) {
		if (strcmp(name, bp->name))
			continue;

		return bp;
	}

	return NULL;
}

static void bfd_profile_set_default(struct bfd_profile *bp)
{
	bp->admin_shutdown = false;
	bp->detection_multiplier = BFD_DEFDETECTMULT;
	bp->echo_mode = false;
	bp->demand_mode = false;
	bp->passive = false;
	bp->log_session_changes = false;
	bp->minimum_ttl = BFD_DEF_MHOP_TTL;
	bp->min_echo_rx = BFD_DEF_REQ_MIN_ECHO_RX;
	bp->min_echo_tx = BFD_DEF_DES_MIN_ECHO_TX;
	bp->min_rx = BFD_DEFREQUIREDMINRX;
	bp->min_tx = BFD_DEFDESIREDMINTX;
	/* Keychain authentication parameters */
	bp->auth_config.key_chain_name = "";
	bp->auth_config.meticulous = false;
}

/* the key chain names bfdd holds, each once */
static char **key_chain_names;

const char *bfd_key_chain_name(const char *name)
{
	char **held;

	if (!name || !name[0])
		return "";
	darr_foreach_p (key_chain_names, held)
		if (strmatch(*held, name))
			return *held;
	*darr_append(key_chain_names) = XSTRDUP(MTYPE_BFDD_KEY_CHAIN_NAME, name);
	return *darr_last(key_chain_names);
}

void bfd_key_chain_names_fini(void)
{
	char **held;

	darr_foreach_p (key_chain_names, held)
		XFREE(MTYPE_BFDD_KEY_CHAIN_NAME, *held);
	darr_free(key_chain_names);
}

struct bfd_profile *bfd_profile_new(const char *name)
{
	struct bfd_profile *bp;

	/* Search for duplicates. */
	if (bfd_profile_lookup(name) != NULL)
		return NULL;

	/* Allocate, name it and put into list. */
	bp = XCALLOC(MTYPE_BFDD_PROFILE, sizeof(*bp));
	strlcpy(bp->name, name, sizeof(bp->name));
	TAILQ_INSERT_TAIL(&bplist, bp, entry);

	/* Set default values. */
	bfd_profile_set_default(bp);

	return bp;
}

static void bfd_profile_detach(struct hash_bucket *hb, void *arg)
{
	struct bfd_session *bs = hb->data;

	if (bs->profile == arg)
		bs->profile = NULL;
}

void bfd_profile_free(struct bfd_profile *bp)
{
	/*
	 * Remove from global list, then the sessions that use it run without
	 * it. A session that waits in a batch for its resolve keeps the name
	 * of the profile but no pointer to it.
	 */
	TAILQ_REMOVE(&bplist, bp, entry);
	if (bglobal.bg_shutdown == false)
		bfd_profile_update(bp);
	bfd_key_iterate(bfd_profile_detach, bp);

	XFREE(MTYPE_BFDD_PROFILE, bp);
}

/*
 * A profile or a session's own settings as a layer: a value equal to the
 * default is unset, the meaning the configuration of frr-bfdd gives it, a
 * key chain makes the authentication.
 */
static void bfd_profile_layer(const struct bfd_profile *bp, struct bfd_layer *l)
{
	memset(l, 0, sizeof(*l));
	if (bp->admin_shutdown) {
		l->set |= BFD_SET_BIT(BFD_SET_ADMIN_DOWN);
		l->admin_down = true;
	}
	if (bp->log_session_changes) {
		l->set |= BFD_SET_BIT(BFD_SET_LOG_CHANGES);
		l->log_changes = true;
	}
	if (bp->detection_multiplier != BFD_DEFDETECTMULT) {
		l->set |= BFD_SET_BIT(BFD_SET_DETECT_MULT);
		l->detect_mult = bp->detection_multiplier;
	}
	if (bp->min_tx != BFD_DEFDESIREDMINTX) {
		l->set |= BFD_SET_BIT(BFD_SET_MIN_TX);
		l->min_tx = bp->min_tx;
	}
	if (bp->min_rx != BFD_DEFREQUIREDMINRX) {
		l->set |= BFD_SET_BIT(BFD_SET_MIN_RX);
		l->min_rx = bp->min_rx;
	}
	if (bp->passive) {
		l->set |= BFD_SET_BIT(BFD_SET_PASSIVE);
		l->passive = true;
	}
	if (bp->demand_mode) {
		l->set |= BFD_SET_BIT(BFD_SET_DEMAND);
		l->demand = true;
	}
	if (bp->echo_mode) {
		l->set |= BFD_SET_BIT(BFD_SET_ECHO);
		l->echo = true;
	}
	if (bp->min_echo_tx != BFD_DEF_DES_MIN_ECHO_TX) {
		l->set |= BFD_SET_BIT(BFD_SET_ECHO_TX);
		l->echo_tx = bp->min_echo_tx;
	}
	if (bp->min_echo_rx != BFD_DEF_REQ_MIN_ECHO_RX) {
		l->set |= BFD_SET_BIT(BFD_SET_ECHO_RX);
		l->echo_rx = bp->min_echo_rx;
	}
	if (bp->minimum_ttl != BFD_DEF_MHOP_TTL) {
		l->set |= BFD_SET_BIT(BFD_SET_MIN_TTL);
		l->min_ttl = bp->minimum_ttl;
	}
	if (bp->auth_config.key_chain_name[0] != '\0') {
		l->set |= BFD_SET_BIT(BFD_SET_AUTH);
		l->key_chain = bp->auth_config.key_chain_name;
		l->meticulous = bp->auth_config.meticulous;
	}
}

void bfd_layer_to_profile(const struct bfd_layer *l, struct bfd_profile *bp)
{
	bfd_profile_set_default(bp);
	if (l->set & BFD_SET_BIT(BFD_SET_ADMIN_DOWN))
		bp->admin_shutdown = l->admin_down;
	if (l->set & BFD_SET_BIT(BFD_SET_LOG_CHANGES))
		bp->log_session_changes = l->log_changes;
	if (l->set & BFD_SET_BIT(BFD_SET_DETECT_MULT))
		bp->detection_multiplier = l->detect_mult;
	if (l->set & BFD_SET_BIT(BFD_SET_MIN_TX))
		bp->min_tx = l->min_tx;
	if (l->set & BFD_SET_BIT(BFD_SET_MIN_RX))
		bp->min_rx = l->min_rx;
	if (l->set & BFD_SET_BIT(BFD_SET_PASSIVE))
		bp->passive = l->passive;
	if (l->set & BFD_SET_BIT(BFD_SET_DEMAND))
		bp->demand_mode = l->demand;
	if (l->set & BFD_SET_BIT(BFD_SET_ECHO))
		bp->echo_mode = l->echo;
	if (l->set & BFD_SET_BIT(BFD_SET_ECHO_TX))
		bp->min_echo_tx = l->echo_tx;
	if (l->set & BFD_SET_BIT(BFD_SET_ECHO_RX))
		bp->min_echo_rx = l->echo_rx;
	if (l->set & BFD_SET_BIT(BFD_SET_MIN_TTL))
		bp->minimum_ttl = l->min_ttl;
	if (l->set & BFD_SET_BIT(BFD_SET_AUTH)) {
		bp->auth_config.key_chain_name = l->key_chain;
		bp->auth_config.meticulous = l->meticulous;
	}
}

/* The layer of a profile: frr-bfd's as it is set, frr-bfdd's through its values. */
static void bfd_profile_layer_of(const struct bfd_profile *bp, struct bfd_layer *l)
{
	if (bp->model)
		*l = bp->layer;
	else
		bfd_profile_layer(bp, l);
}

static enum bfd_kind bfd_session_kind(const struct bfd_session *bs)
{
	bool mh = CHECK_FLAG(bs->flags, BFD_SESS_FLAG_MH);

	switch (bs->bfd_mode) {
	case BFD_MODE_TYPE_SBFD_ECHO:
		return mh ? BFD_KIND_SBFD_ECHO_MULTI_HOP : BFD_KIND_SBFD_ECHO;
	case BFD_MODE_TYPE_SBFD_INIT:
		return mh ? BFD_KIND_SBFD_INIT_MULTI_HOP : BFD_KIND_SBFD_INIT;
	case BFD_MODE_TYPE_BFD:
		break;
	}
	return mh ? BFD_KIND_MULTI_HOP : BFD_KIND_SINGLE_HOP;
}

/* The profile in use: its name, kept also while no profile of that name exists. */
static void bfd_session_profile_set(struct bfd_session *bs, const char *profname)
{
	if (!profname) {
		XFREE(MTYPE_BFDD_PROFILE, bs->profile_name);
	} else if (!bs->profile_name || strcmp(bs->profile_name, profname)) {
		XFREE(MTYPE_BFDD_PROFILE, bs->profile_name);
		bs->profile_name = XSTRDUP(MTYPE_BFDD_PROFILE, profname);
	}
	bs->profile = bs->profile_name ? bfd_profile_lookup(bs->profile_name) : NULL;
	if (bs->profile)
		frrtrace(2, frr_bfd, profile_apply, bs, bs->profile_name);
}

void bfd_session_config_profile(struct bfd_session *bs, const char *profname)
{
	XFREE(MTYPE_BFDD_PROFILE, bs->config_profile);
	if (profname)
		bs->config_profile = XSTRDUP(MTYPE_BFDD_PROFILE, profname);
	bfd_session_apply(bs);
}

/* The session runs with the settings its facts give now. */
static void bfd_session_resolve(struct bfd_session *bs)
{
	bool config = CHECK_FLAG(bs->flags, BFD_SESS_FLAG_CONFIG);
	struct bfd_client_reg *regs = ptm_bfd_client_regs(bs);
	struct bfd_layer entry, own = {}, profile;
	struct bfd_settings set;
	struct bfd_owner owner;
	bool legacy_auth;
	uint32_t min_tx = bs->timers.desired_min_tx;
	uint32_t min_rx = bs->timers.required_min_rx;
	struct bfd_client_reg *reg;

	bs->marks = 0;

	/* the facts: the entry's layer, and the layer of each client's own profile */
	if (config && bs->model_layer)
		entry = *bs->model_layer;
	else if (config)
		bfd_profile_layer(&bs->peer_profile, &entry);
	darr_foreach_p (regs, reg) {
		struct bfd_profile *bp = reg->profile[0] ? bfd_profile_lookup(reg->profile) : NULL;

		if (bp)
			bfd_profile_layer_of(bp, &reg->profile_layer);
		else
			memset(&reg->profile_layer, 0, sizeof(reg->profile_layer));
	}
	bfd_owner_resolve(bfd_session_kind(bs), config ? &entry : NULL, bs->config_profile, regs,
			  darr_len(regs), &owner);
	bfd_session_profile_set(bs, owner.profile);
	if (owner.layer)
		own = *owner.layer;
	darr_free(regs);
	legacy_auth = !bs->model_layer && !(bs->profile && bs->profile->model);
	if (bs->profile)
		bfd_profile_layer_of(bs->profile, &profile);

	/*
	 * frr-bfdd: the key chain of the session counts where it exists, else
	 * the profile's does, and meticulous of either layer holds. frr-bfd
	 * names only key chains that exist, its unit is the nearest layer's.
	 */
	if (legacy_auth && (own.set & BFD_SET_BIT(BFD_SET_AUTH)) &&
	    !keychain_lookup(own.key_chain)) {
		own.set &= ~BFD_SET_BIT(BFD_SET_AUTH);
		if (bs->profile && bs->profile->auth_config.key_chain_name[0] != '\0')
			zlog_warn("BFD: session [%s] keychain %s does not exist; using keychain %s of profile %s",
				  bs_to_string(bs), own.key_chain,
				  bs->profile->auth_config.key_chain_name, bs->profile->name);
		else
			zlog_warn("BFD: session [%s] keychain %s does not exist; the session will not authenticate",
				  bs_to_string(bs), own.key_chain);
	}
	bfd_settings_resolve(bfd_session_kind(bs), &own, bs->profile ? &profile : NULL, &set);
	if (legacy_auth)
		set.meticulous = own.meticulous ||
				 (bs->profile && bs->profile->auth_config.meticulous);

	bs->detect_mult = set.detect_mult;
	bs->timers.desired_min_tx = set.min_tx;
	bs->timers.required_min_rx = set.min_rx;
	if (set.applies & BFD_SET_BIT(BFD_SET_ECHO_RX))
		bs->timers.required_min_echo_rx = set.echo_rx;
	if (set.applies & BFD_SET_BIT(BFD_SET_ECHO_TX))
		bs->timers.desired_min_echo_tx = set.echo_tx;
	if (set.applies & BFD_SET_BIT(BFD_SET_ECHO))
		bfd_set_echo(bs, set.echo);
	if (set.applies & BFD_SET_BIT(BFD_SET_MIN_TTL))
		bs->mh_ttl = set.min_ttl;
	if (set.applies & BFD_SET_BIT(BFD_SET_DEMAND))
		bfd_set_demand(bs, set.demand);
	if (set.applies & BFD_SET_BIT(BFD_SET_PASSIVE))
		bfd_set_passive_mode(bs, set.passive);
	bfd_set_shutdown(bs, set.admin_down);
	bfd_set_log_session_changes(bs, set.log_changes);

	bs->kc = set.key_chain[0] != '\0' ? keychain_lookup(set.key_chain) : NULL;
	bs->auth_meticulous = set.meticulous;

	/*
	 * Warn here rather than per packet. A keychain that holds nothing
	 * this session can use now keeps the session down instead of
	 * quietly running it unauthenticated, so say which keychain it was.
	 */
	if (bs->kc && !bfd_keychain_key_find_active(bs->kc, bs->auth_meticulous))
		zlog_warn("BFD: session [%s] has keychain %s but no key it can use; the session will not authenticate",
			  bs_to_string(bs), bs->kc->name);

	/* If session interval changed negotiate new timers. */
	if (bs->ses_state == PTM_BFD_UP &&
	    (bs->timers.desired_min_tx != min_tx || bs->timers.required_min_rx != min_rx)) {
		if (bglobal.debug_peer_event) {
			zlog_debug("[%s] Timer changed while UP: old_tx=%u new_tx=%u, old_rx=%u new_rx=%u",
				   bs_to_string(bs), min_tx, bs->timers.desired_min_tx, min_rx,
				   bs->timers.required_min_rx);
			zlog_debug("Starting poll sequence to negotiate new timers");
		}
		bfd_set_polling(bs);
	}

	/* Send updated information to data plane. */
	bfd_dplane_update_session(bs);
}

/*
 * A batch of changes to sessions: the sessions marked in it, in the order
 * of their first mark, and how deep batches are open.
 */
DECLARE_DLIST(bfd_marks, struct bfd_session, mark_item);
static struct bfd_marks_head bfd_marked;
static unsigned int bfd_batch_depth;

static void bfd_session_mark(struct bfd_session *bs, uint8_t why)
{
	if (!bs->marks)
		bfd_marks_add_tail(&bfd_marked, bs);
	bs->marks |= BFD_MARK_RESOLVE | why;
}

void bfd_session_apply(struct bfd_session *bs)
{
	if (bfd_batch_depth) {
		bfd_session_mark(bs, 0);
		return;
	}
	bfd_session_resolve(bs);
}

void bfd_session_keys_changed(struct bfd_session *bs)
{
	bfd_session_mark(bs, BFD_MARK_KEYS);
	if (!bfd_batch_depth) {
		bfd_marks_del(&bfd_marked, bs);
		bfd_session_resolve(bs);
	}
}

void bfd_batch_open(void)
{
	bfd_batch_depth++;
}

void bfd_batch_close(void)
{
	struct bfd_session *bs;

	assert(bfd_batch_depth > 0);
	if (bfd_batch_depth > 1) {
		bfd_batch_depth--;
		return;
	}

	/* a session marked while the batch drains is resolved in it as well */
	while ((bs = bfd_marks_pop(&bfd_marked)) != NULL)
		bfd_session_resolve(bs);
	bfd_batch_depth = 0;
}

void bfd_session_unconfigure(struct bfd_session *bs)
{
	bs->model_layer = NULL;
	bfd_profile_set_default(&bs->peer_profile);
	XFREE(MTYPE_BFDD_PROFILE, bs->config_profile);
	bfd_session_apply(bs);
}

struct bfd_hold bfd_session_hold(const struct bfd_session *bs)
{
	struct bfd_hold hold = {};

	if (!bs)
		return hold;
	hold.config = CHECK_FLAG(bs->flags, BFD_SESS_FLAG_CONFIG);
	hold.clients = bs->refcount - (hold.config ? 1 : 0);
	return hold;
}

/*
 * The key chain of a session's authentication: the one it runs with, else
 * the one its configuration names that does not exist (yet). NULL: none.
 */
static const char *bfd_session_key_chain(const struct bfd_session *bs)
{
	if (bs->kc)
		return bfd_key_chain_name(bs->kc->name);
	if (bs->peer_profile.auth_config.key_chain_name[0] != '\0')
		return bs->peer_profile.auth_config.key_chain_name;
	if (bs->profile && bs->profile->auth_config.key_chain_name[0] != '\0')
		return bs->profile->auth_config.key_chain_name;
	return NULL;
}

static void bfd_session_counters(const struct bfd_session_stats *s, struct bfd_state_counters *c)
{
	c->up = s->session_up;
	c->down = s->session_down;
	c->control_rx = s->rx_ctrl_pkt;
	c->control_rx_invalid = s->rx_bad_ctrl_pkt;
	c->control_tx = s->tx_ctrl_pkt;
	c->send_failures = s->send_failures;
	c->echo_rx = s->rx_echo_pkt;
	c->echo_tx = s->tx_echo_pkt;
	c->client_notifications = s->znotification;
	c->auth_failures = s->rx_pkt_authentication_failure;
	c->auth_type_mismatches = s->rx_pkt_authentication_type_mismatch;
	c->auth_password_mismatches = s->rx_pkt_authentication_simple_password_mismatch;
	c->auth_digest_mismatches = s->rx_pkt_authentication_keyed_sha1_mismatch;
	c->auth_sequence_errors = s->rx_pkt_authentication_keyed_sha1_sequence_error;
	c->auth_meticulous_sequence_errors =
		s->rx_pkt_authentication_keyed_sha1_sequence_meticulous_error;
}

void bfd_session_state_set(struct bfd_session *bs, uint8_t state)
{
	uint8_t old = bs->ses_state;

	bs->ses_state = state;
	if (old != state)
		bfd_model_state_changed(bs, old);
}

void bfd_session_snapshot(const struct bfd_session *bs, struct bfd_session_snapshot *st)
{
	struct bfd_state_facts f = {};
	const char *chain = bfd_session_key_chain(bs);
	const char *l3vpn = bfd_model_l3vpn_of_vrf(bs->key.vrfname);
	struct key *key = bs->kc ? bfd_keychain_key_find_active(bs->kc, bs->auth_meticulous) : NULL;
	uint8_t i;

	memset(st, 0, sizeof(*st));
	strlcpy(st->vrf, bs->key.vrfname, sizeof(st->vrf));
	inet_ntop(bs->key.family, &bs->key.peer, st->peer, sizeof(st->peer));
	if (memcmp(&bs->key.local, &zero_addr, sizeof(bs->key.local)))
		inet_ntop(bs->key.family, &bs->key.local, st->local, sizeof(st->local));
	strlcpy(st->ifname, bs->key.ifname, sizeof(st->ifname));
	strlcpy(st->name, bs->bfd_name, sizeof(st->name));
	if (l3vpn)
		strlcpy(st->l3vpn, l3vpn, sizeof(st->l3vpn));
	if (bs->profile_name)
		strlcpy(st->profile, bs->profile_name, sizeof(st->profile));
	st->key_chain = chain;

	f.kind = bfd_session_kind(bs);
	f.vrf = st->vrf;
	f.l3vpn = l3vpn ? st->l3vpn : NULL;
	f.peer = st->peer;
	f.local = st->local[0] ? st->local : NULL;
	f.ifname = st->ifname;
	f.name = st->name;
	f.configured = CHECK_FLAG(bs->flags, BFD_SESS_FLAG_CONFIG);
	f.clients = bfd_session_hold(bs).clients;
	f.profile = bs->profile_name ? st->profile : NULL;

	f.local_discr = bs->discrs.my_discr;
	f.remote_discr = bs->discrs.remote_discr;
	f.local_state = bs->ses_state;
	f.remote_state = bs->remote_ses_state;
	f.local_diag = bs->local_diag;
	f.remote_diag = bs->remote_diag;
	f.detect_mult = bs->detect_mult;
	f.remote_detect_mult = bs->remote_detect_mult;

	f.passive = CHECK_FLAG(bs->flags, BFD_SESS_FLAG_PASSIVE);
	f.demand = CHECK_FLAG(bs->flags, BFD_SESS_FLAG_DEMAND);
	f.log_changes = CHECK_FLAG(bs->flags, BFD_SESS_FLAG_LOG_SESSION_CHANGES);
	f.echo = CHECK_FLAG(bs->flags, BFD_SESS_FLAG_ECHO);
	f.min_ttl = bs->mh_ttl;
	f.remote_demand = bs->remote_demand_mode;
	f.echo_active = CHECK_FLAG(bs->flags, BFD_SESS_FLAG_ECHO_ACTIVE);
	f.polling = bs->polling;

	f.desired_min_tx = bs->timers.desired_min_tx;
	f.required_min_rx = bs->timers.required_min_rx;
	f.cur_required_min_rx = bs->cur_timers.required_min_rx;
	f.desired_min_echo_tx = bs->timers.desired_min_echo_tx;
	f.required_min_echo_rx = bs->timers.required_min_echo_rx;
	f.remote_desired_min_tx = bs->remote_timers.desired_min_tx;
	f.remote_required_min_rx = bs->remote_timers.required_min_rx;
	f.remote_required_min_echo_rx = bs->remote_timers.required_min_echo;
	f.xmt_to = bs->xmt_TO;
	f.xmt_to_jittered = bs->xmt_TO_actual;
	f.detect_to = bs->detect_TO;
	/* an offloaded session's data plane times it while it is not shut down */
	f.detection_timed = bs->bdc ? !CHECK_FLAG(bs->flags, BFD_SESS_FLAG_SHUTDOWN)
				    : bs->recvtimer_ev != NULL;
	f.echo_xmt_to = bs->echo_xmt_TO;
	f.echo_detect_to = bs->echo_detect_TO;
	for (i = 0; i < BFD_STATE_RTT_SAMPLES && i < BFD_RTT_SAMPLE; i++)
		f.rtt[i] = bs->rtt[i];
	f.rtt_count = bs->rtt_valid;

	f.up_at = bs->uptime.tv_sec;
	f.down_at = bs->downtime.tv_sec;
	f.now_mono = monotime(NULL);
	f.now_real = time(NULL);

	f.key_chain = chain ? st->key_chain : NULL;
	f.meticulous = bs->auth_meticulous;
	f.auth_type = key ? map_keychain_algo_to_bfd_auth_type(key->hash_algo, bs->auth_meticulous)
			  : 0;
	bfd_session_counters(&bs->stats, &f.counters);

	bfd_state_map(&f, &st->entry);
}

enum bfd_hold_action bfd_session_config_release(struct bfd_session *bs)
{
	struct bfd_hold hold = bfd_session_hold(bs);
	enum bfd_hold_action action = bfd_hold_step(&hold, BFD_HOLD_DESTROY_APPLY);

	switch (action) {
	case BFD_HOLD_RELEASE:
		UNSET_FLAG(bs->flags, BFD_SESS_FLAG_CONFIG);
		bs->refcount--;
		/* the clients keep it: drop what the `peer` node configured */
		bfd_session_unconfigure(bs);
		break;
	case BFD_HOLD_FREE:
		UNSET_FLAG(bs->flags, BFD_SESS_FLAG_CONFIG);
		bs->refcount--;
		break;
	case BFD_HOLD_NOTHING:
	case BFD_HOLD_MAKE:
	case BFD_HOLD_TAKE:
	case BFD_HOLD_ADD_CLIENT:
	case BFD_HOLD_DROP_CLIENT:
	case BFD_HOLD_CONFLICT:
	case BFD_HOLD_UNEXPECTED:
		/* the configuration does not hold it */
		break;
	}
	return action;
}

static void get_ip_by_interface(const char *ifname, const char *vrfname, int family, char *ifip)
{
	char intfip[INET6_ADDRSTRLEN];
	const struct interface *interface;
	const struct connected *connected;
	struct vrf *vrf;

	vrf = vrf_lookup_by_name(vrfname ? vrfname : VRF_DEFAULT_NAME);
	if (!vrf)
		return;

	interface = if_lookup_by_name_vrf(ifname, vrf);
	if (interface == NULL)
		return;

	frr_each (if_connected_const, interface->connected, connected) {
		if (!connected->address)
			continue;

		if (family != connected->address->family)
			continue;

		if (family == AF_INET6 && IN6_IS_ADDR_LINKLOCAL(&connected->address->u.prefix6))
			continue;

		inet_ntop(family,
			  family == AF_INET ? (void *)(&connected->address->u.prefix4)
					    : (void *)(&connected->address->u.prefix6),
			  intfip, INET6_ADDRSTRLEN);
		strlcpy(ifip, intfip, INET6_ADDRSTRLEN - 1);
		break;
	}
}

void bfd_config_key(struct bfd_key *bk, bool mhop, const char *peer, const char *local,
		    const char *ifname, const char *vrf)
{
	char ifip[INET6_ADDRSTRLEN] = { 0 };
	struct sockaddr_any psa, lsa;

	strtosa(peer, &psa);
	memset(&lsa, 0, sizeof(lsa));
	if (local)
		strtosa(local, &lsa);
	else if (!mhop && ifname && psa.sa_sin.sin_family != 0) {
		get_ip_by_interface(ifname, vrf, psa.sa_sin.sin_family, ifip);
		strtosa(ifip, &lsa);
	}
	gen_bfd_key(bk, &psa, &lsa, mhop, mhop ? NULL : ifname, vrf, NULL);
}

/* A new session for spec, held by the configuration, registered. NULL when it could not be enabled. */
static struct bfd_session *bfd_session_config_make(const struct bfd_session_spec *spec)
{
	struct bfd_session *bs = bfd_session_new(spec->mode);

	bs->key = spec->key;
	if (spec->mode != BFD_MODE_TYPE_BFD) {
		strlcpy(bs->bfd_name, spec->bfd_name, sizeof(bs->bfd_name));
		bs->segnum = spec->segnum;
		memcpy(bs->seg_list, spec->seg_list, sizeof(bs->seg_list));
		bs->out_sip6 = spec->out_sip6;
		if (spec->mode == BFD_MODE_TYPE_SBFD_INIT)
			bs->discrs.remote_discr = spec->remote_discr;
	}

	bs->refcount = 1;
	SET_FLAG(bs->flags, BFD_SESS_FLAG_CONFIG);
	if (bs->key.mhop)
		SET_FLAG(bs->flags, BFD_SESS_FLAG_MH);
	if (bs->key.family == AF_INET6)
		SET_FLAG(bs->flags, BFD_SESS_FLAG_IPV6);

	if (spec->mode == BFD_MODE_TYPE_SBFD_ECHO) {
		memcpy(&bs->key.peer, &bs->key.local, sizeof(struct in6_addr));
	} else if (spec->mode == BFD_MODE_TYPE_SBFD_INIT) {
		bs->xmt_TO = bs->timers.desired_min_tx;
		bs->detect_TO = bs->detect_mult * bs->xmt_TO;
	}

	return bs_registrate(bs);
}

struct bfd_session *bfd_session_config_take(const struct bfd_session_spec *spec)
{
	struct bfd_key key = spec->key;
	struct bfd_session *bs = bfd_key_lookup(&key);
	struct bfd_hold hold = bfd_session_hold(bs);

	switch (bfd_hold_step(&hold, BFD_HOLD_CREATE_APPLY)) {
	case BFD_HOLD_MAKE:
		return bfd_session_config_make(spec);
	case BFD_HOLD_TAKE:
		/* the clients' session is configured now as well */
		SET_FLAG(bs->flags, BFD_SESS_FLAG_CONFIG);
		bs->refcount++;
		return bs;
	case BFD_HOLD_CONFLICT:
		/*
		 * Another entry holds it, which validation refuses. A reference
		 * of its own keeps the session alive as long as this entry
		 * points to it.
		 */
		zlog_err("session-new: %s is configured by another entry already",
			 bs_to_string(bs));
		bs->refcount++;
		return bs;
	case BFD_HOLD_NOTHING:
	case BFD_HOLD_ADD_CLIENT:
	case BFD_HOLD_RELEASE:
	case BFD_HOLD_DROP_CLIENT:
	case BFD_HOLD_FREE:
	case BFD_HOLD_UNEXPECTED:
		break;
	}
	return NULL;
}

void bfd_session_config_give_back(struct bfd_session *bs)
{
	bs->model_layer = NULL;
	/* clients still holding it keep it, unconfigured */
	if (bfd_session_config_release(bs) != BFD_HOLD_FREE)
		return;

	if (bglobal.debug_peer_event)
		zlog_info("session destroy: %s", bs_to_string(bs));

	if (bs->bfd_mode == BFD_MODE_TYPE_SBFD_ECHO || bs->bfd_mode == BFD_MODE_TYPE_SBFD_INIT)
		ptm_bfd_notify(bs, PTM_BFD_DOWN);

	bfd_session_free(bs);
}

void gen_bfd_key(struct bfd_key *key, struct sockaddr_any *peer, struct sockaddr_any *local,
		 bool mhop, const char *ifname, const char *vrfname, const char *bfdname)
{
	struct vrf *vrf = NULL;

	memset(key, 0, sizeof(*key));

	switch (peer->sa_sin.sin_family) {
	case AF_INET:
		key->family = AF_INET;
		memcpy(&key->peer, &peer->sa_sin.sin_addr,
		       sizeof(peer->sa_sin.sin_addr));
		memcpy(&key->local, &local->sa_sin.sin_addr,
		       sizeof(local->sa_sin.sin_addr));
		break;
	case AF_INET6:
		key->family = AF_INET6;
		memcpy(&key->peer, &peer->sa_sin6.sin6_addr,
		       sizeof(peer->sa_sin6.sin6_addr));
		memcpy(&key->local, &local->sa_sin6.sin6_addr,
		       sizeof(local->sa_sin6.sin6_addr));
		break;
	}

	key->mhop = mhop;
	if (ifname && ifname[0])
		strlcpy(key->ifname, ifname, sizeof(key->ifname));
	if (vrfname && vrfname[0] && strcmp(vrfname, VRF_DEFAULT_NAME) != 0) {
		vrf = vrf_lookup_by_name(vrfname);
		if (vrf) {
			strlcpy(key->vrfname, vrf->name, sizeof(key->vrfname));
		} else {
			strlcpy(key->vrfname, vrfname, sizeof(key->vrfname));
		}
	} else {
		strlcpy(key->vrfname, VRF_DEFAULT_NAME, sizeof(key->vrfname));
	}

	if (bfdname && bfdname[0]) {
		strlcpy(key->bfdname, bfdname, sizeof(key->bfdname));
	}
}

struct bfd_session *bs_peer_find(struct bfd_peer_cfg *bpc)
{
	struct bfd_key key;

	/* Otherwise fallback to peer/local hash lookup. */
	gen_bfd_key(&key, &bpc->bpc_peer, &bpc->bpc_local, bpc->bpc_mhop, bpc->bpc_localif,
		    bpc->bpc_vrfname, bpc->bfd_name);

	return bfd_key_lookup(&key);
}

/*
 * Starts a disabled BFD session.
 *
 * A session is disabled when the specified interface/VRF doesn't exist
 * yet. It might happen on FRR boot or with virtual interfaces.
 */
int bfd_session_enable(struct bfd_session *bs)
{
	struct interface *ifp = NULL;
	struct vrf *vrf = NULL;
	struct bfd_vrf_global *bvrf;
	int psock;

	/* We are using data plane, we don't need software. */
	if (bs->bdc)
		return 0;

	/*
	 * If the interface or VRF doesn't exist, then we must register
	 * the session but delay its start.
	 */
	if (bs->key.vrfname[0]) {
		vrf = vrf_lookup_by_name(bs->key.vrfname);
		if (vrf == NULL) {
			frrtrace(1, frr_bfd, vrf_not_found, bs->key.vrfname);
			zlog_err(
				"session-enable: specified VRF %s doesn't exists.",
				bs->key.vrfname);
			return 0;
		}
	} else {
		vrf = vrf_lookup_by_id(VRF_DEFAULT);
	}

	assert(vrf);
	bvrf = vrf->info;

	if (bs->key.ifname[0]) {
		ifp = if_lookup_by_name(bs->key.ifname, vrf->vrf_id);
		if (ifp == NULL) {
			frrtrace(2, frr_bfd, interface_not_found, bs->key.ifname, vrf->vrf_id);
			zlog_err(
				"session-enable: specified interface %s (VRF %s) doesn't exist.",
				bs->key.ifname, vrf->name);
			return 0;
		}
	}

	/* Assign interface/VRF pointers. */
	bs->vrf = vrf;

	/* Assign interface pointer (if any). */
	bs->ifp = ifp;

	/* Attempt to use data plane. */
	if (bglobal.bg_use_dplane && bfd_dplane_add_session(bs) == 0)
		return 0;

	/* Sanity check: don't leak open sockets. */
	if (bs->sock != -1) {
		if (bglobal.debug_peer_event)
			zlog_debug("%s: previous socket open", __func__);

		close(bs->sock);
		bs->sock = -1;
	}

	/*
	 * Get socket for transmitting control packets.  Note that if we
	 * could use the destination port (3784) for the source
	 * port we wouldn't need a socket per session.
	 */
	if (bs->bfd_mode == BFD_MODE_TYPE_SBFD_ECHO || bs->bfd_mode == BFD_MODE_TYPE_SBFD_INIT) {
		psock = bp_peer_srh_socketv6(bs);
		if (psock < 0) {
			zlog_err("bp_peer_srh_socketv6 error");
			return 0;
		}
	} else if (CHECK_FLAG(bs->flags, BFD_SESS_FLAG_IPV6) == 0) {
		psock = bp_peer_socket(bs);
		if (psock == -1) {
			zlog_err("bp_peer_socket error");
			return 0;
		}
	} else {
		psock = bp_peer_socketv6(bs);
		if (psock == -1) {
			zlog_err("bp_peer_socketv6 error");
			return 0;
		}
	}

	/*
	 * We've got a valid socket, lets start the timers and the
	 * protocol.
	 */
	bs->sock = psock;

	/*
	 * Track active sessions per VRF for dynamic socket management.
	 * Open VRF listening sockets on the first session;
	 */
	if (bvrf) {
		if (bvrf->bg_session_count == 0)
			bfd_vrf_start_sockets(bvrf);
		bvrf->bg_session_count++;
		/*
		 * Echo set before the VRF was known opened no echo socket.
		 * Only where bfd_vrf_start_sockets would open sockets, and
		 * not in a VRF left out of --vrfs.
		 */
		if (CHECK_FLAG(bs->flags, BFD_SESS_FLAG_ECHO) && bfd_vrf_listens() &&
		    bfd_vrf_is_perm(bvrf->vrf->name))
			bfd_vrf_toggle_echo(bvrf);
	}

	/* Only start timers if we are using active mode. */
	if (CHECK_FLAG(bs->flags, BFD_SESS_FLAG_PASSIVE) == 0) {
		if (bs->bfd_mode == BFD_MODE_TYPE_SBFD_ECHO) {
			/*enable receive echo response*/
			bfd_set_echo(bs, true);

			bs->echo_detect_TO = (bs->remote_detect_mult * bs->echo_xmt_TO);
			sbfd_echo_recvtimer_update(bs);
			ptm_bfd_start_xmt_timer(bs, true);
		} else {
			bfd_recvtimer_update(bs);
			ptm_bfd_start_xmt_timer(bs, false);
		}
	}
	/* initialize RTT */
	bfd_rtt_init(bs);

	frrtrace(2, frr_bfd, session_enable_event, true, bs);

	return 0;
}

/*
 * Disabled a running BFD session.
 *
 * A session is disabled when the specified interface/VRF gets removed
 * (e.g. virtual interfaces).
 */
void bfd_session_disable(struct bfd_session *bs)
{
	/* We are using data plane, we don't need software. */
	if (bs->bdc)
		return;

	frrtrace(2, frr_bfd, session_enable_event, false, bs);

	/* Free up socket resources and update VRF session count. */
	if (bs->sock != -1) {
		if (bs->vrf && bs->vrf->info) {
			struct bfd_vrf_global *bvrf = bs->vrf->info;

			if (bvrf->bg_session_count > 0) {
				bvrf->bg_session_count--;

				/*
				 * Last session in this VRF: close the shared
				 * listening sockets if no reflectors need them.
				 */
				if (bvrf->bg_session_count == 0 &&
				    bvrf->bg_reflector_count == 0)
					bfd_vrf_stop_sockets(bvrf);
			}
		}

		close(bs->sock);
		bs->sock = -1;
	}

	/* Disable all timers. */
	bfd_recvtimer_delete(bs);
	bfd_xmttimer_delete(bs);
	ptm_bfd_echo_stop(bs);

	/* Set session down so it doesn't report UP and disabled. */
	ptm_bfd_sess_dn(bs, BD_PATH_DOWN, false);
	bs->vrf = NULL;
	bs->ifp = NULL;
}

static uint32_t ptm_bfd_gen_ID(void)
{
	uint32_t session_id;

	/*
	 * RFC 5880, Section 6.8.1. recommends that we should generate
	 * random session identification numbers.
	 */
	do {
		session_id = CHECK_FLAG((frr_weak_random() << 16), 0xFFFF0000) |
			     CHECK_FLAG(frr_weak_random(), 0x0000FFFF);
	} while (session_id == 0 || bfd_id_lookup(session_id) != NULL);

	return session_id;
}

void ptm_bfd_start_xmt_timer(struct bfd_session *bfd, bool is_echo)
{
	uint64_t jitter, xmt_TO;
	int maxpercent;

	xmt_TO = is_echo ? bfd->echo_xmt_TO : bfd->xmt_TO;

	/*
	 * From section 6.5.2: transmit interval should be randomly jittered
	 * between
	 * 75% and 100% of nominal value, unless detect_mult is 1, then should
	 * be
	 * between 75% and 90%.
	 */
	maxpercent = (bfd->detect_mult == 1) ? 16 : 26;
	jitter = (xmt_TO * (75 + (frr_weak_random() % maxpercent))) / 100;
	/* XXX remove that division above */

	if (bfd->bfd_mode == BFD_MODE_TYPE_SBFD_ECHO || bfd->bfd_mode == BFD_MODE_TYPE_SBFD_INIT) {
		if (is_echo)
			sbfd_echo_xmttimer_update(bfd, jitter);
		else
			sbfd_init_xmttimer_update(bfd, jitter);

	} else {
		if (is_echo)
			bfd_echo_xmttimer_update(bfd, jitter);
		else
			bfd_xmttimer_update(bfd, jitter);
	}
}

static void ptm_bfd_echo_xmt_TO(struct bfd_session *bfd)
{
	/* Send the scheduled echo  packet */
	/* if ipv4 use the new echo implementation that causes
	 * the packet to be looped in forwarding plane of peer
	 */
	if (CHECK_FLAG(bfd->flags, BFD_SESS_FLAG_IPV6) == 0)
		ptm_bfd_echo_fp_snd(bfd);
	else
		ptm_bfd_echo_snd(bfd);

	/* Restart the timer for next time */
	ptm_bfd_start_xmt_timer(bfd, true);
}

const char *bfd_auth_type_get_description(enum bfd_auth_type auth_type)
{
	switch (auth_type) {
	case BFD_AUTH_TYPE_KEYED_MD5:
		return "keyed-md5";
	case BFD_AUTH_TYPE_METICULOUS_KEYED_MD5:
		return "meticulous keyed-md5";
	case BFD_AUTH_TYPE_SIMPLE_PASSWORD:
		return "simple-password";
	case BFD_AUTH_TYPE_METICULOUS_KEYED_SHA1:
		return "meticulous keyed-sha1";
	case BFD_AUTH_TYPE_KEYED_SHA1:
		return "keyed-sha1";
	case BFD_AUTH_TYPE_RESERVED:
		return "none";
	}
	return "none";
}

enum bfd_auth_type map_keychain_algo_to_bfd_auth_type(enum keychain_hash_algo kc_algo,
						      bool meticulous)
{
	switch (kc_algo) {
	case KEYCHAIN_ALGO_HMAC_SHA1:
	case KEYCHAIN_ALGO_SHA1:
		return meticulous ? BFD_AUTH_TYPE_METICULOUS_KEYED_SHA1 : BFD_AUTH_TYPE_KEYED_SHA1;
	case KEYCHAIN_ALGO_NULL:
	case KEYCHAIN_ALGO_CLEARTEXT:
		return BFD_AUTH_TYPE_SIMPLE_PASSWORD;
	case KEYCHAIN_ALGO_MD5:
	case KEYCHAIN_ALGO_HMAC_SHA256:
	case KEYCHAIN_ALGO_HMAC_SHA384:
	case KEYCHAIN_ALGO_HMAC_SHA512:
	case KEYCHAIN_ALGO_MAX:
	default:
		return BFD_AUTH_TYPE_RESERVED;
	}
}

/**
 * Find an active key
 *
 * @param keychain The keychain to search within.
 * @param meticulous. Boolean that tells if meticulous mode can be used with HMAC-SHA1
 * @return The active key, or NULL if no active key is found.
 */
struct key *bfd_keychain_key_find_active(const struct keychain *keychain, bool meticulous)
{
	struct listnode *node;
	struct key *key;
	struct timespec now_ts;
	time_t now_sec;

	if (!keychain)
		return NULL;

	clock_gettime(CLOCK_REALTIME, &now_ts);
	now_sec = now_ts.tv_sec; /* Use seconds part for comparison with time_t lifetimes */

	for (ALL_LIST_ELEMENTS_RO(keychain->key, node, key)) {
		size_t keylen, maxlen;

		if (meticulous && !bfd_auth_algo_is_sha1(key->hash_algo))
			continue;
		if (key->hash_algo != KEYCHAIN_ALGO_CLEARTEXT &&
		    !bfd_auth_algo_is_sha1(key->hash_algo))
			continue;
		if (!key->string)
			continue;

		/*
		 * RFC 5880 Section 6.7.2 bounds a simple password at 16 bytes,
		 * Section 6.7.4 a keyed SHA1 key at 20. The keyed SHA1 section
		 * is 28 bytes whatever the key length, so the longer key does
		 * not grow the packet.
		 */
		maxlen = bfd_auth_algo_is_sha1(key->hash_algo) ? BFD_AUTH_SHA1_KEY_MAX_LEN
							       : BFD_AUTH_SIMPLE_PASSWD_MAX_LEN;
		keylen = strlen(key->string);
		if (keylen < BFD_AUTH_SIMPLE_PASSWD_MIN_LEN || keylen > maxlen)
			continue;
		if (key->send.start == 0 || /* Always valid if start is 0 */
		    (key->send.start <= now_sec &&
		     (key->send.end >= now_sec || key->send.end == (time_t)-1))) /* -1 for infinite */
			return key;
	}
	return NULL;
}

void ptm_bfd_xmt_TO(struct bfd_session *bfd, int fbit)
{
	/*
	 * Periodic transmission ceases while the peer has requested
	 * Demand mode, both systems are Up and no Poll Sequence is
	 * in progress.
	 *
	 * The timer keeps running so that transmission resumes on
	 * its own once any of those stop holding.
	 *
	 * RFC 5880, Section 6.8.7.
	 */
	if (bfd->remote_demand_mode && bfd->ses_state == PTM_BFD_UP &&
	    bfd->remote_ses_state == PTM_BFD_UP && !bfd->polling && !fbit) {
		ptm_bfd_start_xmt_timer(bfd, false);
		return;
	}

	/* Send the scheduled control packet */
	ptm_bfd_snd(bfd, fbit);

	/*
	 * Cap AdminDown re-transmit to the admindown_tx_left budget. Once
	 * it is exhausted, stop the transmit timer so a shut session no
	 * longer burns 1 pps forever.
	 */
	if (CHECK_FLAG(bfd->flags, BFD_SESS_FLAG_SHUTDOWN) && bfd->ses_state == PTM_BFD_ADM_DOWN) {
		if (bfd->admindown_tx_left > 0)
			bfd->admindown_tx_left--;
		if (bfd->admindown_tx_left == 0) {
			bfd_xmttimer_delete(bfd);
			return;
		}
	}

	/* Restart the timer for next time */
	ptm_bfd_start_xmt_timer(bfd, false);
}

static void ptm_sbfd_echo_xmt_TO(struct bfd_session *bfd)
{
	/* Send the scheduled sbfd-echo  packet */
	ptm_sbfd_echo_snd(bfd);

	/* Restart the timer for next time */
	ptm_bfd_start_xmt_timer(bfd, true);
}

void ptm_sbfd_init_xmt_TO(struct bfd_session *bfd, int fbit)
{
	/* Send the scheduled control packet */
	ptm_sbfd_initiator_snd(bfd, fbit);

	/* Restart the timer for next time */
	ptm_bfd_start_xmt_timer(bfd, false);
}

void ptm_sbfd_init_reset(struct bfd_session *bfd)
{
	bfd->xmt_TO = BFD_DEF_SLOWTX;
	bfd->detect_TO = 0;
	ptm_sbfd_init_xmt_TO(bfd, 0);
}
void ptm_sbfd_echo_reset(struct bfd_session *bfd)
{
	bfd->echo_xmt_TO = SBFD_ECHO_DEF_SLOWTX;
	bfd->echo_detect_TO = 0;
	ptm_sbfd_echo_xmt_TO(bfd);
}

void ptm_bfd_echo_stop(struct bfd_session *bfd)
{
	bfd->echo_xmt_TO = 0;
	bfd->echo_detect_TO = 0;
	UNSET_FLAG(bfd->flags, BFD_SESS_FLAG_ECHO_ACTIVE);

	bfd_echo_xmttimer_delete(bfd);
	bfd_echo_recvtimer_delete(bfd);

	frrtrace(2, frr_bfd, echo_mode_change, bfd, false);
}

void ptm_bfd_echo_start(struct bfd_session *bfd)
{
	bfd->echo_detect_TO = (bfd->remote_detect_mult * bfd->echo_xmt_TO);
	if (bfd->echo_detect_TO > 0) {
		bfd_echo_recvtimer_update(bfd);
		ptm_bfd_echo_xmt_TO(bfd);
		frrtrace(2, frr_bfd, echo_mode_change, bfd, true);
	}
}

void ptm_bfd_sess_up(struct bfd_session *bfd)
{
	int old_state = bfd->ses_state;

	bfd->local_diag = 0;
	bfd_session_state_set(bfd, PTM_BFD_UP);
	monotime(&bfd->uptime);

	/* Connection is up, lets negotiate timers. */
	bfd_set_polling(bfd);

	/* Start sending control packets with poll bit immediately. */
	ptm_bfd_snd(bfd, 0);

	ptm_bfd_notify(bfd, bfd->ses_state);

	frrtrace(4, frr_bfd, state_change, bfd, old_state, bfd->ses_state, bfd->local_diag);

	if (old_state != bfd->ses_state) {
		bfd->stats.session_up++;
		if (bglobal.debug_peer_event)
			zlog_debug("state-change: [%s] %s -> %s",
				   bs_to_string(bfd), state_list[old_state].str,
				   state_list[bfd->ses_state].str);
		if (CHECK_FLAG(bfd->flags, BFD_SESS_FLAG_LOG_SESSION_CHANGES))
			zlog_notice("Session-Change: [%s] %s -> %s", bs_to_string(bfd),
				    state_list[old_state].str, state_list[bfd->ses_state].str);
	}
}

/*
 * Transition BFD session to DOWN state.
 *
 * @param bfd BFD session
 * @param diag Diagnostic code explaining reason for transition
 * @param notify_admin_down If true, notify clients with ADMIN_DOWN status
 *                          instead of DOWN. This is used when remote peer
 *                          sends Admin Down - local state goes to DOWN but
 *                          clients should not tear down protocol sessions.
 */
void ptm_bfd_sess_dn(struct bfd_session *bfd, uint8_t diag, bool notify_admin_down)
{
	int old_state = bfd->ses_state;

	bfd->local_diag = diag;
	bfd->discrs.remote_discr = 0;
	bfd_session_state_set(bfd, PTM_BFD_DOWN);
	bfd->polling = 0;
	bfd->remote_ses_state = PTM_BFD_ADM_DOWN;
	bfd->remote_demand_mode = 0;
	monotime(&bfd->downtime);

	/*
	 * Only attempt to send if we have a valid socket:
	 * this function might be called by session disablers and in
	 * this case we won't have a valid socket (i.e. interface was
	 * removed or VRF doesn't exist anymore).
	 */
	if (bfd->sock != -1)
		ptm_bfd_snd(bfd, 0);

	/* Slow down the control packets, the connection is down. */
	bs_set_slow_timers(bfd);

	/* only signal clients when going from up->down state */
	if (old_state == PTM_BFD_UP) {
		/*
		 * If remote peer sent Admin Down, notify clients with
		 * ADMIN_DOWN status so they don't tear down protocol sessions.
		 * Otherwise, notify with DOWN status as usual.
		 */
		if (notify_admin_down)
			ptm_bfd_notify(bfd, PTM_BFD_ADM_DOWN);
		else
			ptm_bfd_notify(bfd, PTM_BFD_DOWN);
	}

	/* Stop echo packet transmission if they are active */
	if (CHECK_FLAG(bfd->flags, BFD_SESS_FLAG_ECHO_ACTIVE))
		ptm_bfd_echo_stop(bfd);

	/* Stop attempting to transmit or expect control packets if passive. */
	if (CHECK_FLAG(bfd->flags, BFD_SESS_FLAG_PASSIVE)) {
		bfd_recvtimer_delete(bfd);
		bfd_xmttimer_delete(bfd);
	}

	frrtrace(4, frr_bfd, state_change, bfd, old_state, bfd->ses_state, bfd->local_diag);

	if (old_state != bfd->ses_state) {
		bfd->stats.session_down++;
		if (bglobal.debug_peer_event)
			zlog_debug("state-change: [%s] %s -> %s reason:%s",
				   bs_to_string(bfd), state_list[old_state].str,
				   state_list[bfd->ses_state].str,
				   get_diag_str(bfd->local_diag));
		if (CHECK_FLAG(bfd->flags, BFD_SESS_FLAG_LOG_SESSION_CHANGES) &&
		    old_state == PTM_BFD_UP)
			zlog_notice("Session-Change: [%s] %s -> %s reason:%s", bs_to_string(bfd),
				    state_list[old_state].str, state_list[bfd->ses_state].str,
				    get_diag_str(bfd->local_diag));
	}

	/* clear peer's mac address */
	UNSET_FLAG(bfd->flags, BFD_SESS_FLAG_MAC_SET);
	memset(bfd->peer_hw_addr, 0, sizeof(bfd->peer_hw_addr));
	/* reset local address ,it might has been be changed after bfd is up*/
	if (bfd->bfd_mode == BFD_MODE_TYPE_BFD)
		memset(&bfd->local_address, 0, sizeof(bfd->local_address));

	/* reset RTT */
	bfd_rtt_init(bfd);
}

/*sbfd session up , include sbfd and sbfd echo*/
void ptm_sbfd_sess_up(struct bfd_session *bfd)
{
	int old_state = bfd->ses_state;

	bfd->local_diag = 0;
	bfd_session_state_set(bfd, PTM_BFD_UP);
	monotime(&bfd->uptime);

	/*notify session up*/
	ptm_bfd_notify(bfd, bfd->ses_state);

	if (old_state != bfd->ses_state) {
		bfd->stats.session_up++;
		if (bglobal.debug_peer_event)
			zlog_info("state-change: [%s] %s -> %s", bs_to_string(bfd),
				  state_list[old_state].str, state_list[bfd->ses_state].str);
		if (CHECK_FLAG(bfd->flags, BFD_SESS_FLAG_LOG_SESSION_CHANGES))
			zlog_notice("Session-Change: [%s] %s -> %s", bs_to_string(bfd),
				    state_list[old_state].str, state_list[bfd->ses_state].str);
	}
}

/*sbfd init session TO */
void ptm_sbfd_init_sess_dn(struct bfd_session *bfd, uint8_t diag)
{
	int old_state = bfd->ses_state;

	bfd->local_diag = diag;
	bfd_session_state_set(bfd, PTM_BFD_DOWN);
	bfd->polling = 0;
	bfd->remote_ses_state = PTM_BFD_ADM_DOWN;
	bfd->remote_demand_mode = 0;
	monotime(&bfd->downtime);

	/*
	 * Only attempt to send if we have a valid socket:
	 * this function might be called by session disablers and in
	 * this case we won't have a valid socket (i.e. interface was
	 * removed or VRF doesn't exist anymore).
	 */
	if (bfd->sock != -1)
		ptm_sbfd_init_reset(bfd);

	/* Slow down the control packets, the connection is down. */
	bs_set_slow_timers(bfd);

	/* only signal clients when going from up->down state */
	if (old_state == PTM_BFD_UP)
		ptm_bfd_notify(bfd, PTM_BFD_DOWN);

	/* Stop attempting to transmit or expect control packets if passive. */
	if (CHECK_FLAG(bfd->flags, BFD_SESS_FLAG_PASSIVE)) {
		sbfd_init_recvtimer_delete(bfd);
		sbfd_init_xmttimer_delete(bfd);
	}

	if (old_state != bfd->ses_state) {
		bfd->stats.session_down++;
		if (bglobal.debug_peer_event)
			zlog_debug("state-change: [%s] %s -> %s reason:%s", bs_to_string(bfd),
				   state_list[old_state].str, state_list[bfd->ses_state].str,
				   get_diag_str(bfd->local_diag));
		if (CHECK_FLAG(bfd->flags, BFD_SESS_FLAG_LOG_SESSION_CHANGES) &&
		    old_state == PTM_BFD_UP)
			zlog_notice("Session-Change: [%s] %s -> %s reason:%s", bs_to_string(bfd),
				    state_list[old_state].str, state_list[bfd->ses_state].str,
				    get_diag_str(bfd->local_diag));
	}
	/* reset local address ,it might has been be changed after bfd is up*/
	//memset(&bfd->local_address, 0, sizeof(bfd->local_address));
}

/*sbfd echo session TO */
void ptm_sbfd_echo_sess_dn(struct bfd_session *bfd, uint8_t diag)
{
	int old_state = bfd->ses_state;

	bfd->local_diag = diag;
	bfd->discrs.remote_discr = 0;
	bfd_session_state_set(bfd, PTM_BFD_DOWN);
	bfd->polling = 0;
	bfd->remote_ses_state = PTM_BFD_ADM_DOWN;
	bfd->remote_demand_mode = 0;
	monotime(&bfd->downtime);
	/* only signal clients when going from up->down state */
	if (old_state == PTM_BFD_UP)
		ptm_bfd_notify(bfd, PTM_BFD_DOWN);

	ptm_sbfd_echo_reset(bfd);

	if (old_state != bfd->ses_state) {
		bfd->stats.session_down++;
		if (bglobal.debug_peer_event)
			zlog_warn("state-change: [%s] %s -> %s reason:%s", bs_to_string(bfd),
				  state_list[old_state].str, state_list[bfd->ses_state].str,
				  get_diag_str(bfd->local_diag));
		if (CHECK_FLAG(bfd->flags, BFD_SESS_FLAG_LOG_SESSION_CHANGES) &&
		    old_state == PTM_BFD_UP)
			zlog_notice("Session-Change: [%s] %s -> %s reason:%s", bs_to_string(bfd),
				    state_list[old_state].str, state_list[bfd->ses_state].str,
				    get_diag_str(bfd->local_diag));
	}
}

static struct bfd_session *bfd_find_disc(struct sockaddr_any *sa,
					 uint32_t ldisc)
{
	return bfd_id_lookup(ldisc);
}

struct bfd_session *ptm_bfd_sess_find(struct bfd_pkt *cp,
				      struct sockaddr_any *peer,
				      struct sockaddr_any *local,
				      struct interface *ifp,
				      vrf_id_t vrfid,
				      bool is_mhop)
{
	struct vrf *vrf;
	struct bfd_key key;

	/* Find our session using the ID signaled by the remote end. */
	if (cp->discrs.remote_discr)
		return bfd_find_disc(peer, ntohl(cp->discrs.remote_discr));

	/* Search for session without using discriminator. */
	vrf = vrf_lookup_by_id(vrfid);

	gen_bfd_key(&key, peer, local, is_mhop, ifp ? ifp->name : NULL,
		    vrf ? vrf->name : VRF_DEFAULT_NAME, NULL);

	/* XXX maybe remoteDiscr should be checked for remoteHeard cases. */
	return bfd_key_lookup(&key);
}

void bfd_xmt_cb(struct event *t)
{
	struct bfd_session *bs = EVENT_ARG(t);

	ptm_bfd_xmt_TO(bs, 0);
}

void bfd_echo_xmt_cb(struct event *t)
{
	struct bfd_session *bs = EVENT_ARG(t);

	if (bs->echo_xmt_TO > 0)
		ptm_bfd_echo_xmt_TO(bs);
}

void sbfd_init_xmt_cb(struct event *t)
{
	struct bfd_session *bs = EVENT_ARG(t);

	ptm_sbfd_init_xmt_TO(bs, 0);
}

void sbfd_echo_xmt_cb(struct event *t)
{
	struct bfd_session *bs = EVENT_ARG(t);

	if (bs->echo_xmt_TO > 0)
		ptm_sbfd_echo_xmt_TO(bs);
}

/* Was ptm_bfd_detect_TO() */
void bfd_recvtimer_cb(struct event *t)
{
	struct bfd_session *bs = EVENT_ARG(t);

	switch (bs->ses_state) {
	case PTM_BFD_INIT:
	case PTM_BFD_UP:
		ptm_bfd_sess_dn(bs, BD_CONTROL_EXPIRED, false);
		break;
	case PTM_BFD_DOWN:
		/*
		 * RFC 5880, Section 6.8.1: bfd.RemoteDiscr is set to zero once
		 * a Detection Time passes without a valid packet. A packet the
		 * peer sent while we were already Down (AdminDown, kept up for
		 * a Detection Time as Section 6.8.16 recommends) sets it again,
		 * and nothing else clears it. If the peer then comes back with
		 * a new discriminator, it discards everything we send, and a
		 * passive peer never speaks first.
		 */
		bs->discrs.remote_discr = 0;
		break;
	}
}

/* Was ptm_bfd_echo_detect_TO() */
void bfd_echo_recvtimer_cb(struct event *t)
{
	struct bfd_session *bs = EVENT_ARG(t);

	if (bglobal.debug_peer_event) {
		zlog_debug("%s:  time-out bfd: [%s]  bfd'state is %s", __func__, bs_to_string(bs),
			   state_list[bs->ses_state].str);
	}

	switch (bs->ses_state) {
	case PTM_BFD_INIT:
	case PTM_BFD_UP:
		ptm_bfd_sess_dn(bs, BD_ECHO_FAILED, false);
		break;
	}
}

void sbfd_init_recvtimer_cb(struct event *t)
{
	struct bfd_session *bs = EVENT_ARG(t);

	switch (bs->ses_state) {
	case PTM_BFD_INIT:
	case PTM_BFD_UP:
		ptm_sbfd_init_sess_dn(bs, BD_PATH_DOWN);
		break;

	default:
		/* Second detect time expiration, zero remote discr (section
		 * 6.5.1)
		 */
		break;
	}
}
void sbfd_echo_recvtimer_cb(struct event *t)
{
	struct bfd_session *bs = EVENT_ARG(t);

	if (bglobal.debug_peer_event) {
		zlog_debug("%s:  time-out bfd: [%s]  bfd'state is %s", __func__, bs_to_string(bs),
			   state_list[bs->ses_state].str);
	}

	switch (bs->ses_state) {
	case PTM_BFD_INIT:
	case PTM_BFD_UP:
		ptm_sbfd_echo_sess_dn(bs, BD_PATH_DOWN);
		break;
	case PTM_BFD_DOWN:
		break;
	}
}

struct bfd_session *bfd_session_new(enum bfd_mode_type mode)
{
	struct bfd_session *bs;

	bs = XCALLOC(MTYPE_BFDD_CONFIG, sizeof(struct bfd_session));
	bs->segnum = 0;
	bs->bfd_mode = mode;

	/* Set peer session defaults. */
	bfd_profile_set_default(&bs->peer_profile);

	bs->timers.desired_min_tx = BFD_DEFDESIREDMINTX;
	bs->timers.required_min_rx = BFD_DEFREQUIREDMINRX;
	bs->timers.required_min_echo_rx = BFD_DEF_REQ_MIN_ECHO_RX;
	bs->timers.desired_min_echo_tx = BFD_DEF_DES_MIN_ECHO_TX;
	bs->detect_mult = BFD_DEFDETECTMULT;
	bs->mh_ttl = BFD_DEF_MHOP_TTL;
	bs->ses_state = PTM_BFD_DOWN;

	/* Initiate connection with slow timers. */
	/* RFC 5880, Section 6.7.3: unpredictable initial sequence number */
	bs->auth_seq_num = frr_weak_random();
	bs->auth_last_rx_seq_num = 0;
	bs->auth_seq_known = false;
	bs->auth_meticulous = false;
	bs_set_slow_timers(bs);

	/* Initiate remote settings as well. */
	bs->remote_timers = bs->cur_timers;
	bs->remote_detect_mult = BFD_DEFDETECTMULT;

	bs->sock = -1;
	monotime(&bs->uptime);
	bs->downtime = bs->uptime;

	return bs;
}

/*
 * A client's registration: the settings are its registration's, which
 * bfd_session_apply() reads among the facts of the session.
 */
static void _bfd_session_update(struct bfd_session *bs, struct bfd_peer_cfg *bpc)
{
	if (bpc->bpc_cbit)
		SET_FLAG(bs->flags, BFD_SESS_FLAG_CBIT);
	else
		UNSET_FLAG(bs->flags, BFD_SESS_FLAG_CBIT);
	bfd_session_apply(bs);
}

int bfd_session_update(struct bfd_session *bs, struct bfd_peer_cfg *bpc)
{
	/* User didn't want to update, return failure. */
	if (bpc->bpc_createonly)
		return -1;

	_bfd_session_update(bs, bpc);

	return 0;
}

void bfd_session_free(struct bfd_session *bs)
{
	struct bfd_session_observer *bso;

	frrtrace(2, frr_bfd, session_lifecycle, false, bs);

	/* a session freed while it waits for its resolve leaves the batch */
	if (bs->marks) {
		bfd_marks_del(&bfd_marked, bs);
		bs->marks = 0;
	}

	bfd_session_disable(bs);

	/* Remove session from data plane if any. */
	bfd_dplane_delete_session(bs);

	bfd_key_delete(&bs->key);
	bfd_id_delete(bs->discrs.my_discr);

	/* Remove observer if any. */
	TAILQ_FOREACH(bso, &bglobal.bg_obslist, bso_entry) {
		if (bso->bso_bs != bs)
			continue;

		break;
	}
	if (bso != NULL)
		bs_observer_del(bso);

	XFREE(MTYPE_BFDD_PROFILE, bs->profile_name);
	XFREE(MTYPE_BFDD_PROFILE, bs->config_profile);
	XFREE(MTYPE_BFDD_CONFIG, bs);
}

struct bfd_session *ptm_bfd_sess_new(struct bfd_peer_cfg *bpc)
{
	struct bfd_session *bfd, *l_bfd;

	/* check to see if this needs a new session */
	l_bfd = bs_peer_find(bpc);
	if (l_bfd) {
		/* Requesting a duplicated peer means update configuration. */
		if (bfd_session_update(l_bfd, bpc) == 0)
			return l_bfd;
		else
			return NULL;
	}

	/* Get BFD session storage with its defaults. */
	bfd = bfd_session_new(BFD_MODE_TYPE_BFD);

	/*
	 * Store interface/VRF name in case we need to delay session
	 * start. See `bfd_session_enable` for more information.
	 */
	if (bpc->bpc_has_localif)
		strlcpy(bfd->key.ifname, bpc->bpc_localif,
			sizeof(bfd->key.ifname));

	if (bpc->bpc_has_vrfname)
		strlcpy(bfd->key.vrfname, bpc->bpc_vrfname,
			sizeof(bfd->key.vrfname));
	else
		strlcpy(bfd->key.vrfname, VRF_DEFAULT_NAME,
			sizeof(bfd->key.vrfname));

	/* Copy remaining data. */
	if (bpc->bpc_ipv4 == false)
		SET_FLAG(bfd->flags, BFD_SESS_FLAG_IPV6);

	bfd->key.family = (bpc->bpc_ipv4) ? AF_INET : AF_INET6;
	switch (bfd->key.family) {
	case AF_INET:
		memcpy(&bfd->key.peer, &bpc->bpc_peer.sa_sin.sin_addr,
		       sizeof(bpc->bpc_peer.sa_sin.sin_addr));
		memcpy(&bfd->key.local, &bpc->bpc_local.sa_sin.sin_addr,
		       sizeof(bpc->bpc_local.sa_sin.sin_addr));
		break;

	case AF_INET6:
		memcpy(&bfd->key.peer, &bpc->bpc_peer.sa_sin6.sin6_addr,
		       sizeof(bpc->bpc_peer.sa_sin6.sin6_addr));
		memcpy(&bfd->key.local, &bpc->bpc_local.sa_sin6.sin6_addr,
		       sizeof(bpc->bpc_local.sa_sin6.sin6_addr));
		break;

	default:
		assert(1);
		break;
	}

	if (bpc->bpc_mhop)
		SET_FLAG(bfd->flags, BFD_SESS_FLAG_MH);

	bfd->key.mhop = bpc->bpc_mhop;

	if (bs_registrate(bfd) == NULL)
		return NULL;

	/* Apply other configurations. */
	_bfd_session_update(bfd, bpc);

	return bfd;
}

struct bfd_session *bs_registrate(struct bfd_session *bfd)
{
	/* Register session into data structures. */
	bfd_key_insert(bfd);
	bfd->discrs.my_discr = ptm_bfd_gen_ID();
	bfd_id_insert(bfd);

	/* Try to enable session and schedule for packet receive/send. */
	if (bfd_session_enable(bfd) == -1) {
		/* Unrecoverable failure, remove the session/peer. */
		bfd_session_free(bfd);
		return NULL;
	}

	/* Add observer if we have moving parts. */
	if (bfd->key.ifname[0] || bfd->key.vrfname[0] || bfd->sock == -1)
		bs_observer_add(bfd);

	frrtrace(2, frr_bfd, session_lifecycle, true, bfd);

	if (bglobal.debug_peer_event)
		zlog_debug("session-new: %s", bs_to_string(bfd));

	return bfd;
}

int ptm_bfd_sess_del(struct bfd_peer_cfg *bpc)
{
	struct bfd_session *bs;

	/* Find session and call free(). */
	bs = bs_peer_find(bpc);
	if (bs == NULL)
		return -1;

	/* This pointer is being referenced, don't let it be deleted. */
	if (bs->refcount > 0) {
		frrtrace(1, frr_bfd, refcount_error, bs->refcount);
		zlog_err("session-delete: refcount failure: %" PRIu64" references",
			 bs->refcount);
		return -1;
	}

	if (bglobal.debug_peer_event)
		zlog_debug("%s: %s", __func__, bs_to_string(bs));

	bfd_session_free(bs);

	return 0;
}

void bfd_set_polling(struct bfd_session *bs)
{
	/*
	 * Start polling procedure: the only timers that require polling
	 * to change value without losing connection are:
	 *
	 *   - Desired minimum transmission interval;
	 *   - Required minimum receive interval;
	 *
	 * RFC 5880, Section 6.8.3.
	 */
	if (bglobal.debug_peer_event)
		zlog_debug("[%s] Setting polling=1 to negotiate timer change", bs_to_string(bs));

	bs->polling = 1;

	/*
	 * In demand mode the peer is not transmitting, so the Poll
	 * Sequence is the only way to verify the path. Arm the
	 * detection timer so a lost Final brings the session down
	 * instead of leaving the poll outstanding forever.
	 *
	 * RFC 5880, Section 6.6.
	 */
	if (CHECK_FLAG(bs->flags, BFD_SESS_FLAG_DEMAND) && bs->ses_state == PTM_BFD_UP &&
	    bs->remote_ses_state == PTM_BFD_UP)
		bfd_recvtimer_update(bs);
}

/*
 * bs_<state>_handler() functions implement the BFD state machine
 * transition mechanism. `<state>` is the current session state and
 * the parameter `nstate` is the peer new state.
 */
static void bs_admin_down_handler(struct bfd_session *bs
				  __attribute__((__unused__)),
				  int nstate __attribute__((__unused__)))
{
	/*
	 * We are administratively down, there is no state machine
	 * handling.
	 */
}

static void bs_down_handler(struct bfd_session *bs, int nstate)
{
	switch (nstate) {
	case PTM_BFD_ADM_DOWN:
		/*
		 * Remote peer doesn't want to talk, so lets keep the
		 * connection down.
		 */
	case PTM_BFD_UP:
		/* Peer can't be up yet, wait it go to 'init' or 'down'. */
		break;

	case PTM_BFD_DOWN:
		/*
		 * Remote peer agreed that the path is down, lets try to
		 * bring it up.
		 */
		bfd_session_state_set(bs, PTM_BFD_INIT);

		/*
		 * RFC 5880, Section 6.1.
		 * A system taking the Passive role MUST NOT begin
		 * sending BFD packets for a particular session until
		 * it has received a BFD packet for that session, and thus
		 * has learned the remote system's discriminator value.
		 *
		 * Now we can start transmission timer in passive mode.
		 */
		if (CHECK_FLAG(bs->flags, BFD_SESS_FLAG_PASSIVE))
			ptm_bfd_xmt_TO(bs, 0);

		break;

	case PTM_BFD_INIT:
		/*
		 * Remote peer told us his path is up, lets turn
		 * activate the session.
		 */
		ptm_bfd_sess_up(bs);
		break;

	default:
		if (bglobal.debug_peer_event)
			zlog_debug("state-change: unhandled neighbor state: %d",
				   nstate);
		break;
	}
}

static void sbfd_down_handler(struct bfd_session *bs, int nstate)
{
	switch (nstate) {
	case PTM_BFD_ADM_DOWN:
		/*
		 * Remote peer doesn't want to talk, so lets keep the
		 * connection down.
		 */
		break;
	case PTM_BFD_UP:
		/* down - > up*/
		ptm_sbfd_sess_up(bs);
		break;

	case PTM_BFD_DOWN:
		break;

	default:
		if (bglobal.debug_peer_event)
			zlog_err("state-change: unhandled sbfd state: %d", nstate);
		break;
	}
}

static void bs_init_handler(struct bfd_session *bs, int nstate)
{
	switch (nstate) {
	case PTM_BFD_ADM_DOWN:
		/*
		 * Remote peer sent Admin Down.
		 * Go to DOWN state but notify clients with ADMIN_DOWN
		 * so they don't tear down their protocol sessions.
		 */
		ptm_bfd_sess_dn(bs, BD_NEIGHBOR_DOWN, true);
		break;

	case PTM_BFD_DOWN:
		/* Remote peer hasn't moved to first stage yet. */
		break;

	case PTM_BFD_INIT:
	case PTM_BFD_UP:
		/* We agreed on the settings and the path is up. */
		ptm_bfd_sess_up(bs);
		break;

	default:
		if (bglobal.debug_peer_event)
			zlog_debug("state-change: unhandled neighbor state: %d",
				   nstate);
		break;
	}
}

static void bs_up_handler(struct bfd_session *bs, int nstate)
{
	switch (nstate) {
	case PTM_BFD_ADM_DOWN:
		/*
		 * Remote peer sent Admin Down.
		 * Go to DOWN state but notify clients with ADMIN_DOWN
		 * so they don't tear down their protocol sessions.
		 */
		ptm_bfd_sess_dn(bs, BD_NEIGHBOR_DOWN, true);
		break;
	case PTM_BFD_DOWN:
		/* Peer lost connection - bring session down normally. */
		ptm_bfd_sess_dn(bs, BD_NEIGHBOR_DOWN, false);
		break;

	case PTM_BFD_INIT:
	case PTM_BFD_UP:
		/* Path is up and working. */
		break;

	default:
		if (bglobal.debug_peer_event)
			zlog_debug("state-change: unhandled neighbor state: %d",
				   nstate);
		break;
	}
}

static void sbfd_up_handler(struct bfd_session *bs, int nstate)
{
	switch (nstate) {
	case PTM_BFD_ADM_DOWN:
	case PTM_BFD_DOWN:
		if (bs->bfd_mode == BFD_MODE_TYPE_SBFD_ECHO) {
			ptm_sbfd_echo_sess_dn(bs, BD_ECHO_FAILED);
		} else
			ptm_sbfd_init_sess_dn(bs, BD_ECHO_FAILED);

		break;

	case PTM_BFD_UP:
		/* Path is up and working. */
		break;

	default:
		if (bglobal.debug_peer_event)
			zlog_debug("state-change: unhandled neighbor state: %d", nstate);
		break;
	}
}

void bs_state_handler(struct bfd_session *bs, int nstate)
{
	switch (bs->ses_state) {
	case PTM_BFD_ADM_DOWN:
		bs_admin_down_handler(bs, nstate);
		break;
	case PTM_BFD_DOWN:
		bs_down_handler(bs, nstate);
		break;
	case PTM_BFD_INIT:
		bs_init_handler(bs, nstate);
		break;
	case PTM_BFD_UP:
		bs_up_handler(bs, nstate);
		break;

	default:
		if (bglobal.debug_peer_event)
			zlog_debug("state-change: [%s] is in invalid state: %d",
				   bs_to_string(bs), nstate);
		break;
	}
}

void sbfd_echo_state_handler(struct bfd_session *bs, int nstate)
{
	if (bglobal.debug_peer_event)
		zlog_debug("%s:  bfd(%u) state: %s , notify state: %s", __func__,
			   bs->discrs.my_discr, state_list[bs->ses_state].str,
			   state_list[nstate].str);

	switch (bs->ses_state) {
	case PTM_BFD_ADM_DOWN:
		// bs_admin_down_handler(bs, nstate);
		break;
	case PTM_BFD_DOWN:
		sbfd_down_handler(bs, nstate);
		break;
	case PTM_BFD_UP:
		sbfd_up_handler(bs, nstate);
		break;

	default:
		if (bglobal.debug_peer_event)
			zlog_debug("state-change: [%s] is in invalid state: %d", bs_to_string(bs),
				   nstate);
		break;
	}
}

void sbfd_initiator_state_handler(struct bfd_session *bs, int nstate)
{
	if (bglobal.debug_peer_event)
		zlog_debug("%s:  sbfd(%u) state: %s , notify state: %s", __func__,
			   bs->discrs.my_discr, state_list[bs->ses_state].str,
			   state_list[nstate].str);

	switch (bs->ses_state) {
	case PTM_BFD_ADM_DOWN:
		// bs_admin_down_handler(bs, nstate);
		break;
	case PTM_BFD_DOWN:
		sbfd_down_handler(bs, nstate);
		break;
	case PTM_BFD_UP:
		sbfd_up_handler(bs, nstate);
		break;

	default:
		if (bglobal.debug_peer_event)
			zlog_debug("state-change: [%s] is in invalid state: %d", bs_to_string(bs),
				   nstate);
		break;
	}
}

/*
 * Handles echo timer manipulation after updating timer.
 */
void bs_echo_timer_handler(struct bfd_session *bs)
{
	uint32_t old_timer;

	/*
	 * Before doing any echo handling, check if it is possible to
	 * use it.
	 *
	 *   - Check for `echo-mode` configuration.
	 *   - Check that we are not using multi hop (RFC 5883,
	 *     Section 3).
	 *   - Check that we are already at the up state.
	 */
	if (CHECK_FLAG(bs->flags, BFD_SESS_FLAG_ECHO) == 0
	    || CHECK_FLAG(bs->flags, BFD_SESS_FLAG_MH)
	    || bs->ses_state != PTM_BFD_UP)
		return;

	/* Remote peer asked to stop echo. */
	if (bs->remote_timers.required_min_echo == 0) {
		if (CHECK_FLAG(bs->flags, BFD_SESS_FLAG_ECHO_ACTIVE))
			ptm_bfd_echo_stop(bs);

		return;
	}

	/*
	 * Calculate the echo transmission timer: we must not send
	 * echo packets faster than the minimum required time
	 * announced by the remote system.
	 *
	 * RFC 5880, Section 6.8.9.
	 */
	old_timer = bs->echo_xmt_TO;
	if (bs->remote_timers.required_min_echo > bs->timers.desired_min_echo_tx)
		bs->echo_xmt_TO = bs->remote_timers.required_min_echo;
	else
		bs->echo_xmt_TO = bs->timers.desired_min_echo_tx;

	if (CHECK_FLAG(bs->flags, BFD_SESS_FLAG_ECHO_ACTIVE) == 0
	    || old_timer != bs->echo_xmt_TO)
		ptm_bfd_echo_start(bs);
}

/*
 * RFC 5880 Section 6.5.
 *
 * When a BFD control packet with the final bit is received, we must
 * update the session parameters.
 */
void bs_final_handler(struct bfd_session *bs)
{
	uint64_t old_xmt_TO = bs->xmt_TO;

	/* Start using our new timers. */
	bs->cur_timers.desired_min_tx = bs->timers.desired_min_tx;
	bs->cur_timers.required_min_rx = bs->timers.required_min_rx;

	/*
	 * Calculate transmission time based on new timers.
	 *
	 * Transmission calculation:
	 * Unless specified by exceptions at the end of Section 6.8.7, the
	 * transmission time will be determined by the system with the
	 * slowest rate.
	 *
	 * RFC 5880, Section 6.8.7.
	 */
	if (bs->timers.desired_min_tx > bs->remote_timers.required_min_rx)
		bs->xmt_TO = bs->timers.desired_min_tx;
	else
		bs->xmt_TO = bs->remote_timers.required_min_rx;

	if (bglobal.debug_peer_event)
		zlog_debug("  calculated xmt_TO=%" PRIu64 " (using slowest rate)", bs->xmt_TO);

	frrtrace(6, frr_bfd, timer_negotiation, bs, bs->xmt_TO, bs->cur_timers.required_min_rx,
		 bs->detect_TO, bs->echo_xmt_TO, bs->echo_detect_TO);

	/* Only apply increased transmission interval after Poll Sequence */
	if (bs->ses_state == PTM_BFD_UP && bs->xmt_TO > old_xmt_TO && bs->polling) {
		if (bglobal.debug_peer_event) {
			zlog_debug("  REJECTED increase: xmt_TO=%" PRIu64 " > old=%" PRIu64
				   " (polling=%d)",
				   bs->xmt_TO, old_xmt_TO, bs->polling);
		}
		bs->xmt_TO = old_xmt_TO; /* Keep old timing DURING Poll Sequence */
		return;
	}

	if (bglobal.debug_peer_event)
		zlog_debug("  APPLYING new xmt_TO=%" PRIu64, bs->xmt_TO);

	/* Apply new transmission timer immediately. */
	ptm_bfd_start_xmt_timer(bs, false);
}

void bs_set_slow_timers(struct bfd_session *bs)
{
	/*
	 * BFD connection must use slow timers before going up or after
	 * losing connectivity to avoid wasting bandwidth.
	 *
	 * RFC 5880, Section 6.8.3.
	 */
	bs->cur_timers.desired_min_tx = BFD_DEF_SLOWTX;
	bs->cur_timers.required_min_rx = BFD_DEF_SLOWTX;
	bs->cur_timers.required_min_echo = 0;

	/* Set the appropriated timeouts for slow connection. */
	bs->detect_TO = (BFD_DEFDETECTMULT * BFD_DEF_SLOWTX);
	bs->xmt_TO = BFD_DEF_SLOWTX;

	/* add for sbfd-echo slow connection  */
	if (BFD_MODE_TYPE_SBFD_ECHO == bs->bfd_mode) {
		bs->echo_xmt_TO = SBFD_ECHO_DEF_SLOWTX;
		bs->timers.desired_min_echo_tx = BFD_DEFDESIREDMINTX;
		bs->timers.required_min_echo_rx = BFD_DEFDESIREDMINTX;
		bs->peer_profile.min_echo_rx = BFD_DEFDESIREDMINTX;
		bs->peer_profile.min_echo_tx = BFD_DEFDESIREDMINTX;
	}
}

void bfd_set_echo(struct bfd_session *bs, bool echo)
{
	if (echo) {
		/* Check if echo mode is already active. */
		if (CHECK_FLAG(bs->flags, BFD_SESS_FLAG_ECHO))
			return;

		SET_FLAG(bs->flags, BFD_SESS_FLAG_ECHO);

		/* Activate/update echo receive timeout timer. */
		if (bs->bdc == NULL)
			bs_echo_timer_handler(bs);
		else
			bfd_dplane_echo_negotiate(bs);
	} else {
		/* Check if echo mode is already disabled. */
		if (!CHECK_FLAG(bs->flags, BFD_SESS_FLAG_ECHO))
			return;

		UNSET_FLAG(bs->flags, BFD_SESS_FLAG_ECHO);

		/* Deactivate timeout timer. */
		if (bs->bdc == NULL)
			ptm_bfd_echo_stop(bs);
	}

	if (bs->vrf && bs->vrf->info)
		bfd_vrf_toggle_echo(bs->vrf->info);
}

void bfd_set_shutdown(struct bfd_session *bs, bool shutdown)
{
	bool is_shutdown;

	/*
	 * Special case: we are batching changes and the previous state was
	 * not shutdown. Instead of potentially disconnect a running peer,
	 * we'll get the current status to validate we were really down.
	 */
	if (bs->ses_state == PTM_BFD_UP)
		is_shutdown = false;
	else
		is_shutdown = CHECK_FLAG(bs->flags, BFD_SESS_FLAG_SHUTDOWN);

	if (shutdown) {
		/* Already shutdown. */
		if (is_shutdown)
			return;

		SET_FLAG(bs->flags, BFD_SESS_FLAG_SHUTDOWN);
		bs->local_diag = BD_ADMIN_DOWN;

		/* Offloaded sessions must also keep sending AdminDown. */
		if (bs->bdc) {
			bfd_session_state_set(bs, PTM_BFD_ADM_DOWN);
			bfd_dplane_update_session(bs);
			ptm_bfd_notify(bs, bs->ses_state);
			return;
		}

		/* Stop receive/echo timers, but keep transmitting AdminDown. */
		bfd_recvtimer_delete(bs);
		bfd_echo_recvtimer_delete(bs);
		bfd_echo_xmttimer_delete(bs);

		/* Change and notify state change. */
		bfd_session_state_set(bs, PTM_BFD_ADM_DOWN);
		ptm_bfd_notify(bs, bs->ses_state);

		/*
		 * Advertise AdminDown at slow rate for a bounded burst:
		 *   max(BFD_ADMIN_DOWN_TX_MIN,
		 *       ceil(pre-slow detect_TO / BFD_DEF_SLOWTX))
		 * so RFC 5880 6.8.16 ("SHOULD be transmitted for at least a
		 * Detection Time") holds for any negotiated timers, and
		 * aggressive-timer sessions still get the min-floor as a
		 * loss-tolerance margin. Sample detect_TO BEFORE moving to
		 * slow timers, since bs_set_slow_timers() resets it.
		 * The first packet goes out immediately; the timer is
		 * re-armed only while budget remains.
		 */
		if (bs->sock != -1) {
			uint64_t pre_slow_detect_TO = bs->detect_TO;
			uint32_t detect_pkts;

			bs_set_slow_timers(bs);
			detect_pkts = (pre_slow_detect_TO + BFD_DEF_SLOWTX - 1) / BFD_DEF_SLOWTX;
			bs->admindown_tx_left = MAX(BFD_ADMIN_DOWN_TX_MIN, detect_pkts);
			ptm_bfd_snd(bs, 0);
			bs->admindown_tx_left--;
			if (bs->admindown_tx_left > 0)
				ptm_bfd_start_xmt_timer(bs, false);
		}
	} else {
		/* Already working. */
		if (!is_shutdown)
			return;

		UNSET_FLAG(bs->flags, BFD_SESS_FLAG_SHUTDOWN);

		/*
		 * Clear any pending AdminDown transmit budget so a rapid
		 * shut/no-shut cannot leak stale state into the recovered
		 * session; the timer restart below replaces any pending
		 * slow-rate AdminDown slot.
		 */
		bs->admindown_tx_left = 0;

		/* Handle data plane shutdown case. */
		if (bs->bdc) {
			bfd_session_state_set(bs, PTM_BFD_DOWN);
			bfd_dplane_update_session(bs);
			ptm_bfd_notify(bs, bs->ses_state);
			return;
		}

		/* Change and notify state change. */
		bfd_session_state_set(bs, PTM_BFD_DOWN);
		ptm_bfd_notify(bs, bs->ses_state);

		/* Enable timers if non passive, otherwise stop them. */
		if (CHECK_FLAG(bs->flags, BFD_SESS_FLAG_PASSIVE)) {
			bfd_recvtimer_delete(bs);
			bfd_xmttimer_delete(bs);
		} else {
			bfd_recvtimer_update(bs);
			bfd_xmttimer_update(bs, bs->xmt_TO);
		}
	}
}

void bfd_set_demand(struct bfd_session *bs, bool demand)
{
	if (demand) {
		if (CHECK_FLAG(bs->flags, BFD_SESS_FLAG_DEMAND))
			return;

		SET_FLAG(bs->flags, BFD_SESS_FLAG_DEMAND);

		/*
		 * The Demand bit changes only when both ends are Up. Poll
		 * with the change, retaining detection until Final arrives.
		 * The receive path stops detection after completing the poll.
		 * RFC 5880, Section 6.6.
		 */
		if (bs->ses_state == PTM_BFD_UP && bs->remote_ses_state == PTM_BFD_UP)
			bfd_set_polling(bs);

		return;
	}

	if (!CHECK_FLAG(bs->flags, BFD_SESS_FLAG_DEMAND))
		return;

	UNSET_FLAG(bs->flags, BFD_SESS_FLAG_DEMAND);

	if (bs->ses_state != PTM_BFD_UP)
		return;

	/*
	 * Leaving demand mode must restore failure detection without
	 * waiting for the peer. The detection timer was removed while
	 * demand mode was active, and if the path is already down no
	 * packet will arrive to re-arm it.
	 *
	 * The peer may still be demanding, in which case our own
	 * transmission is suppressed and it would never learn that our
	 * Demand bit is gone. A Poll Sequence is exempt from that
	 * suppression, so it is what carries the change across.
	 */
	bfd_set_polling(bs);
	bfd_recvtimer_update(bs);
}

void bfd_set_passive_mode(struct bfd_session *bs, bool passive)
{
	if (passive) {
		SET_FLAG(bs->flags, BFD_SESS_FLAG_PASSIVE);

		/* Session is already up and running, nothing to do now. */
		if (bs->ses_state != PTM_BFD_DOWN)
			return;

		/* Lets disable the timers since we are now passive. */
		bfd_recvtimer_delete(bs);
		bfd_xmttimer_delete(bs);
	} else {
		UNSET_FLAG(bs->flags, BFD_SESS_FLAG_PASSIVE);

		/* Session is already up and running, nothing to do now. */
		if (bs->ses_state != PTM_BFD_DOWN)
			return;

		/* Session is down, let it attempt to start the connection. */
		bfd_xmttimer_update(bs, bs->xmt_TO);
		bfd_recvtimer_update(bs);
	}
}

void bfd_set_log_session_changes(struct bfd_session *bs, bool log_session_changes)
{
	if (log_session_changes)
		SET_FLAG(bs->flags, BFD_SESS_FLAG_LOG_SESSION_CHANGES);
	else
		UNSET_FLAG(bs->flags, BFD_SESS_FLAG_LOG_SESSION_CHANGES);
}

/*
 * Helper functions.
 */
static const char *get_diag_str(int diag)
{
	for (int i = 0; diag_list[i].str; i++) {
		if (diag_list[i].type == diag)
			return diag_list[i].str;
	}
	return "N/A";
}

const char *satostr(const struct sockaddr_any *sa)
{
#define INETSTR_BUFCOUNT 8
	static char buf[INETSTR_BUFCOUNT][INET6_ADDRSTRLEN];
	static int bufidx;
	const struct sockaddr_in *sin = &sa->sa_sin;
	const struct sockaddr_in6 *sin6 = &sa->sa_sin6;

	bufidx += (bufidx + 1) % INETSTR_BUFCOUNT;
	buf[bufidx][0] = 0;

	switch (sin->sin_family) {
	case AF_INET:
		inet_ntop(AF_INET, &sin->sin_addr, buf[bufidx],
			  sizeof(buf[bufidx]));
		break;
	case AF_INET6:
		inet_ntop(AF_INET6, &sin6->sin6_addr, buf[bufidx],
			  sizeof(buf[bufidx]));
		break;

	default:
		strlcpy(buf[bufidx], "unknown", sizeof(buf[bufidx]));
		break;
	}

	return buf[bufidx];
}

const char *diag2str(uint8_t diag)
{
	switch (diag) {
	case 0:
		return "ok";
	case 1:
		return "control detection time expired";
	case 2:
		return "echo function failed";
	case 3:
		return "neighbor signaled session down";
	case 4:
		return "forwarding plane reset";
	case 5:
		return "path down";
	case 6:
		return "concatenated path down";
	case 7:
		return "administratively down";
	case 8:
		return "reverse concatenated path down";
	default:
		return "unknown";
	}
}

int strtosa(const char *addr, struct sockaddr_any *sa)
{
	memset(sa, 0, sizeof(*sa));

	if (inet_pton(AF_INET, addr, &sa->sa_sin.sin_addr) == 1) {
		sa->sa_sin.sin_family = AF_INET;
		return 0;
	}

	if (inet_pton(AF_INET6, addr, &sa->sa_sin6.sin6_addr) == 1) {
		sa->sa_sin6.sin6_family = AF_INET6;
		return 0;
	}

	return -1;
}

void integer2timestr(uint64_t time, char *buf, size_t buflen)
{
	uint64_t year, month, day, hour, minute, second;
	int rv;

#define MINUTES (60)
#define HOURS (60 * MINUTES)
#define DAYS (24 * HOURS)
#define MONTHS (30 * DAYS)
#define YEARS (12 * MONTHS)
	if (time >= YEARS) {
		year = time / YEARS;
		time -= year * YEARS;

		rv = snprintfrr(buf, buflen, "%" PRIu64 " year(s), ", year);
		buf += rv;
		buflen -= rv;
	}
	if (time >= MONTHS) {
		month = time / MONTHS;
		time -= month * MONTHS;

		rv = snprintfrr(buf, buflen, "%" PRIu64 " month(s), ", month);
		buf += rv;
		buflen -= rv;
	}
	if (time >= DAYS) {
		day = time / DAYS;
		time -= day * DAYS;

		rv = snprintfrr(buf, buflen, "%" PRIu64 " day(s), ", day);
		buf += rv;
		buflen -= rv;
	}
	if (time >= HOURS) {
		hour = time / HOURS;
		time -= hour * HOURS;

		rv = snprintfrr(buf, buflen, "%" PRIu64 " hour(s), ", hour);
		buf += rv;
		buflen -= rv;
	}
	if (time >= MINUTES) {
		minute = time / MINUTES;
		time -= minute * MINUTES;

		rv = snprintfrr(buf, buflen, "%" PRIu64 " minute(s), ", minute);
		buf += rv;
		buflen -= rv;
	}
	second = time % MINUTES;
	snprintfrr(buf, buflen, "%" PRIu64 " second(s)", second);
}

const char *bs_to_string(const struct bfd_session *bs)
{
	static char buf[256];
	char addr_buf[INET6_ADDRSTRLEN];
	int pos;
	bool is_mhop = CHECK_FLAG(bs->flags, BFD_SESS_FLAG_MH);

	pos = snprintf(buf, sizeof(buf), "mhop:%s", is_mhop ? "yes" : "no");
	pos += snprintf(buf + pos, sizeof(buf) - pos, " peer:%s",
			inet_ntop(bs->key.family, &bs->key.peer, addr_buf,
				  sizeof(addr_buf)));
	pos += snprintf(buf + pos, sizeof(buf) - pos, " local:%s",
			inet_ntop(bs->key.family, &bs->key.local, addr_buf,
				  sizeof(addr_buf)));
	if (bs->key.vrfname[0])
		pos += snprintf(buf + pos, sizeof(buf) - pos, " vrf:%s",
				bs->key.vrfname);
	if (bs->key.ifname[0])
		pos += snprintf(buf + pos, sizeof(buf) - pos, " ifname:%s",
				bs->key.ifname);
	if (bs->bfd_name[0])
		pos += snprintf(buf + pos, sizeof(buf) - pos, " bfd_name:%s", bs->bfd_name);

	(void)pos;

	return buf;
}

int bs_observer_add(struct bfd_session *bs)
{
	struct bfd_session_observer *bso;

	bso = XCALLOC(MTYPE_BFDD_SESSION_OBSERVER, sizeof(*bso));
	bso->bso_bs = bs;
	bso->bso_addr.family = bs->key.family;
	memcpy(&bso->bso_addr.u.prefix, &bs->key.local,
	       sizeof(bs->key.local));

	TAILQ_INSERT_TAIL(&bglobal.bg_obslist, bso, bso_entry);

	return 0;
}

void bs_observer_del(struct bfd_session_observer *bso)
{
	TAILQ_REMOVE(&bglobal.bg_obslist, bso, bso_entry);
	XFREE(MTYPE_BFDD_SESSION_OBSERVER, bso);
}

void bs_to_bpc(struct bfd_session *bs, struct bfd_peer_cfg *bpc)
{
	memset(bpc, 0, sizeof(*bpc));

	bpc->bpc_ipv4 = (bs->key.family == AF_INET);
	bpc->bpc_mhop = bs->key.mhop;

	switch (bs->key.family) {
	case AF_INET:
		bpc->bpc_peer.sa_sin.sin_family = AF_INET;
		memcpy(&bpc->bpc_peer.sa_sin.sin_addr, &bs->key.peer,
		       sizeof(bpc->bpc_peer.sa_sin.sin_addr));

		if (memcmp(&bs->key.local, &zero_addr, sizeof(bs->key.local))) {
			bpc->bpc_local.sa_sin.sin_family = AF_INET6;
			memcpy(&bpc->bpc_local.sa_sin.sin_addr, &bs->key.local,
			       sizeof(bpc->bpc_local.sa_sin.sin_addr));
		}
		break;

	case AF_INET6:
		bpc->bpc_peer.sa_sin.sin_family = AF_INET6;
		memcpy(&bpc->bpc_peer.sa_sin6.sin6_addr, &bs->key.peer,
		       sizeof(bpc->bpc_peer.sa_sin6.sin6_addr));

		bpc->bpc_local.sa_sin6.sin6_family = AF_INET6;
		memcpy(&bpc->bpc_local.sa_sin6.sin6_addr, &bs->key.local,
		       sizeof(bpc->bpc_local.sa_sin6.sin6_addr));
		break;
	}

	if (bs->key.ifname[0]) {
		bpc->bpc_has_localif = true;
		strlcpy(bpc->bpc_localif, bs->key.ifname,
			sizeof(bpc->bpc_localif));
	}

	if (bs->key.vrfname[0]) {
		bpc->bpc_has_vrfname = true;
		strlcpy(bpc->bpc_vrfname, bs->key.vrfname,
			sizeof(bpc->bpc_vrfname));
	}
}


/*
 * BFD hash data structures to find sessions.
 */
static struct hash *bfd_key_hash;

/* sbfd reflector entries, by their first discriminator */
static int sbfd_reflector_cmp(const struct sbfd_reflector *a, const struct sbfd_reflector *b)
{
	return numcmp(a->first, b->first);
}

DECLARE_RBTREE_UNIQ(sbfd_reflectors, struct sbfd_reflector, item, sbfd_reflector_cmp);

static struct sbfd_reflectors_head sbfd_reflectors;

static unsigned int bfd_key_hash_do(const void *p);

/* BFD hash for single hop. */
static unsigned int bfd_key_hash_do(const void *p)
{
	const struct bfd_session *bs = p;
	struct bfd_key key = bs->key;

	/*
	 * Local address and interface name are optional and
	 * can be filled any time after session creation.
	 * Hash key should not depend on these fields.
	 */
	memset(&key.local, 0, sizeof(key.local));
	memset(key.ifname, 0, sizeof(key.ifname));

	return jhash(&key, sizeof(key), 0);
}

static bool bfd_key_hash_cmp(const void *n1, const void *n2)
{
	const struct bfd_session *bs1 = n1, *bs2 = n2;

	if (bs1->key.family != bs2->key.family)
		return false;
	if (bs1->key.mhop != bs2->key.mhop)
		return false;
	if (memcmp(&bs1->key.peer, &bs2->key.peer, sizeof(bs1->key.peer)))
		return false;
	if (memcmp(bs1->key.vrfname, bs2->key.vrfname,
		   sizeof(bs1->key.vrfname)))
		return false;
	if (memcmp(bs1->key.bfdname, bs2->key.bfdname, sizeof(bs1->key.bfdname)))
		return false;

	/*
	 * Local address is optional and can be empty.
	 * If both addresses are not empty and different,
	 * then the keys are different.
	 */
	if (memcmp(&bs1->key.local, &zero_addr, sizeof(bs1->key.local))
	    && memcmp(&bs2->key.local, &zero_addr, sizeof(bs2->key.local))
	    && memcmp(&bs1->key.local, &bs2->key.local, sizeof(bs1->key.local)))
		return false;

	/*
	 * Interface name is optional and can be empty.
	 * If both names are not empty and different,
	 * then the keys are different.
	 */
	if (bs1->key.ifname[0] && bs2->key.ifname[0]
	    && memcmp(bs1->key.ifname, bs2->key.ifname,
		      sizeof(bs1->key.ifname)))
		return false;

	return true;
}

/*
 * BFD permitted vrfs data structures.
 */
static unsigned int bfd_perm_vrfs_hash_do(const struct bfd_perm_vrf *vrf)
{
	return string_hash_make(vrf->vrf_name);
}

static bool bfd_perm_vrfs_hash_cmp(const struct bfd_perm_vrf *vrf1, const struct bfd_perm_vrf *vrf2)
{
	return strmatch(vrf1->vrf_name, vrf2->vrf_name);
}

/*
 * Hash public interface / exported functions.
 */

/* Lookup functions. */
struct bfd_session *bfd_key_lookup(struct bfd_key *key)
{
	struct bfd_session bs;

	bs.key = *key;

	return hash_lookup(bfd_key_hash, &bs);
}

struct sbfd_reflector *sbfd_discr_lookup(uint32_t discr)
{
	struct sbfd_reflector ref = { .first = discr };
	struct sbfd_reflector *sr;

	/* The entry with the greatest first discriminator not above discr. */
	sr = sbfd_reflectors_find(&sbfd_reflectors, &ref);
	if (!sr)
		sr = sbfd_reflectors_find_lt(&sbfd_reflectors, &ref);
	if (sr && sr->last >= discr)
		return sr;
	return NULL;
}

struct sbfd_reflector *sbfd_reflector_get(uint32_t first)
{
	struct sbfd_reflector ref = { .first = first };

	return sbfd_reflectors_find(&sbfd_reflectors, &ref);
}

static struct bfd_perm_vrf *_bfd_perm_vrf_find(const char *vrf_name)
{
	struct bfd_perm_vrf ref = { .vrf_name = (char *)vrf_name };

	return bfd_perm_vrfs_find(&bfd_perm_vrfs, &ref);
}

/*
 * Delete functions.
 *
 * Delete functions searches and remove the item from the hash and
 * returns a pointer to the removed item data. If the item was not found
 * then it returns NULL.
 *
 * The data stored inside the hash is not free()ed, so you must do it
 * manually after getting the pointer back.
 */
struct bfd_session *bfd_key_delete(struct bfd_key *key)
{
	struct bfd_session bs;

	bs.key = *key;

	return hash_release(bfd_key_hash, &bs);
}

/* Iteration functions. */
void bfd_key_iterate(hash_iter_func hif, void *arg)
{
	hash_iterate(bfd_key_hash, hif, arg);
}

void sbfd_reflector_iterate(void (*func)(const struct sbfd_reflector *sr, void *arg), void *arg)
{
	const struct sbfd_reflector *sr;

	frr_each (sbfd_reflectors_const, &sbfd_reflectors, sr)
		func(sr, arg);
}

/*
 * Insert functions.
 *
 * Inserts session into hash and returns `true` on success, otherwise
 * `false`.
 */
bool bfd_key_insert(struct bfd_session *bs)
{
	return (hash_get(bfd_key_hash, bs, hash_alloc_intern) == bs);
}

void bfd_initialize(void)
{
	bfd_id_init();
	bfd_marks_init(&bfd_marked);
	bfd_key_hash = hash_create(bfd_key_hash_do, bfd_key_hash_cmp,
				   "BFD session hash");
	sbfd_reflectors_init(&sbfd_reflectors);
	TAILQ_INIT(&bplist);
}

static void _bfd_free(struct bfd_session *bs, void *arg __attribute__((__unused__)))
{
	bfd_session_free(bs);
}

void bfd_shutdown(void)
{
	struct bfd_profile *bp;

	/*
	 * Close and free all BFD sessions.
	 *
	 * _bfd_free() will call bfd_session_free() which will take care
	 * of removing the session from all hashes, so we just run an
	 * assert() here to make sure it really happened.
	 */
	bfd_id_iterate(_bfd_free, NULL);
	assert(bfd_key_hash->count == 0);

	sbfd_reflector_flush();

	/* Free all profile allocations, while the session hash they walk exists. */
	while ((bp = TAILQ_FIRST(&bplist)) != NULL)
		bfd_profile_free(bp);

	/* Now free the hashes themselves. */
	bfd_id_fini();
	bfd_marks_fini(&bfd_marked);
	hash_clean_and_free(&bfd_key_hash, NULL);
	sbfd_reflectors_fini(&sbfd_reflectors);

	destroy_bfd_perm_vrfs_data();
}

struct bfd_session_iterator {
	int bsi_stop;
	bool bsi_mhop;
	uint32_t bsi_bfdmode;
	const struct bfd_session *bsi_bs;
};

static int _bfd_session_next(struct hash_bucket *hb, void *arg)
{
	struct bfd_session_iterator *bsi = arg;
	struct bfd_session *bs = hb->data;

	/* Previous entry signaled stop. */
	if (bsi->bsi_stop == 1) {
		/* Match the single/multi hop sessions. */
		if ((bs->key.mhop != bsi->bsi_mhop) || (bs->bfd_mode != bsi->bsi_bfdmode))
			return HASHWALK_CONTINUE;

		bsi->bsi_bs = bs;
		return HASHWALK_ABORT;
	}

	/* We found the current item, stop in the next one. */
	if (bsi->bsi_bs == hb->data) {
		bsi->bsi_stop = 1;
		/* Set entry to NULL to signal end of list. */
		bsi->bsi_bs = NULL;
	} else if (bsi->bsi_bs == NULL && bsi->bsi_mhop == bs->key.mhop &&
		   bsi->bsi_bfdmode == bs->bfd_mode) {
		/* We want the first list item. */
		bsi->bsi_stop = 1;
		bsi->bsi_bs = hb->data;
		return HASHWALK_ABORT;
	}

	return HASHWALK_CONTINUE;
}

/*
 * bfd_session_next: uses the current session to find the next.
 *
 * `bs` might point to NULL to get the first item of the data structure.
 */
const struct bfd_session *bfd_session_next(const struct bfd_session *bs, bool mhop,
					   uint32_t bfd_mode)
{
	struct bfd_session_iterator bsi;

	bsi.bsi_stop = 0;
	bsi.bsi_bs = bs;
	bsi.bsi_mhop = mhop;
	bsi.bsi_bfdmode = bfd_mode;
	hash_walk(bfd_key_hash, _bfd_session_next, &bsi);
	if (bsi.bsi_stop == 0)
		return NULL;

	return bsi.bsi_bs;
}

static void _bfd_session_remove_manual(struct hash_bucket *hb, void *arg)
{
	struct bfd_session *bs = hb->data;
	const bool *model = arg;

	if (!CHECK_FLAG(bs->flags, BFD_SESS_FLAG_CONFIG) || !!bs->model_layer != *model)
		return;
	/* Free only what the configuration alone held. */
	if (bfd_session_config_release(bs) == BFD_HOLD_FREE)
		bfd_session_free(bs);
}

void bfd_sessions_remove_manual(bool model)
{
	hash_iterate(bfd_key_hash, _bfd_session_remove_manual, &model);
}

void bfd_profiles_remove(bool model)
{
	struct bfd_profile *bp, *next;

	TAILQ_FOREACH_SAFE (bp, &bplist, entry, next)
		if (bp->model == model)
			bfd_profile_free(bp);
}

/*
 * Whether bfdd listens for the sessions it runs. With a data plane
 * configured, only once one is connected and has declared what it supports:
 * the sessions bfdd runs then are ones it declined. Until then they wait for
 * it, and the ports stay free for a data plane on this host.
 */
bool bfd_vrf_listens(void)
{
	return !bglobal.bg_use_dplane || bfd_dplane_declared();
}

/*
 * Open or close the listening sockets of every VRF once a data plane
 * connects, declares what it supports, or goes away.
 */
void bfd_vrfs_listen_update(void)
{
	struct bfd_vrf_global *bvrf;
	struct vrf *vrf;

	RB_FOREACH (vrf, vrf_name_head, &vrfs_by_name) {
		bvrf = vrf->info;
		if (!bvrf)
			continue;

		if (!bfd_vrf_listens())
			bfd_vrf_stop_sockets(bvrf);
		else if (bvrf->bg_session_count > 0 || bvrf->bg_reflector_count > 0)
			bfd_vrf_start_sockets(bvrf);
	}
}

/* Whether bfdd sends and receives the echo packets of the session in vrf. */
static bool bfd_session_runs_echo(const struct bfd_session *session, const struct vrf *vrf)
{
	/* A data plane sends and receives its sessions' echo. */
	return session->vrf == vrf && CHECK_FLAG(session->flags, BFD_SESS_FLAG_ECHO) &&
	       !session->bdc;
}

void bfd_vrf_toggle_echo(struct bfd_vrf_global *bfd_vrf)
{
	const struct bfd_session *bs;
	bool has_echo = false;

	/* As bfd_vrf_start_sockets. */
	if (!bfd_vrf_listens())
		return;

	/* Check for peers using echo */
	for (bs = bfd_id_next(0); bs; bs = bfd_id_next(bs->discrs.my_discr)) {
		if (bfd_session_runs_echo(bs, bfd_vrf->vrf)) {
			has_echo = true;
			break;
		}
	}

	/*
	 * No peers using echo, close all echo sockets.
	 */
	if (!has_echo) {
		if (bfd_vrf->bg_echo != -1) {
			event_cancel(&bfd_vrf->bg_ev[4]);
			close(bfd_vrf->bg_echo);
			bfd_vrf->bg_echo = -1;
		}

		if (bfd_vrf->bg_echov6 != -1) {
			event_cancel(&bfd_vrf->bg_ev[5]);
			close(bfd_vrf->bg_echov6);
			bfd_vrf->bg_echov6 = -1;
		}
		return;
	}

	/*
	 * At least one peer using echo, open echo sockets.
	 */
	if (bfd_vrf->bg_echo == -1)
		bfd_vrf->bg_echo = bp_echo_socket(bfd_vrf->vrf);
	if (bfd_vrf->bg_echov6 == -1)
		bfd_vrf->bg_echov6 = bp_echov6_socket(bfd_vrf->vrf);

	if (!event_is_scheduled(bfd_vrf->bg_ev[4]) && bfd_vrf->bg_echo != -1)
		event_add_read(master, bfd_recv_cb, bfd_vrf, bfd_vrf->bg_echo, &bfd_vrf->bg_ev[4]);
	if (!event_is_scheduled(bfd_vrf->bg_ev[5]) && bfd_vrf->bg_echov6 != -1)
		event_add_read(master, bfd_recv_cb, bfd_vrf, bfd_vrf->bg_echov6, &bfd_vrf->bg_ev[5]);
}

/*
 * Profile related hash functions.
 */
static void _bfd_profile_update(struct hash_bucket *hb, void *arg)
{
	struct bfd_profile *bp = arg;
	struct bfd_session *bs = hb->data;

	/* This session is not using the profile. */
	if (bs->profile_name == NULL || strcmp(bs->profile_name, bp->name) != 0)
		return;

	bfd_session_apply(bs);
}

void bfd_profile_update(struct bfd_profile *bp)
{
	hash_iterate(bfd_key_hash, _bfd_profile_update, bp);
	ptm_bfd_client_profile_update(bp->name);
}

/*
 * Permitted VRFs related functions.
 */

static bool bfd_vrf_is_perm(const char *vrf_name)
{
	if (!bfd_perm_vrfs_count(&bfd_perm_vrfs))
		return true;

	return _bfd_perm_vrf_find(vrf_name) ? true : false;
}

static void insert_bfd_perm_vrf(const char *vrf_name)
{
	struct bfd_perm_vrf *vrf_item;

	vrf_item = _bfd_perm_vrf_find(vrf_name);

	if (vrf_item)
		return;

	vrf_item = XCALLOC(MTYPE_BFD_PERM_VRF, sizeof(*vrf_item));
	vrf_item->vrf_name = XSTRDUP(MTYPE_TMP, vrf_name);

	bfd_perm_vrfs_add(&bfd_perm_vrfs, vrf_item);
}

static void init_bfd_perm_vrfs_data(const char *context)
{
	bfd_perm_vrfs_init(&bfd_perm_vrfs);

	if (!context || *context == '\0')
		return;

	const char *delim = ",";
	char **vrfs_list;
	int num;

	frrstr_split(context, delim, &vrfs_list, &num);

	for (int i = 0; i < num; i++)
		insert_bfd_perm_vrf(vrfs_list[i]);

	XFREE(MTYPE_TMP, vrfs_list);
}

static void destroy_bfd_perm_vrfs_data(void)
{
	struct bfd_perm_vrf *vrf_item;

	frr_each_safe (bfd_perm_vrfs, &bfd_perm_vrfs, vrf_item) {
		XFREE(MTYPE_TMP, vrf_item->vrf_name);
		XFREE(MTYPE_BFD_PERM_VRF, vrf_item);
	}
}

/*
 * VRF related functions.
 */
static int bfd_vrf_new(struct vrf *vrf)
{
	struct bfd_vrf_global *bvrf;

	if (bglobal.debug_zebra)
		zlog_debug("VRF Created: %s(%u)", vrf->name, vrf->vrf_id);

	frrtrace(2, frr_bfd, vrf_lifecycle, 1, vrf->vrf_id);

	bvrf = XCALLOC(MTYPE_BFDD_VRF, sizeof(struct bfd_vrf_global));
	bvrf->vrf = vrf;
	vrf->info = bvrf;

	/* Invalidate all sockets */
	bvrf->bg_shop = -1;
	bvrf->bg_mhop = -1;
	bvrf->bg_shop6 = -1;
	bvrf->bg_mhop6 = -1;
	bvrf->bg_echo = -1;
	bvrf->bg_echov6 = -1;
	bvrf->bg_initv6 = -1;

	return 0;
}

static int bfd_vrf_delete(struct vrf *vrf)
{
	if (bglobal.debug_zebra)
		zlog_debug("VRF Deletion: %s(%u)", vrf->name, vrf->vrf_id);

	frrtrace(2, frr_bfd, vrf_lifecycle, 2, vrf->vrf_id);

	XFREE(MTYPE_BFDD_VRF, vrf->info);

	return 0;
}

static int bfd_vrf_enable(struct vrf *vrf)
{
	if (bglobal.debug_zebra)
		zlog_debug("VRF enable add %s id %u", vrf->name, vrf->vrf_id);

	frrtrace(2, frr_bfd, vrf_lifecycle, 3, vrf->vrf_id);

	/*
	 * Sockets are no longer opened here statically.
	 * They will be created dynamically when the first BFD session
	 * is enabled for this VRF (see bfd_session_enable()).
	 */

	if (vrf->vrf_id != VRF_DEFAULT) {
		bfdd_zclient_register(vrf->vrf_id);
		bfdd_sessions_enable_vrf(vrf);
	}

	return 0;
}

static int bfd_vrf_disable(struct vrf *vrf)
{
	struct bfd_vrf_global *bvrf;

	if (!vrf->info)
		return 0;
	bvrf = vrf->info;

	if (vrf->vrf_id != VRF_DEFAULT) {
		bfdd_sessions_disable_vrf(vrf);
		bfdd_zclient_unregister(vrf->vrf_id);
	}

	if (bglobal.debug_zebra)
		zlog_debug("VRF disable %s id %d", vrf->name, vrf->vrf_id);

	frrtrace(2, frr_bfd, vrf_lifecycle, 4, vrf->vrf_id);

	/* Close all sockets and cancel events for this VRF. */
	bfd_vrf_stop_sockets(bvrf);
	bvrf->bg_session_count = 0;
	bvrf->bg_reflector_count = 0;

	return 0;
}

void bfd_vrf_init(const char *context)
{
	init_bfd_perm_vrfs_data(context);
	vrf_init(bfd_vrf_new, bfd_vrf_enable, bfd_vrf_disable, bfd_vrf_delete);
}

void bfd_vrf_terminate(void)
{
	vrf_terminate();
}

struct bfd_vrf_global *bfd_vrf_look_by_session(struct bfd_session *bfd)
{
	/* The sockets of all VRFs live in the default VRF's context. */
	struct vrf *vrf = vrf_lookup_by_id(VRF_DEFAULT);

	return vrf ? (struct bfd_vrf_global *)vrf->info : NULL;
}

unsigned long bfd_get_session_count(void)
{
	return bfd_key_hash->count;
}

void sbfd_reflector_new(uint32_t first, uint32_t last, const struct in6_addr *sip, bool model)
{
	struct sbfd_reflector *sr;
	struct vrf *vrf;
	struct bfd_vrf_global *bvrf;

	sr = sbfd_reflector_get(first);
	if (sr) {
		sr->last = last;
		sr->local = *sip;
		sr->model = model;
		return;
	}

	sr = XCALLOC(MTYPE_SBFD_REFLECTOR, sizeof(*sr));
	sr->first = first;
	sr->last = last;
	sr->local = *sip;
	sr->model = model;
	sbfd_reflectors_add(&sbfd_reflectors, sr);

	vrf = vrf_lookup_by_id(VRF_DEFAULT);
	if (vrf) {
		bvrf = vrf->info;
		if (bvrf) {
			if (bvrf->bg_reflector_count == 0 &&
			    bvrf->bg_session_count == 0)
				bfd_vrf_start_sockets(bvrf);
			bvrf->bg_reflector_count++;
		}
	}
}

static void sbfd_reflector_del(struct sbfd_reflector *sr)
{
	struct vrf *vrf;
	struct bfd_vrf_global *bvrf;

	sbfd_reflectors_del(&sbfd_reflectors, sr);
	XFREE(MTYPE_SBFD_REFLECTOR, sr);

	vrf = vrf_lookup_by_id(VRF_DEFAULT);
	if (vrf) {
		bvrf = vrf->info;
		if (bvrf && bvrf->bg_reflector_count > 0) {
			bvrf->bg_reflector_count--;
			if (bvrf->bg_reflector_count == 0 &&
			    bvrf->bg_session_count == 0)
				bfd_vrf_stop_sockets(bvrf);
		}
	}
}

void sbfd_reflector_free(uint32_t first)
{
	struct sbfd_reflector *sr = sbfd_reflector_get(first);

	if (sr)
		sbfd_reflector_del(sr);
}

void sbfd_reflector_flush(void)
{
	struct sbfd_reflector *sr;

	while ((sr = sbfd_reflectors_first(&sbfd_reflectors)) != NULL)
		sbfd_reflector_del(sr);
}

void sbfd_reflectors_remove(bool model)
{
	struct sbfd_reflector *sr, *next;

	frr_each_safe (sbfd_reflectors, &sbfd_reflectors, sr)
		if (sr->model == model)
			sbfd_reflector_del(sr);
}

struct bfd_session_name_match_unique {
	const char *bfd_name;
	struct bfd_session *bfd_found;
};

static int _bfd_session_name_cmp(struct hash_bucket *hb, void *arg)
{
	struct bfd_session *bs = hb->data;
	struct bfd_session_name_match_unique *match = (struct bfd_session_name_match_unique *)arg;

	if (strlen(bs->bfd_name) != strlen(match->bfd_name)) {
		return HASHWALK_CONTINUE;
	}

	if (!strncmp(bs->bfd_name, match->bfd_name, strlen(bs->bfd_name))) {
		match->bfd_found = bs;
		return HASHWALK_ABORT;
	}
	return HASHWALK_CONTINUE;
}

struct bfd_session *bfd_session_get_by_name(const char *name)
{
	if (!name || name[0] == '\0')
		return NULL;

	struct bfd_session_name_match_unique match;
	match.bfd_name = name;
	match.bfd_found = NULL;

	hash_walk(bfd_key_hash, _bfd_session_name_cmp, &match);

	return match.bfd_found;
}

void bfd_rtt_init(struct bfd_session *bfd)
{
	uint8_t i;

	/* initialize RTT */
	bfd->rtt_valid = 0;
	bfd->rtt_index = 0;
	for (i = 0; i < BFD_RTT_SAMPLE; i++)
		bfd->rtt[i] = 0;
}

/*
 * Dynamic BFD socket management functions.
 *
 * Sockets are created on demand when the first BFD session is enabled
 * for a VRF, and closed when the last session is disabled.
 */

/*
 * bfd_vrf_start_sockets: open all listening sockets for a VRF.
 *
 * Sockets are created dynamically on demand when the first BFD session
 * is enabled for this VRF. This function is idempotent - it only opens
 * sockets that are not already open.
 */
int bfd_vrf_start_sockets(struct bfd_vrf_global *bvrf)
{
	if (!bfd_vrf_listens())
		return 0;

	if (!bfd_vrf_is_perm(bvrf->vrf->name))
		return 0;

	if (bglobal.debug_zebra)
		zlog_debug("VRF start sockets %s id %u", bvrf->vrf->name,
			   bvrf->vrf->vrf_id);

	if (bvrf->bg_shop == -1)
		bvrf->bg_shop = bp_udp_shop(bvrf->vrf);
	if (bvrf->bg_mhop == -1)
		bvrf->bg_mhop = bp_udp_mhop(bvrf->vrf);
	if (bvrf->bg_shop6 == -1)
		bvrf->bg_shop6 = bp_udp6_shop(bvrf->vrf);
	if (bvrf->bg_mhop6 == -1)
		bvrf->bg_mhop6 = bp_udp6_mhop(bvrf->vrf);
	if (bvrf->bg_initv6 == -1)
		bvrf->bg_initv6 = bp_initv6_socket(bvrf->vrf);

	if (!event_is_scheduled(bvrf->bg_ev[0]) && bvrf->bg_shop != -1)
		event_add_read(master, bfd_recv_cb, bvrf, bvrf->bg_shop,
			       &bvrf->bg_ev[0]);
	if (!event_is_scheduled(bvrf->bg_ev[1]) && bvrf->bg_mhop != -1)
		event_add_read(master, bfd_recv_cb, bvrf, bvrf->bg_mhop,
			       &bvrf->bg_ev[1]);
	if (!event_is_scheduled(bvrf->bg_ev[2]) && bvrf->bg_shop6 != -1)
		event_add_read(master, bfd_recv_cb, bvrf, bvrf->bg_shop6,
			       &bvrf->bg_ev[2]);
	if (!event_is_scheduled(bvrf->bg_ev[3]) && bvrf->bg_mhop6 != -1)
		event_add_read(master, bfd_recv_cb, bvrf, bvrf->bg_mhop6,
			       &bvrf->bg_ev[3]);
	if (!event_is_scheduled(bvrf->bg_ev[6]) && bvrf->bg_initv6 != -1)
		event_add_read(master, bfd_recv_cb, bvrf, bvrf->bg_initv6,
			       &bvrf->bg_ev[6]);

	/* Open echo sockets if any session in this VRF uses echo mode. */
	bfd_vrf_toggle_echo(bvrf);

	return 0;
}

/*
 * bfd_vrf_stop_sockets: close all listening sockets for a VRF.
 *
 * Called when the last BFD session in a VRF is disabled, or when
 * the VRF itself is disabled/deleted.
 */
void bfd_vrf_stop_sockets(struct bfd_vrf_global *bvrf)
{
	if (bglobal.debug_zebra)
		zlog_debug("VRF stop sockets %s id %d", bvrf->vrf->name,
			   bvrf->vrf->vrf_id);

	/* Disable read/write poll triggering. */
	event_cancel(&bvrf->bg_ev[0]);
	event_cancel(&bvrf->bg_ev[1]);
	event_cancel(&bvrf->bg_ev[2]);
	event_cancel(&bvrf->bg_ev[3]);
	event_cancel(&bvrf->bg_ev[4]);
	event_cancel(&bvrf->bg_ev[5]);
	event_cancel(&bvrf->bg_ev[6]);

	/* Close all descriptors. */
	socket_close(&bvrf->bg_echo);
	socket_close(&bvrf->bg_shop);
	socket_close(&bvrf->bg_mhop);
	socket_close(&bvrf->bg_shop6);
	socket_close(&bvrf->bg_mhop6);
	socket_close(&bvrf->bg_echov6);
	socket_close(&bvrf->bg_initv6);
}
