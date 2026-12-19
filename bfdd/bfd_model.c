// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * bfdd as a backend of mgmtd for the BFD model (frr-bfd).
 *
 * The objects (F_NB_CB_FINISH_OBJECT) are each profile and each
 * sbfd-reflector entry under /frr-bfd:bfd, and each entry of the root list
 * /frr-vrf:vrf, whose frr-bfd:bfd holds the sessions of its Linux VRF: its
 * linux-vrf, else its name. A commit is applied once, whole, by the first
 * finish of its transaction (bfd_model_apply()). It compares the new tree
 * with what frr-bfd holds in bfdd, not with the old tree, so that a commit
 * finds nothing to give back twice:
 * 1. the sessions of entries that went, or whose identity changed (a key,
 *    a source address, the VRF, an S-BFD leaf that is not a setting), are
 *    given back, before anything is taken: a commit that replaces one entry
 *    by another on one session ends with the new one;
 * 2. the reflector entries that went go;
 * 3. the profiles are made, set or freed, and the sessions that use one
 *    run with it;
 * 4. the sessions of the new entries are taken from their clients or made
 *    (bfd_session_config_take(), the hold rule), the others run with their
 *    new settings;
 * 5. the reflector entries are made or set.
 * Nothing happens at the prepare of a commit: an abort has nothing to give
 * back, and the apply looks each session up itself, so a client that
 * registered one meanwhile has its session taken, not a second one made.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "darr.h"
#include "memory.h"
#include "northbound.h"
#include "vrf.h"
#include "yang.h"

#include "bfd.h"
#include "bfd_model.h"

DEFINE_MTYPE_STATIC(BFDD, BFDD_MODEL_ENTRY, "frr-bfd session entry");

/* A session entry of frr-bfd as bfdd holds it. */
struct bfd_model_entry {
	/* the entry's path */
	char *path;
	/* what makes it this session: kind, VRF, keys, the leaves that are not settings */
	char *identity;
	struct bfd_layer layer;
	/* NULL: none */
	char *profile;
	struct bfd_session *bs;
};

/* An entry of the new tree. */
struct bfd_model_want {
	char path[XPATH_MAXLEN];
	char identity[XPATH_MAXLEN];
	struct bfd_session_spec spec;
	struct bfd_layer layer;
	const char *profile;
};

/* the session entries frr-bfd holds, in no order */
static struct bfd_model_entry **held;

/* A session entry of frr-bfd that holds no session, and why. */
struct bfd_model_unheld {
	char *path;
	char vrf[VRF_NAMSIZ];
	enum bfd_no_session why;
};

/* the entries of the last apply that hold no session */
static struct bfd_model_unheld *unheld;

static void bfd_model_unheld_free(void)
{
	struct bfd_model_unheld *u;

	darr_foreach_p (unheld, u) {
		XFREE(MTYPE_BFDD_MODEL_ENTRY, u->path);
	}
	darr_reset(unheld);
}

/* An entry of /frr-vrf:vrf: its name and its Linux VRF. */
struct bfd_model_vrf {
	char name[65];
	char linux_vrf[VRF_NAMSIZ];
};

/* the vrf entries of the configuration */
static struct bfd_model_vrf *vrfs;

static void layer_ms(const struct lyd_node *e, const char *leaf, enum bfd_setting setting,
		     struct bfd_layer *l, uint32_t *value)
{
	if (!yang_dnode_exists(e, leaf))
		return;
	l->set |= BFD_SET_BIT(setting);
	*value = yang_dnode_get_uint32(e, "%s", leaf) * 1000;
}

static void layer_bool(const struct lyd_node *e, const char *leaf, enum bfd_setting setting,
		       struct bfd_layer *l, bool *value)
{
	if (!yang_dnode_exists(e, leaf))
		return;
	l->set |= BFD_SET_BIT(setting);
	*value = yang_dnode_get_bool(e, "%s", leaf);
}

static void layer_u8(const struct lyd_node *e, const char *leaf, enum bfd_setting setting,
		     struct bfd_layer *l, uint8_t *value)
{
	if (!yang_dnode_exists(e, leaf))
		return;
	l->set |= BFD_SET_BIT(setting);
	*value = yang_dnode_get_uint8(e, "%s", leaf);
}

/*
 * The settings a profile or a session entry sets, intervals in
 * microseconds. An S-BFD entry's echo intervals are in its echo case.
 */
static void bfd_model_layer_read(const struct lyd_node *e, struct bfd_layer *l)
{
	memset(l, 0, sizeof(*l));
	if (yang_dnode_exists(e, "admin-state")) {
		l->set |= BFD_SET_BIT(BFD_SET_ADMIN_DOWN);
		l->admin_down = strmatch(yang_dnode_get_string(e, "admin-state"), "disable");
	}
	layer_bool(e, "log-session-changes", BFD_SET_LOG_CHANGES, l, &l->log_changes);
	layer_u8(e, "detect-multiplier", BFD_SET_DETECT_MULT, l, &l->detect_mult);
	layer_ms(e, "transmit-interval", BFD_SET_MIN_TX, l, &l->min_tx);
	layer_ms(e, "receive-interval", BFD_SET_MIN_RX, l, &l->min_rx);
	layer_bool(e, "passive", BFD_SET_PASSIVE, l, &l->passive);
	layer_bool(e, "demand-mode", BFD_SET_DEMAND, l, &l->demand);
	layer_bool(e, "echo/enabled", BFD_SET_ECHO, l, &l->echo);
	layer_ms(e, "echo/transmit-interval", BFD_SET_ECHO_TX, l, &l->echo_tx);
	layer_ms(e, "echo/receive-interval", BFD_SET_ECHO_RX, l, &l->echo_rx);
	layer_u8(e, "minimum-ttl", BFD_SET_MIN_TTL, l, &l->min_ttl);
	if (yang_dnode_exists(e, "authentication/key-chain")) {
		l->set |= BFD_SET_BIT(BFD_SET_AUTH);
		l->key_chain =
			bfd_key_chain_name(yang_dnode_get_string(e, "authentication/key-chain"));
		l->meticulous = yang_dnode_exists(e, "authentication/meticulous") &&
				yang_dnode_get_bool(e, "authentication/meticulous");
	}
}

static const char *leaf_or(const struct lyd_node *e, const char *leaf, const char *none)
{
	return yang_dnode_exists(e, leaf) ? yang_dnode_get_string(e, "%s", leaf) : none;
}

struct segments {
	struct bfd_session_spec *spec;
	char *text;
	size_t len;
};

static int segment_read(const struct lyd_node *dnode, void *arg)
{
	struct segments *seg = arg;
	const char *addr = yang_dnode_get_string(dnode, NULL);
	struct sockaddr_any sa;

	if (seg->spec->segnum >= SRV6_MAX_SEGS || strtosa(addr, &sa) < 0 ||
	    sa.sa_sin6.sin6_family != AF_INET6)
		return YANG_ITER_STOP;
	seg->spec->seg_list[seg->spec->segnum++] = sa.sa_sin6.sin6_addr;
	strlcat(seg->text, ",", seg->len);
	strlcat(seg->text, addr, seg->len);
	return YANG_ITER_CONTINUE;
}

/* An S-BFD entry: its spec and the leaves that make its identity. */
static void bfd_model_sbfd_read(const struct lyd_node *e, const char *vrf, struct bfd_model_want *w)
{
	const char *name = yang_dnode_get_string(e, "name");
	const char *source = yang_dnode_get_string(e, "source-address");
	bool mhop = yang_dnode_exists(e, "multi-hop") && yang_dnode_get_bool(e, "multi-hop");
	bool initiator = yang_dnode_exists(e, "initiator");
	const char *peer = initiator ? yang_dnode_get_string(e, "initiator/address") : source;
	char srv6[XPATH_MAXLEN / 2] = "";
	struct segments seg = { .spec = &w->spec, .text = srv6, .len = sizeof(srv6) };

	w->spec.mode = initiator ? BFD_MODE_TYPE_SBFD_INIT : BFD_MODE_TYPE_SBFD_ECHO;
	bfd_model_entry_key(e, vrf, &w->spec.key);
	strlcpy(w->spec.bfd_name, name, sizeof(w->spec.bfd_name));
	if (initiator)
		w->spec.remote_discr = yang_dnode_get_uint32(e, "initiator/remote-discriminator");
	if (yang_dnode_exists(e, "srv6")) {
		yang_dnode_get_ipv6(&w->spec.out_sip6, e, "srv6/source-address");
		strlcpy(srv6, yang_dnode_get_string(e, "srv6/source-address"), sizeof(srv6));
		yang_dnode_iterate(segment_read, &seg, e, "srv6/segment");
	}
	snprintfrr(w->identity, sizeof(w->identity), "sbfd %s %s %s %s %s %u srv6 %s", vrf, name,
		   source, mhop ? "multi-hop" : "single-hop", peer, w->spec.remote_discr, srv6);
}

struct want_walk {
	const char *vrf;
	struct bfd_model_want *wants;
};

static int bfd_model_entry_read(const struct lyd_node *e, void *arg)
{
	struct want_walk *walk = arg;
	struct bfd_model_want *w = darr_append(walk->wants);
	const char *kind = e->schema->name;
	const char *address, *source;

	memset(w, 0, sizeof(*w));
	yang_dnode_get_path(e, w->path, sizeof(w->path));
	bfd_model_layer_read(e, &w->layer);
	w->profile = leaf_or(e, "profile", NULL);
	if (strmatch(kind, "sbfd")) {
		bfd_model_sbfd_read(e, walk->vrf, w);
		return YANG_ITER_CONTINUE;
	}

	address = yang_dnode_get_string(e, "address");
	source = leaf_or(e, "source-address", NULL);
	w->spec.mode = BFD_MODE_TYPE_BFD;
	bfd_model_entry_key(e, walk->vrf, &w->spec.key);
	if (strmatch(kind, "single-hop")) {
		const char *ifname = yang_dnode_get_string(e, "interface");

		/* without a source: an address of the interface now */
		if (!source)
			bfd_key_local_of_interface(&w->spec.key);
		snprintfrr(w->identity, sizeof(w->identity), "single-hop %s %s %s %s", walk->vrf,
			   address, ifname, source ?: "-");
	} else {
		snprintfrr(w->identity, sizeof(w->identity), "multi-hop %s %s %s", walk->vrf,
			   address, source);
	}
	return YANG_ITER_CONTINUE;
}

static int bfd_model_vrf_read(const struct lyd_node *vrf, void *arg)
{
	struct want_walk *walk = arg;
	static const char *const lists[] = { "frr-bfd:bfd/single-hop", "frr-bfd:bfd/multi-hop",
					     "frr-bfd:bfd/sbfd" };
	struct bfd_model_vrf *known = darr_append(vrfs);
	size_t i;

	walk->vrf = vrf_model_linux_vrf(vrf, NULL);
	strlcpy(known->name, yang_dnode_get_string(vrf, "name"), sizeof(known->name));
	strlcpy(known->linux_vrf, walk->vrf, sizeof(known->linux_vrf));
	for (i = 0; i < array_size(lists); i++)
		yang_dnode_iterate(bfd_model_entry_read, walk, vrf, "%s", lists[i]);
	return YANG_ITER_CONTINUE;
}

static void bfd_model_entry_free(struct bfd_model_entry *entry)
{
	XFREE(MTYPE_BFDD_MODEL_ENTRY, entry->path);
	XFREE(MTYPE_BFDD_MODEL_ENTRY, entry->identity);
	XFREE(MTYPE_BFDD_MODEL_ENTRY, entry->profile);
	XFREE(MTYPE_BFDD_MODEL_ENTRY, entry);
}

/* The entry's settings and profile on its session, the session run with them. */
static void bfd_model_entry_run(struct bfd_model_entry *entry)
{
	struct bfd_session *bs = entry->bs;

	bs->model_layer = &entry->layer;
	bfd_layer_to_profile(&entry->layer, &bs->peer_profile);
	bfd_session_config_profile(bs, entry->profile);
}

static void bfd_model_entry_give_back(struct bfd_model_entry *entry)
{
	if (bglobal.debug_peer_event)
		zlog_debug("frr-bfd: %s gives its session back", entry->path);
	bfd_session_config_give_back(entry->bs);
	bfd_model_entry_free(entry);
}

static struct bfd_model_want *want_find(struct bfd_model_want *wants, const char *path)
{
	struct bfd_model_want *w;

	darr_foreach_p (wants, w)
		if (strmatch(w->path, path))
			return w;
	return NULL;
}

static struct bfd_model_entry *held_find(const char *path)
{
	struct bfd_model_entry **e;

	darr_foreach_p (held, e)
		if (strmatch((*e)->path, path))
			return *e;
	return NULL;
}

/* 1. what went or is another session now is given back */
static void bfd_model_give_back(struct bfd_model_want *wants)
{
	struct bfd_model_entry **keep = NULL, **e;

	darr_foreach_p (held, e) {
		struct bfd_model_want *w = want_find(wants, (*e)->path);

		if (w && strmatch(w->identity, (*e)->identity))
			*darr_append(keep) = *e;
		else
			bfd_model_entry_give_back(*e);
	}
	darr_free(held);
	held = keep;
}

/* The first discriminators of the tree's reflector entries. */
static int bfd_model_reflector_first(const struct lyd_node *e, void *arg)
{
	uint32_t **firsts = arg;

	*darr_append(*firsts) = yang_dnode_get_uint32(e, "first-discriminator");
	return YANG_ITER_CONTINUE;
}

/* The reflector of the entry, made or set to its values. */
static int bfd_model_reflector_set(const struct lyd_node *e, void *arg)
{
	sbfd_reflector_new(yang_dnode_get_uint32(e, "first-discriminator"),
			   yang_dnode_get_uint32(e, "last-discriminator"));
	return YANG_ITER_CONTINUE;
}

static void bfd_model_reflector_collect(const struct sbfd_reflector *sr, void *arg)
{
	uint32_t **gone = arg;

	*darr_append(*gone) = sr->first;
}

/* 2. the reflector entries that went */
static void bfd_model_reflectors_free(const struct lyd_node *tree)
{
	uint32_t *firsts = NULL, *gone = NULL, *first, *f;
	bool found;

	if (tree)
		yang_dnode_iterate(bfd_model_reflector_first, &firsts, tree,
				   BFD_MODEL_TOP "/sbfd-reflector");
	sbfd_reflector_iterate(bfd_model_reflector_collect, &gone);
	darr_foreach_p (gone, first) {
		found = false;
		darr_foreach_p (firsts, f)
			found = found || *f == *first;
		if (!found)
			sbfd_reflector_free(*first);
	}
	darr_free(gone);
	darr_free(firsts);
}

static int bfd_model_profile_read(const struct lyd_node *e, void *arg)
{
	const char *name = yang_dnode_get_string(e, "name");
	struct bfd_profile *bp = bfd_profile_lookup(name);
	struct bfd_layer layer;

	bfd_model_layer_read(e, &layer);
	if (bp && !memcmp(&bp->layer, &layer, sizeof(layer)))
		return YANG_ITER_CONTINUE;
	if (!bp)
		bp = bfd_profile_new(name);
	bp->layer = layer;
	bfd_layer_to_profile(&layer, bp);
	/* the sessions that use it run with it */
	bfd_profile_update(bp);
	return YANG_ITER_CONTINUE;
}

/* 3. the profiles of the tree, frr-bfd's others go */
static void bfd_model_profiles_apply(const struct lyd_node *tree)
{
	struct bfd_profile *bp, *next;
	char xpath[XPATH_MAXLEN];

	TAILQ_FOREACH_SAFE (bp, &bplist, entry, next) {
		snprintfrr(xpath, sizeof(xpath), BFD_MODEL_TOP "/profile[name=%pSX]", bp->name);
		if (!tree || !yang_dnode_get(tree, xpath))
			bfd_profile_free(bp);
	}
	if (tree)
		yang_dnode_iterate(bfd_model_profile_read, NULL, tree, BFD_MODEL_TOP "/profile");
}

/* 4. the sessions of the entries */
static void bfd_model_sessions_apply(struct bfd_model_want *wants)
{
	struct bfd_model_want *w;

	bfd_model_unheld_free();
	darr_foreach_p (wants, w) {
		struct bfd_model_entry *entry = held_find(w->path);
		struct bfd_model_unheld *u;
		enum bfd_no_session why;
		struct bfd_session *bs;

		if (entry) {
			bool same_profile = (!entry->profile && !w->profile) ||
					    (entry->profile && w->profile &&
					     strmatch(entry->profile, w->profile));

			if (same_profile && !memcmp(&entry->layer, &w->layer, sizeof(w->layer)))
				continue;
			entry->layer = w->layer;
			XFREE(MTYPE_BFDD_MODEL_ENTRY, entry->profile);
			if (w->profile)
				entry->profile = XSTRDUP(MTYPE_BFDD_MODEL_ENTRY, w->profile);
			bfd_model_entry_run(entry);
			continue;
		}

		bs = bfd_session_config_take(&w->spec, &why);
		if (!bs) {
			/*
			 * Held by no session: every apply tries again, the one of
			 * the commit that removes another entry holding it too.
			 */
			zlog_err("frr-bfd: %s holds no session", w->path);
			u = darr_append(unheld);
			u->path = XSTRDUP(MTYPE_BFDD_MODEL_ENTRY, w->path);
			strlcpy(u->vrf, w->spec.key.vrfname, sizeof(u->vrf));
			u->why = why;
			continue;
		}
		entry = XCALLOC(MTYPE_BFDD_MODEL_ENTRY, sizeof(*entry));
		entry->path = XSTRDUP(MTYPE_BFDD_MODEL_ENTRY, w->path);
		entry->identity = XSTRDUP(MTYPE_BFDD_MODEL_ENTRY, w->identity);
		entry->layer = w->layer;
		if (w->profile)
			entry->profile = XSTRDUP(MTYPE_BFDD_MODEL_ENTRY, w->profile);
		entry->bs = bs;
		*darr_append(held) = entry;
		/* the entry's settings run the session, also where it sets none */
		bfd_model_entry_run(entry);
	}
}

/* The tree's frr-bfd on bfdd: tree is the first top-level node, NULL for none. */
static void bfd_model_apply(const struct lyd_node *tree)
{
	struct want_walk walk = {};

	darr_reset(vrfs);
	if (tree)
		yang_dnode_iterate(bfd_model_vrf_read, &walk, tree, BFD_MODEL_VRF);
	bfd_model_give_back(walk.wants);
	bfd_model_reflectors_free(tree);
	bfd_model_profiles_apply(tree);
	bfd_model_sessions_apply(walk.wants);
	if (tree)
		yang_dnode_iterate(bfd_model_reflector_set, NULL, tree,
				   BFD_MODEL_TOP "/sbfd-reflector");
	darr_free(walk.wants);
}

static void bfd_model_finish(struct nb_cb_apply_finish_args *args)
{
	static uint64_t done;
	uint64_t transaction = nb_transaction_open();

	if (transaction && transaction == done)
		return;
	done = transaction;
	bfd_model_apply(args->tree);
}

void bfd_model_terminate(void)
{
	struct bfd_model_entry **e;

	/* the sessions go with bfd_shutdown() */
	darr_foreach_p (held, e)
		bfd_model_entry_free(*e);
	darr_free(held);
	bfd_model_unheld_free();
	darr_free(unheld);
	darr_free(vrfs);
}

const char *bfd_model_vrf_of_linux_vrf(const char *linux_vrf)
{
	struct bfd_model_vrf *vrf;

	darr_foreach_p (vrfs, vrf)
		if (strmatch(vrf->linux_vrf, linux_vrf))
			return vrf->name;
	return NULL;
}

enum bfd_no_session bfd_model_entry_no_session(const struct lyd_node *entry)
{
	char path[XPATH_MAXLEN];
	struct bfd_model_unheld *u;

	yang_dnode_get_path(entry, path, sizeof(path));
	darr_foreach_p (unheld, u)
		if (strmatch(u->path, path))
			return u->why;
	return BFD_NO_SESSION_NONE;
}

void bfd_model_unheld_iterate(const char *vrf,
			      void (*fn)(const char *path, enum bfd_no_session why, void *arg),
			      void *arg)
{
	struct bfd_model_unheld *u;

	darr_foreach_p (unheld, u)
		if (!vrf || strmatch(u->vrf, vrf))
			fn(u->path, u->why, arg);
}

/* The session of a session entry of the configuration, NULL while it has none. */
const struct bfd_session *bfd_model_entry_session(const struct lyd_node *entry)
{
	char path[XPATH_MAXLEN];
	struct bfd_model_entry *held_entry;

	yang_dnode_get_path(entry, path, sizeof(path));
	held_entry = held_find(path);
	return held_entry ? held_entry->bs : NULL;
}

#define SESSION_LEAF(path)                                                                        \
	{                                                                                         \
		.xpath = BFD_MODEL_SESSION "/" path,                                              \
		.cbs.get_elem = bfd_model_session_leaf_get_elem,                                  \
	}

const struct frr_yang_module_info frr_bfd_info = {
	.name = "frr-bfd",
	.validate_candidate = bfd_model_validate_candidate,
	.nodes = {
		{
			.xpath = BFD_MODEL_TOP "/profile",
			.cbs.apply_finish = bfd_model_finish,
			.cbs.flags = F_NB_CB_FINISH_OBJECT,
		},
		{
			.xpath = BFD_MODEL_TOP "/sbfd-reflector",
			.cbs.apply_finish = bfd_model_finish,
			.cbs.flags = F_NB_CB_FINISH_OBJECT,
		},
		{
			.xpath = BFD_MODEL_SESSION,
			.cbs = {
				.get_next = bfd_model_session_get_next,
				.get_keys = bfd_model_session_get_keys,
				.lookup_entry = bfd_model_session_lookup_entry,
				.lookup_next = bfd_model_session_lookup_next,
			},
		},
		SESSION_LEAF("local-discriminator"),
		SESSION_LEAF("kind"),
		SESSION_LEAF("vrf"),
		SESSION_LEAF("linux-vrf"),
		SESSION_LEAF("address"),
		SESSION_LEAF("source-address"),
		SESSION_LEAF("interface"),
		SESSION_LEAF("name"),
		SESSION_LEAF("multi-hop"),
		SESSION_LEAF("configured"),
		SESSION_LEAF("client-count"),
		SESSION_LEAF("profile"),
		SESSION_LEAF("remote-discriminator"),
		SESSION_LEAF("local-state"),
		SESSION_LEAF("remote-state"),
		SESSION_LEAF("local-diagnostic"),
		SESSION_LEAF("remote-diagnostic"),
		SESSION_LEAF("detect-multiplier"),
		SESSION_LEAF("remote-detect-multiplier"),
		SESSION_LEAF("passive"),
		SESSION_LEAF("demand-mode"),
		SESSION_LEAF("remote-demand-mode"),
		SESSION_LEAF("control-plane-independent"),
		SESSION_LEAF("remote-control-plane-independent"),
		SESSION_LEAF("log-session-changes"),
		SESSION_LEAF("minimum-ttl"),
		SESSION_LEAF("desired-transmit-interval"),
		SESSION_LEAF("required-receive-interval"),
		SESSION_LEAF("required-echo-receive-interval"),
		SESSION_LEAF("desired-echo-transmit-interval"),
		SESSION_LEAF("remote-desired-transmit-interval"),
		SESSION_LEAF("remote-required-receive-interval"),
		SESSION_LEAF("remote-required-echo-receive-interval"),
		SESSION_LEAF("transmit-interval"),
		SESSION_LEAF("jittered-transmit-interval"),
		SESSION_LEAF("receive-interval"),
		SESSION_LEAF("detection-time"),
		SESSION_LEAF("echo-transmit-interval"),
		SESSION_LEAF("echo-detection-time"),
		SESSION_LEAF("detection-mode"),
		SESSION_LEAF("round-trip-time/minimum"),
		SESSION_LEAF("round-trip-time/average"),
		SESSION_LEAF("round-trip-time/maximum"),
		SESSION_LEAF("last-up-time"),
		SESSION_LEAF("last-down-time"),
		SESSION_LEAF("authentication/key-chain"),
		SESSION_LEAF("authentication/meticulous"),
		SESSION_LEAF("authentication/active"),
		SESSION_LEAF("authentication/type"),
		SESSION_LEAF("counters/up-count"),
		SESSION_LEAF("counters/down-count"),
		SESSION_LEAF("counters/control-packets-received"),
		SESSION_LEAF("counters/control-packets-received-invalid"),
		SESSION_LEAF("counters/control-packets-sent"),
		SESSION_LEAF("counters/send-failures"),
		SESSION_LEAF("counters/echo-packets-received"),
		SESSION_LEAF("counters/echo-packets-sent"),
		SESSION_LEAF("counters/client-notifications"),
		SESSION_LEAF("counters/authentication-failures"),
		SESSION_LEAF("counters/authentication-type-mismatches"),
		SESSION_LEAF("counters/simple-password-mismatches"),
		{
			.xpath = BFD_MODEL_SESSIONS "/single-hop",
			.cbs = {
				.get_next = bfd_model_entry_get_next_single_hop,
				.get_keys = bfd_model_entry_get_keys,
				.lookup_entry = bfd_model_entry_lookup_single_hop,
			},
		},
		{
			.xpath = BFD_MODEL_SESSIONS "/single-hop/local-discriminator",
			.cbs.get_elem = bfd_model_entry_discr_get_elem,
		},
		{
			.xpath = BFD_MODEL_SESSIONS "/single-hop/no-session-reason",
			.cbs.get_elem = bfd_model_entry_no_session_get_elem,
		},
		{
			.xpath = BFD_MODEL_SESSIONS "/multi-hop",
			.cbs = {
				.get_next = bfd_model_entry_get_next_multi_hop,
				.get_keys = bfd_model_entry_get_keys,
				.lookup_entry = bfd_model_entry_lookup_multi_hop,
			},
		},
		{
			.xpath = BFD_MODEL_SESSIONS "/multi-hop/local-discriminator",
			.cbs.get_elem = bfd_model_entry_discr_get_elem,
		},
		{
			.xpath = BFD_MODEL_SESSIONS "/multi-hop/no-session-reason",
			.cbs.get_elem = bfd_model_entry_no_session_get_elem,
		},
		{
			.xpath = BFD_MODEL_SESSIONS "/sbfd",
			.cbs = {
				.get_next = bfd_model_entry_get_next_sbfd,
				.get_keys = bfd_model_entry_get_keys,
				.lookup_entry = bfd_model_entry_lookup_sbfd,
			},
		},
		{
			.xpath = BFD_MODEL_SESSIONS "/sbfd/local-discriminator",
			.cbs.get_elem = bfd_model_entry_discr_get_elem,
		},
		{
			.xpath = NULL,
		},
	},
};

/*
 * frr-vrf in bfdd: lib's nodes, and the entries of the root list as
 * objects. Of an entry bfdd takes its linux-vrf and its frr-bfd:bfd, and
 * walks the entries for the local discriminators of their sessions. zebra
 * answers the entry's own state.
 */
const struct frr_yang_module_info frr_vrf_bfdd_info = {
	.name = "frr-vrf",
	.nodes = {
		FRR_VRF_LIB_NODES,
		{
			.xpath = BFD_MODEL_VRF,
			.cbs = {
				.apply_finish = bfd_model_finish,
				.flags = F_NB_CB_FINISH_OBJECT,
				.get_next = bfd_model_vrf_get_next,
				.get_keys = bfd_model_entry_get_keys,
				.lookup_entry = bfd_model_vrf_lookup_entry,
			},
		},
		{
			.xpath = BFD_MODEL_VRF "/oper-vrf",
			.cbs.flags = F_NB_CB_STATE_ELSEWHERE,
		},
		{
			.xpath = BFD_MODEL_VRF "/vrf-origin",
			.cbs.flags = F_NB_CB_STATE_ELSEWHERE,
		},
		{
			.xpath = NULL,
		},
	},
};

static const char *const bfdd_config_xpaths[] = {
	BFD_MODEL_TOP,
	BFD_MODEL_VRF "/linux-vrf",
	BFD_MODEL_SESSIONS,
};

static const char *const bfdd_oper_xpaths[] = {
	BFD_MODEL_TOP,
	BFD_MODEL_SESSIONS,
};

/*
 * Of a vrf entry bfdd takes the linux-vrf leaf and frr-bfd's sessions:
 * mgmtd sends the entry itself with them, not its other nodes. The sessions
 * that clients ask for over zebra are not configuration.
 */
const struct mgmt_be_client_cbs bfdd_mgmt_backend = {
	.config_xpaths = bfdd_config_xpaths,
	.nconfig_xpaths = array_size(bfdd_config_xpaths),
	.oper_xpaths = bfdd_oper_xpaths,
	.noper_xpaths = array_size(bfdd_oper_xpaths),
};
