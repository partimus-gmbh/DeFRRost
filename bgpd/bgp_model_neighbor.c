// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The neighbors of the base instance in the model, see bgp_model_neighbor.h.
 *
 * A model neighbor is a peer in no bgpd peer-group: every value it runs
 * with is resolved from the tree (bgp_model_inherited(), the layers own,
 * peer-group, neighbor-defaults) and set by the owner of its leaves. An
 * owner compares what the peer holds as configuration (never a value a
 * session or an operational event wrote) with the resolved target, calls
 * nothing where they agree, and names for each transition the session
 * action its setters record. The leaf table of bgpd/bgp_model_rules.c
 * names the owner of each leaf; this file checks that it owns exactly
 * those (owners_check()).
 *
 * One apply per instance, inside the hold of the whole finish, with one
 * session action per peer and commit: resolve every neighbor without a
 * call, write each peer's plan, remove the configured peers the tree
 * lacks (their identities taken before the first call), make the missing
 * ones (peer_create() takes no instance default in model mode), run the
 * owners in their order (neighbor_owners_apply()), and leave the session
 * actions to the release. A setter that refuses here is a defect of the
 * shared rules and is logged as the instance apply logs it (bgp_model.c).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "hash.h"
#include "jhash.h"
#include "linklist.h"
#include "log.h"
#include "memory.h"
#include "sockunion.h"
#include "yang.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_cfg.h"
#include "bgpd/bgp_membership.h"
#include "bgpd/bgp_model.h"
#include "bgpd/bgp_model_neighbor.h"
#include "bgpd/bgp_neighbor_cfg.h"
#include "bgpd/bgp_session_hold.h"
#include "bgpd/bgp_vty.h"

DEFINE_MTYPE_STATIC(BGPD, BGP_MODEL_NEIGHBOR, "BGP model neighbor apply");

/*
 * families: the families neighbor-defaults has, with their value where no
 * layer writes one (the YANG defaults of neighbor-defaults, which a tree
 * always has).
 */
static const struct {
	const char *name;
	afi_t afi;
	safi_t safi;
	bool dflt;
} family_rows[] = {
	{ "ipv4-unicast", AFI_IP, SAFI_UNICAST, true },
	{ "ipv4-multicast", AFI_IP, SAFI_MULTICAST, false },
	{ "ipv4-labeled-unicast", AFI_IP, SAFI_LABELED_UNICAST, false },
	{ "ipv6-unicast", AFI_IP6, SAFI_UNICAST, false },
	{ "ipv6-multicast", AFI_IP6, SAFI_MULTICAST, false },
	{ "ipv6-labeled-unicast", AFI_IP6, SAFI_LABELED_UNICAST, false },
	{ "ipv4-vpn", AFI_IP, SAFI_MPLS_VPN, false },
	{ "ipv6-vpn", AFI_IP6, SAFI_MPLS_VPN, false },
	{ "ipv4-flowspec", AFI_IP, SAFI_FLOWSPEC, false },
	{ "ipv6-flowspec", AFI_IP6, SAFI_FLOWSPEC, false },
	{ "l2vpn-evpn", AFI_L2VPN, SAFI_EVPN, false },
};

/*
 * The plain on/off rows: one leaf, one peer flag, one setter pair that is
 * exact on a peer in no group. set and unset NULL: the flag setters of
 * bgp_neighbor_cfg.c (bgp_neighbor_flag_set() and _unset(), never for
 * PEER_FLAG_SHUTDOWN). action and reason: what the setter records on a
 * change (peer_flag_action_list in bgpd.c): passive resets the session
 * (peer_change_reset), the others act on none (peer_change_none, or
 * peer_change_reset_in, which peer_flag_modify() does not act on for a
 * peer flag); the capability setters send a dynamic capability, which is
 * no session action.
 */
static const struct flag_row {
	const char *path;
	uint64_t flag;
	bool dflt;
	/* the default depends on the profile, dflt does not count */
	enum bgp_profile_bool profile;
	enum bgp_cfg_result (*set)(struct peer *peer, struct bgp_cfg_out *out);
	enum bgp_cfg_result (*unset)(struct peer *peer, struct bgp_cfg_out *out);
	enum bgp_session_action action;
	uint8_t reason;
} flag_rows[] = {
	{ .path = "transport/passive-mode",
	  .flag = PEER_FLAG_PASSIVE,
	  .action = BGP_SESSION_RESET,
	  .reason = PEER_DOWN_PASSIVE_CHANGE },
	{ .path = "enforce-first-as",
	  .flag = PEER_FLAG_ENFORCE_FIRST_AS,
	  .profile = BGP_PROFILE_BOOL_ENFORCE_FIRST_AS },
	{ .path = "capability/dynamic",
	  .flag = PEER_FLAG_DYNAMIC_CAPABILITY,
	  .profile = BGP_PROFILE_BOOL_DYNAMIC_CAPABILITY },
	{ .path = "capability/link-local-next-hop",
	  .flag = PEER_FLAG_CAPABILITY_LINK_LOCAL,
	  .set = bgp_neighbor_capability_link_local_set,
	  .unset = bgp_neighbor_capability_link_local_unset },
};

#define CONNECT_RETRY "timers/connect-retry"

/* What a neighbor resolves to, before any call. */
struct neighbor_want {
	const char *address;
	union sockunion su;
	/* the configured peer, NULL until it is made */
	struct peer *peer;
	/*
	 * Left out of the apply: a neighbor the shared rules should have
	 * refused. Its peer stays as it is, it is not removed.
	 */
	bool skip;
	/* remote-as: the configured mode, as_str for a number only */
	enum peer_asn_type as_type;
	as_t as;
	char as_str[ASN_STRING_MAX_SIZE];
	/* peer-group: the name of the peer-group, NULL for none */
	const char *group;
	/* admin-state: the text, NULL for none */
	bool disabled;
	const char *message;
	/* timers: raw holdtime, keepalive clamped once to a third of it */
	uint32_t holdtime;
	uint32_t keepalive;
	/* software-version: the flags derived from enablement and encoding */
	bool soft_version_old;
	bool soft_version_new;
	/* families */
	bool families[array_size(family_rows)];
	/* plain rows */
	bool flags[array_size(flag_rows)];
	uint32_t connect_retry;
};

/* The plan of one peer: the highest action, its reason and text from the first owner. */
struct neighbor_plan {
	enum bgp_session_action action;
	uint8_t reason;
	const char *text;
};

/*
 * The owner of each leaf of the table, as this file applies it. The
 * families are checked against family_rows[].
 */
static const struct {
	const char *path;
	enum bgp_model_owner owner;
} owned[] = {
	{ "remote-as", BGP_MODEL_IDENTITY },
	{ "peer-group", BGP_MODEL_MEMBERSHIP },
	{ "admin-state", BGP_MODEL_ADMIN },
	{ "shutdown-message", BGP_MODEL_ADMIN },
	{ "timers/keepalive", BGP_MODEL_TIMERS },
	{ "timers/holdtime", BGP_MODEL_TIMERS },
	{ "capability/software-version", BGP_MODEL_SOFT_VERSION },
	{ "capability/software-version-latest-encoding", BGP_MODEL_SOFT_VERSION },
	{ CONNECT_RETRY, BGP_MODEL_PLAIN },
};

/* The owner this file gives path, false where it applies no such leaf. */
static bool owner_here(const char *path, enum bgp_model_owner *owner)
{
	char family[128];
	size_t i;

	for (i = 0; i < array_size(owned); i++)
		if (!strcmp(owned[i].path, path)) {
			*owner = owned[i].owner;
			return true;
		}
	for (i = 0; i < array_size(flag_rows); i++)
		if (!strcmp(flag_rows[i].path, path)) {
			*owner = BGP_MODEL_PLAIN;
			return true;
		}
	for (i = 0; i < array_size(family_rows); i++) {
		snprintfrr(family, sizeof(family), "address-family/%s/admin-state",
			   family_rows[i].name);
		if (!strcmp(family, path)) {
			*owner = BGP_MODEL_FAMILIES;
			return true;
		}
	}
	return false;
}

/*
 * The leaf table and this file agree: each row has its owner here, and
 * this file applies no leaf the table lacks (the counts are equal). A
 * disagreement is a defect of the code and stops the daemon.
 */
static void owners_check(void)
{
	static bool checked;
	enum bgp_model_owner owner;
	size_t i;

	if (checked)
		return;
	for (i = 0; i < bgp_model_neighbor_leaves_count; i++) {
		assertf(owner_here(bgp_model_neighbor_leaves[i].path, &owner),
			"the leaf %s has no owner in bgp_model_neighbor.c",
			bgp_model_neighbor_leaves[i].path);
		assertf(owner == bgp_model_neighbor_leaves[i].owner,
			"the leaf %s is owned by %s here and by %s in the table",
			bgp_model_neighbor_leaves[i].path, bgp_model_owner_name(owner),
			bgp_model_owner_name(bgp_model_neighbor_leaves[i].owner));
	}
	assertf(bgp_model_neighbor_leaves_count ==
			array_size(owned) + array_size(flag_rows) + array_size(family_rows),
		"bgp_model_neighbor.c applies a leaf the table lacks");
	checked = true;
}

static bool is_named(const struct lyd_node *node, const char *name)
{
	return !strcmp(node->schema->name, name);
}

static bool text_equal(const char *a, const char *b)
{
	if (!a || !b)
		return a == b;
	return !strcmp(a, b);
}

/* What a setter answered for the leaf path of a neighbor, into the log. */
static void applied(const char *address, const char *path, enum bgp_cfg_result ret,
		    struct bgp_cfg_out *out)
{
	char text[256];

	bgp_model_out_line(out, text, sizeof(text));
	if (ret != BGP_CFG_OK)
		zlog_err("BGP model: neighbor %s: %s was not applied (%s)", address, path, text);
	else if (text[0])
		zlog_info("BGP model: neighbor %s: %s: %s", address, path, text);
}

/* What a setter of bgpd.c answered (0: done), into the log. */
static void applied_code(const char *address, const char *path, int ret)
{
	if (ret)
		zlog_err("BGP model: neighbor %s: %s was not applied (error %d)", address, path,
			 ret);
}

/*
 * remote-as: the configured mode of remote-as. An OPEN rewrites peer->as for
 * internal, external and auto, and adds AS_INTERNAL or AS_EXTERNAL to an
 * auto peer's as_type (bgp_packet.c, bgp_open_receive()): the number is
 * compared only for a number, auto by its bit.
 */
static bool identity_differs(const struct peer *peer, const struct neighbor_want *want)
{
	switch (want->as_type) {
	case AS_AUTO:
		return !CHECK_FLAG(peer->as_type, AS_AUTO);
	case AS_INTERNAL:
	case AS_EXTERNAL:
		return peer->as_type != want->as_type;
	case AS_SPECIFIED:
		return peer->as_type != AS_SPECIFIED || peer->as != want->as;
	case AS_UNSPECIFIED:
		break;
	}
	return true;
}

/* The resolved remote-as text into want: false for a text that is no remote-as. */
static bool identity_want(const char *text, struct neighbor_want *want)
{
	want->as = 0;
	want->as_str[0] = '\0';
	if (!strcmp(text, "internal")) {
		want->as_type = AS_INTERNAL;
		return true;
	}
	if (!strcmp(text, "external")) {
		want->as_type = AS_EXTERNAL;
		return true;
	}
	if (!strcmp(text, "auto")) {
		want->as_type = AS_AUTO;
		return true;
	}
	want->as_type = AS_SPECIFIED;
	strlcpy(want->as_str, text, sizeof(want->as_str));
	return asn_str2asn(text, &want->as);
}

/* peer-group: the logical peer-group the peer is in. */
static bool membership_differs(const struct peer *peer, const struct neighbor_want *want)
{
	return !text_equal(peer->membership ? peer->membership->name : NULL, want->group);
}

/* timers: the timer flag and the values, as peer_timers_set() holds them. */
static bool timers_differ(const struct peer *peer, const struct neighbor_want *want)
{
	return !CHECK_FLAG(peer->flags, PEER_FLAG_TIMER) ||
	       peer_cfg_holdtime(peer) != want->holdtime ||
	       peer_cfg_keepalive(peer) != want->keepalive;
}

static bool connect_retry_differs(const struct peer *peer, const struct neighbor_want *want)
{
	return !CHECK_FLAG(peer->flags, PEER_FLAG_TIMER_CONNECT) ||
	       peer_cfg_connect_retry(peer) != want->connect_retry;
}

static bool flag_differs(const struct peer *peer, const struct neighbor_want *want, size_t row)
{
	return !!CHECK_FLAG(peer->flags, flag_rows[row].flag) != want->flags[row];
}

/* admin-state: PEER_FLAG_SHUTDOWN is configuration only (an RTT trip is a status). */
static bool admin_disabled(const struct peer *peer)
{
	return CHECK_FLAG(peer->flags, PEER_FLAG_SHUTDOWN);
}

/*
 * Resolve the neighbor entry of the base instance into want, with the
 * peer bgpd runs for it (NULL: none yet). A neighbor the shared rules
 * should have refused is logged and skipped: its peer is neither changed
 * nor removed.
 */
static void neighbor_resolve(struct bgp *bgp, const struct lyd_node *entry,
			     struct neighbor_want *want)
{
	struct bgp_model_layers layers;
	const struct flag_row *row;
	const char *remote;
	char path[128];
	uint32_t keepalive;
	bool on, latest;
	size_t i;

	memset(want, 0, sizeof(*want));
	want->address = yang_dnode_get_string(entry, "address");
	if (str2sockunion(want->address, &want->su) < 0) {
		zlog_err("BGP model: neighbor %s: no address, not applied", want->address);
		want->skip = true;
		return;
	}
	want->peer = peer_lookup(bgp, &want->su);
	if (want->peer && peer_dynamic_neighbor(want->peer)) {
		/* the rules refuse listen ranges: none can be here */
		zlog_err("BGP model: neighbor %s: bgpd runs a dynamic neighbor there, not applied",
			 want->address);
		want->skip = true;
		return;
	}
	bgp_model_layers_of(entry, &layers);

	remote = bgp_model_inherited_string(&layers, "remote-as", NULL);
	if (!remote || !identity_want(remote, want)) {
		zlog_err("BGP model: neighbor %s: remote-as %s does not resolve, not applied",
			 want->address, remote ? remote : "(none)");
		want->skip = true;
		return;
	}
	want->group = bgp_model_inherited_string(&layers, "peer-group", NULL);

	want->disabled = bgp_model_inherited_is(&layers, "admin-state", "disable", "enable");
	want->message = bgp_model_inherited_string(&layers, "shutdown-message", NULL);

	/* each resolves alone and raw, then the keepalive is clamped once */
	want->holdtime = bgp_model_inherited_number(&layers, "timers/holdtime", DFLT_BGP_HOLDTIME);
	keepalive = bgp_model_inherited_number(&layers, "timers/keepalive", DFLT_BGP_KEEPALIVE);
	want->keepalive = MIN(keepalive, want->holdtime / 3);

	/* enablement and encoding resolve alone, the flags follow from both, as for the instance */
	on = bgp_model_inherited_bool(&layers, "capability/software-version",
				      bgp_profile_bool(BGP_PROFILE_BOOL_SOFT_VERSION));
	latest = bgp_model_inherited_bool(&layers, "capability/software-version-latest-encoding",
					  false);
	bgp_model_soft_version_flags(on, latest, &want->soft_version_old, &want->soft_version_new);

	for (i = 0; i < array_size(family_rows); i++) {
		snprintfrr(path, sizeof(path), "address-family/%s/admin-state",
			   family_rows[i].name);
		want->families[i] = bgp_model_inherited_is(&layers, path, "enable",
							   family_rows[i].dflt ? "enable"
									       : "disable");
	}

	for (i = 0; i < array_size(flag_rows); i++) {
		row = &flag_rows[i];
		want->flags[i] = bgp_model_inherited_bool(&layers, row->path,
							  row->profile != BGP_PROFILE_BOOL_NONE
								  ? bgp_profile_bool(row->profile)
								  : row->dflt);
	}
	want->connect_retry = bgp_model_inherited_number(&layers, CONNECT_RETRY,
							 DFLT_BGP_CONNECT_RETRY);
}

static void plan_raise(struct neighbor_plan *plan, enum bgp_session_action action, uint8_t reason,
		       const char *text)
{
	/* an equal action keeps the reason of the owner that ran first */
	if (action <= plan->action)
		return;
	plan->action = action;
	plan->reason = reason;
	plan->text = text;
}

/*
 * families: what peer_deactivate() and peer_activate() record. The plan follows
 * what the session has negotiated or is negotiating, per connection:
 * - the configured peer's connection Established: a deactivation resets
 *   it (peer_notify_config_change()), unless the dynamic capability is
 *   negotiated and a negotiated family stays; an activation resets it
 *   unless the dynamic capability is negotiated;
 * - in OpenSent or OpenConfirm its OPEN announced the old families: any
 *   change resets it (Cease configuration change), so that the next
 *   KEEPALIVE cannot bring it up with them;
 * - in Idle, Connect or Active no OPEN went out: the next one carries the
 *   new families (the first family of a peer without one starts it,
 *   bgp_timer_set(), which is no record);
 * - the incoming connection, beside a configured one that is not
 *   Established, announces the families copied at accept in the OPEN it
 *   sent or will send: any change resets the neighbor
 *   (peer_af_incoming_tell()). Beside an Established one it is refused at
 *   its OPEN.
 */
static void families_plan(const struct peer *peer, const struct neighbor_want *want,
			  struct neighbor_plan *plan)
{
	bool deactivate = false, activate = false, kept_nego = false;
	enum bgp_fsm_status status = peer->connection->status;
	bool established = peer_established(peer->connection);
	bool dynamic = established && peer_cap_dynamic_nego(peer);
	bool opened = status == OpenSent || status == OpenConfirm;
	bool incoming = !established && peer_incoming(peer);
	afi_t afi;
	safi_t safi;
	size_t i;

	for (i = 0; i < array_size(family_rows); i++) {
		afi = family_rows[i].afi;
		safi = family_rows[i].safi;
		if (peer->afc[afi][safi] && !want->families[i])
			deactivate = true;
		else if (!peer->afc[afi][safi] && want->families[i])
			activate = true;
		else if (peer->afc[afi][safi] && peer->afc_nego[afi][safi])
			kept_nego = true;
	}
	if (deactivate && ((established && !(dynamic && kept_nego)) || opened || incoming))
		plan_raise(plan, BGP_SESSION_RESET, PEER_DOWN_NEIGHBOR_DELETE, NULL);
	if (activate && ((BGP_IS_VALID_STATE_FOR_NOTIF(status) && !dynamic) || incoming))
		plan_raise(plan, BGP_SESSION_RESET, PEER_DOWN_AF_ACTIVATE, NULL);
}

/*
 * The plan of a peer from what it holds and what the tree wants, in the
 * order of the owners, before the first call of any. A peer whose
 * owners call nothing gets the plan none, so that a setter that records
 * on it is reported (bgp_session_hold.c). A peer disabled before and
 * after has no session: its plan is none, whatever else changes, and the
 * release gives it no action and keeps its diagnostic.
 */
static void neighbor_plan_write(const struct neighbor_want *want)
{
	struct peer *peer = want->peer;
	struct neighbor_plan plan = { .action = BGP_SESSION_NONE, .reason = PEER_DOWN_NONE };
	size_t i;

	if (want->disabled && admin_disabled(peer)) {
		bgp_session_plan(peer, plan.action, plan.reason, NULL);
		return;
	}

	/* remote-as: peer_as_change() tells the session or resets it */
	if (identity_differs(peer, want))
		plan_raise(&plan, BGP_SESSION_RESET, PEER_DOWN_REMOTE_AS_CHANGE, NULL);
	/* peer-group and timers, software-version: no session action */
	families_plan(peer, want, &plan);
	for (i = 0; i < array_size(flag_rows); i++)
		if (flag_rows[i].action != BGP_SESSION_NONE && flag_differs(peer, want, i))
			plan_raise(&plan, flag_rows[i].action, flag_rows[i].reason, NULL);
	/* peer_timers_connect_set() restarts a session that is not up */
	if (connect_retry_differs(peer, want) && !peer_established(peer->connection))
		plan_raise(&plan, BGP_SESSION_START, PEER_DOWN_NONE, NULL);
	/* admin-state */
	if (want->disabled && !admin_disabled(peer))
		plan_raise(&plan, BGP_SESSION_SHUTDOWN, PEER_DOWN_USER_SHUTDOWN, want->message);
	else if (!want->disabled && admin_disabled(peer))
		plan_raise(&plan, BGP_SESSION_START, PEER_DOWN_NONE, NULL);

	bgp_session_plan(peer, plan.action, plan.reason, plan.text);
}

/* remote-as for a peer that is there: one call, which is peer_as_change(). */
static void identity_apply(struct bgp *bgp, const struct neighbor_want *want)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;

	if (!identity_differs(want->peer, want))
		return;
	applied(want->address, "remote-as",
		bgp_neighbor_remote_as_set(bgp, want->su, want->as, want->as_type,
					   want->as_str[0] ? want->as_str : NULL, &out),
		&out);
}

/* peer-group: the swap; the update groups and the inbound policy follow, the session stays. */
static void membership_apply(struct bgp *bgp, const struct neighbor_want *want)
{
	struct bgp_membership *membership = NULL;

	if (!membership_differs(want->peer, want))
		return;
	if (want->group) {
		membership = bgp_membership_lookup(bgp, want->group);
		/* made with the tree's groups before the owners run */
		assertf(membership, "no membership %s", want->group);
	}
	peer_membership_set(want->peer, membership);
}

/* families: all deactivations before all activations, so unicast and labeled unicast never meet. */
static void families_apply(const struct neighbor_want *want)
{
	struct peer *peer = want->peer;
	char path[128];
	afi_t afi;
	safi_t safi;
	size_t i;

	for (i = 0; i < array_size(family_rows); i++) {
		afi = family_rows[i].afi;
		safi = family_rows[i].safi;
		if (!peer->afc[afi][safi] || want->families[i])
			continue;
		snprintfrr(path, sizeof(path), "address-family/%s/admin-state",
			   family_rows[i].name);
		applied_code(want->address, path, peer_deactivate(peer, afi, safi));
	}
	for (i = 0; i < array_size(family_rows); i++) {
		afi = family_rows[i].afi;
		safi = family_rows[i].safi;
		if (peer->afc[afi][safi] || !want->families[i])
			continue;
		snprintfrr(path, sizeof(path), "address-family/%s/admin-state",
			   family_rows[i].name);
		applied_code(want->address, path, peer_activate(peer, afi, safi));
	}
}

/* timers: set on every peer, so no use of a timer reads the instance's. */
static void timers_apply(const struct neighbor_want *want)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;

	if (!timers_differ(want->peer, want))
		return;
	applied(want->address, "timers",
		bgp_neighbor_timers_set(want->peer, want->keepalive, want->holdtime, &out), &out);
}

/* software-version: the flag that goes first, then the one that comes, never both set. */
static void soft_version_apply(const struct neighbor_want *want)
{
	struct peer *peer = want->peer;
	bool has_old = CHECK_FLAG(peer->flags, PEER_FLAG_CAPABILITY_SOFT_VERSION_OLD);
	bool has_new = CHECK_FLAG(peer->flags, PEER_FLAG_CAPABILITY_SOFT_VERSION_NEW);
	const char *path = "capability/software-version";
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;

	if (has_old && !want->soft_version_old)
		applied(want->address, path,
			bgp_neighbor_capability_software_version_unset(peer, false, &out), &out);
	if (has_new && !want->soft_version_new)
		applied(want->address, path,
			bgp_neighbor_capability_software_version_unset(peer, true, &out), &out);
	if (!has_old && want->soft_version_old)
		applied(want->address, path,
			bgp_neighbor_capability_software_version_set(peer, false, &out), &out);
	if (!has_new && want->soft_version_new)
		applied(want->address, path,
			bgp_neighbor_capability_software_version_set(peer, true, &out), &out);
}

/* The plain rows: the on/off ones, then connect-retry, set on every peer. */
static void plain_apply(const struct neighbor_want *want)
{
	struct peer *peer = want->peer;
	const struct flag_row *row;
	enum bgp_cfg_result ret;
	size_t i;

	for (i = 0; i < array_size(flag_rows); i++) {
		struct bgp_cfg_out out = BGP_CFG_OUT_INIT;

		row = &flag_rows[i];
		if (!flag_differs(peer, want, i))
			continue;
		if (want->flags[i])
			ret = row->set ? row->set(peer, &out)
				       : bgp_neighbor_flag_set(peer, row->flag, &out);
		else
			ret = row->unset ? row->unset(peer, &out)
					 : bgp_neighbor_flag_unset(peer, row->flag, &out);
		applied(want->address, row->path, ret, &out);
	}
	if (connect_retry_differs(peer, want)) {
		struct bgp_cfg_out out = BGP_CFG_OUT_INIT;

		applied(want->address, CONNECT_RETRY,
			bgp_neighbor_timers_connect_set(peer, want->connect_retry, &out), &out);
	}
}

/* The shutdown text alone, which sends nothing. */
static void admin_text_apply(struct peer *peer, const struct neighbor_want *want)
{
	if (text_equal(peer->tx_shutdown_message, want->message))
		return;
	if (want->message)
		peer_tx_shutdown_message_set(peer, want->message);
	else
		peer_tx_shutdown_message_unset(peer);
}

/*
 * admin-state, last: the text first, then the flag by peer_flag_set() or
 * peer_flag_unset(), never by the wrapper that couples them
 * (bgp_neighbor_flag_unset() drops the text). The flag's paths record the
 * shutdown with the text now in place, or the start.
 */
static void admin_apply(const struct neighbor_want *want)
{
	struct peer *peer = want->peer;
	bool has = admin_disabled(peer);

	admin_text_apply(peer, want);
	if (want->disabled && !has)
		applied_code(want->address, "admin-state", peer_flag_set(peer, PEER_FLAG_SHUTDOWN));
	else if (!want->disabled && has)
		applied_code(want->address, "admin-state",
			     peer_flag_unset(peer, PEER_FLAG_SHUTDOWN));
}

/*
 * The owners of one peer in their order: remote-as, peer-group, families, timers,
 * software-version, plain rows, admin-state.
 */
static void neighbor_owners_apply(struct bgp *bgp, const struct neighbor_want *want)
{
	identity_apply(bgp, want);
	membership_apply(bgp, want);
	families_apply(want);
	timers_apply(want);
	soft_version_apply(want);
	plain_apply(want);
	admin_apply(want);
}

/*
 * The call of remote-as for a neighbor bgpd does not run: peer_remote_as() makes it
 * with no family, no timer and no default of the instance (model mode,
 * peer_defaults_apply()). Then its plan, before any owner calls.
 */
static void neighbor_make(struct bgp *bgp, struct neighbor_want *want)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	enum bgp_cfg_result ret;

	ret = bgp_neighbor_remote_as_set(bgp, want->su, want->as, want->as_type,
					 want->as_str[0] ? want->as_str : NULL, &out);
	applied(want->address, "remote-as", ret, &out);
	want->peer = ret == BGP_CFG_OK ? peer_lookup(bgp, &want->su) : NULL;
	if (want->peer)
		neighbor_plan_write(want);
}

/* The memberships of the tree's peer-groups that bgp does not have yet. */
static void memberships_make(struct bgp *bgp, const struct lyd_node *inst)
{
	const struct lyd_node *entry;
	const char *name;

	LY_LIST_FOR (lyd_child(inst), entry) {
		if (!is_named(entry, "peer-group"))
			continue;
		name = yang_dnode_get_string(entry, "name");
		if (!bgp_membership_lookup(bgp, name))
			bgp_membership_new(bgp, name);
	}
}

/* The memberships whose peer-group the tree no longer has: no member is left in them. */
static void memberships_end(struct bgp *bgp, const struct lyd_node *inst)
{
	struct bgp_membership *membership;
	struct listnode *node, *nnode;

	for (ALL_LIST_ELEMENTS(bgp->memberships, node, nnode, membership))
		if (!bgp_model_peer_group(inst, membership->name))
			bgp_membership_delete(membership);
}

/*
 * The peers the neighbors of wants resolved to, as a set: the removal asks
 * it once per peer of the instance, so that the walk stays linear in the
 * peers and the neighbors.
 */
static unsigned int peer_key(const void *data)
{
	return jhash(&data, sizeof(data), 0);
}

static bool peer_same(const void *a, const void *b)
{
	return a == b;
}

static struct hash *wanted_peers(const struct neighbor_want *wants, size_t count)
{
	struct hash *peers = hash_create(peer_key, peer_same, "BGP model wanted peers");
	size_t i;

	for (i = 0; i < count; i++)
		if (wants[i].peer)
			(void)hash_get(peers, wants[i].peer, hash_alloc_intern);
	return peers;
}

void bgp_model_neighbors_apply(struct bgp *bgp, const struct lyd_node *inst)
{
	struct neighbor_want *wants = NULL;
	union sockunion *gone = NULL;
	size_t count = 0, gone_count = 0, applied_count = 0, i;
	const struct lyd_node *entry;
	struct listnode *node;
	struct hash *wanted;
	struct peer *peer;

	assert(bgp_session_held());
	owners_check();

	/* every neighbor resolved, no call */
	LY_LIST_FOR (lyd_child(inst), entry)
		if (is_named(entry, "neighbor"))
			count++;
	if (count)
		wants = XCALLOC(MTYPE_BGP_MODEL_NEIGHBOR, count * sizeof(*wants));
	count = 0;
	LY_LIST_FOR (lyd_child(inst), entry)
		if (is_named(entry, "neighbor"))
			neighbor_resolve(bgp, entry, &wants[count++]);

	/*
	 * The identities of the configured peers the tree lacks, before the
	 * first call: a removal also deletes a doppelganger, so the list of
	 * peers is not walked while removing. A peer on an interface and a
	 * dynamic one are no address neighbor (the rules refuse both).
	 */
	if (listcount(bgp->peer))
		gone = XCALLOC(MTYPE_BGP_MODEL_NEIGHBOR,
			       listcount(bgp->peer) * sizeof(union sockunion));
	wanted = wanted_peers(wants, count);
	for (ALL_LIST_ELEMENTS_RO(bgp->peer, node, peer))
		if (peer_is_config_node(peer) && !peer_dynamic_neighbor(peer) && !peer->conf_if &&
		    !hash_lookup(wanted, peer))
			gone[gone_count++] = peer->connection->su;
	hash_clean_and_free(&wanted, NULL);

	/* the plans of the peers that stay, before any call */
	for (i = 0; i < count; i++)
		if (!wants[i].skip && wants[i].peer)
			neighbor_plan_write(&wants[i]);

	/* (1) removal, each looked up again, with its doppelganger */
	for (i = 0; i < gone_count; i++) {
		struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
		char address[SU_ADDRSTRLEN];

		sockunion2str(&gone[i], address, sizeof(address));
		applied(address, "its removal", bgp_neighbor_address_unset(bgp, gone[i], &out),
			&out);
	}

	/* (2) the missing ones, then (3) the owners */
	memberships_make(bgp, inst);
	for (i = 0; i < count; i++)
		if (!wants[i].skip && !wants[i].peer)
			neighbor_make(bgp, &wants[i]);
	for (i = 0; i < count; i++) {
		if (wants[i].skip || !wants[i].peer)
			continue;
		neighbor_owners_apply(bgp, &wants[i]);
		applied_count++;
	}
	memberships_end(bgp, inst);

	XFREE(MTYPE_BGP_MODEL_NEIGHBOR, gone);
	XFREE(MTYPE_BGP_MODEL_NEIGHBOR, wants);

	/* what the walk did; its cost, the release included, is logged by the finish */
	zlog_debug("BGP model: %zu neighbors applied, %zu removed", applied_count, gone_count);
}
