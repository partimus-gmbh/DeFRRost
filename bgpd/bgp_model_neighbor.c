// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The neighbors of the default instance, of the views and of the BGP of the
 * tenants in the model, see bgp_model_neighbor.h (the instance is a
 * parameter).
 *
 * A model neighbor, by its address or on an interface (the kind is part of
 * its key, nothing else differs), is a peer in no bgpd peer-group: every value it runs
 * with is resolved from the tree (bgp_model_inherited(), the layers own,
 * group, neighbor-defaults) and set by the owner of its leaves. An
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
 * A dynamic neighbor (a connection from a range of dynamic-neighbors) is
 * the same kind of peer: made at its accept from the running tree
 * (bgp_model_dynamic_neighbor_make()), its values resolved as a member of
 * its range's group that sets nothing itself, and each apply treats it as
 * a neighbor of the tree, by the same owners and plans, while a range of
 * that group covers its address. Else, where a configured neighbor takes
 * its address, or where a changed remote-as would not accept its session
 * as it is, the removal pass removes it.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "bfd.h"
#include "hash.h"
#include "jhash.h"
#include "linklist.h"
#include "log.h"
#include "memory.h"
#include "northbound.h"
#include "sockunion.h"
#include "yang.h"
#include "yang_wrappers.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_cfg.h"
#include "bgpd/bgp_debug.h"
#include "bgpd/bgp_fsm.h"
#include "bgpd/bgp_listen_range.h"
#include "bgpd/bgp_membership.h"
#include "bgpd/bgp_model.h"
#include "bgpd/bgp_model_neighbor.h"
#include "bgpd/bgp_neighbor_cfg.h"
#include "bgpd/bgp_network.h"
#include "bgpd/bgp_profile.h"
#include "bgpd/bgp_session_hold.h"
#include "bgpd/bgp_vty.h"

DEFINE_MTYPE_STATIC(BGPD, BGP_MODEL_NEIGHBOR, "BGP model neighbor apply");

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
	/* the unset value is the profile's, dflt does not count */
	const struct frr_profile_key *profile;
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
	  .profile = &bgp_profile_enforce_first_as },
	{ .path = "capability/dynamic",
	  .flag = PEER_FLAG_DYNAMIC_CAPABILITY,
	  .profile = &bgp_profile_dynamic_capability },
	{ .path = "timers/connect-retry-backoff",
	  .flag = PEER_FLAG_CONNECT_RETRY_BACKOFF,
	  .profile = &bgp_profile_connect_retry_backoff },
	{ .path = "capability/link-local-next-hop",
	  .flag = PEER_FLAG_CAPABILITY_LINK_LOCAL,
	  .set = bgp_neighbor_capability_link_local_set,
	  .unset = bgp_neighbor_capability_link_local_unset },
};

/*
 * The plain on/off rows of the capability and identity leaves. value: the
 * leaf's value where no layer writes it (the YANG descriptions), but for
 * extended-next-hop, whose value there depends on the kind of the neighbor
 * (capability_flag_unset()). invert: the
 * leaf true is the flag unset (negotiation is PEER_FLAG_DONT_CAPABILITY).
 * set and unset NULL: bgp_neighbor_flag_set() and _unset(). action and
 * reason: what the setter records on a change, read from peer_flag_modify()
 * and peer_flag_modify_action(): PEER_FLAG_CAPABILITY_ENHE,
 * PEER_FLAG_EXTENDED_OPT_PARAMS and PEER_FLAG_AIGP are peer_change_reset
 * (a Cease "configuration change" or a reset, with the dynamic capability
 * too); ENHE gets the reason capability change. FQDN and DONT_CAPABILITY are
 * peer_change_none: they reach the session at its next OPEN, as in the
 * classic CLI; the hostname setters also send the dynamic capability.
 */
static const struct capability_flag_row {
	const char *path;
	uint64_t flag;
	bool value;
	bool invert;
	enum bgp_cfg_result (*set)(struct peer *peer, struct bgp_cfg_out *out);
	enum bgp_cfg_result (*unset)(struct peer *peer, struct bgp_cfg_out *out);
	enum bgp_session_action action;
	uint8_t reason;
} capability_flag_rows[] = {
	{ .path = "capability/extended-next-hop",
	  .flag = PEER_FLAG_CAPABILITY_ENHE,
	  .set = bgp_neighbor_capability_enhe_set,
	  .unset = bgp_neighbor_capability_enhe_unset,
	  .action = BGP_SESSION_RESET,
	  .reason = PEER_DOWN_CAPABILITY_CHANGE },
	{ .path = "capability/hostname",
	  .flag = PEER_FLAG_CAPABILITY_FQDN,
	  .value = true,
	  .set = bgp_neighbor_capability_fqdn_set,
	  .unset = bgp_neighbor_capability_fqdn_unset },
	{ .path = "capability/negotiation",
	  .flag = PEER_FLAG_DONT_CAPABILITY,
	  .value = true,
	  .invert = true },
	{ .path = "open-extended-optional-parameters",
	  .flag = PEER_FLAG_EXTENDED_OPT_PARAMS,
	  .action = BGP_SESSION_RESET },
	{ .path = "aigp", .flag = PEER_FLAG_AIGP, .action = BGP_SESSION_RESET },
};

#define DESCRIPTION "description"
#define OAD	    "one-administrative-domain"

/* The other capability and identity leaves, with their owners (order: neighbor_owners_apply()). */
static const struct {
	const char *path;
	enum bgp_model_owner owner;
} capability_owned[] = {
	{ "local-as/as-number", BGP_MODEL_LOCAL_AS },
	{ "local-as/prepend-on-receive", BGP_MODEL_LOCAL_AS },
	{ "local-as/prepend-instance-as-on-send", BGP_MODEL_LOCAL_AS },
	{ "local-as/dual-as", BGP_MODEL_LOCAL_AS },
	{ "capability/ignore-received-capabilities", BGP_MODEL_CAPABILITY_MATCH },
	{ "capability/strict-match", BGP_MODEL_CAPABILITY_MATCH },
	{ "local-role", BGP_MODEL_ROLE },
	{ "local-role-strict-mode", BGP_MODEL_ROLE },
	{ DESCRIPTION, BGP_MODEL_PLAIN },
	{ OAD, BGP_MODEL_PLAIN },
};

#define CAPABILITY_LEAVES_COUNT (array_size(capability_flag_rows) + array_size(capability_owned))

/* The owner of path among the capability and identity leaves, false where none. */
static bool capability_owner_here(const char *path, enum bgp_model_owner *owner)
{
	size_t i;

	for (i = 0; i < array_size(capability_owned); i++)
		if (!strcmp(capability_owned[i].path, path)) {
			*owner = capability_owned[i].owner;
			return true;
		}
	for (i = 0; i < array_size(capability_flag_rows); i++)
		if (!strcmp(capability_flag_rows[i].path, path)) {
			*owner = BGP_MODEL_PLAIN;
			return true;
		}
	return false;
}

#define CONNECT_RETRY "timers/connect-retry"

/*
 * The plain rows of the other session leaves that switch one flag of
 * peer->flags. A
 * boolean leaf sets the flag with true, but for inverse, where false sets
 * it (advertise-routes-back false is `solo`, PEER_FLAG_LONESOUL). A leaf
 * of named values sets it with the value name. Where no layer writes the
 * leaf, no row sets its flag (the YANG texts say so). The setters, by the
 * flag (switch_call()): graceful shutdown, solo and rpki strict have their
 * own, the others are flags of bgp_neighbor_flag_set(). action: what the
 * setter records on a change, read from it: the flags with
 * peer_change_reset in peer_flag_action_list (bgpd.c) record a reset in
 * peer_flag_modify_action(), without a reason of their own; the others are
 * peer_change_none, and the soft clear of graceful shutdown and the
 * reannouncement of solo act on no session.
 */
static const struct switch_row {
	const char *path;
	uint64_t flag;
	/* a leaf of named values: the name that sets the flag, and the one where unset */
	const char *name;
	const char *name_dflt;
	bool inverse;
	enum bgp_session_action action;
} switch_rows[] = {
	{ .path = "graceful-shutdown", .flag = PEER_FLAG_GRACEFUL_SHUTDOWN },
	{ .path = "wait-for-rpki-cache", .flag = PEER_FLAG_RPKI_STRICT },
	{ .path = "suppress-routes-with-peer-as",
	  .flag = PEER_FLAG_AS_LOOP_DETECTION,
	  .action = BGP_SESSION_RESET },
	{ .path = "send-next-hop-characteristics", .flag = PEER_FLAG_SEND_NHC_ATTRIBUTE },
	{ .path = "link-bandwidth-encoding",
	  .flag = PEER_FLAG_DISABLE_LINK_BW_ENCODING_IEEE,
	  .name = "uint32",
	  .name_dflt = "ieee-floating-point" },
	{ .path = "extended-link-bandwidth",
	  .flag = PEER_FLAG_EXTENDED_LINK_BANDWIDTH,
	  .action = BGP_SESSION_RESET },
	{ .path = "advertise-routes-back", .flag = PEER_FLAG_LONESOUL, .inverse = true },
};

/*
 * The BGP-LS link ids: a number with its flag in peer->flags, set and
 * removed by their setters in bgp_neighbor_cfg.c, which act on no session (they
 * withdraw and originate the link of BGP-LS where the instance
 * distributes it). 0: unset.
 */
static const struct link_id_row {
	const char *path;
	uint64_t flag;
	enum bgp_cfg_result (*set)(struct peer *peer, uint32_t link_id);
	enum bgp_cfg_result (*unset)(struct peer *peer);
} link_id_rows[] = {
	{ "link-state-local-link-id", PEER_FLAG_LS_LOCAL_LINK_ID,
	  bgp_neighbor_ls_local_link_id_set, bgp_neighbor_ls_local_link_id_unset },
	{ "link-state-remote-link-id", PEER_FLAG_LS_REMOTE_LINK_ID,
	  bgp_neighbor_ls_remote_link_id_set, bgp_neighbor_ls_remote_link_id_unset },
};

#define GR_MODE "graceful-restart/mode"

/* attributes: the two lists, in the order of bgp_model_rules.c. */
static const char *const attribute_paths[] = {
	"discard-attributes",
	"treat-as-withdraw-attributes",
};

/* What a neighbor resolves to, before any call. */
struct neighbor_want {
	/* its key as text: the address, or the interface of an interface neighbor */
	const char *address;
	union sockunion su;
	/* the kind in the key: the interface of an interface neighbor, NULL for an address */
	const char *conf_if;
	/* an interface neighbor's ipv6-only */
	bool v6only;
	/* its peer gives the address it derived to an address neighbor this apply makes */
	bool yields;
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
	/* group: the name of the group, NULL for none */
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
	/* by enum bgp_model_fam (the table of the families, bgp_model.h) */
	bool families[BGP_MODEL_FAM_COUNT];
	/* plain rows */
	bool flags[array_size(flag_rows)];
	uint32_t connect_retry;
	/* TTL: the hop counts of the unit, 0 for none; at most one is set */
	int multihop;
	int gtsm;
	/* source: an address, an interface, or neither */
	bool source_addr_set;
	union sockunion source_addr;
	const char *source_if;
	/* BFD: whether BFD resolves enabled, and then its whole configuration */
	bool bfd;
	struct bgp_neighbor_bfd bfd_config;
	/* password: NULL for none */
	const char *password;
	/* RTT shutdown: threshold 0 for off */
	int rtt;
	uint8_t rtt_count;
	/* the plain rows of the transport leaves; a value counts only where its leaf resolves */
	bool port_set;
	uint16_t port;
	const char *bind_if;
	bool tcp_mss_set;
	uint32_t tcp_mss;
	bool ip_transparent;
	bool connected_check;
	bool delay_open_set;
	uint32_t delay_open;
	bool routeadv_set;
	uint32_t routeadv;
	/* the flags of switch_rows[] and the ids of link_id_rows[] (0: unset) */
	bool switches[array_size(switch_rows)];
	uint32_t link_ids[array_size(link_id_rows)];
	/* graceful restart: the configured mode, PEER_GLOBAL_INHERIT where no layer writes one */
	enum peer_mode gr_mode;
	/* attributes: the codes of each list, as the tables of struct peer */
	bool attributes[array_size(attribute_paths)][BGP_ATTR_MAX + 1];
	/* local-as: local_as 0 for none, then the three options as the flags hold them */
	as_t local_as;
	char local_as_str[ASN_STRING_MAX_SIZE];
	bool local_no_prepend;
	bool local_replace_as;
	bool local_dual_as;
	/* capability match */
	bool override_capability;
	bool strict_cap_match;
	/* role: role false for none */
	bool role;
	uint8_t local_role;
	bool role_strict;
	/* plain rows: the flags as bgpd holds them (after invert), the text NULL for none */
	bool capability_flags[array_size(capability_flag_rows)];
	const char *description;
	bool oad;
	/* the layers, which the owner of the families resolves (bgp_model_neighbor_af.c) */
	struct bgp_model_layers layers;
};

/* The plan of one peer: the highest action, its reason and text from the first owner. */
struct neighbor_plan {
	enum bgp_session_action action;
	uint8_t reason;
	const char *text;
};

/*
 * The owner of each leaf of the table, as this file applies it. The
 * families are checked against the table of the families (bgp_model.h).
 */
static const struct {
	const char *path;
	enum bgp_model_owner owner;
} owned[] = {
	{ "remote-as", BGP_MODEL_IDENTITY },
	{ "group", BGP_MODEL_MEMBERSHIP },
	{ "admin-state", BGP_MODEL_ADMIN },
	{ "shutdown-message", BGP_MODEL_ADMIN },
	{ "timers/keepalive", BGP_MODEL_TIMERS },
	{ "timers/holdtime", BGP_MODEL_TIMERS },
	{ "capability/software-version", BGP_MODEL_SOFT_VERSION },
	{ "capability/software-version-latest-encoding", BGP_MODEL_SOFT_VERSION },
	{ CONNECT_RETRY, BGP_MODEL_PLAIN },
	{ "ebgp-multihop", BGP_MODEL_TTL },
	{ "ttl-security-hops", BGP_MODEL_TTL },
	{ "transport/source-address", BGP_MODEL_SOURCE },
	{ "transport/source-interface", BGP_MODEL_SOURCE },
	{ "bfd/enabled", BGP_MODEL_BFD },
	{ "bfd/profile", BGP_MODEL_BFD },
	{ "bfd/detect-multiplier", BGP_MODEL_BFD },
	{ "bfd/receive-interval", BGP_MODEL_BFD },
	{ "bfd/transmit-interval", BGP_MODEL_BFD },
	{ "bfd/check-control-plane-failure", BGP_MODEL_BFD },
	{ "bfd/wait-for-bfd-up", BGP_MODEL_BFD },
	{ "bfd/wait-for-bfd-up-time", BGP_MODEL_BFD },
	{ "tcp-md5-password", BGP_MODEL_PASSWORD },
	{ "shutdown-on-high-rtt/threshold", BGP_MODEL_RTT },
	{ "shutdown-on-high-rtt/count", BGP_MODEL_RTT },
	{ "transport/remote-port", BGP_MODEL_PLAIN },
	{ "transport/bind-interface", BGP_MODEL_PLAIN },
	{ "transport/tcp-mss", BGP_MODEL_PLAIN },
	{ "transport/ip-transparent", BGP_MODEL_PLAIN },
	{ "connected-check", BGP_MODEL_PLAIN },
	{ "timers/delay-open", BGP_MODEL_PLAIN },
	{ "timers/advertisement-interval", BGP_MODEL_PLAIN },
	{ GR_MODE, BGP_MODEL_GRACEFUL_RESTART },
	{ "discard-attributes", BGP_MODEL_ATTRIBUTES },
	{ "treat-as-withdraw-attributes", BGP_MODEL_ATTRIBUTES },
	{ "ipv6-only", BGP_MODEL_PLAIN },
	/* the service domain: the only domain there is (the leafref names it), nothing to apply */
	{ "domain", BGP_MODEL_PLAIN },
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
	for (i = 0; i < array_size(switch_rows); i++)
		if (!strcmp(switch_rows[i].path, path)) {
			*owner = BGP_MODEL_PLAIN;
			return true;
		}
	for (i = 0; i < array_size(link_id_rows); i++)
		if (!strcmp(link_id_rows[i].path, path)) {
			*owner = BGP_MODEL_PLAIN;
			return true;
		}
	for (i = 0; i < BGP_MODEL_FAM_COUNT; i++) {
		snprintfrr(family, sizeof(family), "address-family/%s/admin-state",
			   bgp_model_fam(i)->name);
		if (!strcmp(family, path)) {
			*owner = BGP_MODEL_FAMILIES;
			return true;
		}
	}
	if (capability_owner_here(path, owner))
		return true;
	if (bgp_model_neighbor_af_owner(path, owner))
		return true;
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
	size_t applies;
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
	/* the leaves this file applies, every table of rows added */
	applies = array_size(owned) + array_size(flag_rows) + BGP_MODEL_FAM_COUNT;
	applies += array_size(switch_rows) + array_size(link_id_rows);
	applies += CAPABILITY_LEAVES_COUNT;
	applies += bgp_model_neighbor_af_count();
	assertf(bgp_model_neighbor_leaves_count == applies,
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

/*
 * remote-as acts on the session: it differs, and the live session would not
 * be accepted as it is under it (peer_remote_as_keeps_session()). The one
 * answer for a configured neighbor's plan and for whether a dynamic
 * neighbor stays.
 */
static bool identity_resets(struct peer *peer, const struct neighbor_want *want)
{
	return identity_differs(peer, want) &&
	       !peer_remote_as_keeps_session(peer, want->as, want->as_type);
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

/* group: the logical group the peer is in. */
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

/* The byte rules of the shared rules count what bgpd holds. */
_Static_assert(BGP_MODEL_PASSWORD_MAX == PEER_PASSWORD_MAXLEN,
	       "the rules count the bytes of a password as bgpd does");
_Static_assert(BGP_MODEL_BFD_PROFILE_MAX == BFD_PROFILE_NAME_LEN - 1,
	       "the rules count the bytes of a BFD profile as bgpd holds them");

/* shutdown-on-high-rtt/count where no layer writes it (the YANG's "Unset: 5") */
#define RTT_COUNT_DFLT 5

/* BFD_REG_SET_* of path where a layer sets it. */
static uint8_t bfd_set_bit(const struct bgp_model_layers *layers, const char *path, uint8_t bit)
{
	return bgp_model_written(bgp_model_inherited(layers, path), path) ? bit : 0;
}

/*
 * BFD: the BFD configuration of a neighbor whose bfd/enabled resolves
 * true. Each option resolves alone; unset, it takes bgpd's default
 * (BFD_DEF_*, bgp_peer_bfd_reset()). The hold time counts only with
 * wait-for-bfd-up. Of the timers, set says which a layer sets: bfdd
 * gives the others the profile's value, else its default.
 */
static void bfd_resolve(const struct bgp_model_layers *layers, struct bgp_neighbor_bfd *bfd)
{
	bfd->detect_multiplier = bgp_model_inherited_number(layers, "bfd/detect-multiplier",
							    BFD_DEF_DETECT_MULT);
	bfd->min_rx = bgp_model_inherited_number(layers, "bfd/receive-interval", BFD_DEF_MIN_RX);
	bfd->min_tx = bgp_model_inherited_number(layers, "bfd/transmit-interval", BFD_DEF_MIN_TX);
	bfd->set = bfd_set_bit(layers, "bfd/detect-multiplier", BFD_REG_SET_DETECT_MULT) |
		   bfd_set_bit(layers, "bfd/receive-interval", BFD_REG_SET_MIN_RX) |
		   bfd_set_bit(layers, "bfd/transmit-interval", BFD_REG_SET_MIN_TX);
	bfd->cbit = bgp_model_inherited_bool(layers, "bfd/check-control-plane-failure", false);
	bfd->strict = bgp_model_inherited_bool(layers, "bfd/wait-for-bfd-up", false);
	bfd->hold_time = bfd->strict
				 ? bgp_model_inherited_number(layers, "bfd/wait-for-bfd-up-time",
							      BFD_DEF_STRICT_HOLD_TIME)
				 : BFD_DEF_STRICT_HOLD_TIME;
	/* the rules refuse a longer name: nothing is cut here */
	strlcpy(bfd->profile, bgp_model_inherited_string(layers, "bfd/profile", ""),
		sizeof(bfd->profile));
}

/*
 * The transport leaves into want: false where the tree holds what the
 * schema should not let through (an address that does not parse).
 */
static bool transport_resolve(const struct bgp_model_layers *layers, struct neighbor_want *want)
{
	const char *addr;

	/* TTL: both from the layer that writes either key, the other at none */
	want->multihop = bgp_model_inherited_number(layers, "ebgp-multihop", 0);
	want->gtsm = bgp_model_inherited_number(layers, "ttl-security-hops", 0);

	/* source: likewise */
	addr = bgp_model_inherited_string(layers, "transport/source-address", NULL);
	if (addr && str2sockunion(addr, &want->source_addr) < 0) {
		zlog_err("BGP model: neighbor %s: source-address %s does not parse, not applied",
			 want->address, addr);
		return false;
	}
	want->source_addr_set = addr != NULL;
	want->source_if = bgp_model_inherited_string(layers, "transport/source-interface", NULL);

	/* BFD: absent unless enabled resolves true */
	want->bfd = bgp_model_inherited_bool(layers, "bfd/enabled", false);
	if (want->bfd)
		bfd_resolve(layers, &want->bfd_config);

	want->password = bgp_model_inherited_string(layers, "tcp-md5-password", NULL);

	/* RTT shutdown: each alone; the count counts only with a threshold */
	want->rtt = bgp_model_inherited_number(layers, "shutdown-on-high-rtt/threshold", 0);
	want->rtt_count = bgp_model_inherited_number(layers, "shutdown-on-high-rtt/count",
						     RTT_COUNT_DFLT);

	/* the plain rows */
	want->port_set = bgp_model_inherited(layers, "transport/remote-port") != NULL;
	want->port = bgp_model_inherited_number(layers, "transport/remote-port", BGP_PORT_DEFAULT);
	want->bind_if = bgp_model_inherited_string(layers, "transport/bind-interface", NULL);
	want->tcp_mss_set = bgp_model_inherited(layers, "transport/tcp-mss") != NULL;
	want->tcp_mss = bgp_model_inherited_number(layers, "transport/tcp-mss", 0);
	want->ip_transparent = bgp_model_inherited_bool(layers, "transport/ip-transparent", false);
	want->connected_check = bgp_model_inherited_bool(layers, "connected-check", true);
	want->delay_open_set = bgp_model_inherited(layers, "timers/delay-open") != NULL;
	want->delay_open = bgp_model_inherited_number(layers, "timers/delay-open", 0);
	want->routeadv_set = bgp_model_inherited(layers, "timers/advertisement-interval") != NULL;
	want->routeadv = bgp_model_inherited_number(layers, "timers/advertisement-interval", 0);
	return true;
}

/* The plain rows of the other session leaves: a flag against its state, an id against its value. */
static bool switch_differs(const struct peer *peer, const struct neighbor_want *want, size_t row)
{
	return !!CHECK_FLAG(peer->flags, switch_rows[row].flag) != want->switches[row];
}

static uint32_t link_id_of(const struct peer *peer, size_t row)
{
	if (!CHECK_FLAG(peer->flags, link_id_rows[row].flag))
		return 0;
	return link_id_rows[row].flag == PEER_FLAG_LS_LOCAL_LINK_ID ? peer->ls_local_link_id
								    : peer->ls_remote_link_id;
}

/*
 * graceful restart: the mode the tree resolves to. The owner compares it with the
 * configured mode of the peer, bgp_peer_gr_mode_get() (its
 * peer_gr_present_state: written by bgp_peer_move_to_gr_mode() for the
 * setters and bgp_peer_gr_init(), copied into a doppelganger by
 * peer_xfer_config(), by no session event), not with what a session
 * negotiated.
 */
static enum peer_mode gr_mode_want(const struct bgp_model_layers *layers)
{
	const struct lyd_node *from = bgp_model_inherited(layers, GR_MODE);

	if (!bgp_model_written(from, GR_MODE))
		return PEER_GLOBAL_INHERIT;
	if (bgp_model_value_is(from, GR_MODE, "restarter"))
		return PEER_GR;
	if (bgp_model_value_is(from, GR_MODE, "helper"))
		return PEER_HELPER;
	assertf(bgp_model_value_is(from, GR_MODE, "disable"), "graceful-restart/mode %s",
		yang_dnode_get_string(from, "%s", GR_MODE));
	return PEER_DISABLE;
}

/* A mode the instance gives a peer that inherits it (gr_mode_matches(), bgp_fsm.c). */
static bool gr_mode_of_instance(enum peer_mode mode, enum global_mode global)
{
	return (mode == PEER_HELPER && global == GLOBAL_HELPER) ||
	       (mode == PEER_GR && global == GLOBAL_GR) ||
	       (mode == PEER_DISABLE && global == GLOBAL_DISABLE);
}

/*
 * Whether the move to want resets the session: bgp_peer_gr_action()
 * resets on every change but from inheriting to the mode the instance
 * gives, and back.
 */
static bool gr_resets(struct peer *peer, enum peer_mode want)
{
	enum peer_mode has = bgp_peer_gr_mode_get(peer);
	enum global_mode global = bgp_global_gr_mode_get(peer->bgp);

	if (has == want)
		return false;
	if (has == PEER_GLOBAL_INHERIT)
		return !gr_mode_of_instance(want, global);
	if (want == PEER_GLOBAL_INHERIT)
		return !gr_mode_of_instance(has, global);
	return true;
}

/*
 * The other session leaves of one neighbor into want: the plain rows,
 * graceful restart and attributes. A list is the one of the nearest layer
 * with an item, read item by item (the scalar reader refuses a leaf-list of
 * two).
 */
static void session_resolve(const struct bgp_model_layers *layers, struct neighbor_want *want)
{
	const struct switch_row *row;
	const struct lyd_node *from, *item;
	bool on;
	size_t i;

	for (i = 0; i < array_size(switch_rows); i++) {
		row = &switch_rows[i];
		if (row->name) {
			want->switches[i] = bgp_model_inherited_is(layers, row->path, row->name,
								   row->name_dflt);
		} else {
			/* unset: the value that leaves the flag off */
			on = bgp_model_inherited_bool(layers, row->path, row->inverse);
			want->switches[i] = row->inverse ? !on : on;
		}
	}
	for (i = 0; i < array_size(link_id_rows); i++)
		want->link_ids[i] = bgp_model_inherited_number(layers, link_id_rows[i].path, 0);

	want->gr_mode = gr_mode_want(layers);

	for (i = 0; i < array_size(attribute_paths); i++) {
		from = bgp_model_inherited(layers, attribute_paths[i]);
		for (item = bgp_model_item_next(from, attribute_paths[i], NULL); item;
		     item = bgp_model_item_next(from, attribute_paths[i], item))
			want->attributes[i][yang_dnode_get_uint8(item, NULL)] = true;
	}
}

/* The values of local-role, as peer_role_set() takes them. */
static const struct {
	const char *name;
	uint8_t role;
} role_rows[] = {
	{ "provider", ROLE_PROVIDER },	 { "rs-server", ROLE_RS_SERVER },
	{ "rs-client", ROLE_RS_CLIENT }, { "customer", ROLE_CUSTOMER },
	{ "peer", ROLE_PEER },
};

/*
 * The value of row where no layer writes it, for a neighbor of the kind of
 * want (its key is resolved): extended-next-hop is true for an interface
 * neighbor, whose setter refuses to turn it off.
 */
static bool capability_flag_unset(const struct capability_flag_row *row,
				  const struct neighbor_want *want)
{
	if (row->flag == PEER_FLAG_CAPABILITY_ENHE)
		return bgp_model_extended_next_hop_unset(want->conf_if != NULL);
	return row->value;
}

/*
 * The capability and identity leaves into want. local-as resolves as one unit (the
 * layer of as-number gives all four, an option it does not write has its
 * default); every other leaf resolves alone.
 */
static void capability_resolve(const struct bgp_model_layers *layers, struct neighbor_want *want)
{
	const char *local_as;
	size_t i;

	local_as = bgp_model_inherited_string(layers, "local-as/as-number", NULL);
	if (local_as) {
		want->local_as = strtoul(local_as, NULL, 10);
		strlcpy(want->local_as_str, local_as, sizeof(want->local_as_str));
		want->local_no_prepend =
			!bgp_model_inherited_bool(layers, "local-as/prepend-on-receive", true);
		want->local_replace_as =
			!bgp_model_inherited_bool(layers, "local-as/prepend-instance-as-on-send",
						  true);
		want->local_dual_as = bgp_model_inherited_bool(layers, "local-as/dual-as", false);
	}

	want->override_capability =
		bgp_model_inherited_bool(layers, "capability/ignore-received-capabilities", false);
	want->strict_cap_match = bgp_model_inherited_bool(layers, "capability/strict-match", false);

	/* the name through the model's values, one row each */
	if (bgp_model_inherited_string(layers, "local-role", NULL))
		for (i = 0; i < array_size(role_rows); i++)
			if (bgp_model_inherited_is(layers, "local-role", role_rows[i].name,
						   role_rows[0].name)) {
				want->role = true;
				want->local_role = role_rows[i].role;
			}
	want->role_strict = want->role &&
			    bgp_model_inherited_bool(layers, "local-role-strict-mode", false);

	for (i = 0; i < array_size(capability_flag_rows); i++)
		want->capability_flags[i] =
			bgp_model_inherited_bool(layers, capability_flag_rows[i].path,
						 capability_flag_unset(&capability_flag_rows[i],
								       want)) !=
			capability_flag_rows[i].invert;
	want->description = bgp_model_inherited_string(layers, DESCRIPTION, NULL);
	want->oad = bgp_model_inherited_bool(layers, OAD, false);
}

/* local-as: the configured local AS (not the one dual-as switched to) and the three options. */
static bool local_as_differs(const struct peer *peer, const struct neighbor_want *want)
{
	bool has = CHECK_FLAG(peer->flags, PEER_FLAG_LOCAL_AS);

	if (!want->local_as)
		return has;
	return !has || peer->change_local_as_cfg != want->local_as ||
	       !!CHECK_FLAG(peer->flags, PEER_FLAG_LOCAL_AS_NO_PREPEND) != want->local_no_prepend ||
	       !!CHECK_FLAG(peer->flags, PEER_FLAG_LOCAL_AS_REPLACE_AS) != want->local_replace_as ||
	       !!CHECK_FLAG(peer->flags, PEER_FLAG_DUAL_AS) != want->local_dual_as;
}

/* role: the role flag with its value, and the strict mode. */
static bool role_differs(const struct peer *peer, const struct neighbor_want *want)
{
	bool has = CHECK_FLAG(peer->flags, PEER_FLAG_ROLE);
	bool strict = CHECK_FLAG(peer->flags, PEER_FLAG_ROLE_STRICT_MODE);

	if (!want->role)
		return has || strict;
	return !has || peer->local_role != want->local_role || strict != want->role_strict;
}

static bool capability_flag_differs(const struct peer *peer, const struct neighbor_want *want,
				    size_t row)
{
	return !!CHECK_FLAG(peer->flags, capability_flag_rows[row].flag) !=
	       want->capability_flags[row];
}

/* The sub-sort is configuration only: bgp_neighbor_oad_set() and _unset() write it. */
static bool oad_differs(const struct peer *peer, const struct neighbor_want *want)
{
	return (peer->sub_sort == BGP_PEER_EBGP_OAD) != want->oad;
}

/*
 * The key of entry, a neighbor or an interface neighbor, into want, with
 * the peer bgpd runs for it: an address neighbor by its address
 * (peer_lookup_address(), never the neighbor on an interface that derived
 * the address), an interface neighbor by its interface. false: a key the
 * shared rules should have refused, logged.
 */
static bool neighbor_key(struct bgp *bgp, const struct lyd_node *entry, struct neighbor_want *want)
{
	if (bgp_model_is_interface_neighbor(entry)) {
		want->conf_if = yang_dnode_get_string(entry, "interface");
		want->address = want->conf_if;
		want->peer = peer_lookup_by_conf_if(bgp, want->conf_if);
		return true;
	}
	want->address = yang_dnode_get_string(entry, "address");
	if (str2sockunion(want->address, &want->su) < 0) {
		zlog_err("BGP model: neighbor %s: no address, not applied", want->address);
		return false;
	}
	want->peer = peer_lookup_address(bgp, &want->su);
	if (want->peer && peer_dynamic_neighbor(want->peer)) {
		/* the removal pass took every one at a neighbor's address (dynamics_depart()) */
		zlog_err("BGP model: neighbor %s: bgpd runs a dynamic neighbor there, not applied",
			 want->address);
		return false;
	}
	return true;
}

/* ipv6-only of an interface neighbor against PEER_FLAG_IFPEER_V6ONLY. */
static bool v6only_differs(const struct peer *peer, const struct neighbor_want *want)
{
	return want->conf_if && !!CHECK_FLAG(peer->flags, PEER_FLAG_IFPEER_V6ONLY) != want->v6only;
}

/*
 * The interface neighbors whose peer holds the address of an address
 * neighbor this apply makes: the make takes it (peer_address_claim(),
 * bgpd.c), the interface neighbor's session ends and it waits until the
 * address neighbor goes. Asked of the hash before any call, so that the
 * plan names it.
 */
static void yields_mark(struct bgp *bgp, struct neighbor_want *wants, size_t count)
{
	struct peer *holder;
	size_t i, j;

	for (i = 0; i < count; i++) {
		if (wants[i].skip || wants[i].conf_if || wants[i].peer)
			continue;
		/* also of another instance of the default VRF (peer_address_claim()) */
		holder = peer_lookup_shared(bgp, &wants[i].su);
		if (!holder || !holder->conf_if)
			continue;
		/* its plan was written by its own instance's apply: raise it */
		if (holder->bgp != bgp) {
			bgp_session_plan(holder, BGP_SESSION_RESET, PEER_DOWN_NBR_ADDR_HELD, NULL);
			continue;
		}
		for (j = 0; j < count; j++)
			if (wants[j].peer == holder)
				wants[j].yields = true;
	}
}

/*
 * The plain row ipv6-only: bgp_neighbor_interface_set() with the interface
 * there and no remote-as (as_str NULL: not given), which sets or removes
 * the flag and resets the session.
 */
static void v6only_apply(struct bgp *bgp, const struct neighbor_want *want)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;

	if (!v6only_differs(want->peer, want))
		return;
	applied(want->address, "ipv6-only",
		bgp_neighbor_interface_set(bgp, want->conf_if, want->v6only, NULL, 0,
					   AS_UNSPECIFIED, NULL, &out),
		&out);
}

/* Whether the family fam is one of entry's (bgp_model_entry_has_family()). */
static bool family_of_entry(const struct lyd_node *entry, enum bgp_model_fam fam)
{
	return bgp_model_entry_has_family(entry, bgp_model_fam(fam)->name);
}

/*
 * Resolve the neighbor entry of an instance (a neighbor or an
 * interface neighbor) into want, with the peer bgpd runs for it (NULL:
 * none yet). A neighbor the shared rules should have refused is logged and
 * skipped: its peer is neither changed nor removed.
 */
static void want_resolve(const struct lyd_node *entry, struct neighbor_want *want);

static void neighbor_resolve(struct bgp *bgp, const struct lyd_node *entry,
			     struct neighbor_want *want)
{
	memset(want, 0, sizeof(*want));
	if (!neighbor_key(bgp, entry, want)) {
		want->skip = true;
		return;
	}
	bgp_model_layers_of(entry, &want->layers);
	want->group = bgp_model_inherited_string(&want->layers, "group", NULL);
	want_resolve(entry, want);
}

/*
 * The values of want over want->layers, its key and group set: entry
 * is the own entry, or for a dynamic neighbor the peer-group of its range
 * (its schema has the families of the instance). want->skip where the
 * shared rules should have refused it, logged.
 */
static void want_resolve(const struct lyd_node *entry, struct neighbor_want *want)
{
	const struct bgp_model_layers *layers = &want->layers;
	const struct flag_row *row;
	const char *remote;
	char path[128];
	uint32_t keepalive;
	bool on, latest;
	size_t i;

	remote = bgp_model_inherited_string(layers, "remote-as", NULL);
	if (!remote || !identity_want(remote, want)) {
		zlog_err("BGP model: neighbor %s: remote-as %s does not resolve, not applied",
			 want->address, remote ? remote : "(none)");
		want->skip = true;
		return;
	}

	want->disabled = bgp_model_inherited_is(layers, "admin-state", "disable", "enable");
	want->message = bgp_model_inherited_string(layers, "shutdown-message", NULL);

	/* each resolves alone and raw, then the keepalive is clamped once */
	want->holdtime = bgp_model_inherited_number(layers, "timers/holdtime",
						    frr_profile_uint(&bgp_profile_holdtime));
	keepalive = bgp_model_inherited_number(layers, "timers/keepalive",
					       frr_profile_uint(&bgp_profile_keepalive));
	want->keepalive = MIN(keepalive, want->holdtime / 3);

	/* enablement and encoding resolve alone, the flags follow from both, as for the instance */
	on = bgp_model_inherited_bool(layers, "capability/software-version",
				      frr_profile_bool(&bgp_profile_software_version));
	latest = bgp_model_inherited_bool(layers, "capability/software-version-latest-encoding",
					  false);
	bgp_model_soft_version_flags(on, latest, &want->soft_version_old, &want->soft_version_new);

	for (i = 0; i < BGP_MODEL_FAM_COUNT; i++) {
		/* a family of the default instance only is not one of a view's neighbor */
		if (!family_of_entry(entry, i)) {
			want->families[i] = false;
			continue;
		}
		snprintfrr(path, sizeof(path), "address-family/%s/admin-state",
			   bgp_model_fam(i)->name);
		want->families[i] = bgp_model_inherited_is(layers, path, "enable",
							   bgp_model_fam(i)->defaults_enable
								   ? "enable"
								   : "disable");
	}

	for (i = 0; i < array_size(flag_rows); i++) {
		row = &flag_rows[i];
		want->flags[i] = bgp_model_inherited_bool(layers, row->path,
							  row->profile
								  ? frr_profile_bool(row->profile)
								  : row->dflt);
	}
	want->connect_retry =
		bgp_model_inherited_number(layers, CONNECT_RETRY,
					   frr_profile_uint(&bgp_profile_connect_retry));
	if (!transport_resolve(layers, want))
		want->skip = true;
	session_resolve(layers, want);
	capability_resolve(layers, want);
	if (want->conf_if)
		want->v6only = bgp_model_inherited_bool(layers, "ipv6-only", false);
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
 * families: what peer_deactivate() and peer_activate() record. A family
 * that comes or goes resets a connection whose OPEN went out
 * (peer_af_change_resets()), the dynamic capability notwithstanding: one
 * reset for the commit, whatever else it changes. In Idle, Connect or
 * Active no OPEN went out: the next one carries the new families (the
 * first family of a peer without one starts it, bgp_timer_set(), which is
 * no record). The incoming connection, beside a configured one that is
 * not Established, announces the families copied at accept in the OPEN
 * it sent or will send: any change resets the neighbor
 * (peer_af_incoming_tell()). Beside an Established one it is refused at
 * its OPEN.
 */
static void families_plan(const struct peer *peer, const struct neighbor_want *want,
			  struct neighbor_plan *plan)
{
	bool deactivate = false, activate = false;
	bool resets = peer_af_change_resets(peer) ||
		      (!peer_established(peer->connection) && peer_incoming(peer));
	afi_t afi;
	safi_t safi;
	size_t i;

	for (i = 0; i < BGP_MODEL_FAM_COUNT; i++) {
		afi = bgp_model_fam(i)->afi;
		safi = bgp_model_fam(i)->safi;
		if (peer->afc[afi][safi] && !want->families[i])
			deactivate = true;
		else if (!peer->afc[afi][safi] && want->families[i])
			activate = true;
	}
	if (deactivate && resets)
		plan_raise(plan, BGP_SESSION_RESET, PEER_DOWN_NEIGHBOR_DELETE, NULL);
	if (activate && resets)
		plan_raise(plan, BGP_SESSION_RESET, PEER_DOWN_AF_ACTIVATE, NULL);
}

/*
 * What the owners and plain rows of the capability and identity leaves
 * record, before their calls. local-as: peer_local_as_set() and _unset()
 * reset the session through the flags' actions, and a new AS with the same
 * options records nothing in bgpd (peer_ttl_apply() resets only for a TTL
 * change) although the OPEN carries the AS: the plan resets for every
 * transition. capability match: none (the flags are peer_change_none, read
 * at the next OPEN). role: peer_role_set() resets a session that turns
 * strict without having received a role. The plain rows: as capability_flag_rows[]
 * says; description and the sub-sort none. One function per place in the
 * order of the owners, so that an equal action keeps the reason of the
 * owner that comes first there (neighbor_plan_write()).
 */
static void local_as_plan(const struct peer *peer, const struct neighbor_want *want,
			  struct neighbor_plan *plan)
{
	if (local_as_differs(peer, want))
		plan_raise(plan, BGP_SESSION_RESET, PEER_DOWN_LOCAL_AS_CHANGE, NULL);
}

static void capability_plain_plan(const struct peer *peer, const struct neighbor_want *want,
				  struct neighbor_plan *plan)
{
	const struct capability_flag_row *row;
	size_t i;

	for (i = 0; i < array_size(capability_flag_rows); i++) {
		row = &capability_flag_rows[i];
		if (row->action == BGP_SESSION_NONE || !capability_flag_differs(peer, want, i))
			continue;
		plan_raise(plan, row->action, row->reason, NULL);
	}
}

static void role_plan(const struct peer *peer, const struct neighbor_want *want,
		      struct neighbor_plan *plan)
{
	if (want->role && want->role_strict &&
	    !CHECK_FLAG(peer->flags, PEER_FLAG_ROLE_STRICT_MODE) &&
	    !CHECK_FLAG(peer->cap, PEER_CAP_ROLE_RCV))
		plan_raise(plan, BGP_SESSION_RESET, PEER_DOWN_NONE, NULL);
}

/* local-as: one call for a local AS or its options, the unset for none. */
static void local_as_apply(const struct neighbor_want *want)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	struct peer *peer = want->peer;

	if (!local_as_differs(peer, want))
		return;
	if (!want->local_as) {
		applied(want->address, "local-as", bgp_neighbor_local_as_unset(peer), &out);
		return;
	}
	applied(want->address, "local-as",
		bgp_neighbor_local_as_set(peer, want->local_as, want->local_no_prepend,
					  want->local_replace_as, want->local_dual_as,
					  want->local_as_str, &out),
		&out);
}

/* capability match: the flag that goes, then the one that comes; never both set at once. */
static void capability_match_apply(const struct neighbor_want *want)
{
	static const char *const path = "capability";
	struct peer *peer = want->peer;
	bool has_override = CHECK_FLAG(peer->flags, PEER_FLAG_OVERRIDE_CAPABILITY);
	bool has_strict = CHECK_FLAG(peer->flags, PEER_FLAG_STRICT_CAP_MATCH);
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;

	if (has_override && !want->override_capability)
		applied(want->address, path,
			bgp_neighbor_flag_unset(peer, PEER_FLAG_OVERRIDE_CAPABILITY, &out), &out);
	if (has_strict && !want->strict_cap_match)
		applied(want->address, path,
			bgp_neighbor_flag_unset(peer, PEER_FLAG_STRICT_CAP_MATCH, &out), &out);
	if (!has_override && want->override_capability)
		applied(want->address, path,
			bgp_neighbor_flag_set(peer, PEER_FLAG_OVERRIDE_CAPABILITY, &out), &out);
	if (!has_strict && want->strict_cap_match)
		applied(want->address, path,
			bgp_neighbor_flag_set(peer, PEER_FLAG_STRICT_CAP_MATCH, &out), &out);
}

/*
 * The sub-sort: bgp_neighbor_oad_set() reads the cached sort, which the
 * owners before wrote through peer_sort(); it is refreshed here from the
 * configuration all the same. The sub-sort is a key of the update groups
 * and decides which attributes pass in both directions: per active family
 * the peer moves to its update group and its routes go out again, and its
 * inbound policy runs again. The session stays.
 */
static void oad_apply(const struct neighbor_want *want)
{
	struct peer *peer = want->peer;
	afi_t afi;
	safi_t safi;

	if (!oad_differs(peer, want))
		return;
	peer_sort(peer);
	if (want->oad)
		bgp_neighbor_oad_set(peer);
	else
		bgp_neighbor_oad_unset(peer);
	if (oad_differs(peer, want)) {
		zlog_err("BGP model: neighbor %s: %s was not applied (the session is not external)",
			 want->address, OAD);
		return;
	}
	FOREACH_AFI_SAFI (afi, safi) {
		if (!peer->afc[afi][safi] || !peer_af_find(peer, afi, safi))
			continue;
		peer_on_policy_change(peer, afi, safi, 1);
		peer_on_policy_change(peer, afi, safi, 0);
	}
}

/* The plain rows of the capability and identity leaves: on/off, the description, the sub-sort. */
static void capability_plain_apply(const struct neighbor_want *want)
{
	struct peer *peer = want->peer;
	const struct capability_flag_row *row;
	enum bgp_cfg_result ret;
	size_t i;

	for (i = 0; i < array_size(capability_flag_rows); i++) {
		struct bgp_cfg_out out = BGP_CFG_OUT_INIT;

		row = &capability_flag_rows[i];
		if (!capability_flag_differs(peer, want, i))
			continue;
		if (want->capability_flags[i])
			ret = row->set ? row->set(peer, &out)
				       : bgp_neighbor_flag_set(peer, row->flag, &out);
		else
			ret = row->unset ? row->unset(peer, &out)
					 : bgp_neighbor_flag_unset(peer, row->flag, &out);
		applied(want->address, row->path, ret, &out);
	}
	if (!text_equal(peer->desc, want->description)) {
		if (want->description)
			bgp_neighbor_description_set(peer, want->description);
		else
			bgp_neighbor_description_unset(peer);
	}
	oad_apply(want);
}

/*
 * role, after remote-as and local-as: the sort they leave is read by
 * peer_role_set(), refreshed here from the configuration. One call with
 * the role and the strict mode, or the unset.
 */
static void role_apply(const struct neighbor_want *want)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	struct peer *peer = want->peer;

	if (!role_differs(peer, want))
		return;
	if (!want->role) {
		applied(want->address, "local-role", bgp_neighbor_role_unset(peer), &out);
		return;
	}
	peer_sort(peer);
	applied(want->address, "local-role",
		bgp_neighbor_role_set(peer, want->local_role, want->role_strict, &out), &out);
}

static bool has_flag(const struct peer *peer, uint64_t flag)
{
	return CHECK_FLAG(peer->flags, flag);
}

/* TTL: the configured hop count of ebgp-multihop, 0 for none (never peer->ttl: bgpd derives it). */
static int multihop_of(const struct peer *peer)
{
	return has_flag(peer, PEER_FLAG_EBGP_MULTIHOP) ? peer->cfg_ttl : 0;
}

static bool ttl_differs(const struct peer *peer, const struct neighbor_want *want)
{
	return multihop_of(peer) != want->multihop || peer->gtsm_hops != want->gtsm;
}

/* The TTL that peer_ttl_update() derives from the two hop counts. */
static int ttl_derived(const struct peer *peer, int multihop, int gtsm)
{
	if (peer->sort == BGP_PEER_IBGP || gtsm != BGP_GTSM_HOPS_DISABLED)
		return MAXTTL;
	return multihop ? multihop : BGP_DEFAULT_TTL;
}

/* One step of ttl_apply(): whether it changes the TTL, which resets the session. */
static bool ttl_step(int *ttl, int next)
{
	bool changed = *ttl != next;

	*ttl = next;
	return changed;
}

/*
 * The plan of TTL: the steps of ttl_apply() one by one, with the TTL each setter
 * leaves. A step that changes it resets the session (peer_ttl_apply(), of
 * peer_cfg_ttl_set() for ebgp-multihop and of peer_gtsm_hops_write() for
 * ttl-security, the same for a neighbor on an address and on an
 * interface), so a move from one arm to the other that passes a TTL of 1
 * resets it also where it ends at the TTL it began with. An internal peer
 * keeps MAXTTL and gets no reset from any step (ttl-security only sets
 * the socket's minimum there), and neither does a change of ttl-security
 * that keeps it on.
 */
static void ttl_plan(const struct peer *peer, const struct neighbor_want *want,
		     struct neighbor_plan *plan)
{
	int multihop = multihop_of(peer), gtsm = peer->gtsm_hops;
	int ttl = ttl_derived(peer, multihop, gtsm);
	bool reset = false;

	if (!ttl_differs(peer, want) || peer->sort == BGP_PEER_IBGP)
		return;
	if (gtsm && !want->gtsm) {
		gtsm = BGP_GTSM_HOPS_DISABLED;
		reset |= ttl_step(&ttl, ttl_derived(peer, multihop, gtsm));
	}
	if (multihop && !want->multihop) {
		multihop = 0;
		reset |= ttl_step(&ttl, ttl_derived(peer, multihop, gtsm));
	}
	if (want->multihop && multihop != want->multihop) {
		multihop = want->multihop;
		reset |= ttl_step(&ttl, ttl_derived(peer, multihop, gtsm));
	}
	if (want->gtsm && !gtsm)
		reset |= ttl_step(&ttl, ttl_derived(peer, multihop, want->gtsm));
	if (reset)
		plan_raise(plan, BGP_SESSION_RESET, PEER_DOWN_MULTIHOP_CHANGE, NULL);
}

/* source: the source peer holds (update_source or update_if, with the flag). */
static bool source_differs(const struct peer *peer, const struct neighbor_want *want)
{
	if (want->source_addr_set)
		return !peer->update_source ||
		       sockunion_cmp(peer->update_source, &want->source_addr) != 0;
	if (want->source_if)
		return !peer->update_if || strcmp(peer->update_if, want->source_if) != 0;
	return has_flag(peer, PEER_FLAG_UPDATE_SOURCE);
}

/* BFD: bfd_config absent is BFD off; strict mode is the flag. */
static bool bfd_differs(const struct peer *peer, const struct neighbor_want *want)
{
	const struct bgp_neighbor_bfd *bfd = &want->bfd_config;
	bool strict = has_flag(peer, PEER_FLAG_BFD_STRICT);

	if (!want->bfd)
		return peer->bfd_config || strict;
	if (!peer->bfd_config)
		return true;
	return peer->bfd_config->detection_multiplier != bfd->detect_multiplier ||
	       peer->bfd_config->set != bfd->set || peer->bfd_config->min_rx != bfd->min_rx ||
	       peer->bfd_config->min_tx != bfd->min_tx || peer->bfd_config->cbit != bfd->cbit ||
	       strict != bfd->strict || peer->bfd_config->hold_time != bfd->hold_time ||
	       strcmp(peer->bfd_config->profile, bfd->profile) != 0;
}

/* password: the stored key; whether it is installed is the other half (md5_installed). */
static bool password_differs(const struct peer *peer, const struct neighbor_want *want)
{
	return !text_equal(peer->password, want->password);
}

/*
 * RTT shutdown: the configured threshold and count with their flag, never the
 * latch of a trip (PEER_STATUS_RTT_SHUTDOWN) nor what a session counted.
 */
static bool rtt_differs(const struct peer *peer, const struct neighbor_want *want)
{
	bool on = has_flag(peer, PEER_FLAG_RTT_SHUTDOWN);

	if (on != (want->rtt != 0))
		return true;
	return on &&
	       (peer->rtt_expected != want->rtt || peer->rtt_keepalive_conf != want->rtt_count);
}

/* The plain rows of the transport leaves: a flag, and the value it holds where it is set. */
static bool port_differs(const struct peer *peer, const struct neighbor_want *want)
{
	return has_flag(peer, PEER_FLAG_PORT) != want->port_set ||
	       (want->port_set && peer->port != want->port);
}

static bool tcp_mss_differs(const struct peer *peer, const struct neighbor_want *want)
{
	return has_flag(peer, PEER_FLAG_TCP_MSS) != want->tcp_mss_set ||
	       (want->tcp_mss_set && peer->tcp_mss != want->tcp_mss);
}

static bool delay_open_differs(const struct peer *peer, const struct neighbor_want *want)
{
	return has_flag(peer, PEER_FLAG_TIMER_DELAYOPEN) != want->delay_open_set ||
	       (want->delay_open_set && peer->delayopen != want->delay_open);
}

/* The configured interval and its flag, not v_routeadv (the one in use). */
static bool routeadv_differs(const struct peer *peer, const struct neighbor_want *want)
{
	return has_flag(peer, PEER_FLAG_ROUTEADV) != want->routeadv_set ||
	       (want->routeadv_set && peer->routeadv != want->routeadv);
}

/*
 * The plan of the transport leaves, in the order of the owners: the plain
 * rows whose flag resets (peer_flag_action_list: the port flag,
 * ip-transparent, connected-check; a new port under a set flag is no
 * change of the flag and takes effect at the next connection, as in
 * classic), TTL, source (each source setter tells or resets the session),
 * password (a stored change does, an install of the same key does not).
 * BFD and RTT shutdown act on no session:
 * BFD is handed to bfdd, and a change of the RTT setting releases a trip,
 * whose start is no action of the hold (peer_rtt_shutdown_release()).
 * tcp-mss, bind-interface, delay-open and advertisement-interval count
 * from the next connection or UPDATE on.
 */
static void transport_plan(const struct peer *peer, const struct neighbor_want *want,
			   struct neighbor_plan *plan)
{
	if (has_flag(peer, PEER_FLAG_PORT) != want->port_set)
		plan_raise(plan, BGP_SESSION_RESET, PEER_DOWN_NONE, NULL);
	if (has_flag(peer, PEER_FLAG_IP_TRANSPARENT) != want->ip_transparent)
		plan_raise(plan, BGP_SESSION_RESET, PEER_DOWN_NONE, NULL);
	if (has_flag(peer, PEER_FLAG_DISABLE_CONNECTED_CHECK) == want->connected_check)
		plan_raise(plan, BGP_SESSION_RESET, PEER_DOWN_MULTIHOP_CHANGE, NULL);
	ttl_plan(peer, want, plan);
	if (source_differs(peer, want))
		plan_raise(plan, BGP_SESSION_RESET, PEER_DOWN_UPDATE_SOURCE_CHANGE, NULL);
	if (password_differs(peer, want))
		plan_raise(plan, BGP_SESSION_RESET, PEER_DOWN_PASSWORD_CHANGE, NULL);
}

/*
 * The plain rows of the transport leaves, each by its setter pair. The removal of the
 * port is peer_port_unset(): the classic removal sets the flag again
 * (bgp_neighbor_port_unset()).
 */
static void transport_plain_apply(const struct neighbor_want *want)
{
	struct peer *peer = want->peer;
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;

	if (port_differs(peer, want)) {
		if (want->port_set)
			applied(want->address, "transport/remote-port",
				bgp_neighbor_port_set(peer, want->port), &out);
		else
			peer_port_unset(peer);
	}
	if (!text_equal(peer->ifname, want->bind_if)) {
		applied(want->address, "transport/bind-interface",
			want->bind_if ? bgp_neighbor_ifname_set(peer, want->bind_if)
				      : bgp_neighbor_ifname_unset(peer),
			&out);
	}
	if (tcp_mss_differs(peer, want)) {
		applied(want->address, "transport/tcp-mss",
			want->tcp_mss_set ? bgp_neighbor_tcp_mss_set(peer, want->tcp_mss)
					  : bgp_neighbor_tcp_mss_unset(peer),
			&out);
	}
	if (has_flag(peer, PEER_FLAG_IP_TRANSPARENT) != want->ip_transparent) {
		applied(want->address, "transport/ip-transparent",
			want->ip_transparent ? bgp_neighbor_ip_transparent_set(peer, &out)
					     : bgp_neighbor_ip_transparent_unset(peer, &out),
			&out);
	}
	/* connected-check true is the flag that disables it unset */
	if (has_flag(peer, PEER_FLAG_DISABLE_CONNECTED_CHECK) == want->connected_check) {
		applied(want->address, "connected-check",
			want->connected_check
				? bgp_neighbor_flag_unset(peer, PEER_FLAG_DISABLE_CONNECTED_CHECK,
							  &out)
				: bgp_neighbor_flag_set(peer, PEER_FLAG_DISABLE_CONNECTED_CHECK,
							&out),
			&out);
	}
	if (delay_open_differs(peer, want)) {
		applied(want->address, "timers/delay-open",
			want->delay_open_set
				? bgp_neighbor_timers_delayopen_set(peer, want->delay_open)
				: bgp_neighbor_timers_delayopen_unset(peer),
			&out);
	}
	if (routeadv_differs(peer, want)) {
		applied(want->address, "timers/advertisement-interval",
			want->routeadv_set
				? bgp_neighbor_advertise_interval_set(peer, want->routeadv, &out)
				: bgp_neighbor_advertise_interval_unset(peer, &out),
			&out);
	}
}

/*
 * TTL, after remote-as and local-as: the old arm goes first, then the new
 * one comes (each setter refuses beside the other). The ttl-security setters read
 * the cached sort, refreshed here from the configuration as for role.
 */
static void ttl_apply(const struct neighbor_want *want)
{
	struct peer *peer = want->peer;
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;

	if (!ttl_differs(peer, want))
		return;
	peer_sort(peer);
	if (peer->gtsm_hops && !want->gtsm)
		applied(want->address, "ttl-security-hops",
			bgp_neighbor_ttl_security_unset(peer, &out), &out);
	if (multihop_of(peer) && !want->multihop) {
		applied(want->address, "ebgp-multihop",
			bgp_neighbor_ebgp_multihop_unset(peer, &out), &out);
	}
	if (want->multihop && multihop_of(peer) != want->multihop) {
		applied(want->address, "ebgp-multihop",
			bgp_neighbor_ebgp_multihop_set(peer, want->multihop, &out), &out);
	}
	if (want->gtsm && peer->gtsm_hops != want->gtsm) {
		applied(want->address, "ttl-security-hops",
			bgp_neighbor_ttl_security_set(peer, want->gtsm, &out), &out);
	}
}

/* source: one call; the setter of a kind drops the other kind. */
static void source_apply(const struct neighbor_want *want)
{
	struct peer *peer = want->peer;
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	enum bgp_cfg_result ret;

	if (!source_differs(peer, want))
		return;
	if (want->source_addr_set)
		ret = bgp_neighbor_update_source_addr_set(peer, want->source_addr);
	else if (want->source_if)
		ret = bgp_neighbor_update_source_if_set(peer, want->source_if);
	else
		ret = bgp_neighbor_update_source_unset(peer);
	applied(want->address, "transport/source", ret, &out);
}

/*
 * BFD: the whole configuration in one call, or its removal with strict
 * mode. No option setter is called while enabled does not resolve true:
 * each of them would make the BFD configuration.
 */
static void bfd_apply(const struct neighbor_want *want)
{
	struct peer *peer = want->peer;
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;

	if (!bfd_differs(peer, want))
		return;
	if (want->bfd) {
		applied(want->address, "bfd", bgp_neighbor_bfd_apply(peer, &want->bfd_config),
			&out);
		return;
	}
	applied(want->address, "bfd", bgp_neighbor_bfd_remove(peer), &out);
}

/*
 * password: a changed key by its setter, the same key not installed (a failed
 * bgp_md5_set()) by an install of its own, which the next apply tries
 * again where it fails.
 */
static void password_apply(const struct neighbor_want *want)
{
	struct peer *peer = want->peer;
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	const char *path = "tcp-md5-password";

	if (!want->password) {
		if (peer->password)
			applied(want->address, path, bgp_neighbor_password_unset(peer, &out), &out);
		return;
	}
	if (password_differs(peer, want))
		applied(want->address, path, bgp_neighbor_password_set(peer, want->password, &out),
			&out);
	else if (!peer->md5_installed)
		applied(want->address, path, bgp_neighbor_password_install(peer, &out), &out);
}

/* RTT shutdown: a setter only where a leaf changed, since each releases a trip. */
static void rtt_apply(const struct neighbor_want *want)
{
	struct peer *peer = want->peer;
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;

	if (!rtt_differs(peer, want))
		return;
	applied(want->address, "shutdown-on-high-rtt",
		want->rtt ? bgp_neighbor_shutdown_rtt_set(peer, want->rtt, want->rtt_count, &out)
			  : bgp_neighbor_shutdown_rtt_unset(peer, &out),
		&out);
}

/* attributes: a code of either list that bgpd holds and the tree does not want, or the reverse. */
static bool attributes_differ(const struct peer *peer, const struct neighbor_want *want)
{
	unsigned int code;

	for (code = 1; code <= BGP_ATTR_MAX; code++)
		if (peer->discard_attrs[code] != want->attributes[0][code] ||
		    peer->withdraw_attrs[code] != want->attributes[1][code])
			return true;
	return false;
}

/*
 * The plan of a peer from what it holds and what the tree wants, in the
 * order of the owners, before the first call of any. A peer whose
 * owners call nothing gets the plan none, so that a setter that records
 * on it is reported (bgp_session_hold.c). A peer disabled before and
 * after has no session: its plan is none, whatever else changes, and the
 * release gives it no action, keeps its last reset and leaves the cause
 * while down as its setters wrote it.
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

	/* remote-as: a session it would not accept as it is is reset (peer_as_change()) */
	if (identity_resets(peer, want))
		plan_raise(&plan, BGP_SESSION_RESET, PEER_DOWN_REMOTE_AS_CHANGE, NULL);
	local_as_plan(peer, want, &plan);
	/* group, timers and software-version: no session action */
	families_plan(peer, want, &plan);
	for (i = 0; i < array_size(flag_rows); i++)
		if (flag_rows[i].action != BGP_SESSION_NONE && flag_differs(peer, want, i))
			plan_raise(&plan, flag_rows[i].action, flag_rows[i].reason, NULL);
	/* peer_timers_connect_set() restarts a session that is not up */
	if (connect_retry_differs(peer, want) && !peer_established(peer->connection))
		plan_raise(&plan, BGP_SESSION_START, PEER_DOWN_NONE, NULL);
	/* the plain rows of the capability and identity leaves (capability match records none) */
	capability_plain_plan(peer, want, &plan);
	/* the plain rows of the other session leaves that reset (the link ids act on no session) */
	for (i = 0; i < array_size(switch_rows); i++)
		if (switch_rows[i].action != BGP_SESSION_NONE && switch_differs(peer, want, i))
			plan_raise(&plan, switch_rows[i].action, PEER_DOWN_NONE, NULL);
	/*
	 * attributes: the routes are asked for anew in every family of the session,
	 * which a peer without route refresh can do only in a new session
	 * (bgp_session_hold.c, plan_in_raise())
	 */
	if (attributes_differ(peer, want) && peer_established(peer->connection) &&
	    !CHECK_FLAG(peer->cap, PEER_CAP_REFRESH_RCV))
		plan_raise(&plan, BGP_SESSION_RESET, PEER_DOWN_CEASE_CONFIG_CHANGE, NULL);
	/* the plain row ipv6-only resets (bgp_neighbor_interface_set()) */
	if (v6only_differs(peer, want))
		plan_raise(&plan, BGP_SESSION_RESET, PEER_DOWN_V6ONLY_CHANGE, NULL);
	/*
	 * the plain rows of the transport leaves, then TTL, source, password
	 * (BFD and RTT shutdown none)
	 */
	transport_plan(peer, want, &plan);
	/* graceful restart, after TTL to RTT shutdown */
	if (gr_resets(peer, want->gr_mode))
		plan_raise(&plan, BGP_SESSION_RESET, PEER_DOWN_CAPABILITY_CHANGE, NULL);
	/* role, after graceful restart */
	role_plan(peer, want, &plan);
	/* the yield of the address resets, from no owner */
	if (want->yields)
		plan_raise(&plan, BGP_SESSION_RESET, PEER_DOWN_NBR_ADDR_HELD, NULL);
	/* admin-state */
	if (want->disabled && !admin_disabled(peer))
		plan_raise(&plan, BGP_SESSION_SHUTDOWN, PEER_DOWN_USER_SHUTDOWN, want->message);
	else if (!want->disabled && admin_disabled(peer))
		plan_raise(&plan, BGP_SESSION_START, PEER_DOWN_NONE, NULL);

	bgp_session_plan(peer, plan.action, plan.reason, plan.text);
}

/*
 * remote-as for a peer that is there: stored on a session it keeps
 * (peer_as_keep(), also of a dynamic neighbor), else one call, which is
 * peer_as_change().
 */
static void identity_apply(struct bgp *bgp, const struct neighbor_want *want)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;

	if (!identity_differs(want->peer, want))
		return;
	if (!identity_resets(want->peer, want)) {
		peer_as_keep(want->peer, want->as, want->as_type,
			     want->as_str[0] ? want->as_str : NULL);
		return;
	}
	/* the same peer_remote_as(), by the key of the kind */
	if (want->conf_if) {
		applied(want->address, "remote-as",
			bgp_neighbor_remote_as_name_set(bgp, want->conf_if, want->as, want->as_type,
							want->as_str[0] ? want->as_str : NULL,
							&out),
			&out);
		return;
	}
	applied(want->address, "remote-as",
		bgp_neighbor_remote_as_set(bgp, want->su, want->as, want->as_type,
					   want->as_str[0] ? want->as_str : NULL, &out),
		&out);
}

/* group: the swap; the update groups and the inbound policy follow, the session stays. */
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

	for (i = 0; i < BGP_MODEL_FAM_COUNT; i++) {
		afi = bgp_model_fam(i)->afi;
		safi = bgp_model_fam(i)->safi;
		if (!peer->afc[afi][safi] || want->families[i])
			continue;
		snprintfrr(path, sizeof(path), "address-family/%s/admin-state",
			   bgp_model_fam(i)->name);
		applied_code(want->address, path, peer_deactivate(peer, afi, safi));
	}
	for (i = 0; i < BGP_MODEL_FAM_COUNT; i++) {
		afi = bgp_model_fam(i)->afi;
		safi = bgp_model_fam(i)->safi;
		if (peer->afc[afi][safi] || !want->families[i])
			continue;
		snprintfrr(path, sizeof(path), "address-family/%s/admin-state",
			   bgp_model_fam(i)->name);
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

/* The setter pair of a plain row of the other session leaves, by its flag (see switch_rows[]). */
static enum bgp_cfg_result switch_call(const struct neighbor_want *want,
				       const struct switch_row *row, bool on,
				       struct bgp_cfg_out *out)
{
	struct peer *peer = want->peer;

	/* the soft clear behind it looks the neighbor up by the text, as the classic command */
	if (row->flag == PEER_FLAG_GRACEFUL_SHUTDOWN)
		return on ? bgp_neighbor_graceful_shutdown_set(peer, want->address, out)
			  : bgp_neighbor_graceful_shutdown_unset(peer, want->address, out);
	if (row->flag == PEER_FLAG_RPKI_STRICT)
		return on ? bgp_neighbor_rpki_strict_set(peer)
			  : bgp_neighbor_rpki_strict_unset(peer);
	if (row->flag == PEER_FLAG_LONESOUL)
		return on ? bgp_neighbor_solo_set(peer) : bgp_neighbor_solo_unset(peer);
	return on ? bgp_neighbor_flag_set(peer, row->flag, out)
		  : bgp_neighbor_flag_unset(peer, row->flag, out);
}

/* The plain rows of the other session leaves: one call per row whose flag or id differs. */
static void session_plain_apply(const struct neighbor_want *want)
{
	struct peer *peer = want->peer;
	size_t i;

	for (i = 0; i < array_size(switch_rows); i++) {
		struct bgp_cfg_out out = BGP_CFG_OUT_INIT;

		if (!switch_differs(peer, want, i))
			continue;
		applied(want->address, switch_rows[i].path,
			switch_call(want, &switch_rows[i], want->switches[i], &out), &out);
	}
	for (i = 0; i < array_size(link_id_rows); i++) {
		struct bgp_cfg_out out = BGP_CFG_OUT_INIT;

		if (link_id_of(peer, i) == want->link_ids[i])
			continue;
		applied(want->address, link_id_rows[i].path,
			want->link_ids[i] ? link_id_rows[i].set(peer, want->link_ids[i])
					  : link_id_rows[i].unset(peer),
			&out);
	}
}

/*
 * graceful restart: one call from any mode to any other. A set reaches its
 * mode from each of the others in one step of the state machine of the peer
 * (bgp_peer_gr_init(), bgpd.c); back to the instance's mode is the
 * removal of the mode in place.
 */
static void gr_apply(const struct neighbor_want *want)
{
	struct peer *peer = want->peer;
	enum peer_mode has = bgp_peer_gr_mode_get(peer);
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	enum bgp_cfg_result ret;

	if (has == want->gr_mode)
		return;
	if (want->gr_mode == PEER_GR)
		ret = bgp_neighbor_gr_restarter_set(peer, &out);
	else if (want->gr_mode == PEER_HELPER)
		ret = bgp_neighbor_gr_helper_set(peer, &out);
	else if (want->gr_mode == PEER_DISABLE)
		ret = bgp_neighbor_gr_disabled_set(peer, &out);
	else if (has == PEER_GR)
		ret = bgp_neighbor_gr_restarter_unset(peer, &out);
	else if (has == PEER_HELPER)
		ret = bgp_neighbor_gr_helper_unset(peer, &out);
	else
		ret = bgp_neighbor_gr_disabled_unset(peer, &out);
	applied(want->address, GR_MODE, ret, &out);
}

/* The table of struct peer that holds a list of attribute_paths[]. */
static const bool *attribute_table(const struct peer *peer, size_t list)
{
	return list == 0 ? peer->discard_attrs : peer->withdraw_attrs;
}

/*
 * One setter call of the owner of the attributes on list. The shared rules
 * refuse every code a setter passes over (bgp_model_attribute_refused()), so a text of the
 * setter is a disagreement of the two, logged as a defect.
 */
static void attributes_call(const struct neighbor_want *want, size_t list, bool set,
			    const uint8_t *codes, int count)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	struct peer *peer = want->peer;
	char text[256];

	/* each answers BGP_CFG_OK, also where it passed over a code */
	if (list == 0 && set)
		bgp_neighbor_path_attribute_discard_set(peer, codes, count, &out);
	else if (list == 0)
		bgp_neighbor_path_attribute_discard_unset(peer, codes, count, &out);
	else if (set)
		bgp_neighbor_path_attribute_treat_as_withdraw_set(peer, codes, count, &out);
	else
		bgp_neighbor_path_attribute_treat_as_withdraw_unset(peer, codes, count, &out);
	bgp_model_out_line(&out, text, sizeof(text));
	if (text[0])
		zlog_err("BGP model: neighbor %s: %s: bgpd passed over a code the shared rules took (%s)",
			 want->address, attribute_paths[list], text);
}

/*
 * attributes, after role (the setters read the sort): first the codes that
 * go, of both lists, then the codes that come, so that no code is in both
 * tables between two calls. The set takes the whole resolved list (it
 * empties its table first). The calls ask the peer for its routes anew,
 * once per family at the release of the commit's hold, after both tables
 * are final: by a ROUTE-REFRESH, else by the reset of the plan
 * (bgp_neighbor_path_attributes_modify()).
 */
static void attributes_apply(const struct neighbor_want *want)
{
	struct peer *peer = want->peer;
	uint8_t codes[BGP_ATTR_MAX];
	const bool *has, *wanted;
	unsigned int code;
	bool comes;
	size_t list;
	int count;

	for (list = 0; list < array_size(attribute_paths); list++) {
		has = attribute_table(peer, list);
		wanted = want->attributes[list];
		count = 0;
		for (code = 1; code <= BGP_ATTR_MAX; code++)
			if (has[code] && !wanted[code])
				codes[count++] = code;
		if (count)
			attributes_call(want, list, false, codes, count);
	}
	for (list = 0; list < array_size(attribute_paths); list++) {
		has = attribute_table(peer, list);
		wanted = want->attributes[list];
		count = 0;
		comes = false;
		for (code = 1; code <= BGP_ATTR_MAX; code++) {
			if (!wanted[code])
				continue;
			codes[count++] = code;
			comes = comes || !has[code];
		}
		if (comes)
			attributes_call(want, list, true, codes, count);
	}
}

/*
 * The owners of one peer of either kind in their order: remote-as,
 * local-as, group, families, timers, software-version, capability
 * match, plain rows, TTL, source, BFD, password, RTT shutdown, graceful
 * restart, role, attributes, the families' settings, admin-state.
 */
static void neighbor_owners_apply(struct bgp *bgp, const struct neighbor_want *want)
{
	identity_apply(bgp, want);
	local_as_apply(want);
	membership_apply(bgp, want);
	families_apply(want);
	timers_apply(want);
	soft_version_apply(want);
	capability_match_apply(want);
	plain_apply(want);
	capability_plain_apply(want);
	session_plain_apply(want);
	v6only_apply(bgp, want);
	/* the plain rows of the transport leaves, TTL, source, BFD, password, RTT shutdown */
	transport_plain_apply(want);
	ttl_apply(want);
	source_apply(want);
	bfd_apply(want);
	password_apply(want);
	rtt_apply(want);
	/* graceful restart, after TTL to RTT shutdown */
	gr_apply(want);
	/* role, after graceful restart */
	role_apply(want);
	/* attributes, after role */
	attributes_apply(want);
	/* the families' settings: the sort is final after remote-as, local-as, the instance rows */
	bgp_model_neighbor_af_apply(want->peer, &want->layers, want->address);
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

	/*
	 * An interface neighbor: made on its interface with ipv6-only, the
	 * router advertisements requested where the interface is there, and
	 * extended next hop on, its value where no layer writes it
	 * (bgp_model_extended_next_hop_unset()).
	 */
	if (want->conf_if) {
		ret = bgp_neighbor_interface_set(bgp, want->conf_if, want->v6only, NULL, want->as,
						 want->as_type,
						 want->as_str[0] ? want->as_str : NULL, &out);
		applied(want->address, "remote-as", ret, &out);
		want->peer = ret == BGP_CFG_OK ? peer_lookup_by_conf_if(bgp, want->conf_if) : NULL;
		if (want->peer)
			neighbor_plan_write(want);
		return;
	}
	ret = bgp_neighbor_remote_as_set(bgp, want->su, want->as, want->as_type,
					 want->as_str[0] ? want->as_str : NULL, &out);
	applied(want->address, "remote-as", ret, &out);
	want->peer = ret == BGP_CFG_OK ? peer_lookup_address(bgp, &want->su) : NULL;
	if (want->peer)
		neighbor_plan_write(want);
}

/* The memberships of the tree's groups that bgp does not have yet. */
static void memberships_make(struct bgp *bgp, const struct lyd_node *inst)
{
	const struct lyd_node *entry;
	const char *name;

	LY_LIST_FOR (lyd_child(inst), entry) {
		if (!is_named(entry, "group"))
			continue;
		name = yang_dnode_get_string(entry, "name");
		if (!bgp_membership_lookup(bgp, name))
			bgp_membership_new(bgp, name);
	}
}

/* The memberships whose group the tree no longer has: no member is left in them. */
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

/* The identity of a configured peer the tree lacks: its kind and key. */
struct neighbor_gone {
	union sockunion su;
	/* the interface of a neighbor on an interface, NULL for an address neighbor */
	char *conf_if;
};

static void neighbor_gone_take(struct neighbor_gone *gone, const struct peer *peer)
{
	gone->su = peer->connection->su;
	gone->conf_if = peer->conf_if ? XSTRDUP(MTYPE_BGP_MODEL_NEIGHBOR, peer->conf_if) : NULL;
}

/*
 * The removal of one, looked up again by its key: an interface neighbor by
 * its interface (the router advertisements are given up), an address
 * neighbor by its address, never the neighbor on an interface that derived
 * it.
 */
static void neighbor_remove(struct bgp *bgp, const struct neighbor_gone *gone)
{
	struct bgp_cfg_out out = BGP_CFG_OUT_INIT;
	char address[SU_ADDRSTRLEN];

	if (gone->conf_if) {
		applied(gone->conf_if, "its removal",
			bgp_neighbor_interface_unset(bgp, gone->conf_if, &out), &out);
		return;
	}
	sockunion2str(&gone->su, address, sizeof(address));
	applied(address, "its removal", bgp_neighbor_address_unset(bgp, gone->su, &out), &out);
}

/*
 * families in pass R: the families the tree turns off,
 * before the instance rows and before any activation of the commit, so that
 * a family's settings are never applied to a family that goes, and unicast
 * and labeled unicast never meet. Planned first with what families_plan()
 * names for the deactivations alone (no family comes here); the
 * activations and their plan stay in pass I (neighbor_plan_write(),
 * families_apply(), which finds these done).
 */
static void families_release(const struct neighbor_want *want)
{
	struct neighbor_plan plan = { .action = BGP_SESSION_NONE, .reason = PEER_DOWN_NONE };
	struct peer *peer = want->peer;
	struct neighbor_want off = *want;
	char path[128];
	afi_t afi;
	safi_t safi;
	size_t i;

	for (i = 0; i < BGP_MODEL_FAM_COUNT; i++)
		if (!peer->afc[bgp_model_fam(i)->afi][bgp_model_fam(i)->safi])
			off.families[i] = false;
	families_plan(peer, &off, &plan);
	if (plan.action != BGP_SESSION_NONE)
		bgp_session_plan(peer, plan.action, plan.reason, plan.text);
	for (i = 0; i < BGP_MODEL_FAM_COUNT; i++) {
		afi = bgp_model_fam(i)->afi;
		safi = bgp_model_fam(i)->safi;
		if (!peer->afc[afi][safi] || want->families[i])
			continue;
		snprintfrr(path, sizeof(path), "address-family/%s/admin-state",
			   bgp_model_fam(i)->name);
		applied_code(want->address, path, peer_deactivate(peer, afi, safi));
	}
}

static const char *dynamic_want_of(const struct lyd_node *inst, struct peer *peer,
				   struct neighbor_want *want);
static bool dynamic_live(struct peer *peer);

void bgp_model_neighbors_release(struct bgp *bgp, const struct lyd_node *inst)
{
	const struct lyd_node *entry;
	struct neighbor_want want;
	struct listnode *node;
	struct peer *peer;

	assert(bgp_session_held());
	LY_LIST_FOR (lyd_child(inst), entry) {
		if (!is_named(entry, "neighbor") && !bgp_model_is_interface_neighbor(entry))
			continue;
		/* no call: the key, the peer bgpd runs for it and the layers */
		neighbor_resolve(bgp, entry, &want);
		if (want.skip || !want.peer)
			continue;
		bgp_model_neighbor_af_release(want.peer, &want.layers, want.address);
		/* the families that go, after their settings went */
		families_release(&want);
	}
	/* the dynamic neighbors that stay as their group resolves (the others go later) */
	for (ALL_LIST_ELEMENTS_RO(bgp->peer, node, peer)) {
		if (!dynamic_live(peer) || dynamic_want_of(inst, peer, &want))
			continue;
		bgp_model_neighbor_af_release(peer, &want.layers, want.address);
		families_release(&want);
	}
}

void bgp_model_neighbors_apply(struct bgp *bgp, const struct lyd_node *inst)
{
	struct neighbor_want *wants = NULL;
	struct neighbor_gone *gone = NULL;
	size_t count = 0, gone_count = 0, applied_count = 0, i;
	const struct lyd_node *entry;
	struct listnode *node;
	struct hash *wanted;
	struct peer *peer;

	assert(bgp_session_held());
	owners_check();

	/*
	 * every neighbor of both kinds resolved, no call, then the dynamic
	 * neighbors that stay (dynamics_depart() removed the others): each a
	 * member of its range's group that sets nothing itself, with its peer
	 */
	LY_LIST_FOR (lyd_child(inst), entry)
		if (is_named(entry, "neighbor") || bgp_model_is_interface_neighbor(entry))
			count++;
	for (ALL_LIST_ELEMENTS_RO(bgp->peer, node, peer))
		if (dynamic_live(peer))
			count++;
	if (count)
		wants = XCALLOC(MTYPE_BGP_MODEL_NEIGHBOR, count * sizeof(*wants));
	count = 0;
	LY_LIST_FOR (lyd_child(inst), entry)
		if (is_named(entry, "neighbor") || bgp_model_is_interface_neighbor(entry))
			neighbor_resolve(bgp, entry, &wants[count++]);
	yields_mark(bgp, wants, count);
	for (ALL_LIST_ELEMENTS_RO(bgp->peer, node, peer)) {
		if (!dynamic_live(peer))
			continue;
		if (dynamic_want_of(inst, peer, &wants[count])) {
			zlog_err("BGP model: dynamic neighbor %s: left by the removal pass, not applied",
				 peer->host);
			wants[count].peer = NULL;
			wants[count].skip = true;
		}
		count++;
	}

	/*
	 * The identities (kind and key) of the configured peers the tree lacks,
	 * before the first call: a removal also deletes a doppelganger, so the
	 * list of peers is not walked while removing. A dynamic peer is no
	 * configured neighbor: its wants are its own.
	 */
	if (listcount(bgp->peer))
		gone = XCALLOC(MTYPE_BGP_MODEL_NEIGHBOR, listcount(bgp->peer) * sizeof(*gone));
	wanted = wanted_peers(wants, count);
	for (ALL_LIST_ELEMENTS_RO(bgp->peer, node, peer))
		if (peer_is_config_node(peer) && !peer_dynamic_neighbor(peer) &&
		    !hash_lookup(wanted, peer))
			neighbor_gone_take(&gone[gone_count++], peer);
	hash_clean_and_free(&wanted, NULL);

	/* the plans of the peers that stay, before any call */
	for (i = 0; i < count; i++)
		if (!wants[i].skip && wants[i].peer)
			neighbor_plan_write(&wants[i]);

	/* (1) removal, each looked up again by its kind, with its doppelganger */
	for (i = 0; i < gone_count; i++)
		neighbor_remove(bgp, &gone[i]);

	/*
	 * (2) the missing ones, the address neighbors first: an interface
	 * neighbor made in the same apply finds their addresses held, then (3)
	 * the owners
	 */
	memberships_make(bgp, inst);
	for (i = 0; i < count; i++)
		if (!wants[i].skip && !wants[i].peer && !wants[i].conf_if)
			neighbor_make(bgp, &wants[i]);
	for (i = 0; i < count; i++)
		if (!wants[i].skip && !wants[i].peer && wants[i].conf_if)
			neighbor_make(bgp, &wants[i]);
	for (i = 0; i < count; i++) {
		if (wants[i].skip || !wants[i].peer)
			continue;
		neighbor_owners_apply(bgp, &wants[i]);
		applied_count++;
	}
	memberships_end(bgp, inst);

	for (i = 0; i < gone_count; i++)
		XFREE(MTYPE_BGP_MODEL_NEIGHBOR, gone[i].conf_if);
	XFREE(MTYPE_BGP_MODEL_NEIGHBOR, gone);
	XFREE(MTYPE_BGP_MODEL_NEIGHBOR, wants);

	/* what the walk did; its cost, the release included, is logged by the finish */
	zlog_debug("BGP model: %zu neighbors applied, %zu removed", applied_count, gone_count);
}

/*
 * The ranges of dynamic neighbors.
 */

/* The range entries of inst (below dynamic-neighbors), one after the other; NULL: none more. */
static const struct lyd_node *range_next(const struct lyd_node *inst, const struct lyd_node *at)
{
	const struct lyd_node *dynamic;

	if (!at) {
		dynamic = yang_dnode_get(inst, "dynamic-neighbors");
		at = dynamic ? lyd_child(dynamic) : NULL;
	} else
		at = at->next;
	for (; at; at = at->next)
		if (is_named(at, "range"))
			return at;
	return NULL;
}

/* The prefix of a range entry, masked. */
static void range_prefix(const struct lyd_node *range, struct prefix *prefix)
{
	yang_dnode_get_prefix(prefix, range, "prefix");
	apply_mask(prefix);
}

/* The range entry of inst with prefix, NULL where the tree has none. */
static const struct lyd_node *range_entry(const struct lyd_node *inst, const struct prefix *prefix)
{
	const struct lyd_node *range;
	struct prefix p;

	for (range = range_next(inst, NULL); range; range = range_next(inst, range)) {
		range_prefix(range, &p);
		if (prefix_same(&p, prefix))
			return range;
	}
	return NULL;
}

/*
 * The layers a dynamic neighbor of the group name of inst resolves
 * over: no own entry, the group, neighbor-defaults. false where the tree
 * has no such group (the leafref of a range refuses that).
 */
static bool range_layers(const struct lyd_node *inst, const char *name,
			 struct bgp_model_layers *layers)
{
	layers->own = NULL;
	layers->group = bgp_model_peer_group(inst, name);
	layers->defaults = yang_dnode_get(inst, "neighbor-defaults");
	return layers->group != NULL;
}

/*
 * The table of ranges of bgp (bgp_listen_range.h) as inst says: an entry
 * the tree lacks or gives to another group goes (a move is a removal
 * and an add), an entry of the tree comes with the password its group
 * resolves, a changed password of a group changes the keys of all its
 * entries; the limit is the tree's maximum. The dynamic neighbors are not the table's: the apply decides
 * their fate (dynamics_depart()).
 */
static void ranges_apply(struct bgp *bgp, const struct lyd_node *inst)
{
	const struct bgp_listen_range *entry;
	struct bgp_listen_range *range;
	struct bgp_model_layers layers;
	const struct lyd_node *node;
	struct listnode *lnode, *nnode;
	const char *group, *password;
	struct prefix prefix;
	char *copy;
	int ret;

	for (ALL_LIST_ELEMENTS(bgp->listen_ranges, lnode, nnode, range)) {
		node = range_entry(inst, &range->prefix);
		if (node && !strcmp(yang_dnode_get_string(node, "group"), range->group))
			continue;
		prefix = range->prefix;
		copy = XSTRDUP(MTYPE_BGP_MODEL_NEIGHBOR, range->group);
		(void)bgp_listen_range_del(bgp, &prefix, copy);
		XFREE(MTYPE_BGP_MODEL_NEIGHBOR, copy);
	}

	for (node = range_next(inst, NULL); node; node = range_next(inst, node)) {
		range_prefix(node, &prefix);
		group = yang_dnode_get_string(node, "group");
		if (!range_layers(inst, group, &layers)) {
			zlog_err("BGP model: range %pFX: no group %s, not applied", &prefix, group);
			continue;
		}
		password = bgp_model_inherited_string(&layers, "tcp-md5-password", NULL);
		entry = bgp_listen_range_find(bgp, &prefix);
		if (!entry) {
			ret = bgp_listen_range_add(bgp, &prefix, group, password);
			if (ret)
				zlog_err("BGP model: range %pFX: refused by bgpd (%d), not applied",
					 &prefix, ret);
			continue;
		}
		if (!text_equal(entry->password, password))
			bgp_listen_range_password_set(bgp, group, password);
	}
	/* a key a listen socket refused at an earlier commit is tried again */
	(void)bgp_md5_sync(bgp);

	node = yang_dnode_get(inst, "dynamic-neighbors/maximum");
	bgp->dynamic_neighbors_limit = node ? yang_dnode_get_uint16(node, NULL)
					    : BGP_DYNAMIC_NEIGHBORS_LIMIT_DEFAULT;
}

/*
 * The want of a dynamic neighbor at address su of the group group of
 * inst: its key, its layers (range_layers()) and its values. false where
 * the tree has no such group or the shared rules should have refused it
 * (logged).
 */
static bool dynamic_resolve(const struct lyd_node *inst, const char *group,
			    const union sockunion *su, const char *address,
			    struct neighbor_want *want)
{
	memset(want, 0, sizeof(*want));
	want->su = *su;
	want->address = address;
	if (!range_layers(inst, group, &want->layers))
		return false;
	want->group = yang_dnode_get_string(want->layers.group, "name");
	want_resolve(want->layers.group, want);
	return !want->skip;
}

/* Whether want enables a family. */
static bool want_has_family(const struct neighbor_want *want)
{
	size_t i;

	for (i = 0; i < BGP_MODEL_FAM_COUNT; i++)
		if (want->families[i])
			return true;
	return false;
}

/* The range entry of inst whose prefix holds host, NULL where none does. */
static const struct lyd_node *range_covering(const struct lyd_node *inst, const struct prefix *host)
{
	const struct lyd_node *range;
	struct prefix p;

	for (range = range_next(inst, NULL); range; range = range_next(inst, range)) {
		range_prefix(range, &p);
		if (p.family == host->family && prefix_match(&p, host))
			return range;
	}
	return NULL;
}

/*
 * The want of the dynamic neighbor peer of the tree inst into want, as a
 * member of the group of the range that covers it (another group than its
 * membership is a move). NULL where it stays one, else why the tree no
 * longer has it: no range covers its address, its group does not resolve,
 * or its remote-as resolves to one its session would not be accepted
 * under as it is (its next connection is made with the new one).
 */
static const char *dynamic_want_of(const struct lyd_node *inst, struct peer *peer,
				   struct neighbor_want *want)
{
	const struct lyd_node *range;
	const char *group;
	struct prefix host;

	if (!sockunion2hostprefix(&peer->connection->su, &host))
		return "it has no address";
	range = range_covering(inst, &host);
	if (!range)
		return "no range covers its address";
	/* a range of another group moves it, as a configured neighbor (membership_apply()) */
	group = yang_dnode_get_string(range, "group");
	if (!dynamic_resolve(inst, group, &peer->connection->su, peer->host, want))
		return "its group does not resolve";
	if (identity_resets(peer, want))
		return "the remote-as of its group no longer accepts its session";
	want->peer = peer;
	return NULL;
}

/* A dynamic neighbor of the apply: one bgpd runs and has not deleted. */
static bool dynamic_live(struct peer *peer)
{
	return peer_dynamic_neighbor(peer) && peer->connection->status != Deleted;
}

/*
 * The removal of a dynamic neighbor while held: its decision is told at
 * once (the Cease "peer de-configured", bgp_session_unconfig()), then it
 * is deleted with the connection that came in beside it (the reconnect of
 * a graceful restart), which would otherwise come up without its range.
 * Its remote reconnects to what the tree says now.
 */
static void dynamic_remove(struct peer *peer, const char *why)
{
	if (bgp_debug_neighbor_events(peer))
		zlog_debug("%s: dynamic neighbor removed: %s", peer->host, why);
	(void)bgp_neighbor_delete_with_doppelganger(peer);
}

/*
 * The address the neighbor entry of bgp names or, for an interface
 * neighbor, derives now (bgp_interface_neighbor_address()). false: none.
 */
static bool neighbor_entry_address(struct bgp *bgp, const struct lyd_node *entry,
				   union sockunion *su)
{
	struct bgp_model_layers layers;
	struct interface *ifp;

	if (is_named(entry, "neighbor"))
		return str2sockunion(yang_dnode_get_string(entry, "address"), su) == 0;
	if (!bgp_model_is_interface_neighbor(entry))
		return false;
	ifp = if_lookup_by_name(yang_dnode_get_string(entry, "interface"), bgp->vrf_id);
	if (!ifp)
		return false;
	bgp_model_layers_of(entry, &layers);
	memset(su, 0, sizeof(*su));
	return bgp_interface_neighbor_address(ifp,
					      bgp_model_inherited_bool(&layers, "ipv6-only", false),
					      su);
}

/*
 * The dynamic neighbors the tree inst of bgp no longer has, before any
 * neighbor is made: the one at the address of a neighbor of inst, the
 * address an interface neighbor derives included (of bgp or of an instance
 * sharing its addresses: a configured neighbor wins), then each one
 * dynamic_want_of() lets go.
 */
static void dynamics_depart(struct bgp *bgp, const struct lyd_node *inst)
{
	struct {
		struct peer *peer;
		const char *why;
	} *going = NULL;
	size_t going_count = 0, i;
	const struct lyd_node *entry;
	struct neighbor_want want;
	struct listnode *node;
	union sockunion su;
	struct peer *peer;
	const char *why;

	LY_LIST_FOR (lyd_child(inst), entry) {
		if (!neighbor_entry_address(bgp, entry, &su))
			continue;
		peer = peer_lookup_shared(bgp, &su);
		if (peer && dynamic_live(peer))
			dynamic_remove(peer, "a configured neighbor takes its address");
	}
	/*
	 * all decided before any goes: a removal also deletes the reconnect
	 * beside its neighbor, which can be the next peer of the list
	 */
	if (listcount(bgp->peer))
		going = XCALLOC(MTYPE_BGP_MODEL_NEIGHBOR, listcount(bgp->peer) * sizeof(*going));
	for (ALL_LIST_ELEMENTS_RO(bgp->peer, node, peer)) {
		if (!dynamic_live(peer))
			continue;
		why = dynamic_want_of(inst, peer, &want);
		if (why) {
			going[going_count].peer = peer_lock(peer);
			going[going_count++].why = why;
		}
	}
	for (i = 0; i < going_count; i++) {
		if (dynamic_live(going[i].peer))
			dynamic_remove(going[i].peer, going[i].why);
		peer_unlock(going[i].peer);
	}
	XFREE(MTYPE_BGP_MODEL_NEIGHBOR, going);
}

struct peer *bgp_model_dynamic_neighbor_make(struct bgp *bgp, const char *group,
					     union sockunion *su)
{
	const struct lyd_node *inst;
	struct neighbor_want want;
	char address[SU_ADDRSTRLEN];
	struct peer *peer;

	inst = running_config->dnode ? bgp_model_instance_node(running_config->dnode, bgp) : NULL;
	if (!inst)
		return NULL;
	sockunion2str(su, address, sizeof(address));
	if (!dynamic_resolve(inst, group, su, address, &want))
		return NULL;
	/* as a configured neighbor's connection is refused (bgp_accept()) */
	if (want.disabled || CHECK_FLAG(bgp->flags, BGP_FLAG_SHUTDOWN) || !want_has_family(&want)) {
		if (bgp_debug_neighbor_events(NULL))
			zlog_debug("Dynamic Neighbor %s rejected - group %s is disabled or has no family",
				   address, group);
		return NULL;
	}

	peer = peer_create(su, NULL, bgp, want.as, want.as_type, NULL, true,
			   want.as_str[0] ? want.as_str : NULL, CONNECTION_INCOMING);
	if (!peer)
		return NULL;
	SET_FLAG(peer->flags, PEER_FLAG_DYNAMIC_NEIGHBOR);
	want.peer = peer;
	/* its owners as for a configured neighbor; it has no session to act on yet */
	bgp_session_hold_new(peer);
	neighbor_owners_apply(bgp, &want);
	bgp_session_release();
	/* never reset: the cause peer_create() gave only while it has no family */
	if (peer_active(peer->connection) == BGP_PEER_ACTIVE)
		peer->last_reset = PEER_DOWN_NONE;
	return peer;
}

void bgp_model_neighbors_depart(struct bgp *bgp, const struct lyd_node *inst)
{
	struct neighbor_gone *gone = NULL;
	size_t gone_count = 0, i;
	const struct lyd_node *entry;
	struct neighbor_want key;
	struct listnode *node;
	struct hash *wanted;
	struct peer *peer;

	assert(bgp_session_held());

	/*
	 * the ranges first, then the dynamic neighbors the tree no longer has,
	 * then the listener, which counts the dynamic neighbors that stay
	 */
	ranges_apply(bgp, inst);
	dynamics_depart(bgp, inst);
	(void)bgp_listen_follow(bgp, BGP_CFG_OK);

	/* the peers the tree's entries name by their key, no call */
	wanted = hash_create(peer_key, peer_same, "BGP model kept peers");
	LY_LIST_FOR (lyd_child(inst), entry) {
		if (!is_named(entry, "neighbor") && !bgp_model_is_interface_neighbor(entry))
			continue;
		memset(&key, 0, sizeof(key));
		/* a key that is refused keeps its peer, as in the apply */
		(void)neighbor_key(bgp, entry, &key);
		if (key.peer)
			(void)hash_get(wanted, key.peer, hash_alloc_intern);
	}

	/* the identities first, as in the apply: a removal deletes a doppelganger too */
	if (listcount(bgp->peer))
		gone = XCALLOC(MTYPE_BGP_MODEL_NEIGHBOR, listcount(bgp->peer) * sizeof(*gone));
	for (ALL_LIST_ELEMENTS_RO(bgp->peer, node, peer))
		if (peer_is_config_node(peer) && !peer_dynamic_neighbor(peer) &&
		    !hash_lookup(wanted, peer))
			neighbor_gone_take(&gone[gone_count++], peer);
	hash_clean_and_free(&wanted, NULL);

	for (i = 0; i < gone_count; i++) {
		neighbor_remove(bgp, &gone[i]);
		XFREE(MTYPE_BGP_MODEL_NEIGHBOR, gone[i].conf_if);
	}
	XFREE(MTYPE_BGP_MODEL_NEIGHBOR, gone);
	if (gone_count)
		zlog_debug("BGP model: %zu neighbors removed before any is made", gone_count);
}
