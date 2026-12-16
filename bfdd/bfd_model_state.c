// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * bfdd's operational state of the BFD model (frr-bfd): the list session,
 * every session of bfdd keyed by its local discriminator.
 *
 * A query walks the sessions in the order of their local discriminator
 * and may yield between two entries. The list entry the walk holds is not
 * the session but its state read at one instant (struct
 * bfd_session_state): a session that ends while the walk waits leaves no
 * pointer behind. The walk goes on from the discriminator of the last
 * entry (bfd_id_next()), so the sessions that remain are neither skipped
 * nor given twice, and one that came in meanwhile is given where its
 * discriminator puts it.
 *
 * The walk's list entry is one buffer: an entry is read into it by the
 * call that returns it (get_next, lookup_entry, lookup_next), and a walk
 * that resumes after a yield reads its entry again by key before it goes
 * on, so two walks that interleave each read their own entry first.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "northbound.h"
#include "printfrr.h"
#include "yang.h"

#include "bfd.h"
#include "bfd_model.h"

/* the entry the walk holds */
static struct bfd_session_snapshot walk_entry;

/*
 * The entry of bs, NULL for none. An offloaded session's counters are
 * the data plane's: asked for first, as the show of the counters does.
 */
static const struct bfd_session_snapshot *walk_read(struct bfd_session *bs)
{
	if (!bs)
		return NULL;
	if (bfd_dplane_update_session_counters(bs) == -1)
		zlog_debug("frr-bfd: %s: the data plane gave no counters", bs_to_string(bs));
	bfd_session_snapshot(bs, &walk_entry);
	return &walk_entry;
}

static uint32_t key_discr(const struct yang_list_keys *keys)
{
	return strtoul(keys->key[0], NULL, 10);
}

const void *bfd_model_session_get_next(struct nb_cb_get_next_args *args)
{
	const struct bfd_session_snapshot *last = args->list_entry;

	return walk_read(bfd_id_next(last ? last->entry.local_discr : 0));
}

int bfd_model_session_get_keys(struct nb_cb_get_keys_args *args)
{
	const struct bfd_session_snapshot *st = args->list_entry;

	args->keys->num = 1;
	snprintfrr(args->keys->key[0], sizeof(args->keys->key[0]), "%u", st->entry.local_discr);
	return NB_OK;
}

const void *bfd_model_session_lookup_entry(struct nb_cb_lookup_entry_args *args)
{
	return walk_read(bfd_id_lookup(key_discr(args->keys)));
}

const void *bfd_model_session_lookup_next(struct nb_cb_lookup_entry_args *args)
{
	return walk_read(bfd_id_next(key_discr(args->keys)));
}

/*
 * The leaves: the value of a leaf of an entry as text into *text, NULL
 * where the entry has none, a number's text in buf. The path is relative
 * to the list entry.
 */
typedef void (*leaf_value)(const struct bfd_state_entry *e, char *buf, size_t len,
			   const char **text);

static const char *bool_text(bool value)
{
	return value ? "true" : "false";
}

static const char *u64_text(uint64_t value, char *buf, size_t len)
{
	snprintfrr(buf, len, "%" PRIu64, value);
	return buf;
}

#define TEXT(fn, expr)                                                                            \
	static void fn(const struct bfd_state_entry *e, char *buf, size_t len, const char **text) \
	{                                                                                         \
		*text = (expr);                                                                   \
	}
#define BOOL(fn, cond, expr)	 TEXT(fn, (cond) ? bool_text(expr) : NULL)
#define NUMBER(fn, cond, expr)	 TEXT(fn, (cond) ? u64_text((expr), buf, len) : NULL)
#define INTERVAL(fn, cond, expr) TEXT(fn, (cond) ? bfd_state_ms_text((expr), buf, len) : NULL)
#define COUNTER(fn, field)	 NUMBER(fn, true, e->counters.field)

NUMBER(local_discr, true, e->local_discr)
TEXT(kind, bfd_state_kind_name(e->kind))
TEXT(l3vpn, e->l3vpn)
TEXT(vrf, e->vrf)
TEXT(address, e->peer)
TEXT(source_address, e->local)
TEXT(interface, e->ifname)
TEXT(name, e->name)
BOOL(multi_hop, true, e->multi_hop)
BOOL(configured, true, e->configured)
NUMBER(client_count, true, e->clients)
TEXT(profile, e->profile)
NUMBER(remote_discr, true, e->remote_discr)
TEXT(local_state, bfd_state_state_name(e->local_state))
TEXT(remote_state, bfd_state_state_name(e->remote_state))
TEXT(local_diag, bfd_state_diag_name(e->local_diag))
TEXT(remote_diag, bfd_state_diag_name(e->remote_diag))
NUMBER(detect_mult, e->detect_mult, e->detect_mult)
NUMBER(remote_detect_mult, true, e->remote_detect_mult)
BOOL(passive, true, e->passive)
BOOL(demand, true, e->demand)
BOOL(remote_demand, true, e->remote_demand)
BOOL(cbit, true, e->cbit)
BOOL(remote_cbit, true, e->remote_cbit)
BOOL(log_changes, true, e->log_changes)
NUMBER(min_ttl, e->has_min_ttl, e->min_ttl)
INTERVAL(desired_tx, true, e->desired_tx)
INTERVAL(required_rx, e->has_required_rx, e->required_rx)
INTERVAL(required_echo_rx, true, e->required_echo_rx)
INTERVAL(desired_echo_tx, e->has_desired_echo_tx, e->desired_echo_tx)
INTERVAL(remote_desired_tx, true, e->remote_desired_tx)
INTERVAL(remote_required_rx, true, e->remote_required_rx)
INTERVAL(remote_required_echo_rx, true, e->remote_required_echo_rx)
INTERVAL(transmit, true, e->transmit)
INTERVAL(jittered_transmit, e->has_jittered_transmit, e->jittered_transmit)
INTERVAL(receive, true, e->receive)
INTERVAL(detection_time, e->has_detection_time, e->detection_time)
INTERVAL(echo_transmit, e->echo_in_use, e->echo_transmit)
INTERVAL(echo_detection_time, e->echo_in_use, e->echo_detection_time)
TEXT(detection_mode, bfd_state_detection_name(e->detection))
INTERVAL(rtt_min, e->has_rtt, e->rtt_min)
INTERVAL(rtt_avg, e->has_rtt, e->rtt_avg)
INTERVAL(rtt_max, e->has_rtt, e->rtt_max)
TEXT(last_up, e->has_up_since && e->up_since[0] ? e->up_since : NULL)
TEXT(last_down, e->has_down_since && e->down_since[0] ? e->down_since : NULL)
TEXT(auth_chain, e->key_chain)
BOOL(auth_meticulous, e->key_chain, e->meticulous)
BOOL(auth_active, e->key_chain, e->auth_active)
TEXT(auth_type, e->auth_active ? bfd_state_auth_type_name(e->auth_type) : NULL)
COUNTER(up_count, up)
COUNTER(down_count, down)
COUNTER(control_rx, control_rx)
COUNTER(control_rx_invalid, control_rx_invalid)
COUNTER(control_tx, control_tx)
COUNTER(send_failures, send_failures)
COUNTER(echo_rx, echo_rx)
COUNTER(echo_tx, echo_tx)
COUNTER(client_notifications, client_notifications)
COUNTER(auth_failures, auth_failures)
COUNTER(auth_type_mismatches, auth_type_mismatches)
COUNTER(auth_password_mismatches, auth_password_mismatches)

static const struct {
	const char *path;
	leaf_value value;
} leaves[] = {
	{ "local-discriminator", local_discr },
	{ "kind", kind },
	{ "l3vpn", l3vpn },
	{ "vrf", vrf },
	{ "address", address },
	{ "source-address", source_address },
	{ "interface", interface },
	{ "name", name },
	{ "multi-hop", multi_hop },
	{ "configured", configured },
	{ "client-count", client_count },
	{ "profile", profile },
	{ "remote-discriminator", remote_discr },
	{ "local-state", local_state },
	{ "remote-state", remote_state },
	{ "local-diagnostic", local_diag },
	{ "remote-diagnostic", remote_diag },
	{ "detect-multiplier", detect_mult },
	{ "remote-detect-multiplier", remote_detect_mult },
	{ "passive", passive },
	{ "demand-mode", demand },
	{ "remote-demand-mode", remote_demand },
	{ "control-plane-independent", cbit },
	{ "remote-control-plane-independent", remote_cbit },
	{ "log-session-changes", log_changes },
	{ "minimum-ttl", min_ttl },
	{ "desired-transmit-interval", desired_tx },
	{ "required-receive-interval", required_rx },
	{ "required-echo-receive-interval", required_echo_rx },
	{ "desired-echo-transmit-interval", desired_echo_tx },
	{ "remote-desired-transmit-interval", remote_desired_tx },
	{ "remote-required-receive-interval", remote_required_rx },
	{ "remote-required-echo-receive-interval", remote_required_echo_rx },
	{ "transmit-interval", transmit },
	{ "jittered-transmit-interval", jittered_transmit },
	{ "receive-interval", receive },
	{ "detection-time", detection_time },
	{ "echo-transmit-interval", echo_transmit },
	{ "echo-detection-time", echo_detection_time },
	{ "detection-mode", detection_mode },
	{ "round-trip-time/minimum", rtt_min },
	{ "round-trip-time/average", rtt_avg },
	{ "round-trip-time/maximum", rtt_max },
	{ "last-up-time", last_up },
	{ "last-down-time", last_down },
	{ "authentication/key-chain", auth_chain },
	{ "authentication/meticulous", auth_meticulous },
	{ "authentication/active", auth_active },
	{ "authentication/type", auth_type },
	{ "counters/up-count", up_count },
	{ "counters/down-count", down_count },
	{ "counters/control-packets-received", control_rx },
	{ "counters/control-packets-received-invalid", control_rx_invalid },
	{ "counters/control-packets-sent", control_tx },
	{ "counters/send-failures", send_failures },
	{ "counters/echo-packets-received", echo_rx },
	{ "counters/echo-packets-sent", echo_tx },
	{ "counters/client-notifications", client_notifications },
	{ "counters/authentication-failures", auth_failures },
	{ "counters/authentication-type-mismatches", auth_type_mismatches },
	{ "counters/simple-password-mismatches", auth_password_mismatches },
};

/* The path of a leaf below the list entry: what follows "session[...]/". */
static const char *leaf_path(const char *xpath)
{
	const char *p = strstr(xpath, "/session[");

	if (!p)
		return NULL;
	p = frrstr_skip_over_char(p + strlen("/session["), ']');
	return p && *p == '/' ? p + 1 : NULL;
}

struct yang_data *bfd_model_session_leaf_get_elem(struct nb_cb_get_elem_args *args)
{
	const struct bfd_session_snapshot *st = args->list_entry;
	const char *path = leaf_path(args->xpath);
	char buf[BFD_STATE_MS_LEN];
	const char *value;
	size_t i;

	if (!path)
		return NULL;
	for (i = 0; i < array_size(leaves); i++) {
		if (strcmp(leaves[i].path, path))
			continue;
		leaves[i].value(&st->entry, buf, sizeof(buf), &value);
		return value ? yang_data_new(args->xpath, value) : NULL;
	}
	zlog_err("frr-bfd: no state of %s", args->xpath);
	return NULL;
}

/*
 * The session entries of the configuration (single-hop, multi-hop, sbfd of
 * an l3vpn) give their local discriminator. The walk reads bfdd's running
 * configuration: an entry is its node there, the parent's list entry is
 * the l3vpn's node. These lists have no lookup_next, so a walk does not
 * yield inside them and the node it holds stays.
 */
static const struct lyd_node *entry_next(const struct lyd_node *l3vpn, const struct lyd_node *last,
					 const char *list)
{
	const struct lyd_node *e;

	if (last) {
		e = last->next;
	} else {
		const struct lyd_node *bfd = l3vpn ? yang_dnode_get(l3vpn, "frr-bfd:bfd") : NULL;

		e = bfd ? lyd_child(bfd) : NULL;
	}
	for (; e; e = e->next)
		if (strmatch(e->schema->name, list))
			return e;
	return NULL;
}

static const struct lyd_node *entry_lookup(const struct lyd_node *l3vpn,
					   const struct yang_list_keys *keys, const char *list)
{
	const struct lyd_node *e;
	struct yang_list_keys have;
	uint8_t i;

	for (e = entry_next(l3vpn, NULL, list); e; e = entry_next(l3vpn, e, list)) {
		if (yang_get_node_keys(e, &have) || have.num != keys->num)
			continue;
		for (i = 0; i < keys->num; i++)
			if (strcmp(have.key[i], keys->key[i]))
				break;
		if (i == keys->num)
			return e;
	}
	return NULL;
}

#define ENTRY_LIST_CBS(id, list)                                                                  \
	const void *bfd_model_entry_get_next_##id(struct nb_cb_get_next_args *args)               \
	{                                                                                         \
		return entry_next(args->parent_list_entry, args->list_entry, list);               \
	}                                                                                         \
	const void *bfd_model_entry_lookup_##id(struct nb_cb_lookup_entry_args *args)             \
	{                                                                                         \
		return entry_lookup(args->parent_list_entry, args->keys, list);                   \
	}

ENTRY_LIST_CBS(single_hop, "single-hop")
ENTRY_LIST_CBS(multi_hop, "multi-hop")
ENTRY_LIST_CBS(sbfd, "sbfd")

int bfd_model_entry_get_keys(struct nb_cb_get_keys_args *args)
{
	return yang_get_node_keys(args->list_entry, args->keys) ? NB_ERR : NB_OK;
}

struct yang_data *bfd_model_entry_discr_get_elem(struct nb_cb_get_elem_args *args)
{
	const struct bfd_session *bs = bfd_model_entry_session(args->list_entry);

	return bs ? yang_data_new_uint32(args->xpath, bs->discrs.my_discr) : NULL;
}

struct yang_data *bfd_model_entry_no_session_get_elem(struct nb_cb_get_elem_args *args)
{
	switch (bfd_model_entry_no_session(args->list_entry)) {
	case BFD_NO_SESSION_ANOTHER_ENTRY:
		return yang_data_new_string(args->xpath, "another-entry-holds-it");
	case BFD_NO_SESSION_NONE:
		break;
	}
	return NULL;
}

#define STATE_CHANGE "/frr-bfd:session-state-change"

/* The notification of a change from old to the state of the session in st. */
static struct lyd_node *state_change_tree(const struct bfd_session_snapshot *st, uint8_t old)
{
	const struct bfd_state_entry *e = &st->entry;
	char discr[16], xpath[XPATH_MAXLEN];
	const struct {
		const char *leaf;
		const char *value;
	} fields[] = {
		{ "local-discriminator", discr },
		{ "kind", bfd_state_kind_name(e->kind) },
		{ "vrf", e->vrf },
		{ "address", e->peer },
		{ "interface", e->ifname },
		{ "name", e->name },
		{ "old-state", bfd_state_state_name(old) },
		{ "new-state", bfd_state_state_name(e->local_state) },
		{ "local-diagnostic", bfd_state_diag_name(e->local_diag) },
	};
	struct lyd_node *root = NULL;
	size_t i;

	snprintfrr(discr, sizeof(discr), "%u", e->local_discr);
	if (lyd_new_path(NULL, ly_native_ctx, STATE_CHANGE, NULL, 0, &root)) /* dflt-ok */
		return NULL;
	for (i = 0; i < array_size(fields); i++) {
		if (!fields[i].value)
			continue;
		snprintfrr(xpath, sizeof(xpath), STATE_CHANGE "/%s", fields[i].leaf);
		if (lyd_new_path(root, ly_native_ctx, xpath, fields[i].value, 0, NULL)) /* dflt-ok */
			zlog_err("frr-bfd: %s: %s not set", STATE_CHANGE, fields[i].leaf);
	}
	return root;
}

void bfd_model_state_changed(const struct bfd_session *bs, uint8_t old)
{
	struct bfd_session_snapshot st;
	struct lyd_node *root;

	if (!hook_have_hooks(nb_notification_tree_send))
		return;
	bfd_session_snapshot(bs, &st);
	root = state_change_tree(&st, old);
	if (!root) {
		zlog_err("frr-bfd: %s: no notification", STATE_CHANGE);
		return;
	}
	nb_notification_tree_send(STATE_CHANGE, root);
	lyd_free_all(root);
}

/*
 * The l3vpn entries of frr-services (zebra's module) in bfdd's running
 * configuration: the parents of the session entries, walked for their
 * local discriminators alone.
 */
static const struct lyd_node *l3vpn_next(const struct lyd_node *last)
{
	const struct lyd_node *e = NULL;

	if (last) {
		e = last->next;
	} else if (running_config->dnode) {
		const struct lyd_node *services = yang_dnode_get(running_config->dnode,
								 "/frr-services:services");

		e = services ? lyd_child(services) : NULL;
	}
	for (; e; e = e->next)
		if (strmatch(e->schema->name, "l3vpn"))
			return e;
	return NULL;
}

const void *bfd_model_l3vpn_get_next(struct nb_cb_get_next_args *args)
{
	return l3vpn_next(args->list_entry);
}

const void *bfd_model_l3vpn_lookup_entry(struct nb_cb_lookup_entry_args *args)
{
	const struct lyd_node *e;

	for (e = l3vpn_next(NULL); e; e = l3vpn_next(e))
		if (strmatch(yang_dnode_get_string(e, "name"), args->keys->key[0]))
			return e;
	return NULL;
}
