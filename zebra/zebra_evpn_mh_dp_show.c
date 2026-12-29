// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What is told of the tc filters of the Ethernet segments: whether those of a
 * segment are in force, and what the last pass of the loop saw.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/darr.h"
#include "lib/json.h"
#include "lib/monotime.h"
#include "lib/printfrr.h"
#include "lib/vrf.h"
#include "lib/vty.h"

#include "zebra/interface.h"
#include "zebra/zebra_evpn_adapter.h"
#include "zebra/zebra_evpn_es_conf.h"
#include "zebra/zebra_evpn_mh.h"
#include "zebra/zebra_evpn_mh_dp.h"
#include "zebra/zebra_evpn_mh_dp_fsm.h"
#include "zebra/zebra_evpn_teach_wire.h"

/* A time of the day with milliseconds */
#define DP_TIME_LEN 32
#define DP_WHOM_LEN (IPADDR_STRING_SIZE + 8)
/* a name, or "device" and a number */
#define DP_DEV_LEN (IFNAMSIZ + 16)

static const char *dp_time(char buf[DP_TIME_LEN], int64_t at)
{
	struct timeval tv = { .tv_sec = at / 1000000, .tv_usec = at % 1000000 };

	FMT_NSTD(snprintfrr(buf, DP_TIME_LEN, "%.3pTVMi", &tv));
	return buf;
}

static void dp_json_time(json_object *json, const char *key, int64_t at)
{
	char buf[DP_TIME_LEN];

	if (at)
		json_object_string_add(json, key, dp_time(buf, at));
	else
		json_object_object_add(json, key, NULL);
}

static const char *dp_dev_name(char buf[DP_DEV_LEN], ifindex_t ifindex)
{
	const struct zevpn_dev_record *rec = zevpn_dev_record_of(ifindex);

	if (rec)
		strlcpy(buf, rec->name, DP_DEV_LEN);
	else
		snprintfrr(buf, DP_DEV_LEN, "device %d", ifindex);
	return buf;
}

static void dp_json_dev(json_object *json, ifindex_t ifindex)
{
	const struct zevpn_dev_record *rec = zevpn_dev_record_of(ifindex);
	char dev[DP_DEV_LEN];

	json_object_string_add(json, "name", dp_dev_name(dev, ifindex));
	json_object_int_add(json, "ifindex", ifindex);
	if (rec)
		json_object_int_add(json, "incarnation", rec->incarnation);
	else
		json_object_object_add(json, "incarnation", NULL);
}

/* ---- the state of a segment ---- */

static const char *dp_state_text(enum zevpn_dp_state state)
{
	switch (state) {
	case ZEVPN_DP_IN_PROGRESS:
		return "in progress";
	case ZEVPN_DP_UNKNOWN:
		return "unknown";
	case ZEVPN_DP_NOT_ENFORCED:
		return "not enforced";
	case ZEVPN_DP_NONE:
		return "none";
	case ZEVPN_DP_ENFORCED:
		return "enforced";
	}
	return "unknown";
}

static void dp_why_text(struct fbuf *fb, const struct zevpn_dp_reason *reason)
{
	char dev[DP_DEV_LEN], at[DP_TIME_LEN];

	switch (reason->why) {
	case ZEVPN_DP_WHY_NONE:
		return;
	case ZEVPN_DP_WHY_IN_WORK:
		bprintfrr(fb, ": in work");
		break;
	case ZEVPN_DP_WHY_ERROR:
		bprintfrr(fb, ": %s", safe_strerror(reason->error));
		break;
	case ZEVPN_DP_WHY_NO_ERROR:
		bprintfrr(fb, ": no error");
		break;
	case ZEVPN_DP_WHY_PLAIN_INGRESS:
		bprintfrr(fb, ": plain ingress qdisc");
		break;
	case ZEVPN_DP_WHY_SHARED_BLOCK:
		bprintfrr(fb, ": shared block");
		break;
	case ZEVPN_DP_WHY_NO_DEVICE:
		bprintfrr(fb, ": no such device");
		break;
	case ZEVPN_DP_WHY_START:
		bprintfrr(fb, ": start");
		break;
	case ZEVPN_DP_WHY_WAITS:
		bprintfrr(fb, ": waits for %s",
			  reason->why_device ? dp_dev_name(dev, reason->why_device)
					     : "the read of the qdiscs");
		break;
	case ZEVPN_DP_WHY_NOT_KNOWN:
		bprintfrr(fb, ": bridge or mode of the device not known");
		break;
	case ZEVPN_DP_WHY_STOPS:
		bprintfrr(fb, ": nothing else stops its frames yet");
		if (reason->has_vid)
			bprintfrr(fb, ", so broadcast of VLAN %u stays closed", reason->vid);
		break;
	}
	if (reason->held_until)
		bprintfrr(fb, ", held until %s", dp_time(at, reason->held_until));
}

/* Of a peer: its broadcast comes back to the site meanwhile. Of a VLAN: that one waits. */
static void dp_whose_text(struct fbuf *fb, const struct zevpn_dp_reason *reason)
{
	if (reason->peer.ipa_type != IPADDR_NONE)
		bprintfrr(fb, " (peer %pIA)", &reason->peer);
	if (reason->has_vid && reason->why != ZEVPN_DP_WHY_STOPS)
		bprintfrr(fb, " (VLAN %u)", reason->vid);
}

static void dp_reason_text(struct fbuf *fb, const struct zevpn_dp_verdict *verdict,
			   const struct zevpn_dp_reason *reason)
{
	char name[DP_DEV_LEN], other[DP_DEV_LEN], at[DP_TIME_LEN];
	const char *dev = dp_dev_name(name, reason->device);

	switch (reason->kind) {
	case ZEVPN_DP_REASON_START:
		bprintfrr(fb, "start");
		break;
	case ZEVPN_DP_REASON_STALE:
		bprintfrr(fb, "no pass has ended since %s", dp_time(at, reason->since));
		break;
	case ZEVPN_DP_REASON_UNREADABLE:
		bprintfrr(fb, "%s cannot be read: %s", dev, safe_strerror(reason->error));
		if (reason->since)
			bprintfrr(fb, ", since %s", dp_time(at, reason->since));
		break;
	case ZEVPN_DP_REASON_QDISCS:
		bprintfrr(fb, "the qdiscs cannot be read");
		break;
	case ZEVPN_DP_REASON_VLANS_FAILED:
		bprintfrr(fb, "the VLANs of %s cannot be read", dev);
		if (reason->has_vid)
			bprintfrr(fb, ", broadcast of VLAN %u stays closed", reason->vid);
		break;
	case ZEVPN_DP_REASON_VLANS_ASKED:
		bprintfrr(fb, "the VLANs of %s are not known yet", dev);
		break;
	case ZEVPN_DP_REASON_STRAY:
		bprintfrr(fb, "an old filter at preference %u on %s stays", reason->pref, dev);
		dp_whose_text(fb, reason);
		break;
	case ZEVPN_DP_REASON_NOT_KNOWN:
		bprintfrr(fb, "%s not known yet", dev);
		break;
	case ZEVPN_DP_REASON_NOT_BRIDGED:
		bprintfrr(fb, "not bridged");
		break;
	case ZEVPN_DP_REASON_NO_VXLAN:
		bprintfrr(fb, "no VXLAN device in %s", dev);
		break;
	case ZEVPN_DP_REASON_BYPASS:
		bprintfrr(fb, "bypass");
		break;
	case ZEVPN_DP_REASON_NO_BOND:
		bprintfrr(fb, "%s is no bond", dev);
		break;
	case ZEVPN_DP_REASON_PER_VNI:
		bprintfrr(fb, "per-VNI device %s unsupported", dev);
		break;
	case ZEVPN_DP_REASON_ON_TOP:
		bprintfrr(fb, "sub-interface %s of the port is in %s, unsupported", dev,
			  dp_dev_name(other, reason->why_device));
		break;
	case ZEVPN_DP_REASON_TOO_MANY_PEERS:
		bprintfrr(fb, "%u peers, limit %d", reason->count, ES_VTEP_MAX_CNT);
		break;
	case ZEVPN_DP_REASON_NO_INDEX:
		bprintfrr(fb, "no free peer index");
		dp_whose_text(fb, reason);
		break;
	case ZEVPN_DP_REASON_NO_CLEAR:
		bprintfrr(fb, "the mark is not cleared on %s", dev);
		break;
	case ZEVPN_DP_REASON_MISSING:
		bprintfrr(fb, "preference %u on %s is missing", reason->pref, dev);
		dp_whose_text(fb, reason);
		break;
	case ZEVPN_DP_REASON_FOREIGN:
		bprintfrr(fb, "a filter of another at preference %u on %s", reason->pref, dev);
		break;
	case ZEVPN_DP_REASON_MANY_FOREIGN:
		bprintfrr(fb, "more than %d filters of others on %s", ZEBRA_TC_LOOK_OTHERS, dev);
		break;
	case ZEVPN_DP_REASON_SHARED_BLOCK:
		bprintfrr(fb, "a shared block on %s", dev);
		break;
	case ZEVPN_DP_REASON_UNKNOWN_ATTRIBUTE:
		bprintfrr(fb, "an attribute zebra does not know at preference %u on %s",
			  reason->pref, dev);
		break;
	case ZEVPN_DP_REASON_CHANGED:
		bprintfrr(fb, "changed since %s", dp_time(at, verdict->seen_from));
		break;
	case ZEVPN_DP_REASON_STAYS_CLOSED:
		bprintfrr(fb,
			  "the VLAN of sub-interface %s stays closed, the segment has no EVI of %s",
			  dev, dp_dev_name(other, reason->why_device));
		break;
	case ZEVPN_DP_REASON_MAX:
		break;
	}
	dp_why_text(fb, reason);
}

/* The reasons, the one that gives the state first */
static const char *dp_reasons_text(char *buf, size_t len, const struct zevpn_dp_verdict *verdict)
{
	/* the last byte stays for the end of the string */
	struct fbuf fb = { .buf = buf, .pos = buf, .len = len - 1 };
	unsigned int i;

	for (i = 0; i < verdict->reason_count; i++) {
		if (i)
			bprintfrr(&fb, "; ");
		dp_reason_text(&fb, verdict, &verdict->reasons[i]);
	}
	*fb.pos = '\0';
	return buf;
}

/* a text for each kind of reason */
#define DP_REASONS_LEN (ZEVPN_DP_REASON_MAX * 160)

/*
 * A line for the log that is not written yet, with all it says: the segment, its port and
 * the devices can have gone or have another name by then.
 */
struct dp_line {
	enum {
		DP_LINE_LASTS,
		DP_LINE_CLOSED,
		DP_LINE_PER_VNI,
		DP_LINE_STAYS_CLOSED,
		DP_LINE_ON_TOP,
		DP_LINE_COVERED,
	} kind;
	char esi[ESI_STR_LEN];
	char port[IFNAMSIZ];
	/*
	 * LASTS: the state. CLOSED: of whom, since when. PER_VNI, STAYS_CLOSED, ON_TOP: the
	 * device, its bridge
	 */
	const char *state;
	char whom[DP_WHOM_LEN];
	char since[DP_TIME_LEN];
	char dev[DP_DEV_LEN];
	char bridge[DP_DEV_LEN];
	/* LASTS, CLOSED: a darr */
	char *reasons;
};

/* a darr, in the order in which it was found */
static struct dp_line *dp_lines;

static struct dp_line *dp_line_add(const struct zebra_evpn_es *es, int kind)
{
	struct dp_line *line = darr_appendz(dp_lines);

	line->kind = kind;
	strlcpy(line->esi, es->esi_str, sizeof(line->esi));
	strlcpy(line->port, es->zif->ifp->name, sizeof(line->port));
	return line;
}

void zebra_evpn_mh_dp_es_log(const struct zebra_evpn_es *es, const struct zevpn_dp_verdict *verdict)
{
	struct dp_line *line = dp_line_add(es, DP_LINE_LASTS);
	struct zevpn_dp_verdict first = *verdict;
	char reason[DP_REASONS_LEN];

	first.reason_count = MIN(first.reason_count, 1);
	line->state = dp_state_text(first.state);
	line->reasons = darr_strdup(dp_reasons_text(reason, sizeof(reason), &first));
}

/* Whose filters a port that stays closed waits for. */
static const char *dp_whom(char buf[DP_WHOM_LEN], const struct zevpn_dp_verdict *verdict)
{
	if (ipaddr_is_zero(&verdict->closed_without))
		return "all VTEPs";
	snprintfrr(buf, DP_WHOM_LEN, "VTEP %pIA", &verdict->closed_without);
	return buf;
}

void zebra_evpn_mh_dp_es_closed(const struct zebra_evpn_es *es,
				const struct zevpn_dp_verdict *verdict)
{
	struct dp_line *line = dp_line_add(es, DP_LINE_CLOSED);
	char reasons[DP_REASONS_LEN], whom[DP_WHOM_LEN];

	dp_time(line->since, verdict->closed_since);
	strlcpy(line->whom, dp_whom(whom, verdict), sizeof(line->whom));
	line->reasons = darr_strdup(dp_reasons_text(reasons, sizeof(reasons), verdict));
}

void zebra_evpn_mh_dp_es_warn(const struct zebra_evpn_es *es,
			      const struct zevpn_dp_uncovered *uncovered)
{
	struct dp_line *line =
		dp_line_add(es, uncovered->kind == ZEVPN_DP_REASON_START     ? DP_LINE_COVERED
				: uncovered->kind == ZEVPN_DP_REASON_PER_VNI ? DP_LINE_PER_VNI
				: uncovered->kind == ZEVPN_DP_REASON_STAYS_CLOSED
					? DP_LINE_STAYS_CLOSED
					: DP_LINE_ON_TOP);

	if (line->kind == DP_LINE_COVERED)
		return;
	dp_dev_name(line->dev, uncovered->device);
	dp_dev_name(line->bridge, uncovered->bridge);
}

static void dp_line_write(const struct dp_line *line)
{
	const char *harm =
		"Broadcast is NOT filtered: a host behind the segment would get each frame twice and hear its own ones. The members of the port are held down until this is over.";

	switch (line->kind) {
	case DP_LINE_LASTS:
		zlog_warn("Ethernet segment %s on %s: BUM filter %s: %s", line->esi, line->port,
			  line->state, line->reasons);
		break;
	case DP_LINE_CLOSED:
		zlog_warn("Ethernet segment %s on %s: broadcast of the overlay stays closed since %s, until the filters for %s are there: %s",
			  line->esi, line->port, line->since, line->whom, line->reasons);
		break;
	case DP_LINE_PER_VNI:
		zlog_warn("Ethernet segment %s on %s is NOT SUPPORTED: %s in bridge %s is a VXLAN device for one VNI. %s Use one device in external vnifilter mode",
			  line->esi, line->port, line->dev, line->bridge, harm);
		break;
	case DP_LINE_STAYS_CLOSED:
		zlog_warn("Ethernet segment %s on %s is NOT SUPPORTED: sub-interface %s of the port is in bridge %s. Its VLAN stays CLOSED at a single-active segment, which has no EVI of that bridge. Put %s itself into one bridge that filters by VLAN",
			  line->esi, line->port, line->dev, line->bridge, line->port);
		break;
	case DP_LINE_ON_TOP:
		zlog_warn("Ethernet segment %s on %s is NOT SUPPORTED: sub-interface %s of the port is in bridge %s. %s Put %s itself into a VLAN-aware bridge with one device in external vnifilter mode",
			  line->esi, line->port, line->dev, line->bridge, harm, line->port);
		break;
	case DP_LINE_COVERED:
		zlog_notice("Ethernet segment %s on %s: no unsupported VXLAN device or sub-interface any more",
			    line->esi, line->port);
		break;
	}
}

bool zebra_evpn_mh_dp_lines(void)
{
	return darr_len(dp_lines);
}

void zebra_evpn_mh_dp_lines_write(void)
{
	struct dp_line *line;

	darr_foreach_p (dp_lines, line) {
		dp_line_write(line);
		darr_free(line->reasons);
	}
	darr_free(dp_lines);
}

const struct zevpn_dp_es *zebra_evpn_mh_dp_es_of(const struct zevpn_dp_facts *facts,
						 const struct zebra_evpn_es *es)
{
	for (unsigned int i = 0; es->zif && i < facts->es_count; i++)
		if (facts->ess[i].port == es->zif->ifp->ifindex)
			return &facts->ess[i];
	return NULL;
}

static json_object *dp_json_peers(const struct zevpn_dp_view *view,
				  const struct zevpn_role_answer *role)
{
	json_object *peers = json_object_new_array();

	for (unsigned int i = 0; i < role->peer_count && !zevpn_role_too_many_peers(role); i++) {
		uint8_t index = zevpn_dp_index_of(view->indexes, &role->peers[i]);
		json_object *peer = json_object_new_object();

		json_object_string_addf(peer, "vtep", "%pIA", &role->peers[i]);
		if (index)
			json_object_int_add(peer, "index", index);
		else
			json_object_object_add(peer, "index", NULL);
		json_object_array_add(peers, peer);
	}
	return peers;
}

void zebra_evpn_mh_dp_es_show(struct vty *vty, const struct zebra_evpn_es *es, json_object *json)
{
	const struct zevpn_role_answer *role = zebra_evpn_es_role(es, NULL);
	const char *role_reason = zevpn_role_reason_text(role->reason);
	char reasons[DP_REASONS_LEN], from[DP_TIME_LEN], to[DP_TIME_LEN], whom[DP_WHOM_LEN];
	struct zevpn_dp_verdict verdict;
	const struct zevpn_dp_es *fact;
	json_object *filter, *devices;
	struct zevpn_dp_view view;
	const char *state;
	ifindex_t *devs, *dev;
	int64_t now;

	zebra_evpn_mh_dp_view(&view, &now);
	fact = zebra_evpn_mh_dp_es_of(view.facts, es);
	if (!fact)
		return;
	zevpn_dp_verdict(&verdict, &view, fact, now);
	state = dp_state_text(verdict.state);
	dp_reasons_text(reasons, sizeof(reasons), &verdict);
	if (!json) {
		vty_out(vty, " DF reason: %s\n", role_reason);
		vty_out(vty, " BUM filter: %s%s%s\n", state, verdict.reason_count ? ", " : "",
			reasons);
		zebra_evpn_mh_dp_miss_show(vty, es, NULL);
		if (verdict.seen_to)
			vty_out(vty, " BUM filter seen: %s to %s\n",
				dp_time(from, verdict.seen_from), dp_time(to, verdict.seen_to));
		vty_out(vty, " Split horizon VTEPs:");
		for (unsigned int i = 0; i < role->peer_count && !zevpn_role_too_many_peers(role);
		     i++)
			vty_out(vty, " %pIA (%u)", &role->peers[i],
				zevpn_dp_index_of(view.indexes, &role->peers[i]));
		if (!ipaddr_is_zero(&verdict.open_without))
			vty_out(vty, "\n Port open without the filters for VTEP: %pIA",
				&verdict.open_without);
		if (verdict.closed_since)
			vty_out(vty, "\n Port closed until the filters for %s are there, since %s",
				dp_whom(whom, &verdict), dp_time(from, verdict.closed_since));
		vty_out(vty, "\n Redirect: not enforced\n");
		zevpn_teach_es_show(vty, es, NULL);
		return;
	}

	filter = json_object_new_object();
	json_object_string_add(filter, "state", state);
	if (verdict.reason_count)
		json_object_string_add(filter, "reason", reasons);
	else
		json_object_object_add(filter, "reason", NULL);
	dp_json_time(filter, "seenFrom", verdict.seen_to ? verdict.seen_from : 0);
	dp_json_time(filter, "seenTo", verdict.seen_to);
	json_object_string_add(filter, "backend", "tc");
	json_object_string_add(filter, "dfReason", role_reason);
	json_object_object_add(filter, "splitHorizonVteps", dp_json_peers(&view, role));
	if (!ipaddr_is_zero(&verdict.open_without))
		json_object_string_addf(filter, "openWithoutFiltersFor", "%pIA",
					&verdict.open_without);
	if (verdict.closed_since) {
		if (ipaddr_is_zero(&verdict.closed_without))
			json_object_object_add(filter, "closedWithoutFiltersFor", NULL);
		else
			json_object_string_addf(filter, "closedWithoutFiltersFor", "%pIA",
						&verdict.closed_without);
		dp_json_time(filter, "closedSince", verdict.closed_since);
	}
	devices = json_object_new_array();
	devs = zevpn_dp_es_devices(&view, fact);
	darr_foreach_p (devs, dev) {
		json_object *device = json_object_new_object();

		dp_json_dev(device, *dev);
		json_object_array_add(devices, device);
	}
	darr_free(devs);
	json_object_object_add(filter, "devices", devices);
	json_object_object_add(json, "bumFilter", filter);
	zebra_evpn_mh_dp_miss_show(vty, es, json);
	json_object_string_add(json, "redirect", "not enforced");
	zevpn_teach_es_show(vty, es, json);
}

/* ---- what the last pass saw ---- */

static const char *dp_hook_text(enum tc_filter_parent hook)
{
	return hook == TC_FILTER_PARENT_CLSACT_EGRESS ? "egress" : "ingress";
}

static const char *dp_place_text(enum zebra_tc_place place)
{
	switch (place) {
	case ZEBRA_TC_PLACE_UNKNOWN:
	case ZEBRA_TC_PLACE_NO_DEVICE:
		break;
	case ZEBRA_TC_PLACE_NONE:
		return "none";
	case ZEBRA_TC_PLACE_CLSACT:
		return "clsact";
	case ZEBRA_TC_PLACE_INGRESS:
		return "ingress";
	}
	return NULL;
}

static const char *dp_look_text(const struct zebra_tc_look *look)
{
	if (look->error)
		return safe_strerror(look->error);
	return look->place == ZEBRA_TC_PLACE_NO_DEVICE ? "no such device" : "good";
}

/* The filter has the content zebra writes at its place, for whichever VTEP */
static bool dp_as_written(const struct zebra_tc_seen *seen)
{
	struct zebra_tc_own own;

	if (seen->id.row == ZEBRA_TC_ROW_SVC_DROP)
		return zebra_tc_svc_fits(seen) != ZEBRA_TC_FIT_OTHER;
	return zebra_tc_own_make(&own, seen->id.row, seen->key.parent, seen->id.index,
				 &seen->content.tunnel_src) &&
	       zebra_tc_fits(&own, seen) != ZEBRA_TC_FIT_OTHER;
}

static json_object *dp_json_filter(const struct zebra_tc_seen *seen)
{
	json_object *json = json_object_new_object();

	json_object_string_add(json, "hook", dp_hook_text(seen->key.parent));
	json_object_int_add(json, "chain", seen->key.chain);
	json_object_int_add(json, "preference", seen->key.pref);
	json_object_string_addf(json, "protocol", "0x%04x", seen->key.protocol);
	json_object_string_addf(json, "handle", "0x%08x", seen->key.handle);
	if (seen->id.row == ZEBRA_TC_ROW_NONE)
		return json;
	json_object_string_add(json, "purpose", zebra_tc_row2str(seen->id.row));
	if (seen->id.index)
		json_object_int_add(json, "index", seen->id.index);
	json_object_boolean_add(json, "asWritten", dp_as_written(seen));
	/* what a filter took is no word on what became of the frame */
	if (seen->id.row == ZEBRA_TC_ROW_JUMP_MISS)
		json_object_int_add(json, "matchedFrames", seen->frames);
	return json;
}

static const struct zevpn_dp_loop_dev *dp_loop_dev(const struct zevpn_dp_loop *loop,
						   ifindex_t ifindex)
{
	const struct zevpn_dp_loop_dev *dev;

	darr_foreach_p (loop->devs, dev)
		if (dev->ifindex == ifindex)
			return dev;
	return NULL;
}

static unsigned int dp_others_told(const struct zebra_tc_look *look)
{
	return MIN(look->others_count, ZEBRA_TC_LOOK_OTHERS);
}

static json_object *dp_json_look(const struct zevpn_dp_view *view,
				 const struct zebra_tc_look *look, int64_t now)
{
	const struct zevpn_dp_loop_dev *held = dp_loop_dev(view->loop, look->ifindex);
	json_object *json = json_object_new_object();
	json_object *own = json_object_new_array();
	json_object *others = json_object_new_array();
	json_object *shared = json_object_new_array();
	const char *place = look->error ? NULL : dp_place_text(look->place);
	const struct zebra_tc_seen *seen;

	dp_json_dev(json, look->ifindex);
	json_object_string_add(json, "look", dp_look_text(look));
	if (place)
		json_object_string_add(json, "qdisc", place);
	else
		json_object_object_add(json, "qdisc", NULL);
	/* the rest of a look that failed is not to be used */
	if (!look->error) {
		if (look->shared_ingress)
			json_array_string_add(shared, "ingress");
		if (look->shared_egress)
			json_array_string_add(shared, "egress");
		darr_foreach_p (look->own, seen)
			json_object_array_add(own, dp_json_filter(seen));
		for (unsigned int i = 0; i < dp_others_told(look); i++)
			json_object_array_add(others, dp_json_filter(&look->others[i]));
	}
	json_object_object_add(json, "sharedBlocks", shared);
	json_object_object_add(json, "filters", own);
	json_object_object_add(json, "others", others);
	json_object_int_add(json, "othersCount", look->error ? 0 : look->others_count);
	if (held && held->failed_since)
		dp_json_time(json, "failedSince", held->failed_since);
	if (held && held->held_until > now)
		dp_json_time(json, "heldUntil", held->held_until);
	return json;
}

static void dp_look_show(struct vty *vty, const struct zevpn_dp_view *view,
			 const struct zebra_tc_look *look, int64_t now)
{
	const struct zevpn_dp_loop_dev *held = dp_loop_dev(view->loop, look->ifindex);
	const char *place = look->error ? NULL : dp_place_text(look->place);
	char dev[DP_DEV_LEN], at[DP_TIME_LEN];
	const struct zebra_tc_seen *seen;

	vty_out(vty, "%s: %s", dp_dev_name(dev, look->ifindex), dp_look_text(look));
	if (place)
		vty_out(vty, ", qdisc %s", place);
	if (held && held->failed_since)
		vty_out(vty, ", since %s", dp_time(at, held->failed_since));
	if (held && held->held_until > now)
		vty_out(vty, ", writes held until %s", dp_time(at, held->held_until));
	vty_out(vty, "\n");
	if (look->error)
		return;
	if (look->shared_ingress)
		vty_out(vty, "  ingress: a shared block\n");
	if (look->shared_egress)
		vty_out(vty, "  egress: a shared block\n");
	darr_foreach_p (look->own, seen) {
		vty_out(vty, "  %-7s chain %u preference %u handle 0x%08x: %s",
			dp_hook_text(seen->key.parent), seen->key.chain, seen->key.pref,
			seen->key.handle, zebra_tc_row2str(seen->id.row));
		if (seen->id.index)
			vty_out(vty, " of index %u", seen->id.index);
		if (seen->id.row == ZEBRA_TC_ROW_JUMP_MISS)
			vty_out(vty, ", matched %" PRIu64 " frames", seen->frames);
		vty_out(vty, "%s\n", dp_as_written(seen) ? "" : ", not as zebra writes it");
	}
	for (unsigned int i = 0; i < dp_others_told(look); i++) {
		seen = &look->others[i];
		vty_out(vty, "  %-7s chain %u preference %u handle 0x%08x: of another\n",
			dp_hook_text(seen->key.parent), seen->key.chain, seen->key.pref,
			seen->key.handle);
	}
	if (look->others_count > ZEBRA_TC_LOOK_OTHERS)
		vty_out(vty, "  %u filters of others in all\n", look->others_count);
}

static const char *dp_start_text(const struct zevpn_dp_view *view)
{
	if (view->loop->start_over)
		return "over";
	if (view->evidence->qdiscs == ZEVPN_DP_QDISCS_FAILED)
		return "the qdiscs cannot be read";
	if (!view->loop->configured_since)
		return "waits for the configuration";
	return "waits for bgpd's peers";
}

/* The interfaces that an entry of the segments names and that cannot have one */
static void dp_no_segments(struct vty *vty, json_object *json)
{
	const struct zebra_es_conf *entries;
	size_t n = zebra_evpn_es_conf_entries(&entries);
	json_object *row;

	for (size_t i = 0; i < n; i++) {
		if (zebra_evpn_es_conf_state(&entries[i]) != ZEBRA_ES_NOT_A_BOND)
			continue;
		if (!json) {
			vty_out(vty, "No segment: %s is no bond\n", entries[i].ifname);
			continue;
		}
		row = json_object_new_object();
		json_object_string_add(row, "interface", entries[i].ifname);
		json_object_string_addf(row, "reason", "%s is no bond", entries[i].ifname);
		json_object_array_add(json, row);
	}
}

static void dp_indexes_show(struct vty *vty, json_object *json,
			    const struct zevpn_dp_indexes *indexes)
{
	char at[DP_TIME_LEN];
	json_object *entry;

	for (unsigned int i = 1; i <= indexes->pool; i++) {
		const struct zevpn_dp_index *index = &indexes->idx[i];

		if (ipaddr_is_zero(&index->vtep))
			continue;
		if (!json) {
			vty_out(vty, "Index %u: %pIA", i, &index->vtep);
			if (index->free_since)
				vty_out(vty, ", not used since %s", dp_time(at, index->free_since));
			vty_out(vty, "\n");
			continue;
		}
		entry = json_object_new_object();
		json_object_int_add(entry, "index", i);
		json_object_string_addf(entry, "vtep", "%pIA", &index->vtep);
		dp_json_time(entry, "freeSince", index->free_since);
		json_object_array_add(json, entry);
	}
}

void zebra_evpn_mh_dp_show(struct vty *vty, bool uj)
{
	json_object *json, *devices, *uncleared, *indexes, *no_segment;
	char dev[DP_DEV_LEN], from[DP_TIME_LEN], to[DP_TIME_LEN];
	const struct zevpn_dp_pass *pass;
	struct zevpn_dp_view view;
	unsigned int i;
	int64_t now;

	zebra_evpn_mh_dp_view(&view, &now);
	pass = view.pass;
	if (!uj) {
		if (pass->ended)
			vty_out(vty, "Seen from %s to %s\n", dp_time(from, pass->began),
				dp_time(to, pass->ended));
		else
			vty_out(vty, "Nothing seen yet\n");
		vty_out(vty, "Start: %s\n", dp_start_text(&view));
		for (i = 0; i < pass->look_count; i++)
			dp_look_show(vty, &view, &pass->looks[i], now);
		for (i = 0; i < pass->look_count; i++)
			if (zevpn_dp_uncleared(&view, &pass->looks[i]))
				vty_out(vty, "Marks without a clear: %s\n",
					dp_dev_name(dev, pass->looks[i].ifindex));
		dp_indexes_show(vty, NULL, view.indexes);
		dp_no_segments(vty, NULL);
		return;
	}

	json = json_object_new_object();
	devices = json_object_new_array();
	uncleared = json_object_new_array();
	indexes = json_object_new_array();
	no_segment = json_object_new_array();
	dp_json_time(json, "seenFrom", pass->ended ? pass->began : 0);
	dp_json_time(json, "seenTo", pass->ended);
	json_object_string_add(json, "start", dp_start_text(&view));
	for (i = 0; i < pass->look_count; i++) {
		json_object_array_add(devices, dp_json_look(&view, &pass->looks[i], now));
		if (zevpn_dp_uncleared(&view, &pass->looks[i]))
			json_array_string_add(uncleared, dp_dev_name(dev, pass->looks[i].ifindex));
	}
	dp_indexes_show(vty, indexes, view.indexes);
	dp_no_segments(vty, no_segment);
	json_object_object_add(json, "devices", devices);
	json_object_object_add(json, "markersWithoutClear", uncleared);
	json_object_object_add(json, "indexes", indexes);
	json_object_object_add(json, "noSegment", no_segment);
	vty_json(vty, json);
}
