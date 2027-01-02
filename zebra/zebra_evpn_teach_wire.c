// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * How the switch below a segment learns that this node serves a VLAN now: its MACs,
 * its times and its frames
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <net/ethernet.h>

#include "lib/darr.h"
#include "lib/frrevent.h"
#include "lib/hash.h"
#include "lib/jhash.h"
#include "lib/linklist.h"
#include "lib/log.h"
#include "lib/memory.h"
#include "lib/monotime.h"
#include "lib/typesafe.h"

#include "zebra/debug.h"
#include "zebra/interface.h"
#include "zebra/zebra_evpn.h"
#include "zebra/zebra_evpn_adapter.h"
#include "zebra/zebra_evpn_adv.h"
#include "zebra/zebra_evpn_base.h"
#include "zebra/zebra_evpn_mac.h"
#include "zebra/zebra_evpn_mh.h"
#include "zebra/zebra_evpn_mh_dp_fsm.h"
#include "zebra/zebra_evpn_own_wire.h"
#include "zebra/zebra_evpn_teach.h"
#include "zebra/zebra_evpn_teach_dev.h"
#include "zebra/zebra_evpn_teach_wire.h"
#include "zebra/zebra_ns.h"
#include "zebra/zebra_router.h"

DEFINE_MTYPE_STATIC(ZEBRA, EVPN_TEACH_VLAN, "EVPN VLAN that a switch is taught");

/* Free for local use (IEEE 802). Nobody answers it, the switch learns from its source */
#define TEACH_ETHERTYPE 0x88b5
/*
 * An event begins no job behind so many us. The last job goes on to its end, and that is
 * bounded by its size alone: ZEVPN_TEACH_LOOKS entries of a table of MACs, ZEVPN_TEACH_BURST
 * frames, or the gateways of one VLAN.
 */
#define TEACH_HOLD 2000

PREDECL_HASH(teach_vlans);

/* A VLAN of a segment's port that is open. It is there until it closes */
struct teach_vlan {
	struct teach_vlans_item item;
	/* the key: the port, and 0 for a bridge that does not filter VLANs */
	ifindex_t port;
	vlanid_t vid;
	vni_t vni;
	/* tw.running points to it while a round runs or comes */
	struct zevpn_teach teach;
	bool runs;
	/* the last pass had the EVI */
	bool there;
	/* the lists of the round, darrs, and where the one of the hosts is in the table */
	struct ethaddr *gateways;
	struct ethaddr *hosts;
	unsigned int bucket, buckets;
};

static int teach_vlan_cmp(const struct teach_vlan *a, const struct teach_vlan *b)
{
	return numcmp(a->port, b->port) ?: numcmp(a->vid, b->vid);
}

static uint32_t teach_vlan_hash(const struct teach_vlan *a)
{
	return jhash_2words(a->port, a->vid, 0x7e9c5a11);
}

DECLARE_HASH(teach_vlans, struct teach_vlan, item, teach_vlan_cmp, teach_vlan_hash);

/* A port with such a VLAN */
struct teach_port {
	ifindex_t ifindex;
	/* what the pair was when the port got its filter, zevpn_teach_dev_ready() */
	uint32_t filter;
	uint64_t frames;
};

static struct {
	struct teach_vlans_head vlans;
	/* darrs, in no order */
	struct zevpn_teach **running;
	struct teach_port *ports;
	struct zevpn_teach_pace pace;
	struct event *t_work;
	/* of the pass that runs, and of the last one: a segment wants the pair */
	bool any;
	bool wanted;
	bool settled;
} tw = { .vlans = INIT_HASH(tw.vlans) };

static int64_t teach_now_us(void)
{
	struct timeval now;

	monotime(&now);
	return now.tv_sec * INT64_C(1000000) + now.tv_usec;
}

static struct teach_vlan *vlan_of(struct zevpn_teach *teach)
{
	return container_of(teach, struct teach_vlan, teach);
}

static struct teach_port *port_find(ifindex_t ifindex)
{
	struct teach_port *port;

	darr_foreach_p (tw.ports, port)
		if (port->ifindex == ifindex)
			return port;
	return NULL;
}

static struct zebra_evpn_es *port_es(ifindex_t ifindex)
{
	const struct interface *ifp = if_lookup_by_index_per_ns(zebra_ns_get(), ifindex);
	const struct zebra_if *zif = ifp ? ifp->info : NULL;

	return zif ? zif->es_info.es : NULL;
}

/* ---- whose the VLAN is at this moment ---- */

/* The bridge of the port filters VLANs */
static bool port_filters(const struct zebra_evpn_es *es)
{
	const struct interface *br_if = es->zif->brslave_info.br_if;

	return br_if && br_if->info &&
	       IS_ZEBRA_IF_BRIDGE_VLAN_AWARE((const struct zebra_if *)br_if->info);
}

static struct zevpn_teach_evi evi_now(const struct zebra_evpn_es_evi *es_evi)
{
	const struct zebra_if *zif = es_evi->es->zif;
	struct zevpn_dp_vlans vlans;

	zebra_evpn_es_dp_port(es_evi->es, &vlans);
	return (struct zevpn_teach_evi){
		.vid = es_evi->df_vid,
		.forwards = zebra_evpn_es_evi_opens(es_evi),
		.domain = { .port = zevpn_dev_live_incarnation(zif->ifp->ifindex),
			    .bridge = zevpn_dev_live_incarnation(zif->brslave_info.bridge_ifindex),
			    .vni = es_evi->zevpn->vni,
			    .instance = es_evi->zevpn->incarnation,
			    .tagged = port_filters(es_evi->es) &&
				      !zebra_tc_vlans_has(&vlans.untagged, es_evi->df_vid) },
	};
}

static bool vlan_serves(const struct zevpn_teach *teach, void *arg)
{
	const struct teach_vlan *vlan = container_of(teach, struct teach_vlan, teach);
	struct zebra_evpn *zevpn = zebra_evpn_lookup(vlan->vni);
	struct zebra_evpn_es *es = port_es(vlan->port);
	const struct zebra_evpn_es_evi *es_evi;
	struct zevpn_teach_evi now;

	es_evi = es && es->zif && zevpn ? zebra_evpn_es_evi_find(es, zevpn) : NULL;
	if (!es_evi || es_evi->df_vid != vlan->vid)
		return false;
	now = evi_now(es_evi);
	return zevpn_teach_serves(teach, &now);
}

/* ---- which MACs ---- */

static int mac_cmp(const void *a, const void *b)
{
	return memcmp(a, b, sizeof(struct ethaddr));
}

static bool mac_is_due(struct zebra_evpn *zevpn, const struct zebra_evpn_es *es, ifindex_t port,
		       const struct ethaddr *macaddr, const struct zebra_mac *mac)
{
	struct zevpn_teach_mac known = {};
	ifindex_t device;

	if (mac) {
		const bool host = zevpn_mac_is_here(&mac->own);

		known.local = host;
		known.remote = mac->own.remote == ZEVPN_MAC_REMOTE_SAID;
		known.at_segment = mac->es == es;
		known.at_port = host && (mac->ifp == es->zif->ifp ||
					 (!mac->es && mac->fwd_info.local.ifindex == port));
		known.route_segment = known.remote && mac->es == es;
		known.frozen = zebra_evpn_mac_frozen(mac);
		known.gateway = mac->own.gateway;
	}
	/* one of a device here has no entry of its own */
	if (!known.gateway && !known.local && !known.remote) {
		(void)zevpn_own_mac(zevpn, macaddr, &device);
		known.gateway = device != IFINDEX_INTERNAL;
	}
	return zevpn_teach_mac_due(&known);
}

/* A port of the bridge has a MAC as well, but nobody has an address behind that */
static void list_device(const struct zown_dev *dev, void *arg)
{
	struct teach_vlan *vlan = arg;

	if (dev->facts.kind != ZOWN_OTHER)
		darr_push(vlan->gateways, dev->facts.mac);
}

/* The MACs of the sets here and of this node's devices in the bridge domain, each once */
static void list_gateways(struct teach_vlan *vlan, const struct zebra_evpn *zevpn)
{
	const struct zebra_evpn_adv_hold *held;
	unsigned int kept = 0;

	darr_reset(vlan->gateways);
	darr_foreach_p (zevpn->adv.held, held)
		darr_push(vlan->gateways, held->mac);
	zevpn_own_walk(zevpn, list_device, vlan);
	if (!darr_len(vlan->gateways))
		return;
	qsort(vlan->gateways, darr_len(vlan->gateways), sizeof(*vlan->gateways), mac_cmp);
	for (unsigned int i = 0; i < darr_len(vlan->gateways); i++)
		if (!i || mac_cmp(&vlan->gateways[i], &vlan->gateways[kept - 1]))
			vlan->gateways[kept++] = vlan->gateways[i];
	darr_setlen(vlan->gateways, kept);
}

/*
 * A part of the hosts, count entries of the table or the last bucket more. The table can be
 * another one at the next part: then the list begins anew. A MAC that comes into a part that
 * is done is one of the next round.
 */
static void list_hosts(struct teach_vlan *vlan, const struct zevpn_teach_job *job,
		       struct zebra_evpn *zevpn, const struct zebra_evpn_es *es, int64_t now)
{
	const struct hash *table = zevpn->mac_table;
	unsigned int looked = 0;
	bool done;

	if (vlan->buckets != table->size) {
		darr_reset(vlan->hosts);
		vlan->buckets = table->size;
		vlan->bucket = 0;
	}
	for (; vlan->bucket < vlan->buckets && looked < job->count; vlan->bucket++) {
		looked++;
		for (const struct hash_bucket *b = table->index[vlan->bucket]; b; b = b->next) {
			const struct zebra_mac *mac = b->data;

			looked++;
			/* those have had their frame */
			if (darr_len(vlan->gateways) &&
			    bsearch(&mac->macaddr, vlan->gateways, darr_len(vlan->gateways),
				    sizeof(*vlan->gateways), mac_cmp))
				continue;
			if (mac_is_due(zevpn, es, vlan->port, &mac->macaddr, mac))
				darr_push(vlan->hosts, mac->macaddr);
		}
	}
	done = vlan->bucket == vlan->buckets;
	if (done)
		vlan->buckets = 0;
	zevpn_teach_listed(job, &tw.pace, looked, done, darr_len(vlan->hosts), now);
}

/* ---- the VLANs ---- */

static void lists_drop(struct teach_vlan *vlan)
{
	darr_free(vlan->gateways);
	darr_free(vlan->hosts);
	vlan->buckets = 0;
}

/* Out of the array goes what is through, and what has closed goes altogether */
static void running_sweep(void)
{
	unsigned int kept = 0;

	for (unsigned int i = 0; i < darr_len(tw.running); i++) {
		struct teach_vlan *vlan = vlan_of(tw.running[i]);

		if (vlan->teach.round) {
			tw.running[kept++] = &vlan->teach;
			continue;
		}
		vlan->runs = false;
		lists_drop(vlan);
		if (vlan->teach.open)
			continue;
		teach_vlans_del(&tw.vlans, vlan);
		XFREE(MTYPE_EVPN_TEACH_VLAN, vlan);
	}
	if (kept < darr_len(tw.running))
		darr_setlen(tw.running, kept);
	if (!kept)
		darr_free(tw.running);
}

/* A VLAN that has closed is freed with the others that run, so that it is in no array */
static void vlan_runs(struct teach_vlan *vlan)
{
	if (vlan->runs)
		return;
	vlan->runs = true;
	darr_push(tw.running, &vlan->teach);
}

static void vlan_look(const struct zebra_evpn_es_evi *es_evi, ifindex_t port, bool filters,
		      const struct zebra_tc_vlans *open)
{
	const struct zevpn_teach_evi now = evi_now(es_evi);
	const struct teach_vlan ref = { .port = port, .vid = now.vid };
	struct teach_vlan *vlan = teach_vlans_find(&tw.vlans, &ref);
	const bool seen = open && zevpn_teach_seen(&now, filters, open);
	struct teach_port *at;

	if (!vlan) {
		if (!seen || !now.forwards)
			return;
		vlan = XCALLOC(MTYPE_EVPN_TEACH_VLAN, sizeof(*vlan));
		vlan->port = port;
		vlan->vid = now.vid;
		teach_vlans_add(&tw.vlans, vlan);
	}
	vlan->there = true;
	if (!zevpn_teach_look(&vlan->teach, &now, seen))
		return;
	lists_drop(vlan);
	vlan->vni = now.domain.vni;
	vlan_runs(vlan);
	at = port_find(port);
	if (!at) {
		at = darr_appendz(tw.ports);
		at->ifindex = port;
	}
	/* somebody may have changed the pair since the port got its filter */
	at->filter = 0;
}

/* ---- the frames ---- */

static void frame_make(struct zevpn_teach_frame *frame, const struct ethaddr *to,
		       const struct ethaddr *from, const struct teach_vlan *vlan)
{
	const uint16_t words[3] = { htons(ETHERTYPE_VLAN), htons(vlan->vid),
				    htons(TEACH_ETHERTYPE) };
	const unsigned int skip = vlan->teach.domain.tagged ? 0 : 2;

	memset(frame, 0, sizeof(*frame));
	memcpy(frame->data, to, ETH_ALEN);
	memcpy(frame->data + ETH_ALEN, from, ETH_ALEN);
	memcpy(frame->data + 2 * ETH_ALEN, &words[skip], sizeof(words) - skip * sizeof(words[0]));
}

static void frames_send(const struct teach_vlan *vlan, const struct zevpn_teach_job *job,
			struct zebra_evpn *zevpn, const struct zebra_evpn_es *es,
			struct teach_port *port, int64_t now)
{
	static const struct ethaddr all = { .octet = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff } };
	const struct ethaddr *own = zevpn_teach_dev_mac();
	struct zevpn_teach_frame frames[ZEVPN_TEACH_BURST];
	/* the place in the job of the MAC that the frame is for */
	uint32_t at[ZEVPN_TEACH_BURST];
	unsigned int count = 0, sent;

	if (job->what == ZEVPN_TEACH_LEAD) {
		at[count] = 0;
		frame_make(&frames[count++], &all, own, vlan);
	}
	for (uint32_t i = 0; job->what == ZEVPN_TEACH_SEND && i < job->count; i++) {
		const struct ethaddr *mac = (job->hosts ? vlan->hosts : vlan->gateways) +
					    job->from + i;

		if (!mac_is_due(zevpn, es, vlan->port, mac, zebra_evpn_mac_lookup(zevpn, mac)))
			continue;
		at[count] = i;
		frame_make(&frames[count++], own, mac, vlan);
	}
	sent = zevpn_teach_dev_send(vlan->port, frames, count);
	port->frames += sent;
	zevpn_teach_sent(job, &tw.pace, sent < count ? at[sent] : job->count, sent, now);
}

/*
 * The port has a filter at the pair as it is now. False: the job waits for the pair. Or it
 * has ended with the port, and a pass that sees the VLAN open begins it anew.
 */
static bool port_filter(struct teach_port *port)
{
	const uint32_t pair = zevpn_teach_dev_ready();

	if (port->filter == pair)
		return true;
	switch (zevpn_teach_dev_port(port->ifindex)) {
	case ZEVPN_TEACH_PORT_READY:
		port->filter = pair;
		return true;
	case ZEVPN_TEACH_PORT_PAIR:
		break;
	case ZEVPN_TEACH_PORT_GONE:
		for (unsigned int i = 0; i < darr_len(tw.running); i++)
			if (vlan_of(tw.running[i])->port == port->ifindex)
				zevpn_teach_closed(tw.running[i]);
		break;
	}
	return false;
}

/* A job that zevpn_teach_next() gave a moment ago: port, segment and instance are there */
static void work_do(const struct zevpn_teach_job *job, int64_t now)
{
	struct teach_vlan *vlan = vlan_of(job->teach);
	struct zebra_evpn *zevpn = zebra_evpn_lookup(vlan->vni);
	const struct zebra_evpn_es *es = port_es(vlan->port);
	struct teach_port *port = port_find(vlan->port);

	switch (job->what) {
	case ZEVPN_TEACH_NOTHING:
		break;
	case ZEVPN_TEACH_GATEWAYS:
		list_gateways(vlan, zevpn);
		zevpn_teach_gateways(job, darr_len(vlan->gateways));
		break;
	case ZEVPN_TEACH_LIST:
		list_hosts(vlan, job, zevpn, es, now);
		break;
	case ZEVPN_TEACH_LEAD:
	case ZEVPN_TEACH_SEND:
		if (port_filter(port))
			frames_send(vlan, job, zevpn, es, port, now);
		break;
	}
}

static void work(struct event *event);

static void work_at(int64_t at, int64_t now)
{
	event_cancel(&tw.t_work);
	event_add_timer_msec(zrouter.master, work, NULL, MAX(at - now, 1), &tw.t_work);
}

/* The pair can be used. Else a pass makes it, or this once the pause of a failure is over */
static bool pair_ready(int64_t now)
{
	const int64_t again = zevpn_teach_dev_again();

	if (zevpn_teach_dev_ready())
		return true;
	if (again && again <= now)
		zevpn_teach_dev_pass(tw.wanted, tw.settled);
	if (zevpn_teach_dev_ready())
		return true;
	if (zevpn_teach_dev_again())
		work_at(zevpn_teach_dev_again(), now);
	return false;
}

static void work(struct event *event)
{
	const int64_t began = teach_now_us();

	while (darr_len(tw.running)) {
		const int64_t now_us = teach_now_us(), now = now_us / 1000;
		struct zevpn_teach_job job;

		if (!pair_ready(now))
			break;
		if (now_us - began > TEACH_HOLD) {
			work_at(now, now);
			break;
		}
		job = zevpn_teach_next(tw.running, darr_len(tw.running), &tw.pace, now,
				       vlan_serves, NULL);
		if (job.what == ZEVPN_TEACH_NOTHING) {
			if (job.look_at)
				work_at(job.look_at, now);
			break;
		}
		work_do(&job, now);
	}
	running_sweep();
}

/* ---- the events ---- */

void zevpn_teach_looked(const struct zebra_evpn_es *es, const struct zevpn_dp_picture *picture,
			const struct zevpn_dp_es *fact)
{
	const bool filters = port_filters(es);
	const struct zebra_evpn_es_evi *es_evi;
	const struct listnode *node;
	struct zebra_tc_vlans open;
	bool looked;

	if (!fact->closed || !fact->port_known)
		return;
	tw.any = true;
	looked = zevpn_dp_picture_open(&open, picture, fact);
	for (ALL_LIST_ELEMENTS_RO(es->es_evi_list, node, es_evi))
		vlan_look(es_evi, fact->port, filters, looked ? &open : NULL);
}

void zevpn_teach_pass(bool settled)
{
	struct teach_vlan *vlan;

	/* the segment, its EVI or the form of the port is gone */
	frr_each (teach_vlans, &tw.vlans, vlan) {
		if (!vlan->there) {
			zevpn_teach_closed(&vlan->teach);
			vlan_runs(vlan);
		}
		vlan->there = false;
	}
	running_sweep();
	for (unsigned int i = darr_len(tw.ports); i-- > 0;) {
		const struct zebra_evpn_es *es = port_es(tw.ports[i].ifindex);

		if (es && zebra_evpn_es_dp_closed(es))
			continue;
		zevpn_teach_dev_port_gone(tw.ports[i].ifindex);
		tw.ports[i] = *darr_last(tw.ports);
		darr_pop(tw.ports);
	}
	tw.wanted = tw.any;
	tw.settled = settled;
	tw.any = false;
	zevpn_teach_dev_pass(tw.wanted, tw.settled);
	if (darr_len(tw.running) && !tw.t_work)
		event_add_event(zrouter.master, work, NULL, 0, &tw.t_work);
}

void zevpn_teach_end(void)
{
	struct teach_vlan *vlan;

	event_cancel(&tw.t_work);
	while ((vlan = teach_vlans_pop(&tw.vlans))) {
		lists_drop(vlan);
		XFREE(MTYPE_EVPN_TEACH_VLAN, vlan);
	}
	teach_vlans_fini(&tw.vlans);
	darr_free(tw.running);
	darr_free(tw.ports);
	zevpn_teach_dev_end();
}

void zevpn_teach_es_show(struct vty *vty, const struct zebra_evpn_es *es, struct json_object *json)
{
	const struct teach_port *port = es->zif ? port_find(es->zif->ifp->ifindex) : NULL;
	unsigned int runs = 0;
	const char *reason;
	json_object *told;
	char buf[128];

	if (!es->zif || !zebra_evpn_es_dp_closed(es))
		return;
	for (unsigned int i = 0; i < darr_len(tw.running); i++)
		runs += vlan_of(tw.running[i])->port == es->zif->ifp->ifindex;
	reason = zevpn_teach_dev_reason(buf, sizeof(buf));
	if (!json) {
		vty_out(vty, " Switch below: %" PRIu64 " frames sent, %u VLANs to be taught",
			port ? port->frames : 0, runs);
		if (reason)
			vty_out(vty, ", not told of a VLAN that opens (%s)", reason);
		vty_out(vty, "\n");
		return;
	}
	told = json_object_new_object();
	json_object_int_add(told, "framesSent", port ? port->frames : 0);
	json_object_int_add(told, "vlansToTeach", runs);
	if (reason)
		json_object_string_add(told, "reason", reason);
	json_object_object_add(json, "switchBelow", told);
}
