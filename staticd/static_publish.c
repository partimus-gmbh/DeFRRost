// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The run-time side of the one publisher of static routes.
 *
 * A request marks a destination and queues it. The queue is flushed when
 * the last hold is released: each queued destination goes through the pure
 * flush (phase B, the sends in order, transition C) together with every
 * destination zebra keeps at its route node, and the sends are encoded and
 * sent here. What a failed send leaves owed is requested again
 * by the retry timer.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/frrevent.h"
#include "lib/lib_errors.h"
#include "lib/log.h"
#include "lib/memory.h"
#include "lib/srcdest_table.h"
#include "lib/vrf.h"

#include "staticd/static_debug.h"
#include "staticd/static_model.h"
#include "staticd/static_publish.h"
#include "staticd/static_routes.h"
#include "staticd/static_vrf.h"
#include "staticd/static_zebra.h"

DEFINE_MTYPE_STATIC(STATIC, STATIC_DEST, "Static route destination");
DEFINE_MTYPE(STATIC, STATIC_DEST_RECS, "Static route path records");
DEFINE_MTYPE_STATIC(STATIC, STATIC_PUB_WORK, "Static route publication");

DECLARE_DLIST(static_dest_queue, struct static_dest, qitem);
DECLARE_DLIST(static_dest_owing, struct static_dest, oitem);

/* the destinations requested, flushed at the release of the last hold */
static struct static_dest_queue_head queue;
/* the destinations that still owe zebra a send */
static struct static_dest_owing_head owing;
static unsigned int holds;

static struct static_pub_global global = {
	.generation = 1,
	.ecmp = MULTIPATH_NUM,
};

static struct static_pub_retry retry = { .delay_ms = STATIC_PUB_RETRY_FIRST_MS };
static struct event *t_retry;

uint32_t static_pub_generation(void)
{
	return global.generation;
}

bool static_nexthop_nht_routes(const struct static_nexthop *nh)
{
	return nh->nht == STATIC_PUB_NHT_ROUTES && nh->nht_generation == global.generation;
}

struct static_dest *static_dest_get(struct route_node *rn, uint32_t table)
{
	struct static_route_info *si = rn->info;
	struct static_dest *d;

	frr_each (static_dest_list, &si->dests, d)
		if (d->table == table)
			return d;
	d = XCALLOC(MTYPE_STATIC_DEST, sizeof(*d));
	d->rn = rn;
	d->table = table;
	static_dest_list_add_tail(&si->dests, d);
	return d;
}

static void dest_free(struct static_dest *d)
{
	struct static_route_info *si = d->rn->info;

	if (d->queued)
		static_dest_queue_del(&queue, d);
	if (d->owing)
		static_dest_owing_del(&owing, d);
	for (size_t i = 0; i < d->nrecs; i++)
		static_pub_path_fini(&d->recs[i]);
	XFREE(MTYPE_STATIC_DEST_RECS, d->recs);
	static_pub_dest_fini(&d->rec);
	static_dest_list_del(&si->dests, d);
	XFREE(MTYPE_STATIC_DEST, d);
}

void static_dest_free_all(struct route_node *rn)
{
	struct static_route_info *si = rn->info;
	struct static_dest *d;

	while ((d = static_dest_list_first(&si->dests)))
		dest_free(d);
}

void static_pub_request(struct route_node *rn, uint32_t table)
{
	struct static_dest *d = static_dest_get(rn, table);

	if (d->queued)
		return;
	d->queued = true;
	static_dest_queue_add_tail(&queue, d);
	/* a request outside any hold is its own */
	if (!holds) {
		static_pub_hold();
		static_pub_release();
	}
}

void static_pub_request_route(struct route_node *rn)
{
	struct static_route_info *si = rn->info;
	struct static_path *pn;
	struct static_dest *d;

	static_pub_hold();
	frr_each (static_path_list, &si->path_list, pn)
		static_pub_request(rn, pn->table_id);
	frr_each (static_dest_list, &si->dests, d)
		static_pub_request(rn, d->table);
	static_pub_release();
}

void static_pub_request_all(void)
{
	struct route_table *stable;
	struct static_vrf *svrf;
	struct route_node *rn;
	afi_t afi;
	safi_t safi;

	static_pub_hold();
	RB_FOREACH (svrf, svrf_name_head, &svrfs)
		FOREACH_AFI_SAFI (afi, safi) {
			stable = svrf->stable[afi][safi];
			if (!stable)
				continue;
			for (rn = route_top(stable); rn; rn = srcdest_route_next(rn))
				if (rn->info)
					static_pub_request_route(rn);
		}
	static_pub_release();
}

void static_pub_request_tables(void)
{
	struct route_table *stable;
	struct static_route_info *si;
	struct static_vrf *svrf;
	struct static_path *pn;
	struct route_node *rn;
	afi_t afi;
	safi_t safi;

	static_pub_hold();
	RB_FOREACH (svrf, svrf_name_head, &svrfs)
		FOREACH_AFI_SAFI (afi, safi) {
			stable = svrf->stable[afi][safi];
			if (!stable)
				continue;
			for (rn = route_top(stable); rn; rn = srcdest_route_next(rn)) {
				si = rn->info;
				if (!si)
					continue;
				frr_each (static_path_list, &si->path_list, pn)
					if (pn->table_id)
						static_pub_request(rn, pn->table_id);
			}
		}
	static_pub_release();
}

/* The identity of the destination d as the pure decisions name it. */
static void dest_identity(const struct static_dest *d, struct static_pub_dest *out)
{
	const struct static_route_info *si = d->rn->info;
	const struct stable_info *info = static_get_stable_info(d->rn);
	const struct prefix *p, *src;

	memset(out, 0, sizeof(*out));
	srcdest_rnode_prefixes(d->rn, &p, &src);
	strlcpy(out->vrf, si->svrf->name, sizeof(out->vrf));
	out->table = d->table;
	out->afi = info->afi;
	out->safi = info->safi;
	prefix_copy(&out->dst, p);
	if (src && src->prefixlen)
		prefix_copy((struct prefix *)&out->src, src);
}

/* The destination VRF's id, VRF_UNKNOWN while it is not enabled. */
static vrf_id_t dest_vrf_id(const struct static_dest *d)
{
	const struct static_route_info *si = d->rn->info;
	struct vrf *vrf = si->svrf->vrf;

	return vrf && vrf_is_enabled(vrf) ? vrf->vrf_id : VRF_UNKNOWN;
}

/* The facts of the member nh as the pure decisions read them. */
static void facts_of(const struct static_nexthop *nh, struct static_pub_facts *f)
{
	f->nht = nh->nht;
	f->nht_generation = nh->nht_generation;
	f->nht_answer = nh->nht_answer;
	f->ifindex = nh->ifindex;
	f->gate_closed = nh->path_down;
	f->vrf_id = nh->nh_vrf_id;
}

/* One send's zapi route: the destination, the place and key of s, the image's hops. */
static bool encode(const struct static_pub_dest *dest, const struct static_pub_send *s,
		   struct zapi_route *api)
{
	const struct static_pub_image *image = s->image;

	zapi_route_init(api);
	api->vrf_id = s->place.vrf_id;
	api->type = ZEBRA_ROUTE_STATIC;
	api->safi = dest->safi;
	prefix_copy(&api->prefix, &dest->dst);
	if (dest->src.prefixlen) {
		SET_FLAG(api->message, ZAPI_MESSAGE_SRCPFX);
		api->src_prefix = dest->src;
	}
	SET_FLAG(api->flags, ZEBRA_FLAG_RR_USE_DISTANCE);
	SET_FLAG(api->flags, ZEBRA_FLAG_ALLOW_RECURSION);
	if (s->key.distance) {
		SET_FLAG(api->message, ZAPI_MESSAGE_DISTANCE);
		api->distance = s->key.distance;
	}
	SET_FLAG(api->message, ZAPI_MESSAGE_METRIC);
	api->metric = s->key.metric;
	if (s->place.table) {
		SET_FLAG(api->message, ZAPI_MESSAGE_TABLEID);
		api->tableid = s->place.table;
	}
	if (s->kind == STATIC_PUB_SEND_DELETE)
		return true;

	/* the projection keeps a path over zebra's limit inactive */
	if (!image->nhops || image->nhops > MULTIPATH_NUM || image->nhops > global.ecmp) {
		flog_err(EC_LIB_DEVELOPMENT,
			 "%s: route %pFX distance %u metric %u has %u next hops, the limit is %u",
			 __func__, &dest->dst, s->key.distance, s->key.metric, image->nhops,
			 MIN(global.ecmp, MULTIPATH_NUM));
		return false;
	}
	SET_FLAG(api->message, ZAPI_MESSAGE_NEXTHOP);
	if (image->tag) {
		SET_FLAG(api->message, ZAPI_MESSAGE_TAG);
		api->tag = image->tag;
	}
	for (uint32_t i = 0; i < image->nhops; i++) {
		const struct static_pub_hop *hop = &image->hops[i];
		struct zapi_nexthop *znh = &api->nexthops[i];
		bool v4 = IS_IPADDR_V4(&hop->addr);

		zapi_nexthop_init(znh);
		znh->vrf_id = hop->vrf_id;
		znh->weight = hop->weight;
		if (hop->onlink)
			SET_FLAG(znh->flags, ZAPI_NEXTHOP_FLAG_ONLINK);
		if (hop->color) {
			SET_FLAG(api->message, ZAPI_MESSAGE_SRTE);
			znh->srte_color = hop->color;
		}
		switch (hop->kind) {
		case STATIC_PLAN_BLACKHOLE:
			znh->vrf_id = s->place.vrf_id;
			znh->type = NEXTHOP_TYPE_BLACKHOLE;
			znh->bh_type = hop->drop == STATIC_PLAN_REJECT ? BLACKHOLE_REJECT
								       : BLACKHOLE_NULL;
			break;
		case STATIC_PLAN_GATEWAY:
			znh->type = v4 ? NEXTHOP_TYPE_IPV4 : NEXTHOP_TYPE_IPV6;
			memcpy(&znh->gate, &hop->addr.ip, sizeof(znh->gate));
			break;
		case STATIC_PLAN_GATEWAY_IF:
			znh->type = v4 ? NEXTHOP_TYPE_IPV4_IFINDEX : NEXTHOP_TYPE_IPV6_IFINDEX;
			memcpy(&znh->gate, &hop->addr.ip, sizeof(znh->gate));
			znh->ifindex = hop->ifindex;
			break;
		case STATIC_PLAN_INTERFACE:
			znh->type = NEXTHOP_TYPE_IFINDEX;
			znh->ifindex = hop->ifindex;
			break;
		}
		if (hop->num_labels) {
			SET_FLAG(znh->flags, ZAPI_NEXTHOP_FLAG_LABEL);
			znh->label_num = hop->num_labels;
			memcpy(znh->labels, hop->labels, hop->num_labels * sizeof(hop->labels[0]));
		}
		if (hop->num_segs) {
			SET_FLAG(znh->flags, ZAPI_NEXTHOP_FLAG_SEG6);
			znh->seg6local_action = ZEBRA_SEG6_LOCAL_ACTION_UNSPEC;
			znh->seg_num = hop->num_segs;
			memcpy(znh->seg6_segs, hop->segs, hop->num_segs * sizeof(hop->segs[0]));
			znh->srv6_encap_behavior = hop->encap_behavior;
			znh->srv6_encap_source = hop->encap_source;
		}
	}
	api->nexthop_num = image->nhops;
	return true;
}

static enum static_pub_result send_one(const struct static_pub_dest *dest,
				       const struct static_pub_send *s, void *arg)
{
	struct zapi_route api;
	enum zclient_send_status status;

	if (!encode(dest, s, &api))
		return STATIC_PUB_FAILED;
	status = static_zebra_route_send(s->kind == STATIC_PUB_SEND_IMAGE, &api);
	DEBUGD(&static_dbg_route, "%s %pFX distance %u metric %u table %u vrf %u: %d",
	       s->kind == STATIC_PUB_SEND_IMAGE ? "sent" : "withdrew", &dest->dst, s->key.distance,
	       s->key.metric, s->place.table, s->place.vrf_id, status);
	switch (status) {
	case ZCLIENT_SEND_SUCCESS:
		return STATIC_PUB_SENT;
	case ZCLIENT_SEND_BUFFERED:
		return STATIC_PUB_BUFFERED;
	case ZCLIENT_SEND_FAILURE:
		break;
	}
	return STATIC_PUB_FAILED;
}

/* Whether vrf has a table of its own as zebra last told it, the default one aside */
static bool holds_table(struct vrf *vrf)
{
	return vrf->vrf_id != VRF_DEFAULT && vrf_is_enabled(vrf) && vrf->data.l.table_id;
}

static const struct {
	uint32_t bit;
	const char *text;
} reason_texts[] = {
	{ STATIC_PUB_R_CAPABILITIES, "zebra's capabilities not known" },
	{ STATIC_PUB_R_VRF, "VRF not known" },
	{ STATIC_PUB_R_TABLE_FACTS, "table facts not known" },
	{ STATIC_PUB_R_TABLE, "table of a VRF" },
	{ STATIC_PUB_R_ECMP, "more next hops than zebra's ECMP limit" },
	{ STATIC_PUB_R_MPLS, "labels without MPLS in zebra" },
	{ STATIC_PUB_R_BLACKHOLE, "blackhole beside forwarding next hops" },
};

/* The VRF whose own table it is, by its name in buf. NULL: none that is known. */
static const char *table_owner(uint32_t table, char *buf, size_t size)
{
	struct vrf *vrf;

	if (table && global.default_table_known && table == global.default_table)
		return "the default VRF";
	RB_FOREACH (vrf, vrf_id_head, &vrfs_by_id)
		if (holds_table(vrf) && vrf->data.l.table_id == table) {
			snprintfrr(buf, size, "VRF %s", vrf->name);
			return buf;
		}
	return NULL;
}

const char *static_pub_reasons_str(uint32_t reasons, uint32_t table, char *buf, size_t size)
{
	char owner[VRF_NAMSIZ + 8], owned[VRF_NAMSIZ + 64];
	const char *of = NULL, *text;

	if (reasons & STATIC_PUB_R_TABLE)
		of = table_owner(table, owner, sizeof(owner));
	if (of)
		snprintfrr(owned, sizeof(owned), "table %u is the table of %s", table, of);

	buf[0] = '\0';
	for (size_t i = 0; i < array_size(reason_texts); i++)
		if (reasons & reason_texts[i].bit) {
			text = of && reason_texts[i].bit == STATIC_PUB_R_TABLE
				       ? owned
				       : reason_texts[i].text;
			if (buf[0])
				strlcat(buf, ", ", size);
			strlcat(buf, text, size);
		}
	return buf;
}

static void reasons_changed(const struct static_pub_dest *dest,
			    const struct static_pub_path_rec *rec, uint32_t from, void *arg)
{
	char now[256];

	/* waiting for zebra's capabilities is the start of every connection */
	if ((rec->reasons | from) == STATIC_PUB_R_CAPABILITIES)
		return;
	zlog_info("Static route %pFX vrf %s table %u distance %u metric %u: %s%s", &dest->dst,
		  dest->vrf, dest->table, rec->key.distance, rec->key.metric,
		  rec->reasons ? "inactive, " : "active again",
		  static_pub_reasons_str(rec->reasons, dest->table, now, sizeof(now)));
}

/* The path record of key in d, NULL if none. */
static const struct static_pub_path_rec *rec_of(const struct static_dest *d,
						const struct static_pub_key *key)
{
	for (size_t i = 0; i < d->nrecs; i++)
		if (!static_pub_key_cmp(&d->recs[i].key, key))
			return &d->recs[i];
	return NULL;
}

uint32_t static_path_reasons(const struct static_path *pn)
{
	struct static_route_info *si = pn->rn->info;
	struct static_pub_key key = { .distance = pn->distance, .metric = pn->metric };
	const struct static_pub_path_rec *rec;
	struct static_dest *d;

	frr_each (static_dest_list, &si->dests, d)
		if (d->table == pn->table_id) {
			rec = rec_of(d, &key);
			return rec ? rec->reasons : 0;
		}
	return 0;
}

bool static_nexthop_eligible(const struct static_nexthop *nh)
{
	struct static_plan_nh plan;
	struct static_pub_facts f;

	static_nexthop_plan(nh, &plan);
	facts_of(nh, &f);
	return static_pub_eligible(&plan, &f, global.generation);
}

/* What show tells of nh: whether the last image zebra was given holds it. */
static void mark(const struct static_dest *d, struct static_nexthop *nh,
		 const struct static_plan_nh *plan, const struct static_pub_facts *f)
{
	struct static_pub_key key = { .distance = nh->pn->distance, .metric = nh->pn->metric };
	const struct static_pub_path_rec *rec = rec_of(d, &key);
	bool given = rec && !rec->reasons && rec->owed == STATIC_PUB_OWED_NOTHING &&
		     rec->has_last && rec->last_generation == global.generation &&
		     static_pub_eligible(plan, f, global.generation);

	if (!given)
		nh->state = STATIC_START;
	else if (nh->state != STATIC_INSTALLED && nh->state != STATIC_NOT_INSTALLED)
		nh->state = STATIC_SENT_TO_ZEBRA;
}

/* One destination of a flush: the input of the pure flush and the arrays it owns. */
struct dest_work {
	struct static_dest *d;
	struct static_pub_dest dest;
	struct static_plan_nh *nhs;
	struct static_pub_facts *facts;
	struct static_nexthop **members;
	size_t n;
};

/* The destination VRF's own table as zebra told it, 0 where not known. */
static uint32_t dest_vrf_table(const struct static_dest *d)
{
	const struct static_route_info *si = d->rn->info;
	struct vrf *vrf = si->svrf->vrf;

	if (!vrf || !vrf_is_enabled(vrf))
		return 0;
	if (vrf->vrf_id == VRF_DEFAULT)
		return global.default_table_known ? global.default_table : 0;
	return vrf->data.l.table_id;
}

/* The input of the destination d into in and work, its arrays into dw. */
static void dest_prepare(struct static_dest *d, struct dest_work *dw, struct static_pub_input *in,
			 struct static_pub_projection *work)
{
	struct static_route_info *si = d->rn->info;
	struct static_path *pn;
	struct static_nexthop *nh;
	size_t n = 0;

	frr_each (static_path_list, &si->path_list, pn)
		if (pn->table_id == d->table)
			n += static_nexthop_list_count(&pn->nexthop_list);
	dw->d = d;
	dw->nhs = XCALLOC(MTYPE_STATIC_PUB_WORK, (n + 1) * sizeof(*dw->nhs));
	dw->facts = XCALLOC(MTYPE_STATIC_PUB_WORK, (n + 1) * sizeof(*dw->facts));
	dw->members = XCALLOC(MTYPE_STATIC_PUB_WORK, (n + 1) * sizeof(*dw->members));
	n = 0;
	frr_each (static_path_list, &si->path_list, pn) {
		if (pn->table_id != d->table)
			continue;
		frr_each (static_nexthop_list, &pn->nexthop_list, nh) {
			static_nexthop_plan(nh, &dw->nhs[n]);
			facts_of(nh, &dw->facts[n]);
			dw->members[n++] = nh;
		}
	}
	dw->n = n;

	dest_identity(d, &dw->dest);
	*in = (struct static_pub_input){
		.dest = &dw->dest,
		.vrf_id = dest_vrf_id(d),
		.vrf_table = dest_vrf_table(d),
		.nhs = dw->nhs,
		.facts = dw->facts,
		.n = n,
		.recs = d->recs,
		.nrecs = d->nrecs,
		.rec = &d->rec,
	};
	/* a second round of the flush may add an image per path */
	*work = (struct static_pub_projection){
		.reasons = XCALLOC(MTYPE_STATIC_PUB_WORK, (d->nrecs + 1) * sizeof(*work->reasons)),
		.images = XCALLOC(MTYPE_STATIC_PUB_WORK, (d->nrecs + 1) * sizeof(*work->images)),
		.hops = XCALLOC(MTYPE_STATIC_PUB_WORK, (n + 1) * sizeof(*work->hops)),
		.sends = XCALLOC(MTYPE_STATIC_PUB_WORK,
				 (2 * d->nrecs + d->rec.norphans + 1) * sizeof(*work->sends)),
	};
}

/* After the flush of the destination of dw: what show tells, what it owes, its record freed when empty. */
static void dest_finish(struct dest_work *dw, struct static_pub_projection *work)
{
	struct static_dest *d = dw->d;
	struct route_node *rn = d->rn;

	for (size_t i = 0; i < dw->n; i++)
		mark(d, dw->members[i], &dw->nhs[i], &dw->facts[i]);

	XFREE(MTYPE_STATIC_PUB_WORK, work->reasons);
	XFREE(MTYPE_STATIC_PUB_WORK, work->images);
	XFREE(MTYPE_STATIC_PUB_WORK, work->hops);
	XFREE(MTYPE_STATIC_PUB_WORK, work->sends);
	XFREE(MTYPE_STATIC_PUB_WORK, dw->nhs);
	XFREE(MTYPE_STATIC_PUB_WORK, dw->facts);
	XFREE(MTYPE_STATIC_PUB_WORK, dw->members);

	if (static_pub_owes(d->recs, d->nrecs, &d->rec, global.generation)) {
		if (!d->owing) {
			d->owing = true;
			static_dest_owing_add_tail(&owing, d);
		}
	} else if (d->owing) {
		d->owing = false;
		static_dest_owing_del(&owing, d);
	}
	/* a destination without paths that owes nothing is forgotten */
	if (!d->nrecs && !d->rec.norphans) {
		dest_free(d);
		static_route_release(rn);
	}
}

/*
 * The destinations zebra keeps at the route node of d, of every VRF and
 * table, d first: their count, the array into *out.
 */
static size_t node_dests(struct static_dest *d, struct static_dest ***out)
{
	const struct stable_info *info = static_get_stable_info(d->rn);
	const struct prefix *p, *src;
	struct static_route_info *si;
	struct static_vrf *svrf;
	struct static_dest *other;
	struct route_node *rn;
	size_t n = 1, size = 4;

	*out = XCALLOC(MTYPE_STATIC_PUB_WORK, size * sizeof(**out));
	(*out)[0] = d;
	srcdest_rnode_prefixes(d->rn, &p, &src);
	RB_FOREACH (svrf, svrf_name_head, &svrfs) {
		if (!svrf->stable[info->afi][info->safi])
			continue;
		rn = srcdest_rnode_lookup(svrf->stable[info->afi][info->safi], p,
					  (const struct prefix_ipv6 *)src);
		if (!rn)
			continue;
		si = rn->info;
		if (si)
			frr_each (static_dest_list, &si->dests, other) {
				if (other == d)
					continue;
				if (n == size) {
					size *= 2;
					*out = XREALLOC(MTYPE_STATIC_PUB_WORK, *out,
							size * sizeof(**out));
				}
				(*out)[n++] = other;
			}
		route_unlock_node(rn);
	}
	return n;
}

/*
 * Flush the destinations of the route node of d together, so that a route
 * of zebra that changes destination is withdrawn before it is sent again:
 * whether a send failed.
 */
static bool node_flush(struct static_dest *d)
{
	struct static_pub_io io = { .send = send_one, .reasons = reasons_changed };
	struct static_dest **dests;
	struct dest_work *dws;
	struct static_pub_input *ins;
	struct static_pub_projection *works;
	size_t n = node_dests(d, &dests);
	bool failed;

	dws = XCALLOC(MTYPE_STATIC_PUB_WORK, n * sizeof(*dws));
	ins = XCALLOC(MTYPE_STATIC_PUB_WORK, n * sizeof(*ins));
	works = XCALLOC(MTYPE_STATIC_PUB_WORK, n * sizeof(*works));
	for (size_t i = 0; i < n; i++) {
		if (dests[i]->queued) {
			dests[i]->queued = false;
			static_dest_queue_del(&queue, dests[i]);
		}
		dest_prepare(dests[i], &dws[i], &ins[i], &works[i]);
	}
	failed = static_pub_flush_group(ins, n, &global, works, &io);
	for (size_t i = 0; i < n; i++)
		dest_finish(&dws[i], &works[i]);
	XFREE(MTYPE_STATIC_PUB_WORK, works);
	XFREE(MTYPE_STATIC_PUB_WORK, ins);
	XFREE(MTYPE_STATIC_PUB_WORK, dws);
	XFREE(MTYPE_STATIC_PUB_WORK, dests);
	return failed;
}

static void retry_fired(struct event *event)
{
	struct static_dest *d;

	static_pub_retry_fired(&retry);
	static_pub_hold();
	frr_each (static_dest_owing, &owing, d)
		static_pub_request(d->rn, d->table);
	static_pub_release();
}

/*
 * The tables of the enabled VRFs other than the default one, as zebra last
 * told them. A VRF that is disabled holds none.
 */
static uint32_t *vrf_tables(size_t *n)
{
	struct vrf *vrf;
	uint32_t *tables;

	*n = 0;
	RB_FOREACH (vrf, vrf_id_head, &vrfs_by_id)
		(*n)++;
	tables = XCALLOC(MTYPE_STATIC_PUB_WORK, (*n + 1) * sizeof(*tables));
	*n = 0;
	RB_FOREACH (vrf, vrf_id_head, &vrfs_by_id)
		if (holds_table(vrf))
			tables[(*n)++] = vrf->data.l.table_id;
	return tables;
}

bool static_pub_commit_known(const struct static_plan_nh *from, size_t nfrom,
			     const struct static_plan_nh *to, size_t nto, bool from_unknown,
			     struct static_pub_added *added)
{
	struct static_pub_dest dest = {};
	struct static_pub_global g = global;
	uint32_t *tables = vrf_tables(&g.nvrf_tables);
	bool ok;

	g.vrf_tables = tables;
	ok = static_pub_commit_ok(&dest, VRF_DEFAULT, from, nfrom, to, nto, from_unknown, &g,
				  added);
	XFREE(MTYPE_STATIC_PUB_WORK, tables);
	return ok;
}

static void flush_all(void)
{
	bool failed = false;
	struct static_dest *d;
	uint32_t *tables = vrf_tables(&global.nvrf_tables);

	global.vrf_tables = tables;
	while ((d = static_dest_queue_first(&queue)))
		if (node_flush(d))
			failed = true;
	global.vrf_tables = NULL;
	global.nvrf_tables = 0;
	XFREE(MTYPE_STATIC_PUB_WORK, tables);

	switch (static_pub_retry_update(&retry, failed, static_dest_owing_count(&owing))) {
	case STATIC_PUB_RETRY_KEEP:
		break;
	case STATIC_PUB_RETRY_ARM:
		event_cancel(&t_retry);
		event_add_timer_msec(master, retry_fired, NULL, retry.delay_ms, &t_retry);
		break;
	case STATIC_PUB_RETRY_STOP:
		event_cancel(&t_retry);
		break;
	}
}

void static_pub_hold(void)
{
	holds++;
}

void static_pub_release(void)
{
	assert(holds);
	/* a flush that requests again does so inside a hold of its own */
	if (holds > 1) {
		holds--;
		return;
	}
	while (static_dest_queue_count(&queue))
		flush_all();
	holds--;
}

void static_pub_capabilities(bool mpls, uint32_t ecmp)
{
	global.capabilities = true;
	global.mpls = mpls;
	global.ecmp = ecmp;
	static_pub_request_all();
}

void static_pub_default_table(uint32_t table)
{
	if (global.default_table_known && global.default_table == table)
		return;
	global.default_table_known = true;
	global.default_table = table;
}

void static_pub_disconnected(void)
{
	global.generation++;
	global.capabilities = false;
	global.default_table_known = false;
	static_pub_retry_reset(&retry);
	event_cancel(&t_retry);
}

void static_publish_init(void)
{
	static_dest_queue_init(&queue);
	static_dest_owing_init(&owing);
}

void static_publish_terminate(void)
{
	event_cancel(&t_retry);
	static_dest_queue_fini(&queue);
	static_dest_owing_fini(&owing);
}
